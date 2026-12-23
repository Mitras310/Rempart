using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Rempart.Core.Native;

/// <summary>
/// Fichiers manipulés avec les droits du système : un virus peut remplacer un dossier par une redirection (« jonction ») entre
/// l'analyse et l'action, pour faire supprimer ou écrire par Rempart un fichier de Windows. Ici, chaque action passe par le fichier
/// réellement ouvert, dont l'adresse finale est vérifiée.
/// </summary>
public static class GuardedFile
{
    private const uint GenericRead = 0x80000000, GenericWrite = 0x40000000, DeleteAccess = 0x00010000;

    /// <summary>Ouvre un fichier existant, si possible avec le droit de le supprimer (<paramref name="removable"/>).</summary>
    public static SafeFileHandle OpenExisting(string path, out bool removable)
    {
        var handle = CreateFileW(Extended(path), GenericRead | DeleteAccess, 7, IntPtr.Zero, 3, 0x08000000, IntPtr.Zero);
        removable = !handle.IsInvalid;
        if (handle.IsInvalid)
        {
            handle = CreateFileW(Extended(path), GenericRead, 7, IntPtr.Zero, 3, 0x08000000, IntPtr.Zero);
            int refusal = Marshal.GetLastWin32Error();
            if (refusal is 5 && AsBackup(path, GenericRead | DeleteAccess) is { } forced)
            {
                handle.Dispose();
                removable = true;
                return forced;
            }

            Marshal.SetLastPInvokeError(refusal);
        }

        return handle.IsInvalid ? throw Error(path) : handle;
    }

    /// <summary>
    /// Lit un fichier même s'il refuse au système de le lire : un virus peut s'interdire à l'antivirus (« accès refusé ») tout en restant
    /// lançable par l'utilisateur. Le service passe alors par le droit de sauvegarde de Windows. <paramref name="denied"/> : il a fallu le faire.
    /// </summary>
    public static FileStream OpenRead(string path, out bool denied, int buffer = 4096)
    {
        denied = false;
        try
        {
            return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, buffer, FileOptions.SequentialScan);
        }
        catch (UnauthorizedAccessException) when (AsBackup(path, GenericRead) is { } handle)
        {
            denied = true;
            return new FileStream(handle, FileAccess.Read, buffer);
        }
        catch (FileNotFoundException) when (AsBackup(path, GenericRead) is { } handle)
        {
            denied = true;
            return new FileStream(handle, FileAccess.Read, buffer);
        }
    }

    public static FileStream OpenRead(string path) => OpenRead(path, out _);

    /// <summary>Le fichier existe, même si son dossier et lui refusent de se laisser voir.</summary>
    public static bool Present(string path)
    {
        if (File.Exists(path))
        {
            return true;
        }

        using var handle = AsBackup(path, 0x80);
        return handle is not null;
    }

    private static readonly Lazy<bool> CanBackup = new(() => EnablePrivilege("SeBackupPrivilege") & EnablePrivilege("SeRestorePrivilege"));

    /// <summary>Ouverture avec le droit de sauvegarde (null : pas ce droit, pas ce fichier, ou c'est un dossier).</summary>
    private static SafeFileHandle? AsBackup(string path, uint access)
    {
        if (path.Length < 3 || path[1] != ':' || !CanBackup.Value)
        {
            return null;
        }

        var handle = CreateFileW(Extended(path), access, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero);
        if (!handle.IsInvalid && GetFileType(handle) == 1 && (File.GetAttributes(handle) & FileAttributes.Directory) == 0)
        {
            return handle;
        }

        handle.Dispose();
        return null;
    }

    /// <summary>Crée un fichier neuf (jamais un fichier existant), que personne d'autre ne peut ouvrir tant qu'il est écrit.</summary>
    public static SafeFileHandle CreateNew(string path)
    {
        var handle = CreateFileW(Extended(path), GenericWrite | DeleteAccess, 0, IntPtr.Zero, 1, 0x80, IntPtr.Zero);
        return handle.IsInvalid ? throw Error(path) : handle;
    }

    /// <summary>Adresse réelle du fichier ouvert, redirections suivies (null : disque sans lettre, réseau…).</summary>
    public static string? FinalPath(SafeFileHandle handle)
    {
        var text = new StringBuilder(1024);
        uint length = GetFinalPathNameByHandleW(handle, text, (uint)text.Capacity, 0);
        if (length >= text.Capacity)
        {
            text = new StringBuilder((int)length + 1);
            length = GetFinalPathNameByHandleW(handle, text, (uint)text.Capacity, 0);
        }

        string path = text.ToString();
        return length == 0 ? null
            : path.StartsWith(@"\\?\UNC\", StringComparison.Ordinal) ? @"\\" + path[8..]
            : path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path[4..] : path;
    }

    /// <summary>Le fichier ouvert est-il ailleurs qu'à l'adresse demandée ? (Les noms courts « PROGRA~1 » ne comptent pas.)</summary>
    public static bool IsRedirected(string asked, string? real) =>
        real is not null && !real.Equals(asked, StringComparison.OrdinalIgnoreCase) && !real.Equals(LongPath(asked), StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Redirection dangereuse : depuis un dossier ordinaire vers un endroit que l'utilisateur ne peut pas modifier lui-même (Windows,
    /// programmes installés, données communes, dossier d'un autre utilisateur). Un dossier Documents déplacé sur un autre disque n'en est pas une.
    /// </summary>
    public static bool IsDiverted(string asked, string? real) =>
        IsRedirected(asked, real) && !InAny(asked, AdminOnly) &&
        (InAny(real!, AdminOnly) || InAny(real!, Shared) || Profile(real!) is { } other && !other.Equals(Profile(asked), StringComparison.OrdinalIgnoreCase));

    private static readonly string[] AdminOnly =
    {
        Environment.GetFolderPath(Environment.SpecialFolder.Windows), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), Util.RempartPaths.DataRoot, Util.RempartPaths.InstallDirectory
    };

    private static readonly string[] Shared = { Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) };

    private static readonly string Profiles =
        Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments)) is { } common ? Path.GetDirectoryName(common) + "\\" : "";

    private static bool InAny(string path, string[] roots) =>
        roots.Any(r => r.Length > 0 && path.StartsWith(r.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase));

    /// <summary>Nom du dossier d'utilisateur (« alice » pour C:\Users\alice\…), ou null ailleurs. Le dossier Public est à tous.</summary>
    private static string? Profile(string path)
    {
        if (Profiles.Length < 2 || !path.StartsWith(Profiles, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string name = path[Profiles.Length..].Split('\\')[0];
        return name.Equals("Public", StringComparison.OrdinalIgnoreCase) ? null : name;
    }

    /// <summary>Supprime le fichier ouvert (et lui seul), même s'il est en lecture seule.</summary>
    public static bool Remove(SafeFileHandle handle)
    {
        uint flags = 0x1 | 0x2 | 0x10; // supprimer, nom libéré tout de suite, lecture seule ignorée
        if (SetFileInformationByHandle(handle, 21, ref flags, 4))
        {
            return true;
        }

        uint plain = 1; // disques FAT / exFAT (clés USB)
        return SetFileInformationByHandle(handle, 4, ref plain, 1);
    }

    /// <summary>Déplace le fichier ouvert sur le même disque, même s'il est en cours d'utilisation.</summary>
    public static bool MoveTo(SafeFileHandle handle, string target)
    {
        byte[] name = Encoding.Unicode.GetBytes(Extended(target));
        IntPtr info = Marshal.AllocHGlobal(24 + name.Length);
        try
        {
            Marshal.Copy(new byte[24 + name.Length], 0, info, 24 + name.Length);
            Marshal.WriteInt32(info, 16, name.Length);
            Marshal.Copy(name, 0, info + 20, name.Length);
            return SetFileInformationByHandle(handle, 3, info, 24 + name.Length);
        }
        finally
        {
            Marshal.FreeHGlobal(info);
        }
    }

    /// <summary>Droit de reprendre un dossier préparé par quelqu'un d'autre (service Windows uniquement).</summary>
    public static bool EnablePrivilege(string name)
    {
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, out IntPtr token))
        {
            return false;
        }

        try
        {
            if (!LookupPrivilegeValueW(null, name, out long luid))
            {
                return false;
            }

            var state = new TokenPrivilege { Count = 1, Luid = luid, Attributes = 2 };
            return AdjustTokenPrivileges(token, false, ref state, 0, IntPtr.Zero, IntPtr.Zero) && Marshal.GetLastWin32Error() == 0;
        }
        finally
        {
            CloseHandle(token);
        }
    }

    private static string Extended(string path) =>
        path.StartsWith(@"\\", StringComparison.Ordinal) || path.Length < 3 || path[1] != ':' ? path : @"\\?\" + path.Replace('/', '\\');

    private static string LongPath(string path)
    {
        var text = new StringBuilder(1024);
        uint length = GetLongPathNameW(Extended(path), text, (uint)text.Capacity);
        string found = length == 0 || length >= text.Capacity ? path : text.ToString();
        return found.StartsWith(@"\\?\", StringComparison.Ordinal) ? found[4..] : found;
    }

    private static Exception Error(string path)
    {
        int code = Marshal.GetLastPInvokeError();
        return code switch
        {
            2 => new FileNotFoundException("Fichier introuvable", path),
            3 => new DirectoryNotFoundException(path),
            5 => new UnauthorizedAccessException($"Accès refusé : {path}"),
            _ => new IOException(new Win32Exception(code).Message, unchecked((int)0x80070000) | code)
        };
    }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct TokenPrivilege
    {
        public int Count;
        public long Luid;
        public int Attributes;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll")]
    private static extern uint GetFileType(SafeFileHandle file);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint size, uint flags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetLongPathNameW(string path, StringBuilder longPath, uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle file, int kind, ref uint info, uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle file, int kind, IntPtr info, int size);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupPrivilegeValueW(string? system, string name, out long luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TokenPrivilege state, int length, IntPtr previous, IntPtr returned);
}
