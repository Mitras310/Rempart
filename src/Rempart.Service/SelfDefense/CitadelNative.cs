using System.Runtime.InteropServices;
using Rempart.Core.Util;

namespace Rempart.Service.SelfDefense;

/// <summary>Appels Windows de la forteresse (service, processus, pilote).</summary>
internal static partial class CitadelNative
{
    private const uint ReadControl = 0x00020000, WriteDac = 0x00040000;
    private const uint DaclSecurityInformation = 0x4;

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string? machine, string? database, uint access);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenServiceW(IntPtr manager, string name, uint access);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr handle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetServiceObjectSecurity(IntPtr service, uint information, IntPtr descriptor);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceObjectSecurity(IntPtr service, uint information, byte[]? descriptor, int size, out int needed);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint revision, out IntPtr descriptor, out uint size);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetKernelObjectSecurity(IntPtr handle, uint information, IntPtr descriptor);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetProcessMitigationPolicy(int policy, ref uint flags, nuint size);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int index);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int kind, out int value, int size, out int returned);

    [DllImport("fltlib.dll", CharSet = CharSet.Unicode)]
    private static extern int FilterLoad(string name);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupPrivilegeValueW(string? system, string name, out long luid);

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct TokenPrivilege
    {
        public uint Count;
        public long Luid;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TokenPrivilege state, int length, IntPtr previous, IntPtr returned);

    /// <summary>Windows est en mode sans échec : la forteresse s'efface pour laisser réparer l'ordinateur.</summary>
    public static bool SafeMode => GetSystemMetrics(67) != 0;

    private static T? WithService<T>(string name, uint access, Func<IntPtr, T> use)
    {
        IntPtr manager = OpenSCManagerW(null, null, 0x1);
        if (manager == IntPtr.Zero)
        {
            return default;
        }

        IntPtr service = OpenServiceW(manager, name, access);
        try
        {
            return service == IntPtr.Zero ? default : use(service);
        }
        finally
        {
            if (service != IntPtr.Zero)
            {
                CloseServiceHandle(service);
            }

            CloseServiceHandle(manager);
        }
    }

    /// <summary>Droits sur le service (qui peut l'arrêter, le modifier, le supprimer).</summary>
    public static bool SetServiceSddl(string name, string sddl)
    {
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out IntPtr descriptor, out _))
        {
            return false;
        }

        try
        {
            return WithService(name, WriteDac | ReadControl, s => SetServiceObjectSecurity(s, DaclSecurityInformation, descriptor));
        }
        finally
        {
            LocalFree(descriptor);
        }
    }

    public static string? GetServiceSddl(string name) => WithService(name, ReadControl, s =>
    {
        QueryServiceObjectSecurity(s, DaclSecurityInformation, null, 0, out int needed);
        if (needed <= 0)
        {
            return null;
        }

        byte[] buffer = new byte[needed];
        if (!QueryServiceObjectSecurity(s, DaclSecurityInformation, buffer, needed, out _))
        {
            return null;
        }

        return new System.Security.AccessControl.RawSecurityDescriptor(buffer, 0).GetSddlForm(System.Security.AccessControl.AccessControlSections.Access);
    });

    /// <summary>Le processus de Rempart n'accepte plus d'être arrêté, modifié ou inspecté en écriture par les autres comptes.</summary>
    public static bool HardenProcess()
    {
        // SYSTEM : tout ; Administrateurs : lecture d'informations et attente seulement ; propriétaire : aucun droit implicite.
        const string sddl = "D:P(A;;0x1FFFFF;;;SY)(A;;0x101000;;;BA)(A;;0x1000;;;AU)(D;;WDWO;;;OW)";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out IntPtr descriptor, out _))
        {
            return false;
        }

        bool ok = SetKernelObjectSecurity(GetCurrentProcess(), DaclSecurityInformation, descriptor);
        LocalFree(descriptor);

        uint extension = 1;          // aucun « crochet » Windows hérité (AppInit, hooks globaux, méthodes de saisie)
        SetProcessMitigationPolicy(6, ref extension, 4);
        uint images = 0x3;           // pas de bibliothèque distante ni de faible intégrité
        SetProcessMitigationPolicy(10, ref images, 4);
        return ok;
    }

    public static bool IsElevated(int pid)
    {
        IntPtr process = OpenProcess(0x1000, false, pid);
        if (process == IntPtr.Zero)
        {
            return false;
        }

        try
        {
            if (!OpenProcessToken(process, 0x8, out IntPtr token))
            {
                return false;
            }

            bool ok = GetTokenInformation(token, 20, out int elevated, 4, out _);
            CloseHandle(token);
            return ok && elevated != 0;
        }
        finally
        {
            CloseHandle(process);
        }
    }

    /// <summary>Charge le pilote noyau déjà installé (service RempartDrv). 0 = chargé.</summary>
    public static int LoadDriver(string name)
    {
        if (OpenProcessToken(GetCurrentProcess(), 0x28, out IntPtr token))
        {
            if (LookupPrivilegeValueW(null, "SeLoadDriverPrivilege", out long luid))
            {
                var state = new TokenPrivilege { Count = 1, Luid = luid, Attributes = 2 };
                AdjustTokenPrivileges(token, false, ref state, 0, IntPtr.Zero, IntPtr.Zero);
            }

            CloseHandle(token);
        }

        return FilterLoad(name);
    }
}
