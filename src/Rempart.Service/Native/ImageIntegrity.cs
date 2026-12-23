using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Rempart.Service.Native;

/// <summary>
/// Le programme qui démarre est-il bien celui du disque ? Des virus font lancer leur code puis effacent, remplacent ou réécrivent le
/// fichier avant que l'antivirus ne le lise (« process ghosting », « herpaderping », « doppelgänging ») : ce qui est analysé n'est
/// alors pas ce qui s'exécute. Les en-têtes présents en mémoire, eux, viennent du vrai programme.
/// </summary>
internal static class ImageIntegrity
{
    public enum Finding
    {
        /// <summary>Conforme, ou invérifiable (programme déjà terminé, mémoire illisible).</summary>
        None,

        /// <summary>Le fichier a disparu avant même que le programme ait commencé.</summary>
        Vanished,

        /// <summary>Le fichier du disque n'est pas le programme chargé en mémoire.</summary>
        Different
    }

    internal readonly record struct Header(uint Stamp, uint EntryPoint, uint ImageSize, ushort Machine, ushort Sections)
    {
        /// <summary>Windows ajuste l'en-tête de certains programmes .NET en les chargeant : un seul écart ne prouve rien.</summary>
        public bool SameProgram(Header other) =>
            (Stamp == other.Stamp ? 1 : 0) + (EntryPoint == other.EntryPoint ? 1 : 0) + (ImageSize == other.ImageSize ? 1 : 0) +
            (Sections == other.Sections ? 1 : 0) >= 3;
    }

    /// <param name="pid">Programme tenu en pause à son lancement : il n'a encore rien pu modifier lui-même.</param>
    /// <param name="path">Fichier que Windows annonce.</param>
    public static Finding Check(int pid, string path)
    {
        if (path.Length < 4 || path[1] != ':' || !IsFixedDrive(path) || InMemory(pid) is not { } loaded)
        {
            return Finding.None;
        }

        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096);
            byte[] head = new byte[(int)Math.Min(file.Length, 0x2000)];
            file.ReadExactly(head);
            return Parse(head) is { } onDisk && onDisk.SameProgram(loaded) ? Finding.None : Finding.Different;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return Finding.Vanished;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Finding.None;
        }
    }

    /// <summary>En-tête du programme principal, lu dans la mémoire du processus (null : terminé, protégé ou illisible).</summary>
    internal static Header? InMemory(int pid)
    {
        using var process = ProcessNative.OpenProcess(ProcessNative.PROCESS_QUERY_INFORMATION | 0x10, false, pid);
        var basic = new BasicInformation();
        if (process.IsInvalid || NtQueryInformationProcess(process, 0, ref basic, Marshal.SizeOf<BasicInformation>(), out _) != 0 || basic.Peb == IntPtr.Zero)
        {
            return null;
        }

        byte[] address = new byte[8];
        if (!ReadProcessMemory(process, basic.Peb + 0x10, address, 8, out _) || BitConverter.ToInt64(address) is not (> 0 and var image))
        {
            return null;
        }

        byte[] head = new byte[0x1000];
        return ReadProcessMemory(process, (IntPtr)image, head, (nuint)head.Length, out _) ? Parse(head) : null;
    }

    internal static Header? Parse(ReadOnlySpan<byte> data)
    {
        if (data.Length < 0x100 || data[0] != 'M' || data[1] != 'Z')
        {
            return null;
        }

        int pe = BinaryPrimitives.ReadInt32LittleEndian(data[0x3C..]);
        return pe < 0x40 || pe + 0x58 > data.Length || !data.Slice(pe, 4).SequenceEqual("PE\0\0"u8)
            ? null
            : new Header(BinaryPrimitives.ReadUInt32LittleEndian(data[(pe + 8)..]), BinaryPrimitives.ReadUInt32LittleEndian(data[(pe + 0x28)..]),
                BinaryPrimitives.ReadUInt32LittleEndian(data[(pe + 0x50)..]), BinaryPrimitives.ReadUInt16LittleEndian(data[(pe + 4)..]),
                BinaryPrimitives.ReadUInt16LittleEndian(data[(pe + 6)..]));
    }

    private static bool IsFixedDrive(string path)
    {
        try
        {
            return new DriveInfo(path[..1]).DriveType == DriveType.Fixed;
        }
        catch (Exception ex) when (ex is IOException or ArgumentException)
        {
            return false;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicInformation
    {
        public IntPtr ExitStatus;
        public IntPtr Peb;
        public IntPtr Affinity;
        public IntPtr Priority;
        public IntPtr Pid;
        public IntPtr Parent;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(SafeProcessHandle process, int kind, ref BasicInformation info, int size, out int returned);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadProcessMemory(SafeProcessHandle process, IntPtr address, byte[] buffer, nuint size, out nuint read);
}
