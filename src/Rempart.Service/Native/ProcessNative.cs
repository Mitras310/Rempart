using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Rempart.Service.Native;

/// <summary>Interop de contrôle des processus : suspension/reprise, arrêt, ligne de commande, chemin, compteurs d'E/S.</summary>
internal static class ProcessNative
{
    public const uint PROCESS_TERMINATE = 0x0001;
    public const uint PROCESS_VM_READ = 0x0010;
    public const uint PROCESS_SUSPEND_RESUME = 0x0800;
    public const uint PROCESS_QUERY_INFORMATION = 0x0400;
    public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    public const uint SYNCHRONIZE = 0x00100000;

    private const int ProcessCommandLineInformation = 60;
    private const uint TH32CS_SNAPPROCESS = 0x00000002;

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern SafeProcessHandle OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool TerminateProcess(SafeProcessHandle hProcess, uint uExitCode);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(SafeProcessHandle hProcess, int dwFlags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(SafeProcessHandle hProcess, out long creation, out long exit, out long kernel, out long user);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessIoCounters(SafeProcessHandle hProcess, out IO_COUNTERS lpIoCounters);

    [DllImport("ntdll.dll")]
    private static extern int NtSuspendProcess(SafeProcessHandle processHandle);

    [DllImport("ntdll.dll")]
    private static extern int NtResumeProcess(SafeProcessHandle processHandle);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(SafeProcessHandle processHandle, int processInformationClass,
        IntPtr processInformation, int processInformationLength, out int returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetNamedPipeClientProcessId(SafeHandle pipe, out int clientProcessId);

    [StructLayout(LayoutKind.Sequential)]
    public struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    public readonly record struct ProcessEntry(int Pid, int ParentPid, string ExeName);

    public static List<ProcessEntry> Snapshot()
    {
        var list = new List<ProcessEntry>();
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1))
        {
            return list;
        }

        try
        {
            var entry = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
            if (!Process32FirstW(snap, ref entry))
            {
                return list;
            }

            do
            {
                list.Add(new ProcessEntry((int)entry.th32ProcessID, (int)entry.th32ParentProcessID, entry.szExeFile));
                entry.dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>();
            }
            while (Process32NextW(snap, ref entry));
        }
        finally
        {
            CloseHandle(snap);
        }

        return list;
    }

    public static string? GetImagePath(int pid)
    {
        if (pid <= 4)
        {
            return null;
        }

        using var handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle.IsInvalid)
        {
            return null;
        }

        var sb = new StringBuilder(1024);
        int size = sb.Capacity;
        return QueryFullProcessImageNameW(handle, 0, sb, ref size) ? sb.ToString(0, size) : null;
    }

    public static DateTime? GetStartTime(int pid)
    {
        using var handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle.IsInvalid)
        {
            return null;
        }

        return GetProcessTimes(handle, out long creation, out _, out _, out _) ? DateTime.FromFileTimeUtc(creation) : null;
    }

    public static string? GetCommandLine(int pid)
    {
        using var handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle.IsInvalid)
        {
            return null;
        }

        int status = NtQueryInformationProcess(handle, ProcessCommandLineInformation, IntPtr.Zero, 0, out int needed);
        if (needed <= 0 || needed > 1 << 20)
        {
            return null;
        }

        IntPtr buffer = Marshal.AllocHGlobal(needed);
        try
        {
            status = NtQueryInformationProcess(handle, ProcessCommandLineInformation, buffer, needed, out _);
            if (status != 0)
            {
                return null;
            }

            // UNICODE_STRING { USHORT Length; USHORT MaximumLength; PWSTR Buffer; }
            ushort length = (ushort)Marshal.ReadInt16(buffer);
            IntPtr strPtr = Marshal.ReadIntPtr(buffer, IntPtr.Size);
            return length == 0 || strPtr == IntPtr.Zero ? string.Empty : Marshal.PtrToStringUni(strPtr, length / 2);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public static bool Suspend(int pid)
    {
        using var handle = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
        return !handle.IsInvalid && NtSuspendProcess(handle) == 0;
    }

    public static bool Resume(int pid)
    {
        using var handle = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
        return !handle.IsInvalid && NtResumeProcess(handle) == 0;
    }

    public static bool Terminate(int pid, uint exitCode = 0xC0DE0001)
    {
        using var handle = OpenProcess(PROCESS_TERMINATE, false, pid);
        return !handle.IsInvalid && TerminateProcess(handle, exitCode);
    }

    public static bool IsAlive(int pid)
    {
        using var handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, false, pid);
        if (handle.IsInvalid)
        {
            return Marshal.GetLastWin32Error() == 5; // accès refusé : il existe bien, mais il est protégé
        }

        return WaitForSingleObject(handle, 0) == 0x102; // WAIT_TIMEOUT => toujours vivant
    }

    /// <summary>Vivant de façon certaine : on a pu l'ouvrir et il n'a pas pris fin (un processus terminé mais encore référencé ne compte pas).</summary>
    public static bool IsConfirmedAlive(int pid)
    {
        using var handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, false, pid);
        return !handle.IsInvalid && WaitForSingleObject(handle, 0) == 0x102;
    }

    /// <summary>Attend la fin d'un processus (true s'il n'existe plus).</summary>
    public static bool WaitForExit(int pid, uint milliseconds)
    {
        using var handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, false, pid);
        if (handle.IsInvalid)
        {
            return Marshal.GetLastWin32Error() == 87; // ERROR_INVALID_PARAMETER : ce processus n'existe plus
        }

        return WaitForSingleObject(handle, milliseconds) == 0;
    }

    public static ulong? GetWriteOperations(int pid)
    {
        using var handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle.IsInvalid)
        {
            return null;
        }

        return GetProcessIoCounters(handle, out var counters) ? counters.WriteOperationCount : null;
    }

    [DllImport("kernel32.dll")]
    private static extern uint WaitForSingleObject(SafeProcessHandle hHandle, uint dwMilliseconds);
}
