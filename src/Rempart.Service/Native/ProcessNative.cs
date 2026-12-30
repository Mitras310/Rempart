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

        // Windows accepte des chemins de 32 767 caractères : un virus rangé très profond ne doit pas devenir illisible.
        var sb = new StringBuilder(1024);
        int size = sb.Capacity;
        if (!QueryFullProcessImageNameW(handle, 0, sb, ref size))
        {
            sb = new StringBuilder(32768);
            size = sb.Capacity;
            if (!QueryFullProcessImageNameW(handle, 0, sb, ref size))
            {
                return null;
            }
        }

        string path = sb.ToString(0, size);
        if (path.Length > 2 && path[1] == ':')
        {
            return Rempart.Core.Util.LocalFile.Exact(path);
        }

        // Disque sans lettre ou autre ordinateur : même écriture que celle des événements du noyau.
        sb = new StringBuilder(32768);
        size = sb.Capacity;
        return QueryFullProcessImageNameW(handle, 1, sb, ref size) ? Rempart.Core.Util.NtPathConverter.ToDosPath(sb.ToString(0, size)) : path;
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

    /// <summary>
    /// Le programme créé à cette heure a-t-il laissé son numéro à un autre ? Il faut deux preuves : le nouveau est né après lui, et ce n'est
    /// pas le même fichier. Sans l'heure, ou si le nouveau est illisible, faux : tout se passe alors comme avant.
    /// </summary>
    public static bool IsTaken(int pid, DateTime? createdUtc, string imagePath) =>
        createdUtc is { } created && GetStartTime(pid) is { } holder && IsOther(holder, created, () => GetImagePath(pid), imagePath);

    /// <summary>Au-delà d'une demi-heure, ce n'est plus une annonce en retard : l'écart ne prouve rien (heure d'été mal lue…).</summary>
    internal static bool IsOther(DateTime holderUtc, DateTime createdUtc, Func<string?> holderPath, string imagePath) =>
        holderUtc - createdUtc is var gap && gap > TimeSpan.FromMilliseconds(2) && gap < TimeSpan.FromMinutes(30) &&
        holderPath() is { Length: > 0 } path && !path.Equals(imagePath, StringComparison.OrdinalIgnoreCase);

    /// <summary>Met en pause CE programme-là, jamais celui qui aurait repris son numéro (<paramref name="createdUtc"/> : null si inconnue).</summary>
    public static bool Suspend(int pid, DateTime? createdUtc, string imagePath) =>
        OnlyIf(pid, createdUtc, imagePath, () => Suspend(pid));

    /// <summary>Arrête CE programme-là, jamais celui qui aurait repris son numéro.</summary>
    public static bool Terminate(int pid, DateTime? createdUtc, string imagePath) =>
        OnlyIf(pid, createdUtc, imagePath, () => Terminate(pid));

    /// <summary>Tant que le programme reste ouvert ici, son numéro ne peut pas changer de main entre la vérification et le geste.</summary>
    private static bool OnlyIf(int pid, DateTime? createdUtc, string imagePath, Func<bool> act)
    {
        using var held = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        return !IsTaken(pid, createdUtc, imagePath) && act();
    }

    [DllImport("ntdll.dll")]
    private static extern int NtGetNextThread(SafeProcessHandle process, IntPtr thread, uint access, uint attributes, uint flags, out IntPtr next);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationThread(IntPtr thread, int infoClass, out int info, int length, out int returned);

    private const uint THREAD_QUERY_INFORMATION = 0x0040;
    private const int ThreadSuspendCount = 35;

    /// <summary>
    /// Vrai tant que Windows crée encore ce processus : son premier fil n'a pas encore été relancé par le programme qui
    /// l'a demandé (CreateProcess n'est pas revenu). L'ARRÊTER à ce moment-là fait échouer sa création : le programme qui
    /// le lançait reçoit « Accès refusé » et le lancement disparaît avant que Rempart ait pu l'analyser. (Une pause, elle,
    /// ne gêne pas la création : le premier fil reste simplement en pause quand le lanceur le relance.)
    /// Un processus créé volontairement en pause par son parent répond aussi vrai : l'attente est donc toujours bornée.
    /// </summary>
    public static bool IsBeingCreated(int pid)
    {
        using var process = OpenProcess(PROCESS_QUERY_INFORMATION | SYNCHRONIZE, false, pid);
        if (process.IsInvalid || WaitForSingleObject(process, 0) == 0)
        {
            return false; // introuvable ou déjà terminé
        }

        if (NtGetNextThread(process, IntPtr.Zero, THREAD_QUERY_INFORMATION, 0, 0, out IntPtr thread) != 0 || thread == IntPtr.Zero)
        {
            return true; // pas encore de premier fil
        }

        try
        {
            return NtQueryInformationThread(thread, ThreadSuspendCount, out int count, sizeof(int), out _) == 0 && count > 0;
        }
        finally
        {
            CloseHandle(thread);
        }
    }

    /// <summary>Compteur de pause du premier fil du processus (-1 : processus terminé, fil absent ou état illisible).</summary>
    public static int FirstThreadSuspendCount(int pid)
    {
        using var process = OpenProcess(PROCESS_QUERY_INFORMATION | SYNCHRONIZE, false, pid);
        if (process.IsInvalid || WaitForSingleObject(process, 0) == 0 ||
            NtGetNextThread(process, IntPtr.Zero, THREAD_QUERY_INFORMATION, 0, 0, out IntPtr thread) != 0 || thread == IntPtr.Zero)
        {
            return -1;
        }

        try
        {
            return NtQueryInformationThread(thread, ThreadSuspendCount, out int count, sizeof(int), out _) == 0 ? count : -1;
        }
        finally
        {
            CloseHandle(thread);
        }
    }

    /// <summary>
    /// Attend (au plus <paramref name="maxMilliseconds"/>) que Windows ait fini de créer ce processus : le lanceur a relancé
    /// son premier fil. Sondage serré pendant les 50 premières millisecondes (une pause doit tomber pendant l'amorce du
    /// chargeur de Windows, avant le code du programme), puis plus espacé. <paramref name="stop"/> interrompt l'attente.
    /// </summary>
    public static void WaitUntilCreated(int pid, int maxMilliseconds, Func<bool>? stop = null)
    {
        using var process = OpenProcess(PROCESS_QUERY_INFORMATION | SYNCHRONIZE, false, pid);
        if (process.IsInvalid)
        {
            return;
        }

        IntPtr thread = IntPtr.Zero;
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var spinner = new SpinWait();
        try
        {
            while (watch.ElapsedMilliseconds < maxMilliseconds)
            {
                if (WaitForSingleObject(process, 0) == 0 || stop?.Invoke() == true)
                {
                    return; // terminé, ou attente devenue inutile
                }

                if (thread == IntPtr.Zero && NtGetNextThread(process, IntPtr.Zero, THREAD_QUERY_INFORMATION, 0, 0, out thread) != 0)
                {
                    thread = IntPtr.Zero;
                }

                if (thread != IntPtr.Zero &&
                    (NtQueryInformationThread(thread, ThreadSuspendCount, out int count, sizeof(int), out _) != 0 || count == 0))
                {
                    return; // premier fil relancé (ou état illisible : on ne bloque pas davantage)
                }

                if (watch.ElapsedMilliseconds < 50)
                {
                    spinner.SpinOnce(-1);
                }
                else
                {
                    Thread.Sleep(1);
                }
            }
        }
        finally
        {
            if (thread != IntPtr.Zero)
            {
                CloseHandle(thread);
            }
        }
    }

    public static bool Resume(int pid)
    {
        using var handle = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
        return !handle.IsInvalid && NtResumeProcess(handle) == 0;
    }

    /// <summary>
    /// Nombre de threads en pause (attente « Suspended ») d'un processus, sans ouvrir celui-ci : la liste vient de
    /// l'instantané système, lisible même pour un processus protégé. (-1, 0) si le processus n'existe plus.
    /// </summary>
    public static (int Suspended, int Total) CountSuspendedThreads(int pid)
    {
        try
        {
            using var p = System.Diagnostics.Process.GetProcessById(pid);
            int suspended = 0, total = 0;
            foreach (System.Diagnostics.ProcessThread t in p.Threads)
            {
                total++;
                try
                {
                    if (t.ThreadState == System.Diagnostics.ThreadState.Wait && t.WaitReason == System.Diagnostics.ThreadWaitReason.Suspended)
                    {
                        suspended++;
                    }
                }
                catch (InvalidOperationException)
                {
                    // thread terminé entre-temps
                }
            }

            return (suspended, total);
        }
        catch (ArgumentException)
        {
            return (-1, 0);
        }
        catch (InvalidOperationException)
        {
            return (-1, 0);
        }
    }

    /// <summary>
    /// Dégèle un processus dont les threads ont été mis en pause par un autre programme (outil de vidage mémoire arrêté
    /// en plein travail, par exemple) : reprise répétée tant que des threads restent en pause, 16 fois au plus.
    /// Retourne le nombre de reprises effectuées.
    /// </summary>
    public static int Thaw(int pid)
    {
        int rounds = 0;
        using var handle = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
        if (handle.IsInvalid)
        {
            return 0;
        }

        while (rounds < 16 && CountSuspendedThreads(pid).Suspended > 0)
        {
            if (NtResumeProcess(handle) != 0)
            {
                break;
            }

            rounds++;
        }

        return rounds;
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
