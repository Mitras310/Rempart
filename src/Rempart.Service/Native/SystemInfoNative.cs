using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Rempart.Service.Native;

/// <summary>Lecture de l'état de Windows : processus, fils, processeurs, mémoire, pilotes, services, jetons d'identité.</summary>
internal static class SystemInfoNative
{
    private const int SystemProcessInformation = 5;
    private const int SystemProcessorPerformanceInformation = 8;
    private const int SystemModuleInformation = 11;
    private const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);
    private const uint TOKEN_QUERY = 0x0008;

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(int infoClass, IntPtr buffer, int length, out int returned);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(SafeProcessHandle process, int infoClass, out byte value, int length, IntPtr returned);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsProcessCritical(SafeProcessHandle process, [MarshalAs(UnmanagedType.Bool)] out bool critical);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWow64Process2(SafeProcessHandle process, out ushort processMachine, out ushort nativeMachine);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetPackageFullName(SafeProcessHandle process, ref int length, StringBuilder? name);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int infoClass, IntPtr buffer, int length, out int returned);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetPriorityClass(SafeProcessHandle process, uint priority);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetProcessAffinityMask(SafeProcessHandle process, UIntPtr mask);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetProcessInformation(SafeProcessHandle process, int infoClass, ref PowerThrottling info, int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx(ref MemoryStatus status);

    [DllImport("psapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetPerformanceInfo(ref PerformanceInfo info, int size);

    [DllImport("powrprof.dll")]
    private static extern int CallNtPowerInformation(int level, IntPtr input, int inputSize, IntPtr output, int outputSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetLogicalProcessorInformationEx(int relation, IntPtr buffer, ref int length);

    [StructLayout(LayoutKind.Sequential)]
    private struct PowerThrottling
    {
        public uint Version;
        public uint ControlMask;
        public uint StateMask;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MemoryStatus
    {
        public uint Length;
        public uint Load;
        public ulong TotalPhys, AvailPhys, TotalPage, AvailPage, TotalVirtual, AvailVirtual, AvailExtended;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PerformanceInfo
    {
        public uint Size;
        public UIntPtr CommitTotal, CommitLimit, CommitPeak, PhysicalTotal, PhysicalAvailable, SystemCache, KernelTotal, KernelPaged, KernelNonpaged, PageSize;
        public uint Handles, Processes, Threads;
    }

    public sealed class RawProcess
    {
        public int Pid;
        public int ParentPid;
        public string Name = "";
        public long Create;
        public long CpuTime; // 100 ns, noyau + utilisateur
        public long PrivateWorkingSet;
        public long WorkingSet;
        public long PeakWorkingSet;
        public long Committed;
        public int ThreadCount;
        public int Handles;
        public int Session;
        public int Priority;
        public long ReadBytes;
        public long WriteBytes;
        public bool Suspended;
        public List<RawThread>? Threads;
    }

    public readonly record struct RawThread(int Tid, long CpuTime, int Priority, int State, int WaitReason);

    private static readonly object BufferLock = new();
    private static IntPtr _buffer;
    private static int _bufferSize;

    private static bool Query(int infoClass, out int length)
    {
        for (int attempt = 0; attempt < 8; attempt++)
        {
            if (_bufferSize == 0)
            {
                _bufferSize = 1 << 20;
                _buffer = Marshal.AllocHGlobal(_bufferSize);
            }

            int status = NtQuerySystemInformation(infoClass, _buffer, _bufferSize, out length);
            if (status == 0)
            {
                return true;
            }

            if (status != StatusInfoLengthMismatch)
            {
                return false;
            }

            Marshal.FreeHGlobal(_buffer);
            _bufferSize = Math.Max(_bufferSize * 2, length + (64 << 10));
            _buffer = Marshal.AllocHGlobal(_bufferSize);
        }

        length = 0;
        return false;
    }

    /// <summary>Tous les processus vus par le noyau. <paramref name="threadsOf"/> : donne aussi les fils de ce processus.</summary>
    public static List<RawProcess> Processes(int threadsOf = -1)
    {
        var list = new List<RawProcess>(400);
        lock (BufferLock)
        {
            if (!Query(SystemProcessInformation, out _))
            {
                return list;
            }

            long offset = 0;
            while (true)
            {
                IntPtr p = new(_buffer.ToInt64() + offset);
                int next = Marshal.ReadInt32(p);
                int threads = Marshal.ReadInt32(p, 0x04);
                int nameLength = (ushort)Marshal.ReadInt16(p, 0x38);
                IntPtr namePtr = Marshal.ReadIntPtr(p, 0x40);
                int pid = (int)Marshal.ReadInt64(p, 0x50);
                var raw = new RawProcess
                {
                    Pid = pid,
                    ParentPid = (int)Marshal.ReadInt64(p, 0x58),
                    Name = pid == 0 ? "Processus inactif du système" : nameLength > 0 && namePtr != IntPtr.Zero ? Marshal.PtrToStringUni(namePtr, nameLength / 2) : $"PID {pid}",
                    Create = Marshal.ReadInt64(p, 0x20),
                    CpuTime = Marshal.ReadInt64(p, 0x28) + Marshal.ReadInt64(p, 0x30),
                    PrivateWorkingSet = Marshal.ReadInt64(p, 0x08),
                    WorkingSet = Marshal.ReadInt64(p, 0x90),
                    PeakWorkingSet = Marshal.ReadInt64(p, 0x88),
                    Committed = Marshal.ReadInt64(p, 0xC8),
                    ThreadCount = threads,
                    Handles = Marshal.ReadInt32(p, 0x60),
                    Session = Marshal.ReadInt32(p, 0x64),
                    Priority = Marshal.ReadInt32(p, 0x48),
                    ReadBytes = Marshal.ReadInt64(p, 0xE8),
                    WriteBytes = Marshal.ReadInt64(p, 0xF0)
                };

                bool suspended = threads > 0 && pid > 4;
                if (pid == threadsOf)
                {
                    raw.Threads = new List<RawThread>(threads);
                }

                for (int i = 0; i < threads && (suspended || raw.Threads is not null); i++)
                {
                    IntPtr t = new(p.ToInt64() + 0x100 + i * 0x50L);
                    int state = Marshal.ReadInt32(t, 68), reason = Marshal.ReadInt32(t, 72);
                    suspended &= state == 5 && reason == 5; // en attente, motif « suspendu »
                    raw.Threads?.Add(new RawThread((int)Marshal.ReadInt64(t, 48), Marshal.ReadInt64(t, 0) + Marshal.ReadInt64(t, 8), Marshal.ReadInt32(t, 56), state, reason));
                }

                raw.Suspended = suspended;
                list.Add(raw);
                if (next == 0)
                {
                    break;
                }

                offset += next;
            }
        }

        return list;
    }

    /// <summary>Temps par processeur : (inactif, noyau compris l'inactif, utilisateur), en 100 ns.</summary>
    public static List<(long Idle, long Kernel, long User)> Processors()
    {
        // Windows exige une taille multiple exact d'un processeur : tampon à part.
        var list = new List<(long, long, long)>();
        int size = Environment.ProcessorCount * 48;
        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (NtQuerySystemInformation(SystemProcessorPerformanceInformation, buffer, size, out int length) == 0)
            {
                for (int offset = 0; offset + 48 <= Math.Min(length, size); offset += 48)
                {
                    list.Add((Marshal.ReadInt64(buffer, offset), Marshal.ReadInt64(buffer, offset + 8), Marshal.ReadInt64(buffer, offset + 16)));
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        return list;
    }

    /// <summary>Pilotes chargés dans le noyau (chemin, taille).</summary>
    public static List<(string Path, long Size)> KernelModules()
    {
        var list = new List<(string, long)>();
        lock (BufferLock)
        {
            if (!Query(SystemModuleInformation, out int length))
            {
                return list;
            }

            int count = Marshal.ReadInt32(_buffer);
            for (int i = 0; i < count && 8 + (i + 1) * 296L <= length; i++)
            {
                IntPtr e = new(_buffer.ToInt64() + 8 + i * 296L);
                string path = Marshal.PtrToStringAnsi(new IntPtr(e.ToInt64() + 40)) ?? "";
                if (path.Length > 0)
                {
                    list.Add((path, (uint)Marshal.ReadInt32(e, 24)));
                }
            }
        }

        return list;
    }

    public static MemoryStatus Memory()
    {
        var status = new MemoryStatus { Length = (uint)Marshal.SizeOf<MemoryStatus>() };
        GlobalMemoryStatusEx(ref status);
        return status;
    }

    public static PerformanceInfo Performance()
    {
        var info = new PerformanceInfo { Size = (uint)Marshal.SizeOf<PerformanceInfo>() };
        GetPerformanceInfo(ref info, (int)info.Size);
        return info;
    }

    /// <summary>Fréquence nominale du processeur (MHz).</summary>
    public static int BaseMhz()
    {
        int cpus = Environment.ProcessorCount;
        IntPtr buffer = Marshal.AllocHGlobal(cpus * 24);
        try
        {
            return CallNtPowerInformation(11, IntPtr.Zero, 0, buffer, cpus * 24) == 0 ? Marshal.ReadInt32(buffer, 4) : 0;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public static int PhysicalCores()
    {
        int length = 0;
        GetLogicalProcessorInformationEx(0, IntPtr.Zero, ref length);
        if (length <= 0)
        {
            return Environment.ProcessorCount;
        }

        IntPtr buffer = Marshal.AllocHGlobal(length);
        try
        {
            if (!GetLogicalProcessorInformationEx(0, buffer, ref length))
            {
                return Environment.ProcessorCount;
            }

            int count = 0;
            for (int offset = 0; offset < length; count++)
            {
                int size = Marshal.ReadInt32(buffer, offset + 4);
                if (size <= 0)
                {
                    break;
                }

                offset += size;
            }

            return Math.Max(1, count);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    // ------------------------------------------------------------------ Identité d'un processus

    public sealed class Identity
    {
        public string User = "";
        public string Sid = "";
        public string Integrity = "";
        public bool Elevated;
        public bool AppContainer;
        public bool Critical;
        public string Protection = "";
        public string Architecture = "";
        public string Package = "";
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> AccountNames = new();

    public static Identity ReadIdentity(int pid)
    {
        var id = new Identity();
        using var handle = ProcessNative.OpenProcess(ProcessNative.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle.IsInvalid)
        {
            return id;
        }

        if (IsProcessCritical(handle, out bool critical))
        {
            id.Critical = critical;
        }

        if (NtQueryInformationProcess(handle, 61, out byte protection, 1, IntPtr.Zero) == 0 && protection != 0)
        {
            string signer = (protection >> 4) switch
            {
                1 => "Authenticode", 2 => "génération de code", 3 => "antivirus", 4 => "mots de passe (LSA)", 5 => "Windows", 6 => "noyau Windows", 7 => "système", 8 => "application", _ => ""
            };
            id.Protection = ((protection & 7) == 2 ? "Protégé" : "Protégé (léger)") + (signer.Length > 0 ? " · " + signer : "");
        }

        if (IsWow64Process2(handle, out ushort machine, out ushort native))
        {
            ushort m = machine == 0 ? native : machine;
            id.Architecture = m switch { 0x8664 => "64 bits", 0x014C => "32 bits", 0xAA64 => "ARM64", _ => "" };
        }

        int length = 0;
        if (GetPackageFullName(handle, ref length, null) == 122 && length > 0)
        {
            var sb = new StringBuilder(length);
            if (GetPackageFullName(handle, ref length, sb) == 0)
            {
                id.Package = sb.ToString();
            }
        }

        if (!OpenProcessToken(handle, TOKEN_QUERY, out var token))
        {
            return id;
        }

        using (token)
        {
            string? sid = ReadSid(token, 1);
            if (sid is not null)
            {
                id.Sid = sid;
                id.User = AccountNames.GetOrAdd(sid, AccountName);
            }

            string? level = ReadSid(token, 25);
            if (level is not null && int.TryParse(level[(level.LastIndexOf('-') + 1)..], out int rid))
            {
                id.Integrity = rid switch { >= 0x4000 => "Système", >= 0x3000 => "Élevée (administrateur)", >= 0x2000 => "Normale", >= 0x1000 => "Basse (bac à sable)", _ => "Minimale (bac à sable)" };
                id.Elevated = rid >= 0x3000;
            }

            id.AppContainer = ReadInt(token, 29) == 1;
        }

        return id;
    }

    /// <summary>Le compte qui fait tourner ce processus est-il administrateur du PC (même si ses droits sont réduits par l'UAC) ?</summary>
    public static bool IsAdministratorAccount(int pid)
    {
        using var handle = ProcessNative.OpenProcess(ProcessNative.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle.IsInvalid || !OpenProcessToken(handle, TOKEN_QUERY | 0x0002 /* TOKEN_DUPLICATE */, out var token))
        {
            return false;
        }

        using (token)
        {
            try
            {
                using var identity = new WindowsIdentity(token.DangerousGetHandle());
                const string admins = "S-1-5-32-544";
                return identity.IsSystem || identity.Claims.Any(c => c.Value == admins);
            }
            catch
            {
                return false;
            }
        }
    }

    private static string AccountName(string sid)
    {
        try
        {
            string name = new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value;
            return name[(name.LastIndexOf('\\') + 1)..];
        }
        catch
        {
            return sid;
        }
    }

    private static string? ReadSid(SafeAccessTokenHandle token, int infoClass)
    {
        GetTokenInformation(token, infoClass, IntPtr.Zero, 0, out int needed);
        if (needed <= 0)
        {
            return null;
        }

        IntPtr buffer = Marshal.AllocHGlobal(needed);
        try
        {
            return GetTokenInformation(token, infoClass, buffer, needed, out _) ? new SecurityIdentifier(Marshal.ReadIntPtr(buffer)).Value : null;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static int ReadInt(SafeAccessTokenHandle token, int infoClass)
    {
        IntPtr buffer = Marshal.AllocHGlobal(4);
        try
        {
            return GetTokenInformation(token, infoClass, buffer, 4, out _) ? Marshal.ReadInt32(buffer) : 0;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    // ------------------------------------------------------------------ Réglages d'un processus

    public static bool SetPriority(int pid, uint priorityClass)
    {
        using var handle = ProcessNative.OpenProcess(0x0200 /* SET_INFORMATION */ | ProcessNative.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        return !handle.IsInvalid && SetPriorityClass(handle, priorityClass);
    }

    public static bool SetAffinity(int pid, ulong mask)
    {
        using var handle = ProcessNative.OpenProcess(0x0200 | ProcessNative.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        return !handle.IsInvalid && SetProcessAffinityMask(handle, new UIntPtr(mask));
    }

    /// <summary>Mode économe : Windows lui donne moins de puissance.</summary>
    public static bool SetEco(int pid, bool on)
    {
        using var handle = ProcessNative.OpenProcess(0x0200 | ProcessNative.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle.IsInvalid)
        {
            return false;
        }

        var info = new PowerThrottling { Version = 1, ControlMask = 1, StateMask = on ? 1u : 0u };
        return SetProcessInformation(handle, 4, ref info, Marshal.SizeOf<PowerThrottling>()) && SetPriorityClass(handle, on ? 0x40u : 0x20u);
    }

    // ------------------------------------------------------------------ Services

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string? machine, string? database, uint access);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenServiceW(IntPtr manager, string name, uint access);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumServicesStatusExW(IntPtr manager, int level, uint type, uint state, IntPtr buffer, int size, out int needed, out int returned, ref int resume, string? group);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceW(IntPtr service, int argc, IntPtr argv);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ControlService(IntPtr service, uint control, IntPtr status);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ChangeServiceConfigW(IntPtr service, uint type, uint start, uint error, string? path, string? group, IntPtr tag, string? deps, string? account, string? password, string? display);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ChangeServiceConfig2W(IntPtr service, uint level, ref int info);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(IntPtr service, int level, IntPtr buffer, int size, out int needed);

    public readonly record struct ServiceRow(string Name, string DisplayName, int State, int Pid, int Type);

    public static List<ServiceRow> Services()
    {
        var list = new List<ServiceRow>();
        IntPtr manager = OpenSCManagerW(null, null, 0x0004 /* ENUMERATE */);
        if (manager == IntPtr.Zero)
        {
            return list;
        }

        try
        {
            int resume = 0;
            EnumServicesStatusExW(manager, 0, 0x30 | 0xC0 /* programmes et services par utilisateur */, 3, IntPtr.Zero, 0, out int needed, out _, ref resume, null);
            IntPtr buffer = Marshal.AllocHGlobal(needed + 4096);
            try
            {
                resume = 0;
                if (!EnumServicesStatusExW(manager, 0, 0x30 | 0xC0, 3, buffer, needed + 4096, out _, out int count, ref resume, null))
                {
                    return list;
                }

                for (int i = 0; i < count; i++)
                {
                    IntPtr e = new(buffer.ToInt64() + i * 56L);
                    list.Add(new ServiceRow(Marshal.PtrToStringUni(Marshal.ReadIntPtr(e)) ?? "", Marshal.PtrToStringUni(Marshal.ReadIntPtr(e, 8)) ?? "",
                        Marshal.ReadInt32(e, 20), Marshal.ReadInt32(e, 44), Marshal.ReadInt32(e, 16)));
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        finally
        {
            CloseServiceHandle(manager);
        }

        return list;
    }

    private static T WithService<T>(string name, uint access, Func<IntPtr, T> action)
    {
        IntPtr manager = OpenSCManagerW(null, null, 0x0001);
        if (manager == IntPtr.Zero)
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }

        try
        {
            IntPtr service = OpenServiceW(manager, name, access);
            if (service == IntPtr.Zero)
            {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            }

            try
            {
                return action(service);
            }
            finally
            {
                CloseServiceHandle(service);
            }
        }
        finally
        {
            CloseServiceHandle(manager);
        }
    }

    public static void StartServiceByName(string name) => WithService(name, 0x0010, s =>
    {
        if (!StartServiceW(s, 0, IntPtr.Zero))
        {
            int error = Marshal.GetLastWin32Error();
            if (error != 1056) // déjà démarré
            {
                throw new System.ComponentModel.Win32Exception(error);
            }
        }

        return true;
    });

    public static void StopServiceByName(string name) => WithService(name, 0x0020 | 0x0004, s =>
    {
        IntPtr status = Marshal.AllocHGlobal(64);
        try
        {
            if (!ControlService(s, 1, status))
            {
                int error = Marshal.GetLastWin32Error();
                if (error != 1062) // déjà arrêté
                {
                    throw new System.ComponentModel.Win32Exception(error);
                }
            }

            for (int i = 0; i < 100; i++)
            {
                if (QueryServiceStatusEx(s, 0, status, 36, out _) && Marshal.ReadInt32(status, 4) == 1)
                {
                    break;
                }

                Thread.Sleep(100);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(status);
        }

        return true;
    });

    public static void SetServiceStart(string name, uint start, bool delayed) => WithService(name, 0x0002 | 0x0001, s =>
    {
        const uint keep = 0xFFFFFFFF;
        if (!ChangeServiceConfigW(s, keep, start, keep, null, null, IntPtr.Zero, null, null, null, null))
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }

        if (start == 2)
        {
            int flag = delayed ? 1 : 0;
            ChangeServiceConfig2W(s, 3, ref flag);
        }

        return true;
    });
}

/// <summary>Compteurs de performance Windows (disques, carte graphique, fréquence du processeur).</summary>
internal sealed class PerfCounters : IDisposable
{
    private const uint MoreData = 0x800007D2;
    private IntPtr _query;
    private readonly Dictionary<string, IntPtr> _counters = new();

    [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
    private static extern uint PdhOpenQueryW(string? source, IntPtr user, out IntPtr query);

    [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
    private static extern uint PdhAddEnglishCounterW(IntPtr query, string path, IntPtr user, out IntPtr counter);

    [DllImport("pdh.dll")]
    private static extern uint PdhCollectQueryData(IntPtr query);

    [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
    private static extern uint PdhGetFormattedCounterArrayW(IntPtr counter, uint format, ref int size, out int count, IntPtr buffer);

    [DllImport("pdh.dll")]
    private static extern uint PdhCloseQuery(IntPtr query);

    public PerfCounters(params string[] paths)
    {
        if (PdhOpenQueryW(null, IntPtr.Zero, out _query) != 0)
        {
            _query = IntPtr.Zero;
            return;
        }

        foreach (string path in paths)
        {
            if (PdhAddEnglishCounterW(_query, path, IntPtr.Zero, out IntPtr counter) == 0)
            {
                _counters[path] = counter;
            }
        }

        PdhCollectQueryData(_query);
    }

    public bool Collect() => _query != IntPtr.Zero && PdhCollectQueryData(_query) == 0;

    public List<(string Instance, double Value)> Read(string path)
    {
        var list = new List<(string, double)>();
        if (!_counters.TryGetValue(path, out IntPtr counter))
        {
            return list;
        }

        int size = 0;
        const uint format = 0x200 | 0x8000; // double, sans plafond à 100
        if (PdhGetFormattedCounterArrayW(counter, format, ref size, out _, IntPtr.Zero) != MoreData || size <= 0)
        {
            return list;
        }

        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (PdhGetFormattedCounterArrayW(counter, format, ref size, out int count, buffer) != 0)
            {
                return list;
            }

            for (int i = 0; i < count; i++)
            {
                IntPtr item = new(buffer.ToInt64() + i * 24L);
                uint status = (uint)Marshal.ReadInt32(item, 8);
                if (status is 0 or 1)
                {
                    list.Add((Marshal.PtrToStringUni(Marshal.ReadIntPtr(item)) ?? "", BitConverter.Int64BitsToDouble(Marshal.ReadInt64(item, 16))));
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        return list;
    }

    public void Dispose()
    {
        if (_query != IntPtr.Zero)
        {
            PdhCloseQuery(_query);
            _query = IntPtr.Zero;
        }
    }
}
