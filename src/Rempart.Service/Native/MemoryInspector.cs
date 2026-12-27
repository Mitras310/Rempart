using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Rempart.Service.Native;

/// <summary>
/// Examen en LECTURE SEULE de la mémoire d'un processus. Le code légitime vit dans des programmes et des bibliothèques
/// chargés depuis le disque (mémoire « image ») ; du code qui s'exécute dans une zone qui n'appartient à aucun fichier
/// est le signe typique d'un code injecté ou caché en mémoire.
/// </summary>
internal static class MemoryInspector
{
    private const uint MEM_COMMIT = 0x1000;
    private const uint MEM_IMAGE = 0x1000000;
    private const uint MEM_MAPPED = 0x40000;
    private const uint MEM_PRIVATE = 0x20000;
    private const uint PAGE_EXECUTE = 0x10;
    private const uint PAGE_EXECUTE_READ = 0x20;
    private const uint PAGE_EXECUTE_READWRITE = 0x40;
    private const uint PAGE_EXECUTE_WRITECOPY = 0x80;
    private const uint PAGE_GUARD = 0x100;
    private const uint THREAD_TERMINATE = 0x0001;
    private const uint THREAD_QUERY_INFORMATION = 0x0040;
    private const uint THREAD_QUERY_LIMITED_INFORMATION = 0x0800;
    private const uint TH32CS_SNAPTHREAD = 0x00000004;
    private const int ThreadQuerySetWin32StartAddress = 9;
    private const ulong UserSpaceEnd = 0x7FFF_FFFF_0000;

    /// <summary>Environnements qui fabriquent légitimement du code en mémoire (compilation à la volée).</summary>
    private static readonly HashSet<string> JitModules = new(StringComparer.OrdinalIgnoreCase)
    {
        "clr.dll", "coreclr.dll", "mscorwks.dll", "mscoree.dll", "clrjit.dll", "jvm.dll", "mono.dll", "mono-2.0-bdwgc.dll",
        "monosgen-2.0.dll", "libcef.dll", "libegl.dll", "libglesv2.dll", "node.dll", "luajit.dll", "lua51.dll", "jscript9.dll",
        "chakra.dll", "edgehtml.dll", "unityplayer.dll", "msedge.dll", "chrome.dll", "xul.dll", "mozjs.dll", "v8.dll", "qt5qml.dll",
        "qt6qml.dll", "libffi-7.dll", "libffi-8.dll", "_ctypes.pyd"
    };

    public enum Backing { Unknown, Image, Mapped, Private }

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public UIntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct THREADENTRY32
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ThreadID;
        public uint th32OwnerProcessID;
        public int tpBasePri;
        public int tpDeltaPri;
        public uint dwFlags;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern UIntPtr VirtualQueryEx(SafeProcessHandle hProcess, IntPtr lpAddress, out MEMORY_BASIC_INFORMATION lpBuffer, UIntPtr dwLength);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "K32GetMappedFileNameW")]
    private static extern uint GetMappedFileNameW(SafeProcessHandle hProcess, IntPtr lpv, StringBuilder lpFilename, uint nSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadProcessMemory(SafeProcessHandle hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, UIntPtr nSize, out UIntPtr read);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeAccessTokenHandle OpenThread(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwThreadId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TerminateThread(SafeAccessTokenHandle hThread, uint dwExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetThreadTimes(SafeAccessTokenHandle hThread, out long creation, out long exit, out long kernel, out long user);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetProcessIdOfThread(SafeAccessTokenHandle hThread);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationThread(SafeAccessTokenHandle threadHandle, int threadInformationClass, out IntPtr threadInformation,
        int threadInformationLength, out int returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetThreadContext(SafeAccessTokenHandle hThread, IntPtr lpContext);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWow64Process(SafeProcessHandle hProcess, [MarshalAs(UnmanagedType.Bool)] out bool wow64);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Thread32First(IntPtr hSnapshot, ref THREADENTRY32 lpte);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Thread32Next(IntPtr hSnapshot, ref THREADENTRY32 lpte);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    public readonly record struct Region(ulong Base, ulong Size, uint Protect, uint Type, ulong AllocationBase)
    {
        public bool Executable => (Protect & PAGE_GUARD) == 0 &&
                                  (Protect & 0xFF) is PAGE_EXECUTE or PAGE_EXECUTE_READ or PAGE_EXECUTE_READWRITE or PAGE_EXECUTE_WRITECOPY;
        public bool WritableCode => (Protect & 0xFF) is PAGE_EXECUTE_READWRITE or PAGE_EXECUTE_WRITECOPY;
        public Backing Backing => Type switch { MEM_IMAGE => Backing.Image, MEM_MAPPED => Backing.Mapped, MEM_PRIVATE => Backing.Private, _ => Backing.Unknown };
    }

    /// <summary>Résultat de l'examen d'une adresse de démarrage de code.</summary>
    public sealed record AddressVerdict(bool Verified, Backing Backing, bool Executable, bool WritableCode, string? Module)
    {
        /// <summary>Code exécutable situé hors de tout programme ou bibliothèque du disque.</summary>
        public bool OutsideAnyFile => Verified && Executable && Backing is Backing.Private or Backing.Mapped;

        /// <summary>Code d'une bibliothèque, mais dans une zone qu'on peut modifier (rare et suspect).</summary>
        public bool WritableImageCode => Verified && Backing == Backing.Image && WritableCode && Executable;

        public static readonly AddressVerdict Unverified = new(false, Backing.Unknown, false, false, null);
    }

    public sealed class MemoryReport
    {
        public List<Region> CodeOutsideFiles { get; } = new();
        public List<(Region Region, string Module)> WritableModuleCode { get; } = new();
        public HashSet<string> Modules { get; } = new(StringComparer.OrdinalIgnoreCase);
        public string? MainModule { get; set; }
        public string? MainModuleNtPath { get; set; }
        public bool HasJitRuntime { get; set; }
        public int RegionsScanned { get; set; }
        public ulong CodeOutsideFilesBytes => (ulong)CodeOutsideFiles.Sum(r => (decimal)r.Size);
        public bool HasWritableCodeOutsideFiles => CodeOutsideFiles.Any(r => r.WritableCode);
    }

    private static bool TryQuery(SafeProcessHandle h, ulong address, out Region region)
    {
        region = default;
        if (VirtualQueryEx(h, (IntPtr)(long)address, out var mbi, (UIntPtr)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>()) == UIntPtr.Zero)
        {
            return false;
        }

        region = new Region((ulong)(long)mbi.BaseAddress, (ulong)mbi.RegionSize, mbi.State == MEM_COMMIT ? mbi.Protect : 0,
            mbi.State == MEM_COMMIT ? mbi.Type : 0, (ulong)(long)mbi.AllocationBase);
        return true;
    }

    private static string? MappedFileName(SafeProcessHandle h, ulong address)
    {
        var sb = new StringBuilder(1024);
        uint n = GetMappedFileNameW(h, (IntPtr)(long)address, sb, (uint)sb.Capacity);
        return n == 0 ? null : sb.ToString(0, (int)n);
    }

    /// <summary>À quoi appartient l'adresse où démarre un thread : un fichier chargé, ou rien (code injecté/caché) ?</summary>
    public static AddressVerdict InspectAddress(int pid, ulong address)
    {
        if (address == 0 || address >= UserSpaceEnd)
        {
            return AddressVerdict.Unverified;
        }

        using var h = ProcessNative.OpenProcess(ProcessNative.PROCESS_QUERY_INFORMATION, false, pid);
        if (h.IsInvalid || !TryQuery(h, address, out var r) || r.Type == 0)
        {
            return AddressVerdict.Unverified;
        }

        string? module = r.Backing == Backing.Image ? MappedFileName(h, r.AllocationBase) : null;
        return new AddressVerdict(true, r.Backing, r.Executable, r.WritableCode, module is null ? null : Path.GetFileName(module));
    }

    /// <summary>Fichier chargé qui contient cette adresse, et l'endroit où il commence en mémoire (null si l'adresse n'appartient à aucun fichier).</summary>
    public static (string Path, ulong Base)? ModuleAt(int pid, ulong address)
    {
        if (address == 0 || address >= UserSpaceEnd)
        {
            return null;
        }

        using var h = ProcessNative.OpenProcess(ProcessNative.PROCESS_QUERY_INFORMATION, false, pid);
        return !h.IsInvalid && TryQuery(h, address, out var r) && r.Backing == Backing.Image && MappedFileName(h, r.AllocationBase) is { } file
            ? (Rempart.Core.Util.NtPathConverter.ToDosPath(file), r.AllocationBase)
            : null;
    }

    /// <summary>Tous les programmes et bibliothèques présents dans un processus, vus par Windows (et non par la liste qu'il tient lui-même).</summary>
    public static HashSet<string> ImageFiles(int pid, int maxRegions = 60_000)
    {
        var files = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var h = ProcessNative.OpenProcess(ProcessNative.PROCESS_QUERY_INFORMATION, false, pid);
        if (h.IsInvalid)
        {
            return files;
        }

        ulong address = 0;
        for (int i = 0; i < maxRegions && address < UserSpaceEnd && TryQuery(h, address, out var r); i++)
        {
            if (r.Type == MEM_IMAGE && r.Base == r.AllocationBase && MappedFileName(h, r.Base) is { } name)
            {
                files.Add(name);
            }

            if (r.Base + r.Size <= address)
            {
                break;
            }

            address = r.Base + r.Size;
        }

        return files;
    }

    /// <summary>Inventaire des zones de code d'un processus (lecture seule, quelques millisecondes).</summary>
    public static MemoryReport? Scan(int pid, int maxRegions = 60_000)
    {
        using var h = ProcessNative.OpenProcess(ProcessNative.PROCESS_QUERY_INFORMATION, false, pid);
        if (h.IsInvalid)
        {
            return null;
        }

        var report = new MemoryReport();
        ulong address = 0;
        ulong lowestModule = ulong.MaxValue;
        while (address < UserSpaceEnd && report.RegionsScanned < maxRegions)
        {
            if (!TryQuery(h, address, out var r))
            {
                break;
            }

            report.RegionsScanned++;
            if (r.Type == MEM_IMAGE)
            {
                if (r.Base == r.AllocationBase && MappedFileName(h, r.Base) is { } name)
                {
                    string file = Path.GetFileName(name);
                    report.Modules.Add(file);
                    if (!file.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) && r.Base < lowestModule)
                    {
                        lowestModule = r.Base;
                        report.MainModule = file;
                        report.MainModuleNtPath = name;
                    }
                }

                if (r.Executable && (r.Protect & 0xFF) == PAGE_EXECUTE_READWRITE)
                {
                    report.WritableModuleCode.Add((r, Path.GetFileName(MappedFileName(h, r.AllocationBase) ?? "?")));
                }
            }
            else if (r.Type is MEM_PRIVATE or MEM_MAPPED && r.Executable)
            {
                report.CodeOutsideFiles.Add(r);
            }

            ulong next = r.Base + r.Size;
            if (next <= address)
            {
                break;
            }

            address = next;
        }

        report.HasJitRuntime = report.Modules.Any(JitModules.Contains) || IsSelfContainedRuntime(report.MainModuleNtPath);
        return report;
    }

    /// <summary>
    /// Programme .NET publié en « fichier unique » : le moteur .NET (et son compilateur à la volée) est intégré au .exe
    /// lui-même, aucune coreclr.dll n'apparaît. On le reconnaît aux fonctions que ce moteur exporte pour les débogueurs.
    /// </summary>
    private static readonly string[] ManagedHostExports = { "DotNetRuntimeInfo", "CLRJitAttachState", "g_dacTable", "MetaDataGetDispenser" };

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> RuntimeHostCache = new(StringComparer.OrdinalIgnoreCase);

    private static bool IsSelfContainedRuntime(string? ntPath)
    {
        if (string.IsNullOrEmpty(ntPath))
        {
            return false;
        }

        try
        {
            string path = Rempart.Core.Util.NtPathConverter.ToDosPath(ntPath);
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                return false;
            }

            string key = $"{path}|{info.Length}|{info.LastWriteTimeUtc.Ticks}";
            return RuntimeHostCache.GetOrAdd(key, _ => PeExports.CountMatches(path, ManagedHostExports) >= 2);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Lit une zone mémoire (pour la comparer aux signatures de code malveillant connu).</summary>
    public static byte[]? Read(int pid, ulong address, int size)
    {
        using var h = ProcessNative.OpenProcess(ProcessNative.PROCESS_VM_READ | ProcessNative.PROCESS_QUERY_INFORMATION, false, pid);
        if (h.IsInvalid || size <= 0)
        {
            return null;
        }

        var buffer = new byte[size];
        if (!ReadProcessMemory(h, (IntPtr)(long)address, buffer, (UIntPtr)size, out var read) || read == UIntPtr.Zero)
        {
            return null;
        }

        if ((int)read < size)
        {
            Array.Resize(ref buffer, (int)read);
        }

        return buffer;
    }

    /// <summary>Adresses de démarrage des threads d'un processus (pour l'audit).</summary>
    public static List<(int Tid, ulong Start)> ThreadStarts(int pid) => Threads(pid).ConvertAll(t => (t.Tid, t.Start));

    /// <summary>Threads d'un processus : numéro, adresse de démarrage et heure de création (heure minimale si elle est illisible).</summary>
    public static List<(int Tid, ulong Start, DateTime CreatedUtc)> Threads(int pid)
    {
        var list = new List<(int, ulong, DateTime)>();
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1))
        {
            return list;
        }

        try
        {
            var te = new THREADENTRY32 { dwSize = (uint)Marshal.SizeOf<THREADENTRY32>() };
            if (!Thread32First(snap, ref te))
            {
                return list;
            }

            do
            {
                if (te.th32OwnerProcessID != (uint)pid)
                {
                    continue;
                }

                using var th = OpenThread(THREAD_QUERY_INFORMATION, false, te.th32ThreadID);
                if (th.IsInvalid)
                {
                    continue;
                }

                if (NtQueryInformationThread(th, ThreadQuerySetWin32StartAddress, out IntPtr start, IntPtr.Size, out _) == 0)
                {
                    var created = GetThreadTimes(th, out long c, out _, out _, out _) && c > 0 ? DateTime.FromFileTimeUtc(c) : DateTime.MinValue;
                    list.Add(((int)te.th32ThreadID, (ulong)(long)start, created));
                }
            }
            while (Thread32Next(snap, ref te));
        }
        finally
        {
            CloseHandle(snap);
        }

        return list;
    }

    private const uint THREAD_GET_CONTEXT = 0x0008;
    private const int ContextSize = 0x4D0;           // CONTEXT x64
    private const int ContextFlagsOffset = 0x30;
    private const int RspOffset = 0x98;
    private const uint CONTEXT_CONTROL_AMD64 = 0x00100001;

    /// <summary>
    /// Pendant que le pilote fait attendre un programme qui en lance un autre, cherche dans la pile d'appels du thread
    /// demandeur une adresse de retour située dans du code sans fichier : la demande vient alors de ce code caché.
    /// Lecture seule ; abandon au-delà de <paramref name="timeoutMs"/> (aucune attente bloquante pour le pilote).
    /// Retourne l'adresse trouvée, ou null.
    /// </summary>
    public static ulong? FindHiddenReturnAddress(int pid, int tid, IReadOnlyList<Region> hiddenCode, int timeoutMs = 400)
    {
        if (tid <= 0 || hiddenCode.Count == 0)
        {
            return null;
        }

        try
        {
            var task = Task.Run(() => FindHiddenReturnAddressCore(pid, tid, hiddenCode));
            return task.Wait(timeoutMs) ? task.Result : null;
        }
        catch
        {
            return null; // jamais d'exception vers le chemin de décision du pilote
        }
    }

    private static ulong? FindHiddenReturnAddressCore(int pid, int tid, IReadOnlyList<Region> hiddenCode)
    {
        using var process = ProcessNative.OpenProcess(ProcessNative.PROCESS_QUERY_INFORMATION | ProcessNative.PROCESS_VM_READ, false, pid);
        if (process.IsInvalid || (IsWow64Process(process, out bool wow64) && wow64))
        {
            return null; // programme 32 bits : pile d'un autre format
        }

        using var thread = OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION, false, (uint)tid);
        if (thread.IsInvalid || GetProcessIdOfThread(thread) != (uint)pid)
        {
            return null;
        }

        ulong rsp;
        IntPtr raw = Marshal.AllocHGlobal(ContextSize + 16);
        try
        {
            IntPtr ctx = (IntPtr)(((long)raw + 15) & ~15L); // CONTEXT doit être aligné sur 16 octets
            for (int i = 0; i < ContextSize; i += 8)
            {
                Marshal.WriteInt64(ctx, i, 0);
            }

            Marshal.WriteInt32(ctx, ContextFlagsOffset, unchecked((int)CONTEXT_CONTROL_AMD64));
            if (!GetThreadContext(thread, ctx))
            {
                return null;
            }

            rsp = (ulong)Marshal.ReadInt64(ctx, RspOffset);
        }
        finally
        {
            Marshal.FreeHGlobal(raw);
        }

        if (rsp == 0 || !TryQuery(process, rsp, out var stackRegion) || stackRegion.Type == 0)
        {
            return null;
        }

        int size = (int)Math.Min(64UL * 1024, stackRegion.Base + stackRegion.Size - rsp);
        var stack = new byte[size];
        if (!ReadProcessMemory(process, (IntPtr)(long)rsp, stack, (UIntPtr)size, out var read))
        {
            return null;
        }

        for (int offset = 0; offset + 8 <= (int)read; offset += 8)
        {
            ulong value = BitConverter.ToUInt64(stack, offset);
            if (!hiddenCode.Any(r => value > r.Base && value < r.Base + r.Size))
            {
                continue;
            }

            // Adresse de retour authentique : elle suit immédiatement une instruction d'appel.
            var before = new byte[8];
            if (ReadProcessMemory(process, (IntPtr)(long)(value - 8), before, (UIntPtr)8, out var got) && (int)got == 8 &&
                FollowsCallInstruction(before))
            {
                return value;
            }
        }

        return null;
    }

    /// <summary>Les 8 octets qui précèdent une adresse se terminent-ils par une instruction CALL x64 ?</summary>
    internal static bool FollowsCallInstruction(byte[] b)
    {
        // b[7] est l'octet juste avant l'adresse de retour.
        return b[3] == 0xE8 ||                                                    // call rel32
               (b[6] == 0xFF && (b[7] & 0xF8) == 0xD0) ||                         // call reg
               (b[5] == 0x41 && b[6] == 0xFF && (b[7] & 0xF8) == 0xD0) ||         // call r8-r15
               (b[5] == 0xFF && (b[6] & 0xF8) == 0x50) ||                         // call [reg+disp8]
               (b[2] == 0xFF && (b[3] == 0x15 || (b[3] & 0xF8) == 0x90));          // call [rip+disp32] / [reg+disp32]
    }

    /// <summary>
    /// Arrête UN thread injecté, après avoir vérifié qu'il appartient bien au processus visé (un numéro de thread peut
    /// avoir été réutilisé entre-temps).
    /// </summary>
    public static bool TerminateInjectedThread(int pid, int tid)
    {
        using var th = OpenThread(THREAD_TERMINATE | THREAD_QUERY_LIMITED_INFORMATION, false, (uint)tid);
        if (th.IsInvalid || GetProcessIdOfThread(th) != (uint)pid)
        {
            return false;
        }

        return TerminateThread(th, 0xC0DE0002);
    }

    /// <summary>Résultat d'un passage : threads étrangers arrêtés, encore présents, et le programme a-t-il pu être examiné ?</summary>
    public readonly record struct Expulsion(int Stopped, int Left, bool Examined);

    /// <summary>
    /// Après une injection AVÉRÉE dans un programme, arrête tout ce qui y tourne grâce à elle : les threads vus au moment de
    /// l'injection, et ceux apparus depuis dont le code n'appartient à aucun fichier (le code injecté ouvre souvent son propre
    /// thread puis referme le premier). Les threads d'origine du programme ne sont jamais touchés. Puis vérifie ce qui reste,
    /// y compris un thread ordinaire qui passerait par du code sans fichier : celui-là est compté, pas arrêté.
    /// </summary>
    public static Expulsion ExpelInjectedThreads(int pid, DateTime sinceUtc, IReadOnlyCollection<int> known)
    {
        // Windows redonne vite le numéro d'un thread terminé : un numéro connu ne suffit donc pas. Un thread honnête démarre
        // toujours dans un fichier chargé ; celui dont la zone de départ a été effacée n'est étranger que s'il a été vu à l'injection.
        bool Foreign((int Tid, ulong Start, DateTime CreatedUtc) t) => t.CreatedUtc >= sinceUtc && InspectAddress(pid, t.Start) switch
        {
            { Verified: true } where => where.Backing is Backing.Private or Backing.Mapped,
            _ => known.Contains(t.Tid)
        };

        var threads = Threads(pid);
        if (threads.Count == 0)
        {
            return new Expulsion(0, 0, false);
        }

        int stopped = threads.Where(Foreign).Count(t => TerminateInjectedThread(pid, t.Tid));
        if (stopped > 0)
        {
            Thread.Sleep(100); // le temps que Windows retire les threads arrêtés
        }

        if (Scan(pid) is not { } memory)
        {
            return new Expulsion(stopped, 0, false);
        }

        // Un moteur qui fabrique son code en mémoire (.NET, Java, navigateur) fait passer tous ses threads par du code sans fichier.
        var recent = Threads(pid).Where(t => t.CreatedUtc >= sinceUtc).ToList();
        int left = recent.Count(Foreign);
        if (!memory.HasJitRuntime && memory.CodeOutsideFiles.Count > 0)
        {
            left += recent.Where(t => !Foreign(t)).Take(16).Count(t => FindHiddenReturnAddress(pid, t.Tid, memory.CodeOutsideFiles, 200) is not null);
        }

        return new Expulsion(stopped, left, true);
    }
}
