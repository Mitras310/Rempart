using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.NetworkInformation;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Rempart.Core.Engine;
using Rempart.Core.Models;
using Rempart.Core.Native;
using Rempart.Core.Util;
using Rempart.Service.Core;
using Rempart.Service.Etw;
using Rempart.Service.Native;
using Rempart.Service.Shields;

using ActivityEvent = Rempart.Core.Models.ActivityEvent;
using ActivityKind = Rempart.Core.Models.ActivityKind;

namespace Rempart.Service.Monitoring;

/// <summary>
/// Gestionnaire des tâches de Rempart (page « Activité en direct »). Ne mesure QUE lorsqu'une interface le demande : fermé,
/// il ne coûte rien. Recoupe plusieurs sources pour montrer aussi ce que Windows ne montre pas (processus cachés, disparus
/// aussitôt lancés, fichiers touchés, pilotes).
/// </summary>
internal sealed class SystemMonitor : IDisposable
{
    private const string Owner = "moniteur";
    private const int MaxFileEvents = 6000;

    private readonly ProtectionEngine _engine;
    private readonly ILogger _log;
    private readonly object _lock = new();
    private readonly Dictionary<(int Pid, long Start), (long Cpu, long Read, long Write)> _previous = new();
    private readonly Dictionary<(int Pid, long Start), Known> _known = new();
    private readonly BlockingCollection<Known> _toComplete = new();
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private long _revision = DateTime.UtcNow.Ticks;
    private TimeSpan _lastSample = TimeSpan.MinValue;
    private DateTime _lastRequestUtc = DateTime.MinValue;
    private List<ProcUsage> _usage = new();
    private PerfSnapshot _perf = new();
    private List<(long Idle, long Kernel, long User)> _processors = new();
    private PerfCounters? _counters;
    private Dictionary<int, List<string>> _servicesByPid = new();
    private DateTime _servicesUtc = DateTime.MinValue;
    private Dictionary<string, (long Sent, long Received)> _adapters = new();
    private readonly string _cpuName;
    private readonly int _baseMhz, _physicalCores;
    private Timer? _idle;
    private Thread? _completer;

    private sealed class Known
    {
        public required ProcDetails Data { get; init; }
        public long Revision { get; set; }
        public TimeSpan Seen { get; set; }
    }

    public SystemMonitor(ProtectionEngine engine, ILogger log)
    {
        _engine = engine;
        _log = log;
        _cpuName = ReadCpuName();
        _baseMhz = SystemInfoNative.BaseMhz();
        _physicalCores = SystemInfoNative.PhysicalCores();
    }

    private static string ReadCpuName()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
            return (key?.GetValue("ProcessorNameString") as string)?.Trim() ?? "Processeur";
        }
        catch
        {
            return "Processeur";
        }
    }

    // ------------------------------------------------------------------ Mesures

    public MonitorSnapshot Snapshot(long since)
    {
        lock (_lock)
        {
            _lastRequestUtc = DateTime.UtcNow;
            Awake();
            if (_lastSample == TimeSpan.MinValue || _clock.Elapsed - _lastSample > TimeSpan.FromMilliseconds(400))
            {
                Sample();
            }

            StartHiddenScan();
            return new MonitorSnapshot
            {
                Revision = _revision,
                Utc = DateTime.UtcNow,
                Usage = _usage,
                Perf = _perf,
                Details = _known.Values.Where(k => k.Revision > since).Select(k => k.Data).ToList(),
                HiddenScanUtc = _hiddenScanUtc,
                HiddenCount = _hidden.Count,
                NetworkPerProcess = _engine.Network.Firewall.Monitor.IsRunning
            };
        }
    }

    private void Awake()
    {
        if (_idle is not null)
        {
            return;
        }

        _counters = new PerfCounters(CpuPerformance, DiskIdle, DiskRead, DiskWrite, DiskLatency, GpuEngine, GpuProcessMemory, GpuDedicated, GpuShared);
        _idle = new Timer(_ => Sleep(), null, 5000, 5000);
        _completer ??= StartCompleter();
    }

    private void Sleep()
    {
        lock (_lock)
        {
            if (_idle is null || DateTime.UtcNow - _lastRequestUtc < TimeSpan.FromSeconds(20))
            {
                return;
            }

            _idle.Dispose();
            _idle = null;
            _counters?.Dispose();
            _counters = null;
            _previous.Clear();
            _processors.Clear();
            _adapters.Clear();
            _lastSample = TimeSpan.MinValue;
        }
    }

    private const string CpuPerformance = @"\Processor Information(_Total)\% Processor Performance";
    private const string DiskIdle = @"\PhysicalDisk(*)\% Idle Time";
    private const string DiskRead = @"\PhysicalDisk(*)\Disk Read Bytes/sec";
    private const string DiskWrite = @"\PhysicalDisk(*)\Disk Write Bytes/sec";
    private const string DiskLatency = @"\PhysicalDisk(*)\Avg. Disk sec/Transfer";
    private const string GpuEngine = @"\GPU Engine(*)\Utilization Percentage";
    private const string GpuProcessMemory = @"\GPU Process Memory(*)\Dedicated Usage";
    private const string GpuDedicated = @"\GPU Adapter Memory(*)\Dedicated Usage";
    private const string GpuShared = @"\GPU Adapter Memory(*)\Shared Usage";

    private void Sample()
    {
        var now = _clock.Elapsed;
        double seconds = _lastSample == TimeSpan.MinValue ? 0 : (now - _lastSample).TotalSeconds;
        _lastSample = now;
        var raw = SystemInfoNative.Processes();
        _counters?.Collect();
        var gpu = ReadGpu(out var gpuMemory, out var gpus);
        RefreshServices();

        double capacity = seconds * Environment.ProcessorCount * 1e7;
        var usage = new List<ProcUsage>(raw.Count);
        var alive = new HashSet<(int, long)>();
        foreach (var p in raw)
        {
            if (p.Pid == 0)
            {
                continue;
            }

            long start = p.Create > 0 ? DateTime.FromFileTimeUtc(p.Create).Ticks : 0;
            var key = (p.Pid, start);
            alive.Add(key);
            bool hasPrevious = _previous.TryGetValue(key, out var before) && seconds > 0.05;
            _previous[key] = (p.CpuTime, p.ReadBytes, p.WriteBytes);
            var net = _engine.Network.Firewall.Monitor.OfProcess(p.Pid);
            gpu.TryGetValue(p.Pid, out double gpuUse);
            gpuMemory.TryGetValue(p.Pid, out long gpuMem);
            usage.Add(new ProcUsage
            {
                Pid = p.Pid,
                ParentPid = p.ParentPid,
                Start = start,
                Cpu = hasPrevious ? Math.Round(Math.Clamp(100.0 * (p.CpuTime - before.Cpu) / capacity, 0, 100), 2) : 0,
                CpuTimeMs = p.CpuTime / 10_000,
                Memory = p.PrivateWorkingSet,
                WorkingSet = p.WorkingSet,
                PeakMemory = p.PeakWorkingSet,
                Committed = p.Committed,
                ReadRate = hasPrevious ? Math.Max(0, (p.ReadBytes - before.Read) / seconds) : 0,
                WriteRate = hasPrevious ? Math.Max(0, (p.WriteBytes - before.Write) / seconds) : 0,
                ReadTotal = p.ReadBytes,
                WriteTotal = p.WriteBytes,
                NetSent = net.SentRate,
                NetReceived = net.ReceivedRate,
                NetSentTotal = net.Sent,
                NetReceivedTotal = net.Received,
                Gpu = Math.Round(Math.Min(100, gpuUse), 1),
                GpuMemory = gpuMem,
                Threads = p.ThreadCount,
                Handles = p.Handles,
                Session = p.Session,
                Priority = p.Priority,
                Suspended = p.Suspended
            });
            Identify(p, key, now);
        }

        foreach (var h in _hidden.Values)
        {
            // Vivant mais absent de la liste de Windows : il est montré quand même, avec ce qu'on peut en lire.
            var key = (h.Pid, h.Start);
            if (alive.Add(key))
            {
                usage.Add(new ProcUsage { Pid = h.Pid, ParentPid = h.ParentPid, Start = h.Start, Memory = h.Memory, CpuTimeMs = h.CpuTimeMs });
                var k = Identify(new SystemInfoNative.RawProcess { Pid = h.Pid, ParentPid = h.ParentPid, Name = Path.GetFileName(h.Path) }, key, now);
                if (!k.Data.Hidden)
                {
                    k.Data.Hidden = true;
                    Annotate(k.Data);
                    k.Revision = ++_revision;
                }
            }
        }

        foreach (var key in _previous.Keys.Where(k => !alive.Contains(k)).ToList())
        {
            _previous.Remove(key);
        }

        foreach (var key in _known.Where(k => now - k.Value.Seen > TimeSpan.FromSeconds(30)).Select(k => k.Key).ToList())
        {
            _known.Remove(key);
        }

        _usage = usage;
        _perf = MeasureComputer(raw, seconds, gpus);
    }

    private Dictionary<int, double> ReadGpu(out Dictionary<int, long> memory, out List<GpuUsage> gpus)
    {
        var perProcess = new Dictionary<(int Pid, string Engine), double>();
        var engines = new Dictionary<(string Luid, string Engine), double>();
        memory = new Dictionary<int, long>();
        gpus = new List<GpuUsage>();
        if (_counters is null)
        {
            return new Dictionary<int, double>();
        }

        // Instance : pid_1234_luid_0x00000000_0x0000C1B2_phys_0_eng_0_engtype_3D
        foreach (var (instance, value) in _counters.Read(GpuEngine))
        {
            var parts = instance.Split('_');
            if (parts.Length < 5 || parts[0] != "pid" || !int.TryParse(parts[1], out int pid))
            {
                continue;
            }

            int type = instance.IndexOf("engtype_", StringComparison.Ordinal);
            int eng = instance.IndexOf("_eng_", StringComparison.Ordinal);
            string engineType = type > 0 ? instance[(type + 8)..] : "?";
            string engineId = eng > 0 ? instance[(eng + 5)..] : engineType;
            string luid = parts[3] + "_" + parts[4];
            perProcess[(pid, luid + engineId)] = perProcess.GetValueOrDefault((pid, luid + engineId)) + value;
            engines[(luid, engineType + "#" + engineId)] = engines.GetValueOrDefault((luid, engineType + "#" + engineId)) + value;
        }

        foreach (var (instance, value) in _counters.Read(GpuProcessMemory))
        {
            var parts = instance.Split('_');
            if (parts.Length > 1 && parts[0] == "pid" && int.TryParse(parts[1], out int pid))
            {
                memory[pid] = memory.GetValueOrDefault(pid) + (long)value;
            }
        }

        static string Luid(string instance)
        {
            var parts = instance.Split('_');
            return parts.Length > 2 ? parts[1] + "_" + parts[2] : instance;
        }

        var shared = _counters.Read(GpuShared).GroupBy(x => Luid(x.Instance)).ToDictionary(g => g.Key, g => (long)g.Sum(x => x.Value));
        int index = 0;
        foreach (var adapter in _counters.Read(GpuDedicated).GroupBy(x => Luid(x.Instance)).OrderByDescending(g => g.Sum(x => x.Value)))
        {
            var own = engines.Where(e => e.Key.Luid == adapter.Key).ToList();
            var byType = own.GroupBy(e => e.Key.Engine.Split('#')[0]).ToDictionary(g => g.Key, g => Math.Round(Math.Min(100, g.Max(x => x.Value)), 1));
            long dedicated = (long)adapter.Sum(x => x.Value);
            if (dedicated == 0 && (byType.Count == 0 || index >= (_gpuNames ??= ReadGpuNames()).Count && byType.Values.Max() < 0.1))
            {
                continue; // carte virtuelle inutilisée
            }

            gpus.Add(new GpuUsage
            {
                Name = GpuName(index),
                Usage = byType.Count == 0 ? 0 : byType.Values.Max(),
                Dedicated = dedicated,
                Shared = shared.GetValueOrDefault(adapter.Key),
                Engines = byType
            });
            index++;
        }

        return perProcess.GroupBy(e => e.Key.Pid).ToDictionary(g => g.Key, g => g.Max(x => x.Value));
    }

    private List<string>? _gpuNames;

    private string GpuName(int index)
    {
        _gpuNames ??= ReadGpuNames();
        return index < _gpuNames.Count ? _gpuNames[index] : $"Carte graphique {index}";
    }

    private static List<string> ReadGpuNames()
    {
        var names = new List<string>();
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}");
            foreach (string sub in key?.GetSubKeyNames().Where(n => n.Length == 4 && n.All(char.IsDigit)).Order() ?? Enumerable.Empty<string>())
            {
                using var child = key!.OpenSubKey(sub);
                if (child?.GetValue("DriverDesc") is string name && !name.Contains("Basic Display", StringComparison.OrdinalIgnoreCase))
                {
                    names.Add(name);
                }
            }
        }
        catch
        {
            // nom générique
        }

        return names;
    }

    private PerfSnapshot MeasureComputer(List<SystemInfoNative.RawProcess> raw, double seconds, List<GpuUsage> gpus)
    {
        var perf = new PerfSnapshot
        {
            CpuName = _cpuName,
            CpuMaxMhz = _baseMhz,
            PhysicalCores = _physicalCores,
            LogicalCores = Environment.ProcessorCount,
            UptimeSeconds = Environment.TickCount64 / 1000,
            Gpus = gpus
        };

        var processors = SystemInfoNative.Processors();
        if (processors.Count == _processors.Count && seconds > 0.05)
        {
            double busySum = 0, totalSum = 0, kernelSum = 0;
            for (int i = 0; i < processors.Count; i++)
            {
                double idle = processors[i].Idle - _processors[i].Idle;
                double kernel = processors[i].Kernel - _processors[i].Kernel; // contient le temps inactif
                double user = processors[i].User - _processors[i].User;
                double total = kernel + user;
                perf.Cores.Add(total <= 0 ? 0 : Math.Round(Math.Clamp(100 * (total - idle) / total, 0, 100), 1));
                busySum += total - idle;
                kernelSum += kernel - idle;
                totalSum += total;
            }

            perf.Cpu = totalSum <= 0 ? 0 : Math.Round(Math.Clamp(100 * busySum / totalSum, 0, 100), 1);
            perf.CpuKernel = totalSum <= 0 ? 0 : Math.Round(Math.Clamp(100 * kernelSum / totalSum, 0, 100), 1);
        }

        _processors = processors;
        double performance = _counters?.Read(CpuPerformance).Select(x => x.Value).FirstOrDefault() ?? 0;
        perf.CpuMhz = performance > 0 ? (int)(_baseMhz * performance / 100) : _baseMhz;

        var memory = SystemInfoNative.Memory();
        var info = SystemInfoNative.Performance();
        long page = (long)info.PageSize.ToUInt64();
        perf.MemoryTotal = (long)memory.TotalPhys;
        perf.MemoryAvailable = (long)memory.AvailPhys;
        perf.CommitTotal = (long)info.CommitTotal.ToUInt64() * page;
        perf.CommitLimit = (long)info.CommitLimit.ToUInt64() * page;
        perf.Cached = (long)info.SystemCache.ToUInt64() * page;
        perf.PagedPool = (long)info.KernelPaged.ToUInt64() * page;
        perf.NonPagedPool = (long)info.KernelNonpaged.ToUInt64() * page;
        perf.Compressed = raw.FirstOrDefault(p => p.Name == "Memory Compression")?.WorkingSet ?? 0;
        perf.Processes = raw.Count - 1;
        perf.Threads = (int)info.Threads;
        perf.Handles = (int)info.Handles;

        MeasureDisks(perf);
        MeasureAdapters(perf, seconds);
        return perf;
    }

    private void MeasureDisks(PerfSnapshot perf)
    {
        if (_counters is null)
        {
            return;
        }

        var reads = _counters.Read(DiskRead).ToDictionary(x => x.Instance, x => x.Value);
        var writes = _counters.Read(DiskWrite).ToDictionary(x => x.Instance, x => x.Value);
        var latency = _counters.Read(DiskLatency).ToDictionary(x => x.Instance, x => x.Value);
        foreach (var (instance, idle) in _counters.Read(DiskIdle).Where(x => x.Instance != "_Total").OrderBy(x => x.Instance))
        {
            var disk = new DiskUsage
            {
                Name = "Disque " + instance,
                Active = Math.Round(Math.Clamp(100 - idle, 0, 100), 1),
                ReadRate = reads.GetValueOrDefault(instance),
                WriteRate = writes.GetValueOrDefault(instance),
                LatencyMs = Math.Round(latency.GetValueOrDefault(instance) * 1000, 1)
            };
            foreach (string letter in instance.Split(' ').Where(s => s.Length == 2 && s[1] == ':'))
            {
                try
                {
                    var drive = new DriveInfo(letter);
                    if (drive.IsReady)
                    {
                        disk.Volumes.Add(new VolumeUsage { Name = letter, Label = drive.VolumeLabel, Total = drive.TotalSize, Free = drive.TotalFreeSpace });
                    }
                }
                catch
                {
                    // lecteur verrouillé ou retiré
                }
            }

            perf.Disks.Add(disk);
        }
    }

    private void MeasureAdapters(PerfSnapshot perf, double seconds)
    {
        var totals = new Dictionary<string, (long, long)>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                var properties = nic.GetIPProperties();
                if (properties.UnicastAddresses.Count == 0)
                {
                    continue;
                }

                var stats = nic.GetIPStatistics();
                totals[nic.Id] = (stats.BytesSent, stats.BytesReceived);
                bool has = _adapters.TryGetValue(nic.Id, out var before) && seconds > 0.05;
                perf.Adapters.Add(new AdapterUsage
                {
                    Name = nic.Name,
                    Description = nic.Description,
                    Kind = nic.NetworkInterfaceType switch { NetworkInterfaceType.Wireless80211 => "Wi-Fi", NetworkInterfaceType.Ethernet => "Ethernet", NetworkInterfaceType.Ppp => "VPN", _ => "Réseau" },
                    Sent = has ? Math.Max(0, (stats.BytesSent - before.Sent) / seconds) : 0,
                    Received = has ? Math.Max(0, (stats.BytesReceived - before.Received) / seconds) : 0,
                    SentTotal = stats.BytesSent,
                    ReceivedTotal = stats.BytesReceived,
                    LinkSpeed = nic.Speed,
                    Addresses = string.Join(", ", properties.UnicastAddresses.Select(a => a.Address)
                        .Where(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork || !a.IsIPv6LinkLocal).Select(a => a.ToString()).Take(3))
                });
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Cartes réseau illisibles");
        }

        _adapters = totals;
    }

    private void RefreshServices()
    {
        if (DateTime.UtcNow - _servicesUtc < TimeSpan.FromSeconds(10))
        {
            return;
        }

        _servicesUtc = DateTime.UtcNow;
        try
        {
            _servicesByPid = SystemInfoNative.Services().Where(s => s.Pid > 0).GroupBy(s => s.Pid)
                .ToDictionary(g => g.Key, g => g.Select(s => s.DisplayName.Length > 0 ? s.DisplayName : s.Name).Order().ToList());
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Services illisibles");
        }
    }

    // ------------------------------------------------------------------ Identité

    private Known Identify(SystemInfoNative.RawProcess p, (int Pid, long Start) key, TimeSpan now)
    {
        var services = _servicesByPid.GetValueOrDefault(p.Pid);
        if (_known.TryGetValue(key, out var known))
        {
            known.Seen = now;
            if (services is not null && !services.SequenceEqual(known.Data.Services))
            {
                known.Data.Services = services;
                known.Revision = ++_revision;
            }

            return known;
        }

        var record = _engine.Processes.Get(p.Pid);
        string path = ProcessNative.GetImagePath(p.Pid) ?? (record?.ImagePath is { } image && image.Contains('\\') ? image : "");
        var id = p.Pid > 4 ? SystemInfoNative.ReadIdentity(p.Pid) : new SystemInfoNative.Identity { User = "SYSTEM", Integrity = "Système", Critical = true };
        bool kernel = path.Length == 0 && p.Pid <= 4 || p.Name is "Registry" or "Memory Compression" or "Secure System";
        var data = new ProcDetails
        {
            Pid = p.Pid,
            Start = key.Start,
            Name = p.Pid == 4 ? "Système (noyau)" : p.Name.Length > 0 ? p.Name : Path.GetFileName(path),
            Path = path,
            CommandLine = ProcessNative.GetCommandLine(p.Pid) ?? record?.CommandLine ?? "",
            User = id.User,
            Integrity = id.AppContainer ? "Bac à sable" : id.Integrity,
            Elevated = id.Elevated,
            Architecture = id.Architecture,
            Package = id.Package,
            Protection = id.Protection,
            Critical = id.Critical || kernel,
            Windows = kernel || path.StartsWith(WindowsDir, StringComparison.OrdinalIgnoreCase),
            Services = services ?? new List<string>()
        };
        if (kernel)
        {
            data.Description = p.Pid == 4 ? "Cœur de Windows et pilotes" : p.Name switch
            {
                "Registry" => "Registre de Windows gardé en mémoire", "Memory Compression" => "Mémoire compressée", _ => "Noyau sécurisé de Windows"
            };
            data.Company = "Microsoft";
            data.Trust = TrustLevel.Microsoft;
            data.Complete = true;
        }

        known = new Known { Data = data, Revision = ++_revision, Seen = now };
        _known[key] = known;
        if (!kernel)
        {
            _toComplete.Add(known);
        }

        return known;
    }

    private static readonly string WindowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";

    private Thread StartCompleter()
    {
        var thread = new Thread(() =>
        {
            foreach (var known in _toComplete.GetConsumingEnumerable())
            {
                try
                {
                    Complete(known);
                }
                catch (Exception ex)
                {
                    _log.LogDebug(ex, "Identité incomplète : {Name}", known.Data.Name);
                }
            }
        }) { IsBackground = true, Name = "Rempart-Moniteur", Priority = ThreadPriority.BelowNormal };
        thread.Start();
        return thread;
    }

    /// <summary>Partie lente (signature, éditeur), hors du chemin des mesures.</summary>
    private void Complete(Known known)
    {
        var d = known.Data;
        string description = "", company = "", version = "";
        var trust = new TrustInfo(TrustLevel.Unknown, null, null);
        if (d.Path.Length > 0 && File.Exists(d.Path))
        {
            try
            {
                var info = FileVersionInfo.GetVersionInfo(d.Path);
                description = info.FileDescription?.Trim() ?? "";
                company = info.CompanyName?.Trim() ?? "";
                version = info.FileVersion?.Trim() ?? "";
            }
            catch
            {
                // fichier verrouillé
            }

            trust = _engine.Trust.Verify(d.Path);
        }

        lock (_lock)
        {
            d.Description = description;
            d.Company = company;
            d.Version = version;
            d.Trust = trust.Level;
            d.Signer = trust.Signer;
            d.Complete = true;
            Annotate(d);
            known.Revision = ++_revision;
        }
    }

    private static readonly HashSet<string> SystemNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe", "csrss.exe", "lsass.exe", "services.exe", "smss.exe", "wininit.exe", "winlogon.exe", "dwm.exe", "taskhostw.exe", "spoolsv.exe", "sihost.exe", "fontdrvhost.exe"
    };

    private void Annotate(ProcDetails d)
    {
        var notes = new List<ProcNote>();
        void Note(string id, Severity severity, string text) => notes.Add(new ProcNote { Id = id, Severity = severity, Text = text });

        if (d.Hidden)
        {
            Note("hidden", Severity.Critical, "Invisible dans la liste de Windows : un programme qui se cache ainsi est presque toujours malveillant");
        }

        bool hasPath = d.Path.Length > 3 && d.Path[1] == ':';
        if (hasPath && !File.Exists(d.Path))
        {
            Note("deleted", Severity.Medium, "Son fichier n'existe plus sur le disque (effacé ou remplacé pendant qu'il tourne)");
        }

        if (hasPath && SystemNames.Contains(d.Name) && !d.Path.StartsWith(WindowsDir, StringComparison.OrdinalIgnoreCase))
        {
            Note("mask", Severity.High, "Porte le nom d'un composant de Windows mais ne se trouve pas dans le dossier de Windows");
        }

        if (d.Trust == TrustLevel.InvalidSignature)
        {
            Note("signature", Severity.High, "Signature invalide : le fichier a été modifié après sa signature");
        }
        else if (d.Trust is TrustLevel.Unsigned or TrustLevel.UntrustedSignature && hasPath)
        {
            if (PersistenceAnalyzer.IsRiskyLocation(d.Path))
            {
                Note("temp", Severity.Medium, "Non signé, et lancé depuis Téléchargements ou un dossier temporaire");
            }
            else
            {
                Note("unsigned", Severity.Low, "Non signé : l'éditeur n'est pas vérifiable");
            }
        }

        if (d.Rempart = hasPath && d.Path.StartsWith(RempartPaths.InstallDirectory.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
        {
            Note("rempart", Severity.Info, "Rempart lui-même");
        }
        else if (hasPath && _engine.Exclusions.IsProcessExcluded(d.Path))
        {
            Note("excluded", Severity.Low, "Exclu de la surveillance par vous");
        }

        if (ProcessTracker.IsAbusable(d.Path))
        {
            Note("tool", Severity.Info, "Outil légitime parfois détourné : Rempart surveille ce qu'on lui fait faire");
        }

        if (_engine.Network.Firewall.Config.Apps.FirstOrDefault(a => a.Path.Equals(d.Path, StringComparison.OrdinalIgnoreCase)) is { Policy: AppNetPolicy.Block })
        {
            Note("netblock", Severity.Info, "Accès au réseau coupé par vous");
        }

        d.Notes = notes;
    }

    // ------------------------------------------------------------------ Processus cachés

    private sealed record HiddenProcess(int Pid, int ParentPid, long Start, string Path, long Memory, long CpuTimeMs);

    private readonly Dictionary<int, HiddenProcess> _hidden = new();
    private DateTime? _hiddenScanUtc;
    private int _hiddenScanning;

    private void StartHiddenScan()
    {
        if (_hiddenScanUtc is { } last && DateTime.UtcNow - last < TimeSpan.FromSeconds(30) || Interlocked.Exchange(ref _hiddenScanning, 1) == 1)
        {
            return;
        }

        _ = Task.Run(() =>
        {
            try
            {
                var found = FindHidden();
                lock (_lock)
                {
                    foreach (var h in found.Where(h => !_hidden.ContainsKey(h.Pid)))
                    {
                        _log.LogWarning("Processus caché : PID {Pid} {Path}", h.Pid, h.Path);
                        _engine.Activity.Publish(new ActivityEvent
                        {
                            Kind = ActivityKind.Detection,
                            Severity = Severity.High,
                            Title = $"Processus caché : {(h.Path.Length > 0 ? Path.GetFileName(h.Path) : "PID " + h.Pid)}",
                            Detail = "Il est vivant mais absent de la liste de Windows. Lance une analyse complète.",
                            Path = h.Path,
                            Pid = h.Pid,
                            Action = ActionTaken.Logged
                        });
                    }

                    _hidden.Clear();
                    foreach (var h in found)
                    {
                        _hidden[h.Pid] = h;
                    }

                    _hiddenScanUtc = DateTime.UtcNow;
                }
            }
            catch (Exception ex)
            {
                _log.LogDebug(ex, "Recherche de processus cachés interrompue");
            }
            finally
            {
                Interlocked.Exchange(ref _hiddenScanning, 0);
            }
        });
    }

    /// <summary>
    /// Essaie d'ouvrir chaque numéro de processus possible : ceux qui répondent alors que Windows ne les liste pas (deux listes
    /// prises avant et après, pour ne pas confondre avec un lancement ou une fermeture) se cachent.
    /// </summary>
    internal static List<HiddenProcessInfo> ProbeHidden()
    {
        var before = SystemInfoNative.Processes().Select(p => p.Pid).ToHashSet();
        int max = Math.Max(1 << 17, before.Max() + (1 << 15));
        var candidates = new List<int>();
        for (int pid = 8; pid < max; pid += 4)
        {
            if (!before.Contains(pid) && ProcessNative.IsConfirmedAlive(pid))
            {
                candidates.Add(pid);
            }
        }

        if (candidates.Count == 0)
        {
            return new List<HiddenProcessInfo>();
        }

        Thread.Sleep(1500);
        var after = SystemInfoNative.Processes().Select(p => p.Pid).ToHashSet();
        return candidates.Where(p => !after.Contains(p) && ProcessNative.IsConfirmedAlive(p))
            .Select(p => new HiddenProcessInfo(p, ProcessNative.GetImagePath(p) ?? "", ProcessNative.GetStartTime(p)?.Ticks ?? 0)).Where(h => h.Start > 0).ToList();
    }

    internal sealed record HiddenProcessInfo(int Pid, string Path, long Start);

    private List<HiddenProcess> FindHidden() =>
        ProbeHidden().Where(h => h.Start > 0).Select(h => new HiddenProcess(h.Pid, _engine.Processes.Get(h.Pid)?.ParentPid ?? 0, h.Start, h.Path, 0, 0)).ToList();

    // ------------------------------------------------------------------ Éclairs

    /// <summary>Processus terminés (les plus récents d'abord), y compris ceux qui n'ont vécu qu'un instant.</summary>
    public List<EndedProcess> Ended(int count)
    {
        var tracker = _engine.Processes;
        return tracker.Ended.Where(r => r.EndUtc is not null).OrderByDescending(r => r.EndUtc).Take(Math.Clamp(count, 1, 3000)).Select(r => new EndedProcess
        {
            Pid = r.Pid,
            ParentPid = r.ParentPid,
            Name = r.Name,
            Path = r.ImagePath,
            CommandLine = r.CommandLine ?? "",
            ParentName = tracker.GetRecent(r.ParentPid)?.Name ?? (r.ParentPid > 0 ? $"PID {r.ParentPid}" : ""),
            StartUtc = r.StartUtc,
            EndUtc = r.EndUtc!.Value,
            DurationMs = Math.Max(0, (r.EndUtc!.Value - r.StartUtc).TotalMilliseconds),
            Trust = r.Trust?.Level ?? TrustLevel.Unknown,
            Signer = r.Trust?.Signer
        }).ToList();
    }

    // ------------------------------------------------------------------ Fichiers en direct

    private readonly LinkedList<FileEvent> _files = new();
    private readonly Dictionary<(int Pid, FileOperation Op, string Path), LinkedListNode<FileEvent>> _recentFiles = new();
    private readonly object _filesLock = new();
    private long _fileId;
    private DateTime _filesRequestUtc = DateTime.MinValue;
    private bool _filesOn, _filesOpens;
    private Timer? _filesIdle;

    /// <summary>Opérations sur les fichiers depuis <paramref name="since"/> (écoute le noyau tant qu'on le demande).</summary>
    public List<FileEvent> Files(long since, bool opens)
    {
        lock (_filesLock)
        {
            _filesRequestUtc = DateTime.UtcNow;
            if (_engine.Etw.IsRunning && (!_filesOn || _filesOpens != opens))
            {
                _filesOn = true;
                _filesOpens = opens;
                ulong keywords = 0x400 | 0x800 | 0x1000 | (opens ? 0x80u : 0);
                _engine.Etw.Subscribe(Owner, EtwHub.KernelFile, keywords, opens ? new[] { 12, 26, 27, 30 } : new[] { 26, 27, 30 }, OnFile);
                _filesIdle ??= new Timer(_ => FilesSleep(), null, 5000, 5000);
            }

            return _files.Where(f => f.Id > since).TakeLast(1500).Select(f => new FileEvent
            {
                Id = f.Id, Utc = f.Utc, Pid = f.Pid, Process = f.Process, Operation = f.Operation, Path = f.Path, Count = f.Count
            }).ToList();
        }
    }

    private void FilesSleep()
    {
        lock (_filesLock)
        {
            if (!_filesOn || DateTime.UtcNow - _filesRequestUtc < TimeSpan.FromSeconds(15))
            {
                return;
            }

            _filesOn = false;
            _engine.Etw.Unsubscribe(Owner);
            _files.Clear();
            _recentFiles.Clear();
        }
    }

    private void OnFile(TraceEvent e)
    {
        int pid = e.ProcessID, id = (int)e.ID;
        if (pid == Environment.ProcessId || pid <= 0)
        {
            return;
        }

        string? nt = id is 12 or 30 ? EtwHub.GetPath(e, "FileName", "FilePath") : EtwHub.GetPath(e, "FilePath", "FileName");
        if (string.IsNullOrEmpty(nt))
        {
            return;
        }

        string path = NtPathConverter.ToDosPath(nt);
        if (path.Length < 3 || path[1] != ':' && !path.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return; // canaux et périphériques internes
        }

        var op = id switch { 26 => FileOperation.Delete, 27 => FileOperation.Rename, 30 => FileOperation.Create, _ => FileOperation.Open };
        string name = _engine.Processes.GetRecent(pid)?.Name ?? (pid == 4 ? "Système" : $"PID {pid}");
        lock (_filesLock)
        {
            if (!_filesOn || op == FileOperation.Open && !_filesOpens)
            {
                return;
            }

            var key = (pid, op, path);
            if (_recentFiles.TryGetValue(key, out var node) && DateTime.UtcNow - node.Value.Utc < TimeSpan.FromSeconds(3))
            {
                node.Value.Count++; // la même opération en rafale reste une seule ligne
                node.Value.Utc = DateTime.UtcNow;
                node.Value.Id = ++_fileId;
                _files.Remove(node);
                _files.AddLast(node);
                return;
            }

            _recentFiles[key] = _files.AddLast(new FileEvent { Id = ++_fileId, Utc = DateTime.UtcNow, Pid = pid, Process = name, Operation = op, Path = path });
            while (_files.Count > MaxFileEvents)
            {
                var first = _files.First!;
                _files.RemoveFirst();
                var k = (first.Value.Pid, first.Value.Operation, first.Value.Path);
                if (_recentFiles.TryGetValue(k, out var same) && same == first)
                {
                    _recentFiles.Remove(k);
                }
            }
        }
    }

    // ------------------------------------------------------------------ Examen d'un processus

    public ProcInspection Inspect(int pid, long start)
    {
        var result = new ProcInspection { Pid = pid };
        var raw = SystemInfoNative.Processes(pid).FirstOrDefault(p => p.Pid == pid);
        if (raw is null || start != 0 && raw.Create > 0 && DateTime.FromFileTimeUtc(raw.Create).Ticks != start)
        {
            throw new InvalidOperationException("Ce processus vient de se terminer.");
        }

        // Ascendance
        var seen = new HashSet<int> { pid };
        int current = raw.ParentPid;
        DateTime childStart = raw.Create > 0 ? DateTime.FromFileTimeUtc(raw.Create) : DateTime.UtcNow;
        for (int i = 0; i < 16 && current > 0 && seen.Add(current); i++)
        {
            var rec = _engine.Processes.GetRecent(current);
            if (rec is not null && rec.StartUtc > childStart.AddSeconds(2))
            {
                break; // numéro réutilisé : ce n'est plus le vrai parent
            }

            bool alive = ProcessNative.IsAlive(current);
            result.Ancestors.Add(new AncestorItem
            {
                Pid = current,
                Name = rec?.Name ?? (current == 4 ? "Système" : $"PID {current} (terminé)"),
                Path = rec?.ImagePath ?? "",
                CommandLine = rec?.CommandLine ?? (alive ? ProcessNative.GetCommandLine(current) ?? "" : ""),
                Alive = alive
            });
            if (rec is null)
            {
                break;
            }

            childStart = rec.StartUtc;
            current = rec.ParentPid;
        }

        // Bibliothèques
        if (pid > 4)
        {
            try
            {
                using var process = Process.GetProcessById(pid);
                var modules = process.Modules.Cast<ProcessModule>().Select(m => new ModuleItem
                {
                    Name = m.ModuleName,
                    Path = m.FileName,
                    Size = m.ModuleMemorySize,
                    Company = Company(m)
                }).ToList();
                Parallel.ForEach(modules, new ParallelOptions { MaxDegreeOfParallelism = 4 }, m =>
                {
                    var trust = _engine.Trust.Verify(m.Path);
                    m.Trust = trust.Level;
                    m.Signer = trust.Signer;
                });
                result.Modules = modules.OrderBy(m => m.Trust is TrustLevel.Microsoft or TrustLevel.Signed ? 1 : 0).ThenBy(m => m.Name, StringComparer.OrdinalIgnoreCase).ToList();
            }
            catch (Exception ex)
            {
                result.ModulesError = raw.Name + " est protégé par Windows : ses bibliothèques ne sont pas lisibles.";
                _log.LogDebug(ex, "Modules illisibles : {Pid}", pid);
            }
        }

        // Fils d'exécution
        var starts = pid > 4 ? MemoryInspector.ThreadStarts(pid).GroupBy(t => t.Tid).ToDictionary(g => g.Key, g => g.First().Start) : new Dictionary<int, ulong>();
        foreach (var t in raw.Threads ?? new List<SystemInfoNative.RawThread>())
        {
            string origin = pid <= 4 ? "Noyau" : "Inconnue";
            bool outside = false;
            if (starts.TryGetValue(t.Tid, out ulong address) && address != 0)
            {
                var verdict = MemoryInspector.InspectAddress(pid, address);
                outside = verdict.OutsideAnyFile;
                origin = verdict.Module is { Length: > 0 } module ? Path.GetFileName(module) : outside ? "Mémoire sans fichier" : "Inconnue";
            }

            result.Threads.Add(new ThreadItem
            {
                Tid = t.Tid,
                Origin = origin,
                OutsideFiles = outside,
                CpuTimeMs = t.CpuTime / 10_000,
                Priority = t.Priority,
                State = t.State switch { 2 => "En cours", 5 => t.WaitReason == 5 ? "En pause" : "En attente", 1 or 3 => "Prêt", 4 => "Terminé", _ => "Transition" }
            });
        }

        result.Threads = result.Threads.OrderByDescending(t => t.CpuTimeMs).ToList();

        // Mémoire
        if (pid > 4 && MemoryInspector.Scan(pid) is { } memory)
        {
            result.MemoryRead = true;
            result.CodeRegions = memory.CodeOutsideFiles.Count;
            result.CodeOutsideFiles = (long)memory.CodeOutsideFilesBytes;
            result.HasJit = memory.HasJitRuntime;
        }

        // Fichier
        string path = ProcessNative.GetImagePath(pid) ?? "";
        try
        {
            var info = new FileInfo(path);
            if (path.Length > 0 && info.Exists)
            {
                result.FileSize = info.Length;
                result.FileCreatedUtc = info.CreationTimeUtc;
                result.FileModifiedUtc = info.LastWriteTimeUtc;
                if (info.Length < 300L << 20)
                {
                    using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    result.Sha256 = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(fs)).ToLowerInvariant();
                }
            }
        }
        catch
        {
            // fichier illisible
        }

        result.Events = _engine.Activity.Recent(1500).Where(e => e.Pid == pid || path.Length > 0 && string.Equals(e.Path, path, StringComparison.OrdinalIgnoreCase)).OrderByDescending(e => e.Seq).Take(60).ToList();
        lock (_filesLock)
        {
            result.Files = _files.Where(f => f.Pid == pid).TakeLast(80).Reverse().ToList();
        }

        return result;
    }

    private static string Company(ProcessModule module)
    {
        try
        {
            return module.FileVersionInfo.CompanyName?.Trim() ?? "";
        }
        catch
        {
            return "";
        }
    }

    // ------------------------------------------------------------------ Pilotes

    public List<DriverItem> Drivers()
    {
        var services = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            foreach (string name in root?.GetSubKeyNames() ?? Array.Empty<string>())
            {
                using var key = root!.OpenSubKey(name);
                if (key?.GetValue("Type") is int type && (type & 3) != 0)
                {
                    string image = key.GetValue("ImagePath") as string ?? "";
                    services[image.Length > 0 ? Path.GetFileName(image) : name + ".sys"] = name;
                }
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Services de pilotes illisibles");
        }

        var list = SystemInfoNative.KernelModules().Select(m =>
        {
            string path = PersistenceAnalyzer.NormalizeServicePath(m.Path);
            if (!path.Contains(':') && !path.Contains('\\'))
            {
                path = Path.Combine(Environment.SystemDirectory, "drivers", path);
            }

            return new DriverItem { Name = Path.GetFileName(path), Path = path, Size = m.Size, Service = services.GetValueOrDefault(Path.GetFileName(path), "") };
        }).ToList();
        Parallel.ForEach(list, new ParallelOptions { MaxDegreeOfParallelism = 4 }, d =>
        {
            try
            {
                if (!File.Exists(d.Path))
                {
                    d.Missing = !d.Name.StartsWith("dump_", StringComparison.OrdinalIgnoreCase);
                    if (!d.Missing)
                    {
                        d.Description = $"Copie de secours de Windows pour noter les plantages ({d.Name})"; // normale, sans fichier sur le disque
                        d.Company = "Microsoft Corporation";
                    }

                    return;
                }

                var info = FileVersionInfo.GetVersionInfo(d.Path);
                d.Description = info.FileDescription?.Trim() ?? "";
                d.Company = info.CompanyName?.Trim() ?? "";
                d.Version = info.FileVersion?.Trim() ?? "";
                d.FileUtc = File.GetLastWriteTimeUtc(d.Path);
                var trust = _engine.Trust.Verify(d.Path);
                d.Trust = trust.Level;
                d.Signer = trust.Signer;
            }
            catch
            {
                // pilote illisible : montré sans détail
            }
        });
        return list;
    }

    public void Dispose()
    {
        _toComplete.CompleteAdding();
        _idle?.Dispose();
        _filesIdle?.Dispose();
        _engine.Etw.Unsubscribe(Owner);
        lock (_lock)
        {
            _counters?.Dispose();
            _counters = null;
        }
    }
}
