using System;
using System.Collections.Generic;
using System.Linq;
using Rempart.Core.Models;
using Rempart.UI.ViewModels;

namespace Rempart.UI.Services;

/// <summary>Données de démonstration de « Activité en direct » et du « Pare-feu » (mode démonstration et captures).</summary>
internal static class DemoMonitor
{
    private const string Sys = @"C:\Windows\System32\";
    private const string Local = @"C:\Users\Vous\AppData\Local\";

    public static void Load(MainViewModel vm, DateTime now)
    {
        LoadProcesses(vm, now);
        LoadTables(vm, now);
        LoadFirewall(vm, now);
    }

    private static void LoadProcesses(MainViewModel vm, DateTime now)
    {
        var usage = new List<ProcUsage>();
        var details = new List<ProcDetails>();
        var windows = new Dictionary<int, WindowScanner.Info>();

        void P(int pid, int parent, string name, string path, string description, string signer, TrustLevel trust, double cpu, double mem, double disk, double net, double gpu, bool windowsPart = false,
            string user = "Vous", string integrity = "Standard", string window = "", string? service = null, ProcNote? note = null, int minutes = 300, bool suspended = false)
        {
            long start = now.AddMinutes(-minutes).Ticks;
            usage.Add(new ProcUsage
            {
                Pid = pid, ParentPid = parent, Start = start, Cpu = cpu, Memory = (long)(mem * 1024 * 1024), WorkingSet = (long)(mem * 1.4 * 1024 * 1024), Committed = (long)(mem * 1.6 * 1024 * 1024),
                PeakMemory = (long)(mem * 1.9 * 1024 * 1024), ReadRate = disk * 400, WriteRate = disk * 600, NetSent = net * 150, NetReceived = net * 850, Gpu = gpu, Threads = 8 + pid % 40, Handles = 180 + pid % 900,
                Priority = 8, CpuTimeMs = minutes * 900, Session = windowsPart ? 0 : 1, ReadTotal = 120_000_000, WriteTotal = 48_000_000, NetSentTotal = 5_400_000, NetReceivedTotal = 88_000_000, Suspended = suspended
            });
            details.Add(new ProcDetails
            {
                Pid = pid, Start = start, Name = name, Path = path, CommandLine = path.Length > 0 ? $"\"{path}\"" : "", Description = description, Company = signer, Signer = signer.Length > 0 ? signer : null, Trust = trust,
                User = user, Integrity = integrity, Elevated = integrity == "Élevé", Architecture = "64 bits", Version = "1.0", Windows = windowsPart, Complete = true,
                Services = service is null ? new List<string>() : new List<string> { service }, Notes = note is null ? new List<ProcNote>() : new List<ProcNote> { note }
            });
            if (window.Length > 0)
            {
                windows[pid] = new WindowScanner.Info(window, false);
            }
        }

        const string ms = "Microsoft Windows";
        P(4, 0, "System", "", "Noyau de Windows", ms, TrustLevel.Microsoft, 0.9, 0.2, 320, 0, 0, true, "SYSTEM", "Système");
        P(620, 560, "csrss.exe", Sys + "csrss.exe", "Processus d'exécution client-serveur", ms, TrustLevel.Microsoft, 0.1, 2.4, 0, 0, 0.4, true, "SYSTEM", "Système");
        P(712, 560, "services.exe", Sys + "services.exe", "Applications Services et Contrôleur", ms, TrustLevel.Microsoft, 0.2, 7.1, 0, 0, 0, true, "SYSTEM", "Système");
        P(1180, 712, "svchost.exe", Sys + "svchost.exe", "Processus hôte", ms, TrustLevel.Microsoft, 0.3, 21, 4, 3, 0, true, "SYSTEM", "Système", service: "Client DNS");
        P(1460, 712, "svchost.exe", Sys + "svchost.exe", "Processus hôte", ms, TrustLevel.Microsoft, 0, 14, 0, 0, 0, true, "SERVICE LOCAL", "Système", service: "Audio Windows");
        // Rempart tel qu'il est vraiment : trois programmes, pas encore signés, avec la mémoire mesurée sur un vrai PC après 75 minutes (23/12/2026).
        P(1720, 712, "Rempart.Service.exe", @"C:\Program Files\Rempart\Rempart.Service.exe", "Rempart.Service", "", TrustLevel.Unsigned, 0.3, 175, 40, 0, 0, false, "SYSTEM", "Système", note: new ProcNote { Id = "unsigned", Severity = Severity.Low, Text = "Non signé : l'éditeur n'est pas vérifiable" });
        P(1764, 1720, "RempartSentinelles.exe", @"C:\Program Files\Rempart\RempartSentinelles.exe", "Rempart · Sentinelles", "", TrustLevel.Unsigned, 1.4, 362, 900, 0, 0, false, "SYSTEM", "Système", note: new ProcNote { Id = "unsigned", Severity = Severity.Low, Text = "Non signé : l'éditeur n'est pas vérifiable" });
        P(5108, 4020, "Rempart.exe", @"C:\Program Files\Rempart\Rempart.exe", "Rempart", "", TrustLevel.Unsigned, 0.2, 193, 0, 0, 0.4, window: "Rempart", note: new ProcNote { Id = "unsigned", Severity = Severity.Low, Text = "Non signé : l'éditeur n'est pas vérifiable" });
        P(2310, 560, "dwm.exe", Sys + "dwm.exe", "Gestionnaire de fenêtres du Bureau", ms, TrustLevel.Microsoft, 1.8, 74, 0, 0, 9.4, true, "DWM-1", "Système");
        P(4020, 3990, "explorer.exe", @"C:\Windows\explorer.exe", "Explorateur Windows", ms, TrustLevel.Microsoft, 0.7, 168, 12, 0, 0.6, true, window: "Téléchargements");
        P(10244, 4020, "msedge.exe", @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "Microsoft Edge", "Microsoft Corporation", TrustLevel.Microsoft, 3.4, 212, 88, 940, 2.1, window: "Actualités — Microsoft Edge");
        P(10310, 10244, "msedge.exe", @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "Microsoft Edge", "Microsoft Corporation", TrustLevel.Microsoft, 5.1, 388, 0, 320, 4.8);
        P(10380, 10244, "msedge.exe", @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "Microsoft Edge", "Microsoft Corporation", TrustLevel.Microsoft, 0.2, 96, 0, 0, 0);
        P(8812, 4020, "Discord.exe", Local + @"Discord\app-1.0.9200\Discord.exe", "Discord", "Discord Inc.", TrustLevel.Signed, 1.2, 240, 2, 24, 0.8, window: "#général — Discord");
        P(9932, 4020, "Code.exe", Local + @"Programs\Microsoft VS Code\Code.exe", "Visual Studio Code", "Microsoft Corporation", TrustLevel.Microsoft, 6.8, 512, 140, 6, 1.4, window: "Rempart — Visual Studio Code");
        P(6620, 4020, "steam.exe", @"C:\Program Files (x86)\Steam\steam.exe", "Steam", "Valve Corp.", TrustLevel.Signed, 0.4, 130, 1800, 5200, 0.3, window: "Steam");
        P(6710, 6620, "steamwebhelper.exe", @"C:\Program Files (x86)\Steam\bin\steamwebhelper.exe", "Steam Client WebHelper", "Valve Corp.", TrustLevel.Signed, 0.9, 188, 0, 12, 0.5);
        P(12008, 4020, "updater-x.exe", @"C:\Users\Vous\AppData\Roaming\updx\updater-x.exe", "", "", TrustLevel.Unsigned, 0, 18, 0, 0, 0, suspended: true,
            note: new ProcNote { Id = "temp", Severity = Severity.Medium, Text = "Non signé, et lancé depuis un dossier de données : à vérifier" }, minutes: 4);
        P(12440, 4020, "OutilMaison.exe", @"D:\Outils\OutilMaison.exe", "Outil maison", "", TrustLevel.Unsigned, 0.1, 22, 0, 0, 0, note: new ProcNote { Id = "unsigned", Severity = Severity.Low, Text = "Non signé : l'éditeur n'est pas vérifiable" });
        P(13020, 712, "MsMpEng.exe", @"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe", "Antimalware Service Executable", ms, TrustLevel.Microsoft, 0.8, 210, 60, 0, 0, true, "SYSTEM", "Protégé");

        var perf = new PerfSnapshot
        {
            Cpu = 24.6, CpuKernel = 6.1, CpuName = "AMD Ryzen 7 5800X 8-Core Processor", CpuMhz = 4120, CpuMaxMhz = 3800, PhysicalCores = 8, LogicalCores = 16, Processes = 238, Threads = 3412, Handles = 128_400,
            UptimeSeconds = 187_000, MemoryTotal = 32L << 30, MemoryAvailable = 19L << 30, CommitTotal = 17L << 30, CommitLimit = 37L << 30, Cached = 6L << 30, PagedPool = 620L << 20, NonPagedPool = 410L << 20, Compressed = 180L << 20,
            Cores = Enumerable.Range(0, 16).Select(i => (i * 37 % 60) + 4d).ToList(),
            Disks = new List<DiskUsage>
            {
                new() { Name = "0 C:", Active = 12, ReadRate = 2_400_000, WriteRate = 5_800_000, LatencyMs = 0.4, Volumes = new List<VolumeUsage> { new() { Name = "C:", Label = "Windows", Total = 953L << 30, Free = 312L << 30 } } },
                new() { Name = "1 D:", Active = 1, ReadRate = 40_000, WriteRate = 0, LatencyMs = 3.2, Volumes = new List<VolumeUsage> { new() { Name = "D:", Label = "Jeux", Total = 1863L << 30, Free = 704L << 30 } } }
            },
            Adapters = new List<AdapterUsage> { new() { Name = "Ethernet", Kind = "Ethernet", Description = "Realtek PCIe 2.5GbE", Sent = 190_000, Received = 6_300_000, SentTotal = 812L << 20, ReceivedTotal = 9L << 30, LinkSpeed = 1_000_000_000, Addresses = "192.168.1.24" } },
            Gpus = new List<GpuUsage> { new() { Name = "NVIDIA GeForce RTX 3070", Usage = 18, Dedicated = 2100L << 20, Shared = 240L << 20, Engines = new Dictionary<string, double> { ["3D"] = 18, ["Copie"] = 2, ["Décodage vidéo"] = 6, ["Encodage vidéo"] = 0 } } }
        };

        // Un peu d'histoire pour les courbes.
        var random = new Random(7);
        for (int i = 60; i >= 0; i--)
        {
            var sample = Clone(perf);
            double wave = Math.Sin(i / 6d);
            sample.Cpu = Math.Clamp(perf.Cpu + wave * 9 + random.NextDouble() * 8 - 4, 2, 100);
            sample.CpuKernel = sample.Cpu * 0.28;
            sample.MemoryAvailable = perf.MemoryAvailable + (long)(wave * (500L << 20));
            sample.Cores = perf.Cores.Select(c => Math.Clamp(c + random.NextDouble() * 24 - 12, 0, 100)).ToList();
            sample.Disks = perf.Disks.Select(d => new DiskUsage { Name = d.Name, Active = Math.Clamp(d.Active + random.NextDouble() * 10 - 5, 0, 100), ReadRate = d.ReadRate * (0.4 + random.NextDouble()), WriteRate = d.WriteRate * (0.4 + random.NextDouble()), LatencyMs = d.LatencyMs, Volumes = d.Volumes }).ToList();
            sample.Adapters = perf.Adapters.Select(a => new AdapterUsage { Name = a.Name, Kind = a.Kind, Description = a.Description, Sent = a.Sent * (0.5 + random.NextDouble()), Received = a.Received * (0.5 + random.NextDouble()), SentTotal = a.SentTotal, ReceivedTotal = a.ReceivedTotal, LinkSpeed = a.LinkSpeed, Addresses = a.Addresses }).ToList();
            sample.Gpus = perf.Gpus.Select(g => new GpuUsage { Name = g.Name, Usage = Math.Clamp(g.Usage + wave * 6, 0, 100), Dedicated = g.Dedicated, Shared = g.Shared, Engines = g.Engines }).ToList();
            foreach (var u in usage)
            {
                u.Cpu = Math.Max(0, u.Cpu + (u.Cpu > 0.5 && u.Pid != 1764 /* chiffres de Rempart : ceux mesurés */ ? random.NextDouble() * 1.2 - 0.6 : 0));
            }

            vm.ActivityPage.Apply(new MonitorSnapshot { Revision = 1, Utc = now.AddSeconds(-i), Usage = usage, Details = i == 60 ? details : new List<ProcDetails>(), Perf = sample, HiddenScanUtc = now.AddSeconds(-12), NetworkPerProcess = true }, windows);
        }
    }

    private static PerfSnapshot Clone(PerfSnapshot p) => System.Text.Json.JsonSerializer.Deserialize<PerfSnapshot>(System.Text.Json.JsonSerializer.Serialize(p))!;

    private static NetConnection Net(int pid, string name, string path, string remote, int port, TrustLevel trust, string zone = "Internet", bool listening = false, int local = 0, string protocol = "TCP") => new()
    {
        Pid = pid, Name = name, Path = path, RemoteAddress = listening ? "" : remote, RemotePort = listening ? 0 : port, LocalAddress = "192.168.1.24", LocalPort = local > 0 ? local : 50000 + pid % 9000, Protocol = protocol, Trust = trust, Zone = zone,
        State = listening ? "Écoute" : "Établie", Listening = listening, Sent = listening ? 0 : 48_000 + pid, Received = listening ? 0 : 940_000 + pid * 3L
    };

    private static void LoadTables(MainViewModel vm, DateTime now)
    {
        var connections = new List<NetConnection>
        {
            Net(10244, "msedge.exe", @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "13.107.21.200", 443, TrustLevel.Microsoft),
            Net(8812, "Discord.exe", Local + @"Discord\app-1.0.9200\Discord.exe", "162.159.135.232", 443, TrustLevel.Signed),
            Net(6620, "steam.exe", @"C:\Program Files (x86)\Steam\steam.exe", "23.45.112.18", 27017, TrustLevel.Signed),
            Net(1180, "svchost.exe", Sys + "svchost.exe", "192.168.1.1", 53, TrustLevel.Microsoft, "Réseau local", protocol: "UDP"),
            Net(4, "System", "", "", 0, TrustLevel.Microsoft, "Réseau local", true, 445),
            Net(9932, "Code.exe", Local + @"Programs\Microsoft VS Code\Code.exe", "140.82.112.21", 443, TrustLevel.Microsoft)
        };
        vm.ActivityPage.Connections.SetItems(connections);
        vm.Firewall.Connections.SetItems(connections);
        vm.ActivityPage.Files.SetItems(new[]
        {
            new FileEvent { Id = 9, Utc = now.AddSeconds(-4), Pid = 10244, Process = "msedge.exe", Operation = FileOperation.Create, Path = @"C:\Users\Vous\Downloads\setup-jeu.exe" },
            new FileEvent { Id = 8, Utc = now.AddSeconds(-9), Pid = 9932, Process = "Code.exe", Operation = FileOperation.Rename, Path = @"D:\Projets\site\index.html" },
            new FileEvent { Id = 7, Utc = now.AddSeconds(-20), Pid = 6620, Process = "steam.exe", Operation = FileOperation.Create, Path = @"D:\Jeux\depot\chunk_0042.bin", Count = 38 },
            new FileEvent { Id = 6, Utc = now.AddSeconds(-31), Pid = 4020, Process = "explorer.exe", Operation = FileOperation.Delete, Path = @"C:\Users\Vous\Desktop\brouillon.txt" }
        });
        vm.ActivityPage.Ended.SetItems(new[]
        {
            new EndedProcess { Pid = 14100, Name = "conhost.exe", Path = Sys + "conhost.exe", CommandLine = "conhost.exe 0xffffffff -ForceV1", ParentName = "cmd.exe", StartUtc = now.AddSeconds(-20), EndUtc = now.AddSeconds(-19.6), DurationMs = 380, Trust = TrustLevel.Microsoft },
            new EndedProcess { Pid = 14088, Name = "cmd.exe", Path = Sys + "cmd.exe", CommandLine = "cmd.exe /c ver", ParentName = "Code.exe", StartUtc = now.AddSeconds(-20.1), EndUtc = now.AddSeconds(-19.5), DurationMs = 610, Trust = TrustLevel.Microsoft },
            new EndedProcess { Pid = 13990, Name = "git.exe", Path = @"C:\Program Files\Git\cmd\git.exe", CommandLine = "git status --porcelain", ParentName = "Code.exe", StartUtc = now.AddSeconds(-61), EndUtc = now.AddSeconds(-60.8), DurationMs = 142, Trust = TrustLevel.Signed, Signer = "Johannes Schindelin" }
        });
        vm.ActivityPage.Services.SetItems(new[]
        {
            new ServiceItem { Name = "Audiosrv", DisplayName = "Audio Windows", State = "En cours", Running = true, Pid = 1460, StartType = "auto", Account = "SERVICE LOCAL", Trust = TrustLevel.Microsoft, Signer = "Microsoft Windows" },
            new ServiceItem { Name = "RpcSs", DisplayName = "Appel de procédure distante (RPC)", State = "En cours", Running = true, Pid = 1012, StartType = "auto", Account = "SERVICE RÉSEAU", Trust = TrustLevel.Microsoft, Signer = "Microsoft Windows", Locked = true },
            new ServiceItem { Name = "Steam Client Service", DisplayName = "Steam Client Service", State = "Arrêté", StartType = "manual", Account = "SYSTEM", Trust = TrustLevel.Signed, Signer = "Valve Corp." }
        });
        vm.ActivityPage.Startup.SetItems(new[]
        {
            new StartupItem { Id = "1", Name = "Discord", Category = "Registre (vous)", Command = Local + @"Discord\Update.exe --processStart Discord.exe", Path = Local + @"Discord\Update.exe", CanToggle = true, Judged = true, Trust = TrustLevel.Signed, Signer = "Discord Inc." },
            new StartupItem { Id = "2", Name = "updater-x", Category = "Registre (vous)", Command = @"C:\Users\Vous\AppData\Roaming\updx\updater-x.exe", Path = @"C:\Users\Vous\AppData\Roaming\updx\updater-x.exe", CanToggle = true, Judged = true, Score = 62, Verdict = Verdict.Suspicious, Reason = "Programme non signé qui se relance tout seul", Trust = TrustLevel.Unsigned },
            new StartupItem { Id = "3", Name = "Nettoyage du disque", Category = "Tâche planifiée", Command = Sys + "cleanmgr.exe", Path = Sys + "cleanmgr.exe", Judged = true, Trust = TrustLevel.Microsoft, Signer = "Microsoft Windows", Enabled = false }
        });
        vm.ActivityPage.Drivers.SetItems(new[]
        {
            new DriverItem { Name = "ntoskrnl.exe", Path = Sys + "ntoskrnl.exe", Description = "Noyau de Windows", Company = "Microsoft Corporation", Version = "10.0.26200", Size = 12_400_000, Trust = TrustLevel.Microsoft, Signer = "Microsoft Windows", FileUtc = now.AddDays(-20) },
            new DriverItem { Name = "nvlddmkm.sys", Path = Sys + @"drivers\nvlddmkm.sys", Description = "Pilote NVIDIA", Company = "NVIDIA", Version = "32.0.15", Size = 71_000_000, Trust = TrustLevel.Signed, Signer = "NVIDIA Corporation", FileUtc = now.AddDays(-60) },
            new DriverItem { Name = "WdFilter.sys", Path = Sys + @"drivers\WdFilter.sys", Description = "Microsoft antimalware file system filter driver", Company = "Microsoft Corporation", Version = "4.18.25080.5", Size = 627_104, Trust = TrustLevel.Microsoft, Signer = "Microsoft Windows", FileUtc = now.AddDays(-40) }
        });
    }

    private static void LoadFirewall(MainViewModel vm, DateTime now)
    {
        var config = FirewallConfig.CreateDefault();
        config.Rules.Add(new NetRule { Id = "r1", Name = "Pas d'Internet la nuit pour les jeux", Program = @"D:\Jeux\*", Remote = "Internet", Direction = NetDirection.Both, Schedule = new NetSchedule { From = "23:00", To = "07:00", Days = 0x1F } });
        config.Rules.Add(new NetRule { Id = "r2", Name = "Exception imprimante", Action = NetAction.Allow, Remote = "192.168.1.50", RemotePorts = "9100", Protocol = NetProtocol.Tcp });
        config.Rules.Add(new NetRule { Id = "r3", Name = "Adresse bloquée", Remote = "185.220.101.4", Direction = NetDirection.Both, ExpiresUtc = now.AddHours(3) });
        config.Apps.Add(new AppNetRule { Path = @"C:\Users\Vous\AppData\Roaming\updx\updater-x.exe", Policy = AppNetPolicy.Block, Note = "Inconnu" });
        config.Apps.Add(new AppNetRule { Path = @"C:\Program Files (x86)\Steam\steam.exe", Policy = AppNetPolicy.Allow, DailyQuotaMB = 20000 });
        config.Lists.Add(new NetIpList { Name = "Serveurs douteux", Entries = Enumerable.Range(1, 1240).Select(i => $"203.0.{i / 250}.{i % 250}").ToList() });
        config.BlockedSites.AddRange(new[] { "publicite.exemple.com", "suivi.exemple.net", "jeux-en-ligne.exemple.org" });
        vm.Firewall.Apply(config);

        var random = new Random(3);
        AppTraffic App(string path, string name, double down, double up, long todayDown, long todayUp, int connections, TrustLevel trust, string signer) => new()
        {
            Path = path, Name = name, ReceivedPerSecond = down, SentPerSecond = up, TodayReceived = todayDown, TodaySent = todayUp, Connections = connections, Trust = trust, Signer = signer, LastUtc = now, Processes = 1
        };
        vm.Firewall.Apply(new FirewallState
        {
            Available = true, StatusText = "Actif", FilterCount = 412, ReceivedPerSecond = 6_300_000, SentPerSecond = 190_000, TodayReceived = 9L << 30, TodaySent = 812L << 20, Connections = 46, BlockedToday = 37,
            GuardText = "Aucun sabotage du réseau de Rempart ou de l'antivirus", ScannersBlocked = 2, SabotagesRemoved = 0,
            History = Enumerable.Range(0, 60).Select(i => new NetSample { Received = 4_500_000 + Math.Sin(i / 5d) * 2_000_000 + random.Next(800_000), Sent = 160_000 + random.Next(90_000) }).ToList(),
            Apps = new List<AppTraffic>
            {
                App(@"C:\Program Files (x86)\Steam\steam.exe", "steam.exe", 5_200_000, 60_000, 7L << 30, 90L << 20, 6, TrustLevel.Signed, "Valve Corp."),
                App(@"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "msedge.exe", 940_000, 96_000, 1800L << 20, 220L << 20, 24, TrustLevel.Microsoft, "Microsoft Corporation"),
                App(Local + @"Discord\app-1.0.9200\Discord.exe", "Discord.exe", 24_000, 18_000, 140L << 20, 96L << 20, 5, TrustLevel.Signed, "Discord Inc."),
                App(Sys + "svchost.exe", "svchost.exe", 3_000, 1_000, 60L << 20, 12L << 20, 9, TrustLevel.Microsoft, "Microsoft Windows")
            },
            Prompts = new List<NetPrompt> { new() { Id = "p1", Name = "OutilMaison.exe", Path = @"D:\Outils\OutilMaison.exe", Remote = "51.91.12.40", Port = 443, Trust = TrustLevel.Unsigned } },
            Hits = new Dictionary<string, long> { ["tool-scripts"] = 4, ["telnet"] = 1, ["r3"] = 12 }
        });
        vm.Firewall.SetJournal(new[]
        {
            new BlockedConnection { TimestampUtc = now.AddMinutes(-2), Name = "updater-x.exe", Path = @"C:\Users\Vous\AppData\Roaming\updx\updater-x.exe", Direction = NetDirection.Out, Protocol = "TCP", RemoteAddress = "185.220.101.4", RemotePort = 4444, Reason = "Programme bloqué par vous", Count = 12 },
            new BlockedConnection { TimestampUtc = now.AddMinutes(-9), Name = "wscript.exe", Path = Sys + "wscript.exe", Direction = NetDirection.Out, Protocol = "TCP", RemoteAddress = "198.51.100.7", RemotePort = 80, Reason = "Scripts Windows privés d'Internet" },
            new BlockedConnection { TimestampUtc = now.AddMinutes(-31), Name = "Système", Direction = NetDirection.In, Protocol = "TCP", RemoteAddress = "203.0.113.88", LocalPort = 445, Reason = "Partage de fichiers fermé à Internet", Count = 3 }
        });
        string today = DateTime.Today.ToString("yyyy-MM-dd"), yesterday = DateTime.Today.AddDays(-1).ToString("yyyy-MM-dd");
        vm.Firewall.SetUsage(new List<UsageEntry>
        {
            new() { Day = today, Path = @"C:\Program Files (x86)\Steam\steam.exe", Received = 7L << 30, Sent = 90L << 20 },
            new() { Day = today, Path = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", Received = 1800L << 20, Sent = 220L << 20 },
            new() { Day = yesterday, Path = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", Received = 2400L << 20, Sent = 310L << 20 },
            new() { Day = today, Path = Local + @"Discord\app-1.0.9200\Discord.exe", Received = 140L << 20, Sent = 96L << 20 }
        });
    }
}
