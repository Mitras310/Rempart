using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Adapting;
using Rempart.Core.Models;
using Rempart.Core.Services;
using Rempart.Core.Util;
using Rempart.Service.Sentinels;

namespace Rempart.Service.Cli;

/// <summary>Auto-test et mesure d'impact des sentinelles (aucune action réelle : rien n'est mis en quarantaine).</summary>
internal static class SentinelTools
{
    private sealed class TestHost : ISentinelHost
    {
        public TestHost(ScanEngine scanner, string dataFolder)
        {
            Scanner = scanner;
            DataFolder = dataFolder;
        }

        public ScanEngine Scanner { get; }
        public ExclusionManager Exclusions => Scanner.Exclusions;
        public ScanOptions Options { get; init; } = new();
        public ILogger Log => NullLogger.Instance;
        public string DataFolder { get; }
        public ulong? Knowledge { get; set; } = 1;
        public bool Busy => false;
        public bool RemovableAllowed => false;
        public AdaptationPlan? Plan { get; set; }
        public List<(string Sha256, long Size, string Name)> AntibodyList { get; } = new();
        public ConcurrentQueue<ScanResult> Threats { get; } = new();
        public ConcurrentQueue<string> Announcements { get; } = new();
        public Action<ScanResult>? OnThreat { get; init; }

        public IEnumerable<(string Sha256, long Size, string Name)> Antibodies() => AntibodyList;

        public void FileExamined()
        {
        }

        public void Threat(ScanResult result, string source)
        {
            Threats.Enqueue(result);
            OnThreat?.Invoke(result);
        }

        public void Announce(Severity severity, string title, string detail) => Announcements.Enqueue(title);
    }

    public static void SelfTest(ScanEngine engine, Action<string, bool, string> truth)
    {
        var now = DateTime.UtcNow;

        // Modes, effectif et plafond de processeur
        truth("Modes : effectif plafonné au nombre de cœurs", new SentinelSettings { Mode = SentinelMode.Fievre }.Effective(4) is { Count: 4, Pace: 70 },
            "Fièvre sur 4 cœurs = 4 sentinelles");
        truth("Modes : réglages personnalisés bornés",
            new SentinelSettings { Mode = SentinelMode.Personnalise, Count = 99, Pace = 500 }.Effective(8) is { Count: 8, Pace: 80 }, "8 sentinelles à 80 %");
        truth("Modes : impact annoncé (Homéostasie, 8 cœurs)", Math.Abs(SentinelSettings.CpuCeiling(2, 25, 8) - 6.25) < 0.01, "6,25 % au plus");
        var dirty = new SentinelSettings { Zones = new() { "bureau", "inconnue" }, CustomFolders = new() { @"\\serveur\partage", "relatif", @"D:\Jeux\" }, FileGroups = new() { "scripts" } };
        dirty.Normalize();
        truth("Réglages : partages réseau et valeurs inconnues refusés",
            dirty.Zones.Count == 1 && dirty.CustomFolders.SequenceEqual(new[] { @"D:\Jeux" }), "1 territoire + D:\\Jeux");
        truth("Types de fichiers : scripts seulement", dirty.Extensions() is { } ext && ext.Contains(".ps1") && !ext.Contains(".exe"), ".ps1 oui, .exe non");

        // Instincts
        truth("Homéostasie : s'effacent quand le PC travaille",
            SentinelInstincts.Homeostasis(10, false, false) == 1 && SentinelInstincts.Homeostasis(70, false, false) < 0.5 && SentinelInstincts.Homeostasis(90, false, false) == 0,
            "100 % → réduit → repos");
        truth("Homéostasie : deux fois plus douces sur batterie", SentinelInstincts.Homeostasis(10, true, false) == 0.5, "50 %");
        truth("Rythme : repos proportionnel à l'effort", SentinelInstincts.RestAfter(100, 0.25) == 300, "100 ms de travail = 300 ms de repos");
        truth("Stigmergie : zone chaude délaissée avant zone calme visitée",
            SentinelInstincts.Attraction(true, 60, 0) > SentinelInstincts.Attraction(false, 60, 0) &&
            SentinelInstincts.Attraction(false, 600, 0) > SentinelInstincts.Attraction(false, 1, 0) &&
            SentinelInstincts.Attraction(true, 0, 1) < SentinelInstincts.Attraction(false, 60, 0), "attrait cohérent");

        // Double signal
        static ScanResult Found(params (string Rule, int Score)[] findings) => new()
        {
            Verdict = Verdict.Malicious,
            Score = Math.Min(100, findings.Sum(f => f.Score)),
            Findings = findings.Select(f => new ThreatFinding(f.Rule, "Test", ThreatCategory.Heuristic, f.Score, "")).ToList()
        };
        var installer = Found(("PS.CRADLE", 75), ("CTX.LOCATION", 10));
        truth("Double signal : script d'installation légitime (JaxCore) jamais isolé d'office",
            SentinelInstincts.Weigh(installer, 80, true, true) == Verdict.Suspicious, "à examiner (faux positif corrigé)");
        var doubtful = Found(("RULE", 80));
        truth("Double signal : fichier ancien douteux = à examiner, récent ou près d'un danger = menace",
            SentinelInstincts.Weigh(doubtful, 80, false, false) == Verdict.Suspicious && SentinelInstincts.Weigh(doubtful, 80, true, false) == Verdict.Malicious &&
            SentinelInstincts.Weigh(doubtful, 80, false, true) == Verdict.Malicious, "deux signaux");
        truth("Double signal : preuve forte = menace, même ancienne",
            SentinelInstincts.Weigh(Found(("RULE", 95)), 80, false, false) == Verdict.Malicious &&
            SentinelInstincts.Weigh(Found(("HASH.KNOWN", 85)), 80, false, false) == Verdict.Malicious, "isolée");

        // Chimiotaxie et foyer
        var field = new DangerField();
        field.Emit(@"C:\A\B", 1, now);
        truth("Chimiotaxie : signal plein sur place, moitié dans les sous-dossiers",
            Math.Abs(field.StrengthAt(@"C:\a\b", now) - 1) < 0.01 && Math.Abs(field.StrengthAt(@"C:\A\B\C", now) - 0.5) < 0.01 && field.StrengthAt(@"C:\A\BB", now) == 0, "1 / 0,5 / 0");
        truth("Chimiotaxie : le signal se dissipe", field.StrengthAt(@"C:\A\B", now.AddMinutes(10)) is > 0.49 and < 0.51, "moitié après 10 min");
        truth("Chimiotaxie : une seule sentinelle part, puis le calme revient",
            field.NextToVisit(now.AddSeconds(1)) == @"C:\A\B" && field.NextToVisit(now.AddSeconds(2)) is null, "un départ");
        field.Emit(@"C:\A\B", 1, now.AddSeconds(3));
        truth("Chimiotaxie : une nouvelle menace rappelle une sentinelle", field.NextToVisit(now.AddSeconds(4)) == @"C:\A\B", "nouveau départ");

        // Mémoire
        string root = Path.Combine(Path.GetTempPath(), "rempart-sentinelles-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(root);
        try
        {
            var memory = new SentinelMemory();
            memory.Vaccinate(7);
            memory.Remember(@"C:\x.exe", 100);
            string file = Path.Combine(root, "m.mem");
            memory.Save(file);
            var reloaded = new SentinelMemory();
            reloaded.Load(file);
            truth("Mémoire : fichier connu, inchangé, après redémarrage",
                !reloaded.Vaccinate(7) && reloaded.Knows(@"c:\X.EXE", 100) && !reloaded.Knows(@"C:\x.exe", 101) && !reloaded.Knows(@"C:\y.exe", 100), "reconnu");
            truth("Mémoire : de nouvelles règles effacent la mémoire (vaccin)", reloaded.Vaccinate(8) && !reloaded.Knows(@"C:\x.exe", 100), "tout est ré-examiné");
            File.WriteAllText(file, "abîmé");
            var broken = new SentinelMemory();
            broken.Load(file);
            truth("Mémoire : fichier abîmé ignoré sans erreur", broken.Count == 0, "mémoire vide");

            LiveTest(engine, root, truth);
        }
        finally
        {
            try
            {
                Directory.Delete(root, recursive: true);
            }
            catch
            {
                // dossier temporaire
            }
        }
    }

    /// <summary>Vraie colonie dans un dossier temporaire ; la « menace » est un fichier inoffensif dont l'empreinte est déclarée connue.</summary>
    private static void LiveTest(ScanEngine engine, string root, Action<string, bool, string> truth)
    {
        string zone = Path.Combine(root, "zone");
        string data = Path.Combine(root, "data");
        Directory.CreateDirectory(Path.Combine(zone, "sous", "dossier"));
        Directory.CreateDirectory(data);
        string target = Path.Combine(zone, "sous", "dossier", "copie.bat");
        string twin = Path.Combine(zone, "meme-taille.bat");
        File.WriteAllText(target, "rem copie d'une menace deja isolee (inoffensive) 1\r\n");
        File.WriteAllText(twin, "rem copie d'une menace deja isolee (inoffensive) 2\r\n");
        File.WriteAllText(Path.Combine(zone, "sain.bat"), "rem fichier sain\r\n");
        File.WriteAllText(Path.Combine(zone, "notes.txt"), "pas un type surveille\r\n");

        var host = new TestHost(engine, data) { OnThreat = r => File.Delete(r.Path) };
        byte[] bytes = File.ReadAllBytes(target);
        host.AntibodyList.Add((Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(), bytes.Length, "Rempart:Test/Anticorps"));
        var settings = new SentinelSettings
        {
            Mode = SentinelMode.Personnalise, Count = 2, Pace = 80, Zones = new(), CustomFolders = new() { zone }, FileGroups = new() { "scripts" }
        };
        JsonFileStore.Save(Path.Combine(data, "sentinels.json"), settings);

        using (var colony = new SentinelColony(host, TimeSpan.Zero, ignoreLoad: true))
        {
            colony.Start();
            bool done = WaitFor(() => colony.GetStatus().FilesExamined >= 3 && !host.Threats.IsEmpty);
            var status = colony.GetStatus();
            truth("Colonie : copie d'une menace trouvée par les signatures", done && host.Threats.Any(t => t.Path.Equals(target, StringComparison.OrdinalIgnoreCase)), "copie.bat signalée");
            truth("Colonie : fichier de même taille mais différent épargné", File.Exists(twin) && host.Threats.Count == 1, "1 seule menace");
            truth("Colonie : types non choisis ignorés", status.FilesExamined == 3, $"{status.FilesExamined} examens (3 scripts, jamais notes.txt)");
            truth("Colonie : effectif demandé", status.Sentinels.Count(s => !s.Reinforcement) == 2, "2 sentinelles");

            // Signal de danger : convergence (même les types non choisis) et fièvre.
            long before = status.FilesExamined;
            colony.SmellDanger(Path.Combine(zone, "piege.exe"));
            bool converged = WaitFor(() => colony.GetStatus().FilesExamined >= before + 3);
            truth("Colonie : convergence et fièvre après une menace", converged && colony.GetStatus().Fever, "foyer ré-examiné, renforts");
            colony.SmellDanger(Path.Combine(zone, "piege2.exe"));
            colony.SmellDanger(Path.Combine(zone, "piege3.exe"));
            truth("Colonie : quorum annoncé une seule fois", host.Announcements.Count == 1, "1 annonce");

            colony.Apply(new SentinelSettings { Enabled = false, CustomFolders = new() { zone } });
            truth("Colonie : désactivation immédiate", colony.GetStatus().Sentinels.Count == 0, "0 sentinelle");
        }

        // Redémarrage : la mémoire évite de tout relire ; un vaccin l'efface.
        JsonFileStore.Save(Path.Combine(data, "sentinels.json"), settings);
        host.AntibodyList.Clear();
        using (var colony = new SentinelColony(host, TimeSpan.Zero, ignoreLoad: true))
        {
            colony.Start();
            bool skipped = WaitFor(() => colony.GetStatus().SkippedByMemory >= 2);
            truth("Colonie : fichiers connus non relus après redémarrage", skipped && colony.GetStatus().FilesExamined == 0, "0 relecture");
        }

        // Une série de quarantaines apporte des connaissances à chaque seconde : la patrouille ne repart pas de zéro à chaque fois.
        using (var colony = new SentinelColony(host, TimeSpan.Zero, ignoreLoad: true, settle: TimeSpan.FromSeconds(3)))
        {
            colony.Start();
            bool patient = WaitFor(() => colony.GetStatus().MemorySize >= 2);
            for (ulong k = 10; k < 14; k++)
            {
                host.Knowledge = k;
                Thread.Sleep(1000);
                patient &= colony.GetStatus().MemorySize >= 2;
            }

            truth("Colonie : série de quarantaines, un seul ré-examen à la fin", patient && WaitFor(() => colony.GetStatus().MemorySize == 0), "mémoire gardée pendant la série, effacée une fois après");
        }

        host.Knowledge = 2;
        using (var colony = new SentinelColony(host, TimeSpan.Zero, ignoreLoad: true))
        {
            colony.Start();
            truth("Colonie : nouvelles règles, tout est ré-examiné", WaitFor(() => colony.GetStatus().FilesExamined >= 2), "relecture complète");
        }

        // Un fichier « à examiner » est revu en premier, même hors des territoires, et quitte la liste s'il est innocenté.
        string cleared = Path.Combine(data, "innocent.bat"), gone = Path.Combine(data, "disparu.bat");
        File.WriteAllText(cleared, "@echo off\r\necho bonjour\r\n");
        JsonFileStore.Save(Path.Combine(data, "sentinels-suspects.json"), new List<SentinelSuspect>
        {
            new() { Path = cleared, Score = 60, Reason = "ancienne règle" }, new() { Path = gone, Score = 60, Reason = "ancienne règle" }
        });
        host.Knowledge = 3;
        using (var colony = new SentinelColony(host, TimeSpan.Zero, ignoreLoad: true))
        {
            colony.Start();
            bool listed = JsonFileStore.Load<List<SentinelSuspect>>(Path.Combine(data, "sentinels-suspects.json")).Count == 2;
            truth("Colonie : fichiers « à examiner » revus d'abord", listed && WaitFor(() => colony.GetStatus() is { FilesExamined: >= 1, Suspects.Count: 0 }),
                "le fichier innocenté et le fichier disparu quittent la liste");
        }
    }

    private static bool WaitFor(Func<bool> condition, int seconds = 20)
    {
        var watch = Stopwatch.StartNew();
        while (watch.Elapsed.TotalSeconds < seconds)
        {
            if (condition())
            {
                return true;
            }

            Thread.Sleep(100);
        }

        return condition();
    }

    /// <summary>--plan modeste|puissant|jeu|calme|risque|memoire : consignes du cerveau « Adaptation » à mesurer.</summary>
    public static AdaptationPlan? PlanFor(string? name)
    {
        var big = new PcProfile(20, 16 * 1024, DiskKind.Ssd, false);
        return name?.ToLowerInvariant() switch
        {
            "modeste" => Adaptation.Decide(new PcProfile(4, 4 * 1024, DiskKind.Ssd, true), new PcMoment(1500)),
            "puissant" => Adaptation.Decide(big, new PcMoment(6000)),
            "jeu" => Adaptation.Decide(big, new PcMoment(6000, FullScreen: true)),
            "calme" => Adaptation.Decide(big, new PcMoment(6000, 2, TimeSpan.FromHours(1))),
            "risque" => Adaptation.Decide(big, new PcMoment(6000, Risk: true)),
            "memoire" => Adaptation.Decide(big, new PcMoment(500)),
            _ => null
        };
    }

    /// <summary>--sentinel-bench [--mode meute] [--seconds 60] : vraies patrouilles, sans aucune action, et mesure de l'impact.</summary>
    public static int Bench(ScanEngine engine, SentinelMode mode, int seconds, string? folder, bool ignoreLoad, AdaptationPlan? plan)
    {
        Console.OutputEncoding = Encoding.UTF8;
        string data = Path.Combine(Path.GetTempPath(), "rempart-sentinelles-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(data);
        try
        {
            var settings = new SentinelSettings { Mode = mode };
            if (folder is not null)
            {
                settings.Zones = new();
                settings.CustomFolders = new() { Path.GetFullPath(folder) };
            }

            JsonFileStore.Save(Path.Combine(data, "sentinels.json"), settings);
            var host = new TestHost(engine, data) { Options = ScanOptions.FromSettings(new AppSettings()), Plan = plan };
            MemoryTrim.ReserveMB = plan?.ReserveMB ?? MemoryTrim.DefaultReserveMB;
            Console.WriteLine(plan is null ? "Sans adaptation" : $"Consignes : {plan}");
            using var self = Process.GetCurrentProcess();
            using var colony = new SentinelColony(host, TimeSpan.Zero, ignoreLoad);
            MemoryTrim.AfterLoading();
            if (Environment.GetEnvironmentVariable("REMPART_SANS_GARDIEN") != "1")
            {
                MemoryTrim.Watch(text => Console.WriteLine("        " + text)); // comme dans le vrai programme des sentinelles
            }

            colony.Start();
            Thread.Sleep(3000); // mise en route
            long peak = 0;
            self.Refresh();
            var startCpu = self.TotalProcessorTime;
            var watch = Stopwatch.StartNew();
            while (watch.Elapsed.TotalSeconds < seconds)
            {
                Thread.Sleep(5000);
                var st = colony.GetStatus();
                self.Refresh();
                peak = Math.Max(peak, self.PrivateMemorySize64);
                Console.WriteLine($"  {watch.Elapsed.TotalSeconds,4:F0} s  {st.StateText,-40} examinés {st.FilesExamined,6}  connus {st.SkippedByMemory,6}  menaces {st.ThreatsFound}  à examiner {st.Suspects.Count}  (autres programmes : {st.OtherCpu:F0} %)  mémoire {self.PrivateMemorySize64 / 1048576} Mo");
            }

            self.Refresh();
            double cpu = 100 * (self.TotalProcessorTime - startCpu).TotalSeconds / (watch.Elapsed.TotalSeconds * Environment.ProcessorCount);
            var final = colony.GetStatus();
            Console.WriteLine();
            Console.WriteLine($"Mode {mode} : {final.TargetCount} sentinelle(s), {Environment.ProcessorCount} cœurs. Processeur mesuré : {cpu:F2} % (plafond annoncé : {final.CpuCeiling:F2} %). Mémoire : {self.WorkingSet64 / 1048576} Mo, {peak / 1048576} au plus (dont .NET {GC.GetTotalMemory(false) / 1048576} Mo, réservés {GC.GetGCMemoryInfo().TotalCommittedBytes / 1048576} Mo).");
            foreach (var t in host.Threats)
            {
                Console.WriteLine($"  MENACE {t.Score,3} {t.ThreatName} : {t.Path}");
            }

            foreach (var s in final.Suspects)
            {
                Console.WriteLine($"  à examiner {s.Score,3} {s.ThreatName} : {s.Path} — {s.Reason}");
            }

            return 0;
        }
        finally
        {
            try
            {
                Directory.Delete(data, recursive: true);
            }
            catch
            {
                // dossier temporaire
            }
        }
    }
}
