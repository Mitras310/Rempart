using System.Reflection;
using System.Security.Cryptography;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Adapting;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Agents;
using Rempart.Service.Core;
using Rempart.Service.Immune;
using Rempart.Service.Scanning;
using Rempart.Service.Sentinels;

namespace Rempart.Service.Cli;

/// <summary>
/// Cerveau 8, « Adaptation » : puissance du PC, rythme selon le moment, voies des analyses complètes, et la promesse qui va avec :
/// seul l'effort du travail de fond change, jamais ce que Rempart sait reconnaître. PC et moments inventés.
/// </summary>
internal static class AdaptationTests
{
    private static readonly PcProfile Small = new(4, 3 * 1024, DiskKind.Ssd, true);
    private static readonly PcProfile Middle = new(8, 8 * 1024 - 200, DiskKind.Mecanique, true);
    private static readonly PcProfile Big = new(20, 16 * 1024 - 200, DiskKind.Ssd, false);

    public static void Run(ScanEngine engine, Action<string, bool, string> truth)
    {
        truth("Adaptation : puissance du PC", Small.Power == PcPower.Modeste && Middle.Power == PcPower.Courant && Big.Power == PcPower.Puissant &&
              (Big with { MemoryMB = 4000 }).Power == PcPower.Modeste && (Big with { Disk = DiskKind.Mecanique }).Power == PcPower.Courant,
            "le point le plus faible décide (processeur, mémoire, disque)");
        var here = AdaptationMonitor.ReadProfile();
        truth("Adaptation : configuration de ce PC lue", here.Threads == Environment.ProcessorCount && here.MemoryMB > 500,
            $"{here.Power} : {here.Threads} processeurs logiques, {here.MemoryMB} Mo, disque {here.Disk}");

        // La citadelle à l'écran : même lecture du PC, sans le disque, plus la carte graphique.
        static DisplayLevel Seen(PcProfile pc, int graphics = 2, bool remote = false) => DisplayChoice.For(pc with { Disk = DiskKind.Inconnu }, graphics, remote).Level;
        truth("Citadelle : finesse selon le PC", Seen(Big) == DisplayLevel.High && Seen(Middle) == DisplayLevel.Balanced && Seen(Small) == DisplayLevel.Light &&
              Seen(Small with { MemoryMB = 8000 }) == DisplayLevel.Balanced && Seen(Big with { Threads = 2 }) == DisplayLevel.Light,
            "haute, équilibrée ou légère");
        truth("Citadelle : sans carte graphique ou à distance", Seen(Big, graphics: 0) == DisplayLevel.Light && Seen(Big, graphics: 1) == DisplayLevel.Balanced &&
              DisplayChoice.For(Big, 2, true) == (DisplayLevel.Light, DisplayReason.RemoteDesktop) && DisplayChoice.For(Big, 0, false).Reason == DisplayReason.NoGraphics,
            "elle reste immobile, et Rempart dit pourquoi");
        truth("Citadelle : vol saccadé reconnu", DisplayChoice.Lags(DisplayLevel.High, 25, 60) && !DisplayChoice.Lags(DisplayLevel.High, 60, 60) &&
              !DisplayChoice.Lags(DisplayLevel.High, 29, 30) && DisplayChoice.Lags(DisplayLevel.Balanced, 12, 60) && !DisplayChoice.Lags(DisplayLevel.Balanced, 25, 60) &&
              !DisplayChoice.Lags(DisplayLevel.Light, 1, 60),
            "25 images par seconde sur un écran à 60, mais pas 29 sur un écran à 30");

        static AdaptationPlan Plan(PcProfile pc, int free = 4000, double cpu = 20, int calm = 0, bool battery = false, bool saver = false, bool full = false, bool risk = false) =>
            Adaptation.Decide(pc, new PcMoment(free, cpu, TimeSpan.FromMinutes(calm), battery, saver, full, risk));

        var normal = Plan(Big);
        truth("Adaptation : PC puissant, rien de spécial", normal is { Rhythm: Rhythm.Normal, Pace: 1, ScanLanes: 10 }, normal.Reason);
        var weak = Plan(Small, free: 1500);
        truth("Adaptation : PC modeste ménagé", weak is { Rhythm: Rhythm.Normal, MaxSentinels: 1, ScanLanes: 2, HeavyMB: 64 } && weak.ReserveMB < normal.ReserveMB,
            "1 sentinelle, 2 fichiers à la fois, moins de mémoire en réserve");
        var game = Plan(Big, full: true);
        truth("Adaptation : jeu en plein écran", game.Rhythm == Rhythm.Discret && game.Pace is > 0 and < 0.3 && game.ScanLanes < normal.ScanLanes, game.Reason);
        var quiet = Plan(Big, cpu: 3, calm: 5);
        truth("Adaptation : PC au calme", quiet.Rhythm == Rhythm.Soutenu && quiet.Pace > 1 && Plan(Big, cpu: 3, calm: 1).Rhythm == Rhythm.Normal, quiet.Reason);
        truth("Adaptation : batterie ménagée", Plan(Middle, cpu: 3, calm: 5, battery: true).Pace <= 1 && Plan(Middle, battery: true, saver: true) is { Rhythm: Rhythm.Econome, Pace: < 1 },
            "pas d'avance prise sur batterie, effort réduit avec l'économiseur");
        var full = Plan(Big, free: 600);
        int low = Adaptation.LowMemoryMB(Big.MemoryMB);
        static bool Tight(int free, bool was) => Adaptation.Decide(Big, new PcMoment(free, WasTight: was)).Tight;
        truth("Adaptation : mémoire juste à la limite", !Tight(low + 50, false) && Tight(low - 50, false) && Tight(low + 50, true) && !Tight(low * 2, true),
            "le rythme ne change pas toutes les quelques secondes");
        truth("Adaptation : mémoire presque pleine", full is { Rhythm: Rhythm.Econome, ScanLanes: 1, MaxSentinels: 1 }, full.Reason);
        truth("Adaptation : un moment à risque passe avant le jeu et la batterie",
            Plan(Big, risk: true) is { Rhythm: Rhythm.Vigilant, Pace: > 1 } && Plan(Big, full: true, risk: true) is { Rhythm: Rhythm.Vigilant, Pace: >= 1 } &&
            Plan(Small, free: 1500, battery: true, saver: true, risk: true) is { Rhythm: Rhythm.Vigilant, Pace: > 1, MaxSentinels: 2 }, "sentinelles mobilisées");

        // La patrouille ralentit, elle ne s'arrête jamais à cause de ce cerveau.
        bool alive = true;
        foreach (var pc in new[] { Small, Middle, Big })
        {
            foreach (int mask in Enumerable.Range(0, 64))
            {
                var p = Plan(pc, (mask & 1) != 0 ? 200 : 5000, (mask & 2) != 0 ? 99 : 2, (mask & 4) != 0 ? 10 : 0, (mask & 8) != 0, (mask & 8) != 0, (mask & 16) != 0, (mask & 32) != 0);
                alive &= p.Pace >= 0.1 && p.MaxSentinels >= 1 && p.ScanLanes >= 1 && p.HeavyMB >= 32 && p.Reason.Length > 0;
            }
        }

        truth("Adaptation : jamais à l'arrêt", alive, "192 situations, toujours au moins une sentinelle et un fichier à la fois");

        // La promesse : mêmes réglages de détection, que le cerveau soit allumé ou non, et pendant un jeu.
        static string Text(ScanOptions o, params string[] except) => string.Join("|", typeof(ScanOptions).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(p => !except.Contains(p.Name)).Select(p => $"{p.Name}={p.GetValue(o)}"));
        var settings = new AppSettings { Sensitivity = Sensitivity.High };
        var on = ScanOptions.FromSettings(settings);
        settings.AdaptationBrain = false;
        truth("Adaptation : la détection ne change pas", Text(on) == Text(ScanOptions.FromSettings(settings)) &&
              Text(on, nameof(ScanOptions.LowPriorityIo)) == Text(on.Quiet(), nameof(ScanOptions.LowPriorityIo)) && on.Quiet().LowPriorityIo && !on.LowPriorityIo,
            "seuils, règles et cerveaux identiques ; seule la priorité du disque baisse pendant un jeu");

        truth("Adaptation : effectif des sentinelles",
            SentinelInstincts.Squad(4, SentinelMode.Meute, weak, 4) == 1 && SentinelInstincts.Squad(2, SentinelMode.Homeostasie, normal, 12) == 2 &&
            SentinelInstincts.Squad(2, SentinelMode.Homeostasie, Plan(Big, risk: true), 12) == 3 && SentinelInstincts.Squad(4, SentinelMode.Homeostasie, null, 12) == 4 &&
            SentinelInstincts.Squad(6, SentinelMode.Personnalise, weak, 8) == 6, "réduit sur un petit PC, un renfort au moment à risque, choix personnel respecté");
        truth("Adaptation : consignes transmises aux sentinelles",
            IpcProtocol.FromElement<SentinelContext>(IpcProtocol.ToElement(new SentinelContext { Plan = game }))?.Plan == game, "aller-retour fidèle");

        Live(truth);
        Lanes(truth);
        Payload(truth);
        Commands(engine, truth);
    }

    /// <summary>Le vrai mesureur, sur ce PC, avec un moment à risque et un plein écran simulés.</summary>
    private static void Live(Action<string, bool, string> truth)
    {
        bool enabled = true;
        var risk = DateTime.MinValue;
        using var monitor = new AdaptationMonitor(() => enabled, () => risk, () => null, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance);
        monitor.Start();
        static bool Wait(Func<bool> condition) => SpinWait.SpinUntil(condition, TimeSpan.FromSeconds(8));

        monitor.Presence(true);
        // Un PC presque à court de mémoire reste « économe » : c'est la bonne réponse aussi.
        bool discreet = Wait(() => monitor.Plan?.Rhythm is Rhythm.Discret or Rhythm.Econome);
        risk = DateTime.UtcNow;
        bool alert = Wait(() => monitor.Plan?.Rhythm == Rhythm.Vigilant);
        risk = DateTime.MinValue;
        monitor.Presence(false);
        bool back = Wait(() => monitor.Plan?.Rhythm is Rhythm.Normal or Rhythm.Soutenu or Rhythm.Econome);
        enabled = false;
        truth("Adaptation : mesures en direct", discreet && alert && back && monitor.Plan is null && monitor.Info is null,
            "plein écran, puis moment à risque, puis retour au calme ; éteint : aucune consigne");
    }

    private static void Lanes(Action<string, bool, string> truth)
    {
        static (int Done, int Most, long MostHeavy) Pass(AdaptationPlan? plan, int files, long size, DiskKind disk)
        {
            var lanes = new ScanLanes(() => plan, 8);
            int done = 0, most = 0, active = 0;
            long heavy = 0, mostHeavy = 0;
            var gate = new object();
            Parallel.For(0, files, new ParallelOptions { MaxDegreeOfParallelism = 8 }, _ =>
            {
                using var pass = lanes.Enter(size, disk, CancellationToken.None);
                lock (gate)
                {
                    (most, mostHeavy) = (Math.Max(most, ++active), Math.Max(mostHeavy, heavy += size));
                }

                Thread.Sleep(4);
                lock (gate)
                {
                    (active, heavy, done) = (active - 1, heavy - size, done + 1);
                }
            });
            return (done, most, mostHeavy);
        }

        const long mb = 1 << 20;
        var two = new AdaptationPlan(Rhythm.Normal, 1, 1, 2, 64, 150, "essai");
        var eight = two with { ScanLanes = 8 };
        var narrow = Pass(two, 40, 1000, DiskKind.Ssd);
        truth("Analyse complète : deux voies sur un petit PC", narrow is { Done: 40, Most: <= 2 }, $"40 fichiers analysés, {narrow.Most} à la fois");
        var large = Pass(eight, 24, 30 * mb, DiskKind.Ssd);
        truth("Analyse complète : gros fichiers limités ensemble", large.Done == 24 && large.MostHeavy <= 64 * mb, $"24 fichiers de 30 Mo, {large.MostHeavy / mb} Mo ouverts au plus");
        truth("Analyse complète : un très gros fichier passe seul", Pass(eight, 4, 500 * mb, DiskKind.Ssd) is { Done: 4, Most: 1 }, "500 Mo, un par un");
        truth("Analyse complète : disque mécanique", Pass(eight, 24, 1000, DiskKind.Mecanique) is { Done: 24, Most: <= 2 }, "deux lectures à la fois au plus");
        truth("Analyse complète : cerveau éteint", Pass(null, 40, 1000, DiskKind.Mecanique).Done == 40, "comme avant");
    }

    /// <summary>Le contenu d'une menace arrive intact à l'agent, sans que le service n'en garde de copie (19/12 : 5 Go).</summary>
    private static void Payload(Action<string, bool, string> truth)
    {
        byte[] content = RandomNumberGenerator.GetBytes(6 * 1024 * 1024 + 7);
        var answer = new TaskCompletionSource<string>();
        using var agent = AgentProcess.Start(Environment.ProcessPath!, new[] { "--agent", "dendra", "--parent", Environment.ProcessId.ToString() }, msg =>
        {
            if (msg.GetProperty("t").GetString() is "result" or "error")
            {
                answer.TrySetResult(msg.TryGetProperty("data", out var d) ? d.GetProperty("sha256").GetString() ?? "" : msg.ToString());
            }
        });
        long before = GC.GetAllocatedBytesForCurrentThread();
        bool sent = agent.SendJob(IpcProtocol.ToElement(new DendraJob { Name = "essai.bin" }), () => new MemoryStream(content, writable: false));
        long cost = GC.GetAllocatedBytesForCurrentThread() - before;
        bool same = answer.Task.Wait(30_000) && answer.Task.Result == Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();
        truth("Mémoire : une menace apprise sans recopies", sent && same && cost < 2 * 1024 * 1024, $"6 Mo transmis intacts à l'agent, {cost / 1024} Ko demandés par le service");
    }

    private static void Commands(ScanEngine engine, Action<string, bool, string> truth)
    {
        static string S(params string[] parts) => string.Concat(parts);
        const string bash = @"C:\Program Files\Git\usr\bin\bash.exe";
        string alloc = S("Virtual", "AllocEx"), thread = S("Create", "RemoteThread"), address = S("GetProc", "Address");
        bool Seen(string image, string command) => CommandLineAnalyzer.Analyze(engine.Rules, image, command, null).Findings.Any(f => f.RuleId == "SCRIPT.SHELLCODE.PS");
        string search = $"bash -c \"grep -n '{alloc}\\|{thread}\\|{address}' src/*.cs\"";
        string attack = $"bash -c \"python -c 'k.{alloc}(h,0,n,12288,64); k.{thread}(h,0,0,k.{address}(m,f),0,0,0)'\"";
        truth("Commande : chercher des noms de fonctions dans du code source", !Seen(bash, search), "aucune alerte (fausse alerte du 19/12)");
        truth("Commande : les appeler, ou passer par PowerShell", Seen(bash, attack) && Seen(bash, search + " | powershell -") &&
              Seen(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", search), "toujours vu");
    }
}
