using System.Diagnostics;
using Rempart.Core.Engine.Investigation;
using Rempart.Core.Engine.Story;
using Rempart.Core.Models;
using Rempart.Service.Behavior;
using Rempart.Service.Core;
using Rempart.Service.Etw;
using Rempart.Service.Native;

namespace Rempart.Service.Cli;

/// <summary>
/// Un suspect est mis en pause avec tout ce qu'il a lancé, un indice compte une seule fois, une seule question est posée. Les essais
/// complets (--family-check) mettent vraiment en pause des commandes inoffensives, lancées par l'essai et refermées par lui.
/// </summary>
internal static class FamilyPauseTests
{
    private static readonly string Cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");

    /// <summary>Règles seules, pour l'auto-test : rien n'est lancé ni mis en pause.</summary>
    public static void Run(Action<string, bool, string> truth)
    {
        // Heure des lancements vus par le noyau.
        var now = new DateTime(2026, 12, 24, 13, 4, 45, DateTimeKind.Utc);
        truth("Horloge du noyau décalée : l'heure de réception fait foi", KernelProcessTrace.EventUtc(now.AddSeconds(-13), now) == now &&
            KernelProcessTrace.EventUtc(now.AddSeconds(13), now) == now && KernelProcessTrace.EventUtc(now.AddSeconds(-1), now) == now.AddSeconds(-1), "13 s d'écart, vu en VM");

        // Fil d'attaque : le lancement est déjà au dossier du programme, le geste de son enfant ne l'est pas.
        const string App = @"C:\Users\u\Downloads\facture.exe";
        var book = new StoryBook(n => n.Pid == 50, () => now);
        book.Launch(50, 4, @"C:\Windows\explorer.exe", now, null);
        book.Launch(100, 50, App, now, $"\"{App}\"");
        book.Launch(101, 100, Cmd, now, "cmd.exe /c essai");
        StoryFact Of(int pid, AttackStage stage, int weight, string key, bool filed) => new(now, pid, "essai", stage, weight, key, key) { Filed = filed };
        book.Add(Of(100, AttackStage.Origin, 50, "ORIGIN", true));
        var alone = book.Add(Of(100, AttackStage.Evasion, 40, "règle", true));
        truth("Indices du lancement : déjà au dossier, jamais recomptés", alone is { Score: 70 } && StoryJudge.Beyond(alone.Story, 100) == 0, $"histoire {alone?.Score}/100, rien de neuf");
        var trace = book.Add(Of(100, AttackStage.Delivery, 30, "transfert", false));
        truth("Indice qu'aucun bouclier n'avait rangé : compté", trace is not null && StoryJudge.Beyond(trace.Story, 100) == 30, "un transfert de fichiers");
        var child = book.Add(Of(101, AttackStage.Persistence, 40, "démarrage", true));
        truth("Geste de sa famille : compté", child is not null && StoryJudge.Beyond(child.Story, 100) == 55, "ce que son enfant a fait est nouveau pour lui");

        string console = Path.Combine(Environment.SystemDirectory, "conhost.exe");
        truth("Fenêtre de console de Windows : pas un complice", FamilyPause.IsConsoleWindow(console, @"\??\C:\WINDOWS\system32\conhost.exe 0x4") &&
            FamilyPause.IsConsoleWindow(console, @"\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1") && !FamilyPause.IsConsoleWindow(console, "conhost.exe --headless essai.exe") &&
            !FamilyPause.IsConsoleWindow(@"C:\Users\u\conhost.exe", "conhost.exe 0x4") && !FamilyPause.IsConsoleWindow(console, null), "sauf si elle lance autre chose");

        // Une seule question par programme, complétée au besoin.
        var alerts = new AlertManager();
        int raised = 0;
        alerts.Raised += _ => raised++;
        PendingAlert Ask(string threat, int score) => new() { Kind = AlertKind.SuspendedProcess, Pid = 100, Path = App, ThreatName = threat, Score = score, Detail = "Premier avis." };
        var first = alerts.Raise(Ask("Essai/A", 55));
        first.CreatedUtc = DateTime.UtcNow.AddMinutes(-30);
        alerts.Complete(first, 79, " Autre indice : deuxième avis.");
        alerts.Complete(first, 60, " Autre indice : deuxième avis.");
        var same = alerts.Raise(Ask("Essai/B", 79));
        var shown = alerts.List();
        truth("Une seule question par programme en pause, même longtemps après", raised == 1 && same.Id == first.Id && shown.Count == 1, $"{raised} question(s)");
        truth("Question complétée sans répétition", shown[0] is { Score: 79, Detail: "Premier avis. Autre indice : deuxième avis." }, shown[0].Detail ?? "");
        for (int i = 0; i < 6; i++)
        {
            alerts.Complete(first, 10, $" Ajout {i}.");
        }

        truth("Question toujours lisible", alerts.List()[0].Additions == 3 && !alerts.Complete(first, 90, " Ajout de trop."), "trois ajouts au plus, le reste n'est pas autorisé par la réponse");
    }

    public static int Check()
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        int failures = 0;
        void Truth(string name, bool ok, string detail)
        {
            failures += ok ? 0 : 1;
            Console.WriteLine($"  {(ok ? "RÉUSSI" : "ÉCHEC ")} {name} → {detail}");
        }

        Run(Truth);
        using var engine = new ProtectionEngine(Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance);
        var settings = engine.Settings; // en mémoire seulement, jamais enregistré ; aucun réseau coupé pour de vrai
        (settings.ResponseMode, settings.Sensitivity, settings.AutoBlockNetworkOnThreat, settings.NetworkBrain) = (ResponseMode.Automatic, Sensitivity.Standard, false, false);
        engine.Alerts.ProcessGoneWhilePaused += engine.ReportClosedWhilePaused;
        var events = new List<Rempart.Core.Models.ActivityEvent>();
        engine.Activity.Published += e => { lock (events) { events.Add(e); } };
        var started = new List<int>();
        const string Threat = "Rempart:Essai/Pause";

        static bool Frozen(ProcessRecord p) => ProcessNative.CountSuspendedThreads(p.Pid) is { Total: > 0 } t && t.Suspended == t.Total;
        static bool Moving(ProcessRecord p) => ProcessNative.CountSuspendedThreads(p.Pid) is { Total: > 0, Suspended: 0 };
        ActionTaken Judge(ProcessRecord p, string threat, string why, int score = 60, int? news = null) =>
            engine.Response.HandleProcessThreat(p, score, threat, ThreatCategory.Trojan, why, engine.ProcessShield, quarantineImage: false, suspendOnSuspicious: true, news: news);

        // Un lanceur, la commande qu'il lance, et l'outil de Windows que celle-ci lance : tous attendent une minute, sans rien faire.
        (ProcessRecord Head, ProcessRecord Child, ProcessRecord Tool)? Trio()
        {
            using var p = Process.Start(new ProcessStartInfo(Cmd, "/c \"cmd.exe /c \"ping -n 60 127.0.0.1 >nul\" & rem\"") { CreateNoWindow = true, UseShellExecute = false });
            if (p is null)
            {
                return null;
            }

            var head = engine.Processes.OnStart(p.Id, Environment.ProcessId, Cmd, DateTime.UtcNow);
            head.CommandLine = "cmd.exe /c essai";
            for (int i = 0; i < 80; i++)
            {
                Thread.Sleep(50);
                var family = engine.Processes.Family(head, ask: true);
                if (family.FirstOrDefault(f => f.Name.Equals("cmd.exe", StringComparison.OrdinalIgnoreCase)) is { } child &&
                    family.FirstOrDefault(f => f.Name.Equals("ping.exe", StringComparison.OrdinalIgnoreCase)) is { } tool)
                {
                    started.AddRange([head.Pid, child.Pid, tool.Pid]);
                    return (head, child, tool);
                }
            }

            started.Add(p.Id);
            return null;
        }

        void Close(ProcessRecord p)
        {
            ProcessNative.Terminate(p.Pid);
            ProcessNative.WaitForExit(p.Pid, 3000);
            engine.Processes.OnStop(p.Pid);
        }

        try
        {
            if (Trio() is not { } a || Trio() is not { } b || Trio() is not { } c || Trio() is not { } d)
            {
                Truth("Commandes d'essai lancées", false, "");
                return 1;
            }

            // 1. La famille est gelée avec le suspect.
            var action = Judge(a.Head, Threat, "Premier avis.");
            Truth("Suspect en pause avec ce qu'il a lancé", action == ActionTaken.Suspended && Frozen(a.Head) && Frozen(a.Child), $"{action}, {a.Head.Companions.Count} complice gelé");
            Truth("Programme de Windows laissé libre", Moving(a.Tool), a.Tool.Name);
            Truth("Une question, qui nomme les programmes gelés", engine.Alerts.List() is [{ } q] && q.Pid == a.Head.Pid && q.Detail?.Contains("En pause avec lui : cmd.exe.") == true,
                engine.Alerts.List().FirstOrDefault()?.Detail ?? "aucune");

            // 2. D'autres cerveaux parlent ensuite.
            Judge(a.Head, Threat + "2", "Deuxième avis.", 70);
            Judge(a.Head, Threat + "2", "Deuxième avis.", 70);
            Judge(a.Head, Threat, "Premier avis.");
            Truth("Deuxième cerveau : même question, complétée", engine.Alerts.List() is [{ Score: 70 } r] && r.Detail?.Contains("Autre indice : Deuxième avis.") == true, "");
            int told = events.Count(e => e.Pid == a.Head.Pid);
            Truth("Activité : une pause et un indice de plus, sans répétition", told == 2, $"{told} ligne(s)");
            var held = Judge(a.Child, Threat + "3", "Avis sur le complice.");
            Truth("Complice jugé suspect à son tour : sa question attend", held == ActionTaken.Logged && engine.Alerts.List().Count == 1 && Frozen(a.Child), "aucune question de plus");

            // 3. L'utilisateur autorise le premier : le complice suspect reste figé, et sa question arrive.
            engine.Response.ResolveAlert(engine.Alerts.List()[0].Id, "resume");
            Truth("Programme autorisé : il repart", Moving(a.Head) && a.Head.AllowedThreats.Count == 2, "sa réponse vaut pour les deux avis");
            Truth("Complice suspect : toujours figé, question posée", Frozen(a.Child) && engine.Alerts.List() is [{ } s] && s.Pid == a.Child.Pid, "");
            engine.Response.ResolveAlert(engine.Alerts.List()[0].Id, "resume");
            Truth("Complice autorisé : il repart du premier coup", Moving(a.Child) && engine.Alerts.List().Count == 0, "");

            // 4. Famille entière libérée d'une seule réponse.
            Judge(b.Head, Threat, "Premier avis.");
            bool both = Frozen(b.Head) && Frozen(b.Child);
            engine.Response.ResolveAlert(engine.Alerts.List()[0].Id, "ignore");
            Truth("Alerte ignorée : toute la famille repart", both && Moving(b.Head) && Moving(b.Child) && b.Child.FrozenWith is null, "");

            // 5. Le suspect se ferme avant la réponse : la question passe à son complice.
            Judge(b.Head, Threat + "4", "Nouvel avis.");
            Close(b.Head);
            engine.Alerts.RemoveForPid(b.Head.Pid, processExited: true);
            Truth("Suspect fermé : la question passe à son complice", Frozen(b.Child) && engine.Alerts.List() is [{ } t] && t.Pid == b.Child.Pid, engine.Alerts.List().FirstOrDefault()?.Detail ?? "aucune");
            engine.Response.ResolveAlert(engine.Alerts.List()[0].Id, "resume");
            Truth("Puis il repart", Moving(b.Child), "");

            // 6. L'utilisateur arrête : toute la famille s'arrête.
            Judge(c.Head, Threat, "Premier avis.");
            engine.Response.ResolveAlert(engine.Alerts.List()[0].Id, "terminate");
            Truth("Arrêté : son complice aussi", ProcessNative.WaitForExit(c.Head.Pid, 3000) && ProcessNative.WaitForExit(c.Child.Pid, 3000) && engine.Alerts.List().Count == 0, "");

            // 7. Le service s'arrête : personne ne reste gelé sans question, sauf le suspect.
            Judge(d.Head, Threat, "Premier avis.");
            engine.Response.Family.ReleaseAll();
            Truth("Arrêt de Rempart : le suspect reste figé, pas les autres", Frozen(d.Head) && Moving(d.Child), "");
            engine.Response.ResolveAlert(engine.Alerts.List()[0].Id, "resume");

            // 8. Débloqué dans « Menaces bloquées », sans passer par la question : il repart aussi.
            Judge(d.Head, Threat + "5", "Nouvel avis.");
            bool frozen = Frozen(d.Head) && Frozen(d.Child);
            int back = engine.Response.ReleaseApproved(Cmd.ToUpperInvariant());
            Truth("Débloqué dans la liste : il repart, sa question est répondue", frozen && back == 1 && Moving(d.Head) && Moving(d.Child) && engine.Alerts.List().Count == 0, $"{back} reparti");
            Truth("Rien d'autre à relancer", engine.Response.ReleaseApproved(Cmd) == 0, "");

            // 9. Un même indice ne condamne pas deux fois ; un indice nouveau, si.
            settings.ResponseMode = ResponseMode.AuditOnly;
            ProcessRecord Suspect(int pid) => new()
            {
                Pid = pid, ImagePath = Cmd, CommandLine = "cmd.exe /c essai",
                Case = new CaseFile("essai.dll", null, running: true).Add(Lens.Execution, 45, "lancement étrange").Add(Lens.Origin, 15, "venu d'Internet")
            };
            var (echo, news) = (Suspect(3_998_000), Suspect(3_998_004));
            Judge(echo, StoryKeeper.Threat, "Récit du seul lancement.", 55, news: 0);
            Judge(news, StoryKeeper.Threat, "Récit avec un geste nouveau.", 55, news: 55);
            string Title(ProcessRecord p) => events.LastOrDefault(e => e.Pid == p.Pid)?.Title ?? "rien";
            Truth("Récit du seul lancement : pas un second témoin", Title(echo).StartsWith("Comportement suspect", StringComparison.Ordinal), Title(echo));
            Truth("Geste nouveau : second témoin, arrêt demandé", Title(news).StartsWith("Comportement malveillant", StringComparison.Ordinal), Title(news));
        }
        finally
        {
            foreach (int pid in started)
            {
                ProcessNative.Terminate(pid); // seulement ce que l'essai a lancé
            }
        }

        Console.WriteLine(failures == 0 ? "Tout est conforme." : $"{failures} échec(s).");
        return failures == 0 ? 0 : 1;
    }
}
