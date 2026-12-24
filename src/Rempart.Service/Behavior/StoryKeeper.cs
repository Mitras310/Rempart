using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using Rempart.Core.Engine.Story;
using Rempart.Core.Models;
using Rempart.Service.Core;

namespace Rempart.Service.Behavior;

/// <summary>
/// FIL D'ATTAQUE (cerveau « comportement ») : relie les indices de tous les boucliers à la famille de processus qui les a
/// produits, et réagit quand une même famille enchaîne plusieurs étapes d'attaque — même si chaque indice, seul, restait
/// sous le seuil. Tout passe par une file unique : jamais de travail ni d'attente sur le fil des événements du noyau.
/// </summary>
public sealed class StoryKeeper : IDisposable
{
    public const string Threat = "Rempart:Behavior/AttackChain";

    private readonly ProtectionEngine _engine;
    private readonly ILogger _log;
    private readonly StoryBook _book;
    private readonly BlockingCollection<Action> _queue = new(new ConcurrentQueue<Action>(), 50_000);
    private readonly Thread _worker;
    private long _dropped;

    public StoryKeeper(ProtectionEngine engine)
    {
        _engine = engine;
        _log = engine.LoggerFactory.CreateLogger<StoryKeeper>();
        _book = new StoryBook(IsBoundary, isWindowsTool: IsWindowsTool);
        _worker = new Thread(Work) { IsBackground = true, Name = "Rempart Fil d'attaque", Priority = ThreadPriority.BelowNormal };
        _worker.Start();
    }

    private bool Enabled => _engine.Settings.AttackStory && _engine.ProcessShield.IsRunning;

    public void Dispose() => _queue.CompleteAdding();

    // ------------------------------------------------------------------ Entrées (rapides : une mise en file)

    /// <summary>Processus déjà en cours au démarrage de la protection.</summary>
    public void Seed()
    {
        if (!_engine.Settings.AttackStory)
        {
            return;
        }

        foreach (var rec in _engine.Processes.All.ToList())
        {
            Post(() => _book.Launch(rec.Pid, rec.ParentPid, rec.ImagePath, rec.StartUtc, rec.CommandLine));
        }
    }

    public void OnLaunch(int pid, int parentPid, string image, DateTime startUtc)
    {
        if (Enabled)
        {
            Post(() => _book.Launch(pid, parentPid, image, startUtc, null));
        }
    }

    public void OnExit(int pid)
    {
        if (Enabled)
        {
            Post(() => _book.Exit(pid));
        }
    }

    /// <summary>Lancement analysé : ligne de commande, question posée au PC, programme inconnu.</summary>
    public void OnLaunchAnalyzed(ProcessRecord rec, CommandLineAnalysis? cmd, ScanResult? image)
    {
        if (!Enabled || _engine.Exclusions.IsProcessExcluded(rec.ImagePath))
        {
            return;
        }

        var now = DateTime.UtcNow;
        string? commandLine = rec.CommandLine;
        Post(() =>
        {
            // La ligne de commande est connue maintenant : la racine éventuelle sait si c'est un terminal ouvert à la main.
            Judge(_book.Launch(rec.Pid, rec.ParentPid, rec.ImagePath, rec.StartUtc, commandLine));
            foreach (var fact in StoryStages.FromLaunch(now, rec.Pid, rec.ImagePath, commandLine, cmd, image))
            {
                Judge(_book.Add(fact));
            }
        });
    }

    /// <summary>Menace signalée par un bouclier (quel que soit son score : les plus faibles comptent dans l'histoire).</summary>
    public void OnThreat(ProcessRecord proc, int score, string threatName, ThreatCategory category, string reason)
    {
        if (!Enabled || threatName == Threat || score <= 0)
        {
            return;
        }

        AddFact(proc, StoryStages.Of(threatName, category), score, threatName, reason, filed: true);
    }

    /// <summary>Indice faible noté « sous surveillance » (transfert de fichiers par un script…).</summary>
    public void OnTrace(int pid, string name, ThreatFinding finding)
    {
        if (!Enabled || pid <= 4 || finding.Score <= 0)
        {
            return;
        }

        var stage = StoryStages.Of(finding.RuleId + " " + finding.Name, finding.Category);
        var now = DateTime.UtcNow;
        Post(() => Judge(_book.Add(new StoryFact(now, pid, name, stage, finding.Score, finding.Name, $"{name} : {finding.Description}"))));
    }

    /// <summary>
    /// Nouvelle inscription au démarrage de Windows. Rattachée au programme qui l'a écrite, ou — s'il est inconnu — au
    /// programme inscrit s'il tourne en ce moment : un programme qui s'inscrit lui-même au démarrage.
    /// </summary>
    public void OnAutoStart(ProcessRecord? writer, string? target, int score, string what)
    {
        if (!Enabled)
        {
            return;
        }

        int weight = Math.Clamp(score, 10, 100);
        // Le service Windows Installer écrit les inscriptions de TOUS les paquets : le maillon revient au programme inscrit.
        bool installer = writer is not null && _engine.Processes.IsInstallerService(writer);
        if (writer is not null && writer.Pid > 4 && !installer && !_engine.Processes.IsProven(writer))
        {
            AddFact(writer, AttackStage.Persistence, weight, "AUTOSTART|" + (target ?? what), $"{writer.Name} : {what}");
            return;
        }

        if ((writer is null || installer) && target is not null && File.Exists(target))
        {
            foreach (var self in _engine.Processes.ByImage(target).Where(p => !_engine.Processes.IsProven(p)).Take(4))
            {
                AddFact(self, AttackStage.Persistence, Math.Max(weight, 30), "AUTOSTART|" + target,
                    installer ? $"{self.Name} a été inscrit au démarrage de Windows par l'installateur" : $"{self.Name} s'est inscrit lui-même au démarrage de Windows");
            }
        }
    }

    /// <param name="filed">Geste que le dossier d'enquête du programme a déjà noté.</param>
    private void AddFact(ProcessRecord proc, AttackStage stage, int weight, string key, string text, bool filed = false)
    {
        if (proc.Pid <= 4 || _engine.Exclusions.IsProcessExcluded(proc.ImagePath))
        {
            return;
        }

        var now = DateTime.UtcNow;
        string? commandLine = proc.CommandLine;
        Post(() =>
        {
            if (!string.IsNullOrEmpty(commandLine))
            {
                // Commande déjà lue ailleurs (pilote) alors que le lancement, jugé sain, n'a pas été réanalysé.
                Judge(_book.Launch(proc.Pid, proc.ParentPid, proc.ImagePath, proc.StartUtc, commandLine));
            }

            Judge(_book.Add(new StoryFact(now, proc.Pid, proc.Name, stage, weight, key, text) { Filed = filed }));
        });
    }

    // ------------------------------------------------------------------ Jugement et réponse

    private void Judge(StoryVerdict? verdict)
    {
        if (verdict is null)
        {
            return;
        }

        var (malicious, suspicious) = _engine.Settings.Thresholds;
        var (level, score) = StoryJudge.Decide(verdict, malicious, suspicious);
        var story = verdict.Story;

        // Rien de plus que ce que les boucliers ont déjà jugé, ou ce niveau a déjà été signalé pour cette famille.
        if (level == 0 || level <= story.ActedLevel)
        {
            return;
        }

        story.ActedLevel = level;
        var stage = verdict.Stages.Count > 0 ? verdict.Stages[0].Stage : AttackStage.Execution;
        var category = stage switch
        {
            AttackStage.Credentials => ThreatCategory.Infostealer,
            AttackStage.Impact => ThreatCategory.Ransomware,
            AttackStage.Persistence => ThreatCategory.Persistence,
            AttackStage.Evasion => ThreatCategory.Evasion,
            AttackStage.Injection => ThreatCategory.Injector,
            AttackStage.Control => ThreatCategory.Backdoor,
            AttackStage.Delivery => ThreatCategory.Downloader,
            _ => ThreatCategory.Trojan
        };

        _log.LogWarning("Fil d'attaque {Score}/100 ({Level}) : {Narrative}", score, level == 2 ? "arrêt" : "alerte", verdict.Narrative);
        var shield = _engine.ProcessShield;
        // Terminal ouvert à la main : c'est le programme lancé depuis lui qui est en cause, pas la fenêtre de l'utilisateur.
        var family = _book.Family(story).Where(pid => !(story.Interactive && pid == story.RootPid))
            .Select(pid => _engine.Processes.GetRecent(pid)).Where(p => p is { Handled: false }).Cast<ProcessRecord>().ToList();
        if (level == 2)
        {
            // Toute la famille : un enfant arrêté ne suffit pas si le programme qui l'a lancé continue.
            foreach (var proc in family.OrderBy(p => p.StartUtc))
            {
                bool known = _engine.Processes.GetTrust(proc).Level is TrustLevel.Microsoft or TrustLevel.Signed;
                _engine.Response.HandleProcessThreat(proc, score, Threat, category, verdict.Narrative, shield,
                    quarantineImage: !known && !ProcessTracker.IsAbusable(proc.ImagePath), suspendOnSuspicious: true,
                    news: StoryJudge.Beyond(story, proc.Pid));
            }

            return;
        }

        // Alerte : le dernier acteur de l'histoire est mis en pause et l'utilisateur décide, récit à l'appui.
        var latest = story.MemberPids.Where(pid => !(story.Interactive && pid == story.RootPid))
            .Select(pid => _engine.Processes.GetRecent(pid)).Where(p => p is { Handled: false })
            .Cast<ProcessRecord>().OrderByDescending(p => p.StartUtc).FirstOrDefault() ?? family.FirstOrDefault();
        if (latest is not null)
        {
            _engine.Response.HandleProcessThreat(latest, score, Threat, category, verdict.Narrative, shield, quarantineImage: false,
                suspendOnSuspicious: true, news: StoryJudge.Beyond(story, latest.Pid), accomplices: family);
        }
    }

    // ------------------------------------------------------------------ Outils

    /// <summary>Programme de confiance (signé, non détournable), système ou invérifiable : il ne fait partie d'aucune histoire.</summary>
    /// <summary>Outil signé Microsoft : ce qu'il fait sans fichier à exécuter appartient au programme qui l'a lancé.</summary>
    private bool IsWindowsTool(StoryBook.Node node)
    {
        if (string.IsNullOrEmpty(node.Image) || !node.Image.Contains('\\'))
        {
            return true;
        }

        try
        {
            return _engine.Trust.Verify(node.Image).Level == TrustLevel.Microsoft;
        }
        catch
        {
            return true;
        }
    }

    private bool IsBoundary(StoryBook.Node node)
    {
        if (node.Pid <= 4 || node.Pid == Environment.ProcessId || Agents.AgentSupervisor.IsAgent(node.Pid) ||
            string.IsNullOrEmpty(node.Image) || !node.Image.Contains('\\'))
        {
            return true;
        }

        if (ProcessTracker.IsAbusable(node.Image))
        {
            return false;
        }

        try
        {
            // Signé par un inconnu et nouveau ici : il a sa place dans l'histoire (certificat volé, société écran).
            var trust = _engine.Trust.Verify(node.Image);
            return trust.Level == TrustLevel.Microsoft || trust.Level == TrustLevel.Signed &&
                !(_engine.Processes.GetRecent(node.Pid) is { } rec ? _engine.Processes.IsUnprovenSigner(rec)
                    : Rempart.Core.Engine.EstablishedPublishers.IsUnproven(trust.Level, trust.Signer, node.Image, habitual: false));
        }
        catch
        {
            return true;
        }
    }

    private void Post(Action job)
    {
        if (!_queue.IsAddingCompleted && !_queue.TryAdd(job))
        {
            Interlocked.Increment(ref _dropped);
        }
    }

    private void Work()
    {
        foreach (var job in _queue.GetConsumingEnumerable())
        {
            try
            {
                job();
            }
            catch (Exception ex)
            {
                _log.LogDebug(ex, "Fil d'attaque : indice ignoré");
            }
        }
    }
}
