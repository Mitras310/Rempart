using System.Collections.Concurrent;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Extensions.Logging;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Investigation;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Core;
using Rempart.Service.Etw;
using Rempart.Service.Native;

namespace Rempart.Service.Shields;

/// <summary>
/// Contrôle des processus :
/// • blocage au lancement : chaque nouveau programme inconnu est suspendu le temps d'être analysé (image + ligne de commande) ;
/// • détection des filiations anormales et des usurpations de processus système ;
/// • détection de l'injection de code (création de threads distants) ;
/// • autodéfense (tentative d'arrêt du service Rempart).
/// </summary>
public sealed partial class ProcessShield : ShieldBase
{
    private const string Owner = "process";
    private readonly BlockingCollection<Action> _work = new(new ConcurrentQueue<Action>(), 10_000);
    private readonly List<Thread> _workers = new();
    private readonly string _system32 = Environment.SystemDirectory.TrimEnd('\\') + "\\";
    private readonly string _sysWow64 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SysWOW64") + "\\";
    private CancellationTokenSource? _cts;
    private Timer? _poll;
    private Timer? _prune;
    private Timer? _holdWatch;
    private HashSet<int> _knownPids = new();

    /// <summary>Programmes en pause de lancement (PID → enregistrement), surveillés par <see cref="ReleaseOverdueHolds"/>.</summary>
    private readonly ConcurrentDictionary<int, ProcessRecord> _holds = new();

    /// <summary>Durée maximale d'une pause de lancement : au-delà, le programme reprend (l'analyse continue en arrière-plan).</summary>
    private static readonly TimeSpan MaxLaunchHold = TimeSpan.FromSeconds(8);

    /// <summary>Pause posée dès la fin de la création d'un lancement suspect que le pilote a laissé passer.</summary>
    private sealed class EarlyHold
    {
        public readonly ManualResetEventSlim Done = new(false);
        public readonly DateTime CreatedUtc = DateTime.UtcNow;
        public bool Finished;
        public bool Abandoned;
        public bool Suspended;
        public DateTime AtUtc;
        public string Image = "";
        public string? CommandLine;
        public int Score;
        public string? Threat;
    }

    /// <summary>
    /// Lancements suspects autorisés par le pilote, mis en pause dès que Windows a fini de les créer (PID → pause). Le chemin
    /// ETW habituel les reprend à son arrivée ; sans lui, un programme bref (reg, cmd, wmic : quelques dizaines de
    /// millisecondes) avait fini avant l'événement de démarrage et disparaissait sans analyse ni trace.
    /// </summary>
    private readonly ConcurrentDictionary<int, EarlyHold> _earlyHolds = new();

    /// <summary>Lancements dont le chemin ETW attend la réponse du pilote avant de continuer (il adoptera la pause dès la création).</summary>
    private readonly ConcurrentDictionary<int, byte> _awaitingVerdict = new();
    private bool _usingEtw;
    private Behavior.BehaviorJudge? _judge;

    public ProcessShield(ProtectionEngine engine) : base(engine)
    {
    }

    public override string Id => ShieldIds.Process;
    public override string Name => "Contrôle des processus";
    public override string Description => "Met en pause chaque programme inconnu au lancement, le temps de l'analyser. Bloque injections et usurpations.";

    protected override void OnStart()
    {
        _cts = new CancellationTokenSource();
        // Assez d'ouvriers pour qu'une rafale de lancements (installation, mise à jour) ne fasse pas attendre les suivants.
        for (int i = 0; i < Math.Clamp(Environment.ProcessorCount, 4, 8); i++)
        {
            var t = new Thread(WorkerLoop) { IsBackground = true, Name = $"Rempart Process #{i}" };
            t.Start();
            _workers.Add(t);
        }

        _judge = new Behavior.BehaviorJudge(Engine, this, Log);
        Engine.Stories.Seed(); // processus déjà lancés : leurs enfants rejoindront leur famille
        _holdWatch = new Timer(_ => ReleaseOverdueHolds(), null, 1000, 1000);
        _usingEtw = Engine.Etw.IsRunning;
        if (_usingEtw)
        {
            // 0x10 = PROCESS, 0x20 = THREAD ; 1 = ProcessStart, 2 = ProcessStop, 3 = ThreadStart
            Engine.Etw.Subscribe(Owner, EtwHub.KernelProcess, 0x10 | 0x20, new[] { 1, 2, 3 }, OnKernelProcess);
            // 2 = TerminateProcess (autodéfense), 5 = ouverture d'un processus (droits demandés)
            Engine.Etw.Subscribe(Owner, EtwHub.KernelAudit, ulong.MaxValue, new[] { 2, 5 }, OnKernelAudit);
            // Filet de sécurité : un lancement que la session principale n'a pas signalé (événement perdu) est repris d'après
            // la session du noyau. Avec le pilote, il voyait de toute façon chaque lancement ; sans lui, rien ne doit échapper.
            Engine.KernelProcesses.Launched += OnKernelLaunch;
            SetStatus(ShieldStatus.Active, Engine.Settings.LaunchBlocking
                ? "Actif — blocage au lancement (ETW noyau)"
                : "Actif — surveillance (blocage au lancement désactivé)");
        }
        else
        {
            _knownPids = ProcessNative.Snapshot().Select(p => p.Pid).ToHashSet();
            _poll = new Timer(_ => PollProcesses(), null, 1000, 1000);
            SetStatus(ShieldStatus.Degraded, "Mode dégradé — détection par sondage (installez le service pour le blocage au lancement)");
        }

        _prune = new Timer(_ => PruneDead(), null, 30_000, 30_000);
    }

    protected override void OnStop()
    {
        Engine.Etw.Unsubscribe(Owner);
        Engine.KernelProcesses.Launched -= OnKernelLaunch;
        _poll?.Dispose();
        _prune?.Dispose();
        _holdWatch?.Dispose();
        foreach (var held in _holds.Keys.ToList())
        {
            ReleaseHold(held, "arrêt du bouclier");
        }

        foreach (var pid in _earlyHolds.Keys.ToList())
        {
            ReleaseEarlyHold(pid, "arrêt du bouclier", publish: false);
        }

        _cts?.Cancel();
        foreach (var t in _workers)
        {
            t.Join(TimeSpan.FromSeconds(2));
        }

        _workers.Clear();
        while (_work.TryTake(out _))
        {
        }

        _judge?.Dispose();
        _judge = null;
    }

    protected override void OnSettingsChanged()
    {
        RefreshStatus();
    }

    /// <summary>Met à jour le statut affiché (pilote noyau connecté ou non, blocage au lancement actif ou non).</summary>
    public void RefreshStatus()
    {
        if (!IsRunning)
        {
            return;
        }

        if (Engine.Driver?.Connected == true && Engine.Settings.LaunchBlocking && Engine.Settings.ResponseMode == ResponseMode.Automatic)
        {
            SetStatus(ShieldStatus.Active, "Actif — blocage AVANT démarrage (pilote noyau)");
        }
        else if (_usingEtw)
        {
            SetStatus(ShieldStatus.Active, Engine.Settings.LaunchBlocking
                ? "Actif — blocage au lancement (ETW noyau)"
                : "Actif — surveillance (blocage au lancement désactivé)");
        }
    }

    // ------------------------------------------------------------------ Verdict avant démarrage (pilote noyau)

    /// <summary>
    /// Appelé par le pilote noyau pendant la création d'un processus, avant sa première instruction (délai maximal
    /// de 4 s, au-delà le processus démarre). Même analyse que le blocage au lancement : image + ligne de commande.
    /// Retourne false pour refuser la création. Les cas seulement suspects sont autorisés ici puis traités par le
    /// chemin habituel (pause + décision de l'utilisateur), qui exige un processus existant.
    /// </summary>
    public bool EvaluateBeforeLaunch(Driver.LaunchRequest request)
    {
        var settings = Engine.Settings;
        if (!IsRunning || !settings.LaunchBlocking || settings.ResponseMode != ResponseMode.Automatic)
        {
            return true;
        }

        string image = NtPathConverter.ToDosPath(request.ImagePath);
        if (string.IsNullOrEmpty(image) || Engine.Exclusions.IsProcessExcluded(image))
        {
            return true;
        }

        CountEvent();

        // D'où vient la demande ? Un programme non approuvé qui lance un programme depuis du code caché en mémoire.
        Behavior.BehaviorJudge.LaunchJudgement? requester = null;
        try
        {
            requester = _judge?.JudgeLaunchRequester(request.CreatingProcessId, request.CreatingThreadId, image);
        }
        catch (Exception ex)
        {
            Log.LogDebug(ex, "Examen du programme demandeur impossible");
        }
        if (requester is { Deny: true })
        {
            Log.LogWarning("Lancement refusé avant démarrage : {Image} (demandé par {Requester}, {Threat})", image, requester.RequesterName,
                Behavior.BehaviorJudge.ThreatHiddenCode);
            Engine.Driver?.RecordPreLaunch(request.ProcessId, requester.Score, blocked: true);
            CountThreat();
            Engine.RecordThreat();
            string blockedName = Path.GetFileName(image);
            Engine.Activity.Publish(new ActivityEvent
            {
                Kind = ActivityKind.Detection,
                Severity = Severity.Critical,
                Title = $"Lancement bloqué avant démarrage : {blockedName} (demandé par {requester.RequesterName})",
                Detail = $"{Behavior.BehaviorJudge.ThreatHiddenCode} — {requester.Reason} {blockedName} n'a exécuté aucune instruction.",
                ProcessName = requester.RequesterName,
                Pid = request.CreatingProcessId,
                Path = Engine.Processes.Get(request.CreatingProcessId)?.ImagePath,
                ShieldId = Id,
                Action = ActionTaken.Blocked,
                ThreatName = Behavior.BehaviorJudge.ThreatHiddenCode,
                Score = requester.Score
            });
            Engine.BroadcastDetection(Behavior.BehaviorJudge.ThreatHiddenCode, requester.RequesterName, "Lancement refusé");
            return false;
        }

        var creator = Engine.Processes.Get(request.CreatingProcessId) ?? Engine.Processes.Get(request.ParentProcessId);
        string? parentImage = Engine.Processes.Get(request.CreatingProcessId)?.ImagePath ?? Engine.Processes.Get(request.ParentProcessId)?.ImagePath;
        ScanResult? scan = ScanImage(image);
        var cmd = AnalyzeCommand(image, request.CommandLine, parentImage, scan, creator?.CommandLine);

        var (malicious, suspicious) = settings.Thresholds;
        int imageScore = scan?.Score ?? 0;
        int total = Math.Min(100, imageScore + cmd.Score);
        bool imageMalicious = scan is { Verdict: Verdict.Malicious };
        if (!imageMalicious && total < malicious)
        {
            Engine.Driver?.RecordPreLaunch(request.ProcessId, total, blocked: false, cmd.ThreatName ?? scan?.ThreatName, request.CommandLine);
            if (total < suspicious)
            {
                PublishTrace(cmd, image, request.ProcessId, request.CommandLine, parentImage, scan);
            }
            else
            {
                // Suspect sans être malveillant : il démarre, mais en pause dès la fin de sa création, le temps de décider.
                HoldRightAfterCreation(request, image, total, cmd.ThreatName ?? scan?.ThreatName);
            }

            return true;
        }

        string threat = imageMalicious ? scan!.ThreatName ?? "Rempart:Heur/Malicious"
            : cmd.Score >= imageScore ? cmd.ThreatName ?? scan?.ThreatName ?? "Rempart:Behavior/Malicious"
            : scan?.ThreatName ?? cmd.ThreatName ?? "Rempart:Behavior/Malicious";

        // Garde-fou anti-boucle : un programme Windows bloqué à répétition pour la même raison n'est plus bloqué d'office ;
        // il démarre et le chemin habituel le met en pause en demandant votre décision.
        if (scan?.Trust == TrustLevel.Microsoft && !threat.Contains("Lsass", StringComparison.OrdinalIgnoreCase) &&
            !Engine.Response.TryRecordSystemBlock(image, threat))
        {
            Engine.Driver?.RecordPreLaunch(request.ProcessId, Math.Min(total, malicious - 1), blocked: false, threat, request.CommandLine);
            // Jamais un passage silencieux : le programme est mis en pause dès sa création et traité par le chemin habituel.
            Log.LogInformation("Lancement autorisé par le garde-fou anti-boucle (déjà bloqué 2 fois) : {Image} ({Threat}) — mis en pause pour analyse",
                image, threat);
            HoldRightAfterCreation(request, image, total, threat);
            return true;
        }

        Engine.Driver?.RecordPreLaunch(request.ProcessId, total, blocked: true);
        CountThreat();
        string name = Path.GetFileName(image);
        // Trace aussi dans le journal du service : un refus ne doit jamais passer inaperçu, même si l'événement se perd.
        Log.LogWarning("Lancement refusé avant démarrage : {Image} ({Threat}, score {Score}) — {Command}", image, threat, total,
            Truncate(request.CommandLine ?? "", 200));
        string reason = cmd.Findings.Concat(scan?.Findings ?? new List<ThreatFinding>())
            .OrderByDescending(f => f.Score).FirstOrDefault()?.Description ?? "Lancement malveillant";

        if (imageMalicious)
        {
            // Fichier malveillant : mis en quarantaine en arrière-plan (la création est refusée tout de suite).
            var captured = scan!;
            Post(() => Engine.Response.HandleFileThreat(captured, this, "Blocage avant démarrage (pilote noyau)"));
        }
        else
        {
            Engine.RecordThreat();
            Engine.Activity.Publish(new ActivityEvent
            {
                Kind = ActivityKind.Detection,
                Severity = Severity.Critical,
                Title = $"Lancement bloqué avant démarrage : {name}",
                Detail = $"{threat} — {reason} Le programme n'a exécuté aucune instruction." +
                         (string.IsNullOrEmpty(request.CommandLine) ? "" : $" Commande : {Truncate(request.CommandLine, 300)}"),
                ProcessName = name,
                Path = image,
                ShieldId = Id,
                Action = ActionTaken.Blocked,
                ThreatName = threat,
                Score = total
            });
            Engine.BroadcastDetection(threat, name, "Bloqué avant démarrage");
        }

        return false;
    }

    /// <summary>
    /// Met en pause un lancement suspect avant sa première instruction : la pause est posée par le fil qui répond au pilote,
    /// juste après sa réponse, pendant que Windows finit de créer le processus (son premier fil, créé en pause, n'a pas encore
    /// été relancé). Une pause ne gêne pas la création (seul un arrêt la ferait échouer) : quand le lanceur relance le fil,
    /// il reste en pause. Même un programme qui n'aurait vécu que quelques millisecondes (reg, cmd /c echo…) est donc tenu.
    /// </summary>
    private void HoldRightAfterCreation(Driver.LaunchRequest request, string image, int score, string? threat)
    {
        var driver = Engine.Driver;
        int pid = request.ProcessId;
        if (driver is null || pid <= 4 || pid == Environment.ProcessId ||
            request.CreatingProcessId == Environment.ProcessId || Rempart.Service.Agents.AgentSupervisor.IsAgent(request.CreatingProcessId) ||
            request.ParentProcessId == Environment.ProcessId || Rempart.Service.Agents.AgentSupervisor.IsAgent(request.ParentProcessId))
        {
            return; // Rempart et ses agents au travail : jamais de pause (le chemin ETW ne les reprendrait pas)
        }

        // Événement ETW déjà reçu (rare : il arrive d'habitude après). S'il attend cette réponse du pilote (création en cours,
        // verdict en calcul), il adoptera la pause posée ici ; s'il a déjà poursuivi sans elle, c'est lui qui s'en occupe
        // (sinon deux pauses, et une seule reprise).
        if (Engine.Processes.Get(pid) is { } seen && seen.EndUtc is null && (DateTime.UtcNow - seen.StartUtc).TotalSeconds < 10 &&
            seen.ImagePath.Equals(image, StringComparison.OrdinalIgnoreCase) && !_awaitingVerdict.ContainsKey(pid))
        {
            return;
        }

        var hold = new EarlyHold { Image = image, Score = score, Threat = threat, CommandLine = request.CommandLine };
        _earlyHolds[pid] = hold;
        driver.RunAfterReply(pid, () => SuspendEarly(pid, hold));
        _ = Task.Run(() => FinishEarlyHold(pid, hold, driver));
    }

    /// <summary>Pause posée juste après la réponse au pilote (fil du pilote, aucun délai).</summary>
    private static void SuspendEarly(int pid, EarlyHold hold)
    {
        lock (hold)
        {
            if (hold.Abandoned || hold.Suspended || !ProcessNative.Suspend(pid))
            {
                return;
            }

            // Premier fil déjà relancé et pas touché par la pause (il n'était pas encore inscrit dans le processus) : la pause
            // n'a eu aucun effet, on la repose (compteur à 1, une seule reprise suffira).
            if (ProcessNative.FirstThreadSuspendCount(pid) == 0)
            {
                ProcessNative.Suspend(pid);
            }

            hold.Suspended = true;
            hold.AtUtc = DateTime.UtcNow;
        }
    }

    /// <summary>
    /// Termine la pause dès la création : si elle n'a pas pu être posée tout de suite (processus pas encore ouvrable), elle
    /// l'est dès la fin de la création ; si elle a été posée, on vérifie pendant un instant que le premier fil ne repart pas.
    /// </summary>
    private void FinishEarlyHold(int pid, EarlyHold hold, Driver.DriverChannel driver)
    {
        try
        {
            driver.WaitPending(pid, TimeSpan.FromSeconds(5)); // réponse remise : SuspendEarly a eu lieu
            bool suspended;
            lock (hold)
            {
                suspended = hold.Suspended;
            }

            if (!suspended)
            {
                ProcessNative.WaitUntilCreated(pid, 500);
                lock (hold)
                {
                    if (!hold.Abandoned && !hold.Suspended && ProcessNative.Suspend(pid))
                    {
                        hold.Suspended = true;
                        hold.AtUtc = DateTime.UtcNow;
                    }
                }

                return;
            }

            var watch = System.Diagnostics.Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < 100)
            {
                int count = ProcessNative.FirstThreadSuspendCount(pid);
                if (count < 0)
                {
                    break; // terminé ou illisible
                }

                if (count == 0)
                {
                    // Le lanceur a relancé un fil que la pause n'avait pas touché : on le reprend aussitôt.
                    lock (hold)
                    {
                        if (!hold.Abandoned)
                        {
                            ProcessNative.Suspend(pid);
                        }
                    }

                    break;
                }

                Thread.Sleep(5);
            }
        }
        catch (Exception ex)
        {
            Log.LogDebug(ex, "Pause dès la création impossible : PID {Pid}", pid);
        }
        finally
        {
            lock (hold)
            {
                hold.Finished = true;
            }

            hold.Done.Set();
        }
    }

    /// <summary>Le chemin ETW reprend un lancement déjà mis en pause dès sa création : analyse directe, sans seconde pause.</summary>
    private void AdoptEarlyHold(ProcessRecord rec, EarlyHold hold)
    {
        hold.Done.Wait(TimeSpan.FromSeconds(1));
        bool held;
        lock (hold)
        {
            if (!hold.Finished)
            {
                hold.Abandoned = true; // la pause ne sera plus posée : personne ne la lèverait
            }

            held = hold.Suspended;
        }

        if (held)
        {
            rec.Suspended = true;
            rec.LaunchHoldUtc = hold.AtUtc;
            rec.LaunchHold = true;
            _holds[rec.Pid] = rec;
        }

        if (!Post(() => AnalyzeStart(rec)) && rec.Suspended)
        {
            ReleaseHold(rec.Pid, "file d'analyse saturée");
        }
    }

    /// <summary>
    /// Pause dès la création jamais reprise par le chemin habituel (événement de démarrage perdu, programme déjà terminé) :
    /// le programme reprend s'il était en pause, et le lancement suspect reste TOUJOURS consigné d'après l'analyse faite
    /// avant son démarrage — jamais d'abandon silencieux.
    /// </summary>
    private void ReleaseEarlyHold(int pid, string why, bool publish)
    {
        if (!_earlyHolds.TryRemove(pid, out var hold))
        {
            return;
        }

        bool held;
        lock (hold)
        {
            if (!hold.Finished)
            {
                hold.Abandoned = true;
            }

            held = hold.Suspended;
        }

        if (held)
        {
            ProcessNative.Resume(pid);
            Log.LogInformation("Pause dès la création levée ({Why}) : {Image} (PID {Pid})", why, hold.Image, pid);
        }

        if (!publish)
        {
            return;
        }

        string name = Path.GetFileName(hold.Image);
        bool ended = !held || !ProcessNative.IsAlive(pid);
        var (malicious, _) = Engine.Settings.Thresholds;
        Log.LogInformation("Lancement suspect consigné ({Why}) : {Image} (PID {Pid}, {Threat}, score {Score})", why, hold.Image, pid,
            hold.Threat ?? "Rempart:Behavior/Suspicious", hold.Score);
        Engine.Activity.Publish(new ActivityEvent
        {
            Kind = ActivityKind.Detection,
            Severity = hold.Score >= malicious - 1 ? Severity.High : Severity.Medium,
            Title = ended ? $"Lancement suspect (programme déjà terminé) : {name}" : $"Activité suspecte : {name}",
            Detail = $"Lancement suspect ({hold.Threat ?? "Rempart:Behavior/Suspicious"}, score {hold.Score}/100), analysé avant son démarrage" +
                     (ended ? " ; le programme s'est terminé avant que Rempart ait pu le retenir." : ".") +
                     (string.IsNullOrEmpty(hold.CommandLine) ? "" : $" Commande : {Truncate(hold.CommandLine, 300)}"),
            ProcessName = name,
            Pid = pid,
            Path = hold.Image,
            ShieldId = Id,
            Action = ActionTaken.Logged,
            ThreatName = hold.Threat,
            Score = hold.Score
        });
    }

    // ------------------------------------------------------------------ Outils légitimes : contexte et traces

    /// <summary>Un fichier téléchargé par un script reste suivi une journée entière : le lancer « plus tard » n'efface pas sa trace.</summary>
    private static readonly TimeSpan DownloadMemory = TimeSpan.FromHours(24);

    /// <summary>Durée pendant laquelle les nouveaux fichiers d'un processus qui télécharge sont suivis (archive extraite…).</summary>
    private static readonly TimeSpan TransferWindow = TimeSpan.FromMinutes(10);
    private readonly ConcurrentDictionary<int, (DateTime Until, string By)> _transfers = new();
    private readonly ConcurrentDictionary<string, (DateTime Utc, string By)> _downloads = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTime> _traces = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Ligne de commande + contexte : script visé, fichier téléchargé à l'instant, maintenance de Rempart, parent de confiance.</summary>
    private CommandLineAnalysis AnalyzeCommand(string image, string? commandLine, string? parentImage, ScanResult? scan, string? parentCommandLine = null)
    {
        var cmd = CommandLineAnalyzer.Analyze(Engine.Scanner.Rules, image, commandLine, parentImage, running: true);
        bool changed = false;

        // Programme lancé directement depuis un serveur d'Internet, sans jamais être copié sur le PC : la ruse des raccourcis piégés
        // (« \\adresse@80\dossier\facture.exe »). Aucun logiciel honnête ne se lance ainsi.
        if (RemoteImage(image, readable: scan is not null) is { } away)
        {
            cmd.Findings.Add(away);
            changed = true;
        }
        else if (scan is { Error: not null } && !LocalFile.IsRemote(image) && ScanEngine.GetLocationTrust(image) == ScanEngine.LocationTrust.None &&
                 Rempart.Core.Native.GuardedFile.Present(image))
        {
            // Jamais « sain » par défaut : ce qui n'a pas pu être lu compte comme un indice, et son comportement reste surveillé.
            cmd.Findings.Add(new ThreatFinding("CMD.UNREAD", "Rempart:Evasion/Unreadable", ThreatCategory.Evasion, 35,
                "Rempart n'a pas pu lire ce programme avant son lancement."));
            changed = true;
        }

        // Programme inconnu qui reçoit une adresse Internet et un fichier à écrire.
        bool unknown = scan is null || scan.Trust is not (TrustLevel.Microsoft or TrustLevel.Signed);
        if (unknown && ToolAbuse.UnknownDownloader(image, commandLine) is { } downloader)
        {
            cmd.Findings.Add(new ThreatFinding("CMD.TOOL." + downloader.Id, downloader.ThreatName, downloader.Category, downloader.Score, downloader.Description));
            cmd.TransferDestination ??= downloader.Destination;
            changed = true;
        }

        // Outil de prise de contrôle à distance installé en silence. La signature d'un éditeur dont on ne sait rien ne l'excuse pas.
        if ((unknown || EstablishedPublishers.IsUnproven(scan!.Trust, scan.Signer, image, false)) && ToolAbuse.UnknownRemoteAgent(commandLine) is { } agent)
        {
            cmd.Findings.Add(new ThreatFinding("CMD.REMOTEAGENT", agent.ThreatName, agent.Category, agent.Score, agent.Description));
            changed = true;
        }

        // Nom d'un outil Sysinternals (tous signés par Microsoft) porté par un programme sans cette signature : déguisement.
        if (scan is { Skipped: false } && (scan.Kind & FileKind.PE) != 0 && ToolAbuse.IsSysinternalsName(image) &&
            scan.Trust is TrustLevel.Unknown or TrustLevel.Unsigned or TrustLevel.UntrustedSignature)
        {
            cmd.Findings.Add(new ThreatFinding("CMD.FAKE.MSTOOL", "Rempart:Trojan/Masquerade.MicrosoftTool", ThreatCategory.Trojan, 60,
                $"« {Path.GetFileName(image)} » porte le nom d'un outil d'administration de Microsoft (Sysinternals) sans être signé par Microsoft : programme déguisé."));
            changed = true;
        }

        // Gestionnaire des tâches lancé par un programme non signé : Defendnot (2025) s'y injecte pour inscrire un faux antivirus
        // auprès du Centre de sécurité de Windows, qui éteint alors Microsoft Defender. Normalement lancé par l'Explorateur,
        // Windows ou un terminal.
        if (Path.GetFileName(image).Equals("taskmgr.exe", StringComparison.OrdinalIgnoreCase) && parentImage is not null &&
            parentImage.Length > 3 && parentImage[1] == ':' && !ProcessTracker.IsShell(parentImage) &&
            Engine.Trust.Verify(parentImage).Level is not (TrustLevel.Microsoft or TrustLevel.Signed))
        {
            cmd.Findings.Add(new ThreatFinding("CMD.WSC.TASKMGR", "Rempart:Evasion/FakeAntivirusRegistration", ThreatCategory.Evasion, 70,
                $"Le Gestionnaire des tâches est lancé par « {Path.GetFileName(parentImage)} », programme non signé : méthode connue (Defendnot) pour se faire passer pour un antivirus et éteindre Microsoft Defender."));
            changed = true;
        }

        // Outil de prise de contrôle à distance lancé depuis Téléchargements ou un dossier caché, sous un faux nom ou par un
        // script : arnaque au faux support ou accès caché (alerte, jamais un blocage d'office sauf NetSupport hors Program Files).
        if (RemoteAdminTools.Check(image, scan?.Signer, parentImage) is { } remote)
        {
            cmd.Findings.Add(remote);
            changed = true;
        }

        // Programme inconnu téléchargé il y a quelques minutes par un script ou un outil en ligne de commande.
        // Lancé par un script ou un terminal = enchaînement « je télécharge puis j'exécute » : pause et question (55).
        // Lancé par l'utilisateur lui-même : indice supplémentaire, qui s'ajoute à l'analyse du fichier (35).
        bool byScript = parentImage is not null && (ProcessTracker.IsAbusable(parentImage) || ToolAbuse.IsWatchedTool(parentImage));
        if (unknown && IsRecentDownload(image, out string by, out var since))
        {
            cmd.Findings.Add(new ThreatFinding("CMD.JUSTDOWNLOADED", "Rempart:Behavior/JustDownloaded", ThreatCategory.Downloader, byScript ? 55 : 35,
                $"Programme non reconnu, téléchargé {Ago(since)} par {by}, puis lancé{(byScript ? $" par {Path.GetFileName(parentImage)}" : "")}."));
            changed = true;
        }
        else if (DownloadedArgument(image, commandLine) is { } payload)
        {
            cmd.Findings.Add(new ThreatFinding("CMD.JUSTDOWNLOADED.ARG", "Rempart:Behavior/JustDownloaded", ThreatCategory.Downloader, payload.Loader ? 55 : 30,
                $"{Path.GetFileName(image)} exécute « {Path.GetFileName(payload.Path)} », téléchargé {Ago(payload.Since)} par {payload.By} et non signé."));
            changed = true;
        }

        // Script donné à exécuter : son contenu compte autant que la commande.
        if (ScanScriptArgument(image, commandLine) is { } script)
        {
            int weight = script.Verdict == Verdict.Malicious ? Math.Max(85, script.Score)
                : script.Category == ThreatCategory.Downloader ? Math.Min(85, script.Score + 20) : Math.Min(79, script.Score);
            cmd.Findings.Add(new ThreatFinding("CMD.SCRIPT", script.ThreatName ?? "Rempart:Script/Suspicious", script.Category, weight,
                $"Lance le script « {Path.GetFileName(script.Path)} » : {script.Findings.OrderByDescending(f => f.Score).FirstOrDefault()?.Description ?? "contenu suspect"}"));
            changed = true;
        }

        // Installateur donné à msiexec : même règle. Suspect, il n'était signalé qu'à son arrivée ; il est désormais mis en pause
        // avant que Windows ne commence l'installation (labo du 18/12).
        if (Path.GetFileName(image).Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase) && PackageArgument(commandLine) is { } package &&
            PackageFinding(Engine.Scanner.ScanFile(package, Engine.CurrentScanOptions())) is { } installer)
        {
            cmd.Findings.Add(installer);
            changed = true;
        }

        // Outil de vidage de mémoire lancé contre LSASS : refusé avant qu'il ne gèle LSASS pour le copier.
        if (SpywareShield.IsLsassDumpLaunch(image, commandLine, Engine.Processes.LsassPid))
        {
            cmd.Findings.Add(new ThreatFinding("CMD.LSASSDUMP", "Rempart:HackTool/LsassDump", ThreatCategory.HackTool, 95,
                $"{Path.GetFileName(image)} est lancé pour copier la mémoire de LSASS (vol des mots de passe Windows)."));
            changed = true;
        }

        // Mémoire immunitaire : la même attaque déjà bloquée, relancée avec une autre charge ou depuis un autre dossier.
        if (!ToolAbuse.IsBenignSystemInvocation(image, commandLine) && Engine.Immune?.MatchCommand(commandLine, image) is { } recalled)
        {
            cmd.Findings.Add(recalled);
            changed = true;
        }

        if (cmd.ToolFinding is { } tool)
        {
            // Installation ou mise à jour de Rempart demandée par l'utilisateur : ses propres commandes ne sont pas une attaque.
            if (tool.RuleId.StartsWith("CMD.TOOL.Security.", StringComparison.Ordinal) && Engine.MaintenanceAllows(commandLine))
            {
                cmd.Findings.Remove(tool);
                changed = true;
            }

            // Un logiciel signé (utilitaire de pilotes…) peut demander un redémarrage en mode sans échec : noté, pas bloqué.
            if (tool.RuleId == "CMD.TOOL.Boot.SafeMode" && parentImage is not null && !ProcessTracker.IsAbusable(parentImage) &&
                Engine.Trust.Verify(parentImage).Level is TrustLevel.Microsoft or TrustLevel.Signed)
            {
                tool.Score = 45;
                changed = true;
            }

            // Même geste compté deux fois (la règle de texte et celle de l'outil) : un logiciel signé qui s'inscrit au démarrage
            // (Discord, à chaque mise à jour) était refusé. Demandé par un programme inconnu ou un script, rien ne change.
            if (tool.RuleId == "CMD.TOOL.Persistence.RunKey" && parentImage is not null && !ProcessTracker.IsAbusable(parentImage) &&
                Engine.Trust.Verify(parentImage).Level is TrustLevel.Microsoft or TrustLevel.Signed)
            {
                changed |= cmd.Findings.RemoveAll(f => f.RuleId == "PERSIST.RUNKEY.SCRIPT") > 0;
            }
        }

        // Réglage « Bloquer » : l'outil qui télécharge ou envoie des fichiers est refusé (jamais le terminal lui-même).
        if (Engine.Settings.ScriptDownloads == TransferPolicy.Block && !ProcessTracker.IsShell(image) &&
            cmd.ToolFinding is { Category: ThreatCategory.Downloader, Score: >= 20 } transfer && transfer.Score < Engine.Settings.Thresholds.Malicious)
        {
            transfer.Score = Math.Max(85, Engine.Settings.Thresholds.Malicious);
            transfer.Description += " Refusé par votre réglage « Téléchargements par script : Bloquer ».";
            changed = true;
        }

        // Ce que les spécialistes savent de ce geste (règles Sigma) : un indice de plus pour l'enquête, compté à part dans le score
        // parce qu'il parle souvent du même geste que les règles de Rempart. La maintenance de Rempart en est dispensée.
        var known = Engine.MaintenanceAllows(commandLine) ? null
            : Rempart.Core.Engine.Sigma.SigmaEngine.Conclude(Rempart.Core.Engine.Sigma.SigmaEngine.Default?.Launch(image, commandLine, parentImage, parentCommandLine) ?? new());
        if (changed || known is not null)
        {
            int tools = cmd.ToolFinding?.Score ?? 0;
            cmd.Score = Math.Min(100, tools + cmd.Findings.Where(f => !f.RuleId.StartsWith("CMD.TOOL.", StringComparison.Ordinal)).Sum(f => f.Score));
            if (known is not null)
            {
                cmd.Score = Math.Min(100, cmd.Score + Rempart.Core.Engine.Sigma.SigmaEngine.Contribution(known, cmd.Score));
                cmd.Findings.Add(known);
            }

            var top = cmd.Findings.MaxBy(f => f.Score);
            cmd.ThreatName = top?.Name;
            cmd.Category = top?.Category ?? ThreatCategory.None;
        }

        if (cmd.TransferDestination is { Length: > 3 } destination && destination[1] == ':' && destination[2] == '\\')
        {
            RememberDownload(destination, Path.GetFileName(image));
        }

        return cmd;
    }

    private static string Ago(DateTime since)
    {
        var t = DateTime.UtcNow - since;
        return t.TotalMinutes < 1 ? "à l'instant" : t.TotalMinutes < 90 ? $"il y a {(int)t.TotalMinutes} min" : $"il y a {(int)t.TotalHours} h";
    }

    /// <summary>Un fichier vient d'être téléchargé par un outil ou un script : s'il est lancé ensuite, on s'en souviendra.</summary>
    public void RememberDownload(string path, string by)
    {
        if (_downloads.Count > 4000)
        {
            var limit = _downloads.Count > 6000 ? TimeSpan.FromHours(1) : DownloadMemory;
            foreach (var old in _downloads.Where(d => DateTime.UtcNow - d.Value.Utc > limit).Select(d => d.Key).ToList())
            {
                _downloads.TryRemove(old, out _);
            }
        }

        _downloads[LongPath(path)] = (DateTime.UtcNow, by);
    }

    /// <summary>Le fichier suivi change de nom (« a.txt » renommé « a.exe ») : le suivi le suit.</summary>
    public void RenameDownload(string from, string to)
    {
        if (Engine.Settings.VigilanceBrain)
        {
            Engine.Vigilance.Rename(from, to);
        }

        if (!_downloads.IsEmpty && _downloads.TryGetValue(from, out var origin))
        {
            _downloads[to] = origin;
        }
    }

    public bool IsRecentDownload(string path, out string by) => IsRecentDownload(path, out by, out _);

    private bool IsRecentDownload(string path, out string by, out DateTime since)
    {
        by = "";
        since = default;
        if (_downloads.IsEmpty || !(_downloads.TryGetValue(path, out var origin) || path.Contains('~') && _downloads.TryGetValue(LongPath(path), out origin)) ||
            DateTime.UtcNow - origin.Utc > DownloadMemory)
        {
            return false;
        }

        (since, by) = origin;
        return true;
    }

    /// <summary>« C:\Users\PRENOM~1\… » → chemin complet (le fichier lui-même peut ne pas exister encore).</summary>
    private static string LongPath(string path)
    {
        try
        {
            if (!path.Contains('~') || Path.GetDirectoryName(path) is not { Length: > 3 } directory)
            {
                return path;
            }

            var buffer = new System.Text.StringBuilder(1024);
            return GetLongPathNameW(directory, buffer, buffer.Capacity) is > 0 and < 1024 ? Path.Combine(buffer.ToString(), Path.GetFileName(path)) : path;
        }
        catch
        {
            return path;
        }
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int GetLongPathNameW(string path, System.Text.StringBuilder buffer, int size);

    /// <summary>Ce processus télécharge ou copie des fichiers : les fichiers qu'il crée dans les minutes qui suivent sont suivis.</summary>
    public void FlagTransfer(int pid, string by)
    {
        if (pid > 4)
        {
            _transfers[pid] = (DateTime.UtcNow + TransferWindow, by);
        }
    }

    /// <summary>Nouveau fichier (événement noyau, thread ETW : rester rapide) : suivi s'il vient d'un processus qui télécharge.</summary>
    public void NoteNewFile(int pid, string ntPath)
    {
        if (Engine.Settings.VigilanceBrain && Engine.Vigilance.HasMoments)
        {
            VigilanceNoteFile(pid, ntPath);
        }

        if (_transfers.IsEmpty || !_transfers.TryGetValue(pid, out var transfer))
        {
            return;
        }

        if (DateTime.UtcNow > transfer.Until)
        {
            _transfers.TryRemove(pid, out _);
            return;
        }

        string ext = Path.GetExtension(ntPath);
        if (ToolAbuse.IsExecutableName(ntPath) || ext.Length == 0 || FileTypeDetector.InterestingExtensions.Contains(ext))
        {
            RememberDownload(NtPathConverter.ToDosPath(ntPath), transfer.By);
        }
    }

    /// <summary>Programmes qui servent à charger du code désigné sur leur ligne de commande.</summary>
    private static readonly string[] CodeLoaders = { "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe", "msiexec.exe", "installutil.exe", "regasm.exe" };

    private (string Path, string By, DateTime Since, bool Loader)? DownloadedArgument(string image, string? commandLine)
    {
        if (_downloads.IsEmpty || string.IsNullOrEmpty(commandLine))
        {
            return null;
        }

        string name = Path.GetFileName(image);
        bool loader = CodeLoaders.Contains(name, StringComparer.OrdinalIgnoreCase);
        if (!loader && !ScriptRunners.Contains(name, StringComparer.OrdinalIgnoreCase))
        {
            return null;
        }

        foreach (string raw in ToolAbuse.Split(commandLine).Skip(1).Take(40))
        {
            string arg = raw.TrimStart('@').Split(',')[0].Trim('"');
            if (arg.Length < 6 || arg[1] != ':' || arg[2] != '\\' || !IsRecentDownload(arg, out string by, out var since))
            {
                continue;
            }

            try
            {
                if (File.Exists(arg) && Engine.Trust.Verify(arg).Level is not (TrustLevel.Microsoft or TrustLevel.Signed))
                {
                    return (arg, by, since, loader);
                }
            }
            catch
            {
                // fichier illisible
            }
        }

        return null;
    }

    /// <summary>Ce que vaut l'installateur que l'on lance : malveillant = arrêt, suspect = pause et question, sain = rien.</summary>
    internal static ThreatFinding? PackageFinding(ScanResult package) => !package.IsThreat ? null
        : new ThreatFinding("CMD.PACKAGE", package.ThreatName ?? "Rempart:Heur/Suspicious.Installer", package.Category,
            package.Verdict == Verdict.Malicious ? Math.Max(85, package.Score) : Math.Min(79, package.Score),
            $"Lance l'installateur « {Path.GetFileName(package.Path)} » : {package.Findings.OrderByDescending(f => f.Score).FirstOrDefault()?.Description ?? "contenu suspect"}");

    private static readonly string[] ScriptRunners = { "wscript.exe", "cscript.exe", "mshta.exe", "powershell.exe", "pwsh.exe", "cmd.exe" };
    private static readonly string[] ScriptExtensions =
        { ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".ps1", ".bat", ".cmd" };

    private ScanResult? ScanScriptArgument(string image, string? commandLine)
    {
        if (string.IsNullOrEmpty(commandLine) || !ScriptRunners.Contains(Path.GetFileName(image), StringComparer.OrdinalIgnoreCase))
        {
            return null;
        }

        foreach (string arg in ToolAbuse.Split(commandLine).Skip(1).Take(40))
        {
            if (arg.Length < 6 || arg[1] != ':' || arg[2] != '\\' || !ScriptExtensions.Contains(Path.GetExtension(arg), StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            try
            {
                var file = new FileInfo(arg);
                if (!file.Exists || file.Length > 4 * 1024 * 1024)
                {
                    continue;
                }

                // Lancé par Windows Script Host : JavaScript exécuté au bac à sable quel que soit son dossier.
                var options = Engine.CurrentScanOptions();
                if (Path.GetFileName(image).ToLowerInvariant() is "wscript.exe" or "cscript.exe")
                {
                    options = options.ForScriptHostLaunch();
                }

                var result = Engine.Scanner.ScanFile(arg, options);
                if (result.IsThreat)
                {
                    return result;
                }
            }
            catch
            {
                // script illisible : le bouclier des scripts l'analysera à l'exécution
            }
        }

        return null;
    }

    /// <summary>Usage à surveiller mais permis : noté dans le journal (une fois par tranche de 10 min), sans fenêtre.</summary>
    private void PublishTrace(CommandLineAnalysis cmd, string image, int pid, string? commandLine, string? parentImage, ScanResult? scan)
    {
        var top = cmd.ToolFinding ?? (cmd.Score >= 30 ? cmd.Findings.MaxBy(f => f.Score) : null);
        if (top is { Category: ThreatCategory.Downloader or ThreatCategory.Trojan })
        {
            FlagTransfer(pid, Path.GetFileName(image));
        }

        string parent = string.IsNullOrEmpty(parentImage) ? "" : $" Demandé par {Path.GetFileName(parentImage)}.";
        if (top is not null)
        {
            Trace(top, Path.GetFileName(image), image, pid, top.Description + parent +
                (string.IsNullOrEmpty(commandLine) ? "" : $" Commande : {Truncate(commandLine, 300)}"), this, commandLine ?? "", parentImage ?? "");
            return;
        }

        if (UnknownProgramFinding(image, scan) is { } unknown)
        {
            // Une trace par fichier (et non par commande) : un programme relancé souvent ne remplit pas le journal.
            Trace(unknown, Path.GetFileName(image), image, pid, unknown.Description + parent +
                (string.IsNullOrEmpty(commandLine) ? "" : $" Commande : {Truncate(commandLine, 300)}"), this, image, parentImage ?? "");
        }
    }

    /// <summary>
    /// Programme inconnu : ni signé, ni installé (Program Files, Windows, Store), ni approuvé par l'utilisateur. Rien ne
    /// prouve qu'il est dangereux, mais Discernement surveille de près son comportement et sa mémoire : le journal le dit,
    /// avec l'indice le plus fort de l'analyse du fichier s'il y en a un (capacités d'injection, compression...).
    /// </summary>
    private ThreatFinding? UnknownProgramFinding(string image, ScanResult? scan)
    {
        if (scan is not { Skipped: false } || (scan.Kind & FileKind.PE) == 0 ||
            scan.Trust is not (TrustLevel.Unknown or TrustLevel.Unsigned or TrustLevel.UntrustedSignature) ||
            ScanEngine.GetLocationTrust(image) != ScanEngine.LocationTrust.None ||
            Engine.Exclusions.IsProcessExcluded(image) || (scan.Sha256 is { } sha && Engine.Exclusions.IsHashExcluded(sha)))
        {
            return null;
        }

        var strongest = scan.Findings.Where(f => f.Score > 0 && !f.RuleId.StartsWith("CTX.", StringComparison.Ordinal)).MaxBy(f => f.Score);
        string watch = "Programme inconnu (non signé, hors des dossiers d'installation) : son comportement et sa mémoire sont surveillés de près.";
        return strongest is not null
            ? new ThreatFinding(strongest.RuleId, strongest.Name, strongest.Category, strongest.Score, $"{Core.ResponseManager.Sentence(strongest.Description)} {watch}")
            : new ThreatFinding("PROC.UNKNOWN", "Rempart:Watch/UnknownProgram", ThreatCategory.Heuristic, 5, watch);
    }

    /// <summary>Trace partagée par les boucliers (processus, scripts).</summary>
    /// <param name="origin">Celui qui l'a demandé : la même règle, le même programme et le même demandeur ne feront qu'une ligne à l'écran.</param>
    public void Trace(ThreatFinding finding, string name, string? path, int pid, string detail, ShieldBase shield, string key, string? origin = null)
    {
        string id = $"{finding.RuleId}|{name}|{key.GetHashCode(StringComparison.Ordinal)}";
        var now = DateTime.UtcNow;
        if (_traces.TryGetValue(id, out var last) && now - last < TimeSpan.FromMinutes(10))
        {
            return;
        }

        if (_traces.Count > 4000)
        {
            _traces.Clear();
        }

        _traces[id] = now;
        if (shield != this)
        {
            Engine.Stories.OnTrace(pid, name, finding); // les traces des lancements sont déjà dans le fil (analyse du lancement)
        }

        Engine.Activity.Publish(new ActivityEvent
        {
            Kind = finding.Category == ThreatCategory.Downloader ? ActivityKind.Network : ActivityKind.Script,
            Severity = finding.Score >= 40 ? Severity.Medium : Severity.Low,
            Title = $"Sous surveillance : {name}",
            Detail = detail,
            ProcessName = name,
            Pid = pid,
            Path = path,
            ShieldId = shield.Id,
            Action = ActionTaken.Logged,
            ThreatName = finding.Name,
            Score = finding.Score,
            Subject = origin is null ? null : TraceSubject(finding, origin)
        });
    }

    /// <summary>Toutes les règles Sigma ont le même identifiant : c'est leur titre, dans la description, qui les distingue.</summary>
    internal static string TraceSubject(ThreatFinding finding, string origin) =>
        $"{(finding.RuleId.EndsWith(".SIGMA", StringComparison.Ordinal) ? finding.Description : finding.RuleId)} < {origin}";

    private static string Truncate(string text, int max) => text.Length <= max ? text : text[..max] + "…";

    private long _analysisErrors;

    private void WorkerLoop()
    {
        var token = _cts!.Token;
        try
        {
            foreach (var job in _work.GetConsumingEnumerable(token))
            {
                try
                {
                    job();
                }
                catch (Exception ex)
                {
                    // Une analyse interrompue = un lancement non jugé : jamais seulement en mode débogage (non écrit sur disque).
                    long n = Interlocked.Increment(ref _analysisErrors);
                    if (n <= 20 || n % 100 == 0)
                    {
                        Log.LogWarning(ex, "Erreur d'analyse de processus ({Count} au total)", n);
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            // arrêt
        }
    }

    private bool Post(Action job)
    {
        if (_work.TryAdd(job))
        {
            return true;
        }

        Log.LogWarning("File d'analyse des processus saturée : tâche ignorée");
        return false;
    }

    // ------------------------------------------------------------------ ETW (thread ETW : rester rapide)

    private bool _creationChecked;

    private void OnKernelProcess(TraceEvent e)
    {
        switch ((int)e.ID)
        {
            case 1:
            {
                int pid = EtwHub.GetInt(e, "ProcessID", 0);
                // v0-2 : ParentProcessID est le 3e champ ; v3+ : le 4e (ajout de ProcessSequenceNumber).
                int ppid = EtwHub.GetInt(e, "ParentProcessID", (int)e.Version >= 3 ? 3 : 2);
                // Chemin lu dans l'événement lui-même : il reste connu même si le programme a déjà pris fin (cmd /c, reg…).
                string image = NtPathConverter.ToDosPath(EtwHub.GetLaunchImagePath(e));
                if (pid > 4)
                {
                    // Déjà repris d'après la session du noyau (cet événement-ci est arrivé trop tard) : pas de seconde analyse.
                    if (_backupStarts.TryRemove(pid, out var backup) && DateTime.UtcNow - backup < TimeSpan.FromSeconds(30))
                    {
                        break;
                    }

                    if (string.IsNullOrEmpty(image))
                    {
                        image = ProcessNative.GetImagePath(pid) ?? "";
                    }

                    if (string.IsNullOrEmpty(image))
                    {
                        // Chemin introuvable ici : la session du noyau reprendra ce lancement (CheckMissedLaunch). Jamais en silence.
                        NoteUnresolvedLaunch(pid, "session principale");
                        break;
                    }

                    _mainStarts[pid] = DateTime.UtcNow;
                    // En-tête de l'événement = programme qui crée vraiment celui-ci ; le parent annoncé, lui, peut être faux.
                    var created = EtwHub.GetTime(e, "CreateTime");
                    if (!_creationChecked && created is { } announced && ProcessNative.GetStartTime(pid) is { } noted)
                    {
                        _creationChecked = true;
                        Log.LogInformation("Heure de création des programmes : {Gap} ms entre l'annonce de Windows et le programme lui-même", (noted - announced).TotalMilliseconds);
                    }

                    OnProcessStarted(pid, ppid, image, fromEtw: true, creator: e.ProcessID, created);
                }

                break;
            }

            case 2:
            {
                int pid = EtwHub.GetInt(e, "ProcessID", 0);
                if (pid > 4)
                {
                    Engine.Processes.OnStop(pid);
                    Engine.Stories.OnExit(pid);
                    _transfers.TryRemove(pid, out _);
                    Engine.Alerts.RemoveForPid(pid, processExited: true);
                    _judge?.OnProcessStopped(pid);
                }

                break;
            }

            case 3:
            {
                // En-tête = processus qui CRÉE le thread ; champ ProcessID = processus qui le REÇOIT.
                int creator = e.ProcessID;
                int target = EtwHub.GetInt(e, "ProcessID", 0);
                int tid = EtwHub.GetInt(e, "ThreadID", 1);
                ulong start = unchecked((ulong)EtwHub.GetLong(e, "Win32StartAddr", 7));
                _judge?.OnThreadStarted(creator, target, tid, start, e.TimeStamp.ToUniversalTime());
                break;
            }
        }
    }

    /// <summary>Lancements signalés par la session principale (PID → heure), pour repérer ceux qu'elle aurait manqués.</summary>
    private readonly ConcurrentDictionary<int, DateTime> _mainStarts = new();

    /// <summary>Lancements repris d'après la session du noyau (PID → heure) : l'événement principal tardif est alors ignoré.</summary>
    private readonly ConcurrentDictionary<int, DateTime> _backupStarts = new();

    private long _missedByMain;

    /// <summary>Délai laissé à la session principale avant de reprendre un lancement d'après le noyau.</summary>
    private static readonly TimeSpan MainSessionGrace = TimeSpan.FromMilliseconds(1500);

    /// <summary>Fil de la session du noyau : rester rapide (la vérification se fait plus tard, hors de ce fil).</summary>
    private void OnKernelLaunch(KernelProcessTrace.Launch launch)
    {
        if (!_usingEtw || launch.Pid <= 4 || launch.Pid == Environment.ProcessId)
        {
            return;
        }

        _ = Task.Delay(MainSessionGrace).ContinueWith(_ => CheckMissedLaunch(launch), TaskScheduler.Default);
    }

    private void CheckMissedLaunch(KernelProcessTrace.Launch launch)
    {
        try
        {
            if (!IsRunning || (_mainStarts.TryGetValue(launch.Pid, out var seen) && (seen - launch.AtUtc).Duration() < TimeSpan.FromSeconds(10)))
            {
                return;
            }

            string? image = launch.ImagePath.Length > 0 ? launch.ImagePath : ProcessNative.GetImagePath(launch.Pid);
            if (string.IsNullOrEmpty(image))
            {
                NoteUnresolvedLaunch(launch.Pid, $"session du noyau, {launch.ImageName}");
                return;
            }

            if (!Path.GetFileName(image).StartsWith(launch.ImageName, StringComparison.OrdinalIgnoreCase))
            {
                return; // ce PID appartient déjà à un autre programme
            }

            if (Engine.Processes.GetRecent(launch.Pid) is { Announced: true, EndUtc: null } known &&
                ProcessTracker.IsSameProcess(known, image, known.StartUtc, ProcessNative.GetStartTime(launch.Pid)))
            {
                return; // même programme, déjà étudié
            }

            _backupStarts[launch.Pid] = DateTime.UtcNow;
            long missed = Interlocked.Increment(ref _missedByMain);
            if (missed <= 20 || missed % 100 == 0)
            {
                Log.LogInformation("Lancement non signalé par la session ETW principale, repris d'après le noyau : {Image} (PID {Pid}, {Count} au total)",
                    image, launch.Pid, missed);
            }

            // L'horloge du noyau peut s'écarter de 3 s de celle de Windows (KernelProcessTrace.EventUtc) : dans le doute, c'est bien ce programme.
            OnProcessStarted(launch.Pid, launch.ParentPid, image, fromEtw: true, created: launch.AtUtc.AddSeconds(3));
        }
        catch (Exception ex)
        {
            Log.LogDebug(ex, "Reprise d'un lancement d'après le noyau impossible : PID {Pid}", launch.Pid);
        }
    }

    private long _unresolvedLaunches;

    /// <summary>
    /// Lancement qu'aucune source n'a pu rattacher à un fichier (programme déjà terminé, chemin absent de l'événement) : il
    /// ne peut pas être analysé. Consigné, pour qu'un tel trou ne passe plus jamais inaperçu.
    /// </summary>
    private void NoteUnresolvedLaunch(int pid, string source)
    {
        long n = Interlocked.Increment(ref _unresolvedLaunches);
        if (n <= 20 || n % 100 == 0)
        {
            Log.LogWarning("Lancement sans chemin de programme ({Source}) : PID {Pid} ({Count} au total)", source, pid, n);
        }
    }

    private void PruneLaunchMarks()
    {
        var limit = DateTime.UtcNow.AddMinutes(-2);
        foreach (var (pid, at) in _mainStarts)
        {
            if (at < limit)
            {
                _mainStarts.TryRemove(new KeyValuePair<int, DateTime>(pid, at));
            }
        }

        foreach (var (pid, at) in _backupStarts)
        {
            if (at < limit)
            {
                _backupStarts.TryRemove(new KeyValuePair<int, DateTime>(pid, at));
            }
        }
    }

    private void OnKernelAudit(TraceEvent e)
    {
        if ((int)e.ID == 5)
        {
            int opener = e.ProcessID;
            int opened = EtwHub.GetInt(e, "TargetProcessId", 0);
            uint access = unchecked((uint)EtwHub.GetLong(e, "DesiredAccess", 1));
            if (EtwHub.GetInt(e, "ReturnCode", 2) == 0)
            {
                _judge?.OnProcessOpened(opener, opened, access);
            }

            return;
        }

        if ((int)e.ID != 2)
        {
            return;
        }

        int caller = e.ProcessID;
        int target = EtwHub.GetInt(e, "TargetProcessId", 0);
        if (target == Environment.ProcessId && caller != Environment.ProcessId && caller > 4)
        {
            Post(() => CheckSelfTermination(caller));
        }
    }

    // ------------------------------------------------------------------ Lancement de processus

    private void OnProcessStarted(int pid, int ppid, string image, bool fromEtw, int creator = 0, DateTime? created = null)
    {
        var rec = Engine.Processes.OnStart(pid, ppid, image, DateTime.UtcNow, creator);
        rec.CreatedUtc = created ?? rec.CreatedUtc;
        rec.Announced = true;
        ppid = rec.ParentPid > 0 ? rec.ParentPid : ppid;
        _judge?.OnProcessStarted(rec);
        Engine.Stories.OnLaunch(pid, ppid, image, rec.StartUtc);
        if (Engine.Settings.VigilanceBrain && Engine.Vigilance.HasMoments)
        {
            VigilanceOnStart(pid, ppid, image, rec.StartUtc);
        }

        CountEvent();
        if (!_transfers.IsEmpty && _transfers.TryGetValue(ppid, out var inherited) && ProcessTracker.IsAbusable(image))
        {
            _transfers[pid] = inherited; // l'outil lancé par le script qui télécharge (extraction d'archive…) est suivi lui aussi
        }

        Engine.IncrementProcessesMonitored();
        Engine.Network.Firewall.OnProcessStarted(rec);

        if ((pid == Environment.ProcessId || Rempart.Service.Agents.AgentSupervisor.IsAgent(pid)) || string.IsNullOrEmpty(image) || Engine.Exclusions.IsProcessExcluded(image))
        {
            ReleaseEarlyHold(pid, "programme exclu", publish: false);
            return;
        }

        // Outils de Windows (msiexec, sc, schtasks, PowerShell…) lancés par Rempart ou ses agents pour désinstaller ou
        // nettoyer : c'est Rempart qui travaille, on ne juge pas leur ligne de commande.
        if ((ppid == Environment.ProcessId || Rempart.Service.Agents.AgentSupervisor.IsAgent(ppid)) &&
            image.StartsWith(Environment.SystemDirectory + "\\", StringComparison.OrdinalIgnoreCase))
        {
            ReleaseEarlyHold(pid, "outil lancé par Rempart", publish: false);
            PublishStart(rec, 0, null);
            return;
        }

        if (!ProcessTracker.HasVerifiablePath(rec))
        {
            // Chemin illisible (processus d'un autre compte sans droits admin) : simple journalisation.
            ReleaseEarlyHold(pid, "chemin invérifiable", publish: true);
            PublishStart(rec, 0, null);
            return;
        }

        // Windows est encore en train de créer ce programme : le pilote attend notre verdict (demande pas encore prise en
        // charge par le service), ou le lanceur l'a créé en pause. Rien ne doit le toucher avant la fin de la création :
        // une pause ou un arrêt à ce moment fait échouer CreateProcess (« Accès refusé » pour le lanceur), et le lancement
        // disparaissait sans trace. On attend hors du fil ETW, puis le verdict du pilote s'il y en a un.
        if (!_earlyHolds.ContainsKey(pid) && ProcessNative.IsBeingCreated(pid))
        {
            var channel = Engine.Driver;
            _awaitingVerdict[pid] = 0;
            _ = Task.Run(() =>
            {
                try
                {
                    ProcessNative.WaitUntilCreated(pid, 5000, () => _earlyHolds.ContainsKey(pid));
                    if (channel is { Connected: true })
                    {
                        channel.WaitPending(pid, TimeSpan.FromSeconds(5));
                    }

                    ContinueStart(rec, image, fromEtw);
                }
                catch (Exception ex)
                {
                    Log.LogDebug(ex, "Suite du lancement impossible : PID {Pid}", pid);
                }
            });

            return;
        }

        // Le pilote noyau calcule en ce moment le verdict de ce lancement : on l'attend (hors du thread ETW) au lieu
        // d'analyser et de réagir une seconde fois.
        if (Engine.Driver is { Connected: true } driver && driver.IsPending(pid))
        {
            _awaitingVerdict[pid] = 0;
            // Attente hors des ouvriers d'analyse : un ouvrier bloqué 5 s par lancement engorgeait la file pendant les
            // rafales (installations), et les programmes mis en pause derrière restaient figés.
            _ = Task.Run(() =>
            {
                try
                {
                    driver.WaitPending(pid, TimeSpan.FromSeconds(5));
                    ContinueStart(rec, image, fromEtw);
                }
                catch (Exception ex)
                {
                    Log.LogDebug(ex, "Suite du lancement impossible : PID {Pid}", pid);
                }
            });

            return;
        }

        ContinueStart(rec, image, fromEtw);
    }

    private void ContinueStart(ProcessRecord rec, string image, bool fromEtw)
    {
        int pid = rec.Pid;
        _awaitingVerdict.TryRemove(pid, out _);
        if (Engine.Driver?.TryTakePreLaunch(pid, out var pre) == true)
        {
            if (pre.Blocked)
            {
                rec.Handled = true; // création refusée par le pilote : déjà traité et journalisé
                return;
            }

            // Ligne de commande vue par le noyau à la création : elle reste lisible même si le processus disparaît aussitôt,
            // et un programme ne peut plus la maquiller après coup dans sa propre mémoire. Tronquée par le pilote au-delà
            // de 2047 caractères : on relira alors la version complète dans le processus.
            if (!string.IsNullOrEmpty(pre.CommandLine) && pre.CommandLine.Length < 2047)
            {
                rec.CommandLine ??= pre.CommandLine;
            }

            rec.PreLaunchScore = pre.Score;
            rec.PreLaunchThreat = pre.Threat;

            if (pre.Score < Engine.Settings.Thresholds.Suspicious)
            {
                PublishStart(rec, pre.Score, null); // analysé avant démarrage et jugé sain : pas de pause
                return;
            }
        }

        // Déjà mis en pause dès sa création (verdict du pilote) : on l'analyse sans le remettre en pause une seconde fois.
        if (_earlyHolds.TryRemove(pid, out var early))
        {
            if (early.Done.IsSet)
            {
                AdoptEarlyHold(rec, early);
            }
            else
            {
                _ = Task.Run(() => AdoptEarlyHold(rec, early)); // jamais d'attente sur le fil ETW
            }

            return;
        }

        bool interpreter = ProcessTracker.IsAbusable(image) || ToolAbuse.IsHeldTool(image);
        bool systemImage = image.StartsWith(_system32, StringComparison.OrdinalIgnoreCase) ||
                           image.StartsWith(_sysWow64, StringComparison.OrdinalIgnoreCase);
        bool knownClean = Engine.Scanner.TryGetCachedClean(image);

        bool suspend = fromEtw && Engine.Settings.LaunchBlocking && Engine.Settings.ResponseMode == ResponseMode.Automatic &&
                       (interpreter || (!systemImage && !knownClean));
        if (suspend && ProcessNative.IsBeingCreated(pid))
        {
            // Windows n'a pas fini de créer ce processus : le programme qui le lance attend encore la fin de CreateProcess.
            // Le mettre en pause maintenant fait échouer la création (« Accès refusé » pour le lanceur) et le lancement
            // disparaît avant toute analyse, sans laisser de trace. On attend la fin de la création (quelques millisecondes,
            // jamais plus de 500 ms) hors du fil ETW, puis on reprend comme d'habitude.
            _ = Task.Run(() =>
            {
                try
                {
                    ProcessNative.WaitUntilCreated(pid, 500);
                    HoldAndAnalyze(rec, suspend, interpreter, systemImage, knownClean);
                }
                catch (Exception ex)
                {
                    Log.LogDebug(ex, "Suite du lancement impossible : PID {Pid}", pid);
                }
            });

            return;
        }

        HoldAndAnalyze(rec, suspend, interpreter, systemImage, knownClean);
    }

    /// <summary>Pause de lancement (si demandée) puis analyse complète du processus.</summary>
    private void HoldAndAnalyze(ProcessRecord rec, bool suspend, bool interpreter, bool systemImage, bool knownClean)
    {
        int pid = rec.Pid;
        if (suspend && ProcessNative.IsTaken(pid, rec.CreatedUtc, rec.ImagePath))
        {
            // Annonce arrivée en retard : le programme a déjà fini, et un autre a repris son numéro. Le mettre en pause gèlerait un innocent,
            // pour toujours (vu en VM le 30/12). Le lancement, lui, est étudié comme les autres.
            suspend = false;
            Log.LogInformation("{Name} avait déjà fini et son numéro ({Pid}) est à un autre programme : étudié sans pause", rec.Name, pid);
        }

        lock (rec.PauseLock)
        {
            if (suspend && !rec.Suspended && ProcessNative.Suspend(pid, rec.CreatedUtc, rec.ImagePath)) // déjà en pause pour une menace : pas de seconde pause, une seule reprise la lève
            {
                rec.Suspended = true;
                rec.LaunchHoldUtc = DateTime.UtcNow;
                rec.LaunchHold = true;
                _holds[pid] = rec;
            }
        }

        // Outil de Windows sain et connu : avec le pilote, sa ligne de commande a déjà été jugée avant son démarrage. Sans
        // pilote, personne d'autre ne la lit : il est analysé comme tout lancement (le pilote, lui, les analysait tous).
        if (!interpreter && systemImage && knownClean && Engine.Driver?.Connected == true)
        {
            PublishStart(rec, 0, null);
            return;
        }

        if (!Post(() => AnalyzeStart(rec)) && rec.Suspended)
        {
            // Garde-fou : un programme ne doit jamais rester en pause faute de capacité d'analyse.
            ReleaseHold(pid, "file d'analyse saturée");
        }
    }

    /// <summary>
    /// Programme en pause dont le code en mémoire n'est pas celui du fichier (null : rien d'anormal). Le constat est refait un instant plus
    /// tard : une mise à jour qui remplace un fichier au même moment ne doit pas passer pour une ruse.
    /// </summary>
    private static string? Impostor(ProcessRecord rec)
    {
        var found = ImageIntegrity.Check(rec.Pid, rec.ImagePath);
        if (found == ImageIntegrity.Finding.None)
        {
            return null;
        }

        Thread.Sleep(40);
        return ImageIntegrity.Check(rec.Pid, rec.ImagePath) != found ? null : found == ImageIntegrity.Finding.Vanished
            ? "Ce programme a effacé son propre fichier avant de démarrer : rien ne pouvait être analysé"
            : "Le programme chargé en mémoire n'est pas le fichier du disque : ce qui s'exécute est caché aux antivirus";
    }

    /// <summary>
    /// Contenu du programme lancé (null : illisible). Rangé sur un autre ordinateur, il est lu sans jamais attendre longtemps ; sur un serveur
    /// d'Internet, il n'est pas lu du tout : le lancer de là suffit à le juger.
    /// </summary>
    private ScanResult? ScanImage(string path)
    {
        var options = Engine.CurrentScanOptions().ForLaunch();
        if (!LocalFile.IsRemote(path))
        {
            if (!Rempart.Core.Native.GuardedFile.Present(path))
            {
                return null;
            }

            // Installateur lu en partie (le programme attend) et qui paraît suspect : lu en entier avant d'être accusé. Si c'est trop long, le
            // programme démarre et l'analyse continue.
            var seen = Engine.Scanner.ScanFile(path, options);
            return seen is { CutShort: true, IsThreat: true } && seen.Score < options.MaliciousThreshold
                ? Engine.Scanner.ScanFile(path, Engine.CurrentScanOptions().ForLaunchInFull())
                : seen;
        }

        if (LocalFile.InternetServer(path) is not null)
        {
            return null;
        }

        var reading = Task.Run(() => File.Exists(path) ? Engine.Scanner.ScanFile(path, options) : null);
        return reading.Wait(ProcessTracker.RemoteReadMs) ? reading.Result : null;
    }

    /// <summary>Programme rangé sur un autre ordinateur (null : rien à en dire).</summary>
    internal static ThreatFinding? RemoteImage(string image, bool readable) =>
        LocalFile.InternetServer(image) is { } server
            ? new ThreatFinding("CMD.REMOTE", "Rempart:Trojan/RemoteLaunch", ThreatCategory.Trojan, 95,
                $"Programme lancé directement depuis un serveur d'Internet ({server}), sans être copié sur ce PC.")
            : !readable && LocalFile.IsRemote(image)
                ? new ThreatFinding("CMD.REMOTE.UNREAD", "Rempart:Behavior/RemoteLaunch", ThreatCategory.Trojan, 45,
                    "Programme lancé depuis un autre ordinateur, que Rempart n'a pas pu lire.")
                : null;

    /// <summary>Programme non approuvé qui en lance un autre en désignant un faux parent (l'Explorateur, un service de Windows…).</summary>
    private ThreatFinding? FalseParent(ProcessRecord rec, ProcessRecord creator)
    {
        if (rec.ClaimedParentPid == 0 || Engine.Processes.IsProven(creator))
        {
            return null;
        }

        string claimed = Engine.Processes.GetRecent(rec.ClaimedParentPid)?.Name ?? $"PID {rec.ClaimedParentPid}";
        return new ThreatFinding("CMD.PARENT", "Rempart:Evasion/FakeParent", ThreatCategory.Evasion, 45,
            $"« {creator.Name} » lance ce programme en le faisant passer pour lancé par « {claimed} » : une ruse pour brouiller les pistes.");
    }

    private void AnalyzeStart(ProcessRecord rec)
    {
        bool keepSuspended = false;
        try
        {
            rec.CommandLine ??= LaunchCommandLine(rec);
            var parentRecord = Engine.Processes.Get(rec.ParentPid);
            string? parentImage = parentRecord?.ImagePath;
            ScanResult? image = null;
            if (ScanImage(rec.ImagePath) is { } scanned)
            {
                image = scanned;
                rec.ImageSha256 ??= image.Sha256?.ToLowerInvariant();
            }

            // Confiance établie MAINTENANT : un programme peut ensuite renommer son propre fichier et mettre un fichier signé à sa place.
            // Signature que l'analyse vient de mettre en doute : la confiance déjà notée ne vaut plus.
            if (image?.Trust == TrustLevel.UntrustedSignature && rec.Trust?.Level == TrustLevel.Signed)
            {
                rec.Trust = null;
            }

            if (rec.Suspended && Impostor(rec) is { } trick)
            {
                _holds.TryRemove(rec.Pid, out _);
                rec.LaunchHold = false;
                keepSuspended = Engine.Response.HandleProcessThreat(rec, 95, "Rempart:Behavior/HiddenImage", ThreatCategory.Evasion, trick, this,
                    quarantineImage: false, suspendOnSuspicious: true) == ActionTaken.Suspended;
                return;
            }

            Engine.Processes.GetTrust(rec);
            var cmd = AnalyzeCommand(rec.ImagePath, rec.CommandLine, parentImage, image, parentRecord?.CommandLine);
            if (parentRecord is not null && FalseParent(rec, parentRecord) is { } lie)
            {
                cmd.Findings.Add(lie);
                cmd.Score = Math.Min(100, cmd.Score + lie.Score);
                if (cmd.ThreatName is null)
                {
                    (cmd.ThreatName, cmd.Category) = (lie.Name, lie.Category);
                }
            }

            int imageScore = image?.Score ?? 0;
            int total = Math.Min(100, imageScore + cmd.Score);
            Engine.Stories.OnLaunchAnalyzed(rec, cmd, image);
            NoteInternetLaunch(rec, image);
            if (Engine.Settings.VigilanceBrain)
            {
                try
                {
                    VigilanceOnAnalyzed(rec, image);
                }
                catch (Exception ex)
                {
                    Log.LogDebug(ex, "Vigilance : lancement non évalué : {Image}", rec.ImagePath);
                }
            }

            // Course possible : l'événement ETW est arrivé avant la demande du pilote. Si le pilote a refusé la création,
            // le lancement est déjà traité : ne pas l'arrêter une 2e fois (double comptage du garde-fou anti-boucle).
            if (total > 0 && Engine.Driver?.Connected == true && Engine.Driver.WasBlockedBeforeLaunch(rec.Pid))
            {
                rec.Handled = true;
                return;
            }

            // Décision prise : la surveillance des pauses de lancement ne doit plus reprendre ce programme pendant qu'on
            // applique le verdict (sinon elle pourrait relancer un processus qu'on vient de mettre en pause pour menace).
            _holds.TryRemove(rec.Pid, out _);
            rec.LaunchHold = false;

            PublishStart(rec, total, cmd.ThreatName ?? image?.ThreatName);

            var (malicious, suspicious) = Engine.Settings.Thresholds;

            if (image is { Verdict: Verdict.Malicious })
            {
                // Image malveillante : arrêt + quarantaine (gère aussi les autres instances).
                Engine.Response.HandleFileThreat(image, this, "Blocage au lancement");
                rec.Handled = true;
                Engine.Response.StopOrderingScript(rec, image.ThreatName ?? "Rempart:Unknown", image.Category, image.Score, this);
                CountThreat();
                return;
            }

            // Enquête : relie ce que les boucliers savent séparément du VRAI fichier en cause (programme, bibliothèque lancée
            // par rundll32, script lu par un interpréteur) — contenu, provenance, façon d'être lancé — et vérifie ses alibis.
            CaseFile? file = null;
            try
            {
                file = OpenCase(rec, image, cmd);
            }
            catch (Exception ex)
            {
                Log.LogDebug(ex, "Enquête impossible : {Image}", rec.ImagePath);
            }

            if (file is not null)
            {
                // Gestes vus avant la fin de l'étude (un virus agit dès son premier instant) : ils ont leur place au dossier.
                lock (rec.Sync)
                {
                    foreach (var (weight, text) in rec.Gestures)
                    {
                        file.Add(Lens.Behaviour, weight, text);
                    }
                }
            }

            var conclusion = file is null ? Conclusion.Nothing : Detective.Judge(file, malicious, suspicious);
            rec.Case = file is { Clues.Count: > 0 } ? file : null; // rouvert si un comportement s'ajoute

            // Comportement (ligne de commande) suspect → pause + décision ; image seulement suspecte → alerte sans pause.
            bool existingStops = total >= malicious;
            bool suspendOnSuspicious = cmd.Score >= suspicious;
            bool existingPauses = !existingStops && total >= suspicious && suspendOnSuspicious;
            if (file is not null && Escalates(conclusion, existingStops, existingPauses))
            {
                keepSuspended = ApplyConclusion(rec, file, conclusion, total, image) == ActionTaken.Suspended;
            }
            else if (total < suspicious)
            {
                PublishTrace(cmd, rec.ImagePath, rec.Pid, rec.CommandLine, parentImage, image);
            }
            else
            {
                string threat = cmd.Score >= imageScore ? cmd.ThreatName ?? image?.ThreatName ?? "Rempart:Behavior/Suspicious"
                    : image?.ThreatName ?? cmd.ThreatName ?? "Rempart:Behavior/Suspicious";
                var category = cmd.Score >= imageScore ? cmd.Category : image?.Category ?? ThreatCategory.Heuristic;
                string reason = cmd.Findings.Concat(image?.Findings ?? new List<ThreatFinding>())
                    .OrderByDescending(f => f.Score).FirstOrDefault()?.Description ?? "Lancement suspect";
                // Même décision que l'enquête : son rapport sert d'explication.
                if (conclusion.Ruling == Ruling.Stop && existingStops || conclusion.Ruling == Ruling.Pause && existingPauses)
                {
                    reason = conclusion.Report;
                }

                bool quarantine = image is { Verdict: not Verdict.Clean } && !ProcessTracker.IsAbusable(rec.ImagePath);
                if (cmd.Findings.Any(f => f.RuleId.EndsWith("MASQUERADE", StringComparison.Ordinal)))
                {
                    // Programme qui prend le nom d'un composant de Windows hors de son dossier : l'arrêter ne suffit pas, il est
                    // relancé sans fin tant que son fichier reste là. S'il n'est pas de Microsoft, il part en quarantaine ; si c'est
                    // une vraie copie, c'est la bibliothèque déposée à côté d'elle qui agit (voir RemoveSideLoaded).
                    if (Engine.Processes.GetTrust(rec).Level != TrustLevel.Microsoft)
                    {
                        quarantine = true;
                    }
                    else if (total >= malicious)
                    {
                        RemoveSideLoaded(rec.ImagePath, total);
                    }

                    if (!string.IsNullOrEmpty(parentImage))
                    {
                        reason += $" · Lancé par « {Path.GetFileName(parentImage)} »";
                    }
                }

                // Script ou installateur venu d'Internet, jugé malveillant pour son contenu : il est isolé avec l'arrêt, sinon il
                // resterait prêt à être relancé.
                string? guilty = file?.SubjectPath is { } subject && cmd.Findings.Any(f => f.RuleId is "CMD.SCRIPT" or "CMD.PACKAGE" && f.Score >= malicious) &&
                                 FromInternet(subject, DateTime.UtcNow) ? subject : null;
                var action = Engine.Response.HandleProcessThreat(rec, total, threat, category, reason, this, quarantine, suspendOnSuspicious,
                    storyFact: false, subjectPath: guilty);
                keepSuspended = action == ActionTaken.Suspended;
            }

            // Mémoire du PC : le couple « parent lance enfant » est retenu pour tout lancement laissé tranquille ; le programme
            // lui-même seulement s'il n'a montré aucun indice (on n'apprend pas l'habitude d'un intrus).
            if (Engine.Settings.MemoryBrain && !rec.Handled && !keepSuspended && total < suspicious && conclusion.Ruling < Ruling.Alert)
            {
                Engine.Memory.Learn(total < Detective.LineMinimum ? rec.ImageSha256 : null, rec.ImagePath, parentImage, DateTime.UtcNow);
            }
        }
        finally
        {
            rec.LaunchHold = false;
            _holds.TryRemove(rec.Pid, out _);
            lock (rec.PauseLock)
            {
                // Un autre cerveau l'a mis en pause pendant l'étude : ce lancement jugé sain ne le laisse pas repartir.
                keepSuspended |= !rec.Handled && Engine.Alerts.HasPendingForPid(rec.Pid);
                if (rec.Suspended && !keepSuspended && !rec.Handled)
                {
                    ProcessNative.Resume(rec.Pid);
                    rec.Suspended = false;
                }
                else if (rec.Suspended && rec.Handled && !keepSuspended)
                {
                    if (rec.CreatedUtc is null && Core.ResponseManager.HasEnded(rec))
                    {
                        ProcessNative.Resume(rec.Pid); // heure inconnue : c'est peut-être celui qui a repris ce numéro qui est en pause
                    }

                    rec.Suspended = false;
                }
            }
        }
    }

    /// <summary>
    /// Vraie copie d'un programme de Windows déposée dans un dossier de l'utilisateur : elle sert à charger une bibliothèque
    /// piégée rangée à côté d'elle, sous le nom d'une bibliothèque de Windows. Seules celles-là (non signées, même nom que
    /// dans System32, hors de Windows et de Program Files) sont mises en quarantaine.
    /// </summary>
    private void RemoveSideLoaded(string imagePath, int score)
    {
        if (Engine.Settings.ResponseMode == ResponseMode.AuditOnly || Path.GetDirectoryName(imagePath) is not { Length: > 3 } folder ||
            !IsUserLocation(imagePath))
        {
            return;
        }

        try
        {
            foreach (string library in SideLoaded(folder, p => Engine.Trust.Verify(p).Level).Where(l => !Engine.Exclusions.IsPathExcluded(l)))
            {
                Engine.Quarantine.Quarantine(library, "Rempart:Trojan/SideLoaded", ThreatCategory.Trojan, score, Name, null);
                Log.LogWarning("Bibliothèque piégée mise en quarantaine à côté de {Image} : {Library}", imagePath, library);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            Log.LogWarning(ex, "Bibliothèques voisines non vérifiées : {Image}", imagePath);
        }
    }

    /// <summary>Bibliothèques non signées d'un dossier qui portent le nom d'une bibliothèque de System32.</summary>
    internal static List<string> SideLoaded(string folder, Func<string, TrustLevel> trustOf) =>
        Directory.EnumerateFiles(folder, "*.dll").Take(200)
            .Where(l => File.Exists(Path.Combine(Environment.SystemDirectory, Path.GetFileName(l))) &&
                        trustOf(l) is TrustLevel.Unsigned or TrustLevel.InvalidSignature or TrustLevel.UntrustedSignature)
            .ToList();

    /// <summary>
    /// Ligne de commande d'un lancement : celle que le noyau a figée à la création (session ETW dédiée), sinon celle lue dans
    /// la mémoire du processus. Un programme déjà terminé n'a plus de mémoire lisible : on attend alors un court instant
    /// l'événement du noyau, livré par une autre session que celle du démarrage. Sans cela, sans pilote, un reg.exe ou un
    /// cmd /c de quelques millisecondes était jugé sans sa commande, donc jamais vu.
    /// </summary>
    private string? LaunchCommandLine(ProcessRecord rec)
    {
        var kernel = Engine.KernelProcesses;
        if (kernel.TryGet(rec.Pid, rec.ImagePath, rec.StartUtc, out var seen) && !string.IsNullOrEmpty(seen.CommandLine))
        {
            return seen.CommandLine;
        }

        string? live = ProcessNative.GetCommandLine(rec.Pid);
        if (!string.IsNullOrEmpty(live))
        {
            return live;
        }

        string? late = kernel.WaitForCommandLine(rec.Pid, rec.ImagePath, rec.StartUtc, KernelCommandLineWaitMs);
        return string.IsNullOrEmpty(late) ? null : late;
    }

    /// <summary>Attente maximale de la ligne de commande du noyau pour un programme déjà terminé.</summary>
    private const int KernelCommandLineWaitMs = 2000;

    /// <summary>
    /// Une pause de lancement ne dure jamais plus de <see cref="MaxLaunchHold"/>, quoi qu'il arrive à l'analyse (fichier
    /// énorme, file engorgée, appel système bloqué) : sans ce garde-fou, une rafale de lancements pouvait laisser des
    /// programmes — et les scripts qui les attendent — figés indéfiniment.
    /// </summary>
    private void ReleaseOverdueHolds()
    {
        try
        {
            var now = DateTime.UtcNow;
            foreach (var (pid, rec) in _holds)
            {
                if (!rec.LaunchHold || rec.Handled || !rec.Suspended)
                {
                    _holds.TryRemove(pid, out _);
                    continue;
                }

                if (now - rec.LaunchHoldUtc >= MaxLaunchHold)
                {
                    ReleaseHold(pid, "analyse plus longue que prévu");
                }
            }

            foreach (var (pid, early) in _earlyHolds)
            {
                if (!early.Done.IsSet)
                {
                    continue;
                }

                if (!early.Suspended)
                {
                    if (now - early.CreatedUtc >= TimeSpan.FromSeconds(30))
                    {
                        // Pas de pause posée (programme terminé avant) et jamais repris par le chemin habituel : rien à lever,
                        // mais le lancement suspect est consigné (avant, il disparaissait sans trace).
                        ReleaseEarlyHold(pid, "programme terminé avant la pause", publish: true);
                    }
                }
                else if (now - early.AtUtc >= MaxLaunchHold)
                {
                    ReleaseEarlyHold(pid, "événement de démarrage non reçu", publish: true);
                }
            }
        }
        catch (Exception ex)
        {
            Log.LogDebug(ex, "Surveillance des pauses de lancement interrompue");
        }
    }

    private void ReleaseHold(int pid, string why)
    {
        if (!_holds.TryRemove(pid, out var rec) || !rec.LaunchHold)
        {
            return;
        }

        rec.LaunchHold = false;
        lock (rec.PauseLock)
        {
            if (rec.Suspended && !rec.Handled && !Engine.Alerts.HasPendingForPid(pid))
            {
                ProcessNative.Resume(pid);
                rec.Suspended = false;
                Log.LogInformation("Pause de lancement levée ({Why}) : {Name} (PID {Pid}), analyse poursuivie en arrière-plan", why, rec.Name, pid);
            }
        }
    }

    private void PublishStart(ProcessRecord rec, int score, string? threat)
    {
        string? cmd = rec.CommandLine;
        if (cmd is { Length: > 400 })
        {
            cmd = cmd[..400] + "…";
        }

        Engine.Activity.Publish(new ActivityEvent
        {
            Kind = ActivityKind.ProcessStart,
            Severity = Severity.Info,
            Title = $"Processus lancé : {rec.Name}",
            Detail = cmd,
            ProcessName = rec.Name,
            Pid = rec.Pid,
            Path = rec.ImagePath,
            ShieldId = Id,
            Score = score,
            ThreatName = threat
        });
    }

    // L'injection de code et le code caché en mémoire sont jugés par Behavior.BehaviorJudge (« Discernement »).

    private void CheckSelfTermination(int callerPid)
    {
        var caller = Engine.Processes.Get(callerPid);
        if (caller is null || Engine.Processes.IsProven(caller) || Engine.Processes.IsCritical(caller))
        {
            return;
        }

        Engine.Response.HandleProcessThreat(caller, 95, "Rempart:Behavior/AntivirusTampering", ThreatCategory.Evasion,
            $"{caller.Name} a tenté d'arrêter le service de protection Rempart.", this, quarantineImage: true, suspendOnSuspicious: true);
    }

    // ------------------------------------------------------------------ Mode dégradé (sans ETW)

    private void PollProcesses()
    {
        try
        {
            var snapshot = ProcessNative.Snapshot();
            var current = new HashSet<int>();
            foreach (var entry in snapshot)
            {
                current.Add(entry.Pid);
                if (_knownPids.Contains(entry.Pid))
                {
                    continue;
                }

                string image = ProcessNative.GetImagePath(entry.Pid) ?? entry.ExeName;
                OnProcessStarted(entry.Pid, entry.ParentPid, image, fromEtw: false);
            }

            _knownPids = current;
        }
        catch (Exception ex)
        {
            Log.LogDebug(ex, "Sondage des processus impossible");
        }
    }

    private void PruneDead()
    {
        if (_usingEtw)
        {
            PruneLaunchMarks();
            return;
        }

        foreach (var rec in Engine.Processes.Prune())
        {
            Engine.Alerts.RemoveForPid(rec.Pid, processExited: true);
        }
    }
}
