using System.Collections.Concurrent;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Extensions.Logging;
using Rempart.Core.Engine;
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
public sealed class ProcessShield : ShieldBase
{
    private const string Owner = "process";
    private readonly BlockingCollection<Action> _work = new(new ConcurrentQueue<Action>(), 10_000);
    private readonly List<Thread> _workers = new();
    private readonly string _system32 = Environment.SystemDirectory.TrimEnd('\\') + "\\";
    private readonly string _sysWow64 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SysWOW64") + "\\";
    private CancellationTokenSource? _cts;
    private Timer? _poll;
    private Timer? _prune;
    private HashSet<int> _knownPids = new();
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
        for (int i = 0; i < Math.Clamp(Environment.ProcessorCount / 2, 2, 6); i++)
        {
            var t = new Thread(WorkerLoop) { IsBackground = true, Name = $"Rempart Process #{i}" };
            t.Start();
            _workers.Add(t);
        }

        _judge = new Behavior.BehaviorJudge(Engine, this, Log);
        _usingEtw = Engine.Etw.IsRunning;
        if (_usingEtw)
        {
            // 0x10 = PROCESS, 0x20 = THREAD ; 1 = ProcessStart, 2 = ProcessStop, 3 = ThreadStart
            Engine.Etw.Subscribe(Owner, EtwHub.KernelProcess, 0x10 | 0x20, new[] { 1, 2, 3 }, OnKernelProcess);
            // 2 = TerminateProcess (autodéfense), 5 = ouverture d'un processus (droits demandés)
            Engine.Etw.Subscribe(Owner, EtwHub.KernelAudit, ulong.MaxValue, new[] { 2, 5 }, OnKernelAudit);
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
        _poll?.Dispose();
        _prune?.Dispose();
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

        string? parentImage = Engine.Processes.Get(request.CreatingProcessId)?.ImagePath ?? Engine.Processes.Get(request.ParentProcessId)?.ImagePath;
        ScanResult? scan = File.Exists(image) ? Engine.Scanner.ScanFile(image, Engine.CurrentScanOptions()) : null;
        var cmd = AnalyzeCommand(image, request.CommandLine, parentImage, scan);

        var (malicious, suspicious) = settings.Thresholds;
        int imageScore = scan?.Score ?? 0;
        int total = Math.Min(100, imageScore + cmd.Score);
        bool imageMalicious = scan is { Verdict: Verdict.Malicious };
        if (!imageMalicious && total < malicious)
        {
            Engine.Driver?.RecordPreLaunch(request.ProcessId, total, blocked: false);
            if (total < suspicious)
            {
                PublishTrace(cmd, image, request.ProcessId, request.CommandLine, parentImage);
            }

            return true;
        }

        string threat = imageMalicious ? scan!.ThreatName ?? "Rempart:Heur/Malicious"
            : cmd.Score >= imageScore ? cmd.ThreatName ?? scan?.ThreatName ?? "Rempart:Behavior/Malicious"
            : scan?.ThreatName ?? cmd.ThreatName ?? "Rempart:Behavior/Malicious";

        // Garde-fou anti-boucle : un programme Windows bloqué à répétition pour la même raison n'est plus bloqué d'office ;
        // il démarre et le chemin habituel le met en pause en demandant votre décision.
        if (scan?.Trust == TrustLevel.Microsoft && !Engine.Response.TryRecordSystemBlock(image, threat))
        {
            Engine.Driver?.RecordPreLaunch(request.ProcessId, Math.Min(total, malicious - 1), blocked: false);
            return true;
        }

        Engine.Driver?.RecordPreLaunch(request.ProcessId, total, blocked: true);
        CountThreat();
        string name = Path.GetFileName(image);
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

    // ------------------------------------------------------------------ Outils légitimes : contexte et traces

    /// <summary>Un fichier téléchargé par un script reste suivi une journée entière : le lancer « plus tard » n'efface pas sa trace.</summary>
    private static readonly TimeSpan DownloadMemory = TimeSpan.FromHours(24);

    /// <summary>Durée pendant laquelle les nouveaux fichiers d'un processus qui télécharge sont suivis (archive extraite…).</summary>
    private static readonly TimeSpan TransferWindow = TimeSpan.FromMinutes(10);
    private readonly ConcurrentDictionary<int, (DateTime Until, string By)> _transfers = new();
    private readonly ConcurrentDictionary<string, (DateTime Utc, string By)> _downloads = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTime> _traces = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Ligne de commande + contexte : script visé, fichier téléchargé à l'instant, maintenance de Rempart, parent de confiance.</summary>
    private CommandLineAnalysis AnalyzeCommand(string image, string? commandLine, string? parentImage, ScanResult? scan)
    {
        var cmd = CommandLineAnalyzer.Analyze(Engine.Scanner.Rules, image, commandLine, parentImage);
        bool changed = false;

        // Programme inconnu qui reçoit une adresse Internet et un fichier à écrire.
        bool unknown = scan is null || scan.Trust is not (TrustLevel.Microsoft or TrustLevel.Signed);
        if (unknown && ToolAbuse.UnknownDownloader(image, commandLine) is { } downloader)
        {
            cmd.Findings.Add(new ThreatFinding("CMD.TOOL." + downloader.Id, downloader.ThreatName, downloader.Category, downloader.Score, downloader.Description));
            cmd.TransferDestination ??= downloader.Destination;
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

        // Mémoire immunitaire : la même attaque déjà bloquée, relancée avec une autre charge ou depuis un autre dossier.
        if (Engine.Immune?.MatchCommand(commandLine, image) is { } recalled)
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
        }

        // Réglage « Bloquer » : l'outil qui télécharge ou envoie des fichiers est refusé (jamais le terminal lui-même).
        if (Engine.Settings.ScriptDownloads == TransferPolicy.Block && !ProcessTracker.IsShell(image) &&
            cmd.ToolFinding is { Category: ThreatCategory.Downloader, Score: >= 20 } transfer && transfer.Score < Engine.Settings.Thresholds.Malicious)
        {
            transfer.Score = Math.Max(85, Engine.Settings.Thresholds.Malicious);
            transfer.Description += " Refusé par votre réglage « Téléchargements par script : Bloquer ».";
            changed = true;
        }

        if (changed)
        {
            int tools = cmd.ToolFinding?.Score ?? 0;
            cmd.Score = Math.Min(100, tools + cmd.Findings.Where(f => !f.RuleId.StartsWith("CMD.TOOL.", StringComparison.Ordinal)).Sum(f => f.Score));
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

                var result = Engine.Scanner.ScanFile(arg, Engine.CurrentScanOptions());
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
    private void PublishTrace(CommandLineAnalysis cmd, string image, int pid, string? commandLine, string? parentImage)
    {
        var top = cmd.ToolFinding ?? (cmd.Score >= 30 ? cmd.Findings.MaxBy(f => f.Score) : null);
        if (top is { Category: ThreatCategory.Downloader or ThreatCategory.Trojan })
        {
            FlagTransfer(pid, Path.GetFileName(image));
        }

        if (top is not null)
        {
            string parent = string.IsNullOrEmpty(parentImage) ? "" : $" Demandé par {Path.GetFileName(parentImage)}.";
            Trace(top, Path.GetFileName(image), image, pid, top.Description + parent +
                (string.IsNullOrEmpty(commandLine) ? "" : $" Commande : {Truncate(commandLine, 300)}"), this, commandLine ?? "");
        }
    }

    /// <summary>Trace partagée par les boucliers (processus, scripts).</summary>
    public void Trace(ThreatFinding finding, string name, string? path, int pid, string detail, ShieldBase shield, string key)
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
            Score = finding.Score
        });
    }

    private static string Truncate(string text, int max) => text.Length <= max ? text : text[..max] + "…";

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
                    Log.LogDebug(ex, "Erreur d'analyse de processus");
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

    private void OnKernelProcess(TraceEvent e)
    {
        switch ((int)e.ID)
        {
            case 1:
            {
                int pid = EtwHub.GetInt(e, "ProcessID", 0);
                // v0-2 : ParentProcessID est le 3e champ ; v3+ : le 4e (ajout de ProcessSequenceNumber).
                int ppid = EtwHub.GetInt(e, "ParentProcessID", (int)e.Version >= 3 ? 3 : 2);
                string image = NtPathConverter.ToDosPath(EtwHub.GetPath(e, "ImageName"));
                if (pid > 4)
                {
                    if (string.IsNullOrEmpty(image))
                    {
                        image = ProcessNative.GetImagePath(pid) ?? "";
                    }

                    OnProcessStarted(pid, ppid, image, fromEtw: true);
                }

                break;
            }

            case 2:
            {
                int pid = EtwHub.GetInt(e, "ProcessID", 0);
                if (pid > 4)
                {
                    Engine.Processes.OnStop(pid);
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
                _judge?.OnThreadStarted(creator, target, tid, start);
                break;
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

    private void OnProcessStarted(int pid, int ppid, string image, bool fromEtw)
    {
        var rec = Engine.Processes.OnStart(pid, ppid, image, DateTime.UtcNow);
        _judge?.OnProcessStarted(rec);
        CountEvent();
        if (!_transfers.IsEmpty && _transfers.TryGetValue(ppid, out var inherited) && ProcessTracker.IsAbusable(image))
        {
            _transfers[pid] = inherited; // l'outil lancé par le script qui télécharge (extraction d'archive…) est suivi lui aussi
        }

        Engine.IncrementProcessesMonitored();
        Engine.Network.Firewall.OnProcessStarted(rec);

        if ((pid == Environment.ProcessId || Rempart.Service.Agents.AgentSupervisor.IsAgent(pid)) || string.IsNullOrEmpty(image) || Engine.Exclusions.IsProcessExcluded(image))
        {
            return;
        }

        // Outils de Windows (msiexec, sc, schtasks, PowerShell…) lancés par Rempart ou ses agents pour désinstaller ou
        // nettoyer : c'est Rempart qui travaille, on ne juge pas leur ligne de commande.
        if ((ppid == Environment.ProcessId || Rempart.Service.Agents.AgentSupervisor.IsAgent(ppid)) &&
            image.StartsWith(Environment.SystemDirectory + "\\", StringComparison.OrdinalIgnoreCase))
        {
            PublishStart(rec, 0, null);
            return;
        }

        if (!ProcessTracker.HasVerifiablePath(rec))
        {
            // Chemin illisible (processus d'un autre compte sans droits admin) : simple journalisation.
            PublishStart(rec, 0, null);
            return;
        }

        // Le pilote noyau calcule en ce moment le verdict de ce lancement : on l'attend (hors du thread ETW) au lieu
        // d'analyser et de réagir une seconde fois.
        if (Engine.Driver is { Connected: true } driver && driver.IsPending(pid))
        {
            if (!Post(() =>
                {
                    driver.WaitPending(pid, TimeSpan.FromSeconds(5));
                    ContinueStart(rec, image, fromEtw);
                }))
            {
                ContinueStart(rec, image, fromEtw);
            }

            return;
        }

        ContinueStart(rec, image, fromEtw);
    }

    private void ContinueStart(ProcessRecord rec, string image, bool fromEtw)
    {
        int pid = rec.Pid;
        if (Engine.Driver?.TryTakePreLaunch(pid, out var pre) == true)
        {
            if (pre.Blocked)
            {
                rec.Handled = true; // création refusée par le pilote : déjà traité et journalisé
                return;
            }

            if (pre.Score < Engine.Settings.Thresholds.Suspicious)
            {
                PublishStart(rec, pre.Score, null); // analysé avant démarrage et jugé sain : pas de pause
                return;
            }
        }

        bool interpreter = ProcessTracker.IsAbusable(image) || ToolAbuse.IsWatchedTool(image);
        bool systemImage = image.StartsWith(_system32, StringComparison.OrdinalIgnoreCase) ||
                           image.StartsWith(_sysWow64, StringComparison.OrdinalIgnoreCase);
        bool knownClean = Engine.Scanner.TryGetCachedClean(image);

        bool suspend = fromEtw && Engine.Settings.LaunchBlocking && Engine.Settings.ResponseMode == ResponseMode.Automatic &&
                       (interpreter || (!systemImage && !knownClean));
        if (suspend && ProcessNative.Suspend(pid))
        {
            rec.Suspended = true;
        }

        if (!interpreter && systemImage && knownClean)
        {
            PublishStart(rec, 0, null);
            return;
        }

        if (!Post(() => AnalyzeStart(rec)) && rec.Suspended)
        {
            // Garde-fou : un programme ne doit jamais rester en pause faute de capacité d'analyse.
            ProcessNative.Resume(pid);
            rec.Suspended = false;
        }
    }

    private void AnalyzeStart(ProcessRecord rec)
    {
        bool keepSuspended = false;
        try
        {
            rec.CommandLine ??= ProcessNative.GetCommandLine(rec.Pid);
            string? parentImage = Engine.Processes.Get(rec.ParentPid)?.ImagePath;
            ScanResult? image = null;
            if (File.Exists(rec.ImagePath))
            {
                image = Engine.Scanner.ScanFile(rec.ImagePath, Engine.CurrentScanOptions());
            }

            // Confiance établie MAINTENANT : un programme peut ensuite renommer son propre fichier et mettre un fichier signé à sa place.
            Engine.Processes.GetTrust(rec);
            var cmd = AnalyzeCommand(rec.ImagePath, rec.CommandLine, parentImage, image);

            int imageScore = image?.Score ?? 0;
            int total = Math.Min(100, imageScore + cmd.Score);

            // Course possible : l'événement ETW est arrivé avant la demande du pilote. Si le pilote a refusé la création,
            // le lancement est déjà traité : ne pas l'arrêter une 2e fois (double comptage du garde-fou anti-boucle).
            if (total > 0 && Engine.Driver?.Connected == true && Engine.Driver.WasBlockedBeforeLaunch(rec.Pid))
            {
                rec.Handled = true;
                return;
            }

            PublishStart(rec, total, cmd.ThreatName ?? image?.ThreatName);

            var (malicious, suspicious) = Engine.Settings.Thresholds;

            if (image is { Verdict: Verdict.Malicious })
            {
                // Image malveillante : arrêt + quarantaine (gère aussi les autres instances).
                Engine.Response.HandleFileThreat(image, this, "Blocage au lancement");
                rec.Handled = true;
                CountThreat();
                return;
            }

            if (total < suspicious)
            {
                PublishTrace(cmd, rec.ImagePath, rec.Pid, rec.CommandLine, parentImage);
            }
            else
            {
                string threat = cmd.Score >= imageScore ? cmd.ThreatName ?? image?.ThreatName ?? "Rempart:Behavior/Suspicious"
                    : image?.ThreatName ?? cmd.ThreatName ?? "Rempart:Behavior/Suspicious";
                var category = cmd.Score >= imageScore ? cmd.Category : image?.Category ?? ThreatCategory.Heuristic;
                string reason = cmd.Findings.Concat(image?.Findings ?? new List<ThreatFinding>())
                    .OrderByDescending(f => f.Score).FirstOrDefault()?.Description ?? "Lancement suspect";
                bool quarantine = image is { Verdict: not Verdict.Clean } && !ProcessTracker.IsAbusable(rec.ImagePath);
                // Comportement (ligne de commande) suspect → pause + décision ; image seulement suspecte → alerte sans pause.
                bool suspendOnSuspicious = cmd.Score >= suspicious;
                var action = Engine.Response.HandleProcessThreat(rec, total, threat, category, reason, this, quarantine, suspendOnSuspicious);
                keepSuspended = action == ActionTaken.Suspended;
            }
        }
        finally
        {
            if (rec.Suspended && !keepSuspended && !rec.Handled)
            {
                ProcessNative.Resume(rec.Pid);
                rec.Suspended = false;
            }
            else if (rec.Suspended && rec.Handled && !keepSuspended)
            {
                rec.Suspended = false;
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
        if (caller is null || Engine.Processes.IsTrustedForBehavior(caller) || Engine.Processes.IsCritical(caller))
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
            return;
        }

        foreach (var rec in Engine.Processes.Prune())
        {
            Engine.Alerts.RemoveForPid(rec.Pid, processExited: true);
        }
    }
}
