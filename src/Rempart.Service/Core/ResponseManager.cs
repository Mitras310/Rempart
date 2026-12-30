using Microsoft.Extensions.Logging;
using Rempart.Core.Engine.Investigation;
using Rempart.Core.Models;
using Rempart.Core.Services;
using Rempart.Core.Native;
using Rempart.Core.Util;
using Rempart.Service.Native;
using Rempart.Service.Shields;

namespace Rempart.Service.Core;

/// <summary>
/// Réponse centralisée aux menaces, en respectant le mode (automatique / surveillance seule) et les garde-fous :
/// jamais d'arrêt d'un processus critique, jamais de quarantaine d'un binaire Microsoft, réseau coupé avant tout.
/// </summary>
public sealed class ResponseManager
{
    private readonly ProtectionEngine _engine;
    private readonly ILogger _log;

    public ResponseManager(ProtectionEngine engine)
    {
        _engine = engine;
        _log = engine.LoggerFactory.CreateLogger<ResponseManager>();
        Family = new FamilyPause(engine, _log);
    }

    /// <summary>Les programmes gelés avec celui qui est en pause.</summary>
    internal FamilyPause Family { get; }

    private bool AuditOnly => _engine.Settings.ResponseMode == ResponseMode.AuditOnly;

    /// <summary>Phrase terminée par un point, pour que la suivante ne s'y colle pas (« … pour se cacher Programme inconnu… »).</summary>
    internal static string Sentence(string text) =>
        text.TrimEnd() is { Length: > 0 } t && t[^1] is not ('.' or '!' or '?' or '…' or ':') ? t + "." : text;

    /// <summary>Arrêts récents de programmes signés Microsoft, par (image, menace) : garde-fou contre les arrêts en boucle.</summary>
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, List<DateTime>> _systemTerminations =
        new(StringComparer.OrdinalIgnoreCase);

    private static readonly TimeSpan RepeatWindow = TimeSpan.FromMinutes(15);

    private int RecentSystemTerminations(string key)
    {
        if (!_systemTerminations.TryGetValue(key, out var list))
        {
            return 0;
        }

        lock (list)
        {
            list.RemoveAll(t => DateTime.UtcNow - t > RepeatWindow);
            return list.Count;
        }
    }

    /// <summary>
    /// Blocage avant démarrage d'un programme signé Microsoft (pilote noyau) : soumis au même garde-fou que les arrêts.
    /// Retourne false si ce programme a déjà été bloqué 2 fois en 15 minutes pour la même raison (il faut alors demander).
    /// </summary>
    public bool TryRecordSystemBlock(string imagePath, string threatName)
    {
        string key = imagePath + "|" + threatName;
        if (RecentSystemTerminations(key) >= 2)
        {
            return false;
        }

        RecordSystemTermination(key);
        return true;
    }

    private void RecordSystemTermination(string key)
    {
        var list = _systemTerminations.GetOrAdd(key, _ => new List<DateTime>());
        lock (list)
        {
            list.Add(DateTime.UtcNow);
        }
    }

    /// <summary>Isole l'image d'un processus malveillant (jamais un outil de Windows détournable ni un fichier signé Microsoft).</summary>
    private bool QuarantineImage(ProcessRecord proc, bool quarantineImage, string threatName, ThreatCategory category, int score, ShieldBase shield)
    {
        if (!quarantineImage || LocalFile.IsRemote(proc.ImagePath) || !GuardedFile.Present(proc.ImagePath) || ProcessTracker.IsAbusable(proc.ImagePath) ||
            _engine.Processes.GetTrust(proc).Level == TrustLevel.Microsoft)
        {
            return false;
        }

        try
        {
            // Laisser au système le temps de libérer l'image.
            Thread.Sleep(300);
            _engine.Quarantine.Quarantine(proc.ImagePath, threatName, category, score, shield.Name, null);
            return true;
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Quarantaine de l'image impossible : {Path}", proc.ImagePath);
            return false;
        }
    }

    /// <summary>
    /// Quarantaine du fichier en cause désigné par une enquête, quand ce n'est pas l'image du processus arrêté. Jamais un
    /// fichier de Windows, ni un fichier signé par Microsoft.
    /// </summary>
    private bool QuarantineSubject(ProcessRecord proc, string? subjectPath, string threatName, ThreatCategory category, int score, ShieldBase shield)
    {
        if (string.IsNullOrEmpty(subjectPath) || subjectPath.Equals(proc.ImagePath, StringComparison.OrdinalIgnoreCase) ||
            !GuardedFile.Present(subjectPath) || BelongsToWindows(subjectPath) || _engine.Trust.Verify(subjectPath).Level == TrustLevel.Microsoft)
        {
            return false;
        }

        try
        {
            Thread.Sleep(300); // le temps que Windows libère le fichier chargé par le processus arrêté
            _engine.Quarantine.Quarantine(subjectPath, threatName, category, score, shield.Name, null);
            return true;
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Quarantaine du fichier en cause impossible : {Path}", subjectPath);
            return false;
        }
    }

    /// <summary>
    /// Fichier rangé dans une partie de Windows où seul le système écrit. Les dossiers de Windows ouverts à tous (Temp, Tasks, Tracing…) n'en
    /// font pas partie : les virus y déposent volontiers leurs bibliothèques, justement parce que « c'est dans Windows ».
    /// </summary>
    internal static bool BelongsToWindows(string path) =>
        path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase) &&
        Rempart.Core.Engine.ScanEngine.GetLocationTrust(path) != Rempart.Core.Engine.ScanEngine.LocationTrust.None;

    /// <summary>
    /// Un programme vient d'être jugé malveillant : le script venu d'Internet qui l'a lancé (directement, ou à travers d'autres
    /// interpréteurs) est arrêté et isolé lui aussi. Sans cela, il continue son travail : au labo du 18/12, le virus était arrêté,
    /// mais son script s'inscrivait quand même dans le planificateur de tâches.
    /// </summary>
    public void StopOrderingScript(ProcessRecord culprit, string threatName, ThreatCategory category, int score, ShieldBase shield)
    {
        try
        {
            ProcessRecord? author = null;
            string? script = null;
            var current = culprit;
            for (int depth = 0; depth < 8; depth++)
            {
                var parent = _engine.Processes.GetRecent(current.ParentPid);
                if (parent is null || parent.Pid == current.Pid || parent.StartUtc > current.StartUtc.AddSeconds(2) || !ProcessTracker.IsAbusable(parent.ImagePath))
                {
                    break; // l'Explorateur, un navigateur, un programme ordinaire : la remontée s'arrête là
                }

                if (_engine.ProcessShield.InternetScript(parent) is { } found)
                {
                    (author, script) = (parent, found);
                }

                current = parent;
            }

            if (author is null || script is null || author.Handled || AuditOnly || _engine.Processes.IsCritical(author) ||
                _engine.Processes.IsUserTrusted(author, _engine.Exclusions) || _engine.Exclusions.IsProcessExcluded(script))
            {
                return;
            }

            lock (author.Sync)
            {
                if (author.AllowedThreats.Count > 0)
                {
                    return; // l'utilisateur a déjà laissé ce script continuer
                }
            }

            author.Handled = true;
            bool ended = HasEnded(author);
            bool stopped = ended || TerminateTree(author, "script qui a lancé un programme malveillant");
            bool isolated = QuarantineSubject(author, script, threatName, category, score, shield);
            if (!isolated && (ended || !stopped))
            {
                return; // rien n'a pu être fait de plus : pas de ligne trompeuse dans l'activité
            }

            _engine.Alerts.RemoveForPid(author.Pid);
            var action = isolated ? ActionTaken.Quarantined : ActionTaken.Terminated;
            Publish(ActivityKind.Detection, Severity.Critical, $"Script d'origine arrêté : {Path.GetFileName(script)}",
                $"Ce script venu d'Internet a lancé un programme malveillant ({culprit.Name}).{(isolated ? " Fichier mis en quarantaine." : "")}",
                script, author.Name, author.Pid, shield.Id, action, threatName, score);
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Script d'origine non traité : PID {Pid}", culprit.ParentPid);
        }
    }

    /// <summary>Fichiers suspects déjà notés dans l'activité (chemin, contenu et score → date).</summary>
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, DateTime> _noticed = new(StringComparer.OrdinalIgnoreCase);

    private readonly RemovalGate _removals = new();

    private bool FirstNotice(ScanResult result)
    {
        var now = DateTime.UtcNow;
        foreach (var old in _noticed.Where(n => now - n.Value > TimeSpan.FromMinutes(10)).ToList())
        {
            _noticed.TryRemove(old.Key, out _);
        }

        return _noticed.TryAdd($"{result.Path}|{result.Sha256}|{result.Score}", now);
    }

    /// <summary>Fichier détecté (temps réel, analyse, lancement). Malveillant → quarantaine ; suspect → alerte.</summary>
    public ActionTaken HandleFileThreat(ScanResult result, ShieldBase? shield, string source)
    {
        if (result.Verdict == Verdict.Clean)
        {
            return ActionTaken.None;
        }

        _engine.Memory.Forget(result.Sha256); // signalé : jamais « habituel » pour la mémoire du PC
        string fileName = Path.GetFileName(result.Path);
        if (result.Verdict == Verdict.Suspicious)
        {
            _engine.Alerts.Raise(new PendingAlert
            {
                Kind = AlertKind.SuspiciousFile,
                Severity = Severity.Medium,
                Title = $"Fichier suspect : {fileName}",
                Detail = $"Rempart n'est pas certain (score {result.Score}/100) : {result.Findings.FirstOrDefault()?.Description} " +
                         "Si ce fichier fait partie d'un logiciel que vous avez installé vous-même, faites-lui confiance ; sinon, isolez-le.",
                Path = result.Path,
                ThreatName = result.ThreatName,
                Score = result.Score,
                ShieldId = shield?.Id
            });
            // Le même fichier, inchangé, est relu plusieurs fois de suite (copie, marque du Web, ouverture) : une seule ligne dans
            // l'activité. Son lancement, lui, est toujours noté.
            if (shield is ProcessShield || FirstNotice(result))
            {
                Publish(ActivityKind.Detection, Severity.Medium, $"Fichier suspect : {fileName}", result.ThreatName, result.Path,
                    null, null, shield?.Id, ActionTaken.Logged, result.ThreatName, result.Score);
            }

            result.Action = ActionTaken.Logged;
            return ActionTaken.Logged;
        }

        if (AuditOnly)
        {
            Publish(ActivityKind.Detection, Severity.High, $"Menace détectée (surveillance seule) : {fileName}",
                $"{result.ThreatName} — aucune action (mode surveillance).", result.Path, null, null, shield?.Id,
                ActionTaken.Logged, result.ThreatName, result.Score);
            result.Action = ActionTaken.Logged;
            return ActionTaken.Logged;
        }

        // Arrêter les processus qui exécutent ce fichier avant de le neutraliser.
        int stopped = 0;
        foreach (var proc in _engine.Processes.ByImage(result.Path))
        {
            if (!_engine.Processes.IsCritical(proc) && TerminateTree(proc, "Image malveillante"))
            {
                stopped++;
            }
        }

        // Fichier d'un autre ordinateur : le programme est arrêté ici, son fichier n'est pas à nous.
        if (stopped > 0 && LocalFile.IsRemote(result.Path))
        {
            shield?.CountThreat();
            _engine.RecordThreat();
            result.Action = ActionTaken.Terminated;
            Publish(ActivityKind.Detection, Severity.Critical, $"Processus malveillant arrêté : {fileName}",
                $"{result.ThreatName} — programme lancé depuis un autre ordinateur : arrêté ici, son fichier reste là-bas.",
                result.Path, null, null, shield?.Id, ActionTaken.Terminated, result.ThreatName, result.Score);
            _engine.BroadcastDetection(result.ThreatName ?? "Menace", fileName, "Arrêté");
            return ActionTaken.Terminated;
        }

        try
        {
            QuarantineItem item = null!;
            if (!_removals.Once(result.Path, () => item = _engine.Quarantine.Quarantine(result.Path, result.ThreatName ?? "Rempart:Unknown", result.Category,
                    result.Score, source, result.Sha256, Rempart.Core.Engine.Immune.ImmuneLearner.RestsOnOneRule(result.Findings))))
            {
                result.Action = ActionTaken.Quarantined;
                return ActionTaken.Quarantined;
            }

            shield?.CountThreat();
            _engine.RecordThreat();
            result.Action = ActionTaken.Quarantined;
            Publish(ActivityKind.Detection, Severity.Critical, $"Menace neutralisée : {fileName}",
                $"{result.ThreatName} — mis en quarantaine{(item.PendingDeletion ? " (suppression au redémarrage)" : "")}.",
                result.Path, null, null, shield?.Id, ActionTaken.Quarantined, result.ThreatName, result.Score);
            _engine.BroadcastDetection(result.ThreatName ?? "Menace", fileName, "Mis en quarantaine");
            return ActionTaken.Quarantined;
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Mise en quarantaine impossible : {Path}", result.Path);
            _engine.Alerts.Raise(new PendingAlert
            {
                Kind = AlertKind.SuspiciousFile,
                Severity = Severity.High,
                Title = $"Menace non neutralisée : {fileName}",
                Detail = $"{result.ThreatName}. Mise en quarantaine impossible : {ex.Message}",
                Path = result.Path,
                ThreatName = result.ThreatName,
                Score = result.Score,
                ShieldId = shield?.Id
            });
            Publish(ActivityKind.Detection, Severity.Critical, $"Menace détectée : {fileName}",
                $"{result.ThreatName} — quarantaine impossible ({ex.Message}).", result.Path, null, null, shield?.Id,
                ActionTaken.Blocked, result.ThreatName, result.Score);
            result.Action = ActionTaken.Blocked;
            return ActionTaken.Blocked;
        }
    }

    /// <summary>
    /// Comportement malveillant d'un processus. Score ≥ seuil malveillant → arrêt de l'arborescence (+ quarantaine de l'image) ;
    /// score ≥ seuil suspect → suspension et demande de décision (ou simple alerte).
    /// </summary>
    /// <param name="storyFact">Faux quand l'indice a déjà été décomposé pour le fil d'attaque (analyse d'un lancement).</param>
    /// <param name="lens">Angle de l'enquête auquel appartient l'indice : comportement, ou réseau (gardien du réseau).</param>
    /// <param name="subjectPath">Fichier en cause désigné par l'enquête quand ce n'est pas l'image (bibliothèque lancée par
    /// rundll32, script lu par un interpréteur) : mis en quarantaine avec l'arrêt.</param>
    /// <param name="news">Fil d'attaque : ce qu'il apprend de plus que le dossier du programme (null : tout est nouveau).</param>
    /// <param name="accomplices">Fil d'attaque : autres programmes de la même attaque, gelés avec celui-ci s'il est mis en pause.</param>
    public ActionTaken HandleProcessThreat(ProcessRecord proc, int score, string threatName, ThreatCategory category, string reason,
        ShieldBase shield, bool quarantineImage, bool suspendOnSuspicious, bool blockNetwork = false, bool storyFact = true,
        string? subjectPath = null, Lens lens = Lens.Behaviour, int? news = null, IReadOnlyCollection<ProcessRecord>? accomplices = null)
    {
        int fresh = Math.Min(score, news ?? score);
        if (storyFact)
        {
            _engine.Stories.OnThreat(proc, score, threatName, category, reason);
            if (lens == Lens.Behaviour && fresh > 0)
            {
                lock (proc.Sync)
                {
                    if (proc.Gestures.Count < 8 && !proc.Gestures.Contains((fresh, reason)))
                    {
                        proc.Gestures.Add((fresh, reason));
                    }
                }
            }
        }

        if (proc.Handled)
        {
            return ActionTaken.None;
        }

        bool allowedBefore;
        lock (proc.Sync)
        {
            if (proc.AllowedThreats.Contains(threatName))
            {
                return ActionTaken.Allowed; // déjà autorisé par l'utilisateur pour ce programme en cours
            }

            allowedBefore = proc.AllowedThreats.Count > 0;
        }

        var (malicious, suspicious) = _engine.Settings.Thresholds;

        // Le détective rouvre le dossier ouvert au lancement : un comportement observé ensuite est un témoin de plus, d'un
        // autre angle. Un fichier déjà soupçonné (contenu, provenance) qui passe aux actes est arrêté ; jamais si l'utilisateur
        // a déjà laissé ce programme continuer (sa décision est respectée, le comportement reste jugé seul).
        if (storyFact && !allowedBefore && proc.Case is { } opened && fresh >= Detective.LineMinimum && score < malicious)
        {
            // Les faits s'accumulent dans le dossier (deux comportements différents se renforcent un peu), dans une limite.
            // Le gardien du réseau, lui, a déjà rangé ses indices dans le dossier qu'il partage.
            var augmented = lens == Lens.Network ? opened : opened.With(lens, fresh, reason);
            if (augmented.Clues.Count <= 40)
            {
                proc.Case = augmented;
            }

            var reopened = Detective.Judge(augmented, malicious, suspicious);
            if (reopened.Ruling == Ruling.Stop)
            {
                score = malicious;
                reason = reopened.Report;
                quarantineImage = !ProcessTracker.IsAbusable(proc.ImagePath);
                subjectPath ??= opened.SubjectPath;
            }
            else if (reopened.Ruling == Ruling.Pause && !suspendOnSuspicious)
            {
                score = Math.Max(score, suspicious);
                suspendOnSuspicious = true;
                reason = reopened.Report;
            }
        }

        if (score < suspicious)
        {
            return ActionTaken.None;
        }

        // Signalé : la mémoire du PC l'oublie, il ne sera jamais « habituel ».
        _engine.Memory.Forget(proc.ImageSha256);

        if (_engine.Processes.IsUserTrusted(proc, _engine.Exclusions))
        {
            Publish(ActivityKind.Detection, Severity.Low, $"Comportement ignoré (programme approuvé) : {proc.Name}", reason,
                proc.ImagePath, proc.Name, proc.Pid, shield.Id, ActionTaken.Allowed, threatName, score);
            return ActionTaken.Allowed;
        }

        if (_engine.Processes.IsCritical(proc))
        {
            Publish(ActivityKind.Detection, Severity.High, $"Activité suspecte d'un processus système : {proc.Name}",
                reason + " (processus critique : aucune action automatique)", proc.ImagePath, proc.Name, proc.Pid, shield.Id,
                ActionTaken.Logged, threatName, score);
            return ActionTaken.Logged;
        }

        if (score >= malicious)
        {
            // Mémoire immunitaire : la ligne de commande de l'attaque est retenue (relancée, elle sera reconnue d'emblée).
            _engine.Immune?.OnProcessThreat(proc, score, threatName, category);
            // Gardien du réseau : le serveur de ce programme est retenu, un complice qui le contacte sera reconnu.
            _engine.Network.Guardian.OnStopped(proc);
        }

        if (AuditOnly)
        {
            if (proc.Suspended)
            {
                ProcessNative.Resume(proc.Pid);
                proc.Suspended = false;
                Family.Release(proc, threatName);
            }

            Publish(ActivityKind.Detection, score >= malicious ? Severity.High : Severity.Medium,
                $"Comportement {(score >= malicious ? "malveillant" : "suspect")} (surveillance seule) : {proc.Name}", reason,
                proc.ImagePath, proc.Name, proc.Pid, shield.Id, ActionTaken.Logged, threatName, score);
            return ActionTaken.Logged;
        }

        // D'autres phrases suivent la raison dans les messages ci-dessous : elle se termine par un point.
        reason = Sentence(reason);

        // Garde-fou anti-boucle : un même programme Windows (signé Microsoft) arrêté à répétition pour la même raison est
        // presque toujours un faux positif (installation, mise à jour…). À partir du 3e cas en 15 minutes, Rempart le met
        // en pause et demande votre décision au lieu de l'arrêter encore — sans jamais l'ignorer.
        bool microsoftSigned = _engine.Processes.GetTrust(proc).Level == TrustLevel.Microsoft;
        string repeatKey = proc.ImagePath + "|" + threatName;
        // Exception : un vol de la mémoire de LSASS n'est jamais une installation légitime, et mettre en pause l'outil au
        // milieu de son vidage laisserait LSASS — donc tout Windows — gelé. Il est arrêté à chaque fois.
        bool credentialDump = threatName.Contains("Lsass", StringComparison.OrdinalIgnoreCase);
        if (score >= malicious && microsoftSigned && !credentialDump)
        {
            int previous = RecentSystemTerminations(repeatKey);
            if (previous >= 2)
            {
                score = malicious - 1;
                suspendOnSuspicious = true;
                reason += $" Rempart a déjà arrêté ce programme Windows {previous} fois en quelques minutes : c'est peut-être une " +
                          "installation ou une mise à jour légitime, votre confirmation est donc demandée.";
            }
        }

        if (blockNetwork || (_engine.Settings.AutoBlockNetworkOnThreat && (score >= malicious || suspendOnSuspicious)))
        {
            // Anti-exfiltration : le réseau est coupé AVANT toute autre action.
            _engine.Network.BlockTemporarily(proc);
        }

        if (score >= malicious && HasEnded(proc))
        {
            // Sans pilote noyau, un programme très bref (reg, cmd /c…) a souvent fini avant la fin de l'analyse : rien à
            // arrêter (et surtout pas le programme qui a repris son PID), mais la menace est consignée, jamais passée sous silence.
            // Son FICHIER, lui, est toujours là (programme, ou bibliothèque / script désigné par l'enquête) : il est isolé comme
            // si l'arrêt avait eu lieu, sinon il resterait prêt à être relancé (défaut vu au labo le 17/12 : deux bibliothèques
            // Gozi jugées « arrêt » mais laissées en place parce que rundll32 avait fini en un quart de seconde).
            proc.Handled = true;
            shield.CountThreat();
            _engine.RecordThreat();
            bool isolated = QuarantineImage(proc, quarantineImage, threatName, category, score, shield);
            isolated |= QuarantineSubject(proc, subjectPath, threatName, category, score, shield);
            var ended = isolated ? ActionTaken.Quarantined : ActionTaken.Logged;
            Publish(ActivityKind.Detection, Severity.Critical, $"Menace détectée (programme déjà terminé) : {proc.Name}",
                $"{threatName} — {reason} Le programme s'est terminé avant que Rempart ait pu l'arrêter." +
                (isolated ? " Son fichier a été mis en quarantaine." : ""),
                proc.ImagePath, proc.Name, proc.Pid, shield.Id, ended, threatName, score);
            _engine.BroadcastDetection(threatName, proc.Name, isolated ? "Mis en quarantaine (programme déjà terminé)" : "Détecté (programme déjà terminé)");
            StopOrderingScript(proc, threatName, category, score, shield);
            return ended;
        }

        if (score >= malicious)
        {
            proc.Handled = true;
            if (microsoftSigned)
            {
                RecordSystemTermination(repeatKey);
            }

            if (!TerminateTree(proc, reason))
            {
                // Rapport fidèle : l'arrêt a échoué (droits insuffisants, processus protégé...).
                _engine.Alerts.Raise(new PendingAlert
                {
                    Kind = AlertKind.SuspiciousActivity,
                    Severity = Severity.High,
                    Title = $"Menace détectée mais non arrêtée : {proc.Name}",
                    Detail = $"{threatName} — {reason} Windows a refusé l'arrêt du processus (droits insuffisants ?). Installez le service Rempart pour une protection complète.",
                    Pid = proc.Pid,
                    ProcessName = proc.Name,
                    Path = proc.ImagePath,
                    ThreatName = threatName,
                    Score = score,
                    ShieldId = shield.Id
                });
                Publish(ActivityKind.Detection, Severity.Critical, $"Échec de l'arrêt du processus malveillant : {proc.Name}",
                    $"{threatName} — {reason}", proc.ImagePath, proc.Name, proc.Pid, shield.Id, ActionTaken.Logged, threatName, score);
                return ActionTaken.Logged;
            }

            shield.CountThreat();
            _engine.RecordThreat();
            var action = QuarantineImage(proc, quarantineImage, threatName, category, score, shield) ? ActionTaken.Quarantined : ActionTaken.Terminated;

            // Fichier en cause désigné par l'enquête (bibliothèque, script) : c'est lui le coupable, pas l'outil de Windows.
            if (QuarantineSubject(proc, subjectPath, threatName, category, score, shield))
            {
                action = ActionTaken.Quarantined;
            }

            _engine.Alerts.RemoveForPid(proc.Pid);
            Publish(ActivityKind.Detection, Severity.Critical, $"Processus malveillant arrêté : {proc.Name}",
                $"{threatName} — {reason}{(action == ActionTaken.Quarantined ? " Fichier mis en quarantaine." : "")}",
                proc.ImagePath, proc.Name, proc.Pid, shield.Id, action, threatName, score);
            _engine.BroadcastDetection(threatName, proc.Name, action == ActionTaken.Quarantined ? "Arrêté et mis en quarantaine" : "Arrêté");
            StopOrderingScript(proc, threatName, category, score, shield);
            return action;
        }

        if (suspendOnSuspicious)
        {
            // Jamais de pause pendant que Windows crée encore le processus : sa création échouerait (« Accès refusé »).
            if (!proc.Suspended)
            {
                ProcessNative.WaitUntilCreated(proc.Pid, 500);
            }

            var question = new PendingAlert
            {
                Kind = AlertKind.SuspendedProcess,
                Severity = Severity.High,
                Title = $"{proc.Name} a été mis en pause",
                Detail = $"{reason} ({threatName}, score {score}/100). Autorisez-le si vous lui faites confiance, sinon arrêtez-le.",
                Pid = proc.Pid,
                ProcessName = proc.Name,
                Path = proc.ImagePath,
                ThreatName = threatName,
                Score = score,
                ShieldId = shield.Id
            };

            // Déjà gelé avec le programme qui l'a lancé, dont la question est posée : la sienne attend cette réponse.
            if (proc.FrozenWith is { } head && Family.Hold(proc, question))
            {
                Publish(ActivityKind.Detection, Severity.Medium, $"Complice déjà en pause avec {head.Name} : {proc.Name}", reason,
                    proc.ImagePath, proc.Name, proc.Pid, shield.Id, ActionTaken.Suspended, threatName, score);
                return ActionTaken.Logged;
            }

            // Pause et question d'un seul tenant : l'étude du lancement, qui finit peut-être au même instant, ne le laisse pas repartir.
            PendingAlert? asked = null;
            bool firstTime = false;
            lock (proc.PauseLock)
            {
                if (!proc.Suspended && ProcessNative.Suspend(proc.Pid, proc.CreatedUtc, proc.ImagePath))
                {
                    proc.Suspended = true;
                }

                if (proc.Suspended)
                {
                    firstTime = proc.Asked.Add(threatName);
                    proc.AskedScore = Math.Max(proc.AskedScore, score);
                    asked = _engine.Alerts.Raise(question);
                }
            }

            if (asked is not null)
            {
                if (!ReferenceEquals(asked, question))
                {
                    // Un autre cerveau l'a déjà mis en pause : même question, un indice de plus.
                    if (firstTime)
                    {
                        if (!_engine.Alerts.Complete(asked, score, $" Autre indice : {reason}"))
                        {
                            lock (proc.PauseLock)
                            {
                                proc.Asked.Remove(threatName); // plus de place dans la question : l'autoriser ne vaudra pas pour cet indice
                            }
                        }

                        Publish(ActivityKind.Detection, Severity.Medium, $"Indice de plus sur un programme déjà en pause : {proc.Name}", reason,
                            proc.ImagePath, proc.Name, proc.Pid, shield.Id, ActionTaken.Suspended, threatName, score);
                    }

                    Family.Freeze(proc, accomplices);
                    return ActionTaken.Suspended;
                }

                var frozen = Family.Freeze(proc, accomplices);
                string together = frozen.Count == 0 ? "" : $" En pause avec lui : {string.Join(", ", frozen.Take(5))}{(frozen.Count > 5 ? "…" : "")}.";
                if (frozen.Count > 0)
                {
                    _engine.Alerts.Complete(asked, score, together);
                }

                Publish(ActivityKind.Detection, Severity.High, $"Processus suspect mis en pause : {proc.Name}", reason + together,
                    proc.ImagePath, proc.Name, proc.Pid, shield.Id, ActionTaken.Suspended, threatName, score);
                _engine.BroadcastDetection(threatName, proc.Name, "Mis en pause — votre décision est requise");
                return ActionTaken.Suspended;
            }

            if (!ProcessNative.IsAlive(proc.Pid) || ProcessNative.IsTaken(proc.Pid, proc.CreatedUtc, proc.ImagePath))
            {
                // Le programme a déjà pris fin : plus rien à mettre en pause. Si l'enquête concluait à la pause (pistes
                // concordantes sur un fichier fraîchement arrivé), c'est son FICHIER qui est mis de côté à la place, en
                // quarantaine restaurable : la décision reste à l'utilisateur, sans laisser le fichier prêt à être relancé
                // (vu au labo le 17/12 : programme refermé aussitôt lancé, seulement consigné). Sinon, le lancement reste consigné.
                bool isolated = false;
                if (proc.Case is { } file && Detective.Judge(file, malicious, suspicious).Ruling >= Ruling.Pause)
                {
                    isolated = QuarantineImage(proc, !ProcessTracker.IsAbusable(proc.ImagePath), threatName, category, score, shield);
                    isolated |= QuarantineSubject(proc, subjectPath ?? file.SubjectPath, threatName, category, score, shield);
                }

                if (isolated)
                {
                    proc.Handled = true;
                    shield.CountThreat();
                    _engine.RecordThreat();
                }

                var ended = isolated ? ActionTaken.Quarantined : ActionTaken.Logged;
                Publish(ActivityKind.Detection, Severity.High, $"Lancement suspect (programme déjà terminé) : {proc.Name}",
                    reason + " Le programme s'est terminé avant d'avoir pu être mis en pause." +
                    (isolated ? " Son fichier a été mis en quarantaine en attendant votre décision (vous pouvez le restaurer)." : ""),
                    proc.ImagePath, proc.Name, proc.Pid, shield.Id, ended, threatName, score);
                if (isolated)
                {
                    _engine.BroadcastDetection(threatName, proc.Name, "Mis en quarantaine (programme déjà terminé)");
                }

                return ended;
            }

            reason += " Windows a refusé la mise en pause."; // alerte honnête ci-dessous, sans prétendre l'avoir mis en pause
        }

        _engine.Alerts.Raise(new PendingAlert
        {
            Kind = AlertKind.SuspiciousActivity,
            Severity = Severity.Medium,
            Title = $"Activité suspecte : {proc.Name}",
            Detail = $"{reason} ({threatName}, score {score}/100).",
            Pid = proc.Pid,
            ProcessName = proc.Name,
            Path = proc.ImagePath,
            ThreatName = threatName,
            Score = score,
            ShieldId = shield.Id
        });
        Publish(ActivityKind.Detection, Severity.Medium, $"Activité suspecte : {proc.Name}", reason, proc.ImagePath, proc.Name,
            proc.Pid, shield.Id, ActionTaken.Logged, threatName, score);
        return ActionTaken.Logged;
    }

    /// <summary>
    /// Le programme a déjà pris fin : événement d'arrêt reçu, plus aucun processus sous ce PID, ou ce PID appartient désormais à
    /// un programme lancé après lui (Windows réutilise les PID).
    /// </summary>
    internal static bool HasEnded(ProcessRecord proc)
    {
        if (proc.EndUtc is not null || !ProcessNative.IsAlive(proc.Pid) || ProcessNative.IsTaken(proc.Pid, proc.CreatedUtc, proc.ImagePath))
        {
            return true;
        }

        return ProcessNative.GetStartTime(proc.Pid) is { } started && started > proc.StartUtc.AddSeconds(2);
    }

    /// <summary>Arrête le processus et ses descendants. Retourne false si le processus racine n'a pas pu être arrêté.</summary>
    public bool TerminateTree(ProcessRecord root, string reason)
    {
        if (_engine.Processes.IsCritical(root))
        {
            _log.LogWarning("Arrêt refusé (processus critique ou chemin invérifiable) : {Name} ({Pid})", root.Name, root.Pid);
            return false;
        }

        // Figés d'abord, arrêtés ensuite : un programme et son complice qui se relancent l'un l'autre n'en ont plus le temps. La liste est
        // redemandée jusqu'à ce qu'elle soit vide : un enfant né pendant l'arrêt n'y échappe pas.
        ProcessNative.Suspend(root.Pid, root.CreatedUtc, root.ImagePath);
        var done = new HashSet<ProcessRecord>(ReferenceEqualityComparer.Instance);
        for (int pass = 0; pass < 4; pass++)
        {
            var victims = _engine.Processes.Family(root, ask: true).Where(done.Add).ToList();
            if (victims.Count == 0)
            {
                break;
            }

            foreach (var child in victims)
            {
                child.Handled = true;
                ProcessNative.Suspend(child.Pid, child.CreatedUtc, child.ImagePath);
            }

            foreach (var child in victims)
            {
                ProcessNative.Terminate(child.Pid, child.CreatedUtc, child.ImagePath);
            }
        }

        // Un programme déjà en train de se terminer refuse l'ordre d'arrêt : on lui laisse un instant avant de conclure à un échec.
        bool ok = ProcessNative.IsTaken(root.Pid, root.CreatedUtc, root.ImagePath) || ProcessNative.Terminate(root.Pid, root.CreatedUtc, root.ImagePath) || ProcessNative.WaitForExit(root.Pid, 2000);
        if (!ok)
        {
            ProcessNative.Suspend(root.Pid, root.CreatedUtc, root.ImagePath); // à défaut de l'arrêter, l'empêcher d'agir
            ok = ProcessNative.Terminate(root.Pid, root.CreatedUtc, root.ImagePath) || ProcessNative.WaitForExit(root.Pid, 1000);
        }

        if (!ok)
        {
            _log.LogWarning("Impossible d'arrêter {Name} ({Pid}) : {Reason}", root.Name, root.Pid, reason);
        }

        root.Suspended = !ok; // pas arrêté : il reste figé, et la réponse de l'utilisateur pourra le laisser repartir
        if (ok)
        {
            string? threat;
            lock (root.PauseLock)
            {
                threat = root.Asked.FirstOrDefault();
            }

            Family.PassOn(root.Pid, threat, root.AskedScore, null); // complices d'un autre lanceur, encore gelés avec lui
        }

        return ok;
    }

    /// <summary>Programme de Windows (dossier Windows) ou outil signé souvent détourné : jamais exclu pour toujours depuis une alerte.</summary>
    internal static bool IsWindowsTool(string? path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return false;
        }

        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
        return path.StartsWith(windows, StringComparison.OrdinalIgnoreCase) || ProcessTracker.IsAbusable(path);
    }

    /// <summary>Décision de l'utilisateur sur une alerte.</summary>
    public string ResolveAlert(string id, string action)
    {
        var alert = _engine.Alerts.Take(id) ?? throw new InvalidOperationException("Alerte introuvable ou déjà traitée.");
        var proc = alert.Pid is int pid ? _engine.Processes.Get(pid) : null;
        switch (action.ToLowerInvariant())
        {
            case "terminate":
                if (proc is not null)
                {
                    proc.Handled = true;
                    StopCompanions(proc);
                    if (!TerminateTree(proc, "Décision de l'utilisateur"))
                    {
                        _engine.Alerts.Raise(alert); // rien n'est réglé : la question reste posée
                        throw new InvalidOperationException($"Windows a refusé d'arrêter {proc.Name} : il reste figé et ne peut plus rien faire. Redémarrez le PC pour vous en débarrasser.");
                    }

                    Publish(ActivityKind.Detection, Severity.High, $"Processus arrêté par l'utilisateur : {proc.Name}", alert.ThreatName,
                        proc.ImagePath, proc.Name, proc.Pid, alert.ShieldId, ActionTaken.Terminated, alert.ThreatName, alert.Score);
                }

                return "Processus arrêté.";

            case "resume":
            case "allow":
                if (proc is not null)
                {
                    // Seul CE comportement est autorisé : si le programme fait autre chose de dangereux, il sera de nouveau jugé.
                    lock (proc.PauseLock)
                    {
                        lock (proc.Sync)
                        {
                            proc.AllowedThreats.UnionWith(proc.Asked); // les indices montrés dans la question, et eux seuls
                            if (!string.IsNullOrEmpty(alert.ThreatName))
                            {
                                proc.AllowedThreats.Add(alert.ThreatName);
                            }
                        }

                        proc.Asked.Clear();
                        ProcessNative.Resume(proc.Pid);
                        proc.Suspended = false;
                    }

                    Family.Release(proc, alert.ThreatName);
                    _engine.Network.UnblockTemporary(proc.ImagePath);
                    _engine.Network.Guardian.OnAllowed(proc);
                }

                // Un outil de Windows (cmd, PowerShell, msiexec…) n'est jamais exclu pour toujours depuis une alerte : l'exclure
                // aveuglerait Rempart sur tout ce qu'un logiciel malveillant lui ferait faire. Il est autorisé cette fois seulement.
                bool windowsTool = IsWindowsTool(alert.Path);
                if (action.Equals("allow", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(alert.Path) && !windowsTool)
                {
                    _engine.Exclusions.Add(ExclusionType.Process, alert.Path, "Autorisé depuis une alerte", bind: true);
                    _engine.Immune?.Pardon(proc?.ImageSha256, alert.ThreatName);
                }

                Publish(ActivityKind.Detection, Severity.Low, $"Autorisé par l'utilisateur : {alert.ProcessName ?? alert.Path}",
                    alert.ThreatName, alert.Path, alert.ProcessName, alert.Pid, alert.ShieldId, ActionTaken.Resumed, alert.ThreatName, alert.Score);
                return !action.Equals("allow", StringComparison.OrdinalIgnoreCase) ? "Processus repris."
                    : windowsTool ? "Processus autorisé cette fois : c'est un outil de Windows, il reste surveillé."
                    : "Processus autorisé et ajouté aux exclusions.";

            case "quarantine":
                if (string.IsNullOrEmpty(alert.Path) || !GuardedFile.Present(alert.Path))
                {
                    throw new InvalidOperationException("Fichier introuvable.");
                }

                if (BelongsToWindows(alert.Path) && _engine.Trust.Verify(alert.Path).Level == TrustLevel.Microsoft)
                {
                    // L'outil de Windows dont on s'est servi n'est pas le coupable : le retirer abîmerait le PC. Il est seulement arrêté.
                    if (proc is not null)
                    {
                        proc.Handled = true;
                        StopCompanions(proc);
                        TerminateTree(proc, "Mise en quarantaine demandée");
                    }

                    return "Processus arrêté. Son fichier fait partie de Windows : il reste en place.";
                }

                if (proc is not null)
                {
                    proc.Handled = true;
                    StopCompanions(proc);
                    TerminateTree(proc, "Mise en quarantaine demandée");
                    Thread.Sleep(300);
                }

                _engine.Quarantine.Quarantine(alert.Path, alert.ThreatName ?? "Rempart:UserQuarantine", ThreatCategory.Heuristic,
                    alert.Score, "Décision de l'utilisateur", null);
                _engine.RecordThreat();
                Publish(ActivityKind.Quarantine, Severity.Medium, $"Mis en quarantaine : {Path.GetFileName(alert.Path)}", alert.ThreatName,
                    alert.Path, null, null, alert.ShieldId, ActionTaken.Quarantined, alert.ThreatName, alert.Score);
                return "Fichier mis en quarantaine.";

            case "exclude":
                if (!string.IsNullOrEmpty(alert.Path))
                {
                    _engine.Exclusions.Add(alert.Kind == AlertKind.SuspiciousFile ? ExclusionType.File : ExclusionType.Process, alert.Path,
                        "Exclu depuis une alerte", bind: true);
                    _engine.Immune?.Pardon(proc?.ImageSha256, alert.ThreatName);
                }

                Release(proc);
                return "Ajouté aux exclusions.";

            default:
                Release(proc);
                return "Alerte ignorée.";
        }
    }

    /// <summary>
    /// Programme débloqué dans « Menaces bloquées » : s'il est encore en pause, il repart, et sa question est répondue. Il restait figé pour
    /// toujours alors que l'utilisateur venait de l'approuver (vu le 30/12). Retourne le nombre de programmes repartis.
    /// </summary>
    public int ReleaseApproved(string path)
    {
        int released = 0;
        foreach (var alert in _engine.Alerts.List().Where(a => a.Kind == AlertKind.SuspendedProcess && path.Equals(a.Path, StringComparison.OrdinalIgnoreCase)))
        {
            try
            {
                ResolveAlert(alert.Id, "resume");
                released++;
            }
            catch (InvalidOperationException)
            {
                // répondue ailleurs au même instant
            }
        }

        foreach (var proc in _engine.Processes.All.Where(p => p is { Suspended: true, LaunchHold: false } && path.Equals(p.ImagePath, StringComparison.OrdinalIgnoreCase)).ToList())
        {
            Release(proc); // en pause sans question (elle a disparu, ou l'arrêt a échoué)
            released++;
        }

        return released;
    }

    /// <summary>Laisse repartir un programme mis en pause, avec son accès à Internet : sans lui, il repartait privé de réseau.</summary>
    private void Release(ProcessRecord? proc)
    {
        if (proc is not { Suspended: true })
        {
            return;
        }

        lock (proc.PauseLock)
        {
            proc.Asked.Clear();
            ProcessNative.Resume(proc.Pid);
            proc.Suspended = false;
        }

        _engine.Network.UnblockTemporary(proc.ImagePath);
        Family.Release(proc, null);
    }

    /// <summary>L'utilisateur arrête le programme en pause : ceux qui étaient gelés avec lui le sont aussi.</summary>
    private void StopCompanions(ProcessRecord proc)
    {
        foreach (var companion in Family.Take(proc))
        {
            companion.Handled = true;
            TerminateTree(companion, "en pause avec un programme que l'utilisateur a arrêté");
        }
    }

    public void Publish(ActivityKind kind, Severity severity, string title, string? detail, string? path, string? processName,
        int? pid, string? shieldId, ActionTaken action, string? threatName, int score)
    {
        _engine.Activity.Publish(new ActivityEvent
        {
            Kind = kind,
            Severity = severity,
            Title = title,
            Detail = detail,
            Path = path,
            ProcessName = processName,
            Pid = pid,
            ShieldId = shieldId,
            Action = action,
            ThreatName = threatName,
            Score = score
        });
    }
}
