using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using Rempart.Core.Models;
using Rempart.Service.Core;
using Rempart.Service.Native;
using Rempart.Service.Shields;

namespace Rempart.Service.Behavior;

/// <summary>
/// « Discernement » : Rempart juge un programme comme le ferait un analyste. Pour chaque programme, il tient un dossier :
///   • QUI il est (signé ou non, d'où il vient, depuis quand il existe) — sa réputation ;
///   • CE QU'IL FAIT pendant qu'il tourne (indices d'exécution de code caché, action à l'intérieur d'un autre programme) ;
///   • LES CONSÉQUENCES (ce que le programme visé fait juste après).
/// Aucun indice isolé et faible ne déclenche d'action : c'est la CONCORDANCE des indices qui forge la certitude, puis
/// Rempart agit (pause ou arrêt) et explique sa décision en clair. Les programmes de confiance ne sont jamais jugés.
/// </summary>
public sealed class BehaviorJudge : IDisposable
{
    public const string ThreatInjection = "Rempart:Behavior/CodeInjection";
    public const string ThreatHiddenCode = "Rempart:Behavior/HiddenCodeExecution";

    private static readonly TimeSpan EvidenceLifetime = TimeSpan.FromMinutes(10);
    private static readonly string[] SensitiveTargets =
        { "lsass.exe", "explorer.exe", "svchost.exe", "winlogon.exe", "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe" };
    private static readonly HashSet<string> Interpreters = new(StringComparer.OrdinalIgnoreCase)
        { "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe" };

    private readonly ProtectionEngine _engine;
    private readonly ShieldBase _shield;
    private readonly ILogger _log;
    private readonly ConcurrentDictionary<int, Dossier> _dossiers = new();
    private readonly BlockingCollection<Action> _queue = new(new ConcurrentQueue<Action>(), 20_000);
    private readonly CancellationTokenSource _cts = new();
    private readonly List<Thread> _workers = new();
    private readonly Timer _housekeeping;
    private readonly int _selfPid = Environment.ProcessId;

    private enum Reputation { Pending, Trusted, Watched }

    private sealed record Evidence(DateTime Utc, string Id, int Weight, string Text, int VictimPid = 0, int VictimTid = 0,
        bool VictimThreadOutsideFile = false);

    private sealed class Dossier
    {
        public int Pid;
        public DateTime StartUtc;
        public volatile Reputation Reputation = Reputation.Pending;
        public double Factor = 1;
        public bool Abusable;
        public bool? Jit;
        public string ImagePath = "";
        public string Portrait = "";
        public readonly List<Evidence> Evidence = new();
        public int LastActionLevel;
        public int LocalChecks;
        public bool FirstThreadSeen;
        public int Contacts;
        public DateTime VictimSinceUtc = DateTime.MinValue;
        public int VictimOfPid;
        public DateTime LastMemoryScanUtc = DateTime.MinValue;
        public DateTime ExitedUtc = DateTime.MinValue;
        public readonly HashSet<string> Seen = new(StringComparer.Ordinal);
        public readonly HashSet<int> Closed = new();
        public readonly object Sync = new();
    }

    public BehaviorJudge(ProtectionEngine engine, ShieldBase shield, ILogger log)
    {
        _engine = engine;
        _shield = shield;
        _log = log;
        for (int i = 0; i < 2; i++)
        {
            var t = new Thread(Work) { IsBackground = true, Name = $"Rempart Discernement #{i}" };
            t.Start();
            _workers.Add(t);
        }

        _housekeeping = new Timer(_ => Housekeeping(), null, 60_000, 60_000);
    }

    public void Dispose()
    {
        _cts.Cancel();
        _housekeeping.Dispose();
        foreach (var t in _workers)
        {
            t.Join(TimeSpan.FromSeconds(2));
        }
    }

    // ------------------------------------------------------------------ Entrées (thread ETW : rester très rapide)

    public void OnProcessStarted(ProcessRecord rec)
    {
        if (rec.Pid <= 4 || rec.Pid == _selfPid)
        {
            return;
        }

        var d = new Dossier { Pid = rec.Pid, StartUtc = rec.StartUtc };
        _dossiers[rec.Pid] = d;
        Enqueue(() => EnsureReputation(d));

        if (_dossiers.TryGetValue(rec.ParentPid, out var parent) && parent.Pid != rec.Pid)
        {
            Enqueue(() => OnChildOf(parent, rec));
        }
    }

    public void OnProcessStopped(int pid)
    {
        if (_dossiers.TryGetValue(pid, out var d))
        {
            d.ExitedUtc = DateTime.UtcNow;
        }
    }

    /// <summary>Création d'un thread (événement noyau) : <paramref name="creatorPid"/> crée un thread dans <paramref name="targetPid"/>.</summary>
    public void OnThreadStarted(int creatorPid, int targetPid, int tid, ulong startAddress, DateTime? eventUtc = null)
    {
        if (creatorPid <= 4 || targetPid <= 4 || creatorPid == _selfPid || startAddress == 0)
        {
            return;
        }

        // L'heure de l'ÉVÉNEMENT, pas celle de son examen : la file d'examen peut avoir du retard (Rempart occupé à analyser
        // un gros programme), et un démarrage normal examiné 20 s plus tard ne doit pas passer pour une injection. L'heure de
        // réception (horloge du système, comme celle des lancements) est gardée aussi : l'horloge des événements du noyau
        // peut s'écarter de celle du système (machine virtuelle remise à l'heure, horloge corrigée).
        DateTime received = DateTime.UtcNow;
        DateTime when = eventUtc ?? received;

        if (creatorPid != targetPid)
        {
            // Le tout premier thread d'un processus est toujours créé par son parent : c'est un lancement, pas une injection.
            bool first = false;
            if (_dossiers.TryGetValue(targetPid, out var born) && !born.FirstThreadSeen)
            {
                born.FirstThreadSeen = true;
                first = true;
            }

            if (_dossiers.TryGetValue(creatorPid, out var c) && c.Reputation == Reputation.Trusted)
            {
                return;
            }

            Enqueue(() => CheckThread(creatorPid, targetPid, tid, startAddress, when, first, received));
            return;
        }

        if (!_dossiers.TryGetValue(targetPid, out var d) || d.Reputation == Reputation.Trusted || Interlocked.Increment(ref d.LocalChecks) > 500)
        {
            return;
        }

        Enqueue(() => CheckThread(creatorPid, targetPid, tid, startAddress, when, false, received));
    }

    /// <summary>Ouverture d'un processus avec les droits d'y écrire ou d'y créer des threads.</summary>
    public void OnProcessOpened(int callerPid, int targetPid, uint access)
    {
        const uint VmOperation = 0x8, VmWrite = 0x20, CreateThread = 0x2;
        if (callerPid == targetPid || callerPid <= 4 || targetPid <= 4 || callerPid == _selfPid ||
            ((access & VmWrite) == 0 || (access & VmOperation) == 0) && (access & CreateThread) == 0)
        {
            return;
        }

        if (!_dossiers.TryGetValue(callerPid, out var d) || d.Reputation == Reputation.Trusted)
        {
            return;
        }

        Enqueue(() => CheckOpen(d, targetPid, access));
    }

    // ------------------------------------------------------------------ Réputation : qui est ce programme ?

    private Dossier GetDossier(int pid)
    {
        return _dossiers.GetOrAdd(pid, p => new Dossier
        {
            Pid = p,
            StartUtc = _engine.Processes.Get(p)?.StartUtc ?? DateTime.UtcNow.AddMinutes(-10)
        });
    }

    private void EnsureReputation(Dossier d)
    {
        if (d.Reputation != Reputation.Pending)
        {
            return;
        }

        lock (d.Sync)
        {
            if (d.Reputation != Reputation.Pending)
            {
                return;
            }

            var rec = _engine.Processes.Get(d.Pid);
            if (rec is null || !ProcessTracker.HasVerifiablePath(rec) || _engine.Processes.IsCritical(rec) ||
                _engine.Processes.IsUserTrusted(rec, _engine.Exclusions))
            {
                d.Reputation = Reputation.Trusted;
                return;
            }

            d.Abusable = ProcessTracker.IsAbusable(rec.ImagePath);
            d.ImagePath = rec.ImagePath;
            var level = _engine.Processes.GetTrust(rec).Level;
            if (!d.Abusable && (level == TrustLevel.Microsoft || level == TrustLevel.Signed && !_engine.Processes.IsUnprovenSigner(rec) || IsStoreApp(rec.ImagePath)))
            {
                d.Reputation = Reputation.Trusted;
                return;
            }

            string folder = Path.GetDirectoryName(rec.ImagePath) ?? "";
            (d.Factor, var traits) = AssessReputation(rec.ImagePath, level, d.Abusable);
            string parent = _engine.Processes.Get(rec.ParentPid)?.Name ?? "";
            d.Portrait = $"{string.Join(", ", traits)}, dossier {folder}{(parent.Length > 0 ? $", lancé par {parent}" : "")}";
            d.Reputation = Reputation.Watched;
        }

        // Programme surveillé (hors interpréteurs, qui compilent du code à la volée) : examen de sa mémoire peu après le
        // démarrage, puis de nouveau un peu plus tard (le code caché apparaît souvent après quelques secondes).
        if (!d.Abusable)
        {
            foreach (int delay in new[] { 1500, 6000, 20000 })
            {
                _ = Task.Delay(delay, _cts.Token).ContinueWith(_ => Enqueue(() => ScanMemory(d, "examen de routine")),
                    TaskContinuationOptions.OnlyOnRanToCompletion);
            }
        }
    }

    /// <summary>
    /// Poids de la réputation d'un programme NON approuvé : logiciel installé (Program Files) moins suspect, programme
    /// lancé depuis Temp / Téléchargements ou apparu à l'instant plus suspect. Les traits servent à l'explication.
    /// </summary>
    internal static (double Factor, List<string> Traits) AssessReputation(string imagePath, TrustLevel level, bool abusable)
    {
        var traits = new List<string>();
        if (abusable)
        {
            traits.Add("outil Windows souvent détourné");
            return (0.9, traits);
        }

        // Signé par un inconnu : ses gestes comptent, mais sur eux seuls il n'est jamais arrêté d'office (pause et question).
        double factor = level == TrustLevel.Signed ? 0.7 : 1.0;
        traits.Add(level == TrustLevel.Signed ? "programme signé par un éditeur peu connu" : level == TrustLevel.Unsigned ? "programme non signé" : "programme à la signature non reconnue");
        if (level == TrustLevel.Signed)
        {
            return (factor, traits);
        }

        if (IsUnder(imagePath, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)) ||
            IsUnder(imagePath, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)))
        {
            factor = 0.8;
            traits.Add("installé dans Program Files");
        }
        else if (PersistenceAnalyzer.IsRiskyLocation(imagePath))
        {
            factor = 1.15;
            traits.Add("lancé depuis un emplacement à risque");
        }

        try
        {
            if (DateTime.UtcNow - Rempart.Core.Util.Arrival.Utc(imagePath) < TimeSpan.FromMinutes(10))
            {
                factor = Math.Min(1.2, factor + 0.1);
                traits.Add("fichier apparu il y a quelques minutes");
            }
        }
        catch
        {
            // fichier illisible : pas d'information
        }

        return (factor, traits);
    }

    // ------------------------------------------------------------------ Indices

    private void CheckThread(int creatorPid, int targetPid, int tid, ulong start, DateTime eventUtc, bool first = false, DateTime? receivedUtc = null)
    {
        var creator = GetDossier(creatorPid);
        EnsureReputation(creator);
        if (creator.Reputation != Reputation.Watched)
        {
            return;
        }

        var target = _engine.Processes.Get(targetPid);
        // Git Bash ferme un programme Windows en y démarrant la fonction « se terminer » de Windows elle-même : rien n'y est ajouté.
        // Vérifié en premier : le programme visé disparaît aussitôt.
        bool closing = creatorPid != targetPid && CloseRequest.IsGitCloser(creator.ImagePath) && CloseRequest.StartsAtExit(targetPid, start);
        var where = MemoryInspector.InspectAddress(targetPid, start);
        if (closing && !where.WritableImageCode)
        {
            lock (creator.Sync)
            {
                creator.Closed.Add(targetPid);
                creator.Evidence.RemoveAll(e => e.Id == OpenForCode && e.VictimPid == targetPid);
            }

            return;
        }

        string moduleText = where.Module is null ? "" : $" ({where.Module})";

        // Adresse invérifiable (processus déjà terminé, protégé…) : ce n'est PAS un indice. Cas typique : un petit programme
        // lancé puis terminé en une fraction de seconde avant que Rempart examine le démarrage de son premier thread.
        if (!where.Verified)
        {
            return;
        }

        if (creatorPid == targetPid)
        {
            if (where.OutsideAnyFile)
            {
                // .NET, Java, navigateurs… créent légitimement de petits morceaux de code en mémoire (passerelles vers le code
                // natif) : chez eux, l'indice est faible et ne suffit jamais seul.
                creator.Jit ??= MemoryInspector.Scan(creatorPid)?.HasJitRuntime ?? false;
                if (creator.Jit == true)
                {
                    AddEvidence(creator, "LOCAL_HIDDEN_CODE", 30,
                        "a démarré du code situé hors de tout fichier (indice faible : programme qui compile du code à la volée)");
                }
                else
                {
                    AddEvidence(creator, "LOCAL_HIDDEN_CODE", 70,
                        "a démarré du code situé dans une zone mémoire qui n'appartient à aucun fichier (code caché en mémoire)");
                }
            }
            else if (where.WritableImageCode)
            {
                AddEvidence(creator, "LOCAL_WRITABLE_MODULE_CODE", 50,
                    $"a démarré du code depuis une zone modifiable d'une bibliothèque{moduleText}");
            }

            return;
        }

        // Thread initial d'un processus qui vient d'être créé normalement : il démarre dans son propre programme.
        if (target is null)
        {
            return;
        }

        bool freshTarget = IsFreshTarget(eventUtc, receivedUtc ?? eventUtc, target.StartUtc, ProcessNative.GetStartTime(targetPid));
        bool inOwnImage = where.Backing == MemoryInspector.Backing.Image &&
                          string.Equals(where.Module, Path.GetFileName(target.ImagePath), StringComparison.OrdinalIgnoreCase);
        if (freshTarget && inOwnImage || first && IsLaunchThread(freshTarget, target.ParentPid, creatorPid, where.OutsideAnyFile || where.WritableImageCode))
        {
            return;
        }

        string targetName = target.Name;
        int weight;
        string id;
        string text;
        if (where.OutsideAnyFile)
        {
            (id, weight) = ("REMOTE_HIDDEN_CODE", 95);
            text = $"a fait exécuter dans {targetName} du code qui n'appartient à aucun fichier (injection de code)";
        }
        else if (where.WritableImageCode)
        {
            (id, weight) = ("REMOTE_WRITABLE_MODULE_CODE", 85);
            text = $"a fait exécuter dans {targetName} du code placé dans une zone modifiable{moduleText}";
        }
        else
        {
            (id, weight) = ("REMOTE_THREAD", 70);
            text = $"a créé un thread à l'intérieur de {targetName}{moduleText} (chargement forcé de code dans un autre programme)";
        }

        if (SensitiveTargets.Contains(targetName, StringComparer.OrdinalIgnoreCase) || targetPid == _engine.Processes.LsassPid)
        {
            weight = Math.Min(100, weight + 15);
            text += " — programme sensible";
        }

        var victim = GetDossier(targetPid);
        victim.VictimSinceUtc = DateTime.UtcNow;
        victim.VictimOfPid = creatorPid;
        AddEvidence(creator, id, weight, text, targetPid, tid, where.OutsideAnyFile || where.WritableImageCode);
    }

    /// <summary>Premier thread d'un enfant tout neuf, créé par son parent et démarrant dans un vrai fichier : simple lancement.</summary>
    /// <summary>Le thread est né dans les 15 s qui suivent le démarrage du processus visé (mesuré à l'heure de l'événement).</summary>
    internal static bool IsFreshTarget(DateTime threadEventUtc, DateTime targetStartUtc) =>
        (threadEventUtc - targetStartUtc).TotalSeconds < 15;

    /// <summary>
    /// Processus visé tout neuf, d'après l'une des trois mesures faites chacune dans une seule horloge : heure de l'événement
    /// contre heure du lancement noté, heure de réception contre heure du lancement noté (toutes deux horloge du système), et
    /// heure de réception contre heure de création donnée par Windows (juste même si le numéro du processus a été réutilisé ou
    /// si son lancement est arrivé après le thread). Comparer deux horloges différentes faisait passer pour une injection le
    /// premier thread d'un programme qui vient d'être lancé (cmd.exe et sa console, msiexec et son assistant).
    /// </summary>
    internal static bool IsFreshTarget(DateTime threadEventUtc, DateTime receivedUtc, DateTime recordedStartUtc, DateTime? kernelStartUtc) =>
        IsFreshTarget(threadEventUtc, recordedStartUtc) || IsFreshTarget(receivedUtc, recordedStartUtc) ||
        kernelStartUtc is { } k && IsFreshTarget(receivedUtc, k);

    internal static bool IsLaunchThread(bool freshTarget, int targetParentPid, int creatorPid, bool hiddenCode) =>
        freshTarget && targetParentPid == creatorPid && !hiddenCode;

    private void CheckOpen(Dossier caller, int targetPid, uint access)
    {
        EnsureReputation(caller);
        if (caller.Reputation != Reputation.Watched)
        {
            return;
        }

        var target = _engine.Processes.Get(targetPid);
        if (target is null || _engine.Processes.Descendants(caller.Pid).Any(p => p.Pid == targetPid))
        {
            return; // ses propres processus enfants : un lanceur les pilote normalement
        }

        lock (caller.Sync)
        {
            if (caller.Closed.Contains(targetPid))
            {
                return; // ouvert seulement pour lui demander de se fermer (voir CheckThread)
            }
        }

        if (!caller.Abusable && _engine.Processes.Get(caller.Pid) is { } opener && _engine.Processes.GetTrust(opener).Level == TrustLevel.Signed &&
            OpensItself(opener, target, _engine.Processes.Get))
        {
            return;
        }

        bool sensitive = SensitiveTargets.Contains(target.Name, StringComparer.OrdinalIgnoreCase) || targetPid == _engine.Processes.LsassPid;
        AddEvidence(caller, OpenForCode, sensitive ? 40 : 25,
            $"a ouvert {target.Name} avec les droits d'y écrire du code ou d'y créer des threads (0x{access:X})", targetPid);
    }

    private const string OpenForCode = "OPEN_FOR_CODE";

    /// <summary>
    /// Une application en plusieurs morceaux (Electron, Chromium : fenêtre, réseau, rapport de plantage…) qui s'ouvre elle-même : même
    /// programme sur le disque, même ancêtre. L'ouverture seule n'y est pas un indice ; du code injecté ou caché en reste un.
    /// </summary>
    internal static bool OpensItself(ProcessRecord opener, ProcessRecord target, Func<int, ProcessRecord?> find) =>
        ProcessTracker.HasVerifiablePath(opener) && opener.ImagePath.Equals(target.ImagePath, StringComparison.OrdinalIgnoreCase) &&
        !SensitiveTargets.Contains(target.Name, StringComparer.OrdinalIgnoreCase) && Eldest(opener, find) == Eldest(target, find);

    /// <summary>Le premier lancé des processus d'une même application, en remontant de parent en parent.</summary>
    private static int Eldest(ProcessRecord process, Func<int, ProcessRecord?> find)
    {
        var current = process;
        for (int i = 0; i < 16; i++)
        {
            if (find(current.ParentPid) is not { } parent || parent.Pid == current.Pid ||
                !parent.ImagePath.Equals(process.ImagePath, StringComparison.OrdinalIgnoreCase) || parent.StartUtc > current.StartUtc.AddSeconds(2))
            {
                break; // autre programme, ou numéro de processus repris par un plus jeune
            }

            current = parent;
        }

        return current.Pid;
    }

    private void OnChildOf(Dossier parent, ProcessRecord child)
    {
        // Conséquence : le programme visé par une injection lance quelque chose juste après.
        if (parent.VictimOfPid > 0 && DateTime.UtcNow - parent.VictimSinceUtc < TimeSpan.FromSeconds(60) &&
            _dossiers.TryGetValue(parent.VictimOfPid, out var injector))
        {
            var parentRec = _engine.Processes.Get(parent.Pid);
            AddEvidence(injector, "VICTIM_SPAWNED", 30,
                $"juste après, {parentRec?.Name ?? "le programme visé"} a lancé {child.Name}", parent.Pid);
        }

        EnsureReputation(parent);
        if (parent.Reputation != Reputation.Watched || parent.Abusable)
        {
            return;
        }

        if (Interpreters.Contains(child.Name))
        {
            AddEvidence(parent, "SPAWNED_INTERPRETER", 15, $"a lancé {child.Name}");
        }

        // Moment clé : du code caché qui lance un programme est encore en mémoire.
        if (DateTime.UtcNow - parent.LastMemoryScanUtc > TimeSpan.FromSeconds(2))
        {
            ScanMemory(parent, $"au lancement de {child.Name}");
        }
    }

    /// <summary>Taille à partir de laquelle du code hors fichier ressemble à un programme déplié, pas à un simple relais posé par un autre logiciel.</summary>
    private const ulong NotableBytes = 16 * 1024;

    /// <summary>Premier échange réseau d'un programme surveillé : moment clé. Appelé du fil des événements : rien n'y est retenu.</summary>
    public void OnFirstContact(int pid)
    {
        if (_dossiers.TryGetValue(pid, out var d) && d is { Reputation: Reputation.Watched, Abusable: false } && Interlocked.Increment(ref d.Contacts) == 1 &&
            DateTime.UtcNow - d.LastMemoryScanUtc > TimeSpan.FromSeconds(1))
        {
            Enqueue(() => ScanMemory(d, "au premier échange réseau"));
        }
    }

    private void ScanMemory(Dossier d, string occasion)
    {
        if (d.Reputation != Reputation.Watched || d.Abusable || d.ExitedUtc != DateTime.MinValue)
        {
            return;
        }

        d.LastMemoryScanUtc = DateTime.UtcNow;
        var report = MemoryInspector.Scan(d.Pid);
        if (report is null)
        {
            return;
        }

        // Moteurs qui compilent du code à la volée (.NET, Java, navigateurs…) : leur mémoire de code est normale.
        if (!report.HasJitRuntime && report.CodeOutsideFiles.Count > 0)
        {
            ulong kb = Math.Max(1, report.CodeOutsideFilesBytes / 1024);
            string hidden = report.HasWritableCodeOutsideFiles
                ? $"garde en mémoire {report.CodeOutsideFiles.Count} zone(s) de code modifiable(s) qui n'appartiennent à aucun fichier ({kb} Ko)"
                : $"garde en mémoire {report.CodeOutsideFiles.Count} zone(s) de code qui n'appartiennent à aucun fichier ({kb} Ko)";
            if (report.HasWritableCodeOutsideFiles)
            {
                AddEvidence(d, "MEMORY_WRITABLE_CODE", 35, hidden);
            }
            else
            {
                AddEvidence(d, "MEMORY_HIDDEN_CODE", 20, hidden);
            }

            CompareWithKnownThreats(d, report);
            if (report.CodeOutsideFilesBytes >= NotableBytes && _engine.Processes.Get(d.Pid) is { } running)
            {
                _engine.ProcessShield.OnMemoryExam(running, hidden);
            }
        }

        var writableModules = report.WritableModuleCode
            .Where(m => !string.Equals(m.Module, report.MainModule, StringComparison.OrdinalIgnoreCase))
            .Select(m => m.Module).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (writableModules.Count > 0 && !report.HasJitRuntime)
        {
            AddEvidence(d, "MODULE_WRITABLE_CODE", 20,
                $"a chargé une bibliothèque dont le code est modifiable en mémoire ({string.Join(", ", writableModules.Take(3))})");
        }

        _log.LogDebug("Examen mémoire ({Occasion}) de PID {Pid} : {Count} zone(s) de code hors fichier, JIT={Jit}", occasion, d.Pid,
            report.CodeOutsideFiles.Count, report.HasJitRuntime);
    }

    /// <summary>Compare le code caché aux charges d'attaque connues et aux signatures YARA fortes.</summary>
    private void CompareWithKnownThreats(Dossier d, MemoryInspector.MemoryReport report)
    {
        if (FindKnownThreat(d.Pid, report) is { } known)
        {
            AddEvidence(d, "MEMORY_KNOWN_THREAT", 90, known);
        }
    }

    private string? FindKnownThreat(int pid, MemoryInspector.MemoryReport report)
    {
        var yara = _engine.Scanner.Yara;
        int budget = 4 * 1024 * 1024;
        foreach (var region in report.CodeOutsideFiles.OrderByDescending(r => r.WritableCode).Take(16))
        {
            int size = (int)Math.Min(region.Size, 1024UL * 1024);
            if (size > budget)
            {
                break;
            }

            budget -= size;
            var bytes = MemoryInspector.Read(pid, region.Base, size);
            if (bytes is null)
            {
                continue;
            }

            if (ShellcodeSignatures.Find(bytes) is { } shellcode)
            {
                return $"contient en mémoire, hors de tout fichier, une {shellcode}";
            }

            var hit = yara.RuleCount == 0 ? null
                : yara.Scan(bytes, bytes.Length, bytes.Length, null, FileKind.Unknown)
                    .FirstOrDefault(f => f.Score >= 70 && !_engine.Scanner.Hold.IsHeld(f.RuleId)); // règle en observation : pas de verdict à elle seule
            if (hit is not null)
            {
                return $"contient en mémoire du code malveillant connu ({hit.Name})";
            }
        }

        return null;
    }

    /// <summary>Avis du jugement sur le programme qui demande un lancement.</summary>
    public sealed record LaunchJudgement(bool Deny, int Score, string Reason, string RequesterName);

    /// <summary>
    /// Verdict SYNCHRONE pendant qu'un programme en lance un autre : le pilote noyau fait attendre le programme demandeur,
    /// sa mémoire est donc intacte même s'il ne vit qu'une fraction de seconde. Si ce programme non approuvé garde du code
    /// caché en mémoire ET que la demande vient de ce code (adresse de retour dans sa pile d'appels) ou que ce code est une
    /// charge d'attaque connue, le lancement est refusé ; l'arrêt du programme se fait ensuite, hors du rappel du pilote.
    /// </summary>
    public LaunchJudgement? JudgeLaunchRequester(int requesterPid, int requesterTid, string childImage)
    {
        if (requesterPid <= 4 || requesterPid == _selfPid)
        {
            return null;
        }

        var d = GetDossier(requesterPid);
        if (d.Reputation == Reputation.Trusted)
        {
            return null;
        }

        EnsureReputation(d);
        if (d.Reputation != Reputation.Watched || d.Abusable)
        {
            return null;
        }

        var report = MemoryInspector.Scan(requesterPid);
        if (report is null || report.HasJitRuntime || report.CodeOutsideFiles.Count == 0)
        {
            return null;
        }

        d.Jit = false;
        d.LastMemoryScanUtc = DateTime.UtcNow;
        string child = Path.GetFileName(childImage);
        ulong kb = Math.Max(1, report.CodeOutsideFilesBytes / 1024);
        var found = new List<(string Id, int Weight, string Text)>
        {
            report.HasWritableCodeOutsideFiles
                ? ("MEMORY_WRITABLE_CODE", 35, $"garde en mémoire {report.CodeOutsideFiles.Count} zone(s) de code modifiable(s) qui n'appartiennent à aucun fichier ({kb} Ko)")
                : ("MEMORY_HIDDEN_CODE", 20, $"garde en mémoire {report.CodeOutsideFiles.Count} zone(s) de code qui n'appartiennent à aucun fichier ({kb} Ko)")
        };

        string? known = FindKnownThreat(requesterPid, report);
        if (known is not null)
        {
            found.Add(("MEMORY_KNOWN_THREAT", 90, known));
        }

        if (MemoryInspector.FindHiddenReturnAddress(requesterPid, requesterTid, report.CodeOutsideFiles) is not null)
        {
            found.Add(("LAUNCH_FROM_HIDDEN_CODE", 85,
                $"a demandé le lancement de {child} depuis du code caché en mémoire, qui n'appartient à aucun fichier"));
        }

        int score;
        lock (d.Sync)
        {
            var weights = d.Evidence.Where(e => DateTime.UtcNow - e.Utc < EvidenceLifetime && found.All(f => f.Id != e.Id))
                .Select(e => e.Weight).Concat(found.Select(f => f.Weight));
            score = Combine(weights, d.Factor);
        }

        // Décision (arrêt, nettoyage, journal) hors du rappel du pilote, qui attend notre verdict.
        Enqueue(() =>
        {
            foreach (var (id, weight, text) in found)
            {
                AddEvidence(d, id, weight, text);
            }
        });

        var rec = _engine.Processes.Get(requesterPid);
        string name = rec?.Name ?? $"PID {requesterPid}";
        bool strongProof = found.Any(f => f.Id is "LAUNCH_FROM_HIDDEN_CODE" or "MEMORY_KNOWN_THREAT");
        bool deny = strongProof && score >= _engine.Settings.Thresholds.Malicious;
        string reason = $"{name}{(d.Portrait.Length > 0 ? $" ({d.Portrait})" : "")} : " +
                        string.Join(" ; ", found.OrderByDescending(f => f.Weight).Select(f => f.Text)) +
                        $". Conclusion : exécution de code caché en mémoire (certitude {score} %).";
        return new LaunchJudgement(deny, score, reason, name);
    }

    // ------------------------------------------------------------------ Jugement

    /// <summary>
    /// Combine des indices indépendants comme des probabilités (« au moins un indice est vrai ») puis applique la
    /// réputation. Deux indices moyens concordants donnent une certitude forte ; un indice faible seul reste faible.
    /// </summary>
    public static int Combine(IEnumerable<int> weights, double factor)
    {
        double notThreat = 1;
        foreach (int w in weights)
        {
            notThreat *= 1 - Math.Clamp(w, 0, 100) / 100.0;
        }

        return (int)Math.Round(Math.Clamp((1 - notThreat) * 100 * factor, 0, 100));
    }

    private void AddEvidence(Dossier d, string id, int weight, string text, int victimPid = 0, int victimTid = 0, bool victimThreadOutsideFile = false)
    {
        List<Evidence> active;
        int score;
        int level;
        lock (d.Sync)
        {
            string key = $"{id}|{victimPid}";
            var existing = d.Evidence.FirstOrDefault(e => e.Id == id && e.VictimPid == victimPid);
            if (existing is not null && existing.Weight >= weight)
            {
                return; // déjà connu
            }

            if (existing is not null)
            {
                d.Evidence.Remove(existing);
            }

            d.Evidence.Add(new Evidence(DateTime.UtcNow, id, weight, text, victimPid, victimTid, victimThreadOutsideFile));
            d.Seen.Add(key);
            d.Evidence.RemoveAll(e => DateTime.UtcNow - e.Utc > EvidenceLifetime);
            active = d.Evidence.ToList();
            score = Combine(active.Select(e => e.Weight), d.Factor);
            var (malicious, suspicious) = _engine.Settings.Thresholds;
            level = score >= malicious ? 2 : score >= suspicious ? 1 : 0;
            if (level <= d.LastActionLevel)
            {
                if (level == 0)
                {
                    _log.LogInformation("Discernement : indice pour PID {Pid} ({Text}) - certitude {Score} %", d.Pid, text, score);
                }

                return;
            }

            d.LastActionLevel = level;
        }

        Decide(d, active, score, level);
    }

    private void Decide(Dossier d, List<Evidence> evidence, int score, int level)
    {
        var rec = _engine.Processes.Get(d.Pid);
        string name = rec?.Name ?? $"PID {d.Pid}";
        bool injection = evidence.Any(e => e.VictimPid > 0 && e.Id.StartsWith("REMOTE", StringComparison.Ordinal));
        string verdict = evidence.Any(e => e.Id == "MEMORY_KNOWN_THREAT") ? "code malveillant connu caché en mémoire"
            : injection ? "injection de code dans un autre programme"
            : "exécution de code caché en mémoire";
        string threat = injection ? ThreatInjection : ThreatHiddenCode;
        string reason = Explain(name, d, evidence, verdict, score);
        _log.LogWarning("Discernement : {Name} (PID {Pid}) - {Verdict}, certitude {Score} %", name, d.Pid, verdict, score);

        if (rec is null || !ProcessNative.IsAlive(d.Pid))
        {
            // Programme déjà terminé (très bref) : on isole tout de même son fichier s'il est malveillant et non signé.
            string image = rec?.ImagePath ?? d.ImagePath;
            var action = ActionTaken.Logged;
            if (level == 2 && !WatchOnly && image.Length > 3 && File.Exists(image) && !d.Abusable && !_engine.Exclusions.IsBuiltInExcluded(image) &&
                _engine.Trust.Verify(image).Level is not (TrustLevel.Microsoft or TrustLevel.Signed))
            {
                try
                {
                    _engine.Quarantine.Quarantine(image, threat, ThreatCategory.Injector, score, _shield.Name, null);
                    action = ActionTaken.Quarantined;
                    reason += " Fichier mis en quarantaine.";
                }
                catch (Exception ex)
                {
                    _log.LogWarning(ex, "Quarantaine impossible : {Path}", image);
                }
            }

            _engine.Response.Publish(ActivityKind.Detection, level == 2 ? Severity.Critical : Severity.High,
                $"{(level == 2 ? "Comportement malveillant" : "Comportement suspect")} (programme déjà terminé) : {name}", reason,
                image, name, d.Pid, _shield.Id, action, threat, score);
            if (level == 2)
            {
                _shield.CountThreat();
                _engine.RecordThreat();
            }
        }
        else
        {
            _engine.Response.HandleProcessThreat(rec, score, threat, ThreatCategory.Injector, reason, _shield,
                quarantineImage: true, suspendOnSuspicious: true);
        }

        if (level == 2 && !WatchOnly)
        {
            CleanVictims(d, evidence);
        }
    }

    /// <summary>Réglage « Surveillance seule » : Rempart prévient, sans rien arrêter ni mettre de côté.</summary>
    private bool WatchOnly => _engine.Settings.ResponseMode == ResponseMode.AuditOnly;

    /// <summary>Phrase d'explication lisible : qui, ce qui a été observé, conclusion et certitude.</summary>
    private static string Explain(string name, Dossier d, List<Evidence> evidence, string verdict, int score)
    {
        var observed = evidence.OrderByDescending(e => e.Weight).Select(e => e.Text).Distinct().Take(5).ToList();
        string portrait = d.Portrait.Length > 0 ? $" ({d.Portrait})" : "";
        return $"{name}{portrait} : {string.Join(" ; ", observed)}. Conclusion : {verdict} (certitude {score} %).";
    }

    /// <summary>
    /// Nettoie les programmes visés : code injecté arrêté (tout de suite, puis revérifié deux fois), programmes lancés par lui
    /// arrêtés, et programme « sacrifié » (ouvert juste avant pour servir d'hôte) arrêté. Les programmes système critiques ne
    /// sont jamais arrêtés : s'il y reste du code injecté, Rempart le dit et demande de redémarrer le PC.
    /// </summary>
    private void CleanVictims(Dossier injector, List<Evidence> evidence)
    {
        foreach (var e in evidence.Where(x => x.VictimPid > 0 && x.Id.StartsWith("REMOTE", StringComparison.Ordinal))
                     .GroupBy(x => x.VictimPid).Select(g => g.OrderByDescending(x => x.Weight).First()))
        {
            var intrusions = evidence.Where(x => x.VictimPid == e.VictimPid && x.Id.StartsWith("REMOTE", StringComparison.Ordinal)).ToList();
            var known = intrusions.Where(x => x.VictimThreadOutsideFile && x.VictimTid > 0).Select(x => x.VictimTid).ToHashSet();
            DateTime since = intrusions.Min(x => x.Utc).AddSeconds(-10);
            var victim = _engine.Processes.Get(e.VictimPid);
            if (victim is null)
            {
                continue;
            }

            var actions = new List<string>();
            // L'indice est enregistré ~1 s après l'injection (délai de l'ETW) : on remonte un peu avant.
            foreach (var child in _engine.Processes.Descendants(victim.Pid).Where(c => c.StartUtc >= e.Utc.AddSeconds(-10)))
            {
                if (!_engine.Processes.IsCritical(child) && ProcessNative.Terminate(child.Pid))
                {
                    child.Handled = true;
                    actions.Add($"{child.Name} (lancé par le code injecté) arrêté");
                }
            }

            var first = MemoryInspector.ExpelInjectedThreads(victim.Pid, since, known);
            if (first.Stopped > 0)
            {
                actions.Add(first.Stopped == 1 ? "code injecté arrêté" : $"code injecté arrêté ({first.Stopped} tâches)");
            }

            bool sacrificial = (e.Utc - victim.StartUtc).TotalSeconds < 30 ||
                               _engine.Processes.Descendants(injector.Pid).Any(p => p.Pid == victim.Pid);
            bool closed = sacrificial && !_engine.Processes.IsCritical(victim) && ProcessNative.Terminate(victim.Pid);
            if (closed)
            {
                victim.Handled = true;
                actions.Add($"{victim.Name} (ouvert juste avant pour servir d'hôte) arrêté");
            }

            if (actions.Count > 0)
            {
                _engine.Response.Publish(ActivityKind.Detection, Severity.High, $"Programme visé nettoyé : {victim.Name}",
                    $"{victim.Name} (PID {victim.Pid}) avait reçu du code injecté : {string.Join(", ", actions)}.", victim.ImagePath,
                    victim.Name, victim.Pid, _shield.Id, ActionTaken.Terminated, ThreatInjection, 0);
            }

            if (!closed)
            {
                Recheck(victim, since, known, first, 0);
            }
        }
    }

    /// <summary>Délais des nouvelles vérifications : le code injecté ouvre parfois sa vraie tâche après quelques secondes.</summary>
    private static readonly int[] RecheckDelays = { 3_000, 15_000 };

    /// <summary>Revient voir le programme visé, arrête ce qui y serait apparu depuis, puis dit clairement s'il est propre.</summary>
    private void Recheck(ProcessRecord victim, DateTime since, HashSet<int> known, MemoryInspector.Expulsion before, int round)
    {
        _log.LogInformation("Discernement : {Name} (PID {Pid}) après l'injection - {Stopped} tâche(s) arrêtée(s), {Left} restante(s), examiné = {Examined}",
            victim.Name, victim.Pid, before.Stopped, before.Left, before.Examined);
        if (round < RecheckDelays.Length)
        {
            _ = Task.Delay(RecheckDelays[round], _cts.Token).ContinueWith(_ => Enqueue(() =>
            {
                if (!ProcessNative.IsAlive(victim.Pid) || ProcessNative.GetStartTime(victim.Pid) is { } started && started > since.AddSeconds(12))
                {
                    return; // programme refermé (ou numéro repris par un autre) : le code injecté a disparu avec lui
                }

                var now = MemoryInspector.ExpelInjectedThreads(victim.Pid, since, known);
                Recheck(victim, since, known, now with { Stopped = before.Stopped + now.Stopped }, round + 1);
            }), TaskContinuationOptions.OnlyOnRanToCompletion);
            return;
        }

        bool clean = before.Examined && before.Left == 0;
        _engine.Response.Publish(ActivityKind.Detection, clean ? Severity.Low : Severity.High,
            clean ? $"Programme visé vérifié : {victim.Name}" : $"Redémarrez le PC : {victim.Name} a reçu du code injecté",
            clean
                ? $"{victim.Name} (PID {victim.Pid}) avait reçu du code injecté. " + (before.Stopped > 0 ? "Rempart l'a arrêté, et plus rien n'y tourne." : "Ce code n'y tourne plus.")
                : $"{victim.Name} (PID {victim.Pid}) a reçu du code injecté, et Rempart " +
                  (before.Examined ? "n'a pas pu tout arrêter." : "n'a pas pu vérifier ce qu'il en reste.") +
                  " Ce code ne vit que dans la mémoire : redémarrer le PC l'efface.",
            victim.ImagePath, victim.Name, victim.Pid, _shield.Id, clean && before.Stopped > 0 ? ActionTaken.Terminated : ActionTaken.Logged, ThreatInjection, 0);
        if (!clean)
        {
            _engine.BroadcastDetection(ThreatInjection, victim.Name, "Redémarrez le PC pour effacer le code injecté");
        }
    }

    // ------------------------------------------------------------------ Mécanique

    private void Enqueue(Action job)
    {
        if (!_queue.TryAdd(job) && Interlocked.Increment(ref _dropped) % 1000 == 1)
        {
            _log.LogWarning("Discernement : file d'analyse saturée, événement ignoré");
        }
    }

    private long _dropped;

    private void Work()
    {
        try
        {
            foreach (var job in _queue.GetConsumingEnumerable(_cts.Token))
            {
                try
                {
                    job();
                }
                catch (Exception ex)
                {
                    _log.LogDebug(ex, "Discernement : analyse interrompue");
                }
            }
        }
        catch (OperationCanceledException)
        {
            // arrêt
        }
    }

    private void Housekeeping()
    {
        var now = DateTime.UtcNow;
        foreach (var (pid, d) in _dossiers)
        {
            bool exited = d.ExitedUtc != DateTime.MinValue;
            if ((exited && now - d.ExitedUtc > TimeSpan.FromMinutes(2)) || (!exited && d.Reputation == Reputation.Trusted &&
                                                                             now - d.StartUtc > TimeSpan.FromMinutes(30) && !ProcessNative.IsAlive(pid)))
            {
                _dossiers.TryRemove(pid, out _);
            }
        }
    }

    /// <summary>Application du Microsoft Store : paquet signé et vérifié par Windows (signature de paquet, pas Authenticode).</summary>
    internal static bool IsStoreApp(string path) =>
        IsUnder(path, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps"));

    private static bool IsUnder(string path, string folder) =>
        folder.Length > 0 && path.StartsWith(folder.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
}
