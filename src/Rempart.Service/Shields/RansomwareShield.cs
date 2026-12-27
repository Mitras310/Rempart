using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Extensions.Logging;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Core;
using Rempart.Service.Etw;
using Rempart.Service.Native;

namespace Rempart.Service.Shields;

/// <summary>
/// Anti-rançongiciel multicouche :
/// 1. fichiers leurres (canaris) dans Documents / Bureau / Images : toute modification identifie et arrête le coupable ;
/// 2. analyse comportementale noyau (ETW) : renommages / suppressions massifs de documents par un même processus ;
/// 3. détection des tempêtes de changements d'extension (fonctionne aussi sans droits admin) ;
/// 4. (bouclier Processus) blocage des commandes de suppression des sauvegardes (vssadmin, wbadmin, bcdedit).
/// </summary>
public sealed class RansomwareShield : ShieldBase
{
    private const string Owner = "ransomware";
    private const string CanaryMarker = "Rempart-Leurre";

    private static readonly HashSet<string> DocExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pdf", ".txt", ".rtf", ".odt", ".ods", ".odp", ".csv",
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".psd", ".ai", ".svg", ".raw", ".cr2", ".nef", ".arw", ".heic",
        ".webp", ".mp3", ".wav", ".flac", ".m4a", ".mp4", ".mov", ".avi", ".mkv", ".zip", ".rar", ".7z", ".sql", ".mdb", ".accdb",
        ".db", ".sqlite", ".pst", ".ost", ".dwg", ".dxf", ".kdbx", ".one", ".epub", ".md", ".xml", ".json", ".key", ".pem", ".pfx",
        ".cs", ".py", ".java", ".cpp", ".c", ".h", ".js", ".ts", ".html", ".php", ".vsdx", ".pages", ".numbers", ".indd", ".blend"
    };

    private static readonly HashSet<string> BenignNewExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".tmp", ".bak", ".old", ".orig", ".part", ".crdownload", ".lnk", ".~tmp", ".swp", ".lock", ".partial", ".download"
    };

    internal sealed class BehaviorWindow
    {
        public readonly object Sync = new();
        public readonly Queue<(DateTime When, int Hash, int Weight, bool Delete)> Events = new();
        public DateTime LastEvaluationUtc = DateTime.MinValue;
        public volatile bool EvaluationPending;

        /// <summary>Documents réapparus avec une extension inconnue ajoutée (« rapport.docx.abcd »), sur dix minutes : chiffrement lent.</summary>
        public readonly Queue<(DateTime When, int Hash)> Renamed = new();
        public bool SlowJudged;
    }

    /// <summary>Fenêtre et seuil du chiffrement volontairement lent, qui passe sous le seuil des dix secondes.</summary>
    private static readonly TimeSpan SlowWindow = TimeSpan.FromMinutes(10);
    private const int SlowDocuments = 30;

    /// <summary>Extensions que des outils honnêtes ajoutent à un document : compression, signature, fiche d'une photo.</summary>
    private static readonly HashSet<string> SidecarExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".gz", ".bz2", ".xz", ".zst", ".br", ".lz4", ".map", ".meta", ".sig", ".asc", ".gpg", ".torrent", ".aria2", ".xmp", ".thm", ".json", ".xml", ".txt", ".md5", ".sha1", ".sha256", ".import", ".license"
    };

    /// <summary>
    /// Documents créés par un processus (15 dernières minutes). Supprimer ou renommer SES PROPRES fichiers n'est pas un
    /// comportement de rançongiciel (installateurs, archiveurs, compilateurs, nettoyage de fichiers temporaires) :
    /// un rançongiciel détruit des documents qui existaient avant lui.
    /// </summary>
    private sealed class OwnFiles
    {
        public readonly object Sync = new();
        public readonly HashSet<int> Hashes = new();
        public readonly Queue<(DateTime When, int Hash)> Order = new();
        public DateTime LastUtc = DateTime.UtcNow;
    }

    private const int MaxOwnFilesPerProcess = 20_000;
    private readonly ConcurrentDictionary<int, OwnFiles> _ownFiles = new();

    private void RememberOwnFile(int pid, int hash)
    {
        var own = _ownFiles.GetOrAdd(pid, _ => new OwnFiles());
        var now = DateTime.UtcNow;
        lock (own.Sync)
        {
            if (own.Hashes.Add(hash))
            {
                own.Order.Enqueue((now, hash));
            }

            while (own.Order.Count > 0 && (own.Order.Count > MaxOwnFilesPerProcess || (now - own.Order.Peek().When).TotalMinutes > 15))
            {
                own.Hashes.Remove(own.Order.Dequeue().Hash);
            }

            own.LastUtc = now;
        }
    }

    private bool IsOwnFile(int pid, int hash)
    {
        if (!_ownFiles.TryGetValue(pid, out var own))
        {
            return false;
        }

        lock (own.Sync)
        {
            return own.Hashes.Contains(hash);
        }
    }

    private sealed record Canary(string Path, string NtPath, string Sha256, byte[] Content, bool Discreet);

    private readonly ConcurrentDictionary<int, BehaviorWindow> _windows = new();
    /// <summary>Derniers processus ayant ouvert chaque leurre (ETW), du plus ancien au plus récent.</summary>
    private readonly ConcurrentDictionary<string, List<(int Pid, DateTime When)>> _canaryTouches = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Délai laissé aux événements ETW (regroupés toutes les 250 ms) avant de désigner le coupable.</summary>
    private const int EtwSettleMilliseconds = 400;
    private readonly ConcurrentDictionary<string, DateTime> _lastIncident = new(StringComparer.OrdinalIgnoreCase);
    private readonly BlockingCollection<Action> _work = new(new ConcurrentQueue<Action>(), 5000);
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly Queue<(DateTime When, string Path)> _renameStorm = new();
    /// <summary>Qui a donné ce nouveau nom (chemin du noyau) ? Pour les documents dont le nom change entièrement.</summary>
    private readonly ConcurrentDictionary<string, (int Pid, DateTime When)> _renamers = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _stormLock = new();
    private Dictionary<string, Canary> _canariesByNt = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, Canary> _canariesByDos = new(StringComparer.OrdinalIgnoreCase);
    private string[] _protectedNtRoots = Array.Empty<string>();
    private DateTime _lastStormAlert = DateTime.MinValue;
    private CancellationTokenSource? _cts;
    private Thread? _worker;
    private Timer? _janitor;
    private Timer? _writeCheck;
    private int _checkingWrites;
    private int _canaryFailures;

    public RansomwareShield(ProtectionEngine engine) : base(engine)
    {
    }

    public override string Id => ShieldIds.Ransomware;
    public override string Name => "Anti-ransomware";
    public override string Description => "Fichiers leurres et analyse comportementale : arrête un chiffrement en cours en quelques fichiers.";

    protected override void AddFacts(Dictionary<string, long> facts) => facts[ShieldFacts.Decoys] = _canariesByDos.Count;

    protected override void OnStart()
    {
        _cts = new CancellationTokenSource();
        _worker = new Thread(WorkerLoop) { IsBackground = true, Name = "Rempart Ransomware", Priority = ThreadPriority.AboveNormal };
        _worker.Start();

        var profiles = UserProfiles.GetAll();
        var roots = profiles.SelectMany(p => p.PersonalFolders()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        // Dossiers personnels + tous les autres disques fixes (D:, E:…), hors jeux, programmes et dossiers techniques.
        string systemRoot = Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\";
        var otherDrives = DriveInfo.GetDrives()
            .Where(d => d.DriveType == DriveType.Fixed && !d.RootDirectory.FullName.Equals(systemRoot, StringComparison.OrdinalIgnoreCase))
            .Select(d => d.RootDirectory.FullName);
        // Et les dossiers partagés du réseau (disque de la maison) : un rançongiciel lancé ici les chiffre aussi.
        _protectedNtRoots = roots.Concat(otherDrives).Select(r => NtPathConverter.ToNtPath(r).TrimEnd('\\') + "\\").Append(@"\Device\Mup\").ToArray();

        if (CanariesWanted)
        {
            DeployCanaries(profiles);
        }

        foreach (string root in roots)
        {
            try
            {
                var watcher = new FileSystemWatcher(root)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName,
                    InternalBufferSize = 64 * 1024
                };
                watcher.Renamed += OnFswRenamed;
                watcher.EnableRaisingEvents = true;
                _watchers.Add(watcher);
            }
            catch (Exception ex)
            {
                Log.LogDebug(ex, "Surveillance des renommages impossible : {Root}", root);
            }
        }

        if (Engine.Etw.IsRunning)
        {
            // 0x80 CREATE, 0x400 DELETE_PATH, 0x800 RENAME_SETLINK_PATH, 0x1000 CREATE_NEW_FILE
            Engine.Etw.Subscribe(Owner, EtwHub.KernelFile, 0x80 | 0x400 | 0x800 | 0x1000, new[] { 12, 26, 27, 30 }, OnKernelFile);
        }

        _writeCheck = new Timer(_ => CheckWrites(), null, 500, 500);
        _janitor = new Timer(_ => Janitor(), null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1));
        UpdateStatus();
    }

    private void UpdateStatus()
    {
        string canaries = _canariesByDos.Count > 0 ? $"{_canariesByDos.Count} leurres" : "leurres désactivés";
        if (ProtectionEngine.DisableCanaries)
        {
            canaries = "leurres désactivés (mode développement)";
        }
        else if (_canaryFailures > 0 && _canariesByDos.Count == 0 && Engine.Settings.CanaryFiles)
        {
            canaries = "leurres bloqués (Accès contrôlé aux dossiers ?)";
        }

        if (Engine.Etw.IsRunning)
        {
            SetStatus(ShieldStatus.Active, $"Actif — {canaries}, comportement noyau surveillé");
        }
        else
        {
            SetStatus(ShieldStatus.Degraded, $"Mode dégradé — {canaries}, surveillance des renommages (service requis pour l'analyse noyau)");
        }
    }

    protected override void OnStop()
    {
        Engine.Etw.Unsubscribe(Owner);
        _janitor?.Dispose();
        _writeCheck?.Dispose();
        foreach (var w in _watchers)
        {
            w.EnableRaisingEvents = false;
            w.Dispose();
        }

        _watchers.Clear();
        RemoveCanaries();
        _cts?.Cancel();
        _worker?.Join(TimeSpan.FromSeconds(2));
    }

    private bool CanariesWanted => Engine.Settings.CanaryFiles && !ProtectionEngine.DisableCanaries;

    protected override void OnSettingsChanged()
    {
        bool deployed = _canariesByDos.Count > 0;
        if (CanariesWanted && !deployed)
        {
            DeployCanaries(UserProfiles.GetAll());
            UpdateStatus();
        }
        else if (!CanariesWanted && deployed)
        {
            RemoveCanaries();
            UpdateStatus();
        }
    }

    private void WorkerLoop()
    {
        try
        {
            foreach (var job in _work.GetConsumingEnumerable(_cts!.Token))
            {
                try
                {
                    job();
                }
                catch (Exception ex)
                {
                    Log.LogDebug(ex, "Erreur du bouclier anti-ransomware");
                }
            }
        }
        catch (OperationCanceledException)
        {
            // arrêt
        }
    }

    private void Post(Action job) => _work.TryAdd(job);

    // ------------------------------------------------------------------ Leurres

    private static byte[] BuildCanaryContent(string seed)
    {
        // Document plausible et peu entropique : un chiffrement le rend immédiatement détectable.
        var sb = new StringBuilder();
        sb.Append("PK\u0003\u0004");
        for (int i = 0; i < 220; i++)
        {
            sb.Append("Rapport financier confidentiel - exercice ").Append(2020 + i % 6).Append(" - ligne ").Append(i)
              .Append(" - montant ").Append((i * 7919) % 100000).Append(" EUR - ").Append(seed).Append('\n');
        }

        // Pour l'utilisateur curieux qui l'ouvre ; c'est aussi à cela que Rempart reconnaît le sien.
        sb.Append(CanarySignature);
        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    private const string CanarySignature = "Ce fichier est un leurre de Rempart contre les rançongiciels : il ne contient rien d'utile et se recrée tout seul.\n";

    internal static bool IsOwnDecoy(byte[] content) => content.AsSpan().EndsWith(Encoding.UTF8.GetBytes(CanarySignature));

    /// <summary>
    /// Deux noms ordinaires, propres à ce PC et à ce dossier : un rançongiciel qui évite les « Rempart-Leurre » (le code de Rempart est
    /// public) ne peut pas les distinguer des documents. L'un passe au début de la liste du dossier, l'autre à la fin.
    /// </summary>
    internal static string[] DiscreetNames(byte[] secret)
    {
        string[] first = { "Facture", "Releve", "Attestation", "Contrat", "Devis", "Scan" }, last = { "Virement", "Voiture", "Vacances", "Travaux", "Trajet", "Versement" };
        int year = 2016 + secret[0] % 9, number = 1000 + BitConverter.ToUInt16(secret, 1) % 9000;
        return new[]
        {
            $"{year}-{1 + secret[3] % 12:00}-{1 + secret[4] % 28:00}_{first[secret[5] % first.Length]}_{number}.docx",
            $"{last[secret[6] % last.Length]}_{2016 + secret[7] % 9}_{1000 + BitConverter.ToUInt16(secret, 8) % 9000}.xlsx"
        };
    }

    private List<(string Name, bool Discreet)> DecoyNames(string dir)
    {
        var names = new List<(string, bool)> { ("!" + CanaryMarker + "-0001.docx", false), ("zzz-" + CanaryMarker + "-9999.xlsx", false) };
        try
        {
            names.AddRange(DiscreetNames(Engine.Quarantine.Derive("leurres|" + dir.ToLowerInvariant())).Select(n => (n, true)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            Log.LogDebug(ex, "Leurres discrets indisponibles");
        }

        return names;
    }

    private void DeployCanaries(List<UserProfile> profiles)
    {
        var byNt = new Dictionary<string, Canary>(StringComparer.OrdinalIgnoreCase);
        var byDos = new Dictionary<string, Canary>(StringComparer.OrdinalIgnoreCase);
        _canaryFailures = 0;
        foreach (var profile in profiles)
        {
            foreach (string dir in new[] { profile.Documents, profile.Desktop, profile.Pictures }.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (!Directory.Exists(dir))
                {
                    continue;
                }

                var names = DecoyNames(dir);
                foreach (var (name, discreet) in names)
                {
                    string path = Path.Combine(dir, name);
                    try
                    {
                        byte[] content = BuildCanaryContent(path);
                        if (File.Exists(path))
                        {
                            if (discreet && !IsOwnDecoy(File.ReadAllBytes(path)))
                            {
                                continue; // un document de l'utilisateur porte ce nom : jamais touché
                            }

                            File.SetAttributes(path, FileAttributes.Normal);
                        }

                        File.WriteAllBytes(path, content);
                        File.SetAttributes(path, FileAttributes.Hidden | FileAttributes.NotContentIndexed);
                        var canary = new Canary(path, NtPathConverter.ToNtPath(path), Convert.ToHexString(SHA256.HashData(content)), content, discreet);
                        byNt[canary.NtPath] = canary;
                        byDos[path] = canary;
                    }
                    catch (Exception ex)
                    {
                        _canaryFailures++;
                        Log.LogDebug(ex, "Leurre non déployé : {Path}", path);
                    }
                }

                try
                {
                    var watcher = new FileSystemWatcher(dir, "*" + CanaryMarker + "*")
                    {
                        IncludeSubdirectories = false,
                        NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size
                    };
                    foreach (var (name, _) in names.Where(n => n.Discreet))
                    {
                        watcher.Filters.Add(name);
                    }

                    watcher.Changed += (_, e) => Post(() => VerifyCanary(e.FullPath, "modifié"));
                    watcher.Deleted += (_, e) => Post(() => VerifyCanary(e.FullPath, "supprimé"));
                    watcher.Renamed += (_, e) => Post(() => VerifyCanary(e.OldFullPath, "renommé en " + e.Name));
                    watcher.EnableRaisingEvents = true;
                    _watchers.Add(watcher);
                }
                catch (Exception ex)
                {
                    Log.LogDebug(ex, "Surveillance du leurre impossible : {Dir}", dir);
                }
            }
        }

        _canariesByNt = byNt;
        _canariesByDos = byDos;
        try
        {
            JsonFileStore.Save(RempartPaths.CanaryFile, byDos.Keys.ToList());
        }
        catch
        {
            // ignoré
        }

        if (_canaryFailures > 0)
        {
            Engine.Activity.Publish(new ActivityEvent
            {
                Kind = ActivityKind.Ransomware,
                Severity = Severity.Low,
                Title = "Certains fichiers leurres n'ont pas pu être créés",
                Detail = "L'« Accès contrôlé aux dossiers » de Windows bloque probablement Rempart. Autorisez Rempart.Service.exe dans Sécurité Windows pour activer tous les leurres.",
                ShieldId = Id
            });
        }
    }

    private void RemoveCanaries()
    {
        foreach (var canary in _canariesByDos.Values)
        {
            try
            {
                if (File.Exists(canary.Path) && (!canary.Discreet || IsOwnDecoy(File.ReadAllBytes(canary.Path))))
                {
                    File.SetAttributes(canary.Path, FileAttributes.Normal);
                    File.Delete(canary.Path);
                }
            }
            catch
            {
                // ignoré
            }
        }

        _canariesByDos = new Dictionary<string, Canary>(StringComparer.OrdinalIgnoreCase);
        _canariesByNt = new Dictionary<string, Canary>(StringComparer.OrdinalIgnoreCase);
    }

    private void RestoreCanary(Canary canary)
    {
        try
        {
            if (File.Exists(canary.Path))
            {
                File.SetAttributes(canary.Path, FileAttributes.Normal);
            }

            File.WriteAllBytes(canary.Path, canary.Content);
            File.SetAttributes(canary.Path, FileAttributes.Hidden | FileAttributes.NotContentIndexed);
        }
        catch (Exception ex)
        {
            Log.LogDebug(ex, "Restauration du leurre impossible : {Path}", canary.Path);
        }
    }

    private void VerifyCanary(string path, string what)
    {
        if (!_canariesByDos.TryGetValue(path, out var canary))
        {
            return;
        }

        if (what == "modifié")
        {
            for (int attempt = 0; attempt < 3; attempt++)
            {
                try
                {
                    if (!File.Exists(path))
                    {
                        what = "supprimé";
                        break;
                    }

                    byte[] data = File.ReadAllBytes(path);
                    if (Convert.ToHexString(SHA256.HashData(data)) == canary.Sha256)
                    {
                        return; // simple accès / attributs : contenu intact
                    }

                    break;
                }
                catch (IOException)
                {
                    Thread.Sleep(100); // en cours d'écriture
                }
                catch
                {
                    break;
                }
            }
        }

        // L'avis du système de fichiers arrive souvent AVANT l'événement noyau du vrai coupable : on attend que les
        // événements ETW soient arrivés, sinon le dernier processus connu (par ex. un parent qui a seulement vérifié
        // l'existence du fichier) serait accusé à tort et arrêté avec tous ses enfants.
        Thread.Sleep(EtwSettleMilliseconds);
        int pid = ChooseCanaryCulprit(path);

        // Dernier recours SANS ETW uniquement : « le processus qui écrit le plus en ce moment » peut être un innocent
        // (sauvegarde, copie de fichiers). Avec ETW, un coupable non identifié donne une alerte, jamais un arrêt au hasard.
        if ((pid <= 0 || IsBenignActor(pid)) && !Engine.Etw.IsRunning)
        {
            int fromIo = AttributeByIoCounters();
            if (fromIo > 0)
            {
                pid = fromIo;
            }
        }

        OnCanaryTampered(canary, pid, what);
    }

    /// <summary>
    /// Auteur d'une vague de modifications de documents, d'après ses actions réelles (événements ETW des 10 dernières
    /// secondes) : le processus qui a renommé / supprimé / chiffré le plus de documents. -1 si aucun.
    /// </summary>
    private int AttributeByDocumentEvents()
    {
        int best = -1;
        int bestCount = 0;
        var now = DateTime.UtcNow;
        foreach (var (pid, window) in _windows)
        {
            int count;
            lock (window.Sync)
            {
                count = window.Events.Count(e => (now - e.When).TotalSeconds <= 15);
            }

            if (count > bestCount)
            {
                bestCount = count;
                best = pid;
            }
        }

        return bestCount >= 5 ? best : -1;
    }

    /// <summary>
    /// Coupable le plus probable parmi les processus ayant ouvert le leurre dans les 15 dernières secondes : le plus
    /// récent qui n'est pas un composant de confiance de Windows, mais jamais un parent à la place de son enfant
    /// (un lanceur ouvre souvent le fichier pour le vérifier juste avant de démarrer le programme qui le modifie).
    /// </summary>
    private int ChooseCanaryCulprit(string path)
    {
        if (!_canaryTouches.TryGetValue(path, out var history))
        {
            return -1;
        }

        List<int> suspects;
        lock (history)
        {
            suspects = history.Where(t => (DateTime.UtcNow - t.When).TotalSeconds < 15)
                .OrderByDescending(t => t.When)
                .Select(t => t.Pid)
                .Distinct()
                .Where(p => !IsBenignActor(p))
                .ToList();
        }

        if (suspects.Count == 0)
        {
            return -1;
        }

        int culprit = suspects[0];
        foreach (int candidate in suspects.Skip(1))
        {
            if (IsDescendantOf(candidate, culprit))
            {
                culprit = candidate;
            }
        }

        return culprit;
    }

    private bool IsDescendantOf(int pid, int ancestor)
    {
        var rec = Engine.Processes.Get(pid);
        for (int depth = 0; rec is not null && depth < 8; depth++)
        {
            if (rec.ParentPid == ancestor)
            {
                return true;
            }

            if (rec.ParentPid <= 4 || rec.ParentPid == rec.Pid)
            {
                return false;
            }

            rec = Engine.Processes.Get(rec.ParentPid);
        }

        return false;
    }

    private bool IsBenignActor(int pid)
    {
        var rec = Engine.Processes.Get(pid);
        return rec is null || (Engine.Processes.IsMicrosoftSigned(rec) && !ProcessTracker.IsAbusable(rec.ImagePath));
    }

    private void OnCanaryTampered(Canary canary, int pid, string what)
    {
        if (_lastIncident.TryGetValue(canary.Path, out var last) && (DateTime.UtcNow - last).TotalSeconds < 5)
        {
            return;
        }

        _lastIncident[canary.Path] = DateTime.UtcNow;
        CountEvent();
        var rec = pid > 0 ? Engine.Processes.Get(pid) : null;

        if (rec is not null && Engine.Processes.IsMicrosoftSigned(rec) && !ProcessTracker.IsAbusable(rec.ImagePath))
        {
            // Explorateur, indexation... (ex. : l'utilisateur supprime le dossier) : pas un rançongiciel.
            Engine.Activity.Publish(new ActivityEvent
            {
                Kind = ActivityKind.Ransomware,
                Severity = Severity.Low,
                Title = $"Fichier leurre {what} par {rec.Name}",
                Detail = "Processus système de confiance : aucune action. Le leurre est recréé.",
                Path = canary.Path,
                ProcessName = rec.Name,
                Pid = rec.Pid,
                ShieldId = Id
            });
        }
        else if (rec is not null)
        {
            Engine.Response.HandleProcessThreat(rec, 100, "Rempart:Ransom/CanaryTamper", ThreatCategory.Ransomware,
                $"Fichier leurre {what} ({Path.GetFileName(canary.Path)}) : comportement de rançongiciel.", this,
                quarantineImage: true, suspendOnSuspicious: true, blockNetwork: true);
        }
        else
        {
            Engine.Alerts.Raise(new PendingAlert
            {
                Kind = AlertKind.SuspiciousActivity,
                Severity = Severity.Critical,
                Title = "Fichier leurre modifié — processus non identifié",
                Detail = $"{Path.GetFileName(canary.Path)} a été {what}. Si vous n'êtes pas à l'origine de cette action, lancez une analyse complète.",
                Path = canary.Path,
                ShieldId = Id,
                Score = 90,
                ThreatName = "Rempart:Ransom/CanaryTamper"
            });
            Engine.Activity.Publish(new ActivityEvent
            {
                Kind = ActivityKind.Ransomware,
                Severity = Severity.Critical,
                Title = "Fichier leurre modifié — processus non identifié",
                Detail = $"{Path.GetFileName(canary.Path)} a été {what}.",
                Path = canary.Path,
                ShieldId = Id,
                ThreatName = "Rempart:Ransom/CanaryTamper",
                Score = 90
            });
        }

        Task.Delay(TimeSpan.FromSeconds(5)).ContinueWith(_ => RestoreCanary(canary));
    }

    /// <summary>Repère le processus non fiable qui écrit le plus en ce moment (compteurs d'E/S sur 400 ms).</summary>
    private int AttributeByIoCounters()
    {
        var candidates = Engine.Processes.All
            .Where(p => p.Pid != Environment.ProcessId && !Rempart.Service.Agents.AgentSupervisor.IsAgent(p.Pid) && p.Pid > 4 && !p.Handled)
            .Where(p => !Engine.Processes.IsCritical(p) && !Engine.Exclusions.IsProcessExcluded(p.ImagePath))
            .Where(p => !Engine.Processes.IsProven(p))
            .Take(400)
            .ToList();

        var before = new Dictionary<int, ulong>();
        foreach (var p in candidates)
        {
            if (ProcessNative.GetWriteOperations(p.Pid) is ulong w)
            {
                before[p.Pid] = w;
            }
        }

        Thread.Sleep(400);
        int best = -1;
        ulong bestDelta = 0;
        foreach (var (pid, w0) in before)
        {
            if (ProcessNative.GetWriteOperations(pid) is ulong w1 && w1 > w0 && w1 - w0 > bestDelta)
            {
                bestDelta = w1 - w0;
                best = pid;
            }
        }

        return bestDelta >= 20 ? best : -1;
    }

    // ------------------------------------------------------------------ Comportement noyau (thread ETW)

    private void OnKernelFile(TraceEvent e)
    {
        int id = (int)e.ID;
        int pid = e.ProcessID;
        if (pid <= 4 || (pid == Environment.ProcessId || Rempart.Service.Agents.AgentSupervisor.IsAgent(pid)))
        {
            return;
        }

        string? path = id is 12 or 30 ? EtwHub.GetPath(e, "FileName", "FilePath") : EtwHub.GetPath(e, "FilePath", "FileName");
        if (string.IsNullOrEmpty(path))
        {
            return;
        }

        if (_canariesByNt.TryGetValue(path, out var canary))
        {
            var history = _canaryTouches.GetOrAdd(canary.Path, _ => new List<(int Pid, DateTime When)>());
            lock (history)
            {
                history.Add((pid, DateTime.UtcNow));
                if (history.Count > 8)
                {
                    history.RemoveAt(0);
                }
            }

            if (id is 26 or 27)
            {
                string what = id == 26 ? "supprimé" : "renommé";
                Post(() => OnCanaryTampered(canary, pid, what));
            }

            return;
        }

        string ext = Path.GetExtension(path);
        if (id == 12)
        {
            // Qui ouvre ce document ? (sert à désigner l'auteur d'un chiffrement « sur place »)
            if (DocExtensions.Contains(ext) && InProtectedRoots(path))
            {
                RememberOpener(path, pid);
            }

            return;
        }

        if (!InProtectedRoots(path))
        {
            return;
        }

        var (score, slow) = Count(id, pid, path, DateTime.UtcNow, out var window);
        if (score >= 15)
        {
            int count = score;
            Post(() => EvaluateBehavior(pid, count, window!));
        }
        else if (slow > 0)
        {
            Post(() => EvaluateSlow(pid, slow, ext));
        }
    }

    /// <summary>
    /// Compte une action sur un document (26 supprimé, 27 renommé, 30 créé) pour ce processus. Pour un renommage, Windows donne
    /// le NOUVEAU nom : « rapport.docx.locked » pèse donc autant renommé que créé. Interne pour l'auto-test.
    /// </summary>
    internal (int Score, int Slow) Count(int id, int pid, string path, DateTime now, out BehaviorWindow? window)
    {
        window = null;
        string ext = Path.GetExtension(path);
        int weight = 0;
        int pathHash = StringComparer.OrdinalIgnoreCase.GetHashCode(path);
        bool document = DocExtensions.Contains(ext);
        if (id == 27 && !document && !BenignNewExtensions.Contains(ext) && _renamers.Count < 5000)
        {
            _renamers[path] = (pid, now);
        }

        if (id is 26 or 27 && document)
        {
            // Code source, configuration : les outils de développement en suppriment par milliers ; seul un renommage compte.
            if (!(id == 26 && CodeExtensions.Contains(ext)) && !IsOwnFile(pid, pathHash))
            {
                weight = 1;
            }
        }
        else if (id is 27 or 30)
        {
            if (document)
            {
                RememberOwnFile(pid, pathHash); // document créé par ce processus : sa suppression ultérieure ne compte pas
            }

            string inner = Path.GetExtension(Path.GetFileNameWithoutExtension(path));
            if (ext.Length > 1 && DocExtensions.Contains(inner) && !document && !BenignNewExtensions.Contains(ext) &&
                (id == 30 || !SidecarExtensions.Contains(ext)))
            {
                weight = 2; // « rapport.docx.locked » : signature typique d'un chiffrement
            }
        }

        if (weight == 0)
        {
            return (0, 0);
        }

        window = _windows.GetOrAdd(pid, _ => new BehaviorWindow());
        int score = 0, slow = 0;
        lock (window.Sync)
        {
            if (weight == 2 && !SidecarExtensions.Contains(ext))
            {
                window.Renamed.Enqueue((now, pathHash));
                while (window.Renamed.Count > 0 && (window.Renamed.Count > 400 || now - window.Renamed.Peek().When > SlowWindow))
                {
                    window.Renamed.Dequeue();
                }

                if (window.Renamed.Count >= SlowDocuments && !window.SlowJudged && window.Renamed.Select(r => r.Hash).Distinct().Count() is >= SlowDocuments and var many)
                {
                    window.SlowJudged = true;
                    slow = many;
                }
            }

            window.Events.Enqueue((now, pathHash, weight, id == 26));
            while (window.Events.Count > 0 && (now - window.Events.Peek().When).TotalSeconds > 10)
            {
                window.Events.Dequeue();
            }

            if (window.Events.Count >= 15 && (now - window.LastEvaluationUtc).TotalMilliseconds > 250 && !window.EvaluationPending)
            {
                window.LastEvaluationUtc = now;
                score = window.Events.GroupBy(x => x.Hash).Sum(g => g.Max(x => x.Weight));
                if (score >= 15)
                {
                    window.EvaluationPending = true;
                }
            }
        }

        return (score, slow);
    }

    /// <summary>Le processus qui a donné le plus de ces nouveaux noms, s'il en a donné au moins cinq ; sinon -1. Interne pour l'auto-test.</summary>
    internal int RenamerOf(IEnumerable<string> ntPaths)
    {
        var best = ntPaths.Select(p => _renamers.TryGetValue(p, out var by) ? by.Pid : -1).Where(p => p > 0)
            .GroupBy(p => p).OrderByDescending(g => g.Count()).FirstOrDefault();
        return best is not null && best.Count() >= 5 ? best.Key : -1;
    }

    /// <summary>Chiffrement volontairement lent : trop peu de documents à la fois pour le seuil des dix secondes, mais il continue.</summary>
    private void EvaluateSlow(int pid, int count, string extension)
    {
        var rec = Engine.Processes.Get(pid);
        if (rec is null || rec.Handled || Engine.Exclusions.IsProcessExcluded(rec.ImagePath) || Engine.Processes.IsTrustedForBehavior(rec) && Engine.Processes.IsMicrosoftSigned(rec))
        {
            return;
        }

        CountEvent();
        bool proven = Engine.Processes.IsProven(rec);
        Engine.Response.HandleProcessThreat(rec, proven ? 55 : 78, "Rempart:Ransom/Behavior.SlowEncryption", ThreatCategory.Ransomware,
            $"{count} documents ont reçu l'extension inconnue « {extension} » en moins de dix minutes : un chiffrement lent, pour ne pas se faire remarquer.", this,
            quarantineImage: false, suspendOnSuspicious: true, blockNetwork: !proven);
    }

    private bool InProtectedRoots(string ntPath)
    {
        foreach (string root in _protectedNtRoots)
        {
            if (ntPath.StartsWith(root, StringComparison.OrdinalIgnoreCase))
            {
                return !IsTechnicalFolder(ntPath);
            }
        }

        return false;
    }

    /// <summary>Dossiers où des milliers de fichiers naissent et meurent normalement (jeux, programmes, développement, corbeille).</summary>
    private static bool IsTechnicalFolder(string path)
    {
        foreach (string fragment in TechnicalFolders)
        {
            if (path.Contains(fragment, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static readonly string[] TechnicalFolders =
    {
        @"\node_modules\", @"\.git\", @"\.svn\", @"\obj\", @"\bin\", @"\.vs\", @"\.venv\", @"\venv\", @"\__pycache__\", @"\site-packages\", @"\.next\",
        @"\dist\", @"\build\", @"\target\", @"\packages\", @"\vendor\", @"\.gradle\", @"\.nuget\", @"\cache\", @"\steamapps\", @"\steamlibrary\",
        @"\xboxgames\", @"\epic games\", @"\games\", @"\program files", @"\programdata\", @"\windows\", @"\appdata\", @"\$recycle.bin\",
        @"\system volume information\", @"\virtualbox vms\", @"\vitualbox vms\"
    };

    /// <summary>Fichiers texte techniques, comptés seulement s'ils sont renommés ou chiffrés.</summary>
    private static readonly HashSet<string> CodeExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".cs", ".py", ".java", ".cpp", ".c", ".h", ".js", ".ts", ".html", ".php", ".json", ".xml", ".md", ".svg", ".txt", ".csv", ".db", ".sqlite", ".sql"
    };

    // ------------------------------------------------------------------ Chiffrement sur place (même nom, contenu détruit)

    private readonly ConcurrentDictionary<string, DateTime> _writes = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, List<(int Pid, DateTime When)>> _openers = new(StringComparer.OrdinalIgnoreCase);
    private readonly Queue<(DateTime When, string Path, int Pid)> _destroyed = new();
    private DateTime _lastDestroyedAlert = DateTime.MinValue;

    private void RememberOpener(string ntPath, int pid)
    {
        var list = _openers.GetOrAdd(ntPath, _ => new List<(int, DateTime)>(4));
        lock (list)
        {
            if (list.Count > 0 && list[^1].Pid == pid)
            {
                list[^1] = (pid, DateTime.UtcNow);
                return;
            }

            list.Add((pid, DateTime.UtcNow));
            if (list.Count > 5)
            {
                list.RemoveAt(0);
            }
        }
    }

    /// <summary>Un document vient d'être réécrit (n'importe quel disque) : son contenu est vérifié une fois l'écriture calmée.</summary>
    public void NoteWrite(string path)
    {
        if (!IsRunning || !DocExtensions.Contains(Path.GetExtension(path)) || IsTechnicalFolder(path) || _writes.Count > 4000)
        {
            return;
        }

        _writes[path] = DateTime.UtcNow;
    }

    private void CheckWrites()
    {
        if (_writes.IsEmpty || Interlocked.Exchange(ref _checkingWrites, 1) == 1)
        {
            return;
        }

        try
        {
            var now = DateTime.UtcNow;
            foreach (var (path, when) in _writes.Take(600))
            {
                if ((now - when).TotalMilliseconds < 700 || !_writes.TryRemove(path, out _))
                {
                    continue;
                }

                if (IsDestroyed(path))
                {
                    OnDestroyed(path);
                }
            }
        }
        finally
        {
            Interlocked.Exchange(ref _checkingWrites, 0);
        }
    }

    private static bool IsDestroyed(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1);
            if (fs.Length < 600)
            {
                return false;
            }

            byte[] head = new byte[(int)Math.Min(4096, fs.Length)];
            fs.ReadExactly(head);
            return LooksDestroyed(Path.GetExtension(path), head);
        }
        catch
        {
            return false; // fichier en cours d'écriture ou disparu
        }
    }

    /// <summary>
    /// Document dont l'en-tête a disparu au profit de données aléatoires : signature d'un chiffrement sur place. Un fichier
    /// abîmé, vide ou en cours d'écriture n'est pas aléatoire, et un document Office protégé par mot de passe garde un en-tête
    /// connu. Publique pour l'auto-test.
    /// </summary>
    public static bool LooksDestroyed(string extension, ReadOnlySpan<byte> head)
    {
        if (head.Length < 512)
        {
            return false;
        }

        bool Is(ReadOnlySpan<byte> head, params byte[] magic) => head.StartsWith(magic);
        bool? valid = extension.ToLowerInvariant() switch
        {
            ".docx" or ".docm" or ".xlsx" or ".xlsm" or ".pptx" or ".zip" or ".odt" or ".ods" or ".odp" or ".epub" or ".vsdx" =>
                Is(head, 0x50, 0x4B) || Is(head, 0xD0, 0xCF, 0x11, 0xE0),
            ".doc" or ".xls" or ".ppt" or ".mdb" or ".pst" => Is(head, 0xD0, 0xCF, 0x11, 0xE0) || Is(head, 0x00, 0x01, 0x00, 0x00) ||
                Is(head, 0x21, 0x42, 0x44, 0x4E) || Is(head, 0x50, 0x4B) || Is(head, 0x7B, 0x5C) || Is(head, 0x3C),
            ".pdf" => head[..Math.Min(1024, head.Length)].IndexOf("%PDF"u8) >= 0,
            ".jpg" or ".jpeg" => Is(head, 0xFF, 0xD8) || Is(head, 0x89, 0x50) || Is(head, 0x52, 0x49, 0x46, 0x46),
            ".png" => Is(head, 0x89, 0x50, 0x4E, 0x47) || Is(head, 0xFF, 0xD8) || Is(head, 0x52, 0x49, 0x46, 0x46),
            ".gif" => Is(head, 0x47, 0x49, 0x46),
            ".bmp" => Is(head, 0x42, 0x4D),
            ".tif" or ".tiff" => Is(head, 0x49, 0x49) || Is(head, 0x4D, 0x4D),
            ".psd" => Is(head, 0x38, 0x42, 0x50, 0x53),
            ".rar" => Is(head, 0x52, 0x61, 0x72),
            ".7z" => Is(head, 0x37, 0x7A, 0xBC),
            ".mp4" or ".mov" or ".m4a" or ".heic" => head[..64].IndexOf("ftyp"u8) >= 0 || head[..64].IndexOf("moov"u8) >= 0 || head[..64].IndexOf("mdat"u8) >= 0,
            ".avi" or ".wav" or ".webp" => Is(head, 0x52, 0x49, 0x46, 0x46),
            ".mkv" => Is(head, 0x1A, 0x45, 0xDF, 0xA3),
            ".flac" => Is(head, 0x66, 0x4C, 0x61, 0x43) || Is(head, 0x49, 0x44, 0x33),
            ".txt" or ".csv" or ".rtf" or ".md" or ".html" or ".xml" or ".json" or ".sql" or ".svg" => IsMostlyText(head),
            _ => null
        };
        return valid == false && Rempart.Core.Engine.Entropy.Compute(head) > 7.0;
    }

    private static bool IsMostlyText(ReadOnlySpan<byte> head)
    {
        if (head.StartsWith(stackalloc byte[] { 0xFF, 0xFE }) || head.StartsWith(stackalloc byte[] { 0xFE, 0xFF }))
        {
            return true;
        }

        int odd = 0;
        foreach (byte b in head)
        {
            if (b < 9 || b is > 13 and < 32 || b == 127)
            {
                odd++;
            }
        }

        return odd < head.Length / 20;
    }

    private void OnDestroyed(string path)
    {
        int pid = -1;
        if (_openers.TryGetValue(NtPathConverter.ToNtPath(path), out var list))
        {
            lock (list)
            {
                pid = list.Where(o => (DateTime.UtcNow - o.When).TotalSeconds < 60).OrderByDescending(o => o.When).Select(o => o.Pid)
                    .FirstOrDefault(p => !IsBenignActor(p), -1);
            }
        }

        int files, culprit;
        lock (_destroyed)
        {
            var now = DateTime.UtcNow;
            if (_destroyed.Any(d => d.Path.Equals(path, StringComparison.OrdinalIgnoreCase)))
            {
                return;
            }

            _destroyed.Enqueue((now, path, pid));
            while (_destroyed.Count > 0 && (now - _destroyed.Peek().When).TotalSeconds > 30)
            {
                _destroyed.Dequeue();
            }

            var best = _destroyed.Where(d => d.Pid > 0).GroupBy(d => d.Pid).OrderByDescending(g => g.Count()).FirstOrDefault();
            culprit = best?.Key ?? -1;
            files = best?.Count() ?? _destroyed.Count;
            if (files < 4 || (now - _lastDestroyedAlert).TotalSeconds < 10)
            {
                return;
            }

            _lastDestroyedAlert = now;
        }

        CountEvent();
        var rec = culprit > 0 ? Engine.Processes.Get(culprit) : null;
        string folder = Path.GetDirectoryName(path) ?? "";
        string reason = $"{files} documents remplacés par des données illisibles en moins de 30 secondes ({folder}) : chiffrement en cours.";
        if (rec is not null && !Engine.Exclusions.IsProcessExcluded(rec.ImagePath))
        {
            bool trusted = Engine.Processes.IsProven(rec);
            Engine.Response.HandleProcessThreat(rec, trusted ? 65 : 95, "Rempart:Ransom/Behavior.InPlaceEncryption", ThreatCategory.Ransomware, reason, this,
                quarantineImage: !trusted, suspendOnSuspicious: true, blockNetwork: !trusted);
        }
        else if (rec is null)
        {
            Engine.Alerts.Raise(new PendingAlert
            {
                Kind = AlertKind.SuspiciousActivity, Severity = Severity.Critical, Title = "Documents en cours de chiffrement",
                Detail = reason + " Auteur non identifié : si ce n'est pas vous, éteignez le PC du réseau et lancez une analyse complète.",
                Path = folder, ShieldId = Id, Score = 90, ThreatName = "Rempart:Ransom/Behavior.InPlaceEncryption"
            });
        }
    }

    private void EvaluateBehavior(int pid, int count, BehaviorWindow window)
    {
        try
        {
            var rec = Engine.Processes.Get(pid);
            if (rec is null || rec.Handled || Engine.Exclusions.IsProcessExcluded(rec.ImagePath))
            {
                return;
            }

            CountEvent();
            bool trusted = Engine.Processes.IsProven(rec);
            bool signed = !trusted && Engine.Processes.IsTrustedForBehavior(rec);
            bool deletionsOnly;
            lock (window.Sync)
            {
                deletionsOnly = window.Events.Count(x => !x.Delete) < 5;
            }

            int score;
            if (trusted)
            {
                if (count < 120)
                {
                    return;
                }

                score = 55;
            }
            else
            {
                // Suppressions seules (nettoyage d'un dossier depuis un terminal…) : on demande, on n'arrête pas d'office.
                // Signé par un inconnu : toujours une question (un classeur de photos renomme aussi par centaines).
                score = count >= 30 && !deletionsOnly ? signed ? 75 : 92 : 65;
            }

            Engine.Response.HandleProcessThreat(rec, score, "Rempart:Ransom/Behavior.MassModification", ThreatCategory.Ransomware,
                $"{count} documents renommés, supprimés ou chiffrés en moins de 10 secondes.", this, quarantineImage: true,
                suspendOnSuspicious: !trusted, blockNetwork: !trusted);
        }
        finally
        {
            window.EvaluationPending = false;
        }
    }

    // ------------------------------------------------------------------ Tempête de changements d'extension (sans ETW aussi)

    private void OnFswRenamed(object sender, RenamedEventArgs e)
    {
        string oldExt = Path.GetExtension(e.OldFullPath);
        string newExt = Path.GetExtension(e.FullPath);
        if (!DocExtensions.Contains(oldExt) || string.Equals(oldExt, newExt, StringComparison.OrdinalIgnoreCase) ||
            DocExtensions.Contains(newExt) || BenignNewExtensions.Contains(newExt) || e.Name?.Contains(CanaryMarker) == true || _canariesByDos.ContainsKey(e.OldFullPath))
        {
            return;
        }

        int count;
        string[] names;
        var now = DateTime.UtcNow;
        lock (_stormLock)
        {
            _renameStorm.Enqueue((now, e.FullPath));
            while (_renameStorm.Count > 0 && (now - _renameStorm.Peek().When).TotalSeconds > 10)
            {
                _renameStorm.Dequeue();
            }

            count = _renameStorm.Count;
            if (count < 20 || (now - _lastStormAlert).TotalSeconds < 30)
            {
                return;
            }

            _lastStormAlert = now;
            names = _renameStorm.TakeLast(200).Select(r => r.Path).ToArray();
        }

        string folder = Path.GetDirectoryName(e.FullPath) ?? "";
        Post(() => OnRenameStorm(count, folder, newExt, names));
    }

    private void OnRenameStorm(int count, string folder, string newExt, string[] names)
    {
        CountEvent();
        // Avec ETW : l'auteur est celui dont on a VU les renommages ; sans ETW seulement, le plus gros écrivain du moment.
        int pid;
        if (Engine.Etw.IsRunning)
        {
            Thread.Sleep(EtwSettleMilliseconds); // les événements du noyau arrivent un peu après l'avis du système de fichiers
            pid = RenamerOf(names.Select(NtPathConverter.ToNtPath));
            pid = pid > 0 ? pid : AttributeByDocumentEvents();
        }
        else
        {
            pid = AttributeByIoCounters();
        }

        var rec = pid > 0 ? Engine.Processes.Get(pid) : null;
        string reason = $"{count} documents ont reçu une extension inconnue ({newExt}) en 10 secondes dans {folder}.";
        if (rec is { Handled: true } || (rec is not null && Engine.Alerts.HasPendingForPid(rec.Pid)) ||
            (pid > 0 && (rec is null || !Rempart.Service.Native.ProcessNative.IsAlive(pid))))
        {
            return; // auteur déjà neutralisé, en pause (décision demandée) ou terminé : rien de plus à faire
        }

        if (rec is not null && !Engine.Processes.IsProven(rec))
        {
            Engine.Response.HandleProcessThreat(rec, 85, "Rempart:Ransom/Behavior.ExtensionChange", ThreatCategory.Ransomware, reason, this,
                quarantineImage: true, suspendOnSuspicious: true, blockNetwork: true);
            return;
        }

        Engine.Alerts.Raise(new PendingAlert
        {
            Kind = AlertKind.SuspiciousActivity,
            Severity = Severity.Critical,
            Title = "Changement massif d'extensions de documents",
            Detail = reason + " Si ce n'est pas vous, déconnectez le PC du réseau et lancez une analyse complète.",
            Path = folder,
            ShieldId = Id,
            Score = 80,
            ThreatName = "Rempart:Ransom/Behavior.ExtensionChange"
        });
        Engine.Activity.Publish(new ActivityEvent
        {
            Kind = ActivityKind.Ransomware,
            Severity = Severity.Critical,
            Title = "Changement massif d'extensions de documents",
            Detail = reason,
            Path = folder,
            ShieldId = Id
        });
    }

    private void Janitor()
    {
        var cutoff = DateTime.UtcNow.AddSeconds(-30);
        foreach (var (pid, window) in _windows)
        {
            lock (window.Sync)
            {
                if ((window.Events.Count == 0 || window.Events.Last().When < cutoff) &&
                    (window.Renamed.Count == 0 || DateTime.UtcNow - window.Renamed.Last().When > SlowWindow))
                {
                    _windows.TryRemove(pid, out _);
                }
            }
        }

        foreach (var (pid, own) in _ownFiles)
        {
            lock (own.Sync)
            {
                if ((DateTime.UtcNow - own.LastUtc).TotalMinutes > 15)
                {
                    _ownFiles.TryRemove(pid, out _);
                }
            }
        }

        foreach (var (path, by) in _renamers)
        {
            if (by.When < cutoff)
            {
                _renamers.TryRemove(path, out _);
            }
        }

        foreach (var (path, history) in _canaryTouches)
        {
            bool stale;
            lock (history)
            {
                history.RemoveAll(t => t.When < cutoff);
                stale = history.Count == 0;
            }

            if (stale)
            {
                _canaryTouches.TryRemove(path, out _);
            }
        }

        foreach (var (path, list) in _openers)
        {
            lock (list)
            {
                if (list.Count == 0 || list[^1].When < cutoff.AddSeconds(-60))
                {
                    _openers.TryRemove(path, out _);
                }
            }
        }

        // Leurres supprimés hors incident (nettoyage disque...) : les recréer.
        foreach (var canary in _canariesByDos.Values)
        {
            if (!File.Exists(canary.Path) && (!_lastIncident.TryGetValue(canary.Path, out var t) || (DateTime.UtcNow - t).TotalSeconds > 30))
            {
                RestoreCanary(canary);
            }
        }
    }
}
