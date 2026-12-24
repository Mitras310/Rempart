using System.Reflection;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Hosting.WindowsServices;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Investigation;
using Rempart.Core.Engine.Rules;
using Rempart.Core.Engine.Yara;
using Rempart.Core.Native;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.Core.Services;
using Rempart.Core.Util;
using Rempart.Service.Core;
using Rempart.Service.Driver;
using Rempart.Service.Etw;
using Rempart.Service.Scanning;
using Rempart.Service.Sentinels;
using Rempart.Service.Shields;

namespace Rempart.Service;

/// <summary>Orchestrateur central : moteur d'analyse, boucliers, quarantaine, exclusions, configuration et commandes de l'interface.</summary>
public sealed class ProtectionEngine : IDisposable
{
    private readonly ILogger _log;
    private readonly object _statsLock = new();
    private readonly object _settingsLock = new();
    private Timer? _statsTimer;
    private Timer? _statusTimer;
    private Timer? _alertTimer;
    private int _statusDirty;
    private volatile AppSettings _settings = new();

    public ProtectionEngine(ILoggerFactory loggerFactory)
    {
        LoggerFactory = loggerFactory;
        _log = loggerFactory.CreateLogger<ProtectionEngine>();
        Version = typeof(ProtectionEngine).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion?.Split('+')[0] ?? "0.1.0";
        RunningAsService = WindowsServiceHelpers.IsWindowsService();
        Elevated = RempartPaths.IsElevated();

        if (RempartPaths.IsSystemAccount())
        {
            RempartPaths.HardenDataDirectory();
        }

        RempartPaths.EnsureCreated();

        _settings = JsonFileStore.Load<AppSettings>(RempartPaths.SettingsFile);
        _settings.Normalize();
        _settingsText = ReadSettingsText();
        Stats = JsonFileStore.Load<Statistics>(RempartPaths.StatsFile);

        Activity = new ActivityBus();
        Alerts = new AlertManager();
        Exclusions = new ExclusionManager(RempartPaths.ExclusionsFile);
        Signatures = new SignatureDatabase();
        Trust = new TrustVerifier();
        Exclusions.SignerOf = path => Trust.Verify(path) is { Level: TrustLevel.Signed or TrustLevel.Microsoft } trust ? trust.Signer : null;
        var rules = RuleEngine.LoadDefault(RempartPaths.Rules, m => _log.LogInformation("{Message}", m));
        Scanner = new ScanEngine(Signatures, rules, Trust, Exclusions);
        Scanner.Hold = RuleHold.Load(RempartPaths.RuleHoldFile);
        Memory = PcMemory.Load(RempartPaths.PcMemoryFile, DateTime.UtcNow);
        Vigilance = Vigilance.Load(RempartPaths.VigilanceFile, DateTime.UtcNow);
        Rempart.Core.Engine.Ml.KnownPrograms.Refresh(RempartPaths.OfficialsFile);
        // Vigilance : un fichier sorti d'une archive ou déposé par un programme venus d'Internet est analysé comme tel.
        ScanEngine.LineageOf = path => Settings.VigilanceBrain ? Vigilance.Recall(path, DateTime.UtcNow) : null;
        Quarantine = new QuarantineManager(RempartPaths.Quarantine);
        Processes = new ProcessTracker(Trust) { Habitual = hash => Settings.MemoryBrain && Memory.Recall(hash) is { IsHabitual: true } };
        History = new ThreatHistory(this);
        Etw = new EtwHub(loggerFactory.CreateLogger<EtwHub>());
        KernelProcesses = new KernelProcessTrace(loggerFactory.CreateLogger<KernelProcessTrace>());
        Response = new ResponseManager(this);
        Scans = new ScanJobManager(this);

        FileShield = new FileSystemShield(this);
        ProcessShield = new ProcessShield(this);
        RansomwareShield = new RansomwareShield(this);
        SpywareShield = new SpywareShield(this);
        ScriptShield = new ScriptShield(this);
        Network = new NetworkShield(this);
        Persistence = new PersistenceShield(this);
        Shields = new List<ShieldBase> { FileShield, ProcessShield, RansomwareShield, SpywareShield, ScriptShield, Network, Persistence };
        Stories = new Behavior.StoryKeeper(this);

        Agents = new Agents.AgentSupervisor(loggerFactory.CreateLogger<Agents.AgentSupervisor>());
        Immune = new Immune.ImmuneSystem(this, Agents, loggerFactory.CreateLogger<Immune.ImmuneSystem>());
        Cleaner = new Cleaner.CleanerSystem(this, Agents, loggerFactory.CreateLogger<Cleaner.CleanerSystem>());
        Sentinels = new SentinelProxy(this, Agents, loggerFactory.CreateLogger<SentinelProxy>());
        Adaptation = new AdaptationMonitor(() => Settings.AdaptationBrain, () => Settings.VigilanceBrain ? Vigilance.LastMomentUtc : DateTime.MinValue,
            () => Sentinels.Pid, loggerFactory.CreateLogger<AdaptationMonitor>());
        Citadel = new SelfDefense.Citadel(this);
        Monitor = new Monitoring.SystemMonitor(this, loggerFactory.CreateLogger<Monitoring.SystemMonitor>());
        Actions = new Monitoring.SystemActions(this, loggerFactory.CreateLogger<Monitoring.SystemActions>());

        Alerts.Changed += NotifyStatusChanged;
        Quarantine.Changed += NotifyStatusChanged;
    }

    /// <summary>Option de développement --safe-dev : aucun fichier leurre n'est déposé dans les dossiers personnels.</summary>
    public static bool DisableCanaries { get; set; }

    public ILoggerFactory LoggerFactory { get; }
    public string Version { get; }
    public bool RunningAsService { get; }
    public bool Elevated { get; }
    public DateTime StartedUtc { get; private set; } = DateTime.UtcNow;
    public AppSettings Settings => _settings;
    public Statistics Stats { get; }

    public ActivityBus Activity { get; }
    public AlertManager Alerts { get; }
    public ExclusionManager Exclusions { get; }
    public SignatureDatabase Signatures { get; }
    public TrustVerifier Trust { get; }
    public ScanEngine Scanner { get; }
    public QuarantineManager Quarantine { get; }
    public ProcessTracker Processes { get; }

    /// <summary>Historique des menaces traitées (page « Menaces bloquées »).</summary>
    public ThreatHistory History { get; }
    public EtwHub Etw { get; }

    /// <summary>
    /// Lignes de commande figées par le noyau à la création de chaque processus : sans pilote, c'est ce qui permet de juger
    /// un programme qui ne vit que quelques millisecondes.
    /// </summary>
    public KernelProcessTrace KernelProcesses { get; }
    public ResponseManager Response { get; }
    public ScanJobManager Scans { get; }

    public FileSystemShield FileShield { get; }
    public ProcessShield ProcessShield { get; }

    /// <summary>Canal avec le pilote noyau (null hors mode élevé).</summary>
    public DriverChannel? Driver { get; private set; }
    public RansomwareShield RansomwareShield { get; }
    public SpywareShield SpywareShield { get; }
    public ScriptShield ScriptShield { get; }
    public NetworkShield Network { get; }
    public PersistenceShield Persistence { get; }
    public IReadOnlyList<ShieldBase> Shields { get; }

    /// <summary>Fil d'attaque : relie les indices de tous les boucliers par famille de processus.</summary>
    public Behavior.StoryKeeper Stories { get; }

    /// <summary>Cerveau 6, mémoire du PC : programmes habituels et qui les lance (sur ce PC seulement).</summary>
    public PcMemory Memory { get; }

    /// <summary>Cerveau 7, Vigilance : moments à risque et généalogie des fichiers qu'ils déposent (sur ce PC seulement).</summary>
    public Vigilance Vigilance { get; }

    /// <summary>Colonie de sentinelles qui patrouille dans le PC en arrière-plan (dans son propre programme, RempartSentinelles.exe).</summary>
    internal SentinelProxy Sentinels { get; }

    /// <summary>Les agents de Rempart (sentinelles, immunité, nettoyeurs), chacun dans son programme à icône.</summary>
    internal Agents.AgentSupervisor Agents { get; }

    /// <summary>Cerveau « Adaptation » : consignes du travail de fond.</summary>
    internal AdaptationMonitor Adaptation { get; }

    /// <summary>Mémoire immunitaire : les menaces déjà rencontrées, reconnues d'emblée (et leurs variantes).</summary>
    internal Immune.ImmuneSystem Immune { get; }

    /// <summary>Désinstalleur : applications, restes et fichiers que Windows refuse de supprimer.</summary>
    internal Cleaner.CleanerSystem Cleaner { get; }

    /// <summary>Gestionnaire des tâches de Rempart (page « Activité en direct »).</summary>
    internal Monitoring.SystemMonitor Monitor { get; }
    internal Monitoring.SystemActions Actions { get; }

    /// <summary>Forteresse : Rempart se protège lui-même (arrêt, modification, aveuglement).</summary>
    public SelfDefense.Citadel Citadel { get; }

    /// <summary>Commande visant Rempart pendant une maintenance autorisée par l'utilisateur (installation, mise à jour).</summary>
    public bool MaintenanceAllows(string? commandLine) =>
        Citadel.MaintenanceActive && commandLine?.Contains("rempart", StringComparison.OrdinalIgnoreCase) == true;

    /// <summary>Événements à diffuser à toutes les interfaces connectées (nom, charge utile).</summary>
    public event Action<string, object>? Broadcast;

    public void Start()
    {
        StartedUtc = DateTime.UtcNow;
        _log.LogInformation("Démarrage de Rempart {Version} (service : {Service}, élevé : {Elevated})", Version, RunningAsService, Elevated);

        // Agents : forgés AVANT que la forteresse ne prenne l'empreinte des fichiers de Rempart.
        try
        {
            int forged = Rempart.Service.Agents.AgentForge.EnsureAll(m => _log.LogInformation("{Message}", m));
            _log.LogInformation("Agents prêts : {Count}/{Total} avec leur propre programme", forged, Rempart.Core.Models.AgentCatalog.Profiles.Length);
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Forge des agents impossible : ils travailleront dans le service");
        }

        int added = 0;
        foreach (string dir in RempartPaths.SignatureDirectories())
        {
            added += Signatures.LoadDirectory(dir, m => _log.LogInformation("{Message}", m));
        }

        _log.LogInformation("Base de signatures : {Count} empreintes ({Added} chargées depuis le disque), {Rules} règles",
            Signatures.Count, added, Scanner.Rules.Rules.Count);

        // Les règles YARA (plusieurs milliers) sont compilées en arrière-plan : la protection démarre sans attendre.
        _ = Task.Run(LoadYara);
        MemoryTrim.Watch(text => _log.LogInformation("{Message}", text));
        AdoptPendingPackageAtStartup();

        NtPathConverter.Refresh();
        Processes.Initialize();
        _ = Task.Run(WarmUpTrust);

        if (Elevated)
        {
            if (!Etw.Start())
            {
                _log.LogWarning("ETW indisponible : {Error}", Etw.LastError);
            }

            // Démarrée avant les boucliers : le contrôle des processus en a besoin dès le premier lancement.
            KernelProcesses.Start();
        }

        foreach (var shield in Shields)
        {
            shield.Apply();
        }

        // Pilote noyau (machine de test) : blocage avant démarrage, autodéfense, protection des fichiers.
        // Absent (cas normal), le canal réessaie discrètement en arrière-plan et la protection reste assurée par ETW.
        if (Elevated)
        {
            Driver = new DriverChannel(this) { Decide = ProcessShield.EvaluateBeforeLaunch };
            Driver.ConnectionChanged += () =>
            {
                ProcessShield.RefreshStatus();
                NotifyStatusChanged();
            };
            Driver.Start();
        }

        Citadel.Start();

        Scans.Progress += p => Broadcast?.Invoke(IpcCommands.EvtScanProgress, p);
        Activity.Published += e => Broadcast?.Invoke(IpcCommands.EvtActivity, e);
        Alerts.Raised += a => Broadcast?.Invoke(IpcCommands.EvtAlert, a);
        Alerts.ProcessGoneWhilePaused += ReportClosedWhilePaused;

        // Sentinelles : une menace neutralisée par n'importe quel bouclier les attire dans son dossier.
        Activity.Published += e =>
        {
            if (e.Kind != ActivityKind.Network && !string.IsNullOrEmpty(e.Path) &&
                e.Action is ActionTaken.Quarantined or ActionTaken.Terminated or ActionTaken.Blocked)
            {
                Sentinels.SmellDanger(e.Path);
            }
        };
        Quarantine.Changed += Sentinels.RefreshAntibodies;
        try
        {
            Adaptation.Start();
            Sentinels.Start();
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Sentinelles non démarrées (la protection temps réel n'est pas affectée)");
        }

        try
        {
            Immune.Start();
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Mémoire immunitaire non démarrée");
        }

        try
        {
            Cleaner.Start();
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Désinstalleur non démarré");
        }

        _statsTimer = new Timer(_ => SaveStats(), null, TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30));
        _statusTimer = new Timer(_ => FlushStatus(), null, 500, 500);
        _alertTimer = new Timer(_ => PruneStaleAlerts(), null, 5000, 5000);

        Activity.Publish(new ActivityEvent
        {
            Kind = ActivityKind.System,
            Severity = Severity.Low,
            Title = "Protection Rempart démarrée",
            Detail = Elevated
                ? $"{Shields.Count(s => s.Status == ShieldStatus.Active)}/{Shields.Count} boucliers actifs — {Scanner.Rules.Rules.Count} règles, {Signatures.Count} signatures."
                : "Mode développement non élevé : boucliers noyau (ETW) et pare-feu en mode dégradé."
        });
    }

    private readonly object _yaraLock = new();

    /// <summary>Règles YARA chargées (ou chargement abandonné) : les verdicts sont complets.</summary>
    internal bool YaraReady { get; private set; }

    /// <summary>Nombre total de règles actives (règles intégrées + règles YARA).</summary>
    public int TotalRuleCount => Scanner.Rules.Rules.Count + Scanner.Yara.RuleCount;

    private void LoadYara()
    {
        lock (_yaraLock)
        {
            try
            {
                var sw = System.Diagnostics.Stopwatch.StartNew();
                if (!Scanner.Brain.IsLoaded)
                {
                    LoadBrain();
                }

                sw.Restart();
                var engine = YaraEngine.LoadFromDirectories(RempartPaths.SignatureDirectories(), m => _log.LogInformation("{Message}", m));
                Scanner.Yara = engine;
                Scanner.ClearCache(); // les verdicts mis en cache avant le chargement des règles ne sont plus valables
                MemoryTrim.AfterLoading();
                _log.LogInformation("Moteur YARA prêt en {Ms} ms : {Rules} règles", sw.ElapsedMilliseconds, engine.RuleCount);
                NotifyStatusChanged();
            }
            catch (Exception ex)
            {
                _log.LogError(ex, "Chargement des règles YARA impossible");
            }

            YaraReady = true;
        }
    }

    /// <summary>Cerveau « programmes » intégré à Rempart.Core.dll (un échec laisse simplement Rempart sans cerveau).</summary>
    private void LoadBrain()
    {
        try
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var brain = Rempart.Core.Engine.Ml.ProgramBrain.LoadEmbedded();
            Scanner.Brain = brain;
            Scanner.SignedBrain = Rempart.Core.Engine.Ml.ProgramBrain.LoadSigned();
            LoadCertificates();
            if (brain.IsLoaded)
            {
                Scanner.ClearCache();
                _log.LogInformation("Cerveau « programmes » {Version} prêt en {Ms} ms", brain.Version, sw.ElapsedMilliseconds);
            }
            else
            {
                _log.LogWarning("Cerveau « programmes » absent de cette version");
            }
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Chargement du cerveau « programmes » impossible");
        }
    }

    /// <summary>Certificats de signature retirés par leurs autorités, ou connus pour avoir signé des virus.</summary>
    private void LoadCertificates()
    {
        var book = CertificateBook.Load(RempartPaths.SignatureDirectories());
        Trust.Certificates = book;
        _log.LogInformation("Certificats à ne plus croire : {Revoked} retirés, {Abused} détournés", book.RevokedCount, book.AbusedCount);
    }

    /// <summary>Recharge toutes les signatures depuis le disque (après une mise à jour).</summary>
    public void ReloadSignatures()
    {
        int added = 0;
        foreach (string dir in RempartPaths.SignatureDirectories())
        {
            added += Signatures.LoadDirectory(dir, m => _log.LogInformation("{Message}", m));
        }

        LoadYara();
        LoadCertificates();
        Scanner.ClearCache();
        Network.Apply();
        Network.Guardian.LoadServers();
        Activity.Publish(new ActivityEvent
        {
            Kind = ActivityKind.System,
            Severity = Severity.Low,
            Title = "Signatures rechargées",
            Detail = $"{Signatures.Count:N0} empreintes, {Scanner.Yara.RuleCount:N0} règles YARA, {Scanner.Rules.Rules.Count} règles intégrées."
        });
    }

    private int _signatureUpdateRunning;
    private volatile string? _signatureUpdateMessage;

    /// <summary>
    /// Lance la mise à jour des signatures publiques en arrière-plan (sur demande explicite uniquement).
    /// Aucune donnée locale n'est transmise : de simples requêtes GET vers les sources publiques.
    /// </summary>
    public bool StartSignatureUpdate(string? newAbuseChKey)
    {
        if (newAbuseChKey is not null)
        {
            StoreAbuseChKey(newAbuseChKey.Trim());
        }

        if (Interlocked.CompareExchange(ref _signatureUpdateRunning, 1, 0) != 0)
        {
            return false;
        }

        _signatureUpdateMessage = "Téléchargement des signatures en cours…";
        NotifyStatusChanged();
        _ = Task.Run(async () =>
        {
            try
            {
                // Le paquet est d'abord téléchargé à part : il ne remplace les signatures en service qu'après le contrôle local.
                string staging = RempartPaths.SignatureStaging;
                TryDeleteDirectory(staging);
                using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(15));
                var result = await SignatureUpdater.UpdateAsync(staging, ReadAbuseChKey(), m =>
                {
                    _log.LogInformation("{Message}", m);
                    _signatureUpdateMessage = m;
                    NotifyStatusChanged();
                }, cts.Token, RempartPaths.Signatures).ConfigureAwait(false);

                AdoptStagedSignatures(staging, "Mise à jour terminée : " + result + ". ");
            }
            catch (Exception ex)
            {
                _log.LogError(ex, "Mise à jour des signatures impossible");
                _signatureUpdateMessage = "Échec de la mise à jour : " + ex.Message;
            }
            finally
            {
                Interlocked.Exchange(ref _signatureUpdateRunning, 0);
                NotifyStatusChanged();
            }
        });
        return true;
    }

    private readonly object _holdLock = new();

    /// <summary>Contrôle local, puis adoption du paquet en attente.</summary>
    private void AdoptStagedSignatures(string staging, string prefix)
    {
        string gate = CheckDownloadedRules(staging);
        InstallStagedSignatures(staging);
        ReloadSignatures();
        lock (_statsLock)
        {
            Stats.LastSignatureUpdateUtc = DateTime.UtcNow;
        }

        SaveStats();
        _signatureUpdateMessage = prefix + gate;
        NotifyStatusChanged();
    }

    /// <summary>
    /// Paquet téléchargé en ligne de commande (<c>--update-signatures</c>), ou contrôle interrompu par un redémarrage :
    /// il attend dans son dossier et n'est adopté qu'après le même contrôle local.
    /// </summary>
    private void AdoptPendingPackageAtStartup()
    {
        string staging = RempartPaths.SignatureStaging;
        try
        {
            if (!Directory.Exists(staging) || !Directory.EnumerateFileSystemEntries(staging).Any())
            {
                return;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _signatureUpdateRunning, 1, 0) != 0)
        {
            return;
        }

        _ = Task.Run(() =>
        {
            try
            {
                AdoptStagedSignatures(staging, "Paquet téléchargé en attente adopté. ");
            }
            catch (Exception ex)
            {
                _log.LogError(ex, "Paquet de signatures en attente non adopté");
                _signatureUpdateMessage = "Paquet de signatures en attente non adopté : " + ex.Message;
            }
            finally
            {
                Interlocked.Exchange(ref _signatureUpdateRunning, 0);
                NotifyStatusChanged();
            }
        });
    }

    /// <summary>
    /// Contrôle local du paquet téléchargé (promesse publique, voir <see cref="RuleHold"/>) : les fichiers de ce PC où une
    /// règle YARA peut changer le verdict sont analysés avec le nouveau paquet, puis avec l'ancien s'ils passent la ligne
    /// d'alerte ; les règles nouvelles qui seules les y font passer sont mises en observation. Rend la phrase de bilan.
    /// </summary>
    private string CheckDownloadedRules(string staging)
    {
        if (!Directory.Exists(staging) || !Directory.EnumerateFiles(staging, "*.rybin").Any())
        {
            return "Aucune règle YARA téléchargée : rien à contrôler.";
        }

        // Comparer à un moteur vide ferait passer toutes les règles pour nouvelles.
        if (!SpinWait.SpinUntil(() => YaraReady, TimeSpan.FromMinutes(5)) || Scanner.Yara.RuleCount == 0)
        {
            throw new InvalidOperationException("les règles en service ne sont pas chargées : contrôle local impossible, paquet non adopté");
        }

        _signatureUpdateMessage = "Contrôle des nouvelles règles sur les fichiers de ce PC…";
        NotifyStatusChanged();
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var after = new ScanEngine(Signatures, Scanner.Rules, Trust, new ExclusionManager(RempartPaths.ExclusionsFile))
        {
            Yara = YaraEngine.LoadFromDirectories(new[] { staging, RempartPaths.Signatures, RempartPaths.Rules, RempartPaths.BundledSignatures }),
            Brain = Scanner.Brain,
            Immune = Scanner.Immune,
            Hold = Scanner.Hold
        };

        var o = ScanOptions.FromSettings(Settings, useCache: false);
        var options = new ScanOptions
        {
            MaliciousThreshold = o.MaliciousThreshold, SuspiciousThreshold = o.SuspiciousThreshold, ScanArchives = o.ScanArchives,
            MaxFileSizeBytes = o.MaxFileSizeBytes, UseCache = false, UseBrain = o.UseBrain, LowPriorityIo = true
        };

        var current = Scanner.Hold.State;
        var pending = new HashSet<string>(current.Pending.Select(p => p.Path), StringComparer.OrdinalIgnoreCase);
        var gate = RuleGate.Run(Scanner, after, options, RuleGate.CandidateFiles(), pending, n =>
        {
            _signatureUpdateMessage = $"Contrôle des nouvelles règles sur les fichiers de ce PC : {n:N0} fichiers vérifiés…";
            NotifyStatusChanged();
        }, CancellationToken.None);

        var state = new RuleHoldState
        {
            CheckedUtc = DateTime.UtcNow, FilesChecked = gate.FilesChecked, Complete = gate.Complete,
            Pending = current.Pending.Concat(gate.Held).ToList(), Trusted = current.Trusted
        };
        ApplyRuleHold(state);
        int rules = gate.Held.SelectMany(h => h.Rules).Distinct(StringComparer.Ordinal).Count();
        _log.LogInformation("Contrôle local des règles : {Files} fichiers en {Seconds} s, {Held} fichier(s) retenus, {Rules} règle(s) en observation",
            gate.FilesChecked, (int)sw.Elapsed.TotalSeconds, gate.Held.Count, rules);

        string limit = gate.Complete ? "" : " (contrôle arrêté avant la fin : limite de durée ou de nombre de fichiers)";
        if (gate.Held.Count == 0)
        {
            return $"Contrôle sur ce PC : {gate.FilesChecked:N0} fichiers vérifiés, aucune règle nouvelle ne les fait alerter{limit}.";
        }

        Activity.Publish(new ActivityEvent
        {
            Kind = ActivityKind.System,
            Severity = Severity.Medium,
            Title = "Nouvelles règles en observation",
            Detail = $"{gate.Held.Count} fichier(s) de ce PC n'alertent qu'avec les nouvelles règles : {rules} règle(s) peuvent alerter, " +
                     "pas mettre en quarantaine, jusqu'à votre décision (Paramètres > Base de signatures)."
        });
        return $"Contrôle sur ce PC : {gate.FilesChecked:N0} fichiers vérifiés ; {gate.Held.Count} fichier(s) n'alertent qu'avec les nouvelles " +
               $"règles : {rules} règle(s) en observation jusqu'à votre décision{limit}.";
    }

    /// <summary>Enregistre l'état du contrôle local et l'applique au moteur et aux sentinelles.</summary>
    private void ApplyRuleHold(RuleHoldState state)
    {
        lock (_holdLock)
        {
            RuleHold.Save(RempartPaths.RuleHoldFile, state);
            Scanner.Hold = new RuleHold(state);
        }

        Sentinels.PushHolds();
        NotifyStatusChanged();
    }

    /// <summary>Le paquet contrôlé remplace les signatures en service.</summary>
    private static void InstallStagedSignatures(string staging)
    {
        if (!Directory.Exists(staging))
        {
            return;
        }

        Directory.CreateDirectory(RempartPaths.Signatures);
        foreach (string file in Directory.GetFiles(staging))
        {
            File.Move(file, Path.Combine(RempartPaths.Signatures, Path.GetFileName(file)), overwrite: true);
        }

        TryDeleteDirectory(staging);
    }

    private static void TryDeleteDirectory(string dir)
    {
        try
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    /// <summary>
    /// Décision de l'utilisateur sur un fichier retenu : confiance (ce fichier, par son empreinte, pour ces règles seulement)
    /// ou menace (mise en quarantaine). Les règles sortent d'observation quand plus aucun fichier n'attend pour elles.
    /// </summary>
    private void DecideHeldFile(RuleHoldDecisionRequest req)
    {
        HeldFile? file;
        lock (_holdLock)
        {
            var state = Scanner.Hold.State;
            file = state.Pending.FirstOrDefault(p => p.Path.Equals(req.Path, StringComparison.OrdinalIgnoreCase) &&
                                                     p.Sha256.Equals(req.Sha256, StringComparison.OrdinalIgnoreCase));
            if (file is null)
            {
                throw new InvalidOperationException("Ce fichier n'attend plus de décision.");
            }

            var next = new RuleHoldState
            {
                CheckedUtc = state.CheckedUtc, FilesChecked = state.FilesChecked, Complete = state.Complete,
                Pending = state.Pending.Where(p => !ReferenceEquals(p, file)).ToList(), Trusted = new List<TrustedRuleFile>(state.Trusted)
            };
            if (req.Trust)
            {
                next.Trusted.AddRange(RuleHold.TrustFor(file));
            }

            ApplyRuleHold(next);
        }

        if (!req.Trust && File.Exists(file.Path))
        {
            QuarantineByUser(file.Path);
        }
        else
        {
            Activity.Publish(new ActivityEvent
            {
                Kind = ActivityKind.System,
                Severity = Severity.Low,
                Title = req.Trust ? $"Fichier approuvé : {Path.GetFileName(file.Path)}" : $"Fichier introuvable : {Path.GetFileName(file.Path)}",
                Detail = req.Trust
                    ? $"Les règles {string.Join(", ", file.Rules.Select(r => r.Replace("YARA.", "")))} ne comptent plus pour ce fichier précis (même empreinte) ; elles restent actives pour tous les autres."
                    : "Le fichier n'existe plus : aucune mise en quarantaine.",
                Path = file.Path
            });
        }
    }

    /// <summary>
    /// L'utilisateur reprend sa réponse « c'est un fichier sain » : les règles comptent de nouveau pour ce fichier, en
    /// observation, et la question est reposée. Renforce la protection : aucun code n'est demandé.
    /// </summary>
    private void RevokeHeldTrust(RuleHoldRevokeRequest req)
    {
        lock (_holdLock)
        {
            var next = RuleHold.Revoke(Scanner.Hold.State, req.Sha256) ?? throw new InvalidOperationException("Ce fichier n'est plus approuvé.");
            ApplyRuleHold(next);
        }

        Activity.Publish(new ActivityEvent
        {
            Kind = ActivityKind.System,
            Severity = Severity.Low,
            Title = $"Réponse reprise : {Path.GetFileName(req.Path)}",
            Detail = "Ce fichier attend de nouveau votre décision ; ses règles sont de nouveau en observation.",
            Path = req.Path
        });
    }

    private QuarantineItem QuarantineByUser(string path)
    {
        var scan = Scanner.ScanFile(path, ScanOptions.FromSettings(Settings, useCache: false));
        if (scan is { Trust: TrustLevel.Microsoft, Verdict: Verdict.Clean } &&
            path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Ce fichier fait partie de Windows et il est sain : le retirer pourrait empêcher le PC de démarrer.");
        }

        foreach (var proc in Processes.ByImage(path).Where(p => !Processes.IsCritical(p)))
        {
            Response.TerminateTree(proc, "Mise en quarantaine demandée");
        }

        var item = Quarantine.Quarantine(path, scan.ThreatName ?? "Rempart:User/ManualQuarantine",
            scan.Category == ThreatCategory.None ? ThreatCategory.Heuristic : scan.Category, scan.Score, "Décision de l'utilisateur", scan.Sha256);
        Activity.Publish(new ActivityEvent
        {
            Kind = ActivityKind.Quarantine,
            Severity = Severity.Medium,
            Title = $"Mis en quarantaine : {Path.GetFileName(path)}",
            Path = path,
            Action = ActionTaken.Quarantined,
            ThreatName = item.ThreatName
        });
        return item;
    }

    private RuleHoldInfo GetRuleHoldInfo()
    {
        var hold = Scanner.Hold;
        var s = hold.State;
        return new RuleHoldInfo
        {
            CheckedUtc = s.CheckedUtc, FilesChecked = s.FilesChecked, Complete = s.Complete, HeldRuleCount = hold.HeldRuleCount,
            PendingCount = s.Pending.Count, TrustedCount = s.Trusted.Count, Pending = s.Pending.Take(30).ToList(),
            Trusted = s.Trusted.OrderByDescending(t => t.AddedUtc).Take(60).ToList()
        };
    }

    private void StoreAbuseChKey(string key)
    {
        try
        {
            if (key.Length == 0)
            {
                File.Delete(RempartPaths.AbuseChKeyFile);
                return;
            }

            File.WriteAllBytes(RempartPaths.AbuseChKeyFile, Dpapi.Protect(System.Text.Encoding.UTF8.GetBytes(key)));
            var security = new System.Security.AccessControl.FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null),
                System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
            security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null),
                System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
            new FileInfo(RempartPaths.AbuseChKeyFile).SetAccessControl(security);
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Clé abuse.ch non enregistrée");
        }
    }

    private string? ReadAbuseChKey()
    {
        try
        {
            return File.Exists(RempartPaths.AbuseChKeyFile)
                ? System.Text.Encoding.UTF8.GetString(Dpapi.Unprotect(File.ReadAllBytes(RempartPaths.AbuseChKeyFile)))
                : null;
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Clé abuse.ch illisible");
            return null;
        }
    }

    private int _stopped;

    public void Stop()
    {
        if (Interlocked.Exchange(ref _stopped, 1) == 1)
        {
            return;
        }

        _log.LogInformation("Arrêt de la protection");
        SaveMemory();
        Citadel.Dispose();
        Monitor.Dispose();
        // D'abord le pilote : il suspend ses protections (fichiers, autodéfense) avant que le service ne disparaisse.
        Driver?.Dispose();
        Stories.Dispose();
        Response.Family.ReleaseAll();
        Adaptation.Dispose();
        Sentinels.Dispose();
        Immune.Dispose();
        Cleaner.Dispose();
        Agents.Dispose();
        foreach (var shield in Shields.Reverse())
        {
            shield.Shutdown();
        }

        Etw.Dispose();
        KernelProcesses.Dispose();
        _statsTimer?.Dispose();
        _statusTimer?.Dispose();
        _alertTimer?.Dispose();
        SaveStats();
    }

    /// <summary>Restaure un fichier de la quarantaine (et l'approuve si demandé). Retourne l'emplacement de restauration.</summary>
    public string RestoreFromQuarantine(string id, bool addExclusion)
    {
        var item = Quarantine.Get(id) ?? throw new FileNotFoundException("Élément introuvable");
        // L'exclusion est posée AVANT la restauration : la protection temps réel ne doit pas re-détecter le fichier.
        if (addExclusion && !string.IsNullOrEmpty(item.Sha256))
        {
            Exclusions.Add(ExclusionType.Hash, item.Sha256, $"Restauré depuis la quarantaine ({Path.GetFileName(item.OriginalPath)})");
        }

        if (addExclusion)
        {
            Immune.Pardon(item.Sha256, item.ThreatName);
        }

        string restored = Quarantine.Restore(id);

        // Détection comportementale : ce sont les gestes du programme qui avaient déplu, pas son contenu. Il est approuvé tel qu'il est (et ses
        // mises à jour s'il est signé), jamais un autre fichier qui prendrait sa place.
        bool behavioral = Shields.Where(s => s != FileShield).Any(s => s.Name == item.Source);
        if (addExclusion && behavioral)
        {
            Exclusions.Add(ExclusionType.Process, restored, $"Restauré depuis la quarantaine ({item.Source})", bind: true);
        }

        Scanner.Invalidate(restored);
        bool relocated = !string.Equals(Path.GetDirectoryName(restored), Path.GetDirectoryName(item.OriginalPath), StringComparison.OrdinalIgnoreCase);
        Activity.Publish(new ActivityEvent
        {
            Kind = ActivityKind.Quarantine,
            Severity = Severity.Medium,
            Title = $"Fichier restauré : {Path.GetFileName(restored)}",
            Detail = (addExclusion ? "Ajouté aux fichiers de confiance. " : "") +
                     (relocated ? $"Emplacement d'origine inaccessible : restauré dans {Path.GetDirectoryName(restored)}." : ""),
            Path = restored,
            Action = ActionTaken.Restored,
            ThreatName = item.ThreatName
        });
        return restored;
    }

    /// <summary>
    /// Alertes devenues sans objet : processus terminé entre-temps (alerte levée une fraction de seconde avant sa fin)
    /// ou fichier suspect qui n'existe plus. Sans ce ménage, l'interface resterait bloquée sur « Action requise ».
    /// </summary>
    private void PruneStaleAlerts()
    {
        try
        {
            var closedWhilePaused = new List<PendingAlert>();
            Alerts.RemoveWhere(a =>
            {
                if (a.Pid is int pid && pid > 4 && !Rempart.Service.Native.ProcessNative.IsAlive(pid))
                {
                    if (a.Kind == AlertKind.SuspendedProcess)
                    {
                        closedWhilePaused.Add(a);
                    }

                    return true;
                }

                return a.Kind == AlertKind.SuspiciousFile && !string.IsNullOrEmpty(a.Path) && !File.Exists(a.Path);
            });

            foreach (var a in closedWhilePaused)
            {
                ReportClosedWhilePaused(a);
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Ménage des alertes impossible");
        }
    }

    /// <summary>
    /// Sans ce message, l'alerte disparaît sans explication et l'utilisateur croit le processus « débloqué »
    /// (ex. Atomic Red Team qui ferme son test resté en pause au bout de 2 minutes).
    /// </summary>
    internal void ReportClosedWhilePaused(PendingAlert a)
    {
        string name = a.ProcessName ?? "Le processus";
        Response.Publish(ActivityKind.System, Severity.Low, $"Processus en pause fermé : {name}",
            $"{name} (PID {a.Pid}), mis en pause par Rempart, a été fermé avant votre décision (par le programme qui l'avait lancé, " +
            "par vous ou par Windows). Il est resté figé jusqu'à sa fermeture : il n'a pas pu poursuivre. Aucune action nécessaire.",
            a.Path, a.ProcessName, a.Pid, a.ShieldId, ActionTaken.None, a.ThreatName, a.Score);
        if (a.Pid is int pid)
        {
            Response.Family.PassOn(pid, a.ThreatName, a.Score, a.ShieldId);
        }
    }

    private void WarmUpTrust()
    {
        try
        {
            foreach (var rec in Processes.All.ToList())
            {
                Processes.GetTrust(rec);
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Préchargement de la confiance des processus interrompu");
        }
    }

    // ------------------------------------------------------------------ Statistiques

    public void IncrementFilesScanned()
    {
        lock (_statsLock)
        {
            Stats.FilesScanned++;
        }
    }

    public void IncrementProcessesMonitored()
    {
        lock (_statsLock)
        {
            Stats.ProcessesMonitored++;
        }
    }

    public void IncrementConnectionsMonitored()
    {
        lock (_statsLock)
        {
            Stats.ConnectionsMonitored++;
        }
    }

    public void IncrementScriptsAnalyzed()
    {
        lock (_statsLock)
        {
            Stats.ScriptsAnalyzed++;
        }
    }

    public void RecordThreat()
    {
        lock (_statsLock)
        {
            Stats.ThreatsBlocked++;
            Stats.LastThreatUtc = DateTime.UtcNow;
        }

        NotifyStatusChanged();
    }

    public void RecordScanCompleted(ScanKind kind)
    {
        lock (_statsLock)
        {
            if (kind == ScanKind.Full)
            {
                Stats.LastFullScanUtc = DateTime.UtcNow;
                Stats.LastQuickScanUtc = DateTime.UtcNow;
            }
            else if (kind == ScanKind.Quick)
            {
                Stats.LastQuickScanUtc = DateTime.UtcNow;
            }
        }

        SaveStats();
        NotifyStatusChanged();
    }

    private DateTime _memorySavedUtc = DateTime.UtcNow;

    /// <summary>
    /// Enregistre la mémoire du PC et les généalogies de Vigilance si elles ont changé (au plus toutes les 10 minutes, et à
    /// l'arrêt).
    /// </summary>
    private void SaveMemory(bool force = true)
    {
        if (!Memory.IsDirty && !Vigilance.IsDirty && !Network.Guardian.Memory.IsDirty && !Rempart.Core.Engine.Ml.KnownPrograms.IsDirty || !force && DateTime.UtcNow - _memorySavedUtc < TimeSpan.FromMinutes(10))
        {
            return;
        }

        try
        {
            if (Memory.IsDirty)
            {
                Memory.Save(RempartPaths.PcMemoryFile);
            }

            if (Vigilance.IsDirty)
            {
                Vigilance.Save(RempartPaths.VigilanceFile, DateTime.UtcNow);
            }

            if (Network.Guardian.Memory.IsDirty)
            {
                Network.Guardian.Memory.Save(RempartPaths.NetworkMemoryFile);
            }

            if (Rempart.Core.Engine.Ml.KnownPrograms.IsDirty)
            {
                Rempart.Core.Engine.Ml.KnownPrograms.Save(RempartPaths.OfficialsFile);
            }

            _memorySavedUtc = DateTime.UtcNow;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _log.LogDebug(ex, "Enregistrement de la mémoire du PC impossible");
        }
    }

    private void SaveStats()
    {
        SaveMemory(force: false);
        try
        {
            Statistics copy;
            lock (_statsLock)
            {
                copy = JsonSerializer.Deserialize<Statistics>(JsonSerializer.Serialize(Stats, IpcProtocol.Json), IpcProtocol.Json)!;
            }

            JsonFileStore.Save(RempartPaths.StatsFile, copy);
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Sauvegarde des statistiques impossible");
        }
    }

    // ------------------------------------------------------------------ État

    public void NotifyStatusChanged() => Interlocked.Exchange(ref _statusDirty, 1);

    private void FlushStatus()
    {
        if (Interlocked.Exchange(ref _statusDirty, 0) == 1)
        {
            try
            {
                Broadcast?.Invoke(IpcCommands.EvtStatus, GetStatus());
            }
            catch (Exception ex)
            {
                _log.LogDebug(ex, "Diffusion de l'état impossible");
            }
        }
    }

    public void BroadcastDetection(string threatName, string target, string action)
    {
        if (!Settings.Notifications)
        {
            return;
        }

        Broadcast?.Invoke(IpcCommands.EvtDetection, new DetectionNotice { ThreatName = threatName, Target = target, Action = action });
    }

    internal void SendFirewallPrompt(NetPrompt prompt) => Broadcast?.Invoke(IpcCommands.EvtFirewallPrompt, prompt);

    internal void SendFirewallNotice(FirewallNotice notice)
    {
        if (Settings.Notifications)
        {
            Broadcast?.Invoke(IpcCommands.EvtFirewallNotice, notice);
        }
    }

    public ScanOptions CurrentScanOptions(bool useCache = true) => ScanOptions.FromSettings(Settings, useCache);

    public StatusSnapshot GetStatus()
    {
        var shields = Shields.Select(s => s.GetInfo()).ToList();
        var alerts = Alerts.List();
        Statistics stats;
        lock (_statsLock)
        {
            stats = JsonSerializer.Deserialize<Statistics>(JsonSerializer.Serialize(Stats, IpcProtocol.Json), IpcProtocol.Json)!;
        }

        var state = ProtectionState.Protected;
        string text = "Votre PC est protégé";
        if (alerts.Any(a => a.Severity >= Severity.High))
        {
            state = ProtectionState.Threat;
            text = "Action requise";
        }
        else if (shields.Any(s => !s.Enabled))
        {
            state = ProtectionState.AtRisk;
            int off = shields.Count(s => !s.Enabled);
            text = off == 1 ? "1 bouclier est désactivé" : $"{off} boucliers sont désactivés";
        }
        else if (Settings.ResponseMode == ResponseMode.AuditOnly)
        {
            state = ProtectionState.AtRisk;
            text = "Mode surveillance seule : rien n'est bloqué";
        }
        else if (shields.Any(s => s.Status is ShieldStatus.Error))
        {
            state = ProtectionState.AtRisk;
            text = "Un bouclier rencontre une erreur";
        }
        else if (shields.Any(s => s.Status is ShieldStatus.Degraded))
        {
            state = ProtectionState.AtRisk;
            text = "Protection partielle — installez le service";
        }

        return new StatusSnapshot
        {
            State = state,
            StateText = text,
            Shields = shields,
            Stats = stats,
            Alerts = alerts,
            ActiveScan = Scans.Current,
            Version = Version,
            Elevated = Elevated,
            RunningAsService = RunningAsService,
            RuleCount = TotalRuleCount,
            YaraRuleCount = Scanner.Yara.RuleCount,
            SignatureCount = Signatures.Count,
            BlockedIpCount = Network.FileBlocklistCount,
            SignatureUpdateRunning = Volatile.Read(ref _signatureUpdateRunning) == 1,
            SignatureUpdateMessage = _signatureUpdateMessage,
            HasAbuseChKey = File.Exists(RempartPaths.AbuseChKeyFile),
            RuleHold = GetRuleHoldInfo(),
            MemoryProgramCount = Memory.ProgramCount,
            MemoryStartedUtc = Settings.MemoryBrain ? Memory.StartedUtc : null,
            VigilanceFileCount = Settings.VigilanceBrain ? Vigilance.FileCount : null,
            Guardian = Network.Guardian.Info,
            Adaptation = Adaptation.Info,
            DriverConnected = Driver?.Connected == true,
            DriverStatus = Driver?.StatusText ?? "Pilote noyau non utilisé (mode non élevé)",
            QuarantineCount = Quarantine.Count,
            ResponseMode = Settings.ResponseMode,
            Sensitivity = Settings.Sensitivity,
            StartedUtc = StartedUtc,
            EtwCounters = EtwCountersWithKernel()
        };
    }

    private Dictionary<string, long> EtwCountersWithKernel()
    {
        var counters = Etw.Counters();
        if (KernelProcesses.IsRunning)
        {
            counters["Lignes de commande (noyau)"] = KernelProcesses.Count;
        }

        return counters;
    }

    // ------------------------------------------------------------------ Configuration

    public void SaveSettings(AppSettings settings)
    {
        settings.Normalize();
        lock (_settingsLock)
        {
            _settings = settings;
            try
            {
                JsonFileStore.Save(RempartPaths.SettingsFile, settings);
                _settingsText = ReadSettingsText();
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Configuration non enregistrée sur disque");
            }
        }

        Scanner.ClearCache();
        foreach (var shield in Shields)
        {
            shield.Apply();
        }

        Driver?.UpdateConfig();
        NotifyStatusChanged();
    }

    /// <summary>Dernier contenu écrit (ou lu au démarrage) : toute différence vient d'un autre programme.</summary>
    private string? _settingsText;

    private static string? ReadSettingsText() => File.Exists(RempartPaths.SettingsFile) ? File.ReadAllText(RempartPaths.SettingsFile) : null;

    /// <summary>Remet le fichier de réglages en place si un autre programme l'a modifié. Vrai s'il a fallu le faire.</summary>
    internal bool RestoreSettingsFile()
    {
        lock (_settingsLock)
        {
            if (ReadSettingsText() == _settingsText)
            {
                return false;
            }

            JsonFileStore.Save(RempartPaths.SettingsFile, _settings);
            _settingsText = ReadSettingsText();
            return true;
        }
    }

    private void MutateSettings(Action<AppSettings> mutate)
    {
        var copy = Settings.Clone();
        mutate(copy);
        SaveSettings(copy);
    }

    // ------------------------------------------------------------------ Commandes IPC

    public object? HandleCommand(string command, JsonElement? data)
    {
        switch (command)
        {
            case IpcCommands.Ping:
                return "pong";

            case IpcCommands.StatusGet:
                return GetStatus();

            case IpcCommands.ShieldSet:
            {
                var req = Require<ShieldSetRequest>(data);
                if (!ShieldIds.All.Contains(req.Id))
                {
                    throw new ArgumentException("Bouclier inconnu : " + req.Id);
                }

                MutateSettings(s => s.Shields[req.Id] = req.Enabled);
                Activity.Publish(new ActivityEvent
                {
                    Kind = ActivityKind.System,
                    Severity = req.Enabled ? Severity.Low : Severity.Medium,
                    Title = $"Bouclier « {Shields.First(s => s.Id == req.Id).Name} » {(req.Enabled ? "activé" : "désactivé")}",
                    ShieldId = req.Id
                });
                return GetStatus();
            }

            case IpcCommands.ScanStart:
            {
                var req = Require<ScanStartRequest>(data);
                var kind = req.Kind switch
                {
                    ScanKindDto.Quick => ScanKind.Quick,
                    ScanKindDto.Full => ScanKind.Full,
                    _ => ScanKind.Custom
                };
                return Scans.Start(kind, req.Paths);
            }

            case IpcCommands.ScanCancel:
                Scans.Cancel();
                return true;

            case IpcCommands.ScanLast:
                return (object?)Scans.Current ?? Scans.Last;

            case IpcCommands.FileScan:
            {
                var req = Require<PathRequest>(data);
                var options = ScanOptions.FromSettings(Settings, useCache: false);
                var result = Scanner.ScanFile(req.Path, options);
                IncrementFilesScanned();
                if (result.Verdict == Verdict.Malicious)
                {
                    Response.HandleFileThreat(result, null, "Analyse manuelle");
                }

                return result;
            }

            case IpcCommands.QuarantineList:
                return Quarantine.List();

            case IpcCommands.QuarantineRestore:
            {
                var req = Require<QuarantineRestoreRequest>(data);
                return RestoreFromQuarantine(req.Id, req.AddExclusion);
            }

            case IpcCommands.ThreatsHistory:
                return History.Build(IpcProtocol.FromElement<ThreatsHistoryRequest>(data)?.Days ?? 30);

            case IpcCommands.ThreatsUnblock:
            {
                var req = Require<ThreatsUnblockRequest>(data);
                return History.Unblock(req.Ids, req.AllowSystemTools);
            }

            case IpcCommands.Presence:
                Adaptation.Presence(Require<PresenceRequest>(data).FullScreen);
                return true;

            case IpcCommands.SentinelsGet:
                return Sentinels.GetStatus();

            case IpcCommands.SentinelsSet:
            {
                Sentinels.Apply(Require<SentinelSettings>(data));
                return Sentinels.GetStatus();
            }

            case IpcCommands.SentinelsDismiss:
                Sentinels.Forget(Require<SentinelDismissRequest>(data).Path);
                return true;

            case IpcCommands.ImmuneStatus:
                return Immune.GetStatus();

            case IpcCommands.ImmuneList:
                return Immune.List();

            case IpcCommands.ImmuneGet:
                return Immune.Get(Require<ImmuneIdRequest>(data).Id);

            case IpcCommands.ImmuneSettings:
                return Immune.SetSettings(Require<ImmuneSettings>(data));

            case IpcCommands.ImmuneVaccine:
                return Immune.AddVaccineAsync(Require<ImmuneVaccineRequest>(data)).GetAwaiter().GetResult();

            case IpcCommands.ImmuneTolerances:
                return Immune.Tolerances();

            case IpcCommands.ImmuneToleranceAdd:
                Immune.AddTolerance(Require<ImmuneToleranceRequest>(data));
                return Immune.Tolerances();

            case IpcCommands.ImmuneToleranceRemove:
                Immune.RemoveTolerance(Require<ImmuneIdRequest>(data).Id);
                return Immune.Tolerances();

            case IpcCommands.ImmuneForget:
                Immune.Forget(Require<ImmuneIdRequest>(data).Id);
                return true;

            case IpcCommands.ImmuneNote:
                Immune.Annotate(Require<ImmuneNoteRequest>(data));
                return true;

            case IpcCommands.ImmuneAntibody:
                Immune.SetAntibody(Require<ImmuneAntibodyRequest>(data));
                return true;

            case IpcCommands.ImmuneHunt:
                _ = Immune.HuntAsync(Require<ImmuneHuntRequest>(data).Scope);
                return true;

            case IpcCommands.ImmuneSelf:
                _ = Immune.LearnSelfAsync();
                return true;

            case IpcCommands.ImmuneTest:
                return Immune.Test(Require<ImmunePathRequest>(data).Path);

            case IpcCommands.AgentCancel:
                Agents.Cancel(Require<ImmuneIdRequest>(data).Id);
                return true;

            case IpcCommands.CleanerStatus:
                return Cleaner.GetStatus();

            case IpcCommands.CleanerApps:
                return Cleaner.Apps();

            case IpcCommands.CleanerAnalyze:
                return Cleaner.Analyze(Require<CleanerAppRequest>(data));

            case IpcCommands.CleanerUninstall:
                return Cleaner.Uninstall(Require<CleanerUninstallRequest>(data));

            case IpcCommands.CleanerPhantoms:
                return Cleaner.Phantoms();

            case IpcCommands.CleanerRemove:
                return Cleaner.Remove(Require<CleanerRemoveRequest>(data));

            case IpcCommands.CleanerJunk:
                return Cleaner.JunkScan();

            case IpcCommands.CleanerClean:
                return Cleaner.JunkClean(Require<JunkCleanRequest>(data));

            case IpcCommands.CleanerInspect:
                return Cleaner.Inspect(Require<CleanerPathRequest>(data));

            case IpcCommands.CleanerForce:
                return Cleaner.Force(Require<ForceRequest>(data));

            case IpcCommands.CleanerVault:
                return Cleaner.VaultList();

            case IpcCommands.CleanerVaultRestore:
                return Cleaner.VaultRestore(Require<CleanerVaultRequest>(data));

            case IpcCommands.CleanerVaultPurge:
                return Cleaner.VaultPurge(Require<CleanerVaultRequest>(data));

            case IpcCommands.CleanerSettings:
                return Cleaner.SetSettings(Require<CleanerSettings>(data));

            case IpcCommands.CleanerResult:
                return Cleaner.Result(Require<CleanerJobRequest>(data));

            case IpcCommands.CitadelGet:
                return Citadel.GetStatus();

            case IpcCommands.CitadelSetCode:
            {
                var req = Require<CitadelCodeRequest>(data);
                Citadel.SetCode(req.Current, req.New);
                return Citadel.GetStatus();
            }

            case IpcCommands.QuarantineDelete:
            {
                var req = Require<IdRequest>(data);
                var item = Quarantine.Get(req.Id);
                Quarantine.Delete(req.Id);
                Activity.Publish(new ActivityEvent
                {
                    Kind = ActivityKind.Quarantine,
                    Severity = Severity.Low,
                    Title = $"Supprimé définitivement : {Path.GetFileName(item?.OriginalPath ?? req.Id)}",
                    Action = ActionTaken.Deleted,
                    ThreatName = item?.ThreatName
                });
                return true;
            }

            case IpcCommands.QuarantineFile:
                return QuarantineByUser(Require<PathRequest>(data).Path);

            case IpcCommands.ExclusionsList:
                return Exclusions.List();

            case IpcCommands.ExclusionsAdd:
            {
                var req = Require<ExclusionAddRequest>(data);
                var item = Exclusions.Add(req.Type, req.Value, req.Note, req.Bind);
                Activity.Publish(new ActivityEvent
                {
                    Kind = ActivityKind.System,
                    Severity = Severity.Low,
                    Title = $"Exclusion ajoutée : {item.Value}",
                    Detail = item.Type.ToString()
                });
                return item;
            }

            case IpcCommands.ExclusionsRemove:
                return Exclusions.Remove(Require<IdRequest>(data).Id);

            case IpcCommands.SettingsGet:
                return Settings;

            case IpcCommands.SettingsSet:
            {
                var settings = Require<AppSettings>(data);
                SaveSettings(settings);
                Activity.Publish(new ActivityEvent { Kind = ActivityKind.System, Severity = Severity.Low, Title = "Paramètres enregistrés" });
                return Settings;
            }

            case IpcCommands.ActivityRecent:
                return Activity.Recent(IpcProtocol.FromElement<CountRequest>(data)?.Count ?? 300);

            case IpcCommands.AlertResolve:
            {
                var req = Require<AlertResolveRequest>(data);
                return Response.ResolveAlert(req.Id, req.Action);
            }

            case IpcCommands.NetworkConnections:
                return Network.GetConnections();

            case IpcCommands.NetworkRules:
                return Network.GetRules();

            case IpcCommands.NetworkBlockApp:
            {
                string path = Wildcard.NormalizePath(Require<PathRequest>(data).Path);
                if (!File.Exists(path))
                {
                    throw new FileNotFoundException("Application introuvable : " + path);
                }

                MutateSettings(s =>
                {
                    if (!s.BlockedApps.Contains(path, StringComparer.OrdinalIgnoreCase))
                    {
                        s.BlockedApps.Add(path);
                    }
                });
                Activity.Publish(new ActivityEvent
                {
                    Kind = ActivityKind.Network,
                    Severity = Severity.Low,
                    Title = $"Accès réseau bloqué : {Path.GetFileName(path)}",
                    Path = path,
                    Action = ActionTaken.NetworkBlocked
                });
                return Network.GetRules();
            }

            case IpcCommands.NetworkUnblockApp:
            {
                string path = Require<PathRequest>(data).Path;
                MutateSettings(s => s.BlockedApps.RemoveAll(a => a.Equals(path, StringComparison.OrdinalIgnoreCase)));
                Network.UnblockApp(path);
                return Network.GetRules();
            }

            case IpcCommands.NetworkBlockIp:
            {
                string ip = Require<IpRequest>(data).Ip.Trim();
                if (!System.Net.IPAddress.TryParse(ip, out var parsed))
                {
                    throw new ArgumentException("Adresse IP invalide.");
                }

                MutateSettings(s =>
                {
                    if (!s.BlockedIps.Contains(parsed.ToString()))
                    {
                        s.BlockedIps.Add(parsed.ToString());
                    }
                });
                return Network.GetRules();
            }

            case IpcCommands.NetworkUnblockIp:
            {
                string ip = Require<IpRequest>(data).Ip.Trim();
                MutateSettings(s => s.BlockedIps.RemoveAll(a => a.Equals(ip, StringComparison.OrdinalIgnoreCase)));
                Network.UnblockIp(ip);
                return Network.GetRules();
            }

            case IpcCommands.FirewallGet:
                return Network.Firewall.Config;

            case IpcCommands.FirewallSet:
                return Network.Firewall.SetConfig(Require<FirewallConfig>(data));

            case IpcCommands.FirewallState:
                return Network.Firewall.GetState();

            case IpcCommands.FirewallMode:
            {
                var req = Require<FirewallModeRequest>(data);
                return Network.Firewall.SetMode(req.Mode, req.Minutes);
            }

            case IpcCommands.FirewallApp:
                return Network.Firewall.SetApp(Require<FirewallAppRequest>(data).Rule);

            case IpcCommands.FirewallAnswer:
                return Network.Firewall.Answer(Require<FirewallAnswerRequest>(data));

            case IpcCommands.FirewallJournal:
                return Network.Firewall.GetJournal(IpcProtocol.FromElement<CountRequest>(data)?.Count ?? 500);

            case IpcCommands.FirewallJournalClear:
                Network.Firewall.ClearJournal();
                return true;

            case IpcCommands.FirewallConnections:
                return Network.Firewall.Connections();

            case IpcCommands.FirewallClose:
                return Network.Firewall.CloseConnection(Require<FirewallCloseRequest>(data));

            case IpcCommands.FirewallUsage:
                return Network.Firewall.GetUsage();

            case IpcCommands.FirewallTest:
            {
                var req = Require<FirewallTestRequest>(data);
                return Network.Firewall.Test(req.Program, req.Remote, req.Port, req.Protocol, req.Outgoing);
            }

            case IpcCommands.MonitorSnapshot:
                return Monitor.Snapshot(Require<MonitorRequest>(data).Since);

            case IpcCommands.MonitorInspect:
            {
                var req = Require<ProcessIdRequest>(data);
                return Monitor.Inspect(req.Pid, req.Start);
            }

            case IpcCommands.MonitorAction:
                return Actions.Execute(Require<ProcessActionRequest>(data));

            case IpcCommands.MonitorEnded:
                return Monitor.Ended(Require<CountRequest>(data).Count);

            case IpcCommands.MonitorFiles:
            {
                var req = Require<FileEventsRequest>(data);
                return Monitor.Files(req.Since, req.Opens);
            }

            case IpcCommands.MonitorServices:
                return Actions.Services();

            case IpcCommands.MonitorServiceAction:
                return Actions.Execute(Require<ServiceActionRequest>(data));

            case IpcCommands.MonitorDrivers:
                return Monitor.Drivers();

            case IpcCommands.MonitorStartup:
                return Actions.Startup();

            case IpcCommands.MonitorStartupToggle:
                return Actions.Toggle(Require<StartupToggleRequest>(data));

            case IpcCommands.SignaturesUpdate:
            {
                var req = IpcProtocol.FromElement<SignatureUpdateRequest>(data);
                bool started = StartSignatureUpdate(req?.AbuseChKey);
                if (!started)
                {
                    throw new InvalidOperationException("Une mise à jour des signatures est déjà en cours.");
                }

                return GetStatus();
            }

            case IpcCommands.SignaturesReload:
                ReloadSignatures();
                return GetStatus();

            case IpcCommands.MemoryClear:
                Memory.Clear(DateTime.UtcNow);
                Network.Guardian.Memory.Forget(DateTime.UtcNow);
                SaveMemory();
                Activity.Publish(new ActivityEvent
                {
                    Kind = ActivityKind.System, Severity = Severity.Low, Title = "Mémoire du PC effacée",
                    Detail = "Rempart réapprend à partir de maintenant ce qui est habituel sur ce PC."
                });
                return GetStatus();
            case IpcCommands.SignaturesHoldRevoke:
                RevokeHeldTrust(Require<RuleHoldRevokeRequest>(data));
                return GetStatus();
            case IpcCommands.SignaturesHoldDecide:
                DecideHeldFile(Require<RuleHoldDecisionRequest>(data));
                return GetStatus();

            default:
                throw new NotSupportedException("Commande inconnue : " + command);
        }
    }

    private static T Require<T>(JsonElement? data) =>
        IpcProtocol.FromElement<T>(data) ?? throw new ArgumentException("Paramètres manquants.");

    public void Dispose() => Stop();
}
