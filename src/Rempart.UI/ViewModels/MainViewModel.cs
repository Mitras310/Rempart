using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;
using Microsoft.Win32;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;
using Rempart.UI.Services;
using ActivityEvent = Rempart.Core.Models.ActivityEvent;
using ActivityKind = Rempart.Core.Models.ActivityKind;

namespace Rempart.UI.ViewModels;

/// <summary>Coquille de l'application : connexion au service, état global, navigation, notifications, confirmations.</summary>
public sealed class MainViewModel : ObservableObject
{
    private const int MaxActivity = 1500;

    private readonly Dispatcher _dispatcher;
    private readonly DispatcherTimer _toastTimer;
    private bool _isConnected;
    private StatusSnapshot _status = new();
    private string _currentPageKey = "dashboard";
    private object _currentPage;
    private string? _toastTitle;
    private string? _toastMessage;
    private Severity _toastSeverity;
    private bool _toastVisible;
    private bool _confirmVisible;
    private string _confirmTitle = "";
    private string _confirmMessage = "";
    private string _confirmAction = "";
    private TaskCompletionSource<bool>? _confirmTcs;
    private bool _serviceInstalled;

    public MainViewModel(bool demoMode)
    {
        DemoMode = demoMode;
        _dispatcher = Dispatcher.CurrentDispatcher;
        _toastTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(6) };
        _toastTimer.Tick += (_, _) =>
        {
            _toastTimer.Stop();
            ToastVisible = false;
        };

        Dashboard = new DashboardViewModel(this);
        Scan = new ScanViewModel(this);
        Protection = new ProtectionViewModel(this);
        Client.CodePrompt = AskCodeAsync;
        Client.ConsentPrompt = Services.ConsentMode.AskAsync;
        Firewall = new FirewallViewModel(this);
        ActivityPage = new ActivityViewModel(this);
        Quarantine = new QuarantineViewModel(this);
        Threats = new ThreatsViewModel(this);
        Sentinels = new SentinelsViewModel(this);
        Rules = new RulesViewModel(this);
        Settings = new SettingsViewModel(this);
        Immune = new ImmuneViewModel(this);
        Cleaner = new CleanerViewModel(this);
        _currentPage = Dashboard;
        if (!DemoMode)
        {
            // Dernières visites mémorisées : un fichier isolé pendant que l'interface était fermée garde son « ! ».
            _threatsSeenUtc = InterfacePrefs.GetUtc("ThreatsSeenUtc") ?? Remember("ThreatsSeenUtc");
            _quarantineSeenUtc = InterfacePrefs.GetUtc("QuarantineSeenUtc") ?? Remember("QuarantineSeenUtc");
        }

        Alerts.CollectionChanged += (_, _) => RaiseSituation();
        Loc.LanguageChanged += OnLanguageChanged;
        Threats.Items.CollectionChanged += (_, _) => OnListChanged("threats");
        Quarantine.Rows.CollectionChanged += (_, _) => OnListChanged("quarantine");
        DismissSituationCommand = new RelayCommand(DismissSituation);

        AsyncCommand.ErrorHandler = ex => ShowToast("Opération impossible", ex.Message, Severity.High);

        NavigateCommand = new RelayCommand(p => CurrentPageKey = p as string ?? "dashboard");
        DismissToastCommand = new RelayCommand(() => ToastVisible = false);
        ConfirmYesCommand = new RelayCommand(() => CloseConfirm(true));
        ConfirmNoCommand = new RelayCommand(() => CloseConfirm(false));
        TerminateAlertCommand = new AsyncCommand(p => ResolveAlertAsync(p, "terminate"));
        AllowAlertCommand = new AsyncCommand(p => ResolveAlertAsync(p, "allow"));
        ResumeAlertCommand = new AsyncCommand(p => ResolveAlertAsync(p, "resume"));
        QuarantineAlertCommand = new AsyncCommand(p => ResolveAlertAsync(p, "quarantine"));
        ExcludeAlertCommand = new AsyncCommand(p => ResolveAlertAsync(p, "exclude"));
        IgnoreAlertCommand = new AsyncCommand(p => ResolveAlertAsync(p, "ignore"));
        ThemeManager.ThemeChanged += OnThemeChanged;
        InstallServiceCommand = new RelayCommand(InstallService);
        StartServiceCommand = new RelayCommand(StartService);
        RefreshServiceStateCommand = new RelayCommand(RefreshServiceInstalled);
        RepairServiceCommand = new RelayCommand(OpenDownloadPage);
        RefreshServiceInstalled();
    }

    public ServiceClient Client { get; } = new();
    public bool DemoMode { get; }

    public DashboardViewModel Dashboard { get; }
    public ScanViewModel Scan { get; }
    public ProtectionViewModel Protection { get; }
    public ActivityViewModel ActivityPage { get; }
    public FirewallViewModel Firewall { get; }
    public QuarantineViewModel Quarantine { get; }
    public ThreatsViewModel Threats { get; }
    public SentinelsViewModel Sentinels { get; }
    public RulesViewModel Rules { get; }
    public SettingsViewModel Settings { get; }
    public ImmuneViewModel Immune { get; }
    public CleanerViewModel Cleaner { get; }

    public ObservableCollection<ShieldItemViewModel> Shields { get; } = new();
    public ObservableCollection<PendingAlert> Alerts { get; } = new();
    public ObservableCollection<ActivityEvent> Activity { get; } = new();
    public ObservableCollection<ActivityEvent> RecentNotable { get; } = new();

    public ICommand NavigateCommand { get; }
    public ICommand DismissToastCommand { get; }
    public ICommand ConfirmYesCommand { get; }
    public ICommand ConfirmNoCommand { get; }
    public ICommand TerminateAlertCommand { get; }
    public ICommand AllowAlertCommand { get; }
    public ICommand ResumeAlertCommand { get; }
    public ICommand QuarantineAlertCommand { get; }
    public ICommand ExcludeAlertCommand { get; }
    public ICommand IgnoreAlertCommand { get; }
    public ICommand DismissSituationCommand { get; }
    public ICommand InstallServiceCommand { get; }
    public ICommand StartServiceCommand { get; }
    public ICommand RefreshServiceStateCommand { get; }
    public ICommand RepairServiceCommand { get; }

    /// <summary>Notification de bureau (fenêtre Rempart en bas à droite de l'écran).</summary>
    public event Action<DesktopNotice>? SystemNotification;

    /// <summary>Réglage « Notifications » du service (lu à la connexion, mis à jour à l'enregistrement des paramètres).</summary>
    public bool DesktopNotificationsEnabled { get; set; } = true;

    // ------------------------------------------------------------------ Connexion / état

    public bool IsConnected
    {
        get => _isConnected;
        private set
        {
            if (Set(ref _isConnected, value))
            {
                RaiseStatusProperties();
            }
        }
    }

    public bool IsOnline => IsConnected || DemoMode;

    public bool ServiceInstalled
    {
        get => _serviceInstalled;
        private set => Set(ref _serviceInstalled, value);
    }

    /// <summary>Le service est installé, mais un de ses fichiers a disparu (souvent retiré par un autre antivirus) : il ne démarrera plus seul.</summary>
    public bool ServiceBroken
    {
        get => _serviceBroken;
        internal set
        {
            if (Set(ref _serviceBroken, value))
            {
                OnPropertyChanged(nameof(ServiceStartable));
                OnPropertyChanged(nameof(OfflineTitle));
                OnPropertyChanged(nameof(OfflineText));
            }
        }
    }

    public bool ServiceStartable => ServiceInstalled && !ServiceBroken;

    public string OfflineTitle => Loc.T(ServiceBroken ? "Un fichier de Rempart a disparu" : "Le service de protection n'est pas démarré");

    public string OfflineText => Loc.T(ServiceBroken
        ? "Rempart ne protège plus votre PC. Un autre antivirus a pu prendre ce fichier pour un virus. Redémarrez le PC, puis téléchargez l'installateur et choisissez Réparer : vos réglages et la quarantaine sont gardés."
        : "Rempart ne protège pas votre PC tant que son service n'est pas actif. L'installation demande une autorisation administrateur.");

    private bool _serviceBroken;
    private DispatcherTimer? _silence;

    public string ConnectionText => Loc.T(DemoMode ? "Mode démonstration" : IsConnected ? "Service connecté" : "Service arrêté");

    /// <summary>À la suite de l'état, au bas de la barre latérale : « Protégé, service connecté ».</summary>
    public string ConnectionLower => ConnectionText is { Length: > 1 } t ? char.ToLower(t[0], Loc.Culture) + t[1..] : "";

    public StatusSnapshot Status
    {
        get => _status;
        private set
        {
            _status = value;
            OnPropertyChanged();
            RaiseStatusProperties();
        }
    }

    public ProtectionState State => IsOnline ? Status.State : ProtectionState.Unknown;

    public string StateText => Loc.T(IsOnline ? Status.StateText : "Protection inactive");

    public string StateDetail
    {
        get
        {
            if (!IsOnline)
            {
                return Loc.T("Le service de protection Rempart n'est pas démarré. Installez-le ou démarrez-le pour être protégé.");
            }

            int active = Status.Shields.Count(s => s.Enabled && s.Status == ShieldStatus.Active);
            string scan = TimeAgoConverter.Format(Status.Stats.LastQuickScanUtc);
            return active > 1
                ? Loc.F("{0} boucliers sur {1} pleinement actifs · Dernière analyse : {2}", active, Status.Shields.Count, scan)
                : Loc.F("{0} bouclier sur {1} pleinement actif · Dernière analyse : {2}", active, Status.Shields.Count, scan);
        }
    }

    /// <summary>Une phrase simple sous le titre du tableau de bord : ce que l'état veut dire pour l'utilisateur.</summary>
    public string StateMessage => !IsOnline
        ? Loc.T("Le service de protection Rempart n'est pas démarré. Installez-le ou démarrez-le pour être protégé.")
        : State switch
        {
            ProtectionState.Protected => Loc.T(PendingCount > 0
                ? "Rempart surveille votre PC en temps réel."
                : "Rempart surveille votre PC en temps réel. Aucune action n'est nécessaire."),
            ProtectionState.Threat => Loc.T("Une menace attend votre décision dans Menaces bloquées."),
            _ => Loc.T("Votre PC reste surveillé, mais la protection n'est pas complète.")
        };

    /// <summary>Repères du tableau de bord : boucliers actifs, dernière analyse, règles de détection.</summary>
    public string ShieldsFact => IsOnline
        ? Loc.F("{0} sur {1}", Status.Shields.Count(s => s.Enabled && s.Status == ShieldStatus.Active), Status.Shields.Count)
        : "—";

    public string LastScanFact
    {
        get
        {
            if (!IsOnline)
            {
                return "—";
            }

            DateTime? quick = Status.Stats.LastQuickScanUtc, full = Status.Stats.LastFullScanUtc;
            DateTime? last = quick is null ? full : full is null ? quick : quick > full ? quick : full;
            return TimeAgoConverter.Format(last);
        }
    }

    public string RulesFact => IsOnline ? Status.RuleCount.ToString("N0", Loc.Culture) : "—";

    public string EngineDetail => IsOnline
        ? string.Join(" · ", new[]
          {
              Loc.F("Moteur {0}", Status.Version),
              Status.YaraRuleCount > 0
                  ? Loc.F("{0:N0} règles (dont {1:N0} YARA)", Status.RuleCount, Status.YaraRuleCount)
                  : Loc.F("{0:N0} règles", Status.RuleCount),
              Loc.Plural(Status.SignatureCount, "{0:N0} signature d'empreintes", "{0:N0} signatures d'empreintes"),
              Status.DriverConnected ? Loc.T("pilote noyau actif") : null,
              Loc.T("100 % local, aucune télémétrie")
          }.Where(p => p is not null))
        : Loc.T("100 % local, aucune télémétrie");

    public string ShortState => State switch
    {
        ProtectionState.Protected => Loc.T("Protégé"),
        ProtectionState.Threat => Loc.T("Action requise"),
        ProtectionState.AtRisk => Loc.T("Partiel"),
        _ => Loc.T("Inactif")
    };

    public bool HasAlerts => Alerts.Count > 0;

    private void RaiseStatusProperties()
    {
        OnPropertyChanged(nameof(IsOnline));
        OnPropertyChanged(nameof(ConnectionText));
        OnPropertyChanged(nameof(ConnectionLower));
        OnPropertyChanged(nameof(State));
        OnPropertyChanged(nameof(StateText));
        OnPropertyChanged(nameof(StateDetail));
        OnPropertyChanged(nameof(EngineDetail));
        OnPropertyChanged(nameof(StateMessage));
        OnPropertyChanged(nameof(ShieldsFact));
        OnPropertyChanged(nameof(LastScanFact));
        OnPropertyChanged(nameof(RulesFact));
        OnPropertyChanged(nameof(ShortState));
        OnPropertyChanged(nameof(HasAlerts));
    }

    // ------------------------------------------------------------------ Navigation

    public string CurrentPageKey
    {
        get => _currentPageKey;
        set
        {
            if (!Set(ref _currentPageKey, value))
            {
                return;
            }

            CurrentPage = value switch
            {
                "scan" => Scan,
                "protection" => Protection,
                "activity" => ActivityPage,
                "firewall" => Firewall,
                "quarantine" => Quarantine,
                "threats" => Threats,
                "sentinels" => Sentinels,
                "rules" => Rules,
                "settings" => Settings,
                "immune" => Immune,
                "cleaner" => Cleaner,
                _ => Dashboard
            };
            MarkSeen(value);
            _ = OnPageActivatedAsync(value);
        }
    }

    public object CurrentPage
    {
        get => _currentPage;
        private set => Set(ref _currentPage, value);
    }

    /// <summary>Ouvre une page ; « firewall:journal » l'ouvre sur l'onglet utile.</summary>
    public void Navigate(string key)
    {
        string[] parts = key.Split(':', 2);
        CurrentPageKey = parts[0];
        if (parts.Length == 2 && parts[0] == "firewall")
        {
            Firewall.Tab = parts[1];
        }
    }

    private async Task OnPageActivatedAsync(string key)
    {
        if (key == "threats" && DemoMode)
        {
            await Threats.RefreshAsync();
            return;
        }

        if (key == "sentinels" && DemoMode)
        {
            await Sentinels.ActivateAsync();
            return;
        }

        if (DemoMode)
        {
            switch (key)
            {
                case "immune":
                    await Immune.ActivateAsync();
                    return;
                case "cleaner":
                    await Cleaner.ActivateAsync();
                    return;
                case "rules":
                    await Rules.RefreshAsync();
                    return;
            }
        }

        if (!IsConnected)
        {
            return;
        }

        try
        {
            switch (key)
            {
                case "quarantine":
                    await Quarantine.RefreshAsync();
                    break;
                case "threats":
                    await Threats.RefreshAsync();
                    break;
                case "sentinels":
                    await Sentinels.ActivateAsync();
                    break;
                case "rules":
                    await Rules.RefreshAsync();
                    break;
                case "settings":
                    await Settings.LoadAsync();
                    break;
                case "protection":
                    await Protection.Citadel.RefreshAsync();
                    break;
                case "activity":
                    await ActivityPage.ActivateAsync();
                    break;
                case "firewall":
                    await Firewall.ActivateAsync();
                    break;
                case "immune":
                    await Immune.ActivateAsync();
                    break;
                case "cleaner":
                    await Cleaner.ActivateAsync();
                    break;
            }
        }
        catch (Exception ex)
        {
            ShowToast("Chargement impossible", ex.Message, Severity.Medium);
        }
    }

    // ------------------------------------------------------------------ Démarrage

    public void Start()
    {
        if (DemoMode)
        {
            DemoData.Load(this);
            return;
        }

        Client.ConnectionChanged += connected => _dispatcher.BeginInvoke(() => OnConnectionChanged(connected));
        Client.EventReceived += (cmd, data) => _dispatcher.BeginInvoke(() => HandleEvent(cmd, data));
        Client.Start();

        // Une application en plein écran (jeu, film, présentation) ? Le service, lui, ne voit pas l'écran. Seul ce oui ou non lui
        // est transmis, jamais de quelle application il s'agit.
        var presence = new DispatcherTimer { Interval = TimeSpan.FromSeconds(10) };
        presence.Tick += async (_, _) =>
        {
            bool busy = IsConnected && AlertSounds.UserIsBusy();
            if (!busy && !_fullScreen)
            {
                return;
            }

            _fullScreen = busy;
            try
            {
                await Client.RequestAsync<bool>(IpcCommands.Presence, new PresenceRequest(busy));
            }
            catch
            {
                // service arrêté ou plus ancien que l'interface : sans gravité
            }
        };
        presence.Start();
        WatchSilence();
        WatchFiles();
    }

    /// <summary>Un fichier de Rempart retiré pendant que le service tourne encore : prévenir tout de suite, pas au prochain démarrage du PC.</summary>
    private void WatchFiles()
    {
        int missing = 0;
        var timer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromMinutes(1) };
        timer.Tick += (_, _) =>
        {
            missing = ServiceHealth.FilesRemoved() ? missing + 1 : 0;
            // Deux minutes de suite (pas pendant qu'un fichier est remplacé), puis un rappel par heure. Service muet : WatchSilence s'en charge.
            if (missing % 60 == 2 && IsConnected)
            {
                SystemNotification?.Invoke(ServiceHealth.StillRunningNotice());
            }
        };
        timer.Start();
    }

    /// <summary>Le service ne répond pas : au bout de quelques minutes, le dire à l'écran, même si la fenêtre est fermée. Une fois par coupure.</summary>
    private void WatchSilence()
    {
        _silence ??= NewSilenceTimer();
        _silence.Stop();
        _silence.Start();
    }

    private DispatcherTimer NewSilenceTimer()
    {
        var timer = new DispatcherTimer { Interval = ServiceHealth.Patience };
        timer.Tick += (_, _) =>
        {
            timer.Stop();
            if (IsConnected)
            {
                return;
            }

            RefreshServiceInstalled();
            if (ServiceInstalled)
            {
                SystemNotification?.Invoke(ServiceHealth.Notice(ServiceBroken));
            }
        };
        return timer;
    }

    private bool _fullScreen;

    private async void OnConnectionChanged(bool connected)
    {
        IsConnected = connected;
        if (!connected)
        {
            RefreshServiceInstalled();
            WatchSilence();
            return;
        }

        _silence?.Stop();
        ServiceBroken = false;

        try
        {
            var status = await Client.RequestAsync<StatusSnapshot>(IpcCommands.StatusGet);
            if (status is not null)
            {
                ApplyStatus(status);
            }

            var recent = await Client.RequestAsync<List<ActivityEvent>>(IpcCommands.ActivityRecent, new CountRequest(800));
            Activity.Clear();
            RecentNotable.Clear();
            foreach (var e in (recent ?? new List<ActivityEvent>()).OrderBy(e => e.Seq))
            {
                AddActivity(e);
            }

            var last = await Client.RequestAsync<ScanProgress>(IpcCommands.ScanLast);
            if (last is not null)
            {
                Scan.OnProgress(last);
            }

            await Settings.LoadAsync();
            await Quarantine.RefreshAsync();
            await Threats.RefreshAsync(); // pour le « ! » du menu : menaces arrivées depuis la dernière visite
            ActivityPage.Processes.Reset();
            switch (CurrentPageKey) // service redémarré pendant que la page était ouverte
            {
                case "sentinels":
                    await Sentinels.ActivateAsync();
                    break;
                case "activity":
                    await ActivityPage.ActivateAsync();
                    break;
                case "firewall":
                    await Firewall.ActivateAsync();
                    break;
                case "immune":
                    await Immune.ActivateAsync();
                    break;
                case "cleaner":
                    await Cleaner.ActivateAsync();
                    break;
            }
        }
        catch (Exception ex)
        {
            ShowToast("Synchronisation incomplète", ex.Message, Severity.Medium);
        }
    }

    private void HandleEvent(string command, JsonElement? data)
    {
        try
        {
            switch (command)
            {
                case IpcCommands.EvtStatus:
                    if (IpcProtocol.FromElement<StatusSnapshot>(data) is { } status)
                    {
                        ApplyStatus(status);
                    }

                    break;
                case IpcCommands.EvtActivity:
                    if (IpcProtocol.FromElement<ActivityEvent>(data) is { } activity)
                    {
                        AddActivity(activity);
                        if (activity.Kind == ActivityKind.Quarantine || activity.Action == ActionTaken.Quarantined)
                        {
                            _ = Quarantine.RefreshAsync();
                        }
                    }

                    break;
                case IpcCommands.EvtAlert:
                    if (IpcProtocol.FromElement<PendingAlert>(data) is { } alert)
                    {
                        if (Alerts.All(a => a.Id != alert.Id))
                        {
                            bool wasUnderAttack = UnderAttack;
                            Alerts.Insert(0, alert);
                            OnPropertyChanged(nameof(HasAlerts));
                            AlertSounds.Play(UnderAttack && !wasUnderAttack ? AlertSound.Attack : AlertSound.Decision);
                        }

                        ShowToast(alert.Title, alert.Detail ?? "", alert.Severity);
                        bool paused = alert.Kind == AlertKind.SuspendedProcess;
                        string target = alert.ProcessName ?? (string.IsNullOrEmpty(alert.Path) ? alert.Title : System.IO.Path.GetFileName(alert.Path));
                        SystemNotification?.Invoke(new DesktopNotice(
                            paused ? NoticeKind.Decision : NoticeKind.Suspect,
                            paused ? "Programme mis en pause" : "Élément suspect",
                            target,
                            alert.ThreatName is null ? null : ThreatExplainer.Explain(alert.ThreatName).Family,
                            paused ? "En pause : rien ne s'exécute tant que vous n'avez pas décidé" : "Rempart n'est pas certain : à vérifier",
                            Shorten(alert.Detail, 170),
                            alert.Score,
                            "dashboard"));
                    }

                    break;
                case IpcCommands.EvtScanProgress:
                    if (IpcProtocol.FromElement<ScanProgress>(data) is { } progress)
                    {
                        Scan.OnProgress(progress);
                    }

                    break;
                case IpcCommands.EvtFirewallPrompt:
                    if (IpcProtocol.FromElement<NetPrompt>(data) is { } prompt)
                    {
                        Firewall.OnPrompt(prompt);
                        AlertSounds.Play(AlertSound.Decision);
                        string way = Loc.T(prompt.Direction == NetDirection.In ? "veut recevoir une connexion de" : "veut se connecter à");
                        SystemNotification?.Invoke(new DesktopNotice(
                            NoticeKind.Decision,
                            "Pare-feu : autoriser ce programme ?",
                            prompt.Name,
                            TrustToTextConverter.Format(prompt.Trust),
                            $"{way} {prompt.Remote}{(prompt.Port > 0 ? ":" + prompt.Port : "")}",
                            prompt.Path,
                            0,
                            "firewall")
                        {
                            Choices = new[]
                            {
                                new NoticeChoice(Loc.T("Autoriser"), () => Firewall.AnswerAsync(prompt.Id, "allow")),
                                new NoticeChoice(Loc.T("1 heure"), () => Firewall.AnswerAsync(prompt.Id, "hour")),
                                new NoticeChoice(Loc.T("Bloquer"), () => Firewall.AnswerAsync(prompt.Id, "block"), Danger: true)
                            }
                        });
                    }

                    break;
                case IpcCommands.EvtFirewallNotice:
                    if (IpcProtocol.FromElement<FirewallNotice>(data) is { } firewallNotice)
                    {
                        if (firewallNotice.Threat)
                        {
                            AlertSounds.Play(firewallNotice.Blocked ? AlertSound.Blocked : AlertSound.Decision);
                            ShowToast(firewallNotice.Title, Loc.F("{0} : {1}", Loc.T(firewallNotice.Target), Loc.T(firewallNotice.Text)), Severity.High);
                        }

                        SystemNotification?.Invoke(new DesktopNotice(
                            !firewallNotice.Threat ? NoticeKind.Info : firewallNotice.Blocked ? NoticeKind.Blocked : NoticeKind.Suspect,
                            firewallNotice.Title,
                            firewallNotice.Target.Length > 0 ? firewallNotice.Target : System.IO.Path.GetFileName(firewallNotice.Path),
                            null,
                            firewallNotice.Text,
                            firewallNotice.Detail.Length > 0 ? firewallNotice.Detail : firewallNotice.Path,
                            0,
                            firewallNotice.Threat && !firewallNotice.Blocked ? "activity" : firewallNotice.Blocked ? "firewall:journal" : "firewall"));
                    }

                    break;
                case IpcCommands.EvtDetection:
                    if (IpcProtocol.FromElement<DetectionNotice>(data) is { } notice)
                    {
                        string family = ThreatExplainer.Explain(notice.ThreatName).Family;
                        bool wasUnderAttack = UnderAttack;
                        RegisterBlock(notice.Target, family);

                        // Une alarme quand l'attaque commence ; pendant l'attaque, la carte se met à jour sans bruit.
                        if (!UnderAttack)
                        {
                            AlertSounds.Play(AlertSound.Blocked);
                        }
                        else if (!wasUnderAttack)
                        {
                            AlertSounds.Play(AlertSound.Attack);
                        }

                        if (UnderAttack)
                        {
                            // Une seule bannière qui se met à jour, pas une rafale de messages.
                            ShowToast(SituationTitle, Loc.F("{0} en 15 min. Dernière : {1} ({2}).", BlockedSummary, notice.Target, Loc.T(family).ToLowerInvariant()), Severity.Critical);
                        }
                        else
                        {
                            ShowToast(Loc.F("Menace bloquée : {0}", notice.Target), $"{notice.ThreatName} — {Loc.T(notice.Action)}", Severity.Critical);
                        }

                        SystemNotification?.Invoke(new DesktopNotice(
                            NoticeKind.Blocked,
                            "Menace bloquée",
                            notice.Target,
                            family,
                            notice.Action,
                            notice.ThreatName,
                            0,
                            "threats"));
                    }

                    break;
            }
        }
        catch
        {
            // Événement mal formé : ignoré.
        }
    }

    public void ApplyStatus(StatusSnapshot status)
    {
        foreach (var info in status.Shields)
        {
            var existing = Shields.FirstOrDefault(s => s.Id == info.Id);
            if (existing is null)
            {
                Shields.Add(new ShieldItemViewModel(this, info));
            }
            else
            {
                existing.Update(info);
            }
        }

        var alertIds = status.Alerts.Select(a => a.Id).ToHashSet();
        foreach (var stale in Alerts.Where(a => !alertIds.Contains(a.Id)).ToList())
        {
            Alerts.Remove(stale);
        }

        foreach (var alert in status.Alerts.OrderBy(a => a.CreatedUtc))
        {
            var shown = Alerts.FirstOrDefault(a => a.Id == alert.Id);
            if (shown is null)
            {
                Alerts.Insert(0, alert);
            }
            else if (shown.Detail != alert.Detail || shown.Score != alert.Score)
            {
                Alerts[Alerts.IndexOf(shown)] = alert; // un indice de plus sur la même question
            }
        }

        Status = status;
        Scan.OnStatus(status);
        Protection.OnStatus(status);
        if (CurrentPageKey == "protection" && IsConnected)
        {
            _ = Protection.Citadel.RefreshAsync();
        }
    }

    /// <summary>Le service exige le code de protection pour cette action.</summary>
    private Task<string?> AskCodeAsync() => _dispatcher.InvokeAsync(() =>
    {
        var window = new Views.CodeWindow("Code de protection",
            "Cette action affaiblit la protection de Rempart. Saisissez votre code pour continuer (il ne sera plus demandé pendant 10 minutes).",
            "Continuer", askCurrent: true, askNew: false);
        return window.ShowDialog() == true ? window.CurrentCode : null;
    }).Task;

    public void AddActivity(ActivityEvent e)
    {
        if (e.ShieldId is { Length: > 0 } shield && e.ThreatName is not null &&
            e.Action is ActionTaken.Blocked or ActionTaken.Quarantined or ActionTaken.Terminated or ActionTaken.NetworkBlocked)
        {
            _shieldBlocks.RemoveAll(b => DateTime.UtcNow - b.Utc >= SituationWindow);
            _shieldBlocks.Add((e.TimestampUtc, shield));
        }

        if (ActivityPage.Paused && !DemoMode)
        {
            return;
        }

        Activity.Insert(0, e);
        while (Activity.Count > MaxActivity)
        {
            Activity.RemoveAt(Activity.Count - 1);
        }

        if (e.Severity >= Severity.Low)
        {
            RecentNotable.Insert(0, e);
            while (RecentNotable.Count > 6)
            {
                RecentNotable.RemoveAt(RecentNotable.Count - 1);
            }
        }
    }

    // ------------------------------------------------------------------ Actions

    public async Task SetShieldAsync(string id, bool enabled)
    {
        if (DemoMode)
        {
            return;
        }

        try
        {
            var status = await Client.RequestAsync<StatusSnapshot>(IpcCommands.ShieldSet, new ShieldSetRequest(id, enabled));
            if (status is not null)
            {
                ApplyStatus(status);
            }
        }
        catch (Exception ex)
        {
            ShowToast("Bouclier non modifié", ex.Message, Severity.High);
            ApplyStatus(Status);
        }
    }

    private async Task ResolveAlertAsync(object? parameter, string action)
    {
        if (parameter is not PendingAlert alert)
        {
            return;
        }

        if (action == "quarantine" && !await ConfirmAsync("Isoler ce fichier ?",
                Loc.F("{0} sera chiffré et retiré de son emplacement (restaurable). Un fichier « suspect » n'est pas " +
                      "forcément dangereux : s'il appartient à un logiciel que vous avez installé, ce logiciel risque de ne plus fonctionner. " +
                      "Dans ce cas, préférez « Faire confiance ».", System.IO.Path.GetFileName(alert.Path)), "Isoler"))
        {
            return;
        }

        // Outil de Windows (cmd, PowerShell, msiexec…) : le service l'autorise cette fois seulement, sans l'exclure.
        string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
        bool windowsTool = alert.Path?.StartsWith(windowsDir, StringComparison.OrdinalIgnoreCase) == true;
        if (action == "allow" && !await ConfirmAsync("Autoriser ce programme ?",
                windowsTool
                    ? Loc.F("{0} est un outil de Windows : il reprendra cette fois seulement et restera surveillé. Ne le faites que si vous venez de lancer vous-même ce qu'il exécute.",
                        alert.ProcessName ?? alert.Path)
                    : Loc.F("{0} sera ajouté aux exclusions et ne sera plus surveillé par les boucliers comportementaux. Ne le faites que si vous êtes certain qu'il est légitime.",
                        alert.ProcessName ?? alert.Path),
                "Autoriser"))
        {
            return;
        }

        if (DemoMode)
        {
            Alerts.Remove(alert);
            OnPropertyChanged(nameof(HasAlerts));
            return;
        }

        string? message = await Client.RequestAsync<string>(IpcCommands.AlertResolve, new AlertResolveRequest(alert.Id, action));
        Alerts.Remove(alert);
        OnPropertyChanged(nameof(HasAlerts));
        ShowToast("C'est fait", message ?? "Action appliquée.", Severity.Low);
    }

    // ------------------------------------------------------------------ Situation : attaque en cours, éléments à voir

    /// <summary>Durée pendant laquelle un blocage compte dans « attaque en cours ».</summary>
    private static readonly TimeSpan SituationWindow = TimeSpan.FromMinutes(15);

    private readonly List<(DateTime Utc, string Target, string? Family)> _recentBlocks = new();
    private readonly List<(DateTime Utc, string Shield)> _shieldBlocks = new();
    private DispatcherTimer? _situationTimer;
    private DispatcherTimer? _threatsReload;
    private DateTime _threatsSeenUtc = DateTime.UtcNow;
    private DateTime _quarantineSeenUtc = DateTime.UtcNow;

    public int RecentBlockedCount => _recentBlocks.Count(b => DateTime.UtcNow - b.Utc < SituationWindow);
    public int PendingCount => Alerts.Count;

    /// <summary>Menaces arrêtées depuis moins d'un quart d'heure par ce bouclier (lumière de son bastion sur l'accueil).</summary>
    public int RecentBlocksOf(string shieldId) => _shieldBlocks.Count(b => b.Shield == shieldId && DateTime.UtcNow - b.Utc < SituationWindow);

    /// <summary>Quelque chose à signaler sur le tableau de bord (une seule carte, quel que soit le nombre d'éléments).</summary>
    public bool HasSituation => PendingCount > 0 || RecentBlockedCount > 0;

    /// <summary>Plusieurs menaces en peu de temps : une attaque, pas un incident isolé.</summary>
    public bool UnderAttack => RecentBlockedCount >= 2 || RecentBlockedCount + PendingCount >= 3 ||
                               (RecentBlockedCount > 0 && Alerts.Any(a => a.Severity >= Severity.High));

    /// <summary>« danger » (attaque), « warning » (décision attendue), « info » (une menace bloquée).</summary>
    public string SituationTone => UnderAttack ? "danger" : PendingCount > 0 ? "warning" : "info";

    public string SituationTitle => UnderAttack ? Loc.T("Votre PC subit une attaque — Rempart s'en occupe")
        : PendingCount > 1 ? Loc.F("{0} éléments attendent votre décision", PendingCount)
        : PendingCount == 1 ? Loc.T("Un élément attend votre décision")
        : Loc.T("Rempart vient de bloquer une menace");

    public string SituationText
    {
        get
        {
            if (UnderAttack)
            {
                return Loc.T(PendingCount > 0
                    ? "Chaque menace est arrêtée dès qu'elle apparaît, et les programmes douteux restent en pause : rien ne s'exécute sans votre accord."
                    : "Chaque menace est arrêtée dès qu'elle apparaît, puis rangée dans Menaces bloquées et Quarantaine. Vous n'avez rien à faire.");
            }

            return Loc.T(PendingCount > 0
                ? "Rempart n'est pas certain qu'il s'agisse de menaces : il les a mises de côté. Vérifiez-les dans Menaces bloquées."
                : "Elle a été arrêtée avant de pouvoir agir. Le détail est dans Menaces bloquées.");
        }
    }

    public string BlockedSummary => Loc.Plural(RecentBlockedCount, "{0} menace bloquée", "{0} menaces bloquées");
    public string PendingSummary => Loc.F("{0} en attente de décision", PendingCount);
    public string LastBlockedText => _recentBlocks.Count == 0 ? "" : _recentBlocks[^1].Target + (_recentBlocks[^1].Family is { Length: > 0 } f ? " · " + Loc.T(f) : "");
    public string LastBlockedTime => _recentBlocks.Count == 0 ? "" : _recentBlocks[^1].Utc.ToLocalTime().ToString("HH:mm", Loc.Culture);
    public bool HasRecentBlocks => RecentBlockedCount > 0;
    public string SituationAction => PendingCount > 0 ? Loc.F("Décider ({0})", PendingCount) : Loc.T("Voir les menaces");

    /// <summary>« ! » du menu : décision attendue, ou menaces arrivées depuis la dernière visite de la page.</summary>
    public bool ThreatsAttention => PendingCount > 0 || _recentBlocks.Any(b => b.Utc > _threatsSeenUtc) ||
                                    Threats.Items.Any(i => i.TimestampUtc > _threatsSeenUtc);

    /// <summary>« ! » du menu : fichiers isolés depuis la dernière visite de la quarantaine.</summary>
    public bool QuarantineAttention => Quarantine.Rows.Any(r => r.QuarantinedUtc > _quarantineSeenUtc);

    private void RegisterBlock(string target, string? family)
    {
        var now = DateTime.UtcNow;
        _recentBlocks.RemoveAll(b => now - b.Utc >= SituationWindow);
        _recentBlocks.Add((now, target, family));
        if (_situationTimer is null)
        {
            _situationTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
            _situationTimer.Tick += (_, _) =>
            {
                _recentBlocks.RemoveAll(b => DateTime.UtcNow - b.Utc >= SituationWindow);
                if (_recentBlocks.Count == 0)
                {
                    _situationTimer!.Stop();
                }

                RaiseSituation();
            };
        }

        _situationTimer.Start();
        if (CurrentPageKey == "threats")
        {
            MarkSeen("threats");
        }

        // La page « Menaces bloquées » se met à jour d'elle-même (une seule requête pour une rafale de détections).
        if (!DemoMode)
        {
            if (_threatsReload is null)
            {
                _threatsReload = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
                _threatsReload.Tick += ReloadThreats;
            }

            _threatsReload.Stop();
            _threatsReload.Start();
        }

        RaiseSituation();
    }

    private async void ReloadThreats(object? sender, EventArgs e)
    {
        _threatsReload?.Stop();
        try
        {
            await Threats.RefreshAsync();
        }
        catch
        {
            // service occupé : la page se rechargera à la prochaine visite
        }
    }

    /// <summary>Langue changée : tous les textes calculés se renotifient ; la page affichée est reconstruite (listes de choix).</summary>
    private void OnLanguageChanged()
    {
        ObservableObject.RefreshAll();
        Threats.ItemsView.Refresh(); // en-têtes « Aujourd'hui » / « Today » recalculés
        Quarantine.RowsView.Refresh();
        RebuildPage();
    }

    /// <summary>Palette ou accent changés : les couleurs choisies par le code (état, gravité, tableaux, courbes) sont relues.</summary>
    private void OnThemeChanged()
    {
        RaiseStatusProperties();
        OnPropertyChanged(nameof(ToastSeverity));
        RebuildPage();
    }

    /// <summary>
    /// Vue recréée pour de bon (listes, choix de tri…) : la page est retirée, puis remise une fois la mise en page passée.
    /// Remise aussitôt, WPF garderait l'ancienne vue. Paramètres reste en place : ses textes et ses couleurs suivent seuls et le
    /// défilement est conservé.
    /// </summary>
    private void RebuildPage()
    {
        if (CurrentPageKey == "settings" || _currentPage is null)
        {
            return;
        }

        var page = _currentPage;
        CurrentPage = null!;
        System.Windows.Application.Current.Dispatcher.BeginInvoke(() =>
        {
            if (_currentPage is null) // aucune navigation entre-temps
            {
                CurrentPage = page;
            }
        }, System.Windows.Threading.DispatcherPriority.Loaded);
    }

    private static DateTime Remember(string key)
    {
        var now = DateTime.UtcNow;
        InterfacePrefs.SetUtc(key, now);
        return now;
    }

    private void DismissSituation()
    {
        _recentBlocks.Clear();
        RaiseSituation();
    }

    private void MarkSeen(string page)
    {
        var now = DateTime.UtcNow;
        switch (page)
        {
            case "threats":
                _threatsSeenUtc = now;
                InterfacePrefs.SetUtc("ThreatsSeenUtc", now);
                OnPropertyChanged(nameof(ThreatsAttention));
                break;
            case "quarantine":
                _quarantineSeenUtc = now;
                InterfacePrefs.SetUtc("QuarantineSeenUtc", now);
                OnPropertyChanged(nameof(QuarantineAttention));
                break;
        }
    }

    private void OnListChanged(string page)
    {
        if (CurrentPageKey == page)
        {
            MarkSeen(page);
            return;
        }

        OnPropertyChanged(page == "threats" ? nameof(ThreatsAttention) : nameof(QuarantineAttention));
    }

    private void RaiseSituation()
    {
        foreach (string name in new[]
                 {
                     nameof(RecentBlockedCount), nameof(PendingCount), nameof(HasSituation), nameof(UnderAttack), nameof(SituationTone),
                     nameof(SituationTitle), nameof(SituationText), nameof(BlockedSummary), nameof(PendingSummary), nameof(LastBlockedText),
                     nameof(LastBlockedTime), nameof(HasRecentBlocks), nameof(SituationAction), nameof(ThreatsAttention), nameof(HasAlerts),
                     nameof(StateMessage)
                 })
        {
            OnPropertyChanged(name);
        }
    }

    /// <summary>Démonstration et captures : simule une rafale de blocages.</summary>
    internal void SimulateBlocks(params (string Target, string Family, string Shield)[] blocks)
    {
        foreach (var (target, family, shield) in blocks)
        {
            _shieldBlocks.Add((DateTime.UtcNow, shield));
            RegisterBlock(target, family);
        }
    }

    // ------------------------------------------------------------------ Notifications / confirmations

    public string? ToastTitle
    {
        get => _toastTitle;
        private set => Set(ref _toastTitle, value);
    }

    public string? ToastMessage
    {
        get => _toastMessage;
        private set => Set(ref _toastMessage, value);
    }

    public Severity ToastSeverity
    {
        get => _toastSeverity;
        private set => Set(ref _toastSeverity, value);
    }

    public bool ToastVisible
    {
        get => _toastVisible;
        private set => Set(ref _toastVisible, value);
    }

    private static string? Shorten(string? text, int max)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string t = text.Replace('\n', ' ').Trim();
        return t.Length <= max ? t : t[..(max - 1)].TrimEnd() + "…";
    }

    public void ShowToast(string title, string message, Severity severity)
    {
        void Show()
        {
            ToastTitle = Loc.T(title);
            ToastMessage = Loc.T(message);
            ToastSeverity = severity;
            ToastVisible = true;
            _toastTimer.Stop();
            _toastTimer.Interval = TimeSpan.FromSeconds(severity >= Severity.High ? 9 : 5);
            _toastTimer.Start();
        }

        if (_dispatcher.CheckAccess())
        {
            Show();
        }
        else
        {
            _dispatcher.BeginInvoke(Show);
        }
    }

    public bool ConfirmVisible
    {
        get => _confirmVisible;
        private set => Set(ref _confirmVisible, value);
    }

    public string ConfirmTitle
    {
        get => _confirmTitle;
        private set => Set(ref _confirmTitle, value);
    }

    public string ConfirmMessage
    {
        get => _confirmMessage;
        private set => Set(ref _confirmMessage, value);
    }

    public string ConfirmAction
    {
        get => _confirmAction;
        private set => Set(ref _confirmAction, value);
    }

    public Task<bool> ConfirmAsync(string title, string message, string action)
    {
        _confirmTcs?.TrySetResult(false);
        _confirmTcs = new TaskCompletionSource<bool>();
        ConfirmTitle = Loc.T(title);
        ConfirmMessage = Loc.T(message);
        ConfirmAction = Loc.T(action);
        ConfirmVisible = true;
        return _confirmTcs.Task;
    }

    private void CloseConfirm(bool result)
    {
        ConfirmVisible = false;
        _confirmTcs?.TrySetResult(result);
        _confirmTcs = null;
    }

    // ------------------------------------------------------------------ Service Windows

    private void RefreshServiceInstalled()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Rempart");
            ServiceInstalled = key is not null;
        }
        catch
        {
            ServiceInstalled = false;
        }

        ServiceBroken = !IsConnected && ServiceInstalled && ServiceHealth.FilesRemoved();
        OnPropertyChanged(nameof(ServiceStartable));
    }

    private void OpenDownloadPage()
    {
        try
        {
            Process.Start(new ProcessStartInfo(ServiceHealth.DownloadPage) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            ShowToast("Page impossible à ouvrir", ex.Message, Severity.Medium);
        }
    }

    public static string? FindInstallScript()
    {
        string baseDir = AppContext.BaseDirectory;
        var candidates = new List<string> { Path.Combine(baseDir, "install.ps1") };
        var dir = new DirectoryInfo(baseDir);
        for (int i = 0; i < 8 && dir is not null; i++, dir = dir.Parent)
        {
            candidates.Add(Path.Combine(dir.FullName, "scripts", "install.ps1"));
        }

        candidates.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "MonAntivirus", "scripts", "install.ps1"));
        return candidates.FirstOrDefault(File.Exists);
    }

    private void InstallService()
    {
        string? script = FindInstallScript();
        if (script is null)
        {
            ShowToast("Script d'installation introuvable", "Lancez scripts\\install.ps1 en administrateur depuis le dossier du projet.", Severity.High);
            return;
        }

        RunElevated("powershell.exe", $"-NoProfile -ExecutionPolicy Bypass -File \"{script}\"");
    }

    private void StartService() => RunElevated("sc.exe", "start Rempart");

    private void RunElevated(string file, string arguments)
    {
        try
        {
            Process.Start(new ProcessStartInfo(file, arguments) { UseShellExecute = true, Verb = "runas" });
            ShowToast("Autorisation demandée", "Validez la demande d'élévation de Windows pour continuer.", Severity.Low);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            ShowToast("Opération annulée", "L'élévation administrateur a été refusée.", Severity.Medium);
        }
    }
}
