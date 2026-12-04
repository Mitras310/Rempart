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
        ThemeManager.ThemeChanged += RaiseStatusProperties;
        InstallServiceCommand = new RelayCommand(InstallService);
        StartServiceCommand = new RelayCommand(StartService);
        RefreshServiceStateCommand = new RelayCommand(RefreshServiceInstalled);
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
    public ICommand InstallServiceCommand { get; }
    public ICommand StartServiceCommand { get; }
    public ICommand RefreshServiceStateCommand { get; }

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

    public string ConnectionText => DemoMode ? "Mode démonstration" : IsConnected ? "Service connecté" : "Service arrêté";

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

    public string StateText => IsOnline ? Status.StateText : "Protection inactive";

    public string StateDetail
    {
        get
        {
            if (!IsOnline)
            {
                return "Le service de protection Rempart n'est pas démarré. Installez-le ou démarrez-le pour être protégé.";
            }

            int active = Status.Shields.Count(s => s.Enabled && s.Status == ShieldStatus.Active);
            string scan = TimeAgoConverter.Format(Status.Stats.LastQuickScanUtc);
            return $"{active} bouclier{(active > 1 ? "s" : "")} sur {Status.Shields.Count} pleinement actif{(active > 1 ? "s" : "")} · Dernière analyse : {scan}";
        }
    }

    public string EngineDetail => IsOnline
        ? $"Moteur {Status.Version} · {Status.RuleCount:N0} règles{(Status.YaraRuleCount > 0 ? $" (dont {Status.YaraRuleCount:N0} YARA)" : "")} · {Status.SignatureCount:N0} signature{(Status.SignatureCount > 1 ? "s" : "")} d'empreintes{(Status.DriverConnected ? " · pilote noyau actif" : "")} · 100 % local, aucune télémétrie"
        : "100 % local, aucune télémétrie";

    public string ShortState => State switch
    {
        ProtectionState.Protected => "Protégé",
        ProtectionState.Threat => "Action requise",
        ProtectionState.AtRisk => "Partiel",
        _ => "Inactif"
    };

    public bool HasAlerts => Alerts.Count > 0;

    private void RaiseStatusProperties()
    {
        OnPropertyChanged(nameof(IsOnline));
        OnPropertyChanged(nameof(ConnectionText));
        OnPropertyChanged(nameof(State));
        OnPropertyChanged(nameof(StateText));
        OnPropertyChanged(nameof(StateDetail));
        OnPropertyChanged(nameof(EngineDetail));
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
            _ = OnPageActivatedAsync(value);
        }
    }

    public object CurrentPage
    {
        get => _currentPage;
        private set => Set(ref _currentPage, value);
    }

    public void Navigate(string key) => CurrentPageKey = key;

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
    }

    private async void OnConnectionChanged(bool connected)
    {
        IsConnected = connected;
        if (!connected)
        {
            RefreshServiceInstalled();
            return;
        }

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
                            Alerts.Insert(0, alert);
                            OnPropertyChanged(nameof(HasAlerts));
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
                        string way = prompt.Direction == NetDirection.In ? "veut recevoir une connexion de" : "veut se connecter à";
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
                                new NoticeChoice("Autoriser", () => Firewall.AnswerAsync(prompt.Id, "allow")),
                                new NoticeChoice("1 heure", () => Firewall.AnswerAsync(prompt.Id, "hour")),
                                new NoticeChoice("Bloquer", () => Firewall.AnswerAsync(prompt.Id, "block"), Danger: true)
                            }
                        });
                    }

                    break;
                case IpcCommands.EvtFirewallNotice:
                    if (IpcProtocol.FromElement<FirewallNotice>(data) is { } firewallNotice)
                    {
                        SystemNotification?.Invoke(new DesktopNotice(
                            NoticeKind.Info,
                            firewallNotice.Title,
                            System.IO.Path.GetFileName(firewallNotice.Path),
                            null,
                            firewallNotice.Text,
                            firewallNotice.Path,
                            0,
                            "firewall"));
                    }

                    break;
                case IpcCommands.EvtDetection:
                    if (IpcProtocol.FromElement<DetectionNotice>(data) is { } notice)
                    {
                        string title = $"Menace bloquée : {notice.Target}";
                        string message = $"{notice.ThreatName} — {notice.Action}";
                        ShowToast(title, message, Severity.Critical);
                        SystemNotification?.Invoke(new DesktopNotice(
                            NoticeKind.Blocked,
                            "Menace bloquée",
                            notice.Target,
                            ThreatExplainer.Explain(notice.ThreatName).Family,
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
            if (Alerts.All(a => a.Id != alert.Id))
            {
                Alerts.Insert(0, alert);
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
                $"{System.IO.Path.GetFileName(alert.Path)} sera chiffré et retiré de son emplacement (restaurable). Un fichier « suspect » n'est pas " +
                "forcément dangereux : s'il appartient à un logiciel que vous avez installé, ce logiciel risque de ne plus fonctionner. " +
                "Dans ce cas, préférez « Faire confiance ».", "Isoler"))
        {
            return;
        }

        if (action == "allow" && !await ConfirmAsync("Autoriser ce programme ?",
                $"{alert.ProcessName ?? alert.Path} sera ajouté aux exclusions et ne sera plus surveillé par les boucliers comportementaux. Ne le faites que si vous êtes certain qu'il est légitime.",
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
            ToastTitle = title;
            ToastMessage = message;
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
        ConfirmTitle = title;
        ConfirmMessage = message;
        ConfirmAction = action;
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
