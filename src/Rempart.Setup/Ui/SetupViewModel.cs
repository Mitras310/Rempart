using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;
using Rempart.Setup.Engine;

namespace Rempart.Setup.Ui;

internal enum SetupMode
{
    Install,
    Update,
    Repair,
    Downgrade,
    Uninstall
}

/// <summary>Le guide d'installation : pages, choix de l'utilisateur, et suivi du moteur.</summary>
internal sealed class SetupViewModel : ObservableObject, ISetupReporter
{
    public const string PageWelcome = "welcome";
    public const string PageLicense = "license";
    public const string PageOptions = "options";
    public const string PageProgress = "progress";
    public const string PageDone = "done";
    public const string PageError = "error";
    public const string PageUninstall = "uninstall";
    public const string PageNotInstalled = "notinstalled";

    private readonly Payload? _payload;
    private readonly SetupLog _log;
    private readonly Dispatcher _dispatcher;
    private readonly bool _uninstallOnly;
    private CancellationTokenSource _cts = new();

    private string _page = PageWelcome;
    private SetupMode _mode = SetupMode.Install;
    private bool _chooseRepair = true;
    private bool _downgradeConfirmed;
    private bool _startMenu = true, _desktop, _tray = true, _allowCfa;
    private bool _keepData = true;
    private bool _busy, _waitingForUser, _openAfter = true;
    private double _overall;
    private string _detail = "";
    private SetupResult? _result;
    private bool _cameFromWelcome;
    private string _logPath = "";

    public SetupViewModel(Payload? payload, SemVer setupVersion, InstalledProduct installed, SystemInfo system, SetupLog log,
        bool uninstallRequested)
    {
        _payload = payload;
        SetupVersion = setupVersion;
        Installed = installed;
        Machine = system;
        _log = log;
        _dispatcher = Dispatcher.CurrentDispatcher;
        State = installed.Compare(setupVersion);
        _uninstallOnly = uninstallRequested || payload is null;
        LicenseText = ReadLicense();

        // Une mise à jour reprend les choix déjà faits (raccourcis, icône, Accès contrôlé aux dossiers).
        if (installed.IsInstalled)
        {
            _startMenu = installed.HasStartMenuShortcut;
            _desktop = installed.HasDesktopShortcut;
            _tray = installed.HasTrayAtLogon;
        }

        _allowCfa = system.CfaAllowsRempart;

        PrimaryCommand = new RelayCommand(Primary, () => CanPrimary);
        BackCommand = new RelayCommand(Back, () => ShowBack);
        RetryCommand = new RelayCommand(Retry);
        CopyReportCommand = new RelayCommand(CopyReport);
        OpenLogCommand = new RelayCommand(OpenLog);

        // Le guide de gauche annonce dès l'accueil le bon parcours (installation, mise à jour, réparation…).
        _mode = State switch
        {
            InstallState.Older => SetupMode.Update,
            InstallState.Same or InstallState.Broken => SetupMode.Repair,
            InstallState.Newer => SetupMode.Downgrade,
            _ => SetupMode.Install
        };
        if (_uninstallOnly)
        {
            _mode = SetupMode.Uninstall;
            _page = installed.IsInstalled ? PageUninstall : PageNotInstalled;
        }

        BuildSteps();

        Loc.LanguageChanged += OnLanguageChanged;
    }

    // ================================================================ Données
    public SemVer SetupVersion { get; }
    public InstalledProduct Installed { get; }
    public SystemInfo Machine { get; }
    public InstallState State { get; }
    public string LicenseText { get; }
    public bool IsLite => _payload is null;

    /// <summary>Faux pour les captures : le journal reste dans %TEMP%.</summary>
    internal bool PublishLog { get; set; } = true;

    /// <summary>Pour les captures : taille affichée à la place de celle du paquet.</summary>
    internal long? PayloadSizeOverride { get; set; }

    private long PayloadSize => PayloadSizeOverride ?? _payload?.UncompressedSize ?? 0;

    public event Action? CloseRequested;

    /// <summary>Code de sortie, comme un installateur Windows Installer : 0 réussi, 1602 annulé ou refusé, 1603 échec.</summary>
    public int ExitCode => _result is null ? (IsNotInstalled ? 0 : 1602) : _result.Success ? 0 : _result.Refused ? 1602 : 1603;

    // ================================================================ Langue
    public bool IsFrench
    {
        get => Loc.IsFrench;
        set
        {
            if (value)
            {
                Loc.SetLanguage("fr");
            }
        }
    }

    public bool IsEnglish
    {
        get => !Loc.IsFrench;
        set
        {
            if (value)
            {
                Loc.SetLanguage("en");
            }
        }
    }

    private void OnLanguageChanged()
    {
        foreach (var step in Steps)
        {
            step.Relabel();
        }

        RaiseAll();
    }

    // ================================================================ Pages
    public string Page
    {
        get => _page;
        internal set
        {
            if (Set(ref _page, value))
            {
                RaiseAll();
            }
        }
    }

    public SetupMode Mode
    {
        get => _mode;
        internal set
        {
            if (Set(ref _mode, value))
            {
                BuildSteps();
                RaiseAll();
            }
        }
    }

    public bool IsWelcome => Page == PageWelcome;
    public bool IsLicense => Page == PageLicense;
    public bool IsOptions => Page == PageOptions;
    public bool IsProgress => Page == PageProgress;
    public bool IsDone => Page == PageDone;
    public bool IsError => Page == PageError;
    public bool IsUninstallConfirm => Page == PageUninstall;
    public bool IsNotInstalled => Page == PageNotInstalled;
    public bool IsUninstallMode => Mode == SetupMode.Uninstall;

    /// <summary>La langue se choisit avant de lancer le travail.</summary>
    public bool ShowLanguage => !IsProgress;

    public bool ShowLanguageNote => !Loc.IsFrench && !IsUninstallMode && (IsWelcome || IsOptions);

    public IReadOnlyList<NavItem> NavItems
    {
        get
        {
            var titles = new List<string>();
            int current;
            if (IsNotInstalled)
            {
                return Array.Empty<NavItem>();
            }

            if (IsUninstallMode)
            {
                titles.AddRange(new[] { Loc.Get("nav.confirm"), Loc.Get("nav.uninstall"), Loc.Get("nav.done") });
                current = Page switch { PageProgress => 1, PageDone or PageError => 2, _ => 0 };
            }
            else
            {
                bool withLicense = Mode == SetupMode.Install;
                titles.Add(Loc.Get("nav.welcome"));
                if (withLicense)
                {
                    titles.Add(Loc.Get("nav.license"));
                }

                titles.Add(Loc.Get("nav.options"));
                titles.Add(Loc.Get(Mode switch { SetupMode.Update or SetupMode.Downgrade => "nav.update", SetupMode.Repair => "nav.repair", _ => "nav.install" }));
                titles.Add(Loc.Get("nav.done"));
                int offset = withLicense ? 1 : 0;
                current = Page switch
                {
                    PageLicense => 1,
                    PageOptions => 1 + offset,
                    PageProgress => 2 + offset,
                    PageDone or PageError => 3 + offset,
                    _ => 0
                };
            }

            return titles.Select((t, i) => new NavItem(t, i, current)).ToList();
        }
    }

    // ================================================================ Accueil
    public string VersionLabel => Format.Version(SetupVersion);
    public string InstalledVersionLabel => Format.Version(Installed.Version, Installed.VersionText);

    public string WelcomeEyebrow => Loc.Get(State switch
    {
        InstallState.Older => "welcome.eyebrow.update",
        InstallState.Same => "welcome.eyebrow.same",
        InstallState.Newer => "welcome.eyebrow.newer",
        InstallState.Broken => "welcome.eyebrow.broken",
        _ => "welcome.eyebrow"
    });

    public string WelcomeTitle => State switch
    {
        InstallState.Older => Loc.Get("welcome.title.update"),
        InstallState.Same => Loc.Format("welcome.title.same", Format.Version(SetupVersion)),
        InstallState.Newer => Loc.Get("welcome.title.newer"),
        InstallState.Broken => Loc.Get("welcome.title.broken"),
        _ => Loc.Get("welcome.title.fresh")
    };

    public string WelcomeSubtitle => State switch
    {
        InstallState.Older => Loc.Get("welcome.sub.update"),
        InstallState.Same => Loc.Get("welcome.sub.same"),
        InstallState.Newer => Loc.Format("welcome.sub.newer", InstalledVersionLabel, VersionLabel),
        InstallState.Broken => Loc.Get("welcome.sub.broken"),
        _ => Loc.Get("welcome.sub.fresh")
    };

    public bool ShowFeatures => State == InstallState.NotInstalled;
    public bool ShowUpdate => State == InstallState.Older;
    public bool ShowChoices => State == InstallState.Same;
    public bool ShowNewer => State == InstallState.Newer;

    public bool ChooseRepair
    {
        get => _chooseRepair;
        set
        {
            if (Set(ref _chooseRepair, value))
            {
                Raise(nameof(ChooseUninstall));
                Raise(nameof(PrimaryText));
                Raise(nameof(PrimaryIsDanger));
            }
        }
    }

    public bool ChooseUninstall
    {
        get => !_chooseRepair;
        set => ChooseRepair = !value;
    }

    public bool DowngradeConfirmed
    {
        get => _downgradeConfirmed;
        set => Set(ref _downgradeConfirmed, value);
    }

    public string DowngradeText => Loc.Format("welcome.downgrade.confirm", VersionLabel);

    public IReadOnlyList<CheckItem> Checks
    {
        get
        {
            var list = new List<CheckItem>();
            list.Add(Machine.WindowsSupported
                ? new CheckItem("", Loc.Format("check.windows", Machine.WindowsName, Machine.DisplayVersion.Length > 0 ? Machine.DisplayVersion : Machine.Build.ToString()), CheckLevel.Ok)
                : new CheckItem("", Loc.Get("check.windows.bad"), CheckLevel.Bad));
            if (_payload is not null && Machine.FreeBytes >= 0)
            {
                bool enough = Machine.FreeBytes > RequiredBytes;
                list.Add(new CheckItem("", Loc.Format(enough ? "check.disk" : "check.disk.bad", Format.Size(Machine.FreeBytes), Format.Size(RequiredBytes)),
                    enough ? CheckLevel.Ok : CheckLevel.Bad));
            }

            string? defender = Machine.Antivirus.FirstOrDefault(a => a.IndexOf("Defender", StringComparison.OrdinalIgnoreCase) >= 0);
            string? other = Machine.Antivirus.FirstOrDefault(a => a.IndexOf("Defender", StringComparison.OrdinalIgnoreCase) < 0
                                                             && a.IndexOf("Rempart", StringComparison.OrdinalIgnoreCase) < 0);
            if (defender is not null)
            {
                list.Add(new CheckItem("", Loc.Get("check.av.defender"), CheckLevel.Ok));
            }

            if (other is not null)
            {
                list.Add(new CheckItem("", Loc.Format("check.av.other", other), CheckLevel.Info));
            }

            if (defender is null && other is null)
            {
                list.Add(new CheckItem("", Loc.Get("check.av.none"), CheckLevel.Info));
            }

            return list;
        }
    }

    /// <summary>Place nécessaire : le programme, plus une marge pour la mise de côté et les journaux.</summary>
    public long RequiredBytes => PayloadSize + 64L * 1024 * 1024;

    public bool Blocked => Checks.Any(c => c.IsBad);

    // ================================================================ Options
    public string InstallDir => InstalledProduct.InstallDir;

    public string LocationText => Loc.Format("options.location.text", Format.Path(InstalledProduct.DataDir));

    public string SpaceText => Loc.Format("options.space", Format.Size(PayloadSize));

    public bool StartMenu
    {
        get => _startMenu;
        set => Set(ref _startMenu, value);
    }

    public bool Desktop
    {
        get => _desktop;
        set => Set(ref _desktop, value);
    }

    public bool TrayAtLogon
    {
        get => _tray;
        set => Set(ref _tray, value);
    }

    public bool ShowCfa => Machine.CfaEnabled == true;

    public bool AllowCfa
    {
        get => _allowCfa;
        set => Set(ref _allowCfa, value);
    }

    public bool CfaAlready => Machine.CfaAllowsRempart;

    // ================================================================ Désinstallation
    public bool KeepData
    {
        get => _keepData;
        set
        {
            if (Set(ref _keepData, value))
            {
                Raise(nameof(ShowPurgeWarning));
            }
        }
    }

    public bool ShowPurgeWarning => !KeepData;

    public string KeepDataText => Loc.Format("uninstall.keep.text", Format.Path(InstalledProduct.DataDir));

    public string UninstallVersion => InstalledVersionLabel;

    public string NotInstalledText => IsLite ? Loc.Get("notinstalled.text") + "\n\n" + Loc.Get("err.lite") : Loc.Get("notinstalled.text");

    // ================================================================ Boutons
    public string PrimaryText => Page switch
    {
        PageWelcome or PageLicense => Loc.Get("btn.continue"),
        PageOptions => Loc.Get(Mode switch
        {
            SetupMode.Update => "btn.update",
            SetupMode.Repair => "btn.repair",
            SetupMode.Downgrade => "btn.downgrade",
            _ => "btn.install"
        }),
        PageUninstall => Loc.Get("btn.uninstall"),
        PageDone => Loc.Get(IsUninstallMode ? "btn.close" : "btn.finish"),
        PageError or PageNotInstalled => Loc.Get("btn.close"),
        _ => Loc.Get("btn.continue")
    };

    public bool PrimaryIsDanger => Page == PageUninstall;

    public bool ShowPrimary => !IsProgress;

    public bool CanPrimary => Page switch
    {
        PageWelcome => !Blocked && (State != InstallState.Newer || DowngradeConfirmed),
        PageProgress => false,
        _ => true
    };

    public bool ShowBack => !_busy && (IsLicense || IsOptions || (IsUninstallConfirm && _cameFromWelcome));

    public bool CanClose => !_busy;

    public ICommand PrimaryCommand { get; }
    public ICommand BackCommand { get; }
    public ICommand RetryCommand { get; }
    public ICommand CopyReportCommand { get; }
    public ICommand OpenLogCommand { get; }

    private void Primary()
    {
        switch (Page)
        {
            case PageWelcome:
                switch (State)
                {
                    case InstallState.NotInstalled:
                        Mode = SetupMode.Install;
                        Page = PageLicense;
                        break;
                    case InstallState.Older:
                        Mode = SetupMode.Update;
                        Page = PageOptions;
                        break;
                    case InstallState.Same when ChooseUninstall:
                        _cameFromWelcome = true;
                        Mode = SetupMode.Uninstall;
                        Page = PageUninstall;
                        break;
                    case InstallState.Newer:
                        Mode = SetupMode.Downgrade;
                        Page = PageOptions;
                        break;
                    default:
                        Mode = SetupMode.Repair;
                        Page = PageOptions;
                        break;
                }

                break;
            case PageLicense:
                Page = PageOptions;
                break;
            case PageOptions:
                StartInstall();
                break;
            case PageUninstall:
                StartUninstall();
                break;
            case PageDone:
                Finish();
                break;
            default:
                CloseRequested?.Invoke();
                break;
        }
    }

    private void Back()
    {
        switch (Page)
        {
            case PageLicense:
                Page = PageWelcome;
                break;
            case PageOptions:
                Page = Mode == SetupMode.Install ? PageLicense : PageWelcome;
                break;
            case PageUninstall when _cameFromWelcome:
                Mode = SetupMode.Repair;
                Page = PageWelcome;
                break;
        }
    }

    // ================================================================ Progression
    public ObservableCollection<StepItem> Steps { get; } = new();

    /// <summary>Deux colonnes lues de haut en bas : la hauteur fixe la coupure.</summary>
    public double StepsHeight => Math.Ceiling(Steps.Count / 2.0) * 36;

    public string ProgressTitle => Loc.Get(Mode switch
    {
        SetupMode.Update or SetupMode.Downgrade => "progress.title.update",
        SetupMode.Repair => "progress.title.repair",
        SetupMode.Uninstall => "progress.title.uninstall",
        _ => "progress.title.install"
    });

    /// <summary>Avancement global, de 0 à 100.</summary>
    public double Overall
    {
        get => _overall;
        internal set
        {
            if (Set(ref _overall, value))
            {
                Raise(nameof(OverallText));
            }
        }
    }

    public string OverallText => $"{Math.Round(Overall):0} %";

    public string Detail
    {
        get => _detail;
        internal set => Set(ref _detail, value);
    }

    public bool WaitingForUser
    {
        get => _waitingForUser;
        internal set => Set(ref _waitingForUser, value);
    }

    public bool Busy
    {
        get => _busy;
        internal set
        {
            if (Set(ref _busy, value))
            {
                Raise(nameof(CanClose));
                Raise(nameof(ShowBack));
                CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    private void BuildSteps()
    {
        Steps.Clear();
        var ids = Mode == SetupMode.Uninstall ? SetupEngine.UninstallSteps : SetupEngine.InstallSteps;
        foreach (string id in ids)
        {
            Steps.Add(new StepItem(id));
        }

        Raise(nameof(StepsHeight));
    }

    internal InstallOptions CurrentOptions() => new()
    {
        StartMenu = StartMenu,
        Desktop = Desktop,
        TrayAtLogon = TrayAtLogon,
        AllowCfa = ShowCfa ? AllowCfa : null
    };

    private void StartInstall()
    {
        if (_payload is null)
        {
            return;
        }

        PrepareRun();
        var engine = new SetupEngine(_log, this);
        var options = CurrentOptions();
        var payload = _payload;
        string version = SetupVersion.ToString();
        bool cfaWasAllowed = Machine.CfaAllowsRempart;
        var token = _cts.Token;
        Task.Run(() => engine.Install(payload, Installed, options, version, cfaWasAllowed, token))
            .ContinueWith(t => _dispatcher.BeginInvoke(new Action(() => Completed(t))));
    }

    private void StartUninstall()
    {
        PrepareRun();
        var engine = new SetupEngine(_log, this);
        bool purge = !KeepData;
        bool cfaWasAllowed = Machine.CfaAllowsRempart;
        var token = _cts.Token;
        Task.Run(() => engine.Uninstall(purge, cfaWasAllowed, token))
            .ContinueWith(t => _dispatcher.BeginInvoke(new Action(() => Completed(t))));
    }

    private void PrepareRun()
    {
        _cts = new CancellationTokenSource();
        BuildSteps();
        Overall = 0;
        Detail = "";
        WaitingForUser = false;
        Busy = true;
        Page = PageProgress;
    }

    private void Completed(Task<SetupResult> task)
    {
        Busy = false;
        WaitingForUser = false;
        var result = task.Status == TaskStatus.RanToCompletion
            ? task.Result
            : new SetupResult { Error = task.Exception?.GetBaseException().Message ?? "?" };
        if (task.Exception is not null)
        {
            _log.Error("Erreur inattendue", task.Exception.GetBaseException());
        }

        ApplyResult(result);
    }

    internal void ApplyResult(SetupResult result)
    {
        _result = result;
        _logPath = PublishLog ? _log.Publish() : _log.Path;
        Page = result.Success ? PageDone : PageError;
        RaiseAll();
    }

    // ---------------------------------------------------------------- ISetupReporter (appelé depuis le moteur)
    void ISetupReporter.Step(string id, StepState state) => OnUi(() =>
    {
        var step = Steps.FirstOrDefault(s => s.Id == id);
        if (step is not null)
        {
            step.State = state;
        }
    });

    void ISetupReporter.Detail(string text) => OnUi(() => Detail = text);

    void ISetupReporter.Progress(double fraction) => OnUi(() => Overall = Math.Max(0, Math.Min(100, fraction * 100)));

    void ISetupReporter.WaitingForUser(bool waiting) => OnUi(() => WaitingForUser = waiting);

    private void OnUi(Action action) => _dispatcher.BeginInvoke(action);

    // ================================================================ Terminé
    public string DoneTitle => Loc.Get(Mode switch
    {
        SetupMode.Uninstall => "uninstall.done.title",
        SetupMode.Update or SetupMode.Downgrade => "done.title.update",
        SetupMode.Repair => "done.title.repair",
        _ => "done.title.install"
    });

    public string DoneSubtitle => IsUninstallMode ? Loc.Get("uninstall.done.thanks") : Loc.Get("done.sub");

    public string DoneVersion => VersionLabel;

    public bool DoneProtectionOn => _result?.ServiceRunning ?? false;

    public string DoneProtection => Loc.Get(DoneProtectionOn ? "done.protection.on" : "done.protection.off");

    public string DoneData => Loc.Get(Installed.HasData ? "done.data.kept" : "done.data.new");

    public string UninstallDataText => KeepData
        ? Loc.Format("uninstall.done.kept", Format.Path(InstalledProduct.DataDir))
        : Loc.Get("uninstall.done.purged");

    public bool OpenAfter
    {
        get => _openAfter;
        set => Set(ref _openAfter, value);
    }

    public bool ShowReboot => (_result?.PendingReboot ?? 0) > 0;

    public string RebootText => Loc.Get(IsUninstallMode ? "uninstall.done.reboot" : "done.reboot");

    public string Warnings => string.Join("\n", _result?.Warnings ?? new List<string>());

    public bool ShowWarnings => (_result?.Warnings.Count ?? 0) > 0;

    private void Finish()
    {
        if (!IsUninstallMode && File.Exists(InstalledProduct.UiExe))
        {
            if (OpenAfter)
            {
                DesktopLauncher.Launch(InstalledProduct.UiExe, "", _log);
            }
            else if (TrayAtLogon)
            {
                DesktopLauncher.Launch(InstalledProduct.UiExe, "--tray", _log);
            }
        }

        CloseRequested?.Invoke();
    }

    // ================================================================ Erreur
    public bool IsRefused => _result?.Refused ?? false;

    public string ErrorTitle => IsRefused
        ? Loc.Get(IsUninstallMode ? "refused.title.uninstall" : "refused.title")
        : Loc.Get(IsUninstallMode ? "error.title.uninstall" : "error.title");

    public string ErrorMessage => IsRefused ? Loc.Get("refused.text") : _result?.Error ?? "";

    public string ErrorOutcome
    {
        get
        {
            if (_result is null || IsRefused)
            {
                return "";
            }

            if (!_result.RolledBack)
            {
                return IsUninstallMode ? "" : Loc.Get("error.nochange");
            }

            return !_result.RollbackOk ? Loc.Get("error.rollback.bad")
                : Installed.IsInstalled ? Loc.Get("error.rollback.ok")
                : Loc.Get("error.rollback.fresh");
        }
    }

    public bool ShowErrorOutcome => ErrorOutcome.Length > 0;

    public string ErrorStep => _result?.FailedStep is string step ? Loc.Format("error.step", Loc.Get("step." + step)) : "";

    public string LogText => _logPath.Length > 0 ? Loc.Format("error.log", _logPath) : "";

    public bool ShowRetry => IsRefused;

    private void Retry()
    {
        if (IsUninstallMode)
        {
            StartUninstall();
        }
        else
        {
            StartInstall();
        }
    }

    private void CopyReport()
    {
        try
        {
            Clipboard.SetText($"{ErrorTitle}\n{ErrorMessage}\n{ErrorStep}\n{ErrorOutcome}\n\n{_log.Text}");
        }
        catch
        {
            // presse-papiers occupé
        }
    }

    private void OpenLog()
    {
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("notepad.exe", $"\"{_logPath}\"") { UseShellExecute = false })?.Dispose();
        }
        catch
        {
            // ignoré
        }
    }

    // ================================================================ Outils
    private static string ReadLicense()
    {
        try
        {
            using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("LICENSE.txt");
            if (stream is null)
            {
                return "";
            }

            using var reader = new StreamReader(stream);
            return reader.ReadToEnd().Replace("\r\n", "\n").Trim();
        }
        catch
        {
            return "";
        }
    }
}
