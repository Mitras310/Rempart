using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Input;
using Microsoft.Win32;
using Rempart.Core.Engine.Adapting;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.UI.Infrastructure;
using Rempart.UI.Services;

namespace Rempart.UI.ViewModels;

public sealed class SettingsViewModel : ObservableObject
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";

    private readonly MainViewModel _shell;
    private AppSettings _original = new();
    private bool _loading;
    private bool _isDirty;
    private Sensitivity _sensitivity;
    private ResponseMode _responseMode;
    private TransferPolicy _scriptDownloads;
    private bool _launchBlocking;
    private bool _canaryFiles;
    private bool _confirmWeakening = true;
    private bool _scanArchives;
    private bool _programBrain = true;
    private bool _attackStory = true;
    private bool _scriptBrain = true;
    private bool _memoryBrain = true;
    private bool _vigilanceBrain = true;
    private bool _networkBrain = true;
    private bool _networkBrainActs;
    private bool _adaptationBrain = true;
    private bool _scanRemovable;
    private bool _autoBlockNetwork;
    private bool _notifications;
    private bool _scriptBlockLogging;
    private int _maxFileSizeMb;

    public SettingsViewModel(MainViewModel shell)
    {
        _shell = shell;
        SaveCommand = new AsyncCommand(SaveAsync, () => IsDirty && shell.IsOnline);
        ResetCommand = new RelayCommand(() => Apply(_original), () => IsDirty);
        TestProtectionCommand = new AsyncCommand(CreateTestFileAsync);
        OpenLogsCommand = new RelayCommand(() => OpenFolder(RempartPaths.Logs));
        OpenDataCommand = new RelayCommand(() => OpenFolder(RempartPaths.DataRoot));
        PreviewSoundCommand = new RelayCommand(p =>
        {
            if (Enum.TryParse<AlertSound>(p as string, out var sound))
            {
                AlertSounds.Preview(sound);
            }
        });
        UpdateSignaturesCommand = new AsyncCommand(UpdateSignaturesAsync, () => shell.IsConnected && !shell.Status.SignatureUpdateRunning);
        TrustHeldFileCommand = new AsyncCommand(p => DecideHeldFileAsync(p, trust: true), p => p is HeldFileRow && (shell.IsConnected || shell.DemoMode));
        ThreatHeldFileCommand = new AsyncCommand(p => DecideHeldFileAsync(p, trust: false), p => p is HeldFileRow && (shell.IsConnected || shell.DemoMode));
        RevokeTrustCommand = new AsyncCommand(RevokeTrustAsync, p => p is TrustedFileRow && (shell.IsConnected || shell.DemoMode));
        ClearMemoryCommand = new AsyncCommand(ClearMemoryAsync, () => shell.IsConnected || shell.DemoMode);
        shell.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(MainViewModel.Status) or nameof(MainViewModel.IsOnline))
            {
                OnPropertyChanged(nameof(SignatureSummary));
                OnPropertyChanged(nameof(SignatureUpdateText));
                OnPropertyChanged(nameof(SignatureUpdateRunning));
                OnPropertyChanged(nameof(AbuseChKeyText));
                OnPropertyChanged(nameof(RuleHoldText));
                OnPropertyChanged(nameof(HeldFiles));
                OnPropertyChanged(nameof(HasHeldFiles));
                OnPropertyChanged(nameof(TrustedFiles));
                OnPropertyChanged(nameof(HasTrustedFiles));
                OnPropertyChanged(nameof(MemoryText));
                OnPropertyChanged(nameof(VigilanceText));
                OnPropertyChanged(nameof(GuardianText));
                OnPropertyChanged(nameof(AdaptationText));
                CommandManager.InvalidateRequerySuggested();
            }
        };
        Apply(new AppSettings());
    }

    public ICommand UpdateSignaturesCommand { get; }

    /// <summary>Thèmes de l'interface (préférence de l'utilisateur, indépendante du service).</summary>
    public AppearanceViewModel Appearance { get; } = new();

    // ------------------------------------------------------------------ Signatures

    private string _abuseChKeyInput = "";

    /// <summary>Clé abuse.ch saisie par l'utilisateur (facultative) ; transmise au service puis effacée de l'interface.</summary>
    public string AbuseChKeyInput
    {
        get => _abuseChKeyInput;
        set => Set(ref _abuseChKeyInput, value);
    }

    public bool SignatureUpdateRunning => _shell.Status.SignatureUpdateRunning;

    public string SignatureSummary
    {
        get
        {
            var s = _shell.Status;
            if (!_shell.IsOnline)
            {
                return Loc.T("Service non connecté.");
            }

            string last = s.Stats.LastSignatureUpdateUtc is { } d
                ? d.ToLocalTime().ToString(Loc.IsEnglish ? "MM/dd/yyyy h:mm tt" : "dd/MM/yyyy HH:mm", Loc.Culture)
                : Loc.T("jamais (base livrée avec Rempart)");
            return Loc.F("{0:N0} règles YARA · {1:N0} empreintes · {2:N0} adresses IP malveillantes · dernière mise à jour : {3}",
                s.YaraRuleCount, s.SignatureCount, s.BlockedIpCount, last);
        }
    }

    public string SignatureUpdateText => _shell.Status.SignatureUpdateMessage ?? "";

    /// <summary>Bilan du contrôle local des règles téléchargées (promesse : rien n'est adopté sans être essayé sur ce PC).</summary>
    public string RuleHoldText
    {
        get
        {
            var h = _shell.Status.RuleHold;
            if (h.CheckedUtc is not { } when)
            {
                return Loc.T("Aucun paquet téléchargé n'a encore été contrôlé sur ce PC.");
            }

            string date = when.ToLocalTime().ToString(Loc.IsEnglish ? "MM/dd/yyyy h:mm tt" : "dd/MM/yyyy HH:mm", Loc.Culture);
            var parts = new List<string> { Loc.F("Dernier contrôle : {0}, {1:N0} fichiers de ce PC vérifiés.", date, h.FilesChecked) };
            if (!h.Complete)
            {
                parts.Add(Loc.T("Contrôle arrêté avant la fin (limite de durée ou de nombre de fichiers)."));
            }

            parts.Add(h.PendingCount == 0
                ? Loc.T("Aucune règle en observation.")
                : Loc.F("{0} fichier(s) attendent votre décision ; {1} règle(s) en observation : elles peuvent alerter, pas mettre en quarantaine.",
                    h.PendingCount, h.HeldRuleCount));
            if (h.TrustedCount > 0)
            {
                parts.Add(Loc.F("Fichiers approuvés pour une règle précise : {0}.", h.TrustedCount));
            }

            return string.Join(" ", parts);
        }
    }

    public IReadOnlyList<HeldFileRow> HeldFiles => _shell.Status.RuleHold.Pending.Select(f => new HeldFileRow(f)).ToList();

    public bool HasHeldFiles => _shell.Status.RuleHold.Pending.Count > 0;

    /// <summary>Fichiers approuvés (une ligne par fichier, ses règles dessous), les plus récents d'abord.</summary>
    public IReadOnlyList<TrustedFileRow> TrustedFiles => _shell.Status.RuleHold.Trusted
        .Where(t => t.Sha256.Length > 0)
        .GroupBy(t => t.Sha256, StringComparer.OrdinalIgnoreCase)
        .Select(g => new TrustedFileRow(g.ToList()))
        .ToList();

    public bool HasTrustedFiles => _shell.Status.RuleHold.Trusted.Count > 0;

    public ICommand TrustHeldFileCommand { get; }
    public ICommand ThreatHeldFileCommand { get; }
    public ICommand RevokeTrustCommand { get; }

    private async Task RevokeTrustAsync(object? parameter)
    {
        if (parameter is not TrustedFileRow row)
        {
            return;
        }

        if (_shell.DemoMode)
        {
            _shell.ShowToast("Mode démonstration", "La décision sur un fichier nécessite le service.", Severity.Low);
            return;
        }

        await _shell.Client.RequestAsync<StatusSnapshot>(IpcCommands.SignaturesHoldRevoke, new RuleHoldRevokeRequest(row.Path, row.Sha256));
        _shell.ShowToast("Réponse reprise", "Ce fichier attend de nouveau votre décision ; ses règles sont de nouveau en observation.", Severity.Low);
    }

    private async Task DecideHeldFileAsync(object? parameter, bool trust)
    {
        if (parameter is not HeldFileRow row)
        {
            return;
        }

        if (_shell.DemoMode)
        {
            _shell.ShowToast("Mode démonstration", "La décision sur un fichier nécessite le service.", Severity.Low);
            return;
        }

        await _shell.Client.RequestAsync<StatusSnapshot>(IpcCommands.SignaturesHoldDecide, new RuleHoldDecisionRequest(row.Path, row.Sha256, trust));
        _shell.ShowToast(trust ? "Fichier approuvé" : "Fichier mis en quarantaine",
            trust
                ? "Ces règles ne comptent plus pour ce fichier précis ; elles restent actives pour tous les autres."
                : "Le fichier est en quarantaine : vous pouvez le restaurer depuis la page Quarantaine.",
            Severity.Low);
    }

    public string AbuseChKeyText => Loc.T(_shell.Status.HasAbuseChKey
        ? "Clé abuse.ch enregistrée (chiffrée, lisible uniquement par le service) : les empreintes et les serveurs de virus récents sont inclus."
        : "Facultatif : avec une clé gratuite abuse.ch (auth.abuse.ch), les empreintes des virus récents et leurs serveurs sont ajoutés à chaque mise à jour.");

    private async Task UpdateSignaturesAsync()
    {
        if (_shell.DemoMode)
        {
            _shell.ShowToast("Mode démonstration", "La mise à jour des signatures nécessite le service.", Severity.Low);
            return;
        }

        string key = AbuseChKeyInput.Trim();
        await _shell.Client.RequestAsync<StatusSnapshot>(IpcCommands.SignaturesUpdate, new SignatureUpdateRequest(key.Length > 0 ? key : null));
        AbuseChKeyInput = "";
        _shell.ShowToast("Mise à jour lancée",
            "Téléchargement des listes publiques (GitHub, LOLDrivers, abuse.ch), puis contrôle des nouvelles règles sur ce PC. Aucune donnée de votre PC n'est envoyée.", Severity.Low);
    }

    public ICommand SaveCommand { get; }
    public ICommand ResetCommand { get; }
    public ICommand TestProtectionCommand { get; }
    public ICommand OpenLogsCommand { get; }
    public ICommand OpenDataCommand { get; }
    public ICommand PreviewSoundCommand { get; }

    public string UiVersion => Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion?.Split('+')[0] ?? "0.1.0";

    public bool IsDirty
    {
        get => _isDirty;
        private set
        {
            if (Set(ref _isDirty, value))
            {
                CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    public Sensitivity Sensitivity
    {
        get => _sensitivity;
        set
        {
            if (Set(ref _sensitivity, value))
            {
                OnPropertyChanged(nameof(SensitivityHelp));
                MarkDirty();
            }
        }
    }

    public string SensitivityHelp => Loc.T(Sensitivity switch
    {
        Sensitivity.High => "Élevée : détecte davantage de menaces inconnues. Quelques alertes supplémentaires possibles sur des outils peu courants.",
        Sensitivity.Maximum => "Maximale : vigilance extrême, idéale en cas de doute ou d'infection suspectée. Davantage de faux positifs.",
        _ => "Standard (recommandé) : excellent équilibre — aucun logiciel signé n'est bloqué sur simple soupçon."
    });

    public ResponseMode ResponseMode
    {
        get => _responseMode;
        set
        {
            if (Set(ref _responseMode, value))
            {
                MarkDirty();
            }
        }
    }

    public TransferPolicy ScriptDownloads
    {
        get => _scriptDownloads;
        set
        {
            if (Set(ref _scriptDownloads, value))
            {
                OnPropertyChanged(nameof(ScriptDownloadsHelp));
                MarkDirty();
            }
        }
    }

    public string ScriptDownloadsHelp => Loc.T(ScriptDownloads switch
    {
        TransferPolicy.Isolate => "Isoler : le téléchargement passe, mais tout programme ou script non signé qu'il dépose part aussitôt en quarantaine (restaurable en un clic).",
        TransferPolicy.Block => "Bloquer : l'outil qui télécharge est refusé, et un script PowerShell qui télécharge est mis en pause le temps de votre décision. Gênant si vous développez.",
        _ => "Surveiller (recommandé) : le téléchargement est noté, et le fichier est suivi pendant 24 h. S'il est lancé, Rempart le juge avec sévérité et peut vous demander votre avis."
    });

    public bool LaunchBlocking
    {
        get => _launchBlocking;
        set
        {
            if (Set(ref _launchBlocking, value))
            {
                MarkDirty();
            }
        }
    }

    /// <summary>Baisser la protection demande l'accord de Windows.</summary>
    public bool ConfirmWeakening
    {
        get => _confirmWeakening;
        set
        {
            if (Set(ref _confirmWeakening, value))
            {
                MarkDirty();
            }
        }
    }

    public bool CanaryFiles
    {
        get => _canaryFiles;
        set
        {
            if (Set(ref _canaryFiles, value))
            {
                MarkDirty();
            }
        }
    }

    public bool ScanArchives
    {
        get => _scanArchives;
        set
        {
            if (Set(ref _scanArchives, value))
            {
                MarkDirty();
            }
        }
    }

    public bool AttackStory
    {
        get => _attackStory;
        set
        {
            if (Set(ref _attackStory, value))
            {
                MarkDirty();
            }
        }
    }

    public bool ScriptBrain
    {
        get => _scriptBrain;
        set
        {
            if (Set(ref _scriptBrain, value))
            {
                MarkDirty();
            }
        }
    }

    public bool MemoryBrain
    {
        get => _memoryBrain;
        set
        {
            if (Set(ref _memoryBrain, value))
            {
                MarkDirty();
            }
        }
    }

    /// <summary>Ce que la mémoire du PC a appris, et depuis quand.</summary>
    public string MemoryText
    {
        get
        {
            var s = _shell.Status;
            if (!_shell.IsOnline || s.MemoryStartedUtc is not { } since)
            {
                return "";
            }

            string date = since.ToLocalTime().ToString(Loc.IsEnglish ? "MM/dd/yyyy" : "dd/MM/yyyy", Loc.Culture);
            int days = Math.Max(0, (int)(DateTime.UtcNow - since).TotalDays);
            return days < 7
                ? Loc.F("{0:N0} programmes habituels retenus depuis le {1} ; « jamais vu ici » comptera après 7 jours d'apprentissage.", s.MemoryProgramCount, date)
                : Loc.F("{0:N0} programmes habituels retenus depuis le {1}.", s.MemoryProgramCount, date);
        }
    }

    public ICommand ClearMemoryCommand { get; }

    public bool VigilanceBrain
    {
        get => _vigilanceBrain;
        set
        {
            if (Set(ref _vigilanceBrain, value))
            {
                MarkDirty();
            }
        }
    }

    /// <summary>Nombre de fichiers dont Vigilance retient la provenance.</summary>
    public string VigilanceText
    {
        get
        {
            var s = _shell.Status;
            if (!_shell.IsOnline || s.VigilanceFileCount is not { } count)
            {
                return "";
            }

            return count == 0
                ? Loc.T("Aucun fichier suivi pour l'instant : la provenance est retenue 7 jours.")
                : Loc.F("{0:N0} fichiers suivis depuis leur arrivée ; la provenance est retenue 7 jours.", count);
        }
    }

    public bool NetworkBrain
    {
        get => _networkBrain;
        set
        {
            if (Set(ref _networkBrain, value))
            {
                MarkDirty();
            }
        }
    }

    public bool NetworkBrainActs
    {
        get => _networkBrainActs;
        set
        {
            if (Set(ref _networkBrainActs, value))
            {
                MarkDirty();
            }
        }
    }

    /// <summary>Ce que le gardien du réseau suit en ce moment et ce qu'il a fait (ou aurait fait).</summary>
    public string GuardianText
    {
        get
        {
            if (!_shell.IsOnline || _shell.Status.Guardian is not { } g)
            {
                return "";
            }

            string date = g.StartedUtc.ToLocalTime().ToString(Loc.IsEnglish ? "MM/dd/yyyy" : "dd/MM/yyyy", Loc.Culture);
            return (g.Acts
                       ? Loc.F("Il agit · programmes mis en pause ou arrêtés : {0:N0}", g.Acted)
                       : Loc.F("Il observe depuis le {0} · programmes qu'il aurait mis en pause : {1:N0}", date, g.WouldHaveActed)) +
                   "\n" + Loc.F("Programmes inconnus suivis en ce moment : {0:N0}", g.Watched);
        }
    }

    public bool AdaptationBrain
    {
        get => _adaptationBrain;
        set
        {
            if (Set(ref _adaptationBrain, value))
            {
                MarkDirty();
            }
        }
    }

    /// <summary>Puissance du PC et rythme du moment, selon le cerveau « Adaptation ».</summary>
    public string AdaptationText
    {
        get
        {
            if (!_shell.IsOnline || _shell.Status.Adaptation is not { } a)
            {
                return "";
            }

            string power = Loc.T(a.Power switch { PcPower.Modeste => "PC modeste", PcPower.Courant => "PC courant", _ => "PC puissant" });
            string disk = a.Disk switch { DiskKind.Ssd => " · SSD", DiskKind.Mecanique => " · " + Loc.T("disque mécanique"), _ => "" };
            return Loc.F("{0} : {1} processeurs logiques · {2} Go de mémoire", power, a.Threads, Math.Max(1, (int)Math.Round(a.MemoryMB / 1024.0))) +
                   disk + "\n" + Loc.F("En ce moment · {0}", Loc.T(a.Reason));
        }
    }

    private async Task ClearMemoryAsync()
    {
        if (_shell.DemoMode)
        {
            _shell.ShowToast("Mode démonstration", "Effacer la mémoire nécessite le service.", Severity.Low);
            return;
        }

        await _shell.Client.RequestAsync<StatusSnapshot>(IpcCommands.MemoryClear, null);
        _shell.ShowToast("Mémoire du PC effacée", "Rempart réapprend à partir de maintenant ce qui est habituel sur ce PC.", Severity.Low);
    }

    public bool ProgramBrain
    {
        get => _programBrain;
        set
        {
            if (Set(ref _programBrain, value))
            {
                MarkDirty();
            }
        }
    }

    public bool ScanRemovableDrives
    {
        get => _scanRemovable;
        set
        {
            if (Set(ref _scanRemovable, value))
            {
                MarkDirty();
            }
        }
    }

    public bool AutoBlockNetworkOnThreat
    {
        get => _autoBlockNetwork;
        set
        {
            if (Set(ref _autoBlockNetwork, value))
            {
                MarkDirty();
            }
        }
    }

    public bool Notifications
    {
        get => _notifications;
        set
        {
            if (Set(ref _notifications, value))
            {
                MarkDirty();
            }
        }
    }

    public bool PowerShellScriptBlockLogging
    {
        get => _scriptBlockLogging;
        set
        {
            if (Set(ref _scriptBlockLogging, value))
            {
                MarkDirty();
            }
        }
    }

    public int MaxFileSizeMB
    {
        get => _maxFileSizeMb;
        set
        {
            if (Set(ref _maxFileSizeMb, value))
            {
                MarkDirty();
            }
        }
    }

    /// <summary>Langue de l'interface (« fr », « en ») : appliquée immédiatement, mémorisée pour l'utilisateur.</summary>
    public string Language
    {
        get => Loc.Language;
        set
        {
            if (value is null || value == Loc.Language)
            {
                return;
            }

            Loc.SetLanguage(value);
            OnPropertyChanged();
        }
    }

    /// <summary>Signaux sonores (menace bloquée, attaque, décision, fin d'analyse) : réglage de l'utilisateur, appliqué tout de suite.</summary>
    public bool SoundsEnabled
    {
        get => AlertSounds.Enabled;
        set
        {
            if (value == AlertSounds.Enabled)
            {
                return;
            }

            AlertSounds.Enabled = value;
            OnPropertyChanged();
        }
    }

    /// <summary>Volume des signaux (« low », « normal », « high ») ; un changement fait entendre le nouveau niveau.</summary>
    public string SoundVolume
    {
        get => AlertSounds.Volume;
        set
        {
            if (value is null || value == AlertSounds.Volume)
            {
                return;
            }

            AlertSounds.Volume = value;
            OnPropertyChanged();
            AlertSounds.Preview(AlertSound.Blocked);
        }
    }

    /// <summary>Démarrage automatique de l'interface (zone de notification) à l'ouverture de session.</summary>
    public bool StartWithWindows
    {
        get
        {
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(RunKey);
                return key?.GetValue("Rempart") is string;
            }
            catch
            {
                return false;
            }
        }
        set
        {
            try
            {
                using var key = Registry.CurrentUser.CreateSubKey(RunKey, writable: true);
                if (value)
                {
                    string exe = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "Rempart.exe");
                    key.SetValue("Rempart", $"\"{exe}\" --tray");
                }
                else
                {
                    key.DeleteValue("Rempart", false);
                }
            }
            catch (Exception ex)
            {
                _shell.ShowToast("Réglage non appliqué", ex.Message, Severity.Medium);
            }

            OnPropertyChanged();
        }
    }

    private void MarkDirty()
    {
        if (!_loading)
        {
            IsDirty = true;
        }
    }

    public async Task LoadAsync()
    {
        if (!_shell.IsConnected)
        {
            return;
        }

        var settings = await _shell.Client.RequestAsync<AppSettings>(IpcCommands.SettingsGet);
        if (settings is not null && !IsDirty)
        {
            Apply(settings);
        }
    }

    public void Apply(AppSettings settings)
    {
        _loading = true;
        try
        {
            _original = settings.Clone();
            Sensitivity = settings.Sensitivity;
            ResponseMode = settings.ResponseMode;
            ScriptDownloads = settings.ScriptDownloads;
            LaunchBlocking = settings.LaunchBlocking;
            CanaryFiles = settings.CanaryFiles;
            ConfirmWeakening = settings.ConfirmWeakening;
            ScanArchives = settings.ScanArchives;
            ProgramBrain = settings.ProgramBrain;
            AttackStory = settings.AttackStory;
            ScriptBrain = settings.ScriptBrain;
            MemoryBrain = settings.MemoryBrain;
            VigilanceBrain = settings.VigilanceBrain;
            NetworkBrain = settings.NetworkBrain;
            NetworkBrainActs = settings.NetworkBrainActs;
            AdaptationBrain = settings.AdaptationBrain;
            ScanRemovableDrives = settings.ScanRemovableDrives;
            AutoBlockNetworkOnThreat = settings.AutoBlockNetworkOnThreat;
            Notifications = settings.Notifications;
            _shell.DesktopNotificationsEnabled = settings.Notifications;
            PowerShellScriptBlockLogging = settings.PowerShellScriptBlockLogging;
            MaxFileSizeMB = settings.MaxFileSizeMB;
            IsDirty = false;
        }
        finally
        {
            _loading = false;
        }
    }

    private async Task SaveAsync()
    {
        var settings = _original.Clone();
        settings.Sensitivity = Sensitivity;
        settings.ResponseMode = ResponseMode;
        settings.ScriptDownloads = ScriptDownloads;
        settings.LaunchBlocking = LaunchBlocking;
        settings.CanaryFiles = CanaryFiles;
        settings.ConfirmWeakening = ConfirmWeakening;
        settings.ScanArchives = ScanArchives;
        settings.ProgramBrain = ProgramBrain;
        settings.AttackStory = AttackStory;
        settings.ScriptBrain = ScriptBrain;
        settings.MemoryBrain = MemoryBrain;
        settings.VigilanceBrain = VigilanceBrain;
        settings.NetworkBrain = NetworkBrain;
        settings.NetworkBrainActs = NetworkBrainActs;
        settings.AdaptationBrain = AdaptationBrain;
        settings.ScanRemovableDrives = ScanRemovableDrives;
        settings.AutoBlockNetworkOnThreat = AutoBlockNetworkOnThreat;
        settings.Notifications = Notifications;
        settings.PowerShellScriptBlockLogging = PowerShellScriptBlockLogging;
        settings.MaxFileSizeMB = MaxFileSizeMB;

        if (settings.ResponseMode == ResponseMode.AuditOnly && _original.ResponseMode != ResponseMode.AuditOnly &&
            !await _shell.ConfirmAsync("Passer en surveillance seule ?",
                "Rempart signalera les menaces mais ne bloquera plus rien. Utilisez ce mode temporairement, pour vérifier l'absence de faux positifs.",
                "Confirmer"))
        {
            return;
        }

        if (_shell.DemoMode)
        {
            Apply(settings);
            return;
        }

        var saved = await _shell.Client.RequestAsync<AppSettings>(IpcCommands.SettingsSet, settings);
        Apply(saved ?? settings);
        _shell.ShowToast("Paramètres enregistrés", "Les boucliers ont été mis à jour.", Severity.Low);
    }

    // ------------------------------------------------------------------ Test de la protection

    private static readonly Guid DownloadsFolderId = new("374DE290-123F-4565-9164-39C4925E467B");

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SHGetKnownFolderPath([MarshalAs(UnmanagedType.LPStruct)] Guid rfid, uint dwFlags, IntPtr hToken, out string pszPath);

    private static string DownloadsFolder()
    {
        try
        {
            if (SHGetKnownFolderPath(DownloadsFolderId, 0, IntPtr.Zero, out string path) == 0 && Directory.Exists(path))
            {
                return path;
            }
        }
        catch
        {
            // repli ci-dessous
        }

        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
    }

    /// <summary>Dépose un fichier de test inoffensif dans Téléchargements : la protection temps réel doit le neutraliser.</summary>
    private async Task CreateTestFileAsync()
    {
        if (!_shell.IsOnline)
        {
            _shell.ShowToast("Service non connecté", "Démarrez le service de protection avant de lancer le test.", Severity.Medium);
            return;
        }

        string folder = DownloadsFolder();
        string path = Path.Combine(folder, $"rempart-test-{DateTime.Now:HHmmss}.txt");
        // Construit à l'exécution : ce binaire ne contient jamais la signature de test d'un seul tenant.
        string content = string.Join("-", "REMPART", "ANTIVIRUS", "TEST", "FILE", "7F3A9C") + Environment.NewLine +
                         "Fichier de test inoffensif généré par Rempart. Il doit être mis en quarantaine automatiquement." + Environment.NewLine;
        await File.WriteAllTextAsync(path, content, Encoding.UTF8);
        _shell.ShowToast("Fichier test créé", Loc.F("{0} vient d'être déposé dans Téléchargements. Rempart doit le neutraliser en quelques secondes.", Path.GetFileName(path)), Severity.Low);
    }

    private void OpenFolder(string path)
    {
        try
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{path}\"") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            _shell.ShowToast("Ouverture impossible", ex.Message, Severity.Medium);
        }
    }
}

/// <summary>Une règle téléchargée, avec ce qu'elle recherche selon sa propre description (texte de son auteur, non traduit).</summary>
public sealed record DownloadedRuleLine(string Name, string Description)
{
    public bool HasDescription => Description.Length > 0;

    public static DownloadedRuleLine Of(string ruleId, string? description) =>
        new(ruleId.StartsWith("YARA.", StringComparison.Ordinal) ? ruleId[5..] : ruleId, description ?? "");
}

/// <summary>Un fichier qui n'alerte qu'avec des règles téléchargées en observation.</summary>
public sealed class HeldFileRow
{
    public HeldFileRow(Rempart.Core.Engine.HeldFile f)
    {
        Path = f.Path;
        Sha256 = f.Sha256;
        Name = System.IO.Path.GetFileName(f.Path);
        Folder = System.IO.Path.GetDirectoryName(f.Path) ?? "";
        Rules = f.Rules.Select(r => DownloadedRuleLine.Of(r, f.Descriptions.GetValueOrDefault(r))).ToList();
        ScoreText = Loc.F("Score : {0} avant, {1} avec les nouvelles règles", f.ScoreBefore, f.ScoreAfter);
    }

    public string Path { get; }
    public string Sha256 { get; }
    public string Name { get; }
    public string Folder { get; }
    public IReadOnlyList<DownloadedRuleLine> Rules { get; }
    public string ScoreText { get; }
}

/// <summary>Un fichier approuvé pour une ou plusieurs règles précises : la réponse peut être reprise.</summary>
public sealed class TrustedFileRow
{
    public TrustedFileRow(IReadOnlyList<Rempart.Core.Engine.TrustedRuleFile> pairs)
    {
        var first = pairs[0];
        Path = first.Path;
        Sha256 = first.Sha256;
        Name = System.IO.Path.GetFileName(first.Path);
        Folder = System.IO.Path.GetDirectoryName(first.Path) ?? "";
        Rules = pairs.Select(p => DownloadedRuleLine.Of(p.Rule, p.Description)).ToList();
        DateTime added = pairs.Max(p => p.AddedUtc).ToLocalTime();
        DateText = Loc.F("Approuvé le {0}", added.ToString(Loc.IsEnglish ? "MM/dd/yyyy h:mm tt" : "dd/MM/yyyy HH:mm", Loc.Culture));
    }

    public string Path { get; }
    public string Sha256 { get; }
    public string Name { get; }
    public string Folder { get; }
    public IReadOnlyList<DownloadedRuleLine> Rules { get; }
    public string DateText { get; }
}
