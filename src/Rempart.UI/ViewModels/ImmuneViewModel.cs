using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Threading;
using Microsoft.Win32;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;

namespace Rempart.UI.ViewModels;

/// <summary>Une menace mémorisée, présentée simplement (nom du fichier, famille, dernière rencontre), dépliable.</summary>
public sealed class SouvenirRow : ObservableObject
{
    private readonly Action<SouvenirRow, bool>? _expanded;
    private bool _isExpanded;

    public SouvenirRow(ImmuneSouvenirSummary s, Action<SouvenirRow, bool>? expanded = null, bool isExpanded = false)
    {
        S = s;
        _expanded = expanded;
        _isExpanded = isExpanded;
        Glyph = ImmuneCatalog.Ganglions.FirstOrDefault(x => x.Id == s.Ganglion).Glyph ?? "\uE946";
        Title = ImmuneViewModel.TitleOf(s);
        Family = ImmuneViewModel.FamilyOf(s);
    }

    /// <summary>Carte dépliée (une seule à la fois) : la page charge alors son souvenir complet.</summary>
    public bool IsExpanded
    {
        get => _isExpanded;
        set
        {
            if (Set(ref _isExpanded, value))
            {
                _expanded?.Invoke(this, value);
            }
        }
    }

    internal void Collapse()
    {
        if (_isExpanded)
        {
            _isExpanded = false;
            OnPropertyChanged(nameof(IsExpanded));
        }
    }

    public bool IsYours => S.Ganglion == "vaccins" || S.Source == "Vous";
    public bool HasHits => S.Hits > 0;
    public DateTime FirstSeenUtc => S.FirstSeenUtc;
    public string HitsText => S.Hits switch { 0 => "Pas encore revue", 1 => "Reconnue 1 fois", _ => $"Reconnue {S.Hits} fois" };
    public string LearnedText => "Retenue le " + DateTime.SpecifyKind(S.FirstSeenUtc, DateTimeKind.Utc).ToLocalTime().ToString("d MMM yyyy", Loc.Culture);
    public string OriginText => ImmuneViewModel.SourceLabel(S.Source);
    public string KindsText => string.IsNullOrWhiteSpace(S.Kinds) ? "—" : S.Kinds;
    public string Line => $"{LearnedText} · {OriginText}";

    public ImmuneSouvenirSummary S { get; }
    public string Id => S.Id;
    public string Name => S.Name;
    public string Title { get; }
    public string Family { get; }
    public string Glyph { get; }
    public bool Pinned => S.Pinned;
    public bool IsVariant => S.IsVariant;
    public bool Sleeping => S.Stage == "Endormi";
    public int Hits => S.Hits;
    public int Encounters => S.Encounters;
    public int Score => S.Score;
    public DateTime LastSeenUtc => S.LastSeenUtc;
    public string Subtitle => Loc.F("{0} · vue {1}", Loc.T(Family), TimeAgoConverter.Format(S.LastSeenUtc));
}

/// <summary>Une signature (détails techniques), avec son interrupteur.</summary>
public sealed class AntibodyRow : ObservableObject
{
    private readonly Func<AntibodyRow, bool, Task> _toggle;
    private bool _enabled;

    public AntibodyRow(AntibodyView view, Func<AntibodyRow, bool, Task> toggle)
    {
        View = view;
        _toggle = toggle;
        _enabled = view.State == AntibodyState.Actif;
    }

    public AntibodyView View { get; }
    public string Id => View.Id;
    public string KindName => View.KindName;
    public bool CanToggle => View.State is AntibodyState.Actif or AntibodyState.Endormi;

    public bool Enabled
    {
        get => _enabled;
        set
        {
            if (Set(ref _enabled, value))
            {
                _ = _toggle(this, value);
            }
        }
    }

    public void Revert(bool value)
    {
        _enabled = value;
        OnPropertyChanged(nameof(Enabled));
    }

    public string StateText => View.State switch
    {
        AntibodyState.Actif => "Active",
        AntibodyState.Candidat => "En observation",
        AntibodyState.Elimine => "Écartée",
        _ => "En pause"
    };

    public string Detail => View.State == AntibodyState.Elimine && View.RejectReason is { } why
        ? why
        : View.Hits == 0 ? "Jamais déclenchée" : $"A reconnu {View.Hits} fichier{(View.Hits > 1 ? "s" : "")}, la dernière fois {TimeAgoConverter.Format(View.LastHitUtc)}";
}

/// <summary>Option d'une liste déroulante (valeur + libellé).</summary>
/// <summary>Choix d'une liste : le libellé (français) est traduit à l'affichage.</summary>
public sealed record Pick<T>(T Value, string Source)
{
    public string Label => Loc.T(Source);
}

/// <summary>Type de menace qu'on peut apprendre à Rempart.</summary>
public sealed record VaccineMode(string Id, string Name, string Glyph, string Description, string Placeholder, AntibodyKind Kind, bool FromFile);

/// <summary>Une exception (fichier sain que la mémoire ne doit jamais viser).</summary>
public sealed record ToleranceRow(ImmuneTolerance T)
{
    public string Title => T.Path is { Length: > 0 } p ? Path.GetFileName(p) is { Length: > 0 } n ? n : p : "Empreinte " + (T.Sha256 ?? "")[..Math.Min(16, T.Sha256?.Length ?? 0)] + "…";
    public string Meta => $"{(T.Path ?? T.Sha256)} · {(string.IsNullOrWhiteSpace(T.Reason) ? "" : T.Reason + " · ")}{TimeAgoConverter.Format(T.CreatedUtc)}";
}

/// <summary>
/// Page « Immunité » : Rempart se souvient de chaque menace bloquée et reconnaît ensuite ses copies et ses variantes.
/// Trois onglets (Mémoire, Apprendre une menace, Exceptions) et des fenêtres pour les réglages, les détails techniques et la vérification d'un fichier.
/// </summary>
public sealed class ImmuneViewModel : ObservableObject
{
    private readonly MainViewModel _shell;
    private readonly DispatcherTimer _poll;
    private readonly DispatcherTimer _save;
    private ImmuneStatus _status = new();
    private ImmuneSettings _s = new();
    private bool _loading;
    private bool _loaded;
    private string _tab = "memory";
    private string _sheet = "";
    private string _search = "";
    private SouvenirRow? _selected;
    private ImmuneSouvenirDetail? _detail;
    private VaccineMode _vaccine;
    private string _vaccineValue = "";
    private string _vaccineName = "";
    private string? _vaccineMessage;
    private bool _vaccineOk;
    private ImmuneTestResult? _test;
    private bool _testing;
    private string _tolerancePath = "";
    private string _toleranceReason = "";
    private int _lastSouvenirs = -1;
    private int _lastRecognitions = -1;
    private DateTime _lastListUtc;
    private string _filter = "all";
    private string _sort = "recent";

    public ImmuneViewModel(MainViewModel shell)
    {
        _shell = shell;
        SouvenirsView = CollectionViewSource.GetDefaultView(Souvenirs);
        SouvenirsView.Filter = o => o is SouvenirRow r && Matches(r);
        ApplySort();
        HistoryView = new ListCollectionView(History);
        HistoryView.SortDescriptions.Add(new SortDescription(nameof(HistoryEvent.WhenUtc), ListSortDirection.Descending));
        HistoryView.GroupDescriptions.Add(new PropertyGroupDescription(nameof(HistoryEvent.DayGroup)));

        VaccineModes = new List<VaccineMode>
        {
            new("file", "Un fichier", "\uE8E5", "Choisissez un fichier que vous savez dangereux : Rempart en tire des signatures et reconnaîtra aussi ses variantes.",
                @"C:\Users\Vous\Downloads\fichier-dangereux.exe", AntibodyKind.Epitopes, true),
            new("hash", "Une empreinte", "\uE8D7", "L'empreinte SHA-256 d'une menace (publiée par un bulletin de sécurité) : ce fichier exact sera bloqué.",
                "64 caractères (0-9, a-f)", AntibodyKind.Empreinte, false),
            new("motif", "Un texte", "\uE8D2", "Un texte caractéristique, par exemple une demande de rançon. Pour les experts : des octets entre accolades, { 4D 5A 90 ?? 03 }.",
                "Vos fichiers ont été chiffrés", AntibodyKind.Motif, false),
            new("command", "Une commande", "\uE756", "Une ligne de commande d'attaque : relancée avec une autre adresse ou un autre fichier, elle sera reconnue.",
                "powershell -nop -w hidden -enc …", AntibodyKind.Commande, false),
            new("network", "Une adresse", "\uE774", "Une adresse IP ou un nom de domaine dangereux : le pare-feu le coupe et tout programme qui l'appelle est signalé.",
                "203.0.113.7   ou   exemple-malveillant.com", AntibodyKind.Reseau, false),
            new("yara", "Une règle YARA", "\uE943", "Pour les experts : une règle YARA complète, vérifiée avant d'être acceptée.",
                "rule MaRegle { strings: $a = \"…\" condition: $a }", AntibodyKind.Yara, false)
        };
        _vaccine = VaccineModes[0];

        _poll = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _poll.Tick += async (_, _) => await PollAsync();
        _save = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(600) };
        _save.Tick += async (_, _) =>
        {
            _save.Stop();
            await SaveAsync();
        };

        LearnSelfCommand = new AsyncCommand(LearnSelfAsync, () => shell.IsOnline || shell.DemoMode);
        HuntCommand = new AsyncCommand(HuntAsync, () => shell.IsOnline || shell.DemoMode);
        StopWorkCommand = new AsyncCommand(StopWorkAsync, () => Worker is not null);
        TestFileCommand = new AsyncCommand(TestFileAsync, () => (shell.IsOnline || shell.DemoMode) && !_testing);
        BrowseVaccineCommand = new RelayCommand(BrowseVaccine);
        VaccinateCommand = new AsyncCommand(VaccinateAsync, () => (shell.IsOnline || shell.DemoMode) && !string.IsNullOrWhiteSpace(VaccineValue));
        BrowseToleranceCommand = new RelayCommand(BrowseTolerance);
        AddToleranceCommand = new AsyncCommand(AddToleranceAsync, () => (shell.IsOnline || shell.DemoMode) && !string.IsNullOrWhiteSpace(TolerancePath));
        RemoveToleranceCommand = new AsyncCommand(RemoveToleranceAsync);
        OpenSouvenirCommand = new AsyncCommand(p => OpenSouvenirAsync(p as string));
        SleepCommand = new AsyncCommand(SleepAsync, () => Detail is not null);
        WakeCommand = new AsyncCommand(WakeAsync, () => Detail is not null);
        ForgetCommand = new AsyncCommand(ForgetAsync, () => Detail is not null);
        OpenSampleCommand = new RelayCommand(OpenSample, () => Detail?.Summary.SamplePath is { } p && (File.Exists(p) || Directory.Exists(Path.GetDirectoryName(p))));
        CopyHashCommand = new RelayCommand(() =>
        {
            if (Detail?.Summary.Sha256 is { } h)
            {
                Clipboard.SetText(h);
                _shell.ShowToast("Empreinte copiée", h, Severity.Low);
            }
        }, () => Detail?.Summary.Sha256 is not null);
        ResetSettingsCommand = new AsyncCommand(ResetSettingsAsync);
        OpenTabCommand = new RelayCommand(p => Tab = p as string ?? "memory");
        OpenSettingsCommand = new RelayCommand(() => Sheet = "settings");
        OpenTechCommand = new RelayCommand(() => Sheet = "tech", () => Detail is not null);
        CloseSheetCommand = new RelayCommand(() => Sheet = "");
    }

    // ------------------------------------------------------------------ Collections et commandes

    public ObservableCollection<SouvenirRow> Souvenirs { get; } = new();
    public ICollectionView SouvenirsView { get; }
    public ObservableCollection<AntibodyRow> Antibodies { get; } = new();
    public ObservableCollection<SouvenirRow> Variants { get; } = new();
    public ObservableCollection<ToleranceRow> Tolerances { get; } = new();
    public IReadOnlyList<VaccineMode> VaccineModes { get; }

    public IReadOnlyList<Pick<int>> RetentionChoices { get; } = new[]
    {
        new Pick<int>(0, "Pour toujours (recommandé)"), new Pick<int>(90, "3 mois sans la revoir"), new Pick<int>(365, "1 an sans la revoir"),
        new Pick<int>(730, "2 ans sans la revoir")
    };

    public IReadOnlyList<Pick<int>> CapacityChoices { get; } = new[]
    {
        new Pick<int>(1000, "1 000 menaces"), new Pick<int>(5000, "5 000 menaces (recommandé)"), new Pick<int>(10000, "10 000 menaces"),
        new Pick<int>(20000, "20 000 menaces"), new Pick<int>(50000, "50 000 menaces")
    };

    public ICommand LearnSelfCommand { get; }
    public ICommand HuntCommand { get; }
    public ICommand StopWorkCommand { get; }
    public ICommand TestFileCommand { get; }
    public ICommand BrowseVaccineCommand { get; }
    public ICommand VaccinateCommand { get; }
    public ICommand BrowseToleranceCommand { get; }
    public ICommand AddToleranceCommand { get; }
    public ICommand RemoveToleranceCommand { get; }
    public ICommand OpenSouvenirCommand { get; }
    public ICommand SleepCommand { get; }
    public ICommand WakeCommand { get; }
    public ICommand ForgetCommand { get; }
    public ICommand OpenSampleCommand { get; }
    public ICommand CopyHashCommand { get; }
    public ICommand ResetSettingsCommand { get; }
    public ICommand OpenTabCommand { get; }
    public ICommand OpenSettingsCommand { get; }
    public ICommand OpenTechCommand { get; }
    public ICommand CloseSheetCommand { get; }

    /// <summary>memory, history, stats, learn, exceptions ou guide (les anciens noms « vaccine » et « tolerance » restent acceptés).</summary>
    public string Tab
    {
        get => _tab;
        set
        {
            string tab = value switch
            {
                "learn" or "vaccine" => "learn",
                "exceptions" or "tolerance" => "exceptions",
                "history" or "stats" or "guide" => value,
                _ => "memory"
            };
            if (Set(ref _tab, tab))
            {
                if (tab == "memory" && Selected is null)
                {
                    Selected = SouvenirsView.Cast<SouvenirRow>().FirstOrDefault();
                }

                if (tab == "exceptions")
                {
                    _ = LoadTolerancesAsync();
                }
            }
        }
    }

    /// <summary>Fenêtre ouverte par-dessus la page : settings, tech, test (vide = aucune).</summary>
    public string Sheet
    {
        get => _sheet;
        set
        {
            if (Set(ref _sheet, value ?? ""))
            {
                OnPropertyChanged(nameof(IsSheetOpen));
            }
        }
    }

    public bool IsSheetOpen => _sheet.Length > 0;

    // ------------------------------------------------------------------ Présentation simple d'une menace

    /// <summary>Le nom que l'on montre : le fichier quand on le connaît, sinon le nom de la menace sans son préfixe technique.</summary>
    internal static string TitleOf(ImmuneSouvenirSummary s)
    {
        if (!string.IsNullOrEmpty(s.SamplePath) && Path.GetFileName(s.SamplePath) is { Length: > 0 } file)
        {
            return file;
        }

        string n = s.Name;
        foreach (string prefix in new[] { "Vaccin · ", "Variante · " })
        {
            if (n.StartsWith(prefix, StringComparison.Ordinal))
            {
                n = n[prefix.Length..];
            }
        }

        // « Rempart:Script/PowerShell.Downloader » → « PowerShell Downloader » : sans le jargon de classement.
        if (n.Contains(':') && !n.Contains(' '))
        {
            int slash = n.LastIndexOf('/');
            string core = slash >= 0 ? n[(slash + 1)..] : n[(n.IndexOf(':') + 1)..];
            core = System.Text.RegularExpressions.Regex.Replace(core.Replace('.', ' ').Replace('_', ' '), "(?<=[a-z])(?=[A-Z])", " ")
                .Replace("Power Shell", "PowerShell").Replace("Java Script", "JavaScript").Replace("Office Macro", "macro Office");
            if (core.Trim().Length > 0)
            {
                n = core.Trim();
            }
        }

        return n;
    }

    internal static string FamilyOf(ImmuneSouvenirSummary s)
    {
        if (s.Ganglion == "vaccins" || s.Source == "Vous")
        {
            return "Ajoutée par vous";
        }

        string family = ThreatExplainer.Explain(s.Name).Family;
        return family.Length > 0 ? family : "Menace";
    }

    internal static string SourceLabel(string source) => SourceText(source);

    private static string SourceText(string source) => source switch
    {
        "Quarantaine" => "Mise en quarantaine",
        "Vous" => "Ajoutée par vous",
        "" => "—",
        _ => AgentCatalog.DisplayName(source) switch
        {
            "Lymphocyte T" => "Recherche de variantes",
            { } n when n != source => "Rempart",
            _ => source
        }
    };

    // ------------------------------------------------------------------ État

    public bool Enabled { get => _s.Enabled; set => Change(_s.Enabled, value, v => _s.Enabled = v); }

    public string StateTitle => !_shell.IsOnline && !_shell.DemoMode ? "Service arrêté"
        : !_s.Enabled ? "Mémoire désactivée"
        : _status.Souvenirs == 0 ? "Mémoire prête"
        : "Mémoire active";

    public string StateText => !_s.Enabled
        ? "Rempart ne retient plus les menaces qu'il bloque."
        : _status.Souvenirs == 0
            ? "Chaque menace bloquée sera retenue : ses copies et ses variantes seront reconnues ensuite."
            : Loc.Plural(_status.Souvenirs, "{0:N0} menace en mémoire", "{0:N0} menaces en mémoire") + " · " +
              Loc.Plural(_status.Recognitions, "reconnue {0:N0} fois", "reconnues {0:N0} fois") +
              (_status.Variants > 0 ? " · " + Loc.Plural(_status.Variants, "{0:N0} variante démasquée", "{0:N0} variantes démasquées") : "");

    public bool Vigilant => _s.Enabled && _status.Inflammation > 0;
    public string VigilanceText => _status.InflammationText;

    public bool NeedsSelf => _s.Enabled && _s.NegativeSelection && !_status.SelfReady && Worker?.Id != "thymos";

    public string SelfText => _status.SelfReady
        ? $"Fichiers sains appris : {_status.SelfFiles:N0} ({TimeAgoConverter.Format(_status.SelfBuiltUtc)})."
        : "Vos fichiers sains n'ont pas encore été appris.";

    /// <summary>Le programme de l'immunité qui travaille en ce moment (null si aucun).</summary>
    public AgentInfo? Worker => _status.Agents.FirstOrDefault(a => a.Working);

    public bool IsWorking => Worker is not null;

    public string WorkTitle => Worker?.Id switch
    {
        "dendra" => "Analyse d'une nouvelle menace…",
        "plasma" => "Création des signatures…",
        "thymos" => "Apprentissage de vos fichiers sains…",
        "nemesis" => "Recherche de variantes sur le PC…",
        "phagos" => "Nettoyage des traces d'une infection…",
        null => "",
        _ => "Travail en cours…"
    };

    public string WorkDetail => Worker?.Activity ?? "";
    public double WorkPercent => Worker is { Progress: >= 0 } w ? Math.Clamp(w.Progress * 100, 0, 100) : 0;
    public bool WorkIndeterminate => Worker is { Progress: < 0 };

    private void Apply(ImmuneStatus status)
    {
        _status = status;
        foreach (string p in new[]
                 {
                     nameof(StateTitle), nameof(StateText), nameof(Vigilant), nameof(VigilanceText), nameof(NeedsSelf), nameof(SelfText), nameof(Worker), nameof(IsWorking),
                     nameof(WorkTitle), nameof(WorkDetail), nameof(WorkPercent), nameof(WorkIndeterminate), nameof(MemoryCountText), nameof(StatSouvenirs),
                     nameof(StatRecognitions), nameof(StatToday), nameof(StatVariants), nameof(StatActive), nameof(StatEliminated), nameof(StatSelfFiles),
                     nameof(StatBlocked), nameof(StatTolerances)
                 })
        {
            OnPropertyChanged(p);
        }

        CommandManager.InvalidateRequerySuggested();
    }

    // ------------------------------------------------------------------ Activation et rafraîchissement

    public async Task ActivateAsync()
    {
        if (_shell.DemoMode)
        {
            if (!_loaded)
            {
                var demo = DemoStatus();
                LoadSettings(demo.Settings);
                Apply(demo);
                SetSouvenirs(DemoSouvenirs());
                if (SouvenirsView.Cast<SouvenirRow>().FirstOrDefault() is { } first)
                {
                    Expand(first);
                }
                SetTolerances(new List<ImmuneTolerance>
                {
                    new() { Path = @"D:\Outils\MonScriptMaison.ps1", Reason = "Script écrit par moi", CreatedUtc = DateTime.UtcNow.AddDays(-6) }
                });
                _loaded = true;
            }

            return;
        }

        if (!_shell.IsConnected)
        {
            return;
        }

        await RefreshAllAsync();
        _poll.Start();
    }

    private async Task RefreshAllAsync()
    {
        if (_shell.DemoMode || !_shell.IsConnected)
        {
            return;
        }

        if (await _shell.Client.RequestAsync<ImmuneStatus>(IpcCommands.ImmuneStatus) is { } status)
        {
            if (!_save.IsEnabled)
            {
                LoadSettings(status.Settings);
            }

            Apply(status);
            _loaded = true;
        }

        await LoadSouvenirsAsync();
        if (Tab == "exceptions")
        {
            await LoadTolerancesAsync();
        }
    }

    private async Task PollAsync()
    {
        if (_shell.CurrentPageKey != "immune" || !_shell.IsConnected)
        {
            _poll.Stop();
            return;
        }

        try
        {
            if (await _shell.Client.RequestAsync<ImmuneStatus>(IpcCommands.ImmuneStatus) is { } status)
            {
                Apply(status);
                if (status.Souvenirs != _lastSouvenirs || status.Recognitions != _lastRecognitions || DateTime.UtcNow - _lastListUtc > TimeSpan.FromSeconds(20))
                {
                    await LoadSouvenirsAsync();
                }
            }
        }
        catch
        {
            // prochain essai dans 2 secondes
        }
    }

    private async Task LoadSouvenirsAsync()
    {
        var list = await _shell.Client.RequestAsync<List<ImmuneSouvenirSummary>>(IpcCommands.ImmuneList) ?? new List<ImmuneSouvenirSummary>();
        _lastSouvenirs = _status.Souvenirs;
        _lastRecognitions = _status.Recognitions;
        _lastListUtc = DateTime.UtcNow;
        SetSouvenirs(list);
    }

    private void SetSouvenirs(IEnumerable<ImmuneSouvenirSummary> list)
    {
        string? keep = Selected?.Id;
        string? open = Souvenirs.FirstOrDefault(r => r.IsExpanded)?.Id;
        var rows = list.Select(s => new SouvenirRow(s, OnRowExpanded, s.Id == open)).ToList();
        string newKey = string.Join("|", rows.Select(r => $"{r.Id}:{r.S.LastSeenUtc.Ticks}:{r.Hits}:{r.Pinned}:{r.S.Stage}:{r.Name}:{r.S.ActiveAntibodies}"));
        string oldKey = string.Join("|", Souvenirs.Select(r => $"{r.Id}:{r.S.LastSeenUtc.Ticks}:{r.Hits}:{r.Pinned}:{r.S.Stage}:{r.Name}:{r.S.ActiveAntibodies}"));
        if (newKey == oldKey)
        {
            return;
        }

        Souvenirs.Clear();
        foreach (var r in rows)
        {
            Souvenirs.Add(r);
        }

        RaiseList();
        BuildHistory();
        BuildStats();
        var again = keep is null ? null : Souvenirs.FirstOrDefault(r => r.Id == keep);
        if (again is not null)
        {
            _selected = again;
            OnPropertyChanged(nameof(Selected));
        }
        else
        {
            Selected = SouvenirsView.Cast<SouvenirRow>().FirstOrDefault();
        }
    }

    // ------------------------------------------------------------------ Liste

    public string Search
    {
        get => _search;
        set
        {
            if (Set(ref _search, value))
            {
                SouvenirsView.Refresh();
                RaiseList();
            }
        }
    }

    public bool HasSouvenirs => Souvenirs.Count > 0;
    public bool NoMatch => Souvenirs.Count > 0 && !SouvenirsView.Cast<object>().Any();
    public string MemoryCountText => _status.Souvenirs > 0 ? $"Souvenirs ({_status.Souvenirs:N0})" : $"Souvenirs ({Souvenirs.Count})";
    public int ActiveCount => Souvenirs.Count(r => !r.Sleeping);
    public int SleepingCount => Souvenirs.Count(r => r.Sleeping);
    public int VariantCount => Souvenirs.Count(r => r.IsVariant);
    public int YoursCount => Souvenirs.Count(r => r.IsYours);

    /// <summary>« all », « active », « paused » (tolérées), « variants », « yours ».</summary>
    public string Filter
    {
        get => _filter;
        set
        {
            if (Set(ref _filter, value ?? "all"))
            {
                SouvenirsView.Refresh();
                RaiseList();
            }
        }
    }

    public IReadOnlyList<Pick<string>> SortChoices { get; } = new[]
    {
        new Pick<string>("recent", "Vues récemment"), new Pick<string>("hits", "Les plus reconnues"), new Pick<string>("learned", "Les dernières retenues"),
        new Pick<string>("name", "Par nom")
    };

    public string Sort
    {
        get => _sort;
        set
        {
            if (Set(ref _sort, value ?? "recent"))
            {
                ApplySort();
            }
        }
    }

    private void ApplySort()
    {
        using (SouvenirsView.DeferRefresh())
        {
            SouvenirsView.SortDescriptions.Clear();
            SouvenirsView.SortDescriptions.Add(new SortDescription(nameof(SouvenirRow.Pinned), ListSortDirection.Descending));
            switch (_sort)
            {
                case "hits":
                    SouvenirsView.SortDescriptions.Add(new SortDescription(nameof(SouvenirRow.Hits), ListSortDirection.Descending));
                    break;
                case "learned":
                    SouvenirsView.SortDescriptions.Add(new SortDescription(nameof(SouvenirRow.FirstSeenUtc), ListSortDirection.Descending));
                    break;
                case "name":
                    SouvenirsView.SortDescriptions.Add(new SortDescription(nameof(SouvenirRow.Title), ListSortDirection.Ascending));
                    break;
            }

            SouvenirsView.SortDescriptions.Add(new SortDescription(nameof(SouvenirRow.LastSeenUtc), ListSortDirection.Descending));
        }
    }

    private void RaiseList()
    {
        foreach (string p in new[]
                 {
                     nameof(HasSouvenirs), nameof(NoMatch), nameof(ActiveCount), nameof(SleepingCount), nameof(VariantCount), nameof(YoursCount), nameof(MemoryCountText)
                 })
        {
            OnPropertyChanged(p);
        }
    }

    /// <summary>Déplie une carte (et replie les autres) : son souvenir complet est chargé.</summary>
    public void Expand(SouvenirRow row) => row.IsExpanded = true;

    private void OnRowExpanded(SouvenirRow row, bool expanded)
    {
        if (!expanded)
        {
            return;
        }

        foreach (var other in Souvenirs)
        {
            if (!ReferenceEquals(other, row))
            {
                other.Collapse();
            }
        }

        Selected = row;
    }

    private bool Matches(SouvenirRow r)
    {
        bool kept = _filter switch
        {
            "active" => !r.Sleeping,
            "paused" => r.Sleeping,
            "variants" => r.IsVariant,
            "yours" => r.IsYours,
            _ => true
        };
        if (!kept)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(Search))
        {
            return true;
        }

        string q = Search.Trim();
        return r.Title.Contains(q, StringComparison.OrdinalIgnoreCase) || r.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               r.Family.Contains(q, StringComparison.OrdinalIgnoreCase) || (r.S.SamplePath?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false) ||
               (r.S.Sha256?.StartsWith(q, StringComparison.OrdinalIgnoreCase) ?? false) || r.S.Note.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    public SouvenirRow? Selected
    {
        get => _selected;
        set
        {
            if (Set(ref _selected, value))
            {
                _ = LoadDetailAsync(value);
            }
        }
    }

    public ImmuneSouvenirDetail? Detail
    {
        get => _detail;
        private set
        {
            if (Set(ref _detail, value))
            {
                foreach (string p in new[]
                         {
                             nameof(HasDetail), nameof(DetailSleeping), nameof(DetailTitle), nameof(DetailFamily), nameof(DetailExplanation), nameof(DetailFirstSeen),
                             nameof(DetailLastSeen), nameof(DetailHits), nameof(DetailSource), nameof(DetailSignatures), nameof(HasVariants), nameof(DetailTechName),
                             nameof(DetailHash), nameof(DetailIndicators)
                         })
                {
                    OnPropertyChanged(p);
                }

                CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    public bool HasDetail => Detail is not null;
    public bool DetailSleeping => Detail?.Summary.Stage == "Endormi";
    public string DetailTitle => Detail is null ? "" : TitleOf(Detail.Summary);
    public string DetailFamily => Detail is null ? "" : FamilyOf(Detail.Summary) + (Detail.Summary.IsVariant ? " · variante" : "");

    public string DetailExplanation => Detail is null ? ""
        : Detail.Summary.Ganglion == "vaccins" || Detail.Summary.Source == "Vous" ? "Vous l'avez apprise à Rempart : tout ce qui lui correspond est bloqué."
        : ThreatExplainer.Explain(Detail.Summary.Name).Explanation;

    public string DetailFirstSeen => Detail is null ? "" : DateTime.SpecifyKind(Detail.Summary.FirstSeenUtc, DateTimeKind.Utc).ToLocalTime().ToString("d MMMM yyyy", Loc.Culture);
    public string DetailLastSeen => Detail is null ? "" : TimeAgoConverter.Format(Detail.Summary.LastSeenUtc);

    public string DetailHits => Detail is null ? ""
        : Detail.Summary.Hits == 0 ? "Pas encore revue" : Loc.F("{0} fois", Detail.Summary.Hits);

    public string DetailSource => Detail is null ? "" : SourceText(Detail.Summary.Source);

    public string DetailSignatures => Detail is null ? ""
        : $"{Detail.Summary.ActiveAntibodies} active{(Detail.Summary.ActiveAntibodies > 1 ? "s" : "")} sur {Detail.Summary.Antibodies}";

    public bool HasVariants => Variants.Count > 0;
    public string DetailTechName => Detail?.Summary.Name ?? "";
    public string DetailHash => Detail?.Summary.Sha256 ?? "—";
    public string DetailIndicators => Detail is null || Detail.Indicators.Count == 0 ? "" : string.Join("\n", Detail.Indicators.Take(8));

    private async Task LoadDetailAsync(SouvenirRow? row)
    {
        if (row is null)
        {
            Antibodies.Clear();
            Variants.Clear();
            Detail = null;
            return;
        }

        ImmuneSouvenirDetail? detail = _shell.DemoMode
            ? DemoDetail(row.S)
            : await _shell.Client.RequestAsync<ImmuneSouvenirDetail>(IpcCommands.ImmuneGet, new ImmuneIdRequest(row.Id));
        if (Selected?.Id != row.Id)
        {
            return;
        }

        Antibodies.Clear();
        Variants.Clear();
        if (detail is not null)
        {
            foreach (var a in detail.Antibodies)
            {
                Antibodies.Add(new AntibodyRow(a, ToggleAntibodyAsync));
            }

            foreach (var f in detail.Family.Where(f => f.Id != detail.Summary.Id))
            {
                Variants.Add(new SouvenirRow(f));
            }
        }

        Detail = detail;
        OnPropertyChanged(nameof(HasVariants));
    }

    private async Task OpenSouvenirAsync(string? id)
    {
        if (string.IsNullOrEmpty(id))
        {
            return;
        }

        Search = "";
        Tab = "memory";
        var row = Souvenirs.FirstOrDefault(r => r.Id == id);
        if (row is null && !_shell.DemoMode)
        {
            await LoadSouvenirsAsync();
            row = Souvenirs.FirstOrDefault(r => r.Id == id);
        }

        if (row is not null)
        {
            Filter = "all";
            Expand(row);
        }
    }

    private async Task ToggleAntibodyAsync(AntibodyRow row, bool enabled)
    {
        if (Detail is null)
        {
            return;
        }

        try
        {
            if (!_shell.DemoMode)
            {
                await _shell.Client.RequestAsync<bool>(IpcCommands.ImmuneAntibody, new ImmuneAntibodyRequest(Detail.Summary.Id, row.Id, enabled));
            }

            await ReloadSelectedAsync();
        }
        catch (Exception ex)
        {
            row.Revert(!enabled);
            _shell.ShowToast("Changement impossible", ex.Message, Severity.High);
        }
    }

    private async Task ReloadSelectedAsync()
    {
        if (_shell.DemoMode)
        {
            return;
        }

        await LoadSouvenirsAsync();
        var row = Selected;
        if (row is not null)
        {
            await LoadDetailAsync(Souvenirs.FirstOrDefault(r => r.Id == row.Id) ?? row);
        }
    }

    private async Task SleepAsync()
    {
        if (Detail is null || !await _shell.ConfirmAsync("Tolérer cette menace ?",
                $"Rempart ne reconnaîtra plus « {DetailTitle} » ni ses variantes. Faites-le seulement si ce fichier est sain et que Rempart s'est trompé. " +
                "Elle rejoint vos tolérances : vous pourrez la réactiver à tout moment.",
                "Tolérer"))
        {
            return;
        }

        if (!_shell.DemoMode)
        {
            await _shell.Client.RequestAsync<List<ImmuneTolerance>>(IpcCommands.ImmuneToleranceAdd,
                new ImmuneToleranceRequest { SouvenirId = Detail.Summary.Id, Reason = "Tolérée depuis la page Immunité" });
        }

        _shell.ShowToast("Menace tolérée", DetailTitle, Severity.Low);
        await ReloadSelectedAsync();
    }

    private async Task WakeAsync()
    {
        if (Detail is null)
        {
            return;
        }

        if (!_shell.DemoMode)
        {
            foreach (var a in Detail.Antibodies.Where(a => a.State == AntibodyState.Endormi))
            {
                await _shell.Client.RequestAsync<bool>(IpcCommands.ImmuneAntibody, new ImmuneAntibodyRequest(Detail.Summary.Id, a.Id, true));
            }
        }

        _shell.ShowToast("Menace réactivée", "Rempart la reconnaît de nouveau, elle et ses variantes.", Severity.Low);
        await ReloadSelectedAsync();
    }

    private async Task ForgetAsync()
    {
        if (Detail is null || !await _shell.ConfirmAsync("Oublier cette menace ?",
                $"« {DetailTitle} » sera effacée de la mémoire. Si elle revient, Rempart devra la reconnaître par ses autres moyens. " +
                "S'il s'agit d'une erreur, préférez « Tolérer » : c'est réversible.", "Oublier"))
        {
            return;
        }

        string title = DetailTitle;
        string id = Detail.Summary.Id;
        Sheet = "";
        if (!_shell.DemoMode)
        {
            await _shell.Client.RequestAsync<bool>(IpcCommands.ImmuneForget, new ImmuneIdRequest(id));
            await LoadSouvenirsAsync();
        }
        else if (Souvenirs.FirstOrDefault(r => r.Id == id) is { } row)
        {
            Souvenirs.Remove(row);
            RaiseList();
        }

        Selected = SouvenirsView.Cast<SouvenirRow>().FirstOrDefault();
        _shell.ShowToast("Menace oubliée", title, Severity.Low);
    }

    private void OpenSample()
    {
        string? path = Detail?.Summary.SamplePath;
        if (string.IsNullOrEmpty(path))
        {
            return;
        }

        if (File.Exists(path))
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true });
        }
        else if (Path.GetDirectoryName(path) is { } dir && Directory.Exists(dir))
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{dir}\"") { UseShellExecute = true });
        }
    }

    // ------------------------------------------------------------------ Actions

    private async Task LearnSelfAsync()
    {
        if (!await _shell.ConfirmAsync("Apprendre vos fichiers sains ?",
                "Rempart lit les programmes de Windows et de vos logiciels pour ne jamais les confondre avec une menace. Cela prend quelques minutes, " +
                "en arrière-plan et sans ralentir le PC.", "Lancer"))
        {
            return;
        }

        if (!_shell.DemoMode)
        {
            await _shell.Client.RequestAsync<bool>(IpcCommands.ImmuneSelf);
        }

        _shell.ShowToast("Apprentissage lancé", "Vous pouvez continuer à utiliser le PC.", Severity.Low);
    }

    private async Task HuntAsync()
    {
        if (!_shell.DemoMode)
        {
            await _shell.Client.RequestAsync<bool>(IpcCommands.ImmuneHunt, new ImmuneHuntRequest(_s.HuntScope));
        }

        _shell.ShowToast("Recherche de variantes lancée", _s.HuntScope switch
        {
            HuntScope.Personnel => "Dans vos dossiers personnels.",
            HuntScope.Complet => "Sur tous les disques (cela peut être long).",
            _ => "Dans les dossiers sensibles : Téléchargements, Bureau, fichiers temporaires, démarrage."
        }, Severity.Low);
    }

    private async Task StopWorkAsync()
    {
        if (Worker is not { } w)
        {
            return;
        }

        if (!_shell.DemoMode)
        {
            await _shell.Client.RequestAsync<bool>(IpcCommands.AgentCancel, new ImmuneIdRequest(w.Id));
        }

        _shell.ShowToast("Arrêté", "Ce qui était déjà fait est conservé.", Severity.Low);
    }

    // ------------------------------------------------------------------ Historique

    public ObservableCollection<HistoryEvent> History { get; } = new();
    public ListCollectionView HistoryView { get; }
    public bool HasHistory => History.Count > 0;

    /// <summary>Le fil des événements de la mémoire, reconstitué à partir des souvenirs : appris, variantes démasquées, menaces reconnues à leur retour.</summary>
    private void BuildHistory()
    {
        var events = new List<HistoryEvent>();
        foreach (var r in Souvenirs)
        {
            if (r.IsYours)
            {
                events.Add(new HistoryEvent(r.Id, r.S.FirstSeenUtc, $"Vous avez appris « {r.Title} »", "Ajoutée à la main : tout ce qui lui correspond sera bloqué.", "\uE70F", "accent"));
            }
            else if (r.IsVariant)
            {
                events.Add(new HistoryEvent(r.Id, r.S.FirstSeenUtc, $"Variante démasquée : {r.Title}", $"{r.Family} · reconnue grâce à une menace déjà en mémoire", "\uE721", "info"));
            }
            else
            {
                events.Add(new HistoryEvent(r.Id, r.S.FirstSeenUtc, $"{r.Title} retenue", $"{r.Family} · {r.OriginText}", "\uE95E", "immune"));
            }

            if (r.S.Hits > 0 && r.S.LastSeenUtc > r.S.FirstSeenUtc.AddMinutes(1))
            {
                events.Add(new HistoryEvent(r.Id, r.S.LastSeenUtc, $"{r.Title} reconnue à son retour",
                    r.S.Hits == 1 ? "Bloquée immédiatement grâce à la mémoire." : $"Bloquée immédiatement · {r.S.Hits} reconnaissances au total", "\uEA18", "danger"));
            }
        }

        History.Clear();
        foreach (var e in events.OrderByDescending(e => e.WhenUtc))
        {
            History.Add(e);
        }

        OnPropertyChanged(nameof(HasHistory));
    }

    // ------------------------------------------------------------------ Statistiques

    public ObservableCollection<BarRow> FamilyBars { get; } = new();
    public ObservableCollection<BarRow> SourceBars { get; } = new();
    public ObservableCollection<SouvenirRow> TopRecognized { get; } = new();
    public ObservableCollection<WeekBar> WeekBars { get; } = new();
    public bool HasTopRecognized => TopRecognized.Count > 0;

    private string N(int value) => value.ToString("N0", Loc.Culture);
    public string StatSouvenirs => N(Math.Max(_status.Souvenirs, Souvenirs.Count));
    public string StatRecognitions => N(_status.Recognitions);
    public string StatToday => N(_status.RecognitionsToday);
    public string StatVariants => N(_status.Variants);
    public string StatActive => N(_status.ActiveAntibodies);
    public string StatEliminated => N(_status.EliminatedAntibodies);
    public string StatSelfFiles => N(_status.SelfFiles);
    public string StatBlocked => N(_status.BlockedAddresses);
    public string StatTolerances => N(Math.Max(_status.Tolerances, Tolerances.Count));

    private void BuildStats()
    {
        static void Fill(ObservableCollection<BarRow> target, IEnumerable<IGrouping<string, SouvenirRow>> groups)
        {
            var list = groups.Select(g => (g.Key, Count: g.Count())).OrderByDescending(g => g.Count).ThenBy(g => g.Key).Take(6).ToList();
            int max = list.Count == 0 ? 1 : list.Max(g => g.Count);
            target.Clear();
            foreach (var (key, count) in list)
            {
                target.Add(new BarRow(key, count, count / (double)max, count == 1 ? "1 menace" : $"{count} menaces"));
            }
        }

        Fill(FamilyBars, Souvenirs.GroupBy(r => r.Family));
        Fill(SourceBars, Souvenirs.GroupBy(r => r.OriginText));

        TopRecognized.Clear();
        foreach (var r in Souvenirs.Where(r => r.Hits > 0).OrderByDescending(r => r.Hits).ThenByDescending(r => r.LastSeenUtc).Take(5))
        {
            TopRecognized.Add(r);
        }

        // Huit semaines glissantes : combien de menaces nouvelles la mémoire a retenues chaque semaine.
        var today = DateTime.Today;
        var weeks = Enumerable.Range(0, 8).Reverse().Select(k =>
        {
            var end = today.AddDays(-7 * k);
            var start = end.AddDays(-6);
            int count = Souvenirs.Count(r =>
            {
                var d = DateTime.SpecifyKind(r.FirstSeenUtc, DateTimeKind.Utc).ToLocalTime().Date;
                return d >= start && d <= end;
            });
            return (Start: start, End: end, Count: count, Current: k == 0);
        }).ToList();
        int top = Math.Max(1, weeks.Max(w => w.Count));
        WeekBars.Clear();
        foreach (var w in weeks)
        {
            string day = Loc.IsEnglish ? "MMMM d" : "d MMMM";
            WeekBars.Add(new WeekBar(w.Current ? Loc.T("Cette semaine") : w.Start.ToString(Loc.IsEnglish ? "MMM d" : "d MMM", Loc.Culture), w.Count, 6 + 104.0 * w.Count / top,
                Loc.F("Du {0} au {1} : {2}", w.Start.ToString(day, Loc.Culture), w.End.ToString(day, Loc.Culture),
                    w.Count == 0 ? Loc.T("aucune menace retenue") : w.Count == 1 ? Loc.T("1 menace retenue") : Loc.F("{0} menaces retenues", w.Count))));
        }

        OnPropertyChanged(nameof(HasTopRecognized));
        OnPropertyChanged(nameof(StatSouvenirs));
    }

    // ------------------------------------------------------------------ Vérifier un fichier

    public ImmuneTestResult? TestResult
    {
        get => _test;
        private set
        {
            if (Set(ref _test, value))
            {
                OnPropertyChanged(nameof(TestTitle));
                OnPropertyChanged(nameof(TestFile));
            }
        }
    }

    public bool Testing
    {
        get => _testing;
        private set => Set(ref _testing, value);
    }

    public string TestTitle => TestResult is null ? "" : TestResult.Recognized ? "Menace reconnue" : "Rien de connu";
    public string TestFile => TestResult is null ? "" : Path.GetFileName(TestResult.Path);

    private async Task TestFileAsync()
    {
        var dialog = new OpenFileDialog { Title = "Fichier à comparer à la mémoire", CheckFileExists = true };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        await TestPathAsync(dialog.FileName);
    }

    /// <summary>Compare un fichier à toutes les menaces mémorisées (aussi utilisé par la démonstration).</summary>
    public async Task TestPathAsync(string path)
    {
        TestResult = null;
        Sheet = "test";
        if (_shell.DemoMode)
        {
            TestResult = new ImmuneTestResult
            {
                Path = path, Recognized = true, DurationMs = 3.2,
                Verdict = "Ce fichier ressemble à 71 % à « svchost.exe », une menace déjà bloquée : c'est très probablement une variante.",
                Findings = new List<ImmuneFinding> { new() { Name = "Variante de Masquerade.SystemProcess", Description = "24 fragments sur 64 retrouvés", Score = 88 } }
            };
            return;
        }

        Testing = true;
        try
        {
            TestResult = await _shell.Client.RequestAsync<ImmuneTestResult>(IpcCommands.ImmuneTest, new ImmunePathRequest(path), 120_000);
        }
        finally
        {
            Testing = false;
            if (TestResult is null)
            {
                Sheet = "";
            }
        }
    }

    // ------------------------------------------------------------------ Apprendre une menace

    public VaccineMode Vaccine
    {
        get => _vaccine;
        set
        {
            if (value is not null && Set(ref _vaccine, value))
            {
                VaccineValue = "";
                VaccineMessage = null;
                OnPropertyChanged(nameof(VaccineIsFile));
            }
        }
    }

    public bool VaccineIsFile => Vaccine.FromFile;

    public string VaccineValue
    {
        get => _vaccineValue;
        set => Set(ref _vaccineValue, value);
    }

    public string VaccineName
    {
        get => _vaccineName;
        set => Set(ref _vaccineName, value);
    }

    public string? VaccineMessage
    {
        get => _vaccineMessage;
        private set => Set(ref _vaccineMessage, value);
    }

    public bool VaccineOk
    {
        get => _vaccineOk;
        private set => Set(ref _vaccineOk, value);
    }

    private void BrowseVaccine()
    {
        var dialog = new OpenFileDialog { Title = "Fichier dangereux à apprendre", CheckFileExists = true };
        if (dialog.ShowDialog() == true)
        {
            VaccineValue = dialog.FileName;
        }
    }

    private async Task VaccinateAsync()
    {
        var req = new ImmuneVaccineRequest { Kind = Vaccine.Kind, Value = VaccineValue.Trim(), Name = VaccineName.Trim(), FromFile = Vaccine.FromFile };
        ImmuneVaccineResult? result = _shell.DemoMode
            ? new ImmuneVaccineResult { Ok = true, Message = "Menace apprise (démonstration)." }
            : await _shell.Client.RequestAsync<ImmuneVaccineResult>(IpcCommands.ImmuneVaccine, req, 120_000);
        if (result is null)
        {
            return;
        }

        VaccineOk = result.Ok;
        VaccineMessage = result.Message;
        if (result.Ok)
        {
            VaccineValue = "";
            VaccineName = "";
            if (!_shell.DemoMode)
            {
                await RefreshAllAsync();
            }
        }
    }

    // ------------------------------------------------------------------ Exceptions

    public string TolerancePath
    {
        get => _tolerancePath;
        set => Set(ref _tolerancePath, value);
    }

    public string ToleranceReason
    {
        get => _toleranceReason;
        set => Set(ref _toleranceReason, value);
    }

    /// <summary>Nombre d'exceptions (page « Exclusions et règles »).</summary>
    public string ToleranceCount => (Tolerances.Count > 0 ? Tolerances.Count : _status.Tolerances).ToString("N0", Loc.Culture);

    public string ExceptionsCountText => Tolerances.Count > 0 ? $"Tolérances ({Tolerances.Count})" : "Tolérances";

    private void BrowseTolerance()
    {
        var dialog = new OpenFileDialog { Title = "Fichier sain que la mémoire ne doit jamais viser", CheckFileExists = true };
        if (dialog.ShowDialog() == true)
        {
            TolerancePath = dialog.FileName;
        }
    }

    private async Task LoadTolerancesAsync()
    {
        if (_shell.DemoMode || !_shell.IsConnected)
        {
            return;
        }

        SetTolerances(await _shell.Client.RequestAsync<List<ImmuneTolerance>>(IpcCommands.ImmuneTolerances));
    }

    private void SetTolerances(List<ImmuneTolerance>? list)
    {
        Tolerances.Clear();
        foreach (var t in (list ?? new List<ImmuneTolerance>()).OrderByDescending(t => t.CreatedUtc))
        {
            Tolerances.Add(new ToleranceRow(t));
        }

        OnPropertyChanged(nameof(ExceptionsCountText));
        OnPropertyChanged(nameof(StatTolerances));
    }

    private async Task AddToleranceAsync()
    {
        string value = TolerancePath.Trim().Trim('"');
        bool isHash = value.Length == 64 && value.All(Uri.IsHexDigit);
        var req = new ImmuneToleranceRequest
        {
            Sha256 = isHash ? value : null,
            Path = isHash ? null : value,
            Reason = string.IsNullOrWhiteSpace(ToleranceReason) ? "Déclaré sain par vous" : ToleranceReason.Trim()
        };
        if (_shell.DemoMode)
        {
            Tolerances.Insert(0, new ToleranceRow(new ImmuneTolerance { Path = req.Path, Sha256 = req.Sha256, Reason = req.Reason }));
            OnPropertyChanged(nameof(ExceptionsCountText));
        }
        else
        {
            SetTolerances(await _shell.Client.RequestAsync<List<ImmuneTolerance>>(IpcCommands.ImmuneToleranceAdd, req));
        }

        TolerancePath = "";
        ToleranceReason = "";
        _shell.ShowToast("Exception ajoutée", "La mémoire ne visera jamais ce fichier.", Severity.Low);
    }

    private async Task RemoveToleranceAsync(object? parameter)
    {
        if (parameter is not ToleranceRow row)
        {
            return;
        }

        if (_shell.DemoMode)
        {
            Tolerances.Remove(row);
            OnPropertyChanged(nameof(ExceptionsCountText));
            return;
        }

        SetTolerances(await _shell.Client.RequestAsync<List<ImmuneTolerance>>(IpcCommands.ImmuneToleranceRemove, new ImmuneIdRequest(row.T.Id)));
    }

    // ------------------------------------------------------------------ Réglages

    private void LoadSettings(ImmuneSettings s)
    {
        _loading = true;
        _s = new ImmuneSettings
        {
            Enabled = s.Enabled, LearnFromQuarantine = s.LearnFromQuarantine, LearnFromProcesses = s.LearnFromProcesses, LearnFromScripts = s.LearnFromScripts,
            LearnThreshold = s.LearnThreshold, Reactivity = s.Reactivity, NegativeSelection = s.NegativeSelection, SelfDepth = s.SelfDepth, AutoHunt = s.AutoHunt,
            HuntScope = s.HuntScope, CleanDebris = s.CleanDebris, BlockIndicators = s.BlockIndicators, FeverAfterInfection = s.FeverAfterInfection,
            FeverHours = s.FeverHours, RetentionDays = s.RetentionDays, Capacity = s.Capacity
        };
        foreach (string p in SettingNames)
        {
            OnPropertyChanged(p);
        }

        _loading = false;
    }

    private static readonly string[] SettingNames =
    {
        nameof(Enabled), nameof(LearnFromQuarantine), nameof(LearnFromProcesses), nameof(LearnFromScripts), nameof(LearnThreshold), nameof(LearnThresholdText),
        nameof(Reactivity), nameof(ReactivityText), nameof(NegativeSelection), nameof(AutoHunt), nameof(AutoHuntScope), nameof(CleanDebris), nameof(BlockIndicators),
        nameof(FeverAfterInfection), nameof(FeverHours), nameof(FeverText), nameof(RetentionDays), nameof(Capacity), nameof(StateTitle), nameof(StateText), nameof(Vigilant),
        nameof(NeedsSelf)
    };

    private void Change<T>(T current, T value, Action<T> apply, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(current, value))
        {
            return;
        }

        apply(value);
        foreach (string p in SettingNames)
        {
            OnPropertyChanged(p);
        }

        if (_loading || _shell.DemoMode)
        {
            return;
        }

        _save.Stop();
        _save.Start();
    }

    public bool LearnFromQuarantine { get => _s.LearnFromQuarantine; set => Change(_s.LearnFromQuarantine, value, v => _s.LearnFromQuarantine = v); }
    public bool LearnFromProcesses { get => _s.LearnFromProcesses; set => Change(_s.LearnFromProcesses, value, v => _s.LearnFromProcesses = v); }
    public bool LearnFromScripts { get => _s.LearnFromScripts; set => Change(_s.LearnFromScripts, value, v => _s.LearnFromScripts = v); }
    public double LearnThreshold { get => _s.LearnThreshold; set => Change(_s.LearnThreshold, (int)Math.Round(value / 5) * 5, v => _s.LearnThreshold = v); }

    public string LearnThresholdText => _s.LearnThreshold switch
    {
        >= 95 => $"{_s.LearnThreshold} % : seulement les menaces certaines.",
        >= 80 => $"{_s.LearnThreshold} % : les menaces avérées (recommandé).",
        >= 65 => $"{_s.LearnThreshold} % : aussi les menaces probables.",
        _ => $"{_s.LearnThreshold} % : même les fortes suspicions (à surveiller)."
    };

    public ImmuneReactivity Reactivity { get => _s.Reactivity; set => Change(_s.Reactivity, value, v => _s.Reactivity = v); }

    public string ReactivityText => _s.Reactivity switch
    {
        ImmuneReactivity.Specifique => "Ne reconnaît que les copies très proches. Aucune fausse alerte, moins de variantes trouvées.",
        ImmuneReactivity.Large => "Reconnaît aussi les variantes éloignées. Plus de menaces trouvées, un peu plus de fausses alertes possibles.",
        _ => "Le bon équilibre entre variantes trouvées et fausses alertes (recommandé)."
    };

    public bool NegativeSelection { get => _s.NegativeSelection; set => Change(_s.NegativeSelection, value, v => _s.NegativeSelection = v); }
    public bool AutoHunt { get => _s.AutoHunt; set => Change(_s.AutoHunt, value, v => _s.AutoHunt = v); }
    public HuntScope AutoHuntScope { get => _s.HuntScope; set => Change(_s.HuntScope, value, v => _s.HuntScope = v); }
    public bool CleanDebris { get => _s.CleanDebris; set => Change(_s.CleanDebris, value, v => _s.CleanDebris = v); }
    public bool BlockIndicators { get => _s.BlockIndicators; set => Change(_s.BlockIndicators, value, v => _s.BlockIndicators = v); }
    public bool FeverAfterInfection { get => _s.FeverAfterInfection; set => Change(_s.FeverAfterInfection, value, v => _s.FeverAfterInfection = v); }
    public double FeverHours { get => _s.FeverHours; set => Change(_s.FeverHours, (int)Math.Round(value), v => _s.FeverHours = v); }
    public string FeverText => $"Pendant {_s.FeverHours} heure{(_s.FeverHours > 1 ? "s" : "")} après une infection, Rempart surveille de plus près.";
    public int RetentionDays { get => _s.RetentionDays; set => Change(_s.RetentionDays, value, v => _s.RetentionDays = v); }
    public int Capacity { get => _s.Capacity; set => Change(_s.Capacity, value, v => _s.Capacity = v); }

    private async Task SaveAsync()
    {
        if (!_shell.IsConnected || !_loaded)
        {
            return;
        }

        try
        {
            if (await _shell.Client.RequestAsync<ImmuneSettings>(IpcCommands.ImmuneSettings, _s) is { } saved && !_save.IsEnabled)
            {
                LoadSettings(saved);
            }
        }
        catch (Exception ex)
        {
            _shell.ShowToast("Réglage non appliqué", ex.Message, Severity.High);
        }
    }

    private async Task ResetSettingsAsync()
    {
        if (!await _shell.ConfirmAsync("Revenir aux réglages recommandés ?", "Les menaces mémorisées sont conservées : seuls les réglages changent.", "Rétablir"))
        {
            return;
        }

        LoadSettings(new ImmuneSettings());
        if (!_shell.DemoMode)
        {
            await SaveAsync();
        }
    }

    // ------------------------------------------------------------------ Démonstration

    private static ImmuneStatus DemoStatus()
    {
        var now = DateTime.UtcNow;
        var agents = AgentCard.Resting(AgentFamily.Immunite);
        var hunter = agents.First(a => a.Id == "nemesis");
        hunter.Working = true;
        hunter.State = "Au travail";
        hunter.Activity = @"C:\Users\Vous\Downloads\archives\setup-v2.exe";
        hunter.Progress = 0.42;
        hunter.StartedUtc = now.AddSeconds(-50);

        return new ImmuneStatus
        {
            Settings = new ImmuneSettings(),
            Inflammation = 1,
            InflammationText = "Vigilance renforcée",
            Souvenirs = 23,
            ActiveAntibodies = 118,
            EliminatedAntibodies = 4,
            Recognitions = 9,
            RecognitionsToday = 1,
            Variants = 5,
            Tolerances = 1,
            SelfReady = true,
            SelfFiles = 41280,
            SelfFragments = 2_914_560,
            SelfBuiltUtc = now.AddHours(-6),
            BlockedAddresses = 3,
            Agents = agents
        };
    }

    private static List<ImmuneSouvenirSummary> DemoSouvenirs()
    {
        var now = DateTime.UtcNow;
        return new List<ImmuneSouvenirSummary>
        {
            new()
            {
                Id = "s1", Name = "Rempart:Heur/DoubleExtension", Lineage = "DoubleExtension", Ganglion = "programmes", FirstSeenUtc = now.AddMinutes(-42),
                LastSeenUtc = now.AddMinutes(-42), Encounters = 1, Source = "Quarantaine", SamplePath = @"C:\Users\Vous\Downloads\facture-mars.pdf.exe",
                Sha256 = "9f2c1e5b7a4d3c2b1a0f9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b", Size = 482_304, Category = ThreatCategory.Trojan, Score = 85,
                Stage = "Actif", Antibodies = 6, ActiveAntibodies = 5, Hits = 0, Kinds = "Empreinte, Sections, Fragments", Debris = 2
            },
            new()
            {
                Id = "s2", Name = "Rempart:Trojan/Masquerade.SystemProcess", Lineage = "Masquerade.SystemProcess", Ganglion = "programmes", FirstSeenUtc = now.AddDays(-4),
                LastSeenUtc = now.AddHours(-26), Encounters = 3, Source = "Blocage au lancement", SamplePath = @"C:\Users\Vous\AppData\Local\Temp\svchost.exe",
                Sha256 = "11aa22bb33cc44dd55ee66ff778899001122334455667788990011aabbccddee", Size = 1_204_224, Category = ThreatCategory.Trojan, Score = 95,
                Stage = "Actif", Antibodies = 7, ActiveAntibodies = 7, Hits = 4, Variants = 2, Pinned = true, Kinds = "Empreinte, Sections, Fragments"
            },
            new()
            {
                Id = "s3", Name = "Variante · maj-pilote.exe", Lineage = "Masquerade.SystemProcess", Ganglion = "programmes", FirstSeenUtc = now.AddHours(-26),
                LastSeenUtc = now.AddHours(-26), Encounters = 1, Source = "Lymphocyte T", SamplePath = @"D:\Archives\maj-pilote.exe", Category = ThreatCategory.Trojan,
                Score = 88, Stage = "Actif", Antibodies = 4, ActiveAntibodies = 4, Hits = 1, IsVariant = true, Kinds = "Empreinte, Fragments"
            },
            new()
            {
                Id = "s4", Name = "Rempart:Script/PowerShell.Downloader", Lineage = "PowerShell.Downloader", Ganglion = "scripts", FirstSeenUtc = now.AddDays(-9),
                LastSeenUtc = now.AddDays(-2), Encounters = 2, Source = "Scripts", Category = ThreatCategory.Downloader, Score = 90, Stage = "Actif",
                Antibodies = 3, ActiveAntibodies = 3, Hits = 2, Kinds = "Esquisse, Commande", Note = "Arrivé par une pièce jointe"
            },
            new()
            {
                Id = "s5", Name = "Vaccin · domaine exemple-malveillant.com", Lineage = "Vaccin", Ganglion = "vaccins", FirstSeenUtc = now.AddDays(-3),
                LastSeenUtc = now.AddDays(-3), Encounters = 1, Source = "Vous", Category = ThreatCategory.Heuristic, Score = 85, Stage = "Actif", Antibodies = 1,
                ActiveAntibodies = 1, Kinds = "Adresse réseau"
            },
            new()
            {
                Id = "s6", Name = "Rempart:Heur/PackedDropper", Lineage = "PackedDropper", Ganglion = "programmes", FirstSeenUtc = now.AddDays(-20),
                LastSeenUtc = now.AddDays(-12), Encounters = 1, Source = "Quarantaine", SamplePath = @"C:\Users\Vous\Downloads\outil-gratuit.exe",
                Category = ThreatCategory.Heuristic, Score = 70, Stage = "Endormi", Antibodies = 3, ActiveAntibodies = 0, Hits = 0, Kinds = "Empreinte, Fragments"
            }
        };
    }

    private static ImmuneSouvenirDetail DemoDetail(ImmuneSouvenirSummary s)
    {
        var now = DateTime.UtcNow;
        var detail = new ImmuneSouvenirDetail
        {
            Summary = s,
            Antibodies = new List<AntibodyView>
            {
                new() { Id = "a1", Kind = AntibodyKind.Empreinte, KindName = "Empreinte exacte", State = AntibodyState.Actif, Value = s.Sha256 ?? "—", Forger = "Lymphocyte B", CreatedUtc = s.FirstSeenUtc },
                new() { Id = "a2", Kind = AntibodyKind.Section, KindName = "Section de code", State = AntibodyState.Actif, Fragments = 2, Forger = "Lymphocyte B", CreatedUtc = s.FirstSeenUtc,
                    Hits = s.Hits > 0 ? 1 : 0, LastHitUtc = now.AddHours(-26) },
                new() { Id = "a3", Kind = AntibodyKind.Epitopes, KindName = "Fragments caractéristiques", State = AntibodyState.Actif, Fragments = 64, Required = 24, Conserved = 18,
                    Forger = "Lymphocyte B", CreatedUtc = s.FirstSeenUtc, Hits = s.Hits, LastHitUtc = now.AddHours(-26), LastHitPath = @"D:\Archives\maj-pilote.exe" },
                new() { Id = "a4", Kind = AntibodyKind.Epitopes, KindName = "Fragments caractéristiques", State = AntibodyState.Elimine, Fragments = 64, Required = 24, Forger = "Lymphocyte B",
                    CreatedUtc = s.FirstSeenUtc, RejectReason = "Écartée : elle reconnaissait aussi un fichier sain de Windows (msvcp140.dll)." },
                new() { Id = "a5", Kind = AntibodyKind.Reseau, KindName = "Adresse réseau", State = AntibodyState.Endormi, Value = "185.220.101.4", Forger = "Cellule dendritique", CreatedUtc = s.FirstSeenUtc }
            },
            Indicators = new List<string> { "185.220.101.4:443", "Global\\MtxUpd_7731", @"C:\build\loader\Release\loader.pdb" }
        };
        if (s.Id == "s2")
        {
            detail.Family.Add(DemoSouvenirs().First(x => x.Id == "s3"));
        }

        return detail;
    }
}

/// <summary>Un événement du fil de la mémoire (menace retenue, variante démasquée, menace reconnue à son retour).</summary>
public sealed record HistoryEvent(string SouvenirId, DateTime WhenUtc, string Title, string Text, string Glyph, string Tone)
{
    public DateTime Local => DateTime.SpecifyKind(WhenUtc, DateTimeKind.Utc).ToLocalTime();
    public string TimeText => Local.ToString("HH:mm", Loc.Culture);

    public string DayGroup
    {
        get
        {
            var day = Local.Date;
            if (day == DateTime.Today)
            {
                return "Aujourd'hui";
            }

            if (day == DateTime.Today.AddDays(-1))
            {
                return "Hier";
            }

            string text = day.ToString(day.Year == DateTime.Today.Year ? "dddd d MMMM" : "d MMMM yyyy", Loc.Culture);
            return char.ToUpper(text[0]) + text[1..];
        }
    }
}

/// <summary>Une barre de statistique (famille, origine) : libellé, nombre, proportion du plus grand.</summary>
public sealed record BarRow(string Label, int Count, double Ratio, string Text);

/// <summary>Une semaine du graphique : libellé, nombre de menaces retenues, hauteur de la barre en pixels.</summary>
public sealed record WeekBar(string Label, int Count, double Height, string Tip);
