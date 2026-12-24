using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Data;
using System.Windows.Input;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;

namespace Rempart.UI.ViewModels;

/// <summary>Une ligne du dossier : un nom, une valeur. Warn : à surveiller (signature absente…). Mono : chemin, empreinte, nom technique.</summary>
public sealed record ThreatFact(string Label, string Value, bool Warn = false, bool Mono = false);

/// <summary>Une étape du chemin de la menace : 1 d'où elle vient, 2 ce qu'elle tentait, 3 ce que Rempart a fait.</summary>
public sealed record RouteStep(int Number, string Title, string Text, bool Ask = false);

/// <summary>Une ligne de la liste : une menace arrêtée, ou une décision que Rempart attend de l'utilisateur.</summary>
public sealed class ThreatItem : ObservableObject
{
    private bool _isSelected;

    /// <summary>Décision en attente : le programme est en pause, ou le fichier est suspect.</summary>
    public ThreatItem(PendingAlert alert, MainViewModel shell) : this(RecordOf(alert, shell), static () => { })
    {
        Decision = new DecisionItem(alert, shell);
    }

    public ThreatItem(ThreatRecord record, Action selectionChanged)
    {
        Record = record;
        _selectionChanged = selectionChanged;
    }

    private readonly Action _selectionChanged;

    public ThreatRecord Record { get; }

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (Set(ref _isSelected, value))
            {
                _selectionChanged();
            }
        }
    }

    public DecisionItem? Decision { get; }
    public bool IsDecision => Decision is not null;

    private static ThreatRecord RecordOf(PendingAlert alert, MainViewModel shell)
    {
        var (family, explanation) = ThreatExplainer.Explain(alert.ThreatName);
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
        return new ThreatRecord
        {
            Id = "decision-" + alert.Id,
            TimestampUtc = alert.CreatedUtc,
            Title = alert.Title,
            Detail = alert.Detail,
            ProcessName = alert.ProcessName,
            Path = alert.Path,
            ShieldId = alert.ShieldId,
            ShieldName = shell.Shields.FirstOrDefault(s => s.Id == alert.ShieldId)?.Name,
            Action = alert.Kind == AlertKind.SuspendedProcess ? ActionTaken.Suspended : ActionTaken.Logged,
            ThreatName = alert.ThreatName,
            Score = alert.Score,
            Family = family,
            Explanation = explanation,
            SystemTool = alert.Path?.StartsWith(windows, StringComparison.OrdinalIgnoreCase) == true
        };
    }

    public string DisplayName => Record.ProcessName is { Length: > 0 } process ? process : Path.GetFileName(Record.Path) is { Length: > 0 } file ? file : Loc.T(Record.Title);
    public string Family => Record.Family;
    public string FamilyText => Loc.T(Record.Family);
    public string State => Loc.T(Record.State);
    public DateTime TimestampUtc => Record.TimestampUtc;
    public ActionTaken Action => Record.Action;
    public bool Trusted => Record.Trusted;
    public bool InQuarantine => Record.QuarantineId is not null;
    public bool Selectable => Record.CanUnblock && !Record.Trusted;
    public bool HasHash => Record.Sha256 is not null;
    public string ScoreText => Record.Score > 0 ? Percent(Loc.F("certitude {0} %", Record.Score)) : "";
    public string OccurrencesText => Record.Occurrences > 1 ? Loc.F("· {0} réactions", Record.Occurrences) : "";
    public int Score => Record.Score;
    public string AgoText => QuarantineRow.Ago(Record.TimestampUtc);
    public bool HasPath => !string.IsNullOrEmpty(Record.Path);
    public bool CanDelete => InQuarantine && !Record.Trusted;
    /// <summary>Ce que Rempart a vu : pour une décision, la raison en clair, sans le nom interne de la règle.</summary>
    public string? ObservedText => Decision is { } d ? d.Reason : Record.Detail;
    public bool HasDetail => !string.IsNullOrWhiteSpace(ObservedText);
    public bool CanRestore => Selectable && InQuarantine;
    public bool CanAllow => Selectable && !InQuarantine;
    public string ShieldText => string.IsNullOrWhiteSpace(Record.ShieldName) ? "Rempart" : Loc.T(Record.ShieldName!);
    public string Folder => Record.Path is { Length: > 0 } p ? Path.GetDirectoryName(p) ?? p : "";
    public string SeenText => Record.Occurrences > 1 ? Loc.F("{0} fois", Record.Occurrences) : Loc.T("1 fois");
    public string ThreatId => string.IsNullOrWhiteSpace(Record.ThreatName) ? "—" : Record.ThreatName!;

    /// <summary>Gravité et certitude, en une ligne : « Gravité critique, certitude 95 % ».</summary>
    public string SeverityText => Record.Score <= 0 ? "" : Percent(Loc.F(Record.Score switch
    {
        >= 90 => "Gravité critique, certitude {0} %",
        >= 70 => "Gravité élevée, certitude {0} %",
        >= 45 => "Gravité modérée, certitude {0} %",
        _ => "Gravité faible, certitude {0} %"
    }, Record.Score));

    /// <summary>Le nombre et son signe % restent sur la même ligne.</summary>
    private static string Percent(string text) => text.Replace(" %", "\u00A0%");

    /// <summary>Titre du dossier : qui, et où il en est.</summary>
    public string Headline => Record.ProcessName is null && !HasPath ? Loc.T(Record.Title) : Loc.F(
        Decision is { } d ? d.Alert.Kind switch
        {
            AlertKind.SuspendedProcess => "{0}, mis en pause",
            AlertKind.SuspiciousFile => "{0}, fichier suspect",
            _ => "{0}, à vérifier"
        } : Record.Trusted ? "{0}, autorisé par vous" : Record.Action switch
        {
            ActionTaken.Suspended => "{0}, mis en pause",
            ActionTaken.NetworkBlocked => "{0}, coupé d'Internet",
            ActionTaken.Deleted => "{0}, supprimé",
            ActionTaken.Quarantined or ActionTaken.Terminated or ActionTaken.Blocked => "{0}, arrêté au mur",
            _ => "{0}, signalé"
        }, DisplayName);

    /// <summary>Seconde ligne de la liste : la famille et ce qui a été fait, ou la raison d'une décision.</summary>
    public string Line => Decision is { } d ? Loc.T(d.Reason)
        : Loc.F(Record.Trusted ? "{0}, autorisé par vous" : Record.Action switch
        {
            ActionTaken.Quarantined => "{0}, isolé",
            ActionTaken.Terminated => Record.Occurrences > 1 ? "{0}, arrêté {1} fois" : "{0}, arrêté",
            ActionTaken.Suspended => "{0}, mis en pause",
            ActionTaken.Blocked => Record.Occurrences > 1 ? "{0}, bloqué {1} fois" : "{0}, bloqué",
            ActionTaken.NetworkBlocked => "{0}, coupé d'Internet",
            ActionTaken.Deleted => "{0}, supprimé",
            _ => "{0}, signalé"
        }, FamilyText, Record.Occurrences);

    public string TimeText => Decision is { Alert.Kind: AlertKind.SuspendedProcess } ? Loc.T("en pause")
        : IsDecision ? AgoText : Record.TimestampUtc.ToLocalTime().ToString("HH:mm", Loc.Culture);

    public string WhenText => Record.TimestampUtc.ToLocalTime().ToString(Loc.T("dd/MM/yyyy à HH:mm"), Loc.Culture);

    /// <summary>Le chemin de la menace, en trois étapes (les mêmes numéros sont posés sur la citadelle).</summary>
    public IReadOnlyList<RouteStep> Route => new[]
    {
        Record.SystemTool ? new RouteStep(1, Loc.T("Détourné"), Loc.F("{0}, un outil de Windows", DisplayName))
            : !HasPath ? new RouteStep(1, Loc.T("Repéré"), ShieldText)
            : new RouteStep(1, Loc.T("Arrivé"), PlaceAndSignature()),
        new RouteStep(2, FamilyText, SeverityText),
        Decision is { } d
            ? new RouteStep(3, Loc.T("À vous de décider"), Loc.T(d.Alert.Kind switch
            {
                AlertKind.SuspendedProcess => "Il est figé : il ne s'exécute pas tant que vous n'avez pas décidé.",
                AlertKind.SuspiciousFile => "Le fichier est encore à sa place : suspect ne veut pas dire dangereux.",
                _ => "Rempart l'a signalé, sans rien bloquer."
            }), true)
            : new RouteStep(3, Record.Trusted ? Loc.T("Autorisé par vous") : ActionSentence, State)
    };

    private string PlaceAndSignature()
    {
        string place = Loc.T(PlaceOf(Record.Path!));
        return Record.Trust switch
        {
            TrustLevel.Unsigned => Loc.F("{0}, non signé", place),
            TrustLevel.InvalidSignature => Loc.F("{0}, signature invalide", place),
            TrustLevel.UntrustedSignature => Loc.F("{0}, signature non approuvée", place),
            TrustLevel.Signed or TrustLevel.Microsoft when Record.Publisher is { Length: > 0 } p => Loc.F("{0}, signé par {1}", place, p),
            _ => place
        };
    }

    /// <summary>Le dossier d'origine, en clair.</summary>
    internal static string PlaceOf(string path)
    {
        string p = path.Replace('/', '\\').ToLowerInvariant();
        return p.Contains(@"\start menu\programs\startup\") ? "Depuis le dossier de démarrage"
            : p.Contains(@"\downloads\") ? "Depuis vos téléchargements"
            : p.Contains(@"\temp\") || p.Contains(@"\tmp\") ? "Depuis le dossier temporaire"
            : p.Contains(@"\desktop\") ? "Depuis le bureau"
            : p.Contains(@"\documents\") ? "Depuis vos documents"
            : p.Contains(@"\appdata\") || p.Contains(@"\programdata\") ? "Depuis les données des applications"
            : p.Contains(@"\program files") ? "Depuis les programmes installés"
            : p.Contains(@":\windows\") ? "Depuis le dossier de Windows"
            : p.Contains(@"\users\") ? "Depuis votre dossier personnel"
            : p.StartsWith(@"\\", StringComparison.Ordinal) ? "Depuis le réseau"
            : "Depuis un dossier du disque";
    }

    /// <summary>Le reste du dossier : ce qui est vérifiable sur le programme.</summary>
    public IReadOnlyList<ThreatFact> Facts
    {
        get
        {
            var facts = new List<ThreatFact>();
            if (HasPath)
            {
                facts.Add(new ThreatFact(Loc.T("Emplacement"), Record.Path!, Mono: true));
            }

            if (Record.Trust != TrustLevel.Unknown)
            {
                string trust = TrustToTextConverter.Format(Record.Trust);
                facts.Add(new ThreatFact(Loc.T("Signature"), string.IsNullOrWhiteSpace(Record.Publisher) || Record.Publisher == trust ? trust : $"{trust}, {Record.Publisher}",
                    Warn: Record.Trust is not (TrustLevel.Signed or TrustLevel.Microsoft)));
            }

            facts.Add(new ThreatFact(Loc.T("Détecté par"), ShieldText));
            facts.Add(new ThreatFact(Loc.T("Quand"), Record.Occurrences > 1 ? Loc.F("{0}, {1} fois en tout", WhenText, Record.Occurrences) : WhenText));
            if (Record.Size is { } size)
            {
                facts.Add(new ThreatFact(Loc.T("Taille"), BytesConverter.Format(size)));
            }

            if (!string.IsNullOrWhiteSpace(Record.ThreatName))
            {
                facts.Add(new ThreatFact(Loc.T("Nom technique"), Record.ThreatName!, Mono: true));
            }

            if (Record.Sha256 is { } hash)
            {
                facts.Add(new ThreatFact(Loc.T("Empreinte"), hash, Mono: true));
            }

            return facts;
        }
    }

    /// <summary>Ce que Rempart a fait, en une phrase courte.</summary>
    public string ActionSentence => Loc.T(Record.Action switch
    {
        ActionTaken.Quarantined => "Isolé en quarantaine",
        ActionTaken.Terminated => "Processus arrêté",
        ActionTaken.Suspended => "Mis en pause",
        ActionTaken.Blocked => "Bloqué avant de démarrer",
        ActionTaken.NetworkBlocked => "Accès à Internet coupé",
        ActionTaken.Deleted => "Supprimé",
        _ => "Signalé"
    });

    /// <summary>Jour de la menace, pour regrouper la liste (« Aujourd'hui », « Hier », « Lundi 30 novembre »…).</summary>
    public string DayGroup => IsDecision ? Loc.T("À décider") : DayLabel.Of(Record.TimestampUtc);
    public string ScoreGroup => Loc.T(IsDecision ? "À décider" : "Les plus graves d'abord");
    public string NameGroup => Loc.T(IsDecision ? "À décider" : "Par programme");

    public DateTime Day => Record.TimestampUtc.ToLocalTime().Date;
}

/// <summary>
/// Page « Menaces bloquées » : à gauche, ce qui attend une décision puis tout ce que Rempart a bloqué, arrêté ou isolé ; à droite,
/// le dossier de la ligne choisie. Une erreur se corrige en autorisant un ou plusieurs éléments.
/// </summary>
public sealed class ThreatsViewModel : ObservableObject
{
    private readonly MainViewModel _shell;
    private ThreatItem? _selected;
    private bool _filling;
    private string _filter = "all";
    private string _search = "";
    private string _period = "all";
    private string _sort = "recent";
    private string _family = "";
    private bool _loading;
    private string _tab = "journal";

    public ThreatsViewModel(MainViewModel shell)
    {
        _shell = shell;
        ItemsView = new ListCollectionView(Rows) { Filter = Matches };
        ApplySort();
        Items.CollectionChanged += OnItemsChanged;
        shell.Alerts.CollectionChanged += (_, _) => SyncDecisions();

        RefreshCommand = new AsyncCommand(RefreshAsync, () => shell.IsOnline);
        UnblockSelectedCommand = new AsyncCommand(() => UnblockAsync(Items.Where(i => i.IsSelected).ToList()), () => SelectedCount > 0);
        UnblockCurrentCommand = new AsyncCommand(() => Selected is null ? Task.CompletedTask : UnblockAsync(new List<ThreatItem> { Selected }),
            () => Selected?.Record.CanUnblock == true);
        SelectAllCommand = new RelayCommand(SelectAllVisible);
        ClearSelectionCommand = new RelayCommand(() =>
        {
            SelectMode = false;
            foreach (var i in Items)
            {
                i.IsSelected = false;
            }
        });
        UnblockCommand = new AsyncCommand(p => Target(p) is { } t ? UnblockAsync(new List<ThreatItem> { t }) : Task.CompletedTask);
        DeleteCommand = new AsyncCommand(p => Target(p) is { } t ? DeleteAsync(t) : Task.CompletedTask);
        OpenLocationCommand = new RelayCommand(p => OpenLocation(Target(p)),
            p => Target(p)?.Record.Path is { } path && (File.Exists(path) || Directory.Exists(Path.GetDirectoryName(path))));
        CopyHashCommand = new RelayCommand(p =>
        {
            if (Target(p)?.Record.Sha256 is { } h)
            {
                Clipboard.SetText(h);
                _shell.ShowToast("Empreinte copiée", h, Severity.Low);
            }
        }, p => Target(p)?.Record.Sha256 is not null);
        VirusTotalCommand = new AsyncCommand(p => OpenVirusTotalAsync(Target(p)), p => Target(p)?.Record.Sha256 is not null);
        OpenQuarantineCommand = new RelayCommand(() => _shell.Navigate("quarantine"));
        OpenRulesCommand = new RelayCommand(() => _shell.Navigate("rules"));
        OpenImmuneCommand = new RelayCommand(p =>
        {
            _shell.Navigate("immune");
            _shell.Immune.Tab = "memory";
            if (Target(p) is { } s)
            {
                _shell.Immune.Search = s.Record.Sha256 ?? s.DisplayName;
            }
        });
        ClearFiltersCommand = new RelayCommand(() =>
        {
            Filter = "all";
            Search = "";
            Period = "all";
            FamilyFilter = "";
        });
    }

    /// <summary>Fenêtre principale : éléments en attente de décision, affichés en tête de cette page.</summary>
    public MainViewModel Shell => _shell;

    /// <summary>Le journal des menaces (les décisions en attente n'en font pas partie).</summary>
    public ObservableCollection<ThreatItem> Items { get; } = new();

    /// <summary>Ce que montre la liste : les décisions en attente, puis le journal.</summary>
    private ObservableCollection<ThreatItem> Rows { get; } = new();
    public ListCollectionView ItemsView { get; }
    public ObservableCollection<FamilyChip> Families { get; } = new();
    public ICommand OpenImmuneCommand { get; }
    public ICommand ClearFiltersCommand { get; }
    public ICommand UnblockCommand { get; }
    public ICommand DeleteCommand { get; }

    /// <summary>« journal » ou « guide » (comment lire la page).</summary>
    public string Tab
    {
        get => _tab;
        set
        {
            if (Set(ref _tab, value))
            {
                OnPropertyChanged(nameof(Pane));
            }
        }
    }

    /// <summary>Ce que montre la partie droite : « file » (le dossier choisi), « guide », « empty » (rien depuis 30 jours) ou « none ».</summary>
    public string Pane => Tab == "guide" ? "guide" : Selected is not null ? "file" : Rows.Count == 0 ? "empty" : "none";

    private bool _selectMode;

    /// <summary>Les cases à cocher restent visibles (sinon, elles n'apparaissent qu'au passage de la souris).</summary>
    public bool SelectMode
    {
        get => _selectMode;
        set => Set(ref _selectMode, value);
    }

    private void OnItemsChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (e.Action == NotifyCollectionChangedAction.Add && e.NewItems is { } added)
        {
            foreach (ThreatItem i in added)
            {
                Rows.Add(i);
            }
        }
        else if (e.Action == NotifyCollectionChangedAction.Remove && e.OldItems is { } removed)
        {
            foreach (ThreatItem i in removed)
            {
                Rows.Remove(i);
            }
        }
        else
        {
            foreach (var i in Rows.Where(r => !r.IsDecision && !Items.Contains(r)).ToList())
            {
                Rows.Remove(i);
            }
        }

        if (!_filling)
        {
            KeepSelection(null);
            RaiseCounts();
        }
    }

    /// <summary>Les décisions de la liste suivent celles de Rempart ; une fois tranchée, la suivante prend sa place.</summary>
    private void SyncDecisions()
    {
        var alerts = _shell.Alerts.ToList();
        string? chosen = _shell.CurrentPageKey == "threats" ? Selected?.Decision?.Alert.Id : null; // question complétée sous les yeux : elle reste choisie
        foreach (var gone in Rows.Where(r => r.Decision is { } d && !alerts.Contains(d.Alert)).ToList()) // tranchée, ou complétée
        {
            Rows.Remove(gone);
        }

        foreach (var alert in alerts.Where(a => Rows.All(r => r.Decision?.Alert.Id != a.Id)))
        {
            Rows.Add(new ThreatItem(alert, _shell));
        }

        KeepSelection(chosen is null ? null : Rows.FirstOrDefault(r => r.Decision?.Alert.Id == chosen)?.Record.Id);
        RaiseCounts();
    }

    /// <summary>Garde la ligne choisie si elle existe encore ; sinon, la première de la liste.</summary>
    private void KeepSelection(string? id)
    {
        if (id is not null && Rows.FirstOrDefault(r => r.Record.Id == id) is { } same && ItemsView.Contains(same))
        {
            Selected = same;
        }
        else if (Selected is null || !ItemsView.Contains(Selected) || (id is null && _shell.CurrentPageKey != "threats")) // page fermée : elle s'ouvrira sur le plus récent
        {
            Selected = ItemsView.Cast<ThreatItem>().FirstOrDefault();
        }

        OnPropertyChanged(nameof(Pane));
    }

    private ThreatItem? Target(object? parameter) => parameter as ThreatItem ?? Selected;

    public int CriticalCount => Items.Count(i => !i.Trusted && i.Score >= 90);

    public IReadOnlyList<Pick<string>> SortChoices { get; } = new[]
    {
        new Pick<string>("recent", "Par jour, récentes d'abord"), new Pick<string>("score", "Les plus graves d'abord"), new Pick<string>("name", "Par programme")
    };

    /// <summary>« all », « day » (24 h), « week » (7 jours).</summary>
    public string Period
    {
        get => _period;
        set
        {
            if (Set(ref _period, value))
            {
                Refresh();
            }
        }
    }

    public string Sort
    {
        get => _sort;
        set
        {
            if (Set(ref _sort, value))
            {
                ApplySort();
            }
        }
    }

    public string FamilyFilter
    {
        get => _family;
        set
        {
            if (Set(ref _family, value ?? ""))
            {
                Refresh();
            }
        }
    }

    public int DayCount => Items.Count(i => i.TimestampUtc > DateTime.UtcNow.AddDays(-1));
    public int WeekCount => Items.Count(i => i.TimestampUtc > DateTime.UtcNow.AddDays(-7));
    public string TopFamily => Items.Count == 0 ? "—" : Items.GroupBy(i => i.Family).OrderByDescending(g => g.Count()).First().Key;
    public bool NothingMatches => Rows.Count > 0 && ItemsView.Count == 0;
    public int VisibleCount => ItemsView.Count;

    /// <summary>Un filtre est en place (la recherche, elle, se voit déjà dans son champ).</summary>
    public string PickedText => Loc.F(SelectedCount == 1 ? "{0} sélectionnée" : "{0} sélectionnées", SelectedCount);
    public bool IsFiltered => Filter != "all" || Period != "all" || FamilyFilter.Length > 0;
    public string FilteredText => Loc.F("{0} sur {1}", VisibleCount, Rows.Count);

    public string HeroTitle => Count switch
    {
        0 => Loc.T("Rien à signaler depuis 30 jours."),
        _ when DayCount > 0 => Loc.F("{0} en 24 h, {1} en 7 jours. Toutes ont été arrêtées.", DayCount, WeekCount),
        _ when WeekCount > 0 => Loc.F("{0} en 7 jours, {1} en 30 jours. Toutes ont été arrêtées.", WeekCount, Count),
        _ => Loc.F("{0} en 30 jours. Toutes ont été arrêtées.", Count)
    };

    public string HeroText => Count == 0
        ? Loc.T("Rempart veille : tout ce qu'il bloque, arrête ou isole apparaîtra ici, avec une explication.")
        : Loc.F("La plus fréquente : {0}. Elles ont été arrêtées, bloquées ou isolées.", Loc.T(TopFamily).ToLowerInvariant());

    private void Refresh()
    {
        ItemsView.Refresh();

        // Une menace que le filtre cache n'est plus cochée : « Autoriser la sélection » ne touche que ce qui est à l'écran.
        foreach (var i in Items.Where(i => i.IsSelected && !Matches(i)).ToList())
        {
            i.IsSelected = false;
        }

        OnPropertyChanged(nameof(NothingMatches));
        OnPropertyChanged(nameof(VisibleCount));
        OnPropertyChanged(nameof(FilteredText));
        OnPropertyChanged(nameof(IsFiltered));
        KeepSelection(null);
    }

    private void ApplySort()
    {
        using (ItemsView.DeferRefresh())
        {
            ItemsView.SortDescriptions.Clear();
            ItemsView.GroupDescriptions.Clear();
            ItemsView.SortDescriptions.Add(new SortDescription(nameof(ThreatItem.IsDecision), ListSortDirection.Descending));
            switch (Sort)
            {
                case "score":
                    ItemsView.SortDescriptions.Add(new SortDescription(nameof(ThreatItem.Score), ListSortDirection.Descending));
                    ItemsView.GroupDescriptions.Add(new PropertyGroupDescription(nameof(ThreatItem.ScoreGroup)));
                    break;
                case "name":
                    ItemsView.SortDescriptions.Add(new SortDescription(nameof(ThreatItem.DisplayName), ListSortDirection.Ascending));
                    ItemsView.GroupDescriptions.Add(new PropertyGroupDescription(nameof(ThreatItem.NameGroup)));
                    break;
                default:
                    ItemsView.SortDescriptions.Add(new SortDescription(nameof(ThreatItem.Day), ListSortDirection.Descending));
                    ItemsView.GroupDescriptions.Add(new PropertyGroupDescription(nameof(ThreatItem.DayGroup)));
                    break;
            }

            ItemsView.SortDescriptions.Add(new SortDescription(nameof(ThreatItem.TimestampUtc), ListSortDirection.Descending));
        }
    }

    private void RebuildFamilies()
    {
        var families = Items.GroupBy(i => i.Family).OrderByDescending(g => g.Count()).ThenBy(g => g.Key).Select(g => new FamilyChip(g.Key, g.Count())).ToList();
        if (families.SequenceEqual(Families))
        {
            return;
        }

        Families.Clear();
        foreach (var f in families)
        {
            Families.Add(f);
        }
    }

    public ICommand RefreshCommand { get; }
    public ICommand UnblockSelectedCommand { get; }
    public ICommand UnblockCurrentCommand { get; }
    public ICommand SelectAllCommand { get; }
    public ICommand ClearSelectionCommand { get; }
    public ICommand OpenLocationCommand { get; }
    public ICommand CopyHashCommand { get; }
    public ICommand VirusTotalCommand { get; }
    public ICommand OpenQuarantineCommand { get; }
    public ICommand OpenRulesCommand { get; }

    public ThreatItem? Selected
    {
        get => _selected;
        set
        {
            if (Set(ref _selected, value))
            {
                OnPropertyChanged(nameof(HasSelected));
                if (value is not null && !_filling)
                {
                    Tab = "journal";
                }

                OnPropertyChanged(nameof(Pane));
                CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    public bool HasSelected => Selected is not null;

    public string Filter
    {
        get => _filter;
        set
        {
            if (Set(ref _filter, value))
            {
                Refresh();
            }
        }
    }

    public string Search
    {
        get => _search;
        set
        {
            if (Set(ref _search, value))
            {
                Refresh();
            }
        }
    }

    public bool Loading
    {
        get => _loading;
        private set => Set(ref _loading, value);
    }

    public int Count => Items.Count;
    public int SelectedCount => Items.Count(i => i.IsSelected);
    public int QuarantinedCount => Items.Count(i => i.InQuarantine && !i.Trusted);
    public int UnblockedCount => Items.Count(i => i.Trusted);

    private void RaiseCounts()
    {
        RebuildFamilies();
        foreach (string p in new[]
                 {
                     nameof(Count), nameof(SelectedCount), nameof(QuarantinedCount), nameof(UnblockedCount), nameof(DayCount), nameof(WeekCount),
                     nameof(TopFamily), nameof(HeroTitle), nameof(HeroText), nameof(NothingMatches), nameof(VisibleCount), nameof(CriticalCount),
                     nameof(FilteredText), nameof(Pane), nameof(PickedText)
                 })
        {
            OnPropertyChanged(p);
        }

        CommandManager.InvalidateRequerySuggested(); // les boutons de la sélection suivent les cases cochées
    }

    private bool Matches(object o)
    {
        if (o is not ThreatItem i)
        {
            return false;
        }

        var age = DateTime.UtcNow - i.TimestampUtc;
        bool ok = i.IsDecision ? !IsFiltered : Filter switch
        {
            "quarantine" => i.InQuarantine && !i.Trusted,
            "critical" => i.Score >= 90 && !i.Trusted,
            "stopped" => !i.InQuarantine && !i.Trusted,
            "unblocked" => i.Trusted,
            _ => true
        } && Period switch
        {
            "day" => age.TotalDays <= 1,
            "week" => age.TotalDays <= 7,
            _ => true
        } && (FamilyFilter.Length == 0 || i.Family == FamilyFilter);
        if (!ok || string.IsNullOrWhiteSpace(Search))
        {
            return ok;
        }

        string s = Search.Trim();
        var r = i.Record;
        return i.DisplayName.Contains(s, StringComparison.OrdinalIgnoreCase) || r.Family.Contains(s, StringComparison.OrdinalIgnoreCase) ||
               (r.ThreatName?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false) ||
               (r.Path?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false) ||
               (r.Detail?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false);
    }

    public async Task RefreshAsync()
    {
        if (_shell.DemoMode)
        {
            if (Items.Count == 0)
            {
                Set(DemoRecords());
            }

            return;
        }

        if (!_shell.IsConnected)
        {
            return;
        }

        Loading = true;
        try
        {
            var list = await _shell.Client.RequestAsync<List<ThreatRecord>>(IpcCommands.ThreatsHistory, new ThreatsHistoryRequest(30))
                       ?? new List<ThreatRecord>();
            Set(list);
        }
        finally
        {
            Loading = false;
        }
    }

    private void Set(IEnumerable<ThreatRecord> records)
    {
        string? keep = Selected?.Record.Id;
        var picked = Items.Where(i => i.IsSelected).Select(i => i.Record.Id).ToHashSet();
        _filling = true;
        try
        {
            Items.Clear();
            foreach (var r in records)
            {
                Items.Add(new ThreatItem(r, RaiseCounts));
            }
        }
        finally
        {
            _filling = false;
        }

        foreach (var i in Items.Where(i => i.Selectable && picked.Contains(i.Record.Id)))
        {
            i.IsSelected = true; // la liste se recharge à chaque nouvelle menace : les cases cochées le restent
        }

        KeepSelection(keep);
        RaiseCounts();
    }

    private void SelectAllVisible()
    {
        foreach (var i in ItemsView.Cast<ThreatItem>().Where(i => i.Record.CanUnblock && !i.Trusted))
        {
            i.IsSelected = true;
        }
    }

    private async Task UnblockAsync(List<ThreatItem> items)
    {
        var candidates = items.Where(i => i.Record.CanUnblock && !i.Trusted).ToList();
        if (candidates.Count == 0)
        {
            _shell.ShowToast("Rien à débloquer", "Les éléments choisis sont déjà débloqués ou n'existent plus sur le disque.", Severity.Medium);
            return;
        }

        string names = string.Join(", ", candidates.Take(4).Select(i => i.DisplayName)) + (candidates.Count > 4 ? Loc.F(" et {0} autre(s)", candidates.Count - 4) : "");
        string what = candidates.Count == 1
            ? Loc.T(candidates[0].Record.UnblockHint)
            : Loc.T("Les fichiers en quarantaine seront remis à leur place, les programmes seront approuvés et leur accès réseau rétabli.");
        if (!await _shell.ConfirmAsync(candidates.Count == 1 ? Loc.F("Débloquer {0} ?", names) : Loc.F("Débloquer {0} menaces ?", candidates.Count),
                $"{what}\n\n{Loc.T("Ne le faites que si vous êtes certain qu'il s'agit d'une erreur de Rempart.")}\n\n{names}", "Débloquer"))
        {
            return;
        }

        var systemTools = candidates.Where(i => i.Record.SystemTool).ToList();
        bool allowSystem = false;
        if (systemTools.Count > 0)
        {
            allowSystem = await _shell.ConfirmAsync("Approuver un outil de Windows ?",
                Loc.F("{0} : ce sont des outils de Windows que les logiciels malveillants " +
                      "détournent souvent. Les approuver revient à ne plus surveiller du tout leur comportement, sur tout le PC.\n\n" +
                      "Choisissez « Approuver quand même » seulement si Rempart les bloque à tort de façon répétée.",
                      string.Join(", ", systemTools.Select(i => i.DisplayName).Distinct())), "Approuver quand même");
        }

        List<string> report;
        if (_shell.DemoMode)
        {
            report = candidates.Where(i => allowSystem || !i.Record.SystemTool).Select(i => Loc.F("{0} : approuvé", i.DisplayName)).ToList();
        }
        else
        {
            report = await _shell.Client.RequestAsync<List<string>>(IpcCommands.ThreatsUnblock,
                new ThreatsUnblockRequest(candidates.Select(i => i.Record.Id).ToList(), allowSystem)) ?? new List<string>();
        }

        _shell.ShowToast(candidates.Count == 1 ? "Déblocage" : Loc.F("Déblocage de {0} éléments", candidates.Count),
            report.Count == 0 ? "Aucun changement." : string.Join("\n", report.Take(5)), Severity.Low);
        await RefreshAsync();
    }

    /// <summary>Supprime définitivement le fichier isolé de cette menace (il ne pourra plus être restauré).</summary>
    private async Task DeleteAsync(ThreatItem item)
    {
        if (item.Record.QuarantineId is not { } id)
        {
            return;
        }

        if (!await _shell.ConfirmAsync(Loc.F("Supprimer {0} définitivement ?", item.DisplayName),
                "Le fichier isolé sera détruit pour de bon : vous ne pourrez plus le restaurer. La mémoire immunitaire garde ses fragments, " +
                "ses variantes resteront reconnues.", "Supprimer"))
        {
            return;
        }

        try
        {
            if (!_shell.DemoMode)
            {
                await _shell.Client.RequestAsync<bool>(IpcCommands.QuarantineDelete, new IdRequest(id));
            }

            _shell.ShowToast("Supprimé définitivement", item.DisplayName, Severity.Low);
            if (_shell.DemoMode)
            {
                Items.Remove(item);
            }
            else
            {
                await RefreshAsync();
                await _shell.Quarantine.RefreshAsync();
            }
        }
        catch (Exception ex)
        {
            _shell.ShowToast("Suppression impossible", ex.Message, Severity.High);
        }
    }

    private void OpenLocation(ThreatItem? item)
    {
        string? path = item?.Record.Path;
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

    /// <summary>
    /// Ouvre la page VirusTotal de l'empreinte dans le navigateur, à la demande explicite de l'utilisateur. Rempart lui-même
    /// n'envoie rien : seule l'empreinte (pas le fichier) apparaît dans l'adresse ouverte par le navigateur.
    /// </summary>
    private async Task OpenVirusTotalAsync(ThreatItem? item)
    {
        string? hash = item?.Record.Sha256;
        if (hash is null)
        {
            return;
        }

        if (!await _shell.ConfirmAsync("Ouvrir VirusTotal ?",
                "Votre navigateur va ouvrir la page VirusTotal (service de Google) de ce fichier. Seule son empreinte, une suite de " +
                "chiffres qui l'identifie, est transmise : le fichier lui-même n'est pas envoyé. Rempart, lui, ne communique toujours " +
                "avec aucun service en ligne.", "Ouvrir"))
        {
            return;
        }

        Process.Start(new ProcessStartInfo($"https://www.virustotal.com/gui/file/{hash}") { UseShellExecute = true });
    }

    private static IEnumerable<ThreatRecord> DemoRecords()
    {
        var now = DateTime.UtcNow;
        yield return new ThreatRecord
        {
            Id = "demo-1", TimestampUtc = now.AddMinutes(-12), Title = "Processus malveillant arrêté : InjectView.exe", ProcessName = "InjectView.exe",
            Path = @"C:\Users\Public\Downloads\InjectView.exe", ShieldId = "process", ShieldName = "Contrôle des processus", Action = ActionTaken.Quarantined,
            ThreatName = "Rempart:Behavior/CodeInjection", Score = 95, Family = "Injection de code",
            Explanation = Rempart.Core.Models.ThreatExplainer.Explain("CodeInjection").Explanation,
            Detail = "InjectView.exe (programme non signé) : a fait exécuter dans notepad.exe du code qui n'appartient à aucun fichier. Conclusion : injection de code (certitude 95 %).",
            State = "En quarantaine (chiffré, inoffensif)", QuarantineId = "q1", Sha256 = "9f2c1e5b7a4d3c2b1a0f9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b",
            Size = 18432, Trust = TrustLevel.Unsigned, CanUnblock = true,
            UnblockHint = "InjectView.exe sera remis à sa place d'origine et ajouté aux programmes de confiance."
        };
        yield return new ThreatRecord
        {
            Id = "demo-2", TimestampUtc = now.AddHours(-3), Title = "Lancement bloqué avant démarrage : cmd.exe", ProcessName = "cmd.exe",
            Path = @"C:\Windows\System32\cmd.exe", ShieldId = "process", ShieldName = "Contrôle des processus", Action = ActionTaken.Blocked,
            ThreatName = "Rempart:HackTool/Mimikatz", Score = 100, Family = "Vol de mots de passe",
            Explanation = Rempart.Core.Models.ThreatExplainer.Explain("Mimikatz").Explanation, State = "Lancement empêché : la commande n'a jamais été exécutée",
            FileExists = true, SystemTool = true, Trust = TrustLevel.Microsoft, Publisher = "Microsoft Windows", CanUnblock = true,
            UnblockHint = "Ce blocage visait une COMMANDE lancée avec cmd.exe, un outil de Windows : déconseillé."
        };
        yield return new ThreatRecord
        {
            Id = "demo-3", TimestampUtc = now.AddDays(-1).AddHours(-2), Title = "Rançongiciel arrêté : photos-vacances.scr", ProcessName = "photos-vacances.scr",
            Path = @"C:\Users\Vous\Downloads\photos-vacances.scr", ShieldId = "sentinels", ShieldName = "Sentinelles anti-rançongiciel", Action = ActionTaken.Quarantined,
            ThreatName = "Rempart:Ransom/MassEncrypt", Score = 100, Family = "Rançongiciel", Explanation = "Programme qui chiffre ou détruit vos fichiers pour exiger une rançon.",
            Detail = "A modifié 14 fichiers leurres des sentinelles en 2 secondes. Arrêté avant d'atteindre vos documents ; les 14 fichiers ont été restaurés.",
            State = "En quarantaine (chiffré, inoffensif)", QuarantineId = "q3", Sha256 = "1d0c9a8b7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c", Size = 2_310_144,
            Trust = TrustLevel.Unsigned, CanUnblock = true, Occurrences = 1, UnblockHint = "Fortement déconseillé : ce programme chiffrait vos fichiers."
        };
        yield return new ThreatRecord
        {
            Id = "demo-4", TimestampUtc = now.AddDays(-2).AddHours(-5), Title = "Script bloqué : powershell.exe", ProcessName = "powershell.exe",
            Path = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", ShieldId = "scripts", ShieldName = "Analyse des scripts", Action = ActionTaken.Blocked,
            ThreatName = "Rempart:Script/PowerShell.Downloader", Score = 90, Family = "Téléchargeur",
            Explanation = "Télécharge du code depuis Internet et l'exécute directement en mémoire, sans fichier visible.",
            Detail = "Une macro de « facture.docm » a lancé PowerShell pour télécharger et exécuter du code depuis 51.91.12.40. Bloqué avant exécution.",
            State = "Bloqué : le script n'a jamais été exécuté", FileExists = true, SystemTool = true, Trust = TrustLevel.Microsoft, Publisher = "Microsoft Windows",
            CanUnblock = true, Occurrences = 3, UnblockHint = "Ce blocage visait un SCRIPT lancé avec PowerShell, un outil de Windows : déconseillé."
        };
        yield return new ThreatRecord
        {
            Id = "demo-5", TimestampUtc = now.AddDays(-5), Title = "Fichier suspect isolé : outil-crack-v2.exe", ProcessName = "outil-crack-v2.exe",
            Path = @"C:\Users\Vous\Downloads\outil-crack-v2.exe", ShieldId = "files", ShieldName = "Protection des fichiers", Action = ActionTaken.Quarantined,
            ThreatName = "Rempart:Heur/Suspicious.Multi", Score = 62, Family = "Fichier suspect", Explanation = "Plusieurs caractéristiques suspectes réunies (analyse heuristique).",
            Detail = "Exécutable compressé, non signé, téléchargé, qui désactive les journaux de Windows.", State = "Débloqué par vous : approuvé",
            Sha256 = "5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b", Size = 884_736, Trust = TrustLevel.Unsigned, Trusted = true, FileExists = true,
            UnblockHint = "Déjà débloqué."
        };
    }
}
