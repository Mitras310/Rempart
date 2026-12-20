using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Data;
using System.Windows.Input;
using Microsoft.Win32;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;

namespace Rempart.UI.ViewModels;

/// <summary>Un fichier isolé, avec sa famille de menace expliquée et une case pour les actions groupées.</summary>
public sealed class QuarantineRow : ObservableObject
{
    private readonly Action _changed;
    private bool _isSelected;

    public QuarantineRow(QuarantineItem item, Action changed)
    {
        Item = item;
        _changed = changed;
        (Family, Explanation) = ThreatExplainer.Explain(item.ThreatName);
    }

    public QuarantineItem Item { get; }
    public string Id => Item.Id;
    public string FileName => Path.GetFileName(Item.OriginalPath) is { Length: > 0 } n ? n : Item.OriginalPath;
    public string Folder => Path.GetDirectoryName(Item.OriginalPath) ?? "";
    public string OriginalPath => Item.OriginalPath;
    public string ThreatName => Item.ThreatName;
    public string Family { get; }
    public string Explanation { get; }
    public string FamilyText => Loc.T(Family);
    public string ExplanationText => Loc.T(Explanation);
    public int Score => Item.Score;
    public long Size => Item.Size;
    public string SizeText => BytesConverter.Format(Item.Size);
    public string Source => string.IsNullOrWhiteSpace(Item.Source) ? "Rempart" : Loc.T(Item.Source);
    public DateTime QuarantinedUtc => Item.QuarantinedUtc;
    public string DateText => Item.QuarantinedUtc.ToLocalTime().ToString(Loc.IsEnglish ? "MM/dd/yyyy 'at' h:mm tt" : "dd/MM/yyyy 'à' HH:mm", Loc.Culture);
    public string AgoText => Ago(Item.QuarantinedUtc);
    public string TimeText => Item.QuarantinedUtc.ToLocalTime().ToString("HH:mm", Loc.Culture);
    public DateTime Day => Item.QuarantinedUtc.ToLocalTime().Date;
    public string DayGroup => DayLabel.Of(Item.QuarantinedUtc);
    public bool PendingDeletion => Item.PendingDeletion;
    public string? Sha256 => Item.Sha256;
    public bool HasHash => !string.IsNullOrEmpty(Item.Sha256);
    public bool IsTest => Item.Category == ThreatCategory.Test;
    public string ScoreText => Item.Score > 0 ? $"{Item.Score} %" : "—";
    public double ScoreRatio => Math.Clamp(Item.Score / 100.0, 0, 1);

    /// <summary>« danger » (certitude forte), « warning » (soupçon), « info » (fichier de test).</summary>
    public string Tone => IsTest ? "info" : Item.Score >= 80 ? "danger" : "warning";

    public string Verdict => Loc.T(IsTest ? "Fichier de test" : Item.Score >= 80 ? "Menace avérée" : Item.Score >= 50 ? "Fortement suspect" : "Suspect");

    public string Glyph => Item.Category switch
    {
        ThreatCategory.Test => "",
        ThreatCategory.Ransomware => "",
        ThreatCategory.Spyware or ThreatCategory.Infostealer or ThreatCategory.Keylogger => "",
        ThreatCategory.Backdoor or ThreatCategory.Rootkit => "",
        ThreatCategory.Downloader or ThreatCategory.Dropper => "",
        ThreatCategory.Script => "",
        ThreatCategory.Miner => "",
        ThreatCategory.Worm or ThreatCategory.Virus => "",
        _ => ""
    };

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (Set(ref _isSelected, value))
            {
                _changed();
            }
        }
    }

    private bool _isExpanded;

    /// <summary>Carte dépliée : la menace, le fichier, sa situation et les actions.</summary>
    public bool IsExpanded
    {
        get => _isExpanded;
        set => Set(ref _isExpanded, value);
    }

    public string SourceText => Loc.F("Isolé par {0}", Source);
    public string Situation => PendingDeletion
        ? Loc.T("Sera effacé pour de bon au prochain redémarrage.")
        : Loc.T("Chiffré et renommé : il ne peut ni s'exécuter ni être ouvert. Vous pouvez le remettre à sa place à tout moment.");

    public bool Matches(string search) =>
        FileName.Contains(search, StringComparison.OrdinalIgnoreCase) || OriginalPath.Contains(search, StringComparison.OrdinalIgnoreCase) ||
        ThreatName.Contains(search, StringComparison.OrdinalIgnoreCase) || Family.Contains(search, StringComparison.OrdinalIgnoreCase) ||
        Source.Contains(search, StringComparison.OrdinalIgnoreCase) || (Sha256?.StartsWith(search, StringComparison.OrdinalIgnoreCase) ?? false);

    internal static string Ago(DateTime utc)
    {
        var span = DateTime.UtcNow - utc;
        if (span.TotalMinutes < 1)
        {
            return Loc.T("à l'instant");
        }

        if (span.TotalHours < 1)
        {
            return Loc.F("il y a {0} min", (int)span.TotalMinutes);
        }

        if (span.TotalDays < 1)
        {
            return Loc.F("il y a {0} h", (int)span.TotalHours);
        }

        if (span.TotalDays < 2)
        {
            return Loc.T("hier");
        }

        return span.TotalDays < 30 ? Loc.F("il y a {0} jours", (int)span.TotalDays) : utc.ToLocalTime().ToString("d", Loc.Culture);
    }
}

/// <summary>Une famille de menaces présente en quarantaine (puce de filtre).</summary>
public sealed record FamilyChip(string Name, int Count)
{
    public string Label => $"{Loc.T(Name)} · {Count}";
}

/// <summary>
/// Page « Quarantaine » : les fichiers isolés (chiffrés, inoffensifs), une fiche qui explique chaque menace, la restauration
/// (avec ou sans confiance), la suppression définitive, les actions groupées et l'isolement d'un fichier à la demande.
/// </summary>
public sealed class QuarantineViewModel : ObservableObject
{
    private readonly MainViewModel _shell;
    private QuarantineRow? _selected;
    private string _search = "";
    private string _family = "";
    private string _period = "all";
    private string _sort = "recent";
    private string _tab = "files";

    public QuarantineViewModel(MainViewModel shell)
    {
        _shell = shell;
        RowsView = new ListCollectionView(Rows) { Filter = o => o is QuarantineRow r && Matches(r) };
        ApplySort();
        Rows.CollectionChanged += (_, _) => RaiseStats();

        RefreshCommand = new AsyncCommand(RefreshAsync, () => shell.IsConnected || shell.DemoMode);
        RestoreCommand = new AsyncCommand(p => RestoreAsync(Targets(p), trust: true));
        RestoreOnlyCommand = new AsyncCommand(p => RestoreAsync(Targets(p), trust: false));
        DeleteCommand = new AsyncCommand(p => DeleteAsync(Targets(p)));
        RestoreSelectedCommand = new AsyncCommand(() => RestoreAsync(Rows.Where(r => r.IsSelected).ToList(), trust: true), () => SelectedCount > 0);
        DeleteSelectedCommand = new AsyncCommand(() => DeleteAsync(Rows.Where(r => r.IsSelected).ToList()), () => SelectedCount > 0);
        EmptyCommand = new AsyncCommand(EmptyAsync, () => Rows.Count > 0);
        IsolateCommand = new AsyncCommand(IsolateAsync, () => shell.IsConnected || shell.DemoMode);
        SelectAllCommand = new RelayCommand(() =>
        {
            foreach (var r in RowsView.Cast<QuarantineRow>())
            {
                r.IsSelected = true;
            }
        });
        SelectNoneCommand = new RelayCommand(() =>
        {
            foreach (var r in Rows)
            {
                r.IsSelected = false;
            }
        });
        CopyHashCommand = new RelayCommand(p =>
        {
            if (Target(p)?.Sha256 is { Length: > 0 } h)
            {
                Clipboard.SetText(h);
                _shell.ShowToast("Empreinte copiée", h, Severity.Low);
            }
        }, p => Target(p)?.HasHash == true);
        CopyPathCommand = new RelayCommand(p =>
        {
            if (Target(p) is { } s)
            {
                Clipboard.SetText(s.OriginalPath);
                _shell.ShowToast("Chemin copié", s.OriginalPath, Severity.Low);
            }
        }, p => Target(p) is not null);
        OpenFolderCommand = new RelayCommand(p => OpenFolder(Target(p)), p => Target(p) is { } s && Directory.Exists(s.Folder));
        VirusTotalCommand = new AsyncCommand(p => OpenVirusTotalAsync(Target(p)), p => Target(p)?.HasHash == true);
        OpenImmuneCommand = new RelayCommand(p =>
        {
            _shell.Navigate("immune");
            _shell.Immune.Tab = "memory";
            if (Target(p) is { } s)
            {
                _shell.Immune.Search = s.Sha256 ?? s.FileName;
            }
        });
        CollapseAllCommand = new RelayCommand(() =>
        {
            foreach (var r in Rows)
            {
                r.IsExpanded = false;
            }
        });
        OpenThreatsCommand = new RelayCommand(() => _shell.Navigate("threats"));
        ClearFiltersCommand = new RelayCommand(() =>
        {
            Search = "";
            FamilyFilter = "";
            Period = "all";
        });
    }

    public ObservableCollection<QuarantineRow> Rows { get; } = new();
    public ListCollectionView RowsView { get; }
    public ObservableCollection<FamilyChip> Families { get; } = new();

    public ICommand RefreshCommand { get; }
    public ICommand RestoreCommand { get; }
    public ICommand RestoreOnlyCommand { get; }
    public ICommand DeleteCommand { get; }
    public ICommand RestoreSelectedCommand { get; }
    public ICommand DeleteSelectedCommand { get; }
    public ICommand EmptyCommand { get; }
    public ICommand IsolateCommand { get; }
    public ICommand SelectAllCommand { get; }
    public ICommand SelectNoneCommand { get; }
    public ICommand CopyHashCommand { get; }
    public ICommand CopyPathCommand { get; }
    public ICommand OpenFolderCommand { get; }
    public ICommand VirusTotalCommand { get; }
    public ICommand OpenImmuneCommand { get; }
    public ICommand OpenThreatsCommand { get; }
    public ICommand ClearFiltersCommand { get; }
    public ICommand CollapseAllCommand { get; }

    /// <summary>« files » ou « guide ».</summary>
    public string Tab
    {
        get => _tab;
        set => Set(ref _tab, value);
    }

    private QuarantineRow? Target(object? parameter) => parameter as QuarantineRow ?? Selected;

    public IReadOnlyList<Pick<string>> SortChoices { get; } = new[]
    {
        new Pick<string>("recent", "Par jour, récents d'abord"), new Pick<string>("old", "Par jour, anciens d'abord"), new Pick<string>("score", "Les plus dangereux"),
        new Pick<string>("size", "Les plus lourds"), new Pick<string>("name", "Par nom")
    };

    // ------------------------------------------------------------------ Liste, filtres

    /// <summary>Nombre de fichiers isolés (pastille du menu).</summary>
    public int Count => Rows.Count;

    public QuarantineRow? Selected
    {
        get => _selected;
        set
        {
            if (Set(ref _selected, value))
            {
                OnPropertyChanged(nameof(HasSelected));
                CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    public bool HasSelected => Selected is not null;

    public string Search
    {
        get => _search;
        set
        {
            if (Set(ref _search, value))
            {
                Refilter();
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
                Refilter();
            }
        }
    }

    /// <summary>« all », « day », « week », « month ».</summary>
    public string Period
    {
        get => _period;
        set
        {
            if (Set(ref _period, value))
            {
                Refilter();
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

    public int VisibleCount => RowsView.Count;
    public bool HasRows => Rows.Count > 0;
    public bool NothingMatches => Rows.Count > 0 && RowsView.Count == 0;
    public bool Filtered => Search.Length > 0 || FamilyFilter.Length > 0 || Period != "all";

    public string ListSummary => Filtered
        ? Loc.F("{0} sur {1} fichier(s) · {2}", VisibleCount, Count, BytesConverter.Format(RowsView.Cast<QuarantineRow>().Sum(r => r.Size)))
        : Loc.F("{0} fichier(s) · {1}", Count, BytesConverter.Format(TotalBytes));

    // ------------------------------------------------------------------ Statistiques

    public long TotalBytes => Rows.Sum(r => r.Size);
    public string TotalText => BytesConverter.Format(TotalBytes);
    public int WeekCount => Rows.Count(r => r.QuarantinedUtc > DateTime.UtcNow.AddDays(-7));
    public int SevereCount => Rows.Count(r => !r.IsTest && r.Score >= 80);
    public int FamilyCount => Families.Count;
    public int SelectedCount => Rows.Count(r => r.IsSelected);
    public string SelectedSize => BytesConverter.Format(Rows.Where(r => r.IsSelected).Sum(r => r.Size));

    public string HeroTitle => Count switch
    {
        0 => Loc.T("Rien en quarantaine"),
        1 => Loc.T("1 fichier isolé, totalement inoffensif"),
        _ => Loc.F("{0} fichiers isolés, totalement inoffensifs", Count)
    };

    public string HeroText
    {
        get
        {
            if (Count == 0)
            {
                return Loc.T("Aucun fichier n'a dû être isolé. Si Rempart en bloque un, il apparaîtra ici, chiffré.");
            }

            var oldest = Rows.Min(r => r.QuarantinedUtc);
            return Loc.F("Chiffrés et renommés, ils ne peuvent plus s'exécuter ni être ouverts. Le plus ancien a été isolé {0}", QuarantineRow.Ago(oldest)) +
                   Loc.T(Rows.Any(r => r.PendingDeletion) ? " · certains seront effacés au prochain redémarrage." : ".");
        }
    }

    private void RaiseStats()
    {
        RebuildFamilies();
        foreach (string p in new[]
                 {
                     nameof(Count), nameof(HasRows), nameof(TotalBytes), nameof(TotalText), nameof(WeekCount), nameof(SevereCount),
                     nameof(FamilyCount), nameof(HeroTitle), nameof(HeroText), nameof(SelectedCount), nameof(SelectedSize)
                 })
        {
            OnPropertyChanged(p);
        }

        RaiseView();
    }

    private void RaiseView()
    {
        OnPropertyChanged(nameof(VisibleCount));
        OnPropertyChanged(nameof(NothingMatches));
        OnPropertyChanged(nameof(Filtered));
        OnPropertyChanged(nameof(ListSummary));
    }

    private void SelectionChanged()
    {
        OnPropertyChanged(nameof(SelectedCount));
        OnPropertyChanged(nameof(SelectedSize));
        CommandManager.InvalidateRequerySuggested();
    }

    private void RebuildFamilies()
    {
        var families = Rows.GroupBy(r => r.Family).OrderByDescending(g => g.Count()).ThenBy(g => g.Key)
            .Select(g => new FamilyChip(g.Key, g.Count())).ToList();
        if (families.SequenceEqual(Families))
        {
            return;
        }

        Families.Clear();
        foreach (var f in families)
        {
            Families.Add(f);
        }

        if (FamilyFilter.Length > 0 && Families.All(f => f.Name != FamilyFilter))
        {
            FamilyFilter = "";
        }
    }

    private bool Matches(QuarantineRow r)
    {
        if (FamilyFilter.Length > 0 && r.Family != FamilyFilter)
        {
            return false;
        }

        var age = DateTime.UtcNow - r.QuarantinedUtc;
        bool inPeriod = Period switch
        {
            "day" => age.TotalDays <= 1,
            "week" => age.TotalDays <= 7,
            "month" => age.TotalDays <= 30,
            _ => true
        };
        return inPeriod && (string.IsNullOrWhiteSpace(Search) || r.Matches(Search.Trim()));
    }

    private void Refilter()
    {
        RowsView.Refresh();

        // Un fichier que le filtre cache n'est plus coché : restaurer ou supprimer ne touche que ce qui est à l'écran.
        foreach (var r in Rows.Where(r => r.IsSelected && !RowsView.Contains(r)).ToList())
        {
            r.IsSelected = false;
        }

        RaiseView();
        if (Selected is not null && !RowsView.Contains(Selected))
        {
            Selected = RowsView.Cast<QuarantineRow>().FirstOrDefault();
        }
    }

    private void ApplySort()
    {
        using (RowsView.DeferRefresh())
        {
            RowsView.SortDescriptions.Clear();
            RowsView.GroupDescriptions.Clear();
            switch (Sort)
            {
                case "recent":
                    // Comme « Menaces bloquées » : regroupé par jour, le plus récent en haut.
                    RowsView.SortDescriptions.Add(new SortDescription(nameof(QuarantineRow.Day), ListSortDirection.Descending));
                    RowsView.GroupDescriptions.Add(new PropertyGroupDescription(nameof(QuarantineRow.DayGroup)));
                    break;
                case "old":
                    RowsView.SortDescriptions.Add(new SortDescription(nameof(QuarantineRow.QuarantinedUtc), ListSortDirection.Ascending));
                    RowsView.GroupDescriptions.Add(new PropertyGroupDescription(nameof(QuarantineRow.DayGroup)));
                    break;
                case "score":
                    RowsView.SortDescriptions.Add(new SortDescription(nameof(QuarantineRow.Score), ListSortDirection.Descending));
                    break;
                case "size":
                    RowsView.SortDescriptions.Add(new SortDescription(nameof(QuarantineRow.Size), ListSortDirection.Descending));
                    break;
                case "name":
                    RowsView.SortDescriptions.Add(new SortDescription(nameof(QuarantineRow.FileName), ListSortDirection.Ascending));
                    break;
            }

            RowsView.SortDescriptions.Add(new SortDescription(nameof(QuarantineRow.QuarantinedUtc), ListSortDirection.Descending));
        }
    }

    // ------------------------------------------------------------------ Chargement

    public async Task RefreshAsync()
    {
        if (_shell.DemoMode || !_shell.IsConnected)
        {
            return;
        }

        var list = await _shell.Client.RequestAsync<List<QuarantineItem>>(IpcCommands.QuarantineList) ?? new List<QuarantineItem>();
        Set(list);
    }

    public void Set(IEnumerable<QuarantineItem> list)
    {
        string? keep = Selected?.Id;
        var selected = Rows.Where(r => r.IsSelected).Select(r => r.Id).ToHashSet();
        var expanded = Rows.Where(r => r.IsExpanded).Select(r => r.Id).ToHashSet();
        Rows.Clear();
        foreach (var item in list)
        {
            Rows.Add(new QuarantineRow(item, SelectionChanged) { IsSelected = selected.Contains(item.Id), IsExpanded = expanded.Contains(item.Id) });
        }

        Selected = RowsView.Cast<QuarantineRow>().FirstOrDefault(r => r.Id == keep) ?? RowsView.Cast<QuarantineRow>().FirstOrDefault();
        if (_shell.DemoMode && Selected is not null && expanded.Count == 0)
        {
            Selected.IsExpanded = true; // démonstration : le plus récent est déplié
        }
        SelectionChanged();
    }

    private List<QuarantineRow> Targets(object? parameter) => parameter switch
    {
        QuarantineRow r => new List<QuarantineRow> { r },
        _ when Selected is not null => new List<QuarantineRow> { Selected },
        _ => new List<QuarantineRow>()
    };

    private static string Names(IReadOnlyList<QuarantineRow> rows) =>
        string.Join(", ", rows.Take(4).Select(r => r.FileName)) + (rows.Count > 4 ? Loc.F(" et {0} autre(s)", rows.Count - 4) : "");

    private void RemoveRows(IEnumerable<QuarantineRow> rows)
    {
        int index = Selected is null ? -1 : RowsView.IndexOf(Selected);
        foreach (var r in rows.ToList())
        {
            Rows.Remove(r);
        }

        if (Selected is null || !Rows.Contains(Selected))
        {
            Selected = RowsView.Count == 0 ? null : RowsView.GetItemAt(Math.Clamp(index, 0, RowsView.Count - 1)) as QuarantineRow;
        }

        SelectionChanged();
    }

    // ------------------------------------------------------------------ Actions

    private async Task RestoreAsync(List<QuarantineRow> rows, bool trust)
    {
        if (rows.Count == 0)
        {
            return;
        }

        string title = rows.Count == 1 ? Loc.F("Restaurer {0} ?", rows[0].FileName) : Loc.F("Restaurer {0} fichiers ?", rows.Count);
        string body = Loc.T((trust, rows.Count == 1) switch
        {
            (true, true) => "Il sera remis à son emplacement d'origine et ajouté aux fichiers de confiance : Rempart ne le bloquera plus.",
            (true, false) => "Ils seront remis à leur emplacement d'origine et ajoutés aux fichiers de confiance : Rempart ne les bloquera plus.",
            (false, true) => "Il sera remis à son emplacement d'origine, sans être approuvé : si Rempart l'analyse à nouveau, il pourra le bloquer encore.",
            _ => "Ils seront remis à leur emplacement d'origine, sans être approuvés : si Rempart les analyse à nouveau, il pourra les bloquer encore."
        });

        if (rows.Any(r => !r.IsTest && r.Score >= 80))
        {
            body += "\n\n" + Loc.F("Attention : Rempart était très sûr de lui pour {0}. Ne restaurez que si vous êtes certain qu'il s'agit d'une erreur.",
                Names(rows.Where(r => !r.IsTest && r.Score >= 80).ToList()));
        }

        if (!await _shell.ConfirmAsync(title, $"{body}\n\n{Names(rows)}", trust ? "Restaurer" : "Restaurer sans approuver"))
        {
            return;
        }

        var done = new List<QuarantineRow>();
        var failures = new List<string>();
        string? lastPath = null;
        foreach (var r in rows)
        {
            try
            {
                lastPath = _shell.DemoMode
                    ? r.OriginalPath
                    : await _shell.Client.RequestAsync<string>(IpcCommands.QuarantineRestore, new QuarantineRestoreRequest(r.Id, trust));
                done.Add(r);
            }
            catch (Exception ex)
            {
                failures.Add($"{r.FileName} : {ex.Message}");
            }
        }

        RemoveRows(done);
        if (done.Count > 0)
        {
            _shell.ShowToast(done.Count == 1 ? "Fichier restauré" : Loc.F("{0} fichiers restaurés", done.Count),
                done.Count == 1 ? lastPath ?? done[0].OriginalPath : (trust ? "Remis en place et approuvés." : "Remis en place."), Severity.Low);
        }

        if (failures.Count > 0)
        {
            _shell.ShowToast("Restauration incomplète", string.Join("\n", failures.Take(4)), Severity.High);
        }
    }

    private async Task DeleteAsync(List<QuarantineRow> rows)
    {
        if (rows.Count == 0)
        {
            return;
        }

        if (!await _shell.ConfirmAsync(rows.Count == 1 ? Loc.F("Supprimer {0} définitivement ?", rows[0].FileName) : Loc.F("Supprimer {0} fichiers définitivement ?", rows.Count),
                Loc.F(rows.Count == 1 ? "Il sera détruit pour de bon : cette action est irréversible. Libère {0}." : "Ils seront détruits pour de bon : cette action est irréversible. Libère {0}.",
                    BytesConverter.Format(rows.Sum(r => r.Size))) + $"\n\n{Names(rows)}", "Supprimer"))
        {
            return;
        }

        await DeleteRowsAsync(rows);
    }

    private async Task DeleteRowsAsync(List<QuarantineRow> rows)
    {
        var done = new List<QuarantineRow>();
        var failures = new List<string>();
        foreach (var r in rows)
        {
            try
            {
                if (!_shell.DemoMode)
                {
                    await _shell.Client.RequestAsync<bool>(IpcCommands.QuarantineDelete, new IdRequest(r.Id));
                }

                done.Add(r);
            }
            catch (Exception ex)
            {
                failures.Add($"{r.FileName} : {ex.Message}");
            }
        }

        long freed = done.Sum(r => r.Size);
        RemoveRows(done);
        if (done.Count > 0)
        {
            _shell.ShowToast(done.Count == 1 ? "Supprimé définitivement" : Loc.F("{0} fichiers supprimés", done.Count),
                done.Count == 1 ? done[0].FileName : Loc.F("{0} libérés.", BytesConverter.Format(freed)), Severity.Low);
        }

        if (failures.Count > 0)
        {
            _shell.ShowToast("Suppression incomplète", string.Join("\n", failures.Take(4)), Severity.High);
        }
    }

    private async Task EmptyAsync()
    {
        var rows = Rows.ToList();
        if (rows.Count == 0 || !await _shell.ConfirmAsync("Vider la quarantaine ?",
                Loc.F("Les {0} fichier(s) isolé(s) seront détruits pour de bon ({1}). " +
                      "Vous ne pourrez plus en restaurer aucun. La mémoire immunitaire, elle, garde leurs fragments : leurs variantes resteront reconnues.",
                      rows.Count, BytesConverter.Format(rows.Sum(r => r.Size))),
                "Tout supprimer"))
        {
            return;
        }

        await DeleteRowsAsync(rows);
    }

    /// <summary>Isole un fichier choisi par l'utilisateur : le service l'analyse, arrête ses processus éventuels puis le chiffre.</summary>
    private async Task IsolateAsync()
    {
        var dialog = new OpenFileDialog { Title = Loc.T("Fichier à mettre en quarantaine"), Filter = Loc.T("Tous les fichiers") + "|*.*", CheckFileExists = true };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        string path = dialog.FileName;
        if (!await _shell.ConfirmAsync(Loc.F("Isoler {0} ?", Path.GetFileName(path)),
                "Le fichier sera chiffré et déplacé en quarantaine ; s'il est en cours d'exécution, ses processus seront arrêtés (jamais un processus " +
                "vital de Windows). Vous pourrez le restaurer à tout moment.", "Isoler"))
        {
            return;
        }

        if (_shell.DemoMode)
        {
            var item = new QuarantineItem
            {
                Id = Guid.NewGuid().ToString("N"), OriginalPath = path, ThreatName = "Rempart:User/ManualQuarantine", Category = ThreatCategory.Heuristic,
                Source = "Décision de l'utilisateur", Size = new FileInfo(path).Length
            };
            Set(Rows.Select(r => r.Item).Prepend(item).ToList());
        }
        else
        {
            await _shell.Client.RequestAsync<QuarantineItem>(IpcCommands.QuarantineFile, new PathRequest(path), 120_000);
            await RefreshAsync();
        }

        Selected = Rows.FirstOrDefault(r => string.Equals(r.OriginalPath, path, StringComparison.OrdinalIgnoreCase)) ?? Selected;
        _shell.ShowToast("Fichier isolé", Loc.F("{0} est en quarantaine, chiffré et inoffensif.", Path.GetFileName(path)), Severity.Low);
    }

    private void OpenFolder(QuarantineRow? row)
    {
        if (row is { } s && Directory.Exists(s.Folder))
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{s.Folder}\"") { UseShellExecute = true });
        }
    }

    /// <summary>Page VirusTotal de l'empreinte, ouverte par le navigateur à la demande de l'utilisateur : seule l'empreinte figure dans l'adresse.</summary>
    private async Task OpenVirusTotalAsync(QuarantineRow? row)
    {
        if (row?.Sha256 is not { Length: > 0 } hash)
        {
            return;
        }

        if (!await _shell.ConfirmAsync("Ouvrir VirusTotal ?",
                "Votre navigateur va ouvrir la page VirusTotal (service de Google) de ce fichier. Seule son empreinte, une suite de chiffres qui " +
                "l'identifie, est transmise : le fichier lui-même n'est pas envoyé. Rempart, lui, ne communique avec aucun service en ligne.", "Ouvrir"))
        {
            return;
        }

        Process.Start(new ProcessStartInfo($"https://www.virustotal.com/gui/file/{hash}") { UseShellExecute = true });
    }
}
