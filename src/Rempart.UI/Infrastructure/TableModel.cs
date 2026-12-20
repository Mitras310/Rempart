using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows.Input;
using System.Windows.Media;
using Rempart.Core.Util;

namespace Rempart.UI.Infrastructure;

/// <summary>Colonne d'un tableau : comment lire, trier, afficher et chercher une valeur.</summary>
public sealed class TableColumn
{
    public required string Id { get; init; }
    public required string Header { get; init; }
    public string Tip { get; init; } = "";
    public double Width { get; set; } = 110;
    public double DefaultWidth { get; set; }
    public bool Visible { get; set; } = true;
    public bool DefaultVisible { get; set; }
    public int Order { get; set; } = -1;
    public bool Right { get; init; }
    public bool Mono { get; init; }

    /// <summary>Le premier clic trie du plus grand au plus petit.</summary>
    public bool Descending { get; init; }

    public required Func<object, string> Text { get; init; }

    /// <summary>Valeur de tri et de recherche (nombre ou texte) ; par défaut, le texte.</summary>
    public Func<object, object?>? Value { get; init; }

    /// <summary>Unité sous-entendue dans la recherche (« mem>500 » = 500 Mo) ; 0 = aucune.</summary>
    public double PlainUnit { get; init; }

    /// <summary>Intensité du fond (0 à 1).</summary>
    public Func<object, double>? Heat { get; init; }
    public Func<object, Brush?>? Color { get; init; }

    /// <summary>Autres noms acceptés dans la recherche.</summary>
    public string[] Aliases { get; init; } = Array.Empty<string>();
}

/// <summary>Action du menu d'un tableau (clic droit).</summary>
public sealed class TableAction
{
    public string Text { get; init; } = "";
    public string Glyph { get; init; } = "";
    public bool Danger { get; init; }
    public bool Checked { get; init; }
    public string Tip { get; init; } = "";
    public bool Separator { get; init; }
    public Func<Task>? Run { get; init; }
    public List<TableAction>? Children { get; init; }

    public static TableAction Line => new() { Separator = true };
}

/// <summary>Ligne affichée. Réutilisée d'une actualisation à l'autre : la sélection et le défilement restent en place.</summary>
public sealed class TableRow : ObservableObject
{
    private string[] _cells = Array.Empty<string>();
    private Brush?[] _backs = Array.Empty<Brush?>();
    private Brush?[] _fores = Array.Empty<Brush?>();
    private int _level;
    private bool _expandable, _expanded, _header, _fresh, _gone, _pinned;
    private ImageSource? _icon;
    private string _badge = "", _badgeTip = "", _subtitle = "";
    private Brush? _badgeBrush;

    public required string Key { get; init; }
    public object Item { get; set; } = null!;

    public string[] Cells
    {
        get => _cells;
        set
        {
            if (!_cells.AsSpan().SequenceEqual(value))
            {
                _cells = value;
                OnPropertyChanged();
            }
        }
    }

    public Brush?[] Backs
    {
        get => _backs;
        set
        {
            if (!_backs.AsSpan().SequenceEqual(value))
            {
                _backs = value;
                OnPropertyChanged();
            }
        }
    }

    public Brush?[] Fores
    {
        get => _fores;
        set
        {
            if (!_fores.AsSpan().SequenceEqual(value))
            {
                _fores = value;
                OnPropertyChanged();
            }
        }
    }

    public int Level
    {
        get => _level;
        set
        {
            if (Set(ref _level, value))
            {
                OnPropertyChanged(nameof(Indent));
            }
        }
    }

    public System.Windows.Thickness Indent => new(Level * 18, 0, 0, 0);
    public bool Expandable { get => _expandable; set => Set(ref _expandable, value); }
    public bool Expanded { get => _expanded; set => Set(ref _expanded, value); }
    public bool Header { get => _header; set => Set(ref _header, value); }
    public bool Fresh { get => _fresh; set => Set(ref _fresh, value); }
    public bool Gone { get => _gone; set => Set(ref _gone, value); }
    public bool Pinned { get => _pinned; set => Set(ref _pinned, value); }
    public ImageSource? Icon { get => _icon; set => Set(ref _icon, value); }
    public string Badge { get => _badge; set => Set(ref _badge, value); }
    public string BadgeTip { get => _badgeTip; set => Set(ref _badgeTip, value); }
    public string Subtitle { get => _subtitle; set => Set(ref _subtitle, value); }
    public Brush? BadgeBrush { get => _badgeBrush; set => Set(ref _badgeBrush, value); }
}

/// <summary>Vue enregistrée : une recherche et son nom.</summary>
public sealed class SavedView : ObservableObject
{
    private bool _active;

    public string Name { get; set; } = "";
    public string Query { get; set; } = "";
    public bool BuiltIn { get; set; }

    /// <summary>C'est la recherche en cours.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool Active { get => _active; set => Set(ref _active, value); }
}

/// <summary>Place voulue d'une ligne dans le tableau.</summary>
public sealed record TablePlace(string Key, object Item, int Level = 0, bool Header = false, bool Expandable = false, bool Expanded = false, bool Pinned = false);

/// <summary>
/// Tableau triable, filtrable et personnalisable, partagé par « Activité en direct » et « Pare-feu » : colonnes au choix,
/// recherche intelligente, vues enregistrées, menu par ligne, copie et export.
/// </summary>
public class TableModel : ObservableObject
{
    private readonly Dictionary<string, TableRow> _byKey = new(StringComparer.Ordinal);
    private readonly Dictionary<string, TableColumn> _fields = new(StringComparer.Ordinal);
    private readonly Func<object, string> _key;
    private List<object> _items = new();
    private string _query = "";
    private FilterQuery _filter = FilterQuery.Parse("");
    private TableRow? _selected;
    private string _countText = "";
    private string _filterHint = "";
    private bool _frozen;

    public TableModel(string id, IEnumerable<TableColumn> columns, Func<object, string> key, string sort, bool descending = false)
    {
        Id = id;
        _key = key;
        Columns = columns.ToList();
        SortId = sort;
        SortDescending = descending;
        foreach (var c in Columns)
        {
            c.DefaultWidth = c.Width;
            c.DefaultVisible = c.Visible;
            foreach (string name in c.Aliases.Append(c.Id).Append(c.Header))
            {
                _fields[FilterQuery.Fold(name).Replace(" ", "")] = c;
            }
        }

        LayoutStore.Load(this);
        Services.ThemeManager.ThemeChanged += Repaint; // un tableau vit aussi longtemps que l'interface
        ClearQueryCommand = new RelayCommand(() => Query = "");
        ApplyViewCommand = new RelayCommand(p =>
        {
            string query = p is SavedView v ? v.Query : "";
            Query = query == Query ? "" : query;
            MarkActiveView();
        });
        SaveViewCommand = new RelayCommand(SaveView, () => Query.Trim().Length > 0 && Views.All(v => v.Query != Query.Trim()));
        RemoveViewCommand = new RelayCommand(p =>
        {
            if (p is SavedView { BuiltIn: false } v)
            {
                Views.Remove(v);
                LayoutStore.Save(this);
            }
        });
    }

    public string Id { get; }
    public List<TableColumn> Columns { get; }
    public ObservableCollection<TableRow> Rows { get; } = new();
    public ObservableCollection<SavedView> Views { get; } = new();
    public ICommand ClearQueryCommand { get; }
    public ICommand ApplyViewCommand { get; }
    public ICommand SaveViewCommand { get; }
    public ICommand RemoveViewCommand { get; }

    public string SortId { get; set; }
    public bool SortDescending { get; set; }

    /// <summary>Menu d'une ligne (null = aucun).</summary>
    public Func<IReadOnlyList<object>, List<TableAction>>? Menu { get; set; }

    /// <summary>Double-clic / Entrée.</summary>
    public Action<object>? Open { get; set; }

    /// <summary>Touche Suppr.</summary>
    public Func<IReadOnlyList<object>, Task>? Delete { get; set; }

    /// <summary>Décor propre à une ligne (icône, pastille…).</summary>
    public Action<TableRow, object>? Decorate { get; set; }

    public event Action? LayoutChanged;
    public event Action<TableRow?>? SelectionChanged;

    /// <summary>L'ordre des lignes ne bouge plus (touche Ctrl maintenue).</summary>
    public bool Frozen { get => _frozen; set => Set(ref _frozen, value); }

    public string Query
    {
        get => _query;
        set
        {
            if (Set(ref _query, value ?? ""))
            {
                _filter = FilterQuery.Parse(_query, f => _fields.ContainsKey(f) || HasExtraField(f));
                FilterHint = _filter.UnknownFields.Count > 0 ? Loc.F("Champ inconnu : {0}", string.Join(", ", _filter.UnknownFields)) : "";
                MarkActiveView();
                Refresh();
                CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    private void MarkActiveView()
    {
        foreach (var v in Views)
        {
            v.Active = v.Query.Length > 0 && v.Query == _query.Trim();
        }

        OnPropertyChanged(nameof(HasQuery));
    }

    public bool HasQuery => _query.Length > 0;
    public string FilterHint { get => _filterHint; private set => Set(ref _filterHint, value); }
    public string CountText { get => _countText; protected set => Set(ref _countText, value); }
    public string SearchTip { get; set; } = "Rechercher";

    public TableRow? Selected
    {
        get => _selected;
        set
        {
            if (Set(ref _selected, value))
            {
                SelectionChanged?.Invoke(value);
                OnPropertyChanged(nameof(HasSelection));
            }
        }
    }

    public bool HasSelection => Selected is not null;

    public IReadOnlyList<object> Items => _items;

    /// <summary>Éléments sélectionnés (plusieurs possibles), tenus à jour par le tableau affiché.</summary>
    public IReadOnlyList<object> SelectedItems { get; set; } = Array.Empty<object>();

    /// <summary>Ouvre ou ferme une ligne dépliable.</summary>
    public virtual void Toggle(TableRow row)
    {
    }

    protected virtual bool HasExtraField(string field) => false;
    protected virtual object? ExtraField(object item, string field) => null;

    public void SetItems(IEnumerable<object> items)
    {
        _items = items.ToList();
        Refresh();
    }

    public void Refresh()
    {
        var places = Arrange(_items.Where(Matches).ToList());
        Sync(places);
        int lines = places.Count(p => !p.Header);
        CountText = _filter.IsEmpty || _items.Count == lines ? Loc.Plural(_items.Count, "{0:N0} élément", "{0:N0} éléments") : Loc.F("{0:N0} sur {1:N0}", lines, _items.Count);
    }

    public bool Matches(object item) => _filter.IsEmpty || _filter.Matches(field =>
    {
        if (!_fields.TryGetValue(field, out var column))
        {
            return ExtraField(item, field);
        }

        object? value = column.Value is null ? column.Text(item) : column.Value(item);
        if (column.PlainUnit > 0 && value is IConvertible quantity and not string)
        {
            return new FilterQuery.Quantity(Convert.ToDouble(quantity), column.PlainUnit);
        }

        return value switch { null => null, bool b => b, string s => s, double d => d, IConvertible n and not DateTime => Convert.ToDouble(n), _ => column.Text(item) };
    }, () => Everything(item));

    protected virtual string Everything(object item)
    {
        var sb = new StringBuilder();
        foreach (var c in Columns)
        {
            sb.Append(c.Text(item)).Append('\n');
        }

        return sb.ToString();
    }

    protected virtual List<TablePlace> Arrange(List<object> items) => SortItems(items).Select(i => new TablePlace(_key(i), i)).ToList();

    protected IEnumerable<object> SortItems(IEnumerable<object> items)
    {
        var column = Columns.FirstOrDefault(c => c.Id == SortId);
        if (column is null)
        {
            return items;
        }

        Func<object, object?> value = column.Value ?? (i => column.Text(i));
        return SortDescending ? items.OrderByDescending(value, ValueComparer.Instance).ThenBy(_key, StringComparer.Ordinal) : items.OrderBy(value, ValueComparer.Instance).ThenBy(_key, StringComparer.Ordinal);
    }

    protected sealed class ValueComparer : IComparer<object?>
    {
        public static readonly ValueComparer Instance = new();

        public int Compare(object? x, object? y) => (x, y) switch
        {
            (null, null) => 0,
            (null, _) => -1,
            (_, null) => 1,
            (string a, string b) => string.Compare(a, b, StringComparison.CurrentCultureIgnoreCase),
            (IComparable a, _) when a.GetType() == y.GetType() => a.CompareTo(y),
            _ => Convert.ToDouble(x).CompareTo(Convert.ToDouble(y))
        };
    }

    private void Sync(List<TablePlace> places)
    {
        if (Frozen && Rows.Count > 0)
        {
            // Ordre gelé : chacun garde sa place, les nouveaux vont à la fin.
            var rank = new Dictionary<string, int>(StringComparer.Ordinal);
            for (int i = 0; i < Rows.Count; i++)
            {
                rank[Rows[i].Key] = i;
            }

            places = places.OrderBy(p => rank.TryGetValue(p.Key, out int r) ? r : int.MaxValue).ToList();
        }

        var wanted = new HashSet<string>(places.Select(p => p.Key), StringComparer.Ordinal);
        for (int i = Rows.Count - 1; i >= 0; i--)
        {
            if (!wanted.Contains(Rows[i].Key))
            {
                _byKey.Remove(Rows[i].Key);
                Rows.RemoveAt(i);
            }
        }

        var done = new HashSet<string>(StringComparer.Ordinal);
        int at = 0;
        foreach (var place in places)
        {
            if (!done.Add(place.Key))
            {
                continue; // deux éléments identiques : une seule ligne
            }

            if (!_byKey.TryGetValue(place.Key, out var row))
            {
                row = new TableRow { Key = place.Key };
                Fill(row, place);
                _byKey[place.Key] = row;
                Rows.Insert(at, row);
            }
            else
            {
                Fill(row, place);
                if (!ReferenceEquals(Rows[at], row))
                {
                    Rows.Move(Rows.IndexOf(row), at);
                }
            }

            at++;
        }
    }

    /// <summary>Palette changée : les couleurs des lignes affichées sont relues, sans toucher à l'ordre (même liste figée).</summary>
    private void Repaint()
    {
        foreach (var row in Rows)
        {
            Fill(row, new TablePlace(row.Key, row.Item, row.Level, row.Header, row.Expandable, row.Expanded, row.Pinned));
        }
    }

    private void Fill(TableRow row, TablePlace place)
    {
        row.Item = place.Item;
        row.Level = place.Level;
        row.Header = place.Header;
        row.Expandable = place.Expandable;
        row.Expanded = place.Expanded;
        row.Pinned = place.Pinned;
        var cells = new string[Columns.Count];
        var backs = new Brush?[Columns.Count];
        var fores = new Brush?[Columns.Count];
        for (int i = 0; i < Columns.Count; i++)
        {
            var c = Columns[i];
            if (!c.Visible && i > 0)
            {
                cells[i] = "";
                continue;
            }

            cells[i] = c.Text(place.Item);
            backs[i] = c.Heat is null ? null : HeatScale.Brush(c.Heat(place.Item));
            fores[i] = c.Color?.Invoke(place.Item);
        }

        row.Cells = cells;
        row.Backs = backs;
        row.Fores = fores;
        Decorate?.Invoke(row, place.Item);
    }

    public void ToggleSort(string id)
    {
        if (SortId == id)
        {
            SortDescending = !SortDescending;
        }
        else
        {
            SortId = id;
            SortDescending = Columns.First(c => c.Id == id).Descending;
        }

        bool frozen = Frozen;
        _frozen = false;
        Refresh();
        _frozen = frozen;
        LayoutStore.Save(this);
        LayoutChanged?.Invoke();
    }

    public void SetVisible(TableColumn column, bool visible)
    {
        column.Visible = visible;
        Refresh();
        LayoutStore.Save(this);
        LayoutChanged?.Invoke();
    }

    public void ResetLayout()
    {
        foreach (var c in Columns)
        {
            c.Visible = c.DefaultVisible;
            c.Width = c.DefaultWidth;
            c.Order = -1;
        }

        Refresh();
        LayoutStore.Save(this);
        LayoutChanged?.Invoke();
    }

    /// <summary>Toutes les lignes affichées, au format CSV (colonnes visibles).</summary>
    public string ToCsv()
    {
        var columns = Columns.Where(c => c.Visible).ToList();
        static string Cell(string s) => s.IndexOfAny(new[] { ';', '"', '\n', '\r' }) >= 0 ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
        var sb = new StringBuilder();
        sb.AppendLine(string.Join(";", columns.Select(c => Cell(c.Header))));
        foreach (var row in Rows.Where(r => !r.Header))
        {
            sb.AppendLine(string.Join(";", columns.Select(c => Cell(c.Text(row.Item)))));
        }

        return sb.ToString();
    }

    private void SaveView()
    {
        string query = Query.Trim();
        Views.Add(new SavedView { Name = query.Length > 28 ? query[..27] + "…" : query, Query = query });
        MarkActiveView();
        LayoutStore.Save(this);
        CommandManager.InvalidateRequerySuggested();
    }

    /// <summary>Ajoute les vues livrées avec Rempart (avant celles de l'utilisateur).</summary>
    public void AddBuiltIn(params (string Name, string Query)[] views)
    {
        int at = 0;
        foreach (var (name, query) in views)
        {
            Views.Insert(at++, new SavedView { Name = name, Query = query, BuiltIn = true });
        }
    }
}

/// <summary>Fond des cellules selon l'intensité (une seule teinte, du transparent au soutenu).</summary>
public static class HeatScale
{
    private static Brush?[] _steps = new Brush?[11];
    private static Color _base;

    private static Brush?[] Build(Color color)
    {
        var steps = new Brush?[11];
        for (int i = 1; i <= 10; i++)
        {
            var b = new SolidColorBrush(Color.FromArgb((byte)(14 + i * 9), color.R, color.G, color.B));
            b.Freeze();
            steps[i] = b;
        }

        return steps;
    }

    public static Brush? Brush(double value)
    {
        var color = Res.Color("ChartABrush");
        if (color != _base)
        {
            _steps = Build(color);
            _base = color;
        }

        return _steps[(int)Math.Clamp(Math.Ceiling(value * 10), 0, 10)];
    }
}

/// <summary>Disposition des tableaux, mémorisée pour l'utilisateur (colonnes, largeurs, tri, vues).</summary>
public static class LayoutStore
{
    public sealed class TableLayout
    {
        public string Sort { get; set; } = "";
        public bool Descending { get; set; }
        public Dictionary<string, ColumnLayout> Columns { get; set; } = new();
        public List<SavedView> Views { get; set; } = new();
    }

    public sealed class ColumnLayout
    {
        public bool Visible { get; set; }
        public double Width { get; set; }
        public int Order { get; set; } = -1;
    }

    public sealed class Store
    {
        public Dictionary<string, TableLayout> Tables { get; set; } = new();
        public Dictionary<string, string> Options { get; set; } = new();
    }

    private static Store? _store;

    /// <summary>Captures de l'interface : rien n'est lu ni écrit.</summary>
    public static bool Disabled { get; set; }

    private static string FilePath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Rempart", "affichage.json");

    private static Store Current
    {
        get
        {
            if (_store is not null)
            {
                return _store;
            }

            try
            {
                _store = !Disabled && File.Exists(FilePath) ? JsonSerializer.Deserialize<Store>(File.ReadAllText(FilePath)) : null;
            }
            catch
            {
                // préférences illisibles : disposition par défaut
            }

            return _store ??= new Store();
        }
    }

    public static string Option(string name, string fallback) => Current.Options.TryGetValue(name, out string? v) ? v : fallback;

    public static void SetOption(string name, string value)
    {
        Current.Options[name] = value;
        Write();
    }

    public static void Load(TableModel table)
    {
        if (!Current.Tables.TryGetValue(table.Id, out var layout))
        {
            return;
        }

        if (table.Columns.Any(c => c.Id == layout.Sort))
        {
            table.SortId = layout.Sort;
            table.SortDescending = layout.Descending;
        }

        foreach (var c in table.Columns)
        {
            if (layout.Columns.TryGetValue(c.Id, out var saved))
            {
                c.Visible = saved.Visible;
                c.Width = saved.Width >= 20 ? saved.Width : c.Width;
                c.Order = saved.Order;
            }
        }

        foreach (var v in layout.Views)
        {
            table.Views.Add(v);
        }
    }

    public static void Save(TableModel table)
    {
        Current.Tables[table.Id] = new TableLayout
        {
            Sort = table.SortId,
            Descending = table.SortDescending,
            Columns = table.Columns.ToDictionary(c => c.Id, c => new ColumnLayout { Visible = c.Visible, Width = c.Width, Order = c.Order }),
            Views = table.Views.Where(v => !v.BuiltIn).ToList()
        };
        Write();
    }

    private static void Write()
    {
        if (Disabled)
        {
            return;
        }

        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(Current, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch
        {
            // préférence non enregistrée : sans gravité
        }
    }
}
