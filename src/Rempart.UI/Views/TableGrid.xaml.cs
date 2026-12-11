using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Rempart.UI.Infrastructure;

namespace Rempart.UI.Views;

/// <summary>Affiche un <see cref="TableModel"/> : colonnes au choix, tri, recherche, menu par ligne, copie, export.</summary>
public partial class TableGrid : UserControl
{
    public static readonly DependencyProperty LeftContentProperty = DependencyProperty.Register(nameof(LeftContent), typeof(object), typeof(TableGrid));
    public static readonly DependencyProperty RightContentProperty = DependencyProperty.Register(nameof(RightContent), typeof(object), typeof(TableGrid));
    public static readonly DependencyProperty EmptyTextProperty = DependencyProperty.Register(nameof(EmptyText), typeof(string), typeof(TableGrid), new PropertyMetadata("Rien à afficher."));

    private TableModel? _model;
    private bool _building;
    private DispatcherTimer? _thaw;

    public TableGrid()
    {
        InitializeComponent();
        DataContextChanged += (_, _) => Attach(DataContext as TableModel);
        Loaded += (_, _) =>
        {
            LeftHost.Margin = new Thickness(0, 0, LeftContent is null ? 0 : 10, 0);
            Attach(DataContext as TableModel);
        };
        Unloaded += (_, _) => Attach(null);
        Grid.Sorting += (_, e) =>
        {
            e.Handled = true;
            if (e.Column.SortMemberPath is { Length: > 0 } id)
            {
                _model?.ToggleSort(id);
            }
        };
        Grid.SelectionChanged += (_, _) =>
        {
            if (_model is not null)
            {
                _model.SelectedItems = Grid.SelectedItems.OfType<TableRow>().Where(r => !r.Header).Select(r => r.Item).ToList();
                _model.Selected = Grid.SelectedItem as TableRow is { Header: false } row ? row : null;
            }
        };
        Grid.ColumnReordered += (_, _) => SaveLayout();
        Grid.AddHandler(Thumb.DragCompletedEvent, new DragCompletedEventHandler((_, e) =>
        {
            if (e.OriginalSource is Thumb { Name: "PART_RightHeaderGripper" })
            {
                SaveLayout();
            }
        }));
        Grid.PreviewMouseRightButtonUp += OnRightClick;
        Grid.MouseDoubleClick += OnDoubleClick;
        Grid.PreviewKeyDown += OnGridKey;
        Grid.ClipboardCopyMode = DataGridClipboardCopyMode.None;
        Grid.IsTextSearchEnabled = true;
        TextSearch.SetTextPath(Grid, "Cells[0]");
        PreviewKeyDown += OnKeyDown;
        PreviewKeyUp += (_, e) =>
        {
            if (e.Key is Key.LeftCtrl or Key.RightCtrl)
            {
                SetFrozen(false);
            }
        };
        IsKeyboardFocusWithinChanged += (_, _) => SetFrozen(false);
    }

    /// <summary>Contenu placé à gauche de la recherche.</summary>
    public object? LeftContent { get => GetValue(LeftContentProperty); set => SetValue(LeftContentProperty, value); }

    /// <summary>Contenu placé à droite de la recherche.</summary>
    public object? RightContent { get => GetValue(RightContentProperty); set => SetValue(RightContentProperty, value); }

    public string EmptyText { get => (string)GetValue(EmptyTextProperty); set => SetValue(EmptyTextProperty, value); }

    private void Attach(TableModel? model)
    {
        if (ReferenceEquals(model, _model))
        {
            return;
        }

        if (_model is not null)
        {
            _model.LayoutChanged -= Build;
            _model.Rows.CollectionChanged -= OnRows;
            _model.Frozen = false;
        }

        _model = model;
        if (model is null)
        {
            Grid.ItemsSource = null;
            return;
        }

        model.LayoutChanged += Build;
        model.Rows.CollectionChanged += OnRows;
        Build();
        Grid.ItemsSource = model.Rows;
        ShowEmpty();
    }

    private void OnRows(object? sender, NotifyCollectionChangedEventArgs e) => ShowEmpty();

    private void ShowEmpty()
    {
        if (_model is not null)
        {
            Empty.Text = _model.HasQuery && _model.Items.Count > 0 ? "Aucune ligne ne correspond à la recherche." : EmptyText;
            Empty.Visibility = _model.Rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }
    }

    /// <summary>(Re)construit les colonnes visibles selon le modèle.</summary>
    private void Build()
    {
        if (_model is null)
        {
            return;
        }

        _building = true;
        var wanted = _model.Columns.Select((c, i) => (Column: c, Index: i)).Where(x => x.Column.Visible || x.Index == 0)
            .OrderBy(x => x.Index == 0 ? -1 : x.Column.Order >= 0 ? x.Column.Order : 1000 + x.Index).ToList();
        if (!Grid.Columns.Select(c => c.SortMemberPath).SequenceEqual(wanted.Select(w => w.Column.Id)))
        {
            Grid.Columns.Clear();
            foreach (var (column, index) in wanted)
            {
                Grid.Columns.Add(index == 0 ? NameColumn(column) : TextColumn(column, index));
            }

            Grid.FrozenColumnCount = 1;
        }

        foreach (var c in Grid.Columns)
        {
            c.SortDirection = c.SortMemberPath != _model.SortId ? null
                : _model.SortDescending ? System.ComponentModel.ListSortDirection.Descending : System.ComponentModel.ListSortDirection.Ascending;
        }

        _building = false;
    }

    private DataGridColumn NameColumn(TableColumn column) => new DataGridTemplateColumn
    {
        Header = column.Header,
        Width = column.Width,
        MinWidth = 120,
        SortMemberPath = column.Id,
        CanUserSort = true,
        CanUserReorder = false,
        CellTemplate = (DataTemplate)Resources["NameCell"],
        HeaderStyle = HeaderStyle(column)
    };

    private DataGridColumn TextColumn(TableColumn column, int index)
    {
        var text = new Style(typeof(TextBlock));
        text.Setters.Add(new Setter(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis));
        text.Setters.Add(new Setter(VerticalAlignmentProperty, VerticalAlignment.Center));
        text.Setters.Add(new Setter(MarginProperty, new Thickness(8, 0, 8, 0)));
        text.Setters.Add(new Setter(TextBlock.ForegroundProperty, new Binding($"Fores[{index}]") { TargetNullValue = Res.Brush("TextSecondaryBrush"), FallbackValue = Res.Brush("TextSecondaryBrush") }));
        if (column.Right)
        {
            text.Setters.Add(new Setter(HorizontalAlignmentProperty, HorizontalAlignment.Right));
        }

        if (column.Mono)
        {
            text.Setters.Add(new Setter(TextBlock.FontFamilyProperty, Application.Current.TryFindResource("MonoFont") ?? new FontFamily("Consolas")));
            text.Setters.Add(new Setter(TextBlock.FontSizeProperty, 11.5));
        }

        if (column.Width >= 150)
        {
            text.Setters.Add(new Setter(ToolTipProperty, new Binding($"Cells[{index}]")));
        }

        var cell = new Style(typeof(DataGridCell), (Style)FindResource("TableCell"));
        if (column.Heat is not null)
        {
            cell.Setters.Add(new Setter(BackgroundProperty, new Binding($"Backs[{index}]") { TargetNullValue = Brushes.Transparent, FallbackValue = Brushes.Transparent }));
        }

        return new DataGridTextColumn
        {
            Header = column.Header,
            Width = column.Width,
            MinWidth = 40,
            SortMemberPath = column.Id,
            CanUserSort = true,
            Binding = new Binding($"Cells[{index}]") { Mode = BindingMode.OneWay },
            ElementStyle = text,
            CellStyle = cell,
            HeaderStyle = HeaderStyle(column)
        };
    }

    private Style HeaderStyle(TableColumn column)
    {
        var style = new Style(typeof(DataGridColumnHeader), (Style)FindResource("TableHeader"));
        if (column.Right)
        {
            style.Setters.Add(new Setter(HorizontalContentAlignmentProperty, HorizontalAlignment.Right));
        }

        if (column.Tip.Length > 0)
        {
            style.Setters.Add(new Setter(ToolTipProperty, column.Tip));
        }

        return style;
    }

    private void SaveLayout()
    {
        if (_building || _model is null)
        {
            return;
        }

        foreach (var c in Grid.Columns)
        {
            if (_model.Columns.FirstOrDefault(x => x.Id == c.SortMemberPath) is { } column)
            {
                column.Width = c.ActualWidth;
                column.Order = c.DisplayIndex;
            }
        }

        LayoutStore.Save(_model);
    }

    // ------------------------------------------------------------------ Souris et clavier

    private static T? Ancestor<T>(object? source) where T : DependencyObject
    {
        for (var d = source as DependencyObject; d is not null; d = d is Visual or System.Windows.Media.Media3D.Visual3D ? VisualTreeHelper.GetParent(d) : LogicalTreeHelper.GetParent(d))
        {
            if (d is T found)
            {
                return found;
            }
        }

        return null;
    }

    private void OnArrow(object sender, MouseButtonEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is TableRow row)
        {
            e.Handled = true;
            _model?.Toggle(row);
        }
    }

    private void OnDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton != MouseButton.Left || _model is null || Ancestor<DataGridRow>(e.OriginalSource)?.Item is not TableRow row)
        {
            return;
        }

        if (row.Expandable && (row.Header || _model.Open is null))
        {
            _model.Toggle(row);
        }
        else if (!row.Header)
        {
            _model.Open?.Invoke(row.Item);
        }
    }

    private void OnRightClick(object sender, MouseButtonEventArgs e)
    {
        if (_model is null)
        {
            return;
        }

        if (Ancestor<DataGridColumnHeader>(e.OriginalSource) is not null)
        {
            e.Handled = true;
            OpenColumns();
            return;
        }

        if (Ancestor<DataGridRow>(e.OriginalSource) is not { Item: TableRow { Header: false } row } element)
        {
            return;
        }

        if (!element.IsSelected)
        {
            Grid.SelectedItems.Clear();
            element.IsSelected = true;
        }

        e.Handled = true;
        OpenMenu(Grid.SelectedItems.OfType<TableRow>().Where(r => !r.Header).Select(r => r.Item).DefaultIfEmpty(row.Item).ToList());
    }

    private void OpenMenu(IReadOnlyList<object> items)
    {
        if (_model?.Menu?.Invoke(items) is not { Count: > 0 } actions)
        {
            return;
        }

        var menu = new ContextMenu { PlacementTarget = Grid };
        Fill(menu.Items, actions);
        menu.IsOpen = true;
    }

    private static void Fill(ItemCollection items, IEnumerable<TableAction> actions)
    {
        foreach (var action in actions)
        {
            if (action.Separator)
            {
                if (items.Count > 0 && items[^1] is not Separator)
                {
                    items.Add(new Separator());
                }

                continue;
            }

            var item = new MenuItem
            {
                Header = new TextBlock { Text = action.Text, Foreground = action.Danger ? Res.Brush("DangerBrush") : Res.Brush("TextBrush") },
                IsChecked = action.Checked,
                IsEnabled = action.Run is not null || action.Children is { Count: > 0 },
                ToolTip = action.Tip.Length > 0 ? action.Tip : null
            };
            ToolTipService.SetShowOnDisabled(item, true);
            if (action.Glyph.Length > 0 && !action.Checked)
            {
                item.Icon = new TextBlock
                {
                    Text = action.Glyph,
                    FontFamily = Application.Current.TryFindResource("IconFont") as FontFamily ?? new FontFamily("Segoe Fluent Icons"),
                    FontSize = 13,
                    Foreground = action.Danger ? Res.Brush("DangerBrush") : Res.Brush("TextSecondaryBrush")
                };
            }

            if (action.Children is { Count: > 0 } children)
            {
                Fill(item.Items, children);
            }
            else if (action.Run is { } run)
            {
                item.Command = new AsyncCommand(run);
            }

            items.Add(item);
        }
    }

    private void OnGridKey(object sender, KeyEventArgs e)
    {
        if (_model is null)
        {
            return;
        }

        var row = Grid.SelectedItem as TableRow;
        switch (e.Key)
        {
            case Key.Delete when _model.Delete is { } delete && _model.SelectedItems.Count > 0:
                e.Handled = true;
                new AsyncCommand(() => delete(_model.SelectedItems)).Execute(null);
                break;
            case Key.Enter when row is { Header: false } && _model.Open is { } open:
                e.Handled = true;
                open(row.Item);
                break;
            case Key.Right when row is { Expandable: true, Expanded: false }:
            case Key.Left when row is { Expandable: true, Expanded: true }:
            case Key.Enter when row is { Expandable: true }:
                e.Handled = true;
                _model.Toggle(row);
                break;
            case Key.Apps:
                e.Handled = true;
                OpenMenu(_model.SelectedItems);
                break;
            case Key.C when Keyboard.Modifiers == ModifierKeys.Control:
                e.Handled = true;
                CopyRows();
                break;
        }
    }

    private void OnKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key is Key.LeftCtrl or Key.RightCtrl && !Search.IsKeyboardFocusWithin)
        {
            SetFrozen(true);
        }
        else if (e.Key == Key.F && Keyboard.Modifiers == ModifierKeys.Control)
        {
            e.Handled = true;
            Search.Focus();
            Search.SelectAll();
        }
        else if (e.Key == Key.Escape && Search.IsKeyboardFocusWithin && _model is not null)
        {
            e.Handled = true;
            _model.Query = "";
        }
    }

    /// <summary>Ctrl maintenu : l'ordre ne bouge plus, pour cliquer sans viser une ligne qui se déplace.</summary>
    private void SetFrozen(bool frozen)
    {
        if (_model is null)
        {
            return;
        }

        _model.Frozen = frozen;
        _thaw?.Stop();
        if (frozen)
        {
            // La touche a pu être relâchée dans une autre fenêtre.
            _thaw ??= Thaw();
            _thaw.Start();
        }
    }

    private DispatcherTimer Thaw()
    {
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(400) };
        timer.Tick += (_, _) =>
        {
            if ((Keyboard.Modifiers & ModifierKeys.Control) == 0)
            {
                SetFrozen(false);
            }
        };
        return timer;
    }

    private void CopyRows()
    {
        if (_model is null)
        {
            return;
        }

        var indexes = Grid.Columns.OrderBy(c => c.DisplayIndex).Select(c => _model.Columns.FindIndex(x => x.Id == c.SortMemberPath)).Where(i => i >= 0).ToList();
        var sb = new StringBuilder();
        foreach (var row in _model.Rows.Where(r => Grid.SelectedItems.Contains(r)))
        {
            sb.AppendLine(string.Join("\t", indexes.Select(i => i < row.Cells.Length ? row.Cells[i] : "")));
        }

        ClipText.Copy(sb.ToString().TrimEnd());
    }

    // ------------------------------------------------------------------ Boutons

    private void OnColumns(object sender, RoutedEventArgs e) => OpenColumns();

    private void OpenColumns()
    {
        if (_model is null)
        {
            return;
        }

        var menu = new ContextMenu { PlacementTarget = Grid };
        foreach (var column in _model.Columns.Skip(1))
        {
            var item = new MenuItem { Header = column.Header, IsCheckable = true, IsChecked = column.Visible, StaysOpenOnClick = true, ToolTip = column.Tip.Length > 0 ? column.Tip : null };
            item.Click += (_, _) => _model?.SetVisible(column, item.IsChecked);
            menu.Items.Add(item);
        }

        menu.Items.Add(new Separator());
        var reset = new MenuItem { Header = "Revenir aux colonnes d'origine" };
        reset.Click += (_, _) =>
        {
            Grid.Columns.Clear();
            _model?.ResetLayout();
        };
        menu.Items.Add(reset);
        menu.IsOpen = true;
    }

    private void OnHelp(object sender, RoutedEventArgs e)
    {
        if (_model is null)
        {
            return;
        }

        var text = new TextBlock { TextWrapping = TextWrapping.Wrap, Width = 420, FontSize = 12.5, Foreground = Res.Brush("TextBrush"), Margin = new Thickness(6) };
        text.Text =
            "Écrivez simplement un mot : il est cherché partout (nom, dossier, commande, éditeur…).\n\n" +
            "Pour être plus précis :\n" +
            "•  deux mots : les deux doivent être présents\n" +
            "•  ou : l'un ou l'autre — « chrome ou firefox »\n" +
            "•  - devant un mot : exclure — « -windows »\n" +
            "•  colonne:mot — « editeur:mozilla »\n" +
            "•  colonne>nombre — « cpu>5 », « mem>500mo », « res>100ko »\n" +
            "•  \"plusieurs mots\" entre guillemets : l'expression exacte\n\n" +
            "L'étoile enregistre la recherche comme vue. Maintenez Ctrl pour figer la liste, Ctrl+F pour chercher, clic droit sur un titre pour choisir les colonnes.\n\n" +
            "Colonnes utilisables : " + string.Join(", ", _model.Columns.Select(c => c.Aliases.FirstOrDefault() ?? c.Id));
        var menu = new ContextMenu { PlacementTarget = this };
        menu.Items.Add(new MenuItem { Header = text, StaysOpenOnClick = true });
        menu.IsOpen = true;
    }

    private void OnExport(object sender, RoutedEventArgs e)
    {
        if (_model is null)
        {
            return;
        }

        var dialog = new Microsoft.Win32.SaveFileDialog { Filter = Loc.T("Tableau CSV (Excel)|*.csv"), FileName = $"rempart-{_model.Id}-{DateTime.Now:yyyy-MM-dd-HHmm}.csv" };
        if (dialog.ShowDialog() == true)
        {
            try
            {
                File.WriteAllText(dialog.FileName, _model.ToCsv(), new UTF8Encoding(true));
            }
            catch (Exception ex)
            {
                AsyncCommand.ErrorHandler?.Invoke(ex);
            }
        }
    }
}

/// <summary>Presse-papiers (peut être occupé par un autre programme : on n'échoue pas).</summary>
public static class ClipText
{
    public static void Copy(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return;
        }

        try
        {
            Clipboard.SetDataObject(text, true);
        }
        catch
        {
            // presse-papiers occupé
        }
    }
}
