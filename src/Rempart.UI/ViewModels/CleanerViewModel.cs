using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;
using Rempart.UI.Services;

namespace Rempart.UI.ViewModels;

/// <summary>Une application installée, avec sa vraie icône (ou ses initiales tant qu'elle n'est pas lue).</summary>
public sealed class AppRow : ObservableObject
{
    private static readonly Color[] Palette =
    {
        Color.FromRgb(0x2E, 0xE6, 0xA6), Color.FromRgb(0x4D, 0xA3, 0xFF), Color.FromRgb(0xB3, 0x8C, 0xFF), Color.FromRgb(0xFF, 0xA9, 0x4D),
        Color.FromRgb(0xFF, 0x6B, 0x9A), Color.FromRgb(0x5F, 0xD4, 0xE8), Color.FromRgb(0xE8, 0xD4, 0x5F), Color.FromRgb(0x9A, 0xE8, 0x5F)
    };

    private static readonly HashSet<string> Small = new(StringComparer.OrdinalIgnoreCase) { "de", "du", "des", "la", "le", "les", "et", "of", "the", "and", "for", "d", "l", "a" };

    private ImageSource? _icon;

    public AppRow(InstalledApp app, bool loadIconNow = false)
    {
        App = app;
        string clean = new string(app.Name.Where(c => char.IsLetterOrDigit(c) || c == ' ').ToArray()).Trim();
        var words = clean.Split(' ', StringSplitOptions.RemoveEmptyEntries).Where(w => !Small.Contains(w)).ToArray();
        Monogram = words.Length switch
        {
            0 => "?",
            1 => words[0][..Math.Min(2, words[0].Length)].ToUpperInvariant(),
            _ => $"{char.ToUpperInvariant(words[0][0])}{char.ToUpperInvariant(words[1][0])}"
        };
        int hash = app.Name.Aggregate(17, (h, c) => unchecked(h * 31 + char.ToLowerInvariant(c)));
        var color = Palette[Math.Abs(hash % Palette.Length)];
        MonoFg = Freeze(new SolidColorBrush(color));
        MonoBg = Freeze(new SolidColorBrush(Color.FromArgb(0x26, color.R, color.G, color.B)));

        if (loadIconNow)
        {
            _icon = AppIcons.Load(app);
        }
        else
        {
            AppIcons.Request(app, image => Icon = image);
        }
    }

    private static Brush Freeze(Brush b)
    {
        b.Freeze();
        return b;
    }

    public InstalledApp App { get; }
    public string Id => App.Id;
    public string Name => App.Name;
    public string Publisher => App.Publisher;
    public string Monogram { get; }
    public Brush MonoFg { get; }
    public Brush MonoBg { get; }

    public ImageSource? Icon
    {
        get => _icon;
        private set
        {
            if (Set(ref _icon, value))
            {
                OnPropertyChanged(nameof(HasIcon));
            }
        }
    }

    public bool HasIcon => _icon is not null;
    public long SizeBytes => App.SizeBytes;
    public DateTime InstallSort => App.InstallDate ?? DateTime.MinValue;
    public bool IsStore => App.Source == AppSource.Store;
    public bool Orphan => App.Orphan;
    public bool Protected => App.Protected;
    public bool Shared => App.Shared;
    public bool CanAct => !App.Protected;
    public bool CanQuiet => !App.Protected && !App.Orphan && (App.CanQuiet || App.IsMsi || IsStore);
    public string SizeText => App.SizeBytes > 0 ? BytesConverter.Format(App.SizeBytes) : "";
    public string DateText => App.InstallDate is { } d ? d.ToString("d MMM yyyy", Res.Fr) : "";
    public string VersionText => App.Version.Length > 0 ? App.Version : "—";
    public string PublisherText => App.Publisher.Length > 0 ? App.Publisher : "Éditeur inconnu";
    public string SizeLongText => App.SizeBytes > 0 ? BytesConverter.Format(App.SizeBytes) : "Inconnue";
    public string DateLongText => App.InstallDate is { } d ? d.ToString("d MMMM yyyy", Res.Fr) : "Inconnue";
    public string SourceText => IsStore ? "Microsoft Store" : App.Scope.Length > 0 ? App.Scope : "—";
    public string? Location => App.InstallLocation;
    public bool HasLocation => App.InstallLocation is { } p && Directory.Exists(p);

    public string ActionText => Orphan ? "Supprimer ce qu'il en reste" : "Désinstaller";

    /// <summary>Une phrase quand l'application demande une attention particulière (sinon null).</summary>
    public string? Note => Protected ? (App.ProtectedReason ?? "Windows en a besoin.") + " Elle ne peut pas être désinstallée."
        : Orphan ? "Son programme de désinstallation a disparu. Rempart peut supprimer ce qu'il en reste."
        : Shared ? App.SharedReason ?? "D'autres programmes en ont peut-être besoin."
        : null;

    public string NoteTone => Protected ? "guard" : Orphan ? "warning" : "info";
}

/// <summary>Un élément laissé par une application (dossier, réglage, raccourci…), à cocher ou non.</summary>
public sealed class LeftoverRow : ObservableObject
{
    private readonly Action _changed;
    private bool _selected;

    public LeftoverRow(LeftoverItem item, Action changed)
    {
        Item = item;
        _changed = changed;
        _selected = item.Selected && item.Guard is null;
    }

    public LeftoverItem Item { get; }

    public bool IsSelected
    {
        get => _selected;
        set
        {
            if (Set(ref _selected, value && CanSelect))
            {
                _changed();
            }
        }
    }

    public void SetSilently(bool value)
    {
        _selected = value && CanSelect;
        OnPropertyChanged(nameof(IsSelected));
    }

    public bool CanSelect => Item.Guard is null;
    public bool IsLocked => Item.Guard is not null;
    public string LockText => $"Protégé : {Item.Guard}";
    public bool NeedsCheck => Item.Confidence == Confidence.Possible && Item.Guard is null;
    public bool Personal => Item.Personal;
    public Confidence Confidence => Item.Confidence;
    public string Display => Item.Display;
    public int Order => Item.Kind switch
    {
        LeftoverKind.Desinstallation => 0,
        LeftoverKind.Dossier or LeftoverKind.Fichier => 1,
        LeftoverKind.Raccourci => 2,
        LeftoverKind.Service => 3,
        LeftoverKind.Tache => 4,
        LeftoverKind.Demarrage => 5,
        LeftoverKind.Registre or LeftoverKind.Valeur => 6,
        _ => 7
    };

    public string KindText => Item.Kind switch
    {
        LeftoverKind.Dossier => "Dossier",
        LeftoverKind.Fichier => "Fichier",
        LeftoverKind.Registre => "Réglages (registre)",
        LeftoverKind.Valeur => "Réglage (registre)",
        LeftoverKind.Service => "Service",
        LeftoverKind.Tache => "Tâche planifiée",
        LeftoverKind.Demarrage => "Démarrage automatique",
        LeftoverKind.Raccourci => "Raccourci",
        LeftoverKind.Desinstallation => "Entrée dans la liste des applications",
        _ => "Fichiers temporaires"
    };

    public string PathText => Item.ValueName is null ? Item.Path : $"{Item.Path}  →  {Item.ValueName}";
    public string Hint => $"{KindText} · {PathText}";
    public string Tip => string.IsNullOrWhiteSpace(Item.Reason) ? PathText : $"{Item.Reason}\n{PathText}";
    public string SizeText => Item.SizeBytes > 0 ? BytesConverter.Format(Item.SizeBytes) : "";

    public string Glyph => Item.Kind switch
    {
        LeftoverKind.Dossier => "\uE8B7",
        LeftoverKind.Fichier => "\uE8A5",
        LeftoverKind.Registre or LeftoverKind.Valeur => "\uE713",
        LeftoverKind.Service => "\uE912",
        LeftoverKind.Tache => "\uE787",
        LeftoverKind.Demarrage => "\uE7E8",
        LeftoverKind.Raccourci => "\uE71B",
        LeftoverKind.Desinstallation => "\uE74C",
        _ => "\uE7C3"
    };
}

/// <summary>Ce qui n'a pas pu être supprimé tout de suite (ou pas du tout).</summary>
public sealed record OutcomeRow(string Display, string Path, ItemOutcome Outcome, string Detail)
{
    public string Text => Outcome switch
    {
        ItemOutcome.Supprime => "Supprimé",
        ItemOutcome.AuRedemarrage => "Au redémarrage",
        ItemOutcome.Refuse => "Protégé",
        ItemOutcome.Absent => "Déjà parti",
        _ => "Échec"
    };

    public string Tone => Outcome switch
    {
        ItemOutcome.Supprime or ItemOutcome.Absent => "accent",
        ItemOutcome.AuRedemarrage => "info",
        ItemOutcome.Refuse => "guard",
        _ => "danger"
    };
}

/// <summary>
/// La fenêtre « ce que l'application a laissé » (ou les traces d'anciennes applications) : recherche, liste à cocher, suppression, bilan.
/// </summary>
public sealed class AnalysisPanel : ObservableObject
{
    private readonly Func<AnalysisPanel, Task> _remove;
    private CleanerAnalysis? _analysis;
    private CleanerRemoveResult? _result;
    private bool _busy;
    private string _busyText = "";
    private string _kind = "leftovers";
    private string _name = "";
    private AppRow? _app;
    private string _backupText = "";

    public AnalysisPanel(Func<AnalysisPanel, Task> remove)
    {
        _remove = remove;
        RowsView = new ListCollectionView(Rows);
        RowsView.SortDescriptions.Add(new SortDescription(nameof(LeftoverRow.Order), ListSortDirection.Ascending));
        RowsView.SortDescriptions.Add(new SortDescription(nameof(LeftoverRow.Confidence), ListSortDirection.Ascending));
        RowsView.SortDescriptions.Add(new SortDescription(nameof(LeftoverRow.Display), ListSortDirection.Ascending));
        SelectAllCommand = new RelayCommand(() => Select(_ => true));
        SelectNoneCommand = new RelayCommand(() => Select(_ => false));
        RemoveCommand = new AsyncCommand(() => _remove(this), () => SelectedCount > 0 && !Busy);
    }

    public ObservableCollection<LeftoverRow> Rows { get; } = new();
    public ListCollectionView RowsView { get; }
    public ObservableCollection<OutcomeRow> Problems { get; } = new();
    public ICommand SelectAllCommand { get; }
    public ICommand SelectNoneCommand { get; }
    public ICommand RemoveCommand { get; }

    /// <summary>leftovers (une application) ou phantoms (traces d'anciennes applications).</summary>
    public string Kind => _kind;
    public CleanerAnalysis? Analysis => _analysis;

    public AppRow? App
    {
        get => _app;
        private set => Set(ref _app, value);
    }

    public bool Busy
    {
        get => _busy;
        private set => Set(ref _busy, value);
    }

    public string BusyText
    {
        get => _busyText;
        private set => Set(ref _busyText, value);
    }

    public string BackupText
    {
        get => _backupText;
        set => Set(ref _backupText, value);
    }

    public CleanerRemoveResult? Result
    {
        get => _result;
        private set => Set(ref _result, value);
    }

    /// <summary>busy, list, clean ou done : ce que la fenêtre affiche.</summary>
    public string State => Busy ? "busy" : Result is not null ? "done" : Rows.Count == 0 ? "clean" : "list";

    public string Headline => Busy ? (_kind == "phantoms" ? "Traces d'anciennes applications" : $"« {_name} »")
        : Result is not null ? (_kind == "phantoms" ? "Nettoyage terminé" : Problems.Count == 0 ? $"« {_name} » est entièrement supprimée" : $"« {_name} » : nettoyage terminé")
        : _kind == "phantoms"
            ? Rows.Count == 0 ? "Aucune trace trouvée" : $"{Rows.Count} trace{S(Rows.Count)} d'anciennes applications"
            : Rows.Count == 0 ? $"« {_name} » est partie proprement" : $"« {_name} » a laissé {Rows.Count} élément{S(Rows.Count)}";

    public string SubText => Busy || Result is not null ? ""
        : Rows.Count == 0
        ? _kind == "phantoms" ? "Aucun raccourci mort, démarrage cassé ni dossier abandonné." : "Rempart n'a trouvé aucun fichier, réglage ni raccourci oublié."
        : $"{BytesConverter.Format(Rows.Sum(r => r.Item.SizeBytes))} au total. Les éléments sûrs sont déjà cochés ; ceux marqués « à vérifier » ne le sont pas.";

    public string? Warning => _analysis?.StillInstalled == true && _kind != "phantoms"
        ? "L'application semble toujours installée (désinstallation annulée ?). Ne supprimez ces éléments que si vous en êtes sûr."
        : null;

    public int SelectedCount => Rows.Count(r => r.IsSelected);
    public string RemoveText
    {
        get
        {
            if (SelectedCount == 0)
            {
                return "Supprimer";
            }

            long bytes = Rows.Where(r => r.IsSelected).Sum(r => r.Item.SizeBytes);
            return $"Supprimer {SelectedCount} élément{S(SelectedCount)}" + (bytes > 0 ? $" · {BytesConverter.Format(bytes)}" : "");
        }
    }
    public bool PersonalSelected => Rows.Any(r => r.IsSelected && r.Personal);

    public string ResultTitle => Result is null ? ""
        : Result.Bytes > 0 ? $"{BytesConverter.Format(Result.Bytes)} libérés"
        : "C'est fait";

    public string ResultText
    {
        get
        {
            if (Result is not { } r)
            {
                return "";
            }

            var parts = new List<string> { $"{r.Removed} élément{S(r.Removed)} supprimé{S(r.Removed)}." };
            if (r.AtReboot > 0)
            {
                parts.Add($"{r.AtReboot} disparaîtr{(r.AtReboot > 1 ? "ont" : "a")} au prochain redémarrage.");
            }

            if (r.Refused > 0)
            {
                parts.Add($"{r.Refused} protégé{S(r.Refused)} (Windows en a besoin).");
            }

            if (r.Failed > 0)
            {
                parts.Add($"{r.Failed} n'{(r.Failed > 1 ? "ont" : "a")} pas pu être supprimé{S(r.Failed)}.");
            }

            if (r.VaultId is not null)
            {
                parts.Add("Une sauvegarde permet de tout remettre en place.");
            }

            return string.Join(" ", parts);
        }
    }

    public bool HasProblems => Problems.Count > 0;

    private static string S(int n) => n > 1 ? "s" : "";

    /// <summary>Ouvre la fenêtre en mode « recherche en cours ».</summary>
    public void Start(string kind, AppRow? app, string name, string busyText)
    {
        _kind = kind;
        _name = name;
        App = app;
        _analysis = null;
        Rows.Clear();
        Problems.Clear();
        Result = null;
        BusyText = busyText;
        Busy = true;
        RaiseAll();
    }

    public void Load(CleanerAnalysis analysis)
    {
        _analysis = analysis;
        Rows.Clear();
        foreach (var item in analysis.Items)
        {
            Rows.Add(new LeftoverRow(item, SelectionChanged));
        }

        Result = null;
        Problems.Clear();
        Busy = false;
        RowsView.Refresh();
        RaiseAll();
    }

    public void SetBusy(string text)
    {
        BusyText = text;
        Busy = true;
        RaiseAll();
    }

    public void StopBusy()
    {
        Busy = false;
        RaiseAll();
    }

    public void SetResult(CleanerRemoveResult result)
    {
        Result = result;
        Problems.Clear();
        foreach (var o in result.Items.Where(o => o.Outcome is ItemOutcome.Echec or ItemOutcome.Refuse or ItemOutcome.AuRedemarrage))
        {
            Problems.Add(new OutcomeRow(o.Display, o.Path, o.Outcome, o.Detail));
        }

        var gone = result.Items.Where(o => o.Outcome is ItemOutcome.Supprime or ItemOutcome.AuRedemarrage or ItemOutcome.Absent).Select(o => o.Id).ToHashSet();
        foreach (var row in Rows.Where(r => gone.Contains(r.Item.Id)).ToList())
        {
            Rows.Remove(row);
        }

        Busy = false;
        RaiseAll();
    }

    private void Select(Func<LeftoverRow, bool> predicate)
    {
        foreach (var r in Rows)
        {
            r.SetSilently(predicate(r));
        }

        SelectionChanged();
    }

    private void SelectionChanged()
    {
        OnPropertyChanged(nameof(SelectedCount));
        OnPropertyChanged(nameof(RemoveText));
        OnPropertyChanged(nameof(PersonalSelected));
        CommandManager.InvalidateRequerySuggested();
    }

    private void RaiseAll()
    {
        foreach (string p in new[]
                 {
                     nameof(Kind), nameof(Analysis), nameof(State), nameof(Headline), nameof(SubText), nameof(Warning), nameof(ResultTitle), nameof(ResultText),
                     nameof(HasProblems)
                 })
        {
            OnPropertyChanged(p);
        }

        SelectionChanged();
    }
}

/// <summary>Une catégorie de fichiers inutiles.</summary>
public sealed class JunkRow : ObservableObject
{
    private readonly Action _changed;
    private bool _selected;

    public JunkRow(JunkCategory category, Action changed)
    {
        Category = category;
        _changed = changed;
        _selected = category.Recommended && category.Available && category.SizeBytes > 0;
    }

    public JunkCategory Category { get; }

    public bool IsSelected
    {
        get => _selected;
        set
        {
            if (Set(ref _selected, value && CanSelect))
            {
                _changed();
            }
        }
    }

    public bool CanSelect => Category.Available && Category.SizeBytes > 0;
    public string Name => Category.Name;
    public string Description => Category.Note is { Length: > 0 } note ? $"{Category.Description} {note}" : Category.Description;
    public string Glyph => string.IsNullOrEmpty(Category.Glyph) ? "\uE74D" : Category.Glyph;
    public string SizeText => Category.SizeBytes > 0 ? BytesConverter.Format(Category.SizeBytes) : "Vide";
}

/// <summary>Une sauvegarde (ce qui a été supprimé, gardé quelques jours).</summary>
public sealed record VaultRow(VaultEntry Entry)
{
    public string Id => Entry.Id;
    public string Label => Entry.Label;
    public bool Restored => Entry.Restored;
    public bool CanRestore => !Entry.Restored;
    public string Meta => $"{Entry.Items} élément{(Entry.Items > 1 ? "s" : "")} · {BytesConverter.Format(Entry.SizeBytes)} · {TimeAgoConverter.Format(Entry.CreatedUtc)}";
    public string Tip => string.Join("\n", Entry.Preview.Take(6)) + (Entry.Items > 6 ? $"\n… et {Entry.Items - 6} autre(s)" : "");

    public string ExpiresText
    {
        get
        {
            if (Entry.Restored)
            {
                return "Remise en place";
            }

            var left = Entry.ExpiresUtc - DateTime.UtcNow;
            return left.TotalHours < 1 ? "Expire dans moins d'une heure"
                : left.TotalDays < 1 ? $"Expire dans {(int)left.TotalHours} h"
                : $"Expire dans {(int)Math.Ceiling(left.TotalDays)} jour{(left.TotalDays > 1 ? "s" : "")}";
        }
    }
}

/// <summary>
/// Page « Désinstalleur » : trois onglets (Applications, Nettoyage, Fichiers bloqués), et des fenêtres pour les restes, les sauvegardes
/// et les réglages. Tout le travail est fait par le service ; chaque suppression est vérifiée par la protection du système.
/// </summary>
public sealed class CleanerViewModel : ObservableObject
{
    private readonly MainViewModel _shell;
    private readonly DispatcherTimer _save;
    private readonly DispatcherTimer _watch;
    private CleanerSettings _s = new();
    private bool _loading;
    private bool _loaded;
    private bool _appsLoaded;
    private string _tab = "apps";
    private string _sheet = "";
    private string _search = "";
    private string _appSort = "name";
    private AppRow? _selectedApp;
    private bool _appsLoading;
    private JunkReport? _junk;
    private JunkCleanResult? _junkResult;
    private string _forcePath = "";
    private ForceInspection? _inspection;
    private CleanerRemoveResult? _forceResult;
    private bool _closeLockers;
    private AppRow? _watchApp;
    private Process? _watchProcess;
    private DateTime _watchStarted;
    private DateTime? _watchExited;
    private string _watchText = "";
    private DateTime _lastAppsPoll;
    private readonly List<string> _running = new();

    public CleanerViewModel(MainViewModel shell)
    {
        _shell = shell;
        AppsView = CollectionViewSource.GetDefaultView(Apps);
        AppsView.Filter = o => o is AppRow r && MatchesApp(r);
        ApplyAppSort();
        Analysis = new AnalysisPanel(RemoveAsync);

        _save = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(600) };
        _save.Tick += async (_, _) =>
        {
            _save.Stop();
            await SaveAsync();
        };
        _watch = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3) };
        _watch.Tick += async (_, _) =>
        {
            try
            {
                await WatchTickAsync();
            }
            catch (Exception ex)
            {
                _shell.ShowToast("Désinstalleur", ex.Message, Severity.Medium);
            }
        };

        RefreshAppsCommand = new AsyncCommand(LoadAppsAsync, () => shell.IsOnline && !AppsLoading);
        UninstallCommand = new AsyncCommand(p => UninstallAsync(p as AppRow ?? SelectedApp), p => (p as AppRow ?? SelectedApp)?.CanAct == true && !IsWatching && !IsBusy);
        OpenLocationCommand = new RelayCommand(OpenLocation, () => SelectedApp?.HasLocation == true);
        WatchFindNowCommand = new AsyncCommand(() => FinishWatchAsync(force: true), () => IsWatching);
        WatchStopCommand = new RelayCommand(StopWatch, () => IsWatching);
        PhantomsCommand = new AsyncCommand(PhantomsAsync, () => (shell.IsOnline || shell.DemoMode) && !Running("phantoms"));
        JunkScanCommand = new AsyncCommand(JunkScanAsync, () => (shell.IsOnline || shell.DemoMode) && !Running("junk") && !Running("clean"));
        JunkCleanCommand = new AsyncCommand(JunkCleanAsync, () => JunkSelectedCount > 0 && !Running("clean") && !Running("junk"));
        BrowseForceFileCommand = new AsyncCommand(BrowseForceFileAsync, () => !Running("inspect") && !Running("force"));
        BrowseForceFolderCommand = new AsyncCommand(BrowseForceFolderAsync, () => !Running("inspect") && !Running("force"));
        ForceCommand = new AsyncCommand(ForceAsync, () => Inspection is { Exists: true, Guard: null } && !Running("force"));
        ClearForceCommand = new RelayCommand(ClearForce);
        RestoreVaultCommand = new AsyncCommand(RestoreVaultAsync, p => p is VaultRow { Restored: false } && !Running("restore"));
        DeleteVaultCommand = new AsyncCommand(DeleteVaultAsync, p => p is VaultRow && !Running("purge"));
        PurgeVaultCommand = new AsyncCommand(PurgeVaultAsync, () => Vault.Count > 0 && !Running("purge"));
        OpenTabCommand = new RelayCommand(p => Tab = p as string ?? "apps");
        OpenVaultCommand = new AsyncCommand(OpenVaultAsync);
        OpenSettingsCommand = new RelayCommand(() => Sheet = "settings");
        CloseSheetCommand = new RelayCommand(CloseSheet);
        ResetSettingsCommand = new AsyncCommand(ResetSettingsAsync);
    }

    // ------------------------------------------------------------------ Collections et commandes

    public ObservableCollection<AppRow> Apps { get; } = new();
    public ICollectionView AppsView { get; }
    public AnalysisPanel Analysis { get; }
    public ObservableCollection<JunkRow> Junk { get; } = new();
    public ObservableCollection<VaultRow> Vault { get; } = new();
    public ObservableCollection<OutcomeRow> ForceProblems { get; } = new();

    public IReadOnlyList<Pick<string>> AppSortChoices { get; } = new[]
    {
        new Pick<string>("name", "Nom"), new Pick<string>("size", "Taille"), new Pick<string>("date", "Date d'installation")
    };

    public ICommand RefreshAppsCommand { get; }
    public ICommand UninstallCommand { get; }
    public ICommand OpenLocationCommand { get; }
    public ICommand WatchFindNowCommand { get; }
    public ICommand WatchStopCommand { get; }
    public ICommand PhantomsCommand { get; }
    public ICommand JunkScanCommand { get; }
    public ICommand JunkCleanCommand { get; }
    public ICommand BrowseForceFileCommand { get; }
    public ICommand BrowseForceFolderCommand { get; }
    public ICommand ForceCommand { get; }
    public ICommand ClearForceCommand { get; }
    public ICommand RestoreVaultCommand { get; }
    public ICommand DeleteVaultCommand { get; }
    public ICommand PurgeVaultCommand { get; }
    public ICommand OpenTabCommand { get; }
    public ICommand OpenVaultCommand { get; }
    public ICommand OpenSettingsCommand { get; }
    public ICommand CloseSheetCommand { get; }
    public ICommand ResetSettingsCommand { get; }

    /// <summary>apps, junk ou force.</summary>
    public string Tab
    {
        get => _tab;
        set => Set(ref _tab, value is "apps" or "junk" or "force" ? value : "apps");
    }

    /// <summary>Fenêtre ouverte par-dessus la page : analysis, vault, settings (vide = aucune).</summary>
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

    private void CloseSheet()
    {
        if (Sheet == "analysis" && Analysis.Busy)
        {
            return; // une recherche ou une suppression est en cours : on la laisse finir
        }

        Sheet = "";
    }

    // ------------------------------------------------------------------ Travail en cours

    private bool Running(string kind) => _running.Contains(kind);
    public bool IsBusy => _running.Count > 0;

    public string BusyText => _running.LastOrDefault() switch
    {
        "uninstall" => "Désinstallation en cours…",
        "analyze" => "Recherche de ce que l'application a laissé…",
        "phantoms" => "Recherche des traces d'anciennes applications…",
        "remove" => "Suppression en cours…",
        "junk" => "Mesure des fichiers inutiles…",
        "clean" => "Nettoyage en cours…",
        "inspect" => "Examen du fichier…",
        "force" => "Suppression en cours…",
        "restore" => "Remise en place…",
        "purge" => "Suppression des sauvegardes…",
        _ => ""
    };

    private void RaiseBusy()
    {
        OnPropertyChanged(nameof(IsBusy));
        OnPropertyChanged(nameof(BusyText));
        CommandManager.InvalidateRequerySuggested();
    }

    /// <summary>Lance un travail côté service et attend son résultat.</summary>
    private async Task<T?> RunJobAsync<T>(string kind, string command, object? data) where T : class
    {
        _running.Add(kind);
        RaiseBusy();
        try
        {
            var job = await _shell.Client.RequestAsync<CleanerJob>(command, data, 60_000);
            if (job is null)
            {
                return null;
            }

            while (true)
            {
                await Task.Delay(kind == "uninstall" ? 1500 : 700);
                var r = await _shell.Client.RequestAsync<CleanerJobResult>(IpcCommands.CleanerResult, new CleanerJobRequest(job.Id));
                if (r is null)
                {
                    return null;
                }

                if (r.Job.State == CleanerJobState.EnCours)
                {
                    continue;
                }

                if (r.Job.State == CleanerJobState.Echec)
                {
                    throw new InvalidOperationException(r.Job.Error ?? "L'opération n'a pas abouti.");
                }

                return IpcProtocol.FromElement<T>(r.Data);
            }
        }
        finally
        {
            _running.Remove(kind);
            RaiseBusy();
        }
    }

    // ------------------------------------------------------------------ Activation

    public async Task ActivateAsync()
    {
        if (_shell.DemoMode)
        {
            if (!_loaded)
            {
                LoadDemo();
                _loaded = true;
            }

            return;
        }

        if (!_shell.IsConnected)
        {
            return;
        }

        if (await _shell.Client.RequestAsync<CleanerStatus>(IpcCommands.CleanerStatus) is { } status)
        {
            if (!_save.IsEnabled)
            {
                LoadSettings(status.Settings);
            }

            _loaded = true;
        }

        if (!_appsLoaded)
        {
            await LoadAppsAsync();
        }

        await LoadVaultAsync();
    }

    // ------------------------------------------------------------------ Applications

    public bool AppsLoading
    {
        get => _appsLoading;
        private set => Set(ref _appsLoading, value);
    }

    public string Search
    {
        get => _search;
        set
        {
            if (Set(ref _search, value))
            {
                RefreshApps();
            }
        }
    }

    public string AppSort
    {
        get => _appSort;
        set
        {
            if (Set(ref _appSort, value))
            {
                ApplyAppSort();
            }
        }
    }

    public int VisibleApps => AppsView.Cast<object>().Count();
    public bool NoMatch => Apps.Count > 0 && VisibleApps == 0;

    public string AppsSummary => Apps.Count == 0 ? ""
        : $"{Apps.Count:N0} application{(Apps.Count > 1 ? "s" : "")} · {BytesConverter.Format(Apps.Sum(a => a.SizeBytes))}";

    public AppRow? SelectedApp
    {
        get => _selectedApp;
        set
        {
            if (Set(ref _selectedApp, value))
            {
                OnPropertyChanged(nameof(HasSelectedApp));
                CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    public bool HasSelectedApp => SelectedApp is not null;

    private void RefreshApps()
    {
        AppsView.Refresh();
        OnPropertyChanged(nameof(VisibleApps));
        OnPropertyChanged(nameof(NoMatch));
    }

    private bool MatchesApp(AppRow r)
    {
        if (string.IsNullOrWhiteSpace(Search))
        {
            return true;
        }

        string q = Search.Trim();
        return r.Name.Contains(q, StringComparison.OrdinalIgnoreCase) || r.Publisher.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private void ApplyAppSort()
    {
        using (AppsView.DeferRefresh())
        {
            AppsView.SortDescriptions.Clear();
            switch (AppSort)
            {
                case "size":
                    AppsView.SortDescriptions.Add(new SortDescription(nameof(AppRow.SizeBytes), ListSortDirection.Descending));
                    break;
                case "date":
                    AppsView.SortDescriptions.Add(new SortDescription(nameof(AppRow.InstallSort), ListSortDirection.Descending));
                    break;
            }

            AppsView.SortDescriptions.Add(new SortDescription(nameof(AppRow.Name), ListSortDirection.Ascending));
        }
    }

    private async Task LoadAppsAsync()
    {
        if (_shell.DemoMode || !_shell.IsConnected)
        {
            return;
        }

        AppsLoading = true;
        try
        {
            var list = await _shell.Client.RequestAsync<List<InstalledApp>>(IpcCommands.CleanerApps, null, 60_000) ?? new List<InstalledApp>();
            SetApps(list);
            _appsLoaded = true;
        }
        finally
        {
            AppsLoading = false;
        }
    }

    private void SetApps(IEnumerable<InstalledApp> list, bool loadIconsNow = false)
    {
        string? keep = SelectedApp?.Id;
        Apps.Clear();
        foreach (var a in list)
        {
            Apps.Add(new AppRow(a, loadIconsNow));
        }

        SelectedApp = keep is null ? null : Apps.FirstOrDefault(a => a.Id == keep);
        RefreshApps();
        OnPropertyChanged(nameof(AppsSummary));
    }

    private void OpenLocation()
    {
        if (SelectedApp?.Location is { } dir && Directory.Exists(dir))
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{dir}\"") { UseShellExecute = true });
        }
    }

    // ------------------------------------------------------------------ Désinstallation

    private async Task UninstallAsync(AppRow? app)
    {
        if (app is null)
        {
            return;
        }

        if (app.Protected)
        {
            _shell.ShowToast("Désinstallation impossible", app.App.ProtectedReason ?? "Windows a besoin de ce programme.", Severity.Medium);
            return;
        }

        if (app.Orphan)
        {
            await AnalyzeAsync(app, afterUninstall: false);
            return;
        }

        bool viaService = app.IsStore || (PreferQuiet && app.CanQuiet);
        string shared = app.Shared ? $"\n\nAttention : {app.App.SharedReason ?? "d'autres programmes en ont peut-être besoin."}" : "";
        string how = viaService
            ? "Rempart la désinstalle, puis recherche ce qu'elle laisse derrière elle (fichiers, réglages, raccourcis)."
            : "Son programme de désinstallation va s'ouvrir : suivez ses étapes. Rempart recherchera ensuite ce qu'elle laisse derrière elle.";
        if (!await _shell.ConfirmAsync($"Désinstaller « {app.Name} » ?", how + shared, "Désinstaller"))
        {
            return;
        }

        if (_shell.DemoMode)
        {
            OpenAnalysis("leftovers", app, app.Name, "");
            Analysis.Load(DemoAnalysis(app.Name));
            return;
        }

        if (viaService)
        {
            OpenAnalysis("leftovers", app, app.Name, $"Désinstallation de « {app.Name} »…");
            CleanerUninstallOutcome? outcome = null;
            try
            {
                outcome = await RunJobAsync<CleanerUninstallOutcome>("uninstall", IpcCommands.CleanerUninstall, new CleanerUninstallRequest(app.Id));
            }
            finally
            {
                if (outcome?.Ok != true)
                {
                    Analysis.StopBusy();
                    Sheet = "";
                }
            }

            if (outcome is null)
            {
                return;
            }

            if (!outcome.Ok)
            {
                _shell.ShowToast($"« {app.Name} » n'a pas été désinstallée", outcome.Message, Severity.Medium);
                return;
            }

            await LoadAppsAsync();
            if (outcome.Analysis is { } found)
            {
                Analysis.Load(found);
            }
            else
            {
                await AnalyzeAsync(app, afterUninstall: true);
            }

            return;
        }

        StartInteractive(app);
    }

    /// <summary>Découpe la commande de désinstallation du registre en programme + arguments (guillemets absents, MSI…).</summary>
    internal static (string File, string Args)? ParseUninstall(InstalledApp app)
    {
        string? cmd = app.UninstallString?.Trim();
        if (string.IsNullOrEmpty(cmd))
        {
            return app.IsMsi && !string.IsNullOrEmpty(app.ProductCode) ? ("msiexec.exe", $"/x {app.ProductCode}") : null;
        }

        cmd = Environment.ExpandEnvironmentVariables(cmd);
        var msi = Regex.Match(cmd, @"^\s*""?(?:[a-z]:\\[^""]*\\)?msiexec(?:\.exe)?""?\s+(.*)$", RegexOptions.IgnoreCase);
        if (msi.Success)
        {
            return ("msiexec.exe", Regex.Replace(msi.Groups[1].Value, @"/I\s*(\{[0-9A-F-]+\})", "/X$1", RegexOptions.IgnoreCase));
        }

        if (cmd.StartsWith('"'))
        {
            int end = cmd.IndexOf('"', 1);
            if (end > 1)
            {
                return (cmd[1..end], cmd[(end + 1)..].Trim());
            }
        }

        int idx = 0;
        while ((idx = cmd.IndexOf(".exe", idx, StringComparison.OrdinalIgnoreCase)) >= 0)
        {
            string file = cmd[..(idx + 4)];
            if (File.Exists(file))
            {
                return (file, cmd[(idx + 4)..].Trim());
            }

            idx += 4;
        }

        int space = cmd.IndexOf(' ');
        return space < 0 ? (cmd, "") : (cmd[..space], cmd[(space + 1)..].Trim());
    }

    private void StartInteractive(AppRow app)
    {
        var parsed = ParseUninstall(app.App);
        if (parsed is null)
        {
            _shell.ShowToast("Pas de programme de désinstallation", "Cette application n'en indique aucun. Rempart peut quand même supprimer ce qu'elle a laissé.", Severity.Medium);
            return;
        }

        try
        {
            _watchProcess = Process.Start(new ProcessStartInfo(parsed.Value.File, parsed.Value.Args) { UseShellExecute = true });
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            _shell.ShowToast("Désinstallation annulée", "L'autorisation administrateur a été refusée.", Severity.Low);
            return;
        }

        _watchApp = app;
        _watchStarted = DateTime.UtcNow;
        _watchExited = null;
        WatchText = "Suivez les étapes de son programme de désinstallation. Rempart attend qu'il ait fini pour rechercher ce qui reste.";
        RaiseWatch();
        _watch.Start();
    }

    public bool IsWatching => _watchApp is not null;
    public AppRow? WatchApp => _watchApp;
    public string WatchTitle => _watchApp is null ? "" : $"Désinstallation de « {_watchApp.Name} »";

    public string WatchText
    {
        get => _watchText;
        private set => Set(ref _watchText, value);
    }

    private void RaiseWatch()
    {
        OnPropertyChanged(nameof(IsWatching));
        OnPropertyChanged(nameof(WatchApp));
        OnPropertyChanged(nameof(WatchTitle));
        CommandManager.InvalidateRequerySuggested();
    }

    private async Task WatchTickAsync()
    {
        if (_watchApp is null)
        {
            _watch.Stop();
            return;
        }

        try
        {
            if (_watchProcess is { HasExited: true } && _watchExited is null)
            {
                _watchExited = DateTime.UtcNow;
            }
        }
        catch
        {
            _watchExited ??= DateTime.UtcNow;
        }

        if (DateTime.UtcNow - _lastAppsPoll < TimeSpan.FromSeconds(3))
        {
            return;
        }

        _lastAppsPoll = DateTime.UtcNow;
        List<InstalledApp>? list;
        try
        {
            list = await _shell.Client.RequestAsync<List<InstalledApp>>(IpcCommands.CleanerApps, null, 60_000);
        }
        catch
        {
            return;
        }

        if (list is null || _watchApp is null)
        {
            return;
        }

        if (list.All(a => a.Id != _watchApp.Id))
        {
            SetApps(list);
            await FinishWatchAsync(force: false);
            return;
        }

        if (_watchExited is { } exited && DateTime.UtcNow - exited > TimeSpan.FromSeconds(12))
        {
            WatchText = "Le programme de désinstallation s'est fermé, mais l'application est toujours là : il a peut-être été annulé. " +
                        "Cliquez sur « J'ai terminé » pour rechercher ce qui reste.";
        }

        if (DateTime.UtcNow - _watchStarted > TimeSpan.FromMinutes(45))
        {
            StopWatch();
        }
    }

    private async Task FinishWatchAsync(bool force)
    {
        var app = _watchApp;
        if (app is null)
        {
            return;
        }

        _watch.Stop();
        _watchApp = null;
        _watchProcess = null;
        RaiseWatch();
        await AnalyzeAsync(app, afterUninstall: true);
        if (force)
        {
            await LoadAppsAsync();
        }
    }

    private void StopWatch()
    {
        _watch.Stop();
        _watchApp = null;
        _watchProcess = null;
        RaiseWatch();
    }

    // ------------------------------------------------------------------ Ce qu'une application a laissé

    private void OpenAnalysis(string kind, AppRow? app, string name, string busyText)
    {
        Analysis.BackupText = Backup
            ? $"Une sauvegarde est gardée {_s.VaultDays} jour{(_s.VaultDays > 1 ? "s" : "")} : tout peut être remis en place."
            : "Sauvegarde désactivée : la suppression sera définitive.";
        Analysis.Start(kind, app, name, busyText);
        Sheet = "analysis";
    }

    private async Task AnalyzeAsync(AppRow app, bool afterUninstall)
    {
        OpenAnalysis("leftovers", app, app.Name, $"Recherche de ce que « {app.Name} » a laissé…");
        if (_shell.DemoMode)
        {
            Analysis.Load(DemoAnalysis(app.Name));
            return;
        }

        CleanerAnalysis? analysis = null;
        try
        {
            analysis = await RunJobAsync<CleanerAnalysis>("analyze", IpcCommands.CleanerAnalyze, new CleanerAppRequest(app.Id, afterUninstall));
        }
        finally
        {
            if (analysis is null)
            {
                Analysis.StopBusy();
                Sheet = "";
            }
        }

        if (analysis is not null)
        {
            Analysis.Load(analysis);
        }
    }

    private async Task PhantomsAsync()
    {
        OpenAnalysis("phantoms", null, "", "Recherche des traces d'anciennes applications…");
        if (_shell.DemoMode)
        {
            Analysis.Load(DemoPhantoms());
            return;
        }

        CleanerAnalysis? analysis = null;
        try
        {
            analysis = await RunJobAsync<CleanerAnalysis>("phantoms", IpcCommands.CleanerPhantoms, null);
        }
        finally
        {
            if (analysis is null)
            {
                Analysis.StopBusy();
                Sheet = "";
            }
        }

        if (analysis is not null)
        {
            Analysis.Load(analysis);
        }
    }

    private async Task RemoveAsync(AnalysisPanel panel)
    {
        var items = panel.Rows.Where(r => r.IsSelected).Select(r => r.Item).ToList();
        if (items.Count == 0)
        {
            return;
        }

        if (panel.PersonalSelected && !await _shell.ConfirmAsync("Supprimer aussi des données personnelles ?",
                "La sélection contient des documents ou des sauvegardes (de jeux, par exemple). Décochez-les si vous voulez les garder.", "Supprimer quand même"))
        {
            return;
        }

        CleanerRemoveResult? result;
        if (_shell.DemoMode)
        {
            result = new CleanerRemoveResult
            {
                Removed = items.Count, Bytes = items.Sum(i => i.SizeBytes), VaultId = Backup ? "demo" : null, Summary = $"{items.Count} supprimé(s)",
                Items = items.Select(i => new RemovalOutcome { Id = i.Id, Display = i.Display, Path = i.Path, Outcome = ItemOutcome.Supprime }).ToList()
            };
        }
        else
        {
            panel.SetBusy("Suppression en cours…");
            string label = panel.Kind == "phantoms" ? "Traces d'anciennes applications" : panel.App?.Name ?? panel.Analysis?.Title ?? "Restes";
            try
            {
                result = await RunJobAsync<CleanerRemoveResult>("remove", IpcCommands.CleanerRemove,
                    new CleanerRemoveRequest { Label = label, AppId = panel.Analysis?.AppId, Items = items, Backup = Backup });
            }
            finally
            {
                panel.StopBusy();
            }
        }

        if (result is null)
        {
            return;
        }

        panel.SetResult(result);
        if (!_shell.DemoMode)
        {
            await LoadVaultAsync();
        }
    }

    // ------------------------------------------------------------------ Nettoyage

    public JunkReport? JunkReport
    {
        get => _junk;
        private set
        {
            if (Set(ref _junk, value))
            {
                OnPropertyChanged(nameof(HasJunk));
            }
        }
    }

    public bool HasJunk => JunkReport is not null;

    public JunkCleanResult? JunkResult
    {
        get => _junkResult;
        private set
        {
            if (Set(ref _junkResult, value))
            {
                OnPropertyChanged(nameof(JunkResultText));
            }
        }
    }

    public int JunkSelectedCount => Junk.Count(j => j.IsSelected);
    public string JunkSelectedSize => BytesConverter.Format(Junk.Where(j => j.IsSelected).Sum(j => j.Category.SizeBytes));
    public string JunkCleanText => JunkSelectedCount == 0 ? "Nettoyer" : $"Nettoyer {JunkSelectedSize}";

    public string JunkHeadline => JunkReport is null ? "Libérez de l'espace"
        : JunkReport.TotalBytes <= 0 ? "Rien à nettoyer"
        : $"{BytesConverter.Format(JunkReport.TotalBytes)} peuvent être libérés";

    public string JunkSubText => JunkReport is null
        ? "Rempart repère les fichiers dont Windows n'a plus besoin : temporaires, caches, restes de mises à jour. Vos documents ne sont jamais touchés."
        : $"Mesuré {TimeAgoConverter.Format(JunkReport.ScannedUtc)}. Vos documents, mots de passe et favoris ne sont jamais touchés.";

    public string JunkResultText => JunkResult is not { } r ? ""
        : $"{BytesConverter.Format(r.Bytes)} libérés." + (r.Skipped > 0 ? $" {r.Skipped:N0} fichier{(r.Skipped > 1 ? "s" : "")} en cours d'utilisation {(r.Skipped > 1 ? "ont été laissés" : "a été laissé")} de côté." : "");

    private void JunkChanged()
    {
        OnPropertyChanged(nameof(JunkSelectedCount));
        OnPropertyChanged(nameof(JunkSelectedSize));
        OnPropertyChanged(nameof(JunkCleanText));
        CommandManager.InvalidateRequerySuggested();
    }

    private void SetJunk(JunkReport? report)
    {
        JunkReport = report;
        Junk.Clear();
        foreach (var c in (report?.Categories ?? new List<JunkCategory>()).OrderByDescending(c => c.SizeBytes))
        {
            Junk.Add(new JunkRow(c, JunkChanged));
        }

        OnPropertyChanged(nameof(JunkHeadline));
        OnPropertyChanged(nameof(JunkSubText));
        JunkChanged();
    }

    private async Task JunkScanAsync()
    {
        JunkResult = null;
        if (_shell.DemoMode)
        {
            SetJunk(DemoJunk());
            return;
        }

        SetJunk(await RunJobAsync<JunkReport>("junk", IpcCommands.CleanerJunk, null));
    }

    private async Task JunkCleanAsync()
    {
        var chosen = Junk.Where(j => j.IsSelected).ToList();
        if (chosen.Count == 0 || !await _shell.ConfirmAsync($"Libérer {JunkSelectedSize} ?",
                $"Seront vidés : {string.Join(", ", chosen.Select(c => c.Name.ToLowerInvariant()))}.\n\nCes fichiers ne servent plus ; ceux en cours d'utilisation sont laissés de côté. " +
                "Ce nettoyage ne garde pas de sauvegarde.", "Nettoyer"))
        {
            return;
        }

        JunkCleanResult? result = _shell.DemoMode
            ? new JunkCleanResult { Bytes = chosen.Sum(c => c.Category.SizeBytes), Files = chosen.Sum(c => c.Category.Files), Skipped = 12, Summary = $"{JunkSelectedSize} libérés" }
            : await RunJobAsync<JunkCleanResult>("clean", IpcCommands.CleanerClean, new JunkCleanRequest { Categories = chosen.Select(c => c.Category.Id).ToList() });
        if (result is null)
        {
            return;
        }

        if (!_shell.DemoMode)
        {
            SetJunk(await RunJobAsync<JunkReport>("junk", IpcCommands.CleanerJunk, null));
        }

        JunkResult = result;
    }

    // ------------------------------------------------------------------ Fichiers bloqués

    public string ForcePath
    {
        get => _forcePath;
        private set => Set(ref _forcePath, value);
    }

    public ForceInspection? Inspection
    {
        get => _inspection;
        private set
        {
            if (Set(ref _inspection, value))
            {
                foreach (string p in new[] { nameof(HasInspection), nameof(InspectionName), nameof(InspectionMeta), nameof(InspectionMissing), nameof(LockersText), nameof(HasLockers), nameof(InspectionGlyph) })
                {
                    OnPropertyChanged(p);
                }

                CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    public bool HasInspection => Inspection is not null;
    public bool InspectionMissing => Inspection is { Exists: false };
    public string InspectionGlyph => Inspection?.IsDirectory == true ? "\uE8B7" : "\uE8A5";
    public string InspectionName => Inspection is null ? "" : Path.GetFileName(Inspection.Path.TrimEnd('\\')) is { Length: > 0 } n ? n : Inspection.Path;

    public string InspectionMeta => Inspection is null ? ""
        : !Inspection.Exists ? "Ce fichier ou ce dossier n'existe pas (ou plus)."
        : Inspection.IsDirectory ? $"Dossier · {Inspection.Files:N0} fichier{(Inspection.Files > 1 ? "s" : "")} · {BytesConverter.Format(Inspection.SizeBytes)}"
        : $"Fichier · {BytesConverter.Format(Inspection.SizeBytes)}";

    public bool HasLockers => Inspection?.LockedBy.Count > 0;
    public string LockersText => Inspection is null ? "" : $"Fermer les programmes qui l'utilisent ({string.Join(", ", Inspection.LockedBy)})";

    public bool CloseLockers
    {
        get => _closeLockers;
        set => Set(ref _closeLockers, value);
    }

    public CleanerRemoveResult? ForceResult
    {
        get => _forceResult;
        private set
        {
            if (Set(ref _forceResult, value))
            {
                OnPropertyChanged(nameof(ForceResultTitle));
                OnPropertyChanged(nameof(ForceResultText));
                OnPropertyChanged(nameof(HasForceProblems));
            }
        }
    }

    public string ForceResultTitle => ForceResult is not { } r ? ""
        : r.Removed > 0 ? "Supprimé"
        : r.AtReboot > 0 ? "Suppression programmée"
        : "Suppression impossible";

    public string ForceResultText => ForceResult is not { } r ? ""
        : r.Removed > 0 ? $"{BytesConverter.Format(r.Bytes)} libérés." + (r.VaultId is not null ? " Une sauvegarde permet de le remettre en place." : "")
        : r.AtReboot > 0 ? "Il disparaîtra au prochain redémarrage de l'ordinateur."
        : "Voici ce qui l'a empêché :";

    public bool HasForceProblems => ForceProblems.Count > 0;

    private async Task BrowseForceFileAsync()
    {
        var dialog = new OpenFileDialog { Title = "Fichier que Windows refuse de supprimer", CheckFileExists = false, ValidateNames = false };
        if (dialog.ShowDialog() == true)
        {
            await InspectAsync(dialog.FileName);
        }
    }

    private async Task BrowseForceFolderAsync()
    {
        var dialog = new OpenFolderDialog { Title = "Dossier que Windows refuse de supprimer" };
        if (dialog.ShowDialog() == true)
        {
            await InspectAsync(dialog.FolderName);
        }
    }

    /// <summary>Glisser-déposer ou parcourir : Rempart examine ce qui empêche la suppression.</summary>
    public async Task InspectAsync(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        ForcePath = path.Trim().Trim('"');
        Tab = "force";
        ForceResult = null;
        ForceProblems.Clear();
        if (_shell.DemoMode)
        {
            Inspection = DemoInspection(ForcePath);
            CloseLockers = true;
            return;
        }

        Inspection = null;
        Inspection = await RunJobAsync<ForceInspection>("inspect", IpcCommands.CleanerInspect, new CleanerPathRequest(ForcePath));
        CloseLockers = Inspection?.LockedBy.Count > 0;
    }

    private void ClearForce()
    {
        Inspection = null;
        ForceResult = null;
        ForceProblems.Clear();
        ForcePath = "";
    }

    private async Task ForceAsync()
    {
        if (Inspection is not { Exists: true, Guard: null } insp)
        {
            return;
        }

        string what = insp.IsDirectory ? $"le dossier « {InspectionName} » et ses {insp.Files:N0} fichiers" : $"« {InspectionName} »";
        string lockers = CloseLockers && insp.LockedBy.Count > 0 ? $"\n\nCes programmes seront fermés : {string.Join(", ", insp.LockedBy)}." : "";
        string backup = Backup ? "Une sauvegarde est gardée si c'est possible." : "La suppression sera définitive.";
        if (!await _shell.ConfirmAsync("Supprimer ?", $"Rempart va supprimer {what}.\n\n{backup}{lockers}", "Supprimer"))
        {
            return;
        }

        CleanerRemoveResult? r = _shell.DemoMode
            ? new CleanerRemoveResult
            {
                Removed = 1, Bytes = insp.SizeBytes, Summary = "1 supprimé", VaultId = "demo",
                Items = new List<RemovalOutcome> { new() { Display = InspectionName, Path = insp.Path, Outcome = ItemOutcome.Supprime } }
            }
            : await RunJobAsync<CleanerRemoveResult>("force", IpcCommands.CleanerForce, new ForceRequest { Path = insp.Path, CloseLockers = CloseLockers, Backup = Backup });
        if (r is null)
        {
            return;
        }

        ForceProblems.Clear();
        foreach (var o in r.Items.Where(o => o.Outcome is ItemOutcome.Echec or ItemOutcome.Refuse))
        {
            ForceProblems.Add(new OutcomeRow(o.Display, o.Path, o.Outcome, o.Detail));
        }

        Inspection = null;
        ForceResult = r;
        if (!_shell.DemoMode)
        {
            await LoadVaultAsync();
        }
    }

    // ------------------------------------------------------------------ Sauvegardes

    public int VaultCount => Vault.Count(v => !v.Restored);
    public string VaultButtonText => VaultCount > 0 ? $"Sauvegardes ({VaultCount})" : "Sauvegardes";
    public string VaultTotal => BytesConverter.Format(Vault.Where(v => !v.Restored).Sum(v => v.Entry.SizeBytes));

    public string VaultSubText => Vault.Count == 0
        ? "Rien pour l'instant. Ce que vous supprimez ici est gardé quelques jours, au cas où."
        : $"Ce que vous avez supprimé est gardé {_s.VaultDays} jour{(_s.VaultDays > 1 ? "s" : "")} ({VaultTotal}) : vous pouvez tout remettre en place.";

    private async Task OpenVaultAsync()
    {
        Sheet = "vault";
        await LoadVaultAsync();
    }

    private async Task LoadVaultAsync()
    {
        if (_shell.DemoMode || !_shell.IsConnected)
        {
            return;
        }

        SetVault(await _shell.Client.RequestAsync<List<VaultEntry>>(IpcCommands.CleanerVault));
    }

    private void SetVault(List<VaultEntry>? list)
    {
        Vault.Clear();
        foreach (var e in (list ?? new List<VaultEntry>()).OrderByDescending(e => e.CreatedUtc))
        {
            Vault.Add(new VaultRow(e));
        }

        RaiseVault();
    }

    private void RaiseVault()
    {
        OnPropertyChanged(nameof(VaultCount));
        OnPropertyChanged(nameof(VaultButtonText));
        OnPropertyChanged(nameof(VaultTotal));
        OnPropertyChanged(nameof(VaultSubText));
        CommandManager.InvalidateRequerySuggested();
    }

    private async Task RestoreVaultAsync(object? parameter)
    {
        if (parameter is not VaultRow row || !await _shell.ConfirmAsync("Tout remettre en place ?",
                $"« {row.Label} » : les {row.Entry.Items} éléments retrouvent leur emplacement d'origine.", "Restaurer"))
        {
            return;
        }

        if (_shell.DemoMode)
        {
            _shell.ShowToast("Remis en place", row.Label, Severity.Low);
            return;
        }

        var r = await RunJobAsync<CleanerRemoveResult>("restore", IpcCommands.CleanerVaultRestore, new CleanerVaultRequest(row.Id));
        _shell.ShowToast("Remis en place", r?.Summary ?? row.Label, Severity.Low);
        await LoadVaultAsync();
        await LoadAppsAsync();
    }

    private async Task DeleteVaultAsync(object? parameter)
    {
        if (parameter is not VaultRow row || !await _shell.ConfirmAsync("Supprimer cette sauvegarde ?",
                $"« {row.Label} » ne pourra plus être remise en place. Cela libère {BytesConverter.Format(row.Entry.SizeBytes)}.", "Supprimer"))
        {
            return;
        }

        if (_shell.DemoMode)
        {
            Vault.Remove(row);
            RaiseVault();
            return;
        }

        await RunJobAsync<object>("purge", IpcCommands.CleanerVaultPurge, new CleanerVaultRequest(row.Id));
        await LoadVaultAsync();
    }

    private async Task PurgeVaultAsync()
    {
        if (!await _shell.ConfirmAsync("Supprimer toutes les sauvegardes ?", $"{VaultTotal} seront libérés, mais plus rien ne pourra être remis en place.", "Tout supprimer"))
        {
            return;
        }

        if (_shell.DemoMode)
        {
            Vault.Clear();
            RaiseVault();
            return;
        }

        await RunJobAsync<object>("purge", IpcCommands.CleanerVaultPurge, new CleanerVaultRequest("*"));
        await LoadVaultAsync();
    }

    // ------------------------------------------------------------------ Réglages

    private void LoadSettings(CleanerSettings s)
    {
        _loading = true;
        _s = new CleanerSettings
        {
            HuntLevel = s.HuntLevel, Backup = s.Backup, VaultDays = s.VaultDays, ShowSystemComponents = s.ShowSystemComponents, ShowUpdates = s.ShowUpdates,
            PreferQuiet = s.PreferQuiet, ShowStoreApps = s.ShowStoreApps, JunkMinAgeHours = s.JunkMinAgeHours, JunkCategories = s.JunkCategories.ToList(),
            ShowPossible = s.ShowPossible
        };
        foreach (string p in new[]
                 {
                     nameof(HuntLevel), nameof(HuntText), nameof(Backup), nameof(VaultDays), nameof(VaultDaysText), nameof(ShowSystemComponents), nameof(ShowUpdates),
                     nameof(PreferQuiet), nameof(ShowStoreApps), nameof(VaultSubText)
                 })
        {
            OnPropertyChanged(p);
        }

        _loading = false;
    }

    private void Change<T>(T current, T value, Action<T> apply, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(current, value))
        {
            return;
        }

        apply(value);
        OnPropertyChanged(name);
        OnPropertyChanged(nameof(VaultDaysText));
        OnPropertyChanged(nameof(HuntText));
        if (_loading || _shell.DemoMode)
        {
            return;
        }

        _save.Stop();
        _save.Start();
    }

    public HuntLevel HuntLevel { get => _s.HuntLevel; set => Change(_s.HuntLevel, value, v => _s.HuntLevel = v); }

    public string HuntText => _s.HuntLevel switch
    {
        HuntLevel.Prudent => "Seulement ce qui appartient à coup sûr à l'application.",
        HuntLevel.Approfondi => "Tout ce qui lui ressemble. Plus complet, à vérifier avant de supprimer.",
        _ => "Recommandé : ce qui lui appartient sûrement ou très probablement."
    };

    public bool Backup { get => _s.Backup; set => Change(_s.Backup, value, v => _s.Backup = v); }
    public double VaultDays { get => _s.VaultDays; set => Change(_s.VaultDays, (int)Math.Round(value), v => _s.VaultDays = v); }
    public string VaultDaysText => $"Gardée {_s.VaultDays} jour{(_s.VaultDays > 1 ? "s" : "")}, puis supprimée automatiquement.";
    public bool ShowSystemComponents { get => _s.ShowSystemComponents; set => Change(_s.ShowSystemComponents, value, v => _s.ShowSystemComponents = v); }
    public bool ShowUpdates { get => _s.ShowUpdates; set => Change(_s.ShowUpdates, value, v => _s.ShowUpdates = v); }
    public bool PreferQuiet { get => _s.PreferQuiet; set => Change(_s.PreferQuiet, value, v => _s.PreferQuiet = v); }
    public bool ShowStoreApps { get => _s.ShowStoreApps; set => Change(_s.ShowStoreApps, value, v => _s.ShowStoreApps = v); }

    private async Task SaveAsync()
    {
        if (!_shell.IsConnected || !_loaded)
        {
            return;
        }

        try
        {
            if (await _shell.Client.RequestAsync<CleanerSettings>(IpcCommands.CleanerSettings, _s) is { } saved && !_save.IsEnabled)
            {
                LoadSettings(saved);
                if (_appsLoaded)
                {
                    await LoadAppsAsync();
                }
            }
        }
        catch (Exception ex)
        {
            _shell.ShowToast("Réglage non appliqué", ex.Message, Severity.High);
        }
    }

    private async Task ResetSettingsAsync()
    {
        if (!await _shell.ConfirmAsync("Revenir aux réglages recommandés ?", "Vos sauvegardes sont conservées : seuls les réglages changent.", "Rétablir"))
        {
            return;
        }

        LoadSettings(new CleanerSettings());
        if (!_shell.DemoMode)
        {
            await SaveAsync();
        }
    }

    // ------------------------------------------------------------------ Démonstration

    private void LoadDemo()
    {
        var now = DateTime.UtcNow;
        LoadSettings(new CleanerSettings());
        string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string sys = Environment.SystemDirectory;
        string edge = new[] { Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.ProgramFiles }
            .Select(f => Path.Combine(Environment.GetFolderPath(f), @"Microsoft\Edge\Application\msedge.exe")).FirstOrDefault(File.Exists) ?? "";

        SetApps(new List<InstalledApp>
        {
            DemoApp("7-Zip 24.08 (x64)", "Igor Pavlov", "24.08", 5_800_000, -400, Path.Combine(sys, "imageres.dll"), -174, quiet: true),
            DemoApp("Ancien lecteur vidéo", "VideoSoft", "3.2.1", 327_000_000, -900, Path.Combine(sys, "imageres.dll"), -1005),
            DemoApp("Discord", "Discord Inc.", "1.0.9170", 412_000_000, -60, Path.Combine(sys, "imageres.dll"), -1029),
            DemoApp("Jeu de course 2", "Studio Vroum", "1.4", 48_300_000_000, -5, Path.Combine(sys, "imageres.dll"), -186),
            DemoApp("Microsoft Edge", "Microsoft Corporation", "131.0.2903", 720_000_000, -10, edge, 0, prot: true),
            DemoApp("Microsoft Visual C++ 2015-2022 Redistributable (x64)", "Microsoft Corporation", "14.40.33810", 25_000_000, -200, Path.Combine(sys, "imageres.dll"), -109, shared: true),
            DemoApp("Bloc-notes classique", "Microsoft Corporation", "11.2410", 3_200_000, -700, Path.Combine(win, "notepad.exe"), 0),
            DemoApp("Outil de capture", "Inconnu", "", 0, -1200, null, 0, orphan: true),
            DemoApp("Spotify", "Spotify AB", "1.2.50", 380_000_000, -45, null, 0, store: true),
            DemoApp("Visionneuse de photos", "Microsoft Corporation", "10.0", 12_000_000, -1500, Path.Combine(sys, "imageres.dll"), -72),
            DemoApp("VLC media player", "VideoLAN", "3.0.21", 160_000_000, -300, Path.Combine(sys, "imageres.dll"), -1023)
        }, loadIconsNow: true);
        SelectedApp = Apps.FirstOrDefault(a => a.Name.StartsWith("Ancien"));
        _appsLoaded = true;

        SetJunk(DemoJunk());
        SetVault(new List<VaultEntry>
        {
            new() { Id = "v1", Label = "Ancien lecteur vidéo", CreatedUtc = now.AddMinutes(-24), ExpiresUtc = now.AddDays(7).AddMinutes(-24), Items = 14, SizeBytes = 327_000_000,
                Preview = new List<string> { @"C:\Program Files\VideoSoft", @"C:\Users\Vous\AppData\Roaming\VideoSoft", @"HKCU\Software\VideoSoft", @"HKLM\SOFTWARE\VideoSoft" } },
            new() { Id = "v2", Label = "Traces d'anciennes applications", CreatedUtc = now.AddDays(-3), ExpiresUtc = now.AddDays(4), Items = 9, SizeBytes = 85_000_000,
                Preview = new List<string> { @"C:\ProgramData\OldUpdater", @"Tâche \OldUpdaterTask", @"HKLM\…\Run\OldUpdater" } }
        });
    }

    private static InstalledApp DemoApp(string name, string publisher, string version, long size, int days, string? icon, int iconIndex, bool quiet = false,
        bool shared = false, bool prot = false, bool orphan = false, bool store = false) => new()
    {
        Id = AppInventoryId(name), Name = name, Publisher = publisher, Version = version, SizeBytes = size, InstallDate = DateTime.Now.AddDays(days),
        InstallLocation = $@"C:\Program Files\{name}", UninstallString = $@"""C:\Program Files\{name}\uninstall.exe""", CanQuiet = quiet, Shared = shared,
        SharedReason = shared ? "Bibliothèque partagée : des jeux et logiciels en ont besoin pour démarrer." : null, Protected = prot,
        ProtectedReason = prot ? "Windows et de nombreuses applications en dépendent." : null, Orphan = orphan,
        OrphanReason = orphan ? "Le programme de désinstallation a disparu." : null, Source = store ? AppSource.Store : AppSource.Bureau,
        Scope = "Tous les utilisateurs", RegistryKey = $@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{name}", IconPath = icon, IconIndex = iconIndex
    };

    private static string AppInventoryId(string name) => "demo-" + Math.Abs(name.Aggregate(17, (h, c) => unchecked(h * 31 + c))).ToString("x");

    private static CleanerAnalysis DemoAnalysis(string name)
    {
        var items = new List<LeftoverItem>
        {
            new() { Kind = LeftoverKind.Dossier, Path = @"C:\Program Files\VideoSoft", Display = "VideoSoft", Detail = "Dossier d'installation", SizeBytes = 214_000_000, Files = 812,
                Confidence = Confidence.Certain, Reason = "Dossier d'installation déclaré par l'application", Selected = true },
            new() { Kind = LeftoverKind.Dossier, Path = @"C:\Users\Vous\AppData\Roaming\VideoSoft", Display = "Réglages de VideoSoft", SizeBytes = 96_000_000, Files = 233,
                Confidence = Confidence.Probable, Reason = "Porte le nom de l'éditeur, à un emplacement typique", Selected = true },
            new() { Kind = LeftoverKind.Fichier, Path = @"C:\Users\Vous\AppData\Local\VideoSoft\con.cache", Display = "con.cache", SizeBytes = 4_200_000,
                Confidence = Confidence.Certain, Reason = "Dans le dossier de l'application", Selected = true },
            new() { Kind = LeftoverKind.Dossier, Path = @"C:\Users\Vous\Documents\VideoSoft Projets", Display = "VideoSoft Projets", SizeBytes = 2_400_000, Files = 6,
                Confidence = Confidence.Probable, Reason = "Porte le nom de l'éditeur", Personal = true },
            new() { Kind = LeftoverKind.Raccourci, Path = @"C:\Users\Public\Desktop\Lecteur vidéo.lnk", Display = "Lecteur vidéo (bureau)",
                Confidence = Confidence.Certain, Reason = "Pointe vers un programme disparu", Selected = true },
            new() { Kind = LeftoverKind.Service, Path = "VideoSoftUpdate", Display = "VideoSoft Update Service", Confidence = Confidence.Certain,
                Reason = "Son programme est dans le dossier de l'application", Selected = true },
            new() { Kind = LeftoverKind.Tache, Path = @"\VideoSoft\CheckUpdates", Display = "Recherche de mises à jour", Confidence = Confidence.Certain, Reason = "Lance un programme de l'application", Selected = true },
            new() { Kind = LeftoverKind.Demarrage, Path = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", ValueName = "VideoSoftTray", Display = "VideoSoftTray",
                Confidence = Confidence.Certain, Reason = "Démarrage automatique d'un programme disparu", Selected = true },
            new() { Kind = LeftoverKind.Registre, Path = @"HKCU\Software\VideoSoft", Display = "Réglages enregistrés", Confidence = Confidence.Probable, Reason = "Clé au nom de l'éditeur", Selected = true },
            new() { Kind = LeftoverKind.Registre, Path = @"HKLM\SOFTWARE\Classes\.vsproj", Display = "Association des fichiers .vsproj", Confidence = Confidence.Possible, Reason = "Extension ouverte par l'application" },
            new() { Kind = LeftoverKind.Dossier, Path = @"C:\Program Files\Common Files", Display = "Common Files", Confidence = Confidence.Possible, Reason = "Contient un sous-dossier VideoSoft",
                Guard = "dossier partagé par de nombreux programmes" }
        };
        return new CleanerAnalysis
        {
            AppId = "demo", Title = $"Restes de « {name} »", Items = items, Seconds = 2.4, TotalBytes = items.Sum(i => i.SizeBytes), Summary = ""
        };
    }

    private static CleanerAnalysis DemoPhantoms() => new()
    {
        Title = "Traces d'anciennes applications", Seconds = 5.1,
        Items = new List<LeftoverItem>
        {
            new() { Kind = LeftoverKind.Desinstallation, Path = @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OutilCapture", Display = "Outil de capture",
                Detail = "Son programme de désinstallation a disparu", Confidence = Confidence.Certain, Reason = "Application cassée", Selected = true },
            new() { Kind = LeftoverKind.Demarrage, Path = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", ValueName = "OldUpdater", Display = "OldUpdater",
                Confidence = Confidence.Certain, Reason = "Démarre un programme qui n'existe plus", Selected = true },
            new() { Kind = LeftoverKind.Dossier, Path = @"C:\ProgramData\OldUpdater", Display = "OldUpdater", Confidence = Confidence.Probable,
                Reason = "Dossier vide d'une application désinstallée", Selected = true },
            new() { Kind = LeftoverKind.Fichier, Path = @"C:\Users\Vous\Downloads\aux.tmp", Display = "aux.tmp", SizeBytes = 85_000_000, Confidence = Confidence.Possible,
                Reason = "L'Explorateur ne peut ni l'ouvrir ni le supprimer" }
        }
    };

    private static JunkReport DemoJunk()
    {
        var cats = new List<JunkCategory>
        {
            new() { Id = "temp", Name = "Fichiers temporaires", Description = "Laissés par Windows et vos programmes.", Glyph = "\uE7C3", SizeBytes = 6_700_000_000, Files = 48_210 },
            new() { Id = "browsers", Name = "Caches des navigateurs", Description = "Images et pages gardées par Chrome, Edge, Firefox.", Glyph = "\uE774", SizeBytes = 2_500_000_000, Files = 31_877 },
            new() { Id = "wu", Name = "Restes de Windows Update", Description = "Mises à jour déjà installées.", Glyph = "\uE895", SizeBytes = 1_900_000_000, Files = 1_204 },
            new() { Id = "dumps", Name = "Vidages mémoire", Description = "Laissés par d'anciens plantages.", Glyph = "\uE7BA", SizeBytes = 1_100_000_000, Files = 3 },
            new() { Id = "do", Name = "Optimisation de la distribution", Description = "Morceaux de mises à jour partagés avec d'autres PC.", Glyph = "\uE968", SizeBytes = 640_000_000, Files = 88 },
            new() { Id = "thumbs", Name = "Miniatures", Description = "Aperçus d'images, recréés automatiquement.", Glyph = "\uE91B", SizeBytes = 380_000_000, Files = 26 },
            new() { Id = "wer", Name = "Rapports d'erreur", Description = "Rapports de plantage jamais envoyés.", Glyph = "\uEA39", SizeBytes = 220_000_000, Files = 412 },
            new() { Id = "recycle", Name = "Corbeille", Description = "Ce que vous avez déjà supprimé.", Glyph = "\uE74D", SizeBytes = 2_100_000_000, Files = 154, Recommended = false }
        };
        return new JunkReport { Categories = cats, TotalBytes = cats.Sum(c => c.SizeBytes), ScannedUtc = DateTime.UtcNow.AddMinutes(-3) };
    }

    private static ForceInspection DemoInspection(string path) => new()
    {
        Path = path, Exists = true, IsDirectory = false, SizeBytes = 85_000_000, Owner = "BUILTIN\\Administrateurs",
        LockedBy = new List<string> { "LecteurBloqué.exe" },
        Problems = new List<string> { "Son nom (AUX) est réservé par Windows : l'Explorateur ne peut pas le manipuler", "Il est en lecture seule", "Un programme l'utilise encore" },
        Plan = new List<string>()
    };
}
