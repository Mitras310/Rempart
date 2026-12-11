using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using Rempart.Core.Engine;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;
using Rempart.UI.Services;

namespace Rempart.UI.ViewModels;

/// <summary>Une application installée : sa vraie icône (ou un repère sobre s'il n'en existe aucune), sa famille, sa signature, sa désinstallation.</summary>
public sealed class AppRow : ObservableObject
{
    private static readonly Color[] Palette =
    {
        Color.FromRgb(0x2E, 0xE6, 0xA6), Color.FromRgb(0x4D, 0xA3, 0xFF), Color.FromRgb(0xB3, 0x8C, 0xFF), Color.FromRgb(0xFF, 0xA9, 0x4D),
        Color.FromRgb(0xFF, 0x6B, 0x9A), Color.FromRgb(0x5F, 0xD4, 0xE8), Color.FromRgb(0xE8, 0xD4, 0x5F), Color.FromRgb(0x9A, 0xE8, 0x5F)
    };

    private static readonly HashSet<string> Small = new(StringComparer.OrdinalIgnoreCase) { "de", "du", "des", "la", "le", "les", "et", "of", "the", "and", "for", "d", "l", "a" };

    private readonly Action<AppRow, string>? _notify;
    private ImageSource? _icon;
    private bool _borrowed;
    private TrustInfo? _trust;
    private bool _isChecked;
    private bool _isExpanded;

    /// <param name="notify">Prévient la page : « checked », « expanded », « trust ».</param>
    public AppRow(InstalledApp app, bool loadIconNow = false, Action<AppRow, string>? notify = null)
    {
        App = app;
        _notify = notify;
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
            _trust = AppIcons.LoadTrust(app);
        }
        else
        {
            AppIcons.Request(app, image =>
            {
                _borrowed = false;
                Icon = image;
                _notify?.Invoke(this, "icon");
            }, trust => Trust = trust);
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
                OnPropertyChanged(nameof(ShowGlyph));
                OnPropertyChanged(nameof(ShowMonogram));
            }
        }
    }

    public bool HasIcon => _icon is not null;

    /// <summary>Icône propre à l'application (et non empruntée à sa famille) : elle seule peut être prêtée.</summary>
    public bool HasOwnIcon => _icon is not null && !_borrowed;

    /// <summary>D'où vient l'icône affichée (rapport de couverture des captures).</summary>
    public string IconSource => _icon is null ? "" : _borrowed ? "icône de sa famille" : AppIcons.SourceOf(App);

    private string[]? _stem;

    /// <summary>Les mots du nom avant la version : « Microsoft Visual C++ 2010 x64 Redistributable » → microsoft, visual, c++.</summary>
    private string[] Stem => _stem ??= App.Name.Split(' ', StringSplitOptions.RemoveEmptyEntries)
        .TakeWhile(w => !w.Any(char.IsDigit) && w is not ("-" or "–") && !w.StartsWith('('))
        .Select(w => w.ToLowerInvariant()).ToArray();

    /// <summary>
    /// Ce composant sans icône peut-il prendre celle de <paramref name="donor"/> ? Même éditeur, et soit les trois mêmes premiers mots
    /// (« Microsoft Visual C++ 2010… » et « Microsoft Visual C++ 2013… »), soit un nom qui prolonge celui du produit
    /// (« Epson Scan 2 » → « EPSON Scan PDF Extensions »).
    /// </summary>
    internal bool CanBorrowFrom(AppRow donor)
    {
        if (IsStore || donor.IsStore || ReferenceEquals(this, donor) ||
            !string.Equals(App.Publisher.Trim(), donor.App.Publisher.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string[] mine = Stem, theirs = donor.Stem;
        if (mine.Length >= 3 && theirs.Length >= 3 && mine.Take(3).SequenceEqual(theirs.Take(3)))
        {
            return true;
        }

        return theirs.Length >= 2 && mine.Length > theirs.Length && mine.Take(theirs.Length).SequenceEqual(theirs);
    }

    /// <summary>Prend l'icône d'un produit de la même famille, faute d'icône propre.</summary>
    internal void BorrowIcon(ImageSource image)
    {
        if (_icon is null)
        {
            _borrowed = true;
            Icon = image;
        }
    }

    /// <summary>Repère de secours quand aucune icône n'existe : pictogramme de la famille (bibliothèque, pilote, Windows), sinon les initiales.</summary>
    public string? FallbackGlyph => App.Kind switch
    {
        "runtime" => "\uE943",
        "pilote" => "\uE772",
        "systeme" or "windows" => "\uE770",
        "store" => "\uE719",
        _ => null
    };

    public bool ShowGlyph => !HasIcon && FallbackGlyph is not null;
    public bool ShowMonogram => !HasIcon && FallbackGlyph is null;

    /// <summary>Cochée pour une désinstallation groupée (jamais si elle est protégée).</summary>
    public bool IsChecked
    {
        get => _isChecked;
        set
        {
            if (Set(ref _isChecked, value && CanAct))
            {
                _notify?.Invoke(this, "checked");
            }
        }
    }

    internal void SetChecked(bool value)
    {
        value &= CanAct;
        if (_isChecked != value)
        {
            _isChecked = value;
            OnPropertyChanged(nameof(IsChecked));
        }
    }

    public bool IsExpanded
    {
        get => _isExpanded;
        set
        {
            if (Set(ref _isExpanded, value) && value)
            {
                _notify?.Invoke(this, "expanded");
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

    internal void ExpandSilently()
    {
        _isExpanded = true;
        OnPropertyChanged(nameof(IsExpanded));
    }

    // ------------------------------------------------------------------ Famille

    public string Kind => App.Kind;

    public string KindText => App.Kind switch
    {
        "store" => "Microsoft Store",
        "windows" => "Intégrée à Windows",
        "runtime" => "Bibliothèque",
        "pilote" => "Pilote",
        "systeme" => "Composant système",
        _ => "Programme"
    };

    public bool IsEdge => App.Special == "edge";
    public bool HasRisk => !App.Protected && !string.IsNullOrWhiteSpace(App.RiskNote);
    public string RiskText => App.RiskNote ?? "";
    public IReadOnlyList<string> RiskLines => (App.RiskNote ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    public bool IsRecent => App.InstallDate is { } d && DateTime.Now - d < TimeSpan.FromDays(30);
    public bool IsLarge => App.SizeBytes >= 1L << 30;

    /// <summary>
    /// Composant interne : ce que Windows cache aussi de sa propre liste (composant système déclaré, morceaux d'un SDK, d'un runtime…).
    /// Il n'apparaît que dans la rubrique « Composants système ».
    /// </summary>
    public bool IsHidden => App.Kind == "systeme" || (App.SystemComponent && App.Kind is not ("store" or "windows"));

    /// <summary>Rubrique du rail de gauche.</summary>
    public bool InCategory(string category) => category switch
    {
        "system" => IsHidden,
        _ when IsHidden => false,
        "programs" => App.Kind == "programme",
        "store" => App.Kind == "store",
        "windows" => App.Kind == "windows",
        "runtime" => App.Kind == "runtime",
        "drivers" => App.Kind == "pilote",
        "broken" => App.Orphan,
        "recent" => IsRecent,
        "large" => IsLarge,
        "protected" => App.Protected,
        _ => true
    };

    // ------------------------------------------------------------------ Informations

    public long SizeBytes => App.SizeBytes;
    public DateTime InstallSort => App.InstallDate ?? DateTime.MinValue;
    public string PublisherSort => App.Publisher.Length > 0 ? App.Publisher : "\uFFFF";
    public bool IsStore => App.Source == AppSource.Store;
    public bool Orphan => App.Orphan;
    public bool Protected => App.Protected;
    public bool Shared => App.Shared;
    public bool CanAct => !App.Protected;
    public bool CanQuiet => !App.Protected && !App.Orphan && (App.CanQuiet || App.IsMsi || IsStore);
    public string SizeText => App.SizeBytes > 0 ? BytesConverter.Format(App.SizeBytes) : "";
    public string DateText => App.InstallDate is { } d ? d.ToString("d MMM yyyy", Loc.Culture) : "";
    public string VersionText => App.Version.Length > 0 ? App.Version : "—";
    public string PublisherText => App.Publisher.Length > 0 ? App.Publisher : "Éditeur inconnu";
    /// <summary>« Bibliothèque · Microsoft Corporation · 14.40 » : la famille n'est rappelée que hors des programmes ordinaires.</summary>
    public string SubLine => string.Join(" · ", new[] { App.Kind == "programme" ? "" : KindText, PublisherText, App.Version }.Where(p => p.Length > 0));
    public string SizeLongText => App.SizeBytes > 0 ? BytesConverter.Format(App.SizeBytes) : "Inconnue";
    public string DateLongText => App.InstallDate is { } d ? d.ToString("d MMMM yyyy", Loc.Culture) : "Inconnue";
    public string SourceText => IsStore ? "Microsoft Store" : App.Scope.Length > 0 ? App.Scope : "—";
    public string? Location => App.InstallLocation;
    public bool HasLocation => App.InstallLocation is { } p && Directory.Exists(p);
    public string LocationText => App.InstallLocation is { Length: > 0 } p ? p : "Non indiqué";
    public string RegistryText => App.RegistryKey.Length > 0 ? App.RegistryKey : "—";

    // ------------------------------------------------------------------ Désinstallation

    public string MethodTitle => Protected ? "Protégée"
        : IsEdge ? "Méthode officielle de Microsoft"
        : Orphan ? "Suppression des restes"
        : IsStore ? "Silencieuse, par Windows"
        : CanQuiet ? "Silencieuse"
        : "Avec son assistant";

    public string MethodText => Protected ? "Windows ou d'autres applications en ont besoin : Rempart refuse de la retirer."
        : IsEdge ? "Rempart lance le programme de désinstallation d'Edge lui-même, après avoir vérifié qu'un autre navigateur est installé."
        : Orphan ? "Son programme de désinstallation a disparu : Rempart supprime ce qu'il en reste (dossiers, réglages, raccourcis)."
        : IsStore ? "Windows retire le paquet sans rien vous demander."
        : CanQuiet ? "Rempart la désinstalle sans ouvrir de fenêtre, puis recherche ce qu'elle laisse."
        : "Son programme de désinstallation s'ouvrira : suivez ses étapes, Rempart s'occupe ensuite des restes.";

    public string CommandText => App.QuietUninstallString ?? App.UninstallString ?? (App.IsMsi && App.ProductCode is { } code ? $"msiexec /x {code}" : "—");

    public string ActionText => Orphan ? "Supprimer ce qu'il en reste" : IsEdge ? "Désinstaller Edge…" : "Désinstaller";

    /// <summary>Une phrase quand l'application demande une attention particulière (sinon null).</summary>
    public string? Note => Protected ? (App.ProtectedReason ?? "Windows en a besoin.") + " Elle ne peut pas être désinstallée."
        : Orphan ? "Son programme de désinstallation a disparu. Rempart peut supprimer ce qu'il en reste."
        : IsEdge ? "Retrait encadré : Rempart vous montre d'abord ses conditions et crée un point de restauration."
        : HasRisk ? App.RiskNote
        : Shared ? App.SharedReason ?? "D'autres programmes en ont peut-être besoin."
        : null;

    public string NoteTone => Protected ? "guard" : Orphan || IsEdge || HasRisk ? "warning" : "info";

    // ------------------------------------------------------------------ Signature

    public TrustInfo? Trust
    {
        get => _trust;
        private set
        {
            if (Set(ref _trust, value))
            {
                foreach (string p in new[] { nameof(IsSigned), nameof(IsUnsigned), nameof(SignatureText), nameof(SignerText), nameof(TrustTone) })
                {
                    OnPropertyChanged(p);
                }

                _notify?.Invoke(this, "trust");
            }
        }
    }

    public void SetTrust(TrustInfo trust) => Trust = trust;

    public bool IsSigned => _trust?.Level is TrustLevel.Signed or TrustLevel.Microsoft;
    public bool IsUnsigned => _trust?.Level is TrustLevel.Unsigned or TrustLevel.InvalidSignature or TrustLevel.UntrustedSignature;

    public string SignatureText => _trust?.Level switch
    {
        null => "Vérification…",
        TrustLevel.Microsoft => "Signée par Microsoft",
        TrustLevel.Signed => "Signée",
        TrustLevel.Unsigned => "Non signée",
        TrustLevel.InvalidSignature => "Signature invalide",
        TrustLevel.UntrustedSignature => "Signature non reconnue",
        _ => "Inconnue"
    };

    public string SignerText => _trust?.Signer is { Length: > 0 } signer ? signer
        : _trust?.Level == TrustLevel.Unknown ? _trust.Detail ?? "—"
        : "—";

    public string TrustTone => _trust?.Level switch
    {
        TrustLevel.Signed or TrustLevel.Microsoft => "accent",
        TrustLevel.Unsigned or TrustLevel.UntrustedSignature => "warning",
        TrustLevel.InvalidSignature => "danger",
        _ => "muted"
    };
}

/// <summary>Une rubrique du rail de gauche (Toutes, Programmes, Store…), avec son nombre d'applications.</summary>
public sealed class CategoryItem : ObservableObject
{
    private int _count;

    public CategoryItem(string key, string label, string glyph)
    {
        Key = key;
        Label = label;
        Glyph = glyph;
    }

    public string Key { get; }
    public string Label { get; }
    public string Glyph { get; }

    public int Count
    {
        get => _count;
        set => Set(ref _count, value);
    }
}

/// <summary>Une application du plan de désinstallation (seule ou groupée) : sa méthode et où elle en est.</summary>
public sealed class PlanRow : ObservableObject
{
    private string _status = "waiting";
    private string _statusText = "En attente";

    public PlanRow(AppRow app, string method)
    {
        App = app;
        Method = method;
    }

    public AppRow App { get; }

    /// <summary>quiet, store, edge (par le service), interactive (son assistant), orphan (restes seulement).</summary>
    public string Method { get; }

    public bool ViaService => Method is "quiet" or "store" or "edge";

    public string MethodText => Method switch
    {
        "quiet" => "Silencieuse",
        "store" => "Silencieuse, par Windows",
        "edge" => "Méthode officielle de Microsoft",
        "orphan" => "Suppression des restes",
        _ => "Avec son assistant"
    };

    /// <summary>waiting, running, done, failed, skipped.</summary>
    public string Status
    {
        get => _status;
        private set => Set(ref _status, value);
    }

    public string StatusText
    {
        get => _statusText;
        private set => Set(ref _statusText, value);
    }

    public CleanerAnalysis? Analysis { get; set; }

    public void Mark(string status, string text)
    {
        Status = status;
        StatusText = text;
    }
}

/// <summary>Région de Windows (pour Edge : Microsoft n'en autorise le retrait que dans l'Espace économique européen).</summary>
internal static class WindowsRegion
{
    private static readonly HashSet<string> Eea = new(StringComparer.OrdinalIgnoreCase)
    {
        "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK",
        "SI", "ES", "SE", "IS", "LI", "NO"
    };

    public static (string Iso, string Name, bool InEea) Current()
    {
        string iso = "";
        try
        {
            int geo = GetUserGeoID(16); // GEOCLASS_NATION
            var sb = new StringBuilder(8);
            if (GetGeoInfoW(geo, 4, sb, sb.Capacity, 0) > 0) // GEO_ISO2
            {
                iso = sb.ToString().Trim();
            }
        }
        catch
        {
            // région illisible
        }

        if (iso.Length != 2)
        {
            try
            {
                iso = RegionInfo.CurrentRegion.TwoLetterISORegionName;
            }
            catch
            {
                iso = "";
            }
        }

        string name = iso;
        try
        {
            if (iso.Length == 2)
            {
                name = new RegionInfo(iso).NativeName;
            }
        }
        catch
        {
            // garder le code
        }

        return (iso, name, Eea.Contains(iso));
    }

    [DllImport("kernel32.dll")]
    private static extern int GetUserGeoID(int geoClass);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetGeoInfoW(int location, int geoType, StringBuilder data, int size, ushort langId);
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

    /// <summary>L'application qui l'a laissé (désinstallation groupée), vide sinon.</summary>
    public string Group { get; init; } = "";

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
    private bool _many;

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

    private string Quoted => _many ? _name : $"« {_name} »";

    public string Headline => Busy ? (_kind == "phantoms" ? "Traces d'anciennes applications" : Quoted)
        : Result is not null
            ? _kind == "phantoms" ? "Nettoyage terminé"
            : Problems.Count == 0 ? _many ? $"{_name} sont entièrement supprimées" : $"« {_name} » est entièrement supprimée"
            : $"{Quoted} : nettoyage terminé"
        : _kind == "phantoms"
            ? Rows.Count == 0 ? "Aucune trace trouvée" : $"{Rows.Count} trace{S(Rows.Count)} d'anciennes applications"
            : Rows.Count == 0 ? _many ? $"{_name} sont parties proprement" : $"« {_name} » est partie proprement"
            : $"{Quoted} {(_many ? "ont" : "a")} laissé {Rows.Count} élément{S(Rows.Count)}";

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
    public void Start(string kind, AppRow? app, string name, string busyText, bool many = false)
    {
        _kind = kind;
        _name = name;
        _many = many;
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
        Grouped(false);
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

    /// <summary>Les restes de plusieurs applications désinstallées ensemble, rangés par application (sans doublon).</summary>
    public void LoadMany(IReadOnlyList<(string Group, CleanerAnalysis Analysis)> parts)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var all = new List<LeftoverItem>();
        Rows.Clear();
        Grouped(parts.Count > 1);
        foreach (var (group, analysis) in parts)
        {
            foreach (var item in analysis.Items)
            {
                if (!seen.Add($"{item.Kind}|{item.Path}|{item.ValueName}") || !seen.Add("id:" + item.Id))
                {
                    continue;
                }

                all.Add(item);
                Rows.Add(new LeftoverRow(item, SelectionChanged) { Group = group });
            }
        }

        _analysis = new CleanerAnalysis
        {
            Title = parts.Count > 1 ? $"Restes de {parts.Count} applications" : $"Restes de « {parts[0].Group} »", Items = all, TotalBytes = all.Sum(i => i.SizeBytes), StillInstalled = parts.Any(p => p.Analysis.StillInstalled),
            Seconds = parts.Sum(p => p.Analysis.Seconds)
        };
        Result = null;
        Problems.Clear();
        Busy = false;
        RowsView.Refresh();
        RaiseAll();
    }

    private void Grouped(bool grouped)
    {
        using (RowsView.DeferRefresh())
        {
            RowsView.GroupDescriptions.Clear();
            RowsView.SortDescriptions.Clear();
            if (grouped)
            {
                RowsView.GroupDescriptions.Add(new PropertyGroupDescription(nameof(LeftoverRow.Group)));
                RowsView.SortDescriptions.Add(new SortDescription(nameof(LeftoverRow.Group), ListSortDirection.Ascending));
            }

            RowsView.SortDescriptions.Add(new SortDescription(nameof(LeftoverRow.Order), ListSortDirection.Ascending));
            RowsView.SortDescriptions.Add(new SortDescription(nameof(LeftoverRow.Confidence), ListSortDirection.Ascending));
            RowsView.SortDescriptions.Add(new SortDescription(nameof(LeftoverRow.Display), ListSortDirection.Ascending));
        }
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
    public string Tip => string.Join("\n", Entry.Preview.Take(6)) + (Entry.Items > 6 ? Loc.F("\n… et {0} autre(s)", Entry.Items - 6) : "");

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
    private readonly DispatcherTimer _trustRefresh;
    private string _category = "all";
    private string _publisher = "";
    private string _signature = "all";
    private string _planState = "";
    private bool _restorePoint;
    private bool _planAbort;
    private PlanRow? _currentPlanRow;
    private string? _planRefused;
    private TaskCompletionSource<bool>? _interactiveDone;
    private bool _bulkChecking;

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
        _trustRefresh = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(500) };
        _trustRefresh.Tick += (_, _) =>
        {
            _trustRefresh.Stop();
            RefreshApps();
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
        UninstallCommand = new AsyncCommand(p => UninstallAsync(p as AppRow ?? SelectedApp),
            p => (p as AppRow ?? SelectedApp)?.CanAct == true && !IsWatching && !IsBusy && PlanState != "running");
        UninstallSelectedCommand = new AsyncCommand(() => OpenPlanAsync(Apps.Where(a => a.IsChecked).ToList()), () => SelectedCount > 0 && !IsWatching && !IsBusy && PlanState != "running");
        SelectVisibleCommand = new RelayCommand(SelectVisible);
        ClearSelectionCommand = new RelayCommand(ClearSelection);
        AnalyzeAppCommand = new AsyncCommand(p => p is AppRow a ? AnalyzeAsync(a, afterUninstall: false) : Task.CompletedTask, p => p is AppRow && !IsBusy && !IsWatching);
        CopyInfoCommand = new RelayCommand(CopyInfo);
        CollapseAllCommand = new RelayCommand(() =>
        {
            foreach (var a in Apps)
            {
                a.Collapse();
            }
        });
        StartPlanCommand = new AsyncCommand(RunPlanAsync, () => PlanState == "confirm");
        StopPlanCommand = new RelayCommand(() =>
        {
            _planAbort = true;
            OnPropertyChanged(nameof(PlanStopping));
        }, () => PlanState == "running" && !_planAbort);
        OpenLocationCommand = new RelayCommand(p => OpenLocation(p as AppRow ?? SelectedApp), p => (p as AppRow ?? SelectedApp)?.HasLocation == true);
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
        new Pick<string>("name", "Par nom"), new Pick<string>("size", "Les plus volumineuses"), new Pick<string>("date", "Les plus récentes"),
        new Pick<string>("publisher", "Par éditeur")
    };

    public IReadOnlyList<Pick<string>> SignatureChoices { get; } = new[]
    {
        new Pick<string>("all", "Toutes les signatures"), new Pick<string>("signed", "Signées"), new Pick<string>("unsigned", "Non signées")
    };

    /// <summary>Rubriques du rail de gauche, avec leur nombre d'applications.</summary>
    public IReadOnlyList<CategoryItem> Categories { get; } = new[]
    {
        new CategoryItem("all", "Toutes", "\uE71D"), new CategoryItem("programs", "Programmes", "\uECAA"), new CategoryItem("store", "Microsoft Store", "\uE719"),
        new CategoryItem("windows", "Intégrées à Windows", "\uE770"), new CategoryItem("runtime", "Bibliothèques", "\uE943"), new CategoryItem("drivers", "Pilotes", "\uE772"),
        new CategoryItem("broken", "Cassées", "\uE7BA"), new CategoryItem("recent", "Récentes", "\uE823"), new CategoryItem("large", "Volumineuses", "\uEDA2"),
        new CategoryItem("protected", "Protégées", "\uE72E"), new CategoryItem("system", "Composants système", "\uE9F5")
    };

    public ICommand RefreshAppsCommand { get; }
    public ICommand UninstallCommand { get; }
    public ICommand UninstallSelectedCommand { get; }
    public ICommand SelectVisibleCommand { get; }
    public ICommand ClearSelectionCommand { get; }
    public ICommand AnalyzeAppCommand { get; }
    public ICommand CopyInfoCommand { get; }
    public ICommand CollapseAllCommand { get; }
    public ICommand StartPlanCommand { get; }
    public ICommand StopPlanCommand { get; }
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

    /// <summary>apps, junk, force ou guide.</summary>
    public string Tab
    {
        get => _tab;
        set => Set(ref _tab, value is "apps" or "junk" or "force" or "guide" ? value : "apps");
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
        if ((Sheet == "analysis" && Analysis.Busy) || (Sheet == "plan" && PlanState == "running"))
        {
            return; // une désinstallation, une recherche ou une suppression est en cours : on la laisse finir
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

    private static string N(int n) => n.ToString("N0", Loc.Culture);
    private int ListedCount => Apps.Count(a => !a.IsHidden);
    public string AppsTabText => Apps.Count == 0 ? "Applications" : $"Applications ({N(ListedCount)})";
    public string StatApps => N(ListedCount);
    public string StatSize => BytesConverter.Format(Apps.Where(a => !a.IsHidden).Sum(a => a.SizeBytes));
    public string StatBroken => N(Apps.Count(a => a.Orphan && !a.IsHidden));
    public string StatProtected => N(Apps.Count(a => a.Protected && !a.IsHidden));
    public bool HasBroken => Apps.Any(a => a.Orphan && !a.IsHidden);

    public string HeroTitle => Apps.Count == 0 ? "Vos applications"
        : HasBroken ? $"{N(ListedCount)} applications, dont {StatBroken} cassée{(Apps.Count(a => a.Orphan && !a.IsHidden) > 1 ? "s" : "")}"
        : $"{N(ListedCount)} applications installées";

    /// <summary>Rubrique choisie dans le rail (all, programs, store, windows, runtime, drivers, broken, recent, large, protected, system).</summary>
    public string Category
    {
        get => _category;
        set
        {
            if (Set(ref _category, value ?? "all"))
            {
                RefreshApps();
                OnPropertyChanged(nameof(CategoryTitle));
                OnPropertyChanged(nameof(CategoryHint));
            }
        }
    }

    public string CategoryTitle => Categories.FirstOrDefault(c => c.Key == _category)?.Label ?? "Toutes";

    public string CategoryHint => _category switch
    {
        "programs" => "Les logiciels installés depuis un fichier d'installation.",
        "store" => "Les applications installées depuis le Microsoft Store.",
        "windows" => "Livrées avec Windows. Celles qui ne sont pas indispensables peuvent être retirées, avec précaution.",
        "runtime" => "Des bibliothèques dont d'autres logiciels ont besoin pour démarrer. Les plus importantes sont protégées.",
        "drivers" => "Ils font fonctionner votre matériel : Rempart les protège.",
        "broken" => "Leur programme de désinstallation a disparu : Rempart peut supprimer ce qu'il en reste.",
        "recent" => "Installées ces 30 derniers jours : pratique pour retrouver un logiciel arrivé avec un autre.",
        "large" => "Plus de 1 Go chacune : c'est là que se cache l'espace disque.",
        "protected" => "Ce dont Windows a besoin pour fonctionner : Rempart refuse de le retirer.",
        "system" => "Les composants internes que Windows et les logiciels installent pour eux-mêmes ; Windows les cache de sa propre liste. Affichés pour information.",
        _ => "Tout ce qui est installé, hors composants internes de Windows."
    };

    /// <summary>Éditeurs présents, du plus fréquent au plus rare (« » = tous).</summary>
    public ObservableCollection<Pick<string>> Publishers { get; } = new();

    public string Publisher
    {
        get => _publisher;
        set
        {
            if (Set(ref _publisher, value ?? ""))
            {
                RefreshApps();
            }
        }
    }

    /// <summary>all, signed ou unsigned.</summary>
    public string Signature
    {
        get => _signature;
        set
        {
            if (Set(ref _signature, value ?? "all"))
            {
                RefreshApps();
            }
        }
    }

    public int SelectedCount => Apps.Count(a => a.IsChecked);
    public bool HasSelection => SelectedCount > 0;

    public string SelectionText
    {
        get
        {
            int n = SelectedCount;
            long bytes = Apps.Where(a => a.IsChecked).Sum(a => a.SizeBytes);
            return $"{n} application{(n > 1 ? "s" : "")} sélectionnée{(n > 1 ? "s" : "")}" + (bytes > 0 ? $" · {BytesConverter.Format(bytes)}" : "");
        }
    }

    private void RaiseSelection()
    {
        OnPropertyChanged(nameof(SelectedCount));
        OnPropertyChanged(nameof(HasSelection));
        OnPropertyChanged(nameof(SelectionText));
        CommandManager.InvalidateRequerySuggested();
    }

    private void SelectVisible()
    {
        _bulkChecking = true;
        foreach (var a in AppsView.Cast<AppRow>())
        {
            a.IsChecked = a.CanAct;
        }

        _bulkChecking = false;
        RaiseSelection();
    }

    private void ClearSelection()
    {
        _bulkChecking = true;
        foreach (var a in Apps)
        {
            a.IsChecked = false;
        }

        _bulkChecking = false;
        RaiseSelection();
    }

    private void OnRowNotify(AppRow row, string what)
    {
        switch (what)
        {
            case "checked" when !_bulkChecking:
                RaiseSelection();
                break;
            case "expanded":
                foreach (var other in Apps)
                {
                    if (!ReferenceEquals(other, row))
                    {
                        other.Collapse();
                    }
                }

                SelectedApp = row;
                break;
            case "icon":
                LendIcon(row);
                break;
            case "trust" when _signature != "all":
                _trustRefresh.Stop();
                _trustRefresh.Start();
                break;
        }
    }

    /// <summary>Prête l'icône d'une application aux composants de sa famille qui n'en ont pas (runtimes, bibliothèques).</summary>
    private void LendIcon(AppRow donor)
    {
        if (!donor.HasOwnIcon || donor.Icon is not { } image)
        {
            return;
        }

        foreach (var row in Apps)
        {
            if (!row.HasIcon && row.CanBorrowFrom(donor))
            {
                row.BorrowIcon(image);
            }
        }
    }

    private void UpdateCounts()
    {
        foreach (var c in Categories)
        {
            c.Count = Apps.Count(a => a.InCategory(c.Key));
        }

        string keep = _publisher;
        if (Publishers.Count == 0)
        {
            Publishers.Add(new Pick<string>("", "Tous les éditeurs"));
        }

        for (int i = Publishers.Count - 1; i >= 1; i--)
        {
            Publishers.RemoveAt(i);
        }

        foreach (var g in Apps.Where(a => a.Publisher.Length > 0).GroupBy(a => a.Publisher, StringComparer.OrdinalIgnoreCase)
                     .OrderByDescending(g => g.Count()).ThenBy(g => g.Key, StringComparer.CurrentCultureIgnoreCase))
        {
            Publishers.Add(new Pick<string>(g.Key, $"{g.Key} ({g.Count()})"));
        }

        _publisher = Publishers.Any(p => string.Equals(p.Value, keep, StringComparison.OrdinalIgnoreCase)) ? keep : "";
        OnPropertyChanged(nameof(Publisher));
        foreach (string p in new[]
                 {
                     nameof(AppsTabText), nameof(StatApps), nameof(StatSize), nameof(StatBroken), nameof(StatProtected), nameof(HasBroken), nameof(HeroTitle),
                     nameof(AppsSummary)
                 })
        {
            OnPropertyChanged(p);
        }
    }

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
        if (!r.InCategory(_category) || (_publisher.Length > 0 && !string.Equals(r.Publisher, _publisher, StringComparison.OrdinalIgnoreCase)) ||
            (_signature == "signed" && !r.IsSigned) || (_signature == "unsigned" && !r.IsUnsigned))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(Search))
        {
            return true;
        }

        string q = Search.Trim();
        return r.Name.Contains(q, StringComparison.OrdinalIgnoreCase) || r.Publisher.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               (r.App.InstallLocation?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false);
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
                case "publisher":
                    AppsView.SortDescriptions.Add(new SortDescription(nameof(AppRow.PublisherSort), ListSortDirection.Ascending));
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
        var checkedIds = Apps.Where(a => a.IsChecked).Select(a => a.Id).ToHashSet();
        string? open = Apps.FirstOrDefault(a => a.IsExpanded)?.Id;
        Apps.Clear();
        foreach (var a in list)
        {
            var row = new AppRow(a, loadIconsNow, OnRowNotify);
            if (checkedIds.Contains(a.Id))
            {
                row.SetChecked(true);
            }

            if (a.Id == open)
            {
                row.ExpandSilently();
            }

            Apps.Add(row);
        }

        foreach (var donor in Apps.Where(a => a.HasOwnIcon).ToList())
        {
            LendIcon(donor);
        }

        SelectedApp = keep is null ? null : Apps.FirstOrDefault(a => a.Id == keep);
        UpdateCounts();
        RefreshApps();
        RaiseSelection();
    }

    /// <summary>Captures : charge un inventaire réel (fichier JSON du service) avec ses icônes, lues immédiatement.</summary>
    internal void LoadSnapshotApps(IEnumerable<InstalledApp> list)
    {
        _loaded = true;
        _appsLoaded = true;
        SetApps(list, loadIconsNow: true);
    }

    private void OpenLocation(AppRow? app)
    {
        if (app?.Location is { } dir && Directory.Exists(dir))
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{dir}\"") { UseShellExecute = true });
        }
    }

    private void CopyInfo(object? p)
    {
        if ((p as AppRow ?? SelectedApp) is not { } a)
        {
            return;
        }

        string text = string.Join(Environment.NewLine, a.Name, $"Éditeur : {a.PublisherText}", $"Version : {a.VersionText}", $"Installée le : {a.DateLongText}",
            $"Taille : {a.SizeLongText}", $"Signature : {a.SignatureText} ({a.SignerText})", $"Dossier : {a.LocationText}", $"Désinstallation : {a.CommandText}",
            $"Registre : {a.RegistryText}");
        System.Windows.Clipboard.SetText(text);
        _shell.ShowToast("Informations copiées", a.Name, Severity.Low);
    }

    // ------------------------------------------------------------------ Désinstallation

    private Task UninstallAsync(AppRow? app) => app is null ? Task.CompletedTask : OpenPlanAsync(new[] { app });

    /// <summary>Comment une application sera retirée : par le service (silencieuse, Store, Edge), par son assistant, ou restes seulement.</summary>
    private string MethodOf(AppRow a) => a.Orphan ? "orphan" : a.IsEdge ? "edge" : a.IsStore ? "store" : PreferQuiet && a.CanQuiet ? "quiet" : "interactive";

    /// <summary>Ouvre la fenêtre de confirmation : ce qui sera retiré, comment, les précautions, le point de restauration.</summary>
    private async Task OpenPlanAsync(IReadOnlyList<AppRow> apps)
    {
        var refused = apps.Where(a => !a.CanAct).ToList();
        var list = apps.Where(a => a.CanAct).Distinct().ToList();
        if (list.Count == 0)
        {
            if (refused.FirstOrDefault() is { } p)
            {
                _shell.ShowToast("Désinstallation impossible", p.App.ProtectedReason ?? "Windows a besoin de ce programme.", Severity.Medium);
            }

            return;
        }

        if (list.Count == 1 && list[0].Orphan)
        {
            await AnalyzeAsync(list[0], afterUninstall: false);
            return;
        }

        PlanRows.Clear();
        foreach (var a in list.OrderBy(a => MethodOf(a) == "interactive" ? 1 : 0).ThenBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase))
        {
            PlanRows.Add(new PlanRow(a, MethodOf(a)));
        }

        _planRefused = refused.Count == 0 ? null
            : refused.Count == 1 ? $"« {refused[0].Name} » est protégée : elle reste en place."
            : $"{refused.Count} applications protégées restent en place.";
        RestorePoint = list.Any(a => a.IsEdge || a.HasRisk || a.Shared || a.Kind is "windows" or "runtime");
        _planAbort = false;
        _currentPlanRow = null;
        PlanState = "confirm";
        Sheet = "plan";
    }

    public ObservableCollection<PlanRow> PlanRows { get; } = new();

    /// <summary>confirm, running ou done.</summary>
    public string PlanState
    {
        get => _planState;
        private set
        {
            _planState = value;
            RaisePlan();
        }
    }

    public bool RestorePoint
    {
        get => _restorePoint;
        set => Set(ref _restorePoint, value);
    }

    public PlanRow? CurrentPlanRow => _currentPlanRow;
    public bool PlanStopping => _planAbort;
    public string? PlanRefused => _planRefused;
    public bool PlanHasEdge => PlanRows.Any(r => r.App.IsEdge);
    public AppRow? PlanEdge => PlanRows.FirstOrDefault(r => r.App.IsEdge)?.App;

    public IReadOnlyList<string> PlanRisks => PlanRows
        .Where(r => !r.App.IsEdge && (r.App.HasRisk || r.App.Shared))
        .Select(r => $"{r.App.Name} : {(r.App.HasRisk ? r.App.RiskText : r.App.App.SharedReason ?? "d'autres programmes en ont peut-être besoin.")}")
        .ToList();

    public bool HasPlanRisks => PlanRisks.Count > 0;

    public string PlanTitle => PlanState switch
    {
        "running" => PlanRows.Count == 1 ? $"Désinstallation de « {PlanRows[0].App.Name} »…" : "Désinstallation en cours…",
        "done" => "Désinstallation terminée",
        _ => PlanRows.Count == 1
            ? PlanRows[0].App.IsEdge ? "Désinstaller Microsoft Edge ?" : $"Désinstaller « {PlanRows[0].App.Name} » ?"
            : $"Désinstaller {PlanRows.Count} applications ?"
    };

    public string PlanText
    {
        get
        {
            if (PlanState == "running")
            {
                int done = PlanRows.Count(r => r.Status is "done" or "failed" or "skipped");
                return IsWatching
                    ? WatchText
                    : $"{done} sur {PlanRows.Count} terminée{(done > 1 ? "s" : "")}. Vous pouvez continuer à utiliser le PC.";
            }

            if (PlanState == "done")
            {
                return "Certaines applications n'ont pas été désinstallées : le détail est ci-dessous.";
            }

            int quiet = PlanRows.Count(r => r.ViaService);
            int interactive = PlanRows.Count(r => r.Method == "interactive");
            if (PlanRows.Count == 1)
            {
                return PlanRows[0].App.MethodText;
            }

            var parts = new List<string>();
            if (quiet > 0)
            {
                parts.Add(quiet == 1 ? Loc.T("1 se désinstalle en silence, sans fenêtre") : Loc.F("{0} se désinstallent en silence, sans fenêtre", quiet));
            }

            if (interactive > 0)
            {
                parts.Add(interactive == 1 ? Loc.T("1 ouvrira son assistant, à la fin") : Loc.F("{0} ouvriront leur assistant, l'une après l'autre, à la fin", interactive));
            }

            return string.Join(Loc.IsEnglish ? "; " : " ; ", parts) + Loc.T(". Rempart cherchera ensuite ce qu'elles laissent, en un seul bilan.");
        }
    }

    public string EdgeRegionText
    {
        get
        {
            var (iso, name, inEea) = WindowsRegion.Current();
            return iso.Length != 2 ? "Région de Windows inconnue : si Microsoft refuse, Edge reste en place et rien n'est modifié."
                : inEea ? $"Région de Windows : {name}, dans l'Espace économique européen. Microsoft autorise ce retrait."
                : $"Région de Windows : {name}, hors de l'Espace économique européen. Edge refusera sans doute de se désinstaller ; Rempart ne force pas ce refus.";
        }
    }

    public bool EdgeRegionOk => WindowsRegion.Current().InEea;

    public string PlanStartText => PlanRows.Count == 1 ? PlanRows[0].App.IsEdge ? "Désinstaller Edge" : "Désinstaller" : $"Désinstaller les {PlanRows.Count}";

    private void RaisePlan()
    {
        foreach (string p in new[]
                 {
                     nameof(PlanState), nameof(PlanTitle), nameof(PlanText), nameof(PlanHasEdge), nameof(PlanEdge), nameof(PlanRisks), nameof(HasPlanRisks), nameof(PlanStartText),
                     nameof(PlanRefused), nameof(CurrentPlanRow), nameof(PlanStopping), nameof(EdgeRegionText), nameof(EdgeRegionOk)
                 })
        {
            OnPropertyChanged(p);
        }

        CommandManager.InvalidateRequerySuggested();
    }

    private Task<CleanerUninstallOutcome?> UninstallViaServiceAsync(AppRow app, bool restorePoint, bool prepareOnly) =>
        RunJobAsync<CleanerUninstallOutcome>("uninstall", IpcCommands.CleanerUninstall, new CleanerUninstallRequest(app.Id, restorePoint, prepareOnly));

    /// <summary>
    /// Déroule le plan : d'abord les désinstallations silencieuses (service), puis les assistants, un par un. Un seul point de restauration
    /// est créé, avant la première. Les restes de toutes les applications retirées sont ensuite réunis dans un seul bilan.
    /// </summary>
    private async Task RunPlanAsync()
    {
        if (PlanState != "confirm")
        {
            return;
        }

        PlanState = "running";
        bool needPoint = RestorePoint;
        bool pointDone = false;
        var finished = new List<PlanRow>();
        foreach (var row in PlanRows.ToList())
        {
            if (_planAbort)
            {
                row.Mark("skipped", "Non lancée");
                continue;
            }

            _currentPlanRow = row;
            RaisePlan();
            if (_shell.DemoMode)
            {
                row.Mark("done", "Désinstallée");
                finished.Add(row);
                continue;
            }

            try
            {
                if (row.Method == "orphan")
                {
                    row.Mark("done", "Ses restes vont être recherchés");
                    finished.Add(row);
                    continue;
                }

                if (row.Method == "interactive")
                {
                    if (needPoint && !pointDone)
                    {
                        row.Mark("running", "Création d'un point de restauration…");
                        var prep = await UninstallViaServiceAsync(row.App, restorePoint: true, prepareOnly: true);
                        if (prep is { RestorePointFailed: true })
                        {
                            if (!await ContinueWithoutPointAsync(prep))
                            {
                                row.Mark("skipped", "Annulée : pas de point de restauration");
                                _planAbort = true;
                                continue;
                            }

                            needPoint = false;
                        }
                        else
                        {
                            pointDone = prep?.Ok == true;
                        }
                    }

                    row.Mark("running", "Son assistant est ouvert : suivez ses étapes");
                    RaisePlan();
                    bool? ended = await RunInteractiveAsync(row.App);
                    if (ended == true)
                    {
                        row.Mark("done", "Terminée");
                        finished.Add(row);
                    }
                    else
                    {
                        row.Mark(ended is null ? "failed" : "skipped", ended is null ? "Son programme de désinstallation n'a pas pu s'ouvrir" : "Passée");
                    }

                    continue;
                }

                bool wantPoint = needPoint && !pointDone;
                row.Mark("running", wantPoint ? "Point de restauration, puis désinstallation…" : "Désinstallation…");
                var outcome = await UninstallViaServiceAsync(row.App, wantPoint, prepareOnly: false);
                if (outcome is { RestorePointFailed: true })
                {
                    if (!await ContinueWithoutPointAsync(outcome))
                    {
                        row.Mark("skipped", "Annulée : pas de point de restauration");
                        _planAbort = true;
                        continue;
                    }

                    needPoint = false;
                    row.Mark("running", "Désinstallation…");
                    outcome = await UninstallViaServiceAsync(row.App, false, prepareOnly: false);
                }
                else if (wantPoint && outcome?.Ok == true)
                {
                    pointDone = true;
                }

                if (outcome?.Ok == true)
                {
                    row.Analysis = outcome.Analysis;
                    row.Mark("done", "Désinstallée");
                    finished.Add(row);
                }
                else
                {
                    row.Mark("failed", outcome?.Message is { Length: > 0 } m ? m : "La désinstallation n'a pas abouti.");
                }
            }
            catch (Exception ex)
            {
                row.Mark("failed", ex.Message);
            }
        }

        _currentPlanRow = null;
        var failed = PlanRows.Where(r => r.Status == "failed").ToList();
        if (!_shell.DemoMode)
        {
            await LoadAppsAsync();
        }

        if (finished.Count == 0)
        {
            PlanState = "done";
            return;
        }

        if (failed.Count > 0)
        {
            _shell.ShowToast(failed.Count == 1 ? $"« {failed[0].App.Name} » n'a pas été désinstallée" : $"{failed.Count} applications n'ont pas été désinstallées",
                failed[0].StatusText, Severity.Medium);
        }

        PlanState = "";
        ClearSelection();
        await AnalyzeFinishedAsync(finished);
    }

    /// <summary>Le point de restauration n'a pas pu être créé : rien n'a été retiré. Continuer sans ?</summary>
    private Task<bool> ContinueWithoutPointAsync(CleanerUninstallOutcome outcome) =>
        _shell.ConfirmAsync("Point de restauration impossible",
            $"{outcome.RestorePointText ?? outcome.Message} Rien n'a été retiré. Voulez-vous continuer sans point de restauration ?", "Continuer sans");

    private async Task<bool?> RunInteractiveAsync(AppRow app)
    {
        var done = new TaskCompletionSource<bool>();
        _interactiveDone = done;
        if (!StartInteractive(app))
        {
            _interactiveDone = null;
            return null;
        }

        bool result = await done.Task;
        _interactiveDone = null;
        return result;
    }

    /// <summary>Cherche ce que les applications retirées ont laissé, et réunit tout dans la fenêtre des restes.</summary>
    private async Task AnalyzeFinishedAsync(IReadOnlyList<PlanRow> finished)
    {
        string name = finished.Count == 1 ? finished[0].App.Name : $"Les {finished.Count} applications";
        OpenAnalysis("leftovers", finished.Count == 1 ? finished[0].App : null, name,
            finished.Count == 1 ? $"Recherche de ce que « {name} » a laissé…" : "Recherche de ce qu'elles ont laissé…", many: finished.Count > 1);
        var parts = new List<(string Group, CleanerAnalysis Analysis)>();
        foreach (var row in finished)
        {
            CleanerAnalysis? analysis = row.Analysis;
            if (analysis is null)
            {
                if (_shell.DemoMode)
                {
                    analysis = DemoAnalysis(row.App.Name);
                }
                else
                {
                    try
                    {
                        analysis = await RunJobAsync<CleanerAnalysis>("analyze", IpcCommands.CleanerAnalyze, new CleanerAppRequest(row.App.Id, true));
                    }
                    catch (Exception ex)
                    {
                        _shell.ShowToast($"Restes de « {row.App.Name} »", ex.Message, Severity.Medium);
                    }
                }
            }

            if (analysis is not null)
            {
                parts.Add((row.App.Name, analysis));
            }
        }

        if (parts.Count == 0)
        {
            Analysis.StopBusy();
            Sheet = "";
            return;
        }

        if (parts.Count == 1 && finished.Count == 1)
        {
            Analysis.Load(parts[0].Analysis);
        }
        else
        {
            Analysis.LoadMany(parts);
        }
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

    private bool StartInteractive(AppRow app)
    {
        var parsed = ParseUninstall(app.App);
        if (parsed is null)
        {
            _shell.ShowToast("Pas de programme de désinstallation", "Cette application n'en indique aucun. Rempart peut quand même supprimer ce qu'elle a laissé.", Severity.Medium);
            return false;
        }

        try
        {
            _watchProcess = Process.Start(new ProcessStartInfo(parsed.Value.File, parsed.Value.Args) { UseShellExecute = true });
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            _shell.ShowToast("Désinstallation annulée", "L'autorisation administrateur a été refusée.", Severity.Low);
            return false;
        }
        catch (Exception ex)
        {
            _shell.ShowToast("Désinstallation impossible", ex.Message, Severity.Medium);
            return false;
        }

        _watchApp = app;
        _watchStarted = DateTime.UtcNow;
        _watchExited = null;
        WatchText = $"Suivez les étapes du programme de désinstallation de « {app.Name} ». Rempart attend qu'il ait fini pour passer à la suite.";
        RaiseWatch();
        _watch.Start();
        return true;
    }

    public bool IsWatching => _watchApp is not null;
    public AppRow? WatchApp => _watchApp;
    public string WatchTitle => _watchApp is null ? "" : $"Désinstallation de « {_watchApp.Name} »";

    public string WatchText
    {
        get => _watchText;
        private set
        {
            if (Set(ref _watchText, value))
            {
                OnPropertyChanged(nameof(PlanText));
            }
        }
    }

    private void RaiseWatch()
    {
        OnPropertyChanged(nameof(IsWatching));
        OnPropertyChanged(nameof(WatchApp));
        OnPropertyChanged(nameof(WatchTitle));
        OnPropertyChanged(nameof(PlanText));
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
                        "Cliquez sur « J'ai terminé » pour passer à la suite, ou « Passer » pour la laisser.";
        }

        if (DateTime.UtcNow - _watchStarted > TimeSpan.FromMinutes(45))
        {
            StopWatch();
        }
    }

    /// <summary>L'assistant a fini (l'application a disparu) ou vous avez cliqué « J'ai terminé » : le plan passe à la suite.</summary>
    private Task FinishWatchAsync(bool force)
    {
        if (_watchApp is null)
        {
            return Task.CompletedTask;
        }

        _watch.Stop();
        _watchApp = null;
        _watchProcess = null;
        RaiseWatch();
        _interactiveDone?.TrySetResult(true);
        return Task.CompletedTask;
    }

    /// <summary>« Passer » : l'application reste installée, le plan continue.</summary>
    private void StopWatch()
    {
        _watch.Stop();
        _watchApp = null;
        _watchProcess = null;
        RaiseWatch();
        _interactiveDone?.TrySetResult(false);
    }

    // ------------------------------------------------------------------ Ce qu'une application a laissé

    private void OpenAnalysis(string kind, AppRow? app, string name, string busyText, bool many = false)
    {
        Analysis.BackupText = Backup
            ? $"Une sauvegarde est gardée {_s.VaultDays} jour{(_s.VaultDays > 1 ? "s" : "")} : tout peut être remis en place."
            : "Sauvegarde désactivée : la suppression sera définitive.";
        Analysis.Start(kind, app, name, busyText, many);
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
            DemoApp("Microsoft Edge", "Microsoft Corporation", "131.0.2903", 720_000_000, -10, edge, 0, kind: "windows", special: "edge",
                risk: "WebView2, dont Windows a besoin, est conservé, ainsi que son outil de mise à jour.\n" +
                      "Certaines fonctions de Windows ouvrent encore Edge (Widgets, Copilot, liens de l'aide) : elles utiliseront votre autre navigateur ou ne s'ouvriront plus.\n" +
                      "Une grande mise à jour de Windows peut le réinstaller. Rempart active aussi le réglage officiel de Microsoft qui empêche Edge Update de le remettre.\n" +
                      "Microsoft n'autorise ce retrait que dans l'Espace économique européen (dont la France) ; ailleurs, Edge refusera et rien ne sera modifié."),
            DemoApp("Microsoft Edge WebView2 Runtime", "Microsoft Corporation", "131.0.2903", 610_000_000, -10, edge, 0, kind: "runtime", prot: true,
                reason: "Moteur d'affichage web de Windows : les Widgets, Teams, Outlook et de nombreuses applications s'en servent. Le retirer les casserait."),
            DemoApp("Microsoft Visual C++ 2015-2022 Redistributable (x64)", "Microsoft Corporation", "14.40.33810", 25_000_000, -200, Path.Combine(sys, "imageres.dll"), -109,
                kind: "runtime", prot: true, reason: "Bibliothèque de Visual C++ : la plupart des logiciels et des jeux en ont besoin pour démarrer."),
            DemoApp("Microsoft .NET Desktop Runtime 8.0", "Microsoft Corporation", "8.0.11", 92_000_000, -120, null, 0, kind: "runtime", prot: true,
                reason: "Bibliothèque .NET : des logiciels installés en ont besoin pour démarrer."),
            DemoApp("Pilote audio Realtek", "Realtek Semiconductor Corp.", "6.0.9600", 180_000_000, -800, null, 0, kind: "pilote", prot: true,
                reason: "Pilote de votre matériel : sans lui, le son ne fonctionnerait plus."),
            DemoApp("Clipchamp", "Microsoft Corp.", "3.1.12", 210_000_000, -300, null, 0, store: true, kind: "windows"),
            DemoApp("Bloc-notes classique", "Microsoft Corporation", "11.2410", 3_200_000, -700, Path.Combine(win, "notepad.exe"), 0),
            DemoApp("Outil de capture", "Inconnu", "", 0, -1200, null, 0, orphan: true),
            DemoApp("Spotify", "Spotify AB", "1.2.50", 380_000_000, -45, null, 0, store: true, kind: "store"),
            DemoApp("Visionneuse de photos", "Microsoft Corporation", "10.0", 12_000_000, -1500, Path.Combine(sys, "imageres.dll"), -72),
            DemoApp("VLC media player", "VideoLAN", "3.0.21", 160_000_000, -300, Path.Combine(sys, "imageres.dll"), -1023, quiet: true)
        }, loadIconsNow: true);

        var signers = new Dictionary<string, TrustInfo>
        {
            ["7-Zip 24.08 (x64)"] = new(TrustLevel.Unsigned, null, null),
            ["Ancien lecteur vidéo"] = new(TrustLevel.Unsigned, null, null),
            ["Discord"] = new(TrustLevel.Signed, "Discord Inc.", null),
            ["Jeu de course 2"] = new(TrustLevel.Signed, "Studio Vroum SAS", null),
            ["Outil de capture"] = new(TrustLevel.Unknown, null, "Programme principal introuvable"),
            ["Spotify"] = new(TrustLevel.Signed, "Spotify AB", "Paquet signé du Microsoft Store"),
            ["VLC media player"] = new(TrustLevel.Signed, "VideoLAN", null)
        };
        foreach (var row in Apps)
        {
            row.SetTrust(signers.TryGetValue(row.Name, out var t) ? t : new TrustInfo(TrustLevel.Microsoft, "Microsoft Corporation", null));
        }

        var demoOpen = Apps.FirstOrDefault(a => a.Name.StartsWith("Ancien"));
        if (demoOpen is not null)
        {
            demoOpen.IsExpanded = true;
        }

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
        bool shared = false, bool prot = false, bool orphan = false, bool store = false, string kind = "programme", string? special = null, string? risk = null,
        string? reason = null) => new()
    {
        Id = AppInventoryId(name), Name = name, Publisher = publisher, Version = version, SizeBytes = size, InstallDate = DateTime.Now.AddDays(days),
        InstallLocation = store ? null : $@"C:\Program Files\{name}", UninstallString = store ? null : $@"""C:\Program Files\{name}\uninstall.exe""", CanQuiet = quiet,
        Shared = shared, SharedReason = shared ? "Bibliothèque partagée : des jeux et logiciels en ont besoin pour démarrer." : null, Protected = prot,
        ProtectedReason = prot ? reason ?? "Windows et de nombreuses applications en dépendent." : null, Orphan = orphan,
        OrphanReason = orphan ? "Le programme de désinstallation a disparu." : null, Source = store ? AppSource.Store : AppSource.Bureau,
        Scope = store ? "Votre compte" : "Tous les utilisateurs", RegistryKey = store ? "" : $@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{name}",
        IconPath = icon, IconIndex = iconIndex, Kind = kind, Special = special, RiskNote = risk
    };

    private static string AppInventoryId(string name) => "demo-" + Math.Abs(name.Aggregate(17, (h, c) => unchecked(h * 31 + c))).ToString("x");

    private static CleanerAnalysis DemoAnalysis(string name)
    {
        if (!name.Contains("lecteur", StringComparison.OrdinalIgnoreCase))
        {
            return DemoSmallAnalysis(name);
        }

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

    /// <summary>Démonstration : quelques restes propres à chaque application, pour un bilan groupé crédible.</summary>
    private static CleanerAnalysis DemoSmallAnalysis(string name)
    {
        var items = new List<LeftoverItem>();
        if (name.Contains("Edge", StringComparison.OrdinalIgnoreCase))
        {
            items.Add(new() { Kind = LeftoverKind.Dossier, Path = @"C:\Users\Vous\AppData\Local\Microsoft\Edge\User Data", Display = "Profil Edge (favoris, historique)",
                SizeBytes = 412_000_000, Files = 1904, Confidence = Confidence.Probable, Reason = "Vos données de navigation", Personal = true });
            items.Add(new() { Kind = LeftoverKind.Raccourci, Path = @"C:\Users\Public\Desktop\Microsoft Edge.lnk", Display = "Microsoft Edge (bureau)",
                Confidence = Confidence.Certain, Reason = "Pointe vers un programme disparu", Selected = true });
        }
        else
        {
            string token = new string(name.TakeWhile(c => !char.IsWhiteSpace(c)).ToArray());
            long size = 3_000_000 + name.Length * 4_100_000L;
            items.Add(new() { Kind = LeftoverKind.Dossier, Path = $@"C:\Users\Vous\AppData\Roaming\{token}", Display = $"Réglages de {token}", SizeBytes = size, Files = 40,
                Confidence = Confidence.Probable, Reason = "Porte le nom de l'application, à un emplacement typique", Selected = true });
            items.Add(new() { Kind = LeftoverKind.Registre, Path = $@"HKCU\Software\{token}", Display = "Réglages enregistrés", Confidence = Confidence.Probable,
                Reason = "Clé au nom de l'application", Selected = true });
            if (name.Length % 2 == 0)
            {
                items.Add(new() { Kind = LeftoverKind.Demarrage, Path = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", ValueName = token, Display = token,
                    Confidence = Confidence.Certain, Reason = "Démarrage automatique d'un programme disparu", Selected = true });
            }
        }

        return new CleanerAnalysis
        {
            AppId = "demo", Title = $"Restes de « {name} »", Items = items, Seconds = 1.1, TotalBytes = items.Sum(i => i.SizeBytes), Summary = ""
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
