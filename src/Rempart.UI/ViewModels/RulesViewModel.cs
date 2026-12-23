using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows.Data;
using System.Windows.Input;
using Microsoft.Win32;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;

namespace Rempart.UI.ViewModels;

/// <summary>Évaluation du risque d'une exclusion : chaque exclusion est un angle mort, plus ou moins large.</summary>
public static class ExclusionRisk
{
    private static readonly string[] HijackedTools =
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe",
        "certutil.exe", "bitsadmin.exe", "wmic.exe", "explorer.exe", "svchost.exe", "conhost.exe", "schtasks.exe", "reg.exe", "curl.exe"
    };

    /// <summary>0 minimal, 1 faible, 2 moyen, 3 élevé ; et la raison, dite simplement.</summary>
    public static (int Level, string Reason) Assess(ExclusionType type, string value)
    {
        string v = (value ?? "").Trim().Trim('"');
        string lower = v.ToLowerInvariant().TrimEnd('\\', '*');
        switch (type)
        {
            case ExclusionType.Hash:
                return (0, "Ne vise qu'un fichier précis, à l'octet près : s'il change, l'exclusion ne vaut plus. Le plus sûr.");
            case ExclusionType.File:
                return v.Contains('*') || v.Contains('?')
                    ? (2, "Le joker peut viser plusieurs fichiers : préférez un chemin exact.")
                    : (1, "Un seul fichier. S'il est remplacé par un autre du même nom, le nouveau sera exclu aussi.");
            case ExclusionType.Process:
            {
                string name = Path.GetFileName(lower);
                if (HijackedTools.Contains(name))
                {
                    return (3, $"{name} est un outil de Windows très détourné par les logiciels malveillants : l'exclure aveugle la protection.");
                }

                return !v.Contains('\\')
                    ? (2, "Un nom seul ne vaut que pour un programme signé ou installé dans un dossier protégé. Pour un autre, indiquez le chemin complet.")
                    : (2, "Tout ce que fait ce programme (fichiers créés, programmes lancés) échappe à la surveillance du comportement.");
            }
            default:
            {
                string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile).ToLowerInvariant();
                string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).ToLowerInvariant();
                if (Regex.IsMatch(lower, @"^[a-z]:?$") || lower.Length <= 3)
                {
                    return (3, "Un disque entier : presque tout le PC échapperait à l'analyse.");
                }

                if (lower.StartsWith(windows) || lower.Contains(@"\system32") || lower.Contains(@"\syswow64"))
                {
                    return (3, "Le dossier de Windows : les logiciels malveillants adorent s'y cacher.");
                }

                if (lower == profile || lower.EndsWith(@"\users") || lower.EndsWith(@"\downloads") || lower.EndsWith(@"\téléchargements") || lower.EndsWith(@"\desktop") ||
                    lower.Contains(@"\temp") || lower.EndsWith(@"\appdata") || lower.EndsWith(@"\appdata\local") || lower.EndsWith(@"\appdata\roaming") ||
                    lower.EndsWith(@"\programdata") || lower.EndsWith(@"\public"))
                {
                    return (3, "Un dossier où arrivent les fichiers venus d'Internet : c'est là que les menaces débarquent.");
                }

                if (v.TrimEnd('*').Contains('*'))
                {
                    return (3, "Un joker au milieu du chemin peut viser beaucoup plus de dossiers que prévu.");
                }

                return (2, "Tout ce qui est déposé dans ce dossier et ses sous-dossiers échappe à l'analyse.");
            }
        }
    }

    public static string LevelText(int level) => level switch { 0 => "Risque minimal", 1 => "Risque faible", 2 => "Risque moyen", _ => "Risque élevé" };
    public static string Tone(int level) => level switch { 0 => "accent", 1 => "info", 2 => "warning", _ => "danger" };

    public static string TypeName(ExclusionType type) => type switch
    {
        ExclusionType.File => "Fichier",
        ExclusionType.Folder => "Dossier",
        ExclusionType.Process => "Programme",
        _ => "Empreinte"
    };

    public static string Glyph(ExclusionType type) => type switch
    {
        ExclusionType.File => "\uE8A5",
        ExclusionType.Folder => "\uE8B7",
        ExclusionType.Process => "\uE756",
        _ => "\uE928"
    };
}

/// <summary>Une exclusion de la liste.</summary>
public sealed class ExclusionRow
{
    public ExclusionRow(Exclusion exclusion)
    {
        Exclusion = exclusion;
        (RiskLevel, RiskReason) = ExclusionRisk.Assess(exclusion.Type, exclusion.Value);
    }

    public Exclusion Exclusion { get; }
    public string Id => Exclusion.Id;
    public ExclusionType Type => Exclusion.Type;
    public string TypeKey => Exclusion.Type.ToString();
    public string TypeName => ExclusionRisk.TypeName(Exclusion.Type);
    public string Glyph => ExclusionRisk.Glyph(Exclusion.Type);
    public string Value => Exclusion.Value;
    public string? Note => Exclusion.Note;
    public bool HasNote => !string.IsNullOrWhiteSpace(Exclusion.Note);
    public DateTime CreatedUtc => Exclusion.CreatedUtc;
    public string CreatedText => $"Ajoutée {QuarantineRow.Ago(Exclusion.CreatedUtc)}";
    public int RiskLevel { get; }
    public string RiskReason { get; }
    public string RiskText => ExclusionRisk.LevelText(RiskLevel);
    public string Tone => ExclusionRisk.Tone(RiskLevel);
    public bool Automatic => Exclusion.Note?.StartsWith("Restauré", StringComparison.OrdinalIgnoreCase) == true ||
                             Exclusion.Note?.Contains("approuvé", StringComparison.OrdinalIgnoreCase) == true;

    public string? ExistingPath => Exclusion.Type switch
    {
        ExclusionType.File or ExclusionType.Process when File.Exists(Exclusion.Value) => Exclusion.Value,
        ExclusionType.Folder when Directory.Exists(Exclusion.Value.TrimEnd('*', '\\') + "\\") => Exclusion.Value.TrimEnd('*', '\\'),
        _ => null
    };

    public bool CanOpen => ExistingPath is not null;

    public bool Matches(string search) =>
        Value.Contains(search, StringComparison.OrdinalIgnoreCase) || (Note?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false) ||
        TypeName.Contains(search, StringComparison.OrdinalIgnoreCase);
}

/// <summary>Un type d'exclusion proposé dans le formulaire, avec son mode d'emploi.</summary>
public sealed record ExclusionTypeOption(ExclusionType Type, string Name, string Glyph, string Description, string Risk, string Tone);

/// <summary>Un autre endroit de Rempart où vivent des exceptions.</summary>
public sealed record OtherRules(string Key, string Name, string Glyph, string Description, string CountText);

/// <summary>
/// Page « Exclusions et règles » : ce que Rempart ne doit pas analyser, avec le risque de chaque exclusion dit clairement,
/// une vérification en direct de la saisie, la recherche, l'export / import, et les autres exceptions de Rempart.
/// </summary>
public sealed class RulesViewModel : ObservableObject
{
    private readonly MainViewModel _shell;
    private ExclusionTypeOption _option;
    private string _newValue = "";
    private string _newNote = "";
    private string _search = "";
    private string _typeFilter = "all";
    private string _sort = "recent";

    public RulesViewModel(MainViewModel shell)
    {
        _shell = shell;
        TypeOptions = new[]
        {
            new ExclusionTypeOption(ExclusionType.Hash, "Une empreinte", "\uE928",
                "Le fichier exact, identifié par son empreinte SHA-256. S'il est modifié (mise à jour, virus greffé), il est de nouveau analysé.",
                "Le plus sûr", "accent"),
            new ExclusionTypeOption(ExclusionType.File, "Un fichier", "\uE8A5",
                "Un fichier précis, désigné par son chemin. Pratique pour un outil maison qui change souvent.", "Risque faible", "info"),
            new ExclusionTypeOption(ExclusionType.Folder, "Un dossier", "\uE8B7",
                "Tout un dossier et ses sous-dossiers (jokers * et ? acceptés). Idéal pour une bibliothèque de jeux ou un projet de développement.",
                "Risque moyen", "warning"),
            new ExclusionTypeOption(ExclusionType.Process, "Un programme", "\uE756",
                "Ce que fait un programme n'est plus surveillé : utile pour un logiciel de sauvegarde ou de capture qui déclenche des alertes.",
                "Moyen à fort", "warning")
        };
        _option = TypeOptions[2];

        RowsView = new ListCollectionView(Rows) { Filter = o => o is ExclusionRow r && Matches(r) };
        ApplySort();
        Rows.CollectionChanged += (_, _) => RaiseList();

        AddExclusionCommand = new AsyncCommand(AddExclusionAsync, () => CanAdd);
        RemoveExclusionCommand = new AsyncCommand(RemoveExclusionAsync);
        BrowseCommand = new RelayCommand(Browse, () => CanBrowse);
        OpenLocationCommand = new RelayCommand(p =>
        {
            if (p is ExclusionRow { ExistingPath: { } path } row)
            {
                Process.Start(new ProcessStartInfo("explorer.exe", row.Type == ExclusionType.Folder ? $"\"{path}\"" : $"/select,\"{path}\"") { UseShellExecute = true });
            }
        });
        ExportCommand = new RelayCommand(Export, () => Rows.Count > 0);
        ImportCommand = new AsyncCommand(ImportAsync);
        OpenFirewallCommand = new RelayCommand(() => Open("firewall"));
        OpenOtherCommand = new RelayCommand(p => Open(p as string ?? ""));
        ClearFiltersCommand = new RelayCommand(() =>
        {
            Search = "";
            TypeFilter = "all";
        });
    }

    public ObservableCollection<ExclusionRow> Rows { get; } = new();
    public ListCollectionView RowsView { get; }
    public IReadOnlyList<ExclusionTypeOption> TypeOptions { get; }

    /// <summary>Compatibilité : la liste brute des exclusions.</summary>
    public IEnumerable<Exclusion> Exclusions => Rows.Select(r => r.Exclusion);

    public ICommand AddExclusionCommand { get; }
    public ICommand RemoveExclusionCommand { get; }
    public ICommand BrowseCommand { get; }
    public ICommand OpenLocationCommand { get; }
    public ICommand ExportCommand { get; }
    public ICommand ImportCommand { get; }
    public ICommand OpenFirewallCommand { get; }
    public ICommand OpenOtherCommand { get; }
    public ICommand ClearFiltersCommand { get; }

    public IReadOnlyList<Pick<string>> SortChoices { get; } = new[]
    {
        new Pick<string>("recent", "Les plus récentes"), new Pick<string>("risk", "Les plus risquées"), new Pick<string>("type", "Par type"),
        new Pick<string>("value", "Par chemin")
    };

    // ------------------------------------------------------------------ Formulaire

    public ExclusionTypeOption SelectedOption
    {
        get => _option;
        set
        {
            if (value is not null && Set(ref _option, value))
            {
                OnPropertyChanged(nameof(NewType));
                OnPropertyChanged(nameof(Placeholder));
                OnPropertyChanged(nameof(CanBrowse));
                RaiseCheck();
            }
        }
    }

    public ExclusionType NewType
    {
        get => _option.Type;
        set => SelectedOption = TypeOptions.First(o => o.Type == value);
    }

    public string NewValue
    {
        get => _newValue;
        set
        {
            if (Set(ref _newValue, value))
            {
                RaiseCheck();
            }
        }
    }

    public string NewNote
    {
        get => _newNote;
        set => Set(ref _newNote, value);
    }

    public bool CanBrowse => NewType != ExclusionType.Hash;

    public string Placeholder => NewType switch
    {
        ExclusionType.File => @"C:\Outils\MonOutil\launcher.exe",
        ExclusionType.Folder => @"D:\Jeux\*   (jokers * et ? acceptés)",
        ExclusionType.Process => @"C:\Program Files\MonLogiciel\sauvegarde.exe",
        _ => "Empreinte SHA-256 : 64 caractères de 0 à 9 et de a à f"
    };

    /// <summary>Verdict en direct sur la saisie : valide ou non, risque, doublon, chemin introuvable.</summary>
    public string CheckText { get; private set; } = "";
    public string CheckTone { get; private set; } = "muted";
    public bool HasCheck => CheckText.Length > 0;
    public bool CanAdd { get; private set; }

    private void RaiseCheck()
    {
        string v = NewValue.Trim().Trim('"');
        CanAdd = false;
        if (v.Length == 0)
        {
            CheckText = "";
            CheckTone = "muted";
        }
        else if (NewType == ExclusionType.Hash && !Regex.IsMatch(v, "^[0-9a-fA-F]{64}$"))
        {
            CheckText = $"Une empreinte SHA-256 compte exactement 64 caractères hexadécimaux ({v.Length} saisis).";
            CheckTone = "danger";
        }
        else if (NewType != ExclusionType.Hash && !(NewType == ExclusionType.Process && !v.Contains('\\')) && !Regex.IsMatch(v, @"^([a-zA-Z]:\\|\\\\)"))
        {
            CheckText = @"Indiquez un chemin complet, par exemple C:\Dossier\fichier.exe.";
            CheckTone = "danger";
        }
        else if (Rows.Any(r => r.Type == NewType && string.Equals(r.Value.TrimEnd('\\'), v.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)))
        {
            CheckText = "Cette exclusion existe déjà.";
            CheckTone = "muted";
        }
        else
        {
            var (level, reason) = ExclusionRisk.Assess(NewType, v);
            bool missing = NewType switch
            {
                ExclusionType.File => !v.Contains('*') && !File.Exists(v),
                ExclusionType.Process => v.Contains('\\') && !File.Exists(v),
                ExclusionType.Folder => !v.Contains('*') && !Directory.Exists(v),
                _ => false
            };
            CheckText = $"{ExclusionRisk.LevelText(level)} : {reason}" + (missing ? " Introuvable pour l'instant : l'exclusion s'appliquera dès qu'il existera." : "");
            CheckTone = ExclusionRisk.Tone(level);
            CanAdd = true;
        }

        OnPropertyChanged(nameof(CheckText));
        OnPropertyChanged(nameof(CheckTone));
        OnPropertyChanged(nameof(HasCheck));
        OnPropertyChanged(nameof(CanAdd));
        CommandManager.InvalidateRequerySuggested();
    }

    // ------------------------------------------------------------------ Liste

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

    /// <summary>« all », « File », « Folder », « Process », « Hash » ou « risky ».</summary>
    public string TypeFilter
    {
        get => _typeFilter;
        set
        {
            if (Set(ref _typeFilter, value))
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

    public int Count => Rows.Count;
    public bool HasRows => Rows.Count > 0;
    public int FileCount => Rows.Count(r => r.Type == ExclusionType.File);
    public int FolderCount => Rows.Count(r => r.Type == ExclusionType.Folder);
    public int ProcessCount => Rows.Count(r => r.Type == ExclusionType.Process);
    public int HashCount => Rows.Count(r => r.Type == ExclusionType.Hash);
    public int RiskyCount => Rows.Count(r => r.RiskLevel >= 3);
    public bool NothingMatches => Rows.Count > 0 && RowsView.Count == 0;

    public string HeroTitle => Count switch
    {
        0 => "Aucune exclusion : Rempart analyse tout",
        _ when RiskyCount > 0 => $"{RiskyCount} exclusion(s) à risque élevé sur {Count}",
        1 => "1 exclusion, sans risque élevé",
        _ => $"{Count} exclusions, sans risque élevé"
    };

    public string HeroText => Count == 0
        ? "C'est la configuration la plus sûre. N'excluez que ce que Rempart bloque à tort, et de la façon la plus précise possible."
        : RiskyCount > 0
            ? "Chaque exclusion est un angle mort : les plus larges laissent passer bien plus que prévu. Vérifiez celles marquées en rouge."
            : "Chaque exclusion est un angle mort, mais les vôtres restent précises. Préférez toujours l'empreinte quand c'est possible.";

    public IReadOnlyList<OtherRules> Others => new[]
    {
        new OtherRules("immune", "Exceptions de l'immunité", "\uE95E", "Des fichiers sains que la mémoire de Rempart ne doit jamais prendre pour une menace.",
            $"{_shell.Immune?.ToleranceCount ?? "0"} exception(s)"),
        new OtherRules("firewall", "Règles du pare-feu", "\uE968", "Programmes, adresses et sites autorisés ou bloqués sur le réseau.",
            $"{_shell.Firewall?.Rules.Count ?? 0} règle(s)"),
        new OtherRules("sentinels", "Zones des sentinelles", "\uE7E8", "Dossiers protégés contre les rançongiciels et programmes autorisés à y écrire.", "Réglages"),
        new OtherRules("threats", "Menaces débloquées", "\uE785", "Ce que vous avez débloqué après un blocage de Rempart.",
            $"{_shell.Threats?.UnblockedCount ?? 0} débloquée(s)")
    };

    private void RaiseList()
    {
        foreach (string p in new[]
                 {
                     nameof(Count), nameof(HasRows), nameof(FileCount), nameof(FolderCount), nameof(ProcessCount), nameof(HashCount), nameof(RiskyCount),
                     nameof(NothingMatches), nameof(HeroTitle), nameof(HeroText), nameof(Others), nameof(Exclusions)
                 })
        {
            OnPropertyChanged(p);
        }

        RaiseCheck();
    }

    private bool Matches(ExclusionRow r)
    {
        bool ok = TypeFilter switch
        {
            "all" => true,
            "risky" => r.RiskLevel >= 3,
            _ => r.TypeKey == TypeFilter
        };
        return ok && (string.IsNullOrWhiteSpace(Search) || r.Matches(Search.Trim()));
    }

    private void Refilter()
    {
        RowsView.Refresh();
        OnPropertyChanged(nameof(NothingMatches));
    }

    private void ApplySort()
    {
        using (RowsView.DeferRefresh())
        {
            RowsView.SortDescriptions.Clear();
            switch (Sort)
            {
                case "risk":
                    RowsView.SortDescriptions.Add(new SortDescription(nameof(ExclusionRow.RiskLevel), ListSortDirection.Descending));
                    break;
                case "type":
                    RowsView.SortDescriptions.Add(new SortDescription(nameof(ExclusionRow.TypeName), ListSortDirection.Ascending));
                    break;
                case "value":
                    RowsView.SortDescriptions.Add(new SortDescription(nameof(ExclusionRow.Value), ListSortDirection.Ascending));
                    break;
            }

            RowsView.SortDescriptions.Add(new SortDescription(nameof(ExclusionRow.CreatedUtc), ListSortDirection.Descending));
        }
    }

    // ------------------------------------------------------------------ Chargement

    public async Task RefreshAsync()
    {
        if (_shell.DemoMode)
        {
            OnPropertyChanged(nameof(Others));
            return;
        }

        if (!_shell.IsConnected)
        {
            return;
        }

        var exclusions = await _shell.Client.RequestAsync<List<Exclusion>>(IpcCommands.ExclusionsList) ?? new List<Exclusion>();
        SetData(exclusions);
    }

    public void SetData(IEnumerable<Exclusion> exclusions)
    {
        Rows.Clear();
        foreach (var e in exclusions)
        {
            Rows.Add(new ExclusionRow(e));
        }

        RaiseList();
    }

    private void Open(string key)
    {
        _shell.Navigate(key);
        switch (key)
        {
            case "immune":
                _shell.Immune.Tab = "tolerance";
                break;
            case "firewall":
                _shell.Firewall.Tab = "rules";
                break;
            case "sentinels":
                _shell.Sentinels.Tab = "zones";
                break;
            case "threats":
                _shell.Threats.Filter = "unblocked";
                break;
        }
    }

    // ------------------------------------------------------------------ Actions

    private void Browse()
    {
        if (NewType == ExclusionType.Folder)
        {
            var dialog = new OpenFolderDialog { Title = Loc.T("Dossier à exclure") };
            if (dialog.ShowDialog() == true)
            {
                NewValue = dialog.FolderName;
            }
        }
        else
        {
            var dialog = new OpenFileDialog
            {
                Title = Loc.T(NewType == ExclusionType.Process ? "Programme à exclure" : "Fichier à exclure"),
                Filter = NewType == ExclusionType.Process ? Loc.T("Programmes (*.exe)|*.exe|Tous les fichiers|*.*") : Loc.T("Tous les fichiers") + "|*.*"
            };
            if (dialog.ShowDialog() == true)
            {
                NewValue = dialog.FileName;
            }
        }
    }

    private async Task AddExclusionAsync()
    {
        string value = NewValue.Trim().Trim('"');
        if (!CanAdd)
        {
            return;
        }

        var (level, reason) = ExclusionRisk.Assess(NewType, value);
        if (level >= 3 && !await _shell.ConfirmAsync("Exclusion à risque élevé", $"{reason}\n\nAjouter quand même « {value} » ?", "Ajouter quand même"))
        {
            return;
        }

        string? note = string.IsNullOrWhiteSpace(NewNote) ? null : NewNote.Trim();
        Exclusion? created = _shell.DemoMode
            ? new Exclusion { Type = NewType, Value = value, Note = note }
            : await _shell.Client.RequestAsync<Exclusion>(IpcCommands.ExclusionsAdd, new ExclusionAddRequest(NewType, value, note));

        if (created is not null && Rows.All(r => r.Id != created.Id))
        {
            Rows.Add(new ExclusionRow(created));
        }

        NewValue = "";
        NewNote = "";
        _shell.ShowToast("Exclusion ajoutée", value, Severity.Low);
    }

    private async Task RemoveExclusionAsync(object? parameter)
    {
        if (parameter is not ExclusionRow row)
        {
            return;
        }

        if (!_shell.DemoMode)
        {
            await _shell.Client.RequestAsync<bool>(IpcCommands.ExclusionsRemove, new IdRequest(row.Id));
        }

        Rows.Remove(row);
        _shell.ShowToast("Exclusion retirée", $"{row.Value} est de nouveau analysé.", Severity.Low);
    }

    private sealed record ExportedExclusion(ExclusionType Type, string Value, string? Note, bool Bind = false);

    private void Export()
    {
        var dialog = new SaveFileDialog
        {
            Title = Loc.T("Exporter les exclusions"), Filter = Loc.T("Exclusions Rempart (*.json)|*.json"), FileName = $"exclusions-rempart-{DateTime.Now:yyyy-MM-dd}.json"
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        var data = Rows.Select(r => new ExportedExclusion(r.Type, r.Value, r.Note, r.Exclusion.Sha256 is not null)).ToList();
        File.WriteAllText(dialog.FileName, JsonSerializer.Serialize(data, new JsonSerializerOptions { WriteIndented = true }));
        _shell.ShowToast("Exclusions exportées", $"{data.Count} exclusion(s) dans {Path.GetFileName(dialog.FileName)}", Severity.Low);
    }

    private async Task ImportAsync()
    {
        var dialog = new OpenFileDialog { Title = Loc.T("Importer des exclusions"), Filter = Loc.T("Exclusions Rempart (*.json)|*.json"), CheckFileExists = true };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        List<ExportedExclusion>? data;
        try
        {
            data = JsonSerializer.Deserialize<List<ExportedExclusion>>(File.ReadAllText(dialog.FileName));
        }
        catch (JsonException)
        {
            data = null;
        }

        var fresh = (data ?? new List<ExportedExclusion>())
            .Where(d => !string.IsNullOrWhiteSpace(d.Value))
            .Where(d => !Rows.Any(r => r.Type == d.Type && string.Equals(r.Value, d.Value, StringComparison.OrdinalIgnoreCase)))
            .ToList();
        if (fresh.Count == 0)
        {
            _shell.ShowToast("Rien à importer", data is null ? "Ce fichier n'est pas un export d'exclusions Rempart." : "Toutes ces exclusions existent déjà.",
                Severity.Medium);
            return;
        }

        var risky = fresh.Where(d => ExclusionRisk.Assess(d.Type, d.Value).Level >= 3).ToList();
        string list = string.Join("\n", fresh.Take(8).Select(d => $"• {Loc.T(ExclusionRisk.TypeName(d.Type))}{(Loc.IsEnglish ? ": " : " : ")}{d.Value}")) + (fresh.Count > 8 ? Loc.F("\n… et {0} autre(s)", fresh.Count - 8) : "");
        if (!await _shell.ConfirmAsync($"Importer {fresh.Count} exclusion(s) ?",
                (risky.Count > 0 ? Loc.F("Attention : {0} sont à risque élevé.\n\n", risky.Count) : "") + list, "Importer"))
        {
            return;
        }

        int added = 0;
        foreach (var d in fresh)
        {
            Exclusion? created = _shell.DemoMode
                ? new Exclusion { Type = d.Type, Value = d.Value, Note = d.Note }
                : await _shell.Client.RequestAsync<Exclusion>(IpcCommands.ExclusionsAdd, new ExclusionAddRequest(d.Type, d.Value, d.Note, d.Bind));
            if (created is not null)
            {
                Rows.Add(new ExclusionRow(created));
                added++;
            }
        }

        _shell.ShowToast("Exclusions importées", $"{added} exclusion(s) ajoutée(s).", Severity.Low);
    }
}
