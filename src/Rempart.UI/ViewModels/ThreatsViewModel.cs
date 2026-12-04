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
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;

namespace Rempart.UI.ViewModels;

/// <summary>Une menace de la liste, sélectionnable.</summary>
public sealed class ThreatItem : ObservableObject
{
    private bool _isSelected;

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

    public string DisplayName => Record.ProcessName ?? (string.IsNullOrEmpty(Record.Path) ? Record.Title : Path.GetFileName(Record.Path));
    public string Family => Record.Family;
    public string State => Record.State;
    public DateTime TimestampUtc => Record.TimestampUtc;
    public ActionTaken Action => Record.Action;
    public bool Trusted => Record.Trusted;
    public bool InQuarantine => Record.QuarantineId is not null;
    public bool Selectable => Record.CanUnblock && !Record.Trusted;
    public bool HasHash => Record.Sha256 is not null;
    public string ScoreText => Record.Score > 0 ? $"certitude {Record.Score} %" : "";
    public string OccurrencesText => Record.Occurrences > 1 ? $"· {Record.Occurrences} réactions" : "";
    public int Score => Record.Score;
    public string AgoText => QuarantineRow.Ago(Record.TimestampUtc);
    public bool HasPath => !string.IsNullOrEmpty(Record.Path);

    /// <summary>Jour de la menace, pour regrouper la liste (« Aujourd'hui », « Hier », « Lundi 30 novembre »…).</summary>
    public string DayGroup
    {
        get
        {
            var day = Record.TimestampUtc.ToLocalTime().Date;
            if (day == DateTime.Today)
            {
                return "Aujourd'hui";
            }

            if (day == DateTime.Today.AddDays(-1))
            {
                return "Hier";
            }

            string text = day.ToString("dddd d MMMM", Res.Fr);
            return char.ToUpper(text[0]) + text[1..];
        }
    }

    public DateTime Day => Record.TimestampUtc.ToLocalTime().Date;

    public string Glyph => Record.Action switch
    {
        ActionTaken.Quarantined => "",
        ActionTaken.NetworkBlocked => "",
        ActionTaken.Suspended => "",
        _ => ""
    };
}

/// <summary>
/// Page « Menaces bloquées » : tout ce que Rempart a bloqué, arrêté, mis en quarantaine ou mis en pause, avec une fiche
/// explicative et un déblocage (un ou plusieurs éléments) pour corriger une erreur.
/// </summary>
public sealed class ThreatsViewModel : ObservableObject
{
    private readonly MainViewModel _shell;
    private ThreatItem? _selected;
    private string _filter = "all";
    private string _search = "";
    private string _period = "all";
    private string _sort = "recent";
    private string _family = "";
    private bool _loading;

    public ThreatsViewModel(MainViewModel shell)
    {
        _shell = shell;
        ItemsView = new ListCollectionView(Items) { Filter = Matches };
        ApplySort();
        Items.CollectionChanged += (_, _) => RaiseCounts();

        RefreshCommand = new AsyncCommand(RefreshAsync, () => shell.IsOnline);
        UnblockSelectedCommand = new AsyncCommand(() => UnblockAsync(Items.Where(i => i.IsSelected).ToList()), () => SelectedCount > 0);
        UnblockCurrentCommand = new AsyncCommand(() => Selected is null ? Task.CompletedTask : UnblockAsync(new List<ThreatItem> { Selected }),
            () => Selected?.Record.CanUnblock == true);
        SelectAllCommand = new RelayCommand(SelectAllVisible);
        ClearSelectionCommand = new RelayCommand(() =>
        {
            foreach (var i in Items)
            {
                i.IsSelected = false;
            }
        });
        OpenLocationCommand = new RelayCommand(OpenLocation, () => Selected?.Record.Path is { } p && (File.Exists(p) || Directory.Exists(Path.GetDirectoryName(p))));
        CopyHashCommand = new RelayCommand(() =>
        {
            if (Selected?.Record.Sha256 is { } h)
            {
                Clipboard.SetText(h);
                _shell.ShowToast("Empreinte copiée", h, Severity.Low);
            }
        }, () => Selected?.Record.Sha256 is not null);
        VirusTotalCommand = new AsyncCommand(OpenVirusTotalAsync, () => Selected?.Record.Sha256 is not null);
        OpenQuarantineCommand = new RelayCommand(() => _shell.Navigate("quarantine"));
        OpenRulesCommand = new RelayCommand(() => _shell.Navigate("rules"));
        OpenImmuneCommand = new RelayCommand(() =>
        {
            _shell.Navigate("immune");
            _shell.Immune.Tab = "memory";
            if (Selected is { } s)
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

    public ObservableCollection<ThreatItem> Items { get; } = new();
    public ListCollectionView ItemsView { get; }
    public ObservableCollection<FamilyChip> Families { get; } = new();
    public ICommand OpenImmuneCommand { get; }
    public ICommand ClearFiltersCommand { get; }

    public IReadOnlyList<Pick<string>> SortChoices { get; } = new[]
    {
        new Pick<string>("recent", "Par jour, récentes d'abord"), new Pick<string>("score", "Les plus sûres d'abord"), new Pick<string>("name", "Par programme")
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
    public bool NothingMatches => Items.Count > 0 && ItemsView.Count == 0;
    public int VisibleCount => ItemsView.Count;

    public string HeroTitle => Count switch
    {
        0 => "Rien à signaler depuis 30 jours",
        _ when DayCount > 0 => $"{DayCount} menace(s) neutralisée(s) ces dernières 24 h",
        _ => $"{Count} menace(s) neutralisée(s) en 30 jours"
    };

    public string HeroText => Count == 0
        ? "Rempart veille : tout ce qu'il bloque, arrête ou isole apparaîtra ici, avec une explication."
        : $"La plus fréquente : {TopFamily.ToLowerInvariant()}. Aucune n'a pu agir : elles ont été arrêtées, bloquées ou isolées à temps.";

    private void Refresh()
    {
        ItemsView.Refresh();
        OnPropertyChanged(nameof(NothingMatches));
        OnPropertyChanged(nameof(VisibleCount));
        if (Selected is not null && !ItemsView.Contains(Selected))
        {
            Selected = ItemsView.Cast<ThreatItem>().FirstOrDefault();
        }
    }

    private void ApplySort()
    {
        using (ItemsView.DeferRefresh())
        {
            ItemsView.SortDescriptions.Clear();
            ItemsView.GroupDescriptions.Clear();
            switch (Sort)
            {
                case "score":
                    ItemsView.SortDescriptions.Add(new SortDescription(nameof(ThreatItem.Score), ListSortDirection.Descending));
                    break;
                case "name":
                    ItemsView.SortDescriptions.Add(new SortDescription(nameof(ThreatItem.DisplayName), ListSortDirection.Ascending));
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
                     nameof(TopFamily), nameof(HeroTitle), nameof(HeroText), nameof(NothingMatches), nameof(VisibleCount)
                 })
        {
            OnPropertyChanged(p);
        }
    }

    private bool Matches(object o)
    {
        if (o is not ThreatItem i)
        {
            return false;
        }

        var age = DateTime.UtcNow - i.TimestampUtc;
        bool ok = Filter switch
        {
            "quarantine" => i.InQuarantine && !i.Trusted,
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
        Items.Clear();
        foreach (var r in records)
        {
            Items.Add(new ThreatItem(r, RaiseCounts));
        }

        Selected = Items.FirstOrDefault(i => i.Record.Id == keep) ?? ItemsView.Cast<ThreatItem>().FirstOrDefault();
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

        string names = string.Join(", ", candidates.Take(4).Select(i => i.DisplayName)) + (candidates.Count > 4 ? $" et {candidates.Count - 4} autre(s)" : "");
        string what = candidates.Count == 1
            ? candidates[0].Record.UnblockHint
            : "Les fichiers en quarantaine seront remis à leur place, les programmes seront approuvés et leur accès réseau rétabli.";
        if (!await _shell.ConfirmAsync(candidates.Count == 1 ? $"Débloquer {names} ?" : $"Débloquer {candidates.Count} menaces ?",
                $"{what}\n\nNe le faites que si vous êtes certain qu'il s'agit d'une erreur de Rempart.\n\n{names}", "Débloquer"))
        {
            return;
        }

        var systemTools = candidates.Where(i => i.Record.SystemTool).ToList();
        bool allowSystem = false;
        if (systemTools.Count > 0)
        {
            allowSystem = await _shell.ConfirmAsync("Approuver un outil de Windows ?",
                $"{string.Join(", ", systemTools.Select(i => i.DisplayName).Distinct())} : ce sont des outils de Windows que les logiciels malveillants " +
                "détournent souvent. Les approuver revient à ne plus surveiller du tout leur comportement, sur tout le PC.\n\n" +
                "Choisissez « Approuver quand même » seulement si Rempart les bloque à tort de façon répétée.", "Approuver quand même");
        }

        List<string> report;
        if (_shell.DemoMode)
        {
            report = candidates.Where(i => allowSystem || !i.Record.SystemTool).Select(i => $"{i.DisplayName} : approuvé").ToList();
        }
        else
        {
            report = await _shell.Client.RequestAsync<List<string>>(IpcCommands.ThreatsUnblock,
                new ThreatsUnblockRequest(candidates.Select(i => i.Record.Id).ToList(), allowSystem)) ?? new List<string>();
        }

        _shell.ShowToast(candidates.Count == 1 ? "Déblocage" : $"Déblocage de {candidates.Count} éléments",
            report.Count == 0 ? "Aucun changement." : string.Join("\n", report.Take(5)), Severity.Low);
        await RefreshAsync();
    }

    private void OpenLocation()
    {
        string? path = Selected?.Record.Path;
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
    private async Task OpenVirusTotalAsync()
    {
        string? hash = Selected?.Record.Sha256;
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
            Explanation = "Un programme a fait exécuter son propre code à l'intérieur d'un autre programme, pour se cacher derrière lui.",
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
            Explanation = "Outil qui extrait les mots de passe et identifiants de Windows.", State = "Lancement empêché : la commande n'a jamais été exécutée",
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
