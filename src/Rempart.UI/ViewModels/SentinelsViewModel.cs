using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Input;
using System.Windows.Threading;
using Microsoft.Win32;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;

namespace Rempart.UI.ViewModels;

/// <summary>Un mode de la colonie (prédéfini ou personnalisé).</summary>
public sealed class SentinelModeOption : ObservableObject
{
    private bool _isSelected;
    private string _impact = "";

    public SentinelModeOption(SentinelMode mode, string name, string inspiration, string description, string glyph)
    {
        (Mode, Name, Inspiration, Description, Glyph) = (mode, name, inspiration, description, glyph);
    }

    public SentinelMode Mode { get; }
    public string Name { get; }
    public string Inspiration { get; }
    public string Description { get; }
    public string Glyph { get; }

    public string Impact
    {
        get => _impact;
        set => Set(ref _impact, value);
    }

    public bool IsSelected
    {
        get => _isSelected;
        set => Set(ref _isSelected, value);
    }
}

/// <summary>Un choix à cocher (territoire ou famille de fichiers).</summary>
public sealed class SentinelChoice : ObservableObject
{
    private readonly Action _changed;
    private bool _isOn;
    private string _status = "";

    public SentinelChoice(string id, string name, string description, Action changed)
    {
        (Id, Name, Description, _changed) = (id, name, description, changed);
    }

    public string Id { get; }
    public string Name { get; }
    public string Description { get; }

    public string Status
    {
        get => _status;
        set => Set(ref _status, value);
    }

    public bool IsOn
    {
        get => _isOn;
        set
        {
            if (Set(ref _isOn, value))
            {
                _changed();
            }
        }
    }

    public void Load(bool on)
    {
        _isOn = on;
        OnPropertyChanged(nameof(IsOn));
    }
}

/// <summary>Carte d'une sentinelle en patrouille.</summary>
public sealed class SentinelCard : ObservableObject
{
    private SentinelInfo _info = new();

    public SentinelInfo Info
    {
        get => _info;
        set
        {
            _info = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(Where));
            OnPropertyChanged(nameof(Glyph));
            OnPropertyChanged(nameof(Examined));
        }
    }

    public string Where => string.IsNullOrEmpty(Info.Where) ? "—" : Info.Where;

    public string Examined => Info.FilesExamined.ToString("N0");

    public string Glyph => Info.Role switch { "Éclaireuse" => "\uE7B3", "Renfort" => "\uE945", _ => "\uE721" };
}

/// <summary>
/// Page « Sentinelles » : effectif et rythme (modes prédéfinis), territoires, types de fichiers, patrouilles en direct,
/// fichiers à examiner et explications. Chaque réglage est appliqué immédiatement.
/// </summary>
public sealed class SentinelsViewModel : ObservableObject
{
    private readonly MainViewModel _shell;
    private readonly DispatcherTimer _poll;
    private readonly DispatcherTimer _save;
    private SentinelStatus _status = new();
    private bool _enabled = true;
    private SentinelMode _mode = SentinelMode.Homeostasie;
    private int _count = 2;
    private int _pace = 25;
    private bool _onlyWhenCalm;
    private string _tab = "patrol";
    private bool _loading;
    private bool _loaded;
    private string _suspectsKey = "";

    public SentinelsViewModel(MainViewModel shell)
    {
        _shell = shell;
        foreach (var p in SentinelCatalog.Presets)
        {
            string glyph = p.Mode switch
            {
                SentinelMode.Hibernation => "\uE708",
                SentinelMode.Homeostasie => "\uEB51",
                SentinelMode.Meute => "\uE902",
                SentinelMode.Fievre => "\uE945",
                _ => "\uE7B3"
            };
            Modes.Add(new SentinelModeOption(p.Mode, p.Name, p.Inspiration, p.Description, glyph));
        }

        Modes.Add(new SentinelModeOption(SentinelMode.Personnalise, "Personnalisé", "Votre propre équilibre",
            "Vous choisissez le nombre de sentinelles, leur rythme et leur patience.", "\uE9E9"));
        foreach (var z in SentinelCatalog.Zones)
        {
            Zones.Add(new SentinelChoice(z.Id, z.Name, z.Description, Changed));
        }

        foreach (var g in SentinelCatalog.FileGroups)
        {
            FileGroups.Add(new SentinelChoice(g.Id, g.Name, g.Description, Changed));
        }

        _poll = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _poll.Tick += async (_, _) => await PollAsync();
        _save = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(500) };
        _save.Tick += async (_, _) =>
        {
            _save.Stop();
            await SaveAsync();
        };

        SelectModeCommand = new RelayCommand(p =>
        {
            if (p is SentinelModeOption option)
            {
                Mode = option.Mode;
            }
        });
        AddFolderCommand = new RelayCommand(AddFolder);
        RemoveFolderCommand = new RelayCommand(p =>
        {
            if (p is string folder && CustomFolders.Remove(folder))
            {
                Changed();
            }
        });
        IsolateCommand = new AsyncCommand(IsolateAsync);
        TrustCommand = new AsyncCommand(TrustAsync);
        IgnoreCommand = new AsyncCommand(IgnoreAsync);
        OpenLocationCommand = new RelayCommand(p =>
        {
            if (p is SentinelSuspect s && File.Exists(s.Path))
            {
                Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{s.Path}\"") { UseShellExecute = true });
            }
        });
        LoadSettings(new SentinelSettings());
    }

    public ObservableCollection<SentinelModeOption> Modes { get; } = new();
    public ObservableCollection<SentinelChoice> Zones { get; } = new();
    public ObservableCollection<SentinelChoice> FileGroups { get; } = new();
    public ObservableCollection<string> CustomFolders { get; } = new();
    public ObservableCollection<SentinelCard> Squad { get; } = new();
    public ObservableCollection<SentinelSuspect> Suspects { get; } = new();

    public ICommand SelectModeCommand { get; }
    public ICommand AddFolderCommand { get; }
    public ICommand RemoveFolderCommand { get; }
    public ICommand IsolateCommand { get; }
    public ICommand TrustCommand { get; }
    public ICommand IgnoreCommand { get; }
    public ICommand OpenLocationCommand { get; }

    public string Tab
    {
        get => _tab;
        set => Set(ref _tab, value);
    }

    // ------------------------------------------------------------------ Réglages

    public bool Enabled
    {
        get => _enabled;
        set
        {
            if (Set(ref _enabled, value))
            {
                Changed();
            }
        }
    }

    public SentinelMode Mode
    {
        get => _mode;
        set
        {
            if (value != _mode && value == SentinelMode.Personnalise && SentinelCatalog.Preset(_mode) is { } from)
            {
                // Le mode personnalisé part du mode en cours : on affine, on ne repart pas de zéro.
                _count = Math.Min(from.Count, MaxCount);
                _pace = from.Pace;
                _onlyWhenCalm = from.OnlyWhenCalm;
            }

            if (Set(ref _mode, value))
            {
                RaiseMode();
                Changed();
            }
        }
    }

    public bool IsCustom => Mode == SentinelMode.Personnalise;

    public double Count
    {
        get => _count;
        set
        {
            if (Set(ref _count, (int)Math.Round(value)))
            {
                RaiseMode();
                Changed();
            }
        }
    }

    public double Pace
    {
        get => _pace;
        set
        {
            if (Set(ref _pace, (int)Math.Round(value / 5) * 5))
            {
                RaiseMode();
                Changed();
            }
        }
    }

    public bool OnlyWhenCalm
    {
        get => _onlyWhenCalm;
        set
        {
            if (Set(ref _onlyWhenCalm, value))
            {
                Changed();
            }
        }
    }

    public int MaxCount => SentinelSettings.MaxCount(Cores);
    private int Cores => _status.Cores > 0 ? _status.Cores : Environment.ProcessorCount;

    private void RaiseMode()
    {
        OnPropertyChanged(nameof(IsCustom));
        OnPropertyChanged(nameof(Count));
        OnPropertyChanged(nameof(Pace));
        OnPropertyChanged(nameof(OnlyWhenCalm));
        OnPropertyChanged(nameof(MaxCount));
        OnPropertyChanged(nameof(ImpactText));
        OnPropertyChanged(nameof(ImpactValue));
        OnPropertyChanged(nameof(ImpactLevel));
        foreach (var m in Modes)
        {
            m.IsSelected = m.Mode == Mode;
            var (count, pace, _) = new SentinelSettings { Mode = m.Mode, Count = _count, Pace = _pace }.Effective(Cores);
            m.Impact = $"{count} sentinelle{(count > 1 ? "s" : "")} · ≤ {SentinelSettings.CpuCeiling(count, pace, Cores):0.#} % du processeur";
        }
    }

    private (int Count, int Pace, bool Calm) Effective => new SentinelSettings { Mode = Mode, Count = _count, Pace = _pace }.Effective(Cores);

    /// <summary>Plafond théorique du processeur pour le réglage affiché.</summary>
    public double ImpactValue => Enabled ? SentinelSettings.CpuCeiling(Effective.Count, Effective.Pace, Cores) : 0;

    public string ImpactLevel => ImpactValue switch { <= 4 => "imperceptible", <= 12 => "léger", <= 30 => "modéré", _ => "fort" };

    public string ImpactText => Enabled
        ? $"Impact {ImpactLevel} : {ImpactValue:0.#} % du processeur au maximum, et moins dès que vous utilisez le PC"
        : "Aucun impact : les sentinelles sont au repos";

    private void Changed()
    {
        OnPropertyChanged(nameof(ImpactText));
        OnPropertyChanged(nameof(ImpactValue));
        OnPropertyChanged(nameof(ImpactLevel));
        if (_loading || _shell.DemoMode)
        {
            return;
        }

        _save.Stop();
        _save.Start();
    }

    private void LoadSettings(SentinelSettings s)
    {
        _loading = true;
        Enabled = s.Enabled;
        _mode = s.Mode;
        _count = s.Count;
        _pace = s.Pace;
        _onlyWhenCalm = s.OnlyWhenCalm;
        foreach (var z in Zones)
        {
            z.Load(s.Zones.Contains(z.Id));
        }

        foreach (var g in FileGroups)
        {
            g.Load(s.FileGroups.Contains(g.Id));
        }

        CustomFolders.Clear();
        foreach (string f in s.CustomFolders)
        {
            CustomFolders.Add(f);
        }

        OnPropertyChanged(nameof(Mode));
        RaiseMode();
        _loading = false;
    }

    private SentinelSettings ToSettings() => new()
    {
        Enabled = Enabled,
        Mode = Mode,
        Count = _count,
        Pace = _pace,
        OnlyWhenCalm = _onlyWhenCalm,
        Zones = Zones.Where(z => z.IsOn).Select(z => z.Id).ToList(),
        FileGroups = FileGroups.Where(g => g.IsOn).Select(g => g.Id).ToList(),
        CustomFolders = CustomFolders.ToList()
    };

    private async Task SaveAsync()
    {
        if (!_shell.IsConnected || !_loaded)
        {
            return;
        }

        try
        {
            if (await _shell.Client.RequestAsync<SentinelStatus>(IpcCommands.SentinelsSet, ToSettings()) is { } status)
            {
                Apply(status);
            }
        }
        catch (Exception ex)
        {
            _shell.ShowToast("Réglage non appliqué", ex.Message, Severity.High);
        }
    }

    private void AddFolder()
    {
        var dialog = new OpenFolderDialog { Title = "Dossier à faire surveiller par les sentinelles" };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        if (dialog.FolderName.StartsWith(@"\\", StringComparison.Ordinal))
        {
            _shell.ShowToast("Dossier réseau", "Les sentinelles ne patrouillent que sur les disques de ce PC.", Severity.Medium);
            return;
        }

        if (!CustomFolders.Contains(dialog.FolderName, StringComparer.OrdinalIgnoreCase))
        {
            CustomFolders.Add(dialog.FolderName);
            Changed();
        }
    }

    // ------------------------------------------------------------------ État en direct

    public string StateText => _shell.IsOnline ? _status.StateText : "Service arrêté";
    public bool Resting => _status.Resting;

    /// <summary>Phrase du cerveau « Adaptation » : pourquoi les sentinelles vont à ce rythme.</summary>
    public string RhythmText => _status.Rhythm is { Length: > 0 } rhythm ? Loc.F("Adaptation au PC · {0}", Loc.T(rhythm)) : "";
    public bool HasRhythm => _shell.IsOnline && !string.IsNullOrEmpty(_status.Rhythm);
    public bool Fever => _status.Fever;
    public string FilesExamined => _status.FilesExamined.ToString("N0");
    public string MemorySize => _status.MemorySize.ToString("N0");
    public string Antibodies => _status.Antibodies.ToString("N0");
    public string ThreatsFound => _status.ThreatsFound.ToString("N0");
    public int SuspectCount => Suspects.Count;
    public string LoadText => $"Rempart utilise {_status.OwnCpu:0.#} % du processeur en ce moment, les autres programmes {_status.OtherCpu:0} %";
    public bool HasDanger => _status.DangerFolders.Count > 0;
    public string DangerText => string.Join("\n", _status.DangerFolders);

    public string SquadText => _status.TargetCount == 0
        ? "Aucune sentinelle déployée"
        : $"{_status.TargetCount} sentinelle{(_status.TargetCount > 1 ? "s" : "")} déployée{(_status.TargetCount > 1 ? "s" : "")}";

    private void Apply(SentinelStatus status)
    {
        _status = status;
        while (Squad.Count > status.Sentinels.Count)
        {
            Squad.RemoveAt(Squad.Count - 1);
        }

        for (int i = 0; i < status.Sentinels.Count; i++)
        {
            if (i == Squad.Count)
            {
                Squad.Add(new SentinelCard());
            }

            Squad[i].Info = status.Sentinels[i];
        }

        foreach (var zone in Zones)
        {
            var z = status.Zones.FirstOrDefault(x => x.Id == zone.Id);
            zone.Status = z is null ? ""
                : z.Rounds > 0 && z.FoldersWaiting == 0 ? $"{z.FilesExamined:N0} examinés · dernière ronde {TimeAgoConverter.Format(z.LastRoundUtc)}"
                : z.FilesExamined > 0 || z.FoldersWaiting > 0 ? $"{z.FilesExamined:N0} examinés · ronde en cours" : "en attente de la première ronde";
        }

        string key = string.Join("|", status.Suspects.Select(s => s.Path));
        if (key != _suspectsKey)
        {
            _suspectsKey = key;
            Suspects.Clear();
            foreach (var s in status.Suspects)
            {
                Suspects.Add(s);
            }
        }

        foreach (string p in new[]
                 {
                     nameof(StateText), nameof(RhythmText), nameof(HasRhythm), nameof(Resting), nameof(Fever), nameof(FilesExamined), nameof(MemorySize), nameof(Antibodies), nameof(ThreatsFound),
                     nameof(SuspectCount), nameof(LoadText), nameof(HasDanger), nameof(DangerText), nameof(SquadText), nameof(MaxCount)
                 })
        {
            OnPropertyChanged(p);
        }
    }

    public async Task ActivateAsync()
    {
        if (_shell.DemoMode)
        {
            Apply(DemoStatus());
            RaiseMode();
            return;
        }

        if (!_shell.IsConnected)
        {
            return;
        }

        if (await _shell.Client.RequestAsync<SentinelStatus>(IpcCommands.SentinelsGet) is { } status)
        {
            Apply(status);
            if (!_save.IsEnabled)
            {
                LoadSettings(status.Settings);
            }

            _loaded = true;
        }

        _poll.Start();
    }

    private async Task PollAsync()
    {
        if (_shell.CurrentPageKey != "sentinels" || !_shell.IsConnected)
        {
            _poll.Stop();
            return;
        }

        try
        {
            if (await _shell.Client.RequestAsync<SentinelStatus>(IpcCommands.SentinelsGet) is { } status)
            {
                Apply(status);
            }
        }
        catch
        {
            // prochain essai dans 2 secondes
        }
    }

    // ------------------------------------------------------------------ À examiner

    private async Task IsolateAsync(object? parameter)
    {
        if (parameter is not SentinelSuspect s || !await _shell.ConfirmAsync("Isoler ce fichier ?",
                $"{Path.GetFileName(s.Path)} sera chiffré et retiré de son emplacement (restaurable). S'il appartient à un logiciel que vous " +
                "avez installé, ce logiciel risque de ne plus fonctionner.", "Isoler"))
        {
            return;
        }

        await DecideAsync(s, () => _shell.Client.RequestAsync<QuarantineItem>(IpcCommands.QuarantineFile, new PathRequest(s.Path)),
            "Fichier isolé", "Il est en quarantaine, chiffré et inoffensif.");
    }

    private async Task TrustAsync(object? parameter)
    {
        if (parameter is not SentinelSuspect s || !await _shell.ConfirmAsync("Faire confiance à ce fichier ?",
                $"{Path.GetFileName(s.Path)} ne sera plus jamais signalé. Ne le faites que si vous savez d'où il vient.", "Faire confiance"))
        {
            return;
        }

        await DecideAsync(s, () => _shell.Client.RequestAsync<Exclusion>(IpcCommands.ExclusionsAdd, s.Sha256 is null
                ? new ExclusionAddRequest(ExclusionType.File, s.Path, "Approuvé depuis les sentinelles", Bind: true)
                : new ExclusionAddRequest(ExclusionType.Hash, s.Sha256, $"Approuvé depuis les sentinelles ({Path.GetFileName(s.Path)})")),
            "Fichier approuvé", "Les sentinelles ne le signaleront plus.");
    }

    private async Task IgnoreAsync(object? parameter)
    {
        if (parameter is SentinelSuspect s)
        {
            await DecideAsync(s, null, "Fichier ignoré", "Il sera signalé de nouveau s'il change.");
        }
    }

    private async Task DecideAsync(SentinelSuspect s, Func<Task>? action, string title, string message)
    {
        if (!_shell.DemoMode)
        {
            if (action is not null)
            {
                await action();
            }

            await _shell.Client.RequestAsync<bool>(IpcCommands.SentinelsDismiss, new SentinelDismissRequest(s.Path));
        }

        Suspects.Remove(s);
        _suspectsKey = string.Join("|", Suspects.Select(x => x.Path));
        OnPropertyChanged(nameof(SuspectCount));
        _shell.ShowToast(title, message, Severity.Low);
    }

    private static SentinelStatus DemoStatus() => new()
    {
        Settings = new SentinelSettings(),
        Cores = 8,
        MaxCount = 8,
        TargetCount = 3,
        StateText = "Mobilisation : une menace vient d'être neutralisée",
        Rhythm = "Moment à risque : les sentinelles se déploient",
        Fever = true,
        OwnCpu = 3.1,
        OtherCpu = 12,
        FilesExamined = 18432,
        SkippedByMemory = 92110,
        MemorySize = 41877,
        Antibodies = 4,
        ThreatsFound = 1,
        DangerFolders = new List<string> { @"C:\Users\Alice\Downloads" },
        Sentinels = new List<SentinelInfo>
        {
            new() { Name = "Faucon", Role = "Éclaireuse", State = "Examine un foyer", Where = @"C:\Users\Alice\Downloads\facture-2026.zip", FilesExamined = 6120, ThreatsFound = 1, Alert = true },
            new() { Name = "Loup", Role = "Nettoyeuse", State = "Examine", Where = @"C:\Users\Alice\AppData\Roaming\Editeur\plugins\outil.dll", FilesExamined = 11804 },
            new() { Name = "Abeille", Role = "Renfort", State = "Patrouille", Where = @"C:\Users\Alice\AppData\Local\Temp", FilesExamined = 508, Reinforcement = true }
        },
        Zones = SentinelCatalog.Zones.Where(z => z.Default).Select(z => new SentinelZoneStatus
        {
            Id = z.Id, FilesExamined = z.Hot ? 840 : 9120, Rounds = z.Hot ? 5 : 1, LastRoundUtc = DateTime.UtcNow.AddMinutes(-4), FoldersWaiting = z.Hot ? 0 : 312
        }).ToList(),
        Suspects = new List<SentinelSuspect>
        {
            new() { Path = @"C:\Users\Alice\AppData\Local\Temp\maj-driver\setup_helper.exe", Score = 62, ThreatName = "Rempart:Heur/Packed", Reason = "Programme non signé, compressé, posé dans un dossier temporaire.", Sentinel = "Loup", FoundUtc = DateTime.UtcNow.AddMinutes(-18) }
        }
    };
}
