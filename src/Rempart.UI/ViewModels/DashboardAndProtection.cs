using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Windows.Input;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;

namespace Rempart.UI.ViewModels;

/// <summary>L'accueil : la citadelle (un bastion par bouclier), les décisions qui attendent, et ce qui s'est passé aujourd'hui.</summary>
public sealed class DashboardViewModel : ObservableObject
{
    private const int ShownLines = 4;
    private bool _sceneReady;
    private string _scene = "";

    public DashboardViewModel(MainViewModel shell)
    {
        Shell = shell;
        QuickScanCommand = new AsyncCommand(() => shell.Scan.StartAsync(ScanKindDto.Quick, null), () => shell.IsOnline && !shell.Scan.IsScanning);
        FullScanCommand = new AsyncCommand(() => shell.Scan.StartAsync(ScanKindDto.Full, null), () => shell.IsOnline && !shell.Scan.IsScanning);
        OpenCommand = new RelayCommand(p => shell.Navigate(p as string ?? "dashboard"));
        Bastions = new[]
        {
            new BastionViewModel(0, ShieldIds.Script, "Scripts"),
            new BastionViewModel(1, ShieldIds.Spyware, "Espions"),
            new BastionViewModel(2, ShieldIds.FileSystem, "Fichiers"),
            new BastionViewModel(3, ShieldIds.Process, "Processus"),
            new BastionViewModel(4, ShieldIds.Ransomware, "Rançongiciels"),
            new BastionViewModel(5, ShieldIds.Network, "Pare-feu"),
            new BastionViewModel(6, ShieldIds.Persistence, "Démarrage")
        };
        CloseUp = new CloseUpViewModel(this);
        shell.PropertyChanged += OnShellChanged;
        shell.Shields.CollectionChanged += (_, e) =>
        {
            foreach (ShieldItemViewModel s in e.NewItems ?? Array.Empty<object>())
            {
                s.PropertyChanged += (_, _) => UpdateScene();
            }

            UpdateScene();
        };
        shell.Alerts.CollectionChanged += (_, _) => UpdateDecisions();
        shell.RecentNotable.CollectionChanged += (_, _) => OnPropertyChanged(nameof(Recent));
    }

    public MainViewModel Shell { get; }
    public ICommand QuickScanCommand { get; }
    public ICommand FullScanCommand { get; }
    public ICommand OpenCommand { get; }

    /// <summary>Le bastion regardé de près, après un clic sur la citadelle.</summary>
    public CloseUpViewModel CloseUp { get; }

    private void OnShellChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        switch (e.PropertyName)
        {
            case nameof(MainViewModel.Status):
            case nameof(MainViewModel.IsOnline):
                UpdateScene();
                OnPropertyChanged(nameof(Headline));
                OnPropertyChanged(nameof(Subtitle));
                OnPropertyChanged(nameof(Recent)); // « 6 min » avance avec l'heure
                break;
            case nameof(MainViewModel.UnderAttack):
                UpdateScene();
                OnPropertyChanged(nameof(Panel));
                OnPropertyChanged(nameof(DecisionsTitle));
                break;
            case nameof(MainViewModel.StateMessage):
                OnPropertyChanged(nameof(Subtitle));
                break;
            case nameof(MainViewModel.CurrentPage):
                if (Shell.CurrentPage is { } page && page != this)
                {
                    CloseUp.Close(); // revenir au tableau de bord, c'est revoir toute la citadelle
                }

                break;
            case "" or null:
                UpdateScene();
                OnPropertyChanged(string.Empty);
                break;
        }
    }

    // ------------------------------------------------------------------ La citadelle

    public IReadOnlyList<BastionViewModel> Bastions { get; }

    /// <summary>Sept lettres (une par bastion, puis le donjon) et « - » si la protection ne fait que surveiller : change avec la lumière.</summary>
    public string Scene
    {
        get
        {
            if (!_sceneReady)
            {
                UpdateScene();
            }

            return _scene;
        }
        private set => Set(ref _scene, value);
    }

    private void UpdateScene()
    {
        _sceneReady = true;
        foreach (var b in Bastions)
        {
            b.Shield = Shell.Shields.FirstOrDefault(s => s.Id == b.ShieldId);
            b.Update(Shell.IsOnline, Shell.Alerts.Count(a => ShieldOf(a) == b.ShieldId), Shell.RecentBlocksOf(b.ShieldId), Shell.UnderAttack);
        }

        bool watchOnly = Shell.IsOnline && Shell.Status.ResponseMode == ResponseMode.AuditOnly;
        Scene = new string(Bastions.Select(b => b.Letter).ToArray()) + (watchOnly ? "-" : "");
        CloseUp.Refresh();
    }

    /// <summary>Bouclier d'une alerte ; à défaut d'indication, d'après sa nature.</summary>
    internal static string ShieldOf(PendingAlert alert) => alert.ShieldId is { Length: > 0 } id && ShieldIds.All.Contains(id) ? id
        : alert.Kind == AlertKind.SuspiciousFile ? ShieldIds.FileSystem : ShieldIds.Process;

    /// <summary>Seul le mode abaisse la protection : le dire d'un mot, et comment revenir en arrière dans la phrase d'en dessous.</summary>
    private bool WatchingOnly => Shell.IsOnline && Shell.State == ProtectionState.AtRisk && Shell.Status.ResponseMode == ResponseMode.AuditOnly
        && Shell.Status.Shields.All(s => s.Enabled);

    public string Headline => WatchingOnly ? Loc.T("Surveillance seule") : Shell.StateText;

    public string Subtitle
    {
        get
        {
            if (WatchingOnly)
            {
                return Loc.T("Rempart signale les menaces, mais ne bloque rien. Mode Automatique dans Paramètres.");
            }

            if (!Shell.IsOnline || Shell.State != ProtectionState.Protected)
            {
                return Shell.StateMessage;
            }

            int active = Shell.Status.Shields.Count(s => s.Enabled && s.Status == ShieldStatus.Active);
            return active == ShieldIds.All.Length
                ? Loc.F("Les sept boucliers veillent. Dernière analyse : {0}.", Shell.LastScanFact)
                : Loc.F("{0} boucliers veillent. Dernière analyse : {1}.", active, Shell.LastScanFact);
        }
    }

    // ------------------------------------------------------------------ Ce qui attend l'utilisateur

    public ObservableCollection<DecisionItem> Decisions { get; } = new();

    private void UpdateDecisions()
    {
        // Seules les deux premières sont montrées ici : la page « Menaces bloquées » les a toutes.
        var first = Shell.Alerts.Take(2).ToList();
        for (int i = Decisions.Count - 1; i >= 0; i--)
        {
            if (!first.Contains(Decisions[i].Alert))
            {
                Decisions.RemoveAt(i);
            }
        }

        for (int i = 0; i < first.Count; i++)
        {
            if (i >= Decisions.Count || Decisions[i].Alert != first[i])
            {
                Decisions.Insert(i, new DecisionItem(first[i], Shell));
            }
        }

        UpdateScene();
        OnPropertyChanged(nameof(Panel));
        OnPropertyChanged(nameof(DecisionsTitle));
        OnPropertyChanged(nameof(MoreDecisions));
    }

    /// <summary>« decisions », « blocked » (menaces arrêtées depuis peu) ou « calm ».</summary>
    public string Panel => Shell.PendingCount > 0 ? "decisions" : Shell.HasRecentBlocks ? "blocked" : "calm";

    public string DecisionsTitle => Shell.UnderAttack ? Shell.SituationTitle : Shell.PendingCount switch
    {
        1 => Loc.T("Une décision vous attend"),
        2 => Loc.T("Deux décisions vous attendent"),
        _ => Loc.F("{0} décisions vous attendent", Shell.PendingCount)
    };

    public bool MoreDecisions => Shell.PendingCount > 2;

    // ------------------------------------------------------------------ Ce qui s'est passé

    public string RecentTitle => Shell.RecentNotable.Take(ShownLines).All(e => e.TimestampUtc.ToLocalTime().Date == DateTime.Today) ? Loc.T("Aujourd'hui") : Loc.T("Récemment");

    public IReadOnlyList<RecentLine> Recent
    {
        get
        {
            OnPropertyChanged(nameof(RecentTitle));
            return Shell.RecentNotable.Take(ShownLines).Select((e, i) =>
            {
                string what = ActionToTextConverter.Short(e.Action);
                string? name = DecisionItem.NameOf(e.ProcessName, e.Path);
                return new RecentLine(TimeAgoConverter.Short(e.TimestampUtc), name ?? Loc.T(e.Title), name is null && what.Length == 0 ? "" : what,
                    Loc.T(e.Title) + (string.IsNullOrEmpty(e.Detail) ? "" : "\n" + Loc.T(e.Detail)) + (e.IsRepeated ? "\n" + Loc.T(e.RepeatText) : ""), i == 0);
            }).ToList();
        }
    }
}

public sealed record CounterItem(string Name, long Value);

public sealed class ProtectionViewModel : ObservableObject
{
    private string _modeText = "";
    private bool _auditOnly;

    public ProtectionViewModel(MainViewModel shell)
    {
        Shell = shell;
        Citadel = new CitadelViewModel(shell);
        OpenSettingsCommand = new RelayCommand(() => shell.Navigate("settings"));
    }

    public MainViewModel Shell { get; }
    public CitadelViewModel Citadel { get; }
    public ObservableCollection<CounterItem> Counters { get; } = new();
    public ICommand OpenSettingsCommand { get; }

    public string ModeText
    {
        get => _modeText;
        private set => Set(ref _modeText, value);
    }

    public bool AuditOnly
    {
        get => _auditOnly;
        private set => Set(ref _auditOnly, value);
    }

    public void OnStatus(StatusSnapshot status)
    {
        AuditOnly = status.ResponseMode == ResponseMode.AuditOnly;
        string sensitivity = status.Sensitivity switch
        {
            Sensitivity.High => "élevée",
            Sensitivity.Maximum => "maximale",
            _ => "standard"
        };
        ModeText = AuditOnly
            ? $"Surveillance seule : les menaces sont signalées mais rien n'est bloqué. Sensibilité {sensitivity}."
            : $"Réponse automatique : les menaces sont bloquées et mises en quarantaine instantanément. Sensibilité {sensitivity}.";

        var items = status.EtwCounters.Select(kv => new CounterItem(kv.Key, kv.Value)).ToList();
        if (items.Count != Counters.Count || items.Where((t, i) => t != Counters[i]).Any())
        {
            Counters.Clear();
            foreach (var item in items)
            {
                Counters.Add(item);
            }
        }
    }
}
