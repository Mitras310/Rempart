using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Windows.Input;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;

namespace Rempart.UI.ViewModels;

public sealed class DashboardViewModel : ObservableObject
{
    public DashboardViewModel(MainViewModel shell)
    {
        Shell = shell;
        QuickScanCommand = new AsyncCommand(() => shell.Scan.StartAsync(ScanKindDto.Quick, null), () => shell.IsOnline && !shell.Scan.IsScanning);
        FullScanCommand = new AsyncCommand(() => shell.Scan.StartAsync(ScanKindDto.Full, null), () => shell.IsOnline && !shell.Scan.IsScanning);
        OpenCommand = new RelayCommand(p => shell.Navigate(p as string ?? "dashboard"));
    }

    public MainViewModel Shell { get; }
    public ICommand QuickScanCommand { get; }
    public ICommand FullScanCommand { get; }
    public ICommand OpenCommand { get; }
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
