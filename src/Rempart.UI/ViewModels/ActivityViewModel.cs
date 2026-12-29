using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Threading;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;
using Rempart.UI.Services;
using Rempart.UI.Views;

namespace Rempart.UI.ViewModels;

/// <summary>
/// « Activité en direct » : gestionnaire des tâches complet (processus, performances, réseau, fichiers, processus éclairs, services,
/// démarrage, pilotes) et journal de Rempart. Ne mesure que lorsque la page est affichée.
/// </summary>
public sealed class ActivityViewModel : ObservableObject
{
    private const int MaxFiles = 1500;

    private readonly MainViewModel _shell;
    private readonly DispatcherTimer _timer;
    private readonly List<FileEvent> _files = new();
    private string _filter = "all";
    private string _search = "";
    private string _tab = "processes";
    private string _speed;
    private bool _paused;
    private bool _busy;
    private bool _opens;
    private bool _filesPaused;
    private bool _detailsVisible;
    private long _revision;
    private long _lastFile;
    private int _tick;
    private string _error = "";
    private PerfSnapshot _perf = new();
    private DateTime? _hiddenScanUtc;
    private int _hiddenCount;

    public ActivityViewModel(MainViewModel shell)
    {
        _shell = shell;
        EventsView = CollectionViewSource.GetDefaultView(shell.Activity);
        EventsView.Filter = Matches;

        Processes = new ProcessTable { Menu = ProcessMenu };
        Processes.Delete = items => ProcessActionAsync(items.Cast<ProcRow>(), "end");
        Processes.Open = item => WindowScanner.Activate(((ProcRow)item).All.FirstOrDefault(m => m.Window.Length > 0)?.Pid ?? 0);
        Processes.SelectionChanged += row => ShowDetails(row?.Item as ProcRow);
        Connections = MonitorTables.Connections(shell, "connexions");
        Files = MonitorTables.Files(shell);
        Ended = MonitorTables.Ended(shell);
        Services = MonitorTables.Services(shell);
        Startup = MonitorTables.Startup(shell);
        Drivers = MonitorTables.Drivers(shell);
        Details = new ProcessDetailsViewModel(shell);
        _speed = LayoutStore.Option("activite.vitesse", "1");
        _detailsVisible = LayoutStore.Option("activite.details", "1") == "1";
        _timer = new DispatcherTimer();
        _timer.Tick += async (_, _) => await TickAsync();
        ApplySpeed();

        ClearCommand = new RelayCommand(() => shell.Activity.Clear());
        ClearFilesCommand = new RelayCommand(() =>
        {
            _files.Clear();
            Files.SetItems(_files);
        });
        RefreshCommand = new AsyncCommand(() => LoadTabAsync(force: true));
        RunCommand = new RelayCommand(ShellActions.RunDialog);
        ExpandCommand = new RelayCommand(() => Processes.ExpandAll(true));
        CollapseCommand = new RelayCommand(() => Processes.ExpandAll(false));
        TrustProgramCommand = new AsyncCommand(TrustProgramAsync);
        OpenQuarantineCommand = new RelayCommand(() => _shell.Navigate("quarantine"));
    }

    public ICommand TrustProgramCommand { get; }
    public ICommand OpenQuarantineCommand { get; }

    /// <summary>
    /// « Faire confiance » depuis le journal : le programme ne sera plus jamais arrêté ni mis en pause pour son comportement.
    /// Pour un programme de Windows (msiexec, PowerShell…), un avertissement explicite est affiché avant de confirmer.
    /// </summary>
    private async Task TrustProgramAsync(object? parameter)
    {
        if (parameter is not ActivityEvent e || string.IsNullOrEmpty(e.Path))
        {
            return;
        }

        string name = System.IO.Path.GetFileName(e.Path);
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        bool systemTool = e.Path.StartsWith(windows + "\\", StringComparison.OrdinalIgnoreCase);
        string message = systemTool
            ? $"{name} est un programme de Windows. Les logiciels malveillants le détournent parfois : en lui faisant confiance, " +
              "Rempart ne surveillera plus du tout son comportement. Préférez cette option seulement si Rempart l'arrête à tort " +
              $"de façon répétée (installation, mise à jour).\n\n{e.Path}"
            : $"Rempart n'arrêtera plus ce programme pour son comportement (ses fichiers restent analysés).\n\n{e.Path}";
        if (!await _shell.ConfirmAsync($"Faire confiance à {name} ?", message, "Faire confiance"))
        {
            return;
        }

        if (!_shell.DemoMode)
        {
            await _shell.Client.RequestAsync<Exclusion>(IpcCommands.ExclusionsAdd,
                new ExclusionAddRequest(ExclusionType.Process, e.Path, $"Approuvé depuis le journal ({e.ThreatName})", Bind: true));
        }

        _shell.ShowToast("Programme approuvé", $"{name} ne sera plus arrêté. Vous pouvez annuler dans « Exclusions et règles ».", Severity.Low);
    }

    public ICollectionView EventsView { get; }
    public ProcessTable Processes { get; }
    public PerformanceViewModel Performance { get; } = new();
    public ProcessDetailsViewModel Details { get; }
    public TableModel Connections { get; }
    public TableModel Files { get; }
    public TableModel Ended { get; }
    public TableModel Services { get; }
    public TableModel Startup { get; }
    public TableModel Drivers { get; }
    public ICommand ClearCommand { get; }
    public ICommand ClearFilesCommand { get; }
    public ICommand RefreshCommand { get; }
    public ICommand RunCommand { get; }
    public ICommand ExpandCommand { get; }
    public ICommand CollapseCommand { get; }

    public string Filter
    {
        get => _filter;
        set
        {
            if (Set(ref _filter, value))
            {
                EventsView.Refresh();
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
                EventsView.Refresh();
            }
        }
    }

    /// <summary>processes, performance, network, files, ended, services, startup, drivers, journal.</summary>
    public string Tab
    {
        get => _tab;
        set
        {
            if (Set(ref _tab, value))
            {
                OnPropertyChanged(nameof(ShowDetailsPanel));
                _ = LoadTabAsync(force: true);
            }
        }
    }

    public bool Paused
    {
        get => _paused;
        set => Set(ref _paused, value);
    }

    private bool Matches(object item)
    {
        if (item is not ActivityEvent e)
        {
            return false;
        }

        bool kindOk = Filter switch
        {
            "threats" => e.Kind is ActivityKind.Detection or ActivityKind.Ransomware or ActivityKind.Spyware or ActivityKind.Script ||
                         e.Severity >= Severity.High,
            "process" => e.Kind is ActivityKind.ProcessStart or ActivityKind.ProcessStop,
            "files" => e.Kind is ActivityKind.FileScan or ActivityKind.Quarantine or ActivityKind.Scan,
            "network" => e.Kind == ActivityKind.Network,
            "system" => e.Kind == ActivityKind.System,
            _ => true
        };
        if (!kindOk)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(Search))
        {
            return true;
        }

        string s = Search.Trim();
        return e.Earlier.Any(o => o.Detail?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false) ||
               (e.Title?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false) ||
               (e.Detail?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false) ||
               (e.Path?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false) ||
               (e.ProcessName?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false) ||
               (e.ThreatName?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false);
    }

    // ------------------------------------------------------------------ Actualisation

    /// <summary>Secondes entre deux mesures ; « 0 » = pause.</summary>
    public string Speed
    {
        get => _speed;
        set
        {
            if (Set(ref _speed, value))
            {
                LayoutStore.SetOption("activite.vitesse", value);
                ApplySpeed();
            }
        }
    }

    private void ApplySpeed()
    {
        double seconds = double.TryParse(_speed, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out double s) ? s : 1;
        _timer.IsEnabled = false;
        if (seconds > 0)
        {
            _timer.Interval = TimeSpan.FromSeconds(seconds);
            _timer.IsEnabled = true;
        }
    }

    /// <summary>Rien n'est mesuré quand personne ne regarde.</summary>
    private bool Watching => _shell.CurrentPageKey == "activity" && _shell.IsConnected &&
                             System.Windows.Application.Current?.MainWindow is { IsVisible: true } w && w.WindowState != System.Windows.WindowState.Minimized;

    private async Task TickAsync()
    {
        if (_busy || !Watching || _shell.DemoMode)
        {
            return;
        }

        _busy = true;
        try
        {
            await MeasureAsync();
            _tick++;
            await LoadTabAsync(force: false);
            Error = "";
        }
        catch (Exception ex)
        {
            // Service redémarré ou plus ancien que l'interface : on réessaie au battement suivant.
            Error = ex.Message;
            _revision = 0;
        }
        finally
        {
            _busy = false;
        }
    }

    private async Task MeasureAsync()
    {
        var snapshot = await _shell.Client.RequestAsync<MonitorSnapshot>(IpcCommands.MonitorSnapshot, new MonitorRequest(_revision));
        if (snapshot is not null)
        {
            Apply(snapshot, WindowScanner.Scan());
        }
    }

    public void Apply(MonitorSnapshot snapshot, Dictionary<int, WindowScanner.Info> windows)
    {
        _revision = snapshot.Revision;
        _perf = snapshot.Perf;
        _hiddenScanUtc = snapshot.HiddenScanUtc;
        _hiddenCount = snapshot.HiddenCount;
        if (_perf.MemoryTotal > 0)
        {
            ProcessTable.MemoryTotal = _perf.MemoryTotal;
        }

        Processes.Update(snapshot, windows);
        Performance.Update(_perf, snapshot.Utc == default ? DateTime.UtcNow : snapshot.Utc);
        if (Details.Row is { } shown)
        {
            // Un regroupement est recalculé à chaque mesure.
            var current = Processes.Rows.FirstOrDefault(r => r.Key == shown.Key)?.Item as ProcRow;
            Details.Show(current ?? shown);
            Details.Tick();
        }

        IconCache.Changed = false;
        foreach (string name in new[] { nameof(CpuText), nameof(MemoryText), nameof(DiskText), nameof(NetworkText), nameof(GpuText), nameof(ProcessText), nameof(HiddenText), nameof(HasHidden) })
        {
            OnPropertyChanged(name);
        }
    }

    public string Error { get => _error; private set => Set(ref _error, value); }
    public string CpuText => LiveChart.Format(_perf.Cpu, "%");
    public string MemoryText => _perf.MemoryTotal > 0 ? LiveChart.Format((_perf.MemoryTotal - _perf.MemoryAvailable) * 100d / _perf.MemoryTotal, "%") : "—";
    public string DiskText => LiveChart.Format(_perf.Disks.Count > 0 ? _perf.Disks.Max(d => d.Active) : 0, "%");
    public string NetworkText => LiveChart.Format(_perf.Adapters.Sum(a => a.Sent + a.Received), "o/s");
    public string GpuText => _perf.Gpus.Count > 0 ? LiveChart.Format(_perf.Gpus.Max(g => g.Usage), "%") : "—";
    public string ProcessText => $"{_perf.Processes:N0} processus · {_perf.Threads:N0} fils";
    public bool HasHidden => _hiddenCount > 0;
    public string HiddenText => _hiddenCount > 0 ? $"{_hiddenCount} processus caché(s) !" : _hiddenScanUtc is { } utc ? $"Aucun processus caché (vérifié {TimeAgoConverter.Format(utc)})" : "Recherche de processus cachés…";

    /// <summary>Charge ce que montre l'onglet ouvert ; les listes lentes ne sont relues qu'à l'ouverture ou sur demande.</summary>
    private async Task LoadTabAsync(bool force)
    {
        if (!_shell.IsConnected || _shell.DemoMode)
        {
            return;
        }

        try
        {
            switch (Tab)
            {
                case "network" when force || _tick % 2 == 0:
                    Connections.SetItems(await _shell.Client.RequestAsync<List<NetConnection>>(IpcCommands.FirewallConnections) ?? new List<NetConnection>());
                    break;
                case "files" when !FilesPaused:
                    await LoadFilesAsync();
                    break;
                case "ended" when force || _tick % 2 == 0:
                    Ended.SetItems(await _shell.Client.RequestAsync<List<EndedProcess>>(IpcCommands.MonitorEnded, new CountRequest(600)) ?? new List<EndedProcess>());
                    break;
                case "services" when force || _tick % 10 == 0:
                    Services.SetItems(await _shell.Client.RequestAsync<List<ServiceItem>>(IpcCommands.MonitorServices) ?? new List<ServiceItem>());
                    break;
                case "startup" when force:
                    Startup.SetItems(await _shell.Client.RequestAsync<List<StartupItem>>(IpcCommands.MonitorStartup, null, 60000) ?? new List<StartupItem>());
                    break;
                case "drivers" when force:
                    Drivers.SetItems(await _shell.Client.RequestAsync<List<DriverItem>>(IpcCommands.MonitorDrivers, null, 60000) ?? new List<DriverItem>());
                    break;
            }
        }
        catch (Exception ex) when (force)
        {
            Error = ex.Message;
        }
    }

    private async Task LoadFilesAsync()
    {
        var events = await _shell.Client.RequestAsync<List<FileEvent>>(IpcCommands.MonitorFiles, new FileEventsRequest(_lastFile, Opens)) ?? new List<FileEvent>();
        if (events.Count == 0)
        {
            return;
        }

        _lastFile = Math.Max(_lastFile, events.Max(e => e.Id));
        var byId = _files.ToDictionary(f => f.Id);
        foreach (var e in events)
        {
            byId[e.Id] = e; // un évènement répété revient avec son nouveau compte
        }

        _files.Clear();
        _files.AddRange(byId.Values.OrderByDescending(f => f.Id).Take(MaxFiles));
        Files.SetItems(_files);
    }

    /// <summary>Montrer aussi les simples ouvertures de fichiers (très nombreuses).</summary>
    public bool Opens
    {
        get => _opens;
        set
        {
            if (Set(ref _opens, value))
            {
                _files.Clear();
                _lastFile = 0;
                Files.SetItems(_files);
            }
        }
    }

    public bool FilesPaused { get => _filesPaused; set => Set(ref _filesPaused, value); }

    /// <summary>Page affichée : première mesure sans attendre.</summary>
    public async Task ActivateAsync()
    {
        _revision = 0;
        await TickAsync();
        await LoadTabAsync(force: true);
    }

    // ------------------------------------------------------------------ Détails

    /// <summary>Panneau de détails à droite du tableau.</summary>
    public bool DetailsVisible
    {
        get => _detailsVisible;
        set
        {
            if (Set(ref _detailsVisible, value))
            {
                LayoutStore.SetOption("activite.details", value ? "1" : "0");
                OnPropertyChanged(nameof(ShowDetailsPanel));
                Details.Show(value ? Processes.Selected?.Item as ProcRow : null);
            }
        }
    }

    public bool ShowDetailsPanel => DetailsVisible && Tab == "processes" && Details.HasRow;

    private void ShowDetails(ProcRow? row)
    {
        if (DetailsVisible)
        {
            Details.Show(row);
        }

        OnPropertyChanged(nameof(ShowDetailsPanel));
    }

    /// <summary>Ouvre l'onglet « Processus » sur ce processus.</summary>
    public void ShowProcess(int pid)
    {
        if (Processes.Find(pid) is not { } p)
        {
            _shell.ShowToast("Processus introuvable", "Il s'est terminé entre-temps.", Severity.Low);
            return;
        }

        _shell.Navigate("activity");
        Tab = "processes";
        Processes.Query = $"pid={pid}";
        Processes.Selected = Processes.Rows.FirstOrDefault(r => r.Item is ProcRow { IsGroup: false } x && x.Key == p.Key);
    }

    // ------------------------------------------------------------------ Actions

    private List<TableAction> ProcessMenu(IReadOnlyList<object> items)
    {
        var selected = items.Cast<ProcRow>().ToList();
        var rows = selected.SelectMany(r => r.All).Where(r => r.EndedUtc is null).DistinctBy(r => r.Key).ToList();
        if (rows.Count == 0)
        {
            return new List<TableAction>();
        }

        var first = selected[0];
        bool suspended = rows.All(r => r.Usage.Suspended);
        string path = first.Path;
        var paths = rows.Select(r => r.Path).Where(p => p.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        TableAction Priority(string text, long value) => new() { Text = text, Run = () => ProcessActionAsync(rows, "priority", value) };
        TableAction Cores(string text, long mask) => new() { Text = text, Run = () => ProcessActionAsync(rows, "affinity", mask) };
        int cores = Environment.ProcessorCount;
        long all = cores >= 64 ? -1L : (1L << cores) - 1;
        var actions = new List<TableAction>
        {
            new() { Text = rows.Count > 1 ? $"Arrêter ({rows.Count} processus)" : "Arrêter", Glyph = "", Danger = true, Run = () => ProcessActionAsync(rows, "end") },
            new() { Text = "Arrêter avec tout ce qu'il a lancé", Glyph = "", Danger = true, Run = () => ProcessActionAsync(rows, "endTree") },
            new() { Text = suspended ? "Reprendre" : "Mettre en pause", Glyph = suspended ? "" : "", Run = () => ProcessActionAsync(rows, suspended ? "resume" : "suspend") },
            TableAction.Line,
            new() { Text = "Priorité", Glyph = "", Children = new List<TableAction> { Priority("Haute", 4), Priority("Supérieure à la normale", 3), Priority("Normale", 2), Priority("Inférieure à la normale", 1), Priority("Basse", 0) } },
            new()
            {
                Text = "Mode économe", Glyph = "", Tip = "Windows le fait tourner lentement pour libérer le processeur et la batterie.",
                Children = new List<TableAction> { new() { Text = "Activer", Run = () => ProcessActionAsync(rows, "eco") }, new() { Text = "Désactiver", Run = () => ProcessActionAsync(rows, "noeco") } }
            },
            new()
            {
                Text = "Cœurs autorisés", Glyph = "",
                Children = new List<TableAction> { Cores(Loc.F("Tous ({0})", cores), all), Cores("La moitié", cores >= 64 ? 0xFFFFFFFFL : (1L << Math.Max(1, cores / 2)) - 1), Cores("Un quart", cores >= 64 ? 0xFFFFL : (1L << Math.Max(1, cores / 4)) - 1), Cores("Un seul", 1) }
            },
            new() { Text = "Réseau", Glyph = "", Children = paths.Count == 0 ? null : _shell.Firewall.PolicyActions(paths), Tip = paths.Count == 0 ? "Fichier du programme inconnu." : "" },
            TableAction.Line,
            new()
            {
                Text = Processes.IsPinned(first) ? "Ne plus suivre" : "Suivre (toujours en haut)", Glyph = "",
                Run = () => MonitorTables.Do(() => Processes.Pin(selected.SelectMany(s => s.All), !Processes.IsPinned(first)))
            }
        };
        if (first.Window.Length > 0)
        {
            actions.Add(new TableAction { Text = "Aller à sa fenêtre", Glyph = "", Run = () => MonitorTables.Do(() => Processes.Open?.Invoke(first)) });
        }

        actions.Add(new TableAction { Text = "N'afficher que ce programme", Glyph = "", Run = () => MonitorTables.Do(() => Processes.Query = $"fichier:\"{first.Details.Name}\"") });
        actions.Add(new TableAction
        {
            Text = "Copier", Glyph = "",
            Children = new List<TableAction>
            {
                new() { Text = "Le nom", Run = () => MonitorTables.Do(() => ClipText.Copy(first.Details.Name)) },
                new() { Text = "Le PID", Run = () => MonitorTables.Do(() => ClipText.Copy(string.Join(", ", rows.Select(r => r.Pid)))) },
                new() { Text = "L'emplacement", Run = path.Length == 0 ? null : () => MonitorTables.Do(() => ClipText.Copy(path)) },
                new() { Text = "La ligne de commande", Run = first.Details.CommandLine.Length == 0 ? null : () => MonitorTables.Do(() => ClipText.Copy(first.Details.CommandLine)) }
            }
        });
        actions.Add(TableAction.Line);
        actions.AddRange(MonitorTables.FileActions(_shell, path).Where(a => a.Text != "Copier le chemin"));
        return actions;
    }

    /// <summary>Action sur des processus ; ce qui ferait tomber Windows est refusé par le service.</summary>
    public async Task ProcessActionAsync(IEnumerable<ProcRow> selected, string action, long value = 0)
    {
        var rows = selected.SelectMany(r => r.All).Where(r => r.EndedUtc is null && r.Pid > 0).DistinctBy(r => r.Key).ToList();
        if (rows.Count == 0)
        {
            return;
        }

        string name = rows.Count == 1 ? rows[0].FriendlyName : $"{rows.Count} processus ({rows[0].FriendlyName}…)";
        bool windows = rows.Any(r => r.Details.Windows);
        if (action is "end" or "endTree" && (rows.Count > 1 || windows || action == "endTree") &&
            !await _shell.ConfirmAsync($"Arrêter {name} ?",
                (windows ? Loc.T("Il fait partie de Windows : l'ordinateur peut devenir instable.") + " " : "") + Loc.T("Tout travail non enregistré dans ce programme sera perdu."), "Arrêter"))
        {
            return;
        }

        if (action == "suspend" && windows && !await _shell.ConfirmAsync($"Mettre en pause {name} ?", "Il fait partie de Windows : l'ordinateur peut se figer. Vous pourrez le reprendre ici.", "Mettre en pause"))
        {
            return;
        }

        if (_shell.DemoMode)
        {
            return;
        }

        int done = 0;
        string message = "", failure = "";
        foreach (var row in rows)
        {
            try
            {
                message = await _shell.Client.RequestAsync<string>(IpcCommands.MonitorAction, new ProcessActionRequest(row.Pid, row.Usage.Start, action, value)) ?? "";
                done++;
            }
            catch (Exception ex)
            {
                failure = ex.Message;
            }
        }

        if (failure.Length > 0)
        {
            _shell.ShowToast(done > 0 ? $"{done} sur {rows.Count} fait(s)" : "Action impossible", failure, Severity.Medium);
        }
        else
        {
            _shell.ShowToast("C'est fait", rows.Count == 1 ? message : $"{done} processus.", Severity.Low);
        }

        await TickAsync();
    }

    public async Task ServiceActionAsync(List<ServiceItem> services, string action)
    {
        string names = services.Count == 1 ? services[0].DisplayName : $"{services.Count} services";
        if (action is "stop" or "restart" or "disabled" && !await _shell.ConfirmAsync(
                action == "stop" ? $"Arrêter {names} ?" : action == "restart" ? $"Redémarrer {names} ?" : $"Désactiver {names} ?",
                "Des programmes peuvent en dépendre. Vous pourrez revenir en arrière ici.", action == "stop" ? "Arrêter" : action == "restart" ? "Redémarrer" : "Désactiver"))
        {
            return;
        }

        if (_shell.DemoMode)
        {
            return;
        }

        string message = "";
        foreach (var s in services)
        {
            message = await _shell.Client.RequestAsync<string>(IpcCommands.MonitorServiceAction, new ServiceActionRequest(s.Name, action), 60000) ?? "";
        }

        _shell.ShowToast("C'est fait", message, Severity.Low);
        await LoadTabAsync(force: true);
    }

    public async Task ToggleStartupAsync(List<StartupItem> items, bool enable)
    {
        if (_shell.DemoMode)
        {
            return;
        }

        string message = "";
        foreach (var item in items)
        {
            message = await _shell.Client.RequestAsync<string>(IpcCommands.MonitorStartupToggle, new StartupToggleRequest(item.Id, enable)) ?? "";
        }

        _shell.ShowToast("C'est fait", items.Count == 1 ? message : $"{items.Count} éléments modifiés.", Severity.Low);
        await LoadTabAsync(force: true);
    }

    public async Task ScanFileAsync(string path)
    {
        if (_shell.DemoMode)
        {
            return;
        }

        var result = await _shell.Client.RequestAsync<ScanResult>(IpcCommands.FileScan, new PathRequest(path), 60000);
        if (result is null)
        {
            return;
        }

        string name = System.IO.Path.GetFileName(path);
        _shell.ShowToast(
            result.Verdict == Verdict.Malicious ? $"Dangereux : {name}" : result.Verdict == Verdict.Suspicious ? $"Suspect : {name}" : $"Rien de suspect : {name}",
            result.ThreatName is { Length: > 0 } threat ? $"{threat} (score {result.Score})" : $"Score {result.Score} sur 100.",
            result.Verdict == Verdict.Malicious ? Severity.Critical : result.Verdict == Verdict.Suspicious ? Severity.Medium : Severity.Low);
    }
}
