using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Input;
using System.Windows.Media;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;
using Rempart.UI.Services;
using Rempart.UI.Views;

namespace Rempart.UI.ViewModels;

public sealed record NoteLine(string Text, Severity Severity);

public sealed record ConnectionLine(string Remote, string Detail, NetConnection Connection);

/// <summary>Panneau de détails d'un processus.</summary>
public sealed class ProcessDetailsViewModel : ObservableObject
{
    private readonly MainViewModel _shell;
    private ProcRow? _row;
    private ProcInspection? _inspection;
    private string _tab = "facts";
    private bool _loading;
    private string _error = "";
    private IReadOnlyList<ConnectionLine> _connections = Array.Empty<ConnectionLine>();
    private int _ticks;

    public ProcessDetailsViewModel(MainViewModel shell)
    {
        _shell = shell;
        EndCommand = new AsyncCommand(() => Act("end"));
        PauseCommand = new AsyncCommand(() => Act(IsSuspended ? "resume" : "suspend"));
        FolderCommand = new AsyncCommand(() => MonitorTables.Do(() => ShellActions.ShowInExplorer(Row?.Path ?? "")));
        ScanCommand = new AsyncCommand(() => Row is { Path.Length: > 0 } r ? _shell.ActivityPage.ScanFileAsync(r.Path) : Task.CompletedTask);
        VirusTotalCommand = new RelayCommand(OpenVirusTotal);
        CloseCommand = new RelayCommand(() => _shell.ActivityPage.Processes.Selected = null);
        InspectCommand = new AsyncCommand(InspectAsync);
        CopyCommand = new RelayCommand(p => ClipText.Copy((p as Fact)?.Value ?? p as string));
        CloseConnectionCommand = new AsyncCommand(p => p is ConnectionLine { Connection: var c } ? _shell.Firewall.CloseConnectionsAsync(new[] { c }) : Task.CompletedTask);
        BlockNetworkCommand = new AsyncCommand(() => Row is { Path.Length: > 0 } r ? _shell.Firewall.SetPolicyAsync(new[] { r.Path }, AppNetPolicy.Block) : Task.CompletedTask);
    }

    public ICommand EndCommand { get; }
    public ICommand PauseCommand { get; }
    public ICommand FolderCommand { get; }
    public ICommand ScanCommand { get; }
    public ICommand VirusTotalCommand { get; }
    public ICommand CloseCommand { get; }
    public ICommand InspectCommand { get; }
    public ICommand CopyCommand { get; }
    public ICommand CloseConnectionCommand { get; }
    public ICommand BlockNetworkCommand { get; }

    public ProcRow? Row => _row;
    public bool HasRow => _row is not null;

    /// <summary>Change de processus (ou l'actualise s'il est le même).</summary>
    public void Show(ProcRow? row)
    {
        bool same = row?.Key == _row?.Key;
        _row = row;
        if (!same)
        {
            _inspection = null;
            _connections = Array.Empty<ConnectionLine>();
            _error = "";
            _ticks = 0;
        }

        if (same)
        {
            return; // Tick actualise les chiffres sans recréer les listes
        }

        OnPropertyChanged(string.Empty);
        if (row is null)
        {
            return;
        }

        new AsyncCommand(InspectAsync).Execute(null);
    }

    /// <summary>Nouvelle mesure reçue.</summary>
    public void Tick()
    {
        if (_row is null)
        {
            return;
        }

        foreach (string name in new[] { nameof(CpuText), nameof(MemoryText), nameof(DiskText), nameof(NetworkText), nameof(CpuHistory), nameof(MemoryHistory), nameof(DiskHistory), nameof(NetworkHistory), nameof(Facts), nameof(Notes), nameof(Status), nameof(IsSuspended), nameof(PauseText), nameof(IsEnded) })
        {
            OnPropertyChanged(name);
        }

        if (Tab == "network" && ++_ticks % 2 == 0)
        {
            _ = LoadConnectionsAsync();
        }
    }

    public string Tab
    {
        get => _tab;
        set
        {
            if (Set(ref _tab, value) && value == "network")
            {
                _ = LoadConnectionsAsync();
            }
        }
    }

    public bool Loading { get => _loading; private set => Set(ref _loading, value); }
    public string Error { get => _error; private set => Set(ref _error, value); }
    public string Name => _row?.FriendlyName ?? "";
    public string Subtitle => _row is null ? "" : _row.IsGroup ? $"{_row.Members!.Count} processus · {_row.Details.Name}" : $"{_row.Details.Name} · PID {_row.Pid}";
    public ImageSource? Icon => IconCache.Get(_row?.Path);
    public string Publisher => _row?.Details is { } d ? d.Signer ?? (d.Company.Length > 0 ? d.Company : "Éditeur inconnu") : "";
    public string TrustLabel => _row?.Details is { Complete: true } d ? MonitorTables.Trust(d.Trust) : "";
    public Brush? TrustColor => _row is null ? null : MonitorTables.TrustColor(_row.Details.Trust);
    public string Status => _row is null ? "" : _row.StatusText.Length > 0 ? _row.StatusText : "En cours";
    public bool IsSuspended => _row?.All.All(m => m.Usage.Suspended) ?? false;
    public bool IsEnded => _row?.EndedUtc is not null;
    public string PauseText => IsSuspended ? "Reprendre" : "Pause";
    public string CpuText => LiveChart.Format(_row?.Usage.Cpu ?? 0, "%");
    public string MemoryText => BytesConverter.Format(_row?.Usage.Memory ?? 0);
    public string DiskText => LiveChart.Format(_row?.DiskRate ?? 0, "o/s");
    public string NetworkText => LiveChart.Format(_row?.NetRate ?? 0, "o/s");
    public double[] CpuHistory => History(r => r.Cpu);
    public double[] MemoryHistory => History(r => r.Memory);
    public double[] DiskHistory => History(r => r.Disk);
    public double[] NetworkHistory => History(r => r.Network);

    private double[] History(Func<ProcRow, List<double>> pick)
    {
        if (_row is null)
        {
            return Array.Empty<double>();
        }

        // Regroupement : somme des membres, alignée sur la mesure la plus récente.
        var lists = _row.All.Select(pick).ToList();
        var sum = new double[lists.Max(l => l.Count)];
        foreach (var list in lists)
        {
            int offset = sum.Length - list.Count;
            for (int i = 0; i < list.Count; i++)
            {
                sum[offset + i] += list[i];
            }
        }

        return sum;
    }

    public IReadOnlyList<NoteLine> Notes => _row is null ? Array.Empty<NoteLine>()
        : _row.All.SelectMany(m => m.Details.Notes).Where(n => n.Severity >= Severity.Info).GroupBy(n => n.Text).Select(g => new NoteLine(g.Key, g.Max(n => n.Severity)))
            .Concat(InspectionNotes()).OrderByDescending(n => n.Severity).ToList();

    private IEnumerable<NoteLine> InspectionNotes()
    {
        if (_inspection is { CodeRegions: > 0, HasJit: false } i)
        {
            yield return new NoteLine($"Contient du code en mémoire qui ne vient d'aucun fichier ({BytesConverter.Format(i.CodeOutsideFiles)}) : à vérifier si vous ne connaissez pas ce programme", Severity.Low);
        }

        if (_inspection?.Threads.Count(t => t.OutsideFiles) is > 0 and var n && _inspection is { HasJit: false })
        {
            yield return new NoteLine($"{n} fil(s) d'exécution démarré(s) hors de tout fichier : signe possible d'une injection", Severity.Medium);
        }
    }

    public IReadOnlyList<Fact> Facts
    {
        get
        {
            if (_row is null)
            {
                return Array.Empty<Fact>();
            }

            var d = _row.Details;
            var u = _row.Usage;
            var facts = new List<Fact>
            {
                new("Emplacement", d.Path), new("Ligne de commande", _row.IsGroup ? "" : d.CommandLine), new("Description", d.Description), new("Version", d.Version), new("Utilisateur", d.User),
                new("Droits", d.Integrity + (d.Elevated ? " (administrateur)" : "")), new("Protection Windows", d.Protection), new("Plateforme", d.Architecture), new("Application du Store", d.Package),
                new("Services", string.Join(", ", d.Services)), new("Fenêtre", _row.Window), new("Lancé", _row.StartUtc is { } s ? $"{s.ToLocalTime():dd/MM/yyyy HH:mm:ss} ({TimeAgoConverter.Format(s)})" : ""),
                new("Processeur utilisé", TimeSpan.FromMilliseconds(u.CpuTimeMs).ToString("h\\:mm\\:ss")), new("Fils / objets", $"{u.Threads} / {u.Handles:N0}"),
                new("Mémoire réservée", BytesConverter.Format(u.Committed)), new("Pic de mémoire", BytesConverter.Format(u.PeakMemory)),
                new("Lu / écrit au total", $"{BytesConverter.Format(u.ReadTotal)} / {BytesConverter.Format(u.WriteTotal)}"),
                new("Envoyé / reçu au total", $"{BytesConverter.Format(u.NetSentTotal)} / {BytesConverter.Format(u.NetReceivedTotal)}")
            };
            if (_inspection is { } i)
            {
                facts.Add(new Fact("Fichier", i.FileSize > 0 ? $"{BytesConverter.Format(i.FileSize)}, modifié le {i.FileModifiedUtc?.ToLocalTime():dd/MM/yyyy HH:mm}" : ""));
                facts.Add(new Fact("Empreinte SHA-256", i.Sha256));
                facts.Add(new Fact("Code hors fichiers", i.MemoryRead ? i.CodeRegions == 0 ? "aucun" : $"{i.CodeRegions} zone(s), {BytesConverter.Format(i.CodeOutsideFiles)}{(i.HasJit ? " (normal : programme qui compile en direct)" : "")}" : "mémoire protégée, non lue"));
            }

            return facts.Where(f => f.Value.Trim(' ', '/').Length > 0).ToList();
        }
    }

    public IReadOnlyList<AncestorItem> Ancestors => _inspection?.Ancestors ?? (IReadOnlyList<AncestorItem>)Array.Empty<AncestorItem>();
    public IReadOnlyList<ModuleItem> Modules => _inspection?.Modules.OrderBy(m => m.Trust is TrustLevel.Microsoft ? 2 : m.Trust is TrustLevel.Signed ? 1 : 0).ThenBy(m => m.Name).ToList() ?? (IReadOnlyList<ModuleItem>)Array.Empty<ModuleItem>();
    public string ModulesText => _inspection is null ? "" : _inspection.ModulesError ?? $"{_inspection.Modules.Count} bibliothèques chargées, {_inspection.Modules.Count(m => m.Trust is not (TrustLevel.Microsoft or TrustLevel.Signed))} sans signature valide";
    public IReadOnlyList<ThreadItem> Threads => _inspection?.Threads.OrderByDescending(t => t.OutsideFiles).ThenByDescending(t => t.CpuTimeMs).ToList() ?? (IReadOnlyList<ThreadItem>)Array.Empty<ThreadItem>();
    public IReadOnlyList<FileEvent> Files => _inspection?.Files ?? (IReadOnlyList<FileEvent>)Array.Empty<FileEvent>();
    public IReadOnlyList<ActivityEvent> Events => _inspection?.Events ?? (IReadOnlyList<ActivityEvent>)Array.Empty<ActivityEvent>();
    public IReadOnlyList<ConnectionLine> Connections => _connections;
    public bool NoFiles => Files.Count == 0;
    public bool NoEvents => Events.Count == 0;
    public bool NoConnections => _connections.Count == 0;

    public void SetInspection(ProcInspection inspection)
    {
        _inspection = inspection;
        OnPropertyChanged(string.Empty);
    }

    private async Task InspectAsync()
    {
        if (_row is not { } row)
        {
            return;
        }

        if (_shell.DemoMode)
        {
            return;
        }

        var target = row.All.OrderByDescending(m => m.Window.Length).ThenBy(m => m.Usage.Start).First();
        Loading = true;
        Error = "";
        try
        {
            var result = await _shell.Client.RequestAsync<ProcInspection>(IpcCommands.MonitorInspect, new ProcessIdRequest(target.Pid, target.Usage.Start));
            if (_row?.Key == row.Key && result is not null)
            {
                SetInspection(result);
            }
        }
        catch (Exception ex)
        {
            if (_row?.Key == row.Key)
            {
                Error = ex.Message;
            }
        }
        finally
        {
            Loading = false;
        }
    }

    private async Task LoadConnectionsAsync()
    {
        if (_row is not { } row || !_shell.IsConnected)
        {
            return;
        }

        try
        {
            var pids = row.All.Select(m => m.Pid).ToHashSet();
            var all = await _shell.Client.RequestAsync<List<NetConnection>>(IpcCommands.FirewallConnections) ?? new List<NetConnection>();
            if (_row?.Key == row.Key)
            {
                _connections = all.Where(c => pids.Contains(c.Pid)).OrderBy(c => c.Listening).ThenBy(c => c.RemoteAddress)
                    .Select(c => new ConnectionLine(c.Listening ? $"Port {c.LocalPort} ouvert" : $"{c.RemoteAddress}:{c.RemotePort}", $"{c.Protocol} · {c.Zone} · {c.State}{(c.Sent + c.Received > 0 ? $" · ↑ {BytesConverter.Format(c.Sent)} ↓ {BytesConverter.Format(c.Received)}" : "")}", c)).ToList();
                OnPropertyChanged(nameof(Connections));
                OnPropertyChanged(nameof(NoConnections));
            }
        }
        catch
        {
            // prochain essai au prochain battement
        }
    }

    private Task Act(string action) => _row is { } row ? _shell.ActivityPage.ProcessActionAsync(new[] { row }, action) : Task.CompletedTask;

    private void OpenVirusTotal()
    {
        if (_inspection?.Sha256 is { Length: 64 } hash)
        {
            ShellActions.OpenUrl("https://www.virustotal.com/gui/file/" + hash.ToLowerInvariant());
        }
        else
        {
            _shell.ShowToast("Empreinte inconnue", "Le fichier de ce programme n'a pas pu être lu.", Severity.Low);
        }
    }
}
