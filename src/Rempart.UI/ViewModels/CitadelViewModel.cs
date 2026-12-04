using System;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Input;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;
using Rempart.UI.Views;

namespace Rempart.UI.ViewModels;

public sealed record CitadelLayerItem(string Name, string Detail, string State, string Glyph);

public sealed record CitadelEventItem(string Title, string Detail, DateTime Utc);

/// <summary>« Forteresse » : comment Rempart se protège lui-même (page Boucliers).</summary>
public sealed class CitadelViewModel : ObservableObject
{
    private readonly MainViewModel _shell;
    private string _summary = "";
    private string _state = "off";
    private string _attemptsText = "";
    private bool _codeSet;
    private bool _available;

    public CitadelViewModel(MainViewModel shell)
    {
        _shell = shell;
        SetCodeCommand = new AsyncCommand(SetCodeAsync, () => _shell.IsOnline);
        RemoveCodeCommand = new AsyncCommand(RemoveCodeAsync, () => _shell.IsOnline && CodeSet);
    }

    public ObservableCollection<CitadelLayerItem> Layers { get; } = new();
    public ObservableCollection<CitadelEventItem> Events { get; } = new();
    public ICommand SetCodeCommand { get; }
    public ICommand RemoveCodeCommand { get; }

    /// <summary>Faux tant que le service (ou une ancienne version) n'a pas répondu : la carte reste cachée.</summary>
    public bool Available { get => _available; private set => Set(ref _available, value); }

    public string Summary { get => _summary; private set => Set(ref _summary, value); }

    /// <summary>« ok », « partial » ou « off ».</summary>
    public string State { get => _state; private set => Set(ref _state, value); }

    public string AttemptsText { get => _attemptsText; private set => Set(ref _attemptsText, value); }

    public bool CodeSet
    {
        get => _codeSet;
        private set
        {
            if (Set(ref _codeSet, value))
            {
                OnPropertyChanged(nameof(CodeButtonText));
            }
        }
    }

    public string CodeButtonText => CodeSet ? "Changer le code" : "Choisir un code";

    public async Task RefreshAsync()
    {
        if (_shell.DemoMode)
        {
            return;
        }

        try
        {
            if (await _shell.Client.RequestAsync<CitadelStatus>(IpcCommands.CitadelGet) is { } status)
            {
                Apply(status);
            }
        }
        catch
        {
            Available = false; // service plus ancien que l'interface
        }
    }

    public void Apply(CitadelStatus status)
    {
        Available = true;
        Summary = status.Summary;
        State = !status.Active || status.Layers.Any(l => l.State == "off") ? status.Active ? "partial" : "off"
            : status.Layers.All(l => l.State == "ok") ? "ok" : "partial";
        CodeSet = status.CodeSet;
        AttemptsText = status.Attempts switch
        {
            0 => "Aucune tentative contre Rempart depuis le démarrage.",
            1 => "1 tentative contre Rempart repoussée depuis le démarrage.",
            _ => $"{status.Attempts} tentatives contre Rempart repoussées depuis le démarrage."
        };
        Layers.Clear();
        foreach (var l in status.Layers)
        {
            Layers.Add(new CitadelLayerItem(l.Name, l.Detail, l.State, l.State switch { "ok" => "\uE73E", "partial" => "\uE7BA", _ => "\uE711" }));
        }

        Events.Clear();
        foreach (var e in status.Events.Take(5))
        {
            Events.Add(new CitadelEventItem(e.Title, e.Detail, e.Utc));
        }
    }

    private async Task SetCodeAsync()
    {
        var window = new CodeWindow(CodeSet ? "Changer le code de protection" : "Choisir un code de protection",
            "Rempart le demandera avant toute action qui affaiblit la protection : désactiver un bouclier, ajouter une exclusion, " +
            "débloquer une menace, arrêter le service. Notez-le : en cas d'oubli, seul le mode sans échec permet de le retirer " +
            "(fichier C:\\ProgramData\\Rempart\\citadel.json).",
            "Enregistrer", askCurrent: CodeSet, askNew: true);
        if (window.ShowDialog() != true || _shell.DemoMode)
        {
            return;
        }

        if (await _shell.Client.RequestAsync<CitadelStatus>(IpcCommands.CitadelSetCode,
                new CitadelCodeRequest(CodeSet ? window.CurrentCode : null, window.NewCode)) is { } status)
        {
            Apply(status);
            _shell.ShowToast("Code enregistré", "Il sera demandé avant toute action qui affaiblit la protection.", Severity.Low);
        }
    }

    private async Task RemoveCodeAsync()
    {
        var window = new CodeWindow("Retirer le code de protection",
            "Sans code, n'importe quelle personne devant ce PC pourra désactiver des boucliers.", "Retirer", askCurrent: true, askNew: false);
        if (window.ShowDialog() != true || _shell.DemoMode)
        {
            return;
        }

        if (await _shell.Client.RequestAsync<CitadelStatus>(IpcCommands.CitadelSetCode, new CitadelCodeRequest(window.CurrentCode, null)) is { } status)
        {
            Apply(status);
            _shell.ShowToast("Code retiré", "Vous pouvez en choisir un nouveau à tout moment.", Severity.Low);
        }
    }
}
