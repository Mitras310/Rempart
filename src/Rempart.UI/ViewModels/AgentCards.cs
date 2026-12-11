using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;

namespace Rempart.UI.ViewModels;

/// <summary>
/// Carte d'un agent (Immunité, Nettoyeurs) : qui il est, ce qu'il fait en ce moment, et le programme qui l'incarne dans le
/// Gestionnaire des tâches. Mise à jour en place pour éviter tout clignotement pendant le rafraîchissement.
/// </summary>
public sealed class AgentCard : ObservableObject
{
    private AgentInfo _info;

    public AgentCard(AgentInfo info)
    {
        _info = info;
        var profile = AgentCatalog.Find(info.Id);
        Exe = profile?.Exe ?? "";
        TaskManagerName = profile is null ? "" : AgentCatalog.TaskManagerName(profile);
    }

    public string Id => _info.Id;
    public string Name => _info.Name;
    public string Role => _info.Role;
    public string Inspiration => _info.Inspiration;
    public string Description => _info.Description;
    public string Glyph => _info.Glyph;
    public AgentFamily Family => _info.Family;
    public string FamilyName => AgentCatalog.FamilyName(_info.Family);
    public string Exe { get; }
    public string TaskManagerName { get; }

    public bool Working => _info.Working;
    public string State => _info.State;
    public string? Activity => _info.Activity;
    public bool HasActivity => !string.IsNullOrWhiteSpace(_info.Activity);
    public bool Indeterminate => _info.Working && _info.Progress < 0;
    public double Percent => _info.Progress < 0 ? 0 : Math.Clamp(_info.Progress * 100, 0, 100);
    public bool OwnProcess => _info.OwnProcess;

    public string ProcessText => _info.Pid is { } pid
        ? $"{Exe} · PID {pid}{(_info.MemoryMB > 0 ? $" · {_info.MemoryMB:0} Mo" : "")}"
        : _info.OwnProcess ? $"{Exe} · en mission seulement" : "Travaille à l'intérieur du service (programme absent)";

    public string HistoryText => _info.Runs == 0
        ? "Pas encore de mission"
        : $"{_info.Runs} mission{(_info.Runs > 1 ? "s" : "")} · la dernière {TimeAgoConverter.Format(_info.LastRunUtc)}";

    public string? LastResult => _info.LastResult;
    public bool HasLastResult => !string.IsNullOrWhiteSpace(_info.LastResult) && !_info.Working;

    public void Update(AgentInfo info)
    {
        _info = info;
        foreach (string p in new[]
                 {
                     nameof(Working), nameof(State), nameof(Activity), nameof(HasActivity), nameof(Indeterminate), nameof(Percent), nameof(OwnProcess),
                     nameof(ProcessText), nameof(HistoryText), nameof(LastResult), nameof(HasLastResult)
                 })
        {
            OnPropertyChanged(p);
        }
    }

    /// <summary>Synchronise une collection de cartes avec la liste reçue du service (ordre du catalogue).</summary>
    public static void Sync(ObservableCollection<AgentCard> cards, IReadOnlyList<AgentInfo> infos)
    {
        for (int i = cards.Count - 1; i >= 0; i--)
        {
            if (infos.All(a => a.Id != cards[i].Id))
            {
                cards.RemoveAt(i);
            }
        }

        for (int i = 0; i < infos.Count; i++)
        {
            var existing = cards.FirstOrDefault(c => c.Id == infos[i].Id);
            if (existing is null)
            {
                cards.Insert(Math.Min(i, cards.Count), new AgentCard(infos[i]));
            }
            else
            {
                existing.Update(infos[i]);
            }
        }
    }

    /// <summary>Agents d'une famille, au repos (mode démonstration ou service pas encore interrogé).</summary>
    public static List<AgentInfo> Resting(AgentFamily family) => AgentCatalog.Of(family).Select(AgentInfo.From).ToList();
}

/// <summary>Ligne de chronique (Immunité, Nettoyeurs).</summary>
public sealed record ChronicleLine(DateTime TimestampUtc, string Agent, string Text, Severity Severity)
{
    public string Time => DateTime.SpecifyKind(TimestampUtc, DateTimeKind.Utc).ToLocalTime().ToString(
        DateTime.UtcNow - TimestampUtc < TimeSpan.FromHours(20) ? "HH:mm" : "dd/MM HH:mm", Loc.Culture);

    public string Glyph => AgentCatalog.Find(Agent.Replace("é", "e").Replace("è", "e"))?.Glyph ?? Agent switch
    {
        "Vous" => "",
        "Cerbère" => "",
        _ => ""
    };
}
