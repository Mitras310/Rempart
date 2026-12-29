using Rempart.Core.Models;

namespace Rempart.Service.Core;

/// <summary>Alertes en attente d'une décision de l'utilisateur (processus suspendu, fichier suspect...).</summary>
public sealed class AlertManager
{
    private readonly Dictionary<string, PendingAlert> _alerts = new();
    private readonly object _lock = new();

    public event Action<PendingAlert>? Raised;
    public event Action? Changed;

    /// <summary>L'utilisateur a répondu, quelle que soit sa réponse.</summary>
    public event Action<PendingAlert>? Answered;

    public PendingAlert Raise(PendingAlert alert)
    {
        lock (_lock)
        {
            var duplicate = _alerts.Values.FirstOrDefault(a =>
                a.Kind == alert.Kind && a.Pid == alert.Pid &&
                string.Equals(a.Path, alert.Path, StringComparison.OrdinalIgnoreCase) &&
                (a.Kind == AlertKind.SuspendedProcess || (DateTime.UtcNow - a.CreatedUtc).TotalMinutes < 10)); // en pause : une seule question, tant qu'elle attend
            if (duplicate is not null)
            {
                return duplicate;
            }

            _alerts[alert.Id] = alert;
            while (_alerts.Count > 200)
            {
                var oldest = _alerts.Values.Where(a => a.Id != alert.Id)
                    .OrderBy(a => a.Kind == AlertKind.SuspendedProcess).ThenBy(a => a.Severity).ThenBy(a => a.CreatedUtc).First(); // un programme en pause attend une réponse : jamais noyé sous des avis
                _alerts.Remove(oldest.Id);
            }
        }

        Raised?.Invoke(alert);
        Changed?.Invoke();
        return alert;
    }

    /// <summary>
    /// Précise une question qui attend déjà, sans la reposer : un indice de plus, les programmes gelés avec celui en cause. Trois ajouts au
    /// plus : elle doit rester lisible. Vrai si la question montre cette précision.
    /// </summary>
    public bool Complete(PendingAlert asked, int score, string addition)
    {
        bool shown;
        lock (_lock)
        {
            if (!_alerts.TryGetValue(asked.Id, out var known))
            {
                return false; // tranchée entre-temps
            }

            string detail = known.Detail ?? "";
            bool there = detail.Contains(addition, StringComparison.Ordinal), room = !there && known.Additions < 3;
            shown = there || room;
            _alerts[known.Id] = new PendingAlert
            {
                Id = known.Id, CreatedUtc = known.CreatedUtc, Kind = known.Kind, Severity = known.Severity, Title = known.Title,
                Detail = room ? detail + addition : detail, Additions = known.Additions + (room ? 1 : 0),
                Pid = known.Pid, ProcessName = known.ProcessName, Path = known.Path, ThreatName = known.ThreatName,
                Score = Math.Max(known.Score, score), ShieldId = known.ShieldId
            };
        }

        Changed?.Invoke();
        return shown;
    }

    public PendingAlert? Take(string id)
    {
        PendingAlert? alert;
        lock (_lock)
        {
            if (_alerts.Remove(id, out alert))
            {
                Changed?.Invoke();
            }
        }

        if (alert is not null)
        {
            Answered?.Invoke(alert);
        }

        return alert;
    }

    public bool HasPendingForPid(int pid)
    {
        lock (_lock)
        {
            return _alerts.Values.Any(a => a.Pid == pid && a.Kind == AlertKind.SuspendedProcess);
        }
    }

    /// <summary>Un processus mis en pause s'est fermé avant la décision de l'utilisateur (fermé par son parent, par lui…).</summary>
    public event Action<PendingAlert>? ProcessGoneWhilePaused;

    /// <param name="processExited">true quand le processus s'est terminé de lui-même (et non arrêté par Rempart).</param>
    public void RemoveForPid(int pid, bool processExited = false)
    {
        List<PendingAlert> removed;
        lock (_lock)
        {
            removed = _alerts.Values.Where(a => a.Pid == pid).ToList();
            foreach (var alert in removed)
            {
                _alerts.Remove(alert.Id);
            }
        }

        if (removed.Count > 0)
        {
            Changed?.Invoke();
        }

        if (processExited)
        {
            foreach (var alert in removed.Where(a => a.Kind == AlertKind.SuspendedProcess))
            {
                ProcessGoneWhilePaused?.Invoke(alert);
            }
        }
    }

    /// <summary>Retire les alertes devenues sans objet (processus terminé, fichier disparu). Retourne le nombre retiré.</summary>
    public int RemoveWhere(Func<PendingAlert, bool> stale)
    {
        int removed;
        lock (_lock)
        {
            var ids = _alerts.Values.Where(stale).Select(a => a.Id).ToList();
            foreach (var id in ids)
            {
                _alerts.Remove(id);
            }

            removed = ids.Count;
        }

        if (removed > 0)
        {
            Changed?.Invoke();
        }

        return removed;
    }

    public List<PendingAlert> List()
    {
        lock (_lock)
        {
            return _alerts.Values.OrderByDescending(a => a.CreatedUtc).ToList();
        }
    }
}
