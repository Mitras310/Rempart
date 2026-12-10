using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using Rempart.UI.Infrastructure;
using Rempart.UI.Views;

namespace Rempart.UI.Services;

/// <summary>
/// Pile de notifications de bureau, en bas à droite de l'écran principal (au-dessus de la barre des tâches) : la plus récente
/// en bas, trois au maximum (la plus ancienne laisse sa place). Pendant une attaque (plusieurs menaces bloquées coup sur coup),
/// les notifications de blocage se fondent en UNE seule carte « Attaque en cours » qui se met à jour, au lieu de s'empiler.
/// </summary>
public sealed class NotificationCenter
{
    private const int MaxVisible = 3;

    /// <summary>À partir de combien de blocages rapprochés on parle d'attaque, et dans quel délai.</summary>
    private const int BurstThreshold = 3;
    private static readonly TimeSpan BurstWindow = TimeSpan.FromSeconds(90);

    private readonly List<NotificationWindow> _windows = new();
    private readonly List<DateTime> _recentBlocked = new();
    private readonly Action<string> _open;
    private NotificationWindow? _summary;
    private DateTime _burstStartUtc;
    private int _burstCount;

    public NotificationCenter(Action<string> open) => _open = open;

    public void Show(DesktopNotice notice)
    {
        if (notice.Kind == NoticeKind.Blocked)
        {
            var now = DateTime.UtcNow;
            _recentBlocked.RemoveAll(t => now - t > BurstWindow);
            _recentBlocked.Add(now);
            if (_summary is not null || _recentBlocked.Count >= BurstThreshold)
            {
                ShowSummary(notice, now);
                return;
            }
        }

        Add(new NotificationWindow(notice));
    }

    /// <summary>Résumé d'attaque : remplace les notifications de blocage déjà affichées, puis se met à jour à chaque blocage.</summary>
    private void ShowSummary(DesktopNotice last, DateTime now)
    {
        if (_summary is null)
        {
            _burstStartUtc = _recentBlocked[0];
            _burstCount = _recentBlocked.Count;
            foreach (var w in _windows.Where(w => w.Notice.Kind == NoticeKind.Blocked).ToList())
            {
                w.Dismiss();
            }
        }
        else
        {
            _burstCount++;
        }

        int minutes = (int)Math.Ceiling((now - _burstStartUtc).TotalMinutes);
        var summary = new DesktopNotice(
            NoticeKind.Blocked,
            "Attaque en cours",
            minutes <= 1 ? Loc.F("{0} menaces bloquées en moins d'une minute", _burstCount) : Loc.F("{0} menaces bloquées en {1} min", _burstCount, minutes),
            null,
            "Rempart s'en occupe : tout est arrêté",
            string.IsNullOrEmpty(last.Family) ? Loc.F("Dernière : {0}", last.Target) : Loc.F("Dernière : {0} — {1}", last.Target, Loc.T(last.Family)),
            0,
            "threats");

        if (_summary is null)
        {
            var window = new NotificationWindow(summary);
            window.Closed += (_, _) =>
            {
                if (ReferenceEquals(_summary, window))
                {
                    _summary = null;
                    _recentBlocked.Clear();
                }
            };
            _summary = window;
            Add(window);
        }
        else
        {
            _summary.Update(summary);
        }
    }

    private void Add(NotificationWindow window)
    {
        // Les cartes en train de disparaître ne comptent plus.
        if (_windows.Count(w => !w.IsClosing) >= MaxVisible && _windows.FirstOrDefault(w => !w.IsClosing) is { } oldest)
        {
            oldest.Dismiss();
        }

        window.OpenRequested += () => _open(window.Notice.NavigateTo);
        window.Closed += (_, _) =>
        {
            _windows.Remove(window);
            Reflow();
        };
        window.SizeChanged += (_, _) => Reflow();
        _windows.Add(window);
        window.Left = SystemParameters.WorkArea.Right - window.Width;
        window.Top = SystemParameters.WorkArea.Bottom;
        window.Show();
        Reflow();
    }

    private void Reflow()
    {
        var area = SystemParameters.WorkArea;
        double bottom = area.Bottom;
        foreach (var w in Enumerable.Reverse(_windows))
        {
            double height = w.ActualHeight > 0 ? w.ActualHeight : 200;
            w.Left = area.Right - w.ActualWidth;
            w.Top = bottom - height;
            bottom = w.Top + 18; // les marges d'ombre (16 px) se chevauchent : 14 px d'écart visible entre deux cartes
        }
    }
}
