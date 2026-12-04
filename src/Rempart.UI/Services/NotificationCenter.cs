using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using Rempart.UI.Views;

namespace Rempart.UI.Services;

/// <summary>
/// Pile de notifications de bureau, en bas à droite de l'écran principal (au-dessus de la barre des tâches) : la plus récente
/// en bas, trois au maximum (la plus ancienne laisse sa place).
/// </summary>
public sealed class NotificationCenter
{
    private const int MaxVisible = 3;
    private readonly List<NotificationWindow> _windows = new();
    private readonly Action<string> _open;

    public NotificationCenter(Action<string> open) => _open = open;

    public void Show(DesktopNotice notice)
    {
        if (_windows.Count >= MaxVisible)
        {
            _windows[0].Dismiss();
            _windows.RemoveAt(0);
        }

        var window = new NotificationWindow(notice);
        window.OpenRequested += () => _open(notice.NavigateTo);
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
            bottom = w.Top + 8; // les marges d'ombre se chevauchent légèrement
        }
    }
}
