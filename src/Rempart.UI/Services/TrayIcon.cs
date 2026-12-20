using System;
using System.Drawing;
using System.Linq;
using System.Windows;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;
using Rempart.UI.ViewModels;
using Forms = System.Windows.Forms;

namespace Rempart.UI.Services;

/// <summary>Icône de la zone de notification : accès rapide, notifications système, l'interface reste disponible fenêtre fermée.</summary>
public sealed class TrayIcon : IDisposable
{
    private readonly Forms.NotifyIcon _icon;
    private readonly MainWindow _window;
    private readonly MainViewModel _vm;
    private readonly NotificationCenter _notifications;
    private bool _hintShown;

    public TrayIcon(MainWindow window, MainViewModel vm)
    {
        _window = window;
        _vm = vm;
        _icon = new Forms.NotifyIcon
        {
            Text = Loc.T("Rempart — protection active"),
            Icon = LoadIcon(),
            Visible = true,
            ContextMenuStrip = BuildMenu()
        };
        _icon.DoubleClick += (_, _) => _window.ShowAndActivate();
        Loc.LanguageChanged += RebuildMenu;
        ThemeManager.ThemeChanged += RebuildMenu;
        _icon.BalloonTipClicked += (_, _) => _window.ShowAndActivate();
        _notifications = new NotificationCenter(page =>
        {
            _window.ShowAndActivate();
            _vm.Navigate(page);
        });

        // Notification de bureau dès que Rempart n'est pas au premier plan (sinon, le bandeau intégré suffit).
        _vm.SystemNotification += notice =>
        {
            if (!_vm.DesktopNotificationsEnabled)
            {
                return;
            }

            if (!_window.IsVisible || _window.WindowState == WindowState.Minimized || !_window.IsActive)
            {
                Notify(notice);
            }
        };
        _vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(MainViewModel.ShortState) or "" or null)
            {
                string text = $"Rempart — {_vm.ShortState}";
                _icon.Text = text.Length > 63 ? text[..63] : text;
            }
        };
        _window.HiddenToTray += () =>
        {
            if (!_hintShown)
            {
                _hintShown = true;
                Notify(new DesktopNotice(NoticeKind.Info, "Toujours en veille", "Rempart vous protège en arrière-plan",
                    Detail: "Double-cliquez sur l'icône près de l'horloge pour rouvrir Rempart."));
            }
        };
    }

    private void RebuildMenu()
    {
        var old = _icon.ContextMenuStrip;
        _icon.ContextMenuStrip = BuildMenu();
        old?.Dispose();
    }

    /// <summary>Couleur de la palette affichée, sans transparence (les menus Windows Forms n'en ont pas).</summary>
    private static Color Themed(string key, string under = "PopupBrush")
    {
        var c = Res.Color(key);
        var u = Res.Color(under);
        int Mix(byte top, byte below) => (top * c.A + below * (255 - c.A)) / 255;
        return Color.FromArgb(Mix(c.R, u.R), Mix(c.G, u.G), Mix(c.B, u.B));
    }

    private static Icon LoadIcon()
    {
        try
        {
            var info = Application.GetResourceStream(new Uri("pack://application:,,,/Assets/rempart.ico"));
            if (info is not null)
            {
                using var stream = info.Stream;
                return new Icon(stream, new System.Drawing.Size(32, 32));
            }
        }
        catch
        {
            // repli
        }

        return SystemIcons.Shield;
    }

    private Forms.ContextMenuStrip BuildMenu()
    {
        var menu = new Forms.ContextMenuStrip
        {
            Renderer = new Forms.ToolStripProfessionalRenderer(new MenuColors()),
            ShowImageMargin = false,
            Font = new Font("Segoe UI", 9.5f)
        };
        menu.Items.Add(Item("Ouvrir Rempart", () => _window.ShowAndActivate(), bold: true));
        menu.Items.Add(Item("Analyse rapide", async () =>
        {
            _window.ShowAndActivate();
            try
            {
                await _vm.Scan.StartAsync(ScanKindDto.Quick, null);
            }
            catch (Exception ex)
            {
                _vm.ShowToast("Analyse impossible", ex.Message, Severity.High);
            }
        }));
        menu.Items.Add(Item("Activité en direct", () =>
        {
            _window.ShowAndActivate();
            _vm.Navigate("activity");
        }));
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add(Item("Quitter l'interface", () =>
        {
            _window.ReallyClose = true;
            Application.Current.Shutdown();
        }));
        return menu;
    }

    private static Forms.ToolStripMenuItem Item(string text, Action action, bool bold = false)
    {
        var item = new Forms.ToolStripMenuItem(Loc.T(text)) { ForeColor = Themed("TextBrush"), Padding = new Forms.Padding(6, 4, 6, 4) };
        if (bold)
        {
            item.Font = new Font("Segoe UI", 9.5f, System.Drawing.FontStyle.Bold);
        }

        item.Click += (_, _) => action();
        return item;
    }

    /// <summary>Notification Rempart ; en cas d'impossibilité (session sans bureau…), repli sur la bulle de Windows.</summary>
    private void Notify(DesktopNotice notice)
    {
        try
        {
            _notifications.Show(notice);
        }
        catch
        {
            Show($"{Loc.T(notice.Headline)} : {notice.Target}", string.Join(" — ", new[] { notice.Family, notice.ActionText }.Where(s => !string.IsNullOrEmpty(s)).Select(s => Loc.T(s))),
                notice.Kind == NoticeKind.Info ? Forms.ToolTipIcon.Info : Forms.ToolTipIcon.Warning);
        }
    }

    public void Show(string title, string message, Forms.ToolTipIcon icon)
    {
        _icon.BalloonTipTitle = title.Length > 63 ? title[..63] : title;
        _icon.BalloonTipText = string.IsNullOrWhiteSpace(message) ? " " : (message.Length > 250 ? message[..250] : message);
        _icon.BalloonTipIcon = icon;
        _icon.ShowBalloonTip(6000);
    }

    public void Dispose()
    {
        _icon.Visible = false;
        _icon.Dispose();
    }

    private sealed class MenuColors : Forms.ProfessionalColorTable
    {
        private readonly Color Back = Themed("PopupBrush");
        private readonly Color Hover = Themed("PopupHoverBrush");
        private readonly Color Line = Themed("PopupBorderBrush");

        public override Color ToolStripDropDownBackground => Back;
        public override Color MenuBorder => Line;
        public override Color MenuItemBorder => Hover;
        public override Color MenuItemSelected => Hover;
        public override Color MenuItemSelectedGradientBegin => Hover;
        public override Color MenuItemSelectedGradientEnd => Hover;
        public override Color SeparatorDark => Line;
        public override Color SeparatorLight => Line;
        public override Color ImageMarginGradientBegin => Back;
        public override Color ImageMarginGradientMiddle => Back;
        public override Color ImageMarginGradientEnd => Back;
    }
}
