using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using Rempart.UI.Services;
using Rempart.UI.ViewModels;

namespace Rempart.UI;

public partial class MainWindow : Window
{
    public static bool DisableAnimations { get; set; }

    public bool ReallyClose { get; set; }

    public event Action? HiddenToTray;

    public MainWindow()
    {
        InitializeComponent();
        DataContextChanged += (_, e) =>
        {
            if (e.OldValue is MainViewModel oldVm)
            {
                oldVm.PropertyChanged -= OnViewModelPropertyChanged;
            }

            if (e.NewValue is MainViewModel newVm)
            {
                newVm.PropertyChanged += OnViewModelPropertyChanged;
            }
        };
        StateChanged += (_, _) =>
        {
            MaxButton.Content = WindowState == WindowState.Maximized ? "" : "";
            // Compense le débordement de la fenêtre maximisée sans cadre.
            WindowFrame.Margin = WindowState == WindowState.Maximized ? new Thickness(7) : new Thickness(0);
        };
        SourceInitialized += (_, _) => ApplyWindowsEffects();
        _sleep.Tick += (_, _) => Sleep();
        IsVisibleChanged += (_, _) => Doze();
        StateChanged += (_, _) => Doze();
        ThemeManager.ThemeChanging += KeepOldTheme;
        ThemeManager.ThemeChanged += OnThemeChanged;
        Closed += (_, _) =>
        {
            ThemeManager.ThemeChanging -= KeepOldTheme;
            ThemeManager.ThemeChanged -= OnThemeChanged;
        };
    }

    // ------------------------------------------------------------------ Fenêtre rangée : la citadelle n'est plus gardée en mémoire

    private readonly System.Windows.Threading.DispatcherTimer _sleep = new() { Interval = TimeSpan.FromMinutes(1) };
    private bool _asleep;

    /// <summary>Temps passé rangée (ou réduite) avant de lâcher les images de l'accueil.</summary>
    internal TimeSpan SleepAfter { set => _sleep.Interval = value; }

    private void Doze()
    {
        _sleep.Stop();
        if (IsVisible && WindowState != WindowState.Minimized)
        {
            Wake();
        }
        else if (!_asleep)
        {
            _sleep.Start();
        }
    }

    /// <summary>Seul l'accueil s'endort : ses images sont lourdes, et il se reconstruit à l'identique, bastion ouvert compris.</summary>
    private void Sleep()
    {
        _sleep.Stop();
        if ((DataContext as MainViewModel)?.CurrentPageKey != "dashboard")
        {
            return;
        }

        _asleep = true;
        System.Windows.Data.BindingOperations.ClearBinding(PageHost, System.Windows.Controls.ContentControl.ContentProperty);
        PageHost.Content = null;
        WindowMemory.Settle();
    }

    private void Wake()
    {
        if (_asleep)
        {
            _asleep = false;
            PageHost.SetBinding(System.Windows.Controls.ContentControl.ContentProperty, new System.Windows.Data.Binding(nameof(MainViewModel.CurrentPage)));
        }
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(MainViewModel.CurrentPage) && !DisableAnimations)
        {
            var fade = new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(220)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } };
            var slide = new DoubleAnimation(10, 0, TimeSpan.FromMilliseconds(260)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } };
            PageHost.BeginAnimation(OpacityProperty, fade);
            PageTranslate.BeginAnimation(System.Windows.Media.TranslateTransform.YProperty, slide);
        }
    }

    /// <summary>Jour ↔ nuit : garde une image de la fenêtre telle qu'elle est, posée par-dessus le temps du changement.</summary>
    private void KeepOldTheme()
    {
        if (DisableAnimations || !IsVisible || WindowState == WindowState.Minimized || RootGrid.ActualWidth < 1)
        {
            return;
        }

        var dpi = VisualTreeHelper.GetDpi(this);
        var image = new RenderTargetBitmap((int)Math.Ceiling(RootGrid.ActualWidth * dpi.DpiScaleX), (int)Math.Ceiling(RootGrid.ActualHeight * dpi.DpiScaleY),
            96 * dpi.DpiScaleX, 96 * dpi.DpiScaleY, PixelFormats.Pbgra32);
        image.Render(RootGrid);
        image.Freeze();
        ThemeVeil.Source = image;
        ThemeVeil.BeginAnimation(OpacityProperty, null);
        ThemeVeil.Opacity = 1;
        ThemeVeil.Visibility = Visibility.Visible;
    }

    private void OnThemeChanged()
    {
        ApplyWindowsEffects();
        if (ThemeVeil.Source is null)
        {
            return;
        }

        var fade = new DoubleAnimation(1, 0, TimeSpan.FromMilliseconds(420))
        {
            BeginTime = TimeSpan.FromMilliseconds(80),
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseInOut }
        };
        fade.Completed += (_, _) =>
        {
            ThemeVeil.Visibility = Visibility.Collapsed;
            ThemeVeil.Source = null; // une image pleine fenêtre : rendue dès qu'elle ne sert plus
        };
        ThemeVeil.BeginAnimation(OpacityProperty, fade);
    }

    // Coins arrondis, barre de titre et liseré natifs de Windows 11, accordés à la palette.
    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    private void ApplyWindowsEffects()
    {
        try
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            if (hwnd == IntPtr.Zero)
            {
                return; // fenêtre pas encore créée
            }

            int dark = ThemeManager.IsDay ? 0 : 1;
            DwmSetWindowAttribute(hwnd, 20, ref dark, sizeof(int)); // DWMWA_USE_IMMERSIVE_DARK_MODE
            int round = 2;
            DwmSetWindowAttribute(hwnd, 33, ref round, sizeof(int)); // DWMWA_WINDOW_CORNER_PREFERENCE = ROUND
            int border = ThemeManager.IsDay ? 0x00A8B1B8 : 0x0042312A;
            DwmSetWindowAttribute(hwnd, 34, ref border, sizeof(int)); // DWMWA_BORDER_COLOR
        }
        catch
        {
            // Windows 10 : effets ignorés.
        }
    }

    /// <summary>« Tableau de bord » montre toujours toute la citadelle, même si un bastion est ouvert de près.</summary>
    private void Dashboard_Click(object sender, RoutedEventArgs e) => (DataContext as ViewModels.MainViewModel)?.Dashboard.CloseUp.RequestLeave();

    private void Minimize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void Maximize_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

    private void Close_Click(object sender, RoutedEventArgs e) => Close();

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!ReallyClose)
        {
            // La protection est assurée par le service : fermer la fenêtre la range dans la zone de notification.
            e.Cancel = true;
            Hide();
            HiddenToTray?.Invoke();
        }

        base.OnClosing(e);
    }

    /// <summary>Pour l'outil de mesure : rouvre la fenêtre là où elle est (hors de l'écran), sans prendre la main.</summary>
    internal void ShowForMeasure()
    {
        Wake();
        Show();
    }

    public void ShowAndActivate()
    {
        Wake();
        Show();
        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }

        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
    }
}
