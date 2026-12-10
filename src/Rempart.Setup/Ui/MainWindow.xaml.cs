using System;
using System.ComponentModel;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;
using Rempart.Setup.Engine;

namespace Rempart.Setup.Ui;

internal partial class MainWindow : Window
{
    private readonly SetupViewModel _vm;
    private bool _closingAllowed;

    /// <summary>Faux pour les captures : chaque page est dessinée directement dans son état final.</summary>
    public static bool Animations { get; set; } = true;

    public MainWindow(SetupViewModel vm)
    {
        InitializeComponent();
        _vm = vm;
        DataContext = vm;
        vm.PropertyChanged += OnViewModelChanged;
        vm.CloseRequested += () =>
        {
            _closingAllowed = true;
            Close();
        };
        SourceInitialized += (_, _) => ApplyWindowFrame();
        Loaded += (_, _) =>
        {
            Bar.Value = vm.Overall;
            if (Animations)
            {
                AnimateLogo();
                AnimatePage();
            }
            else if (vm.IsDone)
            {
                ShowDoneBadge(animated: false);
            }
        };
    }

    private void ApplyWindowFrame()
    {
        try
        {
            var hwnd = new WindowInteropHelper(this).Handle;
            int dark = 1;
            Native.DwmSetWindowAttribute(hwnd, 20, ref dark, sizeof(int)); // DWMWA_USE_IMMERSIVE_DARK_MODE
            int round = 2;
            Native.DwmSetWindowAttribute(hwnd, 33, ref round, sizeof(int)); // DWMWA_WINDOW_CORNER_PREFERENCE : arrondi
        }
        catch
        {
            // Windows 10 ancien : cadre par défaut.
        }
    }

    private string _lastPage = "";

    private void OnViewModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(SetupViewModel.Overall) or "" or null)
        {
            AnimateBar(_vm.Overall);
        }

        if (_vm.Page != _lastPage)
        {
            _lastPage = _vm.Page;
            Dispatcher.BeginInvoke(new Action(() =>
            {
                AnimatePage();
                if (_vm.IsDone)
                {
                    ShowDoneBadge(Animations);
                }
            }), System.Windows.Threading.DispatcherPriority.Loaded);
        }
    }

    // ------------------------------------------------------------------ Animations
    private static readonly IEasingFunction EaseOut = new CubicEase { EasingMode = EasingMode.EaseOut };

    private FrameworkElement? CurrentPage() => _vm.Page switch
    {
        SetupViewModel.PageWelcome => PageWelcome,
        SetupViewModel.PageLicense => PageLicense,
        SetupViewModel.PageOptions => PageOptions,
        SetupViewModel.PageProgress => PageProgress,
        SetupViewModel.PageDone => PageDone,
        SetupViewModel.PageError => PageError,
        SetupViewModel.PageUninstall => PageUninstall,
        SetupViewModel.PageNotInstalled => PageNotInstalled,
        _ => null
    };

    /// <summary>La page qui arrive glisse de quelques pixels en apparaissant.</summary>
    private void AnimatePage()
    {
        var page = CurrentPage();
        if (page is null || !Animations)
        {
            return;
        }

        var move = new TranslateTransform(18, 0);
        page.RenderTransform = move;
        page.Opacity = 0;
        var duration = TimeSpan.FromMilliseconds(320);
        page.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, duration) { EasingFunction = EaseOut });
        move.BeginAnimation(TranslateTransform.XProperty, new DoubleAnimation(18, 0, duration) { EasingFunction = EaseOut });
    }

    private void AnimateBar(double value)
    {
        if (!Animations)
        {
            Bar.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty, null);
            Bar.Value = value;
            return;
        }

        var animation = new DoubleAnimation(value, TimeSpan.FromMilliseconds(450)) { EasingFunction = EaseOut };
        Bar.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty, animation);
    }

    private void AnimateLogo()
    {
        if (Logo.RenderTransform is not ScaleTransform scale)
        {
            return;
        }

        var grow = new DoubleAnimation(0.6, 1, TimeSpan.FromMilliseconds(600)) { EasingFunction = new BackEase { Amplitude = 0.4, EasingMode = EasingMode.EaseOut } };
        scale.BeginAnimation(ScaleTransform.ScaleXProperty, grow);
        scale.BeginAnimation(ScaleTransform.ScaleYProperty, grow);
        Logo.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(400)));
    }

    /// <summary>Le badge final grossit, puis la coche se dessine.</summary>
    private void ShowDoneBadge(bool animated)
    {
        if (DoneBadge.RenderTransform is not ScaleTransform scale)
        {
            return;
        }

        if (!animated)
        {
            DoneCheck.StrokeDashOffset = 0;
            return;
        }

        DoneCheck.StrokeDashOffset = 9;

        var grow = new DoubleAnimation(0.4, 1, TimeSpan.FromMilliseconds(520)) { EasingFunction = new BackEase { Amplitude = 0.45, EasingMode = EasingMode.EaseOut } };
        scale.BeginAnimation(ScaleTransform.ScaleXProperty, grow);
        scale.BeginAnimation(ScaleTransform.ScaleYProperty, grow);
        DoneCheck.BeginAnimation(System.Windows.Shapes.Shape.StrokeDashOffsetProperty,
            new DoubleAnimation(9, 0, TimeSpan.FromMilliseconds(420)) { BeginTime = TimeSpan.FromMilliseconds(260), EasingFunction = EaseOut });
    }

    // ------------------------------------------------------------------ Barre de titre
    private void Minimize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void Close_Click(object sender, RoutedEventArgs e)
    {
        if (_vm.CanClose)
        {
            _closingAllowed = true;
            Close();
        }
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        // Jamais de fermeture au milieu d'une copie : le moteur doit finir ou revenir en arrière.
        if (_vm.Busy)
        {
            e.Cancel = true;
            return;
        }

        _closingAllowed = true;
        base.OnClosing(e);
    }

    public bool ClosedByUser => _closingAllowed;
}
