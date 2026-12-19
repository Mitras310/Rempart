using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace Rempart.UI.Infrastructure;

/// <summary>
/// Animations discrètes d'apparition : l'élément monte de quelques pixels en devenant opaque, quand il est chargé ou redevient visible
/// (onglet, détail déplié). Dans une liste, les premières lignes arrivent l'une après l'autre. Rien en mode capture d'écran.
/// </summary>
public static class Motion
{
    public static readonly DependencyProperty EnterProperty =
        DependencyProperty.RegisterAttached("Enter", typeof(bool), typeof(Motion), new PropertyMetadata(false, OnEnterChanged));

    public static readonly DependencyProperty OffsetProperty =
        DependencyProperty.RegisterAttached("Offset", typeof(double), typeof(Motion), new PropertyMetadata(10.0));

    public static bool GetEnter(DependencyObject d) => (bool)d.GetValue(EnterProperty);

    public static void SetEnter(DependencyObject d, bool value) => d.SetValue(EnterProperty, value);

    public static double GetOffset(DependencyObject d) => (double)d.GetValue(OffsetProperty);

    public static void SetOffset(DependencyObject d, double value) => d.SetValue(OffsetProperty, value);

    // ------------------------------------------------------------------ Halo qui respire

    /// <summary>
    /// Opacité qui va et vient lentement, entre le premier et le second nombre. WPF calcule une animation sans fin à chaque image
    /// de l'écran (jusqu'à 240 par seconde), même dans une fenêtre réduite : 15 % d'un cœur pour rien. Elle est donc calculée
    /// 15 fois par seconde, sans différence à l'œil, et seulement quand la fenêtre est affichée et au premier plan.
    /// </summary>
    public static readonly DependencyProperty BreathProperty =
        DependencyProperty.RegisterAttached("Breath", typeof(Point?), typeof(Motion), new PropertyMetadata(null, OnBreathChanged));

    /// <summary>Durée d'une respiration (aller), en secondes.</summary>
    public static readonly DependencyProperty BreathSecondsProperty =
        DependencyProperty.RegisterAttached("BreathSeconds", typeof(double), typeof(Motion), new PropertyMetadata(3.0));

    public static double GetBreathSeconds(DependencyObject d) => (double)d.GetValue(BreathSecondsProperty);

    public static void SetBreathSeconds(DependencyObject d, double value) => d.SetValue(BreathSecondsProperty, value);

    private static readonly DependencyProperty BreathingProperty =
        DependencyProperty.RegisterAttached("Breathing", typeof(bool), typeof(Motion), new PropertyMetadata(false));

    public static Point? GetBreath(DependencyObject d) => (Point?)d.GetValue(BreathProperty);

    public static void SetBreath(DependencyObject d, Point? value) => d.SetValue(BreathProperty, value);

    private static void OnBreathChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not FrameworkElement fe)
        {
            return;
        }

        if (e.OldValue is null)
        {
            Window? window = null;
            void Refresh(object? sender, EventArgs args) => Breathe(fe, window);
            fe.Loaded += (_, _) =>
            {
                if (window is null && Window.GetWindow(fe) is { } w)
                {
                    window = w;
                    w.StateChanged += Refresh;
                    w.Activated += Refresh;
                    w.Deactivated += Refresh;
                }

                Breathe(fe, window);
            };
            fe.Unloaded += (_, _) =>
            {
                if (window is { } w)
                {
                    w.StateChanged -= Refresh;
                    w.Activated -= Refresh;
                    w.Deactivated -= Refresh;
                    window = null;
                }

                Breathe(fe, null);
            };
            fe.IsVisibleChanged += (_, _) => Breathe(fe, window);
        }

        if (fe.IsLoaded)
        {
            Breathe(fe, Window.GetWindow(fe));
        }
    }

    private static void Breathe(FrameworkElement fe, Window? window)
    {
        var range = GetBreath(fe);
        bool wanted = range is not null && window is { IsActive: true, WindowState: not WindowState.Minimized } && fe.IsVisible && !MainWindow.DisableAnimations;
        if (wanted == (bool)fe.GetValue(BreathingProperty))
        {
            return;
        }

        fe.SetValue(BreathingProperty, wanted);
        if (!wanted)
        {
            fe.BeginAnimation(UIElement.OpacityProperty, null); // l'opacité de repos du style revient
            return;
        }

        var breath = new DoubleAnimation(range!.Value.X, range.Value.Y, TimeSpan.FromSeconds(GetBreathSeconds(fe)))
        {
            AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = new SineEase { EasingMode = EasingMode.EaseInOut }
        };
        Timeline.SetDesiredFrameRate(breath, 15);
        fe.BeginAnimation(UIElement.OpacityProperty, breath);
    }

    private const int MaxStagger = 12;

    private static void OnEnterChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not FrameworkElement fe || e.NewValue is not true)
        {
            return;
        }

        fe.Loaded += (_, _) => Play(fe);
        fe.IsVisibleChanged += (_, args) =>
        {
            if (args.NewValue is true && fe.IsLoaded)
            {
                Play(fe);
            }
        };
    }

    private static void Play(FrameworkElement fe)
    {
        if (MainWindow.DisableAnimations || !fe.IsVisible)
        {
            return;
        }

        int index = IndexOf(fe);
        if (index > MaxStagger)
        {
            return; // lignes atteintes en faisant défiler : pas d'effet
        }

        var delay = TimeSpan.FromMilliseconds(index * 32);
        var duration = new Duration(TimeSpan.FromMilliseconds(300));
        var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
        fe.Opacity = 0;
        fe.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0, 1, duration) { BeginTime = delay, EasingFunction = ease });

        TranslateTransform? move = fe.RenderTransform as TranslateTransform;
        if (move is null && (fe.RenderTransform is null || fe.RenderTransform == Transform.Identity))
        {
            move = new TranslateTransform();
            fe.RenderTransform = move;
        }

        move?.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(GetOffset(fe), 0, duration) { BeginTime = delay, EasingFunction = ease });
    }

    /// <summary>Rang de la ligne qui contient l'élément dans sa liste (0 hors d'une liste).</summary>
    private static int IndexOf(DependencyObject element)
    {
        DependencyObject? current = element;
        while (current is not null)
        {
            if (ItemsControl.ItemsControlFromItemContainer(current) is { } owner)
            {
                int i = owner.ItemContainerGenerator.IndexFromContainer(current);
                return i < 0 ? 0 : i;
            }

            current = VisualTreeHelper.GetParent(current);
        }

        return 0;
    }
}
