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
