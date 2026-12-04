using System;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using Rempart.UI.Services;

namespace Rempart.UI.Views;

/// <summary>Données affichées par une notification (couleurs du thème courant, textes courts).</summary>
public sealed class NoticeView
{
    public NoticeView(DesktopNotice n)
    {
        Notice = n;
        string brush = n.Kind switch { NoticeKind.Blocked => "DangerBrush", NoticeKind.Info => "AccentBrush", _ => "WarningBrush" };
        string soft = n.Kind switch { NoticeKind.Blocked => "DangerSoftBrush", NoticeKind.Info => "AccentSoftBrush", _ => "WarningSoftBrush" };
        SeverityBrush = (Brush)Application.Current.FindResource(brush);
        SeveritySoftBrush = (Brush)Application.Current.FindResource(soft);
    }

    public DesktopNotice Notice { get; }
    public string Headline => Notice.Headline;
    public string Target => Notice.Target;
    public string? Family => Notice.Family;
    public string? ActionText => Notice.ActionText;
    public string? Detail => Notice.Detail;
    public System.Collections.Generic.IReadOnlyList<NoticeChoice> Choices => Notice.Choices;
    public bool HasChoices => Notice.Choices.Count > 0;
    public string ScoreText => Notice.Score > 0 ? $"certitude {Notice.Score} %" : "";
    public string TimeText { get; } = DateTime.Now.ToString("HH:mm");
    public Brush SeverityBrush { get; }
    public Brush SeveritySoftBrush { get; }

    public string Glyph => Notice.Kind switch
    {
        NoticeKind.Blocked => "",
        NoticeKind.Decision => "",
        NoticeKind.Suspect => "",
        _ => ""
    };

    public string ActionGlyph => Notice.Kind switch
    {
        NoticeKind.Blocked => "",
        NoticeKind.Decision => "",
        NoticeKind.Suspect => "",
        _ => ""
    };

    public string OpenText => Notice.Kind switch
    {
        NoticeKind.Blocked => "Voir le détail",
        NoticeKind.Decision => "Décider dans Rempart",
        NoticeKind.Suspect => "Vérifier",
        _ => "Ouvrir Rempart"
    };
}

/// <summary>
/// Notification de bureau aux couleurs de Rempart : apparaît en bas à droite au-dessus des applications, sans voler le
/// focus, se ferme seule (le temps se suspend tant que la souris est dessus).
/// </summary>
public partial class NotificationWindow : Window
{
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(50) };
    private readonly double _lifetimeMs;
    private double _remainingMs;
    private bool _closing;

    public NotificationWindow(DesktopNotice notice)
    {
        InitializeComponent();
        DataContext = new NoticeView(notice);
        _lifetimeMs = notice.Kind switch
        {
            NoticeKind.Decision => notice.Choices.Count > 0 ? 45_000 : 20_000,
            NoticeKind.Suspect => 12_000,
            NoticeKind.Blocked => 10_000,
            _ => 7_000
        };
        _remainingMs = _lifetimeMs;
        Loaded += (_, _) => Appear();
        _timer.Tick += (_, _) => Tick();
    }

    public event Action? OpenRequested;

    /// <summary>Captures de l'interface (--snapshot) : affichage immédiat, sans animation ni fermeture automatique.</summary>
    public static bool DisableAnimations { get; set; }

    private void Appear()
    {
        if (DisableAnimations)
        {
            Root.Opacity = 1;
            Slide.X = 0;
            return;
        }

        var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
        Root.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(220)));
        Slide.BeginAnimation(TranslateTransform.XProperty, new DoubleAnimation(36, 0, TimeSpan.FromMilliseconds(280)) { EasingFunction = ease });
        _timer.Start();
    }

    private void Tick()
    {
        if (!IsMouseOver)
        {
            _remainingMs -= _timer.Interval.TotalMilliseconds;
        }

        if (Countdown.Parent is FrameworkElement track && track.ActualWidth > 0)
        {
            Countdown.Width = Math.Max(0, track.ActualWidth * _remainingMs / _lifetimeMs);
        }

        if (_remainingMs <= 0)
        {
            Dismiss();
        }
    }

    /// <summary>Fermeture animée.</summary>
    public void Dismiss()
    {
        if (_closing)
        {
            return;
        }

        _closing = true;
        _timer.Stop();
        var fade = new DoubleAnimation(Root.Opacity, 0, TimeSpan.FromMilliseconds(180));
        fade.Completed += (_, _) => Close();
        Root.BeginAnimation(OpacityProperty, fade);
        Slide.BeginAnimation(TranslateTransform.XProperty, new DoubleAnimation(0, 36, TimeSpan.FromMilliseconds(180)));
    }

    private void Open_Click(object sender, RoutedEventArgs e)
    {
        OpenRequested?.Invoke();
        Dismiss();
    }

    private void Choice_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is NoticeChoice choice)
        {
            new Infrastructure.AsyncCommand(choice.Run).Execute(null);
            Dismiss();
        }
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Dismiss();
}
