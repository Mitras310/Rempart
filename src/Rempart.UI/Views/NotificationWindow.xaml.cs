using System;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using Rempart.UI.Infrastructure;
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

        // Teinte douce venue du coin supérieur gauche, de la couleur de gravité : posée sur un calque de même rayon que la carte.
        var c = SeverityBrush is SolidColorBrush solid ? solid.Color : Colors.Gray;
        var tint = new RadialGradientBrush { Center = new Point(0, 0), GradientOrigin = new Point(0, 0), RadiusX = 0.95, RadiusY = 1.25 };
        tint.GradientStops.Add(new GradientStop(Color.FromArgb(0x2E, c.R, c.G, c.B), 0));
        tint.GradientStops.Add(new GradientStop(Color.FromArgb(0x00, c.R, c.G, c.B), 1));
        tint.Freeze();
        TintBrush = tint;
    }

    public DesktopNotice Notice { get; }
    // Les textes connus du dictionnaire sont traduits ; noms de programmes et de menaces restent tels quels.
    public string Headline => Loc.T(Notice.Headline);
    public string Target => Loc.T(Notice.Target);
    public string? Family => Notice.Family is null ? null : Loc.T(Notice.Family);
    public string? ActionText => Notice.ActionText is null ? null : Loc.T(Notice.ActionText);
    public string? Detail => Notice.Detail is null ? null : Loc.T(Notice.Detail);
    public System.Collections.Generic.IReadOnlyList<NoticeChoice> Choices => Notice.Choices;
    public bool HasChoices => Notice.Choices.Count > 0;
    public string ScoreText => Notice.Score > 0 ? Loc.F("certitude {0} %", Notice.Score) : "";
    public bool HasMeta => !string.IsNullOrEmpty(Family) || Notice.Score > 0;
    public string TimeText { get; } = DateTime.Now.ToString("HH:mm");
    public Brush SeverityBrush { get; }
    public Brush SeveritySoftBrush { get; }
    public Brush TintBrush { get; }

    /// <summary>Détail affiché seul (pas de ligne « ce que Rempart a fait » pour l'accueillir).</summary>
    public bool DetailAlone => string.IsNullOrEmpty(ActionText) && !string.IsNullOrEmpty(Detail);

    /// <summary>Nom de menace ou chemin : police à chasse fixe ; une phrase : police du texte.</summary>
    public FontFamily DetailFont => Detail is { } d && (d.StartsWith("Rempart:", StringComparison.Ordinal) || d.StartsWith(@"\\", StringComparison.Ordinal) ||
                                                       (d.Length > 2 && d[1] == ':' && d[2] == '\\'))
        ? (FontFamily)Application.Current.FindResource("MonoFont")
        : (FontFamily)Application.Current.FindResource("TextFont");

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

    public string OpenText => Loc.T(Notice.Kind switch
    {
        NoticeKind.Blocked => "Voir le détail",
        NoticeKind.Decision => "Décider dans Rempart",
        NoticeKind.Suspect => "Vérifier",
        _ => "Ouvrir Rempart"
    });
}

/// <summary>
/// Notification de bureau aux couleurs de Rempart : apparaît en bas à droite au-dessus des applications, sans voler le
/// focus, se ferme seule (le temps se suspend tant que la souris est dessus).
/// </summary>
public partial class NotificationWindow : Window
{
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(100) };
    private double _remainingMs;
    private bool _closing;

    public NotificationWindow(DesktopNotice notice)
    {
        InitializeComponent();
        Show(notice);
        Loaded += (_, _) => Appear();
        _timer.Tick += (_, _) => Tick();
    }

    public event Action? OpenRequested;

    public DesktopNotice Notice { get; private set; } = null!;

    /// <summary>Fermeture en cours (animation de sortie).</summary>
    public bool IsClosing => _closing;

    /// <summary>Remplace le contenu (résumé d'attaque mis à jour) et redonne le temps d'affichage complet.</summary>
    public void Update(DesktopNotice notice)
    {
        if (!_closing)
        {
            Show(notice);
        }
    }

    private void Show(DesktopNotice notice)
    {
        Notice = notice;
        DataContext = new NoticeView(notice);
        _remainingMs = notice.Kind switch
        {
            NoticeKind.Decision => notice.Choices.Count > 0 ? 45_000 : 20_000,
            NoticeKind.Suspect => 12_000,
            NoticeKind.Blocked => 10_000,
            _ => 7_000
        };
    }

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
