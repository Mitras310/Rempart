using System;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Threading;
using Rempart.UI.Infrastructure;
using Rempart.UI.Services;
using Rempart.UI.ViewModels;

namespace Rempart.UI.Views;

/// <summary>
/// La citadelle de l'accueil : la vue composée selon l'état des boucliers, et une étiquette par bastion, reliée par un trait.
/// Un bastion survolé s'éclaire ; un clic demande à s'en approcher (<see cref="Approach"/>).
/// L'image occupe la place entre l'en-tête et les cartes du bas ; le texte, lui, garde toujours sa taille.
/// </summary>
public partial class CitadelScene : UserControl
{
    /// <summary>Les bastions du fond d'abord : ceux de devant et le donjon répondent en premier.</summary>
    private static readonly int[] DrawnBackToFront = { 1, 2, 0, 3, 4, 5, 6 };

    /// <summary>Place utile autour de la citadelle dans la maquette de référence, étiquettes comprises.</summary>
    private const double ReferenceWidth = 1128, ReferenceHeight = 562, LabelWidth = 200, HeaderMargin = 32;

    /// <summary>Par bastion : écart de l'étiquette au bout du bastion, et hauteur du point visé.</summary>
    private static readonly (double Dx, double Dy, double Radius, double Height)[] Places =
    {
        (72, -26, 1, 0.104), (64, -62, 0.99, 0.104), (-64, -62, 0.99, 0.104), (-72, -26, 1, 0.104), (-150, 62, 0.99, -0.02), (150, 62, 0.99, -0.02)
    };

    public static readonly DependencyProperty TopInsetProperty =
        DependencyProperty.Register(nameof(TopInset), typeof(double), typeof(CitadelScene), new PropertyMetadata(0d, (d, _) => ((CitadelScene)d).Place()));

    public static readonly DependencyProperty BottomInsetProperty =
        DependencyProperty.Register(nameof(BottomInset), typeof(double), typeof(CitadelScene), new PropertyMetadata(0d, (d, _) => ((CitadelScene)d).Place()));

    /// <summary>Largeur de la phrase d'en-tête, mesurée depuis la marge de la page.</summary>
    public static readonly DependencyProperty HeaderRightProperty =
        DependencyProperty.Register(nameof(HeaderRight), typeof(double), typeof(CitadelScene), new PropertyMetadata(0d, (d, _) => ((CitadelScene)d).Place()));

    private readonly DispatcherTimer _resize = new() { Interval = TimeSpan.FromMilliseconds(250) };
    private DashboardViewModel? _model;
    private double _scale;
    private int _version;
    private string _shown = "", _brightKey = "";
    private int _lit = -1;

    public CitadelScene()
    {
        InitializeComponent();
        _resize.Tick += (_, _) =>
        {
            _resize.Stop();
            Compose();
        };
        foreach (int i in DrawnBackToFront)
        {
            var hit = new Path { Fill = Brushes.Transparent, Cursor = System.Windows.Input.Cursors.Hand, Tag = i };
            hit.MouseEnter += OnEnter;
            hit.MouseLeave += OnLeave;
            hit.MouseLeftButtonUp += (_, _) => Ask(i);
            Hits.Children.Add(hit);
        }

        DataContextChanged += (_, _) => Attach();
        Loaded += (_, _) => Attach();
        Unloaded += (_, _) => Detach();
        SizeChanged += (_, _) => Place();
    }

    /// <summary>Un bastion est choisi : la page s'en approche.</summary>
    public event Action<int>? Approach;

    /// <summary>La place du cadre de la citadelle dans ce contrôle (le vol de la caméra part exactement de là).</summary>
    public Matrix Frame { get; private set; } = Matrix.Identity;

    /// <summary>Hauteurs occupées par l'en-tête et par les cartes du bas.</summary>
    public double TopInset { get => (double)GetValue(TopInsetProperty); set => SetValue(TopInsetProperty, value); }
    public double BottomInset { get => (double)GetValue(BottomInsetProperty); set => SetValue(BottomInsetProperty, value); }

    public double HeaderRight { get => (double)GetValue(HeaderRightProperty); set => SetValue(HeaderRightProperty, value); }

    private void Attach()
    {
        Detach();
        if (DataContext is DashboardViewModel model)
        {
            _model = model;
            model.PropertyChanged += OnModelChanged;
            CitadelQuality.Changed += Compose;
            Place();
        }
    }

    private void Detach()
    {
        _resize.Stop();
        if (_model is not null)
        {
            _model.PropertyChanged -= OnModelChanged;
            CitadelQuality.Changed -= Compose;
            _model = null;
        }
    }

    private void OnModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(DashboardViewModel.Scene))
        {
            Compose();
        }
    }

    // ------------------------------------------------------------------ Place de l'image et des étiquettes

    private void Place()
    {
        if (_model is null || ActualWidth < 1 || ActualHeight < 1)
        {
            return;
        }

        // Une phrase d'en-tête qui arrive jusqu'au milieu : la citadelle descend un peu, l'étiquette du fond passe dessous.
        double header = TopInset + (HeaderMargin + HeaderRight > ActualWidth / 2 - 70 ? 24 : 0);
        double room = Math.Max(1, ActualHeight - header - BottomInset);
        _scale = Math.Clamp(Math.Min(ActualWidth / ReferenceWidth, room / ReferenceHeight), 0.45, 2);
        double left = ActualWidth / 2 - CitadelPicture.CenterX * _scale;
        double top = header + room * 0.452 - CitadelPicture.CenterY * _scale;
        Frame = new Matrix(_scale, 0, 0, _scale, left, top);
        foreach (var image in new[] { Back, Front, Bright })
        {
            Canvas.SetLeft(image, left);
            Canvas.SetTop(image, top);
            image.Width = CitadelPicture.FrameWidth * _scale;
            image.Height = CitadelPicture.FrameHeight * _scale;
        }

        var place = new MatrixTransform(Frame);
        Life.RenderTransform = place;
        foreach (Path hit in Hits.Children)
        {
            hit.Data = Outline(Relief.Body((int)hit.Tag), place);
        }

        Light(_lit);
        double spread = Math.Clamp(_scale, 0.6, 1.25);
        foreach (var b in _model.Bastions)
        {
            if (b.Index >= Places.Length)
            {
                // Le donjon : son étiquette au bout de l'axe, au-dessus de la demi-lune du fond.
                double x = Math.Round(left + CitadelPicture.CenterX * _scale) + 0.5, roof = top + 318 * _scale, foot = top + 152 * _scale;
                b.Align = HorizontalAlignment.Center;
                b.Left = x - LabelWidth / 2;
                b.Top = foot - 48;
                b.Lead = Line(new Point(x, roof), new Point(x, foot), new Point(x, foot));
                continue;
            }

            var (dx, dy, radius, height) = Places[b.Index];
            var tip = CitadelPicture.Project(b.Index, radius, height);
            var from = new Point(left + tip.X * _scale, top + tip.Y * _scale);
            var to = new Point(from.X + dx * spread, Math.Round(from.Y + dy * spread) + 0.5);
            b.Align = dx < 0 ? HorizontalAlignment.Right : HorizontalAlignment.Left;
            b.Lead = Line(from, new Point(from.X + dx * spread * (b.Index >= 4 ? 0.45 : 0.5), to.Y), to);
            b.Left = dx < 0 ? to.X - LabelWidth : to.X;
            b.Top = to.Y - 13;
        }

        if (_shown.Length == 0 || MainWindow.DisableAnimations)
        {
            Compose();
        }
        else
        {
            _resize.Stop(); // pendant un redimensionnement, l'image est simplement étirée, puis refaite à la bonne taille
            _resize.Start();
        }
    }

    private static Geometry Outline(Point[] points, Transform place)
    {
        var g = new StreamGeometry { Transform = place };
        using (var c = g.Open())
        {
            c.BeginFigure(points[0], true, true);
            c.PolyLineTo(points, true, true);
        }

        g.Freeze();
        return g;
    }

    private static Geometry Line(Point from, Point knee, Point to)
    {
        var g = new StreamGeometry();
        using (var c = g.Open())
        {
            c.BeginFigure(from, false, false);
            c.LineTo(knee, true, false);
            c.LineTo(to, true, false);
        }

        g.Freeze();
        return g;
    }

    // ------------------------------------------------------------------ Image

    private async void Compose()
    {
        if (_model is not { } model || _scale <= 0 || !IsLoaded)
        {
            return;
        }

        string scene = model.Scene;
        int width = CitadelQuality.HomeWidth((int)Math.Round(CitadelPicture.FrameWidth * _scale * VisualTreeHelper.GetDpi(this).DpiScaleX / 16) * 16);
        string key = $"{scene} {width} {ThemeManager.IsDay}";
        if (key == _shown || scene.Length < 7)
        {
            return;
        }

        int version = ++_version;
        bool first = _shown.Length == 0, sameScene = _shown.StartsWith(scene + " ", StringComparison.Ordinal);
        _shown = key;
        bool dim = scene.EndsWith('-');
        Life.Dim = dim;
        Life.ForgeLit = scene[CitadelLife.Forge] != CitadelPicture.Off;
        Life.Settle(Relief.HomeCamera, -1);
        string states = scene[..7];
        var page = Res.Color("Bg0Brush");
        BitmapSource picture;
        try
        {
            picture = MainWindow.DisableAnimations
                ? CitadelPicture.Compose(ThemeManager.IsDay, states, dim, width, page)
                : await CitadelPicture.ComposeAsync(ThemeManager.IsDay, states, dim, width, page);
        }
        catch (Exception)
        {
            return; // image illisible : l'accueil reste utilisable, sans la citadelle
        }

        if (version != _version)
        {
            return; // un état plus récent est déjà en préparation
        }

        Front.BeginAnimation(OpacityProperty, null);
        Back.Source = Front.Source;
        Front.Source = picture;
        Front.Opacity = 1;
        WindowMemory.Settle();
        if (MainWindow.DisableAnimations || (sameScene && !first))
        {
            Back.Source = null;
            return;
        }

        var fade = new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(first ? 260 : 600)) { FillBehavior = FillBehavior.Stop };
        fade.Completed += (_, _) =>
        {
            if (version == _version)
            {
                Back.Source = null; // une seule image en mémoire
            }
        };
        Front.BeginAnimation(OpacityProperty, fade);
    }

    // ------------------------------------------------------------------ Survol et choix d'un bastion

    private static BastionViewModel? Of(object sender, DashboardViewModel? model) => sender switch
    {
        Path { Tag: int i } => model?.Bastions[i],
        FrameworkElement { DataContext: BastionViewModel b } => b,
        _ => null
    };

    private void OnEnter(object sender, RoutedEventArgs e)
    {
        if (Of(sender, _model) is { } bastion)
        {
            Light(bastion.Index);
        }
    }

    private void OnLeave(object sender, RoutedEventArgs e)
    {
        if (Of(sender, _model) is { } bastion && bastion.Index == _lit)
        {
            Light(-1);
        }
    }

    private void Light(int index)
    {
        if (_model is not { } model)
        {
            return;
        }

        bool changed = index != _lit;
        _lit = index;
        foreach (var b in model.Bastions)
        {
            b.Hover = b.Index == index;
        }

        if (index >= 0)
        {
            Rim.Data = Outline(Relief.Rim(index), new MatrixTransform(Frame));
            Bright.Clip = null;
            Bright.OpacityMask = null;
            if (index == Relief.Keep)
            {
                double w = CitadelPicture.FrameWidth, h = CitadelPicture.FrameHeight;
                Bright.OpacityMask = new RadialGradientBrush(new GradientStopCollection { new(Colors.Black, CitadelPicture.KeepCore), new(Colors.Transparent, 1) })
                {
                    Center = new Point(CitadelPicture.CenterX / w, CitadelPicture.KeepY / h), GradientOrigin = new Point(CitadelPicture.CenterX / w, CitadelPicture.KeepY / h),
                    RadiusX = CitadelPicture.KeepWidth / w, RadiusY = CitadelPicture.KeepHeight / h
                };
            }
            else
            {
                Bright.Clip = Outline(Relief.Wedge(index), new ScaleTransform(_scale, _scale));
            }
        }

        // Un bastion éteint, en attente ou attaqué garde sa propre lumière : seul son contour répond.
        bool bright = index >= 0 && model.Scene.Length == Relief.Count && model.Scene[index] == CitadelPicture.On;
        if (bright)
        {
            LoadBright();
        }

        if (changed)
        {
            Fade(Rim, index >= 0 ? 1 : 0);
            Fade(Bright, bright ? 1 : 0);
        }
    }

    private static void Fade(UIElement element, double to)
    {
        if (!CitadelMotion.Enabled)
        {
            element.BeginAnimation(OpacityProperty, null);
            element.Opacity = to;
            return;
        }

        element.BeginAnimation(OpacityProperty, new DoubleAnimation(to, TimeSpan.FromMilliseconds(180)));
    }

    /// <summary>La vue plus claire n'est lue qu'au premier survol.</summary>
    private async void LoadBright()
    {
        string key = $"{ThemeManager.IsDay} {(Front.Source as BitmapSource)?.PixelWidth}";
        if (key == _brightKey || Front.Source is not BitmapSource { PixelWidth: var width })
        {
            return;
        }

        _brightKey = key;
        string states = new(CitadelPicture.Bright, Relief.Count);
        var page = Res.Color("Bg0Brush");
        try
        {
            Bright.Source = MainWindow.DisableAnimations
                ? CitadelPicture.Compose(ThemeManager.IsDay, states, false, width, page)
                : await CitadelPicture.ComposeAsync(ThemeManager.IsDay, states, false, width, page);
        }
        catch (Exception)
        {
            // image illisible : le contour suffit
        }
    }

    private void OnBastion(object sender, RoutedEventArgs e)
    {
        if (Of(sender, _model) is { } bastion)
        {
            Ask(bastion.Index);
        }
    }

    private void Ask(int index)
    {
        if (_model?.Bastions[index].Shield is not null)
        {
            Light(-1);
            Approach?.Invoke(index);
        }
    }

    /// <summary>De retour sur l'accueil : le clavier reprend sur l'étiquette du bastion quitté.</summary>
    public void FocusLabel(int index)
    {
        if (Labels.ItemContainerGenerator.ContainerFromIndex(index) is ContentPresenter { ContentTemplate: not null } container &&
            container.ContentTemplate.FindName("Label", container) is Button label)
        {
            label.Focus();
            Light(-1);
        }
    }
}
