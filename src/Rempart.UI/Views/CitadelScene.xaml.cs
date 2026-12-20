using System;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Rempart.UI.Infrastructure;
using Rempart.UI.Services;
using Rempart.UI.ViewModels;

namespace Rempart.UI.Views;

/// <summary>
/// La citadelle de l'accueil : la vue composée selon l'état des boucliers, et une étiquette par bastion, reliée par un trait.
/// L'image occupe la place entre l'en-tête et les cartes du bas ; le texte, lui, garde toujours sa taille.
/// </summary>
public partial class CitadelScene : UserControl
{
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
    private string _shown = "";

    public CitadelScene()
    {
        InitializeComponent();
        _resize.Tick += (_, _) =>
        {
            _resize.Stop();
            Compose();
        };
        DataContextChanged += (_, _) => Attach();
        Loaded += (_, _) => Attach();
        Unloaded += (_, _) => Detach();
        SizeChanged += (_, _) => Place();
    }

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
            Place();
        }
    }

    private void Detach()
    {
        _resize.Stop();
        if (_model is not null)
        {
            _model.PropertyChanged -= OnModelChanged;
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
        foreach (var image in new[] { Back, Front })
        {
            Canvas.SetLeft(image, left);
            Canvas.SetTop(image, top);
            image.Width = CitadelPicture.FrameWidth * _scale;
            image.Height = CitadelPicture.FrameHeight * _scale;
        }

        double spread = Math.Clamp(_scale, 0.6, 1.25);
        foreach (var b in _model.Bastions)
        {
            if (b.Index >= Places.Length)
            {
                // Le donjon : son étiquette au bout de l'axe, au-dessus de la demi-lune du fond.
                double x = Math.Round(left + CitadelPicture.CenterX * _scale) + 0.5, roof = top + 194 * _scale, foot = top + 30 * _scale;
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
        int width = Math.Min((int)CitadelPicture.FrameWidth * 2, (int)Math.Round(CitadelPicture.FrameWidth * _scale * VisualTreeHelper.GetDpi(this).DpiScaleX / 16) * 16);
        string key = $"{scene} {width} {ThemeManager.IsDay}";
        if (key == _shown || scene.Length < 7)
        {
            return;
        }

        int version = ++_version;
        bool first = _shown.Length == 0, sameScene = _shown.StartsWith(scene + " ", StringComparison.Ordinal);
        _shown = key;
        bool dim = scene.EndsWith('-');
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

    // ------------------------------------------------------------------ Un clic sur un bastion

    private void OnBastion(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { DataContext: BastionViewModel { Shield: not null } bastion } label)
        {
            Sheet.DataContext = bastion;
            Sheet.PlacementTarget = label;
            Sheet.IsOpen = true;
        }
    }

    private void OnDetail(object sender, RoutedEventArgs e)
    {
        Sheet.IsOpen = false;
        _model?.OpenCommand.Execute("protection");
    }
}
