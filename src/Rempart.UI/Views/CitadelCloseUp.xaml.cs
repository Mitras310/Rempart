using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Threading;
using Rempart.Core.Engine.Adapting;
using Rempart.UI.Infrastructure;
using Rempart.UI.Services;
using Rempart.UI.ViewModels;

namespace Rempart.UI.Views;

/// <summary>
/// S'approcher d'un bastion : la caméra part de l'accueil, au pixel près, vole jusqu'au bastion, puis trois étiquettes et une fiche
/// disent ce qu'il garde. Un clic sur une étiquette s'approche encore. Échap recule d'un cran, « Toute la citadelle » revient à l'accueil.
/// Sans mouvement (réglage ou captures), les mêmes vues se remplacent d'un coup ; en qualité légère, d'un fondu.
/// </summary>
public partial class CitadelCloseUp : UserControl
{
    private const double ChangeDuration = 480, ReturnDuration = 900, ZoomDuration = 620, RecoilDuration = 280, SheetSpace = 368, EdgeMargin = 8;

    private readonly DispatcherTimer _clock = new() { Interval = TimeSpan.FromSeconds(1) };
    private CloseUpViewModel? _model;
    private DashboardViewModel? _home;
    private CitadelFilm? _film;
    private string _filmKey = "", _stillKey = "";
    private Matrix _view = Matrix.Identity;
    private int _index = -1;

    /// <summary>Numéro du mouvement en cours : un mouvement plus récent arrête les précédents.</summary>
    private int _turn;

    private int _stillTurn;

    /// <summary>L'image du vol réellement montrée : le drapeau et la fumée sont dessinés sur elle.</summary>
    private double _shown;

    /// <summary>Depuis le début du vol : images demandées à l'écran, et étapes du film montrées. Et la dernière étape (qualité équilibrée).</summary>
    private int _paints, _drawn, _step = -1;

    private bool _busy;

    public CitadelCloseUp()
    {
        InitializeComponent();
        _clock.Tick += (_, _) =>
        {
            if (IsVisible && Window.GetWindow(this) is { WindowState: not WindowState.Minimized })
            {
                _model?.Refresh();
            }
        };
        DataContextChanged += (_, _) => Attach();
        Loaded += (_, _) => Attach();
        Unloaded += (_, _) => Detach();
        SizeChanged += (_, _) => Settle();
        PreviewKeyDown += OnKey;
    }

    /// <summary>Pour l'outil de mesure : images du vol montrées en retard depuis le lancement.</summary>
    internal static int Missed { get; private set; }

    /// <summary>Place actuelle du cadre de la citadelle sur l'accueil, dans ce contrôle.</summary>
    public Func<Matrix>? HomeFrame { get; set; }

    /// <summary>Vrai quand l'accueil est entièrement caché derrière la vue rapprochée : la page peut cesser de le dessiner.</summary>
    public event Action<bool>? Covering;

    /// <summary>Retour sur l'accueil, depuis ce bastion.</summary>
    public event Action<int>? Returned;

    private void Attach()
    {
        if (_home is not null && _home == DataContext && _index == (_model?.Index ?? -1))
        {
            return; // déjà en place
        }

        Detach();
        if (DataContext is not DashboardViewModel home)
        {
            return;
        }

        _home = home;
        _model = home.CloseUp;
        Root.DataContext = _model;
        home.PropertyChanged += OnHomeChanged;
        _model.PropertyChanged += OnModelChanged;
        _model.LeaveRequested += OnLeaveRequested;
        if (_model.IsOpen && IsLoaded)
        {
            Show(_model.Index); // page reconstruite (jour, nuit, langue) pendant une vue rapprochée : elle y reste
        }
    }

    private void Detach()
    {
        _turn++;
        _stillTurn++;
        _busy = false;
        _clock.Stop();
        if (_home is not null)
        {
            _home.PropertyChanged -= OnHomeChanged;
            _home = null;
        }

        if (_model is not null)
        {
            _model.PropertyChanged -= OnModelChanged;
            _model.LeaveRequested -= OnLeaveRequested;
            _model = null;
        }

        Release();
        _index = -1;
        Visibility = Visibility.Collapsed;
    }

    /// <summary>Rend toute la mémoire des images.</summary>
    private void Release()
    {
        _film?.Release();
        _film = null;
        _filmKey = _stillKey = "";
        Chips.Children.Clear();
        foreach (var image in new[] { StillBack, Still, Veil, FrameA, FrameB })
        {
            image.Source = null;
        }

        Services.WindowMemory.Settle();
    }

    private void OnHomeChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(DashboardViewModel.Scene) && _index >= 0 && !_busy)
        {
            _ = ShowStillAsync(fade: CitadelMotion.Enabled); // la lumière du bastion suit son bouclier
        }
    }

    private void OnModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(CloseUpViewModel.Focus) && _index >= 0 && !_busy)
        {
            _ = ZoomAsync();
        }
    }

    private void OnLeaveRequested() => Back(all: true);

    // ------------------------------------------------------------------ Les points de vue

    private double CoverScale => Math.Max(ActualWidth / Relief.Width, ActualHeight / Relief.Height);

    /// <summary>Le cadre couvre toute la page, le bastion au milieu de la place laissée par la fiche.</summary>
    private Matrix Cover(int index) => Placed(CoverScale, Relief.Close(index).Subject, (ActualWidth - SheetSpace) / 2, ActualHeight / 2);

    /// <summary>De tout près : la chose choisie au milieu de la place libre.</summary>
    private Matrix CoverItem(int index, CloseUpItem item)
    {
        double cover = CoverScale, zoom = Math.Clamp(2250 / (Relief.Width * cover), 1.3, 1.75); // au-delà, l'image perdrait son grain
        return Placed(cover * zoom, Where(index, item), (ActualWidth - SheetSpace) / 2 + 30, ActualHeight * 0.49);
    }

    /// <summary>Ce point de l'image à cet endroit de la page, sans jamais découvrir le bord de l'image.</summary>
    private Matrix Placed(double scale, Point subject, double x, double y) => new(scale, 0, 0, scale,
        Math.Clamp(x - subject.X * scale, Math.Min(0, ActualWidth - Relief.Width * scale), 0),
        Math.Clamp(y - subject.Y * scale, Math.Min(0, ActualHeight - Relief.Height * scale), 0));

    private static Point Where(int index, CloseUpItem item)
    {
        var (x, y, z) = Relief.Spot(index, item.Spot.At.Along, item.Spot.At.Outward, item.Spot.At.Height);
        return new ReliefCamera(Relief.Close(index)).See(x, y, z).Point;
    }

    private void Place(Matrix view)
    {
        _view = view;
        Stage.RenderTransform = new MatrixTransform(view);
    }

    private static Matrix Mix(Matrix a, Matrix b, double t) => new(a.M11 + (b.M11 - a.M11) * t, 0, 0, a.M22 + (b.M22 - a.M22) * t,
        a.OffsetX + (b.OffsetX - a.OffsetX) * t, a.OffsetY + (b.OffsetY - a.OffsetY) * t);

    private static double Ease(double t) => t < 0.5 ? 4 * t * t * t : 1 - Math.Pow(2 - 2 * t, 3) / 2;

    private static double Smooth(double x)
    {
        x = Math.Clamp(x, 0, 1);
        return x * x * (3 - 2 * x);
    }

    // ------------------------------------------------------------------ S'approcher, changer, revenir

    /// <summary>S'approche d'un bastion, depuis l'accueil ou depuis un autre bastion.</summary>
    public async void Open(int index)
    {
        if (_busy || _model is not { } model || index == _index)
        {
            return;
        }

        if (!CitadelMotion.Enabled)
        {
            model.Open(index);
            Show(index);
            BackButton.Focus();
            return;
        }

        if (!CitadelQuality.Moves)
        {
            await FadeToAsync(index, model);
            return;
        }

        _busy = true;
        int turn = ++_turn;
        if (_index >= 0)
        {
            await LeaveAsync(ChangeDuration, turn);
        }
        else
        {
            Sheet.IsHitTestVisible = BackButton.IsHitTestVisible = false;
            foreach (var element in new UIElement[] { Root, Sheet, BackButton })
            {
                element.BeginAnimation(OpacityProperty, null);
                element.Opacity = 0;
            }

            Visibility = Visibility.Visible;
            UpdateLayout(); // ses dimensions, avant de calculer le premier cadre
        }

        if (turn != _turn)
        {
            return;
        }

        _index = index;
        model.Open(index);
        await PrepareAsync(index, back: false);
        if (turn != _turn)
        {
            return;
        }

        if (_film is not null)
        {
            ShowFlight(index, 0, back: false);
        }

        var still = ShowStillAsync(fade: false);
        Fade(Root, 1, 180, () =>
        {
            if (turn == _turn)
            {
                Covering?.Invoke(true);
            }
        });
        double pace = double.MaxValue;
        if (_film is not null)
        {
            _drawn = 0;
            await RunAsync(CitadelFilm.Duration, turn, q => Frame(index, q, back: false), film: true);
            pace = (CitadelQuality.Level == DisplayLevel.High ? _paints : _drawn) * 1000 / CitadelFilm.Duration;
        }

        await still;
        if (turn != _turn)
        {
            return;
        }

        Place(Cover(index));
        Life.Settle(new ReliefCamera(Relief.Close(index)), index);
        Fade(Flight, 0, 250, () =>
        {
            if (turn == _turn)
            {
                EndFlight();
            }
        });
        _busy = false;
        _ = ShowStillAsync(fade: true); // le bouclier a pu changer pendant le vol
        ShowSheet(true);
        PlaceChips(fade: true);
        _clock.Start();
        BackButton.Focus();
        CitadelQuality.Flown(pace);
    }

    /// <summary>S'approcher sans voyage : un fondu depuis l'accueil, ou d'un bastion à l'autre.</summary>
    private async Task FadeToAsync(int index, CloseUpViewModel model)
    {
        _busy = true;
        int turn = ++_turn;
        if (_index >= 0)
        {
            await FadeRootAsync(0, 160);
        }
        else
        {
            Root.BeginAnimation(OpacityProperty, null);
            Root.Opacity = 0;
        }

        if (turn != _turn)
        {
            return;
        }

        _index = index;
        model.Open(index);
        Visibility = Visibility.Visible;
        UpdateLayout();
        EndFlight();
        await ShowStillAsync(fade: false);
        if (turn != _turn)
        {
            return;
        }

        Place(Cover(index));
        Life.Settle(new ReliefCamera(Relief.Close(index)), index);
        ShowSheet(true, now: true);
        PlaceChips(fade: false);
        await FadeRootAsync(1, 260);
        if (turn != _turn)
        {
            return;
        }

        _busy = false;
        Covering?.Invoke(true);
        _ = ShowStillAsync(fade: true); // le bouclier a pu changer pendant le fondu
        _clock.Start();
        BackButton.Focus();
    }

    /// <summary>Fondu de toute la vue. Rend la main même si l'animation n'aboutit pas (fenêtre réduite entre-temps).</summary>
    private Task FadeRootAsync(double to, double milliseconds)
    {
        var done = new TaskCompletionSource();
        Fade(Root, to, milliseconds, () => done.TrySetResult());
        return Task.WhenAny(done.Task, Task.Delay(600));
    }

    /// <summary>La même vue, sans voyage : captures, animations coupées, page reconstruite.</summary>
    private void Show(int index)
    {
        _turn++;
        _busy = false;
        _index = index;
        Root.BeginAnimation(OpacityProperty, null);
        Root.Opacity = 1;
        Visibility = Visibility.Visible;
        UpdateLayout();
        EndFlight();
        _ = ShowStillAsync(fade: false, now: true);
        Life.Settle(new ReliefCamera(Relief.Close(index)), index);
        Settle();
        ShowSheet(true, now: true);
        _clock.Start();
        Covering?.Invoke(true);
    }

    /// <summary>Revient d'un cran, de la chose regardée au bastion puis à toute la citadelle ; ou tout de suite à toute la citadelle.</summary>
    public async void Back(bool all = false)
    {
        if (_busy || _index < 0 || _model is not { } model)
        {
            return;
        }

        if (model.Focus >= 0 && !all)
        {
            model.Focus = -1;
            return;
        }

        int index = _index, turn = ++_turn;
        if (CitadelMotion.Enabled)
        {
            _busy = true;
            if (CitadelQuality.Moves)
            {
                await LeaveAsync(ReturnDuration, turn);
                if (turn != _turn)
                {
                    return;
                }
            }

            Covering?.Invoke(false);
            await FadeRootAsync(0, 180);
            if (turn != _turn)
            {
                return;
            }
        }
        else
        {
            Covering?.Invoke(false);
        }

        _busy = false;
        _clock.Stop();
        _index = -1;
        model.Close();
        Visibility = Visibility.Collapsed;
        EndFlight();
        Release();
        Returned?.Invoke(index);
    }

    /// <summary>Le vol à l'envers, jusqu'au cadre exact de l'accueil.</summary>
    private async Task LeaveAsync(double duration, int turn)
    {
        int index = _index;
        _clock.Stop();
        ShowSheet(false);
        Fade(Chips, 0, 160);
        Chips.IsHitTestVisible = false;
        Matrix from = _view, cover = Cover(index);
        if (_model is { } model)
        {
            model.Focus = -1; // sans mouvement propre : _busy est vrai
        }

        var ready = PrepareAsync(index, back: true);
        if (from != cover)
        {
            await RunAsync(RecoilDuration, turn, q => Place(Mix(from, cover, Ease(q))));
        }

        await ready;
        if (turn != _turn || _film is null)
        {
            return;
        }

        ShowFlight(index, 1, back: true);
        bool hidden = false;
        await RunAsync(duration, turn, q =>
        {
            Frame(index, 1 - q, back: true);
            if (!hidden && q > 0.05)
            {
                hidden = true;
                Still.Source = StillBack.Source = Veil.Source = null; // recouvertes : leur mémoire est rendue
                _stillKey = "";
            }
        }, film: true);
        Chips.Children.Clear();
    }

    private async Task PrepareAsync(int index, bool back)
    {
        string key = $"{ThemeManager.IsDay} {index}";
        if (key != _filmKey || _film is null)
        {
            _film?.Release();
            _film = null;
            _filmKey = key;
            var film = await CitadelFilm.LoadAsync(ThemeManager.IsDay, index);
            if (key != _filmKey)
            {
                return;
            }

            _film = film;
        }

        if (_film is { } ready)
        {
            await ready.ReadyAsync(back);
        }
    }

    private void ShowFlight(int index, double q, bool back)
    {
        _step = -1;
        Frame(index, q, back);
        Flight.BeginAnimation(OpacityProperty, null);
        Flight.Opacity = 1;
        Flight.Visibility = Visibility.Visible;
    }

    /// <summary>Une image du vol, au temps q (0 : l'accueil, 1 : le bastion), fondue avec la suivante.</summary>
    private void Frame(int index, double q, bool back)
    {
        if (_film is not { } film)
        {
            return;
        }

        double at = q * (film.Count - 1);
        bool blend = CitadelQuality.Level == DisplayLevel.High;
        if (!blend)
        {
            // Qualité équilibrée : les images du film, l'une après l'autre. L'écran n'est redessiné que lorsqu'il y a du nouveau.
            at = Math.Round(at);
            if ((int)at == _step)
            {
                return;
            }

            _step = (int)at;
        }

        _drawn++;
        int k = blend ? Math.Min((int)at, film.Count - 2) : (int)at;
        film.Follow(back && blend ? k + 1 : k, back);
        if (film.Nearest(k) is var ready and >= 0)
        {
            _shown = ready == k ? at : ready;
            Missed += ready == k ? 0 : 1;
            FrameA.Source = film.Frame(ready);
            FrameB.Source = blend && ready == k ? film.Frame(k + 1) : null;
            FrameB.Opacity = at - k;
        }
        else
        {
            Missed++;
        }

        // La page entière est couverte dès le premier cinquième du chemin : l'accueil, dessous, a des bords fondus.
        double way = Ease(q);
        Place(Mix(HomeFrame?.Invoke() ?? Cover(index), Cover(index), Smooth(way / 0.2)));
        Life.Follow(new ReliefCamera(Shot.Between(Relief.Home, Relief.Close(index), Ease(_shown / (film.Count - 1)))));
    }

    private void EndFlight()
    {
        Flight.BeginAnimation(OpacityProperty, null);
        Flight.Visibility = Visibility.Collapsed;
        FrameA.Source = FrameB.Source = null;
        _film?.Release();
    }

    // ------------------------------------------------------------------ L'image du bastion

    /// <summary>L'image du bastion dans l'état de son bouclier. Si deux changements se suivent de près, seul le dernier compte.</summary>
    private async Task ShowStillAsync(bool fade, bool now = false)
    {
        if (_home is not { } home || _index < 0 || home.Scene.Length < Relief.Count)
        {
            return;
        }

        int index = _index;
        char state = home.Scene[index];
        bool dim = home.Scene.EndsWith('-'), day = ThemeManager.IsDay;
        int width = CitadelQuality.CloseWidth;
        string key = $"{day} {index} {state} {dim} {width}";
        Life.Dim = dim;
        Life.ForgeLit = home.Scene[CitadelLife.Forge] != CitadelPicture.Off;
        FlightVeil.Visibility = dim ? Visibility.Visible : Visibility.Collapsed;
        if (key == _stillKey)
        {
            return;
        }

        _stillKey = key;
        int turn = ++_stillTurn;
        (BitmapSource?, BitmapSource?) Read() =>
            (CitadelFilm.Still(day, index, state, width), dim && state != CitadelPicture.Off ? CitadelFilm.Still(day, index, CitadelPicture.Off, width) : null);
        var (picture, veil) = now ? Read() : await Task.Run(Read);
        if (turn != _stillTurn || index != _index)
        {
            return;
        }

        Still.BeginAnimation(OpacityProperty, null);
        StillBack.Source = fade ? Still.Source : null;
        Still.Source = picture;
        Veil.Source = veil;
        if (fade)
        {
            var show = new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(400)) { FillBehavior = FillBehavior.Stop };
            show.Completed += (_, _) =>
            {
                if (turn == _stillTurn)
                {
                    StillBack.Source = null; // une seule image en mémoire
                }
            };
            Still.BeginAnimation(OpacityProperty, show);
        }
    }

    // ------------------------------------------------------------------ Une chose de tout près

    private async Task ZoomAsync()
    {
        if (_model is not { } model)
        {
            return;
        }

        int index = _index, turn = ++_turn;
        var item = model.Focused;
        Matrix from = _view, to = item is null ? Cover(index) : CoverItem(index, item);
        if (item is not null)
        {
            Chips.IsHitTestVisible = false;
            Fade(Chips, 0, CitadelMotion.Enabled ? 160 : 0);
        }

        _ = Dispatcher.BeginInvoke(DispatcherPriority.Input, () =>
        {
            if (turn == _turn)
            {
                (item is null ? BackButton : Zoomed).Focus(); // l'un des deux vient d'apparaître
            }
        });
        if (CitadelMotion.Enabled)
        {
            RenderOptions.SetBitmapScalingMode(Still, BitmapScalingMode.Linear); // pendant le mouvement, la carte graphique suffit
            await RunAsync(ZoomDuration, turn, q => Place(Mix(from, to, Ease(q))));
            RenderOptions.SetBitmapScalingMode(Still, BitmapScalingMode.HighQuality);
            if (turn != _turn)
            {
                return;
            }
        }

        Place(to);
        if (item is null)
        {
            PlaceChips(fade: true);
        }
    }

    /// <summary>Fenêtre redimensionnée : tout se replace d'un coup.</summary>
    private void Settle()
    {
        if (_index < 0 || _busy || ActualWidth < 1 || _model is not { } model)
        {
            return;
        }

        _turn++;
        Place(model.Focused is { } item ? CoverItem(_index, item) : Cover(_index));
        if (model.Focused is null)
        {
            PlaceChips(fade: false);
        }
    }

    // ------------------------------------------------------------------ Les étiquettes

    private void PlaceChips(bool fade)
    {
        Chips.Children.Clear();
        Chips.IsHitTestVisible = true;
        if (_model is not { } model || _index < 0)
        {
            return;
        }

        double spread = Math.Clamp(_view.M11, 0.72, 1.35), right = ActualWidth - SheetSpace - EdgeMargin;
        foreach (var item in model.Items)
        {
            var at = _view.Transform(Where(_index, item));
            var chip = new Button { Style = (Style)Resources["Chip"], DataContext = item };
            chip.SetBinding(System.Windows.Automation.AutomationProperties.NameProperty, nameof(CloseUpItem.FullName));
            chip.Click += OnItem;
            var line = new Line { X1 = at.X, Y1 = at.Y, StrokeThickness = 1, Opacity = 0.75, IsHitTestVisible = false };
            var dot = new Ellipse { Width = 7, Height = 7, IsHitTestVisible = false };
            var ring = new Ellipse { Width = 16, Height = 16, StrokeThickness = 1, Opacity = 0.6, IsHitTestVisible = false };
            line.SetResourceReference(Shape.StrokeProperty, "TextBrush");
            ring.SetResourceReference(Shape.StrokeProperty, "TextBrush");
            dot.SetResourceReference(Shape.FillProperty, "TextBrush");
            foreach (var mark in new[] { ring, dot })
            {
                Canvas.SetLeft(mark, at.X - mark.Width / 2);
                Canvas.SetTop(mark, at.Y - mark.Height / 2);
            }

            void Lay()
            {
                chip.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                var size = chip.DesiredSize;
                double half = size.Width / 2, x = Math.Clamp(at.X + item.Spot.Label.X * spread, EdgeMargin + half, Math.Max(EdgeMargin + half, right - half));
                double y = Math.Max(64 + size.Height, at.Y + item.Spot.Label.Y * spread);
                Canvas.SetLeft(chip, Math.Round(x - half));
                Canvas.SetTop(chip, Math.Round(y - size.Height));
                (line.X2, line.Y2) = (Math.Round(x), Math.Round(y));
            }

            chip.SizeChanged += (_, _) => Lay(); // « aucun » devient « 1 à décider »
            Chips.Children.Add(line);
            Chips.Children.Add(ring);
            Chips.Children.Add(dot);
            Chips.Children.Add(chip);
            Lay();
        }

        Chips.BeginAnimation(OpacityProperty, null);
        Chips.Opacity = 1;
        if (fade && CitadelMotion.Enabled)
        {
            Chips.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(250)));
        }
    }

    // ------------------------------------------------------------------ Mouvements

    /// <summary>Un mouvement de cette durée, une étape par image de l'écran. S'arrête net si un autre a commencé.</summary>
    /// <param name="film">Les images d'un vol. En qualité équilibrée, elles ont leur propre horloge : suivre l'écran le ferait redessiner
    /// à chaque rafraîchissement, même sans rien de nouveau à montrer.</param>
    private Task RunAsync(double milliseconds, int turn, Action<double> step, bool film = false)
    {
        var done = new TaskCompletionSource();
        var clock = Stopwatch.StartNew();
        var last = TimeSpan.MinValue;
        DispatcherTimer? timer = null;
        _paints = 0;
        void Tick(object? sender, EventArgs e)
        {
            if (e is RenderingEventArgs { RenderingTime: var time } && time != last)
            {
                last = time; // Windows peut annoncer plusieurs fois la même image
                _paints++;
            }

            double q = Math.Min(1, clock.Elapsed.TotalMilliseconds / milliseconds);
            if (turn == _turn)
            {
                step(q);
            }

            if (q >= 1 || turn != _turn)
            {
                CompositionTarget.Rendering -= Tick;
                timer?.Stop();
                done.TrySetResult();
            }
        }

        if (film && CitadelQuality.Level != DisplayLevel.High)
        {
            timer = new DispatcherTimer(DispatcherPriority.Render) { Interval = TimeSpan.FromMilliseconds(16) };
            timer.Tick += Tick;
            timer.Start();
        }
        else
        {
            CompositionTarget.Rendering += Tick;
        }

        return done.Task;
    }

    private static void Fade(UIElement element, double to, double milliseconds, Action? then = null)
    {
        var fade = new DoubleAnimation(to, TimeSpan.FromMilliseconds(milliseconds));
        if (then is not null)
        {
            fade.Completed += (_, _) => then();
        }

        element.BeginAnimation(OpacityProperty, fade);
    }

    private void ShowSheet(bool show, bool now = false)
    {
        Sheet.IsHitTestVisible = BackButton.IsHitTestVisible = show;
        foreach (var element in new UIElement[] { Sheet, BackButton })
        {
            if (now)
            {
                element.BeginAnimation(OpacityProperty, null);
                element.Opacity = show ? 1 : 0;
            }
            else
            {
                Fade(element, show ? 1 : 0, 250);
            }
        }

        if (show && !now)
        {
            SheetSlide.BeginAnimation(TranslateTransform.XProperty,
                new DoubleAnimation(24, 0, TimeSpan.FromMilliseconds(350)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } });
        }
    }

    // ------------------------------------------------------------------ Souris et clavier

    private void OnBack(object sender, RoutedEventArgs e) => Back(all: true);

    private void OnOverview(object sender, RoutedEventArgs e) => Back();

    private void OnItem(object sender, RoutedEventArgs e)
    {
        if (!_busy && sender is FrameworkElement { DataContext: CloseUpItem item } && _model is { } model)
        {
            model.Focus = item.Index;
        }
    }

    private void OnPrevious(object sender, RoutedEventArgs e) => Step(-1);

    private void OnNext(object sender, RoutedEventArgs e) => Step(1);

    private void Step(int way)
    {
        if (_model is { IsOpen: true } model)
        {
            Open(way < 0 ? model.PreviousIndex : model.NextIndex);
        }
    }

    private void OnKey(object sender, KeyEventArgs e)
    {
        switch (e.Key)
        {
            case Key.Escape:
                Back();
                break;
            case Key.Left:
                Step(-1);
                break;
            case Key.Right:
                Step(1);
                break;
            default:
                return;
        }

        e.Handled = true;
    }
}
