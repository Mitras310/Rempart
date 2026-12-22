using System;
using System.Diagnostics;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Rempart.Core.Engine.Adapting;
using Rempart.UI.Infrastructure;
using Rempart.UI.Services;

namespace Rempart.UI.Views;

/// <summary>
/// Ce qui vit dans la citadelle, posé sur l'image : les sentinelles sur le chemin de ronde, les lanternes qui vacillent, la fumée
/// de la forge (tant que le contrôle des processus travaille) et le drapeau du donjon.
/// Dessiné 25 fois par seconde de près, 15 de loin (moins en qualité équilibrée, une seule fois en qualité légère), et seulement quand la
/// fenêtre est au premier plan : réduite ou cachée, la citadelle ne coûte rien.
/// </summary>
public sealed class CitadelLife : FrameworkElement
{
    private const int Guards = 12, Levels = 20, Puffs = 14, FlagColumns = 16;
    internal const int Forge = 3; // le bastion des processus
    private static readonly Color Flame = Color.FromRgb(255, 170, 88);
    private static readonly ImageSource[] Glow = Sprites(Flame, 0.95, 0.10, 0.50, 0.35, 0.13);
    private static readonly ImageSource[] NightSmoke = Sprites(Color.FromRgb(128, 138, 165), 0.5, 0.5, 0.22, 0.8, 0.06);
    private static readonly ImageSource[] DaySmoke = Sprites(Color.FromRgb(246, 244, 240), 0.62, 0.5, 0.28, 0.8, 0.08);

    /// <summary>Temps de la citadelle, commun à l'accueil et aux vues rapprochées : les sentinelles ne sautent pas d'une vue à l'autre.</summary>
    private static double _time;

    /// <summary>Temps entre deux dessins. De loin, les pas sont plus petits que les points de l'écran : inutile d'aller plus vite.</summary>
    private static TimeSpan Pause(int view) => TimeSpan.FromMilliseconds(CitadelQuality.Level == DisplayLevel.High ? view < 0 ? 66 : 40 : view < 0 ? 100 : 66);

    private readonly DrawingVisual _drawing = new();
    private readonly DrawingVisual _lamps = new();
    private readonly DispatcherTimer _timer;
    private readonly double[] _shown = new double[Guards];
    private readonly Stopwatch _since = new();
    private ReliefCamera? _camera;
    private Window? _window;
    private int _view = -1;
    private bool _moving, _lit;
    private int _beat;

    public CitadelLife()
    {
        IsHitTestVisible = false;
        AddVisualChild(_lamps);
        AddVisualChild(_drawing);
        _timer = new DispatcherTimer(DispatcherPriority.Render) { Interval = TimeSpan.FromMilliseconds(40) };
        _timer.Tick += (_, _) => Draw();
        Loaded += (_, _) =>
        {
            _window = Window.GetWindow(this);
            if (_window is { } w)
            {
                w.StateChanged += OnWindowChanged;
                w.Activated += OnWindowChanged;
                w.Deactivated += OnWindowChanged;
            }

            CitadelMotion.Changed += Refresh;
            CitadelQuality.Changed += OnQualityChanged;
            Refresh();
        };
        Unloaded += (_, _) =>
        {
            if (_window is { } w)
            {
                w.StateChanged -= OnWindowChanged;
                w.Activated -= OnWindowChanged;
                w.Deactivated -= OnWindowChanged;
            }

            _window = null;
            CitadelMotion.Changed -= Refresh;
            CitadelQuality.Changed -= OnQualityChanged;
            Refresh();
        };
        IsVisibleChanged += (_, _) => Refresh();
    }

    /// <summary>Pour l'outil de capture : la garnison vit même si la fenêtre n'est pas au premier plan.</summary>
    internal static bool AlwaysLive { get; set; }

    internal bool IsLive => _timer.IsEnabled;

    /// <summary>La forge fume : le contrôle des processus est allumé.</summary>
    public bool ForgeLit { get; set; } = true;

    /// <summary>Surveillance seule : les lanternes sont en veilleuse.</summary>
    public bool Dim { get; set; }

    protected override int VisualChildrenCount => 2;

    protected override Visual GetVisualChild(int index) => index == 0 ? _lamps : _drawing;

    /// <summary>Le point de vue de l'image affichée (-1 : l'accueil).</summary>
    public void Settle(ReliefCamera camera, int view)
    {
        (_camera, _view, _moving, _lit) = (camera, view, false, false);
        _timer.Interval = Pause(view);
        if (!CitadelQuality.Moves)
        {
            // Sans mouvement : les sentinelles sont déjà à leur poste.
            var seen = Relief.WalkSeen(view);
            for (int i = 0; i < Guards; i++)
            {
                _shown[i] = seen[(int)Place(i)] ? 1 : 0;
            }
        }

        Draw();
    }

    /// <summary>Pendant un vol : la caméra du moment. Les lanternes et les sentinelles s'effacent, la fumée et le drapeau suivent.</summary>
    public void Follow(ReliefCamera camera)
    {
        (_camera, _moving) = (camera, true);
        Draw();
    }

    private void OnWindowChanged(object? sender, EventArgs e) => Refresh();

    private void OnQualityChanged()
    {
        if (_camera is { } camera && !_moving)
        {
            Settle(camera, _view);
        }

        Refresh();
    }

    public void Refresh()
    {
        // En qualité légère (PC modeste, pas de carte graphique), la garnison reste à son poste : la dessiner userait le processeur.
        bool wanted = CitadelQuality.Moves && IsVisible && _window is { WindowState: not WindowState.Minimized } w && (w.IsActive || AlwaysLive);
        if (wanted == _timer.IsEnabled)
        {
            return;
        }

        if (wanted)
        {
            _since.Restart();
            _timer.Start();
        }
        else
        {
            _timer.Stop();
            _since.Reset();
        }
    }

    // ------------------------------------------------------------------ Dessin

    private static double Place(int guard)
    {
        int count = Relief.Walk.Count;
        double start = guard * 60 + guard * 37 % 23, speed = (guard % 4 == 3 ? -1 : 1) * (1.5 + guard * 7 % 5 * 0.12);
        double at = (start + speed * _time) % count;
        return at < 0 ? at + count : at;
    }

    private void Draw()
    {
        if (_camera is not { } camera)
        {
            return;
        }

        double step = _since.IsRunning ? Math.Min(0.1, _since.Elapsed.TotalSeconds) : 0;
        if (_since.IsRunning)
        {
            _since.Restart();
            _time += step;
        }

        bool day = ThemeManager.IsDay;
        if (day || _moving)
        {
            if (_lit)
            {
                _lamps.RenderOpen().Close();
                _lit = false;
            }
        }
        else if (!_lit || ++_beat % 2 == 0)
        {
            using var lamps = _lamps.RenderOpen(); // une fois sur deux : une flamme vacille moins vite qu'un homme ne marche
            DrawLamps(lamps, camera);
            _lit = true;
        }

        using var dc = _drawing.RenderOpen();
        DrawGuards(dc, camera, step, day);
        if (ForgeLit)
        {
            DrawSmoke(dc, camera, day);
        }

        DrawFlag(dc, camera, day);
    }

    private void DrawLamps(DrawingContext dc, ReliefCamera camera)
    {
        var seen = Relief.LampSeen(_view);
        var lamps = Relief.Lamps;
        for (int k = 0; k < lamps.Count; k++)
        {
            if (seen[k] && camera.See(lamps[k].X, lamps[k].Y, lamps[k].Z) is var at && Inside(at))
            {
                double flicker = 0.5 + 0.25 * Math.Sin(_time * 5.1 + k * 12.9) + 0.25 * Math.Sin(_time * 8.3 + k * 4.7);
                Dot(dc, Glow, at.X, at.Y, at.Size * 0.022, (0.12 + 0.22 * flicker) * (Dim ? 0.4 : 1));
            }
        }
    }

    private void DrawGuards(DrawingContext dc, ReliefCamera camera, double step, bool day)
    {
        var walk = Relief.Walk;
        var seen = Relief.WalkSeen(_view);
        var cloth = day ? DayCloth : NightCloth;
        for (int i = 0; i < Guards; i++)
        {
            double place = Place(i);
            int k = (int)place;
            _shown[i] += ((!_moving && seen[k] ? 1 : 0) - _shown[i]) * Math.Min(1, step * 6);
            if (_shown[i] < 0.02)
            {
                continue;
            }

            var (a, b) = (walk[k], walk[(k + 1) % walk.Count]);
            double f = place - k, x = a.X + (b.X - a.X) * f, y = a.Y + (b.Y - a.Y) * f, z = a.Z + (b.Z - a.Z) * f;
            var head = camera.See(x, y, z);
            if (!Inside(head))
            {
                continue;
            }

            var foot = camera.See(x, y, z - 0.010);
            double tall = foot.Y - head.Y, wide = Math.Max(1, head.Size * 0.0022), bob = Math.Abs(Math.Sin(_time * 5 + i * 1.9)) * tall * 0.05;
            bool fading = _shown[i] < 0.98;
            if (fading)
            {
                dc.PushOpacity(_shown[i]);
            }

            dc.DrawRoundedRectangle(cloth, null, new Rect(head.X - wide * 0.8, head.Y - bob - wide * 0.8, wide * 1.6, tall + wide * 0.6 + bob), wide * 0.8, wide * 0.8);
            if (day)
            {
                dc.DrawEllipse(DayFace, null, new Point(head.X + wide, head.Y + tall * 0.3), wide * 0.7, wide * 0.7);
            }

            if (fading)
            {
                dc.Pop();
            }

            if (!day)
            {
                Dot(dc, Glow, head.X + wide, head.Y + tall * 0.25, Math.Max(6, head.Size * 0.024), _shown[i]);
            }
        }
    }

    private static void DrawSmoke(DrawingContext dc, ReliefCamera camera, bool day)
    {
        foreach (double chimney in new[] { -0.030, 0.030 })
        {
            for (int k = 0; k < Puffs; k++)
            {
                double age = (_time * 0.085 + (double)k / Puffs + (chimney > 0 ? 0.03 : 0)) % 1;
                double sway = 0.010 * Math.Sin(age * 7 + k * 1.7 + _time * 0.6) * age;
                var top = Relief.Spot(Forge, chimney, 0.006, 0.150 + 0.125 * age);
                var at = camera.See(top.X + 0.075 * Math.Pow(age, 1.5) + sway, top.Y + 0.030 * Math.Pow(age, 1.4) + sway, top.Z);
                if (!Inside(at))
                {
                    continue;
                }

                Dot(dc, day ? DaySmoke : NightSmoke, at.X, at.Y, at.Size * (0.007 + 0.026 * age), Math.Min(1, age * 9) * Math.Pow(1 - age, 1.4) * (day ? 0.80 : 0.68));
                if (!day && age < 0.12)
                {
                    Dot(dc, Glow, at.X, at.Y, at.Size * 0.016, (0.12 - age) * 2.2);
                }
            }
        }
    }

    private static void DrawFlag(DrawingContext dc, ReliefCamera camera, bool day)
    {
        const double length = 0.070, tall = 0.030;
        var mast = camera.See(0, 0, 0.2045);
        if (!Inside(mast))
        {
            return;
        }

        int columns = mast.Size < 400 ? 5 : FlagColumns; // au loin, quelques plis suffisent
        Point Cloth(int k, double down)
        {
            double x = (double)k / columns, fold = Math.Sin(x * 6.5 - _time * 3.2) * 0.0075 * x;
            return camera.See(0.94 * length * x + 0.34 * fold, 0.34 * length * x - 0.94 * fold,
                0.2045 - down * tall + Math.Sin(x * 4 - _time * 2.1) * 0.0028 * x - 0.004 * x * x).Point;
        }

        // Une seule toile, éclairée d'un pli à l'autre.
        var folds = new GradientStopCollection(columns + 1);
        var (r, g, b) = day ? (247, 243, 234) : (196, 180, 152);
        for (int k = 0; k <= columns; k++)
        {
            double light = 0.80 + 0.20 * Math.Cos((double)k / columns * 6.5 - _time * 3.2);
            folds.Add(new GradientStop(Color.FromRgb((byte)(r * light), (byte)(g * light), (byte)(b * light)), (double)k / columns));
        }

        var cloth = new StreamGeometry();
        using (var c = cloth.Open())
        {
            c.BeginFigure(Cloth(0, 0), true, true);
            for (int k = 1; k <= columns; k++)
            {
                c.LineTo(Cloth(k, 0), false, true);
            }

            for (int k = columns; k >= 0; k--)
            {
                c.LineTo(Cloth(k, 1), false, true);
            }
        }

        cloth.Freeze();
        var brush = new LinearGradientBrush(folds, new Point(0, 0.5), new Point(1, 0.5));
        brush.Freeze();
        dc.DrawGeometry(brush, null, cloth);
    }

    private static bool Inside(Seen p) => p.X > -40 && p.X < Relief.Width + 40 && p.Y > -40 && p.Y < Relief.Height + 40;

    private static void Dot(DrawingContext dc, ImageSource[] sprite, double x, double y, double radius, double opacity)
    {
        int level = (int)Math.Round(Math.Clamp(opacity, 0, 1) * Levels);
        if (level > 0)
        {
            dc.DrawImage(sprite[level - 1], new Rect(x - radius, y - radius, radius * 2, radius * 2));
        }
    }

    // ------------------------------------------------------------------ Petites images prêtes à poser

    private static readonly Brush NightCloth = Solid(0x10, 0x14, 0x1E), DayCloth = Solid(0x26, 0x30, 0x4A), DayFace = Solid(0xF3, 0xE3, 0xBE);

    private static Brush Solid(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }

    /// <summary>Un halo rond, du centre vers le bord, en vingt transparences : les poser ne demande aucun calque à la carte graphique.</summary>
    private static ImageSource[] Sprites(Color color, double center, double r1, double a1, double r2, double a2)
    {
        const int size = 64;
        var images = new ImageSource[Levels];
        for (int level = 1; level <= Levels; level++)
        {
            var pixels = new byte[size * size * 4];
            for (int y = 0; y < size; y++)
            {
                for (int x = 0; x < size; x++)
                {
                    double r = Math.Sqrt((x - 31.5) * (x - 31.5) + (y - 31.5) * (y - 31.5)) / 32;
                    double alpha = r >= 1 ? 0 : r < r1 ? center + (a1 - center) * r / r1 : r < r2 ? a1 + (a2 - a1) * (r - r1) / (r2 - r1) : a2 * (1 - (r - r2) / (1 - r2));
                    alpha *= (double)level / Levels;
                    int at = (y * size + x) * 4;
                    pixels[at] = (byte)(color.B * alpha + 0.5);
                    pixels[at + 1] = (byte)(color.G * alpha + 0.5);
                    pixels[at + 2] = (byte)(color.R * alpha + 0.5);
                    pixels[at + 3] = (byte)(255 * alpha + 0.5);
                }
            }

            var image = BitmapSource.Create(size, size, 96, 96, PixelFormats.Pbgra32, null, pixels, size * 4);
            image.Freeze();
            images[level - 1] = image;
        }

        return images;
    }
}
