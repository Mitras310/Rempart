using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Windows;

namespace Rempart.UI.Infrastructure;

/// <summary>Un point de vue sur la citadelle : celui qui a servi à calculer les images.</summary>
public sealed record Shot(double Azimuth, double Elevation, double Distance, double AtX, double AtY, double AtZ, double ShiftX, double ShiftY)
{
    /// <summary>Entre deux points de vue : la distance en proportion, le reste en ligne droite (comme dans les vols calculés).</summary>
    public static Shot Between(Shot a, Shot b, double t)
    {
        static double Mix(double x, double y, double t) => x + (y - x) * t;
        return new Shot(Mix(a.Azimuth, b.Azimuth, t), Mix(a.Elevation, b.Elevation, t), Math.Pow(a.Distance, 1 - t) * Math.Pow(b.Distance, t),
            Mix(a.AtX, b.AtX, t), Mix(a.AtY, b.AtY, t), Mix(a.AtZ, b.AtZ, t), Mix(a.ShiftX, b.ShiftX, t), Mix(a.ShiftY, b.ShiftY, t));
    }

    /// <summary>Le sujet de la vue, dans le cadre de l'image.</summary>
    public Point Subject => new(Relief.Width / 2 - ShiftX * Relief.Height, Relief.Height / 2 + ShiftY * Relief.Height);
}

/// <summary>La position d'un point de la citadelle dans l'image, et la taille d'une unité de relief à cet endroit.</summary>
public readonly record struct Seen(double X, double Y, double Size)
{
    public Point Point => new(X, Y);
}

/// <summary>Projette le relief dans l'image, exactement comme le rendu : étiquettes, patrouilles et fumée tombent au bon endroit.</summary>
public sealed class ReliefCamera
{
    private readonly double _eyeX, _eyeY, _eyeZ, _xx, _xy, _yx, _yy, _yz, _zx, _zy, _zz, _shiftX, _shiftY;

    public ReliefCamera(Shot shot)
    {
        double a = shot.Azimuth * Math.PI / 180, e = shot.Elevation * Math.PI / 180;
        double dx = Math.Cos(e) * Math.Cos(a), dy = Math.Cos(e) * Math.Sin(a), dz = Math.Sin(e);
        (_eyeX, _eyeY, _eyeZ) = (shot.AtX + dx * shot.Distance, shot.AtY + dy * shot.Distance, shot.AtZ + dz * shot.Distance);
        (_zx, _zy, _zz) = (-dx, -dy, -dz);
        (_xx, _xy) = (-Math.Sin(a), Math.Cos(a));
        (_yx, _yy, _yz) = (-_zz * _xy, _zz * _xx, _zx * _xy - _zy * _xx);
        if (_yz < 0)
        {
            (_yx, _yy, _yz) = (-_yx, -_yy, -_yz);
        }

        (_shiftX, _shiftY) = (shot.ShiftX, shot.ShiftY);
    }

    public Seen See(double x, double y, double z)
    {
        double rx = x - _eyeX, ry = y - _eyeY, rz = z - _eyeZ;
        double depth = rx * _zx + ry * _zy + rz * _zz;
        return new Seen(
            ((rx * _xx + ry * _xy) / depth * Relief.Focal - _shiftX) * Relief.Height + Relief.Width / 2,
            Relief.Height / 2 - ((rx * _yx + ry * _yy + rz * _yz) / depth * Relief.Focal - _shiftY) * Relief.Height,
            Relief.Focal * Relief.Height / depth);
    }
}

/// <summary>
/// Ce que l'interface sait du relief (Assets\Citadelle\relief.json, écrit en même temps que les images) : les points de vue,
/// le contour des bastions, le chemin de ronde, les lanternes, et ce qu'on en voit depuis chaque point de vue.
/// </summary>
public static class Relief
{
    /// <summary>Cadre logique d'une vue. L'accueil n'en garde que le haut : le bas est vide.</summary>
    public const double Width = 1200, Height = 900;

    public const int Keep = 6, Count = 7;

    private static readonly Lazy<Data> Loaded = new(Load);

    internal static double Focal => Loaded.Value.Focal;

    public static Shot Home => Loaded.Value.Home;
    public static ReliefCamera HomeCamera => Loaded.Value.HomeCamera;
    public static Shot Close(int bastion) => Loaded.Value.Close[bastion];

    /// <summary>Chemin de ronde : des points à intervalle régulier, en boucle.</summary>
    public static IReadOnlyList<(double X, double Y, double Z)> Walk => Loaded.Value.Walk;
    public static IReadOnlyList<(double X, double Y, double Z)> Lamps => Loaded.Value.Lamps;

    /// <param name="view">Le bastion vu de près, ou -1 pour l'accueil.</param>
    public static bool[] WalkSeen(int view) => Loaded.Value.WalkSeen[view + 1];

    public static bool[] LampSeen(int view) => Loaded.Value.LampSeen[view + 1];

    /// <summary>Un point dans le repère d'un bastion : le long de la gorge, vers la pointe, hauteur. Le donjon garde le repère général.</summary>
    public static (double X, double Y, double Z) Spot(int bastion, double along, double outward, double height)
    {
        if (bastion == Keep)
        {
            return (along, outward, height);
        }

        double a = bastion * Math.PI / 3, r = Loaded.Value.Radius + outward;
        return (r * Math.Cos(a) - along * Math.Sin(a), r * Math.Sin(a) + along * Math.Cos(a), height);
    }

    /// <summary>Le haut des murs d'un bastion (ou la place du donjon) dans l'image de l'accueil.</summary>
    public static Point[] Rim(int bastion) => bastion == Keep ? Ring(0.115, 0.0335) : At(Loaded.Value.Rims[bastion], 0.1045);

    /// <summary>Toute la surface d'un bastion dans l'image de l'accueil, murs compris : c'est là qu'on clique.</summary>
    public static Point[] Body(int bastion)
    {
        var points = new List<Point>(Rim(bastion));
        points.AddRange(bastion == Keep ? Ring(0.06, 0.16) : At(Loaded.Value.Rims[bastion], -0.06));
        return Hull(points);
    }

    /// <summary>La part de l'image de l'accueil qui revient à un bastion, jusqu'à la campagne.</summary>
    public static Point[] Wedge(int bastion)
    {
        var points = new List<Point>();
        for (int k = -30; k <= 30; k += 10)
        {
            points.Add(Polar(1.5, bastion * 60 + k, 0));
        }

        for (int k = 30; k >= -30; k -= 20)
        {
            points.Add(Polar(0.36, bastion * 60 + k, 0));
        }

        return points.ToArray();
    }

    private static Point Polar(double radius, double degrees, double height) =>
        HomeCamera.See(radius * Math.Cos(degrees * Math.PI / 180), radius * Math.Sin(degrees * Math.PI / 180), height).Point;

    private static Point[] Ring(double radius, double height)
    {
        var points = new Point[6];
        for (int k = 0; k < 6; k++)
        {
            points[k] = Polar(radius, k * 60, height);
        }

        return points;
    }

    private static Point[] At((double X, double Y)[] line, double height) => Array.ConvertAll(line, p => HomeCamera.See(p.X, p.Y, height).Point);

    private static Point[] Hull(List<Point> points)
    {
        points.Sort((a, b) => a.X != b.X ? a.X.CompareTo(b.X) : a.Y.CompareTo(b.Y));
        var hull = new List<Point>();
        foreach (int way in new[] { 1, -1 })
        {
            int start = hull.Count;
            for (int i = way > 0 ? 0 : points.Count - 1; i >= 0 && i < points.Count; i += way)
            {
                while (hull.Count > start + 1 && Vector.CrossProduct(hull[^1] - hull[^2], points[i] - hull[^2]) <= 0)
                {
                    hull.RemoveAt(hull.Count - 1);
                }

                hull.Add(points[i]);
            }

            hull.RemoveAt(hull.Count - 1);
        }

        return hull.ToArray();
    }

    // ------------------------------------------------------------------ Lecture

    private sealed class Data
    {
        public double Focal, Radius;
        public Shot Home = null!;
        public ReliefCamera HomeCamera => _homeCamera ??= new ReliefCamera(Home);
        public Shot[] Close = null!;
        public (double X, double Y)[][] Rims = null!;
        public (double X, double Y, double Z)[] Walk = null!, Lamps = null!;
        public bool[][] WalkSeen = null!, LampSeen = null!;
        private ReliefCamera? _homeCamera;
    }

    private static Data Load()
    {
        using var stream = Application.GetResourceStream(new Uri("/Rempart;component/Assets/Citadelle/relief.json", UriKind.Relative)).Stream;
        using var json = JsonDocument.Parse(stream);
        var root = json.RootElement;
        return new Data
        {
            Focal = 0.5 / Math.Tan(root.GetProperty("fov").GetDouble() * Math.PI / 360),
            Radius = root.GetProperty("c0").GetDouble(),
            Home = ReadShot(root.GetProperty("home")),
            Close = Each(root.GetProperty("close"), ReadShot),
            Rims = Each(root.GetProperty("rims"), line => Each(line, p => (p[0].GetDouble(), p[1].GetDouble()))),
            Walk = Each(root.GetProperty("walk"), p => (p[0].GetDouble(), p[1].GetDouble(), p[2].GetDouble())),
            Lamps = Each(root.GetProperty("lamps"), p => (p[0].GetDouble(), p[1].GetDouble(), p[2].GetDouble())),
            WalkSeen = ReadSeen(root.GetProperty("walkSeen")),
            LampSeen = ReadSeen(root.GetProperty("lampSeen"))
        };
    }

    private static Shot ReadShot(JsonElement e)
    {
        var (at, shift) = (e.GetProperty("at"), e.GetProperty("shift"));
        return new Shot(e.GetProperty("az").GetDouble(), e.GetProperty("el").GetDouble(), e.GetProperty("dist").GetDouble(),
            at[0].GetDouble(), at[1].GetDouble(), at[2].GetDouble(), shift[0].GetDouble(), shift[1].GetDouble());
    }

    private static T[] Each<T>(JsonElement array, Func<JsonElement, T> read)
    {
        var items = new T[array.GetArrayLength()];
        int i = 0;
        foreach (var e in array.EnumerateArray())
        {
            items[i++] = read(e);
        }

        return items;
    }

    private static bool[][] ReadSeen(JsonElement views)
    {
        var seen = new bool[Count + 1][];
        for (int view = 0; view <= Count; view++)
        {
            string flags = views.GetProperty(view == 0 ? "h" : (view - 1).ToString(System.Globalization.CultureInfo.InvariantCulture)).GetString() ?? "";
            seen[view] = Array.ConvertAll(flags.ToCharArray(), c => c == '1');
        }

        return seen;
    }
}
