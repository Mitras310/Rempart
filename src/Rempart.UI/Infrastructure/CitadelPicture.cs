using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace Rempart.UI.Infrastructure;

/// <summary>
/// La citadelle de l'accueil. Quatre vues du même modèle existent (Assets\Citadelle) : tout va bien, à décider, attaque, éteint
/// (et une cinquième, plus claire, pour le bastion survolé).
/// Une vue unique est composée ici en prenant pour chaque bastion celle de son état : la lumière de chaque bastion dit
/// vraiment ce que fait son bouclier. Le point de vue est celui du rendu, ce qui permet aussi de placer les étiquettes.
/// </summary>
public static class CitadelPicture
{
    /// <summary>Cadre logique des images (elles ont le double de pixels) et pied du donjon dans ce cadre.</summary>
    public const double FrameWidth = 1200, FrameHeight = 702, CenterX = 600, CenterY = 372;

    /// <summary>États possibles, dans l'ordre des lettres d'une composition : six bastions, puis le donjon.</summary>
    public const char On = 'o', Ask = 'a', Attack = 'r', Off = 'x', Bright = 's';

    /// <summary>Place du donjon dans le cadre : une ellipse, pleine jusqu'à <see cref="KeepCore"/>, fondue ensuite.</summary>
    public const double KeepY = 346, KeepWidth = 66, KeepHeight = 74, KeepCore = 0.62;

    private const int Bastions = 6;
    private const double Distance = 5.9;
    private static readonly double Cos = Math.Cos(31 * Math.PI / 180), Sin = Math.Sin(31 * Math.PI / 180);
    private static readonly double Focal = 0.5 * 900 / (FrameHeight * Math.Tan(12 * Math.PI / 180));
    private const double ShiftY = (CenterY - FrameHeight / 2) / FrameHeight;

    /// <summary>Position, dans le cadre, d'un point de la citadelle : bastion (60° chacun), distance au centre, hauteur.</summary>
    public static Point Project(double bastion, double radius, double height)
    {
        double a = bastion * Math.PI / 3, x = radius * Math.Cos(a), y = radius * Math.Sin(a) + Distance * Cos, z = height - Distance * Sin;
        double depth = y * Cos - z * Sin;
        double sx = x / depth, sy = (y * Sin + z * Cos) / depth;
        return new Point(FrameWidth / 2 + sx * Focal * FrameHeight, FrameHeight / 2 - (sy * Focal - ShiftY) * FrameHeight);
    }

    /// <summary>Compose la vue hors du fil de l'interface.</summary>
    /// <param name="states">Sept lettres : bastions 0 à 5, donjon.</param>
    /// <param name="dim">Surveillance seule : la citadelle est en veilleuse.</param>
    /// <param name="width">Largeur voulue en pixels de l'écran (2 400 au plus).</param>
    public static Task<BitmapSource> ComposeAsync(bool day, string states, bool dim, int width, Color page)
    {
        // Les flux des ressources s'ouvrent sur le fil de l'interface ; le décodage et le mélange, non.
        var streams = Streams(day, states, dim);
        return Task.Run(() => Compose(streams, states, dim, width, page));
    }

    public static BitmapSource Compose(bool day, string states, bool dim, int width, Color page) => Compose(Streams(day, states, dim), states, dim, width, page);

    private static Dictionary<char, Stream> Streams(bool day, string states, bool dim) =>
        (dim ? states + Off : states).Distinct().ToDictionary(c => c,
            c => Application.GetResourceStream(new Uri($"/Rempart;component/Assets/Citadelle/{(day ? "jour" : "nuit")}-{c}.jpg", UriKind.Relative)).Stream);

    private static BitmapSource Compose(Dictionary<char, Stream> streams, string states, bool dim, int width, Color page)
    {
        width = Math.Clamp(width, 64, (int)FrameWidth * 2);
        int height = 0;
        var pictures = new Dictionary<char, int[]>();
        foreach (var (letter, stream) in streams)
        {
            using (stream)
            {
                var image = new BitmapImage();
                image.BeginInit();
                image.CacheOption = BitmapCacheOption.OnLoad;
                image.CreateOptions = BitmapCreateOptions.IgnoreColorProfile;
                image.DecodePixelWidth = width;
                image.StreamSource = stream;
                image.EndInit();
                var flat = new FormatConvertedBitmap(image, PixelFormats.Bgr32, null, 0);
                height = flat.PixelHeight;
                var pixels = new int[width * height];
                flat.CopyPixels(pixels, width * 4, 0);
                pictures[letter] = pixels;
            }
        }

        var views = states.Select(c => pictures[c]).ToArray();
        int[]? off = dim ? pictures[Off] : null;
        bool single = states.Distinct().Count() == 1;
        var result = new int[width * height];
        double unit = width / FrameWidth;
        int h = height;
        Parallel.For(0, h, py =>
        {
            double fy = (py + 0.5) / unit;
            double sy = ((FrameHeight / 2 - fy) / FrameHeight + ShiftY) / Focal;
            double down = Sin - sy * Cos;
            for (int px = 0; px < width; px++)
            {
                int at = py * width + px;
                double r, g, b;
                if (single || down <= 0.01)
                {
                    Split(views[0][at], out r, out g, out b);
                }
                else
                {
                    // Où ce pixel touche le sol : son angle dit à quel bastion il appartient, avec un fondu au milieu des courtines.
                    double fx = (px + 0.5) / unit;
                    double sx = (fx - FrameWidth / 2) / FrameHeight / Focal;
                    double t = Distance * Sin / down;
                    double sector = Math.Atan2(t * (sy * Sin + Cos) - Distance * Cos, t * sx) * 3 / Math.PI;
                    int main = (int)Math.Round(sector, MidpointRounding.AwayFromZero);
                    double frac = sector - main;
                    double other = 0.5 * Smooth((Math.Abs(frac) - 0.36) / 0.14);
                    Split(views[Wrap(main)][at], out r, out g, out b);
                    if (other > 0)
                    {
                        Split(views[Wrap(main + Math.Sign(frac))][at], out double r2, out double g2, out double b2);
                        r += (r2 - r) * other;
                        g += (g2 - g) * other;
                        b += (b2 - b) * other;
                    }

                    double ex = (fx - CenterX) / KeepWidth, ey = (fy - KeepY) / KeepHeight;
                    double keep = 1 - Smooth((Math.Sqrt(ex * ex + ey * ey) - KeepCore) / (1 - KeepCore));
                    if (keep > 0)
                    {
                        Split(views[Bastions][at], out double r3, out double g3, out double b3);
                        r += (r3 - r) * keep;
                        g += (g3 - g) * keep;
                        b += (b3 - b) * keep;
                    }
                }

                if (off is not null)
                {
                    Split(off[at], out double r4, out double g4, out double b4);
                    r += (r4 - r) * 0.65;
                    g += (g4 - g) * 0.65;
                    b += (b4 - b) * 0.65;
                }

                // Le fond de l'image se confond avec la page, au niveau près : aucun bord visible.
                int ri = (int)(r + 0.5), gi = (int)(g + 0.5), bi = (int)(b + 0.5);
                if (Math.Abs(ri - page.R) <= 2 && Math.Abs(gi - page.G) <= 2 && Math.Abs(bi - page.B) <= 2)
                {
                    (ri, gi, bi) = (page.R, page.G, page.B);
                }

                result[at] = ri << 16 | gi << 8 | bi;
            }
        });

        var composed = BitmapSource.Create(width, height, 96, 96, PixelFormats.Bgr32, null, result, width * 4);
        composed.Freeze();
        return composed;
    }

    private static int Wrap(int bastion) => ((bastion % Bastions) + Bastions) % Bastions;

    private static double Smooth(double x)
    {
        x = Math.Clamp(x, 0, 1);
        return x * x * (3 - 2 * x);
    }

    private static void Split(int pixel, out double r, out double g, out double b)
    {
        r = pixel >> 16 & 255;
        g = pixel >> 8 & 255;
        b = pixel & 255;
    }
}
