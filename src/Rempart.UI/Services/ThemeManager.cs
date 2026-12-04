using System;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Media;

namespace Rempart.UI.Services;

/// <summary>
/// Thèmes de l'interface : ambiances prédéfinies ou couleur choisie librement. Seules les couleurs d'ACCENT changent ;
/// les couleurs d'alerte (rouge = danger, orange = attention) restent fixes pour être reconnues d'un coup d'œil.
/// Le changement est instantané (ressources dynamiques) et mémorisé pour l'utilisateur.
/// </summary>
public static class ThemeManager
{
    public sealed record ThemePreset(string Id, string Name, string Tagline, string Accent, string AccentAlt);

    public static readonly ThemePreset[] Presets =
    {
        new("emeraude", "Émeraude", "La signature de Rempart", "#FF2EE6A6", "#FF19B8FF"),
        new("ocean", "Océan", "Bleu profond et indigo", "#FF38BDF8", "#FF6366F1"),
        new("amethyste", "Améthyste", "Violet et rose", "#FFA78BFA", "#FFF472B6"),
        new("aurore", "Aurore", "Rose et corail", "#FFF472B6", "#FFFB923C"),
        new("or", "Or royal", "Doré et ambré", "#FFFCD34D", "#FFF59E0B"),
        new("neon", "Néon", "Cyan électrique et lime", "#FF22D3EE", "#FFA3E635"),
        new("platine", "Platine", "Sobre et élégant", "#FFE2E8F0", "#FF94A3B8")
    };

    public const string CustomId = "custom";

    private sealed class Stored
    {
        public string ThemeId { get; set; } = "emeraude";
        public string? CustomColor { get; set; }
    }

    private static string SettingsFile => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Rempart", "interface.json");

    public static string CurrentId { get; private set; } = "emeraude";

    /// <summary>Thème modifié : les couleurs calculées par des convertisseurs (état de protection…) doivent être recalculées.</summary>
    public static event Action? ThemeChanged;
    public static Color CustomColor { get; private set; } = (Color)ColorConverter.ConvertFromString("#FF7C5CFF");

    /// <summary>Applique le thème mémorisé (au démarrage, avant l'ouverture de la fenêtre).</summary>
    public static void ApplySaved()
    {
        try
        {
            if (File.Exists(SettingsFile))
            {
                var stored = JsonSerializer.Deserialize<Stored>(File.ReadAllText(SettingsFile));
                if (stored?.CustomColor is { } hex && TryParse(hex, out var c))
                {
                    CustomColor = c;
                }

                if (stored?.ThemeId == CustomId)
                {
                    ApplyCustom(CustomColor, save: false);
                    return;
                }

                var preset = Array.Find(Presets, p => p.Id == stored?.ThemeId);
                if (preset is not null)
                {
                    ApplyPreset(preset, save: false);
                }
            }
        }
        catch
        {
            // préférence illisible : thème par défaut
        }
    }

    public static void ApplyPreset(ThemePreset preset, bool save = true)
    {
        Apply(Parse(preset.Accent), Parse(preset.AccentAlt));
        CurrentId = preset.Id;
        if (save)
        {
            Save();
        }
    }

    /// <summary>Couleur libre : la seconde teinte du dégradé est dérivée (décalage de teinte harmonieux).</summary>
    public static void ApplyCustom(Color color, bool save = true)
    {
        CustomColor = color;
        var (h, s, l) = ToHsl(color);
        Apply(color, FromHsl((h + 38) % 360, Math.Min(1, s * 1.02), Math.Clamp(l + 0.02, 0, 1)));
        CurrentId = CustomId;
        if (save)
        {
            Save();
        }
    }

    private static void Apply(Color accent, Color alt)
    {
        var res = Application.Current.Resources;
        var card = Parse("#FF121823");
        res["AccentColor"] = accent;
        res["AccentAltColor"] = alt;
        res["AccentBrush"] = Frozen(new SolidColorBrush(accent));
        res["AccentAltBrush"] = Frozen(new SolidColorBrush(alt));
        res["AccentSoftBrush"] = Frozen(new SolidColorBrush(Color.FromArgb(0x26, accent.R, accent.G, accent.B)));
        res["AccentGradient"] = Frozen(Gradient(accent, alt));
        res["AccentGradientHover"] = Frozen(Gradient(Lighten(accent, 0.18), Lighten(alt, 0.18)));
        var hero = new LinearGradientBrush { StartPoint = new Point(0, 0), EndPoint = new Point(1, 1) };
        hero.GradientStops.Add(new GradientStop(Mix(accent, card, 0.86), 0));
        hero.GradientStops.Add(new GradientStop(Mix(alt, card, 0.9), 0.55));
        hero.GradientStops.Add(new GradientStop(card, 1));
        res["HeroProtectedBrush"] = Frozen(hero);
        ThemeChanged?.Invoke();
    }

    private static void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(SettingsFile)!);
            File.WriteAllText(SettingsFile, JsonSerializer.Serialize(new Stored { ThemeId = CurrentId, CustomColor = ToHex(CustomColor) }));
        }
        catch
        {
            // préférence non mémorisée : sans gravité
        }
    }

    // ------------------------------------------------------------------ Couleurs

    public static LinearGradientBrush Gradient(Color a, Color b) =>
        new(a, b, new Point(0, 0), new Point(1, 1));

    public static Brush PreviewOf(ThemePreset preset) => Frozen(Gradient(Parse(preset.Accent), Parse(preset.AccentAlt)));

    public static Color Parse(string hex) => (Color)ColorConverter.ConvertFromString(hex);

    public static bool TryParse(string text, out Color color)
    {
        color = default;
        string t = text.Trim();
        if (!t.StartsWith('#'))
        {
            t = "#" + t;
        }

        if (t.Length != 7 && t.Length != 9)
        {
            return false;
        }

        try
        {
            color = (Color)ColorConverter.ConvertFromString(t);
            color.A = 255;
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static string ToHex(Color c) => $"#{c.R:X2}{c.G:X2}{c.B:X2}";

    private static T Frozen<T>(T freezable) where T : Freezable
    {
        freezable.Freeze();
        return freezable;
    }

    private static Color Mix(Color a, Color b, double towardB) => Color.FromRgb(
        (byte)(a.R + (b.R - a.R) * towardB), (byte)(a.G + (b.G - a.G) * towardB), (byte)(a.B + (b.B - a.B) * towardB));

    private static Color Lighten(Color c, double amount) => Mix(c, Colors.White, amount);

    public static (double H, double S, double L) ToHsl(Color c)
    {
        double r = c.R / 255.0, g = c.G / 255.0, b = c.B / 255.0;
        double max = Math.Max(r, Math.Max(g, b)), min = Math.Min(r, Math.Min(g, b));
        double l = (max + min) / 2, h = 0, s = 0;
        if (max - min > 1e-9)
        {
            double d = max - min;
            s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
            h = max == r ? (g - b) / d + (g < b ? 6 : 0) : max == g ? (b - r) / d + 2 : (r - g) / d + 4;
            h *= 60;
        }

        return (h, s, l);
    }

    public static Color FromHsl(double h, double s, double l)
    {
        double c = (1 - Math.Abs(2 * l - 1)) * s;
        double x = c * (1 - Math.Abs(h / 60 % 2 - 1));
        double m = l - c / 2;
        (double r, double g, double b) = h switch
        {
            < 60 => (c, x, 0d),
            < 120 => (x, c, 0d),
            < 180 => (0d, c, x),
            < 240 => (0d, x, c),
            < 300 => (x, 0d, c),
            _ => (c, 0d, x)
        };
        return Color.FromRgb((byte)Math.Round((r + m) * 255), (byte)Math.Round((g + m) * 255), (byte)Math.Round((b + m) * 255));
    }
}
