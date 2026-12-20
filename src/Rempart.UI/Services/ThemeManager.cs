using System;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;

namespace Rempart.UI.Services;

/// <summary>Ambiance choisie dans Paramètres : toujours claire, toujours sombre, ou selon l'heure de la journée.</summary>
public enum ThemeMode
{
    Auto,
    Day,
    Night
}

/// <summary>
/// Apparence de Rempart. Deux palettes complètes, Nuit et Jour (Theme\Nuit.xaml et Theme\Jour.xaml, mêmes clés), et une couleur
/// d'accent. Les couleurs qui ont un sens (rouge = menace, orange = à décider) ne dépendent jamais de la couleur d'accent.
/// Le changement est immédiat : toutes les vues utilisent des ressources dynamiques. Le choix est mémorisé pour l'utilisateur.
/// </summary>
public static class ThemeManager
{
    /// <param name="Night">Couleur sur fond sombre.</param>
    /// <param name="Day">Couleur sur fond clair ; vide : calculée à partir de <paramref name="Night"/>, assez foncée pour rester lisible.</param>
    public sealed record ThemePreset(string Id, string Name, string Tagline, string Night, string? Day = null);

    public static readonly ThemePreset[] Presets =
    {
        new("citadelle", "Citadelle", "La pierre claire et l'ardoise", "#FFF3F0EA", "#FF1F3555"),
        new("emeraude", "Émeraude", "Le vert des premières versions", "#FF5FD6A8"),
        new("ocean", "Océan", "Bleu clair", "#FF7CC4F5"),
        new("amethyste", "Améthyste", "Violet doux", "#FFBBA6F7"),
        new("aurore", "Aurore", "Rose", "#FFF3A0C8"),
        new("or", "Or", "Jaune doré", "#FFF0CE6E"),
        new("neon", "Turquoise", "Bleu-vert vif", "#FF5CD3E2"),
        new("platine", "Platine", "Gris clair", "#FFD5DBE4")
    };

    public const string CustomId = "custom";

    private const string ModeKey = "Ambiance";
    private const string AccentKey = "AccentId";
    private const string CustomKey = "CustomColor";
    private static DispatcherTimer? _clock;

    public static ThemeMode Mode { get; private set; } = ThemeMode.Auto;

    /// <summary>Palette affichée en ce moment : vrai pour Jour.</summary>
    public static bool IsDay { get; private set; }

    public static string CurrentId { get; private set; } = Presets[0].Id;

    public static Color CustomColor { get; private set; } = (Color)ColorConverter.ConvertFromString("#FF8FA8F0");

    /// <summary>Palette sur le point de changer : la fenêtre garde une image de l'ancienne pour un passage en douceur.</summary>
    public static event Action? ThemeChanging;

    /// <summary>Palette ou accent modifiés : les couleurs calculées par le code (tableaux, courbes, état…) doivent être relues.</summary>
    public static event Action? ThemeChanged;

    /// <summary>Applique l'apparence mémorisée (au démarrage, avant l'ouverture de la fenêtre).</summary>
    public static void ApplySaved()
    {
        if (InterfacePrefs.Get(CustomKey) is { } hex && TryParse(hex, out var c))
        {
            CustomColor = c;
        }

        string? id = InterfacePrefs.Get(AccentKey);
        CurrentId = id == CustomId || Array.Exists(Presets, p => p.Id == id) ? id! : Presets[0].Id;
        Mode = InterfacePrefs.Get(ModeKey) switch { "jour" => ThemeMode.Day, "nuit" => ThemeMode.Night, _ => ThemeMode.Auto };
        Load(WantsDay());
        Watch();
    }

    /// <summary>Jour, Nuit ou Automatique.</summary>
    public static void SetMode(ThemeMode mode, bool save = true)
    {
        Mode = mode;
        if (save)
        {
            InterfacePrefs.Set(ModeKey, mode switch { ThemeMode.Day => "jour", ThemeMode.Night => "nuit", _ => "auto" });
        }

        Refresh();
        if (save)
        {
            Watch();
        }
    }

    public static void ApplyPreset(ThemePreset preset, bool save = true)
    {
        CurrentId = preset.Id;
        ApplyAccent();
        if (save)
        {
            Save();
        }
    }

    /// <summary>Couleur libre : éclaircie ou foncée juste ce qu'il faut pour rester lisible sur la palette affichée.</summary>
    public static void ApplyCustom(Color color, bool save = true)
    {
        CustomColor = color;
        CurrentId = CustomId;
        ApplyAccent();
        if (save)
        {
            Save();
        }
    }

    private static bool WantsDay() => Mode == ThemeMode.Day || Mode == ThemeMode.Auto && Daylight.IsDay(DateTime.Now, TimeZoneInfo.Local);

    private static void Refresh()
    {
        bool day = WantsDay();
        if (day != IsDay)
        {
            ThemeChanging?.Invoke();
            Load(day);
        }
    }

    /// <summary>En automatique, un seul réveil au prochain lever ou coucher (toutes les dix minutes au plus, si l'heure du PC change).</summary>
    private static void Watch()
    {
        _clock?.Stop();
        if (Mode != ThemeMode.Auto)
        {
            return;
        }

        if (_clock is null)
        {
            _clock = new DispatcherTimer(DispatcherPriority.Background);
            _clock.Tick += (_, _) =>
            {
                Refresh();
                Watch();
            };
        }

        double minutes = Daylight.UntilChange(DateTime.Now, TimeZoneInfo.Local).TotalMinutes;
        _clock.Interval = TimeSpan.FromMinutes(Math.Clamp(minutes + 0.05, 0.1, 10));
        _clock.Start();
    }

    private static void Load(bool day)
    {
        var merged = Application.Current.Resources.MergedDictionaries;
        merged[0] = new ResourceDictionary { Source = new Uri($"/Rempart;component/Theme/{(day ? "Jour" : "Nuit")}.xaml", UriKind.Relative) };
        IsDay = day;
        ApplyAccent();
    }

    private static void ApplyAccent()
    {
        var accent = AccentOf(CurrentId, IsDay);
        var res = Application.Current.Resources;
        res["AccentBrush"] = Frozen(new SolidColorBrush(accent));
        res["AccentHoverBrush"] = Frozen(new SolidColorBrush(IsDay ? Mix(accent, Colors.White, 0.10) : Mix(accent, Colors.White, 0.35)));
        res["AccentSoftBrush"] = Frozen(new SolidColorBrush(Color.FromArgb(IsDay ? (byte)0x24 : (byte)0x1F, accent.R, accent.G, accent.B)));
        res["OnAccentBrush"] = Frozen(new SolidColorBrush(TextOn(accent)));
        ThemeChanged?.Invoke();
    }

    /// <summary>La couleur d'accent telle qu'elle sera affichée : toujours lisible (contraste d'au moins 4,5) sur la page et les cartes.</summary>
    public static Color AccentOf(string id, bool day)
    {
        var preset = Array.Find(Presets, p => p.Id == id);
        return preset is null ? Readable(CustomColor, day)
            : day && preset.Day is { } fixedDay ? Parse(fixedDay)
            : Readable(Parse(preset.Night), day);
    }

    private static void Save()
    {
        // Fusion avec les autres préférences de l'interface (langue, dernières visites) : rien n'est écrasé.
        InterfacePrefs.Update(o =>
        {
            o[AccentKey] = CurrentId;
            o[CustomKey] = ToHex(CustomColor);
        });
    }

    // ------------------------------------------------------------------ Couleurs

    private static readonly Color NightCard = Parse("#FF2A3142"), DayPage = Parse("#FFCFCAC1"), Ink = Parse("#FF171C28");

    internal static Color Readable(Color color, bool day)
    {
        var (h, s, l) = ToHsl(color);
        var ground = day ? DayPage : NightCard;
        for (int i = 0; i < 60 && Contrast(color, ground) < 4.6; i++)
        {
            l = Math.Clamp(l + (day ? -0.015 : 0.015), 0, 1);
            color = FromHsl(h, s, l);
        }

        return color;
    }

    /// <summary>Encre ou blanc : le plus lisible des deux sur un bouton de cette couleur.</summary>
    internal static Color TextOn(Color back) => Contrast(Ink, back) >= Contrast(Colors.White, back) ? Ink : Colors.White;

    internal static double Contrast(Color a, Color b)
    {
        double x = Luminance(a), y = Luminance(b);
        return (Math.Max(x, y) + 0.05) / (Math.Min(x, y) + 0.05);
    }

    private static double Luminance(Color c)
    {
        static double Part(byte v)
        {
            double x = v / 255.0;
            return x <= 0.03928 ? x / 12.92 : Math.Pow((x + 0.055) / 1.055, 2.4);
        }

        return 0.2126 * Part(c.R) + 0.7152 * Part(c.G) + 0.0722 * Part(c.B);
    }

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
