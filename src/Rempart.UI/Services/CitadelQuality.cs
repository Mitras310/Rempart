using System;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Media;
using Rempart.Core.Engine.Adapting;

namespace Rempart.UI.Services;

/// <summary>Finesse de la citadelle : choisie par Rempart selon le PC, ou imposée par l'utilisateur.</summary>
public enum CitadelQualityMode
{
    Auto,
    High,
    Balanced,
    Light
}

/// <summary>
/// Réglage « Qualité de la citadelle » (Paramètres > Apparence). En automatique, le choix vient de la puissance du PC et de sa carte
/// graphique (<see cref="DisplayChoice"/>) ; si le vol de la caméra saccade quand même deux fois de suite, la qualité baisse d'un cran
/// pour un mois. Un choix de l'utilisateur n'est jamais corrigé.
/// </summary>
public static class CitadelQuality
{
    private const string Key = "CitadelQuality", LagKey = "CitadelLag";
    private static readonly TimeSpan LagLasts = TimeSpan.FromDays(30);
    private static CitadelQualityMode? _mode;
    private static (DisplayLevel Level, DisplayReason Reason)? _choice;
    private static int _slowFlights;

    static CitadelQuality() => RenderCapability.TierChanged += (_, _) =>
    {
        _choice = null; // pilote remplacé, écran changé, bureau à distance
        Changed?.Invoke();
    };

    public static event Action? Changed;

    public static CitadelQualityMode Mode
    {
        get => _mode ??= Enum.TryParse(InterfacePrefs.Get(Key), out CitadelQualityMode saved) && Enum.IsDefined(saved) ? saved : CitadelQualityMode.Auto;
        set
        {
            if (value == Mode)
            {
                return;
            }

            _mode = value;
            _choice = null;
            _slowFlights = 0;
            InterfacePrefs.Set(Key, value.ToString());
            InterfacePrefs.Set(LagKey, null); // revenir en automatique donne une nouvelle chance au PC
            Changed?.Invoke();
        }
    }

    /// <summary>Pour les captures d'écran et les mesures : le choix automatique, sans regarder ce PC.</summary>
    internal static DisplayLevel? Forced { get; set; }

    /// <summary>Le choix de Rempart pour ce PC, et sa raison.</summary>
    public static (DisplayLevel Level, DisplayReason Reason) Choice => Forced is { } forced ? (forced, DisplayReason.Power) : _choice ??= Choose();

    public static DisplayLevel Level => Mode switch
    {
        CitadelQualityMode.High => DisplayLevel.High,
        CitadelQualityMode.Balanced => DisplayLevel.Balanced,
        CitadelQualityMode.Light => DisplayLevel.Light,
        _ => Choice.Level
    };

    /// <summary>La caméra vole-t-elle, la garnison fait-elle sa ronde ? Sinon, la citadelle est immobile et un fondu remplace le vol.</summary>
    public static bool Moves => CitadelMotion.Enabled && Level > DisplayLevel.Light;

    /// <summary>Largeur à décoder pour la citadelle entière, en points de l'écran.</summary>
    public static int HomeWidth(int wanted) => Math.Min(wanted, Level switch { DisplayLevel.High => 2400, DisplayLevel.Balanced => 1680, _ => 1200 });

    /// <summary>Largeur à décoder pour un bastion vu de près (0 : toute la finesse de l'image).</summary>
    public static int CloseWidth => Level switch { DisplayLevel.High => 0, DisplayLevel.Balanced => 1440, _ => 1200 };

    private static (DisplayLevel, DisplayReason) Choose()
    {
        // Le disque ne compte pas ici : les images sont lues une fois.
        var pc = new PcProfile(Environment.ProcessorCount, (int)(GC.GetGCMemoryInfo().TotalAvailableMemoryBytes >> 20), DiskKind.Inconnu, HasBattery: false);
        var (level, reason) = DisplayChoice.For(pc, RenderCapability.Tier >> 16, SystemParameters.IsRemoteSession);
        return LagLimit() is { } limit && limit < level ? (limit, DisplayReason.Lag) : (level, reason);
    }

    /// <summary>« Balanced 2026-12-22 » : la limite retenue après des vols saccadés, oubliée au bout d'un mois.</summary>
    private static DisplayLevel? LagLimit() =>
        InterfacePrefs.Get(LagKey)?.Split(' ') is [var name, var day] && Enum.TryParse(name, out DisplayLevel limit) && Enum.IsDefined(limit) &&
        DateTime.TryParseExact(day, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var since) &&
        DateTime.Today - since is var age && age >= TimeSpan.Zero && age < LagLasts
            ? limit
            : null;

    /// <summary>Un vol vient de finir, à cette allure. Deux vols saccadés de suite, et la qualité automatique baisse d'un cran.</summary>
    public static void Flown(double imagesPerSecond)
    {
        if (Mode != CitadelQualityMode.Auto || Forced is not null)
        {
            return;
        }

        var level = Level;
        _slowFlights = DisplayChoice.Lags(level, imagesPerSecond, ScreenHz()) ? _slowFlights + 1 : 0;
        if (_slowFlights < 2)
        {
            return;
        }

        _slowFlights = 0;
        var lower = level - 1;
        InterfacePrefs.Set(LagKey, $"{lower} {DateTime.Today.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}");
        _choice = (lower, DisplayReason.Lag);
        Changed?.Invoke();
    }

    private static int ScreenHz()
    {
        IntPtr screen = GetDC(IntPtr.Zero);
        try
        {
            return GetDeviceCaps(screen, 116) is > 1 and var hz ? hz : 60; // VREFRESH ; 0 ou 1 : « réglage par défaut »
        }
        finally
        {
            ReleaseDC(IntPtr.Zero, screen);
        }
    }

    [DllImport("user32.dll")]
    private static extern IntPtr GetDC(IntPtr window);

    [DllImport("user32.dll")]
    private static extern int ReleaseDC(IntPtr window, IntPtr dc);

    [DllImport("gdi32.dll")]
    private static extern int GetDeviceCaps(IntPtr dc, int index);
}
