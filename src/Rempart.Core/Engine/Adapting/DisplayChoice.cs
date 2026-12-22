namespace Rempart.Core.Engine.Adapting;

/// <summary>Finesse de la citadelle à l'écran, de la plus économe à la plus belle.</summary>
public enum DisplayLevel
{
    /// <summary>Images plus petites, citadelle immobile, un fondu à la place du vol.</summary>
    Light,

    /// <summary>Images un peu plus petites, vol et garnison plus économes.</summary>
    Balanced,

    High
}

/// <summary>Pourquoi l'interface a choisi cette finesse.</summary>
public enum DisplayReason
{
    Power,
    NoGraphics,
    RemoteDesktop,

    /// <summary>Le vol de la caméra saccadait sur ce PC.</summary>
    Lag
}

/// <summary>
/// La finesse d'affichage qui convient à ce PC. Seule l'apparence en dépend : ni les boucliers, ni ce que Rempart sait reconnaître.
/// </summary>
public static class DisplayChoice
{
    /// <param name="graphicsTier">Niveau donné par Windows : 0, tout est dessiné par le processeur ; 1, en partie ; 2, par la carte graphique.</param>
    /// <param name="remote">Bureau à distance : chaque image traverse le réseau.</param>
    public static (DisplayLevel Level, DisplayReason Reason) For(PcProfile pc, int graphicsTier, bool remote)
    {
        if (remote)
        {
            return (DisplayLevel.Light, DisplayReason.RemoteDesktop);
        }

        if (graphicsTier <= 0)
        {
            return (DisplayLevel.Light, DisplayReason.NoGraphics);
        }

        // Peu de mémoire ou deux processeurs : la place et le temps doivent aller aux programmes de l'utilisateur.
        if (pc.MemoryMB < 6 * 1024 || pc.Threads <= 2)
        {
            return (DisplayLevel.Light, DisplayReason.Power);
        }

        return (pc.Power == PcPower.Puissant && graphicsTier >= 2 ? DisplayLevel.High : DisplayLevel.Balanced, DisplayReason.Power);
    }

    /// <summary>Un vol à cette allure est-il trop saccadé pour ce niveau ? (« Équilibrée » ne demande que les images du film : 26 par seconde.)</summary>
    /// <param name="screenHz">Images par seconde de l'écran : un écran à 30 n'en montrera jamais 40.</param>
    public static bool Lags(DisplayLevel level, double imagesPerSecond, int screenHz) => level switch
    {
        DisplayLevel.High => imagesPerSecond < Math.Min(40, screenHz * 0.66),
        DisplayLevel.Balanced => imagesPerSecond < 18,
        _ => false
    };
}
