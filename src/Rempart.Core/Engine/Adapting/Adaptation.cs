using Rempart.Core.Util;

namespace Rempart.Core.Engine.Adapting;

/// <summary>Puissance du PC, d'après son point le plus faible.</summary>
public enum PcPower
{
    Modeste,
    Courant,
    Puissant
}

public enum DiskKind
{
    Inconnu,
    Ssd,
    Mecanique
}

/// <summary>La configuration du PC : ne change presque jamais, lue au démarrage puis de temps en temps.</summary>
/// <param name="Threads">Processeurs logiques.</param>
/// <param name="MemoryMB">Mémoire vive installée.</param>
/// <param name="Disk">Disque de Windows.</param>
public sealed record PcProfile(int Threads, int MemoryMB, DiskKind Disk, bool HasBattery)
{
    public PcPower Power
    {
        get
        {
            // Windows réserve une partie de la mémoire : un PC vendu « 8 Go » en montre 7,8, un PC « 4 Go » 3,9.
            var processor = Threads <= 4 ? PcPower.Modeste : Threads <= 8 ? PcPower.Courant : PcPower.Puissant;
            var memory = MemoryMB < 6 * 1024 ? PcPower.Modeste : MemoryMB < 12 * 1024 ? PcPower.Courant : PcPower.Puissant;
            var disk = Disk == DiskKind.Mecanique ? PcPower.Courant : PcPower.Puissant;
            return (PcPower)Math.Min((int)processor, Math.Min((int)memory, (int)disk));
        }
    }
}

/// <summary>Ce qui se passe en ce moment sur le PC : charge et énergie, jamais ce que fait l'utilisateur.</summary>
/// <param name="FreeMemoryMB">Mémoire vive disponible.</param>
/// <param name="OtherCpu">Processeur pris par les autres programmes (%).</param>
/// <param name="Calm">Depuis combien de temps les autres programmes laissent le processeur tranquille.</param>
/// <param name="Risk">Moment à risque signalé par le cerveau Vigilance, encore proche.</param>
/// <param name="WasTight">La mémoire manquait déjà à la mesure précédente.</param>
public sealed record PcMoment(int FreeMemoryMB, double OtherCpu = 0, TimeSpan Calm = default, bool OnBattery = false, bool PowerSaver = false,
    bool FullScreen = false, bool Risk = false, bool WasTight = false);

public enum Rhythm
{
    Normal,

    /// <summary>Moment à risque : les sentinelles se déploient.</summary>
    Vigilant,

    /// <summary>Le PC est au calme : le travail de fond prend de l'avance.</summary>
    Soutenu,

    /// <summary>Jeu, film ou présentation en plein écran : Rempart se fait oublier.</summary>
    Discret,

    /// <summary>Mémoire presque pleine ou économiseur de batterie.</summary>
    Econome
}

/// <summary>
/// Consignes données au TRAVAIL DE FOND : patrouille des sentinelles et analyses complètes. Rien ici ne touche aux boucliers en
/// temps réel, aux règles ni aux seuils : le rythme change, jamais ce que Rempart sait reconnaître.
/// </summary>
/// <param name="Pace">Multiplie le rythme du mode choisi pour les sentinelles.</param>
/// <param name="MaxSentinels">Effectif au plus, pour les modes prédéfinis.</param>
/// <param name="ScanLanes">Fichiers analysés en même temps pendant une analyse complète.</param>
/// <param name="HeavyMB">Total des gros fichiers ouverts en même temps par une analyse complète.</param>
/// <param name="ReserveMB">Mémoire de travail que les sentinelles peuvent garder avant de la rendre à Windows.</param>
/// <param name="Reason">Phrase montrée à l'utilisateur.</param>
public sealed record AdaptationPlan(Rhythm Rhythm, double Pace, int MaxSentinels, int ScanLanes, int HeavyMB, int ReserveMB, string Reason)
{
    /// <summary>Consignes données parce que la mémoire du PC est presque pleine.</summary>
    public bool Tight { get; init; }
}

/// <summary>
/// Cerveau « Adaptation » : lit la puissance du PC et ce qui s'y passe, et règle l'effort du travail de fond en conséquence.
/// </summary>
public static class Adaptation
{
    /// <summary>Les sentinelles restent mobilisées pendant ce temps après un moment à risque.</summary>
    public static readonly TimeSpan RiskWindow = TimeSpan.FromMinutes(10);

    /// <summary>Il faut ce temps de calme avant de prendre de l'avance.</summary>
    public static readonly TimeSpan CalmNeeded = TimeSpan.FromMinutes(3);

    /// <summary>En dessous, « les autres programmes laissent le processeur tranquille ».</summary>
    public const double CalmCpu = 12;

    /// <summary>Mémoire libre sous laquelle Windows commence à écrire sur le disque, et tout ralentit.</summary>
    public static int LowMemoryMB(int installedMB) => Math.Clamp(installedMB / 12, 350, 1200);

    public static AdaptationPlan Decide(PcProfile pc, PcMoment now)
    {
        var (sentinels, lanes, heavy, reserve) = pc.Power switch
        {
            PcPower.Modeste => (1, 2, 64, 150),
            PcPower.Courant => (2, 4, 192, 250),
            _ => (SentinelCeiling, 16, 512, 350)
        };
        lanes = Math.Min(lanes, Math.Max(2, pc.Threads / 2));
        if (now.OtherCpu > 85)
        {
            lanes = Math.Max(1, lanes / 4);
        }
        else if (now.OtherCpu > 60)
        {
            lanes = Math.Max(1, lanes / 2);
        }

        // Une fois la mémoire à l'étroit, il faut qu'elle respire vraiment pour reprendre : sinon le rythme changerait toutes les
        // quelques secondes, autour de la limite (85 changements en une soirée, le 19/12).
        int limit = LowMemoryMB(pc.MemoryMB);
        bool tight = now.FreeMemoryMB > 0 && now.FreeMemoryMB < (now.WasTight ? limit * 8 / 5 : limit);
        if (tight)
        {
            // Même à un moment à risque : un PC qui manque de mémoire se fige, et les boucliers avec lui.
            return new AdaptationPlan(now.Risk ? Rhythm.Vigilant : Rhythm.Econome, now.Risk ? 1 : 0.3, 1, 1, 32, 80,
                now.Risk ? "Moment à risque : sentinelles mobilisées, mémoire du PC presque pleine" : "La mémoire du PC est presque pleine") { Tight = true };
        }

        if (now.Risk)
        {
            return new AdaptationPlan(Rhythm.Vigilant, now.FullScreen ? 1 : 2, sentinels + 1, lanes, heavy, reserve,
                "Moment à risque : les sentinelles se déploient");
        }

        if (now.FullScreen)
        {
            return new AdaptationPlan(Rhythm.Discret, 0.15, 1, Math.Max(1, lanes / 4), Math.Min(heavy, 64), Math.Min(reserve, 150),
                "Plein écran : les sentinelles se font discrètes");
        }

        if (now.PowerSaver)
        {
            return new AdaptationPlan(Rhythm.Econome, 0.4, 1, Math.Max(1, lanes / 2), heavy, reserve, "Économiseur de batterie");
        }

        if (!now.OnBattery && now.Calm >= CalmNeeded && now.OtherCpu < CalmCpu)
        {
            return new AdaptationPlan(Rhythm.Soutenu, pc.Power == PcPower.Modeste ? 1.3 : 1.6, sentinels, lanes, heavy, reserve,
                "PC au calme : les sentinelles prennent de l'avance");
        }

        return new AdaptationPlan(Rhythm.Normal, 1, sentinels, lanes, heavy, reserve, now.OnBattery ? "Sur batterie : deux fois plus doux" : "Rythme normal");
    }

    /// <summary>Pas de limite propre à ce cerveau : c'est le mode choisi qui décide.</summary>
    public const int SentinelCeiling = 12;
}

/// <summary>État du cerveau « Adaptation », pour l'interface.</summary>
public sealed class AdaptationInfo
{
    public PcPower Power { get; set; }
    public int Threads { get; set; }
    public int MemoryMB { get; set; }
    public DiskKind Disk { get; set; }
    public Rhythm Rhythm { get; set; }
    public string Reason { get; set; } = "";
}
