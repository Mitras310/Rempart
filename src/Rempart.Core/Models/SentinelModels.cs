namespace Rempart.Core.Models;

/// <summary>Rythmes de vie de la colonie, du plus discret au plus intense.</summary>
public enum SentinelMode
{
    Hibernation,
    Homeostasie,
    Meute,
    Fievre,
    Nocturne,
    Personnalise
}

/// <summary>Mode prédéfini : effectif, rythme de travail de chacune, et patience (n'agir que quand le PC est au calme).</summary>
public sealed record SentinelPreset(SentinelMode Mode, string Name, string Inspiration, string Description, int Count, int Pace, bool OnlyWhenCalm);

/// <summary>Territoire où déployer des sentinelles.</summary>
public sealed record SentinelZone(string Id, string Name, string Description, bool Hot, bool Default);

/// <summary>Famille de fichiers à examiner.</summary>
public sealed record SentinelFileGroup(string Id, string Name, string Description, bool Default, string[] Extensions);

public static class SentinelCatalog
{
    public static readonly SentinelPreset[] Presets =
    {
        new(SentinelMode.Hibernation, "Hibernation", "L'ours qui économise ses forces",
            "Une seule sentinelle, très lente, seulement quand le PC est au calme et sur secteur. Impact imperceptible.", 1, 10, true),
        new(SentinelMode.Homeostasie, "Homéostasie", "L'équilibre du corps humain",
            "Recommandé. Deux sentinelles qui ralentissent dès que vous avez besoin de puissance.", 2, 25, false),
        new(SentinelMode.Meute, "Meute", "Les loups qui quadrillent leur territoire",
            "Quatre sentinelles au travail soutenu. Pour un PC confortable ou après une période à risque.", 4, 40, false),
        new(SentinelMode.Fievre, "Fièvre", "Le corps qui se mobilise contre l'infection",
            "Mobilisation générale : effectif maximal et rythme élevé. À réserver à une infection suspectée.", 12, 70, false),
        new(SentinelMode.Nocturne, "Nocturne", "La chouette qui chasse quand tout dort",
            "Quatre sentinelles rapides, mais seulement quand le PC est au calme et sur secteur.", 4, 60, true)
    };

    public static readonly SentinelZone[] Zones =
    {
        new("telechargements", "Téléchargements", "Là où presque toutes les menaces arrivent.", true, true),
        new("bureau", "Bureau", "Fichiers et raccourcis posés sous vos yeux.", true, true),
        new("temporaires", "Fichiers temporaires", "La cachette favorite des programmes malveillants.", true, true),
        new("demarrage", "Démarrage de Windows", "Ce qui se lance tout seul à l'ouverture de session.", true, true),
        new("amovibles", "Clés USB et cartes", "Les supports qui voyagent d'un PC à l'autre.", true, true),
        new("applis", "Données des applications", "AppData : des milliers de fichiers que l'on ne regarde jamais.", false, true),
        new("partage", "Dossiers partagés", "ProgramData et Public, accessibles à tous les comptes.", false, true),
        new("documents", "Documents personnels", "Documents, images, musique et vidéos.", false, true),
        new("programmes", "Programmes installés", "Program Files : long à parcourir, rarement touché.", false, false),
        new("windows", "Windows", "Le cœur du système, déjà bien protégé par Microsoft.", false, false),
        new("disques", "Tous les disques", "Tout le PC. La première patrouille complète peut prendre des heures.", false, false)
    };

    public static readonly SentinelFileGroup[] FileGroups =
    {
        new("programmes", "Programmes", "Ce qui s'exécute : exe, dll, pilotes, installeurs…", true,
            new[] { ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".msi", ".msp", ".msc", ".drv", ".efi", ".jar", ".appx", ".msix", ".appxbundle", ".msixbundle", ".application", ".gadget", ".xll", ".wll" }),
        new("scripts", "Scripts", "PowerShell, VBScript, JavaScript, fichiers de commandes…", true,
            new[] { ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".bat", ".cmd", ".sct", ".reg", ".inf" }),
        new("documents", "Documents", "Office (macros), PDF, OneNote, RTF, aide compilée.", true,
            new[] { ".doc", ".docm", ".docx", ".dot", ".dotm", ".xls", ".xlsm", ".xlsx", ".xlsb", ".xlam", ".xla", ".ppt", ".pptm", ".pptx", ".ppam", ".rtf", ".pdf", ".one", ".chm" }),
        new("archives", "Archives et images disque", "ZIP, ISO, VHD : des menaces y voyagent emballées.", true,
            new[] { ".zip", ".iso", ".img", ".vhd", ".vhdx" }),
        new("raccourcis", "Raccourcis et pages", "Raccourcis piégés, liens, pages web locales.", true,
            new[] { ".lnk", ".url", ".html", ".htm", ".svg", ".settingcontent-ms", ".library-ms", ".searchconnector-ms" }),
        new("tout", "Tous les autres fichiers", "Y compris sans extension ou renommés. Beaucoup plus long.", false, Array.Empty<string>())
    };

    /// <summary>Espèces qui donnent leur nom aux sentinelles.</summary>
    public static readonly string[] Names =
        { "Faucon", "Loup", "Abeille", "Lynx", "Chouette", "Fourmi", "Renard", "Corbeau", "Mangouste", "Dauphin", "Araignée", "Requin" };

    public static SentinelPreset? Preset(SentinelMode mode) => Array.Find(Presets, p => p.Mode == mode);
}

/// <summary>
/// Réglages des sentinelles (C:\ProgramData\Rempart\sentinels.json). Fichier séparé : les changer ne relance aucun bouclier
/// et ne vide aucun cache.
/// </summary>
public sealed class SentinelSettings
{
    public bool Enabled { get; set; } = true;
    public SentinelMode Mode { get; set; } = SentinelMode.Homeostasie;

    /// <summary>Réglages du mode Personnalisé.</summary>
    public int Count { get; set; } = 2;
    public int Pace { get; set; } = 25;
    public bool OnlyWhenCalm { get; set; }

    public List<string> Zones { get; set; } = SentinelCatalog.Zones.Where(z => z.Default).Select(z => z.Id).ToList();
    public List<string> CustomFolders { get; set; } = new();
    public List<string> FileGroups { get; set; } = SentinelCatalog.FileGroups.Where(g => g.Default).Select(g => g.Id).ToList();

    /// <summary>Effectif maximal raisonnable pour ce PC : une sentinelle par cœur, entre 2 et 12.</summary>
    public static int MaxCount(int cores) => Math.Clamp(cores, 2, 12);

    /// <summary>Effectif, rythme (%) et patience réellement appliqués.</summary>
    public (int Count, int Pace, bool OnlyWhenCalm) Effective(int cores)
    {
        int max = MaxCount(cores);
        return SentinelCatalog.Preset(Mode) is { } p
            ? (Math.Clamp(p.Count, 1, max), p.Pace, p.OnlyWhenCalm)
            : (Math.Clamp(Count, 1, max), Math.Clamp(Pace, 5, 80), OnlyWhenCalm);
    }

    /// <summary>Plafond théorique de processeur : chaque sentinelle ne travaille qu'une fraction de son temps, sur un seul cœur.</summary>
    public static double CpuCeiling(int count, double pacePercent, int cores) =>
        Math.Min(100, count * pacePercent / Math.Max(1, cores));

    public void Normalize()
    {
        Count = Math.Clamp(Count, 1, 12);
        Pace = Math.Clamp(Pace, 5, 80);
        Zones = (Zones ?? new()).Where(id => SentinelCatalog.Zones.Any(z => z.Id == id)).Distinct().ToList();
        FileGroups = (FileGroups ?? new()).Where(id => SentinelCatalog.FileGroups.Any(g => g.Id == id)).Distinct().ToList();
        CustomFolders = (CustomFolders ?? new()).Where(f => !string.IsNullOrWhiteSpace(f) && f.Length >= 3 && f[1] == ':' && Path.IsPathFullyQualified(f)) // jamais de partage réseau
            .Select(f => f.Length > 3 ? f.TrimEnd('\\') : f).Distinct(StringComparer.OrdinalIgnoreCase).Take(50).ToList();
    }

    /// <summary>Extensions à examiner ; null = tous les fichiers.</summary>
    public HashSet<string>? Extensions()
    {
        if (FileGroups.Contains("tout"))
        {
            return null;
        }

        return SentinelCatalog.FileGroups.Where(g => FileGroups.Contains(g.Id)).SelectMany(g => g.Extensions)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }
}

/// <summary>Ce que fait une sentinelle en ce moment.</summary>
public sealed class SentinelInfo
{
    public string Name { get; set; } = "";
    public string Role { get; set; } = "";
    public string State { get; set; } = "";
    public string? Where { get; set; }
    public long FilesExamined { get; set; }
    public int ThreatsFound { get; set; }
    public bool Alert { get; set; }
    public bool Reinforcement { get; set; }
}

public sealed class SentinelZoneStatus
{
    public string Id { get; set; } = "";
    public long FilesExamined { get; set; }
    public int Rounds { get; set; }
    public DateTime? LastRoundUtc { get; set; }
    public int FoldersWaiting { get; set; }
}

/// <summary>Fichier que les sentinelles trouvent louche sans certitude : jamais d'alerte intempestive, il attend votre avis.</summary>
public sealed class SentinelSuspect
{
    public string Path { get; set; } = "";
    public string? Sha256 { get; set; }
    public string? ThreatName { get; set; }
    public string Reason { get; set; } = "";
    public int Score { get; set; }
    public string Sentinel { get; set; } = "";
    public DateTime FoundUtc { get; set; } = DateTime.UtcNow;
}

public sealed class SentinelStatus
{
    public SentinelSettings Settings { get; set; } = new();
    public int Cores { get; set; }
    public int MaxCount { get; set; }
    public int TargetCount { get; set; }
    public string StateText { get; set; } = "";

    /// <summary>Phrase du cerveau « Adaptation » (null : éteint).</summary>
    public string? Rhythm { get; set; }
    public bool Resting { get; set; }
    public bool Fever { get; set; }
    public double CpuCeiling { get; set; }
    public double OwnCpu { get; set; }
    public double OtherCpu { get; set; }
    public List<SentinelInfo> Sentinels { get; set; } = new();
    public List<SentinelZoneStatus> Zones { get; set; } = new();
    public List<SentinelSuspect> Suspects { get; set; } = new();
    public List<string> DangerFolders { get; set; } = new();
    public long FilesExamined { get; set; }
    public long SkippedByMemory { get; set; }
    public int MemorySize { get; set; }
    public int Antibodies { get; set; }
    public int ThreatsFound { get; set; }
}

/// <summary>Décision sur un fichier « à examiner » : il quitte la liste.</summary>
public sealed record SentinelDismissRequest(string Path);
