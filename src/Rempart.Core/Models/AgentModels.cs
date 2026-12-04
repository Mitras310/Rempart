namespace Rempart.Core.Models;

/// <summary>Famille d'agents : chacune a sa couleur et son icône (visibles jusque dans le Gestionnaire des tâches).</summary>
public enum AgentFamily
{
    /// <summary>Sentinelles : patrouille permanente dans le PC (icône bouclier à l'œil, bleu).</summary>
    Sentinelle,

    /// <summary>Immunité : mémoire des menaces, inspirée des lymphocytes (icône anticorps, violet).</summary>
    Immunite,

    /// <summary>Désinstalleur : désinstallation et ménage (icône balai, ambre).</summary>
    Nettoyeur
}

/// <summary>Portrait d'un agent : qui il est, ce qu'il fait, et le programme qui l'incarne.</summary>
public sealed record AgentProfile(string Id, string Name, AgentFamily Family, string Role, string Inspiration, string Description, string Exe, string Glyph);

public static class AgentCatalog
{
    public static readonly AgentProfile[] Profiles =
    {
        new("sentinelles", "Sentinelles", AgentFamily.Sentinelle, "Patrouille", "Les globules blancs qui circulent sans cesse",
            "La colonie qui patrouille dans vos fichiers, en arrière-plan, sans jamais vous ralentir.", "RempartSentinelles.exe", ""),

        // Les identifiants (dendra, limier…) restent ceux d'origine : réglages et historique sont conservés.
        new("dendra", "Cellule dendritique", AgentFamily.Immunite, "Prélève les fragments", "Cellule dendritique",
            "Prend chaque menace bloquée et en prélève des fragments caractéristiques.", "RempartDendritique.exe", ""),
        new("plasma", "Lymphocyte B", AgentFamily.Immunite, "Crée les signatures", "Lymphocyte B",
            "Garde les fragments que l'on ne trouve nulle part ailleurs : ils forment la signature de la menace.", "RempartLymphocyteB.exe", ""),
        new("thymos", "Thymus", AgentFamily.Immunite, "Évite les fausses alertes", "Thymus",
            "Compare chaque signature à vos fichiers sains et écarte celle qui pourrait les viser par erreur.", "RempartThymus.exe", ""),
        new("nemesis", "Lymphocyte T", AgentFamily.Immunite, "Cherche les variantes", "Lymphocyte T",
            "Parcourt le PC avec les nouvelles signatures pour trouver les copies et les variantes cachées.", "RempartLymphocyteT.exe", ""),
        new("phagos", "Macrophage", AgentFamily.Immunite, "Nettoie les traces", "Macrophage",
            "Retire ce qu'une infection laisse derrière elle : copies, raccourcis, lancements au démarrage.", "RempartMacrophage.exe", ""),

        new("limier", "Analyse", AgentFamily.Nettoyeur, "Trouve les restes", "",
            "Trouve ce qu'une application laisse derrière elle : dossiers, registre, tâches, services, raccourcis.", "RempartAnalyse.exe", ""),
        new("spectre", "Inspection", AgentFamily.Nettoyeur, "Trouve les fichiers bloqués", "",
            "Trouve ce que l'Explorateur ne sait pas supprimer : noms interdits, chemins trop longs, dossiers verrouillés.", "RempartInspection.exe", ""),
        new("balayeur", "Nettoyage", AgentFamily.Nettoyeur, "Vide les fichiers inutiles", "",
            "Mesure et vide les fichiers temporaires, caches, rapports d'erreur et restes de mises à jour.", "RempartNettoyage.exe", ""),
        new("faucheuse", "Suppression", AgentFamily.Nettoyeur, "Supprime ce que Windows refuse", "",
            "Déverrouille, prend possession, ou programme la suppression au prochain redémarrage.", "RempartSuppression.exe", ""),
    };

    /// <summary>Anciens programmes d'agents : retirés du dossier d'installation à la première forge des nouveaux.</summary>
    public static readonly string[] LegacyExes =
    {
        "RempartDendra.exe", "RempartPlasma.exe", "RempartThymos.exe", "RempartNemesis.exe", "RempartPhagos.exe",
        "RempartLimier.exe", "RempartSpectre.exe", "RempartBalayeur.exe", "RempartFaucheuse.exe"
    };

    /// <summary>Vérification qui n'a pas de programme à elle : elle contrôle chaque suppression, dans chaque agent.</summary>
    public const string GuardName = "Protection du système";

    public static AgentProfile? Find(string id) => Array.Find(Profiles, p => p.Id.Equals(id, StringComparison.OrdinalIgnoreCase));

    public static IEnumerable<AgentProfile> Of(AgentFamily family) => Profiles.Where(p => p.Family == family);

    public static string FamilyName(AgentFamily family) => family switch
    {
        AgentFamily.Sentinelle => "Sentinelles",
        AgentFamily.Immunite => "Immunité",
        _ => "Désinstalleur"
    };

    /// <summary>Description lue par le Gestionnaire des tâches (colonne « Nom »).</summary>
    public static string TaskManagerName(AgentProfile p) => p.Family switch
    {
        AgentFamily.Sentinelle => "Rempart · Sentinelles",
        AgentFamily.Immunite => $"Rempart · Immunité · {p.Name}",
        _ => $"Rempart · Désinstalleur · {p.Name}"
    };

    /// <summary>Nom affiché d'un agent à partir de son identifiant ou de son ancien nom (entrées de journal déjà écrites).</summary>
    public static string DisplayName(string key)
    {
        if (Find(key) is { } p)
        {
            return p.Name;
        }

        return key switch
        {
            "Dendra" => "Cellule dendritique",
            "Plasma" => "Lymphocyte B",
            "Thymos" => "Thymus",
            "Némésis" => "Lymphocyte T",
            "Phagos" => "Macrophage",
            "Limier" => "Analyse",
            "Spectre" => "Inspection",
            "Balayeur" => "Nettoyage",
            "Faucheuse" => "Suppression",
            "Cerbère" => GuardName,
            _ => key
        };
    }
}

/// <summary>Ce que fait un agent en ce moment (page de sa famille).</summary>
public sealed class AgentInfo
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public AgentFamily Family { get; set; }
    public string Role { get; set; } = "";
    public string Inspiration { get; set; } = "";
    public string Description { get; set; } = "";
    public string Glyph { get; set; } = "";
    public bool Working { get; set; }
    public string State { get; set; } = "Au repos";
    public string? Activity { get; set; }

    /// <summary>0 à 1, ou -1 si la durée est inconnue.</summary>
    public double Progress { get; set; } = -1;
    public int? Pid { get; set; }
    public DateTime? StartedUtc { get; set; }
    public DateTime? LastRunUtc { get; set; }
    public int Runs { get; set; }
    public string? LastResult { get; set; }
    public double MemoryMB { get; set; }

    /// <summary>Faux : l'agent tourne dans le service (programme absent) — il marche, mais sans icône à lui.</summary>
    public bool OwnProcess { get; set; } = true;

    public static AgentInfo From(AgentProfile p) => new()
    {
        Id = p.Id, Name = p.Name, Family = p.Family, Role = p.Role, Inspiration = p.Inspiration, Description = p.Description, Glyph = p.Glyph
    };
}
