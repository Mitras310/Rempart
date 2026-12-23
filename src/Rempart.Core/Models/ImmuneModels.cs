namespace Rempart.Core.Models;

/// <summary>
/// MÉMOIRE IMMUNITAIRE — inspirée du système immunitaire adaptatif :
///   • un « souvenir » = une rencontre avec une menace (comme une cellule mémoire) ;
///   • ses « anticorps » = des fragments caractéristiques qui la reconnaissent, elle et ses variantes ;
///   • les « ganglions » = les compartiments où ces souvenirs sont rangés ;
///   • « le soi » = les fichiers sains du PC, contre lesquels chaque anticorps est éduqué (sélection négative) ;
///   • la « tolérance » = ce que vous déclarez sain, que plus aucun anticorps ne peut viser.
/// Rempart ne garde JAMAIS la menace entière : seulement des empreintes de fragments, inertes.
/// </summary>
public enum AntibodyKind
{
    /// <summary>Empreinte SHA-256 exacte : la même menace, à l'octet près.</summary>
    Empreinte,

    /// <summary>Empreinte d'une section de code d'un programme : même code, emballage différent.</summary>
    Section,

    /// <summary>Fragments (épitopes) : 64 morceaux caractéristiques ; il suffit d'en retrouver une partie.</summary>
    Epitopes,

    /// <summary>Esquisse d'un script : reconnaît les copies renommées ou réordonnées.</summary>
    Esquisse,

    /// <summary>Modèle de ligne de commande : la même attaque relancée avec une autre charge.</summary>
    Commande,

    /// <summary>Adresse IP ou nom de domaine contacté par la menace.</summary>
    Reseau,

    /// <summary>Règle YARA écrite par vous.</summary>
    Yara,

    /// <summary>Texte ou suite d'octets choisis par vous.</summary>
    Motif
}

public enum AntibodyState
{
    /// <summary>En cours d'éducation par Thymos.</summary>
    Candidat,

    /// <summary>Éduqué, en service.</summary>
    Actif,

    /// <summary>Éliminé : il reconnaissait aussi des fichiers sains (auto-immunité).</summary>
    Elimine,

    /// <summary>Mis en sommeil par vous (tolérance).</summary>
    Endormi
}

/// <summary>Réactivité : à partir de quelle ressemblance une variante est reconnue.</summary>
public enum ImmuneReactivity
{
    /// <summary>Ne reconnaît que les variantes très proches. Aucune fausse alerte.</summary>
    Specifique,

    /// <summary>Recommandé.</summary>
    Equilibree,

    /// <summary>Reconnaît des cousins éloignés. Plus de prises, un peu plus de prudence demandée.</summary>
    Large
}

/// <summary>Profondeur de l'apprentissage du « soi » par Thymos.</summary>
public enum SelfDepth
{
    Rapide,
    Standard,
    Profond
}

public enum HuntScope
{
    /// <summary>Téléchargements, Bureau, Temp, démarrage, programmes en cours.</summary>
    ZonesChaudes,

    /// <summary>Tous les dossiers personnels et partagés.</summary>
    Personnel,

    /// <summary>Tous les disques.</summary>
    Complet
}

public sealed class Antibody
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..12];
    public AntibodyKind Kind { get; set; }
    public AntibodyState State { get; set; } = AntibodyState.Candidat;

    /// <summary>Empreinte hexadécimale, modèle de commande, adresse, règle YARA ou motif.</summary>
    public string? Value { get; set; }

    /// <summary>Fragments hachés (épitopes, esquisse, sections).</summary>
    public ulong[]? Hashes { get; set; }

    /// <summary>Nombre de fragments à retrouver (épitopes) — calculé selon la réactivité au moment de la compilation si 0.</summary>
    public int Required { get; set; }

    public int Hits { get; set; }
    public DateTime? LastHitUtc { get; set; }
    public string? LastHitPath { get; set; }
    public string? RejectReason { get; set; }
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;

    /// <summary>Qui l'a fabriqué : Plasma, Dendra, ou « Vous » (vaccin).</summary>
    public string Forger { get; set; } = "Lymphocyte B";

    /// <summary>Fragments présents dans plusieurs variantes de la lignée : les plus fiables (maturation d'affinité).</summary>
    public int Conserved { get; set; }
}

/// <summary>Une rencontre avec une menace, gardée en mémoire.</summary>
public sealed class ImmuneSouvenir
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..12];
    public string Name { get; set; } = "";

    /// <summary>Lignée : les variantes d'une même famille partagent ce nom.</summary>
    public string Lineage { get; set; } = "";

    /// <summary>Ganglion où le souvenir est rangé (programmes, scripts, documents, comportements, réseau, vaccins).</summary>
    public string Ganglion { get; set; } = "programmes";
    public DateTime FirstSeenUtc { get; set; } = DateTime.UtcNow;
    public DateTime LastSeenUtc { get; set; } = DateTime.UtcNow;

    /// <summary>Nombre de rencontres (réponse secondaire : chaque nouvelle rencontre renforce la mémoire).</summary>
    public int Encounters { get; set; } = 1;
    public string Source { get; set; } = "";
    public string? SamplePath { get; set; }
    public string? Sha256 { get; set; }
    public long Size { get; set; }
    public FileKind Kind { get; set; }
    public ThreatCategory Category { get; set; } = ThreatCategory.Heuristic;
    public int Score { get; set; }
    public string? QuarantineId { get; set; }

    /// <summary>Souvenir dont celui-ci est une variante (maturation d'affinité).</summary>
    public string? ParentId { get; set; }

    /// <summary>Étape du parcours : capture, anticorps, éducation, traque, actif.</summary>
    public string Stage { get; set; } = "Capture";
    public string? StageText { get; set; }
    public List<Antibody> Antibodies { get; set; } = new();

    /// <summary>Indices relevés dans la menace (adresses, noms de mutex, chemins de compilation…).</summary>
    public List<string> Indicators { get; set; } = new();

    /// <summary>Quelques fragments en clair (hexadécimal), pour voir à quoi ressemble « l'ADN » retenu.</summary>
    public List<string> Fragments { get; set; } = new();

    /// <summary>Débris laissés par la menace et trouvés par Phagos.</summary>
    public List<string> Debris { get; set; } = new();
    public bool Pinned { get; set; }
    public string Note { get; set; } = "";

    /// <summary>
    /// Une seule règle téléchargée l'avait désigné : la copie exacte est reconnue, une version voisine est seulement signalée (une règle
    /// trompée une fois ne doit pas condamner toutes les mises à jour d'un logiciel honnête).
    /// </summary>
    public bool Weak { get; set; }
}

/// <summary>Ce que vous déclarez sain : plus aucun anticorps ne peut le viser (lymphocytes T régulateurs).</summary>
public sealed class ImmuneTolerance
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..12];
    public string? Sha256 { get; set; }
    public string? Path { get; set; }
    public string Reason { get; set; } = "";
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
}

/// <summary>Réglages (C:\ProgramData\Rempart\Lymphe\reglages.json).</summary>
public sealed class ImmuneSettings
{
    public bool Enabled { get; set; } = true;
    public bool LearnFromQuarantine { get; set; } = true;
    public bool LearnFromProcesses { get; set; } = true;
    public bool LearnFromScripts { get; set; } = true;

    /// <summary>Score minimal d'une menace pour qu'elle soit apprise (les simples soupçons ne sont pas retenus).</summary>
    public int LearnThreshold { get; set; } = 80;
    public ImmuneReactivity Reactivity { get; set; } = ImmuneReactivity.Equilibree;
    public bool NegativeSelection { get; set; } = true;
    public SelfDepth SelfDepth { get; set; } = SelfDepth.Standard;
    public bool AutoHunt { get; set; } = true;
    public HuntScope HuntScope { get; set; } = HuntScope.ZonesChaudes;

    /// <summary>Phagos met en quarantaine les copies identiques de la menace trouvées ailleurs.</summary>
    public bool CleanDebris { get; set; } = true;

    /// <summary>Les adresses IP trouvées dans une menace sont coupées par le pare-feu.</summary>
    public bool BlockIndicators { get; set; } = true;

    /// <summary>Fièvre : après une infection, les sentinelles redoublent d'effort pendant quelques heures.</summary>
    public bool FeverAfterInfection { get; set; } = true;
    public int FeverHours { get; set; } = 2;

    /// <summary>0 = mémoire à vie (comme les vraies cellules mémoire). Sinon, oubli des souvenirs jamais revus.</summary>
    public int RetentionDays { get; set; }
    public int Capacity { get; set; } = 5000;

    public void Normalize()
    {
        LearnThreshold = Math.Clamp(LearnThreshold, 50, 100);
        FeverHours = Math.Clamp(FeverHours, 1, 24);
        RetentionDays = Math.Clamp(RetentionDays, 0, 3650);
        Capacity = Math.Clamp(Capacity, 100, 50_000);
    }

    /// <summary>Part des épitopes à retrouver et ressemblance minimale d'un script, selon la réactivité.</summary>
    public (double Epitopes, double Sketch) Thresholds() => Reactivity switch
    {
        ImmuneReactivity.Specifique => (0.55, 0.85),
        ImmuneReactivity.Large => (0.25, 0.60),
        _ => (0.38, 0.72)
    };
}

public sealed class GanglionInfo
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public string Glyph { get; set; } = "";
    public int Souvenirs { get; set; }
    public int Antibodies { get; set; }
    public int Hits { get; set; }
}

public static class ImmuneCatalog
{
    public static readonly (string Id, string Name, string Glyph, string Description)[] Ganglions =
    {
        ("programmes", "Programmes", "\uE7AC", "Exécutables et bibliothèques : empreintes, sections de code, fragments."),
        ("scripts", "Scripts", "\uE943", "PowerShell, VBScript, JavaScript, fichiers de commandes : esquisses qui déjouent le renommage."),
        ("documents", "Documents", "\uE8A5", "Macros, PDF, raccourcis piégés, archives."),
        ("comportements", "Comportements", "\uE9D9", "Lignes de commande d'attaques déjà bloquées : relancées, elles sont reconnues."),
        ("reseau", "Réseau", "\uE774", "Adresses contactées par les menaces, coupées par le pare-feu."),
        ("vaccins", "Vaccins", "\uE95E", "Ce que vous avez appris vous-même à Rempart.")
    };

    public static string GanglionOf(FileKind kind, string? path)
    {
        if ((kind & FileKind.PE) != 0)
        {
            return "programmes";
        }

        if ((kind & FileKind.Script) != 0)
        {
            return "scripts";
        }

        string ext = Path.GetExtension(path ?? "").ToLowerInvariant();
        return ext is ".ps1" or ".psm1" or ".vbs" or ".vbe" or ".js" or ".jse" or ".wsf" or ".hta" or ".bat" or ".cmd" ? "scripts" : "documents";
    }

    public static string KindName(AntibodyKind kind) => kind switch
    {
        AntibodyKind.Empreinte => "Empreinte exacte",
        AntibodyKind.Section => "Section de code",
        AntibodyKind.Epitopes => "Fragments",
        AntibodyKind.Esquisse => "Esquisse de script",
        AntibodyKind.Commande => "Ligne de commande",
        AntibodyKind.Reseau => "Adresse réseau",
        AntibodyKind.Yara => "Règle YARA",
        _ => "Motif"
    };
}

/// <summary>Événement du journal immunitaire (affiché comme une chronique).</summary>
public sealed class ImmuneEvent
{
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
    public string Agent { get; set; } = "";
    public string Text { get; set; } = "";
    public Severity Severity { get; set; } = Severity.Info;
    public string? SouvenirId { get; set; }
}

public sealed class ImmuneStatus
{
    public ImmuneSettings Settings { get; set; } = new();
    public string StateText { get; set; } = "";

    /// <summary>0 calme, 1 vigilance, 2 inflammation, 3 fièvre.</summary>
    public int Inflammation { get; set; }
    public string InflammationText { get; set; } = "Calme";
    public int Souvenirs { get; set; }
    public int ActiveAntibodies { get; set; }
    public int EliminatedAntibodies { get; set; }
    public int Recognitions { get; set; }
    public int RecognitionsToday { get; set; }
    public int Variants { get; set; }
    public int Tolerances { get; set; }
    public bool SelfReady { get; set; }
    public int SelfFiles { get; set; }
    public long SelfFragments { get; set; }
    public DateTime? SelfBuiltUtc { get; set; }
    public string SelfText { get; set; } = "";
    public int BlockedAddresses { get; set; }
    public List<AgentInfo> Agents { get; set; } = new();
    public List<GanglionInfo> Ganglions { get; set; } = new();
    public List<ImmuneEvent> Journal { get; set; } = new();
}

/// <summary>Vaccin : ce que vous apprenez vous-même à Rempart.</summary>
public sealed class ImmuneVaccineRequest
{
    public AntibodyKind Kind { get; set; }

    /// <summary>Empreinte, texte, octets en hexadécimal, adresse, règle YARA, commande — ou chemin d'un fichier à apprendre.</summary>
    public string Value { get; set; } = "";
    public string Name { get; set; } = "";
    public bool FromFile { get; set; }
}

public sealed class ImmuneToleranceRequest
{
    public string? SouvenirId { get; set; }
    public string? AntibodyId { get; set; }
    public string? Sha256 { get; set; }
    public string? Path { get; set; }
    public string Reason { get; set; } = "";
}

public sealed record ImmuneIdRequest(string Id);

public sealed record ImmunePathRequest(string Path);

public sealed record ImmuneHuntRequest(HuntScope Scope);

public sealed record ImmuneNoteRequest(string Id, string? Name, string? Note, bool? Pinned);

public sealed record ImmuneAntibodyRequest(string SouvenirId, string AntibodyId, bool Enabled);

/// <summary>Un souvenir tel qu'affiché dans la liste (sans les fragments).</summary>
public sealed class ImmuneSouvenirSummary
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Lineage { get; set; } = "";
    public string Ganglion { get; set; } = "";
    public DateTime FirstSeenUtc { get; set; }
    public DateTime LastSeenUtc { get; set; }
    public int Encounters { get; set; }
    public string Source { get; set; } = "";
    public string? SamplePath { get; set; }
    public string? Sha256 { get; set; }
    public long Size { get; set; }
    public ThreatCategory Category { get; set; }
    public int Score { get; set; }
    public string Stage { get; set; } = "";
    public string? StageText { get; set; }
    public int Antibodies { get; set; }
    public int ActiveAntibodies { get; set; }
    public int Hits { get; set; }
    public bool IsVariant { get; set; }
    public int Variants { get; set; }
    public bool Pinned { get; set; }
    public string Note { get; set; } = "";
    public string Kinds { get; set; } = "";
    public int Debris { get; set; }
}

/// <summary>Un anticorps tel qu'affiché (les fragments sont seulement comptés).</summary>
public sealed class AntibodyView
{
    public string Id { get; set; } = "";
    public AntibodyKind Kind { get; set; }
    public string KindName { get; set; } = "";
    public AntibodyState State { get; set; }
    public string? Value { get; set; }
    public int Fragments { get; set; }
    public int Required { get; set; }
    public int Conserved { get; set; }
    public int Hits { get; set; }
    public DateTime? LastHitUtc { get; set; }
    public string? LastHitPath { get; set; }
    public string? RejectReason { get; set; }
    public string Forger { get; set; } = "";
    public DateTime CreatedUtc { get; set; }
}

public sealed class ImmuneSouvenirDetail
{
    public ImmuneSouvenirSummary Summary { get; set; } = new();
    public List<AntibodyView> Antibodies { get; set; } = new();
    public List<string> Indicators { get; set; } = new();
    public List<string> Fragments { get; set; } = new();
    public List<string> Debris { get; set; } = new();

    /// <summary>Les autres membres de la lignée (parent, variantes).</summary>
    public List<ImmuneSouvenirSummary> Family { get; set; } = new();
    public List<ImmuneEvent> History { get; set; } = new();
}

public sealed class ImmuneFinding
{
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public int Score { get; set; }
}

/// <summary>Résultat de « Tester un fichier contre la mémoire ».</summary>
public sealed class ImmuneTestResult
{
    public string Path { get; set; } = "";
    public bool Recognized { get; set; }
    public string Verdict { get; set; } = "";
    public List<ImmuneFinding> Findings { get; set; } = new();
    public double DurationMs { get; set; }
}

public sealed class ImmuneVaccineResult
{
    public bool Ok { get; set; }
    public string Message { get; set; } = "";
    public string? SouvenirId { get; set; }
}
