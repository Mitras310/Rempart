namespace Rempart.Core.Models;

/// <summary>Identifiants stables des boucliers.</summary>
public static class ShieldIds
{
    public const string FileSystem = "files";
    public const string Process = "process";
    public const string Ransomware = "ransomware";
    public const string Spyware = "spyware";
    public const string Script = "script";
    public const string Network = "network";
    public const string Persistence = "persistence";

    public static readonly string[] All = { FileSystem, Process, Ransomware, Spyware, Script, Network, Persistence };
}

/// <summary>Configuration persistée (C:\ProgramData\Rempart\settings.json).</summary>
public sealed class AppSettings
{
    public Dictionary<string, bool> Shields { get; set; } = ShieldIds.All.ToDictionary(id => id, _ => true);

    public Sensitivity Sensitivity { get; set; } = Sensitivity.Standard;

    public ResponseMode ResponseMode { get; set; } = ResponseMode.Automatic;

    /// <summary>Suspend chaque nouveau processus inconnu le temps de l'analyser (blocage pré-exécution).</summary>
    public bool LaunchBlocking { get; set; } = true;

    /// <summary>Fichiers leurres anti-ransomware dans les dossiers utilisateur.</summary>
    public bool CanaryFiles { get; set; } = true;

    public bool ScanArchives { get; set; } = true;

    /// <summary>
    /// Cerveau « programmes » : modèle de détection entraîné, qui juge les programmes Windows d'après leur structure
    /// (sur ce PC, sans Internet). Désactivable, notamment pour mesurer ce qu'il apporte.
    /// </summary>
    public bool ProgramBrain { get; set; } = true;

    /// <summary>
    /// Cerveau « comportement » (fil d'attaque) : relie les indices d'une même famille de processus et réagit quand elle
    /// enchaîne plusieurs étapes d'attaque. Désactivable, notamment pour mesurer ce qu'il apporte.
    /// </summary>
    public bool AttackStory { get; set; } = true;

    /// <summary>
    /// Cerveau « scripts » : déplie les scripts Windows camouflés (morceaux recollés, Base64, codes de caractères...) dès leur
    /// arrivée et juge ce qu'ils cherchent à faire. Désactivable, notamment pour mesurer ce qu'il apporte.
    /// </summary>
    public bool ScriptBrain { get; set; } = true;

    /// <summary>
    /// Cerveau « mémoire du PC » : retient, sur ce PC seulement, les programmes utilisés chaque jour et qui les lance. Un
    /// programme habituel n'est pas une livraison du jour ; une nouveauté jamais vue pèse un peu dans l'enquête.
    /// </summary>
    public bool MemoryBrain { get; set; } = true;

    /// <summary>
    /// Cerveau « Vigilance » : redouble d'attention aux moments à risque (archive téléchargée qu'on extrait, installateur ou
    /// programme téléchargé qu'on lance, script reçu qu'on ouvre) et retient d'où vient chaque fichier qu'ils déposent.
    /// </summary>
    public bool VigilanceBrain { get; set; } = true;

    /// <summary>
    /// Cerveau « Adaptation » : règle l'effort du travail de fond (sentinelles, analyses complètes) sur la puissance du PC et ce
    /// qui s'y passe. La protection en temps réel, les règles et les seuils n'en dépendent jamais.
    /// </summary>
    public bool AdaptationBrain { get; set; } = true;

    /// <summary>
    /// Cerveau « Gardien du réseau » : observe ce que les programmes inconnus font d'Internet et du réseau local (rythme des
    /// contacts, sites de rendez-vous, volumes envoyés). Ni les navigateurs, ni les logiciels signés, ni le contenu des échanges.
    /// </summary>
    public bool NetworkBrain { get; set; } = true;

    /// <summary>
    /// Le gardien du réseau a le droit d'agir : ses indices comptent dans l'enquête (pause, réseau coupé). Faux : il observe et
    /// note ce qu'il aurait fait, sans rien changer à la protection.
    /// </summary>
    public bool NetworkBrainActs { get; set; }

    /// <summary>
    /// Baisser la protection (couper un bouclier, exclure un dossier, restaurer un virus…) demande l'accord de Windows. Sans cela, un virus
    /// sans aucun droit pourrait cliquer à la place de l'utilisateur.
    /// </summary>
    public bool ConfirmWeakening { get; set; } = true;

    public int MaxFileSizeMB { get; set; } = 200;

    public bool Notifications { get; set; } = true;

    public bool ScanRemovableDrives { get; set; } = true;

    /// <summary>Coupe immédiatement le réseau d'un processus détecté comme menace (anti-exfiltration).</summary>
    public bool AutoBlockNetworkOnThreat { get; set; } = true;

    /// <summary>Active la journalisation des blocs de script PowerShell (stratégie Windows) pour le bouclier Scripts.</summary>
    public bool PowerShellScriptBlockLogging { get; set; }

    /// <summary>Que faire des fichiers téléchargés par un script ou un outil en ligne de commande ?</summary>
    public TransferPolicy ScriptDownloads { get; set; } = TransferPolicy.Watch;

    public List<string> BlockedApps { get; set; } = new();

    public List<string> BlockedIps { get; set; } = new();

    public bool IsShieldEnabled(string id) => !Shields.TryGetValue(id, out bool enabled) || enabled;

    /// <summary>Seuils (malveillant, suspect) selon la sensibilité choisie.</summary>
    public (int Malicious, int Suspicious) Thresholds => Sensitivity switch
    {
        Sensitivity.High => (70, 40),
        Sensitivity.Maximum => (60, 30),
        _ => (80, 50)
    };

    public AppSettings Clone()
    {
        var json = System.Text.Json.JsonSerializer.Serialize(this, Ipc.IpcProtocol.Json);
        return System.Text.Json.JsonSerializer.Deserialize<AppSettings>(json, Ipc.IpcProtocol.Json) ?? new AppSettings();
    }

    public void Normalize()
    {
        Shields ??= new Dictionary<string, bool>();
        foreach (var id in ShieldIds.All)
        {
            if (!Shields.ContainsKey(id))
            {
                Shields[id] = true;
            }
        }

        BlockedApps ??= new List<string>();
        BlockedIps ??= new List<string>();
        if (MaxFileSizeMB < 1)
        {
            MaxFileSizeMB = 1;
        }

        if (MaxFileSizeMB > 4096)
        {
            MaxFileSizeMB = 4096;
        }
    }
}
