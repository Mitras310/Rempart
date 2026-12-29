namespace Rempart.Core.Models;

/// <summary>Événement du moniteur d'activité en direct.</summary>
public sealed class ActivityEvent
{
    public long Seq { get; set; }
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
    public ActivityKind Kind { get; set; }
    public Severity Severity { get; set; }
    public string Title { get; set; } = "";
    public string? Detail { get; set; }
    public string? ProcessName { get; set; }
    public int? Pid { get; set; }
    public string? Path { get; set; }
    public string? ShieldId { get; set; }
    public ActionTaken Action { get; set; }
    public string? ThreatName { get; set; }
    public int Score { get; set; }

    /// <summary>Programme arrêté, mis en pause ou signalé : l'interface propose « Faire confiance ».</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool CanTrustProgram => !string.IsNullOrEmpty(Path) && ThreatName is not null &&
                                   Action is ActionTaken.Terminated or ActionTaken.Suspended or ActionTaken.Logged or ActionTaken.Blocked;

    /// <summary>Fichier mis en quarantaine : l'interface propose d'ouvrir la quarantaine pour le restaurer.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsQuarantined => Action == ActionTaken.Quarantined;

    // ------------------------------------------------------------------ Répétitions

    private const int MaxEarlier = 8;
    private string? _repeatKey;

    /// <summary>Ce dont parle la ligne quand son détail change à chaque fois : la règle, le programme et celui qui l'a demandé.</summary>
    public string? Subject { get; set; }

    /// <summary>
    /// Deux lignes de même clé n'en font qu'une à l'écran, avec un compteur ; le journal sur le disque les garde toutes. Même jour, même
    /// gravité, même fichier, même demandeur. Ce que Rempart a arrêté, bloqué ou isolé n'est jamais regroupé : chaque fois compte.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string? RepeatKey => Severity is Severity.Info or Severity.Critical || Action is not (ActionTaken.None or ActionTaken.Logged) ? null
        : _repeatKey ??= string.Join('\n', TimestampUtc.ToLocalTime().ToString("yyyyMMdd"), Kind, Severity, Action, Score, ShieldId, Title, ThreatName, Path, Subject ?? Detail);

    [System.Text.Json.Serialization.JsonIgnore]
    public int Repeats { get; private set; } = 1;

    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsRepeated => Repeats > 1;

    [System.Text.Json.Serialization.JsonIgnore]
    public DateTime FirstUtc { get; private set; }

    /// <summary>Les fois précédentes, de la plus récente à la plus ancienne (les huit dernières).</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyList<ActivityEvent> Earlier { get; private set; } = Array.Empty<ActivityEvent>();

    /// <summary>Les mêmes, pour l'écran : l'heure et ce qui change, la commande le plus souvent. Rien si tout est pareil.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyList<EarlierLine> EarlierLines => Earlier.Select(e => new EarlierLine(e.TimestampUtc, e.Brief == Brief ? "" : e.Brief)).ToArray();

    private string Brief => Detail is null ? "" : Detail.IndexOf(CommandMark, StringComparison.Ordinal) is var at and >= 0 ? Detail[(at + CommandMark.Length)..] : Detail;

    private const string CommandMark = " Commande : ";

    [System.Text.Json.Serialization.JsonIgnore]
    public string RepeatText => IsRepeated ? $"{Repeats} fois depuis {FirstUtc.ToLocalTime():HH\\:mm}" : "";

    /// <summary>Prend la place d'une ligne plus ancienne qui disait la même chose.</summary>
    public void Absorb(ActivityEvent older)
    {
        Repeats += older.Repeats;
        FirstUtc = older.IsRepeated ? older.FirstUtc : older.TimestampUtc;
        Earlier = older.Earlier.Prepend(older).Take(MaxEarlier).ToArray();
        older.Earlier = Array.Empty<ActivityEvent>();
    }

    /// <summary>Ajoute une ligne en tête ; celle qui disait la même chose disparaît, comptée dans la nouvelle.</summary>
    public static void AddTo(IList<ActivityEvent> lines, ActivityEvent added, int most, bool absorb = true)
    {
        for (int i = 0; added.RepeatKey is { } key && i < lines.Count; i++)
        {
            if (lines[i].RepeatKey == key)
            {
                if (absorb)
                {
                    added.Absorb(lines[i]);
                }

                lines.RemoveAt(i);
                break;
            }
        }

        lines.Insert(0, added);
        while (lines.Count > most)
        {
            lines.RemoveAt(lines.Count - 1);
        }
    }
}

public sealed record EarlierLine(DateTime TimestampUtc, string Text);

/// <summary>
/// Menace traitée par Rempart (page « Menaces bloquées »), reconstituée depuis le journal d'activité et enrichie de
/// l'état actuel : quarantaine, fichier présent, signature, approbation, et ce que ferait un déblocage.
/// </summary>
public sealed class ThreatRecord
{
    public string Id { get; set; } = "";
    public DateTime TimestampUtc { get; set; }
    public string Title { get; set; } = "";
    public string? Detail { get; set; }
    public string? ProcessName { get; set; }
    public string? Path { get; set; }
    public string? ShieldId { get; set; }
    public string? ShieldName { get; set; }
    public ActionTaken Action { get; set; }
    public string? ThreatName { get; set; }
    public int Score { get; set; }
    public int Occurrences { get; set; } = 1;

    /// <summary>Famille en clair (« Injection de code ») et explication pédagogique.</summary>
    public string Family { get; set; } = "";
    public string Explanation { get; set; } = "";

    /// <summary>État actuel en clair (« En quarantaine », « Approuvé »…).</summary>
    public string State { get; set; } = "";
    public string? QuarantineId { get; set; }
    public string? Sha256 { get; set; }
    public long? Size { get; set; }
    public bool FileExists { get; set; }
    public TrustLevel Trust { get; set; }
    public string? Publisher { get; set; }
    public bool Trusted { get; set; }
    public bool SystemTool { get; set; }
    public bool CanUnblock { get; set; }

    /// <summary>Ce que fera « Débloquer », dit avant d'agir.</summary>
    public string UnblockHint { get; set; } = "";
}

public sealed class QuarantineItem
{
    public string Id { get; set; } = "";
    public string OriginalPath { get; set; } = "";
    public string? Sha256 { get; set; }
    public long Size { get; set; }
    public string ThreatName { get; set; } = "";
    public ThreatCategory Category { get; set; }
    public int Score { get; set; }
    public string Source { get; set; } = "";
    public DateTime QuarantinedUtc { get; set; } = DateTime.UtcNow;
    public bool PendingDeletion { get; set; }

    /// <summary>Désigné par une seule règle téléchargée, sans autre indice : la mémoire immunitaire n'en condamne pas les versions voisines.</summary>
    public bool LoneRule { get; set; }
}

public sealed class Exclusion
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public ExclusionType Type { get; set; }
    public string Value { get; set; } = "";
    public string? Note { get; set; }
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// Contenu approuvé (null : l'adresse suffit, choix écrit par l'utilisateur dans les règles). Un autre fichier mis à la même place n'est
    /// pas celui qui a été approuvé : l'exclusion ne vaut plus pour lui.
    /// </summary>
    public string? Sha256 { get; set; }

    /// <summary>Éditeur du fichier approuvé, s'il était signé : ses mises à jour restent approuvées.</summary>
    public string? Signer { get; set; }
}

public sealed class ShieldInfo
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public bool Enabled { get; set; }
    public ShieldStatus Status { get; set; }
    public string StatusText { get; set; } = "";
    public long EventsProcessed { get; set; }
    public long ThreatsBlocked { get; set; }

    /// <summary>Ce que ce bouclier garde en ce moment (voir <see cref="ShieldFacts"/>) : montré quand on s'approche de son bastion.</summary>
    public Dictionary<string, long> Facts { get; set; } = new();
}

/// <summary>Chiffres propres à un bouclier.</summary>
public static class ShieldFacts
{
    public const string Drives = "drives", Decoys = "decoys", BlockedApps = "blockedApps", BlockedAddresses = "blockedAddresses",
        StartupEntries = "startupEntries", TasksAndServices = "tasksAndServices";
}

public sealed class Statistics
{
    public long FilesScanned { get; set; }
    public long ThreatsBlocked { get; set; }
    public long ProcessesMonitored { get; set; }
    public long ConnectionsMonitored { get; set; }
    public long ScriptsAnalyzed { get; set; }
    public DateTime? LastQuickScanUtc { get; set; }
    public DateTime? LastFullScanUtc { get; set; }
    public DateTime? LastThreatUtc { get; set; }
    public DateTime? LastSignatureUpdateUtc { get; set; }
    public DateTime FirstStartUtc { get; set; } = DateTime.UtcNow;
}

public sealed class PendingAlert
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
    public AlertKind Kind { get; set; }
    public Severity Severity { get; set; }
    public string Title { get; set; } = "";
    public string? Detail { get; set; }
    public int? Pid { get; set; }
    public string? ProcessName { get; set; }
    public string? Path { get; set; }
    public string? ThreatName { get; set; }
    public int Score { get; set; }
    public string? ShieldId { get; set; }

    /// <summary>Précisions ajoutées depuis que la question est posée.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public int Additions { get; set; }
}

public sealed class ScanProgress
{
    public string ScanId { get; set; } = "";
    public ScanKind Kind { get; set; }
    public ScanState State { get; set; }
    public long TotalFiles { get; set; }
    public long FilesScanned { get; set; }
    public int ThreatsFound { get; set; }
    public string? CurrentPath { get; set; }
    public DateTime StartedUtc { get; set; }
    public double ElapsedSeconds { get; set; }
    public List<ScanResult>? Results { get; set; }
    public string? Message { get; set; }
}

public sealed class ConnectionInfo
{
    public int Pid { get; set; }
    public string ProcessName { get; set; } = "";
    public string? ProcessPath { get; set; }
    public string Protocol { get; set; } = "TCP";
    public string LocalAddress { get; set; } = "";
    public int LocalPort { get; set; }
    public string RemoteAddress { get; set; } = "";
    public int RemotePort { get; set; }
    public string State { get; set; } = "";
    public DateTime FirstSeenUtc { get; set; } = DateTime.UtcNow;
    public bool Blocked { get; set; }
    public TrustLevel Trust { get; set; }
}

public sealed class FirewallRules
{
    public List<string> BlockedApps { get; set; } = new();
    public List<string> BlockedIps { get; set; } = new();
    public bool FirewallAvailable { get; set; }
    public string? FirewallStatus { get; set; }
}

/// <summary>Notification de menace neutralisée (affichée en toast par l'interface).</summary>
public sealed class DetectionNotice
{
    public string ThreatName { get; set; } = "";
    public string Target { get; set; } = "";
    public string Action { get; set; } = "";
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
}

public sealed class StatusSnapshot
{
    public ProtectionState State { get; set; } = ProtectionState.Unknown;
    public string StateText { get; set; } = "";
    public List<ShieldInfo> Shields { get; set; } = new();
    public Statistics Stats { get; set; } = new();
    public List<PendingAlert> Alerts { get; set; } = new();
    public ScanProgress? ActiveScan { get; set; }
    public string Version { get; set; } = "";
    public bool Elevated { get; set; }
    public bool RunningAsService { get; set; }
    public int RuleCount { get; set; }
    public int YaraRuleCount { get; set; }
    public int SignatureCount { get; set; }
    public int BlockedIpCount { get; set; }
    public bool SignatureUpdateRunning { get; set; }
    public string? SignatureUpdateMessage { get; set; }
    public bool HasAbuseChKey { get; set; }

    /// <summary>Contrôle local des règles téléchargées : dernier contrôle et fichiers qui attendent une décision.</summary>
    public RuleHoldInfo RuleHold { get; set; } = new();

    /// <summary>Mémoire du PC (cerveau 6) : programmes habituels retenus, et début de l'apprentissage (null si éteinte).</summary>
    public int MemoryProgramCount { get; set; }
    public DateTime? MemoryStartedUtc { get; set; }

    /// <summary>Fichiers dont Vigilance retient la provenance (null : cerveau éteint).</summary>
    public int? VigilanceFileCount { get; set; }

    /// <summary>Cerveau « Gardien du réseau » (null : éteint).</summary>
    public GuardianInfo? Guardian { get; set; }

    /// <summary>Cerveau « Adaptation » : puissance du PC et rythme du moment (null : éteint).</summary>
    public Rempart.Core.Engine.Adapting.AdaptationInfo? Adaptation { get; set; }
    public bool DriverConnected { get; set; }
    public string? DriverStatus { get; set; }
    public int QuarantineCount { get; set; }
    public ResponseMode ResponseMode { get; set; }
    public Sensitivity Sensitivity { get; set; }
    public DateTime StartedUtc { get; set; }
    public Dictionary<string, long> EtwCounters { get; set; } = new();
}

/// <summary>
/// Contrôle local des règles téléchargées, tel que l'écran « Base de signatures » le montre (voir <c>RuleHold</c>).
/// </summary>
public sealed class RuleHoldInfo
{
    public DateTime? CheckedUtc { get; set; }
    public int FilesChecked { get; set; }
    public bool Complete { get; set; } = true;
    public int HeldRuleCount { get; set; }
    public int PendingCount { get; set; }
    public int TrustedCount { get; set; }

    /// <summary>Les premiers fichiers qui attendent une décision.</summary>
    public List<Engine.HeldFile> Pending { get; set; } = new();

    /// <summary>Les dernières confiances accordées (fichier + règle), pour pouvoir revenir sur une réponse.</summary>
    public List<Engine.TrustedRuleFile> Trusted { get; set; } = new();
}

/// <summary>État du gardien du réseau, pour l'interface.</summary>
public sealed class GuardianInfo
{
    /// <summary>Faux : il observe seulement.</summary>
    public bool Acts { get; set; }

    /// <summary>Programmes inconnus suivis en ce moment.</summary>
    public int Watched { get; set; }
    public DateTime StartedUtc { get; set; }
    public int WouldHaveActed { get; set; }
    public int Acted { get; set; }
}
