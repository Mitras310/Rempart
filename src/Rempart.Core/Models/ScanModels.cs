using System.Text.Json.Serialization;

namespace Rempart.Core.Models;

/// <summary>Un indicateur de menace relevé par un moteur (règle, heuristique, signature).</summary>
public sealed class ThreatFinding
{
    public string RuleId { get; set; } = "";
    public string Name { get; set; } = "";
    public ThreatCategory Category { get; set; }
    public int Score { get; set; }
    public string Description { get; set; } = "";

    /// <summary>
    /// Témoin unique : cet indice peut donner l'alerte, mais pas faire mettre un fichier en quarantaine sans un autre indice
    /// indépendant (voir <c>DecisionCenter</c>). Avis du modèle de détection sous son palier « quasi certain », ou contenu
    /// d'une boîte jugé ainsi.
    /// </summary>
    public bool NeedsWitness { get; set; }

    public ThreatFinding()
    {
    }

    public ThreatFinding(string ruleId, string name, ThreatCategory category, int score, string description)
    {
        RuleId = ruleId;
        Name = name;
        Category = category;
        Score = score;
        Description = description;
    }

    public override string ToString() => $"[{Score,3}] {Name} - {Description}";
}

/// <summary>Résultat complet de l'analyse d'un fichier ou d'un contenu mémoire.</summary>
public sealed class ScanResult
{
    public string Path { get; set; } = "";
    public string? InnerPath { get; set; }
    public string? Sha256 { get; set; }
    public long Size { get; set; }
    public FileKind Kind { get; set; }
    public Verdict Verdict { get; set; }
    public int Score { get; set; }
    public string? ThreatName { get; set; }
    public ThreatCategory Category { get; set; }
    public TrustLevel Trust { get; set; }
    public string? Signer { get; set; }
    public List<ThreatFinding> Findings { get; set; } = new();
    public bool Skipped { get; set; }

    /// <summary>
    /// Un script n'a pas pu être exécuté jusqu'au bout dans le bac à sable parce que le PC était surchargé : le fichier doit être relu
    /// plus tard, et ce résultat n'est pas gardé en mémoire.
    /// </summary>
    [JsonIgnore]
    public bool Incomplete { get; set; }

    public string? SkipReason { get; set; }
    public string? Error { get; set; }
    public double DurationMs { get; set; }
    public DateTime ScannedUtc { get; set; } = DateTime.UtcNow;
    public ActionTaken Action { get; set; }

    /// <summary>
    /// Score avant les réductions de confiance (signature, emplacement protégé) : marge réelle d'un fichier sain si la même
    /// copie se trouvait ailleurs (Téléchargements…). Mesures seulement.
    /// </summary>
    [JsonIgnore]
    public int RawScore { get; set; }

    /// <summary>Verdict retenu sous la quarantaine faute d'un second indice indépendant (témoin unique).</summary>
    public bool AwaitsWitness { get; set; }

    /// <summary>Verdict retenu sous la quarantaine parce qu'il ne tient qu'à des règles téléchargées en observation.</summary>
    public bool RuleHeld { get; set; }

    /// <summary>Probabilité « malveillant » donnée par le cerveau (programmes seulement ; null s'il n'a pas jugé le fichier).</summary>
    public double? BrainProbability { get; set; }

    /// <summary>Avis plus sévère du modèle d'avant, en attente d'un second indice (voir <see cref="Engine.DecisionCenter.Settle"/>).</summary>
    [JsonIgnore]
    public Engine.Ml.BrainVerdict? BrainDissent { get; set; }

    /// <summary>
    /// Installateur dont l'emballage est authentique, lu en entier et jugé sur son contenu : l'avis du modèle sur l'emballage n'a plus d'objet
    /// (il est le même pour tous les logiciels qui l'utilisent).
    /// </summary>
    [JsonIgnore]
    public bool ContentJudged { get; set; }

    /// <summary>Contenu d'un installateur lu en partie seulement, parce que le programme attendait pour démarrer : ce résultat n'est pas gardé.</summary>
    [JsonIgnore]
    public bool CutShort { get; set; }

    [JsonIgnore]
    public string DisplayPath => InnerPath is null ? Path : $"{Path} » {InnerPath}";

    [JsonIgnore]
    public bool IsThreat => Verdict != Verdict.Clean;

    public static ScanResult SkippedResult(string path, string reason) => new()
    {
        Path = path,
        Skipped = true,
        SkipReason = reason,
        Verdict = Verdict.Clean
    };
}

/// <summary>Analyse d'une ligne de commande de processus.</summary>
public sealed class CommandLineAnalysis
{
    public int Score { get; set; }
    public List<ThreatFinding> Findings { get; set; } = new();
    public ThreatCategory Category { get; set; }
    public string? ThreatName { get; set; }
    public string? DecodedPayload { get; set; }

    /// <summary>Fichier qu'un outil de transfert va créer, s'il est connu.</summary>
    public string? TransferDestination { get; set; }

    /// <summary>Usage d'un outil légitime à garder à l'œil (« TOOL. »), le plus fort d'abord.</summary>
    public ThreatFinding? ToolFinding => Findings.Where(f => f.RuleId.StartsWith("CMD.TOOL.", StringComparison.Ordinal)).MaxBy(f => f.Score);
}
