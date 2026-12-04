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
    public string? SkipReason { get; set; }
    public string? Error { get; set; }
    public double DurationMs { get; set; }
    public DateTime ScannedUtc { get; set; } = DateTime.UtcNow;
    public ActionTaken Action { get; set; }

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
