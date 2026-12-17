using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>
/// Contrôle local des règles téléchargées. Chaque version de Rempart passe le contrôle des fichiers sains
/// (<c>scripts\marge-sains.ps1</c>) ; les règles publiques téléchargées par « Mettre à jour les signatures », elles, arrivent
/// sans ce contrôle. Avant de les adopter, Rempart les essaie donc sur les fichiers de CE PC, là où une règle YARA peut
/// changer un verdict (fichiers non signés, hors des dossiers d'installation) : un fichier qui ne passe la ligne d'alerte
/// qu'avec le nouveau paquet fait mettre « en observation » les règles nouvelles qui ont réagi sur lui.
/// <para>
/// Une règle en observation reste active partout, mais elle peut seulement alerter : elle ne fait jamais mettre un fichier
/// en quarantaine à elle seule. Rien ne se décide tout seul, ni au bout d'un délai : c'est l'utilisateur qui tranche, fichier
/// par fichier — faire confiance à CE fichier (par son empreinte, pour cette règle seulement : elle reste active pour tout le
/// reste) ou le traiter comme une menace. Une règle sort d'observation quand plus aucun fichier n'attend de décision pour elle.
/// </para>
/// </summary>
public sealed class RuleHold
{
    /// <summary>Phrase ajoutée à un indice retenu.</summary>
    public const string Note = "règle récente en observation sur ce PC : elle peut alerter, pas mettre en quarantaine, tant que vous n'avez pas décidé (Paramètres > Base de signatures)";

    private readonly HashSet<string> _held = new(StringComparer.Ordinal);
    private readonly HashSet<string> _trusted = new(StringComparer.Ordinal);

    public static RuleHold None { get; } = new(new RuleHoldState());

    public RuleHold(RuleHoldState state)
    {
        State = state;
        foreach (var file in state.Pending)
        {
            foreach (string rule in file.Rules)
            {
                _held.Add(rule);
            }
        }

        foreach (var t in state.Trusted)
        {
            if (t.Sha256.Length > 0 && t.Rule.Length > 0)
            {
                _trusted.Add(Key(t.Sha256, t.Rule));
            }
        }

        var text = new StringBuilder();
        foreach (string rule in _held.Order(StringComparer.Ordinal))
        {
            text.Append(rule).Append('\n');
        }

        text.Append('|');
        foreach (string key in _trusted.Order(StringComparer.Ordinal))
        {
            text.Append(key).Append('\n');
        }

        Stamp = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text.ToString())), 0, 8);
    }

    public RuleHoldState State { get; }

    /// <summary>Empreinte courte des règles retenues et des confiances (connaissance des sentinelles).</summary>
    public string Stamp { get; }

    public bool IsEmpty => _held.Count == 0 && _trusted.Count == 0;

    public int HeldRuleCount => _held.Count;

    /// <summary>Vrai si cet indice vient d'une règle en observation.</summary>
    public bool IsHeld(string ruleId) => _held.Contains(ruleId);

    /// <summary>Vrai si l'utilisateur a fait confiance à ce fichier précis pour cette règle.</summary>
    public bool IsTrusted(string? sha256, string ruleId) => sha256 is { Length: > 0 } && _trusted.Contains(Key(sha256, ruleId));

    private static string Key(string sha256, string rule) => sha256.ToLowerInvariant() + "|" + rule;

    public static bool IsYaraRule(string ruleId) => ruleId.StartsWith("YARA.", StringComparison.Ordinal);

    /// <summary>
    /// Règles à mettre en observation pour un fichier analysé avec l'ancien paquet (<paramref name="before"/>) puis avec le
    /// nouveau (<paramref name="after"/>) : rien si le fichier alertait déjà ou n'alerte toujours pas ; sinon les règles YARA
    /// qui ne réagissent qu'avec le nouveau paquet, ou plus fort qu'avant.
    /// </summary>
    public static List<string> RulesToHold(ScanResult before, ScanResult after, int suspiciousThreshold)
    {
        var rules = new List<string>();
        if (before.Score >= suspiciousThreshold || after.Score < suspiciousThreshold)
        {
            return rules;
        }

        var old = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var f in before.Findings.Where(f => IsYaraRule(f.RuleId)))
        {
            old[f.RuleId] = Math.Max(f.Score, old.GetValueOrDefault(f.RuleId));
        }

        foreach (var f in after.Findings.Where(f => IsYaraRule(f.RuleId)))
        {
            if ((!old.TryGetValue(f.RuleId, out int was) || f.Score > was) && !rules.Contains(f.RuleId))
            {
                rules.Add(f.RuleId);
            }
        }

        return rules;
    }

    /// <summary>
    /// Ce que la règle recherche, d'après sa propre description (champ « description » de la règle YARA), sans le nom de la
    /// règle que le moteur y ajoute ; vide si la règle n'en a pas.
    /// </summary>
    public static string RuleDescription(string? findingDescription)
    {
        string text = (findingDescription ?? "").Trim();
        int cut = text.LastIndexOf(" — règle YARA ", StringComparison.Ordinal);
        if (cut >= 0)
        {
            return text[..cut].Trim();
        }

        return text.StartsWith("Règle YARA ", StringComparison.Ordinal) ? "" : text.TrimEnd('.');
    }

    /// <summary>
    /// Reprendre une réponse « c'est un fichier sain » : les confiances accordées à ce fichier (même empreinte) sont retirées
    /// et le fichier attend de nouveau une décision, ses règles de nouveau en observation. Rend null si rien n'était approuvé.
    /// </summary>
    public static RuleHoldState? Revoke(RuleHoldState state, string sha256)
    {
        var taken = state.Trusted.Where(t => t.Sha256.Equals(sha256, StringComparison.OrdinalIgnoreCase)).ToList();
        if (taken.Count == 0)
        {
            return null;
        }

        var first = taken[0];
        var back = new HeldFile
        {
            Path = first.Path, Sha256 = first.Sha256, Rules = taken.Select(t => t.Rule).Distinct(StringComparer.Ordinal).ToList(),
            ScoreBefore = first.ScoreBefore, ScoreAfter = first.ScoreAfter, FoundUtc = DateTime.UtcNow,
            Descriptions = taken.Where(t => t.Description.Length > 0).GroupBy(t => t.Rule, StringComparer.Ordinal)
                .ToDictionary(g => g.Key, g => g.First().Description, StringComparer.Ordinal)
        };
        return new RuleHoldState
        {
            CheckedUtc = state.CheckedUtc, FilesChecked = state.FilesChecked, Complete = state.Complete,
            Pending = state.Pending.Where(p => !p.Sha256.Equals(sha256, StringComparison.OrdinalIgnoreCase)).Append(back).ToList(),
            Trusted = state.Trusted.Where(t => !taken.Contains(t)).ToList()
        };
    }

    /// <summary>Confiances accordées pour un fichier retenu : une par règle, avec ce qu'il faut pour reposer la question.</summary>
    public static IEnumerable<TrustedRuleFile> TrustFor(HeldFile file) => file.Rules.Select(rule => new TrustedRuleFile
    {
        Sha256 = file.Sha256, Rule = rule, Path = file.Path, AddedUtc = DateTime.UtcNow, ScoreBefore = file.ScoreBefore,
        ScoreAfter = file.ScoreAfter, Description = file.Descriptions.GetValueOrDefault(rule) ?? ""
    });

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public static RuleHoldState LoadState(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                return JsonSerializer.Deserialize<RuleHoldState>(File.ReadAllText(path), JsonOptions) ?? new RuleHoldState();
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
        }

        return new RuleHoldState();
    }

    public static RuleHold Load(string path) => new(LoadState(path));

    public static void Save(string path, RuleHoldState state)
    {
        string temp = path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(state, JsonOptions));
        File.Move(temp, path, overwrite: true);
    }
}

/// <summary>État enregistré du contrôle local des règles (dossier de données de Rempart).</summary>
public sealed class RuleHoldState
{
    public int Version { get; set; } = 1;

    /// <summary>Dernier contrôle d'un paquet téléchargé.</summary>
    public DateTime? CheckedUtc { get; set; }

    public int FilesChecked { get; set; }

    /// <summary>Faux si le contrôle s'est arrêté avant la fin (limite de durée ou de nombre de fichiers).</summary>
    public bool Complete { get; set; } = true;

    /// <summary>Fichiers qui attendent une décision ; leurs règles sont en observation.</summary>
    public List<HeldFile> Pending { get; set; } = new();

    /// <summary>Fichiers auxquels l'utilisateur a fait confiance, chacun pour une règle seulement.</summary>
    public List<TrustedRuleFile> Trusted { get; set; } = new();
}

public sealed class HeldFile
{
    public string Path { get; set; } = "";
    public string Sha256 { get; set; } = "";

    /// <summary>Règles nouvelles qui ont réagi sur ce fichier (identifiants « YARA.nom »).</summary>
    public List<string> Rules { get; set; } = new();

    /// <summary>Score final avec l'ancien paquet, puis avec le nouveau.</summary>
    public int ScoreBefore { get; set; }
    public int ScoreAfter { get; set; }
    public DateTime FoundUtc { get; set; }

    /// <summary>Ce que recherche chaque règle (sa propre description), par identifiant ; absente si la règle n'en a pas.</summary>
    public Dictionary<string, string> Descriptions { get; set; } = new(StringComparer.Ordinal);
}

public sealed class TrustedRuleFile
{
    public string Sha256 { get; set; } = "";
    public string Rule { get; set; } = "";
    public string Path { get; set; } = "";
    public DateTime AddedUtc { get; set; }

    /// <summary>Gardés pour reposer la question si l'utilisateur reprend sa réponse.</summary>
    public string Description { get; set; } = "";
    public int ScoreBefore { get; set; }
    public int ScoreAfter { get; set; }
}
