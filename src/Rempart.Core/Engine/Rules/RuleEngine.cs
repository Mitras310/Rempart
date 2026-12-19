using System.Globalization;
using System.Text;
using System.Text.Json;
using Rempart.Core.Ipc;
using Rempart.Core.Models;

namespace Rempart.Core.Engine.Rules;

/// <summary>
/// Compile toutes les règles en deux automates Aho-Corasick (texte insensible à la casse + octets exacts)
/// et évalue les règles à partir des motifs trouvés. Thread-safe : l'état de recherche est externe (<see cref="MatchState"/>).
/// </summary>
public sealed class RuleEngine
{
    private readonly List<DetectionRule> _rules;
    private readonly AhoCorasick _caseInsensitive;
    private readonly AhoCorasick _exact;
    private readonly int[] _ciMap;
    private readonly int[] _exactMap;
    private readonly int[][][] _ruleGroups;
    private readonly int _logicalCount;

    /// <summary>Par règle : motif → mots ordinaires qui le contiennent (null : aucun).</summary>
    private readonly Dictionary<int, int[]>?[] _ordinary;

    public IReadOnlyList<DetectionRule> Rules => _rules;

    public int LogicalPatternCount => _logicalCount;

    public RuleEngine(IEnumerable<DetectionRule> rules)
    {
        _rules = rules.Where(r => r.Groups.Length > 0 && !string.IsNullOrWhiteSpace(r.Id)).ToList();

        var logicalIds = new Dictionary<string, int>(StringComparer.Ordinal);
        var ciPatterns = new List<byte[]>();
        var ciMap = new List<int>();
        var exactPatterns = new List<byte[]>();
        var exactMap = new List<int>();

        int TextPattern(string pattern)
        {
            string lower = pattern.ToLowerInvariant();
            if (!logicalIds.TryGetValue("t:" + lower, out int logical))
            {
                logical = logicalIds.Count;
                logicalIds["t:" + lower] = logical;
                ciPatterns.Add(Encoding.UTF8.GetBytes(lower));
                ciMap.Add(logical);
                if (lower.Length >= 3)
                {
                    ciPatterns.Add(Encoding.Unicode.GetBytes(lower));
                    ciMap.Add(logical);
                }
            }

            return logical;
        }

        _ruleGroups = new int[_rules.Count][][];
        _ordinary = new Dictionary<int, int[]>?[_rules.Count];
        for (int r = 0; r < _rules.Count; r++)
        {
            var rule = _rules[r];
            _ruleGroups[r] = new int[rule.Groups.Length][];
            for (int g = 0; g < rule.Groups.Length; g++)
            {
                var ids = new List<int>();
                foreach (string raw in rule.Groups[g])
                {
                    string pattern = DetectionRule.Clean(raw);
                    if (pattern.Length == 0)
                    {
                        continue;
                    }

                    bool isHex = pattern.StartsWith("hex:", StringComparison.OrdinalIgnoreCase);
                    if (!isHex)
                    {
                        int text = TextPattern(pattern);
                        ids.Add(text);
                        var words = rule.OrdinaryWords.Select(DetectionRule.Clean)
                            .Where(w => w.Length > pattern.Length && w.Contains(pattern, StringComparison.OrdinalIgnoreCase)).Select(TextPattern).Distinct().ToArray();
                        if (words.Length > 0)
                        {
                            (_ordinary[r] ??= new())[text] = words;
                        }

                        continue;
                    }

                    string key = "h:" + pattern[4..].Replace(" ", string.Empty).ToUpperInvariant();
                    if (!logicalIds.TryGetValue(key, out int logical))
                    {
                        logical = logicalIds.Count;
                        logicalIds[key] = logical;
                        byte[]? bytes = ParseHex(pattern[4..]);
                        if (bytes is { Length: > 0 })
                        {
                            exactPatterns.Add(bytes);
                            exactMap.Add(logical);
                        }
                    }

                    ids.Add(logical);
                }

                _ruleGroups[r][g] = ids.Distinct().ToArray();
            }
        }

        _logicalCount = logicalIds.Count;
        _caseInsensitive = new AhoCorasick(ciPatterns);
        _exact = new AhoCorasick(exactPatterns);
        _ciMap = ciMap.ToArray();
        _exactMap = exactMap.ToArray();
    }

    public MatchState NewState() => new(_logicalCount);

    public void Feed(MatchState state, ReadOnlySpan<byte> data)
    {
        _caseInsensitive.Scan(data, ref state.CaseInsensitiveState, true, state, _ciMap);
        if (_exact.PatternCount > 0)
        {
            _exact.Scan(data, ref state.ExactState, false, state, _exactMap);
        }

        state.BytesFed += data.Length;
    }

    /// <summary>Évalue les règles pour un type de contenu donné (et son extension, « .js » par exemple, si connue).</summary>
    public List<ThreatFinding> Evaluate(MatchState state, FileKind kind, bool commandLine = false, string? extension = null)
    {
        var findings = new List<ThreatFinding>();
        if (state.MatchedCount == 0)
        {
            return findings;
        }

        // Contenu non exécutable (texte brut, données inconnues, image disque) : seules les règles définitives s'appliquent.
        bool definitiveOnly = !commandLine && kind is FileKind.Unknown or FileKind.Text or FileKind.DiskImage;
        // Texte « à lire » (.txt, .log, .md…) : un rapport ou un journal qui CITE une attaque n'est pas une attaque.
        // Seuls les fichiers de test (EICAR, test Rempart) y sont signalés.
        bool readableText = !commandLine && kind == FileKind.Text && FileTypeDetector.IsReadableText(extension);

        for (int r = 0; r < _rules.Count; r++)
        {
            var rule = _rules[r];
            if ((definitiveOnly && !rule.Definitive) || (readableText && rule.Category != ThreatCategory.Test))
            {
                continue;
            }

            if (commandLine)
            {
                if (!rule.AppliesToCommandLine)
                {
                    continue;
                }
            }
            else if (!rule.AppliesTo(kind) || !rule.AppliesToExtension(extension))
            {
                continue;
            }

            if (IsRuleMatched(r, state))
            {
                findings.Add(new ThreatFinding(rule.Id, rule.Name, rule.Category, rule.Score, rule.Description));
            }
        }

        return findings;
    }

    public bool IsDefinitive(string ruleId) => _rules.Any(r => r.Definitive && r.Id == ruleId);

    private bool IsRuleMatched(int ruleIndex, MatchState state)
    {
        var groups = _ruleGroups[ruleIndex];
        var rule = _rules[ruleIndex];
        var ordinary = _ordinary[ruleIndex];

        // Trouvé, et pas seulement à l'intérieur de mots ordinaires.
        bool Found(int id) => state.Matched[id] &&
                              (ordinary is null || !ordinary.TryGetValue(id, out var words) || state.Counts[id] > words.Sum(w => (long)state.Counts[w]));

        if (groups.Length == 1)
        {
            int count = 0;
            foreach (int id in groups[0])
            {
                if (Found(id))
                {
                    count++;
                }
            }

            return count >= Math.Max(1, rule.MinMatches);
        }

        foreach (var group in groups)
        {
            bool any = false;
            foreach (int id in group)
            {
                if (Found(id))
                {
                    any = true;
                    break;
                }
            }

            if (!any)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Analyse rapide d'un texte (ligne de commande, contenu de script décodé).</summary>
    public List<ThreatFinding> EvaluateText(string text, FileKind kind, bool commandLine)
    {
        var state = NewState();
        Feed(state, Encoding.UTF8.GetBytes(text));
        return Evaluate(state, kind, commandLine);
    }

    private static byte[]? ParseHex(string hex)
    {
        hex = hex.Replace(" ", string.Empty).Replace("-", string.Empty);
        if (hex.Length % 2 != 0)
        {
            return null;
        }

        var bytes = new byte[hex.Length / 2];
        for (int i = 0; i < bytes.Length; i++)
        {
            if (!byte.TryParse(hex.AsSpan(i * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out bytes[i]))
            {
                return null;
            }
        }

        return bytes;
    }

    /// <summary>Charge les règles intégrées + les règles personnalisées (*.json) d'un dossier.</summary>
    public static RuleEngine LoadDefault(string? customRulesDirectory, Action<string>? log = null)
    {
        var rules = new List<DetectionRule>(BuiltInRules.All);
        if (!string.IsNullOrEmpty(customRulesDirectory) && Directory.Exists(customRulesDirectory))
        {
            foreach (string file in Directory.EnumerateFiles(customRulesDirectory, "*.json"))
            {
                try
                {
                    var custom = JsonSerializer.Deserialize<List<DetectionRule>>(File.ReadAllText(file), IpcProtocol.Json);
                    if (custom is null)
                    {
                        continue;
                    }

                    foreach (var rule in custom)
                    {
                        if (string.IsNullOrWhiteSpace(rule.Id) || rule.Groups.Length == 0)
                        {
                            continue;
                        }

                        if (string.IsNullOrWhiteSpace(rule.Name))
                        {
                            rule.Name = "Rempart:Custom/" + rule.Id;
                        }

                        rule.Score = Math.Clamp(rule.Score, 1, 100);
                        rules.RemoveAll(r => r.Id == rule.Id);
                        rules.Add(rule);
                    }

                    log?.Invoke($"Règles personnalisées chargées : {file} ({custom.Count})");
                }
                catch (Exception ex)
                {
                    log?.Invoke($"Fichier de règles ignoré ({file}) : {ex.Message}");
                }
            }
        }

        return new RuleEngine(rules);
    }
}
