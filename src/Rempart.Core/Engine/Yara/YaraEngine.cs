using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Rempart.Core.Models;

namespace Rempart.Core.Engine.Yara;

/// <summary>
/// Moteur YARA compilé : chaque chaîne fournit un « atome » (≤ 12 octets fixes) recherché par Aho-Corasick,
/// puis la correspondance complète est vérifiée (casse, UTF-16, mot entier, masques et sauts hexadécimaux).
/// Les conditions ne sont évaluées que pour les règles dont au moins une chaîne a été trouvée.
/// </summary>
public sealed class YaraEngine
{
    private const int MaxAtom = 12;
    private const int MinAtom = 3;
    private const int MaxFindingsPerFile = 12;

    private sealed class Atom
    {
        public int StringIndex;
        public bool IsHex;
        public byte[] Full = Array.Empty<byte>();
        public bool NoCase;
        public bool Fullword;
        public bool Wide;
        public int AtomLength;
        public int AtomOffset;
        public HexVariant? Hex;
    }

    private readonly List<YaraRule> _rules;
    private readonly Dictionary<string, int> _ruleIndex;
    private readonly int[] _stringOwner;
    private readonly int _stringCount;
    private readonly List<Atom> _exactAtoms = new();
    private readonly List<Atom> _caseAtoms = new();
    private readonly AhoCorasick _automaton;
    private readonly Atom[] _atoms;
    private readonly int[] _ruleWithoutStrings;

    public int RuleCount => _rules.Count(r => !r.IsPrivate);
    public int SkippedCount { get; }
    public IReadOnlyDictionary<string, int> SkipReasons { get; }
    public IReadOnlyList<YaraRule> Rules => _rules;

    public static YaraEngine Empty { get; } = new(new List<YaraRule>(), 0, 0, new Dictionary<string, int>());

    private YaraEngine(List<YaraRule> candidates, int stringCount, int skipped, Dictionary<string, int> reasons)
    {
        // Compilation des atomes ; une règle dont une chaîne n'a pas d'atome exploitable est écartée.
        var accepted = new List<YaraRule>();
        var exactPatterns = new List<byte[]>();
        var casePatterns = new List<byte[]>();
        foreach (var rule in candidates)
        {
            var atoms = new List<Atom>();
            bool ok = true;
            foreach (var s in rule.Strings)
            {
                if (!BuildAtoms(s, atoms))
                {
                    ok = false;
                    break;
                }
            }

            if (!ok)
            {
                skipped++;
                reasons["chaîne sans atome exploitable"] = reasons.GetValueOrDefault("chaîne sans atome exploitable") + 1;
                continue;
            }

            accepted.Add(rule);
            foreach (var a in atoms)
            {
                byte[] atomBytes = a.IsHex
                    ? a.Hex!.Segments[0].Values.AsSpan(a.AtomOffset, a.AtomLength).ToArray()
                    : a.Full.AsSpan(0, a.AtomLength).ToArray();
                if (a.NoCase)
                {
                    for (int i = 0; i < atomBytes.Length; i++)
                    {
                        if ((uint)(atomBytes[i] - 'A') <= 'Z' - 'A')
                        {
                            atomBytes[i] |= 0x20;
                        }
                    }

                    casePatterns.Add(atomBytes);
                    _caseAtoms.Add(a);
                }
                else
                {
                    exactPatterns.Add(atomBytes);
                    _exactAtoms.Add(a);
                }
            }
        }

        // Références entre règles : écarter (en cascade) celles qui dépendent d'une règle absente.
        bool changed = true;
        while (changed)
        {
            changed = false;
            var names = accepted.Select(r => r.Name).ToHashSet(StringComparer.Ordinal);
            int before = accepted.Count;
            accepted.RemoveAll(r => r.RuleRefs.Any(name => !names.Contains(name)));
            if (accepted.Count != before)
            {
                int removed = before - accepted.Count;
                skipped += removed;
                reasons["référence à une règle absente"] = reasons.GetValueOrDefault("référence à une règle absente") + removed;
                changed = true;
            }
        }

        if (accepted.Count != candidates.Count)
        {
            // Recompile uniquement les atomes des règles retenues.
            var keep = accepted.SelectMany(r => r.Strings).Select(s => s.GlobalIndex).ToHashSet();
            var exactKeep = new List<(byte[], Atom)>();
            var caseKeep = new List<(byte[], Atom)>();
            for (int i = 0; i < _exactAtoms.Count; i++)
            {
                if (keep.Contains(_exactAtoms[i].StringIndex))
                {
                    exactKeep.Add((exactPatterns[i], _exactAtoms[i]));
                }
            }

            for (int i = 0; i < _caseAtoms.Count; i++)
            {
                if (keep.Contains(_caseAtoms[i].StringIndex))
                {
                    caseKeep.Add((casePatterns[i], _caseAtoms[i]));
                }
            }

            _exactAtoms = exactKeep.Select(x => x.Item2).ToList();
            _caseAtoms = caseKeep.Select(x => x.Item2).ToList();
            exactPatterns = exactKeep.Select(x => x.Item1).ToList();
            casePatterns = caseKeep.Select(x => x.Item1).ToList();
        }

        _rules = accepted;
        _ruleIndex = new Dictionary<string, int>(StringComparer.Ordinal);
        for (int i = 0; i < _rules.Count; i++)
        {
            _rules[i].Index = i;
            _ruleIndex.TryAdd(_rules[i].Name, i);
        }

        _stringCount = Math.Max(1, stringCount);
        _stringOwner = new int[_stringCount];
        Array.Fill(_stringOwner, -1);
        foreach (var r in _rules)
        {
            foreach (var s in r.Strings)
            {
                _stringOwner[s.GlobalIndex] = r.Index;
            }
        }

        _ruleWithoutStrings = _rules.Where(r => r.Strings.Count == 0 && !r.IsPrivate).Select(r => r.Index).ToArray();
        // Un seul automate, un seul passage sur des données mises en minuscules : les atomes sensibles à la casse sont
        // ensuite vérifiés octet par octet (Verify), ce qui divise par deux le coût de la recherche.
        var combined = new List<byte[]>(exactPatterns.Count + casePatterns.Count);
        foreach (byte[] p in exactPatterns)
        {
            combined.Add(ToLower(p));
        }

        combined.AddRange(casePatterns);
        _atoms = _exactAtoms.Concat(_caseAtoms).ToArray();
        _automaton = new AhoCorasick(combined);
        SkippedCount = skipped;
        SkipReasons = reasons;
    }

    private static bool BuildAtoms(YaraString s, List<Atom> atoms)
    {
        if (!s.IsHex)
        {
            if (s.Ascii)
            {
                atoms.Add(new Atom
                {
                    StringIndex = s.GlobalIndex, Full = s.Text, NoCase = s.NoCase, Fullword = s.Fullword,
                    AtomLength = Math.Min(MaxAtom, s.Text.Length)
                });
            }

            if (s.Wide)
            {
                var wide = new byte[s.Text.Length * 2];
                for (int i = 0; i < s.Text.Length; i++)
                {
                    wide[i * 2] = s.Text[i];
                }

                atoms.Add(new Atom
                {
                    StringIndex = s.GlobalIndex, Full = wide, NoCase = s.NoCase, Fullword = s.Fullword, Wide = true,
                    AtomLength = Math.Min(MaxAtom, wide.Length)
                });
            }

            return true;
        }

        foreach (var variant in s.HexVariants)
        {
            // Meilleure fenêtre (≤ 12 octets entièrement définis) du premier segment : on évite les octets banals
            // (00, FF, 90, CC, espaces) qui provoqueraient des milliers de vérifications inutiles dans chaque exécutable.
            var seg = variant.Segments[0];
            int bestStart = -1, bestLen = 0, bestQuality = int.MinValue, runStart = -1;
            for (int i = 0; i <= seg.Length; i++)
            {
                bool full = i < seg.Length && seg.Masks[i] == 0xFF;
                if (full && runStart < 0)
                {
                    runStart = i;
                }
                else if (!full && runStart >= 0)
                {
                    int runLen = i - runStart;
                    if (runLen >= MinAtom)
                    {
                        int window = Math.Min(MaxAtom, runLen);
                        for (int w = runStart; w + window <= i; w++)
                        {
                            int quality = AtomQuality(seg.Values.AsSpan(w, window));
                            if (quality > bestQuality)
                            {
                                bestQuality = quality;
                                bestStart = w;
                                bestLen = window;
                            }
                        }
                    }

                    runStart = -1;
                }
            }

            if (bestLen < MinAtom)
            {
                return false;
            }

            atoms.Add(new Atom
            {
                StringIndex = s.GlobalIndex, IsHex = true, Hex = variant, AtomOffset = bestStart, AtomLength = bestLen
            });
        }

        return true;
    }

    /// <summary>Qualité d'un atome : octets rares et variés = peu de fausses pistes à vérifier.</summary>
    private static int AtomQuality(ReadOnlySpan<byte> atom)
    {
        int quality = 0;
        Span<bool> seen = stackalloc bool[256];
        int distinct = 0;
        foreach (byte b in atom)
        {
            quality += b is 0x00 or 0xFF or 0x90 or 0xCC or 0x20 ? 1 : 4;
            if (!seen[b])
            {
                seen[b] = true;
                distinct++;
            }
        }

        return quality + distinct * 3;
    }

    // ------------------------------------------------------------------ Analyse

    public List<ThreatFinding> Scan(byte[] data, int length, long fileSize, Func<long, int, byte[]?>? readAt, FileKind kind)
    {
        if (_rules.Count == 0 || length <= 0)
        {
            return new List<ThreatFinding>();
        }

        // Tableaux de travail réutilisés (un jeu par analyse simultanée) : seules les cases touchées sont remises à zéro,
        // ce qui évite ~0,5 Mo d'allocations par contenu analysé (les contenus AMSI sont très nombreux).
        if (!_scratch.TryTake(out var scratch))
        {
            scratch = new Scratch(new int[_stringCount], new long[_stringCount][], new List<int>());
        }

        try
        {
            return ScanCore(data, length, fileSize, readAt, kind, scratch);
        }
        finally
        {
            foreach (int s in scratch.Touched)
            {
                scratch.Counts[s] = 0;
            }

            scratch.Touched.Clear();
            if (_scratch.Count < 16)
            {
                _scratch.Add(scratch);
            }
        }
    }

    private sealed record Scratch(int[] Counts, long[][] Offsets, List<int> Touched);

    private readonly System.Collections.Concurrent.ConcurrentBag<Scratch> _scratch = new();

    private List<ThreatFinding> ScanCore(byte[] data, int length, long fileSize, Func<long, int, byte[]?>? readAt, FileKind kind, Scratch scratch)
    {
        var findings = new List<ThreatFinding>();
        var ctx = new YaraScanContext
        {
            Counts = scratch.Counts,
            Offsets = scratch.Offsets,
            Data = data,
            DataLength = length,
            FileSize = fileSize,
            ReadAt = readAt,
            RuleResults = new bool?[_rules.Count],
            Rules = _rules,
            RuleIndex = _ruleIndex
        };
        var touched = scratch.Touched;
        var span = new ReadOnlySpan<byte>(data, 0, length);

        if (_atoms.Length > 0)
        {
            var atoms = _atoms;
            _automaton.ScanAll(span, true, (p, end) => Verify(atoms[p], end, ctx, touched));
        }

        var candidates = new HashSet<int>(_ruleWithoutStrings);
        foreach (int s in touched)
        {
            int owner = _stringOwner[s];
            if (owner >= 0)
            {
                candidates.Add(owner);
            }
        }

        // Contenu non exécutable : seules les règles fortes (score ≥ 70) s'appliquent.
        bool strongOnly = kind is FileKind.Text or FileKind.Unknown;
        foreach (int r in candidates)
        {
            var rule = _rules[r];
            if (rule.IsPrivate || (strongOnly && rule.Score < 70))
            {
                continue;
            }

            if (EvaluateRule(ctx, r))
            {
                findings.Add(new ThreatFinding("YARA." + rule.Name, "Rempart:Yara/" + rule.Name, rule.Category, rule.Score, rule.Description));
            }
        }

        return findings.OrderByDescending(f => f.Score).Take(MaxFindingsPerFile).ToList();
    }

    /// <summary>Diagnostic : atomes les plus souvent rencontrés dans un contenu (coût de vérification).</summary>
    public List<(string Rule, string StringId, string Atom, int Hits)> ProfileAtoms(byte[] data, int top = 20)
    {
        var hits = new int[_atoms.Length];
        _automaton.ScanAll(data, true, (p, _) => hits[p]++);
        return Enumerable.Range(0, _atoms.Length)
            .Where(i => hits[i] > 0)
            .OrderByDescending(i => hits[i])
            .Take(top)
            .Select(i =>
            {
                var a = _atoms[i];
                byte[] bytes = a.IsHex ? a.Hex!.Segments[0].Values.AsSpan(a.AtomOffset, a.AtomLength).ToArray() : a.Full.AsSpan(0, a.AtomLength).ToArray();
                int owner = _stringOwner[a.StringIndex];
                var rule = owner >= 0 ? _rules[owner] : null;
                string id = rule?.Strings.FirstOrDefault(s => s.GlobalIndex == a.StringIndex)?.Id ?? "?";
                return (rule?.Name ?? "?", id, Convert.ToHexString(bytes), hits[i]);
            })
            .ToList();
    }

    public static bool EvaluateRule(YaraScanContext ctx, int index)
    {
        if (ctx.RuleResults[index] is bool cached)
        {
            return cached;
        }

        ctx.RuleResults[index] = false; // protège contre les références circulaires
        bool result;
        try
        {
            long v = ctx.Rules[index].Condition.Eval(ctx);
            result = v != YaraScanContext.Undefined && v != 0;
        }
        catch
        {
            result = false;
        }

        ctx.RuleResults[index] = result;
        return result;
    }

    private static void Verify(Atom atom, int end, YaraScanContext ctx, List<int> touched)
    {
        byte[] data = ctx.Data;
        int n = ctx.DataLength;
        int start = end - atom.AtomLength + 1 - atom.AtomOffset;
        if (start < 0)
        {
            return;
        }

        if (!atom.IsHex)
        {
            byte[] full = atom.Full;
            if (start + full.Length > n)
            {
                return;
            }

            // Atome sensible à la casse : l'automate (en minuscules) ne l'a pas vérifié, on repart du premier octet.
            for (int i = atom.NoCase ? atom.AtomLength : 0; i < full.Length; i++)
            {
                byte b = data[start + i];
                byte f = full[i];
                if (b != f && !(atom.NoCase && Lower(b) == Lower(f)))
                {
                    return;
                }
            }

            if (atom.Fullword && !IsFullword(data, n, start, start + full.Length, atom.Wide))
            {
                return;
            }

            Record(ctx, touched, atom.StringIndex, start);
            return;
        }

        var hex = atom.Hex!;
        if (!MatchSegment(data, n, start, hex.Segments[0]))
        {
            return;
        }

        int pos = start + hex.Segments[0].Length;
        for (int s = 1; s < hex.Segments.Count; s++)
        {
            var (min, max) = hex.Jumps[s - 1];
            var seg = hex.Segments[s];
            int found = -1;
            int limit = Math.Min(pos + max, n - seg.Length);
            for (int p = pos + min; p <= limit; p++)
            {
                if (MatchSegment(data, n, p, seg))
                {
                    found = p;
                    break;
                }
            }

            if (found < 0)
            {
                return;
            }

            pos = found + seg.Length;
        }

        Record(ctx, touched, atom.StringIndex, start);
    }

    private static void Record(YaraScanContext ctx, List<int> touched, int stringIndex, long offset)
    {
        if (ctx.Counts[stringIndex] == 0)
        {
            touched.Add(stringIndex);
        }
        else if (ctx.Counts[stringIndex] <= YaraScanContext.MaxOffsets && ctx.Offsets[stringIndex]![Math.Min(ctx.Counts[stringIndex], YaraScanContext.MaxOffsets) - 1] == offset)
        {
            return; // même occurrence trouvée par deux atomes
        }

        ctx.AddMatch(stringIndex, offset);
    }

    private static bool MatchSegment(byte[] data, int n, int start, HexSegment seg)
    {
        if (start < 0 || start + seg.Length > n)
        {
            return false;
        }

        for (int i = 0; i < seg.Length; i++)
        {
            if ((data[start + i] & seg.Masks[i]) != seg.Values[i])
            {
                return false;
            }
        }

        return true;
    }

    private static byte Lower(byte b) => (uint)(b - 'A') <= 'Z' - 'A' ? (byte)(b | 0x20) : b;

    private static byte[] ToLower(byte[] bytes)
    {
        var copy = new byte[bytes.Length];
        for (int i = 0; i < bytes.Length; i++)
        {
            copy[i] = Lower(bytes[i]);
        }

        return copy;
    }

    private static bool IsAlnum(byte b) => (uint)(b - '0') <= 9 || (uint)((b | 0x20) - 'a') <= 25;

    private static bool IsFullword(byte[] data, int n, int start, int end, bool wide)
    {
        if (!wide)
        {
            return (start == 0 || !IsAlnum(data[start - 1])) && (end >= n || !IsAlnum(data[end]));
        }

        bool beforeOk = start < 2 || data[start - 1] != 0 || !IsAlnum(data[start - 2]);
        bool afterOk = end + 1 >= n || data[end + 1] != 0 || !IsAlnum(data[end]);
        return beforeOk && afterOk;
    }

    // ------------------------------------------------------------------ Chargement

    public static YaraEngine Load(IEnumerable<(string Name, string Text)> sources, Action<string>? log = null)
    {
        var rules = new List<YaraRule>();
        var reasons = new Dictionary<string, int>();
        int skipped = 0;
        int stringCounter = 0;
        var seenNames = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (name, text) in sources)
        {
            foreach (var rule in YaraParser.ParseFile(text, name, ref stringCounter, reason =>
                     {
                         skipped++;
                         reasons[reason] = reasons.GetValueOrDefault(reason) + 1;
                     }))
            {
                if (!seenNames.Add(rule.Name))
                {
                    continue; // doublon : la première définition l'emporte
                }

                Classify(rule);
                rules.Add(rule);
            }
        }

        var engine = new YaraEngine(rules, stringCounter, skipped, reasons);
        log?.Invoke($"YARA : {engine.RuleCount} règles actives, {engine.SkippedCount} ignorées (fonctionnalités non prises en charge)");
        return engine;
    }

    /// <summary>Charge les règles des dossiers : *.yar / *.yara en clair et paquets chiffrés *.rybin.</summary>
    public static YaraEngine LoadFromDirectories(IEnumerable<string> directories, Action<string>? log = null)
    {
        var sources = new List<(string, string)>();
        var seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string dir in directories.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            foreach (string file in Directory.EnumerateFiles(dir).OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
            {
                string ext = Path.GetExtension(file).ToLowerInvariant();
                if (!seenFiles.Add(Path.GetFileName(file)))
                {
                    continue;
                }

                try
                {
                    if (ext is ".yar" or ".yara")
                    {
                        sources.Add((Path.GetFileName(file), File.ReadAllText(file)));
                    }
                    else if (ext == ".rybin")
                    {
                        sources.AddRange(YaraBundle.Read(file));
                    }
                }
                catch (Exception ex)
                {
                    log?.Invoke($"Fichier de règles YARA illisible ({file}) : {ex.Message}");
                }
            }
        }

        return sources.Count == 0 ? Empty : Load(sources, log);
    }

    private static void Classify(YaraRule rule)
    {
        string n = rule.Name.ToUpperInvariant();
        rule.Category = n switch
        {
            _ when n.Contains("RANSOM") => ThreatCategory.Ransomware,
            _ when n.StartsWith("HKTL") || n.Contains("HACKTOOL") || n.Contains("MIMIKATZ") || n.Contains("COBALT") => ThreatCategory.HackTool,
            _ when n.Contains("STEALER") => ThreatCategory.Infostealer,
            _ when n.Contains("KEYLOG") => ThreatCategory.Keylogger,
            _ when n.Contains("MINER") || n.Contains("XMRIG") => ThreatCategory.Miner,
            _ when n.StartsWith("WEBSHELL") || n.Contains("BACKDOOR") || n.Contains("RAT_") || n.Contains("_RAT") => ThreatCategory.Backdoor,
            _ when n.StartsWith("EXPL") || n.Contains("EXPLOIT") || n.Contains("CVE_") => ThreatCategory.Exploit,
            _ when n.StartsWith("PUA") => ThreatCategory.PUA,
            _ when n.StartsWith("SUSP") || n.StartsWith("GEN_") || n.Contains("GENERIC") => ThreatCategory.Heuristic,
            _ => ThreatCategory.Trojan
        };

        int score;
        if (!(rule.Meta.TryGetValue("score", out var sv) && int.TryParse(sv.Trim('"'), out score)))
        {
            score = rule.Category switch
            {
                ThreatCategory.Heuristic => 45,
                ThreatCategory.PUA => 50,
                ThreatCategory.Exploit or ThreatCategory.Backdoor => 70,
                _ => 75
            };
        }

        rule.Score = Math.Clamp(score, 1, 100);
        string description = rule.Meta.TryGetValue("description", out var d) ? d.Trim('"') : "";
        rule.Description = string.IsNullOrWhiteSpace(description)
            ? $"Règle YARA {rule.Name} ({rule.SourceFile})."
            : $"{description} — règle YARA {rule.Name}.";
    }
}

/// <summary>
/// Paquet de règles YARA stocké chiffré (« RYB1 » + XOR(GZip(texte))) : aucune chaîne de logiciel malveillant n'apparaît
/// en clair sur le disque, ce qui évite que d'autres antivirus ne prennent la base de Rempart pour une menace.
/// </summary>
public static class YaraBundle
{
    private static readonly byte[] Magic = "RYB1"u8.ToArray();
    private static readonly byte[] Key = SHA256.HashData("Rempart-YARA-Bundle-v1"u8);
    private const string Separator = "\u0001FICHIER ";

    public static void Write(string path, IEnumerable<(string Name, string Text)> files)
    {
        var sb = new StringBuilder();
        foreach (var (name, text) in files)
        {
            sb.Append(Separator).Append(name).Append('\n').Append(text).Append('\n');
        }

        using var compressed = new MemoryStream();
        using (var gz = new GZipStream(compressed, CompressionLevel.SmallestSize, leaveOpen: true))
        {
            byte[] raw = Encoding.UTF8.GetBytes(sb.ToString());
            gz.Write(raw, 0, raw.Length);
        }

        byte[] payload = compressed.ToArray();
        Xor(payload);
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        string temp = path + ".tmp";
        using (var fs = File.Create(temp))
        {
            fs.Write(Magic);
            fs.Write(payload);
        }

        File.Move(temp, path, overwrite: true);
    }

    public static List<(string Name, string Text)> Read(string path)
    {
        byte[] all = File.ReadAllBytes(path);
        if (all.Length < 4 || !all.AsSpan(0, 4).SequenceEqual(Magic))
        {
            throw new InvalidDataException("Paquet de règles invalide");
        }

        byte[] payload = all.AsSpan(4).ToArray();
        Xor(payload);
        using var input = new GZipStream(new MemoryStream(payload), CompressionMode.Decompress);
        using var reader = new StreamReader(input, Encoding.UTF8);
        string text = reader.ReadToEnd();
        var result = new List<(string, string)>();
        foreach (string part in text.Split(Separator, StringSplitOptions.RemoveEmptyEntries))
        {
            int nl = part.IndexOf('\n');
            if (nl > 0)
            {
                result.Add((part[..nl], part[(nl + 1)..]));
            }
        }

        return result;
    }

    private static void Xor(byte[] data)
    {
        for (int i = 0; i < data.Length; i++)
        {
            data[i] ^= Key[i % Key.Length];
        }
    }
}
