using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Rempart.Core.Engine.Yara;
using Rempart.Core.Models;

namespace Rempart.Core.Engine.Immune;

/// <summary>Une reconnaissance par la mémoire immunitaire (rapportée seulement si le verdict final n'est pas « sain »).</summary>
public sealed record ImmuneHit(string AntibodyId, string SouvenirId, AntibodyKind Kind, string Path, double Affinity);

/// <summary>État d'un fichier en cours de lecture (les ancres arrivent par morceaux).</summary>
public sealed class ImmuneSession
{
    internal readonly Fragments.Roller Roller = new();
    internal HashSet<ulong>? Hits;
}

/// <summary>
/// Les anticorps de tous les souvenirs, compilés en index : la reconnaissance coûte une recherche de dictionnaire par ancre
/// (une fenêtre de 24 octets sur 64), quelle que soit la taille de la mémoire. Immuable : recompilé à chaque changement.
/// </summary>
public sealed class ImmuneMatcher
{
    /// <summary>Seuls les 16 premiers Mo d'un fichier sont lus pour les épitopes (l'essentiel d'un programme malveillant).</summary>
    public const long AnchorScanLimit = 16L * 1024 * 1024;

    private sealed record Entry(Antibody Antibody, ImmuneSouvenir Souvenir, int Required, bool Candidate);

    private readonly Dictionary<string, Entry> _hashes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<ulong, List<Entry>> _sections = new();
    private readonly Dictionary<ulong, List<int>> _epitopeIndex = new();
    private readonly List<Entry> _epitopes = new();
    private readonly List<Entry> _sketches = new();
    private readonly Dictionary<string, Entry> _commands = new(StringComparer.Ordinal);
    private readonly List<(Entry Entry, YaraEngine Engine)> _yara = new();
    private readonly List<Entry> _textMotifs = new();
    private readonly List<Entry> _hexMotifs = new();
    private AhoCorasick? _textAutomaton;
    private AhoCorasick? _hexAutomaton;
    private readonly HashSet<string> _toleratedHashes = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _toleratedPaths = new();
    private readonly List<string> _addresses = new();
    private double _sketchThreshold = 0.72;
    private readonly Dictionary<string, Entry> _byId = new(StringComparer.Ordinal);

    public static ImmuneMatcher Empty { get; } = new();

    /// <summary>Reconnaissance confirmée (le moteur l'appelle après le verdict).</summary>
    public event Action<ImmuneHit>? Recognized;

    public int AntibodyCount => _byId.Count;
    public bool IsEmpty => _byId.Count == 0;
    public bool NeedsAnchors => _epitopes.Count > 0;
    public bool NeedsSections => _sections.Count > 0;
    public bool NeedsSketch => _sketches.Count > 0;
    public bool NeedsContent => _yara.Count > 0 || _textAutomaton is not null || _hexAutomaton is not null;
    public bool HasCommands => _commands.Count > 0;

    /// <summary>Adresses IP apprises (bloquées par le pare-feu si l'option est active).</summary>
    public IReadOnlyList<string> Addresses => _addresses;

    // ------------------------------------------------------------------ Compilation

    public static ImmuneMatcher Compile(IEnumerable<ImmuneSouvenir> souvenirs, IEnumerable<ImmuneTolerance> tolerances, ImmuneSettings settings,
        Action<string>? log = null)
    {
        var m = new ImmuneMatcher();
        if (!settings.Enabled)
        {
            return m;
        }

        var (epitopeShare, sketch) = settings.Thresholds();
        m._sketchThreshold = sketch;
        foreach (var t in tolerances)
        {
            if (!string.IsNullOrWhiteSpace(t.Sha256))
            {
                m._toleratedHashes.Add(t.Sha256.Trim());
            }

            if (!string.IsNullOrWhiteSpace(t.Path))
            {
                m._toleratedPaths.Add(t.Path.Trim().TrimEnd('\\'));
            }
        }

        var textPatterns = new List<byte[]>();
        var hexPatterns = new List<byte[]>();
        foreach (var s in souvenirs)
        {
            foreach (var a in s.Antibodies)
            {
                bool candidate = a.State == AntibodyState.Candidat || s.Weak;
                if (a.State is AntibodyState.Elimine or AntibodyState.Endormi)
                {
                    continue;
                }

                try
                {
                    switch (a.Kind)
                    {
                        case AntibodyKind.Empreinte when IsSha256(a.Value):
                            m.Add(new Entry(a, s, 0, false), e => m._hashes[a.Value!.Trim()] = e);
                            break;

                        case AntibodyKind.Section when a.Hashes is { Length: > 0 }:
                            m.Add(new Entry(a, s, 1, candidate), e =>
                            {
                                foreach (ulong h in a.Hashes)
                                {
                                    if (!m._sections.TryGetValue(h, out var list))
                                    {
                                        m._sections[h] = list = new List<Entry>();
                                    }

                                    list.Add(e);
                                }
                            });
                            break;

                        case AntibodyKind.Epitopes when a.Hashes is { Length: >= 12 }:
                        {
                            // Candidat (pas encore éduqué contre le soi) : il faut retrouver 15 % de fragments en plus.
                            double share = Math.Min(0.9, epitopeShare + (candidate ? 0.15 : 0));
                            int required = a.Required > 0 ? a.Required : Math.Max(8, (int)Math.Ceiling(a.Hashes.Length * share));
                            int index = m._epitopes.Count;
                            m.Add(new Entry(a, s, required, candidate), e =>
                            {
                                m._epitopes.Add(e);
                                foreach (ulong h in a.Hashes.Distinct())
                                {
                                    if (!m._epitopeIndex.TryGetValue(h, out var list))
                                    {
                                        m._epitopeIndex[h] = list = new List<int>(1);
                                    }

                                    list.Add(index);
                                }
                            });
                            break;
                        }

                        case AntibodyKind.Esquisse when a.Hashes is { Length: >= 20 }:
                            m.Add(new Entry(a, s, 0, candidate), e => m._sketches.Add(e));
                            break;

                        case AntibodyKind.Commande when !string.IsNullOrWhiteSpace(a.Value) && CommandIsSpecific(a.Value):
                            m.Add(new Entry(a, s, 0, candidate), e => m._commands[a.Value!] = e);
                            break;

                        case AntibodyKind.Reseau when !string.IsNullOrWhiteSpace(a.Value):
                            m.Add(new Entry(a, s, 0, false), _ => m._addresses.Add(a.Value!.Trim()));
                            break;

                        case AntibodyKind.Yara when !string.IsNullOrWhiteSpace(a.Value):
                        {
                            var engine = YaraEngine.Load(new[] { ("vaccin-" + a.Id, a.Value!) }, log);
                            if (engine.RuleCount > 0)
                            {
                                m.Add(new Entry(a, s, 0, false), e => m._yara.Add((e, engine)));
                            }

                            break;
                        }

                        case AntibodyKind.Motif when !string.IsNullOrWhiteSpace(a.Value):
                        {
                            if (TryParseMotif(a.Value!, out byte[] bytes, out bool hex, out _))
                            {
                                m.Add(new Entry(a, s, 0, false), e =>
                                {
                                    if (hex)
                                    {
                                        m._hexMotifs.Add(e);
                                        hexPatterns.Add(bytes);
                                    }
                                    else
                                    {
                                        m._textMotifs.Add(e);
                                        textPatterns.Add(bytes);
                                    }
                                });
                            }

                            break;
                        }
                    }
                }
                catch (Exception ex)
                {
                    log?.Invoke($"Anticorps {a.Id} ignoré : {ex.Message}");
                }
            }
        }

        if (textPatterns.Count > 0)
        {
            // Chaque motif texte est cherché en ASCII et en UTF-16 (les deux formes courantes dans un programme).
            var both = new List<byte[]>();
            foreach (var p in textPatterns)
            {
                both.Add(p);
                both.Add(Encoding.Unicode.GetBytes(Encoding.UTF8.GetString(p)));
            }

            m._textAutomaton = new AhoCorasick(both);
        }

        if (hexPatterns.Count > 0)
        {
            m._hexAutomaton = new AhoCorasick(hexPatterns);
        }

        return m;
    }

    private void Add(Entry e, Action<Entry> register)
    {
        register(e);
        _byId[e.Antibody.Id] = e;
    }

    public static bool IsSha256(string? v) => v is { Length: 64 } && v.All(Uri.IsHexDigit);

    private static readonly Regex HexBody = new(@"^(?:[0-9a-fA-F]{2}[\s,]*)+$", RegexOptions.CultureInvariant);

    /// <summary>« hex: 4D 5A 90 00 » = octets ; sinon texte (comparé sans tenir compte des majuscules).</summary>
    public static bool TryParseMotif(string value, out byte[] bytes, out bool hex, out string? error)
    {
        bytes = Array.Empty<byte>();
        error = null;
        string v = value.Trim();
        hex = v.StartsWith("hex:", StringComparison.OrdinalIgnoreCase);
        if (hex)
        {
            string body = v[4..].Trim();
            if (!HexBody.IsMatch(body))
            {
                error = "Octets invalides : écrivez des paires hexadécimales, par exemple « hex: 4D 5A 90 00 ».";
                return false;
            }

            string digits = new string(body.Where(Uri.IsHexDigit).ToArray());
            bytes = Convert.FromHexString(digits);
            if (bytes.Length < 4)
            {
                error = "Au moins 4 octets : un motif plus court se trouve dans des milliers de fichiers sains.";
                return false;
            }

            return true;
        }

        if (v.Length < 6)
        {
            error = "Au moins 6 caractères : un texte plus court se trouve dans des milliers de fichiers sains.";
            return false;
        }

        bytes = Encoding.UTF8.GetBytes(v.ToLowerInvariant());
        return true;
    }

    /// <summary>
    /// Un modèle de commande doit garder assez de texte fixe : « cmd.exe /c &lt;chemin&gt; » reconnaîtrait la moitié du PC.
    /// Les options de lancement d'un interpréteur ne comptent pas : « powershell -noprofile -executionpolicy bypass -file
    /// &lt;chemin&gt; » ne fait que lancer un script, c'est son contenu qui est l'attaque (retenu à part, par ses fragments).
    /// Appris tel quel le 09/12, ce modèle arrêtait ensuite tout script lancé de la même façon (installateur, outils du labo).
    /// </summary>
    public static bool CommandIsSpecific(string template)
    {
        int space = template.IndexOf(' ');
        if (space < 0)
        {
            return false;
        }

        string args = Regex.Replace(template[space..], "<[a-z]+>", " ");
        var literal = args.Split(' ', StringSplitOptions.RemoveEmptyEntries).Where(t => !LauncherSwitches.Contains(t)).ToArray();
        return literal.Length >= 3 && literal.Sum(t => t.Length) >= 20;
    }

    /// <summary>Options de lancement banales de cmd et PowerShell (ni code, ni charge, ni masquage).</summary>
    private static readonly HashSet<string> LauncherSwitches = new(StringComparer.OrdinalIgnoreCase)
    {
        "-noprofile", "-nop", "-noninteractive", "-noni", "-nologo", "-executionpolicy", "-ep", "-exec", "-ex", "bypass",
        "unrestricted", "remotesigned", "-file", "-f", "-sta", "-mta", "-command", "-c", "/c", "/k", "/d", "/q", "/s", "&"
    };

    // ------------------------------------------------------------------ Reconnaissance

    public bool IsTolerated(string? sha256, string? path)
    {
        if (sha256 is not null && _toleratedHashes.Contains(sha256))
        {
            return true;
        }

        if (path is null || _toleratedPaths.Count == 0)
        {
            return false;
        }

        foreach (string p in _toleratedPaths)
        {
            if (path.Equals(p, StringComparison.OrdinalIgnoreCase) ||
                path.StartsWith(p + "\\", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public ImmuneSession? Begin() => NeedsAnchors ? new ImmuneSession() : null;

    public void Feed(ImmuneSession? session, ReadOnlySpan<byte> chunk)
    {
        if (session is null || session.Roller.Position >= AnchorScanLimit)
        {
            return;
        }

        if (session.Roller.Position + chunk.Length > AnchorScanLimit)
        {
            chunk = chunk[..(int)(AnchorScanLimit - session.Roller.Position)];
        }

        var index = _epitopeIndex;
        session.Roller.Feed(chunk, h =>
        {
            if (index.ContainsKey(h))
            {
                (session.Hits ??= new HashSet<ulong>()).Add(h);
            }
        });
    }

    /// <summary>Tous les tests de la mémoire sur un fichier (ou un contenu) déjà lu.</summary>
    public List<ThreatFinding> Evaluate(ImmuneSession? session, string? sha256, string path, ulong[]? sections, string? scriptText,
        byte[]? content, int contentLength, long fileSize, FileKind kind)
    {
        var findings = new List<ThreatFinding>();
        if (IsEmpty || IsTolerated(sha256, path))
        {
            return findings;
        }

        // 1. Empreinte exacte : la menace elle-même, à l'octet près.
        if (sha256 is not null && _hashes.TryGetValue(sha256, out var exact))
        {
            findings.Add(Finding(exact, 100, 1, exact.Antibody.Forger == "Vous"
                ? $"Empreinte vaccinée par vous (« {exact.Souvenir.Name} »)."
                : $"Menace déjà rencontrée le {Local(exact.Souvenir.FirstSeenUtc)} : copie identique de « {exact.Souvenir.Name} »."));
        }

        // 2. Sections de code : même moteur, emballage différent.
        if (sections is { Length: > 0 } && _sections.Count > 0)
        {
            foreach (ulong h in sections)
            {
                if (_sections.TryGetValue(h, out var list))
                {
                    foreach (var e in list.DistinctBy(e => e.Antibody.Id))
                    {
                        findings.Add(Finding(e, e.Candidate ? 70 : 90, 1,
                            $"Contient exactement une section de code de « {e.Souvenir.Name} » : la même menace, réemballée."));
                    }
                }
            }
        }

        // 3. Épitopes : une partie suffisante des fragments caractéristiques.
        if (session?.Hits is { Count: > 0 } hits)
        {
            var counts = new Dictionary<int, int>();
            foreach (ulong h in hits)
            {
                foreach (int i in _epitopeIndex[h])
                {
                    counts[i] = counts.GetValueOrDefault(i) + 1;
                }
            }

            foreach (var (i, count) in counts)
            {
                var e = _epitopes[i];
                if (count < e.Required)
                {
                    continue;
                }

                int total = e.Antibody.Hashes!.Length;
                double affinity = (double)count / total;
                double floor = (double)e.Required / total;
                int score = affinity >= 0.9 ? 100 : 80 + (int)Math.Round((affinity - floor) / Math.Max(0.01, 1 - floor) * 15);
                if (e.Candidate)
                {
                    score = Math.Min(score, 70);
                }

                findings.Add(Finding(e, score, affinity, affinity >= 0.9
                    ? $"Quasi-copie de « {e.Souvenir.Name} » : {count} fragments caractéristiques sur {total} retrouvés."
                    : $"Variante de « {e.Souvenir.Name} » : {count} fragments caractéristiques sur {total} retrouvés ({affinity:P0})."));
            }
        }

        // 4. Esquisse : un script recopié, renommé ou réordonné.
        if (scriptText is not null && _sketches.Count > 0)
        {
            var sketch = Fragments.ScriptSketch(scriptText);
            if (sketch is not null)
            {
                foreach (var e in _sketches)
                {
                    double sim = Fragments.Similarity(sketch, e.Antibody.Hashes!);
                    if (sim >= _sketchThreshold)
                    {
                        int score = 85 + (int)Math.Round((sim - _sketchThreshold) / Math.Max(0.01, 1 - _sketchThreshold) * 15);
                        findings.Add(Finding(e, e.Candidate ? Math.Min(score, 70) : score, sim,
                            $"Script semblable à {sim:P0} à « {e.Souvenir.Name} » (renommé ou retouché)."));
                    }
                    else if (sim >= _sketchThreshold - 0.15)
                    {
                        findings.Add(Finding(e, 45, sim, $"Script qui ressemble ({sim:P0}) à « {e.Souvenir.Name} »."));
                    }
                }
            }
        }

        // 5. Vaccins écrits par vous : motifs et règles YARA.
        if (content is not null && contentLength > 0)
        {
            if (_textAutomaton is not null)
            {
                var seen = new HashSet<int>();
                _textAutomaton.ScanAll(content.AsSpan(0, contentLength), true, (p, _) => seen.Add(p / 2));
                foreach (int p in seen)
                {
                    var e = _textMotifs[p];
                    findings.Add(Finding(e, 85, 1, $"Contient le motif vacciné « {Short(e.Antibody.Value)} »."));
                }
            }

            if (_hexAutomaton is not null)
            {
                var seen = new HashSet<int>();
                _hexAutomaton.ScanAll(content.AsSpan(0, contentLength), false, (p, _) => seen.Add(p));
                foreach (int p in seen)
                {
                    var e = _hexMotifs[p];
                    findings.Add(Finding(e, 85, 1, $"Contient la suite d'octets vaccinée « {Short(e.Antibody.Value)} »."));
                }
            }

            foreach (var (e, engine) in _yara)
            {
                foreach (var f in engine.Scan(content, contentLength, fileSize, null, kind))
                {
                    findings.Add(Finding(e, Math.Max(80, f.Score), 1, $"Règle YARA vaccinée « {f.Name.Replace("Rempart:Yara/", "")} »."));
                }
            }
        }

        // Plusieurs anticorps d'un même souvenir : on garde le plus fort.
        return findings.GroupBy(f => f.Name).Select(g => g.OrderByDescending(f => f.Score).First()).ToList();
    }

    /// <summary>Ligne de commande d'un programme qui démarre : reconnue si elle reprend une attaque déjà bloquée.</summary>
    public ThreatFinding? MatchCommand(string? commandLine, string? exePath)
    {
        if (_commands.Count == 0 || string.IsNullOrWhiteSpace(commandLine) || IsTolerated(null, exePath))
        {
            return null;
        }

        string template = Fragments.CommandTemplate(commandLine);
        if (!_commands.TryGetValue(template, out var e))
        {
            return null;
        }

        int literal = Regex.Replace(template, "<[a-z]+>", "").Length;
        return Finding(e, e.Candidate ? 60 : literal >= 40 ? 90 : 70, 1,
            $"Relance d'une attaque déjà bloquée le {Local(e.Souvenir.FirstSeenUtc)} (« {e.Souvenir.Name} ») avec une autre charge.");
    }

    private static ThreatFinding Finding(Entry e, int score, double affinity, string description)
    {
        string lineage = string.IsNullOrWhiteSpace(e.Souvenir.Lineage) ? e.Souvenir.Name : e.Souvenir.Lineage;
        lineage = lineage.Replace("Rempart:", "").Replace('/', '.');
        bool exact = e.Antibody.Kind == AntibodyKind.Empreinte;
        string name = $"Rempart:Immunite/{lineage}{(exact || e.Souvenir.Ganglion == "vaccins" ? "" : ".Variante")}";
        var f = new ThreatFinding(RuleIdOf(e.Antibody), name, e.Souvenir.Category == ThreatCategory.None ? ThreatCategory.Heuristic : e.Souvenir.Category,
            score, description);
        _ = affinity;
        return f;
    }

    public static string RuleIdOf(Antibody a) => $"IMMUNE.{a.Kind.ToString().ToUpperInvariant()}.{a.Id}";

    public static bool IsImmuneRule(string ruleId) => ruleId.StartsWith("IMMUNE.", StringComparison.Ordinal);

    /// <summary>Empreinte exacte : aussi sûre qu'une signature.</summary>
    public static bool IsDefinitiveRule(string ruleId) => ruleId.StartsWith("IMMUNE.EMPREINTE.", StringComparison.Ordinal);

    /// <summary>À appeler une fois le verdict rendu : seules les reconnaissances qui ont compté sont rapportées.</summary>
    public void Report(ScanResult result)
    {
        if (result.Verdict == Verdict.Clean || result.Findings is not { Count: > 0 } || Recognized is null)
        {
            return;
        }

        foreach (var f in result.Findings)
        {
            if (!IsImmuneRule(f.RuleId))
            {
                continue;
            }

            string id = f.RuleId[(f.RuleId.LastIndexOf('.') + 1)..];
            if (_byId.TryGetValue(id, out var e))
            {
                Recognized?.Invoke(new ImmuneHit(id, e.Souvenir.Id, e.Antibody.Kind, result.InnerPath is null ? result.Path : result.Path + " › " + result.InnerPath,
                    f.Score / 100.0));
            }
        }
    }

    public void ReportCommand(ThreatFinding finding, string path)
    {
        string id = finding.RuleId[(finding.RuleId.LastIndexOf('.') + 1)..];
        if (_byId.TryGetValue(id, out var e))
        {
            Recognized?.Invoke(new ImmuneHit(id, e.Souvenir.Id, AntibodyKind.Commande, path, 1));
        }
    }

    private static string Local(DateTime utc) => utc.ToLocalTime().ToString("d MMMM yyyy", CultureInfo.GetCultureInfo("fr-FR"));

    private static string Short(string? v) => v is null ? "" : v.Length > 40 ? v[..40] + "…" : v;
}
