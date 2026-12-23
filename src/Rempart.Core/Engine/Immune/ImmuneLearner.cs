using System.Security.Cryptography;
using Rempart.Core.Models;

namespace Rempart.Core.Engine.Immune;

/// <summary>Ce que Dendra rapporte d'une menace : uniquement des empreintes, jamais la menace elle-même.</summary>
public sealed class Specimen
{
    public string Sha256 { get; set; } = "";
    public long Size { get; set; }
    public FileKind Kind { get; set; }

    /// <summary>Ancres distinctes, dans l'ordre du fichier (4 096 au plus, réparties sur tout le fichier).</summary>
    public ulong[] Anchors { get; set; } = Array.Empty<ulong>();

    /// <summary>Octets en clair de quelques ancres (hachage → hexadécimal), pour l'affichage.</summary>
    public Dictionary<string, string> Samples { get; set; } = new();
    public ulong[] Sections { get; set; } = Array.Empty<ulong>();
    public ulong[]? Sketch { get; set; }
    public List<string> Indicators { get; set; } = new();
}

/// <summary>Résultat du travail de Plasma (forge) et de Thymos (sélection négative).</summary>
public sealed class ForgeResult
{
    public List<Antibody> Antibodies { get; set; } = new();
    public int Candidates { get; set; }
    public int RejectedBySelf { get; set; }
    public int Conserved { get; set; }
    public List<string> ShownFragments { get; set; } = new();
}

/// <summary>
/// L'apprentissage, découpé comme dans le corps : capture et découpage (Dendra), forge des anticorps (Plasma),
/// éducation contre le soi (Thymos). Fonctions pures : elles tournent dans les agents, ou dans le service à défaut.
/// </summary>
public static class ImmuneLearner
{
    public const int EpitopeCount = 64;
    public const int MaxAnchors = 4096;
    public const int MinEpitopes = 16;
    public const long LearnLimit = 32L * 1024 * 1024;

    // ------------------------------------------------------------------ Dendra : capture et découpage

    public static Specimen Extract(byte[] data, int length, string name)
    {
        var span = data.AsSpan(0, length);
        string ext = Path.GetExtension(name).ToLowerInvariant();
        var kind = FileTypeDetector.Detect(span[..Math.Min(length, 0x8010)], ext, out _);
        var sp = new Specimen
        {
            Sha256 = Convert.ToHexString(SHA256.HashData(span)).ToLowerInvariant(),
            Size = length,
            Kind = kind
        };

        // Ancres : distinctes, dans l'ordre d'apparition.
        var ordered = new List<ulong>();
        var seen = new HashSet<ulong>();
        var windows = new Dictionary<ulong, byte[]>();
        var roller = new Fragments.Roller();
        roller.Feed(span[..(int)Math.Min(length, LearnLimit)], h =>
        {
            if (seen.Add(h))
            {
                ordered.Add(h);
                if (windows.Count < 2048)
                {
                    windows[h] = roller.CurrentWindow();
                }
            }
        });

        sp.Anchors = Thin(ordered, MaxAnchors);
        foreach (ulong h in sp.Anchors.Where(windows.ContainsKey).Take(256))
        {
            sp.Samples[h.ToString("x16")] = Fragments.Hex(windows[h]);
        }

        if ((kind & FileKind.PE) != 0)
        {
            try
            {
                using var ms = new MemoryStream(data, 0, length, writable: false);
                var pe = PeAnalyzer.Parse(ms);
                if (pe is not null)
                {
                    sp.Sections = Fragments.SectionHashes(ms, pe);
                }
            }
            catch
            {
                // PE abîmé : on garde les épitopes
            }
        }

        bool scriptLike = (kind & FileKind.Script) != 0 || ext is ".ps1" or ".psm1" or ".vbs" or ".vbe" or ".js" or ".jse" or ".wsf" or ".hta" or ".bat" or ".cmd";
        if (scriptLike && length <= 8 * 1024 * 1024)
        {
            sp.Sketch = Fragments.ScriptSketch(ScriptAnalyzer.DecodeText(span));
        }

        sp.Indicators = Fragments.Indicators(span);
        return sp;
    }

    /// <summary>Garde au plus <paramref name="max"/> éléments, régulièrement espacés (tout le fichier reste représenté).</summary>
    public static ulong[] Thin(IReadOnlyList<ulong> items, int max)
    {
        if (items.Count <= max)
        {
            return items.ToArray();
        }

        var r = new ulong[max];
        for (int i = 0; i < max; i++)
        {
            r[i] = items[(int)((long)i * items.Count / max)];
        }

        return r;
    }

    // ------------------------------------------------------------------ Plasma : forge (avec la sélection négative de Thymos)

    /// <summary>
    /// Forge les anticorps d'un spécimen. <paramref name="self"/> : index du soi (null s'il n'est pas encore appris : les
    /// anticorps flous restent alors « candidats », plus exigeants). <paramref name="parent"/> : souvenir dont ce spécimen
    /// est une variante — ses fragments retrouvés ici sont « conservés » et choisis en priorité (maturation d'affinité).
    /// </summary>
    public static ForgeResult Forge(Specimen sp, BloomFilter? self, ImmuneSouvenir? parent, bool negativeSelection = true)
    {
        var result = new ForgeResult();
        var state = self is not null || !negativeSelection ? AntibodyState.Actif : AntibodyState.Candidat;
        bool InSelf(ulong h) => negativeSelection && self is not null && self.MayContain(h);

        result.Antibodies.Add(new Antibody { Kind = AntibodyKind.Empreinte, State = AntibodyState.Actif, Value = sp.Sha256 });

        var sections = sp.Sections.Where(h => !InSelf(h)).Distinct().ToArray();
        if (sections.Length > 0)
        {
            result.Antibodies.Add(new Antibody { Kind = AntibodyKind.Section, State = state, Hashes = sections });
        }

        // Épitopes : on écarte ce qui existe dans le soi, puis on choisit 64 fragments répartis sur tout le fichier.
        var candidates = new List<ulong>();
        foreach (ulong h in sp.Anchors)
        {
            if (InSelf(h))
            {
                result.RejectedBySelf++;
            }
            else
            {
                candidates.Add(h);
            }
        }

        result.Candidates = candidates.Count;
        if (candidates.Count >= MinEpitopes)
        {
            var chosen = new List<ulong>();
            var parentEpitopes = parent?.Antibodies.Where(a => a.Kind == AntibodyKind.Epitopes && a.Hashes is not null)
                .SelectMany(a => a.Hashes!).ToHashSet();
            if (parentEpitopes is { Count: > 0 })
            {
                var conserved = candidates.Where(parentEpitopes.Contains).ToList();
                chosen.AddRange(Thin(conserved, EpitopeCount / 2));
                result.Conserved = chosen.Count;
            }

            var rest = candidates.Where(h => !chosen.Contains(h)).ToList();
            chosen.AddRange(Thin(rest, EpitopeCount - chosen.Count));
            if (chosen.Count >= MinEpitopes)
            {
                result.Antibodies.Add(new Antibody
                {
                    Kind = AntibodyKind.Epitopes, State = state, Hashes = chosen.ToArray(), Conserved = result.Conserved
                });
                foreach (ulong h in chosen)
                {
                    if (sp.Samples.TryGetValue(h.ToString("x16"), out string? hex) && result.ShownFragments.Count < 8)
                    {
                        result.ShownFragments.Add(hex);
                    }
                }
            }
        }

        if (sp.Sketch is { Length: >= 20 })
        {
            result.Antibodies.Add(new Antibody { Kind = AntibodyKind.Esquisse, State = AntibodyState.Actif, Hashes = sp.Sketch });
        }

        foreach (string ind in sp.Indicators)
        {
            if (System.Net.IPAddress.TryParse(ind, out var ip) && Fragments.IsPublic(ip))
            {
                result.Antibodies.Add(new Antibody { Kind = AntibodyKind.Reseau, State = AntibodyState.Actif, Value = ind });
            }
        }

        return result;
    }

    /// <summary>Anticorps d'une ligne de commande d'attaque bloquée (null si elle est trop banale pour être apprise).</summary>
    public static Antibody? ForgeCommand(string commandLine)
    {
        string template = Fragments.CommandTemplate(commandLine);
        return ImmuneMatcher.CommandIsSpecific(template)
            ? new Antibody { Kind = AntibodyKind.Commande, State = AntibodyState.Actif, Value = template }
            : null;
    }

    // ------------------------------------------------------------------ Thymos : éducation

    /// <summary>
    /// Rééduque un anticorps contre un nouvel index du soi : les fragments qui existent dans des fichiers sains sont retirés ;
    /// s'il n'en reste pas assez, l'anticorps est éliminé (il aurait fini par viser un fichier sain).
    /// </summary>
    public static bool Educate(Antibody a, BloomFilter self)
    {
        if (a.State is AntibodyState.Elimine or AntibodyState.Endormi || a.Hashes is null ||
            a.Kind is not (AntibodyKind.Epitopes or AntibodyKind.Section) || a.Forger == "Vous")
        {
            if (a.State == AntibodyState.Candidat)
            {
                a.State = AntibodyState.Actif;
                return true;
            }

            return false;
        }

        var kept = a.Hashes.Where(h => !self.MayContain(h)).ToArray();
        bool changed = kept.Length != a.Hashes.Length || a.State != AntibodyState.Actif;
        int min = a.Kind == AntibodyKind.Epitopes ? 12 : 1;
        if (kept.Length < min)
        {
            a.State = AntibodyState.Elimine;
            a.RejectReason = a.Kind == AntibodyKind.Epitopes
                ? $"{a.Hashes.Length - kept.Length} fragments sur {a.Hashes.Length} existent aussi dans vos fichiers sains : trop risqué."
                : "Ce code existe aussi dans un fichier sain de votre PC.";
            return true;
        }

        a.Hashes = kept;
        a.State = AntibodyState.Actif;
        return changed;
    }

    /// <summary>Indices indépendants à partir desquels une menace n'est plus l'affaire d'une seule règle.</summary>
    private const int IndependentEvidence = 25;

    /// <summary>
    /// Le verdict tient-il à une seule règle téléchargée ? Un souvenir déjà rappelé n'est pas une preuve de plus : il se confirmerait lui-même.
    /// </summary>
    public static bool RestsOnOneRule(IEnumerable<ThreatFinding> findings)
    {
        var all = findings.Where(f => f.Score > 0).ToList();
        int rules = all.Where(f => RuleHold.IsYaraRule(f.RuleId) && f.Score >= 30).Select(f => f.RuleId).Distinct(StringComparer.Ordinal).Count();
        int others = all.Where(f => !RuleHold.IsYaraRule(f.RuleId) && !ImmuneMatcher.IsImmuneRule(f.RuleId)).Sum(f => f.Score);
        return rules + all.Count(f => ImmuneMatcher.IsImmuneRule(f.RuleId)) > 0 && rules < 2 && others < IndependentEvidence;
    }

    /// <summary>
    /// L'utilisateur fait confiance à un fichier que la mémoire connaît : elle s'endort pour lui, et ce qui l'avait fait prendre pour une
    /// variante aussi. Sans cela, la mise à jour suivante du même logiciel serait reprise. Ses vaccins, choisis par lui, ne bougent pas.
    /// Retourne les souvenirs touchés.
    /// </summary>
    public static List<ImmuneSouvenir> Pardon(IReadOnlyCollection<ImmuneSouvenir> souvenirs, string? sha256, string? threatName)
    {
        var touched = new List<ImmuneSouvenir>();
        void Sleep(ImmuneSouvenir s, bool exactToo)
        {
            var awake = s.Antibodies.Where(a => a.Forger != "Vous" && a.State is AntibodyState.Actif or AntibodyState.Candidat &&
                a.Kind is not (AntibodyKind.Reseau or AntibodyKind.Commande) && (exactToo || a.Kind != AntibodyKind.Empreinte)).ToList();
            awake.ForEach(a => a.State = AntibodyState.Endormi);
            if (awake.Count > 0 && !touched.Contains(s))
            {
                touched.Add(s);
            }
        }

        const string recalled = "Rempart:Immunite/", variant = ".Variante";
        if (threatName?.StartsWith(recalled, StringComparison.Ordinal) == true)
        {
            string lineage = threatName[recalled.Length..];
            lineage = lineage.EndsWith(variant, StringComparison.Ordinal) ? lineage[..^variant.Length] : lineage;
            foreach (var s in souvenirs.Where(s => s.Lineage.Replace("Rempart:", "").Replace('/', '.').Equals(lineage, StringComparison.Ordinal)))
            {
                Sleep(s, exactToo: false);
            }
        }

        foreach (var s in souvenirs.Where(s => sha256 is { Length: > 0 } && sha256.Equals(s.Sha256, StringComparison.OrdinalIgnoreCase)).ToList())
        {
            Sleep(s, exactToo: true);
            if (s.ParentId is not null && souvenirs.FirstOrDefault(p => p.Id == s.ParentId) is { } parent)
            {
                Sleep(parent, exactToo: false);
            }
        }

        return touched;
    }

    /// <summary>Part des fragments d'un fichier qui existent aussi dans les nôtres, au-delà de laquelle c'est une version de Rempart.</summary>
    private const double KinShare = 0.3;

    /// <summary>Le fichier est-il une version de Rempart lui-même ? Rien n'en est appris : la prochaine mise à jour serait prise pour un virus.</summary>
    public static bool IsOurs(Specimen sp, IEnumerable<string> ownFiles)
    {
        if (sp.Anchors.Length < MinEpitopes)
        {
            return false;
        }

        foreach (string path in ownFiles)
        {
            try
            {
                byte[] own = File.ReadAllBytes(path);
                var mine = new HashSet<ulong>();
                new Fragments.Roller().Feed(own.AsSpan(0, (int)Math.Min(own.Length, LearnLimit)), h => mine.Add(h));
                if (sp.Anchors.Count(mine.Contains) >= sp.Anchors.Length * KinShare)
                {
                    return true;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // fichier remplacé pendant une mise à jour
            }
        }

        return false;
    }

    /// <summary>Nom de lignée : celui de la menace s'il est précis, sinon un nom de souche tiré de son empreinte.</summary>
    public static string LineageOf(string? threatName, string sha256)
    {
        string n = (threatName ?? "").Trim();
        bool generic = n.Length == 0 || n.Contains("Heur/", StringComparison.OrdinalIgnoreCase) || n.Contains("Suspicious", StringComparison.OrdinalIgnoreCase) ||
                       n.Contains("Generic", StringComparison.OrdinalIgnoreCase) || n.StartsWith("Rempart:Immunite/", StringComparison.OrdinalIgnoreCase) ||
                       n.Contains("Behavior", StringComparison.OrdinalIgnoreCase) || n.Contains("Comportement", StringComparison.OrdinalIgnoreCase);
        if (!generic)
        {
            int slash = n.LastIndexOf('/');
            n = slash >= 0 ? n[(slash + 1)..] : n;
            n = n.Replace("Rempart:", "");
            return n.Length > 48 ? n[..48] : n;
        }

        return "Souche " + (sha256.Length >= 4 ? sha256[..4].ToUpperInvariant() : "0000");
    }
}
