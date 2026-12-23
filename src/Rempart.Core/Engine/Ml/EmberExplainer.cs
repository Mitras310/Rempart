using System.Globalization;

namespace Rempart.Core.Engine.Ml;

/// <summary>Une raison du verdict du cerveau : phrase en clair et poids (part du score brut qu'elle explique).</summary>
public sealed record BrainReason(string Concept, string Text, double Weight);

/// <summary>
/// Traduit les contributions du modèle (<see cref="EmberModel.Explain"/>) en phrases simples : les 2 480 caractéristiques
/// sont regroupées en notions compréhensibles (signature, contenu brouillé, fonctions demandées à Windows…), chaque
/// notion reçoit la somme des contributions de ses caractéristiques, et les plus lourdes sont décrites avec les
/// valeurs réelles du fichier (noms de fonctions, de sections, taille…).
/// Les phrases sont en français, avec des valeurs à part, pour que l'interface puisse les traduire par motif.
/// </summary>
public static class EmberExplainer
{
    private static readonly CultureInfo Fr = CultureInfo.GetCultureInfo("fr-FR");

    /// <summary>Libellés des 77 motifs de texte de thrember, dans leur ordre (tri des noms).</summary>
    private static readonly string[] PatternLabels =
    [
        "clics simulés dans une page web", "fichiers cachés dans un PDF", "flux PDF compressés", "liens PDF",
        "chemins Linux (/bin/)", "chemins Linux (/dev/)", "chemins Linux (/proc/)", "chemins Linux (/tmp/)", "chemins Linux (/usr/)",
        "scripts de page web", "commandes PowerShell à distance", "texte exécuté comme commande PowerShell",
        "lancement de programmes par PowerShell", "encodage base64", "alphabet base64 complet", "adresses de portefeuille bitcoin",
        "cache", "certificats", "presse-papiers", "commandes", "connexions", "cookies", "création", "chiffrement", "débogage",
        "décodage", "suppression", "bureau", "dossiers", "disques", "message DOS", "téléchargement", "adresses e-mail", "encodage",
        "énumération", "variables d'environnement", "sortie", "fichiers", "chemins de fichiers", "FTP", "requêtes GET",
        "éléments cachés", "noms de machine", "HTML", "HTTP", "adresses http://", "adresses https://", "installation", "Internet",
        "adresses IP", "adresses IPv6", "JavaScript", "clavier", "adresses MAC", "mémoire", "modules", "mutex (verrous anti-doublon)",
        "clics (onclick)", "mots de passe", "envois de données (POST)", "PowerShell", "privilèges", "processus", "clés du registre",
        "accès à distance", "ressources", "sécurité", "services", "invite de commandes", "instantanés de processus", "système",
        "threads", "jetons de sécurité", "adresses web", "identité de navigateur (user-agent)", "portefeuilles", "fenêtres",
    ];

    private const int Strings = 519, Patterns = 619, Header = 696, Section = 770, Imports = 994, Libraries = 996,
        Functions = 1252, ExportsAt = 2276, Directories = 2405, Rich = 2439, Signature = 2472, Used = 2480;

    /// <summary>
    /// Raisons les plus lourdes du score, triées. <paramref name="towardMalicious"/> : raisons qui font monter le score
    /// (sinon celles qui le font baisser). Seules les notions pesant au moins <paramref name="minWeight"/> sont gardées.
    /// </summary>
    public static List<BrainReason> Explain(ReadOnlyMemory<byte> data, float[] vector, ReadOnlySpan<double> contributions, int max = 4,
        double minWeight = 0.1, bool towardMalicious = true)
    {
        var sums = new Dictionary<string, double>(StringComparer.Ordinal);
        int count = Math.Min(Math.Min(contributions.Length, vector.Length), Used);
        for (int i = 0; i < count; i++)
        {
            if (contributions[i] != 0)
            {
                string concept = ConceptOf(i);
                sums[concept] = sums.GetValueOrDefault(concept) + (towardMalicious ? contributions[i] : -contributions[i]);
            }
        }

        EmberPe? pe = null;
        bool parsed = false;
        var reasons = new List<BrainReason>();
        double[] signed = contributions.ToArray();
        if (!towardMalicious)
        {
            for (int i = 0; i < signed.Length; i++)
            {
                signed[i] = -signed[i];
            }
        }

        foreach ((string concept, double weight) in sums.Where(s => s.Value >= minWeight).OrderByDescending(s => s.Value).Take(max))
        {
            if (!parsed && concept is "functions" or "libraries" or "sections" or "entry" or "exports" or "importcount")
            {
                pe = EmberPe.TryParse(data);
                parsed = true;
            }

            reasons.Add(new BrainReason(concept, Describe(concept, vector, signed, pe, towardMalicious), weight));
        }

        return reasons;
    }

    /// <summary>Notion à laquelle appartient une caractéristique (voir l'ordre des groupes dans <see cref="EmberFeatures"/>).</summary>
    public static string ConceptOf(int i) => i switch
    {
        0 => "size",
        1 => "content",
        < 7 => "start",
        < Strings => "content", // histogrammes des octets et de l'entropie
        < Patterns => "text",
        < Header => "patterns",
        Header => "timestamp",
        >= Header + 46 and <= Header + 56 => "protections",
        < Section => "header",
        < Section + 11 => "sections",
        < Section + 161 => "sections", // tailles, tailles en mémoire, entropies par nom de section
        < Section + 211 => "sections", // propriétés des sections
        < Section + 221 => "entry",
        < Imports => "overlay",
        < Libraries => "importcount",
        < Functions => "libraries",
        < ExportsAt => "functions",
        < Directories => "exports",
        < Rich => "directories",
        < Signature => "rich",
        _ => "signature",
    };

    private static string Describe(string concept, float[] v, double[] c, EmberPe? pe, bool malicious) => concept switch
    {
        "size" => string.Format(Fr, malicious ? "Taille inhabituelle pour un programme ({0} Ko)." : "Taille ordinaire pour un programme ({0} Ko).",
            Math.Round(v[0] / 1024.0)),
        "content" => !malicious
            ? "Composition du contenu ordinaire."
            : Math.Max(v[1], v[Section + 5]) >= 7.0
                ? string.Format(Fr, "Contenu très brouillé (désordre {0:0.0} sur 8) : code compressé ou chiffré, souvent pour se cacher.",
                    Math.Max(v[1], v[Section + 5]))
                : "Composition du contenu inhabituelle (répartition des octets).",
        "start" => malicious ? "Début de fichier inhabituel." : "Début de fichier ordinaire.",
        "text" => string.Format(Fr, malicious ? "Textes lisibles inhabituels ({0} textes trouvés)." : "Textes lisibles ordinaires ({0} textes trouvés).",
            (long)v[Strings]),
        "patterns" => DescribePatterns(v, c, malicious),
        "timestamp" => malicious ? DescribeTimestamp((uint)v[Header]) : "Date de fabrication ordinaire.",
        "protections" => DescribeProtections(v, malicious),
        "header" => DescribeHeader(v, c, malicious),
        "sections" => DescribeSections(pe, malicious),
        "entry" => DescribeEntry(pe, malicious),
        "overlay" => !malicious
            ? "Fin de fichier ordinaire."
            : v[Section + 221] > 0
                ? string.Format(Fr, "{0} Ko de données collées après la fin normale du programme.", Math.Max(1, Math.Round(v[Section + 221] / 1024.0)))
                : "Fin de fichier inhabituelle.",
        "importcount" => DescribeImportCount((long)v[Imports], (long)v[Imports + 1], pe, malicious),
        "functions" => DescribeFunctions(v, c, pe, malicious),
        "libraries" => DescribeLibraries(v, c, pe, malicious),
        "exports" => DescribeExports(pe, malicious),
        "directories" => malicious
            ? "Tables internes du programme inhabituelles (ressources, relocations…)."
            : "Tables internes du programme ordinaires (ressources, relocations…).",
        "rich" => malicious ? "Traces des outils de fabrication inhabituelles." : "Traces des outils de fabrication ordinaires.",
        "signature" => DescribeSignature(v, malicious),
        _ => malicious ? "Caractéristique inhabituelle." : "Caractéristique ordinaire.",
    };

    private static string DescribePatterns(float[] v, double[] c, bool malicious)
    {
        var present = Enumerable.Range(0, PatternLabels.Length)
            .Where(k => v[Patterns + k] > 0 && c[Patterns + k] > 0)
            .OrderByDescending(k => c[Patterns + k])
            .Take(4)
            .Select(k => PatternLabels[k])
            .ToList();
        if (present.Count > 0)
        {
            return string.Format(Fr, malicious ? "Textes intérieurs suspects ({0})." : "Textes intérieurs habituels ({0}).",
                string.Join(", ", present));
        }

        return malicious
            ? "Ne contient pas les textes qu'on trouve d'ordinaire dans un programme (adresses, messages…)."
            : "Textes intérieurs habituels pour un programme.";
    }

    /// <summary>Champs de l'en-tête (position dans le groupe « header ») : nom en clair.</summary>
    private static string HeaderLabel(int k) => k switch
    {
        1 => "nombre de sections",
        2 or 4 => "table de symboles de débogage",
        3 => "taille de l'en-tête",
        5 => "type de processeur",
        6 => "type de programme (fenêtre, console, pilote…)",
        7 or 8 => "version du programme",
        9 or 10 => "version de l'outil qui l'a fabriqué",
        11 or 12 => "version de Windows visée",
        13 or 14 => "version du sous-système",
        15 => "taille du code",
        16 => "taille des en-têtes",
        17 => "taille une fois chargé en mémoire",
        18 or 19 => "taille des données",
        >= 20 and <= 23 => "réserves de mémoire (pile, tas)",
        24 => "adresse de départ du code",
        25 => "emplacement du code",
        26 => "adresse de chargement préférée",
        27 => "alignement des sections",
        28 => "somme de contrôle",
        29 => "nombre de tables internes",
        >= 30 and <= 45 => "indicateurs du fichier",
        >= 57 => "ancien en-tête DOS",
        _ => "réglages de l'en-tête",
    };

    private static string DescribeHeader(float[] v, double[] c, bool malicious)
    {
        var labels = Enumerable.Range(1, 73)
            .Where(k => k is < 46 or > 56 && c[Header + k] > 0)
            .OrderByDescending(k => c[Header + k])
            .Select(k => k switch
            {
                9 or 10 => string.Format(Fr, "{0} ({1}.{2})", HeaderLabel(k), (long)v[Header + 9], (long)v[Header + 10]),
                11 or 12 => string.Format(Fr, "{0} ({1}.{2})", HeaderLabel(k), (long)v[Header + 11], (long)v[Header + 12]),
                28 when v[Header + 28] == 0 => "somme de contrôle absente",
                1 => string.Format(Fr, "{0} ({1})", HeaderLabel(k), (long)v[Header + 1]),
                _ => HeaderLabel(k),
            })
            .Distinct()
            .Take(3)
            .ToList();
        if (labels.Count == 0)
        {
            return malicious ? "En-tête du programme inhabituel." : "En-tête du programme ordinaire.";
        }

        return string.Format(Fr, malicious ? "En-tête du programme inhabituel ({0})." : "En-tête du programme ordinaire ({0}).",
            string.Join(", ", labels));
    }

    private static string DescribeTimestamp(uint stamp)
    {
        if (stamp == 0)
        {
            return "Date de fabrication effacée.";
        }

        DateTime date = DateTimeOffset.FromUnixTimeSeconds(stamp).UtcDateTime;
        return date.Year < 2000 || date > DateTime.UtcNow.AddDays(30)
            ? string.Format(Fr, "Date de fabrication incohérente ({0}).", date.Year)
            : string.Format(Fr, "Date de fabrication peu ordinaire ({0:dd/MM/yyyy}).", date);
    }

    private static string DescribeProtections(float[] v, bool malicious)
    {
        var missing = new List<string>();
        if (v[Header + 47] == 0)
        {
            missing.Add("ASLR");
        }

        if (v[Header + 49] == 0)
        {
            missing.Add("DEP");
        }

        if (v[Header + 55] == 0)
        {
            missing.Add("CFG");
        }

        if (!malicious)
        {
            return missing.Count == 0 ? "Protections modernes de Windows présentes (ASLR, DEP, CFG)." : "Réglages de sécurité de l'en-tête ordinaires.";
        }

        return missing.Count > 0
            ? string.Format(Fr, "Protections modernes de Windows absentes ({0}).", string.Join(", ", missing))
            : "Réglages de sécurité de l'en-tête inhabituels.";
    }

    private static string DescribeSections(EmberPe? pe, bool malicious)
    {
        if (pe is null || pe.Sections.Count == 0)
        {
            return malicious ? "Découpage du programme en sections inhabituel." : "Découpage du programme en sections ordinaire.";
        }

        var names = pe.Sections.Select(s => EmberFeatures.SectionName(s.Name)).Select(n => n.Length == 0 ? "(sans nom)" : n)
            .Distinct().Take(6).ToList();
        bool writableCode = pe.Sections.Any(s => (s.Characteristics & 0x20000000) != 0 && (s.Characteristics & 0x80000000) != 0);
        if (!malicious)
        {
            return string.Format(Fr, "Sections ordinaires ({0}).", string.Join(", ", names));
        }

        return writableCode
            ? string.Format(Fr, "Sections inhabituelles ({0}), dont une à la fois modifiable et exécutable.", string.Join(", ", names))
            : string.Format(Fr, "Sections inhabituelles ({0}).", string.Join(", ", names));
    }

    private static string DescribeEntry(EmberPe? pe, bool malicious)
    {
        string? name = pe is null
            ? null
            : pe.Sections.Where(s => s.ContainsRva(pe.AddressOfEntryPoint)).Select(s => EmberFeatures.SectionName(s.Name)).FirstOrDefault();
        if (!malicious)
        {
            return string.IsNullOrEmpty(name)
                ? "Point de départ du code ordinaire."
                : string.Format(Fr, "Le code démarre dans une section ordinaire (« {0} »).", name);
        }

        return string.IsNullOrEmpty(name)
            ? "Le code ne démarre dans aucune section ordinaire."
            : string.Format(Fr, "Le code démarre dans une section inhabituelle (« {0} »).", name);
    }

    private static string DescribeImportCount(long functions, long libraries, EmberPe? pe, bool malicious)
    {
        bool dotNet = pe?.Imports?.Any(d => d.Dll.Equals("mscoree.dll", StringComparison.OrdinalIgnoreCase)) == true;
        if (!malicious)
        {
            return string.Format(Fr, "Nombre de fonctions demandées à Windows ordinaire ({0}, dans {1} bibliothèques).", functions, libraries);
        }

        return functions switch
        {
            0 => "Ne déclare aucune fonction de Windows : son vrai code est sans doute déballé en mémoire au lancement.",
            < 20 when dotNet => "Programme .NET qui ne déclare presque rien à Windows : son code reste caché derrière .NET.",
            < 20 => string.Format(Fr, "Demande très peu de fonctions à Windows ({0}) : typique d'un programme compressé qui se déballe en mémoire.", functions),
            _ => string.Format(Fr, "Nombre de fonctions demandées à Windows inhabituel ({0}, dans {1} bibliothèques).", functions, libraries),
        };
    }

    private static string DescribeFunctions(float[] v, double[] c, EmberPe? pe, bool malicious)
    {
        List<string> names = NamesInTopBuckets(v, c, Functions, 1024, ImportStrings(pe), 4,
            s => { int colon = s.IndexOf(':'); return string.Format(Fr, "{0} ({1})", s[(colon + 1)..], s[..colon]); });
        if (!malicious)
        {
            return names.Count > 0
                ? string.Format(Fr, "Fonctions demandées à Windows ordinaires (comme {0}).", string.Join(", ", names))
                : "Choix des fonctions demandées à Windows ordinaire.";
        }

        return names.Count > 0
            ? string.Format(Fr, "Demande à Windows des fonctions comme {0}.", string.Join(", ", names))
            : "Choix des fonctions demandées à Windows inhabituel.";
    }

    private static string DescribeLibraries(float[] v, double[] c, EmberPe? pe, bool malicious)
    {
        IEnumerable<string> libraries = pe?.Imports?.Select(d => d.Dll.ToLowerInvariant()).Distinct() ?? [];
        List<string> names = NamesInTopBuckets(v, c, Libraries, 256, libraries, 3, s => s);
        if (!malicious)
        {
            return names.Count > 0
                ? string.Format(Fr, "Bibliothèques ordinaires ({0}).", string.Join(", ", names))
                : "Choix des bibliothèques utilisées ordinaire.";
        }

        return names.Count > 0
            ? string.Format(Fr, "Utilise les bibliothèques {0}.", string.Join(", ", names))
            : "Choix des bibliothèques utilisées inhabituel.";
    }

    private static string DescribeExports(EmberPe? pe, bool malicious)
    {
        var names = pe?.Exports?.Select(e => e.Name).Where(n => !string.IsNullOrEmpty(n)).Take(3).ToList() ?? [];
        if (!malicious)
        {
            return "Fonctions offertes à d'autres programmes ordinaires.";
        }

        return names.Count > 0
            ? string.Format(Fr, "Fonctions offertes à d'autres programmes inhabituelles ({0}).", string.Join(", ", names))
            : "Fonctions offertes à d'autres programmes inhabituelles.";
    }

    private static string DescribeSignature(float[] v, bool malicious)
    {
        float certs = v[Signature], selfSigned = v[Signature + 1], noCounter = v[Signature + 3], error = v[Signature + 4];
        if (error > 0)
        {
            return "Signature numérique abîmée ou illisible.";
        }

        if (certs == 0)
        {
            return "Aucune signature numérique : on ne sait pas qui l'a fabriqué.";
        }

        if (!malicious)
        {
            return string.Format(Fr, "Signé numériquement (chaîne de {0} certificats).", (long)v[Signature + 5]);
        }

        if (selfSigned > 0)
        {
            return "Signature numérique inhabituelle (certificat auto-signé dans la chaîne).";
        }

        return noCounter > 0 ? "Signature numérique sans horodatage." : "Signature numérique inhabituelle.";
    }

    /// <summary>« dll:fonction » en minuscules pour la DLL, comme dans le calcul des caractéristiques.</summary>
    private static IEnumerable<string> ImportStrings(EmberPe? pe)
    {
        if (pe?.Imports is not { } dlls)
        {
            yield break;
        }

        foreach (EmberPe.ImportDll dll in dlls)
        {
            string lower = dll.Dll.ToLowerInvariant();
            foreach (EmberPe.ImportSymbol symbol in dll.Symbols)
            {
                if (!string.IsNullOrEmpty(symbol.Name))
                {
                    yield return lower + ":" + symbol.Name;
                }
                else if (symbol.Ordinal is { } ordinal)
                {
                    yield return lower + ":" + dll.Dll + ":ordinal" + ordinal.ToString(CultureInfo.InvariantCulture);
                }
            }
        }
    }

    /// <summary>Noms du fichier qui tombent dans les cases (hachées) présentes qui ont le plus poussé le score.</summary>
    private static List<string> NamesInTopBuckets(float[] v, double[] c, int offset, int buckets, IEnumerable<string> candidates,
        int max, Func<string, string> format)
    {
        var top = Enumerable.Range(0, buckets)
            .Where(b => v[offset + b] > 0 && c[offset + b] > 0)
            .OrderByDescending(b => c[offset + b])
            .Take(max * 2)
            .ToList();
        if (top.Count == 0)
        {
            return [];
        }

        var rank = top.Select((bucket, position) => (bucket, position)).ToDictionary(t => t.bucket, t => t.position);
        return candidates
            .Distinct(StringComparer.Ordinal)
            .Select(s => (s, bucket: FeatureHashing.Index(s, buckets)))
            .Where(t => rank.ContainsKey(t.bucket))
            .OrderBy(t => rank[t.bucket])
            .Take(max)
            .Select(t => format(t.s))
            .ToList();
    }
}
