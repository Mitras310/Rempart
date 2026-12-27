using System.IO.Compression;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rempart.Core.Models;

namespace Rempart.Core.Engine.Sigma;

/// <summary>Ce qu'on regarde : un lancement, un script, une valeur du registre, un fichier créé ou un canal nommé.</summary>
public enum SigmaKind
{
    Process = 0,
    Script = 1,
    Registry = 2,
    File = 3,
    Pipe = 4
}

/// <summary>Champs que Rempart sait remplir (même ordre que « scripts/regles-sigma.py »).</summary>
public enum SigmaField
{
    Image, CommandLine, ParentImage, ParentCommandLine, OriginalFileName, Description, Product, Company, IntegrityLevel, User,
    ScriptBlockText, TargetObject, Details, TargetFilename, PipeName
}

/// <summary>Règle publiée par un spécialiste : son titre et son auteur sont montrés à chaque fois qu'elle parle (licence DRL 1.1).</summary>
public sealed record SigmaRule(string Id, string Title, string Author, int Level, SigmaKind Kind, string Technique)
{
    /// <summary>
    /// Règle qui ne parle que d'une attaque : jugée critique par Sigma, outil de piratage nommé, contournement du contrôle de compte,
    /// fausse vérification « ClickFix ». Les autres décrivent aussi, parfois, le travail d'un administrateur.
    /// </summary>
    public bool Firm { get; } = Level >= 3 || Level == 2 && (Title.StartsWith("HackTool", StringComparison.Ordinal) || Title.Contains("UAC", StringComparison.Ordinal) ||
                                                            Title.Contains("ClickFix", StringComparison.Ordinal) || Title.Contains("FileFix", StringComparison.Ordinal));
}

/// <summary>Ce qu'un programme déclare être (ressource de version) : vide quand il ne déclare rien.</summary>
public sealed record FileIdentity(string OriginalName, string Description, string Product, string Company)
{
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, FileIdentity> Known = new(StringComparer.OrdinalIgnoreCase);

    public static FileIdentity? Of(string path)
    {
        try
        {
            if (path.Length < 4 || path[1] != ':' || Util.LocalFile.IsRemote(path) || new FileInfo(path) is not { Exists: true } file)
            {
                return null;
            }

            if (Known.Count > 4000)
            {
                Known.Clear();
            }

            return Known.GetOrAdd($"{path}|{file.LastWriteTimeUtc.Ticks}|{file.Length}", _ =>
            {
                var info = System.Diagnostics.FileVersionInfo.GetVersionInfo(path);
                string name = (info.OriginalFilename ?? "").Trim();
                name = name.EndsWith(".mui", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;
                return new FileIdentity(name, (info.FileDescription ?? "").Trim(), (info.ProductName ?? "").Trim(), (info.CompanyName ?? "").Trim());
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }
}

/// <summary>
/// Règles Sigma (SigmaHQ) : ce que des centaines de spécialistes savent des comportements d'attaque, sur les lancements de
/// programmes, les scripts et les fichiers. Rempart les lit telles qu'elles sont publiées (traduites en un fichier compact par
/// « scripts/regles-sigma.py », brouillé : il est plein de commandes d'attaque).
/// Une information que Rempart n'a pas (« inconnue ») ne fait jamais parler une règle, ni directement ni par une exception.
/// </summary>
public sealed partial class SigmaEngine
{
    private const string Resource = "Rempart.Sigma.Rules";
    private const int FieldCount = 32;
    private const int MaxText = 200_000;

    private sealed class Condition
    {
        public int Field;
        public char Op;
        public string[] Values = Array.Empty<string>();
        public List<Condition>? Any;
        public Regex[]? Compiled;
    }

    private sealed class Rule
    {
        public required SigmaRule Info;
        public required Condition[][][] Selections; // [sélection][alternative][conditions à réunir]
        public required JsonElement Expression;
    }

    private readonly Rule[][] _byKind;

    public int Count { get; }
    public string Version { get; }

    private static readonly Lazy<SigmaEngine?> Shared = new(LoadEmbedded);

    /// <summary>Règles livrées avec Rempart (null si elles manquent : rien d'autre n'en dépend).</summary>
    public static SigmaEngine? Default => Shared.Value;

    private SigmaEngine(JsonElement root)
    {
        Version = root.TryGetProperty("version", out var v) ? v.GetString() ?? "" : "";
        var lists = Enumerable.Range(0, 5).Select(_ => new List<Rule>()).ToArray();
        foreach (var r in root.GetProperty("rules").EnumerateArray())
        {
            int kind = r.GetProperty("k").GetInt32();
            lists[kind].Add(new Rule
            {
                Info = new SigmaRule(r.GetProperty("i").GetString()!, r.GetProperty("t").GetString()!, r.GetProperty("a").GetString()!, r.GetProperty("l").GetInt32(), (SigmaKind)kind,
                    r.GetProperty("m").GetString()!),
                Selections = r.GetProperty("s").EnumerateArray().Select(s => s.EnumerateArray().Select(alt => alt.EnumerateArray().Select(Parse).ToArray()).ToArray()).ToArray(),
                Expression = r.GetProperty("q").Clone()
            });
        }

        _byKind = lists.Select(l => l.ToArray()).ToArray();
        Count = lists.Sum(l => l.Count);
    }

    private static SigmaEngine? LoadEmbedded()
    {
        try
        {
            using var stream = typeof(SigmaEngine).Assembly.GetManifestResourceStream(Resource);
            return stream is null ? null : Load(stream);
        }
        catch (Exception ex) when (ex is InvalidDataException or JsonException or IOException or KeyNotFoundException)
        {
            return null;
        }
    }

    public static SigmaEngine Load(Stream masked)
    {
        using var copy = new MemoryStream();
        masked.CopyTo(copy);
        byte[] bytes = copy.ToArray();
        for (int i = 0; i < bytes.Length; i++)
        {
            bytes[i] ^= 0x5A;
        }

        using var gzip = new GZipStream(new MemoryStream(bytes), CompressionMode.Decompress);
        using var document = JsonDocument.Parse(gzip);
        return new SigmaEngine(document.RootElement);
    }

    private static Condition Parse(JsonElement e)
    {
        int field = e[0].GetInt32();
        char op = e[1].GetString()![0];
        return op == '|'
            ? new Condition { Field = field, Op = op, Any = e[2].EnumerateArray().Select(x => new Condition { Field = field, Op = x[0].GetString()![0], Values = Strings(x[1]) }).ToList() }
            : new Condition { Field = field, Op = op, Values = Strings(e[2]) };
    }

    private static string[] Strings(JsonElement e) => e.EnumerateArray().Select(x => string.Intern(x.GetString()!)).ToArray();

    /// <summary>Ce qui est connu d'un événement : null = information absente, vide = information connue et vide.</summary>
    public sealed class Facts
    {
        internal readonly string?[] Raw = new string?[FieldCount];
        internal readonly string?[] Lower = new string?[FieldCount];

        public string? this[SigmaField field]
        {
            set
            {
                string? text = value is { Length: > MaxText } ? value[..MaxText] : value;
                Raw[(int)field] = text;
                Lower[(int)field] = text?.ToLowerInvariant();
            }
        }
    }

    /// <summary>Règles qui reconnaissent cet événement, de la plus grave à la moins grave.</summary>
    public List<SigmaRule> Match(SigmaKind kind, Facts facts)
    {
        var found = new List<SigmaRule>();
        foreach (var rule in _byKind[(int)kind])
        {
            if (Evaluate(rule.Expression, rule, facts) == true)
            {
                found.Add(rule.Info);
            }
        }

        found.Sort((a, b) => a.Firm != b.Firm ? b.Firm.CompareTo(a.Firm) : b.Level.CompareTo(a.Level));
        return found;
    }

    /// <summary>Vrai, faux, ou null si une information manque pour répondre.</summary>
    private static bool? Evaluate(JsonElement e, Rule rule, Facts facts)
    {
        if (e.ValueKind == JsonValueKind.Number)
        {
            return Selected(rule.Selections[e.GetInt32()], facts);
        }

        string op = e[0].GetString()!;
        if (op == "!")
        {
            return !Evaluate(e[1], rule, facts);
        }

        bool all = op == "&", unknown = false;
        for (int i = 1; i < e.GetArrayLength(); i++)
        {
            bool? one = Evaluate(e[i], rule, facts);
            if (one == !all)
            {
                return !all;
            }

            unknown |= one is null;
        }

        return unknown ? null : all;
    }

    private static bool? Selected(Condition[][] alternatives, Facts facts)
    {
        bool unknown = false;
        foreach (var conditions in alternatives)
        {
            bool? all = true;
            foreach (var c in conditions)
            {
                bool? one = Test(c, facts);
                if (one == false)
                {
                    all = false;
                    break;
                }

                all = one is null ? null : all;
            }

            if (all == true)
            {
                return true;
            }

            unknown |= all is null;
        }

        return unknown ? null : false;
    }

    private static bool? Test(Condition c, Facts facts)
    {
        if (c.Any is { } any)
        {
            foreach (var one in any)
            {
                if (Test(one, facts) is not false and var answer)
                {
                    return answer;
                }
            }

            return false;
        }

        string? text = facts.Lower[c.Field];
        if (text is null)
        {
            return null;
        }

        switch (c.Op)
        {
            case '0': return text.Length == 0;
            case '=': return Array.IndexOf(c.Values, text) >= 0;
            case 'r': return Matches(c, facts.Raw[c.Field]!);
        }

        foreach (string v in c.Values)
        {
            bool hit = c.Op switch
            {
                '~' => text.Contains(v, StringComparison.Ordinal),
                '<' => text.StartsWith(v, StringComparison.Ordinal),
                '>' => text.EndsWith(v, StringComparison.Ordinal),
                'B' => facts.Raw[c.Field]!.Contains(v, StringComparison.Ordinal),
                _ => false
            };
            if (hit)
            {
                return true;
            }
        }

        return false;
    }

    private static bool Matches(Condition c, string text)
    {
        var compiled = c.Compiled ??= c.Values.Select(Build).ToArray();
        foreach (var regex in compiled)
        {
            try
            {
                if (regex.IsMatch(text))
                {
                    return true;
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // expression trop lente sur ce texte : cette règle ne dit rien
            }
        }

        return false;
    }

    private static readonly Regex Never = new("(?!)", RegexOptions.CultureInvariant);

    private static Regex Build(string pattern)
    {
        try
        {
            return new Regex(pattern, RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(40));
        }
        catch (ArgumentException)
        {
            return Never;
        }
    }

    /// <summary>Lancement d'un programme : ce que dit sa commande, qui l'a demandé, et ce que son fichier déclare être.</summary>
    public List<SigmaRule> Launch(string image, string? commandLine, string? parentImage, string? parentCommandLine, Func<string, FileIdentity?>? identity = null)
    {
        if (image.Length < 4 || image[1] != ':')
        {
            return new List<SigmaRule>(); // sans le chemin complet du programme, des règles parleraient à tort (« fichier inexistant »)
        }

        var who = (identity ?? FileIdentity.Of)(image);
        var found = Match(SigmaKind.Process, new Facts
        {
            [SigmaField.Image] = image,
            [SigmaField.CommandLine] = commandLine,
            [SigmaField.ParentImage] = string.IsNullOrEmpty(parentImage) ? null : parentImage,
            [SigmaField.ParentCommandLine] = string.IsNullOrEmpty(parentCommandLine) ? null : parentCommandLine,
            [SigmaField.OriginalFileName] = who?.OriginalName,
            [SigmaField.Description] = who?.Description,
            [SigmaField.Product] = who?.Product,
            [SigmaField.Company] = who?.Company
        });

        // Windows 10 remplace lui-même les rappels de Windows Update (RUXIM : de simples fenêtres d'information) : les effacer ne coupe
        // aucune mise à jour. Les autres tâches de Windows Update restent défendues.
        if (found.Count > 0 && commandLine is not null && UpdateReminder().IsMatch(commandLine))
        {
            found.RemoveAll(r => r.Technique.StartsWith("T1489", StringComparison.Ordinal));
        }

        Temper(found, commandLine);
        return found;
    }

    /// <summary>« Suspicious Curl.EXE Download » : curl range un fichier dans un dossier suspect, ou sa commande finit par une extension connue.</summary>
    private const string CurlDownload = "e218595b-bbe7-4ee5-8a96-f32a24ad3468";

    /// <summary>
    /// Une commande curl qui finit par l'adresse d'une image n'est pas un fichier déposé sous un faux nom. Rien n'est gardé sur le disque :
    /// la règle se tait. Une image rangée comme une image, ailleurs que dans les dossiers dont parle la règle : elle devient un simple
    /// indice, le fichier reste suivi, et le lancer pose toujours la question. Tout le reste ne change pas.
    /// </summary>
    public void Temper(List<SigmaRule> found, string? commandLine)
    {
        int at = found.FindIndex(r => r.Id == CurlDownload);
        if (at < 0 || commandLine is null || PlainDownload.Read(commandLine) is not { } plain)
        {
            return;
        }

        if (plain.Discarded)
        {
            found.RemoveAt(at);
        }
        else if (plain.Picture && !Match(SigmaKind.Process, new Facts { [SigmaField.Image] = @"C:\curl.exe", [SigmaField.CommandLine] = plain.Folder }).Exists(r => r.Id == CurlDownload))
        {
            var rule = found[at];
            found.RemoveAt(at);
            found.Add(rule with { Level = 1 });
        }
    }

    [GeneratedRegex(@"^\s*""?(?:[a-z]:\\Windows\\(?:System32|SysWOW64)\\)?schtasks(?:\.exe)?""?\s+[-/]delete\s+[-/]tn\s+""?\\?Microsoft\\Windows\\WindowsUpdate\\RUXIM\\\w{1,40}""?(?:\s+[-/]f)?\s*$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UpdateReminder();

    /// <summary>
    /// Script PowerShell sur le point de s'exécuter. Seules les règles élevées ou critiques parlent : les autres décrivent aussi des
    /// scripts d'administration ordinaires (une centaine sur les 2 000 scripts d'un Windows sain).
    /// </summary>
    public List<SigmaRule> Script(string text)
    {
        var found = Match(SigmaKind.Script, new Facts { [SigmaField.ScriptBlockText] = text });
        found.RemoveAll(r => r.Level < 2);
        return found;
    }

    /// <summary>
    /// Ce que cette note ajoute au score d'une commande déjà jugée. Bien moins que son poids dans l'enquête : les deux jugements
    /// parlent souvent du même geste, qui ne doit pas compter deux fois.
    /// </summary>
    public static int Contribution(ThreatFinding finding, int already)
    {
        int alone = finding.Score >= FirmWeight ? 55 : finding.Score >= HighWeight ? 30 : 10;
        return already >= 30 ? alone / 3 : alone;
    }

    // ------------------------------------------------------------------ De la règle au constat

    private const int FirmWeight = 65;
    private const int HighWeight = 45;
    private const int MediumWeight = 20;

    /// <summary>
    /// Un seul constat pour toutes les règles qui parlent : le poids de la plus grave, à peine relevé quand plusieurs techniques
    /// différentes se reconnaissent dans le même geste. Une règle seule ne suffit jamais à bloquer : la plus sûre met le programme
    /// en attente, le temps que l'utilisateur réponde.
    /// </summary>
    public static ThreatFinding? Conclude(List<SigmaRule> rules, string prefix = "CMD")
    {
        if (rules.Count == 0)
        {
            return null;
        }

        var top = rules[0];
        int weight = top.Firm ? FirmWeight : top.Level == 2 ? HighWeight : MediumWeight;
        int techniques = rules.Where(r => r.Level >= 2).Select(r => r.Technique.Split('.')[0]).Where(t => t.Length > 0).Distinct().Count();
        weight = Math.Min(top.Firm ? 75 : FirmWeight - 5, weight + 5 * Math.Clamp(techniques - 1, 0, 3));
        return new ThreatFinding(prefix + ".SIGMA", "Rempart:Technique/" + (top.Technique.Length > 0 ? top.Technique : "Known"), ThreatCategory.Heuristic, weight,
            $"Geste d'attaque connu des spécialistes : règle Sigma « {top.Title} », de {top.Author}.");
    }
}
