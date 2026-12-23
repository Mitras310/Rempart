using System.Text;
using System.Text.RegularExpressions;

namespace Rempart.Core.Engine.Yara;

/// <summary>
/// Expression préparée à sa première utilisation seulement. Une expression prête occupe beaucoup de mémoire, la base en compte
/// des centaines, et la plupart ne servent jamais : leur atome n'apparaît dans aucun fichier du PC. Une fois prête, elle pèse en
/// moyenne 1 Mo (mesuré le 23/12) : celles qui ne servent plus sont oubliées, puis préparées de nouveau au besoin (2 ms).
/// </summary>
public sealed class YaraPattern
{
    private readonly string _pattern;
    private readonly RegexOptions _options;
    private Regex? _regex;
    private long _lastUse;

    // Expressions prêtes en ce moment, pour retrouver celles qui ne servent plus.
    private static readonly HashSet<YaraPattern> InUse = new();

    public YaraPattern(string pattern, RegexOptions options)
    {
        _pattern = pattern;
        _options = options;
    }

    public bool Ready => _regex is not null;

    /// <summary>Écriture et options, pour les mesures.</summary>
    public (string Pattern, RegexOptions Options) Source => (_pattern, _options);

    /// <summary>Nombre d'expressions prêtes en ce moment.</summary>
    public static int ReadyCount
    {
        get
        {
            lock (InUse)
            {
                return InUse.Count;
            }
        }
    }

    // Deux analyses simultanées peuvent la préparer chacune : le résultat est le même, une seule est gardée.
    public Regex Get()
    {
        Volatile.Write(ref _lastUse, Environment.TickCount64);
        if (Volatile.Read(ref _regex) is { } ready)
        {
            return ready;
        }

        var built = Build();
        lock (InUse)
        {
            _regex = built;
            InUse.Add(this);
        }

        return built;
    }

    /// <summary>
    /// Oublie les expressions qui n'ont pas servi depuis <paramref name="idle"/>. Sans effet sur les analyses en cours (elles tiennent la
    /// leur) ni sur la détection : l'expression est préparée de nouveau la prochaine fois. Retourne le nombre d'expressions oubliées.
    /// </summary>
    public static int ReleaseIdle(TimeSpan idle)
    {
        long before = Environment.TickCount64 - (long)idle.TotalMilliseconds;
        lock (InUse)
        {
            return InUse.RemoveWhere(p =>
            {
                if (Volatile.Read(ref p._lastUse) > before)
                {
                    return false;
                }

                Volatile.Write(ref p._regex, null);
                return true;
            });
        }
    }

    private Regex Build()
    {
        try
        {
            // Temps garanti linéaire (aucun retour arrière catastrophique) ; sinon, moteur classique borné dans le temps.
            return new Regex(_pattern, _options | RegexOptions.NonBacktracking);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            return new Regex(_pattern, _options, TimeSpan.FromMilliseconds(20));
        }
    }
}

/// <summary>
/// Chaînes YARA écrites en expression régulière (« $a = /https?:\/\/[a-z0-9.]{4,40}\/gate\.php/ »). Pour rester rapide, chaque
/// expression fournit un ou plusieurs « atomes » : un bout de texte fixe que toute correspondance contient forcément. L'atome
/// est cherché avec les autres (Aho-Corasick) ; l'expression n'est évaluée qu'autour de chaque atome trouvé. Une expression
/// sans atome d'au moins 3 octets est ignorée (elle obligerait à parcourir tout le fichier pour chaque règle).
/// Les octets sont lus en Latin-1 (un octet = un caractère), comme YARA qui travaille sur des octets.
/// </summary>
public static class YaraRegex
{
    /// <summary>Longueur maximale d'une correspondance examinée de part et d'autre d'un atome.</summary>
    public const int Span = 2048;

    private const int MinAtom = 3;
    private const int MaxAtom = 12;

    /// <summary>
    /// Compile l'expression et ses atomes ; null si elle n'est pas exploitable. MaxLength : longueur maximale d'une
    /// correspondance (bornée à <see cref="Span"/>), qui limite la fenêtre examinée autour de chaque atome trouvé.
    /// </summary>
    public static (YaraPattern Regex, List<byte[]> Atoms, int MaxLength)? Compile(string pattern, bool noCase, bool dotAll)
    {
        var atoms = Atoms(pattern);
        if (atoms is null)
        {
            return null;
        }

        string net = ToDotNet(pattern);
        var options = RegexOptions.CultureInvariant | (noCase ? RegexOptions.IgnoreCase : 0) | (dotAll ? RegexOptions.Singleline : 0);
        try
        {
            _ = new Regex(net, options); // écriture valide ? La vraie préparation attend la première utilisation.
        }
        catch (ArgumentException)
        {
            return null;
        }

        return (new YaraPattern(net, options), atoms, MaxLength(pattern));
    }

    // ------------------------------------------------------------------ Longueur maximale d'une correspondance

    private const int Unbounded = int.MaxValue / 4;

    /// <summary>Longueur maximale (en caractères) d'une correspondance ; <see cref="Span"/> si elle n'est pas bornée.</summary>
    public static int MaxLength(string pattern)
    {
        try
        {
            int i = 0;
            int max = MaxAlternation(pattern, ref i);
            return i == pattern.Length ? Math.Min(max, Span) : Span;
        }
        catch (Exception ex) when (ex is IndexOutOfRangeException or ArgumentOutOfRangeException or FormatException or OverflowException)
        {
            return Span;
        }
    }

    private static int MaxAlternation(string p, ref int i)
    {
        int best = MaxSequence(p, ref i);
        while (i < p.Length && p[i] == '|')
        {
            i++;
            best = Math.Max(best, MaxSequence(p, ref i));
        }

        return best;
    }

    private static int MaxSequence(string p, ref int i)
    {
        long total = 0;
        while (i < p.Length && p[i] is not ('|' or ')'))
        {
            int element = MaxElement(p, ref i);
            long repeat = 1;
            if (i < p.Length)
            {
                switch (p[i])
                {
                    case '?':
                        i++;
                        break;
                    case '*' or '+':
                        i++;
                        repeat = Unbounded;
                        break;
                    case '{':
                    {
                        int close = p.IndexOf('}', i);
                        string[] parts = close > i ? p[(i + 1)..close].Split(',') : Array.Empty<string>();
                        if (parts.Length is 1 or 2 && parts.All(x => x.All(char.IsAsciiDigit)) && parts[^1].Length + parts[0].Length > 0)
                        {
                            repeat = parts.Length == 1 ? int.Parse(parts[0]) : parts[1].Length == 0 ? Unbounded : int.Parse(parts[1]);
                            i = close + 1;
                        }

                        break;
                    }
                }

                if (i < p.Length && p[i] == '?')
                {
                    i++; // quantificateur paresseux
                }
            }

            total = Math.Min(Unbounded, total + element * repeat);
        }

        return (int)total;
    }

    private static int MaxElement(string p, ref int i)
    {
        char c = p[i];
        switch (c)
        {
            case '\\':
            {
                char e = p[i + 1];
                i += 2;
                if (e == 'x')
                {
                    i += 2;
                    return 1;
                }

                return e is 'b' or 'B' ? 0 : 1;
            }

            case '[':
            {
                int k = i + 1;
                if (k < p.Length && p[k] == '^')
                {
                    k++;
                }

                if (k < p.Length && p[k] == ']')
                {
                    k++;
                }

                while (p[k] != ']')
                {
                    k += p[k] == '\\' ? 2 : 1;
                }

                i = k + 1;
                return 1;
            }

            case '(':
            {
                i++;
                if (i + 1 < p.Length && p[i] == '?' && p[i + 1] == ':')
                {
                    i += 2;
                }

                int inner = MaxAlternation(p, ref i);
                if (p[i] != ')')
                {
                    throw new FormatException();
                }

                i++;
                return inner;
            }

            case '^' or '$':
                i++;
                return 0;
            default:
                i++;
                return 1;
        }
    }

    /// <summary>Syntaxe YARA → .NET : « {,m} » devient « {0,m} » ; le reste est commun (classes, \x41, quantificateurs…).</summary>
    private static string ToDotNet(string pattern)
    {
        var sb = new StringBuilder(pattern.Length + 4);
        bool inClass = false;
        for (int i = 0; i < pattern.Length; i++)
        {
            char c = pattern[i];
            if (c == '\\' && i + 1 < pattern.Length)
            {
                sb.Append(c).Append(pattern[++i]);
                continue;
            }

            if (inClass)
            {
                inClass = c != ']';
            }
            else if (c == '[')
            {
                inClass = true;
            }
            else if (c == '{' && i + 1 < pattern.Length && pattern[i + 1] == ',')
            {
                sb.Append("{0");
                continue;
            }

            sb.Append(c);
        }

        return sb.ToString();
    }

    /// <summary>
    /// Atomes de l'expression : pour chaque alternative de premier niveau (« a|b »), le plus long texte fixe obligatoire.
    /// null si l'une des alternatives n'en a pas d'assez long.
    /// </summary>
    public static List<byte[]>? Atoms(string pattern)
    {
        var result = new List<byte[]>();
        foreach (string alternative in SplitAlternatives(pattern))
        {
            byte[]? best = LongestLiteral(alternative);
            if (best is null || best.Length < MinAtom)
            {
                return null;
            }

            result.Add(BestWindow(best));
        }

        return result.Count == 0 ? null : result;
    }

    private static IEnumerable<string> SplitAlternatives(string p)
    {
        int depth = 0, start = 0;
        bool inClass = false;
        for (int i = 0; i < p.Length; i++)
        {
            char c = p[i];
            if (c == '\\')
            {
                i++;
                continue;
            }

            if (inClass)
            {
                inClass = c != ']';
                continue;
            }

            switch (c)
            {
                case '[':
                    inClass = true;
                    if (i + 1 < p.Length && p[i + 1] == '^')
                    {
                        i++;
                    }

                    if (i + 1 < p.Length && p[i + 1] == ']')
                    {
                        i++; // « []…] » : le crochet fermant en tête fait partie de la classe
                    }

                    break;
                case '(':
                    depth++;
                    break;
                case ')':
                    depth--;
                    break;
                case '|' when depth == 0:
                    yield return p[start..i];
                    start = i + 1;
                    break;
            }
        }

        yield return p[start..];
    }

    /// <summary>Plus longue suite de caractères littéraux obligatoires (hors groupes, classes et éléments facultatifs).</summary>
    private static byte[]? LongestLiteral(string p)
    {
        var run = new List<byte>();
        byte[]? best = null;

        void Flush()
        {
            if (run.Count > 0 && (best is null || run.Count > best.Length))
            {
                best = run.ToArray();
            }

            run.Clear();
        }

        int i = 0;
        while (i < p.Length)
        {
            char c = p[i];
            int literal = -1;
            int next = i + 1;
            switch (c)
            {
                case '\\' when i + 1 < p.Length:
                {
                    char e = p[i + 1];
                    next = i + 2;
                    if (e == 'x' && i + 3 < p.Length && Uri.IsHexDigit(p[i + 2]) && Uri.IsHexDigit(p[i + 3]))
                    {
                        literal = Convert.ToInt32(p.Substring(i + 2, 2), 16);
                        next = i + 4;
                    }
                    else if (e is 't' or 'n' or 'r' or 'f' or 'a')
                    {
                        literal = e switch { 't' => 9, 'n' => 10, 'r' => 13, 'f' => 12, _ => 7 };
                    }
                    else if (!char.IsAsciiLetterOrDigit(e))
                    {
                        literal = e; // \. \\ \/ \( …
                    }

                    break;
                }

                case '[':
                {
                    int k = i + 1;
                    if (k < p.Length && p[k] == '^')
                    {
                        k++;
                    }

                    if (k < p.Length && p[k] == ']')
                    {
                        k++;
                    }

                    while (k < p.Length && p[k] != ']')
                    {
                        k += p[k] == '\\' ? 2 : 1;
                    }

                    next = k + 1;
                    break;
                }

                case '(':
                {
                    int depth = 0, k = i;
                    bool inClass = false;
                    for (; k < p.Length; k++)
                    {
                        if (p[k] == '\\')
                        {
                            k++;
                            continue;
                        }

                        if (inClass)
                        {
                            inClass = p[k] != ']';
                            continue;
                        }

                        if (p[k] == '[')
                        {
                            inClass = true;
                        }
                        else if (p[k] == '(')
                        {
                            depth++;
                        }
                        else if (p[k] == ')' && --depth == 0)
                        {
                            break;
                        }
                    }

                    next = k + 1;
                    break;
                }

                case '.' or '^' or '$' or '|' or ')':
                    break;
                default:
                    literal = c <= 0xFF ? c : -1;
                    break;
            }

            // Quantificateur qui suit l'élément.
            int min = 1, max = 1;
            int q = next;
            if (q < p.Length)
            {
                switch (p[q])
                {
                    case '?':
                        min = 0;
                        q++;
                        break;
                    case '*':
                        min = 0;
                        max = int.MaxValue;
                        q++;
                        break;
                    case '+':
                        max = int.MaxValue;
                        q++;
                        break;
                    case '{':
                    {
                        int close = p.IndexOf('}', q);
                        string inner = close > q ? p[(q + 1)..close] : "";
                        string[] parts = inner.Split(',');
                        if (close > q && parts.Length is 1 or 2 && parts.All(x => x.Length == 0 || x.All(char.IsAsciiDigit)) && inner.Length > 0)
                        {
                            min = parts[0].Length == 0 ? 0 : int.Parse(parts[0]);
                            max = parts.Length == 1 ? min : parts[1].Length == 0 ? int.MaxValue : int.Parse(parts[1]);
                            q = close + 1;
                        }

                        break;
                    }
                }

                if (q > next && q < p.Length && p[q] == '?')
                {
                    q++; // quantificateur paresseux
                }
            }

            if (literal >= 0 && min >= 1)
            {
                run.Add((byte)literal);
                if (max != 1 || min != 1)
                {
                    Flush(); // répété un nombre de fois inconnu : la suite fixe s'arrête là
                }
            }
            else
            {
                Flush();
            }

            i = Math.Max(q, next);
        }

        Flush();
        return best;
    }

    /// <summary>Fenêtre de 12 octets au plus, la plus variée (moins de fausses pistes à vérifier).</summary>
    private static byte[] BestWindow(byte[] literal)
    {
        if (literal.Length <= MaxAtom)
        {
            return literal;
        }

        int bestStart = 0, bestScore = -1;
        for (int s = 0; s + MaxAtom <= literal.Length; s++)
        {
            int score = literal.Skip(s).Take(MaxAtom).Distinct().Count() * 4 -
                        literal.Skip(s).Take(MaxAtom).Count(b => b is 0x00 or 0x20 or 0xFF);
            if (score > bestScore)
            {
                bestScore = score;
                bestStart = s;
            }
        }

        return literal.AsSpan(bestStart, MaxAtom).ToArray();
    }
}
