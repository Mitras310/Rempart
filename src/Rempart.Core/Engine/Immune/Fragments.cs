using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Rempart.Core.Engine.Immune;

/// <summary>
/// « ADN » d'un fichier : des fenêtres de 24 octets choisies PAR LEUR CONTENU (ancrage), donc retrouvées quelle que soit
/// leur position. Une variante qui a déplacé, ajouté ou modifié une partie de son code garde la plupart de ses ancres :
/// c'est ce qui permet de la reconnaître sans l'avoir jamais vue.
/// </summary>
public static class Fragments
{
    public const int Window = 24;

    /// <summary>Une fenêtre sur 64 en moyenne est une ancre.</summary>
    public const int AnchorMask = 63;

    private const ulong Prime = 0x100000001B3UL;
    private static readonly ulong PrimePowWindow = Pow(Prime, Window);

    private static ulong Pow(ulong b, int e)
    {
        ulong r = 1;
        for (int i = 0; i < e; i++)
        {
            r *= b;
        }

        return r;
    }

    /// <summary>Brasse les bits (finaliseur de SplitMix64) : un hachage polynomial seul a des bits faibles.</summary>
    public static ulong Mix(ulong z)
    {
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
        return z ^ (z >> 31);
    }

    /// <summary>Hachage FNV-1a 64 bits mélangé (textes, jetons).</summary>
    public static ulong Hash(ReadOnlySpan<byte> data)
    {
        ulong h = 0xCBF29CE484222325UL;
        foreach (byte b in data)
        {
            h = (h ^ b) * Prime;
        }

        return Mix(h);
    }

    public static ulong Hash(string text) => Hash(Encoding.UTF8.GetBytes(text));

    /// <summary>
    /// Lecteur d'ancres en continu (le fichier peut arriver par morceaux). Les fenêtres pauvres (remplissage, zéros,
    /// répétitions) sont ignorées : elles existent partout et ne caractérisent rien.
    /// </summary>
    public sealed class Roller
    {
        private readonly byte[] _ring = new byte[Window];
        private ulong _h;
        private long _count;
        private int _pos;

        public long Anchors { get; private set; }

        /// <summary>Octets lus depuis le début.</summary>
        public long Position => _count;

        /// <summary>
        /// Une fenêtre est une ancre quand les 6 bits de poids fort de son hachage roulant sont nuls (1 sur 64) : ce test
        /// coûte une comparaison par octet ; le brassage complet n'est calculé que pour les ancres.
        /// </summary>
        public void Feed(ReadOnlySpan<byte> chunk, Action<ulong> onAnchor)
        {
            ulong h = _h;
            long count = _count;
            int pos = _pos;
            byte[] ring = _ring;
            foreach (byte b in chunk)
            {
                byte old = ring[pos];
                ring[pos] = b;
                if (++pos == Window)
                {
                    pos = 0;
                }

                count++;
                h = h * Prime + b;
                if (count > Window)
                {
                    h -= old * PrimePowWindow;
                }
                else if (count < Window)
                {
                    continue;
                }

                if (h >> (64 - 6) != 0 || !Rich(ring))
                {
                    continue;
                }

                _h = h;
                _count = count;
                _pos = pos;
                Anchors++;
                onAnchor(Mix(h));
            }

            _h = h;
            _count = count;
            _pos = pos;
        }

        /// <summary>Au moins 8 octets différents et pas de suite de 8 octets identiques.</summary>
        private static bool Rich(byte[] window)
        {
            Span<bool> seen = stackalloc bool[256];
            int distinct = 0, run = 1, longest = 1;
            for (int i = 0; i < window.Length; i++)
            {
                if (!seen[window[i]])
                {
                    seen[window[i]] = true;
                    distinct++;
                }

                if (i > 0)
                {
                    run = window[i] == window[i - 1] ? run + 1 : 1;
                    longest = Math.Max(longest, run);
                }
            }

            return distinct >= 8 && longest < 8;
        }

        /// <summary>Fenêtre courante (après une ancre), dans l'ordre du fichier.</summary>
        public byte[] CurrentWindow()
        {
            var w = new byte[Window];
            for (int i = 0; i < Window; i++)
            {
                w[i] = _ring[(_pos + i) % Window];
            }

            return w;
        }
    }

    /// <summary>Toutes les ancres distinctes d'un contenu (avec, pour quelques-unes, leurs octets en clair).</summary>
    public static HashSet<ulong> AnchorSet(ReadOnlySpan<byte> data, Dictionary<ulong, byte[]>? samples = null, int maxSamples = 0)
    {
        var set = new HashSet<ulong>();
        var roller = new Roller();
        roller.Feed(data, m =>
        {
            if (set.Add(m) && samples is not null && samples.Count < maxSamples)
            {
                samples[m] = roller.CurrentWindow();
            }
        });
        return set;
    }

    /// <summary>Les k plus petites valeurs (échantillon uniforme d'un ensemble de hachages).</summary>
    public static ulong[] BottomK(IEnumerable<ulong> values, int k)
    {
        var heap = new PriorityQueue<ulong, ulong>(Comparer<ulong>.Create((a, b) => b.CompareTo(a)));
        var kept = new HashSet<ulong>();
        foreach (ulong v in values)
        {
            if (kept.Contains(v))
            {
                continue;
            }

            if (heap.Count < k)
            {
                heap.Enqueue(v, v);
                kept.Add(v);
            }
            else if (heap.TryPeek(out ulong top, out _) && v < top)
            {
                kept.Remove(heap.Dequeue());
                heap.Enqueue(v, v);
                kept.Add(v);
            }
        }

        return kept.Order().ToArray();
    }

    /// <summary>Ressemblance (indice de Jaccard estimé) entre deux esquisses triées.</summary>
    public static double Similarity(ulong[] a, ulong[] b)
    {
        if (a.Length == 0 || b.Length == 0)
        {
            return 0;
        }

        int k = Math.Min(a.Length, b.Length);
        var sa = new HashSet<ulong>(a);
        var sb = new HashSet<ulong>(b);
        int both = 0, taken = 0;
        foreach (ulong v in a.Concat(b).Distinct().Order())
        {
            if (taken++ == k)
            {
                break;
            }

            if (sa.Contains(v) && sb.Contains(v))
            {
                both++;
            }
        }

        return (double)both / k;
    }

    // ------------------------------------------------------------------ Sections de code

    /// <summary>Empreintes (64 bits) des sections exécutables d'au moins 4 Ko : le « moteur » d'un programme.</summary>
    public static ulong[] SectionHashes(Stream stream, PeInfo pe)
    {
        var list = new List<ulong>();
        foreach (var s in pe.Sections)
        {
            bool code = (s.Characteristics & 0x20000020) != 0; // IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE
            if (!code || s.RawSize < 4096 || s.RawPointer == 0 || s.RawPointer + (long)s.RawSize > stream.Length || s.RawSize > 64 * 1024 * 1024)
            {
                continue;
            }

            try
            {
                stream.Position = s.RawPointer;
                byte[] bytes = new byte[s.RawSize];
                stream.ReadExactly(bytes);
                list.Add(BitConverter.ToUInt64(SHA256.HashData(bytes), 0));
            }
            catch (IOException)
            {
                // section tronquée : ignorée
            }
        }

        return list.ToArray();
    }

    // ------------------------------------------------------------------ Esquisses de scripts

    private static readonly Regex Tokens = new(@"\$[A-Za-z_][\w:]*|[A-Za-z_][\w\-]*|\d+|""(?:[^""\\]|\\.)*""|'(?:[^'\\]|\\.)*'|[^\s\w]", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly HashSet<string> AutomaticVariables = new(StringComparer.OrdinalIgnoreCase)
    {
        "$env", "$true", "$false", "$null", "$args", "$_", "$psitem", "$input", "$home", "$pshome", "$host", "$executioncontext", "$error"
    };

    /// <summary>
    /// Esquisse d'un script : les noms de variables, les textes et les nombres sont neutralisés (les renommer ne sert à rien),
    /// puis on garde les 64 plus petits hachages des suites de 6 jetons. Null si le script est trop court pour être jugé.
    /// </summary>
    public static ulong[]? ScriptSketch(string text, int k = 64)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        var tokens = new List<string>();
        foreach (Match m in Tokens.Matches(text.Length > 2_000_000 ? text[..2_000_000] : text))
        {
            string t = m.Value;
            char c = t[0];
            if (c == '$')
            {
                string name = t.Split(':')[0];
                tokens.Add(AutomaticVariables.Contains(name) ? name.ToLowerInvariant() : "$v");
            }
            else if (c is '"' or '\'')
            {
                tokens.Add("s");
            }
            else if (char.IsDigit(c))
            {
                tokens.Add("n");
            }
            else if (char.IsLetter(c) || c == '_')
            {
                tokens.Add(t.Length <= 2 ? "i" : t.ToLowerInvariant());
            }
            else
            {
                tokens.Add(t);
            }
        }

        if (tokens.Count < 30)
        {
            return null;
        }

        const int Shingle = 6;
        var hashes = new HashSet<ulong>();
        var sb = new StringBuilder();
        for (int i = 0; i + Shingle <= tokens.Count; i++)
        {
            sb.Clear();
            for (int j = 0; j < Shingle; j++)
            {
                sb.Append(tokens[i + j]).Append('\u0001');
            }

            hashes.Add(Hash(sb.ToString()));
        }

        return hashes.Count < 20 ? null : BottomK(hashes, k);
    }

    // ------------------------------------------------------------------ Modèles de commande

    private static readonly Regex QuotedPath = new(@"""[a-z]:\\[^""]*""|[a-z]:\\[^\s""]*", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex Url = new(@"\b(?:https?|ftp)://\S+", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex Base64 = new(@"[A-Za-z0-9+/]{24,}={0,2}", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex Guid = new(@"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex Ip = new(@"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex Number = new(@"\b\d+\b", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex Spaces = new(@"\s+", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>
    /// Modèle d'une ligne de commande : chemins, adresses, charges encodées et nombres remplacés par des jokers. La même
    /// attaque relancée avec une autre charge ou depuis un autre dossier donne le même modèle.
    /// </summary>
    public static string CommandTemplate(string commandLine)
    {
        string t = commandLine.Trim().ToLowerInvariant();
        string exe = "";
        if (t.StartsWith('"'))
        {
            int end = t.IndexOf('"', 1);
            exe = end > 1 ? Path.GetFileName(t[1..end]) : "";
            t = end > 1 ? t[(end + 1)..] : t;
        }
        else
        {
            int space = t.IndexOf(' ');
            exe = Path.GetFileName(space > 0 ? t[..space] : t);
            t = space > 0 ? t[space..] : "";
        }

        t = Url.Replace(t, "<url>");
        t = Guid.Replace(t, "<guid>");
        t = QuotedPath.Replace(t, "<chemin>");
        t = Base64.Replace(t, "<charge>");
        t = Ip.Replace(t, "<ip>");
        t = Number.Replace(t, "<n>");
        t = Spaces.Replace(t, " ").Trim();
        return (exe + " " + t).Trim();
    }

    // ------------------------------------------------------------------ Indices

    private static readonly Regex UrlIndicator = new(@"(?:https?|ftp)://[\w\-\.]{4,255}(?::\d{2,5})?(?:/[\w\-\./%\?=&]{0,120})?", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex IpIndicator = new(@"(?<![\d\.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d\.])", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex PdbIndicator = new(@"[a-z]:\\[\w\\\-\. ]{4,200}\.pdb", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex MutexIndicator = new(@"(?:Global|Local)\\[\w\-\.\{\}]{4,80}", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>Indices lisibles dans le contenu (ASCII et UTF-16) : adresses, noms de mutex, chemins de compilation.</summary>
    public static List<string> Indicators(ReadOnlySpan<byte> data, int max = 40)
    {
        int limit = Math.Min(data.Length, 16 * 1024 * 1024);
        string ascii = Printable(data[..limit], wide: false);
        string wide = Printable(data[..limit], wide: true);
        var found = new List<string>();
        foreach (string text in new[] { ascii, wide })
        {
            foreach (Match m in UrlIndicator.Matches(text))
            {
                found.Add(m.Value.TrimEnd('.', '/'));
            }

            foreach (Match m in IpIndicator.Matches(text))
            {
                if (System.Net.IPAddress.TryParse(m.Value, out var ip) && IsPublic(ip))
                {
                    found.Add(m.Value);
                }
            }

            foreach (Match m in PdbIndicator.Matches(text))
            {
                found.Add(m.Value);
            }

            foreach (Match m in MutexIndicator.Matches(text))
            {
                found.Add(m.Value);
            }
        }

        return found.Distinct(StringComparer.OrdinalIgnoreCase).Take(max).ToList();
    }

    /// <summary>Adresse publique (ni privée, ni réservée, ni numéro de version déguisé en adresse).</summary>
    public static bool IsPublic(System.Net.IPAddress ip)
    {
        byte[] b = ip.GetAddressBytes();
        if (b.Length != 4)
        {
            return false;
        }

        return !(b[0] is 0 or 10 or 127 || b[0] >= 224 || b[0] == 169 && b[1] == 254 || b[0] == 172 && b[1] is >= 16 and <= 31 ||
                 b[0] == 192 && b[1] == 168 || b[0] == 100 && b[1] is >= 64 and <= 127 || b[3] is 0 or 255 || b[0] == 1 && b[1] == 0 ||
                 b[0] == 8 && b[1] == 8 || b[0] == 1 && b[1] == 1 && b[2] == 1);
    }

    private static string Printable(ReadOnlySpan<byte> data, bool wide)
    {
        var sb = new StringBuilder();
        int step = wide ? 2 : 1;
        int run = 0;
        for (int i = 0; i + step - 1 < data.Length; i += step)
        {
            byte b = data[i];
            bool ok = b is >= 0x20 and < 0x7F && (!wide || data[i + 1] == 0);
            if (ok)
            {
                sb.Append((char)b);
                run++;
            }
            else if (run > 0)
            {
                sb.Append('\n');
                run = 0;
            }

            if (sb.Length > 4_000_000)
            {
                break;
            }
        }

        return sb.ToString();
    }

    public static string Hex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();
}

/// <summary>
/// Filtre de Bloom : ensemble compact « ce fragment existe-t-il dans le soi ? ». Jamais de faux « non » ; de rares faux
/// « oui » font seulement écarter un bon fragment (sans conséquence).
/// </summary>
public sealed class BloomFilter
{
    private const int Hashes = 7;
    private readonly ulong[] _bits;
    private readonly ulong _size;

    public BloomFilter(long expected, double falsePositive = 0.01)
    {
        double m = -expected * Math.Log(falsePositive) / (Math.Log(2) * Math.Log(2));
        long words = Math.Clamp((long)Math.Ceiling(m / 64), 1024, 64L * 1024 * 1024);
        _bits = new ulong[words];
        _size = (ulong)words * 64;
    }

    private BloomFilter(ulong[] bits)
    {
        _bits = bits;
        _size = (ulong)bits.Length * 64;
    }

    public long Count { get; private set; }

    public void Add(ulong value)
    {
        ulong a = value, b = Fragments.Mix(value ^ 0x9E3779B97F4A7C15UL) | 1;
        for (int i = 0; i < Hashes; i++)
        {
            ulong bit = (a + (ulong)i * b) % _size;
            _bits[bit >> 6] |= 1UL << (int)(bit & 63);
        }

        Count++;
    }

    public bool MayContain(ulong value)
    {
        ulong a = value, b = Fragments.Mix(value ^ 0x9E3779B97F4A7C15UL) | 1;
        for (int i = 0; i < Hashes; i++)
        {
            ulong bit = (a + (ulong)i * b) % _size;
            if ((_bits[bit >> 6] & (1UL << (int)(bit & 63))) == 0)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Remplissage (0 à 1) : au-delà de 0,5 le filtre devient trop bavard.</summary>
    public double Fill => _bits.Sum(w => (long)BitOperations.PopCount(w)) / (double)_size;

    public void Save(Stream stream)
    {
        using var w = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true);
        w.Write(0x464C4252); // « RBLF »
        w.Write(Count);
        w.Write(_bits.Length);
        foreach (ulong v in _bits)
        {
            w.Write(v);
        }
    }

    public static BloomFilter? Load(Stream stream)
    {
        using var r = new BinaryReader(stream, Encoding.UTF8, leaveOpen: true);
        if (r.ReadInt32() != 0x464C4252)
        {
            return null;
        }

        long count = r.ReadInt64();
        int words = r.ReadInt32();
        if (words is < 1 or > 64 * 1024 * 1024)
        {
            return null;
        }

        var bits = new ulong[words];
        for (int i = 0; i < words; i++)
        {
            bits[i] = r.ReadUInt64();
        }

        return new BloomFilter(bits) { Count = count };
    }
}
