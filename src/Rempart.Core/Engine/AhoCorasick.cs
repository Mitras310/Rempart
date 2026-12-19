namespace Rempart.Core.Engine;

/// <summary>
/// Automate d'Aho-Corasick compact sur octets : recherche simultanée de dizaines de milliers de motifs en un seul passage,
/// en flux (l'état est conservé entre deux blocs). Représentation tableaux (≈ 21 octets par état) construite par tri
/// lexicographique, sans dictionnaire par état : adapté aux grandes bases de règles (YARA) sans exploser la mémoire.
/// </summary>
public sealed class AhoCorasick
{
    public delegate void HitCallback(int pattern, int endIndex);

    private readonly int[] _root = new int[256];
    private readonly byte[] _label;
    private readonly int[] _firstChild;
    private readonly int[] _nextSibling;
    private readonly int[] _fail;
    private readonly int[] _outHead;
    private readonly int[] _dict;
    private readonly int[] _patternNext;

    public int StateCount => _label.Length;

    public int PatternCount { get; }

    public AhoCorasick(IReadOnlyList<byte[]> patterns)
    {
        PatternCount = patterns.Count;
        var order = Enumerable.Range(0, patterns.Count).Where(i => patterns[i].Length > 0).ToArray();
        Array.Sort(order, (a, b) =>
        {
            int c = patterns[a].AsSpan().SequenceCompareTo(patterns[b]);
            return c != 0 ? c : a.CompareTo(b);
        });

        var label = new List<byte> { 0 };
        var firstChild = new List<int> { -1 };
        var nextSibling = new List<int> { -1 };
        var lastChild = new List<int> { -1 };
        var outHead = new List<int> { -1 };
        _patternNext = new int[patterns.Count];
        Array.Fill(_patternNext, -1);

        var path = new List<int> { 0 };
        byte[]? previous = null;
        foreach (int p in order)
        {
            byte[] pattern = patterns[p];
            int lcp = 0;
            if (previous is not null)
            {
                int max = Math.Min(previous.Length, pattern.Length);
                while (lcp < max && previous[lcp] == pattern[lcp])
                {
                    lcp++;
                }
            }

            if (path.Count > lcp + 1)
            {
                path.RemoveRange(lcp + 1, path.Count - lcp - 1);
            }

            int node = path[lcp];
            for (int d = lcp; d < pattern.Length; d++)
            {
                int child = label.Count;
                label.Add(pattern[d]);
                firstChild.Add(-1);
                nextSibling.Add(-1);
                lastChild.Add(-1);
                outHead.Add(-1);
                if (firstChild[node] < 0)
                {
                    firstChild[node] = child;
                }
                else
                {
                    nextSibling[lastChild[node]] = child; // enfants ajoutés dans l'ordre croissant (motifs triés)
                }

                lastChild[node] = child;
                node = child;
                path.Add(node);
            }

            _patternNext[p] = outHead[node];
            outHead[node] = p;
            previous = pattern;
        }

        _label = label.ToArray();
        _firstChild = firstChild.ToArray();
        _nextSibling = nextSibling.ToArray();
        _outHead = outHead.ToArray();
        int count = _label.Length;
        _fail = new int[count];
        _dict = new int[count];
        Array.Fill(_dict, -1);

        for (int c = _firstChild[0]; c >= 0; c = _nextSibling[c])
        {
            _root[_label[c]] = c;
        }

        var queue = new Queue<int>();
        var bfsOrder = new List<int>(count);
        for (int c = _firstChild[0]; c >= 0; c = _nextSibling[c])
        {
            _fail[c] = 0;
            queue.Enqueue(c);
        }

        while (queue.Count > 0)
        {
            int u = queue.Dequeue();
            bfsOrder.Add(u);
            for (int v = _firstChild[u]; v >= 0; v = _nextSibling[v])
            {
                byte b = _label[v];
                int f = _fail[u];
                int target;
                while (true)
                {
                    if (f == 0)
                    {
                        target = _root[b];
                        break;
                    }

                    target = Child(f, b);
                    if (target >= 0)
                    {
                        break;
                    }

                    f = _fail[f];
                }

                _fail[v] = target == v ? 0 : target;
                int fv = _fail[v];
                _dict[v] = _outHead[fv] >= 0 ? fv : _dict[fv];
                queue.Enqueue(v);
            }
        }

        // Transitions directes (DFA) pour les états les plus fréquentés : enfants de la racine (où l'automate passe
        // l'essentiel de son temps) et états très ramifiés. Les autres restent compacts (liste d'enfants + suppléance).
        _denseRow = new int[count];
        Array.Fill(_denseRow, -1);
        _dense = new int[Math.Min(count, MaxDenseRows) * 256];
        int rowCount = 0;
        foreach (int u in bfsOrder)
        {
            if (rowCount >= MaxDenseRows)
            {
                break;
            }

            int children = 0;
            for (int k = _firstChild[u]; k >= 0 && children < DenseFanout; k = _nextSibling[k])
            {
                children++;
            }

            if (!IsRootChild(u) && children < DenseFanout)
            {
                continue;
            }

            // Ordre BFS : la suppléance (moins profonde) est déjà complète, Step() est donc exact ici.
            int baseIndex = rowCount * 256;
            for (int c = 0; c < 256; c++)
            {
                int child = Child(u, (byte)c);
                _dense[baseIndex + c] = child >= 0 ? child : Step(_fail[u], (byte)c);
            }

            _denseRow[u] = rowCount++;
        }

        Array.Resize(ref _dense, rowCount * 256);
    }

    private const int DenseFanout = 6;
    private const int MaxDenseRows = 6144;

    private int[] _denseRow;
    private int[] _dense;

    private bool IsRootChild(int u) => u > 0 && _root[_label[u]] == u;

    private int Child(int s, byte c)
    {
        for (int k = _firstChild[s]; k >= 0; k = _nextSibling[k])
        {
            byte l = _label[k];
            if (l == c)
            {
                return k;
            }

            if (l > c)
            {
                return -1;
            }
        }

        return -1;
    }

    private int Step(int s, byte c)
    {
        while (true)
        {
            if (s == 0)
            {
                return _root[c];
            }

            int row = _denseRow[s];
            if (row >= 0)
            {
                return _dense[(row << 8) | c];
            }

            int n = Child(s, c);
            if (n >= 0)
            {
                return n;
            }

            s = _fail[s];
        }
    }

    /// <summary>
    /// Fait avancer l'automate sur <paramref name="data"/>. Chaque motif trouvé marque son identifiant logique
    /// (via <paramref name="map"/>) dans <paramref name="state"/>.
    /// </summary>
    public void Scan(ReadOnlySpan<byte> data, ref int automatonState, bool lowercase, MatchState state, int[] map)
    {
        int s = automatonState;
        bool[] matched = state.Matched;
        int[] counts = state.Counts;
        for (int i = 0; i < data.Length; i++)
        {
            byte c = data[i];
            if (lowercase && (uint)(c - 'A') <= 'Z' - 'A')
            {
                c = (byte)(c | 0x20);
            }

            s = Step(s, c);
            int o = _outHead[s] >= 0 ? s : _dict[s];
            while (o > 0)
            {
                for (int p = _outHead[o]; p >= 0; p = _patternNext[p])
                {
                    int logical = map[p];
                    counts[logical]++;
                    if (!matched[logical])
                    {
                        matched[logical] = true;
                        state.MatchedCount++;
                    }
                }

                o = _dict[o];
            }
        }

        automatonState = s;
    }

    /// <summary>Recherche complète : signale chaque occurrence (motif, index du dernier octet).</summary>
    public void ScanAll(ReadOnlySpan<byte> data, bool lowercase, HitCallback onHit)
    {
        int s = 0;
        for (int i = 0; i < data.Length; i++)
        {
            byte c = data[i];
            if (lowercase && (uint)(c - 'A') <= 'Z' - 'A')
            {
                c = (byte)(c | 0x20);
            }

            s = Step(s, c);
            int o = _outHead[s] >= 0 ? s : _dict[s];
            while (o > 0)
            {
                for (int p = _outHead[o]; p >= 0; p = _patternNext[p])
                {
                    onHit(p, i);
                }

                o = _dict[o];
            }
        }
    }
}

/// <summary>État d'une recherche en cours (un par fichier / contenu analysé).</summary>
public sealed class MatchState
{
    public MatchState(int logicalPatternCount)
    {
        Matched = new bool[Math.Max(1, logicalPatternCount)];
        Counts = new int[Matched.Length];
    }

    public int CaseInsensitiveState;
    public int ExactState;
    public readonly bool[] Matched;

    /// <summary>Nombre d'apparitions de chaque motif (pour en retrancher celles qui font partie d'un mot ordinaire).</summary>
    public readonly int[] Counts;
    public int MatchedCount;
    public long BytesFed;
}
