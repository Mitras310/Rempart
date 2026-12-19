using System.Buffers;
using System.Text;

namespace Rempart.Core.Engine.Scripts;

/// <summary>
/// Dégonfle un script. Beaucoup de virus noient quelques lignes utiles dans des mégaoctets de commentaires, de lignes vides, de
/// répétitions ou de variables que rien ne lit : le fichier dépasse alors les tailles que les analyses lisent, et passe pour
/// illisible. Ce qui reste une fois le remplissage retiré est jugé EN PLUS du texte complet, jamais à sa place : dégonfler ne
/// peut qu'ajouter des indices.
/// </summary>
public static class ScriptCondenser
{
    /// <summary>En dessous, toutes les analyses lisent déjà le texte en entier.</summary>
    public const int From = 150_000;

    /// <summary>Taille maximale de ce qui est gardé : le début et la fin, à parts égales.</summary>
    private const int MaxKept = 4_000_000;

    /// <summary>Au-delà, les lignes bâties sur le même moule (« var abc = 123; » par milliers) ne sont gardées qu'un certain nombre de fois.</summary>
    private const int StillLarge = 1_000_000;

    private const int SameShape = 300;
    private const int LongLine = 4_000;
    private const int MaxPiece = 1_000_000;

    /// <summary>Contenu lu au plus dans un fichier énorme : une fin au-delà est lue à part.</summary>
    private const long MaxHeadBytes = 64L * 1024 * 1024, MaxTailBytes = 16L * 1024 * 1024;

    /// <summary>Le script sans son remplissage, ou null s'il n'est pas gonflé (moins de 40 % retirés).</summary>
    public static string? Condense(string text, string extension)
    {
        if (text.Length < From)
        {
            return null;
        }

        var sieve = new Sieve(extension);
        ReadOnlySpan<char> rest = text;
        while (!rest.IsEmpty)
        {
            int end = rest.IndexOf('\n');
            var line = end < 0 ? rest : rest[..end];
            rest = end < 0 ? default : rest[(end + 1)..];
            while (line.Length > MaxPiece)
            {
                sieve.Add(line[..MaxPiece]);
                line = line[MaxPiece..];
            }

            sieve.Add(line);
        }

        string kept = sieve.ToString();
        return kept.Length < text.Length * 0.6 ? kept : null;
    }

    /// <summary>Même travail sur un fichier trop gros pour être chargé en entier : lu bloc par bloc, sans jamais le garder en mémoire.</summary>
    public static string FromStream(Stream stream, string extension)
    {
        var sieve = new Sieve(extension);
        long length = stream.Length;
        var encoding = EncodingOf(stream);
        Feed(stream, 0, length > MaxHeadBytes + MaxTailBytes ? MaxHeadBytes : length, encoding, sieve);
        if (length > MaxHeadBytes + MaxTailBytes)
        {
            sieve.Cut();
            Feed(stream, (length - MaxTailBytes) & ~1L, MaxTailBytes, encoding, sieve);
        }

        return sieve.ToString();
    }

    private static void Feed(Stream stream, long from, long count, Encoding encoding, Sieve sieve)
    {
        stream.Position = from;
        var decoder = encoding.GetDecoder();
        byte[] bytes = ArrayPool<byte>.Shared.Rent(64 * 1024);
        char[] chars = ArrayPool<char>.Shared.Rent(encoding.GetMaxCharCount(bytes.Length));
        var line = new StringBuilder();
        try
        {
            int read;
            while (count > 0 && (read = stream.Read(bytes, 0, (int)Math.Min(bytes.Length, count))) > 0)
            {
                count -= read;
                ReadOnlySpan<char> block = chars.AsSpan(0, decoder.GetChars(bytes, 0, read, chars, 0, flush: count == 0));
                while (!block.IsEmpty)
                {
                    int end = block.IndexOf('\n');
                    line.Append(end < 0 ? block : block[..end]);
                    block = end < 0 ? default : block[(end + 1)..];
                    if (end >= 0 || line.Length > MaxPiece)
                    {
                        sieve.Add(line.ToString());
                        line.Clear();
                    }
                }
            }

            if (line.Length > 0)
            {
                sieve.Add(line.ToString());
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(bytes);
            ArrayPool<char>.Shared.Return(chars);
        }
    }

    /// <summary>Encodage du fichier : marque de début, sinon un octet nul sur deux (UTF-16), sinon UTF-8.</summary>
    private static Encoding EncodingOf(Stream stream)
    {
        Span<byte> head = stackalloc byte[512];
        stream.Position = 0;
        int n = stream.ReadAtLeast(head, head.Length, throwOnEndOfStream: false);
        head = head[..n];
        if (n >= 2 && head[0] == 0xFF && head[1] == 0xFE)
        {
            return Encoding.Unicode;
        }

        if (n >= 2 && head[0] == 0xFE && head[1] == 0xFF)
        {
            return Encoding.BigEndianUnicode;
        }

        int even = 0, odd = 0;
        for (int i = 0; i + 1 < n; i += 2)
        {
            even += head[i] == 0 ? 1 : 0;
            odd += head[i + 1] == 0 ? 1 : 0;
        }

        return odd > n / 5 ? Encoding.Unicode : even > n / 5 ? Encoding.BigEndianUnicode : Encoding.UTF8;
    }

    /// <summary>Le tamis : reçoit les lignes une à une et ne garde que celles qui portent quelque chose.</summary>
    private sealed class Sieve
    {
        private readonly string[] _comments;
        private readonly (string Open, string Close)[] _blocks;
        private readonly Idle _idle;
        private readonly List<Entry> _head = new();
        private readonly Queue<Entry> _tail = new();
        private readonly HashSet<ulong> _read = new();
        private long _headChars, _idleChars;
        private readonly Dictionary<ulong, int> _seen = new();
        private readonly Dictionary<ulong, int> _shapes = new();
        private long _kept;
        private long _tailChars;
        private string? _close;

        /// <summary>Ce qui est gardé. <c>Name</c> : la variable qui reçoit une valeur toute faite, retirée à la fin si rien ne la lit (0 sinon).</summary>
        private readonly record struct Entry(string Text, ulong Name, bool EndsLine);

        /// <summary>Façon d'écrire une variable qui reçoit une valeur toute faite.</summary>
        private enum Idle { Script, PowerShell, Batch, Page }

        private const int MaxIdleValue = 120, MaxIdleChars = 16_000_000, MaxNames = 1_000_000;

        public Sieve(string extension)
        {
            _idle = extension.ToLowerInvariant() switch
            {
                ".bat" or ".cmd" => Idle.Batch,
                ".ps1" or ".psm1" or ".psd1" => Idle.PowerShell,
                ".vbs" or ".vbe" or ".bas" or ".js" or ".jse" or ".mjs" or ".cjs" or ".ts" or ".py" or ".pyw" => Idle.Script,
                _ => Idle.Page
            };
            (_comments, _blocks) = extension.ToLowerInvariant() switch
            {
                ".bat" or ".cmd" => (new[] { "rem ", "rem\t", "@rem ", "::" }, Array.Empty<(string, string)>()),
                ".ps1" or ".psm1" or ".psd1" => (new[] { "#" }, new[] { ("<#", "#>") }),
                ".vbs" or ".vbe" or ".bas" => (new[] { "'", "rem " }, Array.Empty<(string, string)>()),
                ".js" or ".jse" or ".mjs" or ".cjs" or ".ts" => (new[] { "//" }, new[] { ("/*", "*/") }),
                ".py" or ".pyw" or ".sh" or ".rb" or ".pl" => (new[] { "#" }, Array.Empty<(string, string)>()),
                // Page : du HTML, et du JavaScript ou du VBScript à l'intérieur.
                _ => (new[] { "//", "'", "rem " }, new[] { ("<!--", "-->"), ("/*", "*/") })
            };
        }

        /// <summary>Un morceau du fichier n'est pas lu ici : un commentaire ouvert avant ne doit pas avaler la suite.</summary>
        public void Cut() => _close = null;

        public void Add(ReadOnlySpan<char> line)
        {
            line = line.Trim();
            if (_close is not null)
            {
                int end = line.IndexOf(_close, StringComparison.Ordinal);
                if (end < 0)
                {
                    return;
                }

                line = line[(end + _close.Length)..].Trim();
                _close = null;
            }

            foreach (var (open, close) in _blocks)
            {
                while (line.StartsWith(open, StringComparison.Ordinal))
                {
                    // « /*! jQuery v3.7.1 … » : le titre d'une bibliothèque compte (une redirection placée devant la trahit).
                    if (open == "/*" && line.StartsWith("/*!", StringComparison.Ordinal) && Count(_seen, string.GetHashCode(line), line.Length) == 1)
                    {
                        Keep(line[..Math.Min(line.Length, 200)].ToString());
                    }

                    int end = line[open.Length..].IndexOf(close, StringComparison.Ordinal);
                    if (end < 0)
                    {
                        _close = close;
                        return;
                    }

                    line = line[(open.Length + end + close.Length)..].Trim();
                }
            }

            if (line.IsEmpty)
            {
                return;
            }

            foreach (string mark in _comments)
            {
                // Un contenu transporté dans un commentaire (« :: TVqQAAMA… », relu par le script lui-même) est gardé.
                if (line.StartsWith(mark, StringComparison.OrdinalIgnoreCase) && !IsCargo(line[mark.Length..]))
                {
                    return;
                }
            }

            if (line.Length > LongLine)
            {
                KeepLong(WithoutRepeats(WithoutLongComments(line.ToString())));
                return;
            }

            // Accolades et fins de bloc reviennent légitimement ; une ligne entière identique, deux fois suffisent.
            if (line.Length > 3 && Count(_seen, string.GetHashCode(line), line.Length) > 2)
            {
                return;
            }

            if (IdleName(line) is var name and not 0 && _idleChars < MaxIdleChars)
            {
                Keep(line.ToString(), name);
                return;
            }

            if (_kept > StillLarge && Count(_shapes, Shape(line), 0) > SameShape)
            {
                return;
            }

            Keep(line.ToString());
        }

        /// <summary>Très longue ligne : ses instructions sont triées une à une (« var a1='x';var a2='y'; » par milliers).</summary>
        private void KeepLong(string line)
        {
            if (_idle is Idle.Batch || line.Length <= LongLine)
            {
                Keep(line);
                return;
            }

            int from = 0, start = 0;
            char quote = '\0';
            for (int i = 0; i < line.Length; i++)
            {
                char c = line[i];
                if (quote != '\0')
                {
                    quote = c == quote ? '\0' : quote;
                }
                else if (c is '"' or '\'')
                {
                    quote = c;
                }
                else if (c == ';')
                {
                    if (i - start < MaxIdleValue * 2 && IdleName(line.AsSpan(start, i + 1 - start).Trim()) is var name and not 0 && _idleChars < MaxIdleChars)
                    {
                        Keep(line[from..start], 0, endsLine: false);
                        Keep(line[start..(i + 1)], name, endsLine: false);
                        from = i + 1;
                    }

                    start = i + 1;
                }
            }

            Keep(line[from..] + " ");
        }

        /// <summary>« var lampe17 = "nuage"; », « $lampe = 12 », « set lampe=nuage » : le nom (condensé) de la variable, sinon 0.</summary>
        private ulong IdleName(ReadOnlySpan<char> line)
        {
            int at = 0;
            bool declared = false;
            if (_idle is Idle.Batch)
            {
                at = line.StartsWith("@") ? 1 : 0;
                if (!line[at..].StartsWith("set ", StringComparison.OrdinalIgnoreCase))
                {
                    return 0;
                }

                at += 4;
                at += at < line.Length && line[at] == '"' ? 1 : 0;
            }
            else if (line[0] == '$')
            {
                at = 1;
                declared = true;
            }
            else if (_idle is Idle.PowerShell)
            {
                return 0;
            }
            else
            {
                foreach (string word in (ReadOnlySpan<string>)["var ", "let ", "const "])
                {
                    if (line.StartsWith(word, StringComparison.OrdinalIgnoreCase))
                    {
                        at = word.Length;
                        declared = true;
                        break;
                    }
                }

                if (!declared && _idle is Idle.Page)
                {
                    return 0; // « src="…" » seul sur sa ligne : un attribut de la page, pas une variable
                }
            }

            int from = at;
            while (at < line.Length && IsNamePart(line[at]))
            {
                at++;
            }

            if (at == from)
            {
                return 0;
            }

            ulong name = NameHash(line[from..at]);
            var rest = line[at..].TrimStart();
            if (rest.IsEmpty || rest[0] != '=')
            {
                return 0;
            }

            var value = rest[1..].Trim().TrimEnd(';').TrimEnd();
            if (value.IsEmpty || value.Length > MaxIdleValue || value[0] == '=')
            {
                return 0;
            }

            return IsReadyMade(value) ? name : 0;
        }

        /// <summary>Valeur toute faite, qui ne lit aucune autre variable et n'appelle rien : un texte, un nombre, un petit calcul.</summary>
        private bool IsReadyMade(ReadOnlySpan<char> value)
        {
            if (_idle is Idle.Batch)
            {
                return value.IndexOfAny("%!&|<>^") < 0;
            }

            if (value[0] is '"' or '\'' && value.Length >= 2)
            {
                return value[1..].IndexOf(value[0]) == value.Length - 2 && (value[0] == '\'' || value.IndexOfAny('$', '`') < 0);
            }

            if (value.IndexOfAnyExcept("0123456789+-*/%(). ") < 0)
            {
                return true;
            }

            return value.Equals("true", StringComparison.OrdinalIgnoreCase) || value.Equals("false", StringComparison.OrdinalIgnoreCase) || value is "null";
        }

        private static bool IsNamePart(char c) => char.IsLetterOrDigit(c) || c == '_';

        private static ulong NameHash(ReadOnlySpan<char> name)
        {
            ulong hash = 14695981039346656037;
            foreach (char c in name)
            {
                hash = (hash ^ char.ToLowerInvariant(c)) * 1099511628211;
            }

            return hash == 0 ? 1 : hash;
        }

        /// <summary>Retient chaque mot d'une ligne utile : une variable qui n'y paraît jamais n'est lue par personne.</summary>
        private void NoteNames(ReadOnlySpan<char> line)
        {
            int from = -1;
            for (int i = 0; i <= line.Length && _read.Count < MaxNames; i++)
            {
                bool part = i < line.Length && IsNamePart(line[i]);
                if (part && from < 0)
                {
                    from = i;
                }
                else if (!part && from >= 0)
                {
                    if (i - from <= 100)
                    {
                        _read.Add(NameHash(line[from..i]));
                    }

                    from = -1;
                }
            }
        }

        private static int Count(Dictionary<ulong, int> counts, int hash, int length)
        {
            ulong key = (uint)hash | (ulong)(uint)length << 32;
            if (counts.Count > 400_000 && !counts.ContainsKey(key))
            {
                return 1; // textes tous différents : ce n'est pas une répétition, inutile d'en retenir davantage
            }

            return counts[key] = counts.GetValueOrDefault(key) + 1;
        }

        /// <summary>Moule d'une ligne : ses signes, chaque mot et chaque nombre réduits à une lettre.</summary>
        private static int Shape(ReadOnlySpan<char> line)
        {
            var hash = new HashCode();
            char last = '\0';
            foreach (char c in line)
            {
                char kind = char.IsLetterOrDigit(c) || c == '_' ? 'a' : c;
                if (kind != 'a' || last != 'a')
                {
                    hash.Add(kind);
                }

                last = kind;
            }

            return hash.ToHashCode();
        }

        private static bool IsCargo(ReadOnlySpan<char> comment)
        {
            int run = 0;
            char first = '\0';
            bool varied = false;
            foreach (char c in comment)
            {
                bool part = char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '=';
                run = part ? run + 1 : 0;
                varied = run > 1 && (varied || c != first);
                first = run == 1 ? c : first;
                if (run >= 200 && varied)
                {
                    return true;
                }
            }

            return false;
        }

        private void Keep(string line, ulong name = 0, bool endsLine = true)
        {
            if (line.Length == 0)
            {
                return;
            }

            // Une variable au repos ne compte pas dans la place prise : si rien ne la lit, elle partira.
            int size = name == 0 ? line.Length + 1 : 0;
            if (name == 0)
            {
                NoteNames(line);
                _kept += line.Length;
            }
            else
            {
                _idleChars += line.Length;
            }

            var entry = new Entry(line, name, endsLine);
            if (_headChars < MaxKept / 2)
            {
                _head.Add(entry);
                _headChars += size;
                return;
            }

            _tail.Enqueue(entry);
            _tailChars += size;
            while (_tailChars > MaxKept / 2 && _tail.Count > 1)
            {
                var old = _tail.Dequeue();
                _tailChars -= old.Name == 0 ? old.Text.Length + 1 : 0;
            }
        }

        public override string ToString()
        {
            var sb = new StringBuilder();
            bool sure = _read.Count < MaxNames; // trop de mots différents pour les retenir tous : dans le doute, tout est gardé
            foreach (var entry in _head.Concat(_tail))
            {
                if (sb.Length >= MaxKept || entry.Name != 0 && sure && !_read.Contains(entry.Name))
                {
                    continue;
                }

                sb.Append(entry.Text);
                if (entry.EndsLine)
                {
                    sb.Append('\n');
                }
            }

            return sb.ToString();
        }

        /// <summary>Commentaires glissés au milieu d'une longue ligne (« x=1;/* des milliers de mots */y=2; »).</summary>
        private string WithoutLongComments(string line)
        {
            foreach (var (open, close) in _blocks)
            {
                int at = 0;
                StringBuilder? sb = null;
                while (line.IndexOf(open, at, StringComparison.Ordinal) is var start and >= 0)
                {
                    int end = line.IndexOf(close, start + open.Length, StringComparison.Ordinal);
                    if (end < 0)
                    {
                        break;
                    }

                    end += close.Length;
                    if (end - start > 200)
                    {
                        (sb ??= new StringBuilder(line.Length)).Append(line, at, start - at);
                    }
                    else
                    {
                        sb?.Append(line, at, end - at);
                        if (sb is null)
                        {
                            sb = new StringBuilder(line.Length).Append(line, at, end - at);
                        }
                    }

                    at = end;
                }

                if (sb is not null)
                {
                    line = sb.Append(line, at, line.Length - at).ToString();
                }
            }

            return line;
        }

        /// <summary>
        /// Motif court répété sans fin (« AAAA… », « c:\a c:\a … ») : réduit à quelques exemplaires. Une seule lecture par
        /// longueur de motif, de 1 à 24 caractères.
        /// </summary>
        private static string WithoutRepeats(string line)
        {
            const int Widest = 24, Longest = 2_000;
            for (int width = 1; width <= Widest && line.Length > LongLine; width++)
            {
                StringBuilder? sb = null;
                int copied = 0, run = 0;
                for (int i = width; i <= line.Length; i++)
                {
                    if (i < line.Length && line[i] == line[i - width])
                    {
                        run++;
                        continue;
                    }

                    if (run > Longest)
                    {
                        // [i - run, i[ répète ce qui précède : seule une courte partie est gardée.
                        (sb ??= new StringBuilder()).Append(line, copied, i - run + 4 * width - copied);
                        copied = i;
                    }

                    run = 0;
                }

                if (sb is not null)
                {
                    line = sb.Append(line, copied, line.Length - copied).ToString();
                }
            }

            return line;
        }
    }
}
