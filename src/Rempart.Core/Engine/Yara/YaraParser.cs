using System.Globalization;
using System.Text;

namespace Rempart.Core.Engine.Yara;

/// <summary>Règle ignorée : fonctionnalité YARA non prise en charge (la raison est comptabilisée).</summary>
public sealed class YaraSkipException : Exception
{
    public YaraSkipException(string reason) : base(reason)
    {
    }
}

/// <summary>
/// Analyseur YARA (sous-ensemble) : règles, méta-données, chaînes texte/hex, conditions booléennes et arithmétiques,
/// quantificateurs « of », comptes (#), positions (@, at, in), lectures d'entiers, références à d'autres règles.
/// Non pris en charge (règle ignorée) : expressions régulières sans texte fixe, modules autres que pe et hash (math, dotnet…).
/// </summary>
public static class YaraParser
{
    /// <summary>Variables de boucle « for … in » imbriquées au plus (au-delà, la règle est ignorée).</summary>
    public const int MaxLoopVariables = 8;

    public static List<YaraRule> ParseFile(string text, string sourceName, ref int stringCounter, Action<string> onSkip)
    {
        var rules = new List<YaraRule>();
        foreach (var (start, end) in FindRuleSpans(text))
        {
            int saved = stringCounter;
            try
            {
                var rule = ParseRule(text.Substring(start, end - start + 1), sourceName, ref stringCounter);
                rules.Add(rule);
            }
            catch (YaraSkipException ex)
            {
                stringCounter = saved;
                onSkip(ex.Message);
            }
            catch (Exception)
            {
                stringCounter = saved;
                onSkip("syntaxe non reconnue");
            }
        }

        return rules;
    }

    // ------------------------------------------------------------------ Découpage du fichier en règles

    private static IEnumerable<(int Start, int End)> FindRuleSpans(string t)
    {
        int i = 0;
        int n = t.Length;
        while (i < n)
        {
            i = SkipWsAndComments(t, i);
            if (i >= n)
            {
                yield break;
            }

            if (!IsIdentStart(t[i]))
            {
                i++;
                continue;
            }

            int wordStart = i;
            string word = ReadWord(t, ref i);
            if (word is "import" or "include")
            {
                while (i < n && t[i] != '\n')
                {
                    i++;
                }

                continue;
            }

            if (word is not ("rule" or "private" or "global"))
            {
                continue;
            }

            int ruleStart = wordStart;
            while (word is "private" or "global")
            {
                i = SkipWsAndComments(t, i);
                if (i >= n || !IsIdentStart(t[i]))
                {
                    break;
                }

                word = ReadWord(t, ref i);
            }

            if (word != "rule")
            {
                continue;
            }

            int open = t.IndexOf('{', i);
            if (open < 0)
            {
                yield break;
            }

            int close = FindMatchingBrace(t, open);
            if (close < 0)
            {
                yield break;
            }

            yield return (ruleStart, close);
            i = close + 1;
        }
    }

    private static int FindMatchingBrace(string t, int open)
    {
        int depth = 0;
        char lastSignificant = ' ';
        var lastWord = new StringBuilder();
        for (int i = open; i < t.Length; i++)
        {
            char c = t[i];
            if (c == '"')
            {
                i = SkipQuoted(t, i);
                lastSignificant = '"';
                continue;
            }

            if (c == '/' && i + 1 < t.Length && t[i + 1] == '/')
            {
                while (i < t.Length && t[i] != '\n')
                {
                    i++;
                }

                continue;
            }

            if (c == '/' && i + 1 < t.Length && t[i + 1] == '*')
            {
                int endComment = t.IndexOf("*/", i + 2, StringComparison.Ordinal);
                i = endComment < 0 ? t.Length : endComment + 1;
                continue;
            }

            if (c == '/' && (lastSignificant == '=' || lastWord.ToString() == "matches"))
            {
                i = SkipRegex(t, i);
                lastSignificant = '/';
                continue;
            }

            if (c == '{')
            {
                depth++;
            }
            else if (c == '}')
            {
                depth--;
                if (depth == 0)
                {
                    return i;
                }
            }

            if (!char.IsWhiteSpace(c))
            {
                if (IsIdentChar(c))
                {
                    if (!IsIdentChar(lastSignificant))
                    {
                        lastWord.Clear();
                    }

                    lastWord.Append(c);
                }

                lastSignificant = c;
            }
        }

        return -1;
    }

    private static int SkipQuoted(string t, int i)
    {
        for (int k = i + 1; k < t.Length; k++)
        {
            if (t[k] == '\\')
            {
                k++;
                continue;
            }

            if (t[k] == '"' || t[k] == '\n')
            {
                return k;
            }
        }

        return t.Length - 1;
    }

    private static int SkipRegex(string t, int i)
    {
        for (int k = i + 1; k < t.Length; k++)
        {
            if (t[k] == '\\')
            {
                k++;
                continue;
            }

            if (t[k] == '/' || t[k] == '\n')
            {
                while (k + 1 < t.Length && char.IsLetter(t[k + 1]))
                {
                    k++;
                }

                return k;
            }
        }

        return t.Length - 1;
    }

    private static int SkipWsAndComments(string t, int i)
    {
        while (i < t.Length)
        {
            if (char.IsWhiteSpace(t[i]))
            {
                i++;
            }
            else if (t[i] == '/' && i + 1 < t.Length && t[i + 1] == '/')
            {
                while (i < t.Length && t[i] != '\n')
                {
                    i++;
                }
            }
            else if (t[i] == '/' && i + 1 < t.Length && t[i + 1] == '*')
            {
                int end = t.IndexOf("*/", i + 2, StringComparison.Ordinal);
                i = end < 0 ? t.Length : end + 2;
            }
            else
            {
                break;
            }
        }

        return i;
    }

    private static bool IsIdentStart(char c) => char.IsAsciiLetter(c) || c == '_';

    private static bool IsIdentChar(char c) => char.IsAsciiLetterOrDigit(c) || c == '_';

    private static string ReadWord(string t, ref int i)
    {
        int s = i;
        while (i < t.Length && IsIdentChar(t[i]))
        {
            i++;
        }

        return t.Substring(s, i - s);
    }

    // ------------------------------------------------------------------ Règle

    private sealed class Cursor
    {
        private readonly string _t;
        public int Pos;

        public Cursor(string t) => _t = t;

        public bool End => Pos >= _t.Length;

        public char Peek()
        {
            SkipWs();
            return Pos < _t.Length ? _t[Pos] : '\0';
        }

        public void SkipWs() => Pos = SkipWsAndComments(_t, Pos);

        public string Ident()
        {
            SkipWs();
            if (Pos >= _t.Length || !IsIdentStart(_t[Pos]))
            {
                throw new FormatException("identifiant attendu");
            }

            return ReadWord(_t, ref Pos);
        }

        public string PeekIdent()
        {
            SkipWs();
            int p = Pos;
            return p < _t.Length && IsIdentStart(_t[p]) ? ReadWord(_t, ref p) : "";
        }

        public bool PeekSection()
        {
            SkipWs();
            int p = Pos;
            if (p >= _t.Length || !IsIdentStart(_t[p]))
            {
                return false;
            }

            string w = ReadWord(_t, ref p);
            p = SkipWsAndComments(_t, p);
            return w is "meta" or "strings" or "condition" && p < _t.Length && _t[p] == ':';
        }

        public void Expect(char c)
        {
            SkipWs();
            if (Pos >= _t.Length || _t[Pos] != c)
            {
                throw new FormatException($"'{c}' attendu");
            }

            Pos++;
        }

        public string Quoted()
        {
            Expect('"');
            var sb = new StringBuilder();
            while (Pos < _t.Length && _t[Pos] != '"')
            {
                if (_t[Pos] == '\\' && Pos + 1 < _t.Length)
                {
                    sb.Append(_t[Pos]).Append(_t[Pos + 1]);
                    Pos += 2;
                    continue;
                }

                sb.Append(_t[Pos++]);
            }

            Pos++;
            return sb.ToString();
        }

        public string Token()
        {
            SkipWs();
            int s = Pos;
            while (Pos < _t.Length && !char.IsWhiteSpace(_t[Pos]))
            {
                Pos++;
            }

            return _t.Substring(s, Pos - s);
        }

        public string Until(char c)
        {
            int s = Pos;
            int e = _t.IndexOf(c, Pos);
            if (e < 0)
            {
                throw new FormatException($"'{c}' manquant");
            }

            Pos = e + 1;
            return _t.Substring(s, e - s);
        }

        public string Rest() => _t.Substring(Pos);

        /// <summary>« /motif/is » : le motif (échappements conservés) et ses options i (casse ignorée) et s (point = tout).</summary>
        public (string Pattern, bool NoCase, bool DotAll) RegexLiteral()
        {
            SkipWs();
            if (Pos >= _t.Length || _t[Pos] != '/')
            {
                throw new FormatException("expression régulière attendue");
            }

            int start = ++Pos;
            while (Pos < _t.Length && _t[Pos] != '/' && _t[Pos] != '\n')
            {
                Pos += _t[Pos] == '\\' ? 2 : 1;
            }

            if (Pos >= _t.Length || _t[Pos] != '/')
            {
                throw new FormatException("expression régulière non terminée");
            }

            string pattern = _t.Substring(start, Pos - start);
            Pos++;
            bool noCase = false, dotAll = false;
            while (Pos < _t.Length && _t[Pos] is 'i' or 's')
            {
                noCase |= _t[Pos] == 'i';
                dotAll |= _t[Pos] == 's';
                Pos++;
            }

            return (pattern, noCase, dotAll);
        }
    }

    private static YaraRule ParseRule(string span, string source, ref int stringCounter)
    {
        var c = new Cursor(span);
        bool isPrivate = false;
        string word = c.Ident();
        while (word is "private" or "global")
        {
            if (word == "global")
            {
                throw new YaraSkipException("règle globale");
            }

            isPrivate = true;
            word = c.Ident();
        }

        if (word != "rule")
        {
            throw new FormatException("mot-clé rule attendu");
        }

        string name = c.Ident();
        if (c.Peek() == ':')
        {
            c.Pos++;
            while (c.Peek() != '{' && !c.End)
            {
                c.Ident();
            }
        }

        c.Expect('{');
        var rule = new YaraRule { Name = name, SourceFile = source, IsPrivate = isPrivate };
        string? conditionText = null;
        while (!c.End)
        {
            if (c.Peek() == '}')
            {
                break;
            }

            string section = c.Ident();
            c.Expect(':');
            switch (section)
            {
                case "meta":
                    ParseMeta(c, rule);
                    break;
                case "strings":
                    ParseStrings(c, rule, ref stringCounter);
                    break;
                case "condition":
                    string rest = c.Rest();
                    int last = rest.LastIndexOf('}');
                    conditionText = last >= 0 ? rest[..last] : rest;
                    c.Pos = span.Length;
                    break;
                default:
                    throw new FormatException("section inconnue : " + section);
            }
        }

        if (conditionText is null)
        {
            throw new FormatException("condition manquante");
        }

        rule.Condition = new ConditionParser(conditionText, rule).Parse();
        return rule;
    }

    private static void ParseMeta(Cursor c, YaraRule rule)
    {
        while (!c.End && !c.PeekSection() && c.Peek() != '}')
        {
            string key = c.Ident();
            c.Expect('=');
            string value = c.Peek() == '"' ? c.Quoted() : c.Token();
            rule.Meta[key] = value;
        }
    }

    private static readonly HashSet<string> Modifiers = new() { "ascii", "wide", "nocase", "fullword", "private", "xor", "base64", "base64wide" };

    private static void ParseStrings(Cursor c, YaraRule rule, ref int stringCounter)
    {
        int anonymous = 0;
        while (!c.End && c.Peek() == '$')
        {
            c.Pos++;
            string rest = c.Rest();
            bool named = rest.Length > 0 && (char.IsAsciiLetterOrDigit(rest[0]) || rest[0] == '_');
            string id = "$" + (named ? ReadIdAfterDollar(c) : "__anon" + anonymous++);
            c.Expect('=');
            char kind = c.Peek();
            bool ascii = false, wide = false, nocase = false, fullword = false;
            byte[] text = Array.Empty<byte>();
            YaraString str;
            if (kind == '"')
            {
                text = DecodeTextLiteral(c.Quoted());
                var encoding = new Encodings();
                ReadModifiers(c, ref ascii, ref wide, ref nocase, ref fullword, encoding);
                if (text.Length == 0 || (text.Length < 3 && encoding.Any))
                {
                    throw new YaraSkipException("chaîne trop courte");
                }

                if (encoding.Any)
                {
                    // base64 / xor : chaque forme encodée devient une variante fixe (cherchée comme un motif hexadécimal).
                    if (nocase || (fullword && encoding.XorMin >= 0))
                    {
                        throw new YaraSkipException("modificateur xor/base64 combiné");
                    }

                    str = new YaraString { Id = id, IsHex = true };
                    foreach (byte[] form in EncodedForms(text, ascii || !wide, wide, encoding))
                    {
                        if (form.Length < 3)
                        {
                            throw new YaraSkipException("chaîne trop courte");
                        }

                        var variant = new HexVariant();
                        variant.Segments.Add(new HexSegment { Values = form, Masks = Enumerable.Repeat((byte)0xFF, form.Length).ToArray() });
                        str.HexVariants.Add(variant);
                    }
                }
                else
                {
                    str = new YaraString { Id = id, Text = text, Ascii = ascii || !wide, Wide = wide, NoCase = nocase, Fullword = fullword };
                }
            }
            else if (kind == '{')
            {
                c.Pos++;
                string hex = c.Until('}');
                ReadModifiers(c, ref ascii, ref wide, ref nocase, ref fullword, null);
                str = new YaraString { Id = id, IsHex = true };
                foreach (var variant in ParseHex(hex))
                {
                    str.HexVariants.Add(variant);
                }
            }
            else if (kind == '/')
            {
                var (pattern, flagNoCase, flagDotAll) = c.RegexLiteral();
                ReadModifiers(c, ref ascii, ref wide, ref nocase, ref fullword, null);
                var compiled = YaraRegex.Compile(pattern, flagNoCase || nocase, flagDotAll) ?? throw new YaraSkipException("expression régulière sans atome");
                str = new YaraString
                {
                    Id = id, Ascii = ascii || !wide, Wide = wide, NoCase = flagNoCase || nocase, Fullword = fullword, Regex = compiled.Regex,
                    RegexAtoms = compiled.Atoms, RegexMaxLength = compiled.MaxLength
                };
            }
            else
            {
                throw new FormatException("valeur de chaîne invalide");
            }

            str.GlobalIndex = stringCounter++;
            rule.Strings.Add(str);
        }
    }

    private static string ReadIdAfterDollar(Cursor c)
    {
        string rest = c.Rest();
        int len = 0;
        while (len < rest.Length && (char.IsAsciiLetterOrDigit(rest[len]) || rest[len] == '_'))
        {
            len++;
        }

        c.Pos += len;
        return rest[..len];
    }

    /// <summary>Modificateurs d'encodage d'une chaîne texte : base64, base64wide (alphabet facultatif) et xor (plage de clés).</summary>
    private sealed class Encodings
    {
        public bool Base64;
        public bool Base64Wide;
        public string? Alphabet;
        public int XorMin = -1;
        public int XorMax = -1;

        public bool Any => Base64 || Base64Wide || XorMin >= 0;
    }

    private const string StandardBase64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    private static IEnumerable<byte[]> EncodedForms(byte[] text, bool ascii, bool wide, Encodings e)
    {
        var sources = new List<byte[]>();
        if (ascii)
        {
            sources.Add(text);
        }

        if (wide)
        {
            sources.Add(ToWide(text));
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (byte[] source in sources)
        {
            if (e.XorMin >= 0)
            {
                for (int key = e.XorMin; key <= e.XorMax; key++)
                {
                    byte[] x = source.Select(b => (byte)(b ^ key)).ToArray();
                    if (seen.Add(Convert.ToHexString(x)))
                    {
                        yield return x;
                    }
                }
            }

            if (e.Base64 || e.Base64Wide)
            {
                foreach (string encoded in Base64Permutations(source, e.Alphabet))
                {
                    byte[] a = System.Text.Encoding.ASCII.GetBytes(encoded);
                    if (e.Base64 && seen.Add(Convert.ToHexString(a)))
                    {
                        yield return a;
                    }

                    byte[] w = ToWide(a);
                    if (e.Base64Wide && seen.Add(Convert.ToHexString(w)))
                    {
                        yield return w;
                    }
                }
            }
        }
    }

    private static byte[] ToWide(byte[] a)
    {
        var w = new byte[a.Length * 2];
        for (int i = 0; i < a.Length; i++)
        {
            w[i * 2] = a[i];
        }

        return w;
    }

    /// <summary>
    /// Les trois encodages base64 possibles du texte selon sa position dans le flux (décalage 0, 1 ou 2 octets), sans les
    /// caractères qui dépendent des octets voisins — même calcul que YARA.
    /// </summary>
    public static IEnumerable<string> Base64Permutations(byte[] text, string? alphabet)
    {
        for (int shift = 0; shift < 3; shift++)
        {
            byte[] padded = new byte[shift + text.Length];
            text.CopyTo(padded, shift);
            string encoded = Convert.ToBase64String(padded).TrimEnd('=');
            int lead = shift switch { 1 => 2, 2 => 3, _ => 0 };
            int trail = padded.Length % 3 == 0 ? 0 : 1;
            if (encoded.Length - lead - trail <= 0)
            {
                continue;
            }

            string core = encoded.Substring(lead, encoded.Length - lead - trail);
            if (alphabet is not null)
            {
                core = new string(core.Select(ch => alphabet[StandardBase64.IndexOf(ch)]).ToArray());
            }

            yield return core;
        }
    }

    private static void ReadModifiers(Cursor c, ref bool ascii, ref bool wide, ref bool nocase, ref bool fullword, Encodings? encoding)
    {
        while (true)
        {
            string w = c.PeekIdent();
            if (!Modifiers.Contains(w))
            {
                return;
            }

            c.Ident();
            switch (w)
            {
                case "ascii":
                    ascii = true;
                    break;
                case "wide":
                    wide = true;
                    break;
                case "nocase":
                    nocase = true;
                    break;
                case "fullword":
                    fullword = true;
                    break;
                case "private":
                    break;
                case "xor" when encoding is not null:
                {
                    encoding.XorMin = 0;
                    encoding.XorMax = 255;
                    c.SkipWs();
                    if (c.Peek() == '(')
                    {
                        c.Pos++;
                        string[] range = c.Until(')').Split('-', StringSplitOptions.TrimEntries);
                        encoding.XorMin = ParseByte(range[0]);
                        encoding.XorMax = range.Length > 1 ? ParseByte(range[1]) : encoding.XorMin;
                        if (range.Length > 2 || encoding.XorMin > encoding.XorMax)
                        {
                            throw new YaraSkipException("modificateur xor");
                        }
                    }

                    break;
                }

                case "base64" or "base64wide" when encoding is not null:
                {
                    if (w == "base64")
                    {
                        encoding.Base64 = true;
                    }
                    else
                    {
                        encoding.Base64Wide = true;
                    }

                    c.SkipWs();
                    if (c.Peek() == '(')
                    {
                        c.Pos++;
                        string alphabet = System.Text.Encoding.Latin1.GetString(DecodeTextLiteral(c.Quoted()));
                        c.Expect(')');
                        if (alphabet.Length != 64 || alphabet.Distinct().Count() != 64)
                        {
                            throw new YaraSkipException("modificateur base64");
                        }

                        encoding.Alphabet = alphabet;
                    }

                    break;
                }

                default:
                    throw new YaraSkipException("modificateur " + w);
            }
        }
    }

    private static int ParseByte(string s)
    {
        int v = s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? Convert.ToInt32(s[2..], 16) : int.Parse(s);
        return v is >= 0 and <= 255 ? v : throw new YaraSkipException("modificateur xor");
    }

    private static byte[] DecodeTextLiteral(string raw)
    {
        var bytes = new List<byte>(raw.Length);
        for (int i = 0; i < raw.Length; i++)
        {
            char ch = raw[i];
            if (ch == '\\' && i + 1 < raw.Length)
            {
                char e = raw[++i];
                switch (e)
                {
                    case 'n':
                        bytes.Add((byte)'\n');
                        break;
                    case 'r':
                        bytes.Add((byte)'\r');
                        break;
                    case 't':
                        bytes.Add((byte)'\t');
                        break;
                    case 'x' when i + 2 < raw.Length:
                        bytes.Add(byte.Parse(raw.AsSpan(i + 1, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                        i += 2;
                        break;
                    default:
                        bytes.Add((byte)e);
                        break;
                }

                continue;
            }

            if (ch > 0xFF)
            {
                bytes.AddRange(Encoding.UTF8.GetBytes(ch.ToString()));
            }
            else
            {
                bytes.Add((byte)ch);
            }
        }

        return bytes.ToArray();
    }

    // ------------------------------------------------------------------ Chaînes hexadécimales

    private abstract record HexItem;

    private sealed record HexByte(byte Value, byte Mask) : HexItem;

    private sealed record HexJump(int Min, int Max) : HexItem;

    private sealed record HexAlt(List<List<HexItem>> Options) : HexItem;

    private const int MaxHexVariants = 32;
    private const int UnboundedJump = 2048;

    private static List<HexVariant> ParseHex(string hex)
    {
        int pos = 0;
        var items = ParseHexSequence(hex.Replace("\r", " ").Replace("\n", " "), ref pos, inAlt: false);
        var expanded = Expand(items);
        var variants = new List<HexVariant>();
        foreach (var flat in expanded)
        {
            var variant = new HexVariant();
            var values = new List<byte>();
            var masks = new List<byte>();
            (int Min, int Max)? pendingJump = null;
            foreach (var item in flat)
            {
                if (item is HexByte b)
                {
                    if (pendingJump is not null)
                    {
                        if (values.Count == 0)
                        {
                            throw new YaraSkipException("saut hexadécimal en tête");
                        }

                        variant.Segments.Add(new HexSegment { Values = values.ToArray(), Masks = masks.ToArray() });
                        variant.Jumps.Add(pendingJump.Value);
                        values.Clear();
                        masks.Clear();
                        pendingJump = null;
                    }

                    values.Add(b.Value);
                    masks.Add(b.Mask);
                }
                else if (item is HexJump j)
                {
                    pendingJump = pendingJump is null ? (j.Min, j.Max) : (pendingJump.Value.Min + j.Min, Math.Min(UnboundedJump, pendingJump.Value.Max + j.Max));
                }
            }

            if (values.Count == 0 || pendingJump is not null)
            {
                throw new YaraSkipException("chaîne hexadécimale incomplète");
            }

            variant.Segments.Add(new HexSegment { Values = values.ToArray(), Masks = masks.ToArray() });
            variants.Add(variant);
        }

        return variants;
    }

    private static List<HexItem> ParseHexSequence(string h, ref int pos, bool inAlt)
    {
        var items = new List<HexItem>();
        while (pos < h.Length)
        {
            char ch = h[pos];
            if (char.IsWhiteSpace(ch))
            {
                pos++;
                continue;
            }

            if (inAlt && (ch == '|' || ch == ')'))
            {
                return items;
            }

            if (ch == '(')
            {
                pos++;
                var options = new List<List<HexItem>>();
                while (true)
                {
                    options.Add(ParseHexSequence(h, ref pos, inAlt: true));
                    if (pos >= h.Length)
                    {
                        throw new FormatException("alternative non fermée");
                    }

                    if (h[pos] == '|')
                    {
                        pos++;
                        continue;
                    }

                    pos++; // ')'
                    break;
                }

                items.Add(new HexAlt(options));
                continue;
            }

            if (ch == '[')
            {
                int end = h.IndexOf(']', pos);
                string inner = h.Substring(pos + 1, end - pos - 1).Trim();
                pos = end + 1;
                int min, max;
                if (inner.Contains('-'))
                {
                    var parts = inner.Split('-');
                    min = parts[0].Trim().Length == 0 ? 0 : int.Parse(parts[0].Trim(), CultureInfo.InvariantCulture);
                    max = parts[1].Trim().Length == 0 ? UnboundedJump : int.Parse(parts[1].Trim(), CultureInfo.InvariantCulture);
                }
                else
                {
                    min = max = int.Parse(inner, CultureInfo.InvariantCulture);
                }

                items.Add(new HexJump(min, Math.Min(max, UnboundedJump)));
                continue;
            }

            if (ch == '~')
            {
                throw new YaraSkipException("négation hexadécimale");
            }

            if (pos + 1 >= h.Length)
            {
                throw new FormatException("octet hexadécimal incomplet");
            }

            char hi = h[pos];
            char lo = h[pos + 1];
            pos += 2;
            byte value = 0;
            byte mask = 0;
            if (hi != '?')
            {
                value |= (byte)(Convert.ToByte(hi.ToString(), 16) << 4);
                mask |= 0xF0;
            }

            if (lo != '?')
            {
                value |= Convert.ToByte(lo.ToString(), 16);
                mask |= 0x0F;
            }

            items.Add(new HexByte(value, mask));
        }

        if (inAlt)
        {
            throw new FormatException("alternative non fermée");
        }

        return items;
    }

    private static List<List<HexItem>> Expand(List<HexItem> items)
    {
        var results = new List<List<HexItem>> { new() };
        foreach (var item in items)
        {
            if (item is HexAlt alt)
            {
                var next = new List<List<HexItem>>();
                foreach (var prefix in results)
                {
                    foreach (var option in alt.Options)
                    {
                        foreach (var expandedOption in Expand(option))
                        {
                            var combined = new List<HexItem>(prefix);
                            combined.AddRange(expandedOption);
                            next.Add(combined);
                            if (next.Count > MaxHexVariants)
                            {
                                throw new YaraSkipException("trop d'alternatives hexadécimales");
                            }
                        }
                    }
                }

                results = next;
            }
            else
            {
                foreach (var r in results)
                {
                    r.Add(item);
                }
            }
        }

        return results;
    }

    // ------------------------------------------------------------------ Conditions

    private enum TokKind
    {
        Ident,
        StrRef,
        CountRef,
        OffsetRef,
        LengthRef,
        Number,
        Op,
        LParen,
        RParen,
        LBracket,
        RBracket,
        Comma,
        DotDot,
        Quoted,
        Regex,
        Colon,
        Member,
        End
    }

    private readonly record struct Tok(TokKind Kind, string Text, long Value = 0);

    private sealed class ConditionParser
    {
        private readonly List<Tok> _toks;
        private readonly YaraRule _rule;
        private int _p;

        /// <summary>Profondeur des boucles « for … of » : « $ », « # », « @ » y désignent la chaîne en cours.</summary>
        private int _anonymous;

        /// <summary>Variables des boucles « for … in » en cours d'analyse → emplacement.</summary>
        private readonly Dictionary<string, int> _vars = new(StringComparer.Ordinal);

        public ConditionParser(string text, YaraRule rule)
        {
            _rule = rule;
            _toks = Lex(text);
        }

        public YaraExpr Parse()
        {
            var e = Or();
            if (Cur.Kind != TokKind.End)
            {
                throw new YaraSkipException("condition non prise en charge (" + Cur.Text + ")");
            }

            return e;
        }

        private Tok Cur => _toks[_p];

        private Tok Next() => _toks[_p++];

        private bool IsIdent(string word) => Cur.Kind == TokKind.Ident && Cur.Text == word;

        private bool IsOp(string op) => Cur.Kind == TokKind.Op && Cur.Text == op;

        private void Expect(TokKind kind)
        {
            if (Cur.Kind != kind)
            {
                throw new FormatException("jeton inattendu : " + Cur.Text);
            }

            _p++;
        }

        private YaraExpr Or()
        {
            var e = And();
            while (IsIdent("or"))
            {
                _p++;
                e = new LogicalExpr(false, e, And());
            }

            return e;
        }

        private YaraExpr And()
        {
            var e = Not();
            while (IsIdent("and"))
            {
                _p++;
                e = new LogicalExpr(true, e, Not());
            }

            return e;
        }

        private YaraExpr Not()
        {
            if (IsIdent("not"))
            {
                _p++;
                return new NotExpr(Not());
            }

            return Relational();
        }

        private static readonly HashSet<string> RelOps = new() { "==", "!=", "<", ">", "<=", ">=" };
        private static readonly HashSet<string> StringOps = new() { "contains", "icontains", "startswith", "istartswith", "endswith", "iendswith", "iequals", "matches" };

        private YaraExpr Relational()
        {
            var e = BitOr();
            if (e is TextExpr text)
            {
                if (Cur.Kind == TokKind.Op && Cur.Text is "==" or "!=")
                {
                    string eq = Next().Text;
                    return new TextCompareExpr(eq, text, TextOperand());
                }

                if (Cur.Kind == TokKind.Ident && StringOps.Contains(Cur.Text))
                {
                    string op = Next().Text;
                    if (op != "matches")
                    {
                        return new TextCompareExpr(op, text, TextOperand());
                    }

                    if (Cur.Kind != TokKind.Regex)
                    {
                        throw new YaraSkipException("opérateur de chaîne matches");
                    }

                    var rx = Next();
                    var options = System.Text.RegularExpressions.RegexOptions.CultureInvariant |
                                  ((rx.Value & 1) != 0 ? System.Text.RegularExpressions.RegexOptions.IgnoreCase : 0) |
                                  ((rx.Value & 2) != 0 ? System.Text.RegularExpressions.RegexOptions.Singleline : 0);
                    try
                    {
                        return new TextCompareExpr(text, new System.Text.RegularExpressions.Regex(rx.Text, options, TimeSpan.FromMilliseconds(50)));
                    }
                    catch (ArgumentException)
                    {
                        throw new YaraSkipException("expression régulière");
                    }
                }

                // Texte seul : argument d'une fonction (« hash.md5(pe.rich_signature.clear_data) ») ; comme condition, il vaut « faux ».
                return text;
            }

            if (Cur.Kind == TokKind.Op && RelOps.Contains(Cur.Text))
            {
                string op = Next().Text;
                return new BinaryExpr(op, e, BitOr());
            }

            if (Cur.Kind == TokKind.Ident && StringOps.Contains(Cur.Text))
            {
                throw new YaraSkipException("opérateur de chaîne " + Cur.Text);
            }

            return e;
        }

        private TextExpr TextOperand() =>
            BitOr() as TextExpr ?? throw new YaraSkipException("comparaison de texte");

        private YaraExpr BitOr()
        {
            var e = BitXor();
            while (IsOp("|"))
            {
                _p++;
                e = new BinaryExpr("|", e, BitXor());
            }

            return e;
        }

        private YaraExpr BitXor()
        {
            var e = BitAnd();
            while (IsOp("^"))
            {
                _p++;
                e = new BinaryExpr("^", e, BitAnd());
            }

            return e;
        }

        private YaraExpr BitAnd()
        {
            var e = Shift();
            while (IsOp("&"))
            {
                _p++;
                e = new BinaryExpr("&", e, Shift());
            }

            return e;
        }

        private YaraExpr Shift()
        {
            var e = Additive();
            while (IsOp("<<") || IsOp(">>"))
            {
                string op = Next().Text;
                e = new BinaryExpr(op, e, Additive());
            }

            return e;
        }

        private YaraExpr Additive()
        {
            var e = Multiplicative();
            while (IsOp("+") || IsOp("-"))
            {
                string op = Next().Text;
                e = new BinaryExpr(op, e, Multiplicative());
            }

            return e;
        }

        private YaraExpr Multiplicative()
        {
            var e = Unary();
            while ((IsOp("*") || IsOp("\\") || IsOp("%")) && !(IsOp("%") && _p + 1 < _toks.Count && _toks[_p + 1] is { Kind: TokKind.Ident, Text: "of" }))
            {
                string op = Next().Text;
                e = new BinaryExpr(op, e, Unary());
            }

            return e;
        }

        private YaraExpr Unary()
        {
            if (IsOp("-") || IsOp("~"))
            {
                string op = Next().Text;
                return new UnaryExpr(op, Unary());
            }

            return Primary();
        }

        private static readonly Dictionary<string, (int Size, bool Signed, bool BigEndian)> IntFunctions = new()
        {
            ["uint8"] = (1, false, false), ["uint16"] = (2, false, false), ["uint32"] = (4, false, false),
            ["int8"] = (1, true, false), ["int16"] = (2, true, false), ["int32"] = (4, true, false),
            ["uint8be"] = (1, false, true), ["uint16be"] = (2, false, true), ["uint32be"] = (4, false, true),
            ["int8be"] = (1, true, true), ["int16be"] = (2, true, true), ["int32be"] = (4, true, true)
        };

        private YaraExpr Primary()
        {
            var t = Cur;
            switch (t.Kind)
            {
                case TokKind.LParen:
                {
                    _p++;
                    var e = Or();
                    Expect(TokKind.RParen);
                    return e;
                }

                case TokKind.Number:
                {
                    _p++;
                    if (IsIdent("of"))
                    {
                        _p++;
                        return Of(Quantifier.Number, new ConstExpr(t.Value));
                    }

                    if (IsOp("%") && _p + 1 < _toks.Count && _toks[_p + 1] is { Kind: TokKind.Ident, Text: "of" })
                    {
                        _p += 2;
                        return Of(Quantifier.Percent, new ConstExpr(t.Value));
                    }

                    return new ConstExpr(t.Value);
                }

                case TokKind.StrRef:
                {
                    _p++;
                    if (t.Text.EndsWith('*') || (t.Text == "$" && _anonymous == 0))
                    {
                        throw new YaraSkipException("référence de chaîne anonyme");
                    }

                    int index = t.Text == "$" ? -1 : StringIndex(t.Text);
                    if (IsIdent("at"))
                    {
                        _p++;
                        return new StringMatchExpr(index, at: Additive());
                    }

                    if (IsIdent("in"))
                    {
                        _p++;
                        Expect(TokKind.LParen);
                        var from = Additive();
                        Expect(TokKind.DotDot);
                        var to = Additive();
                        Expect(TokKind.RParen);
                        return new StringMatchExpr(index, from: from, to: to);
                    }

                    return new StringMatchExpr(index);
                }

                case TokKind.CountRef:
                {
                    _p++;
                    if (IsIdent("in"))
                    {
                        throw new YaraSkipException("compte dans un intervalle");
                    }

                    return new StringCountExpr(AnonymousOr(t.Text));
                }

                case TokKind.OffsetRef:
                {
                    _p++;
                    YaraExpr nth = new ConstExpr(1);
                    if (Cur.Kind == TokKind.LBracket)
                    {
                        _p++;
                        nth = Or();
                        Expect(TokKind.RBracket);
                    }

                    return new StringOffsetExpr(AnonymousOr(t.Text), nth);
                }

                case TokKind.LengthRef:
                    throw new YaraSkipException("longueur de correspondance (!)");

                case TokKind.Ident:
                {
                    string w = t.Text;
                    _p++;
                    switch (w)
                    {
                        case "true":
                            return new ConstExpr(1);
                        case "false":
                            return new ConstExpr(0);
                        case "filesize":
                            return new FileSizeExpr();
                        case "any":
                            Expect(TokKind.Ident);
                            return Of(Quantifier.Any, null);
                        case "all":
                            Expect(TokKind.Ident);
                            return Of(Quantifier.All, null);
                        case "none":
                            Expect(TokKind.Ident);
                            return Of(Quantifier.None, null);
                        case "for":
                            return ForLoop();
                        case "entrypoint":
                            throw new YaraSkipException("entrypoint");
                        case "defined":
                            throw new YaraSkipException("defined");
                    }

                    if (_vars.TryGetValue(w, out int slot))
                    {
                        return new LoopVarExpr(slot);
                    }

                    if (IntFunctions.TryGetValue(w, out var fn))
                    {
                        Expect(TokKind.LParen);
                        var offset = Or();
                        Expect(TokKind.RParen);
                        return new ReadIntExpr(fn.Size, fn.Signed, fn.BigEndian, offset);
                    }

                    if (w.StartsWith("pe.", StringComparison.Ordinal))
                    {
                        return PeMember(w[3..]);
                    }

                    if (w.StartsWith("hash.", StringComparison.Ordinal))
                    {
                        return HashFunction(w[5..]);
                    }

                    if (w == "dotnet.is_dotnet")
                    {
                        return new PeIntExpr(p => p.IsDotNet ? 1 : 0, zeroWhenNotPe: true);
                    }

                    if (w.Contains('.'))
                    {
                        throw new YaraSkipException("module " + w.Split('.')[0]);
                    }

                    if (w is "filename" or "filepath" or "extension")
                    {
                        return new TextVarExpr(w);
                    }

                    if (w is "filetype" or "owner")
                    {
                        throw new YaraSkipException("variable externe " + w);
                    }

                    _rule.RuleRefs.Add(w);
                    return new RuleRefExpr(w);
                }

                case TokKind.Quoted:
                    _p++;
                    return new TextConstExpr(System.Text.Encoding.UTF8.GetString(DecodeTextLiteral(t.Text[1..^1])));

                default:
                    throw new FormatException("jeton inattendu : " + t.Text);
            }
        }

        private int AnonymousOr(string name)
        {
            if (name.Length > 0)
            {
                return StringIndex("$" + name);
            }

            return _anonymous > 0 ? -1 : throw new YaraSkipException("référence de chaîne anonyme");
        }

        /// <summary>
        /// « for any|all|none|N|N% of (ensemble) : ( corps ) » ou « for … i in (a..b | x, y, z) : ( corps ) ».
        /// (« for … in pe.sections » et les variables multiples restent non pris en charge.)
        /// </summary>
        private YaraExpr ForLoop()
        {
            Quantifier q;
            YaraExpr? n = null;
            if (IsIdent("any") || IsIdent("all") || IsIdent("none"))
            {
                q = Next().Text switch { "any" => Quantifier.Any, "all" => Quantifier.All, _ => Quantifier.None };
            }
            else if (Cur.Kind == TokKind.Number)
            {
                n = new ConstExpr(Next().Value);
                q = Quantifier.Number;
                if (IsOp("%"))
                {
                    _p++;
                    q = Quantifier.Percent;
                }
            }
            else
            {
                throw new YaraSkipException("boucle for");
            }

            if (IsIdent("of"))
            {
                _p++;
                int[] set = StringSet();
                Expect(TokKind.Colon);
                Expect(TokKind.LParen);
                _anonymous++;
                var body = Or();
                _anonymous--;
                Expect(TokKind.RParen);
                return new ForOfExpr(q, n, set, body);
            }

            if (Cur.Kind != TokKind.Ident || _p + 1 >= _toks.Count || _toks[_p + 1] is not { Kind: TokKind.Ident, Text: "in" })
            {
                throw new YaraSkipException("boucle for");
            }

            string name = Next().Text;
            _p++; // in
            if (_vars.ContainsKey(name) || _vars.Count >= MaxLoopVariables)
            {
                throw new YaraSkipException("boucle for");
            }

            Expect(TokKind.LParen);
            YaraExpr first = Or();
            YaraExpr? from = null, to = null;
            YaraExpr[]? values = null;
            if (Cur.Kind == TokKind.DotDot)
            {
                _p++;
                from = first;
                to = Or();
            }
            else
            {
                var list = new List<YaraExpr> { first };
                while (Cur.Kind == TokKind.Comma)
                {
                    _p++;
                    list.Add(Or());
                }

                values = list.ToArray();
            }

            Expect(TokKind.RParen);
            if (from is TextExpr || to is TextExpr || values?.Any(v => v is TextExpr) == true)
            {
                throw new YaraSkipException("boucle for sur des textes");
            }

            Expect(TokKind.Colon);
            Expect(TokKind.LParen);
            int slot = _vars.Count;
            _vars[name] = slot;
            var loopBody = Or();
            _vars.Remove(name);
            Expect(TokKind.RParen);
            return new ForInExpr(q, n, slot, from, to, values, loopBody);
        }

        private static readonly Dictionary<string, long> PeConstants = new(StringComparer.Ordinal)
        {
            ["MACHINE_UNKNOWN"] = 0, ["MACHINE_I386"] = 0x14C, ["MACHINE_AMD64"] = 0x8664, ["MACHINE_ARM"] = 0x1C0, ["MACHINE_ARMNT"] = 0x1C4,
            ["MACHINE_ARM64"] = 0xAA64, ["MACHINE_IA64"] = 0x200,
            ["SUBSYSTEM_UNKNOWN"] = 0, ["SUBSYSTEM_NATIVE"] = 1, ["SUBSYSTEM_WINDOWS_GUI"] = 2, ["SUBSYSTEM_WINDOWS_CUI"] = 3, ["SUBSYSTEM_OS2_CUI"] = 5,
            ["SUBSYSTEM_POSIX_CUI"] = 7, ["SUBSYSTEM_WINDOWS_CE_GUI"] = 9, ["SUBSYSTEM_EFI_APPLICATION"] = 10, ["SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER"] = 11,
            ["SUBSYSTEM_EFI_RUNTIME_DRIVER"] = 12, ["SUBSYSTEM_XBOX"] = 14, ["SUBSYSTEM_WINDOWS_BOOT_APPLICATION"] = 16,
            ["RELOCS_STRIPPED"] = 0x1, ["EXECUTABLE_IMAGE"] = 0x2, ["LINE_NUMS_STRIPPED"] = 0x4, ["LOCAL_SYMS_STRIPPED"] = 0x8, ["AGGRESIVE_WS_TRIM"] = 0x10,
            ["LARGE_ADDRESS_AWARE"] = 0x20, ["BYTES_REVERSED_LO"] = 0x80, ["MACHINE_32BIT"] = 0x100, ["DEBUG_STRIPPED"] = 0x200,
            ["REMOVABLE_RUN_FROM_SWAP"] = 0x400, ["NET_RUN_FROM_SWAP"] = 0x800, ["SYSTEM"] = 0x1000, ["DLL"] = 0x2000, ["UP_SYSTEM_ONLY"] = 0x4000,
            ["BYTES_REVERSED_HI"] = 0x8000,
            ["SECTION_CNT_CODE"] = 0x20, ["SECTION_CNT_INITIALIZED_DATA"] = 0x40, ["SECTION_CNT_UNINITIALIZED_DATA"] = 0x80,
            ["SECTION_MEM_DISCARDABLE"] = 0x02000000, ["SECTION_MEM_NOT_CACHED"] = 0x04000000, ["SECTION_MEM_NOT_PAGED"] = 0x08000000,
            ["SECTION_MEM_SHARED"] = 0x10000000, ["SECTION_MEM_EXECUTE"] = 0x20000000, ["SECTION_MEM_READ"] = 0x40000000,
            ["SECTION_MEM_WRITE"] = 0x80000000,
            ["RESOURCE_TYPE_CURSOR"] = 1, ["RESOURCE_TYPE_BITMAP"] = 2, ["RESOURCE_TYPE_ICON"] = 3, ["RESOURCE_TYPE_MENU"] = 4,
            ["RESOURCE_TYPE_DIALOG"] = 5, ["RESOURCE_TYPE_STRING"] = 6, ["RESOURCE_TYPE_FONTDIR"] = 7, ["RESOURCE_TYPE_FONT"] = 8,
            ["RESOURCE_TYPE_ACCELERATOR"] = 9, ["RESOURCE_TYPE_RCDATA"] = 10, ["RESOURCE_TYPE_MESSAGETABLE"] = 11,
            ["RESOURCE_TYPE_GROUP_CURSOR"] = 12, ["RESOURCE_TYPE_GROUP_ICON"] = 14, ["RESOURCE_TYPE_VERSION"] = 16,
            ["RESOURCE_TYPE_DLGINCLUDE"] = 17, ["RESOURCE_TYPE_PLUGPLAY"] = 19, ["RESOURCE_TYPE_VXD"] = 20, ["RESOURCE_TYPE_ANICURSOR"] = 21,
            ["RESOURCE_TYPE_ANIICON"] = 22, ["RESOURCE_TYPE_HTML"] = 23, ["RESOURCE_TYPE_MANIFEST"] = 24
        };

        private string QuotedText()
        {
            if (Cur.Kind != TokKind.Quoted)
            {
                throw new YaraSkipException("argument non pris en charge");
            }

            return System.Text.Encoding.UTF8.GetString(DecodeTextLiteral(Next().Text[1..^1]));
        }

        private void EmptyCall()
        {
            Expect(TokKind.LParen);
            Expect(TokKind.RParen);
        }

        private YaraExpr Index()
        {
            Expect(TokKind.LBracket);
            var index = Or();
            Expect(TokKind.RBracket);
            return index;
        }

        private string MemberName() => Cur.Kind == TokKind.Member ? Next().Text : throw new YaraSkipException("module pe");

        /// <summary>Sous-ensemble du module pe (voir <see cref="YaraPe"/>) ; le reste fait ignorer la règle.</summary>
        private YaraExpr PeMember(string m)
        {
            switch (m)
            {
                case "is_pe":
                    return new PeIntExpr(_ => 1, zeroWhenNotPe: true);
                case "is_dll":
                    EmptyCall();
                    return new PeIntExpr(p => p.IsDll ? 1 : 0);
                case "is_32bit":
                    EmptyCall();
                    return new PeIntExpr(p => p.Is64 ? 0 : 1);
                case "is_64bit":
                    EmptyCall();
                    return new PeIntExpr(p => p.Is64 ? 1 : 0);
                case "machine":
                    return new PeIntExpr(p => p.Machine);
                case "characteristics":
                    return new PeIntExpr(p => p.Characteristics);
                case "subsystem":
                    return new PeIntExpr(p => p.Subsystem);
                case "timestamp":
                    return new PeIntExpr(p => p.Timestamp);
                case "entry_point":
                    return new PeIntExpr(p => p.EntryPoint);
                case "entry_point_raw":
                    return new PeIntExpr(p => p.EntryPointRva);
                case "image_base":
                    return new PeIntExpr(p => (long)p.ImageBase);
                case "number_of_sections":
                    return new PeIntExpr(p => p.Sections.Count);
                case "number_of_exports":
                    return new PeIntExpr(p => p.ExportCount);
                case "number_of_imports":
                    return new PeIntExpr(p => p.NumberOfImportedDlls);
                case "number_of_imported_functions":
                    return new PeIntExpr(p => p.Imports.Count);
                case "number_of_signatures":
                    return new PeIntExpr(p => p.NumberOfSignatures);
                case "overlay.offset":
                    return new PeIntExpr(p => p.OverlayOffset);
                case "overlay.size":
                    return new PeIntExpr(p => p.OverlaySize);

                case "number_of_resources":
                    return new PeIntExpr(p => p.Resources.Count);
                case "resources":
                {
                    var index = Index();
                    string field = MemberName();
                    Func<YaraPe, IReadOnlyList<YaraPe.Resource>> list = p => p.Resources;
                    return field switch
                    {
                        "offset" => new PeListIntExpr<YaraPe.Resource>(list, index, r => r.Offset),
                        "length" => new PeListIntExpr<YaraPe.Resource>(list, index, r => r.Length),
                        "type" => new PeListIntExpr<YaraPe.Resource>(list, index, r => r.Type),
                        "id" => new PeListIntExpr<YaraPe.Resource>(list, index, r => r.Id),
                        "language" => new PeListIntExpr<YaraPe.Resource>(list, index, r => r.Language),
                        "type_string" => new PeListTextExpr<YaraPe.Resource>(list, index, r => r.TypeString),
                        "name_string" => new PeListTextExpr<YaraPe.Resource>(list, index, r => r.NameString),
                        "language_string" => new PeListTextExpr<YaraPe.Resource>(list, index, r => r.LanguageString),
                        _ => throw new YaraSkipException("module pe")
                    };
                }

                case "signatures":
                {
                    var index = Index();
                    string field = MemberName();
                    Func<YaraPe, IReadOnlyList<YaraPe.Signature>> list = p => p.Signatures;
                    return field switch
                    {
                        "issuer" => new PeListTextExpr<YaraPe.Signature>(list, index, s => s.Issuer),
                        "subject" => new PeListTextExpr<YaraPe.Signature>(list, index, s => s.Subject),
                        "serial" => new PeListTextExpr<YaraPe.Signature>(list, index, s => s.Serial),
                        "thumbprint" => new PeListTextExpr<YaraPe.Signature>(list, index, s => s.Thumbprint),
                        "algorithm" => new PeListTextExpr<YaraPe.Signature>(list, index, s => s.Algorithm),
                        "not_before" => new PeListIntExpr<YaraPe.Signature>(list, index, s => s.NotBefore),
                        "not_after" => new PeListIntExpr<YaraPe.Signature>(list, index, s => s.NotAfter),
                        "version" => new PeListIntExpr<YaraPe.Signature>(list, index, s => s.Version),
                        _ => throw new YaraSkipException("module pe")
                    };
                }

                case "rich_signature.toolid" or "rich_signature.version":
                {
                    Expect(TokKind.LParen);
                    var first = Or();
                    YaraExpr? second = null;
                    if (Cur.Kind == TokKind.Comma)
                    {
                        _p++;
                        second = Or();
                    }

                    Expect(TokKind.RParen);
                    return new PeRichExpr(first, second, versionFirst: m.EndsWith("version", StringComparison.Ordinal));
                }

                case "rich_signature.length":
                    return new PeIntExpr(p => p.RichClearData?.Length ?? YaraScanContext.Undefined);
                case "rich_signature.offset":
                    return new PeIntExpr(p => p.RichOffset);
                case "rich_signature.key":
                    return new PeIntExpr(p => p.RichKey);
                case "rich_signature.clear_data":
                    return new PeTextExpr(p => p.RichClearData is null ? null : System.Text.Encoding.Latin1.GetString(p.RichClearData));
                case "dll_name":
                    return new PeTextExpr(p => p.DllName);
                case "pdb_path":
                    return new PeTextExpr(p => p.PdbPath);
                case "imphash":
                    EmptyCall();
                    return new PeTextExpr(p => p.Imphash());
                case "imports":
                {
                    Expect(TokKind.LParen);
                    string dll = QuotedText();
                    string? function = null;
                    int ordinal = -1;
                    if (Cur.Kind == TokKind.Comma)
                    {
                        _p++;
                        if (Cur.Kind == TokKind.Number)
                        {
                            ordinal = (int)Next().Value;
                        }
                        else
                        {
                            function = QuotedText();
                        }
                    }

                    Expect(TokKind.RParen);
                    return new PeImportsExpr(dll, function, ordinal);
                }

                case "exports":
                {
                    Expect(TokKind.LParen);
                    var export = Cur.Kind == TokKind.Quoted ? new PeExportsExpr(QuotedText(), null) : new PeExportsExpr(null, Or());
                    Expect(TokKind.RParen);
                    return export;
                }

                case "sections":
                {
                    var index = Index();
                    return MemberName() switch
                    {
                        "name" => new PeSectionNameExpr(index),
                        "virtual_address" => new PeSectionIntExpr(index, s => s.VirtualAddress),
                        "virtual_size" => new PeSectionIntExpr(index, s => s.VirtualSize),
                        "raw_data_offset" => new PeSectionIntExpr(index, s => s.RawOffset),
                        "raw_data_size" => new PeSectionIntExpr(index, s => s.RawSize),
                        "characteristics" => new PeSectionIntExpr(index, s => s.Characteristics),
                        _ => throw new YaraSkipException("module pe")
                    };
                }

                case "version_info":
                {
                    Expect(TokKind.LBracket);
                    string key = QuotedText();
                    Expect(TokKind.RBracket);
                    return new PeTextExpr(p => p.VersionInfo.GetValueOrDefault(key));
                }

                case "rva_to_offset":
                {
                    Expect(TokKind.LParen);
                    var rva = Or();
                    Expect(TokKind.RParen);
                    return new PeRvaExpr(rva);
                }

                case "section_index":
                {
                    Expect(TokKind.LParen);
                    string name = QuotedText();
                    Expect(TokKind.RParen);
                    return new PeSectionIndexExpr(name);
                }
            }

            return PeConstants.TryGetValue(m, out long constant) ? new ConstExpr(constant) : throw new YaraSkipException("module pe");
        }

        /// <summary>hash.md5 / sha1 / sha256 (offset, taille) → texte ; hash.crc32 (offset, taille) → nombre.</summary>
        private YaraExpr HashFunction(string f)
        {
            if (f is not ("md5" or "sha1" or "sha256" or "crc32"))
            {
                throw new YaraSkipException("module hash");
            }

            Expect(TokKind.LParen);
            var offset = Or();
            if (offset is TextExpr text && Cur.Kind == TokKind.RParen)
            {
                _p++;
                return f == "crc32" ? throw new YaraSkipException("module hash") : new HashOfTextExpr(f, text);
            }

            Expect(TokKind.Comma);
            var size = Or();
            Expect(TokKind.RParen);
            return f == "crc32" ? new HashCrcExpr(offset, size) : new HashTextExpr(f, offset, size);
        }

        private YaraExpr Of(Quantifier quantifier, YaraExpr? number)
        {
            int[] set = StringSet();
            if (IsIdent("in") || IsIdent("at"))
            {
                throw new YaraSkipException("quantificateur positionnel");
            }

            return new OfExpr(quantifier, number, set);
        }

        /// <summary>« them » ou « ($a, $b*, …) » ; jamais vide.</summary>
        private int[] StringSet()
        {
            int[] set;
            if (IsIdent("them"))
            {
                _p++;
                set = _rule.Strings.Select(s => s.GlobalIndex).ToArray();
            }
            else
            {
                Expect(TokKind.LParen);
                var items = new List<int>();
                while (true)
                {
                    if (Cur.Kind != TokKind.StrRef)
                    {
                        throw new YaraSkipException("ensemble de règles");
                    }

                    string pattern = Next().Text;
                    if (pattern.EndsWith('*'))
                    {
                        string prefix = pattern[..^1];
                        items.AddRange(_rule.Strings.Where(s => s.Id.StartsWith(prefix, StringComparison.Ordinal)).Select(s => s.GlobalIndex));
                    }
                    else
                    {
                        items.Add(StringIndex(pattern));
                    }

                    if (Cur.Kind == TokKind.Comma)
                    {
                        _p++;
                        continue;
                    }

                    Expect(TokKind.RParen);
                    break;
                }

                set = items.Distinct().ToArray();
            }

            if (set.Length == 0)
            {
                throw new YaraSkipException("ensemble de chaînes vide");
            }

            return set;
        }

        private int StringIndex(string id)
        {
            var s = _rule.Strings.FirstOrDefault(x => x.Id == id) ?? throw new FormatException("chaîne inconnue " + id);
            return s.GlobalIndex;
        }

        private static List<Tok> Lex(string s)
        {
            var toks = new List<Tok>();
            int i = 0;
            while (i < s.Length)
            {
                char c = s[i];
                if (char.IsWhiteSpace(c))
                {
                    i++;
                    continue;
                }

                if (c == '/' && i + 1 < s.Length && s[i + 1] == '/')
                {
                    while (i < s.Length && s[i] != '\n')
                    {
                        i++;
                    }

                    continue;
                }

                if (c == '/' && i + 1 < s.Length && s[i + 1] == '*')
                {
                    int end = s.IndexOf("*/", i + 2, StringComparison.Ordinal);
                    i = end < 0 ? s.Length : end + 2;
                    continue;
                }

                if (c is '$' or '#' or '@' || (c == '!' && i + 1 < s.Length && (char.IsAsciiLetter(s[i + 1]) || s[i + 1] == '_')))
                {
                    int st = ++i;
                    while (i < s.Length && (char.IsAsciiLetterOrDigit(s[i]) || s[i] == '_'))
                    {
                        i++;
                    }

                    if (c == '$' && i < s.Length && s[i] == '*')
                    {
                        i++;
                    }

                    string name = s.Substring(st, i - st);
                    toks.Add(c switch
                    {
                        '$' => new Tok(TokKind.StrRef, "$" + name),
                        '#' => new Tok(TokKind.CountRef, name),
                        '@' => new Tok(TokKind.OffsetRef, name),
                        _ => new Tok(TokKind.LengthRef, name)
                    });
                    continue;
                }

                if (char.IsAsciiDigit(c))
                {
                    int st = i;
                    long value;
                    if (c == '0' && i + 1 < s.Length && (s[i + 1] == 'x' || s[i + 1] == 'X'))
                    {
                        i += 2;
                        while (i < s.Length && char.IsAsciiHexDigit(s[i]))
                        {
                            i++;
                        }

                        value = long.Parse(s.AsSpan(st + 2, i - st - 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    }
                    else
                    {
                        while (i < s.Length && char.IsAsciiDigit(s[i]))
                        {
                            i++;
                        }

                        value = long.Parse(s.AsSpan(st, i - st), CultureInfo.InvariantCulture);
                        if (i + 1 < s.Length && s[i] == 'K' && s[i + 1] == 'B')
                        {
                            value *= 1024;
                            i += 2;
                        }
                        else if (i + 1 < s.Length && s[i] == 'M' && s[i + 1] == 'B')
                        {
                            value *= 1024 * 1024;
                            i += 2;
                        }
                    }

                    toks.Add(new Tok(TokKind.Number, s.Substring(st, i - st), value));
                    continue;
                }

                if (char.IsAsciiLetter(c) || c == '_')
                {
                    int st = i;
                    while (i < s.Length && (char.IsAsciiLetterOrDigit(s[i]) || s[i] == '_' || s[i] == '.'))
                    {
                        i++;
                    }

                    toks.Add(new Tok(TokKind.Ident, s.Substring(st, i - st)));
                    continue;
                }

                if (c == '"')
                {
                    int end = SkipQuoted(s, i);
                    toks.Add(new Tok(TokKind.Quoted, s.Substring(i, end - i + 1)));
                    i = end + 1;
                    continue;
                }

                if (c == '/' && toks.Count > 0 && toks[^1] is { Kind: TokKind.Ident, Text: "matches" })
                {
                    // « filename matches /…/is » : expression régulière appliquée à un texte (pas au contenu du fichier).
                    int st = ++i;
                    while (i < s.Length && s[i] != '/')
                    {
                        i += s[i] == '\\' ? 2 : 1;
                    }

                    if (i >= s.Length)
                    {
                        throw new FormatException("expression régulière non terminée");
                    }

                    string pattern = s.Substring(st, i - st);
                    i++;
                    long flags = 0;
                    while (i < s.Length && s[i] is 'i' or 's')
                    {
                        flags |= s[i] == 'i' ? 1L : 2L;
                        i++;
                    }

                    toks.Add(new Tok(TokKind.Regex, pattern, flags));
                    continue;
                }

                if (c == '/')
                {
                    throw new YaraSkipException("expression régulière");
                }

                if (c == '.' && i + 1 < s.Length && s[i + 1] == '.')
                {
                    toks.Add(new Tok(TokKind.DotDot, ".."));
                    i += 2;
                    continue;
                }

                // « pe.sections[0].name », « pe.sections [ i ] . name » : membre après un indice ou un appel.
                if (c == '.' && toks.Count > 0 && toks[^1].Kind is TokKind.RBracket or TokKind.RParen)
                {
                    int j = i + 1;
                    while (j < s.Length && char.IsWhiteSpace(s[j]))
                    {
                        j++;
                    }

                    if (j >= s.Length || !(char.IsAsciiLetter(s[j]) || s[j] == '_'))
                    {
                        throw new YaraSkipException("caractère non pris en charge '.'");
                    }

                    i = j;
                    int st = i;
                    while (i < s.Length && (char.IsAsciiLetterOrDigit(s[i]) || s[i] == '_'))
                    {
                        i++;
                    }

                    toks.Add(new Tok(TokKind.Member, s.Substring(st, i - st)));
                    continue;
                }

                string two = i + 1 < s.Length ? s.Substring(i, 2) : "";
                if (two is "==" or "!=" or "<=" or ">=" or "<<" or ">>")
                {
                    toks.Add(new Tok(TokKind.Op, two));
                    i += 2;
                    continue;
                }

                switch (c)
                {
                    case '(':
                        toks.Add(new Tok(TokKind.LParen, "("));
                        break;
                    case ')':
                        toks.Add(new Tok(TokKind.RParen, ")"));
                        break;
                    case '[':
                        toks.Add(new Tok(TokKind.LBracket, "["));
                        break;
                    case ']':
                        toks.Add(new Tok(TokKind.RBracket, "]"));
                        break;
                    case ',':
                        toks.Add(new Tok(TokKind.Comma, ","));
                        break;
                    case ':':
                        toks.Add(new Tok(TokKind.Colon, ":"));
                        break;
                    case '<' or '>' or '+' or '-' or '*' or '\\' or '%' or '&' or '|' or '^' or '~':
                        toks.Add(new Tok(TokKind.Op, c.ToString()));
                        break;
                    default:
                        throw new YaraSkipException("caractère non pris en charge '" + c + "'");
                }

                i++;
            }

            toks.Add(new Tok(TokKind.End, "<fin>"));
            return toks;
        }
    }
}
