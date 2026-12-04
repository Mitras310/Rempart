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
/// Non pris en charge (règle ignorée) : expressions régulières, modules (pe, math…), boucles for, xor/base64.
/// </summary>
public static class YaraParser
{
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
                ReadModifiers(c, ref ascii, ref wide, ref nocase, ref fullword);
                if (text.Length < 3)
                {
                    throw new YaraSkipException("chaîne trop courte");
                }

                str = new YaraString { Id = id, Text = text, Ascii = ascii || !wide, Wide = wide, NoCase = nocase, Fullword = fullword };
            }
            else if (kind == '{')
            {
                c.Pos++;
                string hex = c.Until('}');
                ReadModifiers(c, ref ascii, ref wide, ref nocase, ref fullword);
                str = new YaraString { Id = id, IsHex = true };
                foreach (var variant in ParseHex(hex))
                {
                    str.HexVariants.Add(variant);
                }
            }
            else if (kind == '/')
            {
                throw new YaraSkipException("expression régulière");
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

    private static void ReadModifiers(Cursor c, ref bool ascii, ref bool wide, ref bool nocase, ref bool fullword)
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
                default:
                    throw new YaraSkipException("modificateur " + w);
            }
        }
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
        End
    }

    private readonly record struct Tok(TokKind Kind, string Text, long Value = 0);

    private sealed class ConditionParser
    {
        private readonly List<Tok> _toks;
        private readonly YaraRule _rule;
        private int _p;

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
                    if (t.Text.EndsWith('*') || t.Text == "$")
                    {
                        throw new YaraSkipException("référence de chaîne anonyme");
                    }

                    int index = StringIndex(t.Text);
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

                    return new StringCountExpr(StringIndex("$" + t.Text));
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

                    return new StringOffsetExpr(StringIndex("$" + t.Text), nth);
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
                            throw new YaraSkipException("boucle for");
                        case "entrypoint":
                            throw new YaraSkipException("entrypoint");
                        case "defined":
                            throw new YaraSkipException("defined");
                    }

                    if (IntFunctions.TryGetValue(w, out var fn))
                    {
                        Expect(TokKind.LParen);
                        var offset = Or();
                        Expect(TokKind.RParen);
                        return new ReadIntExpr(fn.Size, fn.Signed, fn.BigEndian, offset);
                    }

                    if (w.Contains('.'))
                    {
                        throw new YaraSkipException("module " + w.Split('.')[0]);
                    }

                    if (w is "filename" or "filepath" or "extension" or "filetype" or "owner")
                    {
                        throw new YaraSkipException("variable externe " + w);
                    }

                    _rule.RuleRefs.Add(w);
                    return new RuleRefExpr(w);
                }

                case TokKind.Quoted:
                    throw new YaraSkipException("comparaison de texte");

                default:
                    throw new FormatException("jeton inattendu : " + t.Text);
            }
        }

        private YaraExpr Of(Quantifier quantifier, YaraExpr? number)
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

            if (IsIdent("in") || IsIdent("at"))
            {
                throw new YaraSkipException("quantificateur positionnel");
            }

            if (set.Length == 0)
            {
                throw new YaraSkipException("ensemble de chaînes vide");
            }

            return new OfExpr(quantifier, number, set);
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
