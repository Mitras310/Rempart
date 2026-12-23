using Rempart.Core.Models;

namespace Rempart.Core.Engine.Yara;

/// <summary>Règle YARA chargée (sous-ensemble du langage pris en charge par Rempart).</summary>
public sealed class YaraRule
{
    public string Name { get; init; } = "";
    public string SourceFile { get; init; } = "";
    public bool IsPrivate { get; init; }

    /// <summary>Auteur, date, liens, note, description… : lu au chargement seulement, puis oublié (<see cref="Compact"/>).</summary>
    public Dictionary<string, string> Meta { get; private set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<YaraString> Strings { get; } = new();
    public YaraExpr Condition { get; set; } = new ConstExpr(0);
    public int Score { get; set; }
    public string Description { get; set; } = "";
    public ThreatCategory Category { get; set; } = ThreatCategory.Trojan;
    public int Index { get; set; }
    public HashSet<string> RuleRefs { get; private set; } = new(StringComparer.Ordinal);

    private static readonly Dictionary<string, string> NoMeta = new();
    private static readonly HashSet<string> NoRefs = new();

    /// <summary>
    /// Règle prête : oublie ce qui n'a servi qu'à la préparer. Le service et les Sentinelles gardent chacun des milliers de règles :
    /// ces textes pesaient autant que tout le reste (mesuré le 23/12). Rien de ce qui sert à reconnaître un fichier n'est touché.
    /// </summary>
    internal void Compact(CompactPool pool)
    {
        Meta = NoMeta;
        RuleRefs = NoRefs;
        Strings.TrimExcess();
        foreach (var s in Strings)
        {
            s.Compact(pool);
        }
    }
}

/// <summary>Petits contenus identiques (« $s1 », masques entièrement définis) : gardés en un seul exemplaire.</summary>
internal sealed class CompactPool
{
    private readonly Dictionary<string, string> _ids = new(StringComparer.Ordinal);
    private readonly Dictionary<int, byte[]> _full = new();

    public string Id(string id) => _ids.TryGetValue(id, out var known) ? known : _ids[id] = id;

    /// <summary>Masque sans joker : le même pour toutes les suites de cette longueur.</summary>
    public byte[] Mask(byte[] mask)
    {
        if (mask.AsSpan().ContainsAnyExcept((byte)0xFF))
        {
            return mask;
        }

        return _full.TryGetValue(mask.Length, out var known) ? known : _full[mask.Length] = mask;
    }
}

/// <summary>Chaîne d'une règle : texte (ascii/wide/nocase/fullword) ou hexadécimale (masques, sauts, alternatives).</summary>
public sealed class YaraString
{
    public string Id { get; private set; } = "";
    public int GlobalIndex { get; set; }
    public bool IsHex { get; init; }
    public byte[] Text { get; init; } = Array.Empty<byte>();
    public bool Ascii { get; init; }
    public bool Wide { get; init; }
    public bool NoCase { get; init; }
    public bool Fullword { get; init; }
    public List<HexVariant> HexVariants { get; private set; } = new();

    /// <summary>Chaîne écrite en expression régulière : l'expression compilée et ses atomes (textes fixes obligatoires).</summary>
    public YaraPattern? Regex { get; init; }
    public List<byte[]> RegexAtoms { get; private set; } = new();
    public int RegexMaxLength { get; init; } = YaraRegex.Span;

    /// <summary>Texte de 1 ou 2 octets (« MZ ») : trop court pour l'automate, cherché directement quand sa règle est examinée.</summary>
    public bool Short => !IsHex && Regex is null && Text.Length is > 0 and < 3;

    private static readonly List<HexVariant> NoVariants = new();
    private static readonly List<byte[]> NoAtoms = new();

    public YaraString()
    {
    }

    public YaraString(string id, List<byte[]>? regexAtoms = null)
    {
        Id = id;
        RegexAtoms = regexAtoms ?? RegexAtoms;
    }

    /// <summary>Les atomes sont prêts : ils portent les suites hexadécimales et les textes dont la recherche a besoin.</summary>
    internal void Compact(CompactPool pool)
    {
        Id = pool.Id(Id);
        foreach (var variant in HexVariants)
        {
            variant.Compact(pool);
        }

        HexVariants = NoVariants;
        RegexAtoms = NoAtoms;
    }
}

public sealed class HexSegment
{
    public byte[] Values = Array.Empty<byte>();
    public byte[] Masks = Array.Empty<byte>();
    public int Length => Values.Length;
}

/// <summary>Suite de segments séparés par des sauts [min-max].</summary>
public sealed class HexVariant
{
    public List<HexSegment> Segments { get; } = new();
    public List<(int Min, int Max)> Jumps { get; private set; } = new();

    private static readonly List<(int Min, int Max)> NoJumps = new();

    internal void Compact(CompactPool pool)
    {
        Segments.TrimExcess();
        if (Jumps.Count == 0)
        {
            Jumps = NoJumps;
        }
        else
        {
            Jumps.TrimExcess();
        }

        foreach (var segment in Segments)
        {
            segment.Masks = pool.Mask(segment.Masks);
        }
    }
}

/// <summary>Résultats de la recherche des chaînes pour un contenu analysé.</summary>
public sealed class YaraScanContext
{
    public const int MaxOffsets = 16;
    public const long Undefined = long.MinValue;

    public required int[] Counts;
    public required long[][] Offsets;
    public required byte[] Data;
    public int DataLength;
    public long FileSize;
    public Func<long, int, byte[]?>? ReadAt;
    public required bool?[] RuleResults;
    public required IReadOnlyList<YaraRule> Rules;
    public required Dictionary<string, int> RuleIndex;

    /// <summary>Variables externes « à la THOR » : nom, chemin complet et extension (avec le point) du fichier analysé.</summary>
    public string FileName = "";
    public string FilePath = "";
    public string Extension = "";

    /// <summary>Chaîne en cours dans une boucle « for … of … : ( $ … ) » (-1 hors boucle).</summary>
    public int CurrentString = -1;

    /// <summary>Variables des boucles « for … i in (a..b) : ( … ) ».</summary>
    public long[]? Vars;

    private YaraPe? _pe;

    /// <summary>Structure du programme Windows analysé (module « pe »), lue à la première règle qui la demande.</summary>
    public YaraPe Pe => _pe ??= YaraPe.Parse(Data, DataLength, FileSize, ReadAt);

    /// <summary>Index réel d'une chaîne : -1 désigne la chaîne en cours d'une boucle (« $ », « # », « @ »).</summary>
    public int Resolve(int stringIndex) => stringIndex >= 0 ? stringIndex : CurrentString;

    public void AddMatch(int stringIndex, long offset)
    {
        int c = Counts[stringIndex];
        if (c < MaxOffsets)
        {
            (Offsets[stringIndex] ??= new long[MaxOffsets])[c] = offset;
        }

        if (c < int.MaxValue)
        {
            Counts[stringIndex] = c + 1;
        }
    }

    public long ReadInteger(long offset, int size, bool signed, bool bigEndian)
    {
        if (offset < 0)
        {
            return Undefined;
        }

        Span<byte> bytes = stackalloc byte[4];
        if (offset + size <= DataLength)
        {
            Data.AsSpan((int)offset, size).CopyTo(bytes);
        }
        else if (ReadAt is not null && offset + size <= FileSize)
        {
            var external = ReadAt(offset, size);
            if (external is null || external.Length < size)
            {
                return Undefined;
            }

            external.AsSpan(0, size).CopyTo(bytes);
        }
        else
        {
            return Undefined;
        }

        ulong value = 0;
        for (int i = 0; i < size; i++)
        {
            int idx = bigEndian ? i : size - 1 - i;
            value = (value << 8) | bytes[idx];
        }

        if (!signed)
        {
            return (long)value;
        }

        return size switch
        {
            1 => (sbyte)value,
            2 => (short)value,
            _ => (int)value
        };
    }
}

// ------------------------------------------------------------------ Expressions de condition

public abstract class YaraExpr
{
    public abstract long Eval(YaraScanContext ctx);

    protected static bool Defined(long v) => v != YaraScanContext.Undefined;
}

/// <summary>Expression de texte (variables externes filename / filepath / extension, constantes "…").</summary>
public abstract class TextExpr : YaraExpr
{
    public abstract string? Text(YaraScanContext ctx);

    public override long Eval(YaraScanContext ctx) => YaraScanContext.Undefined;
}

public sealed class TextConstExpr : TextExpr
{
    private readonly string _value;

    public TextConstExpr(string value) => _value = value;

    public override string Text(YaraScanContext ctx) => _value;
}

public sealed class TextVarExpr : TextExpr
{
    private readonly string _name;

    public TextVarExpr(string name) => _name = name;

    public override string Text(YaraScanContext ctx) => _name switch
    {
        "filename" => ctx.FileName,
        "filepath" => ctx.FilePath,
        _ => ctx.Extension
    };
}

/// <summary>Comparaison de textes : ==, !=, contains, icontains, startswith, istartswith, endswith, iendswith, iequals, matches.</summary>
public sealed class TextCompareExpr : YaraExpr
{
    private readonly string _op;
    private readonly TextExpr _left;
    private readonly TextExpr? _right;
    private readonly System.Text.RegularExpressions.Regex? _regex;

    public TextCompareExpr(string op, TextExpr left, TextExpr right)
    {
        _op = op;
        _left = left;
        _right = right;
    }

    public TextCompareExpr(TextExpr left, System.Text.RegularExpressions.Regex regex)
    {
        _op = "matches";
        _left = left;
        _regex = regex;
    }

    public override long Eval(YaraScanContext ctx)
    {
        string? l = _left.Text(ctx);
        if (l is null)
        {
            return 0;
        }

        if (_regex is not null)
        {
            try
            {
                return _regex.IsMatch(l) ? 1 : 0;
            }
            catch (System.Text.RegularExpressions.RegexMatchTimeoutException)
            {
                return 0;
            }
        }

        string? r = _right!.Text(ctx);
        if (r is null)
        {
            return 0;
        }

        bool result = _op switch
        {
            "==" => string.Equals(l, r, StringComparison.Ordinal),
            "!=" => !string.Equals(l, r, StringComparison.Ordinal),
            "iequals" => string.Equals(l, r, StringComparison.OrdinalIgnoreCase),
            "contains" => l.Contains(r, StringComparison.Ordinal),
            "icontains" => l.Contains(r, StringComparison.OrdinalIgnoreCase),
            "startswith" => l.StartsWith(r, StringComparison.Ordinal),
            "istartswith" => l.StartsWith(r, StringComparison.OrdinalIgnoreCase),
            "endswith" => l.EndsWith(r, StringComparison.Ordinal),
            "iendswith" => l.EndsWith(r, StringComparison.OrdinalIgnoreCase),
            _ => false
        };
        return result ? 1 : 0;
    }
}

public sealed class ConstExpr : YaraExpr
{
    private readonly long _value;

    public ConstExpr(long value) => _value = value;

    public override long Eval(YaraScanContext ctx) => _value;
}

public sealed class FileSizeExpr : YaraExpr
{
    public override long Eval(YaraScanContext ctx) => ctx.FileSize;
}

public sealed class LogicalExpr : YaraExpr
{
    private readonly bool _and;
    private readonly YaraExpr _left;
    private readonly YaraExpr _right;

    public LogicalExpr(bool and, YaraExpr left, YaraExpr right)
    {
        _and = and;
        _left = left;
        _right = right;
    }

    public override long Eval(YaraScanContext ctx)
    {
        long l = _left.Eval(ctx);
        bool lt = Defined(l) && l != 0;
        if (_and && !lt)
        {
            return 0;
        }

        if (!_and && lt)
        {
            return 1;
        }

        long r = _right.Eval(ctx);
        return Defined(r) && r != 0 ? 1 : 0;
    }
}

public sealed class NotExpr : YaraExpr
{
    private readonly YaraExpr _inner;

    public NotExpr(YaraExpr inner) => _inner = inner;

    public override long Eval(YaraScanContext ctx)
    {
        long v = _inner.Eval(ctx);
        return !Defined(v) ? YaraScanContext.Undefined : v == 0 ? 1 : 0;
    }
}

public sealed class BinaryExpr : YaraExpr
{
    private readonly string _op;
    private readonly YaraExpr _left;
    private readonly YaraExpr _right;

    public BinaryExpr(string op, YaraExpr left, YaraExpr right)
    {
        _op = op;
        _left = left;
        _right = right;
    }

    public override long Eval(YaraScanContext ctx)
    {
        long l = _left.Eval(ctx);
        long r = _right.Eval(ctx);
        bool comparison = _op is "==" or "!=" or "<" or ">" or "<=" or ">=";
        if (!Defined(l) || !Defined(r))
        {
            return comparison ? 0 : YaraScanContext.Undefined;
        }

        return _op switch
        {
            "==" => l == r ? 1 : 0,
            "!=" => l != r ? 1 : 0,
            "<" => l < r ? 1 : 0,
            ">" => l > r ? 1 : 0,
            "<=" => l <= r ? 1 : 0,
            ">=" => l >= r ? 1 : 0,
            "+" => l + r,
            "-" => l - r,
            "*" => l * r,
            "\\" => r == 0 ? YaraScanContext.Undefined : l / r,
            "%" => r == 0 ? YaraScanContext.Undefined : l % r,
            "&" => l & r,
            "|" => l | r,
            "^" => l ^ r,
            "<<" => r is < 0 or > 63 ? 0 : l << (int)r,
            ">>" => r is < 0 or > 63 ? 0 : l >> (int)r,
            _ => YaraScanContext.Undefined
        };
    }
}

public sealed class UnaryExpr : YaraExpr
{
    private readonly string _op;
    private readonly YaraExpr _inner;

    public UnaryExpr(string op, YaraExpr inner)
    {
        _op = op;
        _inner = inner;
    }

    public override long Eval(YaraScanContext ctx)
    {
        long v = _inner.Eval(ctx);
        if (!Defined(v))
        {
            return v;
        }

        return _op == "-" ? -v : ~v;
    }
}

/// <summary>$a, $a at N, $a in (a..b).</summary>
public sealed class StringMatchExpr : YaraExpr
{
    private readonly int _string;
    private readonly YaraExpr? _at;
    private readonly YaraExpr? _from;
    private readonly YaraExpr? _to;

    public StringMatchExpr(int stringIndex, YaraExpr? at = null, YaraExpr? from = null, YaraExpr? to = null)
    {
        _string = stringIndex;
        _at = at;
        _from = from;
        _to = to;
    }

    public override long Eval(YaraScanContext ctx)
    {
        int s = ctx.Resolve(_string);
        if (s < 0)
        {
            return 0;
        }

        int count = ctx.Counts[s];
        if (count == 0)
        {
            return 0;
        }

        if (_at is null && _from is null)
        {
            return 1;
        }

        var offsets = ctx.Offsets[s];
        int known = Math.Min(count, YaraScanContext.MaxOffsets);
        if (_at is not null)
        {
            long at = _at.Eval(ctx);
            for (int i = 0; i < known; i++)
            {
                if (offsets[i] == at)
                {
                    return 1;
                }
            }

            return 0;
        }

        long from = _from!.Eval(ctx);
        long to = _to!.Eval(ctx);
        if (!Defined(from) || !Defined(to))
        {
            return 0;
        }

        for (int i = 0; i < known; i++)
        {
            if (offsets[i] >= from && offsets[i] <= to)
            {
                return 1;
            }
        }

        return 0;
    }
}

public sealed class StringCountExpr : YaraExpr
{
    private readonly int _string;

    public StringCountExpr(int stringIndex) => _string = stringIndex;

    public override long Eval(YaraScanContext ctx) => ctx.Resolve(_string) is var s and >= 0 ? ctx.Counts[s] : YaraScanContext.Undefined;
}

public sealed class StringOffsetExpr : YaraExpr
{
    private readonly int _string;
    private readonly YaraExpr _nth;

    public StringOffsetExpr(int stringIndex, YaraExpr nth)
    {
        _string = stringIndex;
        _nth = nth;
    }

    public override long Eval(YaraScanContext ctx)
    {
        int s = ctx.Resolve(_string);
        long n = _nth.Eval(ctx);
        if (s < 0)
        {
            return YaraScanContext.Undefined;
        }

        int count = Math.Min(ctx.Counts[s], YaraScanContext.MaxOffsets);
        if (!Defined(n) || n < 1 || n > count)
        {
            return YaraScanContext.Undefined;
        }

        return ctx.Offsets[s][n - 1];
    }
}

public enum Quantifier
{
    Any,
    All,
    None,
    Number,
    Percent
}

/// <summary>« N of them », « any of ($a*) », « all of them », « 50% of ($s*) »…</summary>
public sealed class OfExpr : YaraExpr
{
    private readonly Quantifier _quantifier;
    private readonly YaraExpr? _number;
    private readonly int[] _strings;

    public OfExpr(Quantifier quantifier, YaraExpr? number, int[] strings)
    {
        _quantifier = quantifier;
        _number = number;
        _strings = strings;
    }

    public override long Eval(YaraScanContext ctx)
    {
        int matched = 0;
        foreach (int s in _strings)
        {
            if (ctx.Counts[s] > 0)
            {
                matched++;
            }
        }

        switch (_quantifier)
        {
            case Quantifier.Any:
                return matched > 0 ? 1 : 0;
            case Quantifier.All:
                return matched == _strings.Length && _strings.Length > 0 ? 1 : 0;
            case Quantifier.None:
                return matched == 0 ? 1 : 0;
            case Quantifier.Number:
            {
                long n = _number!.Eval(ctx);
                return Defined(n) && matched >= n ? 1 : 0;
            }

            default:
            {
                long p = _number!.Eval(ctx);
                return Defined(p) && matched * 100L >= p * _strings.Length ? 1 : 0;
            }
        }
    }
}

/// <summary>Décompte commun aux quantificateurs : any, all, none, N, N%.</summary>
internal static class QuantifierRule
{
    /// <summary>Vrai, faux, ou null s'il faut encore évaluer des éléments.</summary>
    public static bool? Early(Quantifier q, long need, int matched, int failed, int total)
    {
        switch (q)
        {
            case Quantifier.Any:
                return matched > 0 ? true : failed == total ? false : null;
            case Quantifier.All:
                return failed > 0 ? false : matched == total ? total > 0 : null;
            case Quantifier.None:
                return matched > 0 ? false : failed == total ? true : null;
            case Quantifier.Number:
                return matched >= need ? true : matched + (total - matched - failed) < need ? false : null;
            default:
                return matched * 100L >= need * total && matched + failed == total ? true : null;
        }
    }

    public static bool Final(Quantifier q, long need, int matched, int total) => q switch
    {
        Quantifier.Any => matched > 0,
        Quantifier.All => matched == total && total > 0,
        Quantifier.None => matched == 0,
        Quantifier.Number => matched >= need,
        _ => matched * 100L >= need * total
    };
}

/// <summary>« for any of ($a*) : ( $ at 0 ) » : le corps est évalué pour chaque chaîne de l'ensemble.</summary>
public sealed class ForOfExpr : YaraExpr
{
    private readonly Quantifier _quantifier;
    private readonly YaraExpr? _number;
    private readonly int[] _strings;
    private readonly YaraExpr _body;

    public ForOfExpr(Quantifier quantifier, YaraExpr? number, int[] strings, YaraExpr body)
    {
        _quantifier = quantifier;
        _number = number;
        _strings = strings;
        _body = body;
    }

    public override long Eval(YaraScanContext ctx)
    {
        long need = _number?.Eval(ctx) ?? 0;
        if (_number is not null && !Defined(need))
        {
            return 0;
        }

        int saved = ctx.CurrentString, matched = 0, failed = 0;
        try
        {
            foreach (int s in _strings)
            {
                ctx.CurrentString = s;
                long v = _body.Eval(ctx);
                if (Defined(v) && v != 0)
                {
                    matched++;
                }
                else
                {
                    failed++;
                }

                if (QuantifierRule.Early(_quantifier, need, matched, failed, _strings.Length) is bool done)
                {
                    return done ? 1 : 0;
                }
            }
        }
        finally
        {
            ctx.CurrentString = saved;
        }

        return QuantifierRule.Final(_quantifier, need, matched, _strings.Length) ? 1 : 0;
    }
}

/// <summary>« for any i in (1..#a) : ( uint8(@a[i] + 4) == 0x90 ) » ou « for all x in (0, 4, 8) : ( … ) ».</summary>
public sealed class ForInExpr : YaraExpr
{
    /// <summary>Au-delà, les éléments restants comptent comme faux (une règle ne doit jamais bloquer l'analyse).</summary>
    public const int MaxIterations = 100_000;

    private readonly Quantifier _quantifier;
    private readonly YaraExpr? _number;
    private readonly int _slot;
    private readonly YaraExpr? _from;
    private readonly YaraExpr? _to;
    private readonly YaraExpr[]? _values;
    private readonly YaraExpr _body;

    public ForInExpr(Quantifier quantifier, YaraExpr? number, int slot, YaraExpr? from, YaraExpr? to, YaraExpr[]? values, YaraExpr body)
    {
        _quantifier = quantifier;
        _number = number;
        _slot = slot;
        _from = from;
        _to = to;
        _values = values;
        _body = body;
    }

    public override long Eval(YaraScanContext ctx)
    {
        long need = _number?.Eval(ctx) ?? 0;
        if (_number is not null && !Defined(need))
        {
            return 0;
        }

        long first, last;
        if (_values is null)
        {
            first = _from!.Eval(ctx);
            last = _to!.Eval(ctx);
            if (!Defined(first) || !Defined(last))
            {
                return 0;
            }
        }
        else
        {
            first = 0;
            last = _values.Length - 1;
        }

        long span = last - first + 1;
        if (span <= 0)
        {
            return QuantifierRule.Final(_quantifier, need, 0, 0) ? 1 : 0;
        }

        int total = (int)Math.Min(span, int.MaxValue);
        int evaluated = (int)Math.Min(span, MaxIterations);
        ctx.Vars ??= new long[YaraParser.MaxLoopVariables];
        long saved = ctx.Vars[_slot];
        int matched = 0, failed = 0;
        try
        {
            for (int i = 0; i < evaluated; i++)
            {
                long value = _values is null ? first + i : _values[i].Eval(ctx);
                ctx.Vars[_slot] = value;
                long v = Defined(value) ? _body.Eval(ctx) : 0;
                if (Defined(v) && v != 0)
                {
                    matched++;
                }
                else
                {
                    failed++;
                }

                if (QuantifierRule.Early(_quantifier, need, matched, failed, total) is bool done)
                {
                    return done ? 1 : 0;
                }
            }
        }
        finally
        {
            ctx.Vars[_slot] = saved;
        }

        return QuantifierRule.Final(_quantifier, need, matched, total) ? 1 : 0;
    }
}

/// <summary>Variable d'une boucle « for … in ».</summary>
public sealed class LoopVarExpr : YaraExpr
{
    private readonly int _slot;

    public LoopVarExpr(int slot) => _slot = slot;

    public override long Eval(YaraScanContext ctx) => ctx.Vars is { } vars ? vars[_slot] : YaraScanContext.Undefined;
}

public sealed class ReadIntExpr : YaraExpr
{
    private readonly int _size;
    private readonly bool _signed;
    private readonly bool _bigEndian;
    private readonly YaraExpr _offset;

    public ReadIntExpr(int size, bool signed, bool bigEndian, YaraExpr offset)
    {
        _size = size;
        _signed = signed;
        _bigEndian = bigEndian;
        _offset = offset;
    }

    public override long Eval(YaraScanContext ctx)
    {
        long offset = _offset.Eval(ctx);
        return Defined(offset) ? ctx.ReadInteger(offset, _size, _signed, _bigEndian) : YaraScanContext.Undefined;
    }
}

/// <summary>Référence à une autre règle (souvent une règle privée « is_pe »…).</summary>
public sealed class RuleRefExpr : YaraExpr
{
    private readonly string _name;

    public RuleRefExpr(string name) => _name = name;

    public override long Eval(YaraScanContext ctx)
    {
        if (!ctx.RuleIndex.TryGetValue(_name, out int index))
        {
            return 0;
        }

        return YaraEngine.EvaluateRule(ctx, index) ? 1 : 0;
    }
}
