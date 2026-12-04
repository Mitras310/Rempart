using Rempart.Core.Models;

namespace Rempart.Core.Engine.Yara;

/// <summary>Règle YARA chargée (sous-ensemble du langage pris en charge par Rempart).</summary>
public sealed class YaraRule
{
    public string Name { get; init; } = "";
    public string SourceFile { get; init; } = "";
    public bool IsPrivate { get; init; }
    public Dictionary<string, string> Meta { get; } = new(StringComparer.OrdinalIgnoreCase);
    public List<YaraString> Strings { get; } = new();
    public YaraExpr Condition { get; set; } = new ConstExpr(0);
    public int Score { get; set; }
    public string Description { get; set; } = "";
    public ThreatCategory Category { get; set; } = ThreatCategory.Trojan;
    public int Index { get; set; }
    public HashSet<string> RuleRefs { get; } = new(StringComparer.Ordinal);
}

/// <summary>Chaîne d'une règle : texte (ascii/wide/nocase/fullword) ou hexadécimale (masques, sauts, alternatives).</summary>
public sealed class YaraString
{
    public string Id { get; init; } = "";
    public int GlobalIndex { get; set; }
    public bool IsHex { get; init; }
    public byte[] Text { get; init; } = Array.Empty<byte>();
    public bool Ascii { get; init; }
    public bool Wide { get; init; }
    public bool NoCase { get; init; }
    public bool Fullword { get; init; }
    public List<HexVariant> HexVariants { get; } = new();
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
    public List<(int Min, int Max)> Jumps { get; } = new();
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
        int count = ctx.Counts[_string];
        if (count == 0)
        {
            return 0;
        }

        if (_at is null && _from is null)
        {
            return 1;
        }

        var offsets = ctx.Offsets[_string];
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

    public override long Eval(YaraScanContext ctx) => ctx.Counts[_string];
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
        long n = _nth.Eval(ctx);
        int count = Math.Min(ctx.Counts[_string], YaraScanContext.MaxOffsets);
        if (!Defined(n) || n < 1 || n > count)
        {
            return YaraScanContext.Undefined;
        }

        return ctx.Offsets[_string][n - 1];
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
