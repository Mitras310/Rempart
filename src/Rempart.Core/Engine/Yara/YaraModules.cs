using System.Security.Cryptography;

namespace Rempart.Core.Engine.Yara;

// ------------------------------------------------------------------ Module « pe »

/// <summary>Valeur entière du module pe (non définie si le contenu n'est pas un programme Windows, sauf pe.is_pe).</summary>
public sealed class PeIntExpr : YaraExpr
{
    private readonly Func<YaraPe, long> _get;
    private readonly bool _zeroWhenNotPe;

    public PeIntExpr(Func<YaraPe, long> get, bool zeroWhenNotPe = false)
    {
        _get = get;
        _zeroWhenNotPe = zeroWhenNotPe;
    }

    public override long Eval(YaraScanContext ctx)
    {
        var pe = ctx.Pe;
        return pe.IsPe ? _get(pe) : _zeroWhenNotPe ? 0 : YaraScanContext.Undefined;
    }
}

/// <summary>Texte du module pe (nom de DLL, chemin PDB, imphash, informations de version…).</summary>
public sealed class PeTextExpr : TextExpr
{
    private readonly Func<YaraPe, string?> _get;

    public PeTextExpr(Func<YaraPe, string?> get) => _get = get;

    public override string? Text(YaraScanContext ctx) => ctx.Pe is { IsPe: true } pe ? _get(pe) : null;
}

/// <summary>pe.imports("dll") (nombre de fonctions), pe.imports("dll", "fonction") ou pe.imports("dll", ordinal).</summary>
public sealed class PeImportsExpr : YaraExpr
{
    private readonly string _dll;
    private readonly string? _function;
    private readonly int _ordinal;

    public PeImportsExpr(string dll, string? function, int ordinal)
    {
        _dll = dll;
        _function = function;
        _ordinal = ordinal;
    }

    public override long Eval(YaraScanContext ctx) => ctx.Pe is { IsPe: true } pe ? pe.ImportCount(_dll, _function, _ordinal) : YaraScanContext.Undefined;
}

/// <summary>pe.exports("nom") ou pe.exports(ordinal).</summary>
public sealed class PeExportsExpr : YaraExpr
{
    private readonly string? _name;
    private readonly YaraExpr? _ordinal;

    public PeExportsExpr(string? name, YaraExpr? ordinal)
    {
        _name = name;
        _ordinal = ordinal;
    }

    public override long Eval(YaraScanContext ctx)
    {
        if (ctx.Pe is not { IsPe: true } pe)
        {
            return YaraScanContext.Undefined;
        }

        long ordinal = _ordinal?.Eval(ctx) ?? -1;
        return pe.HasExport(_name, ordinal) ? 1 : 0;
    }
}

/// <summary>pe.sections[i].virtual_address, .virtual_size, .raw_data_offset, .raw_data_size, .characteristics.</summary>
public sealed class PeSectionIntExpr : YaraExpr
{
    private readonly YaraExpr _index;
    private readonly Func<YaraPe.Section, long> _field;

    public PeSectionIntExpr(YaraExpr index, Func<YaraPe.Section, long> field)
    {
        _index = index;
        _field = field;
    }

    public override long Eval(YaraScanContext ctx)
    {
        long i = _index.Eval(ctx);
        return ctx.Pe is { IsPe: true } pe && i >= 0 && i < pe.Sections.Count ? _field(pe.Sections[(int)i]) : YaraScanContext.Undefined;
    }
}

/// <summary>pe.sections[i].name.</summary>
public sealed class PeSectionNameExpr : TextExpr
{
    private readonly YaraExpr _index;

    public PeSectionNameExpr(YaraExpr index) => _index = index;

    public override string? Text(YaraScanContext ctx)
    {
        long i = _index.Eval(ctx);
        return ctx.Pe is { IsPe: true } pe && i >= 0 && i < pe.Sections.Count ? pe.Sections[(int)i].Name : null;
    }
}

/// <summary>pe.rva_to_offset(adresse).</summary>
public sealed class PeRvaExpr : YaraExpr
{
    private readonly YaraExpr _rva;

    public PeRvaExpr(YaraExpr rva) => _rva = rva;

    public override long Eval(YaraScanContext ctx)
    {
        long rva = _rva.Eval(ctx);
        if (ctx.Pe is not { IsPe: true } pe || !Defined(rva))
        {
            return YaraScanContext.Undefined;
        }

        long offset = pe.RvaToOffset(rva);
        return offset >= 0 ? offset : YaraScanContext.Undefined;
    }
}

/// <summary>pe.section_index(".text").</summary>
public sealed class PeSectionIndexExpr : YaraExpr
{
    private readonly string _name;

    public PeSectionIndexExpr(string name) => _name = name;

    public override long Eval(YaraScanContext ctx)
    {
        if (ctx.Pe is not { IsPe: true } pe)
        {
            return YaraScanContext.Undefined;
        }

        int i = pe.Sections.FindIndex(s => s.Name == _name);
        return i >= 0 ? i : YaraScanContext.Undefined;
    }
}

/// <summary>Champ entier d'un élément de liste du module pe : pe.resources[i].offset, pe.signatures[i].not_after…</summary>
public sealed class PeListIntExpr<T> : YaraExpr
{
    private readonly Func<YaraPe, IReadOnlyList<T>> _list;
    private readonly YaraExpr _index;
    private readonly Func<T, long> _field;

    public PeListIntExpr(Func<YaraPe, IReadOnlyList<T>> list, YaraExpr index, Func<T, long> field)
    {
        _list = list;
        _index = index;
        _field = field;
    }

    public override long Eval(YaraScanContext ctx)
    {
        if (ctx.Pe is not { IsPe: true } pe)
        {
            return YaraScanContext.Undefined;
        }

        var list = _list(pe);
        long i = _index.Eval(ctx);
        return i >= 0 && i < list.Count ? _field(list[(int)i]) : YaraScanContext.Undefined;
    }
}

/// <summary>Champ texte d'un élément de liste du module pe : pe.signatures[i].subject, pe.resources[i].name_string…</summary>
public sealed class PeListTextExpr<T> : TextExpr
{
    private readonly Func<YaraPe, IReadOnlyList<T>> _list;
    private readonly YaraExpr _index;
    private readonly Func<T, string?> _field;

    public PeListTextExpr(Func<YaraPe, IReadOnlyList<T>> list, YaraExpr index, Func<T, string?> field)
    {
        _list = list;
        _index = index;
        _field = field;
    }

    public override string? Text(YaraScanContext ctx)
    {
        if (ctx.Pe is not { IsPe: true } pe)
        {
            return null;
        }

        var list = _list(pe);
        long i = _index.Eval(ctx);
        return i >= 0 && i < list.Count ? _field(list[(int)i]) : null;
    }
}

/// <summary>pe.rich_signature.toolid(outil[, version]) et pe.rich_signature.version(version[, outil]) : nombre d'utilisations.</summary>
public sealed class PeRichExpr : YaraExpr
{
    private readonly YaraExpr _tool;
    private readonly YaraExpr? _version;
    private readonly bool _versionFirst;

    public PeRichExpr(YaraExpr first, YaraExpr? second, bool versionFirst)
    {
        _versionFirst = versionFirst;
        _tool = first;
        _version = second;
    }

    public override long Eval(YaraScanContext ctx)
    {
        if (ctx.Pe is not { IsPe: true, RichClearData: not null } pe)
        {
            return YaraScanContext.Undefined;
        }

        long a = _tool.Eval(ctx);
        long b = _version?.Eval(ctx) ?? -1;
        if (!Defined(a) || !Defined(b))
        {
            return YaraScanContext.Undefined;
        }

        return _versionFirst ? pe.RichToolCount(b, a) : pe.RichToolCount(a, b);
    }
}

// ------------------------------------------------------------------ Module « hash »

/// <summary>hash.md5(texte), hash.sha1(texte), hash.sha256(texte), hash.crc32(texte) : empreinte d'un texte (octets bruts).</summary>
public sealed class HashOfTextExpr : TextExpr
{
    private readonly string _algorithm;
    private readonly TextExpr _text;

    public HashOfTextExpr(string algorithm, TextExpr text)
    {
        _algorithm = algorithm;
        _text = text;
    }

    public override string? Text(YaraScanContext ctx)
    {
        string? s = _text.Text(ctx);
        if (s is null)
        {
            return null;
        }

        byte[] bytes = System.Text.Encoding.Latin1.GetBytes(s);
        byte[] digest = _algorithm switch
        {
            "md5" => MD5.HashData(bytes),
            "sha1" => SHA1.HashData(bytes),
            _ => SHA256.HashData(bytes)
        };
        return Convert.ToHexString(digest).ToLowerInvariant();
    }
}

/// <summary>hash.md5(offset, taille), hash.sha1, hash.sha256 : empreinte d'une partie du contenu, en hexadécimal minuscule.</summary>
public sealed class HashTextExpr : TextExpr
{
    private readonly string _algorithm;
    private readonly YaraExpr _offset;
    private readonly YaraExpr _size;

    public HashTextExpr(string algorithm, YaraExpr offset, YaraExpr size)
    {
        _algorithm = algorithm;
        _offset = offset;
        _size = size;
    }

    public override string? Text(YaraScanContext ctx)
    {
        long offset = _offset.Eval(ctx), size = _size.Eval(ctx);
        if (!Defined(offset) || !Defined(size) || offset < 0 || size < 0 || offset + size > ctx.DataLength)
        {
            return null; // hors des octets en mémoire : non défini (jamais de fausse correspondance)
        }

        var span = new ReadOnlySpan<byte>(ctx.Data, (int)offset, (int)size);
        byte[] digest = _algorithm switch
        {
            "md5" => MD5.HashData(span),
            "sha1" => SHA1.HashData(span),
            _ => SHA256.HashData(span)
        };
        return Convert.ToHexString(digest).ToLowerInvariant();
    }
}

/// <summary>hash.crc32(offset, taille).</summary>
public sealed class HashCrcExpr : YaraExpr
{
    private readonly YaraExpr _offset;
    private readonly YaraExpr _size;

    public HashCrcExpr(YaraExpr offset, YaraExpr size)
    {
        _offset = offset;
        _size = size;
    }

    public override long Eval(YaraScanContext ctx)
    {
        long offset = _offset.Eval(ctx), size = _size.Eval(ctx);
        if (!Defined(offset) || !Defined(size) || offset < 0 || size < 0 || offset + size > ctx.DataLength)
        {
            return YaraScanContext.Undefined;
        }

        uint crc = 0xFFFFFFFF;
        foreach (byte b in new ReadOnlySpan<byte>(ctx.Data, (int)offset, (int)size))
        {
            crc = Table[(crc ^ b) & 0xFF] ^ (crc >> 8);
        }

        return ~crc;
    }

    private static readonly uint[] Table = Enumerable.Range(0, 256).Select(n =>
    {
        uint c = (uint)n;
        for (int k = 0; k < 8; k++)
        {
            c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1;
        }

        return c;
    }).ToArray();
}
