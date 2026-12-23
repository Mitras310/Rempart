using System.Buffers.Binary;
using System.Text;

namespace Rempart.Core.Engine;

/// <summary>
/// Données glissées dans la zone de signature d'un programme. Windows ne compte pas cette zone dans la signature : on peut y ajouter un
/// script ou un virus entier sans la casser (faille CVE-2013-3900, utilisée par ZLoader avec des fichiers de Microsoft).
/// </summary>
public sealed record HiddenPayload(HiddenKind Kind, int Size)
{
    private const int MaxZone = 16 * 1024 * 1024;

    private static readonly byte[][] ScriptMarks =
        new[] { "<scr{~}ipt", "<hta:appl{~}ication", "wscript.sh{~}ell", "createobj{~}ect(", "powersh{~}ell", "vbscr{~}ipt" }
            .Select(m => m.Replace("{~}", "")).SelectMany(m => new[] { Encoding.ASCII.GetBytes(m), Encoding.Unicode.GetBytes(m) }).ToArray();

    /// <summary>Cherche des données étrangères dans la zone de signature (null : rien, ou pas un programme signé).</summary>
    public static HiddenPayload? Find(string path)
    {
        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096);
            return Find(file);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public static HiddenPayload? Find(Stream file)
    {
        Span<byte> head = stackalloc byte[0x40];
        if (file.Length < 0x200 || ReadAt(file, 0, head) < 0x40 || head[0] != 'M' || head[1] != 'Z')
        {
            return null;
        }

        int pe = BinaryPrimitives.ReadInt32LittleEndian(head[0x3C..]);
        Span<byte> optional = stackalloc byte[0x18 + 112 + 40];
        if (pe < 0x40 || pe > file.Length - optional.Length || ReadAt(file, pe, optional) < optional.Length)
        {
            return null;
        }

        int directories = BinaryPrimitives.ReadUInt16LittleEndian(optional[0x18..]) == 0x20B ? 0x18 + 112 : 0x18 + 96;
        long start = BinaryPrimitives.ReadUInt32LittleEndian(optional[(directories + 32)..]);
        long size = BinaryPrimitives.ReadUInt32LittleEndian(optional[(directories + 36)..]);
        if (start == 0 || size < 16 || size > MaxZone || start + size > file.Length)
        {
            return null;
        }

        byte[] zone = new byte[size];
        if (ReadAt(file, start, zone) < size)
        {
            return null;
        }

        // Chaque certificat : longueur (4), version (2), type (2), puis la signature elle-même, dont la vraie longueur est écrite au début.
        int offset = 0, extra = 0;
        var rest = new List<ArraySegment<byte>>();
        while (offset + 8 < zone.Length)
        {
            int length = BinaryPrimitives.ReadInt32LittleEndian(zone.AsSpan(offset));
            if (length < 8 || length > zone.Length - offset)
            {
                length = zone.Length - offset;
            }

            int used = 8 + DerLength(zone.AsSpan(offset + 8, length - 8));
            if (used < length)
            {
                rest.Add(new ArraySegment<byte>(zone, offset + used, length - used));
            }

            offset += (length + 7) & ~7;
        }

        foreach (var part in rest)
        {
            int filled = part.AsSpan().LastIndexOfAnyExcept((byte)0) + 1;
            if (filled <= 16)
            {
                continue; // remplissage normal
            }

            extra += filled;
            if (HoldsProgram(part.AsSpan(0, filled)))
            {
                return new HiddenPayload(HiddenKind.Program, filled);
            }

            string text = Encoding.Latin1.GetString(part.AsSpan(0, filled)).ToLowerInvariant();
            byte[] lower = Encoding.Latin1.GetBytes(text);
            if (ScriptMarks.Any(m => lower.AsSpan().IndexOf(m) >= 0))
            {
                return new HiddenPayload(HiddenKind.Script, filled);
            }
        }

        return extra >= 1024 ? new HiddenPayload(HiddenKind.Data, extra) : null;
    }

    private static bool HoldsProgram(ReadOnlySpan<byte> data)
    {
        for (int from = 0; from < data.Length - 0x100;)
        {
            int at = data[from..].IndexOf("MZ"u8);
            if (at < 0 || (at += from) > data.Length - 0x100)
            {
                return false;
            }

            int pe = BinaryPrimitives.ReadInt32LittleEndian(data[(at + 0x3C)..]);
            if (pe is >= 0x40 and < 0x1000 && at + pe + 4 <= data.Length && data.Slice(at + pe, 4).SequenceEqual("PE\0\0"u8))
            {
                return true;
            }

            from = at + 2;
        }

        return false;
    }

    /// <summary>Longueur totale d'un bloc ASN.1 (0 si ce n'en est pas un).</summary>
    private static int DerLength(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2 || data[0] != 0x30)
        {
            return 0;
        }

        int first = data[1];
        if (first < 0x80)
        {
            return 2 + first;
        }

        int count = first & 0x7F;
        if (count is < 1 or > 4 || data.Length < 2 + count)
        {
            return 0;
        }

        long length = 0;
        foreach (byte b in data.Slice(2, count))
        {
            length = length << 8 | b;
        }

        return (int)Math.Min(data.Length, 2 + count + length);
    }

    private static int ReadAt(Stream file, long position, Span<byte> buffer)
    {
        file.Position = position;
        return file.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
    }
}

public enum HiddenKind
{
    /// <summary>Données quelconques : des éditeurs honnêtes y rangent un numéro de téléchargement.</summary>
    Data,
    Script,
    Program
}
