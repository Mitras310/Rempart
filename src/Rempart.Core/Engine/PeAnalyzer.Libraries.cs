using System.Buffers.Binary;
using System.Text;

namespace Rempart.Core.Engine;

public static partial class PeAnalyzer
{
    /// <summary>Bibliothèques qu'un programme demande dès son démarrage (table des importations, normale et différée).</summary>
    public static HashSet<string> Libraries(Stream stream)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (Directories(stream) is not { } found)
        {
            return names;
        }

        var (info, dir) = found;
        foreach (var (index, size, nameAt) in new[] { (1, 20, 12), (13, 32, 4) })
        {
            long table = dir(index).Rva == 0 ? -1 : RvaToOffset(info, dir(index).Rva);
            byte[] row = new byte[size];
            for (int i = 0; table >= 0 && i < MaxImportDlls && ReadAt(stream, table + (long)i * size, row) == size; i++)
            {
                uint rva = BinaryPrimitives.ReadUInt32LittleEndian(row.AsSpan(nameAt));
                if (rva == 0 || ReadAsciiAtRva(stream, info, rva, 128) is not { Length: > 0 } name)
                {
                    break;
                }

                names.Add(name);
            }
        }

        return names;
    }

    /// <summary>
    /// Fonctions offertes par une bibliothèque, et combien sont « vides » : elles rendent aussitôt la main, tournent en rond, ou
    /// mènent toutes au même endroit. Une vraie bibliothèque a des fonctions qui font quelque chose ; une bibliothèque piégée n'en a
    /// que les noms, pour que le programme honnête accepte de la charger.
    /// </summary>
    public static (int Total, int Hollow, int Forwarded) Exports(Stream stream)
    {
        if (Directories(stream) is not { } found)
        {
            return default;
        }

        var (info, dir) = found;
        var (exportRva, exportSize) = dir(0);
        long at = exportRva == 0 ? -1 : RvaToOffset(info, exportRva);
        byte[] head = new byte[40];
        if (at < 0 || ReadAt(stream, at, head) != 40)
        {
            return default;
        }

        int count = (int)Math.Min(4096, BinaryPrimitives.ReadUInt32LittleEndian(head.AsSpan(20)));
        long table = RvaToOffset(info, BinaryPrimitives.ReadUInt32LittleEndian(head.AsSpan(28)));
        byte[] addresses = new byte[count * 4];
        if (count == 0 || table < 0 || ReadAt(stream, table, addresses) != addresses.Length)
        {
            return default;
        }

        var targets = new Dictionary<uint, int>();
        int total = 0, forwarded = 0;
        for (int i = 0; i < count; i++)
        {
            uint rva = BinaryPrimitives.ReadUInt32LittleEndian(addresses.AsSpan(i * 4));
            if (rva == 0)
            {
                continue;
            }

            total++;
            if (rva >= exportRva && rva < exportRva + exportSize)
            {
                forwarded++;
            }
            else
            {
                targets[rva] = targets.GetValueOrDefault(rva) + 1;
            }
        }

        // Au-delà de 200 fonctions différentes, un échantillon régulier suffit.
        int step = Math.Max(1, targets.Count / 200), hollow = 0, looked = 0, order = 0;
        foreach (var (rva, uses) in targets)
        {
            if (order++ % step == 0)
            {
                looked += uses;
                hollow += uses >= 3 && uses * 2 >= total || IsHollow(stream, info, rva) ? uses : 0;
            }
        }

        return (total, looked == 0 ? 0 : (int)((long)hollow * (total - forwarded) / looked), forwarded);
    }

    private static bool IsHollow(Stream stream, PeInfo info, uint rva)
    {
        Span<byte> code = stackalloc byte[12];
        for (int hop = 0; hop < 3; hop++)
        {
            long at = RvaToOffset(info, rva);
            if (at < 0 || ReadAt(stream, at, code) != code.Length || !info.Sections.Any(s => s.IsExecutable && rva >= s.VirtualAddress && rva < s.VirtualAddress + Math.Max(s.VirtualSize, s.RawSize)))
            {
                return false; // donnée, ou code qui n'existe qu'une fois déplié
            }

            if (code[0] != 0xE9)
            {
                break;
            }

            rva = (uint)(rva + 5 + BinaryPrimitives.ReadInt32LittleEndian(code[1..])); // simple renvoi vers la vraie fonction
        }

        return code[0] is 0xC3 or 0xC2 or 0xCC || code[0] == 0xEB && code[1] == 0xFE ||
               code[0] is 0x33 or 0x31 or 0x32 && code[1] == 0xC0 && code[2] is 0xC3 or 0xC2 ||
               code[0] == 0x48 && code[1] is 0x33 or 0x31 && code[2] == 0xC0 && code[3] == 0xC3 ||
               code[0] == 0xB8 && code[5] is 0xC3 or 0xC2 || code[0] == 0xB0 && code[2] is 0xC3 or 0xC2;
    }

    /// <summary>Sections et répertoires d'un programme, sans rien mesurer.</summary>
    private static (PeInfo Info, Func<int, (uint Rva, uint Size)> Directory)? Directories(Stream stream)
    {
        if (Parse(stream, headersOnly: true) is not { ParseWarning: null } info)
        {
            return null;
        }

        byte[] four = new byte[4];
        ReadAt(stream, 0x3C, four);
        long optional = BinaryPrimitives.ReadInt32LittleEndian(four) + 24;
        int first = info.Is64 ? 112 : 96;
        ReadAt(stream, optional + first - 4, four);
        uint count = Math.Min(16, BinaryPrimitives.ReadUInt32LittleEndian(four));
        byte[] table = new byte[count * 8];
        ReadAt(stream, optional + first, table);
        return (info, i => i >= count ? (0u, 0u) : (BinaryPrimitives.ReadUInt32LittleEndian(table.AsSpan(i * 8)), BinaryPrimitives.ReadUInt32LittleEndian(table.AsSpan(i * 8 + 4))));
    }
}
