using System.Buffers.Binary;
using System.Text;

namespace Rempart.Core.Engine.Containers;

/// <summary>
/// Code source des macros VBA d'un document Office ([MS-OVBA]) : le flux « dir » (compressé) donne la liste des modules,
/// chaque module garde son code compressé à partir d'un décalage. Sans cette décompression, les règles ne voient du code
/// que des morceaux (la compression remplace les répétitions par des renvois).
/// </summary>
internal static class Vba
{
    private const int MaxModules = 512;
    private const int MaxSourceBytes = 8 * 1024 * 1024;

    /// <summary>Modules VBA (nom, code source) de tous les projets du fichier composé.</summary>
    public static List<(string Module, string Source)> Extract(CompoundFile cfb)
    {
        var modules = new List<(string, string)>();
        for (int i = 0; i < cfb.Entries.Count && modules.Count < MaxModules; i++)
        {
            var dir = cfb.Entries[i];
            if (dir.Type != 2 || !dir.Name.Equals("dir", StringComparison.OrdinalIgnoreCase) || dir.Size > MaxSourceBytes)
            {
                continue;
            }

            int storage = cfb.ParentOf(i);
            byte[] records;
            try
            {
                records = Decompress(cfb.Read(dir, MaxSourceBytes));
            }
            catch (InvalidDataException)
            {
                continue;
            }

            foreach (var (name, stream, offset, codePage) in ReadModules(records))
            {
                int index = cfb.FindChild(storage, stream);
                if (index < 0)
                {
                    continue;
                }

                try
                {
                    byte[] data = cfb.Read(cfb.Entries[index], MaxSourceBytes);
                    if (offset >= data.Length)
                    {
                        continue;
                    }

                    byte[] source = Decompress(data.AsSpan((int)offset));
                    Encoding encoding = codePage == 65001 ? Encoding.UTF8 : Encoding.Latin1;
                    modules.Add((name.Length > 0 ? name : stream, encoding.GetString(source)));
                }
                catch (InvalidDataException)
                {
                    // module abîmé : les autres restent lus
                }

                if (modules.Count >= MaxModules)
                {
                    break;
                }
            }
        }

        return modules;
    }

    /// <summary>Enregistrements du flux « dir » : nom, flux et décalage de chaque module, page de code du projet.</summary>
    private static List<(string Name, string Stream, uint Offset, int CodePage)> ReadModules(byte[] dir)
    {
        var modules = new List<(string, string, uint, int)>();
        int codePage = 1252;
        string name = "";
        string stream = "";
        int pos = 0;
        while (pos + 6 <= dir.Length)
        {
            int id = BinaryPrimitives.ReadUInt16LittleEndian(dir.AsSpan(pos));
            int size = (int)BinaryPrimitives.ReadUInt32LittleEndian(dir.AsSpan(pos + 2));
            pos += 6;
            // PROJECTVERSION : le champ « taille » vaut 4 mais l'enregistrement en porte 6.
            if (id == 0x0009)
            {
                size = 6;
            }

            if (size < 0 || pos + size > dir.Length)
            {
                break;
            }

            var data = dir.AsSpan(pos, size);
            switch (id)
            {
                case 0x0003 when size >= 2:
                    codePage = BinaryPrimitives.ReadUInt16LittleEndian(data);
                    break;
                case 0x0019:
                    name = Encoding.Latin1.GetString(data);
                    stream = "";
                    break;
                case 0x001A:
                    stream = Encoding.Latin1.GetString(data);
                    break;
                case 0x0032 when size >= 2:
                    stream = Encoding.Unicode.GetString(data[..(size & ~1)]);
                    break;
                case 0x0031 when size >= 4:
                    modules.Add((name, stream.Length > 0 ? stream : name, BinaryPrimitives.ReadUInt32LittleEndian(data), codePage));
                    break;
            }

            pos += size;
        }

        return modules;
    }

    /// <summary>Décompression [MS-OVBA] 2.4.1 : octet de signature 1, puis morceaux de 4 Ko au plus (compressés ou bruts).</summary>
    public static byte[] Decompress(ReadOnlySpan<byte> container)
    {
        if (container.Length == 0 || container[0] != 1)
        {
            throw new InvalidDataException("VBA : signature absente");
        }

        var output = new List<byte>(container.Length * 3);
        int pos = 1;
        while (pos + 2 <= container.Length)
        {
            int header = BinaryPrimitives.ReadUInt16LittleEndian(container[pos..]);
            int chunkEnd = Math.Min(container.Length, pos + (header & 0x0FFF) + 3);
            bool compressed = (header & 0x8000) != 0;
            pos += 2;
            int chunkStart = output.Count;
            if (!compressed)
            {
                int n = Math.Min(4096, container.Length - pos);
                for (int i = 0; i < n; i++)
                {
                    output.Add(container[pos + i]);
                }

                pos += n;
                continue;
            }

            while (pos < chunkEnd)
            {
                byte flags = container[pos++];
                for (int bit = 0; bit < 8 && pos < chunkEnd; bit++)
                {
                    if ((flags & (1 << bit)) == 0)
                    {
                        output.Add(container[pos++]);
                        continue;
                    }

                    if (pos + 2 > chunkEnd)
                    {
                        throw new InvalidDataException("VBA : jeton tronqué");
                    }

                    int token = BinaryPrimitives.ReadUInt16LittleEndian(container[pos..]);
                    pos += 2;
                    int done = output.Count - chunkStart;
                    int bitCount = Math.Max(4, done <= 1 ? 0 : 32 - System.Numerics.BitOperations.LeadingZeroCount((uint)(done - 1)));
                    int lengthMask = 0xFFFF >> bitCount;
                    int length = (token & lengthMask) + 3;
                    int offset = (token >> (16 - bitCount)) + 1;
                    if (offset > done)
                    {
                        throw new InvalidDataException("VBA : renvoi avant le début du morceau");
                    }

                    int from = output.Count - offset;
                    for (int i = 0; i < length; i++)
                    {
                        output.Add(output[from + i]);
                    }
                }
            }

            pos = chunkEnd;
            if (output.Count > MaxSourceBytes)
            {
                throw new InvalidDataException("VBA : code trop long");
            }
        }

        return [.. output];
    }
}
