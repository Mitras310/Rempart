using System.Buffers.Binary;
using System.Text;

namespace Rempart.Core.Engine.Containers;

/// <summary>
/// Cabinet Microsoft (.cab, et ceux rangés dans les installateurs .msi) : dossiers sans compression, MSZIP ou LZX.
/// (Quantum, presque disparu, n'est pas pris en charge : ses fichiers sont ignorés.) Chaque dossier est décompressé une fois,
/// à la demande, jusqu'au dernier fichier demandé et dans la limite de <see cref="ContainerReader.MaxBlobBytes"/>.
/// </summary>
internal sealed class CabContainer : IContainer
{
    private readonly Stream _stream;
    private readonly long _base;
    private readonly string _prefix;
    private readonly List<Folder> _folders = [];
    private readonly List<(string Name, uint Length, uint Offset, int Folder)> _files = [];
    private int _cachedFolder = -1;
    private byte[]? _cachedData;

    private sealed record Folder(uint DataOffset, int BlockCount, int Compression, int ReservePerBlock);

    private CabContainer(Stream stream, long origin, string prefix)
    {
        _stream = stream;
        _base = origin;
        _prefix = prefix;
    }

    public string Format => "cab";

    public static bool HasSignature(ReadOnlySpan<byte> head) =>
        head.Length >= 8 && head[0] == 'M' && head[1] == 'S' && head[2] == 'C' && head[3] == 'F' && head[4] == 0 && head[5] == 0 &&
        head[6] == 0 && head[7] == 0;

    /// <summary>Ouvre le cabinet qui commence au début du flux ; <paramref name="prefix"/> précède le nom de chaque fichier.</summary>
    public static CabContainer? Open(Stream stream, string prefix)
    {
        var cab = new CabContainer(stream, 0, prefix);
        return cab.ReadDirectory() ? cab : null;
    }

    private bool ReadDirectory()
    {
        byte[] header = ContainerReader.ReadAt(_stream, _base, 36);
        if (header.Length < 36 || !HasSignature(header))
        {
            return false;
        }

        uint filesOffset = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(16));
        int folderCount = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(26));
        int fileCount = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(28));
        int flags = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(30));
        long position = _base + 36;
        int folderReserve = 0;
        int blockReserve = 0;
        if ((flags & 4) != 0)
        {
            byte[] reserve = ContainerReader.ReadAt(_stream, position, 4);
            if (reserve.Length < 4)
            {
                return false;
            }

            int headerReserve = BinaryPrimitives.ReadUInt16LittleEndian(reserve);
            folderReserve = reserve[2];
            blockReserve = reserve[3];
            position += 4 + headerReserve;
        }

        // Cabinets précédent / suivant (ensembles sur plusieurs disquettes) : noms à sauter.
        for (int names = ((flags & 1) != 0 ? 2 : 0) + ((flags & 2) != 0 ? 2 : 0); names > 0; names--)
        {
            byte[] text = ContainerReader.ReadAt(_stream, position, 256);
            int end = Array.IndexOf(text, (byte)0);
            if (end < 0)
            {
                return false;
            }

            position += end + 1;
        }

        for (int i = 0; i < folderCount; i++)
        {
            byte[] folder = ContainerReader.ReadAt(_stream, position, 8);
            if (folder.Length < 8)
            {
                return false;
            }

            _folders.Add(new Folder(BinaryPrimitives.ReadUInt32LittleEndian(folder), BinaryPrimitives.ReadUInt16LittleEndian(folder.AsSpan(4)),
                BinaryPrimitives.ReadUInt16LittleEndian(folder.AsSpan(6)), blockReserve));
            position += 8 + folderReserve;
        }

        position = _base + filesOffset;
        for (int i = 0; i < fileCount; i++)
        {
            byte[] entry = ContainerReader.ReadAt(_stream, position, 16 + 260);
            if (entry.Length < 17)
            {
                break;
            }

            uint length = BinaryPrimitives.ReadUInt32LittleEndian(entry);
            uint offset = BinaryPrimitives.ReadUInt32LittleEndian(entry.AsSpan(4));
            int folder = BinaryPrimitives.ReadUInt16LittleEndian(entry.AsSpan(8));
            int attributes = BinaryPrimitives.ReadUInt16LittleEndian(entry.AsSpan(14));
            int end = Array.IndexOf(entry, (byte)0, 16);
            if (end < 0)
            {
                break;
            }

            var bytes = entry.AsSpan(16, end - 16);
            string name = (attributes & 0x80) != 0 ? Encoding.UTF8.GetString(bytes) : Encoding.Latin1.GetString(bytes);
            position += end + 1;
            // 0xFFFD..0xFFFF : fichier à cheval sur un autre cabinet de l'ensemble (absent ici).
            if (folder < _folders.Count)
            {
                _files.Add((name.Replace('\\', '/'), length, offset, folder));
            }
        }

        return true;
    }

    public IEnumerable<ContainerEntry> Entries
    {
        get
        {
            // Par dossier puis par position : chaque dossier n'est décompressé qu'une fois.
            foreach (var file in _files.OrderBy(f => f.Folder).ThenBy(f => f.Offset))
            {
                if (file.Length == 0)
                {
                    continue;
                }

                var f = file;
                yield return new ContainerEntry(_prefix + f.Name, f.Length, () =>
                {
                    long end = (long)f.Offset + f.Length;
                    byte[] data = FolderData(f.Folder, end);
                    if (end > data.Length)
                    {
                        throw new InvalidDataException("CAB : fichier au-delà de ce qui a été décompressé");
                    }

                    return data.AsSpan((int)f.Offset, (int)f.Length).ToArray();
                });
            }
        }
    }

    /// <summary>Contenu décompressé du dossier, au moins jusqu'à <paramref name="needed"/> octets.</summary>
    private byte[] FolderData(int index, long needed)
    {
        if (needed > ContainerReader.MaxBlobBytes)
        {
            throw new InvalidDataException("CAB : fichier trop loin dans le dossier");
        }

        if (_cachedFolder == index && _cachedData is not null && _cachedData.Length >= needed)
        {
            return _cachedData;
        }

        // Le dossier entier jusqu'au dernier fichier rangé dedans (en restant sous la limite) : un seul décodage.
        long wanted = _files.Where(f => f.Folder == index).Select(f => (long)f.Offset + f.Length)
            .Where(e => e <= ContainerReader.MaxBlobBytes).DefaultIfEmpty(needed).Max();
        _cachedData = null;
        _cachedData = Decompress(_folders[index], Math.Max(wanted, needed));
        _cachedFolder = index;
        return _cachedData;
    }

    private byte[] Decompress(Folder folder, long needed)
    {
        // Blocs de données : en-tête (somme, taille compressée, taille décompressée), réserve, données.
        var blocks = new List<(long Offset, int Compressed, int Uncompressed)>();
        long position = _base + folder.DataOffset;
        long total = 0;
        long compressedTotal = 0;
        for (int i = 0; i < folder.BlockCount && total < needed; i++)
        {
            byte[] header = ContainerReader.ReadAt(_stream, position, 8);
            if (header.Length < 8)
            {
                break;
            }

            int compressed = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(4));
            int uncompressed = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(6));
            long data = position + 8 + folder.ReservePerBlock;
            if (uncompressed == 0 || uncompressed > 32768 + 6144 || data + compressed > _stream.Length)
            {
                break;
            }

            blocks.Add((data, compressed, uncompressed));
            total += uncompressed;
            compressedTotal += compressed;
            position = data + compressed;
        }

        // (« needed » est sous la limite : « total » ne la dépasse au plus que d'un bloc.)
        var output = new byte[total];
        int type = folder.Compression & 0x0F;
        switch (type)
        {
            case 0:
            {
                int at = 0;
                foreach (var block in blocks)
                {
                    byte[] raw = ContainerReader.ReadAt(_stream, block.Offset, block.Compressed);
                    int n = Math.Min(raw.Length, block.Uncompressed);
                    raw.AsSpan(0, n).CopyTo(output.AsSpan(at));
                    at += block.Uncompressed;
                }

                return output;
            }

            case 1:
            {
                int at = 0;
                foreach (var block in blocks)
                {
                    byte[] raw = ContainerReader.ReadAt(_stream, block.Offset, block.Compressed);
                    if (raw.Length < 2 || raw[0] != 'C' || raw[1] != 'K')
                    {
                        throw new InvalidDataException("MSZIP : signature absente");
                    }

                    int end = Inflate.Decode(raw.AsSpan(2), output, at, at + block.Uncompressed);
                    if (end != at + block.Uncompressed)
                    {
                        throw new InvalidDataException("MSZIP : taille incohérente");
                    }

                    at = end;
                }

                return output;
            }

            case 3:
            {
                if (compressedTotal > ContainerReader.MaxBlobBytes)
                {
                    throw new InvalidDataException("LZX : dossier trop gros");
                }

                var input = new byte[compressedTotal];
                int at = 0;
                foreach (var block in blocks)
                {
                    byte[] raw = ContainerReader.ReadAt(_stream, block.Offset, block.Compressed);
                    raw.CopyTo(input, at);
                    at += raw.Length;
                }

                return Lzx.Decode(input.AsSpan(0, at), (int)total, (folder.Compression >> 8) & 0x1F);
            }

            default:
                throw new InvalidDataException("CAB : compression non prise en charge");
        }
    }

    public void Dispose()
    {
        _cachedData = null;
    }
}
