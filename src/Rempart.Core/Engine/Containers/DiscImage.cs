using System.Buffers.Binary;
using System.Text;

namespace Rempart.Core.Engine.Containers;

/// <summary>
/// Image de disque optique (.iso, .img) que Windows monte d'un double-clic : arborescences ISO 9660, Joliet et UDF
/// (y compris la partition de métadonnées d'UDF 2.50). Les trois sont lues et réunies : une image piégée peut montrer à un
/// lecteur des fichiers différents de ceux que voit Windows (qui préfère UDF). Les fichiers communs ne sont gardés qu'une fois.
/// </summary>
internal sealed class DiscImage : IContainer
{
    private const int SectorSize = 2048;
    private const int MaxFiles = 20000;
    private const int MaxDepth = 24;
    private const int MaxDirectoryBytes = 8 * 1024 * 1024;

    private readonly Stream _stream;
    private readonly List<(string Path, long Length, List<(long Offset, long Length)> Extents, byte[]? Embedded)> _files = [];
    private readonly HashSet<(long, long)> _seen = [];
    private bool _udf;

    private DiscImage(Stream stream) => _stream = stream;

    public string Format => _udf ? "udf" : "iso";

    public static DiscImage? Open(Stream stream)
    {
        if (stream.Length < 17 * SectorSize)
        {
            return null;
        }

        var image = new DiscImage(stream);
        bool udf = false;
        try
        {
            udf = image.ReadUdf();
        }
        catch (Exception ex) when (ex is InvalidDataException or ArgumentException or IndexOutOfRangeException)
        {
            // arborescence UDF illisible : les autres restent lues
        }

        bool iso = false;
        try
        {
            iso = image.ReadIso9660();
        }
        catch (Exception ex) when (ex is InvalidDataException or ArgumentException or IndexOutOfRangeException)
        {
            // idem
        }

        image._udf = udf;
        return udf || iso ? image : null;
    }

    public IEnumerable<ContainerEntry> Entries
    {
        get
        {
            foreach (var file in _files)
            {
                if (file.Length == 0)
                {
                    continue;
                }

                var f = file;
                yield return new ContainerEntry(f.Path, f.Length, () => Read(f.Length, f.Extents, f.Embedded));
            }
        }
    }

    private byte[] Read(long length, List<(long Offset, long Length)> extents, byte[]? embedded)
    {
        if (embedded is not null)
        {
            return embedded.AsSpan(0, (int)Math.Min(embedded.Length, length)).ToArray();
        }

        if (length > ContainerReader.MaxBlobBytes)
        {
            throw new InvalidDataException("image : fichier trop gros");
        }

        var data = new byte[length];
        long at = 0;
        foreach (var (offset, size) in extents)
        {
            int n = (int)Math.Min(size, length - at);
            if (n <= 0)
            {
                break;
            }

            // Étendue négative : zone non enregistrée (zéros).
            if (offset >= 0)
            {
                byte[] part = ContainerReader.ReadAt(_stream, offset, n);
                part.CopyTo(data, at);
            }

            at += n;
        }

        return data;
    }

    private void Add(string path, long length, List<(long Offset, long Length)> extents, byte[]? embedded)
    {
        if (_files.Count >= MaxFiles)
        {
            return;
        }

        long first = embedded is null && extents.Count > 0 ? extents[0].Offset : -1 - _files.Count;
        if (!_seen.Add((first, length)))
        {
            return; // même fichier vu par une autre arborescence
        }

        _files.Add((path, length, extents, embedded));
    }

    // ---------- ISO 9660 / Joliet ----------

    private bool ReadIso9660()
    {
        var roots = new List<(long Extent, long Length, bool Joliet)>();
        for (int sector = 16; sector < 16 + 64; sector++)
        {
            byte[] d = ContainerReader.ReadAt(_stream, (long)sector * SectorSize, SectorSize);
            if (d.Length < SectorSize || d[1] != 'C' || d[2] != 'D' || d[3] != '0' || d[4] != '0' || d[5] != '1')
            {
                break;
            }

            if (d[0] == 255)
            {
                break;
            }

            bool joliet = d[0] == 2 && d[88] == '%' && d[89] == '/' && d[90] is (byte)'@' or (byte)'C' or (byte)'E';
            if (d[0] == 1 || joliet)
            {
                roots.Add((BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(156 + 2)), BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(156 + 10)), joliet));
            }
        }

        // Joliet d'abord : noms longs et exacts.
        foreach (var root in roots.OrderByDescending(r => r.Joliet))
        {
            WalkIso(root.Extent, root.Length, root.Joliet, "", 0, []);
        }

        return roots.Count > 0;
    }

    private void WalkIso(long extent, long length, bool joliet, string path, int depth, HashSet<long> visited)
    {
        if (depth > MaxDepth || !visited.Add(extent) || _files.Count >= MaxFiles)
        {
            return;
        }

        byte[] dir = ContainerReader.ReadAt(_stream, extent * SectorSize, (int)Math.Min(length, MaxDirectoryBytes));
        int pos = 0;
        while (pos < dir.Length)
        {
            int len = dir[pos];
            if (len == 0)
            {
                pos = (pos / SectorSize + 1) * SectorSize; // les enregistrements ne débordent jamais d'un secteur
                continue;
            }

            if (len < 34 || pos + len > dir.Length)
            {
                break;
            }

            var r = dir.AsSpan(pos, len);
            uint start = BinaryPrimitives.ReadUInt32LittleEndian(r[2..]);
            uint size = BinaryPrimitives.ReadUInt32LittleEndian(r[10..]);
            int flags = r[25];
            int nameLength = Math.Min(r[32], len - 33);
            var raw = r.Slice(33, nameLength);
            pos += len;
            if (nameLength == 1 && raw[0] is 0 or 1)
            {
                continue; // « . » et « .. »
            }

            string name = joliet ? Encoding.BigEndianUnicode.GetString(raw[..(nameLength & ~1)]) : Encoding.Latin1.GetString(raw);
            int version = name.LastIndexOf(';');
            if (version > 0)
            {
                name = name[..version];
            }

            name = name.TrimEnd('.').Replace('/', '_');
            if (name.Length == 0)
            {
                continue;
            }

            if ((flags & 2) != 0)
            {
                WalkIso(start, size, joliet, path + name + "/", depth + 1, visited);
            }
            else if ((flags & 0x80) == 0)
            {
                Add(path + name, size, [((long)start * SectorSize, size)], null);
            }
        }
    }

    // ---------- UDF ----------

    private int _blockSize = SectorSize;
    private readonly Dictionary<int, long> _partitionStart = [];
    private readonly Dictionary<int, int> _partitionOfMap = [];
    private int _metadataMap = -1;
    private List<(long Offset, long Length)> _metadataExtents = [];

    private byte[] Block(long absoluteBlock) => ContainerReader.ReadAt(_stream, absoluteBlock * _blockSize, _blockSize);

    private static bool ValidTag(ReadOnlySpan<byte> d, int id)
    {
        if (d.Length < 16 || BinaryPrimitives.ReadUInt16LittleEndian(d) != id)
        {
            return false;
        }

        int sum = 0;
        for (int i = 0; i < 16; i++)
        {
            if (i != 4)
            {
                sum += d[i];
            }
        }

        return (byte)sum == d[4];
    }

    private bool ReadUdf()
    {
        byte[] anchor = ContainerReader.ReadAt(_stream, 256L * SectorSize, SectorSize);
        if (!ValidTag(anchor, 2))
        {
            return false;
        }

        uint vdsLength = BinaryPrimitives.ReadUInt32LittleEndian(anchor.AsSpan(16));
        uint vdsLocation = BinaryPrimitives.ReadUInt32LittleEndian(anchor.AsSpan(20));
        (uint Length, uint Block, int Map) fileSet = default;
        var maps = new List<(int Type, int Partition, string Kind, uint MetadataFile)>();
        for (int i = 0; i < Math.Min(64, vdsLength / SectorSize); i++)
        {
            byte[] d = ContainerReader.ReadAt(_stream, ((long)vdsLocation + i) * SectorSize, SectorSize);
            if (ValidTag(d, 8))
            {
                break;
            }

            if (ValidTag(d, 5))
            {
                int number = BinaryPrimitives.ReadUInt16LittleEndian(d.AsSpan(22));
                _partitionStart[number] = BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(188));
            }
            else if (ValidTag(d, 6))
            {
                _blockSize = (int)BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(212));
                if (_blockSize is not (512 or 1024 or 2048 or 4096))
                {
                    return false;
                }

                fileSet = (BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(248)), BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(252)),
                    BinaryPrimitives.ReadUInt16LittleEndian(d.AsSpan(256)));
                int mapCount = (int)Math.Min(16, BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(268)));
                int at = 440;
                for (int m = 0; m < mapCount && at + 2 <= d.Length; m++)
                {
                    int type = d[at];
                    int length = d[at + 1];
                    if (length < 6 || at + length > d.Length)
                    {
                        break;
                    }

                    if (type == 1)
                    {
                        maps.Add((1, BinaryPrimitives.ReadUInt16LittleEndian(d.AsSpan(at + 4)), "", 0));
                    }
                    else if (type == 2 && length >= 64)
                    {
                        string kind = Encoding.ASCII.GetString(d, at + 5, 23).TrimEnd('\0', ' ');
                        maps.Add((2, BinaryPrimitives.ReadUInt16LittleEndian(d.AsSpan(at + 38)), kind,
                            BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(at + 40))));
                    }

                    at += length;
                }
            }
        }

        if (fileSet.Length == 0 || maps.Count == 0)
        {
            return false;
        }

        for (int m = 0; m < maps.Count; m++)
        {
            _partitionOfMap[m] = maps[m].Partition;
        }

        // UDF 2.50 : arborescence rangée dans le « fichier de métadonnées » d'une partition physique.
        for (int m = 0; m < maps.Count; m++)
        {
            if (maps[m].Type == 2 && maps[m].Kind.Contains("Metadata", StringComparison.Ordinal))
            {
                int physical = maps.FindIndex(p => p.Type == 1 && p.Partition == maps[m].Partition);
                if (physical < 0)
                {
                    return false;
                }

                var entry = FileEntry(physical, maps[m].MetadataFile);
                if (entry is null)
                {
                    return false;
                }

                _metadataExtents = entry.Value.Extents;
                _metadataMap = m;
            }
        }

        byte[] fsd = Block(Absolute(fileSet.Map, fileSet.Block));
        if (!ValidTag(fsd, 256))
        {
            return false;
        }

        uint rootBlock = BinaryPrimitives.ReadUInt32LittleEndian(fsd.AsSpan(404));
        int rootMap = BinaryPrimitives.ReadUInt16LittleEndian(fsd.AsSpan(408));
        int before = _files.Count;
        WalkUdf(rootMap, rootBlock, "", 0, []);
        return _files.Count > before || _files.Count == 0;
    }

    /// <summary>Bloc logique d'une partition (référencée par son numéro de table) → bloc absolu dans l'image.</summary>
    private long Absolute(int map, uint block)
    {
        if (map == _metadataMap)
        {
            long offset = (long)block * _blockSize;
            foreach (var (start, length) in _metadataExtents)
            {
                if (offset < length)
                {
                    return (start + offset) / _blockSize;
                }

                offset -= length;
            }

            throw new InvalidDataException("UDF : bloc hors des métadonnées");
        }

        if (!_partitionOfMap.TryGetValue(map, out int partition) || !_partitionStart.TryGetValue(partition, out long start2))
        {
            throw new InvalidDataException("UDF : partition inconnue");
        }

        return start2 + block;
    }

    /// <summary>Entrée de fichier (FE ou EFE) : taille, étendues (décalages absolus en octets), données intégrées, dossier ?</summary>
    private (long Length, List<(long Offset, long Length)> Extents, byte[]? Embedded, bool Directory)? FileEntry(int map, uint block)
    {
        byte[] d = Block(Absolute(map, block));
        bool extended = ValidTag(d, 266);
        if (!extended && !ValidTag(d, 261))
        {
            return null;
        }

        int fileType = d[16 + 11];
        int adType = BinaryPrimitives.ReadUInt16LittleEndian(d.AsSpan(16 + 18)) & 7;
        long length = (long)BinaryPrimitives.ReadUInt64LittleEndian(d.AsSpan(56));
        int eaLength = (int)BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(extended ? 208 : 168));
        int adLength = (int)BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(extended ? 212 : 172));
        int adStart = (extended ? 216 : 176) + eaLength;
        if (eaLength < 0 || adLength < 0 || adStart + adLength > d.Length)
        {
            return null;
        }

        var ads = d.AsSpan(adStart, adLength);
        var extents = new List<(long Offset, long Length)>();
        if (adType == 3)
        {
            return (length, extents, ads.ToArray(), fileType == 4);
        }

        int step = adType == 0 ? 8 : adType == 1 ? 16 : 0;
        if (step == 0)
        {
            return null;
        }

        for (int guard = 0; guard < 64; guard++)
        {
            bool next = false;
            for (int at = 0; at + step <= ads.Length; at += step)
            {
                uint raw = BinaryPrimitives.ReadUInt32LittleEndian(ads[at..]);
                long size = raw & 0x3FFFFFFF;
                int type = (int)(raw >> 30);
                uint position = BinaryPrimitives.ReadUInt32LittleEndian(ads[(at + 4)..]);
                int partition = adType == 1 ? BinaryPrimitives.ReadUInt16LittleEndian(ads[(at + 8)..]) : map;
                if (size == 0)
                {
                    break;
                }

                if (type == 3)
                {
                    // Suite de la liste d'étendues dans un autre bloc.
                    byte[] more = Block(Absolute(partition, position));
                    ads = more.AsSpan(24, (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(more.AsSpan(20)), more.Length - 24));
                    next = true;
                    break;
                }

                extents.Add((type == 0 ? Absolute(partition, position) * _blockSize : -1, size));
                if (extents.Count > 4096)
                {
                    return null;
                }
            }

            if (!next)
            {
                break;
            }
        }

        return (length, extents, null, fileType == 4);
    }

    private void WalkUdf(int map, uint block, string path, int depth, HashSet<(int, uint)> visited)
    {
        if (depth > MaxDepth || !visited.Add((map, block)) || _files.Count >= MaxFiles)
        {
            return;
        }

        var directory = FileEntry(map, block);
        if (directory is not { Directory: true } dirEntry || dirEntry.Length > MaxDirectoryBytes)
        {
            return;
        }

        byte[] data = dirEntry.Embedded ?? Read(dirEntry.Length, dirEntry.Extents, null);
        int pos = 0;
        while (pos + 38 <= data.Length)
        {
            var fid = data.AsSpan(pos);
            if (!ValidTag(fid, 257))
            {
                break;
            }

            int characteristics = fid[18];
            int nameLength = fid[19];
            uint childBlock = BinaryPrimitives.ReadUInt32LittleEndian(fid[24..]);
            int childMap = BinaryPrimitives.ReadUInt16LittleEndian(fid[28..]);
            int implementation = BinaryPrimitives.ReadUInt16LittleEndian(fid[36..]);
            int total = (38 + implementation + nameLength + 3) & ~3;
            if (pos + 38 + implementation + nameLength > data.Length)
            {
                break;
            }

            var raw = fid.Slice(38 + implementation, nameLength);
            pos += total;
            if ((characteristics & 0x0C) != 0 || nameLength == 0)
            {
                continue; // dossier parent ou entrée effacée
            }

            string name = (raw[0] == 16 ? Encoding.BigEndianUnicode.GetString(raw[1..][..((raw.Length - 1) & ~1)]) : Encoding.Latin1.GetString(raw[1..]))
                .Replace('/', '_');
            if ((characteristics & 0x02) != 0)
            {
                WalkUdf(childMap, childBlock, path + name + "/", depth + 1, visited);
                continue;
            }

            var file = FileEntry(childMap, childBlock);
            if (file is { } f)
            {
                Add(path + name, f.Length, f.Extents, f.Embedded);
            }
        }
    }

    public void Dispose()
    {
    }
}
