using System.Buffers.Binary;
using System.Text;

namespace Rempart.Core.Engine.Containers;

/// <summary>
/// Fichier composé Microsoft ([MS-CFB]) : un petit système de fichiers dans un fichier, base des installateurs .msi et des
/// anciens documents Office. Lecture seule ; chaque chaîne de secteurs est bornée (pas de boucle infinie sur un fichier piégé).
/// </summary>
internal sealed class CompoundFile
{
    private const uint EndOfChain = 0xFFFFFFFE;
    private const int MaxEntries = 65536;

    private readonly Stream _stream;
    private readonly int _sectorShift;
    private readonly int _sectorSize;
    private readonly uint _miniCutoff;
    private uint[] _fat = [];
    private uint[] _miniFat = [];
    private byte[]? _miniStream;

    public sealed record Entry(string Name, int Type, uint Start, long Size, Guid Class, uint Left, uint Right, uint Child);

    private int[] _parents = [];

    public List<Entry> Entries { get; } = [];

    public Entry? Root => Entries.Count > 0 && Entries[0].Type == 5 ? Entries[0] : null;

    private CompoundFile(Stream stream, int sectorShift, uint miniCutoff)
    {
        _stream = stream;
        _sectorShift = sectorShift;
        _sectorSize = 1 << sectorShift;
        _miniCutoff = miniCutoff;
    }

    public static bool HasSignature(ReadOnlySpan<byte> head) =>
        head.Length >= 8 && head[0] == 0xD0 && head[1] == 0xCF && head[2] == 0x11 && head[3] == 0xE0 && head[4] == 0xA1 &&
        head[5] == 0xB1 && head[6] == 0x1A && head[7] == 0xE1;

    public static CompoundFile? Open(Stream stream)
    {
        byte[] header = ContainerReader.ReadAt(stream, 0, 512);
        if (header.Length < 512 || !HasSignature(header))
        {
            return null;
        }

        int major = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(26));
        int shift = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(30));
        if (!(major == 3 && shift == 9) && !(major == 4 && shift == 12))
        {
            return null;
        }

        uint cutoff = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(56));
        var cfb = new CompoundFile(stream, shift, cutoff == 0 ? 4096 : cutoff);
        cfb.Load(header, major);
        return cfb;
    }

    private void Load(byte[] header, int major)
    {
        long sectors = _stream.Length / _sectorSize + 1;
        uint fatSectors = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(44));
        uint firstDirectory = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(48));
        uint firstMiniFat = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(60));
        uint firstDifat = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(68));
        if (fatSectors > sectors)
        {
            throw new InvalidDataException("CFB : table d'allocation trop grande");
        }

        // Emplacement des secteurs de la table d'allocation : 109 dans l'en-tête, puis en chaîne.
        var fatLocations = new List<uint>();
        for (int i = 0; i < 109 && fatLocations.Count < fatSectors; i++)
        {
            fatLocations.Add(BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(76 + 4 * i)));
        }

        int perSector = _sectorSize / 4;
        uint difat = firstDifat;
        for (int guard = 0; fatLocations.Count < fatSectors && difat < EndOfChain - 3 && guard < sectors; guard++)
        {
            byte[] sector = Sector(difat);
            for (int i = 0; i < perSector - 1 && fatLocations.Count < fatSectors; i++)
            {
                fatLocations.Add(BinaryPrimitives.ReadUInt32LittleEndian(sector.AsSpan(4 * i)));
            }

            difat = BinaryPrimitives.ReadUInt32LittleEndian(sector.AsSpan(_sectorSize - 4));
        }

        _fat = new uint[fatLocations.Count * perSector];
        for (int s = 0; s < fatLocations.Count; s++)
        {
            byte[] sector = Sector(fatLocations[s]);
            for (int i = 0; i < perSector; i++)
            {
                _fat[s * perSector + i] = BinaryPrimitives.ReadUInt32LittleEndian(sector.AsSpan(4 * i));
            }
        }

        byte[] directory = ReadChain(firstDirectory, (long)MaxEntries * 128);
        for (int at = 0; at + 128 <= directory.Length && Entries.Count < MaxEntries; at += 128)
        {
            var e = directory.AsSpan(at, 128);
            int nameBytes = Math.Min(64, (int)BinaryPrimitives.ReadUInt16LittleEndian(e[64..]));
            string name = nameBytes >= 2 ? Encoding.Unicode.GetString(e[..(nameBytes - 2)]) : "";
            int type = e[66];
            uint start = BinaryPrimitives.ReadUInt32LittleEndian(e[116..]);
            long size = (long)BinaryPrimitives.ReadUInt64LittleEndian(e[120..]);
            if (major == 3)
            {
                size &= 0xFFFFFFFF;
            }

            Entries.Add(new Entry(name, type, start, size, new Guid(e.Slice(80, 16)), BinaryPrimitives.ReadUInt32LittleEndian(e[68..]),
                BinaryPrimitives.ReadUInt32LittleEndian(e[72..]), BinaryPrimitives.ReadUInt32LittleEndian(e[76..])));
        }

        LinkParents();

        if (Root is { } root && firstMiniFat < EndOfChain - 3)
        {
            byte[] miniFat = ReadChain(firstMiniFat, _stream.Length);
            _miniFat = new uint[miniFat.Length / 4];
            for (int i = 0; i < _miniFat.Length; i++)
            {
                _miniFat[i] = BinaryPrimitives.ReadUInt32LittleEndian(miniFat.AsSpan(4 * i));
            }
        }
    }

    /// <summary>
    /// Dossier (stockage) qui contient chaque entrée : les enfants d'un stockage forment un arbre binaire (gauche / droite)
    /// accroché à son champ « enfant ». Parcours borné : un fichier piégé ne peut pas faire boucler.
    /// </summary>
    private void LinkParents()
    {
        _parents = new int[Entries.Count];
        Array.Fill(_parents, -1);
        var storages = new Queue<int>();
        if (Entries.Count > 0)
        {
            storages.Enqueue(0);
        }

        var seen = new bool[Entries.Count];
        while (storages.Count > 0)
        {
            int storage = storages.Dequeue();
            var pending = new Stack<uint>();
            pending.Push(Entries[storage].Child);
            while (pending.Count > 0)
            {
                uint node = pending.Pop();
                if (node >= Entries.Count || seen[node])
                {
                    continue;
                }

                seen[node] = true;
                _parents[node] = storage;
                pending.Push(Entries[(int)node].Left);
                pending.Push(Entries[(int)node].Right);
                if (Entries[(int)node].Type is 1 or 5)
                {
                    storages.Enqueue((int)node);
                }
            }
        }
    }

    public int ParentOf(int index) => index >= 0 && index < _parents.Length ? _parents[index] : -1;

    /// <summary>Entrée nommée <paramref name="name"/> rangée dans le stockage <paramref name="storage"/> (-1 si absente).</summary>
    public int FindChild(int storage, string name)
    {
        for (int i = 0; i < Entries.Count; i++)
        {
            if (_parents[i] == storage && Entries[i].Name.Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    /// <summary>Contenu d'un flux (type 2), dans la limite de <paramref name="max"/> octets.</summary>
    public byte[] Read(Entry entry, long max)
    {
        if (entry.Size > max || entry.Size < 0)
        {
            throw new InvalidDataException("CFB : flux trop gros");
        }

        if (entry.Type == 2 && entry.Size < _miniCutoff)
        {
            return ReadMini(entry.Start, (int)entry.Size);
        }

        byte[] data = ReadChain(entry.Start, entry.Size);
        return data.Length == entry.Size ? data : data.AsSpan(0, (int)Math.Min(data.Length, entry.Size)).ToArray();
    }

    private byte[] Sector(uint index)
    {
        long offset = ((long)index + 1) << _sectorShift;
        byte[] data = ContainerReader.ReadAt(_stream, offset, _sectorSize);
        if (data.Length < _sectorSize)
        {
            Array.Resize(ref data, _sectorSize);
        }

        return data;
    }

    private byte[] ReadChain(uint start, long size)
    {
        using var ms = new MemoryStream();
        uint sector = start;
        int guard = 0;
        while (sector < _fat.Length && ms.Length < size && guard++ <= _fat.Length)
        {
            ms.Write(Sector(sector));
            sector = _fat[sector];
        }

        return ms.Length > size ? ms.ToArray().AsSpan(0, (int)size).ToArray() : ms.ToArray();
    }

    private byte[] ReadMini(uint start, int size)
    {
        _miniStream ??= Root is { } root ? ReadChain(root.Start, root.Size) : [];
        var data = new byte[size];
        int at = 0;
        uint sector = start;
        int guard = 0;
        while (at < size && sector < _miniFat.Length && guard++ <= _miniFat.Length)
        {
            int offset = (int)sector * 64;
            if (offset + 64 > _miniStream.Length)
            {
                break;
            }

            int n = Math.Min(64, size - at);
            _miniStream.AsSpan(offset, n).CopyTo(data.AsSpan(at));
            at += n;
            sector = _miniFat[sector];
        }

        if (at < size)
        {
            throw new InvalidDataException("CFB : flux tronqué");
        }

        return data;
    }
}
