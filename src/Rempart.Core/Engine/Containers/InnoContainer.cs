using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Rempart.Core.Engine.Containers;

/// <summary>
/// Installateur fait avec Inno Setup, l'outil d'installation gratuit le plus répandu : un programme toujours identique (le « chargeur »), un
/// moteur compressé, la description de l'installation, puis les fichiers. Tout est lu en mémoire, rien n'est lancé.
/// <para>
/// Le programme visible ne dit rien de ce qui sera installé : il est le même pour un logiciel honnête et pour un virus. Ce qui compte est
/// dedans. Chaque fichier y est rangé avec son empreinte : une lecture juste se prouve.
/// </para>
/// </summary>
internal sealed class InnoContainer : IContainer, ICommandContainer
{
    private const int MaxSetupBytes = 96 * 1024 * 1024, MaxEngineBytes = 64 * 1024 * 1024, MaxResourceBytes = 24 * 1024 * 1024, ChunkBytes = 4096;

    private static readonly byte[] TableMagic = [0x72, 0x44, 0x6C, 0x50, 0x74, 0x53, 0xCD, 0xE6, 0xD7, 0x7B, 0x0B, 0x2A];
    private static readonly byte[] SetupMagic = Encoding.ASCII.GetBytes("Inno Setup Setup Data (");
    private static readonly byte[] ChunkMagic = [0x7A, 0x6C, 0x62, 0x1A];

    private readonly Stream _stream;
    private readonly long _dataOffset;
    private readonly List<StoredFile> _files = [];
    private readonly byte[] _engine;
    private readonly HashSet<StoredFile> _verified = [];

    private Func<Memory<byte>, int>? _chunk;
    private long _chunkStart = -1, _chunkPosition;

    /// <summary>Emplacement d'un fichier : morceau compressé, place dans ce morceau, taille, empreinte.</summary>
    private sealed record StoredFile(int Index, int FirstSlice, long Start, long Offset, long Size, long Packed, byte[] Hash, bool Filtered, bool Encrypted, bool Compressed)
    {
        public string Name { get; set; } = "";
    }

    public string Format => "inno";

    /// <summary>Version du format (« 6.7.0 »).</summary>
    public string Version { get; }

    /// <summary>Empreintes du chargeur et du moteur (tout leur code et leurs données, sans les images et les textes que chaque éditeur change).</summary>
    public string LoaderCode { get; }
    public string EngineCode { get; }

    /// <summary>Chargeur et moteur sont ceux d'Inno Setup, à l'octet près : tout ce que fera l'installateur est dans ce qui vient d'être lu.</summary>
    public bool Genuine => InnoCodes.Known(LoaderCode, EngineCode);

    /// <summary>Tous les fichiers ont été lus et leur empreinte est la bonne.</summary>
    public bool Complete => _verified.Count == _files.Count;

    /// <summary>
    /// L'installation n'apporte rien qui ne soit dans le paquet : ni téléchargement, ni fonction de Windows capable d'exécuter du code venu
    /// d'ailleurs, ni objet d'automatisation, ni interpréteur de commandes cité par le programme d'installation.
    /// </summary>
    public bool Closed { get; }

    private static readonly Regex OpenDoor = new(
        U(@"down{~}load(?!progres)|\|add$|idp\.dl|isxdl|itd_|url{~}mon|win{~}http|win{~}inet|xml{~}http|serverxml|createole{~}object|getactiveole{~}object|w{~}script|power{~}shell|pwsh|m{~}shta|") +
        U(@"virtual{~}alloc|virtual{~}protect|create{~}thread|callwindow{~}proc|rtlmove{~}memory|create{~}process|create{~}remote|ntmap|queue{~}user|bits{~}admin|cert{~}util|\bcurl\b|https?://\d"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));

    /// <summary>Textes du programme d'installation (section [Code]) : noms de fonctions, chemins, commandes.</summary>
    public IReadOnlyList<string> CodeTexts { get; }

    public IReadOnlyList<ContainerCommand> Commands { get; }
    public IReadOnlyList<ContainerCommand> AutoStarts { get; }

    private readonly HashSet<string> _cited;

    /// <summary>
    /// Fichier que l'installateur nomme ailleurs que dans la liste de ses fichiers : il le lance, ou en fait un raccourci. (Un programme lancé sans
    /// option ne se distingue pas autrement.)
    /// </summary>
    public bool Uses(string fileName) => _cited.Contains(fileName);

    public int FileCount => _files.Count;

    private InnoContainer(Stream stream, string version, long dataOffset, string loader, byte[] engine, byte[] setup, List<StoredFile> files)
    {
        (_stream, Version, _dataOffset, LoaderCode, _engine, _files) = (stream, version, dataOffset, loader, engine, files);
        EngineCode = Fingerprint(engine);
        bool wide = version.Contains("(u)", StringComparison.Ordinal) || Newer(version, 6, 3);
        var texts = Texts(setup, wide);
        NameFiles(setup, texts);
        CodeTexts = ReadCode(setup);
        (Commands, AutoStarts) = ReadCommands(texts, CodeTexts);
        _cited = texts.Where(t => t.Value.Length is > 4 and < 400).Select(t => t.Value[(t.Value.LastIndexOfAny(['\\', '/', '}']) + 1)..].TrimEnd('"'))
            .Where(n => n.Length > 4 && n.Contains('.')).GroupBy(n => n, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1).Select(g => g.Key)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        Closed = IsClosed(texts, CodeTexts);
    }

    private static bool IsClosed(List<SetupText> texts, IReadOnlyList<string> code)
    {
        try
        {
            // Fichier à télécharger décrit dans la liste des fichiers : son adresse est suivie de sa destination.
            for (int k = 0; k + 1 < texts.Count; k++)
            {
                if (texts[k].Value.StartsWith("http", StringComparison.OrdinalIgnoreCase) && texts[k + 1].Start == texts[k].End + 4 && texts[k + 1].Value.StartsWith('{'))
                {
                    return false;
                }
            }

            return !code.Any(c => OpenDoor.IsMatch(c.Length > 2_000 ? c[..2_000] : c));
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    private static string U(string masked) => masked.Replace("{~}", "", StringComparison.Ordinal);

    private static bool Newer(string version, int major, int minor)
    {
        var m = Regex.Match(version, @"^(\d+)\.(\d+)");
        return m.Success && (int.Parse(m.Groups[1].Value) > major || (int.Parse(m.Groups[1].Value) == major && int.Parse(m.Groups[2].Value) >= minor));
    }

    // ------------------------------------------------------------------ Ouverture

    /// <summary>L'installateur, ou null si ce programme n'en est pas un (ou s'il est abîmé, ou d'une version trop ancienne).</summary>
    public static InnoContainer? Open(Stream stream)
    {
        byte[] head = ContainerReader.ReadAt(stream, 0, 4096);
        if (Layout(head) is not { } layout || layout.Sections.FirstOrDefault(s => s.Name == ".rsrc") is not { RawSize: > 64 } resources ||
            !layout.Sections.Any(s => s.Name == ".tls") || !layout.Sections.Any(s => s.Name is ".bss" or "BSS") ||
            layout.Sections.Max(s => (long)s.RawPointer + s.RawSize) > stream.Length - 256)
        {
            return null; // pas la forme d'un programme Delphi, ou rien après lui : ce n'est pas un installateur (et ses ressources ne sont pas lues pour rien)
        }

        byte[] rsrc = ContainerReader.ReadAt(stream, resources.RawPointer, (int)Math.Min(resources.RawSize, MaxResourceBytes));
        int at = rsrc.AsSpan().IndexOf(TableMagic);
        if (at < 0 || rsrc.Length - at < 64)
        {
            return null;
        }

        // Table des emplacements : 32 bits jusqu'à la version 6.4, 64 bits ensuite.
        var table = rsrc.AsSpan(at);
        uint kind = BinaryPrimitives.ReadUInt32LittleEndian(table[12..]);
        long engineAt, setupAt, dataAt;
        int length;
        if (kind == 1)
        {
            (engineAt, setupAt, dataAt, length) = (BinaryPrimitives.ReadUInt32LittleEndian(table[20..]), BinaryPrimitives.ReadUInt32LittleEndian(table[32..]),
                BinaryPrimitives.ReadUInt32LittleEndian(table[36..]), 44);
        }
        else if (kind == 2)
        {
            (engineAt, setupAt, dataAt, length) = (BinaryPrimitives.ReadInt64LittleEndian(table[24..]), BinaryPrimitives.ReadInt64LittleEndian(table[40..]),
                BinaryPrimitives.ReadInt64LittleEndian(table[48..]), 64);
        }
        else
        {
            return null;
        }

        if (Crc(table[..(length - 4)]) != BinaryPrimitives.ReadUInt32LittleEndian(table[(length - 4)..]))
        {
            return null;
        }

        byte[] id = ContainerReader.ReadAt(stream, setupAt, 128);
        if (id.Length < 128 || !id.AsSpan().StartsWith(SetupMagic))
        {
            return null;
        }

        string version = Encoding.Latin1.GetString(id, SetupMagic.Length, 40).Split('\0')[0].Replace(")", "", StringComparison.Ordinal).Replace("(", "", StringComparison.Ordinal).Trim();
        if (Encoding.Latin1.GetString(id, 0, 64).Contains("(u)", StringComparison.Ordinal))
        {
            version = version.Replace(" u", "", StringComparison.Ordinal) + " (u)";
        }

        // Depuis la version 6.5, un petit bloc décrit d'abord le chiffrement. Tout est chiffré (2) : rien ne se lit sans le mot de passe.
        long position = setupAt + 64;
        if (!HasBlock(stream, position))
        {
            if (id[68] == 2 || !HasBlock(stream, position + 53))
            {
                return null;
            }

            position += 53;
        }

        byte[] setup = ReadBlock(stream, ref position, MaxSetupBytes);
        byte[] locations = ReadBlock(stream, ref position, MaxSetupBytes);
        if (ReadLocations(stream, locations, dataAt) is not { } files)
        {
            return null;
        }

        long enginePosition = engineAt;
        byte[] engine = HasBlock(stream, enginePosition) ? ReadBlock(stream, ref enginePosition, MaxEngineBytes) : [];
        return new InnoContainer(stream, version, dataAt, Fingerprint(stream, layout), engine, setup, files);
    }

    private static readonly int[] RecordSizes = [89, 85, 87, 75, 74];

    /// <summary>Table des fichiers. La taille d'une ligne dépend de la version : celle dont toutes les lignes tombent sur un vrai morceau est la bonne.</summary>
    private static List<StoredFile>? ReadLocations(Stream stream, byte[] data, long dataAt)
    {
        if (data.Length == 0)
        {
            return [];
        }

        foreach (int size in RecordSizes.Where(s => data.Length % s == 0))
        {
            var files = new List<StoredFile>(data.Length / size);
            var chunks = new Dictionary<long, bool>();
            bool wide = size == 89, sha256 = size >= 85;
            for (int i = 0; i * size < data.Length; i++)
            {
                var r = data.AsSpan(i * size, size);
                int first = BinaryPrimitives.ReadInt32LittleEndian(r), last = BinaryPrimitives.ReadInt32LittleEndian(r[4..]);
                long start = wide ? BinaryPrimitives.ReadInt64LittleEndian(r[8..]) : BinaryPrimitives.ReadUInt32LittleEndian(r[8..]);
                var rest = r[(wide ? 16 : 12)..];
                long offset = BinaryPrimitives.ReadInt64LittleEndian(rest), length = BinaryPrimitives.ReadInt64LittleEndian(rest[8..]), packed = BinaryPrimitives.ReadInt64LittleEndian(rest[16..]);
                byte[] hash = rest.Slice(24, sha256 ? 32 : 20).ToArray();
                int flags = r[size is 74 or 75 or 87 ? 24 + 12 + (sha256 ? 32 : 20) + 16 : size - 1];
                if (first < 0 || last < first || last > 9999 || start < 0 || offset < 0 || length < 0 || packed < 0)
                {
                    break;
                }

                // Anciennes versions : 4 = appels transformés, 6 = chiffré, 7 = compressé. Depuis la 6.4.3 : 2, 3 et 4.
                bool old = size is 74 or 75 or 87;
                var file = new StoredFile(i, first, start, offset, length, packed, hash, (flags >> (old ? 4 : 2) & 1) != 0, (flags >> (old ? 6 : 3) & 1) != 0, (flags >> (old ? 7 : 4) & 1) != 0);
                if (dataAt > 0 && first == 0)
                {
                    if (!chunks.TryGetValue(start, out bool real))
                    {
                        chunks[start] = real = ContainerReader.ReadAt(stream, dataAt + start, 4).AsSpan().SequenceEqual(ChunkMagic);
                    }

                    if (!real)
                    {
                        break;
                    }
                }

                files.Add(file);
            }

            if (files.Count * size == data.Length)
            {
                return files;
            }
        }

        return null;
    }

    // ------------------------------------------------------------------ Blocs de description

    /// <summary>Un bloc commence-t-il ici (sa taille est protégée par une somme de contrôle) ?</summary>
    private static bool HasBlock(Stream stream, long at) => BlockWidth(ContainerReader.ReadAt(stream, at, 13)) != 0;

    private static int BlockWidth(ReadOnlySpan<byte> head)
    {
        if (head.Length < 13)
        {
            return 0;
        }

        uint crc = BinaryPrimitives.ReadUInt32LittleEndian(head);
        return Crc(head[4..9]) == crc ? 4 : Crc(head[4..13]) == crc ? 8 : 0;
    }

    /// <summary>Lit un bloc : morceaux de 4 096 octets contrôlés un par un, compressés ou non.</summary>
    private static byte[] ReadBlock(Stream stream, ref long position, int most)
    {
        byte[] head = ContainerReader.ReadAt(stream, position, 13);
        int width = BlockWidth(head);
        if (width == 0)
        {
            throw new InvalidDataException("bloc Inno Setup abîmé");
        }

        long stored = width == 4 ? BinaryPrimitives.ReadUInt32LittleEndian(head.AsSpan(4)) : BinaryPrimitives.ReadInt64LittleEndian(head.AsSpan(4));
        bool compressed = head[4 + width] != 0;
        position += 5 + width;
        if (stored < 0 || stored > most || stored > stream.Length - position)
        {
            throw new InvalidDataException("bloc Inno Setup trop grand");
        }

        byte[] data = ContainerReader.ReadAt(stream, position, (int)stored);
        position += stored;
        int kept = 0;
        for (int at = 0; at + 4 < data.Length; at += 4 + ChunkBytes)
        {
            int count = Math.Min(ChunkBytes, data.Length - at - 4);
            if (Crc(data.AsSpan(at + 4, count)) != BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(at)))
            {
                throw new InvalidDataException("bloc Inno Setup abîmé");
            }

            Buffer.BlockCopy(data, at + 4, data, kept, count);
            kept += count;
        }

        if (!compressed || kept == 0)
        {
            return data[..kept];
        }

        int read = 0;
        var z = Lzma.One(buffer =>
        {
            int count = Math.Min(buffer.Length, kept - read);
            data.AsSpan(read, count).CopyTo(buffer);
            read += count;
            return count;
        }, most);
        using var output = new MemoryStream(kept * 4);
        byte[] piece = new byte[64 * 1024];
        while (true)
        {
            int count;
            try
            {
                count = z.Read(piece);
            }
            catch (EndOfStreamException) when (read == kept)
            {
                throw new InvalidDataException("bloc Inno Setup tronqué");
            }

            output.Write(piece, 0, count);
            if (output.Length > most)
            {
                throw new InvalidDataException("bloc Inno Setup trop grand");
            }

            if (count < piece.Length)
            {
                return output.ToArray();
            }
        }
    }

    // ------------------------------------------------------------------ Fichiers

    public IEnumerable<ContainerEntry> Entries
    {
        get
        {
            // Un moteur inconnu est un programme comme un autre : il est jugé lui aussi.
            if (_engine.Length > 0 && !InnoCodes.KnownEngine(EngineCode))
            {
                yield return new ContainerEntry("moteur d'installation.exe", _engine.Length, () => _engine);
            }

            foreach (var file in _files.OrderBy(f => f.FirstSlice).ThenBy(f => f.Start).ThenBy(f => f.Offset))
            {
                yield return new ContainerEntry(file.Name, file.Size, () => Read(file)) { Packed = _files.Count == 1 ? file.Packed : 0 };
            }
        }
    }

    /// <summary>Contenu d'un fichier (vérifié par son empreinte). Les fichiers d'un même morceau se lisent dans l'ordre, sans revenir en arrière.</summary>
    private byte[] Read(StoredFile file)
    {
        if (file.Encrypted)
        {
            throw new InvalidDataException("protégé par un mot de passe");
        }

        if (_dataOffset <= 0 || file.FirstSlice != 0)
        {
            throw new InvalidDataException("rangé dans un autre fichier");
        }

        if (file.Size > ContainerReader.MaxBlobBytes)
        {
            throw new InvalidDataException("trop gros");
        }

        if (file.Size == 0)
        {
            _verified.Add(file);
            return [];
        }

        if (_chunk is null || _chunkStart != file.Start || _chunkPosition > file.Offset)
        {
            _chunk = OpenChunk(file);
            (_chunkStart, _chunkPosition) = (file.Start, 0);
        }

        byte[] skip = file.Offset > _chunkPosition ? new byte[(int)Math.Min(256 * 1024, file.Offset - _chunkPosition)] : [];
        while (_chunkPosition < file.Offset)
        {
            Fill(skip.AsMemory(0, (int)Math.Min(skip.Length, file.Offset - _chunkPosition)));
        }

        byte[] data = new byte[file.Size];
        Fill(data);
        if (file.Filtered)
        {
            RestoreCalls(data);
        }

        if (!(file.Hash.Length == 32 ? SHA256.HashData(data) : SHA1.HashData(data)).AsSpan().SequenceEqual(file.Hash))
        {
            throw new InvalidDataException("empreinte différente");
        }

        _verified.Add(file);
        return data;
    }

    private void Fill(Memory<byte> target)
    {
        int count = 0;
        try
        {
            count = _chunk!(target);
        }
        finally
        {
            _chunkPosition += count;
            if (count < target.Length)
            {
                _chunk = null;
            }
        }

        if (count < target.Length)
        {
            throw new EndOfStreamException("morceau Inno Setup tronqué");
        }
    }

    private Func<Memory<byte>, int> OpenChunk(StoredFile file)
    {
        long position = _dataOffset + file.Start + 4, end = position + file.Packed;
        int Pump(byte[] buffer)
        {
            byte[] piece = ContainerReader.ReadAt(_stream, position, (int)Math.Min(buffer.Length, end - position));
            piece.CopyTo(buffer, 0);
            position += piece.Length;
            return piece.Length;
        }

        if (!file.Compressed)
        {
            return target =>
            {
                byte[] piece = ContainerReader.ReadAt(_stream, position, (int)Math.Min(target.Length, end - position));
                piece.CopyTo(target);
                position += piece.Length;
                return piece.Length;
            };
        }

        long most = _files.Where(f => f.Start == file.Start && f.FirstSlice == file.FirstSlice).Max(f => f.Offset + f.Size);
        byte[] first = ContainerReader.ReadAt(_stream, position, 5);
        if (first is [0x78, ..])
        {
            var zlib = new ZLibStream(new WindowStream(_stream, position, end), CompressionMode.Decompress);
            return target => zlib.ReadAtLeast(target.Span, target.Length, throwOnEndOfStream: false);
        }

        if (first is [(byte)'B', (byte)'Z', (byte)'h', ..])
        {
            throw new InvalidDataException("compression bzip2");
        }

        // LZMA : l'octet de réglages, puis la taille du dictionnaire (toujours un nombre rond : 0 au début). LZMA2 : un petit octet, puis un premier morceau.
        var z = first is [<= 40, 1 or 2 or >= 0xE0, ..] ? Lzma.Two(Pump, most) : Lzma.One(Pump, most);
        return target => z.Read(target.Span);
    }

    /// <summary>Partie d'un flux, lue sans dépendre de sa position (d'autres lectures la déplacent).</summary>
    private sealed class WindowStream(Stream inner, long position, long end) : Stream
    {
        public override int Read(byte[] buffer, int offset, int count)
        {
            byte[] piece = ContainerReader.ReadAt(inner, position, (int)Math.Min(count, end - position));
            piece.CopyTo(buffer, offset);
            position += piece.Length;
            return piece.Length;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>
    /// Inno Setup transforme les appels des programmes avant de les compresser (l'adresse relative devient absolue). L'inverse, par tranches de
    /// 64 Ko comme lui.
    /// </summary>
    private static void RestoreCalls(byte[] data)
    {
        const int Slice = 0x10000;
        for (int slice = 0; slice < data.Length; slice += Slice)
        {
            int size = Math.Min(Slice, data.Length - slice);
            for (int i = 0; i < size - 4;)
            {
                int at = slice + i;
                if (data[at] is not (0xE8 or 0xE9))
                {
                    i++;
                    continue;
                }

                i++;
                at++;
                if (data[at + 3] is 0 or 0xFF)
                {
                    uint address = (uint)(slice + i + 4) & 0xFFFFFF;
                    uint relative = (uint)(data[at] | data[at + 1] << 8 | data[at + 2] << 16) - address;
                    if ((relative & 0x800000) != 0)
                    {
                        data[at + 3] = (byte)~data[at + 3];
                    }

                    (data[at], data[at + 1], data[at + 2]) = ((byte)relative, (byte)(relative >> 8), (byte)(relative >> 16));
                }

                i += 4;
            }
        }
    }

    // ------------------------------------------------------------------ Description de l'installation

    /// <summary>Texte de la description : place du premier caractère, place juste après, contenu.</summary>
    private readonly record struct SetupText(int Start, int End, string Value);

    /// <summary>Textes rangés dans la description (longueur, puis caractères), dans l'ordre. Un texte vide n'est noté que juste après un autre.</summary>
    private static List<SetupText> Texts(byte[] setup, bool wide)
    {
        var texts = new List<SetupText>();
        bool follows = false;
        for (int i = 0; i + 4 <= setup.Length && texts.Count < 400_000;)
        {
            uint length = BinaryPrimitives.ReadUInt32LittleEndian(setup.AsSpan(i));
            if (length == 0 && follows)
            {
                texts.Add(new SetupText(i + 4, i + 4, ""));
                i += 4;
                continue;
            }

            if (length is > 1 and < 65_536 && (!wide || (length & 1) == 0) && i + 4 + length <= setup.Length && Readable(setup.AsSpan(i + 4, (int)length), wide))
            {
                string value = (wide ? Encoding.Unicode : Encoding.Latin1).GetString(setup, i + 4, (int)length);
                texts.Add(new SetupText(i + 4, i + 4 + (int)length, value));
                i += 4 + (int)length;
                follows = true;
                continue;
            }

            follows = false;
            i++;
        }

        return texts;
    }

    private static bool Readable(ReadOnlySpan<byte> data, bool wide)
    {
        for (int i = 0; i < data.Length; i += wide ? 2 : 1)
        {
            int c = wide ? data[i] | data[i + 1] << 8 : data[i];
            if (c < 0x20 && c is not (9 or 10 or 13) || c is 0x7F or >= 0xFFFE || (wide && c is >= 0xD800 and < 0xE000 or >= 0x3400 and < 0x4E00))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Donne à chaque fichier son nom : dans la liste des fichiers, la destination (« {app}\outil.exe ») est suivie d'autres textes, de deux
    /// versions de Windows (20 octets), puis du numéro du fichier.
    /// </summary>
    private void NameFiles(byte[] setup, List<SetupText> texts)
    {
        // Presque toujours « Windows 7 » ou « Windows 10 » sans numéro exact ; sinon, second passage pour les fichiers restés sans nom.
        NameFiles(setup, texts, exactBuild: false);
        if (_files.Any(f => f.Name.Length == 0))
        {
            NameFiles(setup, texts, exactBuild: true);
        }

        foreach (var file in _files.Where(f => f.Name.Length == 0 || f.Name.EndsWith('/')))
        {
            file.Name += $"fichier {file.Index + 1}";
        }
    }

    private void NameFiles(byte[] setup, List<SetupText> texts, bool exactBuild)
    {
        for (int k = 0; k < texts.Count; k++)
        {
            string name = texts[k].Value;
            if (name.Length < 6 || name[0] != '{' || name.Contains('\n') || name.IndexOf('}') is not (> 0 and < 60))
            {
                continue;
            }

            int last = k;
            while (last + 1 < texts.Count && texts[last + 1].Start == texts[last].End + 4 && last - k < 24)
            {
                last++;
            }

            // Après la destination : huit textes puis les versions de Windows ; depuis la 6.5, quatorze textes, une empreinte et son genre
            // (33 octets), puis les versions. Rien d'autre : un dossier ou une clé du registre ne doit pas donner son nom à un fichier.
            if (last >= k + 14 && setup.Length > texts[k + 14].End + 32 && setup[texts[k + 14].End + 32] <= 3 && Take(texts[k + 14].End + 33))
            {
                continue;
            }

            if (last >= k + 8)
            {
                Take(texts[k + 8].End);
            }

            bool Take(int versions)
            {
                int at = versions + 20;
                if (at + 4 > setup.Length || setup[versions + 7] is not (5 or 6 or 10) || !(exactBuild || setup[versions + 4] == 0) ||
                    BinaryPrimitives.ReadInt32LittleEndian(setup.AsSpan(at)) is not (>= 0 and var index) || index >= _files.Count || _files[index].Name.Length != 0)
                {
                    return false;
                }

                _files[index].Name = name[(name.IndexOf('}') + 1)..].TrimStart('\\').Replace('\\', '/');
                return true;
            }
        }
    }

    private static readonly byte[] CodeMagic = "IFPS"u8.ToArray();

    /// <summary>Textes du programme d'installation compilé : suites d'au moins 4 caractères, simples ou larges.</summary>
    private static List<string> ReadCode(byte[] setup)
    {
        int at = setup.AsSpan().IndexOf(CodeMagic);
        if (at < 4)
        {
            return [];
        }

        long length = BinaryPrimitives.ReadUInt32LittleEndian(setup.AsSpan(at - 4));
        var code = setup.AsSpan(at, (int)Math.Min(length is > 0 and < 32 * 1024 * 1024 ? length : 0, setup.Length - at));
        var texts = new List<string>();
        var run = new StringBuilder();
        for (int i = 0; i < code.Length && texts.Count < 100_000;)
        {
            int current = run.Length > 0 ? run[0] : 0;
            bool printable = code[i] is >= 0x20 and < 0x7F, spaced = i + 1 < code.Length && code[i + 1] == 0;
            int step = !printable || current == 2 && !spaced ? 0
                : current != 0 ? current
                : spaced && i + 3 < code.Length && code[i + 2] is >= 0x20 and < 0x7F && code[i + 3] == 0 ? 2 : 1;
            if (step == 0)
            {
                if (run.Length > 4)
                {
                    texts.Add(run.ToString(1, run.Length - 1));
                }

                i += current == 0 || !printable ? 1 : 0;
                run.Clear();
                continue;
            }

            if (run.Length == 0)
            {
                run.Append((char)step);
            }

            run.Append((char)code[i]);
            i += step;
        }

        if (run.Length > 4)
        {
            texts.Add(run.ToString(1, run.Length - 1));
        }

        return texts;
    }

    private static readonly Regex Program = new(@"^""?(?:\{[^}]{1,80}\}|[A-Za-z]:\\|[\w .+()-]{1,60}$)[^""<>|]*$", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    private static readonly Regex Tool = new(
        @"^(?:.*[\\}])?(?:powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|msiexec|schtasks|reg|net|net1|netsh|sc|bitsadmin|certutil|curl|wmic|attrib|icacls|taskkill|vssadmin|bcdedit|wevtutil)(?:\.exe)?$|^\{cmd\}$|^>",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>Texte qui ressemble à des options de commande, et pas à une phrase ou à un nom de fichier voisin.</summary>
    private static readonly Regex Options = new(
        U(@"^\s*(?:[/-]\w|(?:create|config|delete|start|stop|add|query|advfirewall|firewall|interface|http|wlan|process|shadow{~}copy|user|localgroup|java{~}script:|vb{~}script:|https?://)\b)|") +
        @"\s[/-]\w|\.dll\s*,",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    private static readonly Regex RunKey = new(@"\\CurrentVersion\\Run(?:Once)?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>Programmes lancés avec leurs options (sections [Run], [UninstallRun], [Icons] et [Code]) et inscriptions au démarrage de Windows.</summary>
    private static (List<ContainerCommand> Commands, List<ContainerCommand> AutoStarts) ReadCommands(List<SetupText> texts, IReadOnlyList<string> code)
    {
        var commands = new List<ContainerCommand>();
        var starts = new List<ContainerCommand>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void Add(List<ContainerCommand> list, string origin, string program, string options)
        {
            string image = Expand(program.Trim().Trim('"').TrimStart('>'));
            string line = $"\"{image}\" {Expand(options)}".Trim();
            if (list.Count < 200 && line.Length < 8_000 && seen.Add(origin + line))
            {
                list.Add(new ContainerCommand(origin, image, line));
            }
        }

        for (int k = 0; k + 1 < texts.Count; k++)
        {
            string value = texts[k].Value;
            bool joined = texts[k + 1].Start == texts[k].End + 4;
            if (value.Length is < 3 or > 400 || !joined)
            {
                continue;
            }

            string next = texts[k + 1].Value;
            if (RunKey.IsMatch(value) && k + 2 < texts.Count && texts[k + 2].Start == texts[k + 1].End + 4 && texts[k + 2].Value.Length > 2)
            {
                string data = Expand(texts[k + 2].Value);
                starts.Add(new ContainerCommand("clé Run", data, data));
            }
            else if (value.Contains("startup}", StringComparison.OrdinalIgnoreCase) && next.Length > 4 && k + 2 < texts.Count)
            {
                Add(starts, "dossier Démarrage", next, texts[k + 2].Start == texts[k + 1].End + 4 ? texts[k + 2].Value : "");
            }
            else if (Tool.IsMatch(value) || next.Length > 1 && value.Contains(".exe", StringComparison.OrdinalIgnoreCase) && Program.IsMatch(value))
            {
                Add(commands, "installation", value, next);
            }
        }

        // Dans le programme compilé, un appel range ses textes côte à côte, dans un ordre qui dépend de l'écriture : les deux voisins sont essayés.
        for (int k = 0; k < code.Count; k++)
        {
            if (code[k].Length > 200 || !Tool.IsMatch(code[k]) || code[k][0] == '>')
            {
                continue;
            }

            foreach (int n in new[] { k - 1, k + 1 })
            {
                if (n >= 0 && n < code.Count && Options.IsMatch(code[n]))
                {
                    Add(commands, "programme d'installation", code[k], code[n]);
                }
            }
        }

        return (commands, starts);
    }

    private static readonly Regex Constant = new(@"\{(?<n>[a-z0-9]+)(?::[^{}]*)?\}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>« {sys}\x.exe » → « C:\Windows\System32\x.exe ».</summary>
    private static string Expand(string text)
    {
        if (!text.Contains('{'))
        {
            return text;
        }

        try
        {
            return Constant.Replace(text, m => m.Groups["n"].Value.ToLowerInvariant() switch
            {
                "sys" or "sysnative" or "syswow64" or "sysuserinfo" => @"C:\Windows\System32",
                "cmd" => @"C:\Windows\System32\cmd.exe",
                "win" => @"C:\Windows",
                "app" => @"C:\Program Files\Application",
                "tmp" => @"C:\Users\utilisateur\AppData\Local\Temp\is-ABCDE.tmp",
                "pf" or "pf32" or "pf64" or "autopf" or "autopf32" or "autopf64" or "commonpf" or "commonpf32" or "commonpf64" => @"C:\Program Files",
                "localappdata" or "userpf" => @"C:\Users\utilisateur\AppData\Local",
                "userappdata" => @"C:\Users\utilisateur\AppData\Roaming",
                "commonappdata" or "autoappdata" => @"C:\ProgramData",
                "sd" => "C:",
                "src" => @"C:\Users\utilisateur\Downloads",
                "uninstallexe" => @"C:\Program Files\Application\unins000.exe",
                _ => m.Value
            });
        }
        catch (RegexMatchTimeoutException)
        {
            return text;
        }
    }

    // ------------------------------------------------------------------ Empreinte d'un programme sans ses ressources

    private sealed record Part(string Name, uint VirtualSize, uint Address, uint RawSize, uint RawPointer, uint Characteristics);

    private sealed record Shape(byte[] Identity, List<Part> Sections);

    /// <summary>Sections du programme, et ce qui, dans son en-tête, décide de ce qui s'exécute.</summary>
    private static Shape? Layout(byte[] head)
    {
        if (head.Length < 512 || head[0] != 'M' || head[1] != 'Z')
        {
            return null;
        }

        int pe = BinaryPrimitives.ReadInt32LittleEndian(head.AsSpan(0x3C));
        if (pe is < 64 or > 1024 || BinaryPrimitives.ReadUInt32LittleEndian(head.AsSpan(pe)) != 0x4550)
        {
            return null;
        }

        int count = BinaryPrimitives.ReadUInt16LittleEndian(head.AsSpan(pe + 6)), size = BinaryPrimitives.ReadUInt16LittleEndian(head.AsSpan(pe + 20));
        int optional = pe + 24, table = optional + size;
        if (count is 0 or > 24 || size is < 200 or > 400 || table + 40 * count > head.Length)
        {
            return null;
        }

        var sections = new List<Part>(count);
        for (int i = 0; i < count; i++)
        {
            var s = head.AsSpan(table + 40 * i, 40);
            sections.Add(new Part(Encoding.Latin1.GetString(s[..8]).TrimEnd('\0'), BinaryPrimitives.ReadUInt32LittleEndian(s[8..]), BinaryPrimitives.ReadUInt32LittleEndian(s[12..]),
                BinaryPrimitives.ReadUInt32LittleEndian(s[16..]), BinaryPrimitives.ReadUInt32LittleEndian(s[20..]), BinaryPrimitives.ReadUInt32LittleEndian(s[36..])));
        }

        // Type de processeur, point d'entrée, base, protections, et tous les répertoires sauf ressources, signature et relogements.
        bool wide = BinaryPrimitives.ReadUInt16LittleEndian(head.AsSpan(optional)) == 0x20B;
        int directories = optional + (wide ? 112 : 96);
        using var identity = new MemoryStream();
        identity.Write(head, pe + 4, 2);
        identity.Write(head, optional + 16, 4);
        identity.Write(head, optional + 24, 8);
        identity.Write(head, optional + 68, 4);
        for (int d = 0; d < 16 && directories + 8 * d + 8 <= table; d++)
        {
            if (d is not (2 or 4 or 5))
            {
                identity.Write(head, directories + 8 * d, 8);
            }
        }

        return new Shape(identity.ToArray(), sections);
    }

    private static string Fingerprint(Stream stream, Shape shape)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(shape.Identity);
        foreach (var s in shape.Sections.Where(s => s.Name is not (".rsrc" or ".reloc")))
        {
            hash.AppendData(Encoding.Latin1.GetBytes($"{s.Name}|{s.VirtualSize}|{s.Address}|{s.RawSize}|{s.Characteristics}|"));
            hash.AppendData(ContainerReader.ReadAt(stream, s.RawPointer, (int)Math.Min(s.RawSize, MaxEngineBytes)));
        }

        // Les sections laissées de côté ne doivent pas pouvoir s'exécuter.
        foreach (var s in shape.Sections.Where(s => s.Name is ".rsrc" or ".reloc"))
        {
            hash.AppendData(Encoding.Latin1.GetBytes($"{s.Name}|{s.Characteristics}|"));
        }

        return Convert.ToHexStringLower(hash.GetHashAndReset().AsSpan(0, 16));
    }

    private static string Fingerprint(byte[] program)
    {
        using var stream = new MemoryStream(program, writable: false);
        return Layout(ContainerReader.ReadAt(stream, 0, 4096)) is { } shape ? Fingerprint(stream, shape) : "";
    }

    /// <summary>
    /// Ce programme est-il le moteur d'une version connue d'Inno Setup (le chargeur le pose dans un dossier temporaire et le lance), ou son
    /// programme de désinstallation, qui est le même ? Il n'exécute que la description qu'on lui donne, jugée avec l'installateur.
    /// </summary>
    public static bool IsKnownEngine(Stream stream)
    {
        if (Layout(ContainerReader.ReadAt(stream, 0, 4096)) is not { } shape || shape.Sections.Count is < 7 or > 12 ||
            shape.Sections.Sum(s => (long)s.RawSize) > MaxEngineBytes)
        {
            return false;
        }

        return InnoCodes.KnownEngine(Fingerprint(stream, shape));
    }

    // ------------------------------------------------------------------ Somme de contrôle

    private static readonly uint[] CrcTable = BuildCrc();

    private static uint[] BuildCrc()
    {
        var table = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            uint c = i;
            for (int k = 0; k < 8; k++)
            {
                c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1;
            }

            table[i] = c;
        }

        return table;
    }

    private static uint Crc(ReadOnlySpan<byte> data)
    {
        uint crc = uint.MaxValue;
        foreach (byte b in data)
        {
            crc = CrcTable[(byte)(crc ^ b)] ^ (crc >> 8);
        }

        return ~crc;
    }

    public void Dispose()
    {
    }
}
