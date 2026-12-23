using System.Buffers.Binary;

namespace Rempart.Core.Engine.Ml;

/// <summary>
/// Lecture d'un fichier PE qui reproduit pefile 2024.8.26 (bibliothèque Python utilisée pour EMBER2024),
/// y compris ses tolérances et ses particularités : le cerveau de Rempart a appris sur des chiffres calculés
/// par pefile, il doit donc voir les fichiers exactement comme lui. Seules les parties utiles aux
/// caractéristiques EMBER sont lues (en-têtes, sections, importations, exportations, relocalisations,
/// configuration de chargement, en-tête Rich). Le fichier n'est jamais exécuté.
/// </summary>
internal sealed class EmberPe
{
    private const uint MaxImportSymbols = 0x2000;
    private const int MaxImportNameLength = 0x200;
    private const int MaxDllLength = 0x200;
    private const int MaxSymbolNameLength = 0x200;
    private const int MaxSections = 0x800;
    private const int MaxSymbolExports = 0x2000;
    private const int MaxRepeatedSymbol = 120;

    public readonly ReadOnlyMemory<byte> Data;

    // En-tête DOS : les 17 membres retenus par thrember, dans son ordre.
    public readonly uint[] DosMembers = new uint[17];

    // En-tête COFF.
    public ushort Machine;
    public ushort NumberOfSections;
    public uint TimeDateStamp;
    public uint PointerToSymbolTable;
    public uint NumberOfSymbols;
    public ushort SizeOfOptionalHeader;
    public ushort Characteristics;

    // En-tête optionnel.
    public int OptionalHeaderOffset;
    public ushort Magic;
    public bool Is64;            // PE32+
    public bool KnownType;       // Magic = 0x10B ou 0x20B (PE_TYPE de pefile)
    public byte MajorLinkerVersion;
    public byte MinorLinkerVersion;
    public uint SizeOfCode;
    public uint SizeOfInitializedData;
    public uint SizeOfUninitializedData;
    public uint AddressOfEntryPoint;
    public uint BaseOfCode;
    public ulong ImageBase;
    public uint SectionAlignment;
    public uint FileAlignment;
    public ushort MajorOperatingSystemVersion;
    public ushort MinorOperatingSystemVersion;
    public ushort MajorImageVersion;
    public ushort MinorImageVersion;
    public ushort MajorSubsystemVersion;
    public ushort MinorSubsystemVersion;
    public uint SizeOfImage;
    public uint SizeOfHeaders;
    public uint CheckSum;
    public ushort Subsystem;
    public ushort DllCharacteristics;
    public ulong SizeOfStackReserve;
    public ulong SizeOfStackCommit;
    public ulong SizeOfHeapReserve;
    public ulong SizeOfHeapCommit;
    public uint NumberOfRvaAndSizes;

    public readonly List<(uint VirtualAddress, uint Size)> DataDirectories = [];

    /// <summary>Sections, triées par adresse virtuelle comme pefile le fait après lecture.</summary>
    public List<Section> Sections = [];

    /// <summary>DIRECTORY_ENTRY_IMPORT : null si absent (pefile ne crée pas l'attribut).</summary>
    public List<ImportDll>? Imports;

    /// <summary>DIRECTORY_ENTRY_EXPORT.symbols : null si absent.</summary>
    public List<ExportSymbol>? Exports;

    public bool HasRelocs;
    public bool HasDynamicRelocs;

    /// <summary>RICH_HEADER.values : null si pas d'en-tête Rich.</summary>
    public List<uint>? RichValues;

    private int _headerLength;
    private Section? _lastUsed;
    private uint _totalImportSymbols;

    private EmberPe(ReadOnlyMemory<byte> data) => Data = data;

    /// <summary>Lit le fichier comme pefile.PE(data=...) ; null quand pefile (via thrember) le refuserait.</summary>
    public static EmberPe? TryParse(ReadOnlyMemory<byte> data)
    {
        try
        {
            var pe = new EmberPe(data);
            pe.Parse();
            return pe;
        }
        catch (NotPeException)
        {
            return null;
        }
    }

    // ------------------------------------------------------------------ lecture principale (pefile.__parse__)

    private void Parse()
    {
        ReadOnlySpan<byte> d = Data.Span;
        if (d.Length < 64)
        {
            throw new NotPeException();
        }

        ushort eMagic = U16(d, 0);
        if (eMagic == 0x4D5A || eMagic != 0x5A4D)
        {
            throw new NotPeException();
        }

        // e_magic … e_ovno, e_oemid, e_oeminfo, e_lfanew.
        for (int i = 0; i < 14; i++)
        {
            DosMembers[i] = U16(d, i * 2);
        }

        DosMembers[14] = U16(d, 36);
        DosMembers[15] = U16(d, 38);
        uint eLfanew = U32(d, 60);
        DosMembers[16] = eLfanew;
        if (eLfanew > d.Length)
        {
            throw new NotPeException();
        }

        long nt = eLfanew;
        if (d.Length - nt < 4)
        {
            throw new NotPeException();
        }

        uint signature = U32(d, (int)nt);
        uint low = signature & 0xFFFF;
        if (signature == 0 || low == 0x454E || low == 0x454C || low == 0x584C || low == 0x5A56 || signature != 0x00004550)
        {
            throw new NotPeException();
        }

        if (d.Length - (nt + 4) < 20)
        {
            throw new NotPeException();
        }

        int fh = (int)nt + 4;
        Machine = U16(d, fh);
        NumberOfSections = U16(d, fh + 2);
        TimeDateStamp = U32(d, fh + 4);
        PointerToSymbolTable = U32(d, fh + 8);
        NumberOfSymbols = U32(d, fh + 12);
        SizeOfOptionalHeader = U16(d, fh + 16);
        Characteristics = U16(d, fh + 18);

        long opt = nt + 24;
        OptionalHeaderOffset = (int)opt;
        long sectionsOffset = opt + SizeOfOptionalHeader;

        // En-tête optionnel : pefile complète par des zéros s'il manque des octets (à partir de 69 / 73 octets).
        long available = Math.Max(0, Math.Min(d.Length - opt, 0x200));
        if (available < 69)
        {
            throw new NotPeException();
        }

        byte[] oh = new byte[0x200];
        d.Slice(checked((int)opt), (int)available).CopyTo(oh);
        Magic = U16(oh, 0);
        if (Magic == 0x20B)
        {
            if (available < 73)
            {
                throw new NotPeException();
            }

            Is64 = true;
        }

        KnownType = Magic is 0x10B or 0x20B;
        MajorLinkerVersion = oh[2];
        MinorLinkerVersion = oh[3];
        SizeOfCode = U32(oh, 4);
        SizeOfInitializedData = U32(oh, 8);
        SizeOfUninitializedData = U32(oh, 12);
        AddressOfEntryPoint = U32(oh, 16);
        BaseOfCode = U32(oh, 20);
        ImageBase = Is64 ? U64(oh, 24) : U32(oh, 28);
        SectionAlignment = U32(oh, 32);
        FileAlignment = U32(oh, 36);
        MajorOperatingSystemVersion = U16(oh, 40);
        MinorOperatingSystemVersion = U16(oh, 42);
        MajorImageVersion = U16(oh, 44);
        MinorImageVersion = U16(oh, 46);
        MajorSubsystemVersion = U16(oh, 48);
        MinorSubsystemVersion = U16(oh, 50);
        SizeOfImage = U32(oh, 56);
        SizeOfHeaders = U32(oh, 60);
        CheckSum = U32(oh, 64);
        Subsystem = U16(oh, 68);
        DllCharacteristics = U16(oh, 70);
        if (Is64)
        {
            SizeOfStackReserve = U64(oh, 72);
            SizeOfStackCommit = U64(oh, 80);
            SizeOfHeapReserve = U64(oh, 88);
            SizeOfHeapCommit = U64(oh, 96);
            NumberOfRvaAndSizes = U32(oh, 108);
        }
        else
        {
            SizeOfStackReserve = U32(oh, 72);
            SizeOfStackCommit = U32(oh, 76);
            SizeOfHeapReserve = U32(oh, 80);
            SizeOfHeapCommit = U32(oh, 84);
            NumberOfRvaAndSizes = U32(oh, 92);
        }

        // Répertoires de données : lus juste après la partie fixe, quelle que soit SizeOfOptionalHeader.
        int fixedSize = Is64 ? 112 : 96;
        long offset = opt + fixedSize;
        long rvaCount = NumberOfRvaAndSizes & 0x7FFFFFFF;
        for (long i = 0; i < rvaCount; i++)
        {
            if (d.Length - offset == 0 || i >= 16)
            {
                break;
            }

            uint va = 0, size = 0;
            if (d.Length - offset >= 8)
            {
                va = U32(d, (int)offset);
                size = U32(d, (int)offset + 4);
            }
            else if (d.Length - offset > 0)
            {
                byte[] tmp = new byte[8];
                d[checked((int)offset)..].CopyTo(tmp);
                va = U32(tmp, 0);
                size = U32(tmp, 4);
            }

            DataDirectories.Add((va, size));
            offset += 8;
            if (offset >= opt + fixedSize + 8 * 16)
            {
                break;
            }
        }

        long afterSections = ParseSections(sectionsOffset);

        long lowest = long.MaxValue;
        foreach (Section s in Sections)
        {
            if (s.PointerToRawData > 0)
            {
                lowest = Math.Min(lowest, AdjustPointerToRawData(s.PointerToRawData));
            }
        }

        _headerLength = (int)Math.Min(d.Length, lowest == long.MaxValue || lowest == 0 || lowest < afterSections ? afterSections : lowest);

        // pefile vérifie le point d'entrée ici (avertissements seulement), ce qui fixe sa « dernière section utilisée ».
        if (GetSectionByRva(AddressOfEntryPoint) is not null)
        {
            GetOffsetFromRva(AddressOfEntryPoint);
        }

        ParseDataDirectories();
        ParseRichHeader();
    }

    private long ParseSections(long offset)
    {
        ReadOnlySpan<byte> d = Data.Span;
        var list = new List<Section>();
        for (int i = 0; i < NumberOfSections; i++)
        {
            if (i >= MaxSections)
            {
                break;
            }

            long so = offset + 40L * i;
            ReadOnlySpan<byte> raw = PySlice(d, d.Length, so, so + 40);
            if (raw.Length == 40 && raw.IndexOfAnyExcept((byte)0) < 0)
            {
                break;
            }

            if (raw.Length == 0)
            {
                break;
            }

            if (raw.Length < 40)
            {
                throw new NotPeException(); // pefile : PEFormatError non rattrapée → fichier refusé
            }

            var s = new Section(this)
            {
                Name = raw[..8].ToArray(),
                MiscVirtualSize = BinaryPrimitives.ReadUInt32LittleEndian(raw[8..]),
                VirtualAddress = BinaryPrimitives.ReadUInt32LittleEndian(raw[12..]),
                SizeOfRawData = BinaryPrimitives.ReadUInt32LittleEndian(raw[16..]),
                PointerToRawData = BinaryPrimitives.ReadUInt32LittleEndian(raw[20..]),
                Characteristics = BinaryPrimitives.ReadUInt32LittleEndian(raw[36..]),
            };

            int errors = 0;
            if ((long)s.SizeOfRawData + s.PointerToRawData > d.Length)
            {
                errors++;
            }

            if (AdjustPointerToRawData(s.PointerToRawData) > d.Length)
            {
                errors++;
            }

            if (s.MiscVirtualSize > 0x10000000)
            {
                errors++;
            }

            if (AdjustSectionAlignment(s.VirtualAddress) > 0x10000000)
            {
                errors++;
            }

            if (FileAlignment != 0 && s.PointerToRawData % FileAlignment != 0)
            {
                errors++;
            }

            if (errors >= 3)
            {
                break;
            }

            list.Add(s);
        }

        // Tri stable par adresse virtuelle, puis adresse de la section suivante (pefile).
        Sections = [.. list.OrderBy(s => s.VirtualAddress)];
        for (int i = 0; i < Sections.Count; i++)
        {
            Sections[i].NextSectionVirtualAddress = i + 1 < Sections.Count ? Sections[i + 1].VirtualAddress : null;
            Sections[i].Prepare();
        }

        return NumberOfSections > 0 && Sections.Count > 0 ? offset + 40L * NumberOfSections : offset;
    }

    // ------------------------------------------------------------------ outils d'adresses (pefile)

    public long AdjustPointerToRawData(long value) => value & ~0x1FFL;

    public long AdjustSectionAlignment(long value)
    {
        long sectionAlignment = SectionAlignment;
        if (sectionAlignment < 0x1000)
        {
            sectionAlignment = FileAlignment;
        }

        return sectionAlignment != 0 && value % sectionAlignment != 0 ? sectionAlignment * (value / sectionAlignment) : value;
    }

    public Section? GetSectionByRva(long rva)
    {
        if (_lastUsed is not null && _lastUsed.ContainsRva(rva))
        {
            return _lastUsed;
        }

        foreach (Section s in Sections)
        {
            if (s.ContainsRva(rva))
            {
                _lastUsed = s;
                return s;
            }
        }

        return null;
    }

    public long GetOffsetFromRva(long rva)
    {
        Section? s = GetSectionByRva(rva);
        if (s is null)
        {
            if (rva < Data.Length)
            {
                return rva;
            }

            throw new PeFormatException();
        }

        return s.GetOffsetFromRva(rva);
    }

    /// <summary>pefile PE.get_data(rva, length).</summary>
    public ReadOnlySpan<byte> GetData(long rva, long length)
    {
        Section? s = GetSectionByRva(rva);
        if (s is null)
        {
            if (rva < _headerLength)
            {
                return PySlice(Data.Span, _headerLength, rva, rva + length);
            }

            if (rva < Data.Length)
            {
                return PySlice(Data.Span, Data.Length, rva, rva + length);
            }

            throw new PeFormatException();
        }

        return s.GetData(rva, length);
    }

    /// <summary>pefile get_string_at_rva : octets jusqu'au premier zéro (au plus maxLength).</summary>
    public byte[] GetStringAtRva(long rva, int maxLength)
    {
        Section? s = GetSectionByRva(rva);
        ReadOnlySpan<byte> raw = s is null ? PySlice(Data.Span, Data.Length, rva, rva + maxLength) : s.GetData(rva, maxLength);
        int end = raw.IndexOf((byte)0);
        return (end >= 0 ? raw[..end] : raw).ToArray();
    }

    /// <summary>Tranche façon Python (indices négatifs comptés depuis la fin, bornes rognées).</summary>
    public static ReadOnlySpan<byte> PySlice(ReadOnlySpan<byte> data, int length, long start, long end)
    {
        length = Math.Min(length, data.Length);
        if (start < 0)
        {
            start = Math.Max(0, start + length);
        }
        else if (start > length)
        {
            start = length;
        }

        if (end < 0)
        {
            end = Math.Max(0, end + length);
        }
        else if (end > length)
        {
            end = length;
        }

        return end <= start ? [] : data.Slice((int)start, (int)(end - start));
    }

    // ------------------------------------------------------------------ répertoires de données (pefile.parse_data_directories)

    private void ParseDataDirectories()
    {
        // Ordre de pefile : IMPORT, EXPORT, RESOURCE, DEBUG, BASERELOC, TLS, LOAD_CONFIG… ; il s'arrête au premier
        // répertoire absent de la liste (même si les suivants existent).
        int count = DataDirectories.Count;
        if (count <= 1)
        {
            return;
        }

        (uint importVa, uint importSize) = DataDirectories[1];
        if (importVa != 0)
        {
            Imports = Guard(() => ParseImportDirectory(importVa));
        }

        (uint exportVa, uint exportSize) = DataDirectories[0];
        if (exportVa != 0)
        {
            Exports = Guard(() => ParseExportDirectory(exportVa, exportSize));
        }

        if (count <= 6)
        {
            return; // RESOURCE (2) puis DEBUG (6) : pefile s'arrête si DEBUG manque
        }

        (uint debugVa, uint debugSize) = DataDirectories[6];
        if (debugVa != 0)
        {
            Guard<object>(() =>
            {
                CheckDebugDirectory(debugVa, debugSize);
                return null;
            });
        }

        (uint relocVa, uint relocSize) = DataDirectories[5];
        if (relocVa != 0)
        {
            HasRelocs = Guard(() => FirstRelocationBlockIsValid(relocVa, relocSize));
        }

        if (count <= 10)
        {
            return; // TLS (9) puis LOAD_CONFIG (10)
        }

        (uint loadConfigVa, _) = DataDirectories[10];
        if (loadConfigVa != 0)
        {
            HasDynamicRelocs = Guard(() => ParseLoadConfigDynamicRelocs(loadConfigVa));
        }

        _ = importSize;
    }

    /// <summary>
    /// pefile.parse_debug_directory : seul effet utile ici, l'entrée de type 20 (EX_DLLCHARACTERISTICS) dont les données
    /// font moins de 4 octets fait planter pefile (AttributeError), et thrember considère alors le fichier comme non PE.
    /// </summary>
    private void CheckDebugDirectory(long rva, long size)
    {
        const int entrySize = 28;
        long entries = size / entrySize;
        for (long idx = 0; idx < entries; idx++)
        {
            long entryRva = rva + entrySize * idx;
            ReadOnlySpan<byte> entry;
            try
            {
                entry = GetData(entryRva, entrySize);
            }
            catch (PeFormatException)
            {
                return; // pefile : avertissement puis abandon du répertoire
            }

            GetOffsetFromRva(entryRva); // évalué avant le contrôle de taille ; peut lever PEFormatError
            if (entry.Length < entrySize)
            {
                return;
            }

            uint type = BinaryPrimitives.ReadUInt32LittleEndian(entry[12..]);
            if (type == 20)
            {
                long sizeOfData = BinaryPrimitives.ReadUInt32LittleEndian(entry[16..]);
                long pointer = BinaryPrimitives.ReadUInt32LittleEndian(entry[24..]);
                if (PySlice(Data.Span, Data.Length, pointer, pointer + sizeOfData).Length < 4)
                {
                    throw new NotPeException();
                }
            }
        }
    }

    /// <summary>Une PEFormatError dans un répertoire n'arrête que ce répertoire (pefile la rattrape).</summary>
    private static T? Guard<T>(Func<T?> parse)
    {
        try
        {
            return parse();
        }
        catch (PeFormatException)
        {
            return default;
        }
    }

    // ------------------------------------------------------------------ importations

    private List<ImportDll>? ParseImportDirectory(long rva)
    {
        var dlls = new List<ImportDll>();
        int errorCount = 0;
        while (true)
        {
            ReadOnlySpan<byte> desc;
            try
            {
                desc = GetData(rva, 20);
            }
            catch (PeFormatException)
            {
                break;
            }

            long fileOffset = GetOffsetFromRva(rva);
            if (desc.Length < 20 || desc.IndexOfAnyExcept((byte)0) < 0)
            {
                break;
            }

            uint originalFirstThunk = BinaryPrimitives.ReadUInt32LittleEndian(desc);
            uint nameRva = BinaryPrimitives.ReadUInt32LittleEndian(desc[12..]);
            uint firstThunk = BinaryPrimitives.ReadUInt32LittleEndian(desc[16..]);
            rva += 20;

            long maxLength = Data.Length - fileOffset;
            if (rva > originalFirstThunk || rva > firstThunk)
            {
                maxLength = Math.Max(rva - originalFirstThunk, rva - firstThunk);
            }

            List<ImportSymbol> symbols = [];
            try
            {
                symbols = ParseImports(originalFirstThunk, firstThunk, maxLength);
            }
            catch (PeFormatException)
            {
            }

            if (errorCount > 5)
            {
                break;
            }

            if (symbols.Count == 0)
            {
                errorCount++;
                continue;
            }

            byte[] dll = GetStringAtRva(nameRva, MaxDllLength);
            if (!IsValidDosFilename(dll))
            {
                dll = "*invalid*"u8.ToArray();
            }

            if (dll.Length > 0)
            {
                string dllName = System.Text.Encoding.ASCII.GetString(dll);
                string dllLower = dllName.ToLowerInvariant();
                foreach (ImportSymbol symbol in symbols)
                {
                    if (symbol.Name is null && symbol.Ordinal is { } ordinal)
                    {
                        symbol.Name = EmberTables.OrdinalName(dllLower, ordinal);
                    }
                }

                dlls.Add(new ImportDll(dllName, symbols));
            }
        }

        return dlls.Count > 0 ? dlls : null;
    }

    private List<ImportSymbol> ParseImports(long originalFirstThunk, long firstThunk, long maxLength)
    {
        List<ulong>? ilt = GetImportTable(originalFirstThunk, maxLength);
        List<ulong>? iat = GetImportTable(firstThunk, maxLength);
        if ((iat is null || iat.Count == 0) && (ilt is null || ilt.Count == 0))
        {
            return [];
        }

        List<ulong> table = ilt is { Count: > 0 } ? ilt : iat!;
        ulong ordinalFlag = Is64 ? 0x8000000000000000UL : 0x80000000UL;
        ulong addressMask = Is64 ? 0x7FFFFFFFFFFFFFFFUL : 0x7FFFFFFFUL;

        var symbols = new List<ImportSymbol>();
        int numInvalid = 0;
        for (int idx = 0; idx < table.Count; idx++)
        {
            ulong addressOfData = table[idx];
            int? ordinal = null;
            byte[]? name = null;
            if ((addressOfData & ordinalFlag) != 0)
            {
                ordinal = (int)(addressOfData & 0xFFFF);
            }
            else
            {
                try
                {
                    GetData(Rva(addressOfData & addressMask), 2);
                    name = GetStringAtRva(Rva(addressOfData + 2), MaxImportNameLength);
                    if (!IsValidFunctionName(name, relaxed: false))
                    {
                        name = InvalidName;
                    }

                    GetOffsetFromRva(Rva(addressOfData + 2));
                }
                catch (PeFormatException)
                {
                }
            }

            if (ordinal is null && name is null)
            {
                throw new PeFormatException(); // « Invalid entries, aborting parsing. »
            }

            if (name == InvalidName)
            {
                if (numInvalid > 1000 && numInvalid == idx)
                {
                    throw new PeFormatException();
                }

                numInvalid++;
                continue;
            }

            if (ordinal is > 0 || name is { Length: > 0 })
            {
                symbols.Add(new ImportSymbol
                {
                    Ordinal = ordinal,
                    Name = name is null ? null : System.Text.Encoding.ASCII.GetString(name),
                });
            }
        }

        return symbols;
    }

    private static readonly byte[] InvalidName = "*invalid*"u8.ToArray();

    private List<ulong>? GetImportTable(long rva, long maxLength)
    {
        var table = new List<ulong>();
        ulong ordinalFlag = Is64 ? 0x8000000000000000UL : 0x80000000UL;
        int size = Is64 ? 8 : 4;
        const ulong maxAddressSpread = 128UL << 20;
        int repeated = 0;
        var set32 = new AddressSet();
        var set64 = new AddressSet();
        long startRva = rva;
        while (rva != 0)
        {
            if (rva >= startRva + maxLength)
            {
                break;
            }

            if (_totalImportSymbols > MaxImportSymbols)
            {
                break;
            }

            _totalImportSymbols++;
            if (repeated >= 15)
            {
                return [];
            }

            if (set32.Diff > maxAddressSpread || set64.Diff > maxAddressSpread)
            {
                return [];
            }

            ReadOnlySpan<byte> raw;
            try
            {
                raw = GetData(rva, size);
            }
            catch (PeFormatException)
            {
                return null;
            }

            if (raw.Length != size)
            {
                return null;
            }

            ulong value = Is64 ? BinaryPrimitives.ReadUInt64LittleEndian(raw) : BinaryPrimitives.ReadUInt32LittleEndian(raw);
            if (value >= (ulong)startRva && value <= (ulong)rva)
            {
                break;
            }

            if (value != 0)
            {
                if ((value & ordinalFlag) != 0)
                {
                    if ((value & 0x7FFFFFFF) > 0xFFFF)
                    {
                        return [];
                    }
                }
                else
                {
                    AddressSet set = value >= (1UL << 32) ? set64 : set32;
                    if (!set.Add(value))
                    {
                        repeated++;
                    }
                }
            }

            if (value == 0)
            {
                break;
            }

            rva += size;
            table.Add(value);
        }

        return table;
    }

    private sealed class AddressSet
    {
        private readonly HashSet<ulong> _values = [];
        private ulong _min = ulong.MaxValue;
        private ulong _max;

        public ulong Diff => _values.Count == 0 ? 0 : _max - _min;

        public bool Add(ulong value)
        {
            _min = Math.Min(_min, value);
            _max = Math.Max(_max, value);
            return _values.Add(value);
        }
    }

    /// <summary>Adresse 64 bits ramenée à un long : les valeurs énormes restent hors de tout fichier.</summary>
    private static long Rva(ulong value) => value > (1UL << 62) ? 1L << 62 : (long)value;

    private static bool IsValidDosFilename(byte[] s)
    {
        foreach (byte c in s)
        {
            bool ok = c is >= (byte)'a' and <= (byte)'z' or >= (byte)'A' and <= (byte)'Z' or >= (byte)'0' and <= (byte)'9'
                || "!#$%&'()-@^_`{}~+,.;=[]:\\/"u8.Contains(c);
            if (!ok)
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsValidFunctionName(byte[]? s, bool relaxed)
    {
        if (s is null)
        {
            return false;
        }

        ReadOnlySpan<byte> extra = relaxed ? "!\"#$%&'()*+,-./:<>?[\\]^_`{|}~@"u8 : "._?@$()<>"u8;
        foreach (byte c in s)
        {
            bool ok = c is >= (byte)'a' and <= (byte)'z' or >= (byte)'A' and <= (byte)'Z' or >= (byte)'0' and <= (byte)'9' || extra.Contains(c);
            if (!ok)
            {
                return false;
            }
        }

        return true;
    }

    // ------------------------------------------------------------------ exportations

    private List<ExportSymbol>? ParseExportDirectory(long rva, long size)
    {
        ReadOnlySpan<byte> raw;
        try
        {
            raw = GetData(rva, 40);
            GetOffsetFromRva(rva);
        }
        catch (PeFormatException)
        {
            return null;
        }

        if (raw.Length < 40)
        {
            return null;
        }

        bool allZero = raw.IndexOfAnyExcept((byte)0) < 0;
        uint nameRva = BinaryPrimitives.ReadUInt32LittleEndian(raw[12..]);
        uint baseOrdinal = BinaryPrimitives.ReadUInt32LittleEndian(raw[16..]);
        uint numberOfFunctions = BinaryPrimitives.ReadUInt32LittleEndian(raw[20..]);
        uint numberOfNames = BinaryPrimitives.ReadUInt32LittleEndian(raw[24..]);
        uint addressOfFunctions = BinaryPrimitives.ReadUInt32LittleEndian(raw[28..]);
        uint addressOfNames = BinaryPrimitives.ReadUInt32LittleEndian(raw[32..]);
        uint addressOfNameOrdinals = BinaryPrimitives.ReadUInt32LittleEndian(raw[36..]);

        byte[] names, nameOrdinals, functions;
        try
        {
            names = GetData(addressOfNames, Math.Min(LengthUntilEof(addressOfNames), numberOfNames * 4L)).ToArray();
            nameOrdinals = GetData(addressOfNameOrdinals, Math.Min(LengthUntilEof(addressOfNameOrdinals), numberOfNames * 4L)).ToArray();
            functions = GetData(addressOfFunctions, Math.Min(LengthUntilEof(addressOfFunctions), numberOfFunctions * 4L)).ToArray();
        }
        catch (PeFormatException)
        {
            return null;
        }

        var exports = new List<ExportSymbol>();
        int maxFailed = 10;
        long safety = SafetyBoundary(addressOfNames);
        var counts = new Dictionary<(string, long), int>();
        long limit = Math.Min(numberOfNames, PyIntDiv4(safety));
        for (long i = 0; i < limit; i++)
        {
            long? symbolOrdinal = Word(nameOrdinals, i);
            if (symbolOrdinal is null || symbolOrdinal.Value * 4 >= functions.Length)
            {
                return null; // pefile : table corrompue, aucune exportation
            }

            long? symbolAddressOrNull = Dword(functions, symbolOrdinal.Value);
            if (symbolAddressOrNull is not { } symbolAddress || symbolAddress == 0)
            {
                continue;
            }

            if (symbolAddress >= rva && symbolAddress < rva + size)
            {
                try
                {
                    GetOffsetFromRva(symbolAddress);
                }
                catch (PeFormatException)
                {
                    continue;
                }
            }

            long? symbolNameAddress = Dword(names, i);
            if (symbolNameAddress is null)
            {
                break; // nom illisible → nom invalide → fin de la boucle
            }

            byte[] symbolName = GetStringAtRva(symbolNameAddress.Value, MaxSymbolNameLength);
            if (!IsValidFunctionName(symbolName, relaxed: true))
            {
                break;
            }

            bool skip = false;
            try
            {
                GetOffsetFromRva(symbolNameAddress.Value);
            }
            catch (PeFormatException)
            {
                maxFailed -= 2; // pefile réessaie une fois, puis passe à l'entrée suivante
                if (maxFailed <= 0)
                {
                    break;
                }

                skip = true;
            }

            if (skip)
            {
                continue;
            }

            string nameText = System.Text.Encoding.ASCII.GetString(symbolName);
            var key = (nameText, symbolAddress);
            counts[key] = counts.GetValueOrDefault(key) + 1;
            if (counts[key] > 10 || counts.Count > MaxSymbolExports)
            {
                break;
            }

            // Ces deux calculs d'offset ont lieu dans pefile au moment de créer l'entrée ; une erreur annule tout.
            GetOffsetFromRva(addressOfNameOrdinals + 2 * i);
            GetOffsetFromRva(addressOfFunctions + 4 * symbolOrdinal.Value);
            exports.Add(new ExportSymbol(baseOrdinal + symbolOrdinal.Value, nameText));
        }

        var ordinals = new HashSet<long>(exports.Select(e => e.Ordinal));
        maxFailed = 10;
        safety = SafetyBoundary(addressOfFunctions);
        var addressCounts = new Dictionary<long, int>();
        limit = Math.Min(numberOfFunctions, PyIntDiv4(safety));
        for (long idx = 0; idx < limit; idx++)
        {
            if (ordinals.Contains(idx + baseOrdinal))
            {
                continue;
            }

            long? symbolAddress = Dword(functions, idx);
            if (symbolAddress is null)
            {
                maxFailed--;
                if (maxFailed <= 0)
                {
                    return null; // boucle interrompue anormalement : pefile ne garde aucune exportation
                }
            }

            if (symbolAddress == 0)
            {
                continue;
            }

            long key = symbolAddress ?? -1;
            addressCounts[key] = addressCounts.GetValueOrDefault(key) + 1;
            if (addressCounts[key] > MaxRepeatedSymbol || addressCounts.Count > MaxSymbolExports)
            {
                break;
            }

            exports.Add(new ExportSymbol(baseOrdinal + idx, null));
        }

        if (exports.Count == 0 && allZero)
        {
            return null;
        }

        _ = nameRva;
        return exports;
    }

    private long LengthUntilEof(long rva) => Data.Length - GetOffsetFromRva(rva);

    private long SafetyBoundary(long rva)
    {
        Section? section = GetSectionByRva(rva);
        return section is null ? Data.Length : section.VirtualAddress + section.GetData().Length - rva;
    }

    /// <summary>int(x / 4) de Python : division réelle puis troncature vers zéro.</summary>
    private static long PyIntDiv4(long x) => (long)Math.Truncate(x / 4.0);

    private static long? Word(byte[] data, long index) =>
        (index + 1) * 2 > data.Length ? null : BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan((int)(index * 2)));

    private static long? Dword(byte[] data, long index) =>
        (index + 1) * 4 > data.Length ? null : BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan((int)(index * 4)));

    // ------------------------------------------------------------------ relocalisations et configuration de chargement

    /// <summary>pefile crée DIRECTORY_ENTRY_BASERELOC dès que le premier bloc est accepté.</summary>
    private bool FirstRelocationBlockIsValid(long rva, long size)
    {
        if (rva >= rva + size)
        {
            return false;
        }

        ReadOnlySpan<byte> raw;
        try
        {
            raw = GetData(rva, 8);
            GetOffsetFromRva(rva);
        }
        catch (PeFormatException)
        {
            return false;
        }

        if (raw.Length < 8)
        {
            return false;
        }

        uint virtualAddress = BinaryPrimitives.ReadUInt32LittleEndian(raw);
        uint sizeOfBlock = BinaryPrimitives.ReadUInt32LittleEndian(raw[4..]);
        return virtualAddress <= SizeOfImage && sizeOfBlock <= SizeOfImage;
    }

    private bool ParseLoadConfigDynamicRelocs(long rva)
    {
        if (!KnownType)
        {
            return false;
        }

        uint? declaredSize = null;
        try
        {
            ReadOnlySpan<byte> sizeRaw = GetData(rva, 4);
            if (sizeRaw.Length >= 4)
            {
                declaredSize = BinaryPrimitives.ReadUInt32LittleEndian(sizeRaw);
            }
        }
        catch (PeFormatException)
        {
        }

        int[] fields = Is64 ? EmberTables.LoadConfig64 : EmberTables.LoadConfig32;
        int fieldsCounter = 0, cumulative = 0;
        foreach (int fieldSize in fields)
        {
            fieldsCounter++;
            cumulative += fieldSize;
            if (cumulative == declaredSize)
            {
                break;
            }
        }

        ReadOnlySpan<byte> raw;
        try
        {
            raw = GetData(rva, cumulative);
            GetOffsetFromRva(rva);
        }
        catch (PeFormatException)
        {
            return false;
        }

        if (raw.Length < cumulative)
        {
            return false;
        }

        if (fieldsCounter <= 35)
        {
            return false;
        }

        if (fieldsCounter < 39)
        {
            throw new NotPeException(); // pefile lit un champ absent : AttributeError, fichier refusé par thrember
        }

        int tableOffsetPos = 0;
        for (int i = 0; i < 37; i++)
        {
            tableOffsetPos += fields[i];
        }

        uint tableOffset = BinaryPrimitives.ReadUInt32LittleEndian(raw[tableOffsetPos..]);
        ushort tableSection = BinaryPrimitives.ReadUInt16LittleEndian(raw[(tableOffsetPos + 4)..]);
        if (tableOffset == 0 || tableSection == 0 || tableSection > Sections.Count)
        {
            return false;
        }

        long tableRva = Sections[tableSection - 1].VirtualAddress + (long)tableOffset;
        ReadOnlySpan<byte> header;
        try
        {
            header = GetData(tableRva, 8);
            GetOffsetFromRva(tableRva);
        }
        catch (PeFormatException)
        {
            return false;
        }

        if (header.Length < 8)
        {
            throw new NotPeException(); // pefile : structure absente puis .Version → AttributeError
        }

        if (BinaryPrimitives.ReadUInt32LittleEndian(header) != 1)
        {
            return false;
        }

        long cursor = tableRva + 8;
        long end = cursor + BinaryPrimitives.ReadUInt32LittleEndian(header[4..]);
        int entrySize = Is64 ? 12 : 8;
        while (cursor < end)
        {
            ReadOnlySpan<byte> entry;
            try
            {
                entry = GetData(cursor, entrySize);
                GetOffsetFromRva(cursor);
            }
            catch (PeFormatException)
            {
                break;
            }

            if (entry.Length < entrySize)
            {
                break;
            }

            ulong symbol = Is64 ? BinaryPrimitives.ReadUInt64LittleEndian(entry) : BinaryPrimitives.ReadUInt32LittleEndian(entry);
            if (symbol >= 3)
            {
                return true; // pefile ajoute une entrée pour tout symbole ≥ 3
            }

            uint baseRelocSize = BinaryPrimitives.ReadUInt32LittleEndian(entry[(Is64 ? 8 : 4)..]);
            cursor += entrySize + (long)baseRelocSize;
        }

        return false;
    }

    // ------------------------------------------------------------------ en-tête Rich

    private void ParseRichHeader()
    {
        const uint rich = 0x68636952;
        ReadOnlySpan<byte> d = Data.Span;
        int searchEnd = Math.Min(OptionalHeaderOffset, d.Length);
        int richIndex = searchEnd - 0x80 >= 4 ? d.Slice(0x80, searchEnd - 0x80).IndexOf("Rich"u8) : -1;
        if (richIndex < 0)
        {
            return;
        }

        richIndex += 0x80;
        int endExclusive = Math.Min(richIndex + 8, d.Length);
        int length = endExclusive - 0x80;
        length -= length % 4;
        if (length <= 0)
        {
            return;
        }

        var dwords = new uint[length / 4];
        for (int i = 0; i < dwords.Length; i++)
        {
            dwords[i] = U32(d, 0x80 + i * 4);
        }

        int richPos = Array.IndexOf(dwords, rich);
        if (richPos < 0)
        {
            return;
        }

        if (richPos + 1 >= dwords.Length)
        {
            throw new NotPeException(); // pefile : IndexError non rattrapée
        }

        uint checksum = dwords[richPos + 1];
        // pefile compare data[0..3] avec « or » (évaluation paresseuse) : IndexError seulement si la lecture a lieu.
        if ((dwords[0] ^ checksum) == 0x536E6144 && dwords[1] == checksum
            && (dwords.Length < 3 || (dwords[2] == checksum && dwords.Length < 4)))
        {
            throw new NotPeException();
        }
        var values = new List<uint>();
        for (int i = 0; i < (dwords.Length - 4) / 2; i++)
        {
            uint a = dwords[4 + 2 * i];
            if (a == rich)
            {
                break;
            }

            values.Add(a ^ checksum);
            values.Add(dwords[4 + 2 * i + 1] ^ checksum);
        }

        RichValues = values;
    }

    // ------------------------------------------------------------------ zone ajoutée en fin de fichier (overlay)

    /// <summary>pefile get_overlay_data_start_offset : -1 quand il n'y a pas de données en trop.</summary>
    public long OverlayStart()
    {
        long fileSize = Data.Length;
        (long Offset, long Size) largest = (0, 0);

        void Update(long offset, long size)
        {
            long sum = offset + size;
            if (largest.Offset + largest.Size < sum && sum <= fileSize)
            {
                largest = (offset, size);
            }
        }

        Update(OptionalHeaderOffset, SizeOfOptionalHeader);
        foreach (Section s in Sections)
        {
            Update(s.PointerToRawData, s.SizeOfRawData);
        }

        for (int idx = 0; idx < DataDirectories.Count; idx++)
        {
            if (idx == 4)
            {
                continue; // répertoire SECURITY (signature) ignoré
            }

            try
            {
                Update(GetOffsetFromRva(DataDirectories[idx].VirtualAddress), DataDirectories[idx].Size);
            }
            catch (PeFormatException)
            {
            }
        }

        long end = largest.Offset + largest.Size;
        return fileSize > end ? end : -1;
    }

    // ------------------------------------------------------------------ types

    internal static ushort U16(ReadOnlySpan<byte> d, int offset) => BinaryPrimitives.ReadUInt16LittleEndian(d[offset..]);

    internal static uint U32(ReadOnlySpan<byte> d, int offset) => BinaryPrimitives.ReadUInt32LittleEndian(d[offset..]);

    private static ulong U64(ReadOnlySpan<byte> d, int offset) => BinaryPrimitives.ReadUInt64LittleEndian(d[offset..]);

    internal sealed class Section(EmberPe pe)
    {
        public byte[] Name = [];
        public uint MiscVirtualSize;
        public uint VirtualAddress;
        public uint SizeOfRawData;
        public uint PointerToRawData;
        public uint Characteristics;
        public uint? NextSectionVirtualAddress;

        private long _ptrAdj;
        private long _vaAdj;
        private long _minAddr;
        private long _maxAddr;

        public void Prepare()
        {
            _ptrAdj = pe.AdjustPointerToRawData(PointerToRawData);
            if (pe.SectionAlignment < 0x1000 && PointerToRawData == VirtualAddress)
            {
                _ptrAdj = VirtualAddress;
            }

            _vaAdj = pe.AdjustSectionAlignment(VirtualAddress);
            long size = pe.Data.Length - _ptrAdj < SizeOfRawData ? MiscVirtualSize : Math.Max(SizeOfRawData, MiscVirtualSize);
            if (NextSectionVirtualAddress is { } next && next > VirtualAddress && _vaAdj + size > next)
            {
                size = next - _vaAdj;
            }

            _minAddr = _vaAdj;
            _maxAddr = _vaAdj + size;
        }

        public bool ContainsRva(long rva) => _minAddr <= rva && rva < _maxAddr;

        public long GetOffsetFromRva(long rva) => rva - _vaAdj + _ptrAdj;

        /// <summary>pefile SectionStructure.get_data(start, length).</summary>
        public ReadOnlySpan<byte> GetData(long start, long length)
        {
            long offset = start - _vaAdj + _ptrAdj;
            return Slice(offset, offset + length);
        }

        /// <summary>pefile SectionStructure.get_data() : les données brutes de la section.</summary>
        public ReadOnlySpan<byte> GetData() => Slice(_ptrAdj, _ptrAdj + SizeOfRawData);

        private ReadOnlySpan<byte> Slice(long offset, long end)
        {
            long cap = (long)PointerToRawData + SizeOfRawData;
            if (end > cap)
            {
                end = cap;
            }

            return PySlice(pe.Data.Span, pe.Data.Length, offset, end);
        }
    }

    internal sealed class ImportSymbol
    {
        public int? Ordinal;
        public string? Name;
    }

    internal sealed record ImportDll(string Dll, List<ImportSymbol> Symbols);

    internal sealed record ExportSymbol(long Ordinal, string? Name);

    /// <summary>Équivalent de PEFormatError : rattrapée là où pefile la rattrape.</summary>
    private sealed class PeFormatException : Exception;

    /// <summary>Le fichier serait refusé par pefile.PE() (thrember le traite alors comme « non PE »).</summary>
    private sealed class NotPeException : Exception;
}
