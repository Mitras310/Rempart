using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Rempart.Core.Engine.Yara;

/// <summary>
/// Sous-ensemble du module « pe » de YARA : en-têtes, sections, importations (et imphash), exportations, signature,
/// informations de version, chemin PDB, données en surplus (overlay). Lu une seule fois par contenu analysé, uniquement
/// si une règle qui en a besoin est évaluée, et seulement dans les octets déjà en mémoire (16 premiers Mo).
/// Toute lecture hors limites est simplement ignorée : un fichier mal formé ne fait jamais échouer l'analyse.
/// </summary>
public sealed class YaraPe
{
    public sealed record Section(string Name, uint VirtualAddress, uint VirtualSize, uint RawOffset, uint RawSize, uint Characteristics);

    /// <summary>Ressource : type, identifiant, langue (ou leurs noms en UTF-16 brut), position et taille des données.</summary>
    public sealed record Resource(long Type, long Id, long Language, long Offset, long Length, string? TypeString, string? NameString, string? LanguageString);

    /// <summary>Certificat de la signature Authenticode, au format des règles YARA (« /C=US/O=…/CN=… », numéro « 0a:1b:… »).</summary>
    public sealed record Signature(string Issuer, string Subject, string Serial, string Thumbprint, long NotBefore, long NotAfter, long Version, string Algorithm);

    public bool IsPe { get; private set; }
    public bool Is64 { get; private set; }
    public ushort Machine { get; private set; }
    public ushort Characteristics { get; private set; }
    public ushort Subsystem { get; private set; }
    public uint Timestamp { get; private set; }
    public uint EntryPointRva { get; private set; }
    public long EntryPoint { get; private set; } = YaraScanContext.Undefined;
    public ulong ImageBase { get; private set; }
    public List<Section> Sections { get; } = new();
    public List<(string Dll, string? Function, int Ordinal)> Imports { get; } = new();
    public HashSet<string> Exports { get; } = new(StringComparer.OrdinalIgnoreCase);
    public uint ExportBase { get; private set; }
    public uint ExportCount { get; private set; }
    public string? DllName { get; private set; }
    public string? PdbPath { get; private set; }
    public Dictionary<string, string> VersionInfo { get; } = new(StringComparer.OrdinalIgnoreCase);
    public long OverlayOffset { get; private set; } = YaraScanContext.Undefined;
    public long OverlaySize { get; private set; } = YaraScanContext.Undefined;

    private string? _imphash;
    private List<Signature>? _signatures;
    private long _securityOffset;
    private long _securitySize;
    private Func<long, int, byte[]?>? _readAt;

    public List<Resource> Resources { get; } = new();

    // En-tête « Rich » (outils du compilateur) : position, clé, données décodées et entrées (outil, version, nombre).
    public long RichOffset { get; private set; } = YaraScanContext.Undefined;
    public long RichKey { get; private set; } = YaraScanContext.Undefined;
    public byte[]? RichClearData { get; private set; }
    public List<(int Tool, int Version, long Count)> RichEntries { get; } = new();

    public bool IsDll => (Characteristics & 0x2000) != 0;

    /// <summary>Programme .NET (en-tête CLR présent) : module « dotnet », champ is_dotnet.</summary>
    public bool IsDotNet { get; private set; }

    public int NumberOfImportedDlls => Imports.Select(i => i.Dll).Distinct(StringComparer.OrdinalIgnoreCase).Count();

    public static readonly YaraPe NotPe = new();

    private readonly byte[] _d = Array.Empty<byte>();
    private readonly int _n;

    private YaraPe()
    {
    }

    private YaraPe(byte[] data, int length)
    {
        _d = data;
        _n = length;
    }

    public static YaraPe Parse(byte[] data, int length, long fileSize, Func<long, int, byte[]?>? readAt = null)
    {
        if (length < 0x40 || data[0] != 'M' || data[1] != 'Z')
        {
            return NotPe;
        }

        var pe = new YaraPe(data, length) { _readAt = readAt };
        try
        {
            pe.ParseHeaders(fileSize);
        }
        catch (Exception ex) when (ex is ArgumentOutOfRangeException or IndexOutOfRangeException or OverflowException or ArgumentException)
        {
            // en-têtes tronqués : ce qui a été lu reste utilisable
        }

        return pe.IsPe ? pe : NotPe;
    }

    // ------------------------------------------------------------------ Lecture

    private uint U32(long o) => o >= 0 && o + 4 <= _n ? BinaryPrimitives.ReadUInt32LittleEndian(_d.AsSpan((int)o, 4)) : 0;

    private ushort U16(long o) => o >= 0 && o + 2 <= _n ? BinaryPrimitives.ReadUInt16LittleEndian(_d.AsSpan((int)o, 2)) : (ushort)0;

    private ulong U64(long o) => o >= 0 && o + 8 <= _n ? BinaryPrimitives.ReadUInt64LittleEndian(_d.AsSpan((int)o, 8)) : 0;

    private string AsciiZ(long o, int max = 256)
    {
        if (o < 0 || o >= _n)
        {
            return "";
        }

        int end = (int)o;
        int limit = (int)Math.Min(_n, o + max);
        while (end < limit && _d[end] != 0)
        {
            end++;
        }

        return Encoding.Latin1.GetString(_d, (int)o, end - (int)o);
    }

    /// <summary>Adresse virtuelle relative → position dans le fichier (−1 si hors des sections).</summary>
    public long RvaToOffset(long rva)
    {
        if (rva < 0)
        {
            return -1;
        }

        foreach (var s in Sections)
        {
            uint size = Math.Max(s.VirtualSize, s.RawSize);
            if (rva >= s.VirtualAddress && rva < (long)s.VirtualAddress + size)
            {
                long offset = rva - s.VirtualAddress + s.RawOffset;
                return offset < (long)s.RawOffset + s.RawSize ? offset : -1;
            }
        }

        return Sections.Count == 0 || rva < Sections.Min(s => s.VirtualAddress) ? rva : -1;
    }

    private void ParseHeaders(long fileSize)
    {
        long lfanew = U32(0x3C);
        if (lfanew <= 0 || lfanew + 24 > _n || U32(lfanew) != 0x00004550)
        {
            return;
        }

        long coff = lfanew + 4;
        Machine = U16(coff);
        int sectionCount = U16(coff + 2);
        Timestamp = U32(coff + 4);
        int optionalSize = U16(coff + 16);
        Characteristics = U16(coff + 18);
        long opt = coff + 20;
        ushort magic = U16(opt);
        Is64 = magic == 0x20B;
        if (magic is not (0x10B or 0x20B))
        {
            return;
        }

        IsPe = true;
        EntryPointRva = U32(opt + 16);
        ImageBase = Is64 ? U64(opt + 24) : U32(opt + 28);
        Subsystem = U16(opt + 68);
        long dirs = opt + (Is64 ? 112 : 96);
        uint dirCount = Math.Min(16u, U32(opt + (Is64 ? 108 : 92)));
        (uint Rva, uint Size) Dir(int i) => i < dirCount ? (U32(dirs + i * 8), U32(dirs + i * 8 + 4)) : (0u, 0u);

        long sec = opt + optionalSize;
        long lastRawEnd = 0;
        for (int i = 0; i < Math.Min(sectionCount, 96); i++)
        {
            long h = sec + i * 40L;
            if (h + 40 > _n)
            {
                break;
            }

            string name = Encoding.Latin1.GetString(_d, (int)h, 8).TrimEnd('\0');
            var s = new Section(name, U32(h + 12), U32(h + 8), U32(h + 20), U32(h + 16), U32(h + 36));
            Sections.Add(s);
            lastRawEnd = Math.Max(lastRawEnd, (long)s.RawOffset + s.RawSize);
        }

        long ep = RvaToOffset(EntryPointRva);
        EntryPoint = ep >= 0 ? ep : YaraScanContext.Undefined;
        if (Sections.Count > 0 && lastRawEnd > 0 && lastRawEnd <= fileSize)
        {
            OverlayOffset = lastRawEnd < fileSize ? lastRawEnd : 0;
            OverlaySize = fileSize - lastRawEnd;
        }

        IsDotNet = Dir(14).Rva != 0 && Dir(14).Size >= 72;
        var security = Dir(4);
        _securityOffset = security.Rva; // (pour ce répertoire, une position dans le fichier et non une adresse virtuelle)
        _securitySize = security.Size;
        ParseImports(Dir(1).Rva);
        ParseExports(Dir(0).Rva);
        ParseDebug(Dir(6));
        ParseVersion(Dir(2).Rva);
        ParseResources(Dir(2).Rva);
        ParseRich(lfanew);
    }

    // ------------------------------------------------------------------ Ressources

    private void ParseResources(uint rva)
    {
        long root = RvaToOffset(rva);
        if (rva == 0 || root < 0)
        {
            return;
        }

        string? NameAt(uint field)
        {
            if ((field & 0x80000000) == 0)
            {
                return null;
            }

            long p = root + (field & 0x7FFFFFFF);
            int chars = U16(p);
            return p + 2 + chars * 2L <= _n ? Encoding.Latin1.GetString(_d, (int)p + 2, chars * 2) : null;
        }

        IEnumerable<(uint Field, long Target, bool Directory)> Entries(long directory)
        {
            int count = Math.Min(U16(directory + 12) + U16(directory + 14), 512);
            for (int i = 0; i < count; i++)
            {
                long e = directory + 16 + i * 8L;
                if (e + 8 > _n)
                {
                    yield break;
                }

                uint target = U32(e + 4);
                yield return (U32(e), root + (target & 0x7FFFFFFF), (target & 0x80000000) != 0);
            }
        }

        foreach (var type in Entries(root).Where(x => x.Directory))
        {
            foreach (var name in Entries(type.Target).Where(x => x.Directory))
            {
                foreach (var lang in Entries(name.Target).Where(x => !x.Directory))
                {
                    if (Resources.Count >= 4096)
                    {
                        return;
                    }

                    long offset = RvaToOffset(U32(lang.Target));
                    long Id(uint field) => (field & 0x80000000) == 0 ? field : YaraScanContext.Undefined;
                    Resources.Add(new Resource(Id(type.Field), Id(name.Field), Id(lang.Field), offset >= 0 ? offset : YaraScanContext.Undefined,
                        U32(lang.Target + 4), NameAt(type.Field), NameAt(name.Field), NameAt(lang.Field)));
                }
            }
        }
    }

    // ------------------------------------------------------------------ En-tête Rich

    private void ParseRich(long lfanew)
    {
        long limit = Math.Min(lfanew, _n) - 8;
        for (long p = 0x80; p <= limit; p += 4)
        {
            if (U32(p) != 0x68636952) // « Rich »
            {
                continue;
            }

            uint key = U32(p + 4);
            for (long s = p - 4; s >= 0x40; s -= 4)
            {
                if ((U32(s) ^ key) != 0x536E6144) // « DanS »
                {
                    continue;
                }

                RichOffset = s;
                RichKey = key;
                var clear = new byte[p - s];
                for (long k = 0; k < clear.Length; k += 4)
                {
                    BinaryPrimitives.WriteUInt32LittleEndian(clear.AsSpan((int)k, 4), U32(s + k) ^ key);
                }

                RichClearData = clear;
                for (int k = 16; k + 8 <= clear.Length; k += 8)
                {
                    uint id = BinaryPrimitives.ReadUInt32LittleEndian(clear.AsSpan(k, 4));
                    RichEntries.Add(((int)(id >> 16), (int)(id & 0xFFFF), BinaryPrimitives.ReadUInt32LittleEndian(clear.AsSpan(k + 4, 4))));
                }

                return;
            }

            return;
        }
    }

    public long RichToolCount(long tool, long version) =>
        RichEntries.Where(e => (tool < 0 || e.Tool == tool) && (version < 0 || e.Version == version)).Sum(e => e.Count);

    // ------------------------------------------------------------------ Signature Authenticode

    /// <summary>Certificats de la signature (lus à la première règle qui les demande ; la table est souvent en fin de fichier).</summary>
    public List<Signature> Signatures => _signatures ??= ParseSignatures();

    public int NumberOfSignatures => Signatures.Count;

    private List<Signature> ParseSignatures()
    {
        var list = new List<Signature>();
        if (_securityOffset <= 0 || _securitySize <= 8 || _securitySize > 4 * 1024 * 1024)
        {
            return list;
        }

        byte[]? table = _securityOffset + _securitySize <= _n
            ? _d.AsSpan((int)_securityOffset, (int)_securitySize).ToArray()
            : _readAt?.Invoke(_securityOffset, (int)_securitySize);
        if (table is null || table.Length < 8)
        {
            return list;
        }

        int pos = 0;
        while (pos + 8 <= table.Length && list.Count < 64)
        {
            int length = (int)BinaryPrimitives.ReadUInt32LittleEndian(table.AsSpan(pos, 4));
            ushort type = BinaryPrimitives.ReadUInt16LittleEndian(table.AsSpan(pos + 6, 2));
            if (length <= 8 || pos + length > table.Length)
            {
                break;
            }

            if (type == 2) // WIN_CERT_TYPE_PKCS_SIGNED_DATA
            {
                try
                {
                    ReadPkcs7Certificates(table.AsMemory(pos + 8, length - 8), list);
                }
                catch (Exception ex) when (ex is AsnContentException or CryptographicException or ArgumentException)
                {
                    // signature mal formée : ignorée
                }
            }

            pos += (length + 7) & ~7;
        }

        return list;
    }

    private static void ReadPkcs7Certificates(ReadOnlyMemory<byte> blob, List<Signature> list)
    {
        var contentInfo = new AsnReader(blob, AsnEncodingRules.BER).ReadSequence();
        contentInfo.ReadObjectIdentifier();
        var signedData = contentInfo.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)).ReadSequence();
        signedData.ReadInteger();
        signedData.ReadSetOf(skipSortOrderValidation: true);
        signedData.ReadSequence();
        var certificatesTag = new Asn1Tag(TagClass.ContextSpecific, 0, true);
        if (!signedData.HasData || !signedData.PeekTag().HasSameClassAndValue(certificatesTag))
        {
            return;
        }

        var certificates = signedData.ReadSetOf(skipSortOrderValidation: true, certificatesTag);
        while (certificates.HasData && list.Count < 64)
        {
            var der = certificates.ReadEncodedValue();
            try
            {
                using var cert = X509CertificateLoader.LoadCertificate(der.Span);
                byte[] serial = cert.GetSerialNumber(); // petit-boutiste
                Array.Reverse(serial);
                int skip = serial.Length > 1 && serial[0] == 0 && serial[1] >= 0x80 ? 1 : 0;
                list.Add(new Signature(
                    OneLine(cert.IssuerName), OneLine(cert.SubjectName),
                    string.Join(':', serial.Skip(skip).Select(b => b.ToString("x2"))),
                    Convert.ToHexString(SHA1.HashData(der.Span)).ToLowerInvariant(),
                    new DateTimeOffset(cert.NotBefore.ToUniversalTime()).ToUnixTimeSeconds(),
                    new DateTimeOffset(cert.NotAfter.ToUniversalTime()).ToUnixTimeSeconds(),
                    cert.Version - 1, cert.SignatureAlgorithm.FriendlyName ?? ""));
            }
            catch (CryptographicException)
            {
                // certificat d'attribut ou illisible : ignoré
            }
        }
    }

    private static readonly Dictionary<string, string> RdnNames = new(StringComparer.Ordinal)
    {
        ["2.5.4.6"] = "C", ["2.5.4.8"] = "ST", ["2.5.4.7"] = "L", ["2.5.4.10"] = "O", ["2.5.4.11"] = "OU", ["2.5.4.3"] = "CN",
        ["2.5.4.5"] = "serialNumber", ["2.5.4.9"] = "street", ["2.5.4.17"] = "postalCode", ["2.5.4.15"] = "businessCategory",
        ["2.5.4.4"] = "SN", ["2.5.4.42"] = "GN", ["2.5.4.12"] = "title", ["1.2.840.113549.1.9.1"] = "emailAddress",
        ["1.3.6.1.4.1.311.60.2.1.1"] = "jurisdictionL", ["1.3.6.1.4.1.311.60.2.1.2"] = "jurisdictionST",
        ["1.3.6.1.4.1.311.60.2.1.3"] = "jurisdictionC", ["0.9.2342.19200300.100.1.25"] = "DC"
    };

    /// <summary>Nom distinctif au format OpenSSL utilisé par YARA : « /C=US/ST=…/O=…/CN=… » dans l'ordre d'encodage.</summary>
    private static string OneLine(X500DistinguishedName name)
    {
        var sb = new StringBuilder();
        foreach (var rdn in name.EnumerateRelativeDistinguishedNames(reversed: false))
        {
            if (rdn.HasMultipleElements)
            {
                continue;
            }

            string oid = rdn.GetSingleElementType().Value ?? "";
            sb.Append('/').Append(RdnNames.GetValueOrDefault(oid, oid)).Append('=').Append(rdn.GetSingleElementValue());
        }

        return sb.ToString();
    }

    private void ParseImports(uint rva)
    {
        long desc = RvaToOffset(rva);
        if (rva == 0 || desc < 0)
        {
            return;
        }

        int total = 0;
        for (int d = 0; d < 512; d++, desc += 20)
        {
            uint original = U32(desc), nameRva = U32(desc + 12), first = U32(desc + 16);
            if (nameRva == 0 && first == 0)
            {
                break;
            }

            string dll = AsciiZ(RvaToOffset(nameRva));
            long thunk = RvaToOffset(original != 0 ? original : first);
            if (dll.Length == 0 || thunk < 0)
            {
                continue;
            }

            int size = Is64 ? 8 : 4;
            for (int f = 0; f < 4096 && total < 20000; f++, thunk += size, total++)
            {
                ulong value = Is64 ? U64(thunk) : U32(thunk);
                if (value == 0)
                {
                    break;
                }

                bool byOrdinal = Is64 ? (value & 0x8000000000000000UL) != 0 : (value & 0x80000000UL) != 0;
                if (byOrdinal)
                {
                    Imports.Add((dll, null, (int)(value & 0xFFFF)));
                }
                else
                {
                    long hint = RvaToOffset((long)(value & 0x7FFFFFFF));
                    string fn = hint >= 0 ? AsciiZ(hint + 2) : "";
                    Imports.Add((dll, fn.Length > 0 ? fn : null, -1));
                }
            }
        }
    }

    private void ParseExports(uint rva)
    {
        long dir = RvaToOffset(rva);
        if (rva == 0 || dir < 0)
        {
            return;
        }

        DllName = AsciiZ(RvaToOffset(U32(dir + 12)));
        ExportBase = U32(dir + 16);
        ExportCount = Math.Min(U32(dir + 20), 65536u);
        uint names = Math.Min(U32(dir + 24), 65536u);
        long table = RvaToOffset(U32(dir + 32));
        for (uint i = 0; i < names && table >= 0; i++)
        {
            string name = AsciiZ(RvaToOffset(U32(table + i * 4)));
            if (name.Length > 0)
            {
                Exports.Add(name);
            }
        }
    }

    private void ParseDebug((uint Rva, uint Size) dir)
    {
        long entry = RvaToOffset(dir.Rva);
        if (dir.Rva == 0 || entry < 0)
        {
            return;
        }

        for (int i = 0; i < Math.Min(dir.Size / 28, 16); i++, entry += 28)
        {
            if (U32(entry + 12) != 2)
            {
                continue; // seules les entrées CodeView portent le chemin PDB
            }

            long raw = U32(entry + 24);
            uint signature = U32(raw);
            if (signature == 0x53445352)
            {
                PdbPath = AsciiZ(raw + 24, 1024); // « RSDS » + GUID + âge
            }
            else if (signature == 0x3031424E)
            {
                PdbPath = AsciiZ(raw + 16, 1024); // « NB10 »
            }

            if (!string.IsNullOrEmpty(PdbPath))
            {
                return;
            }
        }
    }

    /// <summary>Ressource RT_VERSION → paires « CompanyName = … » du bloc StringFileInfo.</summary>
    private void ParseVersion(uint rva)
    {
        long root = RvaToOffset(rva);
        if (rva == 0 || root < 0)
        {
            return;
        }

        (long Offset, bool Directory)? Child(long directory, int? id)
        {
            int named = U16(directory + 12), ids = U16(directory + 14);
            for (int i = 0; i < Math.Min(named + ids, 256); i++)
            {
                long e = directory + 16 + i * 8L;
                uint nameField = U32(e), target = U32(e + 4);
                if (id is null || ((nameField & 0x80000000) == 0 && nameField == id))
                {
                    return (root + (target & 0x7FFFFFFF), (target & 0x80000000) != 0);
                }
            }

            return null;
        }

        // Type RT_VERSION (16) → nom → langue → entrée de données.
        if (Child(root, 16) is not { Directory: true } type || Child(type.Offset, null) is not { Directory: true } name ||
            Child(name.Offset, null) is not { Directory: false } leaf)
        {
            return;
        }

        long data = RvaToOffset(U32(leaf.Offset));
        uint size = U32(leaf.Offset + 4);
        if (data < 0 || size < 6 || data + size > _n)
        {
            return;
        }

        ParseVersionBlock(data, data + size, 0);
    }

    private void ParseVersionBlock(long start, long limit, int depth)
    {
        if (depth > 4)
        {
            return;
        }

        long p = start;
        while (p + 6 <= limit)
        {
            int length = U16(p), valueLength = U16(p + 2), type = U16(p + 4);
            if (length < 6)
            {
                return;
            }

            long end = Math.Min(limit, p + length);
            long keyStart = p + 6, k = keyStart;
            while (k + 1 < end && (_d[k] | _d[k + 1]) != 0)
            {
                k += 2;
            }

            string key = Encoding.Unicode.GetString(_d, (int)keyStart, (int)(k - keyStart));
            long value = Align4(k + 2);
            if (depth == 3)
            {
                // « String » : la valeur est un texte UTF-16 de valueLength caractères.
                int bytes = (int)Math.Min(valueLength * 2L, Math.Max(0, end - value));
                string text = bytes > 0 ? Encoding.Unicode.GetString(_d, (int)value, bytes).TrimEnd('\0') : "";
                VersionInfo.TryAdd(key, text);
            }
            else
            {
                long children = depth == 0 ? Align4(value + valueLength) : value;
                if (depth == 0 || key is "StringFileInfo" || depth == 2)
                {
                    ParseVersionBlock(children, end, depth + 1);
                }
            }

            if (depth == 0)
            {
                return; // un seul bloc racine VS_VERSION_INFO
            }

            p = Align4(end);
        }
    }

    private static long Align4(long v) => (v + 3) & ~3L;

    // ------------------------------------------------------------------ Requêtes

    public long ImportCount(string dll, string? function, int ordinal)
    {
        long count = 0;
        foreach (var (d, f, o) in Imports)
        {
            if (!d.Equals(dll, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (function is null && ordinal < 0)
            {
                count++;
            }
            else if (function is not null ? function.Equals(f, StringComparison.OrdinalIgnoreCase) : o == ordinal)
            {
                return 1;
            }
        }

        return count;
    }

    public bool HasExport(string? name, long ordinal) =>
        name is not null ? Exports.Contains(name) : ordinal >= ExportBase && ordinal < (long)ExportBase + ExportCount;

    /// <summary>Empreinte des importations (même calcul que pefile/YARA, hors table des ordinaux de ws2_32 et oleaut32).</summary>
    public string Imphash()
    {
        if (_imphash is not null)
        {
            return _imphash;
        }

        var parts = new List<string>(Imports.Count);
        foreach (var (dll, function, ordinal) in Imports)
        {
            string lib = dll.ToLowerInvariant();
            int dot = lib.LastIndexOf('.');
            if (dot > 0 && lib[(dot + 1)..] is "ocx" or "sys" or "dll")
            {
                lib = lib[..dot];
            }

            parts.Add(lib + "." + (function?.ToLowerInvariant() ?? "ord" + ordinal));
        }

        _imphash = parts.Count == 0 ? "" : Convert.ToHexString(MD5.HashData(Encoding.ASCII.GetBytes(string.Join(',', parts)))).ToLowerInvariant();
        return _imphash;
    }
}
