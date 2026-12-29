using System.Buffers.Binary;
using System.Text;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

public sealed class PeSection
{
    public string Name { get; set; } = "";
    public uint VirtualAddress { get; set; }
    public uint VirtualSize { get; set; }
    public uint RawPointer { get; set; }
    public uint RawSize { get; set; }
    public uint Characteristics { get; set; }
    public double Entropy { get; set; }

    /// <summary>Contenu rangé là par un outil connu qui transforme un script Python en programme (Nuitka) : compressé, pas caché.</summary>
    public bool IsPythonBundle { get; set; }

    public bool IsExecutable => (Characteristics & 0x20000000) != 0;
    public bool IsWritable => (Characteristics & 0x80000000) != 0;
    public bool IsCode => (Characteristics & 0x00000020) != 0;
}

/// <summary>Structure d'un exécutable Windows (PE32 / PE32+) extraite sans charger le fichier.</summary>
public sealed class PeInfo
{
    public bool Is64 { get; set; }
    public bool IsDll { get; set; }
    public bool IsDotNet { get; set; }
    public ushort Machine { get; set; }
    public ushort Subsystem { get; set; }
    public uint TimeDateStamp { get; set; }
    public uint EntryPointRva { get; set; }
    public int EntryPointSection { get; set; } = -1;
    public List<PeSection> Sections { get; } = new();
    public Dictionary<string, HashSet<string>> ImportsByDll { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> AllImports { get; } = new(StringComparer.OrdinalIgnoreCase);
    public int ImportCount { get; set; }
    public int OrdinalImportCount { get; set; }
    public long OverlayOffset { get; set; }
    public long OverlaySize { get; set; }
    public double OverlayEntropy { get; set; }
    public bool HasTls { get; set; }
    public bool HasSecurityDirectory { get; set; }
    public bool HasResources { get; set; }

    /// <summary>Nom que la bibliothèque se donne, et nombre de fonctions qu'elle offre.</summary>
    public string? ExportName { get; set; }
    public int ExportCount { get; set; }

    /// <summary>Nom du fichier de mise au point noté par l'outil qui a fabriqué le programme (« cleanmgr.pdb »), tel quel.</summary>
    public string? PdbPath { get; set; }
    public string? ParseWarning { get; set; }

    public bool IsNativeDriver => Subsystem == 1;
    public bool IsGui => Subsystem == 2;

    public bool Imports(string function) => AllImports.Contains(function);

    public bool ImportsAny(params string[] functions)
    {
        foreach (string f in functions)
        {
            if (AllImports.Contains(f))
            {
                return true;
            }
        }

        return false;
    }
}

/// <summary>
/// Analyse statique des exécutables : sections, entropie (empaquetage/chiffrement), importations dangereuses
/// (injection, évidement de processus, enregistreur de frappe, rançongiciel...), point d'entrée anormal, overlay.
/// </summary>
public static partial class PeAnalyzer
{
    private const int MaxSections = 96;
    private const int MaxImportDlls = 256;
    private const int MaxImports = 8192;
    private const int EntropySampleBytes = 8 * 1024 * 1024;

    /// <summary>Désordre d'un contenu chiffré ou compressé.</summary>
    private const double SealedEntropy = 7.5;

    /// <summary>Code d'un programme qui ne fait qu'ouvrir un bloc caché ; le plus petit programme honnête à gros bloc relevé en a dix fois plus.</summary>
    private const long MostOpenerCode = 128 * 1024;

    // « KAY », puis le début d'un bloc compressé Zstandard.
    private static readonly byte[] NuitkaBundle = { 0x4B, 0x41, 0x59, 0x28, 0xB5, 0x2F, 0xFD };

    private static readonly Dictionary<string, (string Packer, int Score)> PackerSections = new(StringComparer.OrdinalIgnoreCase)
    {
        ["UPX0"] = ("UPX", 10), ["UPX1"] = ("UPX", 10), ["UPX2"] = ("UPX", 10), [".UPX0"] = ("UPX", 10),
        [".aspack"] = ("ASPack", 20), [".adata"] = ("ASPack", 15),
        [".MPRESS1"] = ("MPRESS", 20), [".MPRESS2"] = ("MPRESS", 20),
        [".themida"] = ("Themida", 25), [".winlice"] = ("WinLicense", 25), [".taggant"] = ("Themida", 10),
        [".vmp0"] = ("VMProtect", 20), [".vmp1"] = ("VMProtect", 20), [".vmp2"] = ("VMProtect", 20),
        [".petite"] = ("Petite", 20), [".nsp0"] = ("NsPack", 25), [".nsp1"] = ("NsPack", 25), [".nsp2"] = ("NsPack", 25),
        [".enigma1"] = ("Enigma", 20), [".enigma2"] = ("Enigma", 20), ["pec1"] = ("PECompact", 20), ["pec2"] = ("PECompact", 20),
        ["PEC2TO"] = ("PECompact", 20), ["PEC2"] = ("PECompact", 20), [".packed"] = ("Inconnu", 15), [".RLPack"] = ("RLPack", 20),
        ["MEW"] = ("MEW", 25), [".perplex"] = ("Perplex", 20), ["FSG!"] = ("FSG", 25), [".yP"] = ("Y0da", 25),
        [".y0da"] = ("Y0da", 25), [".boom"] = ("Boomerang", 20), [".ccg"] = ("CCG", 20), [".charmve"] = ("Charmve", 20),
        [".spack"] = ("SimplePack", 20), [".svkp"] = ("SVKP", 20), ["ProCrypt"] = ("ProCrypt", 25), [".pelock"] = ("PELock", 20),
        [".kkrunchy"] = ("kkrunchy", 20), [".neolite"] = ("Neolite", 20), [".shrink1"] = ("Shrinker", 20),
    };

    /// <param name="stream">Le fichier.</param>
    /// <param name="headersOnly">En-tête et fonctions offertes seulement : ni mesure du désordre, ni importations.</param>
    public static PeInfo? Parse(Stream stream, bool headersOnly = false)
    {
        long length = stream.Length;
        if (length < 0x80)
        {
            return null;
        }

        Span<byte> dos = stackalloc byte[64];
        if (ReadAt(stream, 0, dos) != 64 || dos[0] != (byte)'M' || dos[1] != (byte)'Z')
        {
            return null;
        }

        int peOffset = BinaryPrimitives.ReadInt32LittleEndian(dos[0x3C..]);
        if (peOffset < 0x40 || peOffset > 0x10000000 || peOffset > length - 24)
        {
            return null;
        }

        Span<byte> coff = stackalloc byte[24];
        if (ReadAt(stream, peOffset, coff) != 24 || BinaryPrimitives.ReadUInt32LittleEndian(coff) != 0x00004550)
        {
            return null;
        }

        var info = new PeInfo
        {
            Machine = BinaryPrimitives.ReadUInt16LittleEndian(coff[4..]),
            TimeDateStamp = BinaryPrimitives.ReadUInt32LittleEndian(coff[8..])
        };
        int sectionCount = BinaryPrimitives.ReadUInt16LittleEndian(coff[6..]);
        int optionalHeaderSize = BinaryPrimitives.ReadUInt16LittleEndian(coff[20..]);
        ushort characteristics = BinaryPrimitives.ReadUInt16LittleEndian(coff[22..]);
        info.IsDll = (characteristics & 0x2000) != 0;

        if (optionalHeaderSize < 0x60 || optionalHeaderSize > 0x1000)
        {
            info.ParseWarning = "En-tête optionnel invalide";
            return info;
        }

        byte[] optional = new byte[optionalHeaderSize];
        long optionalOffset = peOffset + 24;
        if (ReadAt(stream, optionalOffset, optional) != optionalHeaderSize)
        {
            info.ParseWarning = "En-tête optionnel tronqué";
            return info;
        }

        ushort magic = BinaryPrimitives.ReadUInt16LittleEndian(optional);
        info.Is64 = magic == 0x20B;
        if (magic != 0x10B && magic != 0x20B)
        {
            info.ParseWarning = "Signature d'en-tête optionnel inconnue";
            return info;
        }

        info.EntryPointRva = BinaryPrimitives.ReadUInt32LittleEndian(optional.AsSpan(16));
        info.Subsystem = BinaryPrimitives.ReadUInt16LittleEndian(optional.AsSpan(68));
        int rvaCountOffset = info.Is64 ? 108 : 92;
        int dataDirOffset = info.Is64 ? 112 : 96;
        uint rvaCount = optionalHeaderSize >= rvaCountOffset + 4
            ? BinaryPrimitives.ReadUInt32LittleEndian(optional.AsSpan(rvaCountOffset))
            : 0;
        rvaCount = Math.Min(rvaCount, 16);

        (uint Rva, uint Size) Dir(int index)
        {
            int off = dataDirOffset + index * 8;
            if (index >= rvaCount || off + 8 > optional.Length)
            {
                return (0, 0);
            }

            return (BinaryPrimitives.ReadUInt32LittleEndian(optional.AsSpan(off)),
                    BinaryPrimitives.ReadUInt32LittleEndian(optional.AsSpan(off + 4)));
        }

        // Sections
        sectionCount = Math.Min(sectionCount, MaxSections);
        long sectionTable = optionalOffset + optionalHeaderSize;
        byte[] sectionBytes = new byte[sectionCount * 40];
        int readSections = ReadAt(stream, sectionTable, sectionBytes);
        sectionCount = readSections / 40;
        for (int i = 0; i < sectionCount; i++)
        {
            var s = sectionBytes.AsSpan(i * 40, 40);
            int nameLen = s[..8].IndexOf((byte)0);
            if (nameLen < 0)
            {
                nameLen = 8;
            }

            info.Sections.Add(new PeSection
            {
                Name = Encoding.ASCII.GetString(s[..nameLen]),
                VirtualSize = BinaryPrimitives.ReadUInt32LittleEndian(s[8..]),
                VirtualAddress = BinaryPrimitives.ReadUInt32LittleEndian(s[12..]),
                RawSize = BinaryPrimitives.ReadUInt32LittleEndian(s[16..]),
                RawPointer = BinaryPrimitives.ReadUInt32LittleEndian(s[20..]),
                Characteristics = BinaryPrimitives.ReadUInt32LittleEndian(s[36..])
            });
        }

        // Point d'entrée
        for (int i = 0; i < info.Sections.Count; i++)
        {
            var s = info.Sections[i];
            uint span = Math.Max(s.VirtualSize, s.RawSize);
            if (info.EntryPointRva >= s.VirtualAddress && info.EntryPointRva < s.VirtualAddress + span)
            {
                info.EntryPointSection = i;
                break;
            }
        }

        var (exportRva, exportSize) = Dir(0);
        if (exportRva != 0 && exportSize != 0 && RvaToOffset(info, exportRva) is >= 0 and var exports)
        {
            Span<byte> table = stackalloc byte[40];
            if (ReadAt(stream, exports, table) == 40)
            {
                info.ExportCount = (int)Math.Min(1_000_000, Math.Max(BinaryPrimitives.ReadUInt32LittleEndian(table[20..]), BinaryPrimitives.ReadUInt32LittleEndian(table[24..])));
                info.ExportName = ReadAsciiAtRva(stream, info, BinaryPrimitives.ReadUInt32LittleEndian(table[12..]), 128);
            }
        }

        if (headersOnly)
        {
            info.IsDotNet = Dir(14).Size != 0;
            return info;
        }

        info.PdbPath = ReadPdbPath(stream, info, Dir(6).Rva, Dir(6).Size);

        // Entropie par section
        long endOfSections = 0;
        foreach (var s in info.Sections)
        {
            if (s.RawSize == 0 || s.RawPointer == 0 || s.RawPointer >= length)
            {
                continue;
            }

            long end = Math.Min(length, (long)s.RawPointer + s.RawSize);
            endOfSections = Math.Max(endOfSections, end);
            int sample = (int)Math.Min(end - s.RawPointer, EntropySampleBytes);
            byte[] buffer = new byte[sample];
            int read = ReadAt(stream, s.RawPointer, buffer);
            s.Entropy = Entropy.Compute(buffer.AsSpan(0, read));
            s.IsPythonBundle = s.Entropy >= SealedEntropy && !s.IsExecutable && buffer.AsSpan(0, read).IndexOf(NuitkaBundle) >= 0;
        }

        var (_, clrSize) = Dir(14);
        info.IsDotNet = clrSize != 0;
        info.HasTls = Dir(9).Rva != 0;
        info.HasResources = Dir(2).Rva != 0;
        var (secOffset, secSize) = Dir(4);
        info.HasSecurityDirectory = secOffset != 0 && secSize != 0;

        // Overlay (données après la dernière section, hors certificat Authenticode)
        if (endOfSections > 0 && endOfSections < length)
        {
            long overlayEnd = length;
            if (info.HasSecurityDirectory && secOffset >= endOfSections && secOffset < length)
            {
                overlayEnd = secOffset;
            }

            long overlay = overlayEnd - endOfSections;
            if (overlay > 512)
            {
                info.OverlayOffset = endOfSections;
                info.OverlaySize = overlay;
                int sample = (int)Math.Min(overlay, 4 * 1024 * 1024);
                byte[] buffer = new byte[sample];
                int read = ReadAt(stream, endOfSections, buffer);
                info.OverlayEntropy = Entropy.Compute(buffer.AsSpan(0, read));
            }
        }

        // Importations
        var (importRva, importSize) = Dir(1);
        if (importRva != 0 && importSize != 0)
        {
            try
            {
                ParseImports(stream, info, importRva);
            }
            catch (Exception ex)
            {
                info.ParseWarning = "Table d'importation corrompue : " + ex.Message;
            }
        }

        return info;
    }

    private static void ParseImports(Stream stream, PeInfo info, uint importRva)
    {
        long descOffset = RvaToOffset(info, importRva);
        if (descOffset < 0)
        {
            return;
        }

        byte[] desc = new byte[20];
        int totalImports = 0;
        for (int d = 0; d < MaxImportDlls; d++)
        {
            if (ReadAt(stream, descOffset + d * 20L, desc) != 20)
            {
                break;
            }

            uint originalFirstThunk = BinaryPrimitives.ReadUInt32LittleEndian(desc);
            uint nameRva = BinaryPrimitives.ReadUInt32LittleEndian(desc.AsSpan(12));
            uint firstThunk = BinaryPrimitives.ReadUInt32LittleEndian(desc.AsSpan(16));
            if (originalFirstThunk == 0 && nameRva == 0 && firstThunk == 0)
            {
                break;
            }

            string dll = ReadAsciiAtRva(stream, info, nameRva, 256) ?? "?";
            if (!info.ImportsByDll.TryGetValue(dll, out var functions))
            {
                functions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                info.ImportsByDll[dll] = functions;
            }

            uint thunkRva = originalFirstThunk != 0 ? originalFirstThunk : firstThunk;
            long thunkOffset = RvaToOffset(info, thunkRva);
            if (thunkOffset < 0)
            {
                continue;
            }

            int entrySize = info.Is64 ? 8 : 4;
            byte[] entry = new byte[entrySize];
            for (int t = 0; t < 4096 && totalImports < MaxImports; t++)
            {
                if (ReadAt(stream, thunkOffset + (long)t * entrySize, entry) != entrySize)
                {
                    break;
                }

                ulong value = info.Is64 ? BinaryPrimitives.ReadUInt64LittleEndian(entry) : BinaryPrimitives.ReadUInt32LittleEndian(entry);
                if (value == 0)
                {
                    break;
                }

                totalImports++;
                bool byOrdinal = info.Is64 ? (value & 0x8000000000000000UL) != 0 : (value & 0x80000000UL) != 0;
                if (byOrdinal)
                {
                    info.OrdinalImportCount++;
                    continue;
                }

                uint hintNameRva = (uint)(value & 0x7FFFFFFF);
                string? name = ReadAsciiAtRva(stream, info, hintNameRva + 2, 256);
                if (!string.IsNullOrEmpty(name))
                {
                    functions.Add(name);
                    info.AllImports.Add(name);
                }
            }
        }

        info.ImportCount = totalImports;
    }

    private static long RvaToOffset(PeInfo info, uint rva)
    {
        foreach (var s in info.Sections)
        {
            uint span = Math.Max(s.VirtualSize, s.RawSize);
            if (rva >= s.VirtualAddress && rva < s.VirtualAddress + span)
            {
                long offset = (long)rva - s.VirtualAddress + s.RawPointer;
                return offset;
            }
        }

        if (info.Sections.Count > 0 && rva < info.Sections.Min(s => s.VirtualAddress))
        {
            return rva;
        }

        return -1;
    }

    /// <summary>Table de mise au point (28 octets par entrée) : l'entrée « CodeView » (type 2, marque RSDS) donne le nom du fichier .pdb.</summary>
    private static string? ReadPdbPath(Stream stream, PeInfo info, uint rva, uint size)
    {
        long table = rva == 0 ? -1 : RvaToOffset(info, rva);
        Span<byte> entry = stackalloc byte[28];
        Span<byte> mark = stackalloc byte[4];
        for (uint i = 0; table >= 0 && i < Math.Min(size / 28, 16); i++)
        {
            if (ReadAt(stream, table + i * 28, entry) != 28)
            {
                return null;
            }

            uint data = BinaryPrimitives.ReadUInt32LittleEndian(entry[20..]);
            if (BinaryPrimitives.ReadUInt32LittleEndian(entry[12..]) == 2 && data != 0 && data < uint.MaxValue - 24 &&
                ReadAt(stream, RvaToOffset(info, data), mark) == 4 && mark.SequenceEqual("RSDS"u8))
            {
                return ReadAsciiAtRva(stream, info, data + 24, 260);
            }
        }

        return null;
    }

    private static string? ReadAsciiAtRva(Stream stream, PeInfo info, uint rva, int max)
    {
        long offset = RvaToOffset(info, rva);
        if (offset < 0)
        {
            return null;
        }

        byte[] buffer = new byte[max];
        int read = ReadAt(stream, offset, buffer);
        int end = Array.IndexOf(buffer, (byte)0, 0, read);
        if (end < 0)
        {
            end = read;
        }

        for (int i = 0; i < end; i++)
        {
            if (buffer[i] < 0x20 || buffer[i] > 0x7E)
            {
                return null;
            }
        }

        return Encoding.ASCII.GetString(buffer, 0, end);
    }

    private static int ReadAt(Stream stream, long offset, Span<byte> buffer)
    {
        if (offset < 0 || offset >= stream.Length)
        {
            return 0;
        }

        stream.Seek(offset, SeekOrigin.Begin);
        int total = 0;
        while (total < buffer.Length)
        {
            int read = stream.Read(buffer[total..]);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return total;
    }

    /// <summary>Indicateurs de dissimulation (le fichier cherche à cacher son code).</summary>
    private static readonly string[] EvasionPrefixes =
    {
        "PE.PACKER.", "PE.ENTROPY.CODE", "PE.SELFUNPACK", "PE.WX", "PE.EP.", "PE.IMPORTS.NONE", "PE.IMPORTS.DYNAMIC", "PE.OVERLAY",
        "PE.SECTIONS"
    };

    /// <summary>Capacités (ce que le programme PEUT faire) : légitimes dans un logiciel complet, suspectes si cachées.</summary>
    private static readonly string[] CapabilityPrefixes =
    {
        "PE.INJECTION", "PE.HOLLOWING", "PE.KEYLOGGER.", "PE.SCREENCAP", "PE.LSASECRETS", "PE.CREDMAN", "PE.RANSOM.APIS",
        "PE.DOWNLOADER", "PE.DOWNLOAD.EXEC", "PE.ANTIDEBUG"
    };

    // Noms coupés : écrits en clair, ils feraient passer Rempart lui-même pour un injecteur (son propre zip téléchargé était noté « suspect »).
    private static string[] Whole(params string[] names) => Array.ConvertAll(names, Rules.DetectionRule.Clean);

    private static readonly string[] RemoteAlloc = Whole("Vir{~}tualAllocEx", "NtA{~}llocateVirtualMemory", "ZwA{~}llocateVirtualMemory", "Vir{~}tualAlloc2");

    private static readonly string[] RemoteWrite = Whole("Wri{~}teProcessMemory", "NtW{~}riteVirtualMemory", "ZwW{~}riteVirtualMemory");

    private static readonly string[] RemoteExec = Whole("Cre{~}ateRemoteThread", "Cre{~}ateRemoteThreadEx", "NtC{~}reateThreadEx", "ZwC{~}reateThreadEx",
        "Rtl{~}CreateUserThread", "Que{~}ueUserAPC", "NtQ{~}ueueApcThread", "Set{~}ThreadContext", "NtS{~}etContextThread", "Wow{~}64SetThreadContext");

    /// <summary>
    /// Heuristiques PE pondérées par le contexte (leçon du faux positif mpv.exe) :
    /// des capacités sans dissimulation sont fortement atténuées, a fortiori dans un gros logiciel aux centaines d'importations.
    /// Le total est plafonné : à lui seul, il ne peut pas condamner un fichier en sensibilité standard.
    /// </summary>
    public static List<ThreatFinding> Analyze(PeInfo pe, long fileLength = 0, bool riskyLocation = false)
    {
        var findings = AnalyzeRaw(pe);

        // UPX (compresseur open source très répandu) crée PAR CONSTRUCTION une section vide auto-décompressée, une section
        // inscriptible + exécutable et une table d'importations presque vide : ces indices sont un seul et même fait, compté une
        // seule fois. (Ensemble, ils passaient pour le second témoin qui confirme l'avis du modèle : quarantaine de programmes sains.)
        if (findings.Any(f => f.RuleId == "PE.PACKER.UPX"))
        {
            findings.RemoveAll(f => f.RuleId is "PE.SELFUNPACK" or "PE.WX" or "PE.ENTROPY.CODE" or "PE.IMPORTS.DYNAMIC");
        }

        bool evasive = findings.Any(f => EvasionPrefixes.Any(p => f.RuleId.StartsWith(p, StringComparison.Ordinal)) &&
                                         !f.RuleId.StartsWith("PE.PACKER.UPX", StringComparison.Ordinal));
        bool featureRich = pe.ImportCount > 250 || fileLength > 20L * 1024 * 1024;
        double factor = evasive
            ? (featureRich ? 0.6 : 1.0)
            : featureRich ? 0.2 : (riskyLocation && fileLength is > 0 and < 5L * 1024 * 1024 ? 0.5 : 0.3);

        if (factor < 1.0)
        {
            foreach (var f in findings.Where(f => CapabilityPrefixes.Any(p => f.RuleId.StartsWith(p, StringComparison.Ordinal))))
            {
                f.Score = Math.Max(1, (int)Math.Round(f.Score * factor));
                f.Description += evasive ? " (atténué : logiciel volumineux)" : " (atténué : aucune dissimulation)";
            }
        }

        int total = findings.Sum(f => f.Score);
        if (total > 75)
        {
            double scale = 75.0 / total;
            foreach (var f in findings)
            {
                f.Score = Math.Max(1, (int)Math.Round(f.Score * scale));
            }
        }

        return findings;
    }

    private static List<ThreatFinding> AnalyzeRaw(PeInfo pe)
    {
        var findings = new List<ThreatFinding>();

        void Add(string id, string name, ThreatCategory category, int score, string description)
            => findings.Add(new ThreatFinding("PE." + id, "Rempart:Heur/" + name, category, score, description));

        // Empaqueteurs connus
        var packers = pe.Sections
            .Where(s => PackerSections.ContainsKey(s.Name.Trim()))
            .Select(s => PackerSections[s.Name.Trim()])
            .DistinctBy(p => p.Packer)
            .ToList();
        foreach (var (packer, score) in packers)
        {
            Add("PACKER." + packer.ToUpperInvariant(), "Packed." + packer, ThreatCategory.Heuristic, score,
                $"Exécutable compressé/protégé avec {packer} (masque le code réel).");
        }

        // Section exécutable à haute entropie (code chiffré)
        if (pe.Sections.Any(s => s.IsExecutable && s.RawSize > 4096 && s.Entropy > 7.2))
        {
            Add("ENTROPY.CODE", "EncryptedCode", ThreatCategory.Heuristic, 20,
                "Section de code à très forte entropie (code chiffré ou compressé).");
        }

        // Gros bloc chiffré rangé parmi les données, qui fait plus de la moitié du programme, avec très peu de code : le vrai contenu est
        // caché, le reste ne sert qu'à l'ouvrir. (Mesuré le 29/12 sur 70 virus et 998 programmes sains.) Un vrai logiciel qui range ses images
        // de la même façon (Qt…) a dix fois plus de code. Indice seulement : il confirme l'avis du modèle de détection, il ne condamne pas
        // seul. Les bibliothèques sont laissées de côté : des pilotes d'imprimante et des outils de chiffrement portent de grandes tables.
        long whole = pe.Sections.Sum(s => (long)s.RawSize) + pe.OverlaySize;
        long code = pe.Sections.Where(s => s.IsExecutable).Sum(s => (long)s.RawSize);
        long closed = pe.Sections.Where(s => !s.IsExecutable && !s.IsPythonBundle && s.RawSize >= 32 * 1024 && s.Entropy >= SealedEntropy &&
            s.Name.Trim() is not (".rsrc" or ".reloc")).Sum(s => (long)s.RawSize);
        if (!pe.IsDll && !pe.IsDotNet && !pe.IsNativeDriver && closed > 0 && closed * 2 >= whole && code is > 0 and <= MostOpenerCode)
        {
            Add("SEALED", "SealedPayload", ThreatCategory.Trojan, 25,
                "Plus de la moitié de ce programme est un bloc chiffré caché parmi ses données.");
        }

        // Section d'auto-décompression
        if (pe.Sections.Any(s => s.IsExecutable && s.RawSize == 0 && s.VirtualSize > 0x1000))
        {
            Add("SELFUNPACK", "SelfUnpacking", ThreatCategory.Heuristic, 15,
                "Section exécutable vide sur disque qui se remplit en mémoire (auto-décompression).");
        }

        // Section inscriptible ET exécutable
        if (pe.Sections.Any(s => s.IsExecutable && s.IsWritable))
        {
            Add("WX", "WritableCode", ThreatCategory.Heuristic, 15,
                "Section à la fois inscriptible et exécutable (code auto-modifiant).");
        }

        // Point d'entrée anormal
        if (!pe.IsDll && pe.EntryPointRva != 0 && !pe.IsDotNet)
        {
            if (pe.EntryPointSection < 0)
            {
                Add("EP.OUTSIDE", "EntryPointAnomaly", ThreatCategory.Heuristic, 20,
                    "Point d'entrée en dehors de toute section.");
            }
            else
            {
                var epSection = pe.Sections[pe.EntryPointSection];
                if (!epSection.IsExecutable && !epSection.IsCode)
                {
                    Add("EP.NONEXEC", "EntryPointAnomaly", ThreatCategory.Heuristic, 20,
                        "Point d'entrée dans une section non exécutable.");
                }
                else if (pe.EntryPointSection == pe.Sections.Count - 1 && pe.Sections.Count > 2 &&
                         !epSection.Name.StartsWith(".text", StringComparison.OrdinalIgnoreCase))
                {
                    Add("EP.LAST", "EntryPointAnomaly", ThreatCategory.Heuristic, 10,
                        "Point d'entrée dans la dernière section (typique des empaqueteurs et infecteurs).");
                }
            }
        }

        if (pe.Sections.Count == 0 || pe.Sections.Count > 20)
        {
            Add("SECTIONS", "AbnormalSections", ThreatCategory.Heuristic, 10, $"Nombre de sections anormal ({pe.Sections.Count}).");
        }

        // Importations
        if (!pe.IsDotNet && !pe.IsNativeDriver)
        {
            if (pe.ImportCount == 0)
            {
                Add("IMPORTS.NONE", "NoImports", ThreatCategory.Heuristic, 15,
                    "Aucune fonction importée : les API sont résolues dynamiquement pour échapper à l'analyse.");
            }
            else if (pe.ImportCount < 6 && pe.ImportsAny("LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW") &&
                     pe.Imports("GetProcAddress"))
            {
                Add("IMPORTS.DYNAMIC", "DynamicImports", ThreatCategory.Heuristic, 15,
                    "Très peu d'importations, résolution dynamique des API (LoadLibrary + GetProcAddress).");
            }
        }

        bool remoteAlloc = pe.ImportsAny(RemoteAlloc);
        bool remoteWrite = pe.ImportsAny(RemoteWrite);
        bool remoteExec = pe.ImportsAny(RemoteExec);
        if (remoteAlloc && remoteWrite && remoteExec)
        {
            Add("INJECTION", "CodeInjection", ThreatCategory.Injector, 35,
                "Capacités d'injection de code dans d'autres processus (allocation + écriture + exécution à distance).");
        }

        if (pe.ImportsAny("NtUnmapViewOfSection", "ZwUnmapViewOfSection") &&
            pe.ImportsAny("SetThreadContext", "NtSetContextThread", "Wow64SetThreadContext") &&
            pe.ImportsAny("ResumeThread", "NtResumeThread"))
        {
            Add("HOLLOWING", "ProcessHollowing", ThreatCategory.Injector, 35,
                "Technique d'évidement de processus (remplacement du code d'un programme légitime).");
        }

        bool hook = pe.ImportsAny("SetWindowsHookExA", "SetWindowsHookExW");
        bool keyState = pe.ImportsAny("GetAsyncKeyState", "GetKeyState", "GetKeyboardState", "MapVirtualKeyA", "MapVirtualKeyW",
            "ToUnicode", "ToUnicodeEx", "ToAscii");
        if (hook && keyState)
        {
            Add("KEYLOGGER.HOOK", "Keylogger.Hook", ThreatCategory.Keylogger, 30,
                "Crochet clavier global + lecture de l'état des touches (enregistreur de frappe).");
        }
        else if (pe.Imports("GetAsyncKeyState") && pe.Imports("GetForegroundWindow") &&
                 pe.ImportsAny("GetWindowTextA", "GetWindowTextW"))
        {
            Add("KEYLOGGER.POLL", "Keylogger.Polling", ThreatCategory.Keylogger, 25,
                "Interrogation des touches + titre de la fenêtre active (enregistreur de frappe).");
        }

        if (pe.ImportsAny("RegisterRawInputDevices") && pe.ImportsAny("GetRawInputData") && !pe.IsGui)
        {
            Add("KEYLOGGER.RAW", "Keylogger.RawInput", ThreatCategory.Keylogger, 15,
                "Capture d'entrées brutes clavier par un programme sans interface.");
        }

        if (pe.ImportsAny("BitBlt") && pe.ImportsAny("GetDC", "GetWindowDC", "GetDesktopWindow") &&
            pe.ImportsAny("CreateCompatibleBitmap") &&
            pe.ImportsAny("InternetOpenA", "InternetOpenW", "WinHttpOpen", "send", "WSASend", "HttpSendRequestA", "HttpSendRequestW"))
        {
            Add("SCREENCAP", "ScreenCapture.Network", ThreatCategory.Spyware, 10,
                "Capture d'écran combinée à des envois réseau.");
        }

        if (pe.ImportsAny("LsaRetrievePrivateData"))
        {
            Add("LSASECRETS", "LsaSecrets", ThreatCategory.Spyware, 20, "Lecture des secrets LSA du système.");
        }

        if (pe.ImportsAny("CredEnumerateA", "CredEnumerateW") && pe.ImportsAny("CryptUnprotectData"))
        {
            Add("CREDMAN", "CredentialManager", ThreatCategory.Spyware, 15,
                "Énumération du gestionnaire d'identifiants Windows + déchiffrement DPAPI.");
        }

        bool crypto = pe.ImportsAny("CryptEncrypt", "BCryptEncrypt", "CryptGenKey", "BCryptGenerateSymmetricKey", "CryptImportKey");
        bool enumerate = pe.ImportsAny("FindFirstFileW", "FindFirstFileExW", "FindFirstFileA") && pe.ImportsAny("FindNextFileW", "FindNextFileA");
        bool modify = pe.ImportsAny("MoveFileExW", "MoveFileW", "SetFileAttributesW", "DeleteFileW", "MoveFileExA");
        if (crypto && enumerate && modify)
        {
            int score = pe.ImportsAny("GetLogicalDrives", "GetLogicalDriveStringsW", "GetDriveTypeW") ? 20 : 15;
            Add("RANSOM.APIS", "Ransomware.Capabilities", ThreatCategory.Ransomware, score,
                "Chiffrement + parcours de fichiers + renommage/suppression (capacités de rançongiciel).");
        }

        if (pe.ImportsAny("URLDownloadToFileA", "URLDownloadToFileW"))
        {
            Add("DOWNLOADER", "Downloader", ThreatCategory.Downloader, 15, "Téléchargement direct de fichiers depuis Internet.");
        }
        else if (pe.ImportCount is > 0 and < 60 &&
                 pe.ImportsAny("InternetOpenUrlA", "InternetOpenUrlW", "WinHttpOpen", "InternetReadFile") &&
                 pe.ImportsAny("ShellExecuteA", "ShellExecuteW", "WinExec", "CreateProcessA", "CreateProcessW"))
        {
            Add("DOWNLOAD.EXEC", "Downloader.Exec", ThreatCategory.Downloader, 10,
                "Petit programme qui télécharge puis exécute.");
        }

        if (pe.Imports("IsDebuggerPresent") && pe.Imports("CheckRemoteDebuggerPresent") &&
            pe.ImportsAny("NtQueryInformationProcess", "OutputDebugStringA", "NtSetInformationThread"))
        {
            Add("ANTIDEBUG", "AntiDebug", ThreatCategory.Heuristic, 5, "Techniques anti-débogage.");
        }

        if (pe.OverlaySize > 1024 * 1024 && pe.OverlayEntropy > 7.5)
        {
            Add("OVERLAY", "EncryptedOverlay", ThreatCategory.Heuristic, 10,
                $"Données chiffrées volumineuses ajoutées après l'exécutable ({pe.OverlaySize / 1024} Ko).");
        }

        return findings;
    }
}
