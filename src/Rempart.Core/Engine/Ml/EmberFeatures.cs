using System.Text;
using System.Text.RegularExpressions;

namespace Rempart.Core.Engine.Ml;

/// <summary>
/// Caractéristiques EMBER2024 (version 3 : 2 568 nombres par fichier), calculées comme le fait thrember
/// (FutureComputing4AI/EMBER2024, licence Apache-2.0) : mêmes groupes, même ordre, mêmes arrondis.
/// Le modèle appris sur EMBER2024 peut ainsi juger un fichier sur la machine de l'utilisateur, sans rien envoyer.
/// Le dernier groupe (avertissements de pefile, 88 nombres) n'est pas reproduit : il reste à zéro et le modèle
/// de Rempart est entraîné sans lui.
/// </summary>
public static class EmberFeatures
{
    public const int Dim = 2568;

    /// <summary>Nom, début et taille de chaque groupe, dans l'ordre du vecteur.</summary>
    public static readonly (string Name, int Offset, int Length)[] Groups =
    [
        ("general", 0, 7),
        ("histogram", 7, 256),
        ("byteentropy", 263, 256),
        ("strings", 519, 177),
        ("header", 696, 74),
        ("section", 770, 224),
        ("imports", 994, 1282),
        ("exports", 2276, 129),
        ("datadirectories", 2405, 34),
        ("richheader", 2439, 33),
        ("authenticode", 2472, 8),
        ("pefilewarnings", 2480, 88),
    ];

    /// <summary>Diagnostic : erreur de lecture de la signature numérique lors du dernier calcul (même fil).</summary>
    public static string? LastSignatureError => EmberAuthenticode.LastError;

    /// <summary>Calcule le vecteur d'un fichier (contenu complet en mémoire, au moins un octet).</summary>
    public static float[] Extract(ReadOnlyMemory<byte> content)
    {
        ReadOnlySpan<byte> data = content.Span;
        if (data.Length == 0)
        {
            throw new ArgumentException("Fichier vide.", nameof(content));
        }

        var v = new float[Dim];
        EmberPe? pe = EmberPe.TryParse(content);
        General(data, pe is not null, v.AsSpan(0, 7));
        ByteHistogram(data, v.AsSpan(7, 256));
        ByteEntropyHistogram(data, v.AsSpan(263, 256));
        Strings(data, v.AsSpan(519, 177));
        if (pe is not null)
        {
            Header(pe, v.AsSpan(696, 74));
            Sections(pe, data, v.AsSpan(770, 224));
            Imports(pe, v.AsSpan(994, 1282));
            Exports(pe, v.AsSpan(2276, 129));
            DataDirectories(pe, v.AsSpan(2405, 34));
            RichHeader(pe, v.AsSpan(2439, 33));
            EmberAuthenticode.Compute(content, pe.TimeDateStamp, v.AsSpan(2472, 8));
        }

        return v;
    }

    // ------------------------------------------------------------------ groupes sans en-tête PE

    private static void General(ReadOnlySpan<byte> data, bool isPe, Span<float> o)
    {
        o[0] = data.Length;
        o[1] = (float)PyEntropy(data);
        o[2] = isPe ? 1 : 0;
        for (int i = 0; i < 4; i++)
        {
            o[3 + i] = i < data.Length ? data[i] : 0;
        }
    }

    private static void ByteHistogram(ReadOnlySpan<byte> data, Span<float> o)
    {
        Span<long> counts = stackalloc long[256];
        foreach (byte b in data)
        {
            counts[b]++;
        }

        NormalizeF32(counts, o);
    }

    private static void ByteEntropyHistogram(ReadOnlySpan<byte> data, Span<float> o)
    {
        const int window = 2048, step = 1024;
        Span<long> output = stackalloc long[256];
        Span<long> c = stackalloc long[16];
        if (data.Length < window)
        {
            EntropyBin(data, c, window, output);
        }
        else
        {
            for (int pos = 0; pos <= data.Length - window; pos += step)
            {
                EntropyBin(data.Slice(pos, window), c, window, output);
            }
        }

        NormalizeF32(output, o);
    }

    private static void EntropyBin(ReadOnlySpan<byte> block, Span<long> c, int window, Span<long> output)
    {
        c.Clear();
        foreach (byte b in block)
        {
            c[b >> 4]++;
        }

        // numpy en float32 : p = c / window ; H = somme(-p * log2(p)) * 2 ; case = int(H * 2), plafonnée à 15.
        Span<float> terms = stackalloc float[16];
        int n = 0;
        for (int i = 0; i < 16; i++)
        {
            if (c[i] != 0)
            {
                float p = (float)c[i] / window;
                terms[n++] = -p * MathF.Log2(p);
            }
        }

        float h = NumPy.SumF32(terms[..n]) * 2f;
        int bin = (int)(h * 2f);
        if (bin == 16)
        {
            bin = 15;
        }

        for (int i = 0; i < 16; i++)
        {
            output[bin * 16 + i] += c[i];
        }
    }

    /// <summary>counts.astype(float32) / counts.sum() (somme float32 de numpy).</summary>
    private static void NormalizeF32(ReadOnlySpan<long> counts, Span<float> o)
    {
        Span<float> f = stackalloc float[counts.Length];
        for (int i = 0; i < counts.Length; i++)
        {
            f[i] = counts[i];
        }

        float sum = NumPy.SumF32(f);
        for (int i = 0; i < counts.Length; i++)
        {
            o[i] = f[i] / sum;
        }
    }

    // ------------------------------------------------------------------ chaînes de caractères

    private static string U(string masked) => masked.Replace("{~}", "", StringComparison.Ordinal);

    private enum Kind { Exact, IgnoreCase, AfterFirst, Regex, Bitcoin }

    private sealed record StringTest(Kind Kind, string Text, Regex? Pattern = null);

    private static StringTest Lit(string masked) => new(Kind.Exact, U(masked));

    private static StringTest Ci(string masked) => new(Kind.IgnoreCase, U(masked));

    private static StringTest Rx(string pattern) =>
        new(Kind.Regex, "", new Regex(pattern, RegexOptions.CultureInvariant | RegexOptions.Compiled));

    private const string MacPattern = @"\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\b";

    /// <summary>Les 77 motifs de thrember, dans l'ordre alphabétique de leurs noms (celui du vecteur).</summary>
    private static readonly StringTest[] Tests =
    [
        new(Kind.AfterFirst, "click"),                    // .click(  (motif « .click », casse ignorée)
        Lit("/Embed{~}dedFile"),                          // /EmbeddedFile
        Lit("/Flate{~}Decode"),                           // /FlateDecode
        Lit("/U{~}RI"),                                   // /URI
        Lit("/b{~}in/"),                                  // /bin/
        Lit("/d{~}ev/"),                                  // /dev/
        Lit("/pr{~}oc/"),                                 // /proc/
        Lit("/t{~}mp/"),                                  // /tmp/
        Lit("/u{~}sr/"),                                  // /usr/
        Ci("<scr{~}ipt"),                                 // <script
        Lit("Invoke-{~}Command"),                         // Invoke-Command
        Lit("Invoke-{~}Expression"),                      // Invoke-Expression
        Lit("Start-{~}process"),                          // Start-process
        Ci("base{~}64"),                                  // base64
        Rx("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"), // base64string (« 9+ » : un ou plusieurs 9, comme dans thrember)
        new(Kind.Bitcoin, ""),                            // btc_wallet
        Ci("ca{~}che"),                                   // cache
        Ci("certi{~}ficate"),                             // certificate
        Ci("clip{~}board"),                               // clipboard
        Ci("com{~}mand"),                                 // command
        Ci("con{~}nect"),                                 // connect
        Ci("coo{~}kie"),                                  // cookie
        Ci("cre{~}ate"),                                  // create
        Lit("cry{~}pt"),                                  // crypt
        Ci("deb{~}ug"),                                   // debug
        Ci("dec{~}ode"),                                  // decode
        Ci("del{~}ete"),                                  // delete
        Ci("desk{~}top"),                                 // desktop
        Ci("direc{~}tory"),                               // directory
        Ci("di{~}sk"),                                    // disk
        Lit("!This pro{~}gram "),                         // dos_msg
        Ci("down{~}load"),                                // download
        Rx(MacPattern),                                   // email_addr (même motif que mac_addr dans thrember)
        Ci("enc{~}ode"),                                  // encode
        Ci("en{~}um"),                                    // enum
        Ci("environ{~}ment"),                             // environment
        Ci("ex{~}it"),                                    // exit
        Ci("fi{~}le"),                                    // file
        Rx(@"\bC:/"),                                     // file_path
        Ci("ft{~}p:"),                                    // ftp
        Ci("GE{~}T /"),                                   // get
        Ci("hid{~}den"),                                  // hidden
        Ci("host{~}name"),                                // hostname
        Ci("ht{~}ml"),                                    // html
        Ci("HT{~}TP/"),                                   // http
        Ci("http{~}://"),                                 // http://
        Ci("https{~}://"),                                // https://
        Ci("inst{~}all"),                                 // install
        Ci("inter{~}net"),                                // internet
        Rx(@"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"), // ipv4_addr
        Rx(@"\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b|\b(?:[A-Fa-f0-9]{1,4}:){1,7}:\b|\b:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){1,6}\b"), // ipv6_addr
        Ci("java{~}script"),                              // javascript
        Ci("key{~}board"),                                // keyboard
        Rx(MacPattern),                                   // mac_addr
        Ci("mem{~}ory"),                                  // memory
        Ci("mod{~}ule"),                                  // module
        Ci("mu{~}tex"),                                   // mutex
        Ci("on{~}click"),                                 // onlick
        Ci("pass{~}word"),                                // password
        Ci("PO{~}ST /"),                                  // post
        Ci("power{~}shell"),                              // powershell
        Ci("privi{~}lege"),                               // privilege
        Ci("pro{~}cess"),                                 // process
        Rx(U(@"\b(?:KH{~}EY_|KH{~}LM|HK{~}CU)")),         // registry_key
        Ci("rem{~}ote"),                                  // remote
        Ci("reso{~}urce"),                                // resource
        Ci("secu{~}rity"),                                // security
        Ci("serv{~}ice"),                                 // service
        Ci("sh{~}ell"),                                   // shell
        Ci("snap{~}shot"),                                // snapshot
        Ci("sys{~}tem"),                                  // system
        Ci("thr{~}ead"),                                  // thread
        Ci("to{~}ken"),                                   // token
        Rx(@"\b(?:http|https|ftp)://[a-zA-Z0-9\-._~:?#\[\]@!$&'()*+,;=]+"), // url
        Ci("User-{~}Agent"),                              // useragent
        Ci("wal{~}let"),                                  // wallet
        Ci("win{~}dow"),                                  // window
    ];

    private static void Strings(ReadOnlySpan<byte> data, Span<float> o)
    {
        Span<long> c = stackalloc long[96];
        Span<long> matches = stackalloc long[Tests.Length];
        long numStrings = 0, totalLength = 0;
        int i = 0;
        while (i < data.Length)
        {
            if (data[i] < 0x20 || data[i] > 0x7F)
            {
                i++;
                continue;
            }

            int start = i;
            while (i < data.Length && data[i] >= 0x20 && data[i] <= 0x7F)
            {
                i++;
            }

            int length = i - start;
            if (length < 5)
            {
                continue;
            }

            numStrings++;
            totalLength += length;
            ReadOnlySpan<byte> run = data.Slice(start, length);
            foreach (byte b in run)
            {
                c[b - 0x20]++;
            }

            string s = Encoding.Latin1.GetString(run);
            for (int t = 0; t < Tests.Length; t++)
            {
                if (Matches(Tests[t], s))
                {
                    matches[t]++;
                }
            }
        }

        long csum = 0;
        foreach (long x in c)
        {
            csum += x;
        }

        double avLength = numStrings > 0 ? (double)totalLength / numStrings : 0;
        double entropy = 0;
        if (numStrings > 0)
        {
            // numpy 2 : c.astype(float32) / csum (entier 64 bits) donne du float64.
            Span<double> terms = stackalloc double[96];
            int n = 0;
            for (int k = 0; k < 96; k++)
            {
                if (c[k] != 0)
                {
                    double p = (double)(float)c[k] / csum;
                    terms[n++] = -p * Math.Log2(p);
                }
            }

            entropy = NumPy.SumF64(terms[..n]);
        }

        double divisor = csum > 0 ? csum : 1.0;
        o[0] = numStrings;
        o[1] = (float)avLength;
        o[2] = csum;
        for (int k = 0; k < 96; k++)
        {
            o[3 + k] = (float)(c[k] / divisor);
        }

        o[99] = (float)entropy;
        for (int t = 0; t < Tests.Length; t++)
        {
            o[100 + t] = matches[t];
        }
    }

    private static bool Matches(StringTest test, string s) => test.Kind switch
    {
        Kind.Exact => s.Contains(test.Text, StringComparison.Ordinal),
        Kind.IgnoreCase => s.Contains(test.Text, StringComparison.OrdinalIgnoreCase),
        Kind.AfterFirst => s.Length > 1 && s.IndexOf(test.Text, 1, StringComparison.OrdinalIgnoreCase) >= 0,
        Kind.Bitcoin => HasBitcoinLike(s),
        _ => test.Pattern!.IsMatch(s),
    };

    /// <summary>Motif [13][a-km-zA-HJ-NP-Z1-9]{25,34} : un 1 ou un 3 suivi d'au moins 25 caractères base58.</summary>
    private static bool HasBitcoinLike(string s)
    {
        int run = 0;
        for (int i = s.Length - 1; i >= 0; i--)
        {
            if ((s[i] == '1' || s[i] == '3') && run >= 25)
            {
                return true;
            }

            run = IsBase58(s[i]) ? run + 1 : 0;
        }

        return false;
    }

    private static bool IsBase58(char ch) =>
        ch is >= '1' and <= '9' or >= 'A' and <= 'H' or >= 'J' and <= 'N' or >= 'P' and <= 'Z' or >= 'a' and <= 'k' or >= 'm' and <= 'z';

    // ------------------------------------------------------------------ en-têtes

    private static void Header(EmberPe pe, Span<float> o)
    {
        o[0] = pe.TimeDateStamp;
        o[1] = pe.NumberOfSections;
        o[2] = pe.NumberOfSymbols;
        o[3] = pe.SizeOfOptionalHeader;
        o[4] = pe.PointerToSymbolTable;
        o[5] = EmberTables.MachineIndex(pe.Machine);
        o[6] = EmberTables.SubsystemIndex(pe.Subsystem);
        o[7] = pe.MajorImageVersion;
        o[8] = pe.MinorImageVersion;
        o[9] = pe.MajorLinkerVersion;
        o[10] = pe.MinorLinkerVersion;
        o[11] = pe.MajorOperatingSystemVersion;
        o[12] = pe.MinorOperatingSystemVersion;
        o[13] = pe.MajorSubsystemVersion;
        o[14] = pe.MinorSubsystemVersion;
        o[15] = pe.SizeOfCode;
        o[16] = pe.SizeOfHeaders;
        o[17] = pe.SizeOfImage;
        o[18] = pe.SizeOfInitializedData;
        o[19] = pe.SizeOfUninitializedData;
        o[20] = (float)(double)pe.SizeOfStackReserve;
        o[21] = (float)(double)pe.SizeOfStackCommit;
        o[22] = (float)(double)pe.SizeOfHeapReserve;
        o[23] = (float)(double)pe.SizeOfHeapCommit;
        o[24] = pe.AddressOfEntryPoint;
        o[25] = pe.BaseOfCode;
        o[26] = (float)(double)pe.ImageBase;
        o[27] = pe.SectionAlignment;
        o[28] = pe.CheckSum;
        o[29] = pe.NumberOfRvaAndSizes;
        for (int i = 0; i < 16; i++)
        {
            o[30 + i] = (pe.Characteristics & (1 << i)) != 0 ? 1 : 0;
        }

        for (int i = 0; i < 11; i++)
        {
            o[46 + i] = (pe.DllCharacteristics & (0x20 << i)) != 0 ? 1 : 0;
        }

        for (int i = 0; i < 17; i++)
        {
            o[57 + i] = pe.DosMembers[i];
        }
    }

    // ------------------------------------------------------------------ sections

    private static readonly Encoding Utf8DropInvalid =
        Encoding.GetEncoding("utf-8", EncoderFallback.ReplacementFallback, new DecoderReplacementFallback(string.Empty));

    /// <summary>Name.strip(b"\0").decode(errors="ignore").lower() de thrember.</summary>
    internal static string SectionName(byte[] raw)
    {
        int start = 0, end = raw.Length;
        while (start < end && raw[start] == 0)
        {
            start++;
        }

        while (end > start && raw[end - 1] == 0)
        {
            end--;
        }

        return Utf8DropInvalid.GetString(raw, start, end - start).ToLowerInvariant();
    }

    private static void Sections(EmberPe pe, ReadOnlySpan<byte> data, Span<float> o)
    {
        List<EmberPe.Section> sections = pe.Sections;
        string entry = "";
        foreach (EmberPe.Section s in sections)
        {
            if (s.ContainsRva(pe.AddressOfEntryPoint))
            {
                entry = SectionName(s.Name);
            }
        }

        for (int i = 0; entry.Length == 0 && i < sections.Count; i++)
        {
            if ((sections[i].Characteristics & 0x20000000) != 0)
            {
                entry = SectionName(sections[i].Name);
            }
        }

        long overlaySize = 0;
        double overlayRatio = 0, overlayEntropy = 0;
        long overlayStart = pe.OverlayStart();
        if (overlayStart >= 0)
        {
            ReadOnlySpan<byte> overlay = data[(int)overlayStart..];
            overlaySize = overlay.Length;
            overlayRatio = (double)overlaySize / data.Length;
            overlayEntropy = PyEntropy(overlay);
        }

        int nZero = 0, nEmptyName = 0, nRx = 0, nW = 0;
        double maxEntropy = Math.Max(overlayEntropy, 0), minEntropy = Math.Min(overlayEntropy, 0);
        double maxRatio = Math.Max(overlayRatio, 0), minRatio = Math.Min(overlayRatio, 0);
        double maxVRatio = 0, minVRatio = 0;
        var sizes = new double[50];
        var vsizes = new double[50];
        var entropies = new double[50];
        var characteristics = new double[50];
        foreach (EmberPe.Section s in sections)
        {
            string name = SectionName(s.Name);
            double entropy = PyEntropy(s.GetData());
            double sizeRatio = (double)s.SizeOfRawData / data.Length;
            double vsizeRatio = (double)s.SizeOfRawData / Math.Max(s.MiscVirtualSize, 1u);
            if (s.SizeOfRawData == 0)
            {
                nZero++;
            }

            if (name.Length == 0)
            {
                nEmptyName++;
            }

            bool read = (s.Characteristics & 0x40000000) != 0;
            bool exec = (s.Characteristics & 0x20000000) != 0;
            if (read && exec)
            {
                nRx++;
            }

            if ((s.Characteristics & 0x80000000) != 0)
            {
                nW++;
            }

            maxEntropy = Math.Max(maxEntropy, entropy);
            minEntropy = Math.Min(minEntropy, entropy);
            maxRatio = Math.Max(maxRatio, sizeRatio);
            minRatio = Math.Min(minRatio, sizeRatio);
            maxVRatio = Math.Max(maxVRatio, vsizeRatio);
            minVRatio = Math.Min(minVRatio, vsizeRatio);

            FeatureHashing.Add(sizes, name, s.SizeOfRawData, alternateSign: true);
            FeatureHashing.Add(vsizes, name, s.MiscVirtualSize, alternateSign: true);
            FeatureHashing.Add(entropies, name, entropy, alternateSign: true);
            foreach ((string flag, uint value) in EmberTables.SectionFlags)
            {
                if ((s.Characteristics & value) != 0)
                {
                    FeatureHashing.Add(characteristics, name + ":" + flag, 1, alternateSign: true);
                }
            }
        }

        var entryHashed = new double[10];
        FeatureHashing.Add(entryHashed, entry, 1, alternateSign: true);

        o[0] = sections.Count;
        o[1] = nZero;
        o[2] = nEmptyName;
        o[3] = nRx;
        o[4] = nW;
        o[5] = (float)maxEntropy;
        o[6] = (float)minEntropy;
        o[7] = (float)maxRatio;
        o[8] = (float)minRatio;
        o[9] = (float)maxVRatio;
        o[10] = (float)minVRatio;
        Copy(sizes, o.Slice(11, 50));
        Copy(vsizes, o.Slice(61, 50));
        Copy(entropies, o.Slice(111, 50));
        Copy(characteristics, o.Slice(161, 50));
        Copy(entryHashed, o.Slice(211, 10));
        o[221] = overlaySize;
        o[222] = (float)overlayRatio;
        o[223] = (float)overlayEntropy;
    }

    // ------------------------------------------------------------------ importations et exportations

    private static void Imports(EmberPe pe, Span<float> o)
    {
        if (pe.Imports is not { Count: > 0 } dlls)
        {
            return;
        }

        // dict Python : un nom de DLL répété remplace la liste précédente mais garde sa place.
        var order = new List<string>();
        var byDll = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (EmberPe.ImportDll dll in dlls)
        {
            if (!byDll.ContainsKey(dll.Dll))
            {
                order.Add(dll.Dll);
            }

            var functions = new List<string>();
            foreach (EmberPe.ImportSymbol symbol in dll.Symbols)
            {
                if (!string.IsNullOrEmpty(symbol.Name))
                {
                    functions.Add(symbol.Name.Length > 10000 ? symbol.Name[..10000] : symbol.Name);
                }
                else if (symbol.Ordinal is { } ordinal)
                {
                    functions.Add(dll.Dll + ":ordinal" + ordinal.ToString(System.Globalization.CultureInfo.InvariantCulture));
                }
            }

            byDll[dll.Dll] = functions;
        }

        var libraries = new HashSet<string>(order.Select(d => d.ToLowerInvariant()), StringComparer.Ordinal);
        var libHashed = new double[256];
        foreach (string lib in libraries)
        {
            FeatureHashing.Add(libHashed, lib, 1, alternateSign: false);
        }

        var importHashed = new double[1024];
        long importCount = 0;
        foreach (string dll in order)
        {
            string lower = dll.ToLowerInvariant();
            foreach (string function in byDll[dll])
            {
                FeatureHashing.Add(importHashed, lower + ":" + function, 1, alternateSign: false);
                importCount++;
            }
        }

        o[0] = importCount;
        o[1] = libraries.Count;
        Copy(libHashed, o.Slice(2, 256));
        Copy(importHashed, o.Slice(258, 1024));
    }

    private static void Exports(EmberPe pe, Span<float> o)
    {
        if (pe.Exports is not { Count: > 0 } exports)
        {
            return;
        }

        var hashed = new double[128];
        foreach (EmberPe.ExportSymbol export in exports)
        {
            string name = !string.IsNullOrEmpty(export.Name)
                ? (export.Name.Length > 10000 ? export.Name[..10000] : export.Name)
                : "ordinal" + export.Ordinal.ToString(System.Globalization.CultureInfo.InvariantCulture);
            FeatureHashing.Add(hashed, name, 1, alternateSign: true);
        }

        o[0] = 128; // thrember écrit len(exports_hashed), toujours 128
        Copy(hashed, o.Slice(1, 128));
    }

    // ------------------------------------------------------------------ répertoires, en-tête Rich

    private static void DataDirectories(EmberPe pe, Span<float> o)
    {
        // thrember parcourt range(1, len(raw_obj) - 1) : le dernier répertoire présent est sauté.
        for (int i = 0; i < pe.DataDirectories.Count - 1; i++)
        {
            o[2 * i] = pe.DataDirectories[i].Size;
            o[2 * i + 1] = pe.DataDirectories[i].VirtualAddress;
        }

        o[32] = pe.HasRelocs ? 1 : 0;
        o[33] = pe.HasDynamicRelocs ? 1 : 0;
    }

    private static void RichHeader(EmberPe pe, Span<float> o)
    {
        if (pe.RichValues is not { Count: > 0 } values)
        {
            return;
        }

        var hashed = new double[32];
        for (int i = 0; i < values.Count - 1; i += 2)
        {
            FeatureHashing.Add(hashed, values[i].ToString(System.Globalization.CultureInfo.InvariantCulture), values[i + 1], alternateSign: true);
        }

        o[0] = values.Count / 2;
        Copy(hashed, o.Slice(1, 32));
    }

    // ------------------------------------------------------------------ outils

    private static void Copy(double[] source, Span<float> destination)
    {
        for (int i = 0; i < source.Length; i++)
        {
            destination[i] = (float)source[i];
        }
    }

    /// <summary>Entropie de pefile/thrember : ordre de première apparition des octets, log(p, 2) de Python.</summary>
    internal static double PyEntropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return 0.0;
        }

        Span<long> counts = stackalloc long[256];
        Span<byte> order = stackalloc byte[256];
        int distinct = 0;
        foreach (byte b in data)
        {
            if (counts[b]++ == 0)
            {
                order[distinct++] = b;
            }
        }

        double ln2 = Math.Log(2.0);
        double entropy = 0;
        for (int k = 0; k < distinct; k++)
        {
            double p = (double)counts[order[k]] / data.Length;
            entropy -= p * (Math.Log(p) / ln2);
        }

        return entropy;
    }
}

/// <summary>sklearn FeatureHasher : MurmurHash3 (x86, 32 bits, graine 0) des octets UTF-8.</summary>
internal static class FeatureHashing
{
    public static void Add(double[] accumulator, string feature, double value, bool alternateSign)
    {
        if (value == 0)
        {
            return; // sklearn ignore les valeurs nulles
        }

        int h = Murmur3(Encoding.UTF8.GetBytes(feature));
        int index = Index(h, accumulator.Length);
        if (alternateSign && h < 0)
        {
            value = -value;
        }

        accumulator[index] += value;
    }

    /// <summary>Case où tombe une chaîne (pour retrouver, dans une explication, les noms derrière une case).</summary>
    public static int Index(string feature, int n) => Index(Murmur3(Encoding.UTF8.GetBytes(feature)), n);

    private static int Index(int h, int n) => h == int.MinValue ? (int)((2147483647L - (n - 1)) % n) : Math.Abs(h) % n;

    public static int Murmur3(ReadOnlySpan<byte> key)
    {
        const uint c1 = 0xcc9e2d51, c2 = 0x1b873593;
        uint h1 = 0;
        int blocks = key.Length / 4;
        for (int i = 0; i < blocks; i++)
        {
            uint k1 = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(key[(i * 4)..]);
            k1 *= c1;
            k1 = uint.RotateLeft(k1, 15);
            k1 *= c2;
            h1 ^= k1;
            h1 = uint.RotateLeft(h1, 13);
            h1 = h1 * 5 + 0xe6546b64;
        }

        ReadOnlySpan<byte> tail = key[(blocks * 4)..];
        uint t = 0;
        switch (tail.Length)
        {
            case 3:
                t ^= (uint)tail[2] << 16;
                goto case 2;
            case 2:
                t ^= (uint)tail[1] << 8;
                goto case 1;
            case 1:
                t ^= tail[0];
                t *= c1;
                t = uint.RotateLeft(t, 15);
                t *= c2;
                h1 ^= t;
                break;
        }

        h1 ^= (uint)key.Length;
        h1 ^= h1 >> 16;
        h1 *= 0x85ebca6b;
        h1 ^= h1 >> 13;
        h1 *= 0xc2b2ae35;
        h1 ^= h1 >> 16;
        return (int)h1;
    }
}

/// <summary>Sommes de numpy (np.sum) : élément neutre 0 puis somme « par paires » de numpy.</summary>
internal static class NumPy
{
    public static float SumF32(ReadOnlySpan<float> a) => 0f + PairwiseF32(a);

    public static double SumF64(ReadOnlySpan<double> a) => 0.0 + PairwiseF64(a);

    private static float PairwiseF32(ReadOnlySpan<float> a)
    {
        int n = a.Length;
        if (n < 8)
        {
            float res = 0f;
            for (int i = 0; i < n; i++)
            {
                res += a[i];
            }

            return res;
        }

        if (n <= 128)
        {
            Span<float> r = stackalloc float[8];
            a[..8].CopyTo(r);
            int i = 8;
            for (; i < n - n % 8; i += 8)
            {
                for (int j = 0; j < 8; j++)
                {
                    r[j] += a[i + j];
                }
            }

            float res = ((r[0] + r[1]) + (r[2] + r[3])) + ((r[4] + r[5]) + (r[6] + r[7]));
            for (; i < n; i++)
            {
                res += a[i];
            }

            return res;
        }

        int n2 = n / 2;
        n2 -= n2 % 8;
        return PairwiseF32(a[..n2]) + PairwiseF32(a[n2..]);
    }

    private static double PairwiseF64(ReadOnlySpan<double> a)
    {
        int n = a.Length;
        if (n < 8)
        {
            double res = 0;
            for (int i = 0; i < n; i++)
            {
                res += a[i];
            }

            return res;
        }

        if (n <= 128)
        {
            Span<double> r = stackalloc double[8];
            a[..8].CopyTo(r);
            int i = 8;
            for (; i < n - n % 8; i += 8)
            {
                for (int j = 0; j < 8; j++)
                {
                    r[j] += a[i + j];
                }
            }

            double res = ((r[0] + r[1]) + (r[2] + r[3])) + ((r[4] + r[5]) + (r[6] + r[7]));
            for (; i < n; i++)
            {
                res += a[i];
            }

            return res;
        }

        int n2 = n / 2;
        n2 -= n2 % 8;
        return PairwiseF64(a[..n2]) + PairwiseF64(a[n2..]);
    }
}
