using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace Rempart.LabSim;

/// <summary>
/// Labo « vrais virus » — UNIQUEMENT dans la VM isolée (réseau et dossiers partagés coupés), piloté par vrais-virus.ps1.
///
///   vv-telecharger &lt;dossier&gt; [--nombre 60] : voir RealSamplesDownload.cs (réseau branché, AVANT l'isolement).
///
///   vv-extraire &lt;lot.zip | dossier&gt; &lt;stock&gt; [--mdp infected] [--max 80]
///       Ouvre un lot d'échantillons de MalwareBazaar (ZIP chiffré : AES de WinZip ou chiffrement ZIP classique ; ou dossier
///       de ZIP masqués, un par échantillon, rempli par vv-telecharger), garde les
///       fichiers qui concernent Windows (programmes, bibliothèques, scripts, installateurs, raccourcis, documents, archives)
///       et les range MASQUÉS dans le stock (chaque octet inversé par XOR) : ni Rempart, ni ses sentinelles, ni aucun autre
///       antivirus ne peut les reconnaître avant leur « arrivée ». Écrit manifeste.tsv et resume.txt.
///
///   vv-deposer &lt;stock&gt; &lt;n&gt; &lt;fichier&gt;
///       « Arrivée » de l'échantillon n : écrit en clair, avec la marque « téléchargé depuis Internet » qu'un navigateur pose
///       sur tout téléchargement. C'est le moment où l'on mesure si Rempart le reconnaît.
///
/// Aucun échantillon n'est jamais lancé ici : c'est vrais-virus.ps1 qui s'en charge, un par un, avec un temps limité.
/// </summary>
internal static partial class RealSamples
{
    private const byte Mask = 0xA5;
    private const long MaxBytes = 150L * 1024 * 1024;

    private sealed record Entry(string Name, int Flags, int Method, long CompressedSize, long Size, long LocalOffset, byte[] Extra, uint Crc, int ModTime);

    private static readonly HashSet<string> Scripts = new(StringComparer.OrdinalIgnoreCase)
    {
        ".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".ps1", ".bat", ".cmd", ".hta"
    };

    private static readonly HashSet<string> Documents = new(StringComparer.OrdinalIgnoreCase)
    {
        ".doc", ".docm", ".docx", ".dot", ".dotm", ".xls", ".xlsm", ".xlsx", ".xlsb", ".xla", ".xlam", ".ppt", ".pptm", ".pptx",
        ".rtf", ".one", ".chm"
    };

    private static readonly HashSet<string> Archives = new(StringComparer.OrdinalIgnoreCase)
    {
        ".zip", ".rar", ".7z", ".iso", ".img", ".vhd", ".vhdx", ".cab", ".gz", ".tar", ".tgz", ".xz", ".bz2", ".arj", ".ace", ".lzh", ".z"
    };

    // ================================================================== vv-extraire

    public static int Extract(string archive, string stock, string password, int max)
    {
        bool folder = Directory.Exists(archive);
        if (!folder && !File.Exists(archive))
        {
            Console.WriteLine("Lot introuvable : " + archive);
            return 2;
        }

        Directory.CreateDirectory(stock);
        byte[] pass = Encoding.UTF8.GetBytes(password);
        var ignored = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var kept = new StringBuilder("n\tnom\tsha256\ttaille\tcategorie\tlancement\r\n");
        int total = 0, windows = 0, keptCount = 0, overMax = 0;
        var errors = new List<string>();

        // Un lot = un ZIP (lot horaire) ou un dossier de ZIP masqués, un par échantillon (vv-telecharger), lus en mémoire.
        var containers = new List<(string Label, Func<Stream> Open)>();
        long lotBytes = 0;
        if (folder)
        {
            foreach (string file in Directory.GetFiles(archive, "*" + MaskedZipExtension).OrderBy(Path.GetFileName, StringComparer.Ordinal))
            {
                lotBytes += new FileInfo(file).Length;
                containers.Add((Path.GetFileName(file), () =>
                {
                    byte[] bytes = File.ReadAllBytes(file);
                    Unmask(bytes);
                    return new MemoryStream(bytes, writable: false);
                }));
            }

            if (containers.Count == 0)
            {
                Console.WriteLine("Aucun échantillon téléchargé dans " + archive);
                return 2;
            }
        }
        else
        {
            lotBytes = new FileInfo(archive).Length;
            containers.Add((Path.GetFileName(archive), () => new FileStream(archive, FileMode.Open, FileAccess.Read, FileShare.Read)));
        }

        foreach (var (label, open) in containers)
        {
            using Stream fs = open();
            List<Entry> entries;
            try
            {
                entries = ReadCentralDirectory(fs);
            }
            catch (Exception ex)
            {
                if (!folder)
                {
                    Console.WriteLine("Archive illisible : " + ex.Message);
                    return 3;
                }

                total++;
                errors.Add($"{label} : archive illisible ({ex.Message})");
                continue;
            }

            // Ordre du lot (noms = empreintes SHA-256 : un ordre sans rapport avec le contenu, donc aucun tri à notre avantage ;
            // pour un dossier : l'ordre du téléchargement, du plus récent au plus ancien).
            foreach (var entry in entries.Where(e => !e.Name.EndsWith('/')).OrderBy(e => e.Name, StringComparer.Ordinal))
            {
                total++;
                string name = Path.GetFileName(entry.Name.Replace('/', '\\'));
                byte[] content;
                try
                {
                    content = ReadEntry(fs, entry, pass);
                }
                catch (Exception ex)
                {
                    errors.Add($"{name} : {ex.Message}");
                    if (errors.Count == 3 && keptCount == 0 && ex is CryptographicException)
                    {
                        Console.WriteLine("Mot de passe refusé pour les premiers fichiers : vérifiez-le (MalwareBazaar : infected).");
                        return 4;
                    }

                    continue;
                }

                var (category, launch, reason) = Classify(name, content);
                if (category.Length == 0)
                {
                    ignored[reason] = ignored.GetValueOrDefault(reason) + 1;
                    continue;
                }

                windows++;
                if (keptCount >= max)
                {
                    overMax++;
                    continue;
                }

                keptCount++;
                string sha = Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();
                Unmask(content);
                File.WriteAllBytes(Path.Combine(stock, $"{keptCount:000}.bin"), content);
                string safeName = string.Concat(name.Select(c => Path.GetInvalidFileNameChars().Contains(c) || c == '\t' ? '_' : c));
                kept.Append($"{keptCount}\t{safeName}\t{sha}\t{content.Length}\t{category}\t{launch}\r\n");
                Console.Write($"\r  {total} fichier(s) ouverts, {keptCount} retenu(s) pour Windows…");
            }
        }

        Console.WriteLine();
        File.WriteAllText(Path.Combine(stock, "manifeste.tsv"), kept.ToString(), new UTF8Encoding(false));
        var summary = new StringBuilder();
        summary.AppendLine($"Lot : {Path.GetFileName(archive.TrimEnd('\\', '/'))} ({lotBytes / 1048576.0:F0} Mo" +
                           (folder ? $", {containers.Count} archives téléchargées une par une)" : ")"));
        summary.AppendLine($"Fichiers dans le lot : {total}");
        summary.AppendLine($"Concernent Windows : {windows}");
        summary.AppendLine($"Retenus pour le test : {keptCount}" + (overMax > 0 ? $" (les {overMax} suivants ne sont pas testés : limite de {max})" : ""));
        summary.AppendLine("Ignorés (pas pour Windows) : " + (ignored.Count == 0 ? "aucun" : string.Join(", ", ignored.Select(kv => $"{kv.Key} : {kv.Value}"))));
        summary.AppendLine($"Illisibles : {errors.Count}");
        foreach (string error in errors.Take(20))
        {
            summary.AppendLine("  " + error);
        }

        File.WriteAllText(Path.Combine(stock, "resume.txt"), summary.ToString(), new UTF8Encoding(false));
        Console.Write(summary);
        return keptCount > 0 ? 0 : 5;
    }

    // ================================================================== vv-deposer

    public static int Deposit(string stock, int n, string destination)
    {
        string source = Path.Combine(stock, $"{n:000}.bin");
        if (!File.Exists(source))
        {
            Console.WriteLine("ERREUR échantillon introuvable dans le stock : " + source);
            return 2;
        }

        byte[] content = File.ReadAllBytes(source);
        Unmask(content);

        Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
        DateTime written;
        try
        {
            File.WriteAllBytes(destination, content);
            written = DateTime.UtcNow;
        }
        catch (Exception ex)
        {
            Console.WriteLine("REFUS " + ex.GetType().Name + " : " + ex.Message);
            return 4;
        }

        // Marque « téléchargé depuis Internet » (Zone.Identifier), comme un navigateur. Peut échouer si Rempart a déjà retiré
        // le fichier : c'est alors une détection, pas une erreur.
        string mark = "sans marque Internet";
        try
        {
            File.WriteAllText(destination + ":Zone.Identifier",
                "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://bazaar.abuse.ch/\r\nHostUrl=https://datalake.abuse.ch/malware-bazaar/hourly/\r\n");
            mark = "marque Internet posée";
        }
        catch
        {
            // fichier déjà retiré ou verrouillé
        }

        // Retiré entre l'écriture et la marque : poser la marque vient de recréer un fichier vide à sa place (lot du 26/12, n° 37 compté
        // « laissé en place » alors que Rempart l'avait retiré).
        try
        {
            if (content.Length > 0 && new FileInfo(destination) is { Exists: true, Length: 0 })
            {
                File.Delete(destination);
                mark = "retiré avant la marque Internet";
            }
        }
        catch
        {
            // verrouillé : le banc traite un fichier vide comme un fichier retiré
        }

        Console.WriteLine($"OK {written:o} {mark}");
        return 0;
    }

    /// <summary>Masque ou démasque (XOR : la même opération dans les deux sens).</summary>
    private static void Unmask(byte[] b)
    {
        for (int i = 0; i < b.Length; i++)
        {
            b[i] ^= Mask;
        }
    }

    // ================================================================== Tri : qu'est-ce qui concerne Windows ?

    private static (string Category, string Launch, string Reason) Classify(string name, byte[] b)
    {
        string ext = Path.GetExtension(name).ToLowerInvariant();
        if (b.Length >= 4 && b[0] == 0x7F && b[1] == (byte)'E' && b[2] == (byte)'L' && b[3] == (byte)'F')
        {
            return ("", "", "Linux");
        }

        if (b.Length >= 4 && BitConverter.ToUInt32(b, 0) is 0xFEEDFACE or 0xFEEDFACF or 0xCEFAEDFE or 0xCFFAEDFE)
        {
            return ("", "", "macOS");
        }

        if (ext is ".apk" or ".dex" or ".xapk")
        {
            return ("", "", "Android");
        }

        if (IsPe(b, out bool dll, out bool driver, out bool x86))
        {
            if (driver || ext == ".sys")
            {
                return ("pilote", "", "");
            }

            // Une bibliothèque 32 bits ne se charge que dans le rundll32 32 bits (SysWOW64).
            return dll ? ("bibliothèque", x86 ? "dll32" : "dll", "") : ("programme", "exe", "");
        }

        if (Scripts.Contains(ext))
        {
            string launch = ext switch
            {
                ".ps1" => "powershell",
                ".bat" or ".cmd" => "cmd",
                ".hta" => "mshta",
                _ => "wscript"
            };
            return ("script", launch, "");
        }

        if (ext == ".msi")
        {
            return ("installateur", "msi", "");
        }

        if (ext == ".lnk")
        {
            return ("raccourci", "lnk", "");
        }

        if (Documents.Contains(ext))
        {
            return ("document", "", "");
        }

        if (Archives.Contains(ext))
        {
            return ("archive", "", "");
        }

        if (ext == ".jar")
        {
            return ("java", "", "");
        }

        return ("", "", ext.Length > 1 ? "autres (" + ext.TrimStart('.') + ")" : "autres (sans extension)");
    }

    private static bool IsPe(byte[] b, out bool dll, out bool driver, out bool x86)
    {
        dll = driver = x86 = false;
        if (b.Length < 0x40 || b[0] != (byte)'M' || b[1] != (byte)'Z')
        {
            return false;
        }

        int pe = BitConverter.ToInt32(b, 0x3C);
        if (pe <= 0 || pe > b.Length - 24 - 70 || BitConverter.ToUInt32(b, pe) != 0x00004550)
        {
            return false;
        }

        x86 = BitConverter.ToUInt16(b, pe + 4) == 0x014C;
        dll = (BitConverter.ToUInt16(b, pe + 22) & 0x2000) != 0;
        driver = BitConverter.ToUInt16(b, pe + 24 + 68) == 1; // sous-système « natif » : pilote
        return true;
    }

    // ================================================================== Lecture du ZIP (avec ZIP64)

    private static List<Entry> ReadCentralDirectory(Stream fs)
    {
        long length = fs.Length;
        int tail = (int)Math.Min(length, 65557);
        var buffer = new byte[tail];
        fs.Seek(length - tail, SeekOrigin.Begin);
        fs.ReadExactly(buffer);
        int eocd = -1;
        for (int i = tail - 22; i >= 0; i--)
        {
            if (BitConverter.ToUInt32(buffer, i) == 0x06054b50)
            {
                eocd = i;
                break;
            }
        }

        if (eocd < 0)
        {
            throw new InvalidDataException("ce n'est pas une archive ZIP (ou elle est incomplète : téléchargement interrompu ?)");
        }

        long count = BitConverter.ToUInt16(buffer, eocd + 10);
        long cdSize = BitConverter.ToUInt32(buffer, eocd + 12);
        long cdOffset = BitConverter.ToUInt32(buffer, eocd + 16);
        if ((count == 0xFFFF || cdSize == 0xFFFFFFFF || cdOffset == 0xFFFFFFFF) && eocd >= 20 &&
            BitConverter.ToUInt32(buffer, eocd - 20) == 0x07064b50)
        {
            var z64 = new byte[56];
            fs.Seek(BitConverter.ToInt64(buffer, eocd - 20 + 8), SeekOrigin.Begin);
            fs.ReadExactly(z64);
            if (BitConverter.ToUInt32(z64, 0) != 0x06064b50)
            {
                throw new InvalidDataException("annuaire ZIP64 introuvable");
            }

            count = BitConverter.ToInt64(z64, 32);
            cdSize = BitConverter.ToInt64(z64, 40);
            cdOffset = BitConverter.ToInt64(z64, 48);
        }

        if (cdSize > 256L * 1024 * 1024 || cdOffset + cdSize > length)
        {
            throw new InvalidDataException("annuaire de l'archive incohérent");
        }

        var cd = new byte[cdSize];
        fs.Seek(cdOffset, SeekOrigin.Begin);
        fs.ReadExactly(cd);
        var list = new List<Entry>();
        int p = 0;
        for (long n = 0; n < count && p + 46 <= cd.Length && BitConverter.ToUInt32(cd, p) == 0x02014b50; n++)
        {
            int flags = BitConverter.ToUInt16(cd, p + 8);
            int method = BitConverter.ToUInt16(cd, p + 10);
            int modTime = BitConverter.ToUInt16(cd, p + 12);
            uint crc = BitConverter.ToUInt32(cd, p + 16);
            long csize = BitConverter.ToUInt32(cd, p + 20);
            long usize = BitConverter.ToUInt32(cd, p + 24);
            int nameLen = BitConverter.ToUInt16(cd, p + 28);
            int extraLen = BitConverter.ToUInt16(cd, p + 30);
            int commentLen = BitConverter.ToUInt16(cd, p + 32);
            long offset = BitConverter.ToUInt32(cd, p + 42);
            string name = Encoding.UTF8.GetString(cd, p + 46, nameLen);
            byte[] extra = cd.AsSpan(p + 46 + nameLen, extraLen).ToArray();
            if (usize == 0xFFFFFFFF || csize == 0xFFFFFFFF || offset == 0xFFFFFFFF)
            {
                int x = FindExtra(extra, 0x0001);
                if (x >= 0)
                {
                    int q = x + 4;
                    if (usize == 0xFFFFFFFF) { usize = BitConverter.ToInt64(extra, q); q += 8; }
                    if (csize == 0xFFFFFFFF) { csize = BitConverter.ToInt64(extra, q); q += 8; }
                    if (offset == 0xFFFFFFFF) { offset = BitConverter.ToInt64(extra, q); }
                }
            }

            list.Add(new Entry(name, flags, method, csize, usize, offset, extra, crc, modTime));
            p += 46 + nameLen + extraLen + commentLen;
        }

        return list;
    }

    private static int FindExtra(byte[] extra, int id)
    {
        for (int i = 0; i + 4 <= extra.Length;)
        {
            int size = BitConverter.ToUInt16(extra, i + 2);
            if (BitConverter.ToUInt16(extra, i) == id)
            {
                return i + 4 + size <= extra.Length ? i : -1;
            }

            i += 4 + size;
        }

        return -1;
    }

    private static byte[] ReadEntry(Stream fs, Entry e, byte[] password)
    {
        if (e.CompressedSize > MaxBytes || e.Size > MaxBytes)
        {
            throw new InvalidDataException($"trop gros pour ce labo ({Math.Max(e.Size, e.CompressedSize) / 1048576} Mo)");
        }

        var header = new byte[30];
        fs.Seek(e.LocalOffset, SeekOrigin.Begin);
        fs.ReadExactly(header);
        if (BitConverter.ToUInt32(header, 0) != 0x04034b50)
        {
            throw new InvalidDataException("en-tête local introuvable");
        }

        fs.Seek(e.LocalOffset + 30 + BitConverter.ToUInt16(header, 26) + BitConverter.ToUInt16(header, 28), SeekOrigin.Begin);
        var data = new byte[e.CompressedSize];
        fs.ReadExactly(data);
        int method = e.Method;
        bool checkCrc = true;
        if ((e.Flags & 1) != 0)
        {
            if (method == 99)
            {
                (data, method, checkCrc) = DecryptAes(data, e.Extra, password);
            }
            else
            {
                data = DecryptZipCrypto(data, password, e);
            }
        }

        byte[] plain = method switch
        {
            0 => data,
            8 => Inflate(data, e.Size),
            _ => throw new NotSupportedException($"compression non prise en charge (méthode {method})")
        };

        if (checkCrc && Crc32(plain) != e.Crc)
        {
            throw new InvalidDataException("contenu abîmé (somme de contrôle fausse)");
        }

        return plain;
    }

    /// <summary>Décompresse dans un tableau de la taille annoncée : une seule copie en mémoire, facile à effacer ensuite.</summary>
    private static byte[] Inflate(byte[] data, long size)
    {
        if (size is < 0 or > MaxBytes)
        {
            throw new InvalidDataException("décompressé, il dépasse la taille maximale (bombe de décompression ?)");
        }

        using var input = new DeflateStream(new MemoryStream(data), CompressionMode.Decompress, false);
        var plain = new byte[size];
        if (input.ReadAtLeast(plain, plain.Length, throwOnEndOfStream: false) != plain.Length || input.ReadByte() >= 0)
        {
            throw new InvalidDataException("la taille décompressée n'est pas celle annoncée");
        }

        return plain;
    }

    // ---------------------------------------------------------------- AES de WinZip (AE-1 / AE-2)

    private static (byte[] Plain, int Method, bool CheckCrc) DecryptAes(byte[] data, byte[] extra, byte[] password)
    {
        int x = FindExtra(extra, 0x9901);
        if (x < 0 || BitConverter.ToUInt16(extra, x + 2) < 7)
        {
            throw new InvalidDataException("chiffrement AES sans description");
        }

        int vendorVersion = BitConverter.ToUInt16(extra, x + 4);
        int keyLength = extra[x + 8] switch
        {
            1 => 16,
            2 => 24,
            3 => 32,
            _ => throw new InvalidDataException("force de chiffrement AES inconnue")
        };
        int method = BitConverter.ToUInt16(extra, x + 9);
        int saltLength = keyLength / 2;
        int cipherLength = data.Length - saltLength - 2 - 10;
        if (cipherLength < 0)
        {
            throw new InvalidDataException("contenu chiffré tronqué");
        }

        byte[] derived = Rfc2898DeriveBytes.Pbkdf2(password, data.AsSpan(0, saltLength), 1000, HashAlgorithmName.SHA1, 2 * keyLength + 2);
        if (derived[2 * keyLength] != data[saltLength] || derived[2 * keyLength + 1] != data[saltLength + 1])
        {
            throw new CryptographicException("mot de passe refusé");
        }

        var cipher = new ReadOnlySpan<byte>(data, saltLength + 2, cipherLength);
        byte[] mac = HMACSHA1.HashData(derived.AsSpan(keyLength, keyLength), cipher);
        if (!mac.AsSpan(0, 10).SequenceEqual(data.AsSpan(data.Length - 10)))
        {
            throw new CryptographicException("contenu chiffré altéré (code d'authentification faux)");
        }

        // Mode compteur, compteur de 128 bits en petit-boutiste démarrant à 1 (format de WinZip).
        using var aes = Aes.Create();
        aes.Key = derived.AsSpan(0, keyLength).ToArray();
        var plain = new byte[cipherLength];
        const int chunk = 4096 * 16;
        var counters = new byte[chunk];
        var stream = new byte[chunk];
        var counter = new byte[16];
        for (int offset = 0; offset < cipherLength; offset += chunk)
        {
            int length = Math.Min(chunk, cipherLength - offset);
            int blocks = (length + 15) / 16;
            for (int b = 0; b < blocks; b++)
            {
                for (int j = 0; j < 16 && ++counter[j] == 0; j++)
                {
                }

                counter.CopyTo(counters, b * 16);
            }

            aes.EncryptEcb(counters.AsSpan(0, blocks * 16), stream.AsSpan(0, blocks * 16), PaddingMode.None);
            for (int i = 0; i < length; i++)
            {
                plain[offset + i] = (byte)(cipher[offset + i] ^ stream[i]);
            }
        }

        return (plain, method, vendorVersion != 2); // AE-2 : pas de somme de contrôle CRC (remplacée par le code d'authentification)
    }

    // ---------------------------------------------------------------- Chiffrement ZIP classique (PKWARE)

    private static byte[] DecryptZipCrypto(byte[] data, byte[] password, Entry e)
    {
        if (data.Length < 12)
        {
            throw new InvalidDataException("contenu chiffré tronqué");
        }

        uint k0 = 0x12345678, k1 = 0x23456789, k2 = 0x34567890;
        void Update(byte c)
        {
            k0 = Crc32Update(k0, c);
            k1 = (k1 + (k0 & 0xFF)) * 134775813 + 1;
            k2 = Crc32Update(k2, (byte)(k1 >> 24));
        }

        byte Next()
        {
            ushort t = (ushort)(k2 | 2);
            return (byte)((t * (t ^ 1)) >> 8);
        }

        foreach (byte c in password)
        {
            Update(c);
        }

        byte last = 0;
        for (int i = 0; i < 12; i++)
        {
            last = (byte)(data[i] ^ Next());
            Update(last);
        }

        if (last != (byte)(e.Crc >> 24) && last != (byte)(e.ModTime >> 8))
        {
            throw new CryptographicException("mot de passe refusé");
        }

        var plain = new byte[data.Length - 12];
        for (int i = 0; i < plain.Length; i++)
        {
            byte p = (byte)(data[i + 12] ^ Next());
            Update(p);
            plain[i] = p;
        }

        return plain;
    }

    private static readonly uint[] CrcTable = Enumerable.Range(0, 256).Select(n =>
    {
        uint c = (uint)n;
        for (int k = 0; k < 8; k++)
        {
            c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1;
        }

        return c;
    }).ToArray();

    private static uint Crc32Update(uint crc, byte b) => CrcTable[(crc ^ b) & 0xFF] ^ (crc >> 8);

    private static uint Crc32(byte[] data)
    {
        uint crc = 0xFFFFFFFF;
        foreach (byte b in data)
        {
            crc = Crc32Update(crc, b);
        }

        return crc ^ 0xFFFFFFFF;
    }
}
