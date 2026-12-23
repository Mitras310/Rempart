using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Rempart.Core.Engine;

/// <summary>Ce que l'on sait du certificat qui a signé un programme.</summary>
public enum CertificateStanding
{
    /// <summary>Rien à lui reprocher.</summary>
    Good,

    /// <summary>Retiré par l'autorité qui l'avait délivré, avant ou au moment de cette signature.</summary>
    Revoked,

    /// <summary>A servi à signer des virus d'après une étude publiée (certificat volé ou obtenu sous un faux nom).</summary>
    Abused,
}

/// <summary>
/// Carnet des certificats de signature à qui l'on ne peut plus faire confiance.
/// <para>
/// Windows ne vérifie pas, au lancement d'un programme, si le certificat qui l'a signé a été retiré : un virus signé reste « signé » même
/// des mois après que l'autorité a annulé son certificat. Rempart garde donc sur le PC les listes officielles de ces autorités (elles les
/// publient chaque jour pour tout le monde), et y cherche le certificat : aucune question n'est posée à personne sur vos fichiers.
/// </para>
/// Même règle que Windows : un programme signé (et daté) AVANT la date du retrait reste valable. Les autorités datent le retrait d'un
/// certificat détourné du jour où il a été délivré ; celui d'un éditeur qui a simplement fermé, du jour de sa fermeture.
/// </summary>
public sealed class CertificateBook
{
    public const string FileName = "certificats-retires.bin";

    private const uint Magic = 0x31524552; // « RER1 »

    private readonly ulong[] _keys;
    private readonly uint[] _since;
    private readonly ulong[] _abused;

    private CertificateBook(ulong[] keys, uint[] since, ulong[] abused)
    {
        _keys = keys;
        _since = since;
        _abused = abused;
    }

    public static CertificateBook Empty { get; } = new([], [], []);

    /// <summary>Nombre de certificats retirés connus.</summary>
    public int RevokedCount => _keys.Length;

    /// <summary>Nombre de certificats connus pour avoir signé des virus.</summary>
    public int AbusedCount => _abused.Length;

    /// <summary>
    /// Carnet : certificats détournés livrés avec Rempart, et certificats retirés des fichiers trouvés dans ces dossiers (celui de la
    /// dernière mise à jour et celui livré avec Rempart se complètent : pour chaque autorité, la liste la plus récente l'emporte).
    /// </summary>
    public static CertificateBook Load(IEnumerable<string> directories)
    {
        ulong[] abused = LoadAbused();
        var latest = new Dictionary<ulong, Section>();
        foreach (string directory in directories)
        {
            try
            {
                string path = Path.Combine(directory, FileName);
                foreach (var section in File.Exists(path) ? ReadSections(File.ReadAllBytes(path)) : [])
                {
                    if (!latest.TryGetValue(section.Source, out var known) || section.Updated > known.Updated)
                    {
                        latest[section.Source] = section;
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                // Liste illisible : les autres suffisent en attendant la prochaine mise à jour.
            }
        }

        var since = new Dictionary<ulong, uint>();
        foreach (var (key, when) in latest.Values.SelectMany(s => s.Entries))
        {
            since[key] = since.TryGetValue(key, out uint other) ? Math.Min(other, when) : when;
        }

        ulong[] keys = since.Keys.ToArray();
        Array.Sort(keys);
        return new CertificateBook(keys, Array.ConvertAll(keys, k => since[k]), abused);
    }

    /// <summary>Carnet fabriqué pour les auto-tests.</summary>
    public static CertificateBook Of(IEnumerable<(ulong Key, uint Since)> revoked, IEnumerable<ulong> abused)
    {
        var all = revoked.OrderBy(e => e.Key).ToArray();
        return new CertificateBook(Array.ConvertAll(all, e => e.Key), Array.ConvertAll(all, e => e.Since), abused.Order().ToArray());
    }

    /// <summary>Que sait-on de ce certificat ? <paramref name="signedUtc"/> : date de la signature (horodatage), ou maintenant sans horodatage.</summary>
    public CertificateStanding Check(ReadOnlySpan<byte> issuerName, ReadOnlySpan<byte> serial, ReadOnlySpan<byte> certificate, DateTime signedUtc)
    {
        int at = Array.BinarySearch(_keys, KeyOf(issuerName, serial));
        if (at >= 0 && new DateTimeOffset(DateTime.SpecifyKind(signedUtc, DateTimeKind.Utc)).ToUnixTimeSeconds() >= _since[at])
        {
            return CertificateStanding.Revoked;
        }

        return _abused.Length > 0 && Array.BinarySearch(_abused, MarkOf(certificate)) >= 0 ? CertificateStanding.Abused : CertificateStanding.Good;
    }

    /// <summary>Clé d'un certificat : son autorité et son numéro de série (c'est ainsi que les listes officielles le désignent).</summary>
    public static ulong KeyOf(ReadOnlySpan<byte> issuerName, ReadOnlySpan<byte> serial)
    {
        while (serial.Length > 1 && serial[0] == 0)
        {
            serial = serial[1..];
        }

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(issuerName);
        hash.AppendData(serial);
        Span<byte> digest = stackalloc byte[32];
        hash.GetHashAndReset(digest);
        return BinaryPrimitives.ReadUInt64BigEndian(digest);
    }

    /// <summary>Marque d'un certificat : les huit premiers octets de son empreinte SHA-256.</summary>
    public static ulong MarkOf(ReadOnlySpan<byte> certificate)
    {
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(certificate, digest);
        return BinaryPrimitives.ReadUInt64BigEndian(digest);
    }

    private static ulong[] LoadAbused()
    {
        using Stream? stream = typeof(CertificateBook).Assembly.GetManifestResourceStream("Rempart.Trust.Abused");
        if (stream is null)
        {
            return [];
        }

        byte[] data = new byte[stream.Length];
        stream.ReadExactly(data);
        var keys = new ulong[data.Length / 8];
        for (int i = 0; i < keys.Length; i++)
        {
            keys[i] = BinaryPrimitives.ReadUInt64BigEndian(data.AsSpan(i * 8));
        }

        Array.Sort(keys);
        return keys;
    }

    // ------------------------------------------------------------------ listes officielles

    /// <summary>Autorités suivies : adresse de leur liste, et certificat qui prouve que la liste vient d'elles.</summary>
    public static IReadOnlyList<(string Url, byte[] Authority)> Authorities()
    {
        using Stream? stream = typeof(CertificateBook).Assembly.GetManifestResourceStream("Rempart.Trust.Authorities");
        if (stream is null)
        {
            return [];
        }

        using var reader = new StreamReader(new System.IO.Compression.GZipStream(stream, System.IO.Compression.CompressionMode.Decompress));
        var list = new List<(string, byte[])>();
        while (reader.ReadLine() is { } line)
        {
            int tab = line.IndexOf('\t');
            if (tab > 0)
            {
                list.Add((line[..tab], Convert.FromBase64String(line[(tab + 1)..])));
            }
        }

        return list;
    }

    /// <summary>Partie du carnet venue d'une autorité (une par liste officielle).</summary>
    public sealed record Section(ulong Source, uint Updated, IReadOnlyList<(ulong Key, uint Since)> Entries);

    /// <summary>
    /// Lit une liste officielle (CRL, RFC 5280). Refusée si elle n'est pas signée par l'autorité attendue : elle circule en clair sur le
    /// réseau, et une fausse liste ferait douter de programmes honnêtes.
    /// </summary>
    public static Section ReadList(string url, ReadOnlyMemory<byte> crl, byte[] authority)
    {
        try
        {
            using var issuer = X509CertificateLoader.LoadCertificate(authority);
            var outer = new AsnReader(crl, AsnEncodingRules.DER).ReadSequence();
            ReadOnlyMemory<byte> body = outer.PeekEncodedValue();
            var list = outer.ReadSequence();
            string algorithm = outer.ReadSequence().ReadObjectIdentifier();
            byte[] signature = outer.ReadBitString(out _);
            if (!IsSignedBy(issuer, algorithm, body.Span, signature))
            {
                throw new InvalidDataException("liste non signée par l'autorité attendue");
            }

            if (list.PeekTag().HasSameClassAndValue(new Asn1Tag(UniversalTagNumber.Integer)))
            {
                list.ReadInteger();
            }

            list.ReadSequence();
            ReadOnlyMemory<byte> name = list.ReadEncodedValue();
            if (!name.Span.SequenceEqual(issuer.SubjectName.RawData))
            {
                throw new InvalidDataException("liste d'une autre autorité");
            }

            uint updated = ReadTime(list);
            if (list.HasData && IsTime(list.PeekTag()))
            {
                ReadTime(list);
            }

            var entries = new List<(ulong, uint)>();
            if (list.HasData && list.PeekTag().HasSameClassAndValue(new Asn1Tag(UniversalTagNumber.Sequence)))
            {
                var revoked = list.ReadSequence();
                while (revoked.HasData)
                {
                    var one = revoked.ReadSequence();
                    ReadOnlyMemory<byte> serial = one.ReadIntegerBytes();
                    uint since = ReadTime(one);
                    if (one.HasData && Reason(one) == RemoveFromList)
                    {
                        continue;
                    }

                    entries.Add((KeyOf(name.Span, serial.Span), since));
                }
            }

            return new Section(SourceOf(url), updated, entries);
        }
        catch (Exception ex) when (ex is AsnContentException or CryptographicException or ArgumentException)
        {
            throw new InvalidDataException("liste illisible", ex);
        }
    }

    private const int RemoveFromList = 8;

    /// <summary>Motif du retrait (facultatif), ou -1. Le motif « rétabli » annule le retrait.</summary>
    private static int Reason(AsnReader entry)
    {
        var extensions = entry.ReadSequence();
        while (extensions.HasData)
        {
            var extension = extensions.ReadSequence();
            string id = extension.ReadObjectIdentifier();
            if (extension.HasData && extension.PeekTag().HasSameClassAndValue(new Asn1Tag(UniversalTagNumber.Boolean)))
            {
                extension.ReadBoolean();
            }

            byte[] value = extension.ReadOctetString();
            if (id == "2.5.29.21")
            {
                return value.Length == 3 ? value[2] : -1;
            }
        }

        return -1;
    }

    private static bool IsTime(Asn1Tag tag) =>
        tag.TagClass == TagClass.Universal && tag.TagValue is (int)UniversalTagNumber.UtcTime or (int)UniversalTagNumber.GeneralizedTime;

    private static uint ReadTime(AsnReader reader)
    {
        DateTimeOffset time = reader.PeekTag().TagValue == (int)UniversalTagNumber.UtcTime ? reader.ReadUtcTime() : reader.ReadGeneralizedTime();
        return (uint)Math.Clamp(time.ToUnixTimeSeconds(), 0, uint.MaxValue);
    }

    private static bool IsSignedBy(X509Certificate2 issuer, string algorithm, ReadOnlySpan<byte> body, byte[] signature)
    {
        HashAlgorithmName? hash = algorithm switch
        {
            "1.2.840.113549.1.1.5" or "1.2.840.10045.4.1" => HashAlgorithmName.SHA1,
            "1.2.840.113549.1.1.11" or "1.2.840.10045.4.3.2" => HashAlgorithmName.SHA256,
            "1.2.840.113549.1.1.12" or "1.2.840.10045.4.3.3" => HashAlgorithmName.SHA384,
            "1.2.840.113549.1.1.13" or "1.2.840.10045.4.3.4" => HashAlgorithmName.SHA512,
            _ => null
        };
        if (hash is not { } name)
        {
            return false;
        }

        using RSA? rsa = issuer.GetRSAPublicKey();
        if (rsa is not null)
        {
            return rsa.VerifyData(body, signature, name, RSASignaturePadding.Pkcs1);
        }

        using ECDsa? ecdsa = issuer.GetECDsaPublicKey();
        return ecdsa is not null && ecdsa.VerifyData(body, signature, name, DSASignatureFormat.Rfc3279DerSequence);
    }

    private static ulong SourceOf(string url)
    {
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(url), digest);
        return BinaryPrimitives.ReadUInt64BigEndian(digest);
    }

    /// <summary>Remplace, dans le carnet précédent, les parties reçues ; les autres (autorité injoignable aujourd'hui) sont gardées.</summary>
    public static byte[] Merge(byte[]? previous, IEnumerable<Section> received)
    {
        var sections = new Dictionary<ulong, Section>();
        try
        {
            foreach (var section in previous is null ? [] : ReadSections(previous))
            {
                sections[section.Source] = section;
            }
        }
        catch (InvalidDataException)
        {
            sections.Clear();
        }

        foreach (var section in received)
        {
            // Jamais de retour en arrière : une vieille liste rejouée sur le réseau ferait oublier les derniers retraits.
            if (!sections.TryGetValue(section.Source, out var known) || section.Updated >= known.Updated)
            {
                sections[section.Source] = section;
            }
        }

        byte[] data = new byte[8 + sections.Values.Sum(s => 16 + 12 * s.Entries.Count)];
        var span = data.AsSpan();
        BinaryPrimitives.WriteUInt32LittleEndian(span, Magic);
        BinaryPrimitives.WriteInt32LittleEndian(span[4..], sections.Count);
        int at = 8;
        foreach (var section in sections.Values.OrderBy(s => s.Source))
        {
            BinaryPrimitives.WriteUInt64LittleEndian(span[at..], section.Source);
            BinaryPrimitives.WriteUInt32LittleEndian(span[(at + 8)..], section.Updated);
            BinaryPrimitives.WriteInt32LittleEndian(span[(at + 12)..], section.Entries.Count);
            at += 16;
            foreach (var (key, since) in section.Entries)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(span[at..], key);
                BinaryPrimitives.WriteUInt32LittleEndian(span[(at + 8)..], since);
                at += 12;
            }
        }

        return data;
    }

    private static List<Section> ReadSections(byte[] data)
    {
        if (data.Length < 8 || BinaryPrimitives.ReadUInt32LittleEndian(data) != Magic)
        {
            throw new InvalidDataException("carnet de certificats illisible");
        }

        int count = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(4));
        var sections = new List<Section>();
        int at = 8;
        for (int i = 0; i < count; i++)
        {
            if (at + 16 > data.Length)
            {
                throw new InvalidDataException("carnet de certificats incomplet");
            }

            ulong source = BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(at));
            uint updated = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(at + 8));
            int entries = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(at + 12));
            at += 16;
            if (entries < 0 || entries > (data.Length - at) / 12)
            {
                throw new InvalidDataException("carnet de certificats incomplet");
            }

            var list = new (ulong, uint)[entries];
            for (int e = 0; e < entries; e++, at += 12)
            {
                list[e] = (BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(at)), BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(at + 8)));
            }

            sections.Add(new Section(source, updated, list));
        }

        return sections;
    }
}
