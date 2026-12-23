using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Text;

namespace Rempart.Core.Engine.Ml;

/// <summary>
/// Les 8 caractéristiques « Authenticode » de thrember, lues comme signify 0.7.1 (sans vérifier la signature :
/// seule la structure compte). Nombre de signatures (imbriquées comprises), certificat auto-signé dans la chaîne,
/// nom de programme absent, absence de contre-signature (horodatage), erreur de lecture, longueur de chaîne,
/// date de signature la plus récente et écart avec la date de compilation.
/// </summary>
internal static class EmberAuthenticode
{
    private const string SignedDataOid = "1.2.840.113549.1.7.2";
    private const string SpcIndirectDataOid = "1.3.6.1.4.1.311.2.1.4";
    private const string SpcPeImageDataOid = "1.3.6.1.4.1.311.2.1.15";
    private const string TstInfoOid = "1.2.840.113549.1.9.16.1.4";
    private const string ContentTypeAttr = "1.2.840.113549.1.9.3";
    private const string MessageDigestAttr = "1.2.840.113549.1.9.4";
    private const string SigningTimeAttr = "1.2.840.113549.1.9.5";
    private const string CounterSignatureAttr = "1.2.840.113549.1.9.6";
    private const string StatementTypeAttr = "1.3.6.1.4.1.311.2.1.11";
    private const string OpusInfoAttr = "1.3.6.1.4.1.311.2.1.12";
    private const string NestedSignatureAttr = "1.3.6.1.4.1.311.2.4.1";
    private const string TimestampTokenAttr = "1.3.6.1.4.1.311.3.3.1";

    // md5, sha1, sha256, sha384, sha512 : les seuls algorithmes acceptés par signify.
    private static readonly HashSet<string> AcceptedDigests =
    [
        "1.2.840.113549.2.5", "1.3.14.3.2.26", "2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.2", "2.16.840.1.101.3.4.2.3",
    ];

    private static readonly Asn1Tag Context0 = new(TagClass.ContextSpecific, 0, isConstructed: true);
    private static readonly Asn1Tag Context1 = new(TagClass.ContextSpecific, 1, isConstructed: true);

    /// <summary>Dernière erreur de lecture de signature (diagnostic de la commande --ml-features).</summary>
    [ThreadStatic]
    internal static string? LastError;

    public static void Compute(ReadOnlyMemory<byte> data, uint peTimestamp, Span<float> o)
    {
        LastError = null;
        double numCerts = 0, selfSigned = 0, emptyProgramName = 0, noCountersigner = 0, parseError = 0;
        double chainMaxDepth = 0, latestSigningTime = 0, signingTimeDiff = 0;
        try
        {
            foreach (ReadOnlyMemory<byte> blob in CertificateEntries(data))
            {
                // signify lit toute la structure (signatures imbriquées comprises) avant de la rendre.
                SignedDataInfo top = ParseAuthenticodeContentInfo(blob);
                foreach (SignedDataInfo signed in Flatten(top))
                {
                    numCerts++;
                    if (signed.ProgramNameMissing)
                    {
                        emptyProgramName = 1;
                    }

                    if (signed.SigningTime is { } signingTime)
                    {
                        if (signingTime >= latestSigningTime)
                        {
                            latestSigningTime = signingTime;
                        }

                        signingTimeDiff = signingTime - peTimestamp;
                    }
                    else
                    {
                        noCountersigner = 1;
                    }

                    if (signed.Certificates.Count > chainMaxDepth)
                    {
                        chainMaxDepth = signed.Certificates.Count;
                    }

                    for (int i = 0; i < signed.Certificates.Count - 1; i++)
                    {
                        // signify ne lit les noms qu'ici (asn1crypto paresseux) : une erreur survient après le comptage.
                        if (ReadName(signed.Certificates[i].Issuer).SequenceEqual(ReadName(signed.Certificates[i].Subject)))
                        {
                            selfSigned = 1;
                        }
                    }
                }
            }
        }
        catch (StopReading)
        {
            // Table de certificats absente ou mal formée : signify s'arrête sans signaler d'erreur.
        }
        catch (Exception ex)
        {
            parseError = 1;
            LastError = ex.GetType().Name + " : " + ex.Message;
        }

        o[0] = (float)numCerts;
        o[1] = (float)selfSigned;
        o[2] = (float)emptyProgramName;
        o[3] = (float)noCountersigner;
        o[4] = (float)parseError;
        o[5] = (float)chainMaxDepth;
        o[6] = (float)latestSigningTime;
        o[7] = (float)signingTimeDiff;
    }

    private static IEnumerable<SignedDataInfo> Flatten(SignedDataInfo signed)
    {
        yield return signed;
        foreach (SignedDataInfo nested in signed.Nested)
        {
            foreach (SignedDataInfo inner in Flatten(nested))
            {
                yield return inner;
            }
        }
    }

    // ------------------------------------------------------------------ table des certificats (signify SignedPEFile)

    private static IEnumerable<ReadOnlyMemory<byte>> CertificateEntries(ReadOnlyMemory<byte> d)
    {
        long len = d.Length;
        if (len < 2 || d.Span[0] != (byte)'M' || d.Span[1] != (byte)'Z' || len < 0x40)
        {
            throw new StopReading();
        }

        long pe = BinaryPrimitives.ReadUInt32LittleEndian(d.Span.Slice(0x3C));
        if (pe >= len || pe + 4 > len || BinaryPrimitives.ReadUInt32LittleEndian(d.Span.Slice((int)pe)) != 0x00004550)
        {
            throw new StopReading();
        }

        if (pe + 22 > len)
        {
            throw new StopReading();
        }

        long optionalSize = BinaryPrimitives.ReadUInt16LittleEndian(d.Span.Slice((int)pe + 20));
        long optionalOffset = pe + 24;
        if (optionalSize + optionalOffset > len || optionalSize < 68)
        {
            throw new StopReading();
        }

        ushort magic = BinaryPrimitives.ReadUInt16LittleEndian(d.Span.Slice((int)optionalOffset));
        long rvaBase, certBase;
        if (magic == 0x10B)
        {
            rvaBase = optionalOffset + 92;
            certBase = optionalOffset + 128;
        }
        else if (magic == 0x20B)
        {
            rvaBase = optionalOffset + 108;
            certBase = optionalOffset + 144;
        }
        else
        {
            throw new StopReading();
        }

        if (optionalOffset + optionalSize < rvaBase + 4
            || BinaryPrimitives.ReadUInt32LittleEndian(d.Span.Slice((int)rvaBase)) < 5
            || optionalOffset + optionalSize < certBase + 8)
        {
            throw new StopReading();
        }

        long address = BinaryPrimitives.ReadUInt32LittleEndian(d.Span.Slice((int)certBase));
        long size = BinaryPrimitives.ReadUInt32LittleEndian(d.Span.Slice((int)certBase + 4));
        if (size == 0 || address < optionalSize + optionalOffset || address + size > len)
        {
            throw new StopReading();
        }

        long position = address, end = address + size;
        while (position < end)
        {
            if (position + 8 > len)
            {
                throw new StopReading();
            }

            long length = BinaryPrimitives.ReadUInt32LittleEndian(d.Span.Slice((int)position));
            ushort revision = BinaryPrimitives.ReadUInt16LittleEndian(d.Span.Slice((int)position + 4));
            ushort type = BinaryPrimitives.ReadUInt16LittleEndian(d.Span.Slice((int)position + 6));
            if (length <= 8 || position + length > end)
            {
                throw new StopReading();
            }

            if (revision != 0x200)
            {
                throw new StopReading();
            }

            if (type == 2)
            {
                yield return d.Slice((int)position + 8, (int)length - 8);
            }

            position += length + (8 - length % 8) % 8;
        }
    }

    // ------------------------------------------------------------------ structures PKCS#7 / Authenticode

    private static SignedDataInfo ParseAuthenticodeContentInfo(ReadOnlyMemory<byte> blob)
    {
        AsnReader content = ReadContentInfo(new AsnReader(blob, AsnEncodingRules.BER));
        return ParseAuthenticodeSignedData(content);
    }

    /// <summary>ContentInfo de type SignedData : rend le lecteur placé sur le SignedData.</summary>
    private static AsnReader ReadContentInfo(AsnReader reader)
    {
        AsnReader contentInfo = reader.ReadSequence();
        if (ReadOid(contentInfo) != SignedDataOid)
        {
            throw new FormatException("ContentInfo sans SignedData");
        }

        return contentInfo.ReadSequence(Context0).ReadSequence();
    }

    private static SignedDataInfo ParseAuthenticodeSignedData(AsnReader signedData)
    {
        SignedDataParts parts = ReadSignedData(signedData, SpcIndirectDataOid);

        // SpcIndirectDataContent : { SpcAttributeTypeAndOptionalValue, DigestInfo }.
        var indirect = new AsnReader(parts.Content, AsnEncodingRules.BER).ReadSequence();
        AsnReader attribute = indirect.ReadSequence();
        if (ReadOid(attribute) != SpcPeImageDataOid)
        {
            throw new FormatException("SpcInfo sans SpcPeImageData");
        }

        AsnReader digestInfo = indirect.ReadSequence();
        CheckDigestAlgorithm(digestInfo.ReadSequence());
        digestInfo.ReadOctetString();

        if (parts.SignerInfos.Count != 1)
        {
            throw new FormatException("un seul signataire attendu");
        }

        if (parts.CrlsPresent)
        {
            throw new FormatException("CRL inattendues");
        }

        SignerParts signer = ReadSignerInfo(parts.SignerInfos[0], ["content", "digest"], SpcIndirectDataOid);
        var info = new SignedDataInfo { Certificates = parts.Certificates };

        if (signer.Authenticated.TryGetValue(StatementTypeAttr, out var statements) && statements.Count != 1)
        {
            throw new FormatException("SpcStatementType multiple");
        }

        info.ProgramNameMissing = true;
        if (signer.Authenticated.TryGetValue(OpusInfoAttr, out var opus))
        {
            if (opus.Count != 1)
            {
                throw new FormatException("SpcSpOpusInfo multiple");
            }

            AsnReader opusInfo = new AsnReader(opus[0], AsnEncodingRules.BER).ReadSequence();
            info.ProgramNameMissing = !(opusInfo.HasData && opusInfo.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)));
        }

        if (signer.Unauthenticated.TryGetValue(NestedSignatureAttr, out var nested))
        {
            foreach (ReadOnlyMemory<byte> value in nested)
            {
                info.Nested.Add(ParseAuthenticodeSignedData(ReadContentInfo(new AsnReader(value, AsnEncodingRules.BER))));
            }
        }

        bool hasCounter = signer.Unauthenticated.ContainsKey(CounterSignatureAttr);
        if (hasCounter && signer.Unauthenticated.ContainsKey(TimestampTokenAttr))
        {
            throw new FormatException("contre-signature et horodatage RFC 3161 à la fois");
        }

        info.SigningTime = signer.CountersignerTime;
        if (signer.Unauthenticated.TryGetValue(TimestampTokenAttr, out var tokens))
        {
            if (tokens.Count != 1)
            {
                throw new FormatException("un seul horodatage attendu");
            }

            info.SigningTime = ParseRfc3161(ReadContentInfo(new AsnReader(tokens[0], AsnEncodingRules.BER)));
        }

        return info;
    }

    /// <summary>Jeton d'horodatage RFC 3161 : rend genTime (secondes depuis 1970).</summary>
    private static double ParseRfc3161(AsnReader signedData)
    {
        SignedDataParts parts = ReadSignedData(signedData, TstInfoOid);
        AsnReader tstInfo = new AsnReader(parts.Content, AsnEncodingRules.BER).ReadSequence();
        if (!tstInfo.TryReadInt32(out int version) || version != 1)
        {
            throw new FormatException("TSTInfo.version doit valoir 1");
        }

        ReadOid(tstInfo);
        AsnReader imprint = tstInfo.ReadSequence();
        CheckDigestAlgorithm(imprint.ReadSequence());
        imprint.ReadOctetString();
        tstInfo.ReadEncodedValue(); // numéro de série
        double genTime = ToUnix(tstInfo.ReadGeneralizedTime());

        foreach (ReadOnlyMemory<byte> signerInfo in parts.SignerInfos)
        {
            ReadSignerInfo(signerInfo, ["content", "digest"], TstInfoOid, allowCountersigner: false);
        }

        if (parts.SignerInfos.Count != 1)
        {
            throw new FormatException("un seul signataire attendu");
        }

        return genTime;
    }

    private sealed class SignedDataParts
    {
        public ReadOnlyMemory<byte> Content;
        public List<Certificate> Certificates = [];
        public bool CrlsPresent;
        public List<ReadOnlyMemory<byte>> SignerInfos = [];
    }

    /// <summary>signify pkcs7.SignedData._parse : un seul algorithme, type de contenu attendu, certificats, signataires.</summary>
    private static SignedDataParts ReadSignedData(AsnReader signedData, string expectedContentType)
    {
        var parts = new SignedDataParts();
        signedData.ReadEncodedValue(); // version
        AsnReader algorithms = signedData.ReadSetOf(skipSortOrderValidation: true);
        int count = 0;
        while (algorithms.HasData)
        {
            CheckDigestAlgorithm(algorithms.ReadSequence());
            count++;
        }

        if (count != 1)
        {
            throw new FormatException("un seul algorithme d'empreinte attendu");
        }

        AsnReader encapsulated = signedData.ReadSequence();
        if (ReadOid(encapsulated) != expectedContentType)
        {
            throw new FormatException("type de contenu inattendu");
        }

        if (encapsulated.HasData)
        {
            AsnReader explicitContent = encapsulated.ReadSequence(Context0);
            Asn1Tag inner = explicitContent.PeekTag();
            parts.Content = inner.HasSameClassAndValue(Asn1Tag.PrimitiveOctetString)
                ? explicitContent.ReadOctetString()
                : explicitContent.ReadEncodedValue();
        }

        if (signedData.HasData && signedData.PeekTag().HasSameClassAndValue(Context0))
        {
            AsnReader certificates = signedData.ReadSetOf(skipSortOrderValidation: true, Context0);
            while (certificates.HasData)
            {
                if (certificates.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
                {
                    parts.Certificates.Add(ReadCertificate(certificates.ReadSequence()));
                }
                else
                {
                    SkipOtherCertificateChoice(certificates);
                }
            }
        }

        if (signedData.HasData && signedData.PeekTag().HasSameClassAndValue(Context1))
        {
            parts.CrlsPresent = signedData.ReadSetOf(skipSortOrderValidation: true, Context1).HasData;
        }

        AsnReader signerInfos = signedData.ReadSetOf(skipSortOrderValidation: true);
        while (signerInfos.HasData)
        {
            parts.SignerInfos.Add(signerInfos.ReadEncodedValue());
        }

        return parts;
    }

    private sealed class SignerParts
    {
        public Dictionary<string, List<ReadOnlyMemory<byte>>> Authenticated = [];
        public Dictionary<string, List<ReadOnlyMemory<byte>>> Unauthenticated = [];
        public double? CountersignerTime;
        public double? SigningTimeValue;
    }

    /// <summary>signify SignerInfo._parse (attributs requis, une seule valeur par attribut connu, contre-signature).</summary>
    private static SignerParts ReadSignerInfo(ReadOnlyMemory<byte> encoded, string[] required, string? expectedContentType, bool allowCountersigner = true)
    {
        var parts = new SignerParts();
        AsnReader signer = new AsnReader(encoded, AsnEncodingRules.BER).ReadSequence();
        signer.ReadEncodedValue(); // version
        if (!signer.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
        {
            throw new FormatException("SignerInfo.sid par identifiant de clé non géré");
        }

        AsnReader issuerAndSerial = signer.ReadSequence();
        issuerAndSerial.ReadSequence();
        issuerAndSerial.ReadEncodedValue();
        CheckDigestAlgorithm(signer.ReadSequence());
        if (signer.HasData && signer.PeekTag().HasSameClassAndValue(Context0))
        {
            parts.Authenticated = ReadAttributes(signer.ReadSetOf(skipSortOrderValidation: true, Context0));
        }

        signer.ReadSequence(); // algorithme de signature
        signer.ReadOctetString();
        if (signer.HasData && signer.PeekTag().HasSameClassAndValue(Context1))
        {
            parts.Unauthenticated = ReadAttributes(signer.ReadSetOf(skipSortOrderValidation: true, Context1));
        }

        foreach (string name in required)
        {
            string oid = name switch
            {
                "content" => ContentTypeAttr,
                "digest" => MessageDigestAttr,
                _ => SigningTimeAttr,
            };
            if (!parts.Authenticated.ContainsKey(oid))
            {
                throw new FormatException("attribut authentifié requis manquant");
            }
        }

        if (parts.Authenticated.TryGetValue(MessageDigestAttr, out var digests))
        {
            if (digests.Count != 1)
            {
                throw new FormatException("une seule empreinte attendue");
            }

            new AsnReader(digests[0], AsnEncodingRules.BER).ReadOctetString();
        }

        if (parts.Authenticated.TryGetValue(ContentTypeAttr, out var contentTypes))
        {
            if (contentTypes.Count != 1)
            {
                throw new FormatException("un seul type de contenu attendu");
            }

            string contentType = ReadOid(new AsnReader(contentTypes[0], AsnEncodingRules.BER));
            if (expectedContentType is not null && contentType != expectedContentType)
            {
                throw new FormatException("type de contenu du signataire inattendu");
            }
        }

        double? signingTime = null;
        if (parts.Authenticated.TryGetValue(SigningTimeAttr, out var times))
        {
            if (times.Count != 1)
            {
                throw new FormatException("une seule date de signature attendue");
            }

            signingTime = ReadTime(new AsnReader(times[0], AsnEncodingRules.BER));
        }

        parts.CountersignerTime = null;
        if (parts.Unauthenticated.TryGetValue(CounterSignatureAttr, out var counters))
        {
            if (counters.Count != 1)
            {
                throw new FormatException("une seule contre-signature attendue");
            }

            if (!allowCountersigner)
            {
                throw new FormatException("contre-signature inattendue");
            }

            SignerParts counter = ReadSignerInfo(counters[0], ["content", "time", "digest"], null);
            parts.CountersignerTime = counter.SigningTimeValue;
        }

        parts.SigningTimeValue = signingTime;
        return parts;
    }

    private static Dictionary<string, List<ReadOnlyMemory<byte>>> ReadAttributes(AsnReader set)
    {
        // dict Python : un type d'attribut répété garde la dernière occurrence.
        var result = new Dictionary<string, List<ReadOnlyMemory<byte>>>(StringComparer.Ordinal);
        while (set.HasData)
        {
            AsnReader attribute = set.ReadSequence();
            string type = ReadOid(attribute);
            AsnReader values = attribute.ReadSetOf(skipSortOrderValidation: true);
            var list = new List<ReadOnlyMemory<byte>>();
            while (values.HasData)
            {
                list.Add(values.ReadEncodedValue());
            }

            result[type] = list;
        }

        return result;
    }

    private static void CheckDigestAlgorithm(AsnReader algorithm)
    {
        string oid = ReadOid(algorithm);
        if (!AcceptedDigests.Contains(oid))
        {
            throw new FormatException("algorithme d'empreinte non accepté");
        }

        if (algorithm.HasData)
        {
            algorithm.ReadNull(); // paramètres autres que NULL : refusés par signify
        }
    }

    /// <summary>OID lu comme asn1crypto : sans contrôle d'encodage (signify accepte des octets que .NET refuserait).</summary>
    private static string ReadOid(AsnReader reader)
    {
        ReadOnlySpan<byte> tlv = reader.ReadEncodedValue().Span;
        if (tlv.Length < 2 || tlv[0] != 0x06)
        {
            throw new FormatException("identifiant d'objet attendu");
        }

        int length = tlv[1], header = 2;
        if ((length & 0x80) != 0)
        {
            int count = length & 0x7F;
            length = 0;
            for (int i = 0; i < count; i++)
            {
                length = (length << 8) | tlv[2 + i];
            }

            header = 2 + count;
        }

        var output = new StringBuilder();
        System.Numerics.BigInteger part = 0;
        bool first = true;
        foreach (byte b in tlv.Slice(header, length))
        {
            part = part * 128 + (b & 0x7F);
            if ((b & 0x80) != 0)
            {
                continue;
            }

            if (first)
            {
                output.Append(part >= 80 ? "2." + (part - 80) : part >= 40 ? "1." + (part - 40) : "0." + part);
                first = false;
            }
            else
            {
                output.Append('.').Append(part);
            }

            part = 0;
        }

        return output.ToString();
    }

    private static double ReadTime(AsnReader reader)
    {
        Asn1Tag tag = reader.PeekTag();
        DateTimeOffset value = tag.HasSameClassAndValue(new Asn1Tag(UniversalTagNumber.UtcTime))
            ? reader.ReadUtcTime()
            : reader.ReadGeneralizedTime();
        return ToUnix(value);
    }

    private static double ToUnix(DateTimeOffset value) => (value.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) / 1e7;

    // ------------------------------------------------------------------ certificats

    /// <summary>Noms bruts (en-tête vérifié) : décodés seulement lors de la comparaison, comme signify.</summary>
    private sealed record Certificate(ReadOnlyMemory<byte> Issuer, ReadOnlyMemory<byte> Subject);

    /// <summary>
    /// signify Certificate._parse : lit (.native) l'algorithme de signature, la validité, la clé publique et toutes
    /// les extensions ; les noms restent bruts. Les extensions connues d'asn1crypto sont décodées en profondeur :
    /// on en vérifie la structure de façon générique (approximation des schémas exacts).
    /// </summary>
    private static Certificate ReadCertificate(AsnReader certificate)
    {
        AsnReader tbs = certificate.ReadSequence();
        if (tbs.HasData && tbs.PeekTag().HasSameClassAndValue(Context0))
        {
            tbs.ReadEncodedValue(); // version
        }

        ExpectTag(tbs, Asn1Tag.Integer); // numéro de série : int.from_bytes, sans exigence d'encodage minimal
        tbs.ReadEncodedValue(); // algorithme : jamais lu par signify (asn1crypto ne vérifie que l'en-tête)
        ReadOnlyMemory<byte> issuer = ReadNameHeader(tbs);
        AsnReader validity = tbs.ReadSequence();
        ReadTime(validity);
        ReadTime(validity);
        ReadOnlyMemory<byte> subject = ReadNameHeader(tbs);
        AsnReader publicKeyInfo = tbs.ReadSequence();
        // asn1crypto choisit le type de la clé d'après l'algorithme : algorithme inconnu = KeyError.
        if (!PublicKeyAlgorithms.Contains(ReadAlgorithmIdentifier(publicKeyInfo.ReadSequence())))
        {
            throw new FormatException("algorithme de clé publique inconnu");
        }

        ExpectTag(publicKeyInfo, Asn1Tag.PrimitiveBitString); // clé : copiée telle quelle (dump)
        while (tbs.HasData)
        {
            Asn1Tag tag = tbs.PeekTag();
            if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 3)))
            {
                AsnReader extensions = tbs.ReadSequence(tag).ReadSequence();
                while (extensions.HasData)
                {
                    ReadExtension(extensions.ReadSequence());
                }
            }
            else
            {
                tbs.ReadEncodedValue(); // identifiants uniques [1] [2]
            }
        }

        ReadAlgorithmIdentifier(certificate.ReadSequence());
        certificate.ReadBitString(out _);
        return new Certificate(issuer, subject);
    }

    /// <summary>
    /// asn1crypto CertificateChoices : [0] à [3] acceptés puis ignorés par signify (horodatages Microsoft : [1]) ;
    /// pour [1], validate() relit la version du certificat d'attributs. Toute autre balise est refusée.
    /// </summary>
    private static void SkipOtherCertificateChoice(AsnReader certificates)
    {
        Asn1Tag tag = certificates.PeekTag();
        if (tag.TagClass != TagClass.ContextSpecific || tag.TagValue > 3)
        {
            throw new FormatException("choix de certificat inconnu");
        }

        ReadOnlyMemory<byte> tlv = certificates.ReadEncodedValue();
        if (tag.TagValue == 1)
        {
            AsnDecoder.ReadEncodedValue(tlv.Span, AsnEncodingRules.BER, out int contentOffset, out int contentLength, out _);
            AsnReader info = new AsnReader(tlv.Slice(contentOffset, contentLength), AsnEncodingRules.BER).ReadSequence();
            if (!info.HasData || info.PeekTag() != Asn1Tag.Integer)
            {
                throw new FormatException("version de certificat d'attributs illisible");
            }
        }
    }

    private static void ExpectTag(AsnReader reader, Asn1Tag expected)
    {
        if (reader.PeekTag() != expected)
        {
            throw new FormatException("élément inattendu");
        }

        reader.ReadEncodedValue();
    }

    /// <summary>keys.PublicKeyInfo._public_key_spec : rsa, rsaes_oaep, rsassa_pss, dsa, ec, dh, x25519, x448, ed25519, ed448.</summary>
    private static readonly HashSet<string> PublicKeyAlgorithms =
    [
        "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.7", "1.2.840.113549.1.1.10", "1.2.840.10040.4.1", "1.2.840.10045.2.1",
        "1.2.840.10046.2.1", "1.3.101.110", "1.3.101.111", "1.3.101.112", "1.3.101.113",
    ];

    /// <summary>Algorithmes dont les paramètres ont un schéma (balises contextuelles permises) : PSS, OAEP, DSA, EC.</summary>
    private static readonly HashSet<string> TypedParameters =
        ["1.2.840.113549.1.1.10", "1.2.840.113549.1.1.7", "1.2.840.10040.4.1", "1.2.840.10045.2.1"];

    private static string ReadAlgorithmIdentifier(AsnReader algorithm)
    {
        string oid = ReadOid(algorithm);
        if (algorithm.HasData)
        {
            CheckGeneric(algorithm.ReadEncodedValue(), TypedParameters.Contains(oid));
        }

        return oid;
    }

    /// <summary>Extensions dont asn1crypto décode la valeur (x509.Extension._oid_specs).</summary>
    private static readonly HashSet<string> DecodedExtensions =
    [
        "2.5.29.9", "2.5.29.14", "2.5.29.15", "2.5.29.16", "2.5.29.17", "2.5.29.18", "2.5.29.19", "2.5.29.30", "2.5.29.31",
        "2.5.29.32", "2.5.29.33", "2.5.29.35", "2.5.29.36", "2.5.29.37", "2.5.29.46", "2.5.29.54", "1.3.6.1.5.5.7.1.1",
        "1.3.6.1.5.5.7.1.11", "1.3.6.1.5.5.7.1.24", "1.3.6.1.5.5.7.48.1.5", "1.2.840.113533.7.65.0", "2.16.840.1.113730.1.1",
        "1.3.6.1.4.1.11129.2.4.2", "1.3.6.1.4.1.311.20.2",
    ];

    private static void ReadExtension(AsnReader extension)
    {
        string oid = ReadOid(extension);
        if (extension.HasData && extension.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean))
        {
            extension.ReadBoolean();
        }

        byte[] value = extension.ReadOctetString();
        if (DecodedExtensions.Contains(oid))
        {
            // Premier élément seulement : asn1crypto ignore les octets qui suivent.
            CheckGeneric(new AsnReader(value, AsnEncodingRules.BER).ReadEncodedValue(), typed: true);
        }
    }

    /// <summary>
    /// Décodage d'asn1crypto (.native), vérifié de façon générique : classes privée/application refusées, types
    /// universels connus, éléments construits remplis exactement, chaînes décodées sans tolérance.
    /// <paramref name="typed"/> : valeur décrite par un schéma (extensions, paramètres PSS…), où les balises
    /// contextuelles sont permises ; sinon (Any) asn1crypto les refuse. Dans les extensions décodées, [6] primitif est
    /// toujours une URI (GeneralName) et [3] [4] [5] sont toujours construits.
    /// </summary>
    private static void CheckGeneric(ReadOnlyMemory<byte> tlv, bool typed, int depth = 0)
    {
        if (depth > 64)
        {
            throw new FormatException("imbrication trop profonde");
        }

        var reader = new AsnReader(tlv, AsnEncodingRules.BER);
        Asn1Tag tag = reader.PeekTag();
        if (tag.TagClass is TagClass.Private or TagClass.Application || (tag.TagClass == TagClass.ContextSpecific && !typed))
        {
            throw new FormatException("élément inconnu");
        }

        if (tag.TagClass == TagClass.ContextSpecific && !tag.IsConstructed)
        {
            if (tag.TagValue is 3 or 4 or 5)
            {
                throw new FormatException("élément construit attendu");
            }

            if (tag.TagValue == 6)
            {
                CheckUri(reader.ReadOctetString(tag));
            }

            return;
        }

        if (tag.TagClass == TagClass.Universal && (tag.TagValue is 0 or 14 or 15 || tag.TagValue > 30))
        {
            throw new FormatException("type universel inconnu");
        }

        if (tag.IsConstructed)
        {
            // Contenu brut quel que soit le type (SEQUENCE, SET, chaînes construites, [n]).
            AsnDecoder.ReadEncodedValue(tlv.Span, AsnEncodingRules.BER, out int contentOffset, out int contentLength, out _);
            var children = new AsnReader(tlv.Slice(contentOffset, contentLength), AsnEncodingRules.BER);
            while (children.HasData)
            {
                CheckGeneric(children.ReadEncodedValue(), typed, depth + 1);
            }

            return;
        }

        if (tag.TagClass == TagClass.Universal && StrictStringEncoding(tag.TagValue) is { } encoding
            && reader.TryReadPrimitiveCharacterStringBytes(tag, out ReadOnlyMemory<byte> bytes))
        {
            encoding.GetString(bytes.Span); // lève une exception comme Python (UnicodeDecodeError)
        }
    }

    /// <summary>
    /// asn1crypto URI.native = uri_to_iri : urlsplit de Python 3.11 sur des octets (ASCII strict, crochets IPv6,
    /// port numérique ≤ 65535) puis nom d'hôte décodé en IDNA.
    /// </summary>
    private static void CheckUri(byte[] value)
    {
        string url = AsciiStrict.GetString(value).TrimStart(C0OrSpace).Replace("\t", "").Replace("\r", "").Replace("\n", "");
        int colon = url.IndexOf(':');
        if (colon > 0 && char.IsAsciiLetter(url[0]) && url.AsSpan(0, colon).IndexOfAnyExcept(SchemeChars) < 0)
        {
            url = url[(colon + 1)..];
        }

        if (!url.StartsWith("//", StringComparison.Ordinal))
        {
            return;
        }

        int end = url.Length;
        foreach (char c in "/?#")
        {
            int at = url.IndexOf(c, 2);
            if (at >= 0)
            {
                end = Math.Min(end, at);
            }
        }

        string netloc = url[2..end];
        bool open = netloc.Contains('['), close = netloc.Contains(']');
        if (open != close)
        {
            throw new FormatException("URL IPv6 invalide");
        }

        if (open)
        {
            string bracketed = netloc[(netloc.IndexOf('[') + 1)..];
            int closing = bracketed.IndexOf(']');
            CheckBracketedHost(closing >= 0 ? bracketed[..closing] : bracketed);
        }

        string hostinfo = netloc[(netloc.LastIndexOf('@') + 1)..];
        string hostname, port;
        int openAt = hostinfo.IndexOf('[');
        if (openAt >= 0)
        {
            string bracketed = hostinfo[(openAt + 1)..];
            int closing = bracketed.IndexOf(']');
            hostname = closing >= 0 ? bracketed[..closing] : bracketed;
            string rest = closing >= 0 ? bracketed[(closing + 1)..] : string.Empty;
            int portAt = rest.IndexOf(':');
            port = portAt >= 0 ? rest[(portAt + 1)..] : string.Empty;
        }
        else
        {
            int portAt = hostinfo.IndexOf(':');
            hostname = portAt >= 0 ? hostinfo[..portAt] : hostinfo;
            port = portAt >= 0 ? hostinfo[(portAt + 1)..] : string.Empty;
        }

        if (hostname.Length > 0)
        {
            int zone = hostname.IndexOf('%');
            string lowered = zone >= 0 ? hostname[..zone].ToLowerInvariant() + hostname[zone..] : hostname.ToLowerInvariant();
            Idna(Encoding.ASCII.GetBytes(lowered));
        }

        if (port.Length > 0 && (port.AsSpan().IndexOfAnyExceptInRange('0', '9') >= 0
            || !System.Numerics.BigInteger.TryParse(port, out System.Numerics.BigInteger number) || number > 65535))
        {
            throw new FormatException("port invalide");
        }
    }

    private static readonly char[] C0OrSpace = (
        "\0\u0001\u0002\u0003\u0004\u0005\u0006\u0007\b\t\n\u000B\f\r\u000E\u000F\u0010\u0011\u0012\u0013\u0014"
        + "\u0015\u0016\u0017\u0018\u0019\u001A\u001B\u001C\u001D\u001E\u001F ").ToCharArray();

    private static readonly System.Buffers.SearchValues<char> SchemeChars =
        System.Buffers.SearchValues.Create("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-.");

    /// <summary>urllib.parse._check_bracketed_host : IPvFuture « v… » ou adresse IPv6 (IPv4 refusée).</summary>
    private static void CheckBracketedHost(string host)
    {
        if (host.StartsWith('v'))
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(host, @"\Av[a-fA-F0-9]+\..+\z"))
            {
                throw new FormatException("adresse IPvFuture invalide");
            }

            return;
        }

        if (!System.Net.IPAddress.TryParse(host, out System.Net.IPAddress? address)
            || address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            throw new FormatException("adresse entre crochets invalide");
        }
    }

    private static readonly Encoding AsciiStrict =
        Encoding.GetEncoding("us-ascii", EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);

    private static readonly Encoding Utf8Strict = new UTF8Encoding(false, true);
    private static readonly Encoding Utf16BeStrict = new UnicodeEncoding(true, false, true);
    private static readonly Encoding Utf32BeStrict = new UTF32Encoding(true, false, true);

    private static Encoding? StrictStringEncoding(int tagNumber) => tagNumber switch
    {
        12 => Utf8Strict,
        22 => AsciiStrict,
        28 => Utf32BeStrict,
        30 => Utf16BeStrict,
        _ => null,
    };

    private static ReadOnlyMemory<byte> ReadNameHeader(AsnReader tbs)
    {
        // Name est un CHOICE : asn1crypto ne contrôle ici que la classe et le numéro (la forme construite est
        // vérifiée plus tard, à la lecture du nom).
        if (!tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
        {
            throw new FormatException("nom de certificat attendu");
        }

        return tbs.ReadEncodedValue();
    }

    /// <summary>signify CertificateName.rdns : (type, valeur) du premier élément de chaque RDN.</summary>
    private static List<(string, string)> ReadName(ReadOnlyMemory<byte> encoded)
    {
        AsnReader name = new AsnReader(encoded, AsnEncodingRules.BER).ReadSequence();
        var result = new List<(string, string)>();
        while (name.HasData)
        {
            AsnReader rdn = name.ReadSetOf(skipSortOrderValidation: true);
            AsnReader first = rdn.ReadSequence();
            while (rdn.HasData)
            {
                rdn.ReadSequence(); // asn1crypto construit tous les éléments du RDN
            }

            string type = ReadOid(first);
            result.Add((type, ReadNameValue(type, first.ReadEncodedValue())));
        }

        return result;
    }

    private static readonly HashSet<string> DirectoryStringTypes =
    [
        "2.5.4.3", "2.5.4.4", "2.5.4.5", "2.5.4.6", "2.5.4.7", "2.5.4.8", "2.5.4.9", "2.5.4.10", "2.5.4.11", "2.5.4.12",
        "2.5.4.15", "2.5.4.17", "2.5.4.41", "2.5.4.42", "2.5.4.43", "2.5.4.44", "2.5.4.46", "2.5.4.65", "2.5.4.97",
        "1.3.6.1.4.1.311.60.2.1.1", "1.3.6.1.4.1.311.60.2.1.2", "1.3.6.1.4.1.311.60.2.1.3", "0.9.2342.19200300.100.1.1",
        "0.2.262.1.10.7.20",
    ];

    /// <summary>asn1crypto NameTypeAndValue['value'].native selon le type d'attribut (x509.NameTypeAndValue._oid_specs).</summary>
    private static string ReadNameValue(string type, ReadOnlyMemory<byte> tlv)
    {
        var reader = new AsnReader(tlv, AsnEncodingRules.BER);
        Asn1Tag tag = reader.PeekTag();
        int[]? allowed = type switch
        {
            _ when DirectoryStringTypes.Contains(type) => [20, 19, 28, 12, 30, 22],
            "2.5.4.20" => [19],
            "2.5.4.45" => [3],
            "2.23.133.2.1" or "2.23.133.2.2" or "2.23.133.2.3" or "2.23.133.2.4" or "2.23.133.2.5" or "2.23.133.2.6" => [12],
            "1.2.840.113549.1.9.1" or "0.9.2342.19200300.100.1.25" => [22],
            _ => null,
        };
        if (allowed is null)
        {
            CheckGeneric(tlv, typed: false); // type inconnu : décodage générique (Any)
            return "#" + Convert.ToHexString(tlv.Span);
        }

        if (tag.TagClass != TagClass.Universal || Array.IndexOf(allowed, tag.TagValue) < 0)
        {
            throw new FormatException("type de valeur inattendu dans un nom");
        }

        if (tag.IsConstructed || !reader.TryReadPrimitiveCharacterStringBytes(tag, out ReadOnlyMemory<byte> bytes))
        {
            return "#" + Convert.ToHexString(tlv.Span);
        }

        ReadOnlySpan<byte> s = bytes.Span;
        return tag.TagValue switch
        {
            20 => Cp1252Strict(s),
            19 => Encoding.Latin1.GetString(s),
            3 => "#" + Convert.ToHexString(s),
            22 when type == "1.2.840.113549.1.9.1" => EmailAddress(s),
            22 when type == "0.9.2342.19200300.100.1.25" => Idna(s),
            _ => StrictStringEncoding(tag.TagValue)!.GetString(s),
        };
    }

    /// <summary>asn1crypto EmailAddress : boîte en cp1252, domaine en IDNA.</summary>
    private static string EmailAddress(ReadOnlySpan<byte> s)
    {
        int at = s.LastIndexOf((byte)'@');
        return at < 0 ? Cp1252Strict(s) : Cp1252Strict(s[..at]) + "@" + Idna(s[(at + 1)..]);
    }

    /// <summary>Codec « idna » de Python : ASCII tel quel ; étiquettes « xn-- » décodées ; octets non ASCII refusés.</summary>
    private static string Idna(ReadOnlySpan<byte> s)
    {
        string ascii = AsciiStrict.GetString(s);
        if (!ascii.Contains("xn--", StringComparison.Ordinal))
        {
            return ascii;
        }

        string[] labels = ascii.Split('.');
        for (int i = 0; i < labels.Length; i++)
        {
            if (labels[i].StartsWith("xn--", StringComparison.Ordinal))
            {
                labels[i] = new System.Globalization.IdnMapping().GetUnicode(labels[i]);
            }
        }

        return string.Join('.', labels);
    }

    /// <summary>cp1252 strict de Python : 0x81, 0x8D, 0x8F, 0x90 et 0x9D sont indéfinis.</summary>
    private static string Cp1252Strict(ReadOnlySpan<byte> s)
    {
        const string high = "\u20AC\0\u201A\u0192\u201E\u2026\u2020\u2021\u02C6\u2030\u0160\u2039\u0152\0\u017D\0"
            + "\0\u2018\u2019\u201C\u201D\u2022\u2013\u2014\u02DC\u2122\u0161\u203A\u0153\0\u017E\u0178";
        var chars = new char[s.Length];
        for (int i = 0; i < s.Length; i++)
        {
            byte b = s[i];
            if (b is >= 0x80 and < 0xA0)
            {
                chars[i] = high[b - 0x80];
                if (chars[i] == '\0')
                {
                    throw new FormatException("octet cp1252 indéfini");
                }
            }
            else
            {
                chars[i] = (char)b;
            }
        }

        return new string(chars);
    }

    // ------------------------------------------------------------------ types

    private sealed class SignedDataInfo
    {
        public bool ProgramNameMissing;
        public double? SigningTime;
        public List<Certificate> Certificates = [];
        public List<SignedDataInfo> Nested = [];
    }

    private sealed class StopReading : Exception;
}
