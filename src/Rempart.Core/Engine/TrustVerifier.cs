using System.Collections.Concurrent;
using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;
using Rempart.Core.Models;
using Rempart.Core.Native;
using Rempart.Core.Util;
using static Rempart.Core.Native.WinTrustNative;

namespace Rempart.Core.Engine;

public sealed record TrustInfo(TrustLevel Level, string? Signer, string? Detail)
{
    /// <summary>
    /// Signature fabriquée au nom d'un grand éditeur : le certificat porte son nom, mais se termine par une racine inconnue de
    /// Windows. Les racines de Microsoft sont sur tous les PC : une vraie signature de Microsoft ne peut pas être dans ce cas. Pour
    /// les autres éditeurs (dont la racine peut manquer sur un PC hors ligne), seul un certificat signé par lui-même compte.
    /// </summary>
    public bool Forged { get; init; }

    /// <summary>
    /// Date de fabrication d'un certificat que l'auteur s'est délivré à lui-même : aucune autorité ne dit qui il est. Un développeur honnête
    /// garde le sien des mois ; un voleur en fabrique un par virus, la veille (labo du 26/12). Null : délivré par une autorité, ou pas signé.
    /// </summary>
    public DateTime? SelfMade { get; init; }

    /// <summary>
    /// Le certificat prétend s'être délivré lui-même, mais sa propre signature est fausse : la clé qu'il montre ne l'a jamais signé. Aucun
    /// outil honnête ne produit cela. Un même atelier l'a fait pour six virus en dix jours, au nom de sociétés inventées (labo des 23 au 29/12).
    /// </summary>
    public bool FalseCertificate { get; init; }

    /// <summary>
    /// Vraie signature d'un grand éditeur, posée sur un contenu qu'il n'a pas signé : recopiée d'un autre fichier pour faire honnête (labo
    /// des 22 et 23/12, quatre virus avec celle de Microsoft), ou programme modifié après coup.
    /// </summary>
    public bool Stolen { get; init; }

    /// <summary>Certificat retiré par l'autorité qui l'avait délivré, ou connu pour avoir signé des virus : la signature ne rassure plus.</summary>
    public CertificateStanding Standing { get; init; }

    /// <summary>
    /// Signature valable, mais le contenu ressemble à un virus signé : ce programme est traité par tous les cerveaux comme s'il n'était pas
    /// signé. Une signature dit qui a payé le certificat, pas que le programme est honnête.
    /// </summary>
    public bool Doubted { get; init; }

    /// <summary>
    /// Signature rangée à côté du fichier, dans un catalogue de Windows (pilotes d'imprimante…). Le cerveau des programmes signés n'a appris
    /// que des signatures intégrées : un fichier sans la sienne lui paraît toujours anormal (contrôle du 23/12 : 15 pilotes Canon et Epson).
    /// </summary>
    public bool ByCatalog { get; init; }

    /// <summary>Script ou programme glissé dans la zone de signature, que Windows ne vérifie pas.</summary>
    public HiddenPayload? Hidden { get; init; }
}

/// <summary>
/// Vérification Authenticode (signature intégrée ET catalogues système Windows) 100 % hors-ligne.
/// Pilier de la politique « zéro faux positif » : un logiciel signé par un éditeur de confiance
/// n'est jamais mis en quarantaine sur la seule base d'heuristiques.
/// </summary>
public sealed class TrustVerifier
{
    private readonly ConcurrentDictionary<string, (FileStamp Stamp, TrustInfo Info, DateTime Utc)> _cache = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Durée d'un constat « sans signature » pour un fichier du dossier Windows : sa signature est dans un catalogue que Windows
    /// enregistre parfois quelques minutes après le fichier, sans y toucher.
    /// </summary>
    private static readonly TimeSpan UnsignedWindowsFile = TimeSpan.FromMinutes(2);
    private static readonly string WindowsFolder = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";

    /// <summary>Constat qui peut changer sans que le fichier change (catalogue de Windows enregistré après lui).</summary>
    internal static bool IsProvisional(string path, TrustLevel level) =>
        level is TrustLevel.Unsigned or TrustLevel.Unknown && path.StartsWith(WindowsFolder, StringComparison.OrdinalIgnoreCase);
    private const int MaxCacheEntries = 100_000;

    public int CacheCount => _cache.Count;

    private CertificateBook _certificates = CertificateBook.Empty;

    /// <summary>Certificats retirés ou détournés (vide tant qu'il n'est pas chargé).</summary>
    public CertificateBook Certificates
    {
        get => _certificates;
        set
        {
            _certificates = value;
            _cache.Clear();
        }
    }

    /// <summary>Programmes signés dont le contenu a fait douter le cerveau des programmes signés (tant que le fichier ne change pas).</summary>
    private readonly ConcurrentDictionary<string, (FileStamp Stamp, string Reason)> _doubts = new(StringComparer.OrdinalIgnoreCase);
    private const int MaxDoubts = 5_000;

    /// <summary>La signature de ce fichier ne rassure plus : tous les cerveaux qui la demandent recevront « non reconnue ».</summary>
    public void Doubt(string path, string reason)
    {
        if (_doubts.Count >= MaxDoubts)
        {
            _doubts.Clear();
        }

        if (FileStamp.TryGet(path, out var stamp))
        {
            _doubts[path] = (stamp, reason);
        }
    }

    /// <summary>Doute levé (fichier approuvé par l'utilisateur, ou réanalysé sans le même avis).</summary>
    public void ClearDoubt(string path) => _doubts.TryRemove(path, out _);

    private TrustInfo Reconsider(string path, bool stamped, FileStamp stamp, TrustInfo info) =>
        info.Level == TrustLevel.Signed && stamped && !_doubts.IsEmpty && _doubts.TryGetValue(path, out var doubt) && doubt.Stamp == stamp
            ? info with { Level = TrustLevel.UntrustedSignature, Detail = doubt.Reason, Doubted = true }
            : info;

    public TrustInfo Verify(string path)
    {
        path = Util.LocalFile.Exact(path);
        FileInfo fi;
        try
        {
            fi = new FileInfo(path);
            if (!fi.Exists && !GuardedFile.Present(path))
            {
                return new TrustInfo(TrustLevel.Unknown, null, "Fichier introuvable");
            }
        }
        catch (Exception ex)
        {
            return new TrustInfo(TrustLevel.Unknown, null, ex.Message);
        }

        bool stamped = FileStamp.TryGet(path, out var stamp);
        if (stamped && _cache.TryGetValue(path, out var cached) && cached.Stamp == stamp &&
            (!IsProvisional(path, cached.Info.Level) || DateTime.UtcNow - cached.Utc < UnsignedWindowsFile))
        {
            return Reconsider(path, stamped, stamp, cached.Info);
        }

        TrustInfo info;
        try
        {
            info = VerifyUncached(path);
        }
        catch (Exception ex)
        {
            info = new TrustInfo(TrustLevel.Unknown, null, ex.Message);
        }

        if (_cache.Count > MaxCacheEntries)
        {
            _cache.Clear();
        }

        if (stamped)
        {
            _cache[path] = (stamp, info, DateTime.UtcNow);
        }

        return Reconsider(path, stamped, stamp, info);
    }

    /// <summary>Oublie ce fichier : sa signature sera revérifiée (catalogue de Windows enregistré après lui).</summary>
    public void Forget(string path) => _cache.TryRemove(path, out _);

    /// <summary>Oublie toutes les signatures vérifiées (la vérification elle-même avait été détournée).</summary>
    public void ForgetAll() => _cache.Clear();

    /// <summary>Code de Windows : la racine du certificat n'est pas reconnue.</summary>
    public const int UntrustedRoot = CERT_E_UNTRUSTEDROOT;

    private static readonly string[] BigNames =
    {
        "Google LLC", "Google Inc", "Apple Inc", "Adobe Inc", "Adobe Systems", "Mozilla Corporation", "Intel Corporation", "NVIDIA Corporation",
        "Oracle America", "Valve", "Amazon", "Cisco Systems", "Zoom Video Communications", "Meta Platforms", "WhatsApp", "Telegram FZ-LLC",
        // Marques d'ordinateurs, de composants, de jeux et de sécurité (labo du 27/12, n° 10 : faux certificat « MICRO-STAR INTERNATIONAL »).
        // Toujours le nom officiel de la société : « LenovoLegionToolkit » est un outil honnête, fait par d'autres, qui signe lui-même.
        "MICRO-STAR INTERNATIONAL", "ASUSTeK COMPUTER", "GIGA-BYTE TECHNOLOGY", "Advanced Micro Devices", "Realtek Semiconductor", "Dell Inc", "Dell Technologies", "HP Inc",
        "Hewlett-Packard Co", "Hewlett Packard Enterprise", "Lenovo (", "Samsung Electronics", "Logitech Inc", "Logitech Europe", "Razer USA", "Razer (Asia", "Electronic Arts, Inc",
        "Epic Games, Inc", "Epic Games Inc", "Riot Games, Inc", "Rockstar Games, Inc", "Discord Inc", "Spotify AB", "Dropbox, Inc", "VMware, Inc", "Kaspersky Lab",
        "Avast Software s.r.o", "AVG Technologies", "Bitdefender SRL", "ESET, spol", "Malwarebytes Inc", "Malwarebytes Corporation", "Symantec Corporation", "McAfee, ",
        "Sophos Ltd", "Sophos Limited", "TeamViewer Germany", "AnyDesk Software GmbH"
    };

    /// <summary>Le certificat porte-t-il faussement le nom d'un grand éditeur ? (<paramref name="chain"/> : nombre de certificats)</summary>
    public static bool IsForged(int result, string? signer, int chain) =>
        result == CERT_E_UNTRUSTEDROOT && signer is { Length: > 0 } &&
        (signer.StartsWith("Microsoft ", StringComparison.OrdinalIgnoreCase) ||
         (chain == 1 && BigNames.Any(n => signer.StartsWith(n, StringComparison.OrdinalIgnoreCase))));

    /// <summary>La signature est-elle celle d'un grand éditeur, sur un contenu qui n'est pas le sien ?</summary>
    public static bool IsStolen(int result, string? signer) =>
        result == TRUST_E_BAD_DIGEST && signer is { Length: > 0 } &&
        (signer.StartsWith("Microsoft ", StringComparison.OrdinalIgnoreCase) || BigNames.Any(n => signer.StartsWith(n, StringComparison.OrdinalIgnoreCase)));

    /// <summary>
    /// Certificat délivré par lui-même (même nom des deux côtés) dont la signature n'a pas été faite par sa propre clé. Vérifié par le calcul,
    /// et non d'après le code de Windows, qui refuse aussi de vieux certificats honnêtes. Dans le doute (calcul inconnu, illisible) : non.
    /// </summary>
    public static bool ContradictsItself(byte[] certificate)
    {
        try
        {
            using var own = X509CertificateLoader.LoadCertificate(certificate);
            if (!own.SubjectName.RawData.AsSpan().SequenceEqual(own.IssuerName.RawData))
            {
                return false;
            }

            var whole = new AsnReader(certificate, AsnEncodingRules.DER).ReadSequence();
            byte[] body = whole.ReadEncodedValue().ToArray();
            string method = whole.ReadSequence().ReadObjectIdentifier();
            byte[] signature = whole.ReadBitString(out _);
            HashAlgorithmName hash = method switch
            {
                "1.2.840.113549.1.1.5" or "1.2.840.10045.4.1" => HashAlgorithmName.SHA1,
                "1.2.840.113549.1.1.11" or "1.2.840.10045.4.3.2" => HashAlgorithmName.SHA256,
                "1.2.840.113549.1.1.12" or "1.2.840.10045.4.3.3" => HashAlgorithmName.SHA384,
                "1.2.840.113549.1.1.13" or "1.2.840.10045.4.3.4" => HashAlgorithmName.SHA512,
                _ => default
            };
            if (hash.Name is null)
            {
                return false;
            }

            if (method.StartsWith("1.2.840.113549.1.1.", StringComparison.Ordinal))
            {
                using var rsa = own.GetRSAPublicKey();
                return rsa is not null && !rsa.VerifyData(body, signature, hash, RSASignaturePadding.Pkcs1);
            }

            using var curve = own.GetECDsaPublicKey();
            return curve is not null && !curve.VerifyData(body, signature, hash, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (Exception ex) when (ex is CryptographicException or AsnContentException or NotSupportedException)
        {
            return false;
        }
    }

    /// <summary>Code de Windows : le contenu ne correspond pas à la signature.</summary>
    public const int BadDigest = TRUST_E_BAD_DIGEST;

    /// <summary>Résultat brut de Windows, et ce que Rempart lit lui-même dans la chaîne de certificats.</summary>
    private readonly record struct Checked(int Result, string? Signer, bool MicrosoftRoot, int Chain, CertificateStanding Standing, bool AddedRoot, DateTime? SelfMade = null, bool False = false);

    private const string LocalAuthority = "Autorité ajoutée sur ce PC, inconnue de Windows";

    private TrustInfo VerifyUncached(string path)
    {
        var (result, signer, isMsRoot, chain, standing, added, selfMade, isFalse) = VerifyEmbedded(path);
        if (result == 0)
        {
            TrustLevel level = Classify(signer, isMsRoot);
            if (added)
            {
                return new TrustInfo(TrustLevel.UntrustedSignature, signer, LocalAuthority);
            }

            if (HiddenPayload.Find(path) is { } hidden)
            {
                if (hidden.Kind != HiddenKind.Data)
                {
                    return new TrustInfo(TrustLevel.UntrustedSignature, signer, "Contenu caché dans la zone de signature") { Hidden = hidden };
                }

                // Microsoft n'ajoute jamais rien après sa signature : ce fichier a été repris par quelqu'un d'autre.
                level = level == TrustLevel.Microsoft ? TrustLevel.Signed : level;
            }

            if (level == TrustLevel.Signed && standing != CertificateStanding.Good)
            {
                return new TrustInfo(TrustLevel.UntrustedSignature, signer, standing == CertificateStanding.Revoked
                    ? "Certificat retiré par l'autorité qui l'avait délivré" : "Certificat connu pour avoir signé des virus") { Standing = standing };
            }

            return new TrustInfo(level, signer, "Signature intégrée valide");
        }

        if (result is TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN)
        {
            var (catResult, catSigner, catMsRoot, _, _, catAdded, _, _) = VerifyCatalog(path);
            if (catResult == 0)
            {
                if (catAdded)
                {
                    return new TrustInfo(TrustLevel.UntrustedSignature, catSigner, LocalAuthority);
                }

                return new TrustInfo(Classify(catSigner, catMsRoot), catSigner, "Signé par catalogue système") { ByCatalog = true };
            }

            return new TrustInfo(TrustLevel.Unsigned, null, "Aucune signature numérique");
        }

        if (isFalse)
        {
            return new TrustInfo(TrustLevel.UntrustedSignature, signer, "Certificat faux : sa propre signature ne correspond pas") { FalseCertificate = true };
        }

        return result switch
        {
            TRUST_E_BAD_DIGEST => new TrustInfo(TrustLevel.InvalidSignature, signer, "Signature invalide : fichier modifié après signature") { Stolen = IsStolen(result, signer) },
            CERT_E_REVOKED => new TrustInfo(TrustLevel.InvalidSignature, signer, "Certificat révoqué"),
            TRUST_E_EXPLICIT_DISTRUST => new TrustInfo(TrustLevel.InvalidSignature, signer, "Certificat explicitement non approuvé"),
            CERT_E_EXPIRED => new TrustInfo(TrustLevel.UntrustedSignature, signer, "Certificat expiré (sans horodatage)"),
            CERT_E_UNTRUSTEDROOT or CERT_E_CHAINING or CERT_E_UNTRUSTEDTESTROOT
                => new TrustInfo(TrustLevel.UntrustedSignature, signer, "Autorité racine non approuvée (auto-signé ?)") { Forged = IsForged(result, signer, chain), SelfMade = selfMade },
            CRYPT_E_FILE_ERROR => new TrustInfo(TrustLevel.Unknown, null, "Fichier illisible"),
            _ => new TrustInfo(TrustLevel.UntrustedSignature, signer, $"Signature non approuvée (0x{result:X8})")
        };
    }

    /// <summary>
    /// Signature posée par Microsoft sur un pilote ou un programme fait par quelqu'un d'autre (programme de compatibilité matérielle) :
    /// Microsoft y atteste l'éditeur, pas le contenu. Des pilotes malveillants l'ont obtenue plusieurs fois.
    /// </summary>
    private static bool IsForSomeoneElse(string signer) =>
        signer.Contains("3rd Party", StringComparison.OrdinalIgnoreCase) ||
        // « Third Party Application Component » : outils libres livrés avec Windows (tar, curl), compilés par Microsoft.
        signer.Contains("Third Party", StringComparison.OrdinalIgnoreCase) && !signer.Contains("Application Component", StringComparison.OrdinalIgnoreCase) ||
        signer.Contains("Hardware Compatibility", StringComparison.OrdinalIgnoreCase);

    public static TrustLevel Classify(string? signer, bool microsoftRoot)
    {
        if (microsoftRoot && signer is not null && signer.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase) && !IsForSomeoneElse(signer))
        {
            return TrustLevel.Microsoft;
        }

        return TrustLevel.Signed;
    }

    private Checked VerifyEmbedded(string path)
    {
        IntPtr pathPtr = Marshal.StringToHGlobalUni(path);
        IntPtr fileInfoPtr = IntPtr.Zero;
        FileStream? forced = null;
        try
        {
            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = pathPtr
            };
            try
            {
                var opened = GuardedFile.OpenRead(path, out bool denied);
                if (denied)
                {
                    forced = opened; // Windows ne pourrait pas l'ouvrir lui-même : il le lit par notre accès
                    fileInfo.hFile = opened.SafeFileHandle.DangerousGetHandle();
                }
                else
                {
                    opened.Dispose();
                }
            }
            catch (IOException)
            {
                // verrouillé : Windows essaie à sa façon
            }

            fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

            var data = NewData(WTD_CHOICE_FILE, fileInfoPtr);
            return RunVerify(ref data);
        }
        finally
        {
            if (fileInfoPtr != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(fileInfoPtr);
            }

            forced?.Dispose();
            Marshal.FreeHGlobal(pathPtr);
        }
    }

    private Checked VerifyCatalog(string path)
    {
        foreach (string algorithm in new[] { "SHA256", "SHA1" })
        {
            var result = VerifyCatalogWith(path, algorithm);
            if (result.Result == 0)
            {
                return result;
            }
        }

        return NoCatalog;
    }

    private static readonly Checked NoCatalog =
        new(TRUST_E_NOSIGNATURE, null, false, 0, CertificateStanding.Good, false);

    private Checked VerifyCatalogWith(string path, string algorithm)
    {
        if (!CryptCATAdminAcquireContext2(out IntPtr catAdmin, IntPtr.Zero, algorithm, IntPtr.Zero, 0))
        {
            return NoCatalog;
        }

        IntPtr catInfo = IntPtr.Zero;
        try
        {
            byte[] hash;
            using (var opened = GuardedFile.OpenRead(path))
            {
                SafeFileHandle handle = opened.SafeFileHandle;
                uint size = 0;
                CryptCATAdminCalcHashFromFileHandle2(catAdmin, handle, ref size, null, 0);
                if (size == 0 || size > 256)
                {
                    return NoCatalog;
                }

                hash = new byte[size];
                if (!CryptCATAdminCalcHashFromFileHandle2(catAdmin, handle, ref size, hash, 0))
                {
                    return NoCatalog;
                }
            }

            catInfo = CryptCATAdminEnumCatalogFromHash(catAdmin, hash, (uint)hash.Length, 0, IntPtr.Zero);
            if (catInfo == IntPtr.Zero)
            {
                return NoCatalog;
            }

            var info = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>(), wszCatalogFile = string.Empty };
            if (!CryptCATCatalogInfoFromContext(catInfo, ref info, 0))
            {
                return NoCatalog;
            }

            string memberTag = Convert.ToHexString(hash);
            IntPtr catalogPathPtr = Marshal.StringToHGlobalUni(info.wszCatalogFile);
            IntPtr memberTagPtr = Marshal.StringToHGlobalUni(memberTag);
            IntPtr memberPathPtr = Marshal.StringToHGlobalUni(path);
            IntPtr hashPtr = Marshal.AllocHGlobal(hash.Length);
            IntPtr catalogInfoPtr = IntPtr.Zero;
            try
            {
                Marshal.Copy(hash, 0, hashPtr, hash.Length);
                var catalog = new WINTRUST_CATALOG_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                    dwCatalogVersion = 0,
                    pcwszCatalogFilePath = catalogPathPtr,
                    pcwszMemberTag = memberTagPtr,
                    pcwszMemberFilePath = memberPathPtr,
                    hMemberFile = IntPtr.Zero,
                    pbCalculatedFileHash = hashPtr,
                    cbCalculatedFileHash = (uint)hash.Length,
                    pcCatalogContext = IntPtr.Zero,
                    hCatAdmin = catAdmin
                };
                catalogInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
                Marshal.StructureToPtr(catalog, catalogInfoPtr, false);
                var data = NewData(WTD_CHOICE_CATALOG, catalogInfoPtr);
                return RunVerify(ref data);
            }
            finally
            {
                if (catalogInfoPtr != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(catalogInfoPtr);
                }

                Marshal.FreeHGlobal(hashPtr);
                Marshal.FreeHGlobal(memberPathPtr);
                Marshal.FreeHGlobal(memberTagPtr);
                Marshal.FreeHGlobal(catalogPathPtr);
            }
        }
        catch
        {
            return NoCatalog;
        }
        finally
        {
            if (catInfo != IntPtr.Zero)
            {
                CryptCATAdminReleaseCatalogContext(catAdmin, catInfo, 0);
            }

            CryptCATAdminReleaseContext(catAdmin, 0);
        }
    }

    private static WINTRUST_DATA NewData(uint choice, IntPtr info) => new()
    {
        cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
        dwUIChoice = WTD_UI_NONE,
        fdwRevocationChecks = WTD_REVOKE_NONE,
        dwUnionChoice = choice,
        pInfo = info,
        dwStateAction = WTD_STATEACTION_VERIFY,
        dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4
    };

    private Checked RunVerify(ref WINTRUST_DATA data)
    {
        Guid action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        IntPtr noUi = new(-1);
        int result = WinVerifyTrust(noUi, ref action, ref data);
        string? signer = null;
        bool microsoftRoot = false, added = false, isFalse = false;
        DateTime? selfMade = null;
        int chain = 0;
        var standing = CertificateStanding.Good;
        try
        {
            if (data.hWVTStateData != IntPtr.Zero)
            {
                (signer, microsoftRoot, chain, byte[]? root, byte[]? leaf) = ReadSigner(data.hWVTStateData);
                isFalse = result != 0 && leaf is not null && ContradictsItself(leaf);
                added = result == 0 && !microsoftRoot && root is not null && SystemRoots.IsAddedHere(root);
                if (result == CERT_E_UNTRUSTEDROOT && chain == 1 && root is not null)
                {
                    using var own = X509CertificateLoader.LoadCertificate(root);
                    selfMade = own.SubjectName.RawData.AsSpan().SequenceEqual(own.IssuerName.RawData) ? own.NotBefore.ToUniversalTime() : null;
                }

                if (result == 0 && !microsoftRoot)
                {
                    standing = StandingOf(data.hWVTStateData);
                    if (standing == CertificateStanding.Abused && EstablishedPublishers.Contains(signer))
                    {
                        // Clé volée à un grand éditeur : ses vrais programmes portent le même certificat. Sans la date du retrait (que seule
                        // la liste officielle donne), rien ne les distingue ; le contenu, lui, reste jugé.
                        standing = CertificateStanding.Good;
                    }
                }
            }
        }
        catch
        {
            // Lecture du signataire non critique.
        }
        finally
        {
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(noUi, ref action, ref data);
        }

        return new Checked(result, signer, microsoftRoot, chain, standing, added, selfMade, isFalse);
    }

    /// <summary>Cherche le certificat du signataire dans le carnet des certificats retirés ou détournés.</summary>
    private CertificateStanding StandingOf(IntPtr stateData)
    {
        var book = _certificates;
        if (book.RevokedCount + book.AbusedCount == 0)
        {
            return CertificateStanding.Good;
        }

        IntPtr signer = WTHelperGetProvSignerFromChain(WTHelperProvDataFromStateData(stateData), 0, false, 0);
        IntPtr leaf = signer == IntPtr.Zero ? IntPtr.Zero : WTHelperGetProvCertFromChain(signer, 0);
        if (Encoded(leaf) is not { } der)
        {
            return CertificateStanding.Good;
        }

        using var certificate = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(der);

        // CRYPT_PROVIDER_SGNR.sftVerifyAsOf (offset 4) : date de l'horodatage, ou maintenant sans horodatage.
        long asOf = (long)(uint)Marshal.ReadInt32(signer, 4) | (long)Marshal.ReadInt32(signer, 8) << 32;
        DateTime signed = asOf > 0 ? DateTime.FromFileTimeUtc(asOf) : DateTime.UtcNow;
        return book.Check(certificate.IssuerName.RawData, certificate.SerialNumberBytes.Span, der, signed);
    }

    /// <summary>Certificat encodé (CRYPT_PROVIDER_CERT, puis CERT_CONTEXT : type d'encodage, adresse et taille).</summary>
    private static byte[]? Encoded(IntPtr providerCertificate)
    {
        IntPtr context = providerCertificate == IntPtr.Zero ? IntPtr.Zero : Marshal.ReadIntPtr(providerCertificate, IntPtr.Size);
        IntPtr encoded = context == IntPtr.Zero ? IntPtr.Zero : Marshal.ReadIntPtr(context, IntPtr.Size);
        int size = encoded == IntPtr.Zero ? 0 : Marshal.ReadInt32(context, IntPtr.Size * 2);
        if (size is <= 0 or > 1 << 20)
        {
            return null;
        }

        byte[] der = new byte[size];
        Marshal.Copy(encoded, der, 0, size);
        return der;
    }

    private static (string? Signer, bool MicrosoftRoot, int Chain, byte[]? Root, byte[]? Leaf) ReadSigner(IntPtr stateData)
    {
        IntPtr provData = WTHelperProvDataFromStateData(stateData);
        if (provData == IntPtr.Zero)
        {
            return (null, false, 0, null, null);
        }

        IntPtr signer = WTHelperGetProvSignerFromChain(provData, 0, false, 0);
        if (signer == IntPtr.Zero)
        {
            return (null, false, 0, null, null);
        }

        // CRYPT_PROVIDER_SGNR : cbStruct(4) + FILETIME(8) -> csCertChain à l'offset 12
        int chainCount = Marshal.ReadInt32(signer, 12);
        IntPtr leaf = WTHelperGetProvCertFromChain(signer, 0);
        string? leafName = leaf == IntPtr.Zero ? null : GetCertName(Marshal.ReadIntPtr(leaf, IntPtr.Size));
        bool msRoot = false;
        byte[]? rootBytes = null;
        if (chainCount > 0)
        {
            IntPtr root = WTHelperGetProvCertFromChain(signer, (uint)(chainCount - 1));
            rootBytes = Encoded(root);
            msRoot = rootBytes is not null && SystemRoots.IsMicrosoft(rootBytes);
        }

        return (leafName, msRoot, chainCount, rootBytes, leaf == IntPtr.Zero ? null : Encoded(leaf));
    }
}
