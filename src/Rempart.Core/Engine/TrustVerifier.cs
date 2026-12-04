using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Rempart.Core.Models;
using Rempart.Core.Util;
using static Rempart.Core.Native.WinTrustNative;

namespace Rempart.Core.Engine;

public sealed record TrustInfo(TrustLevel Level, string? Signer, string? Detail);

/// <summary>
/// Vérification Authenticode (signature intégrée ET catalogues système Windows) 100 % hors-ligne.
/// Pilier de la politique « zéro faux positif » : un logiciel signé par un éditeur de confiance
/// n'est jamais mis en quarantaine sur la seule base d'heuristiques.
/// </summary>
public sealed class TrustVerifier
{
    private readonly ConcurrentDictionary<string, (FileStamp Stamp, TrustInfo Info)> _cache = new(StringComparer.OrdinalIgnoreCase);
    private const int MaxCacheEntries = 100_000;

    public int CacheCount => _cache.Count;

    public TrustInfo Verify(string path)
    {
        FileInfo fi;
        try
        {
            fi = new FileInfo(path);
            if (!fi.Exists)
            {
                return new TrustInfo(TrustLevel.Unknown, null, "Fichier introuvable");
            }
        }
        catch (Exception ex)
        {
            return new TrustInfo(TrustLevel.Unknown, null, ex.Message);
        }

        bool stamped = FileStamp.TryGet(path, out var stamp);
        if (stamped && _cache.TryGetValue(path, out var cached) && cached.Stamp == stamp)
        {
            return cached.Info;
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
            _cache[path] = (stamp, info);
        }

        return info;
    }

    private static TrustInfo VerifyUncached(string path)
    {
        var (result, signer, isMsRoot) = VerifyEmbedded(path);
        if (result == 0)
        {
            return new TrustInfo(Classify(signer, isMsRoot), signer, "Signature intégrée valide");
        }

        if (result is TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN)
        {
            var (catResult, catSigner, catMsRoot) = VerifyCatalog(path);
            if (catResult == 0)
            {
                return new TrustInfo(Classify(catSigner, catMsRoot), catSigner, "Signé par catalogue système");
            }

            return new TrustInfo(TrustLevel.Unsigned, null, "Aucune signature numérique");
        }

        return result switch
        {
            TRUST_E_BAD_DIGEST => new TrustInfo(TrustLevel.InvalidSignature, signer, "Signature invalide : fichier modifié après signature"),
            CERT_E_REVOKED => new TrustInfo(TrustLevel.InvalidSignature, signer, "Certificat révoqué"),
            TRUST_E_EXPLICIT_DISTRUST => new TrustInfo(TrustLevel.InvalidSignature, signer, "Certificat explicitement non approuvé"),
            CERT_E_EXPIRED => new TrustInfo(TrustLevel.UntrustedSignature, signer, "Certificat expiré (sans horodatage)"),
            CERT_E_UNTRUSTEDROOT or CERT_E_CHAINING or CERT_E_UNTRUSTEDTESTROOT
                => new TrustInfo(TrustLevel.UntrustedSignature, signer, "Autorité racine non approuvée (auto-signé ?)"),
            CRYPT_E_FILE_ERROR => new TrustInfo(TrustLevel.Unknown, null, "Fichier illisible"),
            _ => new TrustInfo(TrustLevel.UntrustedSignature, signer, $"Signature non approuvée (0x{result:X8})")
        };
    }

    private static TrustLevel Classify(string? signer, bool microsoftRoot)
    {
        if (microsoftRoot && signer is not null && signer.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase) &&
            !signer.Contains("3rd Party", StringComparison.OrdinalIgnoreCase))
        {
            return TrustLevel.Microsoft;
        }

        return TrustLevel.Signed;
    }

    private static (int Result, string? Signer, bool MicrosoftRoot) VerifyEmbedded(string path)
    {
        IntPtr pathPtr = Marshal.StringToHGlobalUni(path);
        IntPtr fileInfoPtr = IntPtr.Zero;
        try
        {
            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = pathPtr
            };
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

            Marshal.FreeHGlobal(pathPtr);
        }
    }

    private static (int Result, string? Signer, bool MicrosoftRoot) VerifyCatalog(string path)
    {
        foreach (string algorithm in new[] { "SHA256", "SHA1" })
        {
            var result = VerifyCatalogWith(path, algorithm);
            if (result.Result == 0)
            {
                return result;
            }
        }

        return (TRUST_E_NOSIGNATURE, null, false);
    }

    private static (int Result, string? Signer, bool MicrosoftRoot) VerifyCatalogWith(string path, string algorithm)
    {
        if (!CryptCATAdminAcquireContext2(out IntPtr catAdmin, IntPtr.Zero, algorithm, IntPtr.Zero, 0))
        {
            return (TRUST_E_NOSIGNATURE, null, false);
        }

        IntPtr catInfo = IntPtr.Zero;
        try
        {
            byte[] hash;
            using (SafeFileHandle handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                uint size = 0;
                CryptCATAdminCalcHashFromFileHandle2(catAdmin, handle, ref size, null, 0);
                if (size == 0 || size > 256)
                {
                    return (TRUST_E_NOSIGNATURE, null, false);
                }

                hash = new byte[size];
                if (!CryptCATAdminCalcHashFromFileHandle2(catAdmin, handle, ref size, hash, 0))
                {
                    return (TRUST_E_NOSIGNATURE, null, false);
                }
            }

            catInfo = CryptCATAdminEnumCatalogFromHash(catAdmin, hash, (uint)hash.Length, 0, IntPtr.Zero);
            if (catInfo == IntPtr.Zero)
            {
                return (TRUST_E_NOSIGNATURE, null, false);
            }

            var info = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>(), wszCatalogFile = string.Empty };
            if (!CryptCATCatalogInfoFromContext(catInfo, ref info, 0))
            {
                return (TRUST_E_NOSIGNATURE, null, false);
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
            return (TRUST_E_NOSIGNATURE, null, false);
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

    private static (int Result, string? Signer, bool MicrosoftRoot) RunVerify(ref WINTRUST_DATA data)
    {
        Guid action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        IntPtr noUi = new(-1);
        int result = WinVerifyTrust(noUi, ref action, ref data);
        string? signer = null;
        bool microsoftRoot = false;
        try
        {
            if (data.hWVTStateData != IntPtr.Zero)
            {
                (signer, microsoftRoot) = ReadSigner(data.hWVTStateData);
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

        return (result, signer, microsoftRoot);
    }

    private static (string? Signer, bool MicrosoftRoot) ReadSigner(IntPtr stateData)
    {
        IntPtr provData = WTHelperProvDataFromStateData(stateData);
        if (provData == IntPtr.Zero)
        {
            return (null, false);
        }

        IntPtr signer = WTHelperGetProvSignerFromChain(provData, 0, false, 0);
        if (signer == IntPtr.Zero)
        {
            return (null, false);
        }

        // CRYPT_PROVIDER_SGNR : cbStruct(4) + FILETIME(8) -> csCertChain à l'offset 12
        int chainCount = Marshal.ReadInt32(signer, 12);
        IntPtr leaf = WTHelperGetProvCertFromChain(signer, 0);
        string? leafName = leaf == IntPtr.Zero ? null : GetCertName(Marshal.ReadIntPtr(leaf, IntPtr.Size));
        bool msRoot = false;
        if (chainCount > 0)
        {
            IntPtr root = WTHelperGetProvCertFromChain(signer, (uint)(chainCount - 1));
            string? rootName = root == IntPtr.Zero ? null : GetCertName(Marshal.ReadIntPtr(root, IntPtr.Size));
            msRoot = rootName is not null && rootName.Contains("Microsoft Root", StringComparison.OrdinalIgnoreCase);
        }

        return (leafName, msRoot);
    }
}
