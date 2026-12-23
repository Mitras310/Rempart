using System.Security.Cryptography;
using Microsoft.Win32;

namespace Rempart.Core.Engine;

/// <summary>
/// Autorités racines : à qui remonte vraiment une signature. Un virus devenu administrateur peut ajouter sa propre autorité au PC (et
/// l'appeler « Microsoft Root … ») : Windows déclare alors ses programmes « signés ». Les racines de Microsoft sont reconnues à leur
/// empreinte, jamais à leur nom ; une autorité que Windows ne connaît pas ne rassure plus personne.
/// </summary>
public static class SystemRoots
{
    /// <summary>Racines qui signent les programmes de Microsoft (empreintes publiées par Microsoft).</summary>
    private static readonly HashSet<string> Microsoft = new(StringComparer.OrdinalIgnoreCase)
    {
        "CDD4EEAE6000AC7F40C3802C171E30148030C072", // Root Certificate Authority
        "A43489159A520F0D93D032CCAF37E7FE20A8B419", // Root Authority (1997)
        "3B1EFD3A66EA28B16697394703A72CA340A05BD5", // Root Certificate Authority 2010
        "8F43288AD272F3103B6FB1428485EA3014C0BCFE", // Root Certificate Authority 2011
        "7F88CD7223F3C813818C994614A89C99FA3B5247", // Authenticode Root Authority
        "06F1AA330B927B753A40E68CDF22E34BCBEF3352", // ECC Product Root 2018
        "999A64C37FF47D9FAB95F14769891460EEC4C3C5", // ECC Root 2017
        "73A5E64A3BFF8316FF0EDCCC618A906E4EAE4D74"  // RSA Root 2017
    };

    /// <summary>Racines livrées avec Windows sans figurer dans sa liste publique (horodatage ancien, Microsoft).</summary>
    private static readonly HashSet<string> Shipped = new(StringComparer.OrdinalIgnoreCase)
    {
        "BE36A4562FB2EE05DBB3D32323ADF445084ED656", "92B46C76E13054E104F230517E6E504D43AB10B5", "31F9FC8BA3805986B721EA7295C65B3A44534274",
        "245C97DF7514E7CF2DF8BE72AE957B9E04741E85", "18F7C1FCC3090203FD5BAA2F861A754976C8DD25", "0119E81BE9A14CD8E22F40AC118C687ECBA3F4D8"
    };

    /// <summary>
    /// Toutes les autorités publiques que Microsoft reconnaît ou a reconnues (550 empreintes, liste CCADB du 23/12/2026) : des programmes
    /// signés il y a des années remontent encore aux anciennes, que Windows a ôtées de sa liste courante.
    /// </summary>
    private static readonly Lazy<HashSet<string>> Public = new(() =>
    {
        var roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using Stream? stream = typeof(SystemRoots).Assembly.GetManifestResourceStream("Rempart.Trust.Roots");
        byte[] one = new byte[20];
        while (stream is not null && stream.ReadAtLeast(one, 20, throwOnEndOfStream: false) == 20)
        {
            roots.Add(Convert.ToHexString(one));
        }

        return roots;
    });

    private static readonly object Gate = new();
    private static byte[]? _official;
    private static long _readTick;

    public static bool IsMicrosoft(byte[] root) => Microsoft.Contains(Thumbprint(root));

    /// <summary>Autorité ajoutée sur ce PC : absente de la liste officielle de Windows, et pas imposée par une entreprise à ses postes.</summary>
    public static bool IsAddedHere(byte[] root)
    {
        string thumbprint = Thumbprint(root);
        if (Microsoft.Contains(thumbprint) || Shipped.Contains(thumbprint) || Public.Value.Contains(thumbprint))
        {
            return false;
        }

        // Liste de Windows illisible (PC jamais relié à Internet) : une autorité plus récente que Rempart n'est pas accusée.
        byte[] official = Official();
        return official.Length > 10_000 && official.AsSpan().IndexOf(Convert.FromHexString(thumbprint)) < 0 &&
               !Exists(@"SOFTWARE\Microsoft\SystemCertificates\AuthRoot\Certificates\", thumbprint) &&
               !Exists(@"SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates\", thumbprint) &&
               !Exists(@"SOFTWARE\Microsoft\EnterpriseCertificates\Root\Certificates\", thumbprint);
    }

    private static bool Exists(string store, string thumbprint)
    {
        using var key = Registry.LocalMachine.OpenSubKey(store + thumbprint);
        return key is not null;
    }

    /// <summary>Liste des autorités reconnues par Microsoft, tenue à jour par Windows (relue toutes les heures).</summary>
    private static byte[] Official()
    {
        lock (Gate)
        {
            if (_official is null || Environment.TickCount64 - _readTick > 3_600_000)
            {
                using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate");
                _official = key?.GetValue("EncodedCtl") as byte[] ?? [];
                _readTick = Environment.TickCount64;
            }

            return _official;
        }
    }

    private static string Thumbprint(byte[] certificate) => Convert.ToHexString(SHA1.HashData(certificate));
}
