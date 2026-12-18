using System.Buffers.Binary;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Rempart.Core.Engine;

/// <summary>
/// Fichiers jugés trop tôt. Deux cas vus au labo le 18/12, pendant une mise à jour de Windows : l'outil MRT.exe analysé alors que
/// Windows était encore en train de l'écrire (sa signature, rangée à la fin du fichier, manquait), et une bibliothèque de
/// PowerShell analysée avant que Windows n'enregistre le catalogue qui contient sa signature. Les deux passaient pour des
/// programmes sans signature. Ces fichiers sont relus un peu plus tard ; un lancement, lui, est toujours jugé tout de suite.
/// </summary>
public static class UnfinishedFile
{
    private static readonly string Windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";

    /// <summary>Compte sous lequel Windows installe ses propres fichiers (NT SERVICE\TrustedInstaller).</summary>
    private static readonly SecurityIdentifier TrustedInstaller = new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");

    public static bool IsInWindows(string path) => path.StartsWith(Windows, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Programme qui annonce une signature (ou des données) que le fichier ne contient pas encore : place réservée mais vide, ou
    /// fichier plus court que prévu.
    /// </summary>
    public static bool AwaitsSignature(string path)
    {
        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            byte[] head = new byte[(int)Math.Min(file.Length, 4096)];
            file.ReadExactly(head);
            if (head.Length < 0x100 || head[0] != 'M' || head[1] != 'Z')
            {
                return false;
            }

            int pe = BinaryPrimitives.ReadInt32LittleEndian(head.AsSpan(0x3C));
            if (pe < 0x40 || pe + 24 + 144 + 8 > head.Length || BinaryPrimitives.ReadUInt32LittleEndian(head.AsSpan(pe)) != 0x4550)
            {
                return false;
            }

            int optional = pe + 24;
            bool plus = BinaryPrimitives.ReadUInt16LittleEndian(head.AsSpan(optional)) == 0x20B;
            int security = optional + (plus ? 112 : 96) + 4 * 8; // 5e entrée du répertoire : les certificats
            long offset = BinaryPrimitives.ReadUInt32LittleEndian(head.AsSpan(security));
            long size = BinaryPrimitives.ReadUInt32LittleEndian(head.AsSpan(security + 4));
            if (offset == 0 || size < 8)
            {
                return false; // aucune signature annoncée : fichier jugé tel quel
            }

            if (offset + size > file.Length)
            {
                return true;
            }

            // Place réservée d'avance, encore remplie de zéros : l'en-tête d'un certificat n'est jamais nul.
            byte[] certificate = new byte[8];
            file.Position = offset;
            file.ReadExactly(certificate);
            return certificate.All(b => b == 0);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    /// <summary>
    /// Fichier que Windows vient d'installer lui-même : rangé dans son dossier et appartenant à son service d'installation (seul
    /// Windows, ou un programme qui a déjà tous les droits, peut attribuer un fichier à ce compte).
    /// </summary>
    public static bool IsInstalledByWindows(string path)
    {
        if (!IsInWindows(path))
        {
            return false;
        }

        try
        {
            return new FileInfo(path).GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner &&
                   owner == TrustedInstaller;
        }
        catch (SystemException)
        {
            return false;
        }
    }
}
