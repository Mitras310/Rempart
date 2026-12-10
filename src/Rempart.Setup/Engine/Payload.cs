using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;

namespace Rempart.Setup.Engine;

/// <summary>
/// Le zip de la version, embarqué dans l'installateur complet. Son empreinte SHA-256, gravée à la compilation, est vérifiée
/// avant toute copie : un installateur abîmé (téléchargement incomplet, disque défaillant) ne touche à rien.
/// </summary>
internal sealed class Payload
{
    public const string ResourceName = "payload.zip";

    private readonly Func<Stream> _open;

    private Payload(Func<Stream> open, string expectedSha256)
    {
        _open = open;
        ExpectedSha256 = expectedSha256;
        using var stream = _open();
        using var zip = new ZipArchive(stream, ZipArchiveMode.Read);
        var files = zip.Entries.Where(e => !IsDirectory(e)).ToList();
        FileCount = files.Count;
        UncompressedSize = files.Sum(e => e.Length);
        Root = CommonRoot(files.Select(e => e.FullName));
        HasServiceProgram = files.Any(e => string.Equals(Relative(e.FullName, Root), "Rempart.Service.exe", StringComparison.OrdinalIgnoreCase));
        HasUninstaller = files.Any(e => string.Equals(Relative(e.FullName, Root), WindowsIntegration.UninstallerName, StringComparison.OrdinalIgnoreCase));
    }

    public string ExpectedSha256 { get; }
    public int FileCount { get; }
    public long UncompressedSize { get; }
    public bool HasServiceProgram { get; }

    /// <summary>Le paquet contient Rempart.Setup.exe, lancé par Paramètres > Applications pour désinstaller.</summary>
    public bool HasUninstaller { get; }

    /// <summary>Dossier racine commun des entrées (« Rempart-0.2.0-preview-win-x64/ »), retiré à l'extraction.</summary>
    public string Root { get; }

    /// <summary>Le paquet embarqué, ou null pour le programme de désinstallation (compilé sans paquet).</summary>
    public static Payload? OpenEmbedded()
    {
        var assembly = Assembly.GetExecutingAssembly();
        if (assembly.GetManifestResourceInfo(ResourceName) is null)
        {
            return null;
        }

        string sha = assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(a => a.Key == "PayloadSha256")?.Value ?? "";
        return new Payload(() => assembly.GetManifestResourceStream(ResourceName)!, sha.Trim().ToLowerInvariant());
    }

    /// <summary>Pour l'auto-test : un paquet lu depuis un fichier zip.</summary>
    public static Payload FromFile(string zipPath, string expectedSha256) =>
        new(() => File.OpenRead(zipPath), expectedSha256);

    /// <summary>Recalcule l'empreinte du paquet et la compare à celle gravée à la compilation.</summary>
    public bool Verify(Action<double>? progress, CancellationToken token)
    {
        if (ExpectedSha256.Length != 64)
        {
            return false;
        }

        using var stream = _open();
        using var sha = SHA256.Create();
        var buffer = new byte[1 << 20];
        long total = Math.Max(1, stream.Length);
        long done = 0;
        int read;
        while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
        {
            token.ThrowIfCancellationRequested();
            sha.TransformBlock(buffer, 0, read, null, 0);
            done += read;
            progress?.Invoke((double)done / total);
        }

        sha.TransformFinalBlock(buffer, 0, 0);
        string actual = string.Concat(sha.Hash.Select(b => b.ToString("x2")));
        return actual == ExpectedSha256;
    }

    /// <summary>
    /// Extrait les fichiers dans <paramref name="targetDir"/>. Chaque chemin est vérifié : rien ne peut être écrit hors du
    /// dossier cible (« ..\ », chemins absolus).
    /// </summary>
    public void ExtractTo(string targetDir, Action<long, long, int, int>? progress, CancellationToken token)
    {
        string root = Path.GetFullPath(targetDir).TrimEnd('\\') + "\\";
        Directory.CreateDirectory(root);
        using var stream = _open();
        using var zip = new ZipArchive(stream, ZipArchiveMode.Read);
        var buffer = new byte[1 << 16];
        long bytesDone = 0;
        int filesDone = 0;
        foreach (var entry in zip.Entries)
        {
            token.ThrowIfCancellationRequested();
            if (IsDirectory(entry))
            {
                continue;
            }

            string relative = Relative(entry.FullName, Root);
            string destination = SafeCombine(root, relative)
                ?? throw new InvalidDataException($"Chemin refusé dans le paquet : {entry.FullName}");
            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            using (var input = entry.Open())
            using (var output = new FileStream(destination, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16))
            {
                int read;
                while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                {
                    output.Write(buffer, 0, read);
                    bytesDone += read;
                }
            }

            try
            {
                File.SetLastWriteTime(destination, entry.LastWriteTime.DateTime);
            }
            catch
            {
                // date indicative seulement
            }

            filesDone++;
            progress?.Invoke(bytesDone, UncompressedSize, filesDone, FileCount);
        }
    }

    private static bool IsDirectory(ZipArchiveEntry entry) =>
        entry.FullName.EndsWith("/", StringComparison.Ordinal) || entry.FullName.EndsWith("\\", StringComparison.Ordinal);

    internal static string CommonRoot(IEnumerable<string> names)
    {
        string? root = null;
        foreach (string raw in names)
        {
            string name = raw.Replace('\\', '/');
            int slash = name.IndexOf('/');
            if (slash <= 0)
            {
                return "";
            }

            string first = name.Substring(0, slash + 1);
            if (root is null)
            {
                root = first;
            }
            else if (!string.Equals(root, first, StringComparison.Ordinal))
            {
                return "";
            }
        }

        return root ?? "";
    }

    internal static string Relative(string entryName, string root)
    {
        string name = entryName.Replace('\\', '/');
        if (root.Length > 0 && name.StartsWith(root, StringComparison.Ordinal))
        {
            name = name.Substring(root.Length);
        }

        return name.Replace('/', '\\');
    }

    /// <summary>Chemin complet sous <paramref name="root"/> (terminé par « \ »), ou null s'il en sortirait.</summary>
    internal static string? SafeCombine(string root, string relative)
    {
        if (relative.Length == 0 || Path.IsPathRooted(relative) || relative.IndexOf(':') >= 0)
        {
            return null;
        }

        string full;
        try
        {
            full = Path.GetFullPath(Path.Combine(root, relative));
        }
        catch
        {
            return null;
        }

        return full.StartsWith(root, StringComparison.OrdinalIgnoreCase) && full.Length > root.Length ? full : null;
    }
}
