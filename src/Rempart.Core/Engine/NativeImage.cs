using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>
/// Copies compilées par Windows. Après chaque mise à jour de .NET, Windows traduit d'avance ses bibliothèques en code machine et
/// range le résultat dans « Windows\assembly\NativeImages_… ». Ces fichiers sont fabriqués sur le PC, donc jamais signés, mais ils
/// gardent les textes de l'original : celui de PowerShell parle d'AMSI et des journaux, et passait pour un virus (labo du 18/12).
/// L'original se retrouve par son nom et la clé de son éditeur, que la copie garde. Son identifiant unique (MVID) ne suffit pas :
/// il change quand Windows met l'original à jour, et l'ancienne copie reste en place plusieurs semaines.
/// </summary>
public static class NativeImage
{
    private static readonly string Windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
    private static readonly string Folder = Windows + @"assembly\NativeImages_";

    public static bool IsPath(string path) =>
        path.StartsWith(Folder, StringComparison.OrdinalIgnoreCase) &&
        (path.EndsWith(".ni.dll", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".ni.exe", StringComparison.OrdinalIgnoreCase));

    /// <summary>Bibliothèque signée dont ce fichier est la copie compilée (même nom, même clé d'éditeur), ou null.</summary>
    public static string? SignedSource(string path, TrustVerifier trust)
    {
        if (!IsPath(path) || Identity(path) is not { Compiled: true } copy)
        {
            return null;
        }

        foreach (string candidate in Candidates(copy.Name))
        {
            if (trust.Verify(candidate).Level is TrustLevel.Microsoft or TrustLevel.Signed && Identity(candidate) is { } source &&
                source.Key == copy.Key && source.Name.Equals(copy.Name, StringComparison.OrdinalIgnoreCase))
            {
                return candidate;
            }
        }

        return null;
    }

    /// <summary>Nom et clé d'éditeur inscrits dans un programme .NET ; compilé d'avance par Windows ou non. Null sans clé.</summary>
    public static (string Name, string Key, bool Compiled)? Identity(string path)
    {
        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var pe = new PEReader(file);
            if (!pe.HasMetadata)
            {
                return null;
            }

            var metadata = pe.GetMetadataReader();
            if (!metadata.IsAssembly)
            {
                return null;
            }

            var assembly = metadata.GetAssemblyDefinition();
            string key = Convert.ToHexString(metadata.GetBlobBytes(assembly.PublicKey));
            return key.Length == 0 ? null : (metadata.GetString(assembly.Name), key, pe.PEHeaders.CorHeader?.ManagedNativeHeaderDirectory.Size > 0);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or BadImageFormatException or InvalidOperationException or ArgumentException)
        {
            return null;
        }
    }

    private static IEnumerable<string> Candidates(string name)
    {
        if (name.Length == 0 || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
        {
            yield break;
        }

        foreach (string cache in new[] { @"Microsoft.NET\assembly\GAC_MSIL\", @"Microsoft.NET\assembly\GAC_64\", @"Microsoft.NET\assembly\GAC_32\", @"assembly\GAC_MSIL\", @"assembly\GAC_64\", @"assembly\GAC_32\" })
        {
            string folder = Windows + cache + name;
            foreach (string version in Directory.Exists(folder) ? Directory.EnumerateDirectories(folder).Take(20).ToList() : [])
            {
                foreach (string extension in new[] { ".dll", ".exe" })
                {
                    string file = Path.Combine(version, name + extension);
                    if (File.Exists(file))
                    {
                        yield return file;
                    }
                }
            }
        }

        foreach (string framework in new[] { @"Microsoft.NET\Framework64\v4.0.30319\", @"Microsoft.NET\Framework\v4.0.30319\", @"Microsoft.NET\Framework64\v2.0.50727\", @"Microsoft.NET\Framework\v2.0.50727\" })
        {
            foreach (string extension in new[] { ".dll", ".exe" })
            {
                string file = Windows + framework + name + extension;
                if (File.Exists(file))
                {
                    yield return file;
                }
            }
        }
    }
}
