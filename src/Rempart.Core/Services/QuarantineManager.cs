using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Rempart.Core.Models;
using Rempart.Core.Native;
using Rempart.Core.Util;

namespace Rempart.Core.Services;

/// <summary>
/// Quarantaine réversible : le fichier est chiffré (AES-256-CBC, clé protégée par DPAPI machine) puis supprimé de son
/// emplacement d'origine. Chiffré, il est inerte (non exécutable, non détectable par d'autres antivirus).
/// La restauration vérifie l'empreinte SHA-256 d'origine.
/// </summary>
public sealed class QuarantineManager
{
    private static readonly byte[] Magic = "RQF1"u8.ToArray();
    private readonly string _directory;
    private readonly object _lock = new();
    private byte[]? _key;

    public event Action? Changed;

    /// <summary>Un fichier vient d'entrer en quarantaine (la mémoire immunitaire en apprend les fragments).</summary>
    public event Action<QuarantineItem>? Added;

    public QuarantineManager(string directory)
    {
        _directory = directory;
        Directory.CreateDirectory(_directory);
    }

    private byte[] Key
    {
        get
        {
            if (_key is not null)
            {
                return _key;
            }

            lock (_lock)
            {
                if (_key is not null)
                {
                    return _key;
                }

                string keyFile = Path.Combine(_directory, "quarantine.key");
                if (File.Exists(keyFile))
                {
                    _key = Dpapi.Unprotect(File.ReadAllBytes(keyFile));
                }
                else
                {
                    _key = RandomNumberGenerator.GetBytes(32);
                    File.WriteAllBytes(keyFile, Dpapi.Protect(_key));
                }

                return _key;
            }
        }
    }

    public List<QuarantineItem> List()
    {
        var items = new List<QuarantineItem>();
        foreach (string meta in Directory.EnumerateFiles(_directory, "*.json"))
        {
            var item = JsonFileStore.Load<QuarantineItem>(meta);
            if (!string.IsNullOrEmpty(item.Id))
            {
                items.Add(item);
            }
        }

        return items.OrderByDescending(i => i.QuarantinedUtc).ToList();
    }

    public int Count => Directory.EnumerateFiles(_directory, "*.json").Count();

    public QuarantineItem Quarantine(string path, string threatName, ThreatCategory category, int score, string source, string? sha256)
    {
        var fi = new FileInfo(path);
        if (!fi.Exists)
        {
            throw new FileNotFoundException("Fichier introuvable", path);
        }

        // Les applications du Microsoft Store sont scellées par Windows : retirer un de leurs fichiers casse l'application
        // et la restauration y est impossible. On ne les touche jamais.
        if (Engine.ScanEngine.IsStorePackagePath(fi.FullName))
        {
            throw new InvalidOperationException(
                "Ce fichier appartient à une application du Microsoft Store. Rempart ne le modifie pas : si vous ne faites pas confiance à cette application, désinstallez-la depuis Paramètres > Applications.");
        }

        if ((fi.Attributes & (FileAttributes.ReadOnly | FileAttributes.System | FileAttributes.Hidden)) != 0)
        {
            fi.Attributes = FileAttributes.Normal;
        }

        string id = DateTime.UtcNow.ToString("yyyyMMddHHmmss") + "-" + Guid.NewGuid().ToString("N")[..8];
        string dataFile = Path.Combine(_directory, id + ".rqf");
        string tempFile = dataFile + ".tmp";

        string computedHash;
        using (var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16))
        using (var output = new FileStream(tempFile, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16))
        using (var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
        using (var aes = Aes.Create())
        {
            aes.Key = Key;
            aes.GenerateIV();
            output.Write(Magic);
            output.Write(aes.IV);
            using (var crypto = new CryptoStream(output, aes.CreateEncryptor(), CryptoStreamMode.Write, leaveOpen: true))
            {
                byte[] buffer = new byte[1 << 16];
                int read;
                while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                {
                    sha.AppendData(buffer, 0, read);
                    crypto.Write(buffer, 0, read);
                }
            }

            computedHash = Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();
        }

        File.Move(tempFile, dataFile);

        var item = new QuarantineItem
        {
            Id = id,
            OriginalPath = fi.FullName,
            Sha256 = sha256 ?? computedHash,
            Size = fi.Length,
            ThreatName = threatName,
            Category = category,
            Score = score,
            Source = source,
            QuarantinedUtc = DateTime.UtcNow
        };

        if (!TryDelete(fi.FullName))
        {
            // Fichier verrouillé : suppression planifiée au prochain redémarrage.
            item.PendingDeletion = MoveFileEx(fi.FullName, null, MOVEFILE_DELAY_UNTIL_REBOOT);
            if (!item.PendingDeletion)
            {
                File.Delete(dataFile);
                throw new IOException("Impossible de supprimer le fichier d'origine (verrouillé).");
            }
        }

        JsonFileStore.Save(Path.Combine(_directory, id + ".json"), item);
        Changed?.Invoke();
        try
        {
            Added?.Invoke(item);
        }
        catch
        {
            // un abonné défaillant ne doit jamais faire échouer la mise en quarantaine
        }

        return item;
    }

    /// <summary>
    /// Déchiffre en mémoire les <paramref name="max"/> premiers octets d'un fichier en quarantaine (jamais écrit sur le disque) :
    /// c'est là que Dendra prélève ses fragments.
    /// </summary>
    public byte[]? ReadContent(string id, long max = 32L * 1024 * 1024)
    {
        try
        {
            var (_, dataFile, _) = Find(id);
            using var input = new FileStream(dataFile, FileMode.Open, FileAccess.Read, FileShare.Read);
            byte[] magic = new byte[4];
            input.ReadExactly(magic);
            if (!magic.AsSpan().SequenceEqual(Magic))
            {
                return null;
            }

            byte[] iv = new byte[16];
            input.ReadExactly(iv);
            using var aes = Aes.Create();
            aes.Key = Key;
            aes.IV = iv;
            using var crypto = new CryptoStream(input, aes.CreateDecryptor(), CryptoStreamMode.Read);
            using var ms = new MemoryStream();
            byte[] buffer = new byte[1 << 16];
            int read;
            while (ms.Length < max && (read = crypto.Read(buffer, 0, (int)Math.Min(buffer.Length, max - ms.Length))) > 0)
            {
                ms.Write(buffer, 0, read);
            }

            return ms.ToArray();
        }
        catch
        {
            return null;
        }
    }

    /// <summary>Dossier de secours quand l'emplacement d'origine n'existe plus ou est verrouillé.</summary>
    public static string FallbackRestoreDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments), "Rempart - fichiers restaurés");

    /// <summary>
    /// Restaure le fichier à son emplacement d'origine (ou à côté si un fichier du même nom existe). Si cet emplacement est
    /// inaccessible (application désinstallée ou mise à jour, dossier protégé), le fichier est restauré dans le dossier de secours.
    /// </summary>
    public string Restore(string id)
    {
        try
        {
            return RestoreTo(id, useFallback: false);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or DirectoryNotFoundException or IOException &&
                                   ex is not InvalidDataException)
        {
            return RestoreTo(id, useFallback: true);
        }
    }

    private string RestoreTo(string id, bool useFallback)
    {
        var (item, dataFile, metaFile) = Find(id);
        string target = useFallback
            ? Path.Combine(FallbackRestoreDirectory, Path.GetFileName(item.OriginalPath))
            : item.OriginalPath;
        if (!useFallback && Engine.ScanEngine.IsStorePackagePath(target))
        {
            target = Path.Combine(FallbackRestoreDirectory, Path.GetFileName(item.OriginalPath));
        }

        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        if (File.Exists(target))
        {
            string dir = Path.GetDirectoryName(target)!;
            string name = Path.GetFileNameWithoutExtension(target);
            string ext = Path.GetExtension(target);
            target = Path.Combine(dir, $"{name} (restauré){ext}");
            int n = 2;
            while (File.Exists(target))
            {
                target = Path.Combine(dir, $"{name} (restauré {n++}){ext}");
            }
        }

        string temp = target + ".rempart-restore";
        string hash;
        using (var input = new FileStream(dataFile, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            byte[] magic = new byte[4];
            input.ReadExactly(magic);
            if (!magic.AsSpan().SequenceEqual(Magic))
            {
                throw new InvalidDataException("Fichier de quarantaine corrompu.");
            }

            byte[] iv = new byte[16];
            input.ReadExactly(iv);
            using var aes = Aes.Create();
            aes.Key = Key;
            aes.IV = iv;
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            try
            {
                using var crypto = new CryptoStream(input, aes.CreateDecryptor(), CryptoStreamMode.Read);
                using var output = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None);
                byte[] buffer = new byte[1 << 16];
                int read;
                while ((read = crypto.Read(buffer, 0, buffer.Length)) > 0)
                {
                    sha.AppendData(buffer, 0, read);
                    output.Write(buffer, 0, read);
                }
            }
            catch
            {
                TryDelete(temp);
                throw;
            }

            hash = Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();
        }

        if (item.Sha256 is not null && !string.Equals(hash, item.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            File.Delete(temp);
            throw new InvalidDataException("Empreinte incorrecte après déchiffrement : restauration annulée.");
        }

        try
        {
            File.Move(temp, target);
        }
        catch
        {
            TryDelete(temp);
            throw;
        }

        File.Delete(dataFile);
        File.Delete(metaFile);
        Changed?.Invoke();
        return target;
    }

    public void Delete(string id)
    {
        var (_, dataFile, metaFile) = Find(id);
        File.Delete(dataFile);
        File.Delete(metaFile);
        Changed?.Invoke();
    }

    public QuarantineItem? Get(string id)
    {
        try
        {
            return Find(id).Item;
        }
        catch
        {
            return null;
        }
    }

    private (QuarantineItem Item, string DataFile, string MetaFile) Find(string id)
    {
        if (string.IsNullOrWhiteSpace(id) || id.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || id.Contains(".."))
        {
            throw new ArgumentException("Identifiant de quarantaine invalide.");
        }

        string metaFile = Path.Combine(_directory, id + ".json");
        string dataFile = Path.Combine(_directory, id + ".rqf");
        if (!File.Exists(metaFile) || !File.Exists(dataFile))
        {
            throw new FileNotFoundException("Élément de quarantaine introuvable : " + id);
        }

        return (JsonFileStore.Load<QuarantineItem>(metaFile), dataFile, metaFile);
    }

    private static bool TryDelete(string path)
    {
        for (int attempt = 0; attempt < 6; attempt++)
        {
            try
            {
                File.Delete(path);
                if (!File.Exists(path))
                {
                    return true;
                }
            }
            catch (UnauthorizedAccessException)
            {
                try
                {
                    File.SetAttributes(path, FileAttributes.Normal);
                }
                catch
                {
                    // ignoré
                }
            }
            catch (IOException)
            {
                // verrouillé : nouvelle tentative
            }

            Thread.Sleep(150 * (attempt + 1));
        }

        return !File.Exists(path);
    }

    private const int MOVEFILE_DELAY_UNTIL_REBOOT = 0x4;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveFileEx(string lpExistingFileName, string? lpNewFileName, int dwFlags);
}
