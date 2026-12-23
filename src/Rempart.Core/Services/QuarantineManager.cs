using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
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
    private const string WaitingExtension = ".attente";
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
        try
        {
            foreach (string waiting in Directory.EnumerateFiles(_directory, "*" + WaitingExtension))
            {
                try
                {
                    File.Delete(waiting);
                }
                catch
                {
                    // encore utilisé : au prochain démarrage
                }
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            // dossier réservé au service : l'outil lancé sans droits ne le lit pas, le service s'en charge
        }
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

    /// <summary>Secret propre à ce PC et à cet usage, tiré de la clé de la quarantaine (que seul le service lit).</summary>
    public byte[] Derive(string purpose) => HMACSHA256.HashData(Key, System.Text.Encoding.UTF8.GetBytes(purpose));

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

    public QuarantineItem Quarantine(string path, string threatName, ThreatCategory category, int score, string source, string? sha256, bool loneRule = false)
    {
        var fi = new FileInfo(path);
        if (!fi.Exists && !GuardedFile.Present(path))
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

        string id = DateTime.UtcNow.ToString("yyyyMMddHHmmss") + "-" + Guid.NewGuid().ToString("N")[..8];
        string dataFile = Path.Combine(_directory, id + ".rqf");
        string tempFile = dataFile + ".tmp";
        bool removed;

        string computedHash;
        long size;
        using var original = GuardedFile.OpenExisting(fi.FullName, out bool removable);
        string? real = GuardedFile.FinalPath(original);
        bool diverted = GuardedFile.IsDiverted(fi.FullName, real);
        if (diverted && sha256 is null)
        {
            throw new UnauthorizedAccessException($"Le dossier a été détourné vers « {real} » : Rempart n'y touche pas.");
        }

        using (var input = new FileStream(original, FileAccess.Read, 1 << 16))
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
            size = input.Length;
            output.Dispose();

            // Détourné, et ce n'est pas le fichier jugé : un autre fichier a été mis à sa place pour le faire supprimer.
            if (diverted && !computedHash.Equals(sha256, StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(tempFile);
                throw new UnauthorizedAccessException($"Le dossier a été détourné vers « {real} » : Rempart n'y touche pas.");
            }

            File.Move(tempFile, dataFile);
            // Le fichier supprimé est celui qui vient d'être lu, quoi que devienne son dossier entre-temps.
            // En cours d'utilisation, il quitte quand même son emplacement tout de suite, et disparaît au prochain démarrage de Rempart.
            removed = removable && (GuardedFile.Remove(original) || GuardedFile.MoveTo(original, Path.Combine(_directory, id + WaitingExtension)));
        }

        var item = new QuarantineItem
        {
            Id = id,
            OriginalPath = fi.FullName,
            Sha256 = computedHash,
            Size = size,
            ThreatName = threatName,
            Category = category,
            Score = score,
            Source = source,
            QuarantinedUtc = DateTime.UtcNow,
            LoneRule = loneRule
        };

        if (!removed && !TryDelete(fi.FullName, real))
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
    /// Contenu déchiffré d'un fichier en quarantaine, lu au fur et à mesure (jamais écrit sur le disque, jamais entier en
    /// mémoire) : c'est là que Dendra prélève ses fragments. Null si l'élément est absent ou illisible.
    /// </summary>
    public Stream? OpenContent(string id)
    {
        FileStream? input = null;
        try
        {
            var (_, dataFile, _) = Find(id);
            input = new FileStream(dataFile, FileMode.Open, FileAccess.Read, FileShare.Read);
            byte[] magic = new byte[4];
            input.ReadExactly(magic);
            if (magic.AsSpan().SequenceEqual(Magic))
            {
                byte[] iv = new byte[16];
                input.ReadExactly(iv);
                using var aes = Aes.Create();
                aes.Key = Key;
                aes.IV = iv;
                return new CryptoStream(input, aes.CreateDecryptor(), CryptoStreamMode.Read);
            }
        }
        catch
        {
            // élément retiré ou abîmé
        }

        input?.Dispose();
        return null;
    }

    /// <summary>Dossier de secours quand l'emplacement d'origine n'existe plus ou est verrouillé.</summary>
    public static string FallbackRestoreDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments), "Rempart - fichiers restaurés");

    /// <summary>Dossier de secours de cette quarantaine (changé par les essais seulement).</summary>
    public string RestoreFallback { get; init; } = FallbackRestoreDirectory;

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
            ? Path.Combine(RestoreFallback, Path.GetFileName(item.OriginalPath))
            : item.OriginalPath;
        if (!useFallback && Engine.ScanEngine.IsStorePackagePath(target))
        {
            target = Path.Combine(RestoreFallback, Path.GetFileName(item.OriginalPath));
        }

        // Une redirection posée après coup ferait écrire Rempart dans un dossier de Windows : le fichier créé est vérifié avant d'être rempli.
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

        string hash;
        using var created = GuardedFile.CreateNew(target);
        string? real = GuardedFile.FinalPath(created);
        if (GuardedFile.IsDiverted(target, real))
        {
            GuardedFile.Remove(created);
            throw new UnauthorizedAccessException($"Le dossier a été détourné vers « {real} » : rien n'y est restauré.");
        }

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
                using var output = new FileStream(new SafeFileHandle(created.DangerousGetHandle(), ownsHandle: false), FileAccess.Write, 1 << 16);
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
                GuardedFile.Remove(created);
                throw;
            }

            hash = Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();
        }

        if (item.Sha256 is not null && !string.Equals(hash, item.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            GuardedFile.Remove(created);
            throw new InvalidDataException("Empreinte incorrecte après déchiffrement : restauration annulée.");
        }

        created.Dispose();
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

    /// <summary>Nouvelles tentatives sur un fichier verrouillé, tant que son adresse mène toujours au même endroit.</summary>
    private static bool TryDelete(string path, string? real)
    {
        for (int attempt = 0; attempt < 6; attempt++)
        {
            try
            {
                using var handle = GuardedFile.OpenExisting(path, out bool removable);
                if (!string.Equals(GuardedFile.FinalPath(handle), real, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                if (removable && GuardedFile.Remove(handle))
                {
                    return true;
                }
            }
            catch (FileNotFoundException)
            {
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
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
