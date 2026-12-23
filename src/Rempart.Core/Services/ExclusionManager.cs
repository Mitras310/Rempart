using System.Text.RegularExpressions;
using Rempart.Core.Models;
using Rempart.Core.Util;

namespace Rempart.Core.Services;

/// <summary>
/// Exclusions : fichier, dossier (jokers * ? acceptés), processus (chemin ou nom) et empreinte SHA-256.
/// Les dossiers de Rempart (données + installation) sont toujours exclus et non modifiables.
/// </summary>
public sealed class ExclusionManager
{
    private readonly string? _storePath;
    private readonly object _lock = new();
    private List<Exclusion> _items = new();
    private List<(Exclusion Item, Regex? Regex, string Normalized)> _compiled = new();
    private readonly string[] _builtInFolders;

    public event Action? Changed;

    public ExclusionManager(string? storePath)
    {
        _storePath = storePath;
        _builtInFolders = new[] { RempartPaths.DataRoot, RempartPaths.InstallDirectory }
            .Select(p => p.TrimEnd('\\'))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        if (storePath is not null)
        {
            _items = JsonFileStore.Load<List<Exclusion>>(storePath);
            _written = ReadText(storePath);
        }

        Compile();
    }

    /// <summary>Relit les exclusions sur le disque (agents : le service les a modifiées).</summary>
    public void Reload()
    {
        if (_storePath is null)
        {
            return;
        }

        lock (_lock)
        {
            _items = JsonFileStore.Load<List<Exclusion>>(_storePath);
            _written = ReadText(_storePath);
            Compile();
        }

        Changed?.Invoke();
    }

    public IReadOnlyList<Exclusion> List()
    {
        lock (_lock)
        {
            return _items.ToList();
        }
    }

    /// <summary>Éditeur d'un fichier dont la signature est valable (null : pas signé). Fourni par le service.</summary>
    public Func<string, string?>? SignerOf { get; set; }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (FileStamp Stamp, bool Same)> _contents = new();

    /// <summary>
    /// Le fichier est-il toujours celui qui a été approuvé ? Même contenu, ou mise à jour du même éditeur. Dans un dossier où seul un
    /// administrateur écrit, l'adresse suffit.
    /// </summary>
    private bool Holds(Exclusion item, string path)
    {
        if (item.Sha256 is null || Engine.ScanEngine.GetLocationTrust(path) != Engine.ScanEngine.LocationTrust.None)
        {
            return true;
        }

        if (!FileStamp.TryGet(path, out var stamp))
        {
            return false;
        }

        if (_contents.TryGetValue(item.Id, out var known) && known.Stamp == stamp)
        {
            return known.Same;
        }

        bool same = item.Sha256.Equals(ContentOf(path), StringComparison.OrdinalIgnoreCase) ||
                    item.Signer is { Length: > 0 } && item.Signer.Equals(SignerOf?.Invoke(path), StringComparison.Ordinal);
        _contents[item.Id] = (stamp, same);
        return same;
    }

    /// <summary>
    /// Un nom seul (« obs64.exe ») ne désigne personne : n'importe quel virus peut le prendre. Il ne vaut que pour un programme installé
    /// dans un dossier protégé ou signé ; pour un autre, il faut son adresse complète.
    /// </summary>
    private bool Answerable(string imagePath) =>
        SignerOf is null || Engine.ScanEngine.GetLocationTrust(imagePath) != Engine.ScanEngine.LocationTrust.None || SignerOf(imagePath) is not null;

    private static string? ContentOf(string path)
    {
        try
        {
            using var file = Native.GuardedFile.OpenRead(path, out _, 1 << 16);
            return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file)).ToLowerInvariant();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <param name="bind">Approuver le fichier tel qu'il est aujourd'hui, pas tout ce qui prendra un jour sa place.</param>
    public Exclusion Add(ExclusionType type, string value, string? note, bool bind = false)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException("Valeur d'exclusion vide.");
        }

        value = type switch
        {
            ExclusionType.Hash => value.Trim().ToLowerInvariant(),
            ExclusionType.Process when !value.Contains('\\') => value.Trim(),
            _ => Wildcard.NormalizePath(value)
        };

        if (type == ExclusionType.Hash && (value.Length != 64 || !value.All(char.IsAsciiHexDigit)))
        {
            throw new ArgumentException("Une empreinte SHA-256 comporte 64 caractères hexadécimaux.");
        }

        if (type == ExclusionType.Folder && (value.Length <= 3 || value.Equals(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase)))
        {
            throw new ArgumentException("Exclure un disque entier ou le dossier Windows est refusé (trop dangereux).");
        }

        // Fichier disparu ou illisible : contenu inconnu (« »), jamais une adresse où n'importe quoi serait approuvé d'avance.
        string? content = bind && type is ExclusionType.File or ExclusionType.Process && value.Contains('\\') && !Wildcard.HasWildcards(value) ? ContentOf(value) ?? "" : null;
        string? signer = string.IsNullOrEmpty(content) ? null : SignerOf?.Invoke(value);
        Exclusion item;
        lock (_lock)
        {
            var existing = _items.FirstOrDefault(e => e.Type == type && string.Equals(e.Value, value, StringComparison.OrdinalIgnoreCase));
            if (existing is not null)
            {
                if (existing.Sha256 is not null && content is not null)
                {
                    // Approuvé de nouveau avec son nouveau contenu.
                    (existing.Sha256, existing.Signer) = (content, signer);
                    _contents.TryRemove(existing.Id, out _);
                    Persist();
                }

                return existing;
            }

            item = new Exclusion { Type = type, Value = value, Note = note, Sha256 = content, Signer = signer };
            _items.Add(item);
            Compile();
            Persist();
        }

        Changed?.Invoke();
        return item;
    }

    public bool Remove(string id)
    {
        bool removed;
        lock (_lock)
        {
            removed = _items.RemoveAll(e => e.Id == id) > 0;
            if (removed)
            {
                Compile();
                Persist();
            }
        }

        if (removed)
        {
            Changed?.Invoke();
        }

        return removed;
    }

    public bool IsBuiltInExcluded(string path)
    {
        foreach (string folder in _builtInFolders)
        {
            if (path.StartsWith(folder, StringComparison.OrdinalIgnoreCase) &&
                (path.Length == folder.Length || path[folder.Length] == '\\'))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>« C:\Exclu\..\virus.exe » n'est pas dans le dossier exclu : l'adresse est remise droite avant d'être comparée.</summary>
    private static string Straight(string path)
    {
        if (!path.Contains(@"\.", StringComparison.Ordinal) && !path.Contains('/'))
        {
            return path;
        }

        try
        {
            return Path.GetFullPath(path);
        }
        catch
        {
            return path;
        }
    }

    public bool IsPathExcluded(string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return false;
        }

        path = Straight(path);
        if (IsBuiltInExcluded(path))
        {
            return true;
        }

        List<(Exclusion Item, Regex? Regex, string Normalized)> compiled;
        lock (_lock)
        {
            compiled = _compiled;
        }

        foreach (var (item, regex, normalized) in compiled)
        {
            switch (item.Type)
            {
                case ExclusionType.File:
                    if (regex is not null ? regex.IsMatch(path) : string.Equals(path, normalized, StringComparison.OrdinalIgnoreCase) && Holds(item, path))
                    {
                        return true;
                    }

                    break;
                case ExclusionType.Folder:
                    if (regex is not null)
                    {
                        if (regex.IsMatch(path))
                        {
                            return true;
                        }
                    }
                    else if (path.StartsWith(normalized, StringComparison.OrdinalIgnoreCase) &&
                             (path.Length == normalized.Length || path[normalized.Length] == '\\'))
                    {
                        return true;
                    }

                    break;
            }
        }

        return false;
    }

    public bool IsHashExcluded(string? sha256)
    {
        if (string.IsNullOrEmpty(sha256))
        {
            return false;
        }

        lock (_lock)
        {
            return _compiled.Any(c => c.Item.Type == ExclusionType.Hash && string.Equals(c.Normalized, sha256, StringComparison.OrdinalIgnoreCase));
        }
    }

    /// <summary>Processus de confiance : ignoré par les boucliers comportementaux.</summary>
    public bool IsProcessExcluded(string? imagePath)
    {
        if (string.IsNullOrEmpty(imagePath))
        {
            return false;
        }

        imagePath = Straight(imagePath);
        if (IsBuiltInExcluded(imagePath))
        {
            return true;
        }

        string fileName = Path.GetFileName(imagePath);
        List<(Exclusion Item, Regex? Regex, string Normalized)> compiled;
        lock (_lock)
        {
            compiled = _compiled;
        }

        foreach (var (item, regex, normalized) in compiled)
        {
            if (item.Type != ExclusionType.Process)
            {
                continue;
            }

            if (!normalized.Contains('\\'))
            {
                if ((regex is not null ? regex.IsMatch(fileName) : string.Equals(fileName, normalized, StringComparison.OrdinalIgnoreCase)) && Answerable(imagePath))
                {
                    return true;
                }
            }
            else if (regex is not null ? regex.IsMatch(imagePath) : string.Equals(imagePath, normalized, StringComparison.OrdinalIgnoreCase) && Holds(item, imagePath))
            {
                return true;
            }
        }

        // Une exclusion de dossier couvre aussi les processus lancés depuis ce dossier.
        return IsPathExcluded(imagePath);
    }

    private void Compile()
    {
        _compiled = _items.Select(e =>
        {
            Regex? regex = e.Type != ExclusionType.Hash && Wildcard.HasWildcards(e.Value) ? Wildcard.ToRegex(e.Value) : null;
            return (e, regex, e.Value);
        }).ToList();
    }

    private void Persist()
    {
        if (_storePath is null)
        {
            return;
        }

        try
        {
            JsonFileStore.Save(_storePath, _items);
            _written = ReadText(_storePath);
        }
        catch
        {
            // Lecture seule (mode console non élevé) : conservé en mémoire.
        }
    }

    /// <summary>Dernier contenu écrit (ou lu au démarrage) : toute différence vient d'un autre programme.</summary>
    private string? _written;

    private static string? ReadText(string path) => File.Exists(path) ? File.ReadAllText(path) : null;

    /// <summary>Remet le fichier d'exclusions en place si un autre programme l'a modifié. Vrai s'il a fallu le faire.</summary>
    public bool RestoreFile()
    {
        lock (_lock)
        {
            if (_storePath is null || ReadText(_storePath) == _written)
            {
                return false;
            }

            Persist();
            return true;
        }
    }
}
