using System.Buffers.Binary;
using System.Globalization;

namespace Rempart.Core.Engine;

/// <summary>Empreinte SHA-256 compacte (32 octets) utilisée comme clé de dictionnaire.</summary>
public readonly record struct Hash256(ulong A, ulong B, ulong C, ulong D)
{
    public static bool TryParse(ReadOnlySpan<char> hex, out Hash256 hash)
    {
        hash = default;
        if (hex.Length != 64)
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[32];
        for (int i = 0; i < 32; i++)
        {
            if (!byte.TryParse(hex.Slice(i * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out bytes[i]))
            {
                return false;
            }
        }

        hash = FromBytes(bytes);
        return true;
    }

    public static Hash256 FromBytes(ReadOnlySpan<byte> bytes) => new(
        BinaryPrimitives.ReadUInt64BigEndian(bytes),
        BinaryPrimitives.ReadUInt64BigEndian(bytes[8..]),
        BinaryPrimitives.ReadUInt64BigEndian(bytes[16..]),
        BinaryPrimitives.ReadUInt64BigEndian(bytes[24..]));
}

/// <summary>
/// Base locale d'empreintes de fichiers malveillants connus. Alimentée hors-ligne : dépose des listes SHA-256
/// (une par ligne, éventuellement « empreinte;nom ») ou des exports CSV dans C:\ProgramData\Rempart\Signatures.
/// </summary>
public sealed class SignatureDatabase
{
    private readonly Dictionary<Hash256, int> _hashes = new();
    private readonly List<string> _names = new();
    private readonly Dictionary<string, int> _nameIndex = new(StringComparer.Ordinal);
    private readonly object _lock = new();

    public int Count
    {
        get
        {
            lock (_lock)
            {
                return _hashes.Count;
            }
        }
    }

    public SignatureDatabase()
    {
        // EICAR (fichier de test standard de 68 octets)
        Add("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "Rempart:Test/EICAR");
    }

    public bool Add(string sha256, string name)
    {
        if (!Hash256.TryParse(sha256.Trim(), out var hash))
        {
            return false;
        }

        lock (_lock)
        {
            if (!_nameIndex.TryGetValue(name, out int index))
            {
                index = _names.Count;
                _names.Add(name);
                _nameIndex[name] = index;
            }

            _hashes[hash] = index;
        }

        return true;
    }

    public bool TryLookup(string? sha256, out string name)
    {
        name = "";
        if (sha256 is null || !Hash256.TryParse(sha256, out var hash))
        {
            return false;
        }

        lock (_lock)
        {
            if (_hashes.TryGetValue(hash, out int index))
            {
                name = _names[index];
                return true;
            }
        }

        return false;
    }

    /// <summary>Charge tous les fichiers *.txt / *.csv / *.tsv du dossier. Retourne le nombre d'empreintes ajoutées.</summary>
    public int LoadDirectory(string directory, Action<string>? log = null)
    {
        if (!Directory.Exists(directory))
        {
            return 0;
        }

        int added = 0;
        foreach (string file in Directory.EnumerateFiles(directory)
                     .Where(f => f.EndsWith(".txt", StringComparison.OrdinalIgnoreCase) ||
                                 f.EndsWith(".csv", StringComparison.OrdinalIgnoreCase) ||
                                 f.EndsWith(".tsv", StringComparison.OrdinalIgnoreCase)))
        {
            int fileAdded = 0;
            try
            {
                foreach (string rawLine in File.ReadLines(file))
                {
                    string line = rawLine.Trim();
                    if (line.Length < 64 || line.StartsWith('#'))
                    {
                        continue;
                    }

                    string? hash = null;
                    string? family = null;
                    var tokens = line.Split(new[] { ',', ';', '\t', ' ', '|' }, StringSplitOptions.RemoveEmptyEntries);
                    foreach (string token in tokens)
                    {
                        string t = token.Trim().Trim('"');
                        if (hash is null && t.Length == 64 && IsHex(t))
                        {
                            hash = t;
                        }
                    }

                    if (hash is null)
                    {
                        continue;
                    }

                    // Format simple « empreinte;nom » ou « empreinte nom »
                    if (tokens.Length == 2)
                    {
                        family = tokens[1].Trim().Trim('"');
                    }
                    else if (tokens.Length > 8)
                    {
                        // Export CSV MalwareBazaar : la colonne 9 (index 8) est la famille
                        string candidate = tokens[8].Trim().Trim('"');
                        if (candidate.Length is > 1 and < 64 && !candidate.Equals("n/a", StringComparison.OrdinalIgnoreCase))
                        {
                            family = candidate;
                        }
                    }

                    string name = string.IsNullOrWhiteSpace(family) ? "Rempart:Hash/Known.Malware" : "Rempart:Hash/" + SanitizeName(family);
                    if (Add(hash, name))
                    {
                        fileAdded++;
                    }
                }

                added += fileAdded;
                if (fileAdded > 0)
                {
                    log?.Invoke($"Signatures chargées depuis {Path.GetFileName(file)} : {fileAdded}");
                }
            }
            catch (Exception ex)
            {
                log?.Invoke($"Fichier de signatures ignoré ({file}) : {ex.Message}");
            }
        }

        return added;
    }

    private static bool IsHex(string s)
    {
        foreach (char c in s)
        {
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }

    private static string SanitizeName(string s)
    {
        var chars = s.Where(c => char.IsLetterOrDigit(c) || c is '.' or '-' or '_').Take(48).ToArray();
        return chars.Length == 0 ? "Known.Malware" : new string(chars);
    }
}
