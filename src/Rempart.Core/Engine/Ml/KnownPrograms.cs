using System.Buffers.Binary;
using System.Collections.Concurrent;

namespace Rempart.Core.Engine.Ml;

/// <summary>
/// Programmes officiels, reconnus à leur empreinte exacte. Le modèle de détection se méfie des programmes sans signature à
/// l'allure inhabituelle (tout petits outils, programmes Python emballés) : pour ces fichiers-là, son avis est laissé de côté.
/// Rien d'autre ne change : signatures de virus, règles, mémoire immunitaire et surveillance du comportement s'appliquent
/// toujours. Un seul octet changé, et le modèle juge de nouveau.
///
/// Deux sources : la liste livrée (catalogues publics, faite par scripts/programmes-officiels.py, sans les outils que les pirates
/// détournent) et les programmes trouvés DANS une archive ou un installateur de cette liste : une fois extraits, ils portent
/// leur propre empreinte, qu'aucun catalogue ne publie.
/// </summary>
public static class KnownPrograms
{
    private const string Resource = "Rempart.Brain.Officials";

    /// <summary>Plafond des programmes appris dans les archives officielles.</summary>
    public const int MaxLearned = 50_000;

    private static readonly string[] Others =
    [
        "2e67d5e7d96aec62a9dda4c0259167a44908af863c2b3af2a019723205abba9e", // winget-pkgs, InstallerSha256
        "75e06ac5b7c1adb01ab994633466685e3dcef31d635eba1734fe16c7893ffe12", // Scoop, dépôt Extras
        "44c35d3c90744584a6cccfd62bbc3bb07bc921007b71dc0df936ebaa729309cd", // version publiée sur GitHub, empreinte donnée par GitHub
    ];

    private static readonly UInt128[] Published = LoadPublished();
    private static readonly ConcurrentDictionary<UInt128, byte> Learned = new();
    private static readonly object FileGate = new();
    private static int _dirty;
    private static DateTime _fileUtc;

    /// <summary>Empreintes livrées avec Rempart.</summary>
    public static int PublishedCount => Published.Length;

    /// <summary>Programmes appris dans des archives officielles.</summary>
    public static int LearnedCount => Learned.Count;

    public static bool IsDirty => Volatile.Read(ref _dirty) != 0;

    /// <summary>Ce fichier est-il, à l'octet près, un programme officiel connu ?</summary>
    public static bool IsOfficial(string? sha256) =>
        TryKey(sha256, out var key) && (Array.BinarySearch(Published, key) >= 0 || Learned.ContainsKey(key));

    /// <summary>Retient un programme trouvé dans une archive officielle (vrai s'il est nouveau).</summary>
    public static bool Learn(string? sha256)
    {
        if (!TryKey(sha256, out var key) || Learned.Count >= MaxLearned || Array.BinarySearch(Published, key) >= 0 || !Learned.TryAdd(key, 0))
        {
            return false;
        }

        Volatile.Write(ref _dirty, 1);
        return true;
    }

    /// <summary>Oublie ce qui a été appris (auto-tests).</summary>
    public static void ForgetLearned()
    {
        Learned.Clear();
        Volatile.Write(ref _dirty, 0);
    }

    /// <summary>
    /// Enregistre les programmes appris : 16 octets par empreinte. Seul le service écrit ce fichier, dans un dossier que seuls
    /// Windows et les administrateurs peuvent modifier.
    /// </summary>
    public static void Save(string path)
    {
        lock (FileGate)
        {
            Volatile.Write(ref _dirty, 0);
            var keys = Learned.Keys.ToArray();
            byte[] data = new byte[keys.Length * 16];
            for (int i = 0; i < keys.Length; i++)
            {
                BinaryPrimitives.WriteUInt128BigEndian(data.AsSpan(i * 16), keys[i]);
            }

            string temp = path + ".tmp";
            File.WriteAllBytes(temp, data);
            File.Move(temp, path, overwrite: true);
            _fileUtc = File.GetLastWriteTimeUtc(path);
        }
    }

    /// <summary>Relit les programmes appris si le fichier a changé (service au démarrage, sentinelles de temps en temps).</summary>
    public static void Refresh(string path)
    {
        lock (FileGate)
        {
            try
            {
                var info = new FileInfo(path);
                if (!info.Exists || info.LastWriteTimeUtc == _fileUtc || info.Length > MaxLearned * 16L)
                {
                    return;
                }

                byte[] data = File.ReadAllBytes(path);
                for (int i = 0; i + 16 <= data.Length; i += 16)
                {
                    Learned.TryAdd(BinaryPrimitives.ReadUInt128BigEndian(data.AsSpan(i)), 0);
                }

                _fileUtc = info.LastWriteTimeUtc;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // illisible cette fois : le modèle juge ces programmes comme des inconnus
            }
        }
    }

    private static bool TryKey(string? sha256, out UInt128 key)
    {
        key = default;
        if (sha256 is not { Length: 64 })
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[32];
        if (Convert.FromHexString(sha256, bytes, out _, out int written) != System.Buffers.OperationStatus.Done || written != 32)
        {
            return false;
        }

        key = BinaryPrimitives.ReadUInt128BigEndian(bytes);
        return true;
    }

    private static UInt128[] LoadPublished()
    {
        var keys = new HashSet<UInt128>();
        foreach (string sha in Others)
        {
            if (TryKey(sha, out var key))
            {
                keys.Add(key);
            }
        }

        using Stream? stream = typeof(KnownPrograms).Assembly.GetManifestResourceStream(Resource);
        if (stream is not null)
        {
            byte[] data = new byte[stream.Length];
            stream.ReadExactly(data);
            for (int i = 0; i + 16 <= data.Length; i += 16)
            {
                keys.Add(BinaryPrimitives.ReadUInt128BigEndian(data.AsSpan(i)));
            }
        }

        var sorted = keys.ToArray();
        Array.Sort(sorted);
        return sorted;
    }
}
