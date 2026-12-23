using System.Collections.Concurrent;

namespace Rempart.Core.Util;

/// <summary>
/// Vraie date d'arrivée d'un fichier. Celle qu'il affiche se falsifie en une ligne de code : un virus déposé à l'instant se donne trois ans
/// d'âge pour ne plus passer pour un nouveau venu. Rempart retient donc quand il a vu naître chaque fichier, tant qu'il tourne.
/// </summary>
public static class Arrival
{
    private const int Capacity = 12_000;
    private static readonly ConcurrentDictionary<string, DateTime> Born = new(StringComparer.OrdinalIgnoreCase);
    private static int _trimming;

    /// <summary>Un fichier vient de naître sous ce nom.</summary>
    public static void Note(string path, DateTime? now = null)
    {
        Born[path] = now ?? DateTime.UtcNow;
        if (Born.Count > Capacity && Interlocked.Exchange(ref _trimming, 1) == 0)
        {
            foreach (var old in Born.OrderBy(b => b.Value).Take(Capacity / 4).ToList())
            {
                Born.TryRemove(old.Key, out _);
            }

            Interlocked.Exchange(ref _trimming, 0);
        }
    }

    /// <summary>Fichier renommé : il garde sa vraie date de naissance.</summary>
    public static void Renamed(string from, string to)
    {
        if (Born.TryRemove(from, out var born))
        {
            Born[to] = born;
        }
    }

    /// <summary>Date d'arrivée : celle que le fichier affiche, ou celle que Rempart a vue si elle est plus récente.</summary>
    public static DateTime Utc(string path)
    {
        var shown = File.GetCreationTimeUtc(path);
        return Born.TryGetValue(path, out var born) && born > shown ? born : shown;
    }

    /// <summary>Date affichée antérieure d'au moins deux jours à la naissance vue par Rempart (copie qui garde sa date, ou falsification).</summary>
    public static bool ClaimsToBeOlder(string path) =>
        Born.TryGetValue(path, out var born) && File.Exists(path) && born - File.GetCreationTimeUtc(path) > TimeSpan.FromDays(2);
}
