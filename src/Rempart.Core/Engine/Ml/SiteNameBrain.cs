using System.IO.Compression;
using System.Numerics;

namespace Rempart.Core.Engine.Ml;

/// <summary>
/// Nom de site choisi par quelqu'un, ou fabriqué par un virus qui cherche son serveur ? Petit modèle appris hors ligne sur la base
/// UMUDGA de l'université de Murcie (licence MIT) : les noms fabriqués par 50 familles de virus et un million de vrais sites.
/// <para>
/// Mesuré sur des familles JAMAIS vues à l'entraînement : 62 % des noms reconnus, 0,5 % des vrais sites signalés à tort, contre
/// 50 % et 2,3 % pour la règle qu'il remplace (<see cref="NameShape"/>). Les noms faits de vrais mots collés lui échappent encore.
/// Le calcul se fait sur ce PC : aucun nom n'est envoyé ni enregistré. Un nom seul ne prouve rien, il en faut plusieurs.
/// </para>
/// </summary>
public static class SiteNameBrain
{
    /// <summary>Au-dessus : nom fabriqué. Réglé pour qu'un vrai site sur deux cents au plus soit signalé à tort.</summary>
    public const double Threshold = 0.905;

    private const int Letters = 38; // début et fin du nom, a à z, 0 à 9, tiret
    private const int Shortest = 6;
    private const int Longest = 63;

    private static readonly Lazy<(byte[] Rarity, EmberModel Trees)?> Brain = new(Load);

    public static bool IsLoaded => Brain.Value is not null;

    private static (byte[], EmberModel)? Load()
    {
        var assembly = typeof(SiteNameBrain).Assembly;
        using var table = assembly.GetManifestResourceStream("Rempart.SiteNames.Rarity");
        using var model = assembly.GetManifestResourceStream("Rempart.SiteNames.Model");
        if (table is null || model is null)
        {
            return null;
        }

        var rarity = new byte[Letters * Letters * Letters];
        table.ReadExactly(rarity);
        using var gzip = new GZipStream(model, CompressionMode.Decompress);
        using var reader = new StreamReader(gzip);
        return (rarity, EmberModel.Parse(reader.ReadToEnd()));
    }

    /// <summary>Un seul morceau du nom, sans point (« exemple » pour exemple.fr).</summary>
    public static bool LooksGenerated(string label) => IsLoaded ? Score(label) > Threshold : NameShape.LooksRandom(label);

    /// <summary>Entre 0 (choisi par quelqu'un) et 1 (fabriqué). 0 si le nom est trop court ou écrit avec d'autres caractères.</summary>
    public static double Score(string label)
    {
        if (Brain.Value is not var (rarity, trees) || label.Length is < Shortest or > Longest || label.StartsWith("xn--", StringComparison.OrdinalIgnoreCase))
        {
            return 0;
        }

        int n = label.Length;
        Span<int> codes = stackalloc int[n + 2];
        codes[0] = codes[n + 1] = 0;
        ulong present = 0;
        int letters = 0, vowels = 0, digits = 0, hex = 0, rareLetters = 0, dashes = 0, changes = 0, run = 0, longestRun = 0;
        for (int i = 0; i < n; i++)
        {
            char c = char.ToLowerInvariant(label[i]);
            int code = c is >= 'a' and <= 'z' ? c - 'a' + 1 : c is >= '0' and <= '9' ? c - '0' + 27 : c == '-' ? 37 : -1;
            if (code < 0)
            {
                return 0;
            }

            codes[i + 1] = code;
            present |= 1UL << code;
            bool letter = code <= 26, digit = code is > 26 and < 37, vowel = c is 'a' or 'e' or 'i' or 'o' or 'u' or 'y';
            letters += letter ? 1 : 0;
            digits += digit ? 1 : 0;
            vowels += vowel ? 1 : 0;
            dashes += code == 37 ? 1 : 0;
            hex += digit || c is >= 'a' and <= 'f' ? 1 : 0;
            rareLetters += c is 'j' or 'q' or 'x' or 'z' or 'w' or 'k' or 'v' ? 1 : 0;
            changes += i > 0 && digit != codes[i] is > 26 and < 37 ? 1 : 0;
            run = letter && !vowel ? run + 1 : 0;
            longestRun = Math.Max(longestRun, run);
        }

        // Rareté de chaque suite de trois caractères chez les vrais sites, de la plus surprenante à la plus courante.
        Span<int> rare = stackalloc int[n];
        long total = 0, squares = 0;
        for (int i = 0; i < n; i++)
        {
            int r = rarity[(codes[i] * Letters + codes[i + 1]) * Letters + codes[i + 2]];
            rare[i] = r;
            total += r;
            squares += r * r;
        }

        rare.Sort((x, y) => y.CompareTo(x));
        int half = Math.Max(1, n / 2), three = Math.Min(3, n);
        long topHalf = 0, topThree = 0;
        for (int i = 0; i < half; i++)
        {
            topHalf += rare[i];
            topThree += i < three ? rare[i] : 0;
        }

        double count = n;
        ReadOnlySpan<float> features =
        [
            n, (float)(total / count), rare[0], (float)(topThree / (double)three), (float)(topHalf / (double)half),
            (float)((n * squares - total * total) / (double)(n * n)), total, (float)(BitOperations.PopCount(present) / count), (float)(digits / count),
            digits, changes, (float)(vowels / (double)Math.Max(1, letters)), longestRun, dashes, (float)(hex / count), (float)(rareLetters / count)
        ];
        return trees.Predict(features);
    }
}
