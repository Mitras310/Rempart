namespace Rempart.Core.Engine;

/// <summary>
/// Forme d'un nom de fichier ou de dossier : mot choisi par quelqu'un (« postinstall », « helper ») ou suite tirée au hasard
/// (« xHD7n564 », « jjkosRHCgziz »), comme les virus en fabriquent pour que chaque copie soit différente. Mesuré sur les 350
/// paires de lettres les plus courantes des noms de vrais logiciels. Un nom au hasard n'est jamais une preuve à lui seul (Windows
/// et les installateurs en créent aussi dans Temp) : il ne compte qu'avec d'autres indices.
/// </summary>
public static class NameShape
{
    /// <summary>Paires de lettres courantes (26 × 26 bits, « aa » d'abord).</summary>
    private static readonly byte[] CommonPairs = Convert.FromBase64String("f7l+fSR50Nvv0X+/d/+9/9Qk+VKdbkFEkEZ/+T5CAABwlcBBTzZHf9kf9OX78PfvT2e+BwAAEPT1+/Tb/19vvndfuY5cRBJQEW9ABCRDELAEQAAAAA==");

    private static bool IsCommon(char a, char b)
    {
        int k = (a - 'a') * 26 + (b - 'a');
        return (CommonPairs[k >> 3] & (1 << (k & 7))) != 0;
    }

    /// <summary>Nom (sans extension) de 8 à 40 lettres et chiffres qui ne ressemble à aucun mot ; une empreinte en hexadécimal n'en est pas un.</summary>
    public static bool LooksRandom(string? stem)
    {
        if (stem is null || stem.Length is < 8 or > 40 || !stem.All(char.IsAsciiLetterOrDigit) || stem.All(char.IsAsciiHexDigit))
        {
            return false;
        }

        int rare = 0, breaks = 0;
        for (int i = 0; i + 1 < stem.Length; i++)
        {
            char a = char.ToLowerInvariant(stem[i]), b = char.ToLowerInvariant(stem[i + 1]);
            if (char.IsAsciiLetter(a) && char.IsAsciiLetter(b))
            {
                rare += IsCommon(a, b) ? 0 : 1;
            }
            else if (char.IsAsciiLetter(a) != char.IsAsciiLetter(b))
            {
                breaks++;
            }
        }

        return 100 * (2 * rare + breaks) >= 55 * stem.Length;
    }

    /// <summary>Nombre de dossiers au nom tiré au hasard dans un chemin (le fichier lui-même n'est pas compté).</summary>
    public static int RandomFolders(string path)
    {
        string[] parts = path.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        return parts.SkipLast(1).Count(LooksRandom);
    }
}
