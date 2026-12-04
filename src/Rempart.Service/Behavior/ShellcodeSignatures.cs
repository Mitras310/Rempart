namespace Rempart.Service.Behavior;

/// <summary>
/// Reconnaissance de code d'attaque connu dans la mémoire EXÉCUTABLE SANS FICHIER d'un programme non approuvé.
/// Signatures publiques et très répandues (début de charge des générateurs d'attaque courants, et technique de recherche
/// des fonctions de Windows par empreinte). Jamais appliqué aux fichiers du disque ni aux programmes approuvés.
/// Les motifs sont stockés en texte hexadécimal : les binaires de Rempart ne contiennent pas les octets eux-mêmes.
/// </summary>
internal static class ShellcodeSignatures
{
    private static readonly byte?[] Prologue64 = Hex("FC 48 83 E4 F0 E8");
    private static readonly byte?[] Peb64 = Hex("65 48 8B ?? 60");
    private static readonly byte?[] Prologue32 = Hex("FC E8 ?? 00 00 00 60");
    private static readonly byte?[] Peb32 = Hex("64 8B ?? 30");

    private static readonly byte?[][] HashRotations =
    {
        Hex("41 C1 C9 0D"), Hex("41 C1 CA 0D"), Hex("C1 CF 0D"), Hex("C1 CA 0D"), Hex("C1 C9 0D")
    };

    /// <summary>Nom du code d'attaque reconnu, ou null.</summary>
    public static string? Find(byte[] data)
    {
        // Début de charge 64 bits : alignement de pile + appel, puis accès au bloc d'environnement du processus (PEB).
        for (int i = IndexOf(data, Prologue64, 0); i >= 0; i = IndexOf(data, Prologue64, i + 1))
        {
            if (IndexOf(data, Peb64, i, Math.Min(data.Length, i + 64)) >= 0)
            {
                return "charge d'attaque 64 bits de type Metasploit / Cobalt Strike";
            }
        }

        for (int i = IndexOf(data, Prologue32, 0); i >= 0; i = IndexOf(data, Prologue32, i + 1))
        {
            if (IndexOf(data, Peb32, i, Math.Min(data.Length, i + 32)) >= 0)
            {
                return "charge d'attaque 32 bits de type Metasploit / Cobalt Strike";
            }
        }

        // Technique générique : lecture du PEB puis empreintes des noms de fonctions (rotation de 13 bits).
        for (int i = IndexOf(data, Peb64, 0); i >= 0; i = IndexOf(data, Peb64, i + 1))
        {
            int end = Math.Min(data.Length, i + 256);
            if (HashRotations.Any(r => IndexOf(data, r, i, end) >= 0))
            {
                return "code qui retrouve les fonctions de Windows par empreinte (technique de charge d'attaque)";
            }
        }

        return null;
    }

    private static int IndexOf(byte[] data, byte?[] pattern, int start, int end = -1)
    {
        if (end < 0)
        {
            end = data.Length;
        }

        for (int i = Math.Max(0, start); i <= end - pattern.Length; i++)
        {
            int j = 0;
            while (j < pattern.Length && (pattern[j] is null || data[i + j] == pattern[j]))
            {
                j++;
            }

            if (j == pattern.Length)
            {
                return i;
            }
        }

        return -1;
    }

    internal static byte?[] Hex(string text) =>
        text.Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .Select(t => t == "??" ? (byte?)null : Convert.ToByte(t, 16)).ToArray();
}
