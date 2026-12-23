namespace Rempart.Core.Engine;

/// <summary>
/// Programmes gonflés : un virus de 2 Mo suivi de 700 Mo de vide dépasse la taille que les antivirus acceptent d'étudier (voleurs de mots de
/// passe vendus en ligne depuis 2022). Le vide se compresse : l'archive envoyée à la victime reste minuscule.
/// </summary>
public static class PaddedProgram
{
    /// <summary>En dessous, le fichier est étudié en entier de toute façon.</summary>
    public const long From = 40L * 1024 * 1024;

    private const int Probe = 4096;
    private const int MaxProbes = 384;

    /// <summary>Taille utile : ce qui reste quand on retire, à la fin, le vide ou le même bloc répété. Sondages seulement (rapide).</summary>
    public static long UsefulLength(Stream file)
    {
        long length = file.Length;
        if (length < From)
        {
            return length;
        }

        long step = Math.Max(1 << 20, length / MaxProbes);
        byte[] current = new byte[Probe], previous = new byte[Probe];
        bool compared = false;
        for (long at = length - Probe; at > 0; at -= step)
        {
            file.Position = at & ~4095L;
            if (file.ReadAtLeast(current, Probe, throwOnEndOfStream: false) == 0)
            {
                return length;
            }

            bool filler = Entropy.Compute(current) < 1.5 || compared && current.AsSpan().SequenceEqual(previous);
            if (!filler && !compared)
            {
                // Le bloc répété se reconnaît au sondage suivant : un premier bloc « plein » ne prouve encore rien.
                (current, previous) = (previous, current);
                compared = true;
                continue;
            }

            if (!filler)
            {
                return Math.Min(length, at + 2 * step);
            }

            (current, previous) = (previous, current);
            compared = true;
        }

        return Math.Min(length, step);
    }

    /// <summary>L'essentiel du fichier n'est-il que du remplissage ?</summary>
    public static bool IsBloated(long length, long useful) => length >= From && useful < length / 3;
}
