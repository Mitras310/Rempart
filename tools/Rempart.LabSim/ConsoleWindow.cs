using System.Runtime.InteropServices;

namespace Rempart.LabSim;

/// <summary>
/// Réglage de la fenêtre noire. Par défaut, un simple clic y commence une « Sélection » et fige le programme jusqu'à l'appui sur
/// Échap : le 18/12, un téléchargement est ainsi resté bloqué à 22 fichiers sur 60. Le collage (clic droit ou Ctrl+V) reste permis.
/// </summary>
internal static class ConsoleWindow
{
    private const uint QuickEdit = 0x40, ExtendedFlags = 0x80;

    public static void IgnoreClicks()
    {
        try
        {
            IntPtr input = GetStdHandle(-10);
            if (GetConsoleMode(input, out uint mode))
            {
                SetConsoleMode(input, (mode & ~QuickEdit) | ExtendedFlags);
            }
        }
        catch (EntryPointNotFoundException)
        {
            // pas de console : rien à régler
        }
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetStdHandle(int which);

    [DllImport("kernel32.dll")]
    private static extern bool GetConsoleMode(IntPtr handle, out uint mode);

    [DllImport("kernel32.dll")]
    private static extern bool SetConsoleMode(IntPtr handle, uint mode);
}
