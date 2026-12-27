using Rempart.Core.Engine;
using Rempart.Service.Native;

namespace Rempart.Service.Behavior;

/// <summary>
/// « Ferme-toi » : l'outil de Git pour Windows (getprocaddr64.exe) ferme un programme lancé depuis Git Bash en y démarrant ExitProcess
/// ou CtrlRoutine, deux fonctions de Windows. Vu de loin, le geste ressemble à une injection ; l'adresse exacte de départ fait la
/// différence. L'outil n'est reconnu que dans un dossier où seul un administrateur peut écrire.
/// </summary>
internal static class CloseRequest
{
    private static readonly string[] Tools = { "getprocaddr64.exe", "getprocaddr32.exe" };
    private static readonly string[] Libraries = { "kernel32.dll", "kernelbase.dll" };
    private static readonly string[] Exits = { "ExitProcess", "CtrlRoutine" };

    public static bool IsGitCloser(string image) =>
        Tools.Contains(Path.GetFileName(image), StringComparer.OrdinalIgnoreCase) &&
        image.EndsWith(@"\usr\libexec\" + Path.GetFileName(image), StringComparison.OrdinalIgnoreCase) &&
        ScanEngine.GetLocationTrust(image) != ScanEngine.LocationTrust.None;

    /// <summary>Cette adresse est-elle exactement le début d'une de ces deux fonctions, dans la bibliothèque de Windows ?</summary>
    public static bool StartsAtExit(int pid, ulong start)
    {
        if (MemoryInspector.ModuleAt(pid, start) is not { } module || !Libraries.Contains(Path.GetFileName(module.Path), StringComparer.OrdinalIgnoreCase))
        {
            return false;
        }

        string folder = Path.GetDirectoryName(module.Path) ?? "";
        return (folder.Equals(Environment.SystemDirectory, StringComparison.OrdinalIgnoreCase) ||
                folder.Equals(Environment.GetFolderPath(Environment.SpecialFolder.SystemX86), StringComparison.OrdinalIgnoreCase)) &&
               Exits.Any(name => PeExports.AddressOf(module.Path, name) is { } rva && module.Base + rva == start);
    }
}
