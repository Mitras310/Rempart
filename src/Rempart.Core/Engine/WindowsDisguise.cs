using System.Diagnostics;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>
/// Programme sans signature qui se présente comme un outil de Windows (labo du 27/12, n° 55 : « cleanmgr.exe », version 10.0.26100, en réalité
/// un lanceur de virus de 40 Ko). Les vrais outils de Windows sont tous signés par Microsoft. Copiés d'une autre version de Windows, ils ne
/// sont plus reconnus ici, mais ils gardent leur marque de fabrique : le nom du fichier de mise au point, « cleanmgr.pdb » pour « cleanmgr.exe ».
/// </summary>
public static class WindowsDisguise
{
    public const string RuleId = "PE.FAKEWINDOWS";

    /// <summary>De quoi être mis en pause au lancement. La quarantaine demande un second indice.</summary>
    private const int Score = 55;

    private static readonly string[] ToolFolders =
    {
        Environment.GetFolderPath(Environment.SpecialFolder.System), Environment.GetFolderPath(Environment.SpecialFolder.SystemX86),
        Environment.GetFolderPath(Environment.SpecialFolder.Windows)
    };

    public static ThreatFinding? Examine(PeInfo pe, string path)
    {
        if (pe.IsDll || pe.IsNativeDriver || pe.ParseWarning is not null)
        {
            return null;
        }

        try
        {
            var info = FileVersionInfo.GetVersionInfo(path);
            string name = (info.OriginalFilename ?? "").Trim();
            if (name.EndsWith(".mui", StringComparison.OrdinalIgnoreCase))
            {
                name = name[..^4];
            }

            if (!name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 ||
                !ClaimsWindows(info.FileMajorPart, info.FileMinorPart, info.FileBuildPart, info.CompanyName, info.ProductName) ||
                !ToolFolders.Any(f => f.Length > 0 && File.Exists(Path.Combine(f, name))))
            {
                return null;
            }

            return IsGenuine(pe.PdbPath, name) ? null : new ThreatFinding(RuleId, "Rempart:Trojan/FakeWindowsTool", ThreatCategory.Trojan, Score,
                $"Se fait passer pour « {name} », un outil de Windows (version {info.FileMajorPart}.{info.FileMinorPart}.{info.FileBuildPart}), mais il n'est pas signé par Microsoft et n'a pas été fabriqué par lui.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null; // illisible : jugé par le reste de l'analyse
        }
    }

    /// <summary>Numéro de version de Windows lui-même (6.0 à 6.3, 10.0), ou nom de Microsoft sur le produit « Windows ».</summary>
    public static bool ClaimsWindows(int major, int minor, int build, string? company, string? product) =>
        major == 10 && minor == 0 && build >= 10240 || major == 6 && minor <= 3 && build is >= 6000 and <= 9600 ||
        company?.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) == true && product?.Contains("Windows", StringComparison.OrdinalIgnoreCase) == true;

    /// <summary>Marque de fabrique des outils de Windows : même nom (ou presque : « msdtcexe.pdb », « stordiag_unmanaged.pdb »), sans aucun dossier.</summary>
    public static bool IsGenuine(string? pdb, string name)
    {
        if (pdb is not { Length: > 4 } || pdb.AsSpan().ContainsAny('/', (char)92))
        {
            return false;
        }

        string mark = Path.GetFileNameWithoutExtension(pdb), tool = Path.GetFileNameWithoutExtension(name);
        return mark.Equals(tool, StringComparison.OrdinalIgnoreCase) ||
               tool.Length >= 4 && mark.StartsWith(tool, StringComparison.OrdinalIgnoreCase) || mark.Length >= 4 && tool.StartsWith(mark, StringComparison.OrdinalIgnoreCase);
    }
}
