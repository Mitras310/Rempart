using System.Text.RegularExpressions;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>
/// Fausse bibliothèque : un fichier qui porte le nom d'une bibliothèque très répandue (Python, OpenSSL, SQLite, Visual C++…) mais n'en
/// contient presque aucune fonction. Un virus la range à côté d'un vrai programme, signé et honnête, qui la charge à la place de la vraie
/// (labo du 23/12 : une « python314.dll » d'un mégaoctet, signée au nom d'un particulier). La signature n'y change rien : elle est celle
/// du faussaire.
/// <para>
/// Les minimums sont pris loin sous les vraies bibliothèques relevées sur un PC de tous les jours (moitié ou moins). Les bibliothèques de
/// Windows que des logiciels honnêtes remplacent en partie (version.dll, winmm.dll…) n'y sont pas.
/// </para>
/// </summary>
public static partial class LibraryIdentity
{
    public const string RuleId = "LIB.IMPOSTER";

    /// <summary>Alerte même signé (voir <see cref="ScanEngine.SignedScore"/>) ; quarantaine si le fichier, non signé, arrive d'Internet.</summary>
    private const int Score = 75;

    private const int MostNeighbours = 400;

    [GeneratedRegex(@"^python(?:2[67]|3\d{1,2})(?:_d|t)?\.dll$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Python();

    [GeneratedRegex(@"^(?:libcrypto-[\d_.]+(?:-x64|-arm64)?|libeay32)\.dll$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OpenSsl();

    [GeneratedRegex(@"^(?:msvcp140|msvcr1[012]0)\.dll$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex VisualC();

    [GeneratedRegex(@"^qt[56]core\.dll$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Qt();

    /// <summary>Nom de la bibliothèque et nombre de fonctions sous lequel ce n'est pas elle. Entre parenthèses, le moins vu en vrai.</summary>
    private static int Minimum(string name) => name.ToLowerInvariant() switch
    {
        "sqlite3.dll" => 120,         // (276)
        "vcruntime140.dll" => 30,     // (70)
        "libcef.dll" => 80,           // (200)
        "libglib-2.0-0.dll" => 800,   // (1 897)
        _ when Python().IsMatch(name) => 700,    // (1 629)
        _ when OpenSsl().IsMatch(name) => 1200,  // (3 592)
        _ when VisualC().IsMatch(name) => 700,   // (1 493)
        _ when Qt().IsMatch(name) => 2000,       // (5 503)
        _ => 0
    };

    /// <summary>
    /// Couche Unix de Cygwin ou de MSYS2 (celle de Git, TestDisk, DFexplore…) : pour créer un programme « à la manière d'Unix », elle écrit
    /// dans la mémoire de ce programme, comme le ferait un injecteur. C'est son métier. Reconnue à son nom intérieur et à ses 1 700 fonctions :
    /// un virus qui prendrait seulement le nom n'en profite pas.
    /// </summary>
    public static bool IsUnixLayer(PeInfo pe) => pe is { IsDll: true, IsDotNet: false, ExportCount: >= 1400 } && pe.ExportName is { } name &&
        (name.Equals("cygwin1.dll", StringComparison.OrdinalIgnoreCase) || name.Equals("msys-2.0.dll", StringComparison.OrdinalIgnoreCase));

    /// <summary>Points gardés par tous les indices d'injection réunis d'une couche Unix.</summary>
    private const int UnixLayerScore = 15;

    /// <summary>Couche Unix : ses fonctions d'injection ne comptent plus que pour un indice faible. Tout le reste est jugé comme ailleurs.</summary>
    public static void ExcuseUnixLayer(PeInfo pe, List<ThreatFinding> findings)
    {
        if (!IsUnixLayer(pe))
        {
            return;
        }

        int left = UnixLayerScore;
        foreach (var f in findings.Where(f => f.RuleId.StartsWith("INJECT.", StringComparison.Ordinal) || f.RuleId is "PE.HOLLOWING" or "PE.INJECTION")
                     .OrderByDescending(f => f.Score).ToList())
        {
            f.Score = Math.Min(f.Score, left);
            left -= f.Score;
            if (f.Score == 0)
            {
                findings.Remove(f);
            }
        }
    }

    /// <summary>L'indice, ou null. Le nom du fichier compte, et aussi celui que la bibliothèque se donne à l'intérieur.</summary>
    public static ThreatFinding? Examine(PeInfo pe, string fileName)
    {
        if (!pe.IsDll || pe.IsDotNet || pe.ParseWarning is not null && pe.ExportCount == 0)
        {
            return null;
        }

        foreach (string? name in new[] { pe.ExportName, Path.GetFileName(fileName) })
        {
            if (!string.IsNullOrEmpty(name) && Minimum(name) is > 0 and var minimum && pe.ExportCount < minimum)
            {
                return new ThreatFinding(RuleId, "Rempart:Trojan/FakeLibrary", ThreatCategory.Trojan, Score,
                    $"Fausse bibliothèque : elle porte le nom de « {name} », mais ne contient que {pe.ExportCount} fonctions au lieu de plus de {minimum}.");
            }
        }

        return null;
    }

    /// <summary>
    /// Fausse bibliothèque rangée à côté d'un programme (il la chargera à la place de la vraie), ou null. Seuls les fichiers au nom connu
    /// sont ouverts, et seul leur en-tête est lu.
    /// </summary>
    public static string? Beside(string program)
    {
        try
        {
            if (Path.GetDirectoryName(program) is not { Length: > 3 } folder)
            {
                return null;
            }

            foreach (string library in Directory.EnumerateFiles(folder, "*.dll").Take(MostNeighbours).Where(f => Minimum(Path.GetFileName(f)) > 0))
            {
                using var stream = new FileStream(library, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096);
                if (PeAnalyzer.Parse(stream, headersOnly: true) is { } pe && Examine(pe, library) is not null)
                {
                    return library;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            // dossier ou fichier illisible : la bibliothèque sera jugée par les autres boucliers
        }

        return null;
    }
}
