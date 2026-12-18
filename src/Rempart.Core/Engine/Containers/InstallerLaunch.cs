using System.Text.RegularExpressions;

namespace Rempart.Core.Engine.Containers;

/// <summary>Programme qu'un installateur lance et fichier de données qu'il lui donne.</summary>
public sealed record CarrierLaunch(string Program, string Data);

/// <summary>Lecture des commandes de lancement écrites dans un installateur.</summary>
public static class InstallerLaunch
{
    private static readonly Regex Started = new(
        @"(?:^|[\\""\s])cmd(?:\.exe)?""?\s+/[ck]\s+""?\s*(?:cd\s[^&|]{0,260}&{1,2}\s*)?start\s+(?:""[^""]*""\s+)?(?:/\w+\s+)*(?:""(?<exe>[^""]+\.exe)""|(?<exe>[^\s""]+\.exe))\s+(?:""(?<data>[^""]+)""|(?<data>[^\s""]+))\s*""?\s*$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>Fichiers qu'un logiciel honnête ouvre couramment à la fin de son installation (notice, réglages, projet web).</summary>
    private static readonly HashSet<string> OrdinaryDocuments = new(StringComparer.OrdinalIgnoreCase)
    {
        ".txt", ".pdf", ".htm", ".html", ".chm", ".rtf", ".md", ".xml", ".json", ".ini", ".cfg", ".conf", ".config", ".yaml", ".yml", ".reg", ".inf",
        ".msi", ".lnk", ".url", ".jar", ".log", ".png", ".jpg", ".ico", ".exe"
    };

    /// <summary>L'installateur lance-t-il lui-même ce fichier de son paquet (nom entier, pas un morceau d'un autre nom) ?</summary>
    public static bool Starts(IEnumerable<ContainerCommand> commands, string fileName) =>
        fileName.Length > 4 && commands.Any(c =>
        {
            int at = c.CommandLine.IndexOf(fileName, StringComparison.OrdinalIgnoreCase);
            return at >= 0 && (at == 0 || c.CommandLine[at - 1] is '\\' or '/' or '"' or ' ' or ']');
        });

    /// <summary>
    /// « cmd /c start "" "outil.exe" "truc.cache" », quand outil et fichier sont tous deux dans le paquet et que le fichier n'est
    /// pas un document ordinaire. Sinon null.
    /// </summary>
    public static CarrierLaunch? DataCarrier(string commandLine, IReadOnlySet<string> contents)
    {
        if (commandLine.Length is < 16 or > 4096)
        {
            return null;
        }

        Match m;
        try
        {
            m = Started.Match(commandLine);
        }
        catch (RegexMatchTimeoutException)
        {
            return null;
        }

        if (!m.Success)
        {
            return null;
        }

        string program = Path.GetFileName(m.Groups["exe"].Value);
        string data = Path.GetFileName(m.Groups["data"].Value);
        return contents.Contains(program) && contents.Contains(data) && !OrdinaryDocuments.Contains(Path.GetExtension(data))
            ? new CarrierLaunch(program, data)
            : null;
    }
}
