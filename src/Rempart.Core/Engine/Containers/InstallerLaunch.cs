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

    private static readonly Regex ScriptName = new(@"(?<n>[^\\/""'\s|<>]{1,120}\.(?:js|mjs|cjs|jse|vbs|vbe|ps1|bat|cmd|hta|wsf|py|pyw|a3x|lua))(?![\w.])",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>Noms des scripts cités par ces commandes (« node.exe "lanceur.js" » → lanceur.js).</summary>
    public static IEnumerable<string> ScriptsStarted(IEnumerable<ContainerCommand> commands)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var c in commands)
        {
            try
            {
                foreach (Match m in ScriptName.Matches(c.CommandLine.Length > 4096 ? c.CommandLine[..4096] : c.CommandLine))
                {
                    names.Add(m.Groups["n"].Value);
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // commande trop tortueuse : jugée par ailleurs
            }
        }

        return names.Take(64);
    }

    /// <summary>Interpréteurs qu'un logiciel peut livrer avec lui, et qui lancent un script donné en argument.</summary>
    private static readonly HashSet<string> PortableInterpreters = new(StringComparer.OrdinalIgnoreCase)
    {
        "node.exe", "python.exe", "pythonw.exe", "autoit3.exe", "autohotkey.exe", "autohotkey64.exe", "bun.exe", "deno.exe", "php.exe", "ruby.exe", "lua.exe", "luajit.exe"
    };

    private static readonly Regex ProgramName = new(@"(?<n>[^\\/""]{1,120}\.exe)""?\s+(?<rest>.+)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline, TimeSpan.FromSeconds(1));

    /// <summary>« node.exe "abc.js" » quand l'interpréteur ET le script viennent de l'installateur ; sinon null.</summary>
    public static CarrierLaunch? OwnInterpreter(string commandLine, IReadOnlySet<string> contents)
    {
        if (commandLine.Length is < 10 or > 4096)
        {
            return null;
        }

        try
        {
            var m = ProgramName.Match(commandLine);
            if (!m.Success || !PortableInterpreters.Contains(m.Groups["n"].Value) || !contents.Contains(m.Groups["n"].Value))
            {
                return null;
            }

            var script = ScriptName.Match(m.Groups["rest"].Value);
            return script.Success && contents.Contains(script.Groups["n"].Value) ? new CarrierLaunch(m.Groups["n"].Value, script.Groups["n"].Value) : null;
        }
        catch (RegexMatchTimeoutException)
        {
            return null;
        }
    }

    private static readonly Regex Interpreter = new(
        @"^""?(?:[^""]*\\)?(?:wscript|cscript|mshta|powershell|pwsh|cmd|node|python|pythonw)(?:\.exe)?""?\s", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    private static readonly Regex StartsScript = new(@"^""?[^""]{0,260}\.(?:js|jse|vbs|vbe|ps1|bat|cmd|hta|wsf)""?(?:\s|$)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>Première inscription au démarrage de Windows qui lance un script (par un interpréteur ou directement), ou null.</summary>
    public static ContainerCommand? ScriptAtStartup(IEnumerable<ContainerCommand> autoStarts)
    {
        foreach (var c in autoStarts.Take(64))
        {
            try
            {
                if (StartsScript.IsMatch(c.CommandLine) || (Interpreter.IsMatch(c.CommandLine) && ScriptName.IsMatch(c.CommandLine)))
                {
                    return c;
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // suivante
            }
        }

        return null;
    }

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
