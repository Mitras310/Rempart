using System.Net;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>
/// Petits fichiers de réglage que Windows ouvre d'un double-clic, et que les courriels piégés de 2024-2026 utilisent à la place d'un
/// programme : raccourci Internet, bibliothèque ou recherche qui montre les fichiers d'un autre ordinateur, thème ou icône qui livre le mot
/// de passe Windows au passage, tableau qui exécute une commande, Windows Sandbox. Ils sont lus, jamais ouverts, et aucun serveur n'est contacté.
/// </summary>
public static partial class LureFile
{
    public const int MaxBytes = 512 * 1024;

    private static readonly HashSet<string> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        ".url", ".library-ms", ".searchconnector-ms", ".scf", ".theme", ".iqy", ".slk", ".rdp", ".wsb", ".appinstaller", ".application", ".settingcontent-ms"
    };

    public static bool Handles(string extension) => Known.Contains(extension);

    /// <param name="command">Commande que ce fichier ferait lancer : elle est jugée ensuite comme toutes les autres.</param>
    public static List<ThreatFinding> Examine(string text, string extension, out string? command)
    {
        command = null;
        var findings = new List<ThreatFinding>();
        void Add(string id, string name, int score, string what)
        {
            if (score > 0)
            {
                findings.Add(new ThreatFinding("LURE." + id, "Rempart:Trojan/Lure." + name, ThreatCategory.Trojan, score, what));
            }
        }

        switch (extension.ToLowerInvariant())
        {
            case ".url":
            {
                string target = Value(text, "URL"), folder = Value(text, "WorkingDirectory"), icon = Value(text, "IconFile");
                string local = Unwrap(target);
                if (Host(folder) is { } place && Distance(folder, place) is var far && far != Far.Near)
                {
                    // Le programme lancé est celui de Windows, mais il va chercher ses compagnons chez le pirate.
                    Add("WORKDIR", "WorkingFolder", far == Far.Strange ? 90 : 70, $"Ce raccourci fait travailler un programme de Windows dans un dossier de l'ordinateur distant « {place} » : il y prendra ses pièces.");
                }

                if (Host(local) is { } host && Distance(local, host) is var away && away != Far.Near)
                {
                    bool program = FileTypeDetector.ExecutableExtensions.Contains(Extension(local)) || Extension(local) is ".url" or ".zip" or ".jar" or ".cpl";
                    Add("REMOTE", "RemoteLink", program ? 85 : away == Far.Strange ? 75 : 45, $"Ce raccourci Internet ouvre un fichier rangé sur l'ordinateur distant « {host} », comme s'il était sur ce PC.");
                }

                Icon(icon);
                break;
            }

            case ".scf":
            case ".theme":
                foreach (string line in text.Split('\n').Where(l => l.Contains('=')))
                {
                    Icon(line[(line.IndexOf('=') + 1)..].Trim());
                }

                break;

            case ".library-ms":
            case ".searchconnector-ms":
                foreach (string place in XmlTexts(text, "url").Concat(XmlTexts(text, "simpleLocation")))
                {
                    if (Host(place) is { } host && Distance(place, host) is var far && far != Far.Near)
                    {
                        Add("LIBRARY", "RemoteFolder", far == Far.Strange ? 85 : 60, $"Ce fichier montre dans l'Explorateur un dossier de l'ordinateur distant « {host} », comme si ses fichiers étaient les vôtres.");
                        break;
                    }
                }

                break;

            case ".iqy":
                if (Site().Match(text) is { Success: true } site)
                {
                    Add("QUERY", "WebQuery", CommandLineAnalyzer.IsPublicAddress(site.Groups[1].Value) ? 80 : 45, $"Ce fichier fait remplir un tableau Excel par le site « {site.Groups[1].Value} », qui peut y glisser une commande.");
                }

                break;

            case ".slk":
                if (text.StartsWith("ID;", StringComparison.Ordinal) && SheetCommand().IsMatch(text))
                {
                    Add("SHEET", "SheetCommand", 85, "Ce tableau d'un vieux format exécute une commande à l'ouverture.");
                }

                break;

            case ".rdp":
                // À la simple lecture du disque, une note : la question est posée quand le fichier s'ouvre depuis les téléchargements.
                if (ToolAbuse.DesktopTrap(text) is { } trap)
                {
                    Add("DESKTOP", "RemoteDesktop", Math.Min(45, trap.Score), trap.Description);
                }

                break;

            case ".wsb":
                command = XmlTexts(text, "Command").FirstOrDefault();
                if (command is not null)
                {
                    Add("SANDBOX", "Sandbox", 40, "Ce fichier démarre Windows Sandbox et y lance une commande : ce qui s'y passe échappe à l'antivirus.");
                }

                break;

            case ".settingcontent-ms":
                command = XmlTexts(text, "DeepLink").FirstOrDefault();
                if (command is not null && CommandLineAnalyzer.IsScriptHostOrLolBin(FirstWord(command)))
                {
                    Add("SETTING", "SettingCommand", 85, "Ce faux réglage de Windows lance un terminal au lieu d'ouvrir une page des Paramètres.");
                }

                break;

            case ".appinstaller":
            case ".application":
                if (Site().Matches(text).Select(m => m.Groups[1].Value).FirstOrDefault(CommandLineAnalyzer.IsPublicAddress) is { } address)
                {
                    Add("INSTALLER", "RemoteInstaller", 75, $"Ce fichier installe un programme pris sur une adresse sans nom ({address}).");
                }

                break;
        }

        return findings;

        // Une image cherchée sur un autre ordinateur : Windows s'y présente avec le nom et l'empreinte du mot de passe de l'utilisateur.
        void Icon(string path)
        {
            if (Host(path) is { } host && Distance(path, host) is var far && far != Far.Near && !findings.Any(f => f.RuleId == "LURE.ICON"))
            {
                Add("ICON", "RemoteIcon", far == Far.Strange ? 75 : 50, $"Ce fichier va chercher une image sur l'ordinateur distant « {host} » : Windows lui livre l'empreinte de votre mot de passe rien qu'en l'affichant.");
            }
        }
    }

    /// <summary>Réseau d'entreprise auquel ce PC appartient (« » : aucun) : ses serveurs portent son nom.</summary>
    private static readonly string Company = CompanyName();

    private static string CompanyName()
    {
        try
        {
            string name = System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties().DomainName;
            return name.Contains('.') ? name : "";
        }
        catch (System.Net.NetworkInformation.NetworkInformationException)
        {
            return "";
        }
    }

    /// <summary>Près : ce PC, un ordinateur du réseau. Loin : un nom de site. Étrange : une adresse sans nom, ou un site déguisé en partage.</summary>
    private enum Far { Near, Named, Strange }

    private static Far Distance(string path, string host) =>
        CommandLineAnalyzer.IsPublicAddress(host) || path.Contains("@ssl", StringComparison.OrdinalIgnoreCase) || PortMark().IsMatch(path) || path.Contains("davwwwroot", StringComparison.OrdinalIgnoreCase) ? Far.Strange
        : IPAddress.TryParse(host, out _) || !host.Contains('.') || Company.Length > 0 && host.EndsWith("." + Company, StringComparison.OrdinalIgnoreCase) || host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".lan", StringComparison.OrdinalIgnoreCase) ? Far.Near
        : Far.Named;

    /// <summary>« file://serveur/partage/x » et « file:\\serveur\partage\x » deviennent « \\serveur\partage\x » ; un fichier de ce PC reste tel quel.</summary>
    private static string Unwrap(string url)
    {
        string text = Uri.UnescapeDataString(url.Trim());
        if (!text.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
        {
            return text.StartsWith(@"\\", StringComparison.Ordinal) ? text : "";
        }

        string rest = text[5..].Replace('/', '\\');
        string bare = rest.TrimStart('\\');
        return bare.Length > 1 && bare[1] is ':' or '|' ? bare : @"\\" + bare;
    }

    /// <summary>Ordinateur désigné par « \\serveur@SSL\partage\… » (null : ce n'est pas une adresse de réseau).</summary>
    private static string? Host(string path)
    {
        string p = path.Trim().Trim('"').Replace('/', '\\');
        if (!p.StartsWith(@"\\", StringComparison.Ordinal) || p.StartsWith(@"\\?\", StringComparison.Ordinal) || p.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            return null;
        }

        string host = p[2..].Split('\\', '@')[0];
        return host.Length == 0 ? null : host;
    }

    private static string Extension(string path)
    {
        string p = path.TrimEnd('"', ' ');
        int dot = p.LastIndexOf('.'), slash = p.LastIndexOf('\\');
        return dot > slash ? p[dot..].ToLowerInvariant() : "";
    }

    private static string FirstWord(string command) => ToolAbuse.Split(Environment.ExpandEnvironmentVariables(command)) is { Count: > 0 } words ? words[0] : "";

    private static string Value(string text, string key)
    {
        foreach (string line in text.Split('\n'))
        {
            int equal = line.IndexOf('=');
            if (equal > 0 && line[..equal].Trim().Equals(key, StringComparison.OrdinalIgnoreCase))
            {
                return line[(equal + 1)..].Trim();
            }
        }

        return "";
    }

    private static IReadOnlyList<string> XmlTexts(string text, string element)
    {
        try
        {
            using var reader = XmlReader.Create(new StringReader(text.TrimStart('\uFEFF', ' ', '\r', '\n')), new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null });
            return XDocument.Load(reader).Descendants().Where(e => e.Name.LocalName.Equals(element, StringComparison.OrdinalIgnoreCase) && !e.HasElements)
                .Select(e => e.Value.Trim()).Where(v => v.Length > 0).Take(50).ToList();
        }
        catch (XmlException)
        {
            return [];
        }
    }

    [GeneratedRegex(@"@\d{2,5}(?=[\\/])", RegexOptions.CultureInvariant)]
    private static partial Regex PortMark();

    [GeneratedRegex(@"https?://([^\s/:""'<>\[\]]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Site();

    [GeneratedRegex(@"\b(?:EEXEC|EXEC|CALL)\(|^C;.*;E.*\|'", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex SheetCommand();
}
