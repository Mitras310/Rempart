using System.Net;
using System.Text.RegularExpressions;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>
/// Enchaînements relevés dans les analyses de 2026 (faux projets VS Code, fausses vérifications, dossiers web) : chaque morceau est
/// banal, c'est leur suite qui ne l'est pas.
/// </summary>
public static partial class CommandLineAnalyzer
{
    /// <summary>Ce qui arrive d'Internet est versé dans un terminal qui l'exécute ligne à ligne, sans jamais toucher le disque.</summary>
    private static readonly Regex NetworkToShell = new(
        U(@"(?<from>https?://[^\s""'|<>]+|\b\w[\w.-]{0,63}@[\w.-]{3,253})[^|\r\n]{0,400}\|\s*""?(?:[a-z]:\\[^""|&]{0,120}\\|%\w+%\\[^""|&]{0,80}\\)?(?:c{~}md(?:\.exe)?""?(?:\s+/[qkdv](?::on)?)*|(?:power{~}shell|pwsh)(?:\.exe)?""?(?:\s+-(?!c)\w+(?:\s+(?:bypass|hidden|unrestricted|\d))?){0,6}(?:\s+(?:-c(?:ommand)?\s+)?-)?)\s*(?:$|[""')&|])"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    /// <summary>« net use Z: https://… » : un site web présenté comme un disque.</summary>
    private static readonly Regex WebDrive = new(
        U(@"\bn{~}et1?(?:\.exe)?\s+use\s+(?:(?<drive>[a-z]:|\*)\s+)?""?(?<site>https?://[^\s""&|]+|\\\\[^\s""\\&|]+@(?:ssl|\d{2,5})[^\s""&|]*)"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    /// <summary>Recherche Windows ouverte sur un ordinateur distant : l'Explorateur montre les fichiers du pirate comme s'ils étaient ici.</summary>
    private static readonly Regex RemoteSearch = new(
        U(@"\bsea{~}rch(?:-ms)?:[^""\r\n]{0,400}?location(?::|%3a)\s*(?:\\\\|//|%5c%5c)(?<host>[^\\/%&""\s]{1,253})(?<rest>[^&""\r\n]{0,200})"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    /// <summary>Paquet de développeur installé et lancé depuis une adresse sans nom (« npx -y https://203.0.113.7/outil.tgz »).</summary>
    private static readonly Regex PackageFromAddress = new(
        @"\b(?:npx|bunx|uvx|pipx|npm(?:\.cmd)?\s+(?:i|install|exec)|pnpm\s+(?:dlx|add)|yarn\s+(?:dlx|add)|pip3?(?:\.exe)?\s+install|(?:deno|bun)(?:\.exe)?\s+(?:run|x|install|eval)?)\b[^|&\r\n]{0,200}?https?://(?<host>\d{1,3}(?:\.\d{1,3}){3})(?=[:/\s""]|$)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    /// <summary>Chiffrement de Windows lancé ou verrouillé par un script.</summary>
    private static readonly Regex DiskLock = new(
        U(@"\b(?:(?<on>enable-bit{~}locker\b(?=[^|;\r\n]{0,300}-(?:password|skiphard|pw)))|remove-bit{~}lockerkeyprotector\b)"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    /// <summary>Règle de Windows déposée à la main : elle s'applique au prochain démarrage et peut interdire tout antivirus.</summary>
    private static readonly Regex CodePolicy = new(
        U(@"(?:\b(?:copy|xcopy|robocopy|move|cp|mv|copy-item|move-item|cpi|mi)\b|>)[^|&;\r\n]{0,400}\\code{~}integrity\\(?:si{~}policy\.p7b|ci{~}policies)"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    /// <summary>Annuaire de Windows modifié par une commande.</summary>
    private static readonly Regex HostsEdit = new(
        U(@"(?:>>?\s*""?|\b(?:add-content|set-content|out-file|ac|sc)\b[^|;&\r\n]{0,200}?)[^\s""|&]{0,80}\\drivers\\etc\\ho{~}sts\b"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    /// <summary>Compte caché de l'écran de connexion.</summary>
    private static readonly Regex HiddenAccount = new(
        U(@"special{~}accounts\\user{~}list\b(?=.{0,200}(?:/d\s+""?(?:0x)?0\b|-value\s+0\b))"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    /// <summary>Extension imposée au navigateur, avec l'adresse d'où elle vient.</summary>
    private static readonly Regex ForcedExtension = new(
        U(@"extensioninstall{~}forcelist\b.{0,200}?;\s*(?<site>https?://[^\s""'/]+)"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    /// <param name="shell">La commande est celle d'un terminal Windows (un texte cité par un autre programme n'est pas exécuté).</param>
    internal static IEnumerable<ThreatFinding> Chains(string cmd, bool shell)
    {
        if (cmd.Length < 12)
        {
            yield break;
        }

        if (shell && cmd.Contains('|') && Safe(NetworkToShell, cmd) is { } poured && !Scripts.ScriptTells.OnlyOfficialInstall(cmd))
        {
            yield return new ThreatFinding("CMD.NETPIPE", "Rempart:Trojan/DownloadToShell", ThreatCategory.Trojan, 85,
                $"Ce que répond « {Shown(poured.Groups["from"].Value)} » est versé directement dans un terminal, qui l'exécute sans laisser de fichier.");
        }

        if (shell && Safe(WebDrive, cmd) is { } drive)
        {
            string letter = drive.Groups["drive"].Value;
            string after = cmd[(drive.Index + drive.Length)..];
            bool runs = letter.Length == 2 && after.Contains(letter + "\\", StringComparison.OrdinalIgnoreCase);
            bool bare = HostOf(drive.Groups["site"].Value) is { } host && IsPublicAddress(host);
            yield return new ThreatFinding("CMD.WEBDRIVE", "Rempart:Trojan/WebFolder", ThreatCategory.Trojan, runs ? 85 : bare ? 60 : 30,
                runs ? "La commande branche un site web comme un disque, puis lance un programme qui s'y trouve : rien n'est téléchargé en apparence."
                     : "La commande branche un site web comme un disque (dossier WebDAV).");
        }

        if (Safe(RemoteSearch, cmd) is { } search)
        {
            string host = search.Groups["host"].Value;
            bool web = host.Contains('@') || search.Groups["rest"].Value.Contains(U("Dav{~}WWW"), StringComparison.OrdinalIgnoreCase);
            string name = host.Split('@')[0];
            int score = web || IsPublicAddress(name) ? 85 : name.Contains('.') && !IPAddress.TryParse(name, out _) ? 40 : 0;
            if (score > 0)
            {
                yield return new ThreatFinding("CMD.SEARCHREMOTE", "Rempart:Trojan/RemoteSearch", ThreatCategory.Trojan, score,
                    $"Fenêtre de recherche ouverte sur l'ordinateur distant « {Shown(name)} » : ses fichiers paraissent être les vôtres.");
            }
        }

        if (shell && Safe(DiskLock, cmd) is { } locked)
        {
            yield return new ThreatFinding("CMD.DISKLOCK", "Rempart:Ransom/DiskLock", ThreatCategory.Ransomware, locked.Groups["on"].Success ? 60 : 65,
                locked.Groups["on"].Success ? "Un script chiffre un disque entier avec BitLocker : certains rançongiciels font ainsi, sans aucun virus."
                                            : "Un script retire les clés qui permettent d'ouvrir un disque chiffré : sans elles, les fichiers sont perdus.");
        }

        if (shell && Safe(CodePolicy, cmd) is not null)
        {
            yield return new ThreatFinding("CMD.CODEPOLICY", "Rempart:Evasion/CodePolicy", ThreatCategory.Evasion, 80,
                "Une règle de Windows est déposée à la main dans le dossier qui décide quels programmes ont le droit de se lancer : elle peut interdire l'antivirus au prochain démarrage.");
        }

        if (shell && Safe(HostsEdit, cmd) is not null)
        {
            bool security = Util.HostsGuard.SecuritySites.Any(s => cmd.Contains(s, StringComparison.OrdinalIgnoreCase));
            yield return new ThreatFinding("CMD.HOSTS", "Rempart:Network/HostsHijack", ThreatCategory.Trojan, security ? 85 : 30,
                security ? "La commande coupe l'accès à un site de sécurité en modifiant l'annuaire de Windows (fichier hosts)."
                         : "La commande modifie l'annuaire de Windows (fichier hosts), qui dit où mène chaque site.");
        }

        if (Safe(HiddenAccount, cmd) is not null)
        {
            yield return new ThreatFinding("CMD.HIDDENACCOUNT", "Rempart:Backdoor/HiddenAccount", ThreatCategory.Backdoor, 75,
                "Un compte Windows est caché de l'écran de connexion : une porte d'entrée que personne ne voit.");
        }

        if (Safe(ForcedExtension, cmd) is { } forced && Uri.TryCreate(forced.Groups["site"].Value, UriKind.Absolute, out var shop))
        {
            bool store = shop.Host.EndsWith(".google.com", StringComparison.OrdinalIgnoreCase) || shop.Host.EndsWith(".microsoft.com", StringComparison.OrdinalIgnoreCase);
            yield return new ThreatFinding("CMD.FORCEDEXT", "Rempart:Spyware/ForcedExtension", ThreatCategory.Spyware, store ? 55 : 80,
                $"Une extension est imposée au navigateur, sans que l'utilisateur puisse la retirer (elle vient de « {Shown(shop.Host)} »).");
        }

        if (Safe(PackageFromAddress, cmd) is { } package && IsPublicAddress(package.Groups["host"].Value))
        {
            yield return new ThreatFinding("CMD.PACKAGEIP", "Rempart:Trojan/PackageFromAddress", ThreatCategory.Trojan, 65,
                $"Un paquet de développeur est pris sur une adresse sans nom ({package.Groups["host"].Value}) puis exécuté : aucun dépôt connu ne se présente ainsi.");
        }
    }

    private static Match? Safe(Regex regex, string text)
    {
        try
        {
            return regex.Match(text) is { Success: true } m ? m : null;
        }
        catch (RegexMatchTimeoutException)
        {
            return null;
        }
    }

    private static string Shown(string address) => address.Length > 60 ? address[..60] + "…" : address;

    private static string? HostOf(string site) => site.StartsWith(@"\\", StringComparison.Ordinal)
        ? site[2..].Split('\\', '@')[0]
        : Uri.TryCreate(site, UriKind.Absolute, out var uri) ? uri.Host : null;

    /// <summary>Adresse chiffrée d'Internet (ni ce PC, ni le réseau de la maison ou du bureau).</summary>
    internal static bool IsPublicAddress(string host)
    {
        if (!IPAddress.TryParse(host, out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            return false;
        }

        byte[] b = ip.GetAddressBytes();
        return !(b[0] is 0 or 10 or 127 || b[0] == 172 && b[1] is >= 16 and < 32 || b[0] == 192 && b[1] == 168 || b[0] == 169 && b[1] == 254 || b[0] == 100 && b[1] is >= 64 and < 128);
    }
}
