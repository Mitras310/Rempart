using System.Text.RegularExpressions;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>
/// Vol et prise de contrôle écrits directement dans une commande : portefeuilles et messageries recopiés, presse-papiers ou écran
/// surveillés sans fenêtre, code chargé par Python ou Node, outil de dépannage à distance installé en silence. Ce qu'un honnête homme peut
/// faire aussi donne une question ; ce qui n'a pas d'autre usage est refusé.
/// </summary>
public static partial class CommandLineAnalyzer
{
    private const RegexOptions Loose = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
    private static readonly TimeSpan Brief = TimeSpan.FromMilliseconds(250);

    /// <summary>Portefeuilles de cryptomonnaie et sessions de messagerie : qui les recopie devient leur propriétaire.</summary>
    private static readonly Regex StoreCopy = new(
        U(@"\b(?:copy|xcopy|robocopy|move|copy-item|cpi|cp|mv|compress-archive|tar|7za?|rar)\b[^|&;\r\n]{0,400}(?<what>\\exo{~}dus\\exo{~}dus\.wallet|\\elect{~}rum\\wallets|\\telegram desktop\\tda{~}ta|\\wal{~}let\.dat|\\atomic\\local sto{~}rage|\\coin{~}omi\\|\\bitcoin\\wal{~}lets|\\discord\w*\\local sto{~}rage|\\signal\\con{~}fig\.json)"),
        Loose, Brief);

    private static readonly Regex FirewallOff = new(U(@"\bset-netfire{~}wallprofile\b[^|;\r\n]{0,200}-enabled\s+(?:\$?false|0)\b"), Loose, Brief);

    private static readonly Regex HistoryErased = new(
        U(@"(?:\b(?:remove-item|del|erase|rm|ri|clear-content|clc)\b[^|;&\r\n]{0,200}(?:consolehost_{~}history\.txt|history{~}savepath))|-history{~}savestyle\s+savenothing"), Loose, Brief);

    private static readonly Regex PythonLoader = new(U(@"\s-c\b.{0,600}?\b(?:ex{~}ec|ev{~}al)\s*\((?=.{0,600}?(?<how>b64{~}decode|fromhex|marshal|zlib|url{~}open|requests\.get))"), Loose | RegexOptions.Singleline, Brief);

    private static readonly Regex NodeInline = new(@"\s(?:-e|--eval|-p|--print)\b(?<code>.{0,4000})", Loose | RegexOptions.Singleline, Brief);

    private static readonly Regex WatchLoop = new(@"\b(?:while\s*\(\s*(?:1|\$true)\s*\)|for\s*\(\s*;\s*;\s*\)|do\s*\{)", Loose, Brief);

    private static readonly Regex NoWindow = new(@"\s-w(?:in(?:dow)?(?:style)?)?\s+(?:h(?:id(?:den)?)?|1)\b", Loose, Brief);

    /// <summary>Texte pris sur une adresse chiffrée d'Internet puis exécuté par PowerShell.</summary>
    private static readonly Regex AddressToCode = new(
        U(@"(?:\b(?:irm|iwr|curl|wget|invoke-rest{~}method|invoke-web{~}request)\b|download{~}string)[^;\r\n]{0,200}?https?://(?<host>\d{1,3}(?:\.\d{1,3}){3})(?=[:/\s""')]|$)"), Loose, Brief);

    private static readonly Regex Executes = new(U(@"\b(?:i{~}ex|invoke-exp{~}ression)\b"), Loose, Brief);

    private static readonly Regex SilentHelper = new(
        @"--install\b(?=.{0,300}--silent\b).{0,300}\\programdata\\|--set-password\b|--silent-install\b|\bintegratorlogin\s*=|\btailscale(?:\.exe)?""?\s+up\b.{0,200}--auth-?key", Loose, Brief);

    private static IEnumerable<ThreatFinding> Theft(string cmd, string image, string imagePath)
    {
        string name = Path.GetFileNameWithoutExtension(image);
        bool terminal = Interpreters.Contains(image) || Launchers.Contains(image);
        bool power = name.Equals(U("power{~}shell"), StringComparison.OrdinalIgnoreCase) || name.Equals("pwsh", StringComparison.OrdinalIgnoreCase);
        if ((terminal || name.Equals("xcopy", StringComparison.OrdinalIgnoreCase) || name.Equals("robocopy", StringComparison.OrdinalIgnoreCase)) && Safe(StoreCopy, cmd) is not null)
        {
            yield return new ThreatFinding("CMD.STORECOPY", "Rempart:Stealer/StoreCopy", ThreatCategory.Spyware, 75,
                "La commande recopie un portefeuille de cryptomonnaie ou une session de messagerie : celui qui a cette copie peut s'en servir à votre place.");
        }

        if (name.StartsWith("python", StringComparison.OrdinalIgnoreCase) && Safe(PythonLoader, cmd) is { } python)
        {
            bool web = python.Groups["how"].Value.StartsWith("url", StringComparison.OrdinalIgnoreCase) || python.Groups["how"].Value.StartsWith("req", StringComparison.OrdinalIgnoreCase);
            yield return new ThreatFinding("CMD.PYLOAD", "Rempart:Trojan/InlineLoader", ThreatCategory.Trojan, web && RawPublicSite(cmd) ? 85 : web ? 75 : 65,
                web ? "Python exécute directement du code pris sur Internet, sans laisser de fichier." : "Python exécute du code caché (encodé) écrit dans la commande elle-même.");
        }

        if (name.ToLowerInvariant() is "node" or "bun" or "deno" && Safe(NodeInline, cmd) is { } node)
        {
            string code = node.Groups["code"].Value;
            bool fetched = Contains(code, "fetch(", "http.get", "https.get") && Contains(code, U("ev{~}al"), "Function(", "runInThisContext");
            bool shellOut = Contains(code, U("child_pro{~}cess")) && Contains(code, U("power{~}shell"), U("msh{~}ta"), "curl ", "cmd /c", "cmd.exe");
            if (fetched || shellOut)
            {
                yield return new ThreatFinding("CMD.NODELOAD", "Rempart:Trojan/InlineLoader", ThreatCategory.Trojan, fetched ? RawPublicSite(cmd) ? 85 : 75 : 65,
                    fetched ? "Node.js exécute directement du code pris sur Internet, sans laisser de fichier." : "Node.js, par du code écrit dans la commande, ouvre un terminal de Windows.");
            }
        }

        if (name.StartsWith("autoit3", StringComparison.OrdinalIgnoreCase) || name.StartsWith("autohotkey", StringComparison.OrdinalIgnoreCase))
        {
            if (ToolAbuse.Exposed(imagePath) && ToolAbuse.Split(cmd).Skip(1).Any(ToolAbuse.Exposed))
            {
                yield return new ThreatFinding("CMD.PORTABLESCRIPT", "Rempart:Trojan/PortableInterpreter", ThreatCategory.Trojan, 60,
                    "Un interpréteur de scripts (AutoIt, AutoHotkey), posé dans un dossier ordinaire, lance un script posé à côté de lui : c'est la forme de beaucoup de voleurs de mots de passe.");
            }
        }

        if (name.ToLowerInvariant() is "7z" or "7za" or "7zr" or "rar" && ToolAbuse.Exposed(imagePath) && ToolAbuse.Split(cmd) is { Count: > 3 } words && words[1].Equals("a", StringComparison.OrdinalIgnoreCase) &&
            words.Skip(2).Any(w => w.Length > 2 && (w.StartsWith("-p", StringComparison.Ordinal) || w.StartsWith("-hp", StringComparison.Ordinal))))
        {
            yield return new ThreatFinding("CMD.LOCKEDARCHIVE", "Rempart:Stealer/LockedArchive", ThreatCategory.Spyware, 60,
                "Un outil d'archives posé dans un dossier ordinaire range des fichiers sous mot de passe : préparation habituelle d'un vol ou d'une demande de rançon.");
        }

        if (Safe(SilentHelper, cmd) is not null)
        {
            yield return new ThreatFinding("CMD.SILENTHELPER", "Rempart:RemoteAccess/SilentSetup", ThreatCategory.Backdoor, 60,
                "Un outil de prise de contrôle à distance est réglé en silence, sans rien montrer à l'écran : à n'accepter que si vous l'avez demandé vous-même.");
        }

        if (!terminal)
        {
            yield break;
        }

        if (Safe(FirewallOff, cmd) is not null)
        {
            yield return new ThreatFinding("CMD.FIREWALLOFF", "Rempart:Evasion/FirewallOff", ThreatCategory.Evasion, 85, "La commande éteint le pare-feu de Windows.");
        }

        if (Safe(HistoryErased, cmd) is not null)
        {
            yield return new ThreatFinding("CMD.HISTORY", "Rempart:Evasion/HistoryErased", ThreatCategory.Evasion, 55, "La commande efface ou coupe la mémoire des commandes tapées : quelqu'un cache ce qu'il fait.");
        }

        if (!power)
        {
            yield break;
        }

        bool hidden = Safe(NoWindow, cmd) is not null;
        bool clipboard = cmd.Contains(U("get-clip{~}board"), StringComparison.OrdinalIgnoreCase) && Safe(WatchLoop, cmd) is not null;
        bool screen = cmd.Contains(U("copyfrom{~}screen"), StringComparison.OrdinalIgnoreCase);
        if (clipboard || screen && hidden)
        {
            yield return new ThreatFinding("CMD.WATCHER", "Rempart:Spyware/InlineWatcher", ThreatCategory.Spyware, hidden ? 75 : 45,
                clipboard ? "PowerShell lit sans arrêt ce que vous copiez (presse-papiers)." : "PowerShell photographie l'écran sans montrer de fenêtre.");
        }

        if (Safe(Executes, cmd) is not null)
        {
            if (cmd.Contains(U("resolve-dns{~}name"), StringComparison.OrdinalIgnoreCase))
            {
                yield return new ThreatFinding("CMD.DNSCODE", "Rempart:Trojan/DnsCode", ThreatCategory.Trojan, 85, "PowerShell exécute du code caché dans la réponse d'un annuaire d'Internet (DNS).");
            }

            if (Safe(AddressToCode, cmd) is { } direct && IsPublicAddress(direct.Groups["host"].Value))
            {
                yield return new ThreatFinding("CMD.ADDRESSCODE", "Rempart:Trojan/AddressToCode", ThreatCategory.Trojan, 85,
                    $"PowerShell exécute directement ce que lui envoie une adresse sans nom ({direct.Groups["host"].Value}).");
            }
        }
    }

    private static bool Contains(string text, params string[] parts) => parts.Any(p => text.Contains(p, StringComparison.OrdinalIgnoreCase));

    [GeneratedRegex(@"https?://(\d{1,3}(?:\.\d{1,3}){3})(?=[:/\s""')]|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RawSite();

    private static bool RawPublicSite(string cmd) => RawSite().Match(cmd) is { Success: true } site && IsPublicAddress(site.Groups[1].Value);
}
