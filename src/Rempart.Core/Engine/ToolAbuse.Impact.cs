using System.Text.RegularExpressions;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>
/// Outils de Windows retournés contre l'utilisateur ou contre l'antivirus : disque verrouillé par le chiffrement de Windows lui-même
/// (rançongiciels sans virus), virus rangé dans une petite machine virtuelle que l'antivirus ne voit pas, règles de Windows qui
/// interdisent l'antivirus, service rendu invisible. Un administrateur peut faire une partie de tout cela : Rempart demande, et ne
/// refuse d'office que ce qui n'a pas d'usage honnête.
/// </summary>
public static partial class ToolAbuse
{
    private static readonly string[] SecurityFolders =
        { @"\rempart\", @"\windows defender", @"\malwarebytes", @"\eset\", @"\avast", @"\avg\", @"\kaspersky", @"\bitdefender" };

    private static readonly Dictionary<string, Func<Ctx, ToolHit?>> Impact = new(StringComparer.OrdinalIgnoreCase)
    {
        ["manage-bde"] = DiskLock,
        ["citool"] = c => c.Opt("update-policy", "up") && Exposed(c.After("update-policy", "up"))
            ? Ask("Security.Code{~}Policy", 70, "ajoute à Windows une règle qui décide quels programmes ont le droit de se lancer, prise dans un dossier ordinaire : elle peut interdire l'antivirus") : null,
        ["sc"] = c => c.Word("sdset") && HidesService().IsMatch(c.Raw)
            ? Bad("Evasion.Hidden{~}Service", "rend un service invisible ou impossible à arrêter, même pour l'administrateur", 85) : null,
        ["netsh"] = c => c.Word("add", "set") && Says(c, "firewall", "block") && SecurityProcesses.Concat(SecurityFolders).Any(p => c.Raw.Contains(p, StringComparison.OrdinalIgnoreCase))
            ? Bad("Security.Block{~}Antivirus", "ferme le pare-feu de Windows à un programme de sécurité : il ne recevrait plus ses mises à jour", 90) : null,
        ["icacls"] = OpenToAll,
        ["cacls"] = OpenToAll,
        ["mstsc"] = RemoteDesktop,
        ["dism"] = c => c.Opt("disable-feature") && Says(c, "hyper-v-management")
            ? Ask("Evasion.Hidden{~}Machine", 60, "retire les outils qui montrent les machines virtuelles : un virus peut alors en cacher une") : null,
        ["windowssandbox"] = c => c.Args.Any(a => a.Trim('"').EndsWith(".wsb", StringComparison.OrdinalIgnoreCase) && Exposed(a))
            ? Note("Evasion.Sand{~}box", 45, "ouvre Windows Sandbox avec un réglage venu d'un dossier ordinaire : ce qui s'y passe échappe à l'antivirus") : null,
        ["net"] = NewAdministrator,
        ["net1"] = NewAdministrator,
        ["vaultcmd"] = c => c.OptPrefix("listcreds") ? Note("Security.Vault{~}List", 45, "affiche la liste des mots de passe rangés par Windows") : null,
        ["attrib"] = c => c.Word("+h") && c.Word("+s") && c.Args.Any(Exposed)
            ? Note("Evasion.Hidden{~}File", 35, "cache un fichier comme s'il appartenait à Windows") : null,
        ["wsl"] = LinuxPipe,
        ["bash"] = LinuxPipe
    };

    private static bool Known(string name) => Tools.ContainsKey(name) || Catalog.ContainsKey(name) || Impact.ContainsKey(name);

    private static ToolHit? DiskLock(Ctx c) =>
        c.Opt("protectors") && c.Opt("delete") ? Ask("Ransom.Disk{~}Lock", 70, "retire les clés qui permettent d'ouvrir un disque chiffré : sans elles, les fichiers sont perdus")
        : c.Opt("forcerecovery", "fr") ? Ask("Ransom.Disk{~}Lock", 75, "force Windows à réclamer la clé de secours du disque au prochain démarrage")
        : !c.Opt("on") ? null
        : c.Opt("skiphardwaretest", "s", "password", "pw")
            ? Ask("Ransom.Disk{~}Lock", 65, "chiffre un disque entier avec BitLocker, par une commande et non par les Paramètres de Windows : certains rançongiciels font ainsi")
            : Note("Crypt.Disk", 45, "chiffre un disque avec BitLocker");

    private static ToolHit? OpenToAll(Ctx c)
    {
        string target = (Target(c) ?? "").TrimEnd('*').TrimEnd('\\');
        bool wide = target.Length == 2 && target[1] == ':' || target.EndsWith(@"\users", StringComparison.OrdinalIgnoreCase) || target.EndsWith(@"\windows", StringComparison.OrdinalIgnoreCase);
        return wide && c.Opt("t") && c.Args.Any(a => Everyone().IsMatch(a))
            ? Ask("Ransom.Open{~}Rights", 65, "ouvre tous les fichiers d'un disque à tout le monde : préparation habituelle d'un rançongiciel") : null;
    }

    private static ToolHit? RemoteDesktop(Ctx c) =>
        c.OptPrefix("shadow") && c.Opt("noconsentprompt") ? Ask("Remote.Silent{~}Shadow", 75, "regarde l'écran d'une session sans demander l'accord de la personne")
        : c.Args.FirstOrDefault(a => a.Trim('"').EndsWith(".rdp", StringComparison.OrdinalIgnoreCase) && Exposed(a)) is { } file ? DesktopTrap(ReadSmall(file.Trim('"')))
        : null;

    /// <summary>
    /// Fichier « .rdp » reçu par courriel ou téléchargé : en l'ouvrant, l'utilisateur branche lui-même ses disques et son presse-papiers sur
    /// l'ordinateur du pirate. Vers un serveur du réseau de la maison ou du bureau, c'est l'usage normal.
    /// </summary>
    public static ToolHit? DesktopTrap(string? text)
    {
        if (text is null || DesktopServer().Match(text) is not { Success: true } server)
        {
            return null;
        }

        string host = server.Groups[1].Value.Trim();
        bool outside = System.Net.IPAddress.TryParse(host, out _)
            ? CommandLineAnalyzer.IsPublicAddress(host)
            : host.Contains('.') && !host.EndsWith(".local", StringComparison.OrdinalIgnoreCase);
        return !outside ? null
            : SharedDrives().IsMatch(text)
                ? Ask("Remote.Desktop{~}File", 65, $"ce fichier de Bureau à distance, venu d'un dossier de téléchargement, donne vos disques à l'ordinateur « {Short(host)} »")
                : Note("Remote.Desktop{~}File", 40, $"ouvre une session sur l'ordinateur « {Short(host)} » avec un fichier reçu");
    }

    private static string? ReadSmall(string path)
    {
        try
        {
            path = Environment.ExpandEnvironmentVariables(path);
            var file = Util.LocalFile.IsRemote(path) ? null : new FileInfo(path);
            return file is { Exists: true, Length: < 65536 } ? File.ReadAllText(file.FullName) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    private static ToolHit? NewAdministrator(Ctx c) =>
        !c.Opt("add") ? null
        : c.Word("localgroup") && c.Args.Any(a => PowerGroups().IsMatch(a.Trim('"')))
            ? Ask("Persistence.New{~}Administrator", 55, "donne à un compte tous les droits sur ce PC, ou le droit d'y entrer à distance")
        : c.Word("user") ? Note("Persistence.New{~}Account", 45, "crée un compte Windows par une commande") : null;

    private static ToolHit? LinuxPipe(Ctx c) => PipedToLinux().Match(c.Raw) is not { Success: true } piped ? null
        : CommandLineAnalyzer.IsPublicAddress(piped.Groups["host"].Value)
            ? Bad("Linux.Remote{~}Pipe", $"un terminal Linux exécute directement ce que lui envoie une adresse sans nom ({piped.Groups["host"].Value})", 85)
            : Note("Linux.Remote{~}Pipe", 40, $"un terminal Linux exécute directement ce que lui envoie « {Short(piped.Groups["host"].Value)} »");

    /// <summary>
    /// Outils reconnus à leur façon de parler, sous un nom qui n'est pas le leur. Celui qui renomme une machine virtuelle ou un outil
    /// d'envoi ne veut pas être vu ; sous leur vrai nom, ils sont seulement notés, ou jugés d'après leur dossier.
    /// </summary>
    private static ToolHit? Disguised(string imagePath, string name, Ctx c)
    {
        if (c.OptPrefix("netdev", "nic", "net") && c.OptPrefix("hda", "drive", "cdrom", "kernel", "snapshot") && (c.Opt("nographic", "daemonize") || Says(c, "-display none")))
        {
            bool declared = name.StartsWith("qemu", StringComparison.OrdinalIgnoreCase) || name.Contains("emulator", StringComparison.OrdinalIgnoreCase);
            bool android = imagePath.Contains(@"\sdk\emulator\", StringComparison.OrdinalIgnoreCase) || c.Opt("avd");
            return !declared ? Bad("Evasion.Hidden{~}Machine", $"« {name} » est en réalité une machine virtuelle sans fenêtre, reliée au réseau : ce qui s'y passe est invisible pour l'antivirus", 85)
                : Exposed(imagePath) && !android ? Ask("Evasion.Hidden{~}Machine", 65, "une machine virtuelle sans fenêtre, reliée au réseau, démarre depuis un dossier ordinaire : ce qui s'y passe est invisible pour l'antivirus")
                : null;
        }

        if (!name.Contains("rclone", StringComparison.OrdinalIgnoreCase) && c.Args.Count >= 3 && c.Word("copy", "sync", "move", "copyto") && c.Args.Any(a => CloudTarget().IsMatch(a)) &&
            c.Opt("transfers", "ignore-existing", "multi-thread-streams", "no-check-certificate", "drive-chunk-size", "max-size", "bwlimit"))
        {
            return Ask("Disguised.Rcl{~}one", 75, $"« {name} » est en réalité rclone, un outil d'envoi de fichiers vers Internet : renommé, il sert à voler des documents");
        }

        // « agent.exe -connect serveur:11601 -ignore-cert » : openssl a la même option, mais jamais celles qui l'accompagnent ici.
        if (Value(c, "connect") is { } relay && RelayAddress().IsMatch(relay) && !name.Contains("openssl", StringComparison.OrdinalIgnoreCase) &&
            (c.Opt("ignore-cert") || c.OptPrefix("accept-fingerprint") || relay.EndsWith(":11601", StringComparison.Ordinal)))
        {
            return Ask("Tunnel.Ligo{~}lo", 75, $"« {name} » laisse un ordinateur distant ({Short(relay)}) entrer dans ce réseau, comme l'outil d'intrusion {GoProgram.PivotTool}");
        }

        return !name.Contains("cloudflared", StringComparison.OrdinalIgnoreCase) && c.Args.Count >= 2 && c.Word("tunnel") &&
               (c.Word("run") && c.Opt("token") || c.Opt("url") && c.Opt("no-autoupdate"))
            ? Ask("Disguised.Tunnel", 75, $"« {name} » est en réalité cloudflared : renommé, il ouvre une porte cachée vers cet ordinateur") : null;
    }

    /// <summary>Valeur d'une option écrite « -nom valeur » ou « -nom=valeur ».</summary>
    private static string? Value(Ctx c, string option) =>
        (c.After(option) ?? c.Args.Select(StripOpt).FirstOrDefault(a => a is not null && a.StartsWith(option + "=", StringComparison.OrdinalIgnoreCase))?[(option.Length + 1)..])?.Trim('"', '\'', ' ');

    [GeneratedRegex(@"^(?:wss?://|https?://)?[\w.\-\[\]:]{3,253}:\d{2,5}/?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RelayAddress();

    [GeneratedRegex(@"\(D;[^)]*;(?:IU|SU|BA|SY|WD|AU)\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HidesService();

    [GeneratedRegex(@"^""?(?:everyone|tout le monde|\*s-1-1-0)""?:(?:\([a-z]+\))*\(?f\)?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Everyone();

    [GeneratedRegex(@"^(?:administrat(?:ors|eurs)|remote desktop users|utilisateurs du bureau [àa] distance)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PowerGroups();

    [GeneratedRegex(@"^[a-z][\w-]{1,40}:(?![\\/])\S*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CloudTarget();

    [GeneratedRegex(@"\b(?:curl|wget)\b[^|]{0,300}?https?://(?<host>[^\s/:'""|]+)[^|]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PipedToLinux();

    [GeneratedRegex(@"^\s*full address:s:\[?([^\r\n:\]]+)", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex DesktopServer();

    [GeneratedRegex(@"^\s*(?:drivestoredirect:s:[ \t]*[^\s]|redirectdrives:i:1)", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex SharedDrives();
}
