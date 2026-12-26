using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.RegularExpressions;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>Constat sur l'usage d'un outil légitime (Windows ou tiers) : détournement ou simple transfert à surveiller.</summary>
/// <param name="Destination">Fichier créé par l'outil, s'il est connu (sert à surveiller son exécution ensuite).</param>
public sealed record ToolHit(string Id, ThreatCategory Category, int Score, string Description, string? Destination = null)
{
    public string ThreatName => "Rempart:Tool/" + Id;
}

/// <summary>
/// Comprend CE QUE FAIT un outil légitime d'après ses arguments (programme, options, cibles), au lieu de chercher des bouts
/// de texte. Deux issues seulement, pour ne jamais gêner inutilement :
///   • score ≥ 80 : usage qui n'a pas de raison honnête sur un PC personnel → le lancement est refusé (l'outil seulement,
///     pas le terminal qui l'a demandé) ;
///   • score &lt; 50 : usage courant mais à surveiller (téléchargement, envoi, copie distante) → noté dans le journal.
/// </summary>
public static partial class ToolAbuse
{
    private sealed class Ctx
    {
        public string Name = "";
        public string Raw = "";
        public string Parent = "";
        public List<string> Args = new();

        /// <summary>Option présente (« -x », « /x », « --x », tirets typographiques compris), quel que soit le préfixe.</summary>
        public bool Opt(params string[] names) => Args.Any(a => names.Any(n => IsOpt(a, n)));

        public bool OptPrefix(params string[] names) => Args.Any(a => names.Any(n => StripOpt(a) is { } s && s.StartsWith(n, StringComparison.OrdinalIgnoreCase)));

        public bool Word(params string[] words) => Args.Any(a => words.Contains(a, StringComparer.OrdinalIgnoreCase));

        public string? After(params string[] names)
        {
            for (int i = 0; i + 1 < Args.Count; i++)
            {
                if (names.Any(n => IsOpt(Args[i], n)))
                {
                    return Args[i + 1];
                }
            }

            return null;
        }

        public string? Url => Args.Select(a => UrlRegex().Match(a)).FirstOrDefault(m => m.Success)?.Value;

        public bool HasUrl => Url is not null;

        public bool HasUnc => Args.Any(IsUnc);

        public bool HasRemote => HasUrl || HasUnc;

        public bool HasAds => Args.Any(IsAlternateStream);
    }

    private static readonly string[] ExecutableExtensions =
    {
        ".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".ocx", ".sys", ".msi", ".msp", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe",
        ".js", ".jse", ".wsf", ".wsh", ".hta", ".jar", ".lnk", ".iso", ".img", ".vhd", ".vhdx", ".sct", ".xll", ".chm"
    };

    private static readonly string[] SecurityServices =
    {
        "rempart", "rempartdrv", "windefend", "wdnissvc", "wdfilter", "wdboot", "sense", "securityhealthservice", "mpssvc", "wscsvc",
        "eventlog", "webthreatdefsvc", "mdcoresvc"
    };

    private static readonly string[] SecurityProcesses =
    {
        "rempart.service", "rempart.exe", "msmpeng", "nissrv", "mpdefendercoreservice", "securityhealth", "mssense"
    };

    private static readonly Dictionary<string, Func<Ctx, ToolHit?>> Tools = new(StringComparer.OrdinalIgnoreCase)
    {
        // ---------------------------------------------------------------- Outils Windows détournés pour télécharger
        ["certutil"] = c => c.OptPrefix("urlcache", "verifyctl", "url", "ping", "urlfetch") && c.HasUrl
            ? Bad("Certutil.Download", "certutil (gestion des certificats) sert ici à télécharger un fichier depuis Internet")
            : c.OptPrefix("decode", "decodehex") && c.Args.Where(a => StripOpt(a) is null).Skip(1).Any(IsExecutableName)
                ? Bad("Certutil.Decode{~}Program", "certutil reconstitue un programme à partir d'un texte encodé (programme caché dans un fichier anodin)", 85)
            : c.OptPrefix("decode", "encode", "decodehex", "encodehex") && !c.OptPrefix("hashfile")
                ? Note("Certutil.Encode", 45, "certutil code ou décode un fichier (souvent pour masquer un programme)")
                : null,
        ["bitsadmin"] = c => c.OptPrefix("transfer", "addfile") && c.HasRemote
            ? Bad("Bitsadmin.Download", "bitsadmin (outil obsolète) sert ici à transférer un fichier distant")
            : c.OptPrefix("setnotifycmdline") ? Bad("Bitsadmin.Persistence", "bitsadmin programme l'exécution d'une commande") : null,
        ["mpcmdrun"] = c => c.OptPrefix("downloadfile")
            ? Bad("MpCmdRun.Download", "l'outil de l'antivirus Windows est détourné pour télécharger un fichier", 90) : null,
        ["nslookup"] = Nslookup,
        ["finger"] = c => c.Args.Any(a => a.Contains('@'))
            ? Bad("Finger.Remote", "finger (outil obsolète) interroge un serveur distant : sert à faire entrer du code caché dans la réponse") : null,
        ["imewdbld"] = c => c.HasRemote ? Bad("Imewdbld.Download", "outil de dictionnaire détourné pour télécharger un fichier", 90) : null,
        ["cmdl32"] = c => c.Opt("vpn", "lan") ? Bad("Cmdl32.Download", "outil de connexion VPN détourné pour télécharger un fichier") : null,
        ["certreq"] = c => c.Opt("post") && c.HasUrl
            ? Bad("Certreq.Transfer", "certreq (demande de certificat) sert ici à échanger des données avec un site Internet") : null,
        ["certoc"] = c => c.OptPrefix("getcacaps") && c.HasUrl || c.OptPrefix("loaddll")
            ? Bad("Certoc.Abuse", "certoc sert ici à télécharger ou à charger du code") : null,
        ["desktopimgdownldr"] = c => c.OptPrefix("lockscreenurl") && c.HasUrl
            ? Bad("DesktopImg.Download", "outil de fond d'écran détourné pour télécharger un fichier") : null,
        ["configsecuritypolicy"] = c => c.HasUrl ? Bad("ConfigSecurity.Transfer", "outil de Defender détourné pour échanger avec Internet") : null,
        ["ieexec"] = c => c.HasUrl ? Bad("IeExec.Remote", "exécution directe d'un programme depuis Internet", 90) : null,
        ["presentationhost"] = c => c.HasUrl ? Bad("PresentationHost.Remote", "exécution directe d'une application depuis Internet") : null,
        ["xwizard"] = c => c.HasUrl ? Bad("Xwizard.Download", "assistant Windows détourné pour télécharger") : null,
        ["hh"] = c => c.HasUrl || c.HasUnc ? Bad("HtmlHelp.Remote", "fichier d'aide ouvert directement depuis un serveur distant") : null,
        ["tftp"] = c => c.Word("get", "put") ? Bad("Tftp.Transfer", "transfert de fichier par TFTP (protocole sans protection)") : null,
        ["ftp"] = c => c.OptPrefix("s:") ? Note("Ftp.Script", 45, "transfert FTP automatisé par un fichier de commandes") : null,
        ["datasvcutil"] = c => c.HasUrl ? Bad("DataSvcUtil.Upload", "outil de développement détourné pour échanger avec Internet") : null,
        ["printbrm"] = c => c.Opt("d") || c.HasRemote
            ? Bad("PrintBrm.Copy", "outil de sauvegarde d'imprimantes détourné pour copier ou extraire des fichiers") : null,
        // (« print /d:\\serveur\imprimante fichier » est une vraie impression ; vers un fichier ou depuis un partage, non)
        ["print"] = c => c.Args.Any(a => StripOpt(a) is { Length: > 5 } s && s.StartsWith("d:", StringComparison.OrdinalIgnoreCase) && s[3] == ':' && s[4] == '\\') ||
                         c.Args.Any(a => a.Length > 0 && a[0] != '/' && IsUnc(a))
            ? Bad("Print.Copy", "commande d'impression détournée pour copier un fichier") : null,
        ["replace"] = c => c.Args.Count >= 2 && c.HasUnc && c.Opt("a")
            ? Bad("Replace.RemoteCopy", "replace.exe sert ici à copier un fichier depuis un partage distant")
            : c.Opt("a") ? Note("Replace.Copy", 30, "replace.exe copie un fichier vers un autre dossier") : null,
        ["esentutl"] = c => c.Opt("y") && (c.HasUnc || c.HasAds || c.Opt("vss", "vssrec"))
            ? Bad("Esentutl.Copy", "outil de base de données détourné pour copier un fichier protégé, caché ou distant")
            : c.Opt("y") && c.Args.Any(IsCredentialStore)
                ? Bad("Security.Credential{~}StoreCopy", "esentutl copie la base des mots de passe enregistrés d'un navigateur ou de Windows", 85)
            : c.Opt("y") ? Note("Esentutl.LocalCopy", 30, "esentutl copie un fichier") : null,
        ["extrac32"] = c => c.HasUnc || c.HasAds ? Bad("Extrac32.Copy", "extrac32 copie un fichier distant ou caché") : null,
        ["expand"] = c => c.HasUnc || c.HasAds ? Bad("Expand.Copy", "expand extrait un fichier distant ou caché")
            : c.Args.Any(a => a.Trim('"').EndsWith(".cab", StringComparison.OrdinalIgnoreCase)) ? Note("Cab.Extract", 30, "expand extrait le contenu d'une archive .cab") : null,
        ["diantz"] = c => c.HasUnc || c.HasAds ? Bad("Cab.Copy", "compression détournée vers un emplacement distant ou caché") : null,
        ["makecab"] = c => c.HasAds ? Bad("Cab.Copy", "compression détournée vers un emplacement caché")
            : c.Args.Count >= 2 ? Note("Cab.Pack", 30, "makecab range des fichiers dans une archive .cab (sert aussi à les sortir discrètement)") : null,
        ["findstr"] = c => c.HasUnc && c.Opt("v") ? Note("Findstr.Copy", 30, "findstr lit un fichier distant en entier") : null,
        ["sqlcmd"] = c => c.Args.Any(a => IsOpt(a, "i") || (StripOpt(a) is { } s && s.StartsWith('i'))) && c.HasUrl
            ? Bad("Sqlcmd.Download", "sqlcmd va chercher son script directement sur Internet") : null,
        ["gup"] = c => c.OptPrefix("unzipto") && !c.Parent.Equals("notepad++.exe", StringComparison.OrdinalIgnoreCase)
            ? Bad("Gup.Download", "le programme de mise à jour de Notepad++ est détourné pour télécharger autre chose") : null,
        // Windows Update lui-même passe « UpdateDeploymentProvider.dll » (sans chemin, ou celui de System32) : seule une
        // autre bibliothèque est un détournement.
        ["wuauclt"] = c => c.OptPrefix("updatedeploymentprovider") && !IsWindowsUpdateProvider(c.After("updatedeploymentprovider"))
            ? Bad("Wuauclt.LoadCode", "Windows Update détourné pour charger du code") : null,

        // ---------------------------------------------------------------- Outils Windows détournés pour exécuter
        ["mshta"] = c => c.HasUrl || c.Args.Any(a => a.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase) ||
                                                    a.StartsWith("vbscript:", StringComparison.OrdinalIgnoreCase) || a.StartsWith("about:", StringComparison.OrdinalIgnoreCase))
            ? Bad("Mshta.Remote", "mshta exécute du code venu d'Internet ou écrit dans la commande", 90)
            : c.HasUnc ? Bad("Mshta.Remote", "mshta exécute une application depuis un partage distant") : null,
        ["regsvr32"] = Regsvr32,
        ["rundll32"] = Rundll32,
        ["mofcomp"] = c => c.Args.Select(a => a.Trim('"')).FirstOrDefault(a => SafeExtension(a).ToLowerInvariant() is ".mof" or ".mfl") is { } mof &&
                           !IsSystemLocation(mof)
            ? IsPlainMof(mof)
                ? Note("Wmi.Mof", 30, "mofcomp enregistre des définitions WMI ; le fichier a été lu : il n'installe aucune tâche cachée")
                : Bad("Persistence.Wmi{~}Mof", "mofcomp compile un fichier WMI (.mof) venu d'un dossier ordinaire : c'est ainsi qu'on installe un abonnement WMI permanent caché", 80)
            : null,
        ["secedit"] = c => c.Opt("configure") && !IsSystemLocation(c.After("db") ?? c.After("cfg") ?? "")
            ? Bad("Security.Secedit{~}Configure", "secedit applique en silence un modèle de sécurité personnalisé : il peut affaiblir la sécurité ou inscrire un programme au démarrage", 80)
            : c.Opt("import") && !IsSystemLocation(c.After("cfg") ?? "") ? Note("Security.Secedit{~}Import", 40, "secedit importe un modèle de sécurité personnalisé") : null,
        ["msiexec"] = c => c.HasUrl && RawIp().IsMatch(c.Url!)
            ? Bad("Msiexec.Remote", "installation silencieuse depuis une adresse IP brute")
            : c.HasUrl ? Note("Msiexec.Url", 45, "installation d'un programme directement depuis Internet")
            : c.Opt("y", "z") ? Note("Msiexec.LoadDll", 40, "msiexec charge une bibliothèque") : null,
        ["installutil"] = c => c.HasRemote ? Bad("InstallUtil.Remote", "InstallUtil charge du code distant") : null,
        ["regasm"] = c => c.HasRemote ? Bad("Regasm.Remote", "regasm charge du code distant") : null,
        ["regsvcs"] = c => c.HasRemote ? Bad("Regsvcs.Remote", "regsvcs charge du code distant") : null,
        ["msbuild"] = c => c.HasRemote ? Note("Msbuild.Remote", 45, "MSBuild compile un projet distant") : null,
        ["wmic"] = c => c.Raw.Contains("process", StringComparison.OrdinalIgnoreCase) && c.Word("call") && c.Word("create")
            ? Bad("Wmic.ProcessCreate", "wmic lance un programme en cachant qui l'a demandé" + (c.OptPrefix("node:") ? " (sur un autre ordinateur)" : ""), c.OptPrefix("node:") ? 90 : 85)
            : c.Args.Any(a => a.Contains("format:", StringComparison.OrdinalIgnoreCase) && (UrlRegex().IsMatch(a) || a.Contains(".xsl", StringComparison.OrdinalIgnoreCase)))
                ? Bad("Wmic.Xsl", "wmic exécute une feuille de style contenant du code", 90) : WmicOther(c),
        ["cscript"] = ScriptHost,
        ["wscript"] = ScriptHost,
        ["odbcconf"] = c => c.Raw.Contains("regsvr", StringComparison.OrdinalIgnoreCase) ? Bad("Odbcconf.LoadDll", "odbcconf charge une bibliothèque") : null,
        ["cmstp"] = c => c.Opt("s") && (c.Opt("ni") || c.Opt("au")) || c.HasRemote
            ? Bad("Cmstp.Silent", "installation silencieuse d'un profil de connexion (contournement de sécurité connu)") : null,
        ["winword"] = OfficeUrl,
        ["excel"] = OfficeUrl,
        ["powerpnt"] = OfficeUrl,
        ["mspub"] = OfficeUrl,
        ["msohtmed"] = OfficeUrl,

        // ---------------------------------------------------------------- Transferts ordinaires (surveillés)
        ["curl"] = Curl,
        ["wget"] = c => c.HasUrl ? Note("Wget.Download", 25, "téléchargement avec wget") : null,
        ["scp"] = c => c.Args.Any(IsSshTarget) ? Note("Scp.Transfer", 30, "copie de fichiers avec un ordinateur distant (SSH)") : null,
        ["sftp"] = c => c.Args.Any(a => a.Contains('@') || a.Contains("sftp://", StringComparison.OrdinalIgnoreCase))
            ? Note("Sftp.Transfer", 30, "transfert de fichiers avec un ordinateur distant (SFTP)") : null,
        ["pscp"] = c => !c.Args.Any(IsSshTarget) ? null : Note("Pscp.Transfer", c.Opt("pw") ? 40 : 30, "copie de fichiers avec un ordinateur distant" + (c.Opt("pw") ? " (mot de passe écrit dans la commande)" : "")),
        ["psftp"] = c => c.Args.Count == 0 || !c.Args.Any(a => a.Contains('@')) && !c.Opt("b", "pw", "l") ? null : Note("Psftp.Transfer", c.Opt("pw") ? 40 : 30, "transfert de fichiers avec un ordinateur distant"),
        ["rclone"] = c => c.Word("copy", "sync", "move", "copyto") ? Note("Rclone.Transfer", 40, "envoi de fichiers vers un stockage en ligne") : null,
        ["nc"] = c => c.Opt("e", "c") ? Bad("Netcat.Shell", "ouverture d'une console à distance", 90) : c.Args.Count >= 2 ? Note("Netcat.Use", 40, "outil de connexion réseau brute") : null,
        ["ncat"] = c => c.Opt("e", "c") ? Bad("Netcat.Shell", "ouverture d'une console à distance", 90) : c.Args.Count >= 2 ? Note("Netcat.Use", 40, "outil de connexion réseau brute") : null,
        ["xcopy"] = AdminShareCopy,
        ["robocopy"] = AdminShareCopy,
        ["reg"] = Reg,

        // ---------------------------------------------------------------- Attaque des protections (antivirus, mode sans échec, pilotes)
        ["sc"] = c => c.Word("stop", "delete", "config", "pause", "sdset", "failure") && SecurityService(c)
            ? Bad("Security.ServiceTamper", "tentative d'arrêter ou de modifier un service de sécurité", 90)
            : c.Word("stop", "delete", "config", "pause", "sdset") && OtherAntivirusStop(c) is { } other ? other
            : c.Word("sdset", "config", "stop", "delete") && BackupService(c)
                ? Bad("Security.Backup{~}ServiceTamper", "service de sauvegarde ou de clichés instantanés de Windows bloqué ou arrêté (préparation d'un rançongiciel)", 90)
            : ServiceBinaryPath(c) ?? ServiceChange(c),
        ["net"] = NetStop,
        ["net1"] = NetStop,
        ["taskkill"] = c => c.Args.Any(a => SecurityProcesses.Any(p => a.Contains(p, StringComparison.OrdinalIgnoreCase)))
            ? Bad("Security.ProcessKill", "tentative d'arrêter un programme de sécurité", 90)
            : OtherAntivirusStop(c) is { } other ? other
            : c.Opt("f") && c.After("im") is { } victim && DisruptiveKill(victim) ? Note("Process.ForceKill", 30, $"taskkill force l'arrêt de « {victim} »") : null,
        ["iisreset"] = c => c.Opt("stop") ? Note("Service.WebStop", 40, "arrêt complet du serveur web IIS") : null,
        ["schtasks"] = Schtasks,
        ["psexec"] = PsExec,
        ["psexec64"] = PsExec,
        ["paexec"] = PsExec,
        ["gpg"] = c => (c.Opt("c", "symmetric") || c.Opt("e", "encrypt")) && c.Opt("batch")
            ? Note("Crypt.Batch", 45, "chiffrement de fichiers par gpg, sans aucune interaction") : null,
        ["dcrypt"] = c => Note("Crypt.Disk", 40, "lancement d'un logiciel de chiffrement de disque (DiskCryptor)"),
        ["vssadmin"] = c => c.Word("delete", "resize") ? Bad("Ransom.Shadow{~}Delete", "suppression ou réduction des clichés instantanés de Windows (préparation d'un rançongiciel)", 90) : null,
        ["wbadmin"] = c => c.Word("delete") ? Bad("Ransom.Backup{~}Delete", "suppression des sauvegardes de Windows (préparation d'un rançongiciel)", 90) : null,
        ["diskshadow"] = c => c.Opt("s") ? Note("Shadow.Script", 45, "diskshadow exécute un script de gestion des clichés instantanés") : null,
        ["fltmc"] = c => c.Word("unload", "detach") ? Bad("Security.FilterUnload", "tentative de décharger un pilote de protection", 90) : null,
        ["bcdedit"] = c => c.Args.Any(a => a.Equals("safeboot", StringComparison.OrdinalIgnoreCase)) && c.Opt("set")
            ? Bad("Boot.SafeMode", "redémarrage forcé en mode sans échec, où les protections ne tournent pas (technique de rançongiciel)", 85)
            : c.Opt("set") && c.Args.Any(a => a.Equals("testsigning", StringComparison.OrdinalIgnoreCase) || a.Equals("nointegritychecks", StringComparison.OrdinalIgnoreCase))
                ? Note("Boot.TestSigning", 45, "réglage de démarrage qui autorise des pilotes non vérifiés") : null
    };

    /// <summary>Lanceurs normaux du rapport d'erreur protégé : Windows lui-même.</summary>
    private static readonly HashSet<string> WerParents = new(StringComparer.OrdinalIgnoreCase)
        { "werfault.exe", "wermgr.exe", "svchost.exe", "services.exe", "wininit.exe", "csrss.exe", "smss.exe", "system" };

    /// <summary>
    /// Programmes qui ne sont pas des outils de transfert ou d'exécution, mais dont certains lancements trahissent une attaque
    /// (navigateur piloté à distance, rapport d'erreur protégé détourné). Hors de <see cref="Tools"/> : leurs enfants ne sont pas
    /// traités comme ceux d'un script.
    /// </summary>
    private static readonly Dictionary<string, Func<Ctx, ToolHit?>> Launches = new(StringComparer.OrdinalIgnoreCase)
    {
        ["chrome"] = BrowserLaunch,
        ["msedge"] = BrowserLaunch,
        ["brave"] = BrowserLaunch,
        ["vivaldi"] = BrowserLaunch,
        ["opera"] = BrowserLaunch,
        ["chromium"] = BrowserLaunch,
        // EDR-Freeze (2025) : WerFaultSecure, lancé à la main contre l'antivirus, le fige pendant qu'il « copie sa mémoire ».
        ["werfaultsecure"] = c => c.Parent.Length > 0 && !WerParents.Contains(c.Parent)
            ? Bad("Security.Edr{~}Freeze", $"WerFaultSecure (rapport d'erreur protégé de Windows) est lancé par « {c.Parent} » et non par Windows : technique « EDR-Freeze », qui fige l'antivirus pour agir sans être vu", 90)
            : null
    };

    /// <summary>Navigateurs (lanceurs de leurs propres processus) et outils de test automatisé qui pilotent un navigateur.</summary>
    private static readonly HashSet<string> BrowserParents = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe", "chromium.exe", "launcher.exe", "msedgewebview2.exe",
        "chromedriver.exe", "msedgedriver.exe", "node.exe", "code.exe", "devenv.exe", "python.exe", "pythonw.exe", "java.exe", "javaw.exe"
    };

    /// <summary>Dossier du VRAI profil d'un navigateur (mots de passe, cookies) : « …\Google\Chrome\User Data ».</summary>
    private static readonly string[] RealProfiles =
    {
        U(@"\goo{~}gle\chrome\user data"), U(@"\goo{~}gle\chrome beta\user data"), U(@"\micro{~}soft\edge\user data"),
        U(@"\brave{~}software\brave-browser\user data"), U(@"\viv{~}aldi\user data"), U(@"\chro{~}mium\user data"),
        U(@"\opera{~} software\opera stable"), U(@"\yan{~}dex\yandexbrowser\user data")
    };

    /// <summary>
    /// Navigateur lancé en mode « pilotage à distance » (--remote-debugging-port/pipe) : c'est ainsi que les voleurs de mots de
    /// passe récents (2024-2026) contournent le chiffrement lié à l'application de Chrome, en demandant au navigateur lui-même
    /// de leur livrer cookies et mots de passe. Sur le vrai profil, ou caché (--headless) sans profil désigné : refusé.
    /// </summary>
    private static ToolHit? BrowserLaunch(Ctx c)
    {
        bool debugging = c.OptPrefix("remote-debugging-port", "remote-debugging-pipe");
        string? profile = OptionValue(c, "user-data-dir")?.Trim('"', ' ').ToLowerInvariant().Replace('/', '\\').TrimEnd('\\');
        bool headless = c.OptPrefix("headless");
        bool parentKnown = c.Parent.Length == 0 || BrowserParents.Contains(c.Parent);
        if (debugging)
        {
            bool realProfile = profile is not null && RealProfiles.Any(p => profile.EndsWith(p, StringComparison.Ordinal) || profile.Contains(p + "\\", StringComparison.Ordinal));
            if (realProfile && !parentKnown)
            {
                return Bad("Stealer.Browser{~}Debugging", $"le navigateur est lancé en mode pilotage à distance sur votre vrai profil, par « {c.Parent} » : technique des voleurs de mots de passe pour se faire livrer cookies et mots de passe enregistrés", 90);
            }

            if (profile is null && headless && !parentKnown)
            {
                return Bad("Stealer.Browser{~}Debugging", $"le navigateur est lancé caché (sans fenêtre) en mode pilotage à distance sur le profil par défaut, par « {c.Parent} » : technique des voleurs de mots de passe", 85);
            }

            return parentKnown ? null : Note("Browser.Remote{~}Debugging", realProfile || headless ? 45 : 30,
                $"navigateur lancé en mode pilotage à distance par « {c.Parent} »");
        }

        // Navigateur sans fenêtre qui rend le contenu d'une page à un script : téléchargement qui passe pour de la navigation.
        if (headless && !parentKnown && c.HasUrl && c.OptPrefix("dump-dom", "print-to-pdf", "screenshot"))
        {
            return Note("Browser.Headless{~}Fetch", 45, $"« {c.Parent} » fait lire une page Internet par le navigateur, sans fenêtre");
        }

        // Extension chargée hors de la boutique depuis un dossier ordinaire, par un autre programme que le navigateur.
        string? extension = OptionValue(c, "load-extension")?.Trim('"', ' ').ToLowerInvariant();
        if (extension is not null && !parentKnown &&
            (extension.Contains(@"\appdata\", StringComparison.Ordinal) || extension.Contains(@"\temp\", StringComparison.Ordinal) ||
             extension.Contains(@"\users\public\", StringComparison.Ordinal) || extension.Contains(@"\programdata\", StringComparison.Ordinal)))
        {
            return Note("Browser.Forced{~}Extension", 60, $"le navigateur est lancé par « {c.Parent} » avec une extension hors boutique, cachée dans un dossier ordinaire (méthode des extensions espionnes)");
        }

        return null;
    }

    /// <summary>Valeur d'une option « --nom=valeur » ou « --nom valeur ».</summary>
    private static string? OptionValue(Ctx c, string name)
    {
        for (int i = 0; i < c.Args.Count; i++)
        {
            if (StripOpt(c.Args[i]) is not { } s || !s.StartsWith(name, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (s.Length > name.Length && s[name.Length] == '=')
            {
                return s[(name.Length + 1)..];
            }

            if (s.Length == name.Length && i + 1 < c.Args.Count)
            {
                return c.Args[i + 1];
            }
        }

        return null;
    }

    /// <summary>Serveurs DNS publics connus (diagnostic courant) : les interroger n'a rien d'anormal.</summary>
    private static readonly HashSet<string> PublicResolvers = new(StringComparer.Ordinal)
    {
        "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220", "94.140.14.14",
        "94.140.15.15", "76.76.2.0", "76.76.10.0", "185.228.168.9", "4.2.2.1", "4.2.2.2", "64.6.64.6"
    };

    /// <summary>« nslookup nom 203.0.113.7 » : serveur DNS désigné à la main, sur Internet, et inconnu.</summary>
    private static ToolHit? Nslookup(Ctx c)
    {
        var plain = c.Args.Where(a => StripOpt(a) is null).Select(a => a.Trim('"')).ToList();
        string? server = plain.Count >= 2 ? plain[1] : null;
        if (server is null || !IsPublicIpv4(server) || PublicResolvers.Contains(server))
        {
            return null;
        }

        bool txt = c.Args.Any(a => a.EndsWith("=txt", StringComparison.OrdinalIgnoreCase));
        return Note("Dns.External{~}Server", txt ? 45 : 35,
            $"nslookup interroge directement le serveur DNS {server}, sur Internet : méthode des fausses vérifications « ClickFix » par DNS (la commande suivante est cachée dans la réponse)");
    }

    private static bool IsPublicIpv4(string s)
    {
        if (!System.Net.IPAddress.TryParse(s, out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || s.Count(ch => ch == '.') != 3)
        {
            return false;
        }

        byte[] b = ip.GetAddressBytes();
        return !(b[0] is 10 or 127 or 0 || b[0] >= 224 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168) ||
                 (b[0] == 169 && b[1] == 254) || (b[0] == 100 && b[1] is >= 64 and <= 127));
    }

    /// <summary>
    /// ClickFix par DNS (Microsoft, février 2026) : la réponse d'un serveur DNS (champ « Name: ») est filtrée puis exécutée
    /// comme une commande. « for /f … in ('nslookup … ^| findstr Name') do %b », « nslookup … | findstr … | cmd ».
    /// </summary>
    private static ToolHit? DnsStager(string body)
    {
        string b = body.ToLowerInvariant();
        int at = b.IndexOf(U("nsl{~}ookup"), StringComparison.Ordinal);
        if (at < 0)
        {
            return null;
        }

        bool filtered = b.Contains("findstr", StringComparison.Ordinal) || b.Contains("for /f", StringComparison.Ordinal) ||
                        b.Contains("select-string", StringComparison.Ordinal) || b.Contains("-match", StringComparison.Ordinal) ||
                        b.Contains(".split(", StringComparison.Ordinal) || b.Contains("name:", StringComparison.Ordinal);
        bool runs = DnsRun().IsMatch(b);
        bool external = RawIpv4().Matches(b[at..]).Any(m => IsPublicIpv4(m.Value) && !PublicResolvers.Contains(m.Value));
        return runs && (filtered || external)
            ? Bad("Dns.Command{~}Stager", "la réponse d'un serveur DNS est filtrée puis exécutée comme une commande (fausse vérification « ClickFix » par DNS)", 90)
            : null;
    }

    private static bool SecurityService(Ctx c) => c.Args.Any(a => SecurityServices.Contains(a.Trim('"'), StringComparer.OrdinalIgnoreCase));

    /// <summary>Services dont un rançongiciel a besoin de se débarrasser : clichés instantanés et sauvegarde de Windows.</summary>
    private static readonly string[] BackupServices = { "vss", "swprv", "wbengine", "sdrsvc" };

    private static bool BackupService(Ctx c) => c.Args.Any(a => BackupServices.Contains(a.Trim('"'), StringComparer.OrdinalIgnoreCase));

    /// <summary>Bases de mots de passe enregistrés (navigateurs, Windows) : les copier n'a pas d'usage honnête.</summary>
    private static readonly string[] CredentialStores =
        { U(@"\log{~}in data"), U(@"\logins{~}.json"), U(@"\key{~}4.db"), U(@"\key{~}3.db"), U(@"\web{~} data"), U(@"\local{~} state"), U(@"\cookies{~}.sqlite") };

    public static bool IsCredentialStore(string path)
    {
        string p = "\\" + path.Trim('"', '\\').ToLowerInvariant().Replace('/', '\\');
        return CredentialStores.Any(s => p.EndsWith(s, StringComparison.Ordinal) || p.Contains(s + "\\", StringComparison.Ordinal));
    }

    /// <summary>« net stop service » : un service de sécurité ou de sauvegarde = refus ; tout autre service = trace.</summary>
    private static ToolHit? NetStop(Ctx c) =>
        !c.Word("stop") ? null
        : SecurityService(c) ? Bad("Security.ServiceTamper", "tentative d'arrêter un service de sécurité", 90)
        : OtherAntivirusStop(c) is { } other ? other
        : BackupService(c) ? Bad("Security.Backup{~}ServiceTamper", "arrêt du service de clichés instantanés ou de sauvegarde (préparation d'un rançongiciel)", 90)
        : Note("Service.Stop", 30, $"arrêt du service « {c.Args.LastOrDefault()?.Trim('"')} »");

    /// <summary>« sc create|config|stop|delete » sans détournement évident : noté (création ou arrêt de service).</summary>
    /// <summary>Autres usages de wmic : désinstallation, commande vers un ordinateur, inventaire (reconnaissance) — notés.</summary>
    private static ToolHit? WmicOther(Ctx c)
    {
        string where = c.OptPrefix("node:") ? " sur un ordinateur désigné (/node)" : "";
        if (c.Word("call") && c.Word("uninstall"))
        {
            if (AntivirusBrands.FirstOrDefault(b => c.Raw.Contains(b, StringComparison.OrdinalIgnoreCase)) is { } brand)
            {
                return Ask("Security.Wmic{~}Uninstall", 70, $"désinstallation silencieuse de l'antivirus {brand} par WMI : méthode courante des rançongiciels");
            }

            return Note("Wmic.Uninstall", 45, $"désinstallation d'un logiciel par WMI{where}");
        }

        // (« wmic cpu get name », « wmic os get caption »… sont d'usage courant dans les logiciels : seules les classes
        // qui servent à préparer une attaque — comptes, processus, correctifs, services, partages — sont notées.)
        string target = c.Args.FirstOrDefault(a => StripOpt(a) is null)?.ToLowerInvariant() ?? "";
        if (c.OptPrefix("node:") || c.Word("get", "list") && WmicReconClasses.Contains(target))
        {
            return Note("Wmic.Inventory", c.OptPrefix("node:") ? 40 : 30, $"inventaire du système par WMI ({target}){where}");
        }

        return null;
    }

    private static readonly string[] AntivirusBrands =
        { "Kaspersky", "Bitdefender", "ESET", "Avast", "Avira", "McAfee", "Norton", "Symantec", "Sophos", "Trend Micro", "Malwarebytes", "F-Secure", "Panda", "Emsisoft", "Webroot", "SentinelOne", "CrowdStrike", "Cylance", "Rempart" };

    private static readonly HashSet<string> WmicReconClasses = new(StringComparer.OrdinalIgnoreCase)
    {
        "useraccount", "group", "sysaccount", "process", "qfe", "service", "startup", "product", "share", "netlogin", "ntdomain",
        "nicconfig", "netuse", "environment", "shadowcopy", "logon", "rdtoggle"
    };

    /// <summary>PsExec : commande lancée sur un ordinateur désigné (\machine), en SYSTEM ou avec un mot de passe écrit dans la commande.</summary>
    private static ToolHit? PsExec(Ctx c)
    {
        if (!c.HasUnc && !c.Args.Any(a => a.StartsWith(@"\\", StringComparison.Ordinal)))
        {
            return null;
        }

        string target = c.Args.First(a => a.StartsWith(@"\\", StringComparison.Ordinal)).TrimStart('\\');
        bool local = target.Equals("localhost", StringComparison.OrdinalIgnoreCase) || target is "127.0.0.1" or ".";
        return c.Opt("p") && !local
            ? Bad("Lateral.Psexec{~}Password", $"PsExec lance une commande sur l'ordinateur « {target} » avec un mot de passe écrit dans la commande (mouvement latéral)", 85)
            : Note("Lateral.Psexec", c.Opt("s") ? 49 : 40, $"PsExec lance une commande sur l'ordinateur « {target} »{(c.Opt("s") ? " avec les droits SYSTEM" : "")}");
    }

    /// <summary>
    /// Arrêt forcé qui dérange : processus de Windows (services, session) ou de serveurs de données et de sauvegarde, que les
    /// rançongiciels arrêtent pour libérer les fichiers à chiffrer. Fermer de force un programme ordinaire n'est pas noté.
    /// </summary>
    private static readonly string[] ServerProcessHints =
        { "sql", "oracle", "mysqld", "postgres", "mongod", "w3wp", "vmms", "vmwp", "veeam", "backup", "exchange", "tomcat", "ocssd", "dbsnmp" };

    private static bool DisruptiveKill(string victim)
    {
        string name = Path.GetFileName(victim.Trim('"', '\'', ' '));
        if (!name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            name += ".exe";
        }

        return (SystemProcessNames.Contains(name) && !name.Equals("notepad.exe", StringComparison.OrdinalIgnoreCase)) ||
               ServerProcessHints.Any(h => name.Contains(h, StringComparison.OrdinalIgnoreCase));
    }

    private static ToolHit? ServiceChange(Ctx c) =>
        c.Word("create") ? Note("Service.Create", 40, "création d'un service Windows (programme lancé avec les droits SYSTEM)")
        : c.Word("stop", "delete") ? Note("Service.Stop", 30, $"arrêt ou suppression d'un service Windows")
        : null;

    /// <summary>Tâches planifiées : la Restauration du système désactivée est refusée ; une création est notée.</summary>
    private static ToolHit? Schtasks(Ctx c)
    {
        string raw = c.Raw.ToLowerInvariant();
        if (c.Opt("change") && c.Opt("disable") && raw.Contains(U(@"\system{~}restore"), StringComparison.Ordinal))
        {
            return Bad("Ransom.Restore{~}Disable", "désactive la tâche de la Restauration du système (plus de points de restauration)", 90);
        }

        if (!c.Opt("create"))
        {
            return null;
        }

        string? run = c.After("tr");
        bool remote = c.Opt("s") && c.After("s") is { } host && !host.Equals("localhost", StringComparison.OrdinalIgnoreCase) && host != "127.0.0.1" && host != ".";
        bool password = c.Opt("rp");
        bool system = (c.After("ru") ?? "").Equals("system", StringComparison.OrdinalIgnoreCase);
        bool atBoot = (c.After("sc") ?? "").ToLowerInvariant() is "onlogon" or "onstart" or "onidle";
        bool shell = run is not null && ServiceInterpreters.Any(i => run.Contains(i, StringComparison.OrdinalIgnoreCase));
        int score = 30 + (system ? 10 : 0) + (atBoot ? 5 : 0) + (shell ? 5 : 0) + (password || c.Opt("s") ? 10 : 0);
        string where = c.Opt("s") ? $" sur l'ordinateur « {c.After("s")} »" : "";
        bool userScript = shell && run!.ToLowerInvariant() is var r &&
                          (r.Contains("%appdata%") || r.Contains("%localappdata%") || r.Contains("%temp%") || r.Contains(@"\appdata\") || r.Contains(@"\temp\") || r.Contains(@"\users\public\"));
        if (userScript)
        {
            return Bad("Persistence.Task{~}Script", $"tâche planifiée qui lance un script d'un dossier de l'utilisateur par un interpréteur (« {Short(run!)} »)", 85);
        }

        return remote && password
            ? Bad("Persistence.Remote{~}Task", $"création d'une tâche planifiée sur un autre ordinateur{where}, avec un mot de passe écrit dans la commande (mouvement latéral)", 85)
            : Note("Persistence.Task", score, $"création d'une tâche planifiée{where}{(system ? " exécutée en SYSTEM" : "")}{(run is null ? "" : $" qui lance « {Short(run)} »")}");
    }

    private static string Short(string s) => s.Length <= 80 ? s : s[..80] + "…";

    /// <summary>Dossier de Windows ou des programmes installés (là où les installateurs déposent leurs fichiers système).</summary>
    private static bool IsSystemLocation(string path)
    {
        string p = path.Trim('"', ' ').ToLowerInvariant();
        return p.Length > 3 && p[1] == ':' && (p[2..].StartsWith(@"\windows\", StringComparison.Ordinal) || p[2..].StartsWith(@"\program files", StringComparison.Ordinal));
    }

    private const long MaxMofBytes = 4 * 1024 * 1024;

    /// <summary>Ce qui donne une action à un fichier WMI : abonnements, consommateurs qui lancent quelque chose, autre fichier appelé.</summary>
    private static readonly string[] MofActions =
    {
        U("__event{~}filter"), U("__filterto{~}consumerbinding"), U("event{~}consumer"), U("__timer{~}instruction"), U("win32_{~}process"), U("script{~}text"),
        U("commandline{~}template"), "#pragma include"
    };

    /// <summary>Définitions que Windows Defender enregistre à chaque mise à jour : dossier fermé aux programmes ordinaires.</summary>
    private static readonly string DefenderPlatform =
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData).TrimEnd('\\') + @"\Microsoft\Windows Defender\Platform\";

    /// <summary>
    /// Ce fichier .mof a-t-il pu être lu en entier, sans rien y trouver qui se déclenche tout seul ? Windows Defender enregistre ainsi
    /// ses définitions à chaque mise à jour, depuis ProgramData (arrêté à tort au labo le 18/12). Illisible, compilé, absent ou
    /// trop gros : non, et la commande reste refusée.
    /// </summary>
    internal static bool IsPlainMof(string path)
    {
        try
        {
            string full = path.Trim('"', ' ');
            if (full.Length < 4 || full[1] != ':' || full[2] != '\\' || new FileInfo(full) is not { Exists: true, Length: > 0 and <= MaxMofBytes })
            {
                return false;
            }

            using var reader = new StreamReader(full, System.Text.Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            string text = reader.ReadToEnd();
            // Zéros entre les lettres (UTF-16 sans marque, fichier compilé) ou caractères illisibles : ce texte n'est pas celui que Windows lira.
            if (text.Contains('\0') || text.Contains('\uFFFD'))
            {
                return false;
            }

            string lower = text.ToLowerInvariant();
            string tight = string.Join(' ', lower.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)).Replace("# pragma", "#pragma", StringComparison.Ordinal);
            return (lower.Contains("class ", StringComparison.Ordinal) || lower.Contains("instance of", StringComparison.Ordinal) || lower.Contains("#pragma", StringComparison.Ordinal)) &&
                   !MofActions.Any(a => tight.Contains(a, StringComparison.Ordinal)) &&
                   // Une bibliothèque branchée sur WMI se charge toute seule, elle aussi : seul Defender y a droit, depuis son dossier.
                   (!lower.Contains(U("__win32{~}provider"), StringComparison.Ordinal) ||
                    Path.GetFullPath(full).StartsWith(DefenderPlatform, StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or System.Security.SecurityException)
        {
            return false;
        }
    }

    /// <summary>
    /// Retire le marqueur « {~} » : nos binaires ne contiennent aucun motif d'attaque d'un seul tenant (sinon les antivirus,
    /// Defender compris, prennent Rempart lui-même pour une menace). Même convention que les règles intégrées.
    /// </summary>
    private static string U(string masked) => masked.Replace("{~}", "", StringComparison.Ordinal);

    private static readonly string[] InlineScript = { U("javas{~}cript:"), U("vbsc{~}ript:") };
    private static readonly string[] HtaCalls =
        { U("mshtml,runhtml{~}application"), U("mshtml.dll,runhtml{~}application"), U("mshtml,#1{~}35"), U("mshtml.dll,#1{~}35") };
    private static readonly string[] LaunchProxies =
        { U("pcwutl.dll,launch{~}application"), U("zipfldr.dll,route{~}thecall"), U("advpack.dll,register{~}ocx"), U("ieadvpack.dll,register{~}ocx"),
          U("desk.cpl,installscreen{~}saver"), U("shell32.dll,shellexec{~}_rundll"), U("shell32,shellexec{~}_rundll") };
    private static readonly string[] UrlOpeners =
        { U("url.dll,fileprotocol{~}handler"), U("url.dll,open{~}url"), U("ieframe.dll,open{~}url"), U("shdocvw.dll,open{~}url") };
    private static readonly string BinPath = U("bin{~}path=");
    private static readonly HashSet<string> UacValues = new(StringComparer.Ordinal)
        { U("enable{~}lua"), U("consentprompt{~}behavioradmin"), U("promptonsecure{~}desktop") };
    private static readonly string RemoteUacValue = U("localaccounttoken{~}filterpolicy");
    private static readonly string UacNotifyValue = U("uacdisable{~}notify");
    private static readonly string MacroWarningsValue = U("vba{~}warnings");

    /// <summary>Extensions des bibliothèques que regsvr32 enregistre honnêtement.</summary>
    private static readonly HashSet<string> LibraryExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".dll", ".ocx", ".ax", ".cpl", ".ime", ".acm", ".drv", ".tsp", ".ds", ".olb", ".tlb", ".exe", ".sys", ".mui", ".wll", ".xll", ".flt", ".vbx"
    };

    private static ToolHit? Regsvr32(Ctx c)
    {
        if (c.Args.Any(a => StripOpt(a) is { } s && s.StartsWith("i:", StringComparison.OrdinalIgnoreCase) && UrlRegex().IsMatch(a)) || c.HasUnc)
        {
            return Bad("Regsvr32.Re{~}mote", "regsvr32 charge du code depuis Internet ou un partage distant", 90);
        }

        // « regsvr32 /s photo.jpg » : du code déguisé en image ou en document, chargé comme une bibliothèque.
        string? target = c.Args.FirstOrDefault(a => StripOpt(a) is null)?.Trim('"');
        string ext = target is null ? "" : SafeExtension(target);
        return ext.Length > 1 && !LibraryExtensions.Contains(ext)
            ? Bad("Regsvr32.Dis{~}guised", $"regsvr32 charge un fichier « {ext} », qui n'est pas une bibliothèque : du code déguisé", 85)
            : null;
    }

    private static ToolHit? Rundll32(Ctx c)
    {
        string raw = c.Raw.ToLowerInvariant();
        if (InlineScript.Any(raw.Contains) || c.HasUnc && c.Args.Count > 0 && IsUnc(c.Args[0]))
        {
            return Bad("Rundll32.Re{~}mote", "rundll32 exécute du code distant ou écrit dans la commande", 90);
        }

        string call = SpacesAroundComma().Replace(raw, ",");
        if (HtaCalls.Any(call.Contains))
        {
            return Bad("Rundll32.Re{~}mote", "rundll32 exécute une application HTML (code écrit dans la commande)", 90);
        }

        // Bibliothèques Windows qui lancent un programme à la place de rundll32 : l'origine du lancement est cachée.
        foreach (string proxy in LaunchProxies)
        {
            if (call.Contains(proxy))
            {
                return Bad("Rundll32.Pro{~}xy", $"rundll32 détourné pour lancer un programme par une bibliothèque Windows ({proxy.Split(',')[0]}) : l'origine du lancement est cachée", 85);
            }
        }

        // url.dll ouvre normalement une adresse Internet ; s'il reçoit un programme, c'est un lanceur déguisé.
        foreach (string opener in UrlOpeners)
        {
            int at = call.IndexOf(opener, StringComparison.Ordinal);
            if (at < 0)
            {
                continue;
            }

            string rest = call[(at + opener.Length)..].Trim().Trim('"');
            string first = rest.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim('"') ?? "";
            if (!rest.Contains("://", StringComparison.Ordinal) && !rest.StartsWith("mailto:", StringComparison.Ordinal) && IsExecutableName(first))
            {
                return Bad("Rundll32.Pro{~}xy", $"rundll32 détourné pour lancer un programme ({Path.GetFileName(first)}) au lieu d'ouvrir une adresse Internet", 80);
            }
        }

        // Bibliothèque chargée depuis un dossier ordinaire (ni Windows, ni Program Files) : notée ; point d'entrée « StartW »
        // (celui des balises de commande à distance les plus répandues) ou fichier qui n'est pas une bibliothèque : refusé.
        string? dll = c.Args.Count > 0 ? c.Args[0].Split(',')[0].Trim('"', ' ') : null;
        if (string.IsNullOrEmpty(dll) || dll.Length < 4 || dll[1] != ':' || IsSystemLocation(dll))
        {
            return null;
        }

        string entry = c.Raw.Contains(',') ? c.Raw[(c.Raw.IndexOf(',') + 1)..].Trim().Split(' ')[0].Trim('"') : "";
        string ext = SafeExtension(dll);
        if (entry.Equals(U("Sta{~}rtW"), StringComparison.OrdinalIgnoreCase))
        {
            return Bad("Rundll32.Beacon{~}Entry", "rundll32 lance le point d'entrée « StartW » d'une bibliothèque inconnue (porte dérobée de commande à distance)", 90);
        }

        return ext.Length > 1 && !LibraryExtensions.Contains(ext)
            ? Bad("Rundll32.Dis{~}guised", $"rundll32 charge un fichier « {ext} », qui n'est pas une bibliothèque : du code déguisé", 85)
            : Note("Rundll32.UserDll", 45, $"rundll32 charge une bibliothèque d'un dossier ordinaire ({Path.GetFileName(dll)})");
    }

    private static readonly string[] ServiceInterpreters =
        { U("power{~}shell"), "pwsh", "cmd.exe", "cmd /", U("msh{~}ta"), U("wscr{~}ipt"), U("cscr{~}ipt"), U("rundll{~}32"), U("regsvr{~}32"), U("cert{~}util"), U("bits{~}admin") };

    /// <summary>« sc config|create service binPath= … » : programme d'un service remplacé par une commande ou un programme exposé.</summary>
    [GeneratedRegex(@"\btype\s*=\s*""?(?:kernel|filesys)\b")]
    private static partial Regex DriverServiceType();

    private static ToolHit? ServiceBinaryPath(Ctx c)
    {
        if (!c.Word("config", "create"))
        {
            return null;
        }

        string raw = c.Raw.ToLowerInvariant();
        int at = raw.IndexOf(BinPath, StringComparison.Ordinal);
        if (at < 0)
        {
            return null;
        }

        string path = raw[(at + 8)..].TrimStart(' ', '"');
        path = path.Length > 400 ? path[..400] : path;
        if (ServiceInterpreters.Any(i => path.Contains(i, StringComparison.Ordinal)))
        {
            return Bad("Persistence.Service{~}Command", "le programme d'un service Windows est remplacé par une commande (PowerShell, cmd…) : exécution cachée avec les droits SYSTEM", 85);
        }

        bool exposed = path.Contains(@"\users\", StringComparison.Ordinal) || path.Contains(@"\temp\", StringComparison.Ordinal) ||
                       path.Contains(@"\appdata\", StringComparison.Ordinal) || path.Contains(@"\programdata\", StringComparison.Ordinal) ||
                       path.Contains(@"\public\", StringComparison.Ordinal);

        // Service de type pilote noyau (« type= kernel ») : c'est ainsi qu'une attaque « BYOVD » charge un pilote vulnérable
        // pour éteindre l'antivirus depuis le noyau. Depuis un dossier ordinaire, on bloque avant que le pilote ne se charge.
        if (c.Word("create") && DriverServiceType().IsMatch(raw))
        {
            return exposed
                ? Bad("Driver.Service{~}Install", "un pilote noyau est installé depuis un dossier ordinaire : technique des attaques « BYOVD » qui éteignent l'antivirus depuis le noyau", 85)
                : !path.Contains(@"\windows\system32\drivers\", StringComparison.Ordinal)
                    ? Note("Driver.Service{~}Install", 50, "installation d'un pilote noyau en ligne de commande, hors du dossier des pilotes de Windows")
                    : null;
        }

        return exposed && c.Word("config")
            ? Bad("Persistence.Service{~}Hijack", "le programme d'un service Windows existant est remplacé par un programme d'un dossier modifiable par tous", 80)
            : null;
    }

    /// <summary>Clés de « Classes » de l'utilisateur qui redéfinissent un programme Windows qui s'élève tout seul (contournement UAC).</summary>
    private static readonly string[] UacBypassClasses =
        { U(@"\classes\ms-set{~}tings\"), U(@"\classes\msc{~}file\shell"), U(@"\classes\exe{~}file\shell"), U(@"\classes\folder\shell\open\com{~}mand"),
          U(@"\classes\launcher.system{~}settings\shell"), U(@"\classes\appx82a6gwre4fdg3bt635tn5ctqjf8{~}msdd2\shell") };

    private static ToolHit? Reg(Ctx c)
    {
        if (c.Raw.Contains("updateringsettingurlfromoc", StringComparison.OrdinalIgnoreCase))
        {
            return Bad("OneDrive.UpdateHijack", "détournement de l'adresse de mise à jour de OneDrive");
        }

        // Copie des ruches qui contiennent les empreintes des mots de passe locaux (SAM, SECURITY, SYSTEM pour la clé).
        int save = c.Args.FindIndex(a => a.Equals("save", StringComparison.OrdinalIgnoreCase) || a.Equals("export", StringComparison.OrdinalIgnoreCase));
        if (save >= 0 && save + 1 < c.Args.Count && IsSecretHive(c.Args[save + 1]))
        {
            return Bad("Security.Hive{~}Dump", $"copie de la ruche « {c.Args[save + 1].Trim('"')} » du registre : elle contient de quoi retrouver les mots de passe des comptes Windows", 90);
        }

        int add = c.Args.FindIndex(a => a.Equals("add", StringComparison.OrdinalIgnoreCase));
        if (add < 0 || add + 1 >= c.Args.Count)
        {
            return null;
        }

        string key = c.Args[add + 1].Trim('"').ToLowerInvariant();
        string value = (c.After("v") ?? "").Trim('"').ToLowerInvariant();
        string data = (c.After("d") ?? "").Trim('"').Trim().ToLowerInvariant();
        bool user = key.StartsWith("hkcu", StringComparison.Ordinal) || key.StartsWith("hkey_current_user", StringComparison.Ordinal);
        if (user && UacBypassClasses.Any(k => (key + "\\").Contains(k, StringComparison.Ordinal)))
        {
            return Bad("Security.Uac{~}Bypass", "redéfinit l'ouverture d'un programme Windows qui s'élève tout seul : contournement du contrôle de compte d'utilisateur (UAC)", 90);
        }

        // Variable « windir » / « systemroot » de l'utilisateur redéfinie : une tâche système qui s'élève seule lancera la commande.
        if (user && key.EndsWith(@"\environment", StringComparison.Ordinal) && value is "windir" or "systemroot")
        {
            return Bad("Security.Uac{~}Bypass", "redéfinit la variable « " + value + " » de l'utilisateur : contournement connu du contrôle de compte d'utilisateur (UAC)", 90);
        }

        // Clé d'installation de Windows : sa seule présence fait taire le journal des événements au redémarrage suivant.
        if (key.EndsWith(U(@"\control\mini{~}nt"), StringComparison.Ordinal))
        {
            return Bad("Security.Event{~}LogOff", "crée une clé qui fait taire le journal de sécurité de Windows : les traces d'une attaque ne seront plus écrites", 90);
        }

        if (key.EndsWith(@"\policies\system", StringComparison.Ordinal))
        {
            if (UacValues.Contains(value) && data is "0" or "0x0" or "0x00000000")
            {
                return Bad("Security.Uac{~}Disable", "désactive ou affaiblit le contrôle de compte d'utilisateur (UAC)", 85);
            }

            if (value == RemoteUacValue && data is "1" or "0x1" or "0x00000001")
            {
                return Bad("Security.Uac{~}Remote", "retire la protection UAC des connexions à distance (préparation d'une propagation)", 85);
            }
        }

        if (key.EndsWith(@"\security center", StringComparison.Ordinal) && value == UacNotifyValue && data is "1" or "0x1" or "0x00000001")
        {
            return Bad("Security.Uac{~}Disable", "masque les avertissements du contrôle de compte d'utilisateur (UAC)", 85);
        }

        if (key.Contains(@"\office\", StringComparison.Ordinal) && value == MacroWarningsValue && data is "1" or "0x1" or "0x00000001")
        {
            return Bad("Security.Office{~}Macros", "active toutes les macros Office sans aucun avertissement (préparation d'un document piégé)", 85);
        }

        // Restauration du système désactivée par stratégie ou réglage : plus aucun point de restauration.
        if (key.EndsWith(RestoreKey, StringComparison.Ordinal) && RestoreValues.Contains(value) && data is "1" or "0x1" or "0x00000001")
        {
            return Bad("Ransom.Restore{~}Disable", "désactive la Restauration du système (plus de points de restauration : préparation d'un rançongiciel)", 90);
        }

        // Démarrage automatique : Run, RunOnce, RunOnceEx, stratégie Explorer\Run, programme lancé au démarrage du système.
        if (AutostartKeys.Any(k => key.Contains(k, StringComparison.Ordinal)))
        {
            // Interpréteur, script ou dossier temporaire / public : aucun logiciel installé ne s'inscrit ainsi.
            bool script = ServiceInterpreters.Any(i => data.Contains(i, StringComparison.Ordinal)) ||
                          new[] { ".vbs", ".vbe", ".js", ".jse", ".bat", ".cmd", ".ps1", ".hta", ".wsf" }.Any(e => data.Contains(e, StringComparison.Ordinal)) ||
                          data.Contains(@"\temp\", StringComparison.Ordinal) || data.Contains("%temp%", StringComparison.Ordinal) ||
                          data.Contains(@"\users\public\", StringComparison.Ordinal);
            bool userFolder = data.Contains(@"\appdata\", StringComparison.Ordinal) || data.Contains(@"\programdata\", StringComparison.Ordinal);
            return script
                ? Bad("Persistence.Run{~}KeyScript", $"inscrit au démarrage de Windows un script ou un programme d'un dossier temporaire (« {Short(data)} »)", 80)
                : Note("Persistence.Run{~}Key", userFolder ? 49 : 45, $"inscrit un programme au démarrage de Windows (« {Short(data)} »)");
        }

        // Menu contextuel de l'Explorateur (clic droit) : chaque ouverture du menu lance la commande inscrite.
        if ((key.StartsWith("hkcr", StringComparison.Ordinal) || key.StartsWith("hkey_classes_root", StringComparison.Ordinal) || key.Contains(@"\software\classes\", StringComparison.Ordinal)) &&
            key.Contains(@"\shell\", StringComparison.Ordinal) && key.EndsWith(@"\command", StringComparison.Ordinal))
        {
            return Note("Persistence.Shell{~}Command", 45, $"ajoute une commande au menu de l'Explorateur (« {Short(data)} »)");
        }

        // Service hébergé par svchost : bibliothèque de service ou nouveau groupe svchost (technique de porte dérobée).
        if (value == "servicedll" || key.EndsWith(@"\currentversion\svchost", StringComparison.Ordinal))
        {
            return Note("Persistence.Service{~}Dll", 45, "inscrit une bibliothèque chargée par svchost comme service Windows");
        }

        return null;
    }

    private static readonly string RestoreKey = U(@"\system{~}restore");
    private static readonly HashSet<string> RestoreValues = new(StringComparer.Ordinal) { U("disable{~}sr"), U("disable{~}config") };
    private static readonly string[] AutostartKeys =
    {
        U(@"\currentversion\ru{~}n"), U(@"\policies\explorer\ru{~}n"), U(@"\control\bootverification{~}program"),
        U(@"\terminal server\wds\rdpwd")
    };

    private static bool IsSecretHive(string arg)
    {
        string k = arg.Trim('"').ToLowerInvariant().TrimEnd('\\');
        return k.EndsWith(U(@"\security\policy\sec{~}rets"), StringComparison.Ordinal) || k.EndsWith(U(@"\security\ca{~}che"), StringComparison.Ordinal) || k.EndsWith(@"\sam\sam\domains", StringComparison.Ordinal) || k is @"hklm\sam" or @"hklm\security" or @"hklm\system" or @"hkey_local_machine\sam" or @"hkey_local_machine\security" or @"hkey_local_machine\system";
    }

    private static readonly HashSet<string> Shells = new(StringComparer.OrdinalIgnoreCase) { "cmd", "powershell", "pwsh", "powershell_ise" };

    /// <summary>Plafond des outils cités DANS la commande d'un terminal : chacun sera jugé lui-même à son propre lancement.</summary>
    private const int EmbeddedCap = 25;

    /// <summary>Outil connu du juge : son lancement est toujours examiné (même s'il est signé Microsoft).</summary>
    public static bool IsWatchedTool(string imagePath) => Tools.ContainsKey(ToolName(imagePath));

    /// <summary>
    /// Outils Sysinternals au nom caractéristique : tous sont signés par Microsoft. Un programme qui porte l'un de ces noms
    /// sans cette signature est déguisé (voleur de mots de passe rangé sous le nom d'un outil d'administration, par exemple).
    /// Les noms trop communs (strings, du, sync, whois, handle...) sont exclus : d'autres logiciels les emploient.
    /// </summary>
    private static readonly HashSet<string> SysinternalsNames = new(new[]
        {
            "accesschk", "accessenum", "adexplorer", "autologon", "autoruns", "autorunsc", "bginfo", "dbgview", "disk2vhd",
            "listdlls", "livekd", "logonsessions", "notmyfault", "pipelist", "procexp", "procmon", "psfile", "psgetsid",
            "psinfo", "pskill", "pslist", "psloggedon", "psloglist", "pspasswd", "psping", "psservice", "psshutdown",
            "pssuspend", "rammap", "regjump", "sdelete", "shellrunas", "sigcheck", "sysmon", "tcpvcon", "tcpview", "vmmap",
            "winobj", "zoomit", U("p{~}sexec"), U("p{~}sexesvc"), U("p{~}rocdump")
        }.SelectMany(n => new[] { n, n + "64", n + "64a" }), StringComparer.OrdinalIgnoreCase);

    public static bool IsSysinternalsName(string imagePath) => SysinternalsNames.Contains(ToolName(imagePath));

    /// <summary>
    /// Commande de Windows lui-même, à ne jamais confondre avec une attaque passée qui lui ressemble (mémoire immunitaire) :
    /// Windows Update qui charge son propre fournisseur de déploiement.
    /// </summary>
    public static bool IsBenignSystemInvocation(string imagePath, string? commandLine)
    {
        if (string.IsNullOrEmpty(commandLine) || !ToolName(imagePath).Equals("wuauclt", StringComparison.OrdinalIgnoreCase) ||
            !imagePath.StartsWith(Environment.SystemDirectory + "\\", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var args = Split(commandLine);
        if (args.Count > 0)
        {
            args.RemoveAt(0);
        }

        var ctx = new Ctx { Name = "wuauclt", Args = args, Raw = string.Join(' ', args) };
        return ctx.OptPrefix("updatedeploymentprovider") && IsWindowsUpdateProvider(ctx.After("updatedeploymentprovider"));
    }

    /// <summary>Extension d'un fichier qui s'exécute (programme, script, raccourci, image disque).</summary>
    public static bool IsExecutableName(string path) => ExecutableExtensions.Contains(SafeExtension(path), StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Examine le lancement d'un programme. <paramref name="checkRenamed"/> : vérifier aussi qu'il n'est pas un outil renommé.
    /// <paramref name="running"/> : le programme tourne vraiment. Sinon son chemin vient d'un fichier analysé (un raccourci, par
    /// exemple) et peut désigner l'ordinateur d'un pirate : Rempart ne va jamais y voir.
    /// </summary>
    public static List<ToolHit> Analyze(string imagePath, string? commandLine, string? parentImagePath, bool checkRenamed = true, bool running = false)
    {
        var hits = new List<ToolHit>();
        string cmd = commandLine ?? "";
        string name = ToolName(imagePath);
        var args = Split(cmd);
        if (args.Count > 0)
        {
            args.RemoveAt(0); // le programme lui-même
        }

        var ctx = new Ctx { Name = name, Args = args, Raw = string.Join(' ', args), Parent = Path.GetFileName(parentImagePath ?? "") };

        // Options qui font lancer un autre programme par un navigateur ou une application bâtie dessus, quel que soit son nom.
        if (ChromiumLauncher(ctx) is { } launcher)
        {
            hits.Add(launcher);
            return hits;
        }

        // Outil Windows copié sous un autre nom : jugé sous son vrai nom.
        string? original = checkRenamed && (running || !Util.LocalFile.IsRemote(imagePath)) && !Tools.ContainsKey(name) && !Shells.Contains(name) ? OriginalTool(imagePath) : null;
        if (Brought(imagePath, name, ctx, original) is { } brought)
        {
            hits.Add(Judge(original is not null && Catalog.ContainsKey(original) ? original : name, ctx) is { } own && own.Score > brought.Score ? own : brought);
            return hits;
        }

        if (original is not null && !original.Equals(name, StringComparison.OrdinalIgnoreCase))
        {
            if (Tools.ContainsKey(original))
            {
                var hit = Judge(original, ctx);
                hits.Add(hit is { Score: >= 80 }
                    ? hit with { Description = $"{hit.Description} (outil « {original} » renommé en « {name} »)" }
                    : new ToolHit("Renamed." + original, ThreatCategory.Evasion, Math.Max(45, hit?.Score ?? 0), $"outil Windows « {original} » renommé en « {name} »"));
                return hits;
            }

            if (Shells.Contains(original))
            {
                hits.Add(new ToolHit("Renamed." + original, ThreatCategory.Evasion, 45, $"terminal Windows « {original} » renommé en « {name} »"));
            }
        }

        if (Known(name))
        {
            if (Judge(name, ctx) is { } hit)
            {
                hits.Add(hit);
            }

            return hits;
        }

        if (SecurityKiller(name, ctx) is { } killer)
        {
            hits.Add(killer);
            return hits;
        }

        if (Disguised(imagePath, name, ctx) is { } disguised)
        {
            hits.Add(disguised);
            return hits;
        }

        if (Launches.TryGetValue(name, out var launch))
        {
            if (launch(ctx) is { } hit)
            {
                hits.Add(hit);
            }

            return hits;
        }

        if (Shells.Contains(name))
        {
            AnalyzeShell(name, cmd, hits);
            return hits;
        }

        return hits;
    }

    /// <summary>Programme non approuvé lancé avec une adresse Internet et un chemin local : téléchargeur probable (simple trace).</summary>
    public static ToolHit? UnknownDownloader(string imagePath, string? commandLine)
    {
        var args = Split(commandLine ?? "");
        if (args.Count < 2 || Tools.ContainsKey(ToolName(imagePath)))
        {
            return null;
        }

        args.RemoveAt(0);
        bool url = args.Any(a => UrlRegex().IsMatch(a));
        string? local = args.FirstOrDefault(a => a.Length > 3 && a[1] == ':' && a[2] == '\\');
        return url && local is not null
            ? new ToolHit("Unknown.Downloader", ThreatCategory.Downloader, 35, $"programme inconnu lancé avec une adresse Internet et un fichier à écrire ({local})", local)
            : null;
    }

    private static readonly string[] AgentServers = { U("ser{~}ver"), "url", "host", U("re{~}lay"), "hub", U("endp{~}oint"), U("managem{~}ent-url"), U("serve{~}r-url"), U("contr{~}oller"), U("gat{~}eway"), U("bac{~}kend"), U("ap{~}i-url"), U("con{~}nect") };
    private static readonly string[] AgentKeys =
    {
        U("to{~}ken"), "key", "auth", U("aut{~}hkey"), U("aut{~}h-key"), U("auth{~}-token"), U("sec{~}ret"), U("enrol{~}l-token"), U("enrollme{~}nt-token"), U("enrollm{~}ent-key"), U("instal{~}l-token"), U("insta{~}ll-key"),
        U("acces{~}s-key"), U("acces{~}s-token"), U("agen{~}t-key"), U("sit{~}e-key"), U("or{~}g-key"), U("inv{~}ite"), U("pairin{~}g-code"), U("registrat{~}ion-token")
    };
    private static readonly string[] AgentSilence = { U("sil{~}ent"), U("qu{~}iet"), U("verys{~}ilent"), U("unatt{~}ended"), U("hid{~}den"), U("n{~}o-ui"), "noui", U("non-int{~}eractive"), U("noninte{~}ractive"), "s", "q", "qn" };
    private static readonly string[] AgentVerbs = { U("ins{~}tall"), U("ser{~}vice"), U("regi{~}ster"), U("enr{~}oll"), U("se{~}tup"), U("dae{~}mon"), U("instal{~}l-service") };

    /// <summary>
    /// Programme inconnu que l'on installe sans rien montrer, en lui donnant un serveur à appeler et une clé d'inscription : c'est ainsi que se
    /// pose un outil de prise de contrôle à distance, quel que soit son nom (labo du 26/12 : un outil inconnu de toutes les listes). Un
    /// administrateur fait le même geste, mais il le tape lui-même : seul, l'indice ne met rien en pause.
    /// </summary>
    public static ToolHit? UnknownRemoteAgent(string? commandLine)
    {
        string? server = null;
        bool key = false, silent = false, installs = false;
        var args = Split(commandLine ?? "");
        for (int i = 1; i < args.Count && i < 60; i++)
        {
            string arg = args[i];
            if (!arg.StartsWith('-') && !arg.StartsWith('/'))
            {
                installs |= AgentVerbs.Contains(arg, StringComparer.OrdinalIgnoreCase);
                continue;
            }

            string name = arg.TrimStart('-', '/');
            int cut = name.IndexOfAny(['=', ':']);
            string value = cut > 0 ? name[(cut + 1)..] : i + 1 < args.Count && !args[i + 1].StartsWith('-') ? args[i + 1] : "";
            name = cut > 0 ? name[..cut] : name;
            installs |= AgentVerbs.Contains(name, StringComparer.OrdinalIgnoreCase);
            silent |= AgentSilence.Contains(name, StringComparer.OrdinalIgnoreCase);
            key |= value.Length >= 8 && AgentKeys.Contains(name, StringComparer.OrdinalIgnoreCase);
            if (server is null && value.Contains('.') && AgentServers.Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                server = value.Length > 120 ? value[..120] + "…" : value;
            }
        }

        return server is not null && key && silent && installs
            ? new ToolHit(U("Unknown.Remote{~}Agent"), ThreatCategory.Backdoor, 40,
                $"programme inconnu installé en silence avec un serveur à appeler et une clé d'inscription, comme un outil de prise de contrôle à distance ({server})", null)
            : null;
    }

    // ------------------------------------------------------------------ Terminaux : ce qu'ils font eux-mêmes

    private static void AnalyzeShell(string shell, string commandLine, List<ToolHit> hits)
    {
        string body = commandLine;
        bool isCmd = shell.Equals("cmd", StringComparison.OrdinalIgnoreCase);
        if (isCmd)
        {
            var m = CmdSwitch().Match(commandLine);
            if (!m.Success)
            {
                return;
            }

            body = commandLine[(m.Index + m.Length)..].Trim().Replace("^", "");
            if (body.Length > 1 && body[0] == '"' && body[^1] == '"')
            {
                body = body[1..^1];
            }
        }
        else if (CommandLineAnalyzer.ExtractEncodedCommand(commandLine) is { } decoded)
        {
            body = decoded;
        }
        else if (CommandLineAnalyzer.InlineScript(commandLine) is { } inline)
        {
            body = inline; // le script lui-même (« & {…} », « -Command … »), sans le nom du programme ni ses options
        }

        if (ScriptTransfer.Propagation(body) is { } spread)
        {
            hits.Add(spread);
        }

        if (DnsStager(body) is { } dns)
        {
            hits.Add(dns);
        }

        if (isCmd && ShellTrick(body) is { } trick)
        {
            hits.Add(trick);
        }

        if (body.Contains(U("ms-app{~}installer:"), StringComparison.OrdinalIgnoreCase) && body.Contains("source=", StringComparison.OrdinalIgnoreCase))
        {
            hits.Add(Note("AppInstaller.Url", 45, "ouvre l'installateur d'applications de Windows sur un paquet venu d'Internet"));
        }

        int embedded = 0;
        ToolHit? best = null;
        bool insideAdminShare = false;
        var written = new List<string>();
        bool ranWritten = false;

        foreach (string segment in SplitSegments(body, isCmd))
        {
            var tokens = Split(segment);
            while (tokens.Count > 0 && (tokens[0].TrimStart('@', '(').ToLowerInvariant() is "call" or "" or "&" or "start-process" or "saps" ||
                                        tokens[0].Equals("start", StringComparison.OrdinalIgnoreCase)))
            {
                bool start = tokens[0].Equals("start", StringComparison.OrdinalIgnoreCase);
                tokens.RemoveAt(0);
                if (start && tokens.Count > 0 && tokens[0].Length == 0)
                {
                    tokens.RemoveAt(0); // start "" programme
                }
            }

            if (tokens.Count == 0)
            {
                continue;
            }

            string verb = tokens[0].TrimStart('@', '(').ToLowerInvariant();

            // Commandes internes du terminal : elles n'ont pas de processus à elles, c'est le terminal qui agit.
            if (isCmd && verb is "copy" or "move" && AdminShareCopy(new Ctx { Name = verb, Args = tokens.Skip(1).ToList(), Raw = segment }) is { } copy)
            {
                hits.Add(copy);
            }

            if (verb is "copy" or "move" or "copy-item" or "cpi" or "cp" or "move-item" && DisguisedCopy(tokens.Skip(1).ToList()) is { } disguise)
            {
                hits.Add(disguise);
            }

            if (verb is "pushd" or "cd" or "chdir" or "push-location" or "set-location" && tokens.Any(IsAdminShare))
            {
                insideAdminShare = true;
            }

            foreach (Match w in EchoToScript().Matches(segment))
            {
                written.Add(Path.GetFileName(w.Groups[1].Value));
            }

            if (verb == "echo" && EchoToFile().Match(segment) is { Success: true } f && EchoTarget(f.Groups[1].Value) is { } target)
            {
                hits.Add(Note("Shell.EchoToFile", 30, $"écrit le fichier « {target} » dans un dossier temporaire avec echo"));
            }

            if (written.Count > 0 && !verb.Equals("echo", StringComparison.OrdinalIgnoreCase) &&
                written.Any(w => w.Length > 3 && segment.Contains(w, StringComparison.OrdinalIgnoreCase)))
            {
                ranWritten = true;
            }

            // Outils externes cités dans la commande : simple trace ici, jugement complet à leur propre lancement.
            for (int i = 0; i < tokens.Count; i++)
            {
                string tool = ToolName(tokens[i].TrimStart('@', '(', '&'));
                if (tool.Length < 2 || !Known(tool) || verb is "echo" or "rem" or "where" or "help")
                {
                    continue;
                }

                var ctx = new Ctx { Name = tool, Args = tokens.Skip(i + 1).ToList(), Raw = string.Join(' ', tokens.Skip(i + 1)) };
                if (Judge(tool, ctx) is { } hit && (best is null || hit.Score > best.Score))
                {
                    best = hit;
                    embedded = Math.Min(EmbeddedCap, hit.Score);
                }

                break;
            }
        }

        if (insideAdminShare && written.Count > 0 && ranWritten)
        {
            hits.Add(Bad("Share.DropAndRun", "écrit un script dans un partage administratif puis l'exécute (propagation)"));
        }
        else if (written.Count > 0 && ranWritten)
        {
            hits.Add(Note("Shell.WriteAndRun", 30, $"écrit un script ({written[0]}) puis l'exécute"));
        }

        if (best is not null)
        {
            hits.Add(best with { Score = embedded });
        }
    }

    /// <summary>Noms de processus de Windows : une copie d'outil qui prend l'un de ces noms se fait passer pour le système.</summary>
    private static readonly HashSet<string> SystemProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "lsass.exe", "svchost.exe", "csrss.exe", "smss.exe", "wininit.exe", "winlogon.exe", "services.exe", "spoolsv.exe", "taskhostw.exe",
        "taskhost.exe", "lsm.exe", "dllhost.exe", "conhost.exe", "explorer.exe", "rundll32.exe", "sihost.exe", "dwm.exe", "ctfmon.exe", "notepad.exe"
    };

    /// <summary>
    /// « copy C:\Windows\System32\cmd.exe %TEMP%\svchost.exe » : un outil de Windows recopié sous un autre nom (pour échapper aux
    /// règles qui le reconnaissent par son nom), ou une bibliothèque déposée dans System32.
    /// </summary>
    private static ToolHit? DisguisedCopy(List<string> args)
    {
        // PowerShell : « ($env:TEMP + '\svchost.exe') » forme un seul chemin, découpé en plusieurs jetons.
        var merged = new List<string>();
        for (int i = 0; i < args.Count; i++)
        {
            string a = args[i];
            if (a.StartsWith('(') && !a.EndsWith(')'))
            {
                var parts = new List<string> { a };
                while (++i < args.Count)
                {
                    parts.Add(args[i]);
                    if (args[i].EndsWith(')'))
                    {
                        break;
                    }
                }

                a = string.Concat(parts.Where(x => x != "+").Select(x => x.Trim('(', ')', '"', '\'', ' ')));
            }

            merged.Add(a);
        }

        args = merged;
        var paths = args.Where(a => a.Length > 0 && a[0] != '/' && !(a[0] == '-' && !a.Contains('\\'))).Select(a => a.Trim('"', '\'', '(', ')')).ToList();
        if (paths.Count < 2)
        {
            return null;
        }

        string src = paths[0].ToLowerInvariant(), dst = paths[1].ToLowerInvariant();
        string srcName = Path.GetFileName(src.Replace("$env:comspec", @"\cmd.exe").Replace("%comspec%", @"\cmd.exe"));
        string dstName = Path.GetFileName(dst.TrimEnd('\\'));
        bool windowsTool = (src.Contains(@"\system32\") || src.Contains(@"\syswow64\") || src.Contains("comspec")) && srcName.EndsWith(".exe", StringComparison.Ordinal);
        if (windowsTool && dstName.Length > 0 && dstName.Contains('.') && !dstName.Equals(srcName, StringComparison.Ordinal))
        {
            return SystemProcessNames.Contains(dstName) || !dstName.EndsWith(".exe", StringComparison.Ordinal)
                ? Bad("Evasion.Disguised{~}Copy", $"copie l'outil Windows « {srcName} » sous le nom « {dstName} » pour se faire passer pour un autre programme", 85)
                : Note("Evasion.Renamed{~}Copy", 45, $"copie l'outil Windows « {srcName} » sous le nom « {dstName} »");
        }

        return srcName.EndsWith(".dll", StringComparison.Ordinal) && !IsSystemLocation(src) && (dst.Contains(@"\system32") || dst.Contains(@"%systemroot%\system32"))
            ? Note("Persistence.System{~}Dll", 45, $"dépose la bibliothèque « {srcName} » dans le dossier système de Windows")
            : null;
    }

    // ------------------------------------------------------------------ Outils détaillés

    private static ToolHit? Curl(Ctx c)
    {
        string? output = null;
        bool remoteName = false, insecure = false, upload = false;
        for (int i = 0; i < c.Args.Count; i++)
        {
            string a = c.Args[i];
            string? next = i + 1 < c.Args.Count ? c.Args[i + 1] : null;
            if (a.StartsWith("--", StringComparison.Ordinal))
            {
                string n = a[2..].ToLowerInvariant();
                string? value = n.Contains('=') ? a[(a.IndexOf('=') + 1)..] : next;
                n = n.Split('=')[0];
                switch (n)
                {
                    case "output": output = value; break;
                    case "remote-name": remoteName = true; break;
                    case "insecure": insecure = true; break;
                    case "upload-file": upload = true; break;
                    case "form": upload |= value?.Contains("=@", StringComparison.Ordinal) == true; break;
                    case "data" or "data-binary" or "data-raw" or "data-ascii" or "data-urlencode": upload |= value?.StartsWith('@') == true; break;
                }

                continue;
            }

            if (a.Length < 2 || a[0] != '-')
            {
                continue;
            }

            for (int k = 1; k < a.Length; k++)
            {
                string? value = k + 1 < a.Length ? a[(k + 1)..] : next;
                bool consumed = true;
                switch (a[k])
                {
                    case 'o': output = value; break;
                    case 'T': upload = true; break;
                    case 'F': upload |= value?.Contains("=@", StringComparison.Ordinal) == true; break;
                    case 'd': upload |= value?.StartsWith('@') == true || value?.Contains(":\\", StringComparison.Ordinal) == true; break;
                    case 'O': remoteName = true; consumed = false; break;
                    case 'k': insecure = true; consumed = false; break;
                    case 'H' or 'A' or 'u' or 'x' or 'X' or 'e' or 'b' or 'c' or 'm' or 'w' or 'r' or 'E' or 'K' or 'y' or 'Y' or 'z' or 'C' or 'D' or 'U' or 't' or 'Q' or 'P' or 'h':
                        break; // option suivie d'une valeur
                    default: consumed = false; break;
                }

                if (consumed)
                {
                    break;
                }
            }
        }

        if (upload && c.Args.Any(a => a.Contains('.') || a.Contains("://", StringComparison.Ordinal)))
        {
            return Note("Curl.Upload", 45, "curl envoie un fichier de cet ordinateur vers un serveur");
        }

        string? url = c.Url;
        if (output is null && !remoteName)
        {
            return null; // simple consultation (affichage) : usage normal
        }

        string destination = output ?? Path.GetFileName((url ?? "").Split('?')[0]);
        bool exec = IsExecutableName(destination);
        int score = 20 + (exec ? 15 : 0) + (insecure ? 20 : 0);
        string d = "\\" + destination.Replace('/', '\\').ToLowerInvariant();
        if (exec && RiskyDestination(d))
        {
            score += 25;
        }
        else if (d.Contains(@"\temp\") || d.Contains("%temp%"))
        {
            score += 10;
        }

        if (url is not null && RawIp().IsMatch(url))
        {
            score += 20;
        }

        if (exec && insecure)
        {
            score = Math.Max(score, 80); // programme téléchargé sans vérifier l'identité du serveur
        }

        string text = $"curl télécharge « {destination} »" + (insecure ? " sans vérifier l'identité du serveur" : "") +
                      (exec ? " (programme ou script)" : "");
        return score >= 80 ? Bad("Curl.Download", text, score) with { Destination = destination } : Note("Curl.Download", Math.Min(49, score), text) with { Destination = destination };
    }

    private static ToolHit? ScriptHost(Ctx c)
    {
        string? target = c.Args.FirstOrDefault(a => a.Length > 0 && a[0] != '/');
        // Scripts d'ouverture de session d'un réseau d'entreprise : lancés par Windows lui-même.
        if (target is null || c.Parent.Equals("gpscript.exe", StringComparison.OrdinalIgnoreCase) || c.Parent.Equals("userinit.exe", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return UrlRegex().IsMatch(target) || IsUnc(target)
            ? Bad("ScriptHost.Remote", "exécution d'un script directement depuis Internet ou un partage distant")
            : IsAlternateStream(target) ? Bad("ScriptHost.HiddenStream", "exécution d'un script caché dans un flux de fichier") : null;
    }

    private static ToolHit? OfficeUrl(Ctx c) =>
        c.Url is { } u && IsExecutableName(u.Split('?')[0]) ? Bad("Office.Download", "un programme Office est détourné pour télécharger un programme") : null;

    private static ToolHit? AdminShareCopy(Ctx c)
    {
        var paths = c.Args.Where(a => a.Length > 0 && a[0] != '/').ToList();
        if (paths.Count < 2 || !paths.Skip(1).Any(IsAdminShare))
        {
            return null;
        }

        return paths.Any(IsExecutableName) || c.Name is "xcopy" or "robocopy" && c.Args.Any(IsExecutableName)
            ? Bad("Share.CopyProgram", "copie un programme ou un script vers le partage administratif d'un ordinateur (propagation)")
            : Note("Share.Copy", 40, "copie des fichiers vers le partage administratif d'un ordinateur");
    }

    // ------------------------------------------------------------------ Reconnaissance des arguments

    private static ToolHit Bad(string id, string text, int score = 85) => new(U(id), CategoryOf(U(id)), Math.Max(80, score), Capital(text) + ".");

    private static ToolHit Note(string id, int score, string text) => new(U(id), CategoryOf(U(id)), Math.Min(49, score), Capital(text) + ".");

    private static ThreatCategory CategoryOf(string id) =>
        id.StartsWith("Persistence.", StringComparison.Ordinal) ? ThreatCategory.Persistence
        : id.StartsWith("Ransom.", StringComparison.Ordinal) ? ThreatCategory.Ransomware
        : id.StartsWith("Evasion.", StringComparison.Ordinal) ? ThreatCategory.Evasion
        : id.StartsWith("Security.", StringComparison.Ordinal) || id.StartsWith("Boot.", StringComparison.Ordinal) || id.Contains("Proxy", StringComparison.Ordinal) ||
          id.Contains("Disguised", StringComparison.Ordinal) ? ThreatCategory.Evasion
        // Outil de Windows qui exécute une bibliothèque désignée (exécution par procuration) : pas un téléchargeur.
        : id.Contains("UserDll", StringComparison.Ordinal) || id.Contains("LoadDll", StringComparison.Ordinal) || id.Contains("LoadCode", StringComparison.Ordinal) ||
          id.StartsWith("Certoc.", StringComparison.Ordinal) || id.StartsWith("Cmstp.", StringComparison.Ordinal) ? ThreatCategory.Evasion
        : id.Contains("Remote", StringComparison.Ordinal) || id.Contains("Share", StringComparison.Ordinal) ? ThreatCategory.Trojan
        : ThreatCategory.Downloader;

    private static string Capital(string s) => s.Length == 0 ? s : char.ToUpperInvariant(s[0]) + s[1..];

    private static string? StripOpt(string arg)
    {
        int i = 0;
        while (i < arg.Length && i < 2 && arg[i] is '-' or '/' or '\u2013' or '\u2014' or '\u2015')
        {
            i++;
        }

        return i > 0 ? arg[i..] : null;
    }

    private static bool IsOpt(string arg, string name) => StripOpt(arg) is { } s && s.Equals(name, StringComparison.OrdinalIgnoreCase);

    /// <summary>Bibliothèque passée à wuauclt par Windows Update lui-même : son nom seul, ou celle de System32.</summary>
    private static bool IsWindowsUpdateProvider(string? dll)
    {
        if (string.IsNullOrWhiteSpace(dll))
        {
            return false;
        }

        dll = dll.Trim('"', ' ');
        const string Provider = "UpdateDeploymentProvider.dll";
        return dll.Equals(Provider, StringComparison.OrdinalIgnoreCase) ||
               dll.Equals(Path.Combine(Environment.SystemDirectory, Provider), StringComparison.OrdinalIgnoreCase) ||
               dll.Equals(@"%windir%\system32\" + Provider, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Chemin réseau (\\serveur\partage), hors chemins locaux spéciaux (\\?\C:\, \\.\).</summary>
    public static bool IsUnc(string path)
    {
        string p = path.Trim('"');
        // « /D:\\serveur\… » est un chemin réseau, mais pas « C:\\dossier » (chemin local aux barres doublées).
        int colon = p.StartsWith("\\\\", StringComparison.Ordinal) ? 0 : p.IndexOf(":\\\\", StringComparison.Ordinal) is var i and > 1 ? i + 1 : -1;
        if (colon < 0 || p.Length < colon + 5)
        {
            return false;
        }

        string u = p[colon..];
        return u[2] is not ('?' or '.' or '\\') && u.IndexOf('\\', 2) > 2;
    }

    public static bool IsAdminShare(string path) => IsUnc(path) && AdminShare().IsMatch(path);

    /// <summary>Fichier caché dans un flux secondaire NTFS (fichier.txt:cache).</summary>
    public static bool IsAlternateStream(string arg)
    {
        string p = arg.Trim('"');
        int colon = p.LastIndexOf(':');
        if (colon < 3 || colon == p.Length - 1 || p.IndexOf('\\', colon) >= 0 || p.Contains("://", StringComparison.Ordinal))
        {
            return false;
        }

        // Chemin complet, ou nom de fichier seul (« notes.txt:cache.vbs ») : dans ce cas l'extension doit être celle d'un fichier
        // courant, et la suite n'être pas un port (« serveur.exemple:8080 »).
        return p[1] == ':' && p[2] == '\\' ||
               p[1] != ':' && StreamCarriers.Contains(SafeExtension(p[..colon])) && p[(colon + 1)..].Any(ch => !char.IsAsciiDigit(ch)) && p[0] is not ('-' or '/');
    }

    private static readonly HashSet<string> StreamCarriers = new(StringComparer.OrdinalIgnoreCase)
    {
        ".txt", ".log", ".exe", ".dll", ".dat", ".ini", ".xml", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".html", ".csv", ".bat", ".cmd"
    };

    private static bool IsSshTarget(string a)
    {
        int at = a.IndexOf('@');
        int colon = a.IndexOf(':', Math.Max(0, at));
        return at > 0 && colon > at || a.StartsWith("scp://", StringComparison.OrdinalIgnoreCase) || colon > 1 && a.Length > 2 && !a.Contains("://", StringComparison.Ordinal) && !a.StartsWith('-');
    }

    public static bool RiskyDestination(string lowerPath) =>
        lowerPath.Contains(@"\users\public\") || lowerPath.Contains(@"\programdata\") || lowerPath.Contains(@"\windows\") ||
        lowerPath.Contains(@"\startup\") || lowerPath.Contains(@"\perflogs\") || lowerPath.Contains(@"\$recycle.bin\") ||
        lowerPath.Contains("%public%") || lowerPath.Contains("%programdata%") || lowerPath.Contains("%windir%") || lowerPath.Contains("%systemroot%");

    private static string ToolName(string pathOrToken)
    {
        string t = pathOrToken.Trim('"', '\'', ' ', ',', ';', ')', '`');
        int cut = t.LastIndexOfAny(new[] { '\\', '/' });
        if (cut >= 0)
        {
            t = t[(cut + 1)..];
        }

        return t.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? t[..^4] : t;
    }

    private static string SafeExtension(string path)
    {
        string p = path.Trim('"', '\'', ' ');
        int dot = p.LastIndexOf('.');
        return dot < 0 || dot < p.LastIndexOfAny(new[] { '\\', '/' }) ? "" : p[dot..];
    }

    /// <summary>Découpe une commande en arguments (guillemets simples et doubles, espaces).</summary>
    public static List<string> Split(string text)
    {
        var list = new List<string>();
        var current = new System.Text.StringBuilder();
        char quote = '\0';
        bool has = false;
        foreach (char ch in text.Length > 32_768 ? text[..32_768] : text)
        {
            if (quote != '\0')
            {
                if (ch == quote)
                {
                    quote = '\0';
                }
                else
                {
                    current.Append(ch);
                }
            }
            else if (ch is '"' || ch is '\'' && current.Length == 0)
            {
                quote = ch;
                has = true;
            }
            else if (char.IsWhiteSpace(ch))
            {
                if (current.Length > 0 || has)
                {
                    list.Add(current.ToString());
                    current.Clear();
                    has = false;
                }
            }
            else
            {
                current.Append(ch);
            }
        }

        if (current.Length > 0 || has)
        {
            list.Add(current.ToString());
        }

        return list;
    }

    /// <summary>Découpe le contenu d'un terminal en commandes successives (&amp;, &amp;&amp;, |, ;, retours à la ligne), hors guillemets.</summary>
    internal static List<string> SplitSegments(string text, bool cmd)
    {
        var list = new List<string>();
        var current = new System.Text.StringBuilder();
        bool quoted = false;
        for (int i = 0; i < text.Length && i < 32_768; i++)
        {
            char ch = text[i];
            if (ch == '"')
            {
                quoted = !quoted;
            }

            bool separator = !quoted && (ch is '&' or '|' or '\n' or '\r' || !cmd && ch is ';' or '{' or '}');
            if (separator)
            {
                if (current.Length > 0)
                {
                    list.Add(current.ToString());
                    current.Clear();
                }
            }
            else
            {
                current.Append(ch);
            }
        }

        if (current.Length > 0)
        {
            list.Add(current.ToString());
        }

        return list.Where(s => !string.IsNullOrWhiteSpace(s)).Take(200).ToList();
    }

    // ------------------------------------------------------------------ Outils renommés

    private static readonly ConcurrentDictionary<string, string> OriginalNames = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Nom d'origine (ressource de version) d'un programme situé hors de Windows et de Program Files.</summary>
    private static string? OriginalTool(string imagePath)
    {
        try
        {
            if (ScanEngine.GetLocationTrust(imagePath) != ScanEngine.LocationTrust.None || !File.Exists(imagePath))
            {
                return null;
            }

            string key = imagePath + "|" + File.GetLastWriteTimeUtc(imagePath).Ticks;
            if (OriginalNames.Count > 4000)
            {
                OriginalNames.Clear();
            }

            string original = OriginalNames.GetOrAdd(key, _ =>
            {
                var info = FileVersionInfo.GetVersionInfo(imagePath);
                // Seuls les outils livrés avec Windows : un curl ou un wget tiers porte légitimement son propre nom.
                return info.CompanyName?.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) == true
                    ? ToolName((info.OriginalFilename ?? "").Replace(".mui", "", StringComparison.OrdinalIgnoreCase))
                    : "";
            });
            return original.Length > 1 ? original : null;
        }
        catch
        {
            return null;
        }
    }

    [GeneratedRegex(@"(?:https?|ftp|file)://[^\s""'<>|]+|\b(?:https?|ftp):\\\\[^\s""'<>|]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UrlRegex();

    [GeneratedRegex(@"://\d{1,3}(?:\.\d{1,3}){3}(?:[:/]|$)", RegexOptions.CultureInvariant)]
    private static partial Regex RawIp();

    [GeneratedRegex(@"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", RegexOptions.CultureInvariant)]
    private static partial Regex RawIpv4();

    /// <summary>Exécution du résultat : « do %b », « do call %%a », « | cmd », « | powershell », iex, Invoke-Expression.</summary>
    private static readonly Regex DnsRunRegex = new(U(@"\bdo\s+(?:call\s+)?%%?~?[a-z]|\|\s*(?:cmd|power{~}shell|pwsh)(?:\.exe)?\b|\bi{~}ex\b|invoke-{~}expression|\|\s*&|&\s*\(\s*\$"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static Regex DnsRun() => DnsRunRegex;

    [GeneratedRegex(@"\\\\[^\\\s""]+\\(?:[a-z]\$|admin\$|ipc\$)(?:\\|""|\s|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AdminShare();

    [GeneratedRegex(@"(?:^|\s)/[ckr]\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CmdSwitch();

    [GeneratedRegex(@">+\s*""?([^\s""&|<>]+\.(?:js|jse|vbs|vbe|wsf|hta|bat|cmd|ps1))\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EchoToScript();

    [GeneratedRegex(@">+\s*""?([^""&|<>]+?)""?\s*(?:$|&|\|)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EchoToFile();

    /// <summary>Fichier écrit par echo dans un dossier temporaire ou public, hors simple texte et hors script (déjà jugés).</summary>
    private static string? EchoTarget(string path)
    {
        string p = path.Trim().Trim('"').ToLowerInvariant();
        bool temp = p.Contains("%temp%") || p.Contains("$env:temp") || p.Contains(@"\temp\") || p.Contains("%public%") || p.Contains(@"\users\public\") || p.Contains(@"\programdata\");
        string ext = SafeExtension(p);
        return temp && ext.Length > 1 && ext is not (".txt" or ".log" or ".ini" or ".xml" or ".json" or ".csv" or ".md" or ".cfg") && !IsExecutableName(p)
            ? Path.GetFileName(p) : null;
    }

    [GeneratedRegex(@"\s*,\s*", RegexOptions.CultureInvariant)]
    private static partial Regex SpacesAroundComma();
}
