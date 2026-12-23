using System.Text.RegularExpressions;
using Rempart.Core.Models;
using Rempart.Core.Util;

namespace Rempart.Core.Engine;

/// <summary>
/// Suite du jugement des outils légitimes : ceux que les attaquants détournent d'après le catalogue LOLBAS
/// (lolbas-project.github.io), vérifié commande par commande avec « --command-coverage ». Trois issues :
///   • refus (≥ 80) quand l'usage n'a pas de raison honnête sur un PC personnel ;
///   • question (50 à 75) pour un outil de développement signé Microsoft, apporté dans un dossier ordinaire ;
///   • note (&lt; 50) pour un usage courant à garder à l'œil : c'est l'enquête qui la relie au reste.
/// </summary>
public static partial class ToolAbuse
{
    /// <summary>Question posée à l'utilisateur : le lancement attend sa réponse (ni refus d'office, ni simple note).</summary>
    private static ToolHit Ask(string id, int score, string text) => new(U(id), CategoryOf(U(id)), Math.Clamp(score, 50, 75), Capital(text) + ".");

    private static readonly string[] OrdinaryFolders =
    {
        @"\temp\", @"\users\public\", @"\programdata\", @"\downloads\", @"\appdata\", @"\perflogs\", @"\$recycle.bin\",
        "%temp%", "%tmp%", "%appdata%", "%localappdata%", "%public%", "%programdata%"
    };

    /// <summary>Dossiers de ProgramData et d'AppData que seuls des installateurs connus remplissent.</summary>
    private static readonly string[] InstallerFolders =
    {
        @"\programdata\package cache\", @"\programdata\chocolatey\", @"\programdata\microsoft\", @"\appdata\local\programs\", @"\appdata\local\microsoft\",
        @"\.nuget\", @"\appdata\local\jetbrains\", @"\.vscode\", @"\scoop\apps\"
    };

    /// <summary>Emplacement où n'importe quel programme peut écrire (ou partage distant) : d'où part presque toute attaque.</summary>
    internal static bool Exposed(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string p = path.Trim('"', '\'', ' ').Replace('/', '\\').ToLowerInvariant();
        return IsUnc(p) || OrdinaryFolders.Any(f => p.Contains(f, StringComparison.Ordinal)) && !InstallerFolders.Any(f => p.Contains(f, StringComparison.Ordinal));
    }

    private static readonly string[] CommandHosts =
    {
        U("power{~}shell"), "pwsh", "cmd.exe", "cmd /", U("msh{~}ta"), U("wscr{~}ipt"), U("cscr{~}ipt"), U("rundll{~}32"), U("regsvr{~}32"), U("cert{~}util"),
        U("bits{~}admin"), "msiexec", "curl "
    };

    /// <summary>Ce texte lance-t-il un interpréteur ou un outil d'attaque courant ?</summary>
    private static bool RunsHost(string? text) => text is not null && CommandHosts.Any(h => text.Contains(h, StringComparison.OrdinalIgnoreCase));

    private static bool ParentIs(Ctx c, params string[] names) => names.Any(n => c.Parent.Equals(n, StringComparison.OrdinalIgnoreCase));

    private static bool Says(Ctx c, params string[] parts) => parts.All(p => c.Raw.Contains(p, StringComparison.OrdinalIgnoreCase));

    private static string? Target(Ctx c) => c.Args.FirstOrDefault(a => StripOpt(a) is null)?.Trim('"', '\'', ' ');

    private static readonly Dictionary<string, Func<Ctx, ToolHit?>> Catalog = new(StringComparer.OrdinalIgnoreCase)
    {
        // ---------------------------------------------------------------- Code glissé dans un autre programme, mémoire copiée
        ["mavinject"] = Injects,
        ["mavinject32"] = Injects,
        ["mavinject64"] = Injects,
        ["rdrleakdiag"] = c => c.OptPrefix("fullmemdmp")
            ? Bad("Security.Memory{~}Copy", "rdrleakdiag (diagnostic des fuites de mémoire) copie toute la mémoire d'un programme : c'est ainsi qu'on vole des mots de passe", 90) : null,
        ["tttracer"] = c => c.OptPrefix("dumpfull") && c.OptPrefix("attach")
            ? Bad("Security.Memory{~}Copy", "tttracer copie toute la mémoire d'un programme en cours", 85)
            : c.Args.Count > 0 ? Note("Trace.Launch", 45, "tttracer (outil de débogage) lance ou observe un autre programme") : null,
        ["ttdinject"] = c => c.OptPrefix("launch", "ddload", "clientscenario")
            ? Bad("Inject.Time{~}Travel", "ttdinject (outil de débogage) lance un programme à la place d'un autre", 85) : null,
        ["wbadmin"] = c => c.Word("backup", "recovery") && (Says(c, @"\ntds") || Says(c, @"system32\config"))
            ? Bad("Security.Hive{~}Dump", "wbadmin sauvegarde les fichiers de Windows qui contiennent les mots de passe des comptes", 90) : null,
        ["ntdsutil"] = c => Says(c, "ifm") || Says(c, "create full")
            ? Bad("Security.Hive{~}Dump", "ntdsutil copie la base des comptes d'un réseau d'entreprise", 90) : null,
        ["dsdbutil"] = c => Says(c, "snapshot")
            ? Bad("Security.Hive{~}Dump", "dsdbutil copie la base des comptes d'un réseau d'entreprise", 85) : null,

        // ---------------------------------------------------------------- Bibliothèque chargée par un programme de Windows
        ["netsh"] = Netsh,
        ["dnscmd"] = c => c.OptPrefix("serverlevelplugindll")
            ? Bad("Persistence.Dns{~}Plugin", "dnscmd branche une bibliothèque sur le serveur DNS : elle s'exécute avec tous les droits", 90) : null,
        ["rasautou"] = c => c.Opt("d") && c.Opt("p")
            ? Bad("Rasautou.LoadDll", "rasautou (ancien outil de connexion) charge une bibliothèque désignée dans la commande", 85) : null,
        ["register-cimprovider"] = c => !c.OptPrefix("path") ? null
            : Exposed(c.After("path")) ? Bad("CimProvider.LoadDll", "Register-CimProvider charge une bibliothèque depuis un dossier ordinaire", 85)
            : Note("CimProvider.LoadDll", 40, "Register-CimProvider enregistre une bibliothèque"),
        ["extexport"] = c => c.Args.Count >= 1
            ? Exposed(c.Args[0]) ? Bad("Extexport.LoadDll", "extexport (Internet Explorer) charge une bibliothèque depuis un dossier ordinaire", 85)
                : Note("Extexport.LoadDll", 45, "extexport (Internet Explorer) charge les bibliothèques du dossier indiqué") : null,
        ["regsvr32"] = c => Says(c, U("scr{~}obj"))
            ? Bad("Regsvr32.Script{~}let", "regsvr32 exécute un script au lieu d'enregistrer une bibliothèque", 90)
            : Exposed(Target(c)) ? Note("Regsvr32.UserDll", 45, $"regsvr32 enregistre une bibliothèque d'un dossier ordinaire ({Path.GetFileName(Target(c)!)})") : null,
        ["rundll32"] = RundllCatalog,
        ["odbcconf"] = c => Says(c, "installdriver") && c.Args.Any(a => a.Split('|', '=').Any(Exposed))
            ? Bad("Odbcconf.LoadDll", "odbcconf installe comme pilote une bibliothèque rangée dans un dossier ordinaire", 85)
            : c.Opt("f") || Says(c, "installdriver") ? Note("Odbcconf.Install", 45, "odbcconf installe un pilote de base de données ou suit un fichier de réponses") : null,
        ["installutil"] = c => Target(c) is not { } dll ? null
            : c.Opt("u") && Says(c, "logtoconsole=false")
                ? Exposed(dll) ? Bad("InstallUtil.LoadDll", "InstallUtil exécute en silence une bibliothèque d'un dossier ordinaire, sous prétexte de la désinstaller", 85)
                    : Note("InstallUtil.LoadDll", 49, "InstallUtil exécute une bibliothèque en silence, sans laisser de trace")
                : Exposed(dll) ? Note("InstallUtil.LoadDll", 45, $"InstallUtil exécute une bibliothèque d'un dossier ordinaire ({Path.GetFileName(dll)})") : null,
        ["regasm"] = DotnetRegistration,
        ["regsvcs"] = DotnetRegistration,
        ["infdefaultinstall"] = c => Target(c) is { } inf ? Inf(inf, "InfDefaultInstall") : null,
        ["cmstp"] = c => c.Args.FirstOrDefault(a => a.TrimEnd('"').EndsWith(".inf", StringComparison.OrdinalIgnoreCase)) is not { } inf ? null
            : InfRunsCode(inf) || Exposed(inf) ? Bad("Cmstp.Profile", "cmstp installe un profil de connexion venu d'un dossier ordinaire (contournement de sécurité connu)", 85)
            : Note("Cmstp.Profile", 45, "cmstp installe un profil de connexion"),
        ["vsls-agent"] = c => c.OptPrefix("agentextensionpath") ? Bad("LiveShare.LoadDll", "l'agent de partage de Visual Studio charge une bibliothèque désignée dans la commande", 85) : null,

        // ---------------------------------------------------------------- Programme lancé à la place d'un autre
        ["pcalua"] = c => c.After("a") is not { } run ? null
            : IsUnc(run) || SafeExtension(run).ToLowerInvariant() is ".dll" or ".cpl"
                ? Bad("Proxy.Pcalua", "l'assistant de compatibilité de Windows est détourné pour lancer un programme distant ou une bibliothèque", 85)
            : c.Parent.Length > 0 && !ParentIs(c, "explorer.exe", "svchost.exe")
                ? Note("Proxy.Pcalua", 45, $"l'assistant de compatibilité de Windows lance « {Short(run)} » à la demande de {c.Parent}") : null,
        ["pcwrun"] = c => Says(c, "$(")
            ? Bad("Proxy.Pcwrun", "l'assistant de compatibilité de Windows reçoit une commande cachée dans un nom de fichier", 90)
            : c.Args.Count > 0 && c.Parent.Length > 0 && !ParentIs(c, "explorer.exe", "svchost.exe")
                ? Note("Proxy.Pcwrun", 45, $"l'assistant de compatibilité de Windows lance un programme à la demande de {c.Parent}") : null,
        ["msdt"] = c => Says(c, "pcwdiagnostic") && c.Opt("af") && !ParentIs(c, "pcwrun.exe", "explorer.exe", "svchost.exe", "sdiagnhost.exe")
            ? Bad("Proxy.Msdt", "l'outil de diagnostic de Windows reçoit des réponses toutes faites pour lancer un programme", 85) : null,
        ["forfiles"] = Forfiles,
        ["explorer"] = Explorer,
        ["conhost"] = HiddenConsole,
        ["openconsole"] = HiddenConsole,
        // (Windows l'appelle lui-même avec « -u Empty » quand il n'y a rien à lancer.)
        ["wlrmdr"] = c => c.After("u") is { Length: > 0 } shown && !shown.Equals("Empty", StringComparison.OrdinalIgnoreCase) && !ParentIs(c, "winlogon.exe") ? Bad("Proxy.Wlrmdr", "la bulle de rappel d'ouverture de session de Windows est détournée pour lancer un programme", 85) : null,
        ["runscripthelper"] = c => c.Word("surfacecheck") ? Bad("Proxy.Runscript{~}helper", "outil de diagnostic détourné pour exécuter un script PowerShell sans contrôle", 85) : null,
        ["scriptrunner"] = c => !c.OptPrefix("appvscript") ? null
            : c.Args.Any(Exposed) ? Bad("Proxy.ScriptRunner", "ScriptRunner lance un script distant ou d'un dossier ordinaire", 85)
            : Note("Proxy.ScriptRunner", 45, "ScriptRunner lance un script ou un programme"),
        ["settingsynchost"] = c => c.OptPrefix("loadandrundiagscript")
            ? Bad("Proxy.SettingSync", "la synchronisation des réglages de Windows est détournée pour lancer un programme", 85) : null,
        ["runexehelper"] = c => c.Args.Count == 0 ? null
            : Exposed(c.Args[0]) ? Bad("Proxy.RunExeHelper", "outil de Windows détourné pour lancer un programme d'un dossier ordinaire", 85)
            : Note("Proxy.RunExeHelper", 45, "outil de Windows qui lance un autre programme à sa place"),
        ["verclsid"] = c => c.Opt("c") && CommandHostParent(c) ? Note("Proxy.Clsid", 45, "un script fait charger un composant de Windows par verclsid") : null,
        ["xwizard"] = c => c.Word("runwizard") && CommandHostParent(c) ? Note("Proxy.Clsid", 45, "un script fait charger un composant de Windows par xwizard") : null,
        ["presentationhost"] = c => Exposed(Target(c)) ? Note("Proxy.Xbap", 45, "ouvre une application web (.xbap) rangée dans un dossier ordinaire") : null,
        ["devicecredentialdeployment"] = c => c.Parent.Length > 0 ? Note("Evasion.Hidden{~}Window", 45, "outil de Windows connu pour cacher la fenêtre d'un script") : null,
        ["vshadow"] = c => c.OptPrefix("exec") ? Bad("Proxy.Vshadow", "vshadow (clichés instantanés) est détourné pour lancer un programme", 85) : null,
        ["agentexecutor"] = c => c.OptPrefix("powershell") && !c.Parent.Contains("intune", StringComparison.OrdinalIgnoreCase)
            ? Note("Proxy.AgentExecutor", 45, "l'agent de gestion de Microsoft lance un script PowerShell") : null,
        ["msdeploy"] = c => Says(c, U("run{~}command")) ? Note("Proxy.MsDeploy", 45, "outil de déploiement web utilisé pour lancer une commande") : null,
        ["mmc"] = c => c.Args.FirstOrDefault(a => a.TrimEnd('"').EndsWith(".msc", StringComparison.OrdinalIgnoreCase)) is { } msc && Exposed(msc)
            ? Note("Mmc.UserConsole", 45, "ouvre une console Windows (.msc) rangée dans un dossier ordinaire : ces fichiers peuvent contenir du code") : null,
        ["hh"] = c => Target(c) is { } help && !c.Raw.StartsWith("-decompile", StringComparison.OrdinalIgnoreCase) && SafeExtension(help).ToLowerInvariant() is var e &&
                      e.Length > 1 && e != ".chm" && ExecutableExtensions.Contains(e, StringComparer.OrdinalIgnoreCase)
            ? Bad("HtmlHelp.Launch", "l'aide de Windows est détournée pour ouvrir un programme", 80)
            : Exposed(Target(c)) ? Note("HtmlHelp.UserFile", 40, "ouvre un fichier d'aide (.chm) d'un dossier ordinaire : ces fichiers peuvent contenir du code") : null,
        ["mshta"] = c => Target(c) is not { Length: > 0 } page || c.HasRemote ? null
            : SafeExtension(page).ToLowerInvariant() is { Length: > 1 } ext && ext is not (".hta" or ".htm" or ".html")
                ? Bad("Mshta.Dis{~}guised", $"mshta exécute un fichier « {ext} » : du code déguisé en fichier ordinaire", 85)
            : Says(c, @":\program files") ? null
            : Note("Mshta.Local", Exposed(page) ? 45 : 35, "ouvre une application HTML (.hta), qui peut tout faire sur l'ordinateur"),

        // ---------------------------------------------------------------- Scripts de Windows détournés
        ["cscript"] = WindowsScript,
        ["wscript"] = WindowsScript,
        ["tar"] = c => c.HasAds ? Bad("Tar.Hidden{~}Stream", "tar range ou extrait des fichiers derrière un autre fichier, où personne ne les voit", 85)
            : c.HasUnc && c.Args.Any(a => a.Contains('x') && a.Length <= 5) ? Note("Tar.Remote", 40, "tar extrait une archive d'un autre ordinateur") : null,
        ["regini"] = c => c.HasAds ? Bad("Regini.Hidden{~}Stream", "regini modifie le registre d'après un texte caché derrière un autre fichier", 85)
            : Exposed(Target(c)) ? Note("Regini.Script", 40, "regini modifie le registre d'après un fichier d'un dossier ordinaire") : null,
        ["winrm"] = c => c.Word("invoke") && c.Word("create") ? Bad("Lateral.Winrm", "lance un programme ou crée un service par la gestion à distance de Windows", 85) : null,

        // ---------------------------------------------------------------- Compilation et outils de développement
        ["msbuild"] = Msbuild,
        ["ngen"] = c => c.HasUrl ? Bad("Ngen.Download", "outil .NET détourné pour télécharger un fichier") : null,
        ["xsd"] = c => c.HasUrl && IsExecutableName(c.Url!) ? Bad("Xsd.Download", "outil de développement détourné pour télécharger un programme") : null,
        ["ecmangen"] = c => c.HasUrl ? Bad("Ecmangen.Download", "outil de développement détourné pour télécharger un fichier") : null,
        ["vslaunchbrowser"] = c => c.HasUrl || c.Args.Any(Exposed) ? Bad("Proxy.VsLaunchBrowser", "outil de Visual Studio détourné pour télécharger ou lancer un programme") : null,
        ["devinit"] = c => c.HasUrl ? Bad("Devinit.Remote", "outil de Visual Studio détourné pour installer un programme depuis Internet") : null,
        ["msxsl"] = c => c.HasUrl ? Bad("Msxsl.Remote", "msxsl exécute une feuille de style venue d'Internet, qui peut contenir du code", 90)
            : c.Args.Count > 0 ? Note("Msxsl.Script", 45, "msxsl applique une feuille de style, qui peut contenir du code") : null,
        ["bginfo"] = c => c.Args.Any(a => (IsUnc(a) || UrlRegex().IsMatch(a)) && a.Contains(".bgi", StringComparison.OrdinalIgnoreCase))
            ? Bad("Bginfo.Remote", "BgInfo lit son réglage sur un ordinateur distant : il peut contenir un script", 85) : null,
        ["cdb"] = Debugger,
        ["ntsd"] = Debugger,
        ["kd"] = Debugger,
        ["windbg"] = Debugger,

        // ---------------------------------------------------------------- Office : téléchargement d'un programme
        ["msaccess"] = OfficeUrl,
        ["outlook"] = OfficeUrl,
        ["visio"] = OfficeUrl,
        ["winproj"] = OfficeUrl,
        ["onenote"] = OfficeUrl,
        ["msoxmled"] = OfficeUrl,
        ["protocolhandler"] = OfficeUrl,
        ["squirrel"] = SquirrelUpdate,
        ["update"] = SquirrelUpdate,
        ["winget"] = c => c.Word("install") && c.OptPrefix("manifest") ? Note("Winget.Manifest", 45, "winget installe un programme décrit par un fichier local, hors du catalogue officiel") : null,

        // ---------------------------------------------------------------- SSH, tunnels et Linux
        ["ssh"] = Ssh,
        ["sftp"] = Ssh,
        ["scp"] = Ssh,
        ["ssh-keygen"] = c => c.After("D") is { } lib && Exposed(lib) ? Bad("Ssh.LoadDll", "ssh-keygen charge une bibliothèque d'un dossier ordinaire", 85) : null,
        ["ssh-add"] = c => c.After("s") is { } lib && Exposed(lib) ? Bad("Ssh.LoadDll", "ssh-add charge une bibliothèque d'un dossier ordinaire", 85) : null,
        ["wsl"] = LinuxShell,
        ["bash"] = LinuxShell,
        ["wsb"] = c => Says(c, "logoncommand") ? Note("Evasion.Sand{~}box", 45, "Windows Sandbox est démarré avec une commande cachée à l'antivirus de ce PC") : null,
        ["devtunnel"] = c => c.Word("host") ? Note("Tunnel.DevTunnel", 45, "ouvre un tunnel qui rend cet ordinateur joignable depuis Internet (Dev Tunnels)") : null,
        ["code"] = c => c.Args.Count > 0 && c.Args[0].Equals("tunnel", StringComparison.OrdinalIgnoreCase) ? CodeTunnel() : null,
        ["code-insiders"] = c => c.Args.Count > 0 && c.Args[0].Equals("tunnel", StringComparison.OrdinalIgnoreCase) ? CodeTunnel() : null,
        ["code-tunnel"] = c => c.Args.Count > 0 && !c.Word("version", "--version", "help", "--help") ? CodeTunnel() : null,
        ["cloudflared"] = c => c.Word("tunnel", "access") ? Note("Tunnel.Cloudflared", 45, "ouvre un tunnel qui rend cet ordinateur joignable depuis Internet (cloudflared)") : null,
        ["ngrok"] = c => c.Word("http", "tcp", "tls", "start") ? Note("Tunnel.Ngrok", 45, "ouvre un tunnel qui rend cet ordinateur joignable depuis Internet (ngrok)") : null,
        ["frpc"] = c => c.Args.Count > 0 ? Note("Tunnel.Frp", 45, "ouvre un tunnel vers un serveur distant (frp)") : null,
        ["chisel"] = c => c.Word("client") ? Says(c, "R:")
            ? Bad("Tunnel.Chisel{~}Reverse", "ouvre un tunnel inversé (chisel) : un ordinateur distant entre dans ce réseau", 85)
            : Note("Tunnel.Chisel", 45, "ouvre un tunnel vers un serveur distant (chisel)") : null,
        ["plink"] = c => c.Opt("R") ? Note("Tunnel.Reverse{~}Ssh", 49, "ouvre un tunnel SSH inversé : un ordinateur distant peut entrer dans celui-ci") : null,

        // ---------------------------------------------------------------- Programmes que Windows élève sans demander
        ["fodhelper"] = SelfElevated,
        ["computerdefaults"] = SelfElevated,
        ["eventvwr"] = SelfElevated,
        ["wsreset"] = SelfElevated,
        ["slui"] = SelfElevated,
        ["sdclt"] = SelfElevated,
        ["iscsicpl"] = SelfElevated,
        ["eudcedit"] = SelfElevated,
        ["odbcad32"] = SelfElevated,
        ["changepk"] = SelfElevated,

        // ---------------------------------------------------------------- Traces effacées, écran et réseau espionnés, reconnaissance
        ["fsutil"] = c => c.Word("usn") && c.Word("deletejournal")
                ? Bad("Ransom.Usn{~}Delete", "efface le journal des fichiers de Windows, qui permet de retrouver ce qui a été modifié ou chiffré", 85)
            : c.Word("setzerodata") ? Bad("Ransom.Zero{~}Data", "remplace le contenu d'un fichier par des zéros : il devient irrécupérable", 80) : null,
        ["auditpol"] = c => c.OptPrefix("clear", "remove") || c.Opt("set") && Says(c, ":disable") && !Says(c, ":enable")
            ? Bad("Security.Audit{~}Off", "éteint l'enregistrement des événements de sécurité de Windows : les traces d'une attaque ne seront plus écrites", 80) : null,
        ["wevtutil"] = c => c.Word("sl", "set-log") && (Says(c, "/e:false") || Says(c, "/enabled:false") || Says(c, "/logfilename:") || Says(c, "/lfn:")) && MainLogs!.Any(l => Says(c, l))
            ? Bad("Security.Event{~}LogOff", "éteint ou déplace un journal de Windows qui garde la trace des attaques", 85) : null,
        ["sdelete"] = SecureDelete,
        ["sdelete64"] = SecureDelete,
        ["cipher"] = c => c.OptPrefix("w:") ? Note("Ransom.Wipe{~}FreeSpace", 45, "efface définitivement l'espace libre : les fichiers supprimés ne pourront plus être récupérés") : null,
        ["psr"] = c => c.Opt("start") && c.After("gui") == "0"
            ? Bad("Spy.Steps{~}Recorder", "l'enregistreur d'actions de Windows est lancé caché : il photographie l'écran à chaque clic", 85) : null,
        ["pktmon"] = c => c.Word("start") ? Note("Spy.Packet{~}Capture", 40, "enregistre ce qui passe sur le réseau (pktmon)") : null,
        ["nmcap"] = c => c.OptPrefix("capture") ? Note("Spy.Packet{~}Capture", 45, "enregistre ce qui passe sur le réseau (nmcap)") : null,
        ["rpcping"] = c => c.Opt("u") && Says(c, "ntlm") && c.After("s") is { } host && host is not ("127.0.0.1" or "localhost")
            ? Bad("Security.Forced{~}Ntlm", $"rpcping force cet ordinateur à envoyer l'empreinte de son mot de passe à « {host} »", 80) : null,
        ["cmdkey"] = c => c.OptPrefix("list") ? Note("Recon.Saved{~}Passwords", 30, "liste les mots de passe réseau enregistrés dans Windows")
            : c.OptPrefix("pass") ? Note("Recon.Saved{~}Passwords", 40, "enregistre un mot de passe réseau écrit dans la commande") : null,
        ["findstr"] = c => Says(c, U("cpass{~}word"))
                ? Bad("Recon.Policy{~}Passwords", "cherche les mots de passe laissés dans les réglages d'un réseau d'entreprise", 90)
            : c.Opt("s", "si", "sim", "spin") && (Says(c, "password") || Says(c, "passwd") || Says(c, "mot de passe"))
                ? Note("Recon.Search{~}Passwords", 45, "cherche des mots de passe dans les fichiers de l'ordinateur") : null,
        ["wmic"] = c => Says(c, "antivirusproduct") ? Note("Recon.Anti{~}virus", 45, "demande à Windows quel antivirus protège l'ordinateur")
            : c.Word("datafile") && c.Word("call") && c.Word("copy") ? Note("Wmic.Copy", 45, "wmic copie un fichier") : null
    };

    /// <summary>
    /// Outils de développement ou d'administration signés par Microsoft, qui savent lancer du code écrit par d'autres. Installés
    /// (Program Files, Visual Studio), rien à dire. Dans un dossier ordinaire, quelqu'un les a apportés : c'est la façon la plus
    /// simple de faire tourner un virus « avec une signature valide ».
    /// </summary>
    private static readonly HashSet<string> BroughtTools = new(StringComparer.OrdinalIgnoreCase)
    {
        "cdb", "ntsd", "kd", "windbg", "dbgsrv", "csi", "rcsi", "fsi", "fsianycpu", "te", "dxcap", "mftrace", "vsjitdebugger", "tracker", "remote",
        "coregen", "wfc", "appcert", "acccheckconsole", "visualuiaverifynative", "xbootmgr", "xbootmgrsleep", "vsdiagnostics", "vsiisexelauncher",
        "testwindowremoteagent", "texttransform", "devtoolslauncher", "pixtool", "intellitrace", "mpiexec", "msxsl", "dnx", "vsls-agent", "adplus",
        "msbuild", "installutil", "regasm", "regsvcs", "aspnet_compiler", "addinutil", "microsoft.workflow.compiler", "msdeploy", "winfile",
        "wfmformat", "vshadow", "appvlp", "agentexecutor", "sqlps", "sqltoolsps", "bginfo", "ilasm", "jsc"
    };

    /// <summary>Un de ces outils tourne depuis un dossier ordinaire, sous son nom ou sous un autre.</summary>
    private static ToolHit? Brought(string imagePath, string name, Ctx c, string? original)
    {
        bool renamed = original is not null && !original.Equals(name, StringComparison.OrdinalIgnoreCase) && BroughtTools.Contains(original);
        if (!renamed && !BroughtTools.Contains(name) || !Exposed(imagePath) || imagePath.Contains(@"\packages\", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return renamed
            ? Ask("Proxy.Renamed{~}Tool", 75, $"l'outil de développement « {original} » de Microsoft tourne sous le nom « {name} », depuis un dossier ordinaire : il sert à lancer du code en se cachant derrière une signature valable")
            : c.Args.Count == 0 ? null
            : Ask("Proxy.Brought{~}Tool", 60, $"« {name} », outil de développement signé par Microsoft, tourne depuis un dossier ordinaire : il sert souvent à lancer du code en se cachant derrière une signature valable");
    }

    /// <summary>
    /// Navigateurs, WebView2, Teams, Copilot et toutes les applications bâties sur Chromium : ces options leur font lancer un
    /// autre programme à la place du leur. Aucun logiciel ne s'en sert chez un particulier.
    /// </summary>
    private static readonly string[] ChromiumLaunchers = { U("--gpu-{~}launcher="), U("--renderer-cmd-{~}prefix="), U("--utility-cmd-{~}prefix="), U("--ppapi-plugin-{~}launcher=") };

    private static ToolHit? ChromiumLauncher(Ctx c)
    {
        foreach (string a in c.Args)
        {
            if (!a.StartsWith("--", StringComparison.Ordinal))
            {
                continue;
            }

            if (ChromiumLaunchers.Any(o => a.Length > o.Length && a.StartsWith(o, StringComparison.OrdinalIgnoreCase)))
            {
                return Bad("Proxy.Chromium", "une option cachée fait lancer un autre programme par le navigateur (ou une application bâtie dessus)", 90);
            }

            string child = U("--browser-sub{~}process-path=");
            if (a.StartsWith(child, StringComparison.OrdinalIgnoreCase) && c.Name.StartsWith("ms", StringComparison.OrdinalIgnoreCase) && Exposed(a[child.Length..]))
            {
                return Bad("Proxy.Chromium", "le navigateur reçoit l'ordre de lancer un programme d'un dossier ordinaire à la place du sien", 90);
            }
        }

        return null;
    }

    /// <summary>Outil du catalogue dont le lancement est retenu le temps d'être jugé (les plus courants, jamais refusés, passent sans attendre).</summary>
    private static readonly HashSet<string> NotHeld = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer", "conhost", "openconsole", "wsl", "bash", "code", "code-insiders", "code-tunnel", "mmc", "hh", "winget", "update", "squirrel", "outlook", "onenote"
    };

    public static bool IsHeldTool(string imagePath) => ToolName(imagePath) is var n && (Tools.ContainsKey(n) || Known(n) && !NotHeld.Contains(n));

    /// <summary>Jugement complet d'un outil : la règle principale et celle du catalogue, la plus sévère l'emporte.</summary>
    private static ToolHit? Judge(string name, Ctx ctx)
    {
        var first = Tools.TryGetValue(name, out var rule) ? rule(ctx) : null;
        var second = Catalog.TryGetValue(name, out var more) ? more(ctx) : null;
        var third = Impact.TryGetValue(name, out var last) ? last(ctx) : null;
        return new[] { first, second, third }.MaxBy(h => h?.Score ?? -1);
    }

    // ------------------------------------------------------------------ Détail

    private static ToolHit? Injects(Ctx c) =>
        c.OptPrefix("injectrunning", "hmodule") && !c.Parent.StartsWith("appv", StringComparison.OrdinalIgnoreCase)
            ? Bad("Inject.Mavin{~}ject", "mavinject glisse une bibliothèque dans un programme déjà ouvert", 90) : null;

    private static bool CommandHostParent(Ctx c) => c.Parent.Length > 0 && (Shells.Contains(ToolName(c.Parent)) || RunsHost(c.Parent));

    private static readonly HashSet<string> SelfElevating = new(StringComparer.OrdinalIgnoreCase)
        { "fodhelper", "computerdefaults", "eventvwr", "wsreset", "slui", "sdclt", "iscsicpl", "eudcedit", "odbcad32", "changepk" };

    /// <summary>Programme que Windows élève sans poser de question : la porte habituelle des contournements de l'UAC.</summary>
    public static bool ElevatesItself(string imagePath) => SelfElevating.Contains(ToolName(imagePath));

    private static ToolHit? SelfElevated(Ctx c) => CommandHostParent(c)
        ? Note("Security.Uac{~}Door", 45, $"{c.Parent} ouvre un programme que Windows élève sans demander : porte habituelle des contournements du contrôle de compte") : null;

    /// <summary>Ruses écrites avec les commandes internes du terminal : elles ne lancent aucun programme, donc aucun outil ne les voit.</summary>
    private static ToolHit? ShellTrick(string body)
    {
        if (StreamRedirect().IsMatch(body))
        {
            return Bad("Shell.Hidden{~}Stream", "écrit ou lit du code caché derrière un autre fichier (flux secondaire), où personne ne le voit", 85);
        }

        if (ComspecSwap().Match(body) is { Success: true } swap && !swap.Groups[1].Value.TrimEnd('"', ' ').EndsWith(@"\cmd.exe", StringComparison.OrdinalIgnoreCase))
        {
            return Bad("Evasion.Com{~}spec", "remplace le terminal de Windows par un autre programme avant de lancer un script système", 85);
        }

        return RemoteType().Match(body) is { Success: true } copy
            ? Note("Shell.Remote{~}Copy", 45, $"recopie un fichier d'un autre ordinateur ou vers lui sans outil de copie ({Short(copy.Value.Trim())})") : null;
    }

    [GeneratedRegex(@"[<>]\s*""?(?:[a-z]:\\)?[^\s"":<>|]+\.(?:txt|log|exe|dll|dat|ini|xml|jpe?g|png|gif|pdf|docx?|bat|cmd|html?):(?!zone\.identifier)[\w.\-]*[a-z_]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StreamRedirect();

    [GeneratedRegex(@"\bset\s+""?comspec=([^&|]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ComspecSwap();

    [GeneratedRegex(@"\btype\s+(?:""?\\\\[^\s""]+""?\s*>\s*\S+|\S+\s*>\s*""?\\\\\S+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RemoteType();

    private static ToolHit CodeTunnel() =>
        Note("Tunnel.VsCode", 45, "ouvre un tunnel VS Code : l'ordinateur devient commandable à distance par un compte GitHub ou Microsoft");

    private static readonly string[] MainLogs = { "security", "system", "powershell", "sysmon", "defender", "taskscheduler", "terminalservices" };

    private static ToolHit? SecureDelete(Ctx c) =>
        Target(c) is null ? null : Note("Ransom.Secure{~}Delete", 45, "efface des fichiers pour qu'on ne puisse jamais les récupérer (SDelete)");

    private static ToolHit? Netsh(Ctx c)
    {
        if (c.Word("add") && c.Word("helper"))
        {
            return Bad("Persistence.Netsh{~}Helper", "netsh enregistre une bibliothèque qui sera chargée à chaque utilisation : démarrage caché connu", 85);
        }

        if (c.Word("portproxy") && c.Word("add"))
        {
            return Note("Tunnel.Port{~}Proxy", 49, "netsh redirige un port de cet ordinateur vers une autre machine");
        }

        if (Says(c, "key=clear"))
        {
            return Note("Recon.Wifi{~}Passwords", 45, "affiche en clair le mot de passe d'un réseau Wi-Fi enregistré");
        }

        if (c.Word("trace") && c.Word("start"))
        {
            return Note("Spy.Packet{~}Capture", 40, "enregistre ce qui passe sur le réseau (netsh)");
        }

        // Porte ouverte dans le pare-feu pour un programme rangé là où n'importe quel virus peut écrire.
        return c.Word("firewall") && c.Word("add") && Says(c, "action=allow") &&
               c.Args.FirstOrDefault(a => a.StartsWith("program=", StringComparison.OrdinalIgnoreCase)) is { } program && Exposed(program[8..])
            ? Note("Security.Firewall{~}Open", 45, $"netsh autorise dans le pare-feu un programme d'un dossier ordinaire ({Path.GetFileName(program.Trim('"'))})") : null;
    }

    private static readonly string[] InfVerbs = { U("launchinf{~}section"), U("installhinf{~}section"), U("setupinfobject{~}installaction") };
    private static readonly string[] PictureViewers = { U("imageview{~}_fullscreen") };
    private static readonly string TypeLibVerb = U("generate{~}typelib");
    private static readonly string ClickOnceVerb = U("shopenverb{~}application");
    private static readonly string ControlVerb = U("control{~}_rundll");

    private static ToolHit? RundllCatalog(Ctx c)
    {
        string call = SpacesAroundComma().Replace(c.Raw.ToLowerInvariant(), ",");
        if (InfVerbs.Any(v => call.Contains(v, StringComparison.Ordinal)))
        {
            string? inf = InfPath().Match(c.Raw) is { Success: true } m ? m.Value.Trim('"', ' ', ',') : null;
            return UrlRegex().IsMatch(c.Raw)
                ? Bad("Rundll32.Inf{~}Remote", "rundll32 suit un fichier d'installation (.inf) venu d'Internet", 90)
                : inf is null ? null : Inf(inf, "rundll32");
        }

        if (c.HasUrl && (PictureViewers.Any(v => call.Contains(v, StringComparison.Ordinal)) || call.Contains(TypeLibVerb, StringComparison.Ordinal)))
        {
            return Bad("Rundll32.Down{~}load", "rundll32 détourne une bibliothèque de Windows pour télécharger un fichier", 85);
        }

        // Application « ClickOnce » : ouverte ainsi par les navigateurs, et de plus en plus par les faux supports techniques.
        if (c.HasUrl && call.Contains(ClickOnceVerb, StringComparison.Ordinal))
        {
            return RawIp().IsMatch(c.Url!)
                ? Bad("ClickOnce.Remote", "installe une application ClickOnce depuis une adresse IP brute", 85)
                : Note("ClickOnce.Install", 45, $"installe une application ClickOnce depuis Internet ({Short(c.Url!)})");
        }

        // Adresse « file: » : la porte d'à côté de url.dll, avec des « ^ » pour brouiller le nom du programme.
        foreach (string opener in UrlOpeners)
        {
            int at = call.IndexOf(opener, StringComparison.Ordinal);
            string rest = at < 0 ? "" : call[(at + opener.Length)..].Trim(' ', '"').Replace("^", "", StringComparison.Ordinal);
            if (rest.StartsWith("file:", StringComparison.Ordinal) && IsExecutableName(rest))
            {
                return Bad("Rundll32.Pro{~}xy", $"rundll32 détourné pour lancer un programme ({rest[(rest.LastIndexOf('/') + 1)..]}) au lieu d'ouvrir une adresse Internet", 85);
            }
        }

        int control = call.IndexOf(ControlVerb, StringComparison.Ordinal);
        bool ordinal = call.Contains("shell32.dll,#44", StringComparison.Ordinal);
        if (control >= 0 || ordinal)
        {
            string item = control >= 0 ? call[(control + ControlVerb.Length)..].Trim(' ', '"') : call[(call.IndexOf("#44", StringComparison.Ordinal) + 3)..].Trim(' ', '"');
            item = item.Split('"')[0].Split(',')[0].Trim();
            return !Exposed(item) ? ordinal && item.Length > 0 ? Note("Rundll32.Control", 45, "rundll32 ouvre un élément du Panneau de configuration par un numéro caché") : null
                : item.EndsWith(".cpl", StringComparison.Ordinal)
                    ? Note("Rundll32.UserControl", 45, $"ouvre un élément du Panneau de configuration rangé dans un dossier ordinaire ({Path.GetFileName(item)})")
                    : Bad("Rundll32.Pro{~}xy", $"rundll32 charge « {Path.GetFileName(item)} » en le faisant passer pour un élément du Panneau de configuration", 85);
        }

        if (call.Contains(".hta", StringComparison.Ordinal) && call.Contains("mshtml", StringComparison.Ordinal))
        {
            return Bad("Rundll32.Pro{~}xy", "rundll32 exécute une application HTML par une bibliothèque d'Internet Explorer", 85);
        }

        if (UrlOpeners.Any(o => call.Contains(o, StringComparison.Ordinal)) && c.Args.FirstOrDefault(a => a.Contains(".url", StringComparison.OrdinalIgnoreCase)) is { } link && Exposed(link))
        {
            return Note("Rundll32.UrlFile", 45, "rundll32 ouvre un raccourci Internet (.url) d'un dossier ordinaire");
        }

        string library = call.Split(',')[0].Trim(' ', '"');
        if (IsAlternateStream(library))
        {
            return Bad("Rundll32.Hidden{~}Stream", "rundll32 charge une bibliothèque cachée derrière un autre fichier", 90);
        }

        if (library.EndsWith(".exe", StringComparison.Ordinal))
        {
            return Note("Rundll32.Program", 45, "rundll32 charge un programme comme si c'était une bibliothèque");
        }

        // Composant désigné par son seul numéro (« -sta {…} ») : ce que fait Windows lui-même, mais pas un script.
        return c.Args.Count > 0 && IsOpt(c.Args[0], "sta") && CommandHostParent(c)
            ? Note("Proxy.Clsid", 45, "un script fait charger un composant de Windows par rundll32, sans dire lequel") : null;
    }

    /// <summary>Fichier d'installation .inf : refusé s'il lance un interpréteur ou charge un script, noté sinon.</summary>
    private static ToolHit? Inf(string inf, string by) =>
        InfRunsCode(inf) ? Bad("Inf.Runs{~}Code", $"{by} suit un fichier d'installation (.inf) qui lance un script ou une commande", 85)
        : Exposed(inf) ? Note("Inf.Install", 45, $"{by} suit un fichier d'installation (.inf) d'un dossier ordinaire") : null;

    private static readonly string[] InfActions = { "runpresetupcommands", "runpostsetupcommands", "registerocxs", "unregisterocxs", "registerdlls" };
    private static readonly string[] InfPayloads =
        { U("scr{~}obj.dll"), U("script{~}:http"), U("power{~}shell"), U("msh{~}ta"), U("wscr{~}ipt"), U("cscr{~}ipt"), U("cert{~}util"), U("bits{~}admin"), U("javas{~}cript:"), ",ni,http" };

    /// <summary>Ce fichier .inf (local, lisible) lance-t-il un interpréteur ? Un fichier d'un autre ordinateur n'est jamais ouvert.</summary>
    internal static bool InfRunsCode(string path)
    {
        try
        {
            string full = Environment.ExpandEnvironmentVariables(path.Trim('"', ' '));
            if (full.Length < 4 || full[1] != ':' || LocalFile.IsRemote(full) || new FileInfo(full) is not { Exists: true, Length: < 2 * 1024 * 1024 })
            {
                return false;
            }

            using var reader = new StreamReader(full, System.Text.Encoding.Latin1, detectEncodingFromByteOrderMarks: true);
            string text = reader.ReadToEnd().ToLowerInvariant();
            return InfActions.Any(a => text.Contains(a, StringComparison.Ordinal)) && InfPayloads.Any(p => text.Contains(p, StringComparison.Ordinal));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or System.Security.SecurityException)
        {
            return false;
        }
    }

    private static ToolHit? DotnetRegistration(Ctx c) =>
        Target(c) is not { } dll || !Exposed(dll) ? null
        : c.Opt("u") ? Bad("Regasm.LoadDll", $"{c.Name} exécute une bibliothèque d'un dossier ordinaire, sous prétexte de la désinscrire", 85)
        : Note("Regasm.LoadDll", 45, $"{c.Name} enregistre une bibliothèque d'un dossier ordinaire ({Path.GetFileName(dll)})");

    /// <summary>« forfiles /m notepad.exe /c "programme" » : un seul fichier visé, et une commande qui ne s'en occupe même pas.</summary>
    private static ToolHit? Forfiles(Ctx c)
    {
        if (c.After("c") is not { Length: > 0 } run)
        {
            return null;
        }

        string low = run.ToLowerInvariant();
        bool aboutFile = low.Contains("@file", StringComparison.Ordinal) || low.Contains("@path", StringComparison.Ordinal) || low.Contains("@fname", StringComparison.Ordinal) ||
                         low.Contains("@relpath", StringComparison.Ordinal) || low.Contains("@ext", StringComparison.Ordinal);
        bool host = RunsHost(low.Replace("cmd /c", "", StringComparison.Ordinal).Replace("cmd.exe /c", "", StringComparison.Ordinal));
        bool single = c.After("m") is { } mask && !mask.Contains('*');
        return !aboutFile && (single || host) || low.Contains("0x22", StringComparison.Ordinal) && host
            ? Bad("Proxy.Forfiles", "forfiles (traitement de fichiers en série) est détourné pour lancer un programme", 80)
            : host ? Note("Proxy.Forfiles", 45, "forfiles lance un interpréteur pour chaque fichier trouvé") : null;
    }

    private static ToolHit? Explorer(Ctx c)
    {
        string? root = c.Args.FirstOrDefault(a => StripOpt(a) is { } s && s.StartsWith("root,", StringComparison.OrdinalIgnoreCase));
        if (root is not null && IsExecutableName(root[(root.IndexOf(',') + 1)..]))
        {
            return Bad("Proxy.Explorer", "l'Explorateur est détourné pour lancer un programme en cachant qui l'a demandé", 85);
        }

        if (c.Args.FirstOrDefault(a => LocalFile.InternetServer(a.Trim('"')) is not null) is { } remote)
        {
            return Note("WebDav.Open", 49, $"ouvre dans l'Explorateur un dossier situé sur Internet ({Short(remote)}) : les fichiers piégés arrivent ainsi sans passer par le navigateur");
        }

        return Target(c) is { } run && IsExecutableName(run) && Exposed(run) && CommandHostParent(c)
            ? Note("Proxy.Explorer", 40, $"un script fait lancer « {Path.GetFileName(run)} » par l'Explorateur, ce qui cache qui l'a demandé") : null;
    }

    /// <summary>« conhost --headless programme » : console sans fenêtre (les terminaux passent, eux, --server ou --signal).</summary>
    private static ToolHit? HiddenConsole(Ctx c)
    {
        if (c.OptPrefix("server", "signal") || c.Args.Count == 0)
        {
            return null;
        }

        string? run = c.Args.FirstOrDefault(a => a.Length > 2 && a[0] is not ('-' or '/') && !a.StartsWith("0x", StringComparison.OrdinalIgnoreCase) && !a.All(char.IsAsciiDigit));
        return run is null ? null
            : c.OptPrefix("headless") ? Note("Evasion.Hidden{~}Console", RunsHost(c.Raw) ? 49 : 45, $"lance « {Short(run)} » dans une console invisible")
            : Note("Proxy.Conhost", 45, $"la console de Windows lance « {Short(run)} » à la place d'un autre programme");
    }

    private static readonly HashSet<string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase) { ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".ws" };

    private static ToolHit? WindowsScript(Ctx c)
    {
        if (Says(c, U("pub{~}prn.vbs"), "script:"))
        {
            return Bad("ScriptHost.Remote", "un script d'imprimante de Windows est détourné pour exécuter du code venu d'Internet", 90);
        }

        if (Says(c, "winrm.vbs") && c.Word("invoke") && c.Word("create"))
        {
            return Bad("Lateral.Winrm", "lance un programme ou crée un service par la gestion à distance de Windows", 85);
        }

        // « wscript //e:vbscript photo.txt » : le moteur est imposé parce que l'extension, elle, ne dit pas que c'est un script.
        return c.OptPrefix("e:") && Target(c) is { } file && c.Args.FirstOrDefault(a => a.Length > 0 && a[0] != '/')?.Trim('"') is { } script &&
               SafeExtension(script) is { Length: > 1 } ext && !ScriptExtensions.Contains(ext) && file.Length > 0
            ? Bad("ScriptHost.Dis{~}guised", $"exécute comme un script un fichier « {ext} » : du code déguisé en fichier ordinaire", 85) : null;
    }

    private static readonly HashSet<string> ProjectExtensions = new(StringComparer.OrdinalIgnoreCase)
        { ".sln", ".slnx", ".slnf", ".proj", ".csproj", ".vbproj", ".fsproj", ".vcxproj", ".sqlproj", ".wixproj", ".targets", ".props", ".rsp", ".metaproj", ".esproj", ".shproj" };

    private static ToolHit? Msbuild(Ctx c)
    {
        if (ParentIs(c, "devenv.exe", "dotnet.exe", "msbuild.exe", "code.exe", "rider64.exe", "cl.exe", "node.exe", "python.exe", "blend.exe", "vsixinstaller.exe"))
        {
            return null;
        }

        string? project = Target(c);
        return project is not null && Exposed(project)
                ? Note("Msbuild.UserProject", 45, "MSBuild construit un projet rangé dans un dossier ordinaire : un projet peut contenir du code qui s'exécute aussitôt")
            : project is not null && SafeExtension(project) is { Length: > 1 } ext && !ProjectExtensions.Contains(ext)
                ? Note("Msbuild.OddProject", 45, $"MSBuild construit un fichier « {ext} », qui n'est pas un projet habituel")
            : null;
    }

    /// <summary>Débogueur qui suit un fichier de commandes : il exécute alors du code écrit dans un simple texte.</summary>
    private static ToolHit? Debugger(Ctx c) =>
        c.Opt("cf", "cfr") ? Note("Proxy.Debugger", 49, "le débogueur de Windows suit un fichier de commandes : il peut exécuter du code écrit dans un simple texte")
        : c.Opt("c") && Says(c, ".shell") ? Bad("Proxy.Debugger", "le débogueur de Windows est détourné pour lancer un programme", 85) : null;

    private static ToolHit? SquirrelUpdate(Ctx c) =>
        c.OptPrefix("update", "download", "updaterollback") && (c.HasUrl && RawIp().IsMatch(c.Url!) || c.Args.Any(a => IsUnc(a[(a.IndexOf('=') + 1)..])))
            ? Bad("Squirrel.Remote", "le programme de mise à jour d'une application va chercher un programme à une adresse inconnue", 85) : null;

    private static readonly string[] SshCommands = { U("proxy{~}command"), U("local{~}command"), U("knownhosts{~}command") };
    private static readonly string[] SshLibraries = { U("pkcs11{~}provider="), U("securitykey{~}provider=") };

    /// <summary>
    /// SSH est livré avec Windows et signé : « ssh -o ProxyCommand=… » lance n'importe quel programme sans jamais se connecter.
    /// Des raccourcis piégés s'en servent depuis 2025 pour démarrer PowerShell ou mshta.
    /// </summary>
    private static ToolHit? Ssh(Ctx c)
    {
        string low = c.Raw.ToLowerInvariant();
        if (SshCommands.Any(o => low.IndexOf(o, StringComparison.Ordinal) is var at and >= 0 && RunsHost(low[at..])))
        {
            return Bad("Ssh.Runs{~}Command", "SSH est détourné pour lancer une commande Windows au lieu de se connecter", 85);
        }

        foreach (string option in SshLibraries)
        {
            int at = low.IndexOf(option, StringComparison.Ordinal);
            if (at >= 0 && Exposed(low[(at + option.Length)..].Split('"', ' ')[0].Replace(@"\\\\", @"\\").Replace("//", @"\\")))
            {
                return Bad("Ssh.LoadDll", "SSH charge une bibliothèque distante ou d'un dossier ordinaire", 85);
            }
        }

        bool program = c.Name.Equals("scp", StringComparison.OrdinalIgnoreCase) && RunsHost(c.After("S")) ||
                       c.Name.Equals("sftp", StringComparison.OrdinalIgnoreCase) && (RunsHost(c.After("D")) || RunsHost(c.After("S")));
        return program ? Bad("Ssh.Runs{~}Command", "un outil SSH est détourné pour lancer une commande Windows", 85)
            : c.Name.Equals("ssh", StringComparison.OrdinalIgnoreCase) && c.Args.Any(a => a is "-R" or "-NR" or "-fNR" || a.StartsWith("-R", StringComparison.Ordinal) && a.Length > 3)
                ? Note("Tunnel.Reverse{~}Ssh", 49, "ouvre un tunnel SSH inversé : un ordinateur distant peut entrer dans celui-ci")
            : SshCommands.Any(o => low.Contains(o, StringComparison.Ordinal))
                ? Note("Ssh.Helper", 30, "SSH passe par un programme intermédiaire pour se connecter") : null;
    }

    private static ToolHit? LinuxShell(Ctx c) =>
        Says(c, "/dev/tcp/") || Says(c, "socat", "exec:")
            ? Bad("Netcat.Shell", "un terminal Linux ouvre une liaison directe avec un autre ordinateur (commande à distance ou vol de fichiers)", 90) : null;

    [GeneratedRegex(@"[^\s,""]+\.inf\b|""[^""]+\.inf""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex InfPath();
}
