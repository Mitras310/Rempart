using Rempart.Core.Models;

namespace Rempart.Core.Engine.Rules;

/// <summary>
/// Règles intégrées. Elles couvrent : fichiers de test, ransomwares, voleurs d'identifiants, outils offensifs,
/// contournement des défenses, téléchargeurs/scripts malveillants, macros, persistance, portes dérobées, mineurs.
/// Chaque motif est coupé à l'INTÉRIEUR par « {~} » (retiré au chargement) : aucun motif complet n'apparaît dans
/// les binaires de Rempart, qui ne peuvent donc pas être pris pour des menaces (par Rempart ou un autre antivirus).
/// </summary>
public static class BuiltInRules
{
    private const FileKind AnyKind = FileKind.Unknown;
    // Les fichiers texte non exécutables (.txt, .xml, .json...) ne déclenchent que les règles « définitives ».
    private const FileKind ScriptLike = FileKind.Script | FileKind.Shortcut;
    private const FileKind ScriptOrDoc = FileKind.Script | FileKind.Shortcut | FileKind.Document;
    private const FileKind PeOnly = FileKind.PE;
    private const FileKind Doc = FileKind.Document;

    // Construction différée : les tableaux de motifs partagés (plus bas) doivent être initialisés avant Build().
    private static readonly Lazy<IReadOnlyList<DetectionRule>> LazyAll = new(Build);

    public static IReadOnlyList<DetectionRule> All => LazyAll.Value;

    private static DetectionRule AnyOf(string id, string name, ThreatCategory category, int score, FileKind targets,
        string description, int minMatches, bool commandLine, params string[] patterns) => new()
    {
        Id = id,
        Name = name,
        Category = category,
        Score = score,
        Targets = targets,
        Description = description,
        MinMatches = minMatches,
        AppliesToCommandLine = commandLine,
        Groups = new[] { patterns }
    };

    private static DetectionRule AllOf(string id, string name, ThreatCategory category, int score, FileKind targets,
        string description, bool commandLine, params string[][] groups) => new()
    {
        Id = id,
        Name = name,
        Category = category,
        Score = score,
        Targets = targets,
        Description = description,
        MinMatches = 1,
        AppliesToCommandLine = commandLine,
        Groups = groups
    };

    private static string[] G(params string[] patterns) => patterns;

    /// <summary>Extensions de code JavaScript / web (fichiers interprétés par Node, Electron ou un navigateur).</summary>
    private static readonly string[] JavaScriptLike = { ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".html", ".htm" };

    private static readonly string[] PsExecute =
        { "i{~}nvoke-expression", "i{~}ex(", "i{~}ex (", "|i{~}ex", "| i{~}ex", "i{~}ex $", "&(g{~}cm", "i{~}nvoke-command -scriptblock" };

    private static readonly string[] PsDownload =
    {
        "d{~}ownloadstring", "d{~}ownloaddata", "n{~}et.webclient", "i{~}nvoke-webrequest", "i{~}nvoke-restmethod",
        "s{~}tart-bitstransfer", "i{~}wr ", "i{~}rm ", "w{~}ebclient).download", "s{~}ystem.net.http.httpclient"
    };

    /// <summary>
    /// Objets Windows Script Host par lesquels un script .js lancé par wscript/cscript exécute des commandes.
    /// (Pas « getObject( » seul : c'est un nom de méthode courant en JavaScript, présent dans VS Code par exemple.)
    /// </summary>
    private static readonly string[] WshObjects =
        { "a{~}ctivexobject", "w{~}script.shell", "s{~}hell.application", "w{~}script.createobject", "w{~}inmgmts:" };

    /// <summary>
    /// Réglages de Defender qu'un attaquant met à « désactivé ». Leur simple NOM ne suffit pas : il figure dans le module
    /// Defender de Microsoft lui-même (« ${DisableRealtimeMonitoring} », « 'DisableRealtimeMonitoring' »), chargé par
    /// Get-MpComputerStatus. Il faut qu'il soit UTILISÉ : paramètre (-Nom), valeur de registre (/v Nom, -Name Nom, "Nom"=dword:1).
    /// </summary>
    private static string[] DefenderDisableUsages()
    {
        string[] names =
        {
            "disablerealtime{~}monitoring", "disableanti{~}spyware", "disableanti{~}virus", "disablebehavior{~}monitoring",
            "disableioav{~}protection", "disablescript{~}scanning", "disableblockat{~}firstseen", "disableonaccess{~}protection"
        };
        var usages = new List<string> { "s{~}et-mppreference -disable" };
        foreach (string name in names)
        {
            usages.AddRange(new[]
            {
                "-" + name, "/v " + name, "/v \"" + name, "-name " + name, "-name '" + name, "-name \"" + name,
                "\"" + name + "\"=dword:00000001",
                // Paramètres groupés (@{ Nom = $true }) et valeur de registre donnée sans -Name.
                name + "=$true", name + " = $true", name + "' 1", name + "\" 1", name + "' -value 1", name + "\" -value 1"
            });
        }

        return usages.ToArray();
    }

    private static DetectionRule Except(string[] extensions, DetectionRule rule)
    {
        rule.ExcludedExtensions = extensions;
        return rule;
    }

    private static DetectionRule Only(string[] extensions, DetectionRule rule)
    {
        rule.Extensions = extensions;
        return rule;
    }

    private static List<DetectionRule> Build()
    {
        var rules = new List<DetectionRule>
        {
            // ------------------------------------------------------------------ Fichiers de test
            Definitive(AnyOf("TEST.EICAR", "Rempart:Test/EICAR", ThreatCategory.Test, 100, AnyKind,
                "Fichier de test antivirus standard EICAR (inoffensif).", 1, false,
                @"X5O!P%@AP[4\PZX54(P^)7CC)7}$EI{~}CAR-STANDARD-ANTI{~}VIRUS-TEST-FILE!$H+H*")),

            Definitive(AnyOf("TEST.REMPART", "Rempart:Test/RempartTestFile", ThreatCategory.Test, 100, AnyKind,
                "Fichier de test Rempart (inoffensif) : sert à vérifier que la protection temps réel fonctionne.", 1, false,
                "REMPART-ANTI{~}VIRUS-TEST-FILE-7F3A9C")),

            // ------------------------------------------------------------------ Ransomware
            AnyOf("RANSOM.SHADOWDELETE", "Rempart:Ransom/ShadowCopyDelete", ThreatCategory.Ransomware, 85, AnyKind,
                "Suppression des clichés instantanés / sauvegardes Windows (préparation typique d'un ransomware).", 1, true,
                "vssadmin{~} delete sha{~}dows", "vssadmin.exe{~} delete sha{~}dows", "delete{~} shadows /all",
                "shadowcopy{~} delete", "win32_shadowcopy | foreach-object{~}{$_.delete()",
                "resize{~} shadowstorage", "wbadmin{~} delete catalog", "wbadmin{~} delete systemstatebackup",
                "wbadmin{~} delete backup"),

            AnyOf("RANSOM.RECOVERY", "Rempart:Ransom/RecoveryDisable", ThreatCategory.Ransomware, 70, AnyKind,
                "Désactivation de la récupération Windows (empêche la restauration après chiffrement).", 1, true,
                "recoveryenabled{~} no", "bootstatuspolicy{~} ignoreallfailures", "reagentc{~} /disable"),

            AnyOf("RANSOM.MULTI", "Rempart:Ransom/AntiRecovery.Multi", ThreatCategory.Ransomware, 95, AnyKind,
                "Plusieurs techniques anti-restauration combinées (comportement de ransomware).", 2, true,
                "delete{~} shadows", "shadowcopy{~} delete", "recoveryenabled{~} no",
                "bootstatuspolicy{~} ignoreallfailures", "wbadmin{~} delete catalog", "resize{~} shadowstorage"),

            AnyOf("RANSOM.NOTE", "Rempart:Ransom/RansomNote", ThreatCategory.Ransomware, 60, PeOnly | ScriptLike,
                "Texte de demande de rançon embarqué.", 3, false,
                "y{~}our files have been encrypted", "a{~}ll your files are encrypted", "y{~}our important files are encrypted",
                "f{~}iles have been encrypted", "t{~}o decrypt your files", "d{~}ecryption key", "d{~}ecrypt your files",
                "p{~}ay the ransom", "t{~}or browser", ".o{~}nion/", "b{~}itcoin wallet", "d{~}o not try to recover",
                "d{~}o not rename encrypted files", "y{~}our network has been penetrated", "u{~}nique decryption",
                "r{~}estore your files", "w{~}ill be lost forever"),

            // ------------------------------------------------------------------ Identifiants / outils offensifs
            Definitive(AnyOf("HACKTOOL.MIMIKATZ", "Rempart:HackTool/Mimikatz", ThreatCategory.HackTool, 100, AnyKind,
                "Outil de vol d'identifiants Windows (Mimikatz ou dérivé).", 2, true,
                "sekurlsa{~}::logonpasswords", "sekurlsa{~}::", "lsadump{~}::", "kerberos{~}::golden",
                "privilege{~}::debug", "gentil{~}kiwi", "mimi{~}katz", "mimi{~}lib", "kiwi_{~}passwords",
                "token{~}::elevate", "crypto{~}::capi")),

            AnyOf("CRED.LSASS.DUMP", "Rempart:HackTool/LsassDump", ThreatCategory.HackTool, 85, AnyKind,
                "Vidage de la mémoire de LSASS (vol de mots de passe Windows).", 1, true,
                "comsvcs.dll{~}, minidump", "comsvcs.dll{~} minidump", "comsvcs{~}.dll,#24", "r{~}undll32 comsvcs",
                "-m{~}a lsass", "-m{~}a lsass.exe", "procdump{~} -accepteula -m{~}a lsass", "o{~}ut-minidump"),

            AllOf("CRED.LSASS.API", "Rempart:HackTool/LsassDump.Api", ThreatCategory.HackTool, 55, PeOnly | ScriptLike,
                "Code combinant l'API de vidage mémoire et le processus LSASS.", false,
                G("m{~}inidumpwritedump"), G("l{~}sass.exe", "l{~}sass")),

            Definitive(AnyOf("HACKTOOL.POWERSPLOIT", "Rempart:HackTool/PowerShell.Offensive", ThreatCategory.HackTool, 85, AnyKind,
                "Cadriciel d'attaque PowerShell / outil d'Active Directory offensif.", 1, true,
                "invoke-mimi{~}katz", "invoke-reflective{~}peinjection", "invoke-shell{~}code", "invoke-token{~}manipulation",
                "invoke-kerber{~}oast", "invoke-blood{~}hound", "sharp{~}hound", "rubeus{~}.exe", "invoke-dc{~}sync",
                "get-gpp{~}password", "invoke-wmi{~}exec", "invoke-smb{~}exec", "invoke-the{~}hash",
                "invoke-power{~}shelltcp", "powercat{~} -c", "invoke-nin{~}jacopy", "out-mini{~}dump")),

            AnyOf("HACKTOOL.C2", "Rempart:HackTool/C2Framework", ThreatCategory.Backdoor, 65, AnyKind,
                "Artefact de cadriciel de commande et contrôle (Metasploit, chargeur réflexif...).", 1, false,
                "metsrv{~}.dll", "meter{~}preter", "reflective{~}loader", "beacon{~}.dll", "beacon{~}.x64.dll",
                "%w{~}indir%\\sysnative\\rundll32.exe"),

            // ------------------------------------------------------------------ Voleurs d'informations
            AnyOf("INFOSTEALER.BROWSER", "Rempart:Infostealer/BrowserCredentials", ThreatCategory.Infostealer, 75,
                PeOnly | ScriptLike, "Ciblage des mots de passe / cookies de plusieurs navigateurs.", 4, false,
                @"\g{~}oogle\chrome\user data", @"\m{~}icrosoft\edge\user data", @"\b{~}ravesoftware\brave-browser",
                @"\m{~}ozilla\firefox\profiles", "\\l{~}ogin data", "l{~}ogins.json", "k{~}ey4.db", "e{~}ncrypted_key", "\\l{~}ocal state",
                "c{~}ookies.sqlite", "\\w{~}eb data", "p{~}assword_value", "o{~}rigin_url, username_value",
                @"\o{~}pera software\opera stable", @"\y{~}andex\yandexbrowser", @"\v{~}ivaldi\user data", @"\c{~}hromium\user data"),

            AnyOf("INFOSTEALER.WALLET", "Rempart:Infostealer/CryptoWallets", ThreatCategory.Infostealer, 70,
                PeOnly | ScriptLike, "Ciblage de portefeuilles de cryptomonnaies.", 3, false,
                @"\e{~}xodus\exodus.wallet", @"\e{~}lectrum\wallets", "w{~}allet.dat", @"\a{~}tomic\local storage",
                "n{~}kbihfbeogaeaoehlefnkodbefgpgknn", @"\e{~}thereum\keystore", @"\c{~}oinomi\", @"\m{~}onero\wallets",
                @"\j{~}axx\", @"\a{~}rmory\", @"\b{~}ytecoin\", @"\g{~}uarda\", "i{~}bnejdfjmmkpcnlpebklmnkoeoihofec"),

            AnyOf("INFOSTEALER.DISCORD", "Rempart:Infostealer/DiscordToken", ThreatCategory.Infostealer, 80,
                PeOnly | ScriptLike, "Expressions de vol de jetons Discord.", 1, false,
                @"m{~}fa\.[\w-]{84}", @"[\w-]{2{~}4}\.[\w-]{6}\.[\w-]{27}", "dqw4w9wgxcq{~}:", "d{~}iscord.com/api/webhooks"),

            AnyOf("INFOSTEALER.APPS", "Rempart:Infostealer/ApplicationData", ThreatCategory.Infostealer, 60,
                PeOnly | ScriptLike, "Ciblage de données d'applications sensibles (messageries, FTP, VPN, jeux).", 3, false,
                @"\t{~}elegram desktop\tdata", @"\d{~}iscord\local storage\leveldb", @"\s{~}team\config\loginusers.vdf",
                @"\f{~}ilezilla\recentservers.xml", @"\f{~}ilezilla\sitemanager.xml", @"\.p{~}urple\accounts.xml",
                @"\n{~}ordvpn\", @"\p{~}rotonvpn\", @"\o{~}penvpn\config", @"\m{~}inecraft\launcher_profiles.json",
                @"\m{~}icrosoft\credentials\", @"\m{~}icrosoft\protect\"),

            AllOf("SPY.KEYLOGGER.SCRIPT", "Rempart:Keylogger/PowerShell", ThreatCategory.Keylogger, 75, ScriptLike,
                "Script d'enregistrement des frappes clavier.", false,
                G("g{~}etasynckeystate", "g{~}etkeyboardstate", "s{~}etwindowshookex"), G("a{~}dd-type", "d{~}llimport", "[d{~}llimport")),

            AllOf("SPY.SCREENSHOT.SCRIPT", "Rempart:Spyware/ScreenCapture.Script", ThreatCategory.Spyware, 40, ScriptLike,
                "Script de capture d'écran avec envoi réseau.", false,
                G("c{~}opyfromscreen"), G("s{~}ystem.drawing.bitmap", "d{~}rawing.imaging"), G("u{~}ploadfile", "u{~}ploaddata", "i{~}nvoke-webrequest", "n{~}et.webclient", "s{~}mtp")),

            // ------------------------------------------------------------------ Contournement des défenses
            Definitive(AnyOf("EVASION.AMSI.BYPASS", "Rempart:Evasion/AmsiBypass", ThreatCategory.Evasion, 95, ScriptLike | PeOnly,
                "Contournement de l'interface d'analyse anti-malware (AMSI).", 1, true,
                "amsiinit{~}failed", "management.automation.amsi{~}utils", "amsi{~}utils", "a{~}msicontext")),

            AllOf("EVASION.AMSI.PATCH", "Rempart:Evasion/AmsiPatch", ThreatCategory.Evasion, 85, ScriptLike,
                "Modification en mémoire de la fonction d'analyse AMSI.", true,
                G("amsiscan{~}buffer", "a{~}msi.dll"), G("v{~}irtualprotect", "w{~}riteprocessmemory", "m{~}arshal]::copy")),

            AllOf("EVASION.ETW.PATCH", "Rempart:Evasion/EtwPatch", ThreatCategory.Evasion, 75, ScriptLike,
                "Neutralisation de la télémétrie de sécurité ETW.", true,
                G("etwevent{~}write"), G("v{~}irtualprotect", "m{~}arshal]::copy")),

            AnyOf("EVASION.DEFENDER.DISABLE", "Rempart:Evasion/DefenderTamper", ThreatCategory.Evasion, 80, AnyKind,
                "Désactivation de l'antivirus Windows.", 1, true, DefenderDisableUsages()),

            AnyOf("EVASION.DEFENDER.EXCLUSION", "Rempart:Evasion/DefenderExclusion", ThreatCategory.Evasion, 50, AnyKind,
                "Ajout d'exclusions à l'antivirus Windows.", 1, true,
                "add-mppreference -exclusion{~}path", "add-mppreference -exclusion{~}process",
                "add-mppreference -exclusion{~}extension"),

            AnyOf("EVASION.LOGCLEAR", "Rempart:Evasion/LogClearing", ThreatCategory.Evasion, 50, AnyKind,
                "Effacement des journaux d'événements Windows.", 1, true,
                "wevtutil{~} cl ", "wevtutil.exe{~} cl ", "clear-event{~}log", "wevtutil{~} clear-log"),

            AnyOf("EVASION.FIREWALL", "Rempart:Evasion/FirewallDisable", ThreatCategory.Evasion, 55, AnyKind,
                "Désactivation du pare-feu Windows.", 1, true,
                "netsh advfirewall{~} set allprofiles state off", "netsh firewall{~} set opmode disable",
                "set-netfirewallprofile{~} -enabled false"),

            // ------------------------------------------------------------------ Téléchargeurs / exécution
            // Les éditeurs de code (VS Code, Cursor, Copilot…) embarquent des commandes PowerShell dans leurs gros fichiers
            // JavaScript : pour ce langage, la règle exige en plus un objet d'exécution Windows Script Host (vrais droppers .js).
            Except(JavaScriptLike, AllOf("DOWNLOADER.PS.CRADLE", "Rempart:Downloader/PowerShell.Cradle", ThreatCategory.Downloader, 75, ScriptLike,
                "Téléchargement puis exécution de code PowerShell en mémoire.", true,
                G(PsExecute), G(PsDownload))),

            Only(JavaScriptLike, AllOf("DOWNLOADER.JS.PSCRADLE", "Rempart:Downloader/JScript.PowerShellCradle", ThreatCategory.Downloader, 75, ScriptLike,
                "Script Windows (JScript) qui lance un téléchargement PowerShell exécuté en mémoire.", false,
                G(PsExecute), G(PsDownload), G(WshObjects))),

            // Code masqué : du texte Base64 décodé puis exécuté (souvent caché dans le registre ou une tâche planifiée).
            Except(JavaScriptLike, AllOf("OBFUSCATION.PS.BASE64EXEC", "Rempart:Obfuscation/PowerShell.Base64Execution", ThreatCategory.Evasion, 70, ScriptLike,
                "Exécution de code PowerShell décodé depuis du Base64 (code volontairement masqué).", true,
                G(PsExecute), G("f{~}rombase64string", "[c{~}onvert]::frombase64"))),

            AllOf("DOWNLOADER.PS.HIDDEN", "Rempart:Downloader/PowerShell.HiddenEncoded", ThreatCategory.Downloader, 75, ScriptLike,
                "PowerShell lancé caché avec une commande encodée.", true,
                G("p{~}owershell", "p{~}wsh"),
                G("-w h{~}idden", "-w{~}indowstyle hidden", "-w{~}indow hidden", "-w{~}in hidden", "-w{~} 1 ", "-w{~}indowstyle 1"),
                G("-e{~}nc ", "-e{~}ncodedcommand", "-e{~}c ", "-e{~}n ", "-e j{~}ab", "-e s{~}qb", "-e a{~}aa")),

            AnyOf("DOWNLOADER.LOLBIN", "Rempart:Downloader/LOLBin", ThreatCategory.Downloader, 65, AnyKind,
                // (les lignes de commande sont jugées par ToolAbuse, qui comprend les arguments)
                "Détournement d'un utilitaire Windows légitime pour télécharger ou exécuter du code.", 1, false,
                "certutil{~} -urlcache", "certutil.exe{~} -urlcache", "certutil{~} -decode", "certutil{~} -verifyctl",
                "bitsadmin{~} /transfer", "mshta{~} http", "mshta.exe{~} http", "mshta{~} vbscript:", "mshta{~} javascript:",
                "/i:h{~}ttp", "scrobj{~}.dll", "rundll32{~} javascript:", "rundll32.exe{~} javascript:",
                "cmstp{~} /ni /s", "msiexec{~} /q /i http", "msiexec.exe{~} /q /i http", "wmic{~} process call create",
                "wmic{~} os get /format:", "odbcconf{~} /a {regsvr", "regsvr32{~} /s /n /u /i:", "esentutl{~} /y \\\\",
                "expand{~} \\\\webdav", "finger{~}.exe", "curl{~} -o %temp%", "curl.exe{~} -o %temp%"),

            AllOf("DOWNLOADER.VBS", "Rempart:Downloader/VBScript", ThreatCategory.Downloader, 75, ScriptLike,
                "Script VBS/JS/HTA qui télécharge et exécute un fichier.", false,
                G("w{~}script.shell", "s{~}hell.application", "w{~}script.createobject"),
                G("m{~}sxml2.xmlhttp", "w{~}inhttp.winhttprequest", "m{~}sxml2.serverxmlhttp", "m{~}icrosoft.xmlhttp"),
                G("a{~}dodb.stream", ".r{~}un ", ".r{~}un(", "s{~}hellexecute", "s{~}avetofile")),

            AllOf("DOWNLOADER.WSH.SAVE", "Rempart:Downloader/WindowsScript.Save", ThreatCategory.Downloader, 65, ScriptLike,
                "Script Windows qui télécharge un fichier et l'enregistre sur le disque.", false,
                G("m{~}sxml2.xmlhttp", "w{~}inhttp.winhttprequest", "m{~}sxml2.serverxmlhttp", "m{~}icrosoft.xmlhttp"),
                G("a{~}dodb.stream"), G("s{~}avetofile")),

            AllOf("SCRIPT.JS.ACTIVEX", "Rempart:Trojan/JScript.ActiveX", ThreatCategory.Script, 50, ScriptLike,
                "JScript utilisant des objets système et l'exécution dynamique.", false,
                G("a{~}ctivexobject"), G("w{~}script.shell", "s{~}cripting.filesystemobject"), G("e{~}val(", ".r{~}un(", "s{~}hellexecute", ".e{~}xec(")),

            AllOf("SCRIPT.REFLECTIVE.LOAD", "Rempart:Trojan/PowerShell.ReflectiveLoad", ThreatCategory.Trojan, 75, ScriptLike,
                "Chargement d'un programme .NET encodé directement en mémoire (sans fichier).", true,
                G("r{~}eflection.assembly]::load", "a{~}ssembly]::load(", "[r{~}eflection.assembly]::load", "::l{~}oad([convert]"),
                G("f{~}rombase64string", "g{~}zipstream", "d{~}eflatestream", "d{~}ecompress", "d{~}ownloaddata")),

            AllOf("SCRIPT.SHELLCODE.PS", "Rempart:Trojan/PowerShell.ShellcodeRunner", ThreatCategory.Trojan, 90, ScriptLike,
                "Exécution de code machine injecté depuis PowerShell.", true,
                G("v{~}irtualalloc", "v{~}irtualallocex", "n{~}tallocatevirtualmemory"),
                G("c{~}reatethread", "c{~}reateremotethread", "g{~}etdelegateforfunctionpointer", "q{~}ueueuserapc"),
                G("a{~}dd-type", "d{~}llimport", "g{~}etprocaddress", "g{~}etdelegateforfunctionpointer", "d{~}efinedynamicassembly")),

            AnyOf("DROPPER.EMBEDDED.PE", "Rempart:Dropper/EmbeddedExecutable", ThreatCategory.Dropper, 65, ScriptOrDoc,
                "Exécutable Windows encodé en Base64 ou hexadécimal dans un script ou document.", 1, false,
                "t{~}vqqaamaaaaeaaaa", "t{~}vpqaaiaaaaeaa8a", "t{~}voaaaaaaaaaaaaa", "4{~}d5a90000300000004000000",
                "0{~}x4d,0x5a,0x90,0x00", "7{~}7,90,144,0,3,0,0,0"),

            // ------------------------------------------------------------------ Documents
            AllOf("MACRO.AUTOEXEC", "Rempart:Trojan/Macro.AutoExec", ThreatCategory.Trojan, 60, Doc,
                "Macro Office qui s'exécute automatiquement et lance des commandes.", false,
                G("a{~}utoopen", "d{~}ocument_open", "w{~}orkbook_open", "a{~}uto_open", "a{~}utoexec", "d{~}ocument_close", "a{~}uto_close"),
                G("w{~}script.shell", "c{~}reateobject", "p{~}owershell", "u{~}rldownloadtofile", "c{~}allbyname", "s{~}hell(", "s{~}hell ",
                    "e{~}nviron(", "m{~}sxml2.xmlhttp", "a{~}dodb.stream")),

            AnyOf("EXPLOIT.FOLLINA", "Rempart:Exploit/MSDT.Follina", ThreatCategory.Exploit, 90, AnyKind,
                "Exploitation de l'outil de diagnostic MSDT (CVE-2022-30190).", 1, true,
                "ms-m{~}sdt:/id pcwdiag{~}nostic", "ms-m{~}sdt:-id pcwdiag{~}nostic", "it_browse{~}forfile=", "ms-msdt{~}:/id"),

            AllOf("EXPLOIT.RTF.EQUATION", "Rempart:Exploit/RTF.EquationEditor", ThreatCategory.Exploit, 70, Doc,
                "Document RTF exploitant l'éditeur d'équations (CVE-2017-11882).", false,
                G("{\\r{~}tf"), G("o{~}bjdata", "o{~}bjupdate"), G("e{~}quation.3", "e{~}quation.dsmt", "0{~}002ce02")),

            AllOf("PDF.AUTOJS", "Rempart:Exploit/PDF.AutoJavaScript", ThreatCategory.Exploit, 35, Doc,
                "PDF exécutant du JavaScript à l'ouverture.", false,
                G("%p{~}df"), G("/j{~}avascript", "/j{~}s "), G("/o{~}penaction", "/a{~}a ")),

            AllOf("PDF.LAUNCH", "Rempart:Exploit/PDF.Launch", ThreatCategory.Exploit, 60, Doc,
                "PDF tentant de lancer un programme.", false,
                G("%p{~}df"), G("/l{~}aunch"), G(".e{~}xe", "c{~}md", "p{~}owershell")),

            // ------------------------------------------------------------------ Raccourcis / HTML
            AllOf("LNK.SUSPICIOUS", "Rempart:Trojan/Shortcut.Abuse", ThreatCategory.Trojan, 55, FileKind.Shortcut,
                "Raccourci Windows qui lance un interpréteur avec des arguments suspects.", false,
                G("p{~}owershell", "c{~}md.exe", "m{~}shta", "w{~}script", "c{~}script", "r{~}undll32", "r{~}egsvr32", "c{~}ertutil", "b{~}itsadmin", "c{~}onhost"),
                G("h{~}ttp://", "h{~}ttps://", "-e{~}nc", "h{~}idden", "f{~}rombase64string", "/{~}c ", "j{~}avascript:", "v{~}bscript:", "%t{~}emp%", "\\a{~}ppdata\\")),

            AllOf("HTML.SMUGGLING", "Rempart:Dropper/HTML.Smuggling", ThreatCategory.Dropper, 45, FileKind.Html,
                "Page HTML qui reconstruit et télécharge un fichier caché (contrebande HTML).", false,
                G("m{~}ssaveoropenblob", "c{~}reateobjecturl", ".d{~}ownload="),
                G("a{~}tob(", "u{~}int8array", "f{~}romcharcode"),
                G(".e{~}xe", ".i{~}so", ".i{~}mg", ".z{~}ip", ".j{~}s\"", ".h{~}ta", ".v{~}bs", "a{~}pplication/octet-stream", "a{~}pplication/x-msdownload")),

            // ------------------------------------------------------------------ Persistance
            AllOf("PERSIST.RUNKEY.SCRIPT", "Rempart:Persistence/RunKey", ThreatCategory.Trojan, 35, ScriptLike,
                "Script qui s'inscrit au démarrage de Windows.", true,
                G("\\c{~}urrentversion\\run", "c{~}urrentversion\\runonce"),
                G("r{~}eg add", "r{~}eg.exe add", "n{~}ew-itemproperty", "s{~}et-itemproperty", "r{~}egwrite")),

            AllOf("PERSIST.SCHTASK.SCRIPT", "Rempart:Persistence/ScheduledTask", ThreatCategory.Trojan, 35, ScriptLike,
                "Création d'une tâche planifiée exécutant un code depuis un dossier utilisateur ou un interpréteur.", true,
                G("s{~}chtasks /create", "s{~}chtasks.exe /create", "r{~}egister-scheduledtask", "n{~}ew-scheduledtaskaction"),
                G("\\a{~}ppdata\\", "\\t{~}emp\\", "\\p{~}ublic\\", "p{~}owershell", "m{~}shta", "w{~}script", "c{~}script", "%t{~}emp%", "%a{~}ppdata%")),

            AllOf("PERSIST.WMI", "Rempart:Persistence/WmiSubscription", ThreatCategory.Backdoor, 70, ScriptLike,
                "Abonnement WMI permanent (persistance furtive).", true,
                G("__e{~}ventfilter", "c{~}ommandlineeventconsumer", "a{~}ctivescripteventconsumer"),
                G("__f{~}iltertoconsumerbinding", "s{~}et-wmiinstance", "n{~}ew-ciminstance", "c{~}reateinstance")),

            // ------------------------------------------------------------------ Portes dérobées
            AllOf("BACKDOOR.REVSHELL.PS", "Rempart:Backdoor/PowerShell.ReverseShell", ThreatCategory.Backdoor, 85, ScriptLike,
                "Shell inversé PowerShell (prise de contrôle à distance).", true,
                G("n{~}et.sockets.tcpclient", "s{~}ystem.net.sockets.tcpclient", "n{~}et.sockets.socket"),
                G("g{~}etstream", "s{~}treamreader", ".r{~}ead("),
                G("i{~}nvoke-expression", "i{~}ex(", "i{~}ex (", "i{~}ex $", "|i{~}ex", "| i{~}ex", "| o{~}ut-string")),

            AnyOf("BACKDOOR.REVSHELL.GENERIC", "Rempart:Backdoor/ReverseShell", ThreatCategory.Backdoor, 70, AnyKind,
                "Commande de shell inversé.", 1, true,
                "/b{~}in/sh -i", "b{~}ash -i >& /dev/tcp/", "n{~}c -e cmd.exe", "n{~}c.exe -e cmd", "n{~}cat -e cmd",
                "n{~}cat.exe -e cmd", "-e c{~}md.exe ", "n{~}c64.exe -e"),

            // Deux marqueurs distincts exigés, et uniquement des chaînes longues et distinctives : les noms courts
            // (stealc, formbook, vidar...) apparaissent par hasard dans le runtime .NET ou les dictionnaires de compression.
            AnyOf("MALWARE.FAMILY", "Rempart:Trojan/KnownFamily.Strings", ThreatCategory.Trojan, 55, PeOnly | ScriptLike,
                "Chaînes caractéristiques de familles de logiciels malveillants connues.", 2, false,
                "r{~}emcos_mutex", "breaking-security{~}.net", "q{~}uasar.client", "nanocore{~} client", "d{~}arkcomet-rat",
                "a{~}genttesla", "redline{~}stealer", "lumma{~}c2", "warzone{~}rat", "asyncrat{~}client", "njrat{~} client"),

            // ------------------------------------------------------------------ Mineurs
            AnyOf("MINER.GENERIC", "Rempart:PUA/CoinMiner", ThreatCategory.Miner, 65, AnyKind,
                "Logiciel de minage de cryptomonnaie (souvent installé à l'insu de l'utilisateur).", 2, true,
                "s{~}tratum+tcp://", "s{~}tratum+ssl://", "x{~}mrig", "c{~}ryptonight", "--d{~}onate-level", "n{~}icehash",
                "m{~}inergate", "r{~}andomx", "p{~}ool.minexmr", "m{~}oneroocean"),
        };

        foreach (var rule in rules)
        {
            for (int g = 0; g < rule.Groups.Length; g++)
            {
                rule.Groups[g] = rule.Groups[g].Select(DetectionRule.Clean).ToArray();
            }
        }

        return rules;
    }

    private static DetectionRule Definitive(DetectionRule rule)
    {
        rule.Definitive = true;
        return rule;
    }
}
