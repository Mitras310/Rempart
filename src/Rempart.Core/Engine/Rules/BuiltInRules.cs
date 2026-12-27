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

    /// <summary>
    /// Règle réservée aux lignes de commande : un fichier « image disque » ne reçoit que les règles définitives, donc une
    /// règle ordinaire qui ne vise que ce type ne s'applique jamais à un fichier — seulement aux commandes lancées.
    /// </summary>
    private const FileKind CommandLineOnly = FileKind.DiskImage;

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
        "s{~}tart-bitstransfer", "i{~}wr ", "i{~}rm ", "w{~}ebclient).download", "s{~}ystem.net.http.httpclient",
        // Objets COM et XML qui téléchargent eux aussi (variantes moins connues, choisies pour échapper aux détections).
        "m{~}sxml2.serverxmlhttp", "m{~}sxml2.xmlhttp", "m{~}icrosoft.xmlhttp", "w{~}inhttp.winhttprequest", ".load('h{~}ttp", ".load(\"h{~}ttp"
    };

    /// <summary>
    /// Réglages de sécurité de Windows mis à une valeur faible : UAC désactivé ou sans demande, macros Office sans avertissement.
    /// Le nom seul ne suffit pas (il figure dans des scripts d'administration) : il faut la valeur faible juste après.
    /// </summary>
    private static string[] SecurityWeakeningUsages()
    {
        var usages = new List<string>();
        void Add(string name, string weak)
        {
            foreach (string q in new[] { "", "'", "\"" })
            {
                usages.Add($"{name}{q} -value {weak}");
                usages.Add($"{name}{q} -value '{weak}'");
                usages.Add($"{name}{q} -value \"{weak}\"");
                usages.Add($"{name}{q} {weak} -type dword");
            }
        }

        Add("enable{~}lua", "0");
        Add("consentprompt{~}behavioradmin", "0");
        Add("promptonsecure{~}desktop", "0");
        Add("uacdisable{~}notify", "1");
        Add("vba{~}warnings", "1");
        return usages.ToArray();
    }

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
                "wbadmin{~} delete backup", "delete{~} shadows all", "delete{~} shadows /for"),

            AllOf("RANSOM.SHADOWDELETE.WMI", "Rempart:Ransom/ShadowCopyDelete.Wmi", ThreatCategory.Ransomware, 90, ScriptLike,
                "Suppression des clichés instantanés de Windows par WMI (préparation typique d'un rançongiciel).", true,
                G("w{~}in32_shadowcopy"), G(".d{~}elete(", "r{~}emove-ciminstance", "r{~}emove-wmiobject")),

            AllOf("RANSOM.BACKUPFILES", "Rempart:Ransom/BackupFilesDelete", ThreatCategory.Ransomware, 85, CommandLineOnly,
                "Suppression en masse des fichiers de sauvegarde et des disques virtuels (préparation d'un rançongiciel).", true,
                G("d{~}el ", "e{~}rase ", "r{~}emove-item "), G("*.w{~}bcat", "*.b{~}kf", "*.v{~}hd")),

            AllOf("RANSOM.NOTE.ECHO", "Rempart:Ransom/RansomNote.Write", ThreatCategory.Ransomware, 75, CommandLineOnly,
                "Dépose sur le Bureau un message qui ressemble à une demande de rançon.", true,
                G("e{~}cho "), G("\\d{~}esktop\\"), G("r{~}ansom", "y{~}our_files", "y{~}our files", "d{~}ecrypt", "e{~}ncrypted", "b{~}ackups", "r{~}eadme")),

            AllOf("RANSOM.EXTENSION", "Rempart:Ransom/EncryptedFiles", ThreatCategory.Ransomware, 85, ScriptLike,
                "Écrit des fichiers illisibles sous une extension de rançongiciel connue.", true,
                G(".n{~}extbytes(", "w{~}riteallbytes", "c{~}reateencryptor", "t{~}ransformfinalblock"),
                // Extensions écrites comme telles, guillemet fermant compris : « env.CONTINuous_integration » n'est pas « .conti ».
                G(".a{~}kira\"", ".a{~}kira'", ".l{~}ockbit\"", ".l{~}ockbit'", ".l{~}ocked\"", ".l{~}ocked'", ".e{~}ncrypted\"", ".e{~}ncrypted'",
                    ".c{~}onti\"", ".c{~}onti'", "_r{~}eadme.txt", "r{~}ead_me.txt", "h{~}ow_to_decrypt", "r{~}estore-my-files")),

            AnyOf("RANSOM.RECOVERY", "Rempart:Ransom/RecoveryDisable", ThreatCategory.Ransomware, 70, AnyKind,
                "Désactivation de la récupération Windows (empêche la restauration après chiffrement).", 1, true,
                "recoveryenabled{~} no", "bootstatuspolicy{~} ignoreallfailures", "reagentc{~} /disable"),

            // Scripts de diagnostic livrés avec Windows, signés Microsoft, qui savent charger du code ou lancer un programme.
            AnyOf("EVASION.DIAGSCRIPT", "Rempart:Evasion/SignedScript.Proxy", ThreatCategory.Evasion, 85, CommandLineOnly,
                "Un script de diagnostic signé de Windows est détourné pour lancer un autre programme.", 1, true,
                "cl_load{~}assembly.ps1", "cl_mutex{~}verifiers.ps1", "cl_invo{~}cation.ps1", "\\networking; import-module .\\utility{~}functions.ps1",
                "\\networking\\utility{~}functions.ps1"),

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

            WithoutWords(LsassLookalikes, AllOf("CRED.LSASS.TOOL", "Rempart:HackTool/LsassDump.Tool", ThreatCategory.HackTool, 90, ScriptLike,
                "Outil de copie de mémoire dirigé contre LSASS (vol des mots de passe Windows).", true,
                G("c{~}reatedump", "r{~}drleakdiag", "p{~}rocdump", "s{~}qldumper", "d{~}umpminitool", "x{~}ordump", "n{~}anodump", "c{~}omsvcs"),
                G("l{~}sass"))),

            AllOf("CRED.SHADOW.HIVE", "Rempart:HackTool/ShadowCopySecrets", ThreatCategory.HackTool, 90, ScriptLike,
                "Lecture des bases de mots de passe de Windows (SAM, SECURITY, NTDS) depuis un cliché instantané.", true,
                G("h{~}arddiskvolumeshadowcopy"), G("\\config\\s{~}am", "\\config\\s{~}ecurity", "\\config\\s{~}ystem", "n{~}tds.dit")),

            AllOf("CRED.STORE.COPY", "Rempart:Infostealer/CredentialStoreCopy", ThreatCategory.Infostealer, 85, CommandLineOnly,
                "Copie des fichiers où les navigateurs enregistrent les mots de passe et les cookies.", true,
                G("c{~}opy-item", "c{~}opy ", "c{~}pi ", "c{~}p ", "]::c{~}opy(", "r{~}obocopy", "x{~}copy", "m{~}ove-item"),
                G("\\l{~}ogin data", "k{~}ey4.db", "l{~}ogins.json", "\\w{~}eb data", "\\c{~}ookies", "\\o{~}pera stable", "\\m{~}ozilla\\firefox\\profiles",
                  "\\e{~}dge\\user data\\default", "\\c{~}hrome\\user data\\default")),

            AnyOf("HACKTOOL.CREDTOOLS", "Rempart:HackTool/CredentialTool", ThreatCategory.HackTool, 90, PeOnly | ScriptLike,
                "Outil connu de vol de mots de passe ou de reconnaissance offensive.", 1, true,
                "l{~}azagne", "p{~}ypykatz", "x{~}ordump", "n{~}anodump", "w{~}ebbrowserpassview", "f{~}irepwd.py", "s{~}oaphound",
                "g{~}hosttask", "i{~}nvoke-powerdump", "p{~}owerdump.ps1", "i{~}nvoke-allchecks", "p{~}owerup.ps1", "w{~}inpwn",
                "s{~}et-servicebinarypath", "--silent-process{~}-exit"),

            WithoutWords(LsassLookalikes, AllOf("CRED.LSASS.API", "Rempart:HackTool/LsassDump.Api", ThreatCategory.HackTool, 55, PeOnly | ScriptLike,
                "Code combinant l'API de vidage mémoire et le processus LSASS.", false,
                G("m{~}inidumpwritedump"), G("l{~}sass.exe", "l{~}sass"))),

            // Injection de code : noms des fonctions de Windows écrits dans le programme — importées, ou résolues au dernier
            // moment pour échapper à l'analyse des importations (programmes écrits en Go, chargeurs de code). Scores modérés :
            // des débogueurs et des outils d'accessibilité s'en servent aussi ; ces indices rendent le programme visible et
            // s'ajoutent au reste de l'analyse, sans condamner un fichier à eux seuls (sauf la fonction interne de traçage).
            AllOf("INJECT.REMOTE.API", "Rempart:Injector/RemoteThread.Api", ThreatCategory.Injector, 25, PeOnly,
                "Fonctions d'injection de code dans un autre programme (réserver, écrire puis exécuter dans sa mémoire).", false,
                G("v{~}irtualallocex", "n{~}tallocatevirtualmemory", "v{~}irtualalloc2"),
                G("w{~}riteprocessmemory", "n{~}twritevirtualmemory"),
                G("c{~}reateremotethread", "r{~}tlcreateuserthread", "n{~}tcreatethreadex", "n{~}tqueueapcthread", "q{~}ueueuserapc")),

            AllOf("INJECT.SECTION.API", "Rempart:Injector/SectionMapping.Api", ThreatCategory.Injector, 40, PeOnly,
                "Injection par une section de mémoire partagée projetée dans un autre programme.", false,
                G("n{~}tcreatesection", "z{~}wcreatesection"), G("n{~}tmapviewofsection", "z{~}wmapviewofsection"),
                G("r{~}tlcreateuserthread", "n{~}tcreatethreadex", "c{~}reateremotethread", "n{~}tqueueapcthread")),

            AllOf("INJECT.REFLECTION.API", "Rempart:Injector/ProcessReflection.Api", ThreatCategory.Injector, 45, PeOnly,
                "Clonage d'un programme en cours (« réflexion ») suivi d'une écriture dans sa mémoire : injection discrète.", false,
                G("r{~}tlcreateprocessreflection"), G("w{~}riteprocessmemory", "n{~}twritevirtualmemory")),

            AllOf("INJECT.NATIVE.API", "Rempart:Injector/NativeThread.Api", ThreatCategory.Injector, 30, PeOnly,
                "Fonctions internes de Windows (ntdll) pour réserver de la mémoire exécutable et y lancer du code, en contournant les surveillances.", false,
                G("n{~}tallocatevirtualmemory"), G("n{~}tprotectvirtualmemory"), G("n{~}tcreatethreadex", "r{~}tlcreateuserthread", "n{~}tqueueapcthread")),

            AnyOf("INJECT.ETWTHREAD", "Rempart:Injector/EtwThread", ThreatCategory.Injector, 60, PeOnly | ScriptLike,
                "Fonction interne de traçage de Windows détournée pour exécuter du code chargé en mémoire.", 1, false,
                "e{~}twpcreateetwthread"),

            AllOf("INJECT.UUID.SHELLCODE", "Rempart:Injector/UuidShellcode", ThreatCategory.Injector, 45, PeOnly | ScriptLike,
                "Code machine caché sous forme d'identifiants (UUID), puis exécuté par une fonction de rappel de Windows.", false,
                G("u{~}uidfromstringa", "u{~}uidfromstringw"), G("h{~}eapcreate"),
                G("e{~}numsystemlocalesa", "e{~}numsystemlocalesw", "e{~}numsystemlocalesex", "e{~}numsystemgeoid",
                  "e{~}numdateformatsa", "e{~}numtimeformatsa", "e{~}numuilanguagesa", "e{~}numsystemcodepagesa")),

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

            // Labo du 24/12 : trois copies recompilées, aucune reconnue. Leur phrase d'aide, elle, ne change pas.
            AnyOf("HACKTOOL.PIVOT", GoProgram.PivotName, ThreatCategory.HackTool, GoProgram.PivotScore, PeOnly,
                GoProgram.PivotText(GoProgram.PivotTool), 1, false,
                "please, specify the target host user -con{~}nect host:port", "nico{~}cha30/ligo{~}lo-ng/"),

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

            AllOf("EVASION.CLR.ELEVATE", "Rempart:Evasion/HiddenDotNetLoader", ThreatCategory.Evasion, 45, PeOnly,
                "Charge un programme .NET caché, touche à la surveillance de Windows (AMSI) et désigne un outil qui obtient les droits d'administrateur sans rien demander.", false,
                G("a{~}msi.dll"), G("computer{~}defaults.exe", "fod{~}helper.exe"), G("m{~}scoree.dll", "clr{~}createinstance")),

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

            // Commande reconstituée à partir de morceaux (format, concaténation, codes de caractères) puis lancée. (Pas dans le
            // JavaScript, où « "+" » et « .("{ » sont ordinaires : extension Copilot de VS Code prise à tort.)
            Except(JavaScriptLike, AllOf("OBFUSCATION.PS.BUILTINVOKE", "Rempart:Obfuscation/PowerShell.BuiltCommand", ThreatCategory.Evasion, 70, ScriptLike,
                "Commande PowerShell reconstituée à partir de morceaux puis lancée (code volontairement masqué).", true,
                G("&(g{~}cm", "& (g{~}cm", ".(g{~}cm", ". (g{~}cm", "&(g{~}et-command", "& (g{~}et-command", "&(\"{", "& (\"{", ".(\"{", ". (\"{",
                  "&('{", "& ('{", "&(-j{~}oin", "& (-j{~}oin", "[t{~}ype](\"{", "[t{~}ype]( \"{"),
                G("-f '", "-f'", "-f \"", "-f\"", "'+'", "\"+\"", "' + '", "\" + \"", "[c{~}har[]](", "[c{~}har[]] ("))),

            AllOf("OBFUSCATION.PS.SELFENCODE", "Rempart:Obfuscation/PowerShell.SelfEncoded", ThreatCategory.Evasion, 55, ScriptLike,
                "Script qui encode lui-même une commande en Base64 pour la relancer masquée.", true,
                G("t{~}obase64string"), G("-e{~}ncodedcommand $", "-e{~}nc $", "-e{~}c $", "-e{~}ncodedcommand $")),

            AllOf("EVASION.CRMLOG", "Rempart:Evasion/HiddenCrmLog", ThreatCategory.Evasion, 75, ScriptLike,
                "Fichier caché créé dans le dossier Registration de Windows (cachette connue pour du code).", true,
                G("\\r{~}egistration\\"), G(".c{~}rmlog")),

            // Commande cachée dans un enregistrement DNS (TXT) puis exécutée.
            AllOf("EXEC.DNS.TXT", "Rempart:Downloader/DnsTxtExecution", ThreatCategory.Downloader, 85, ScriptLike,
                "Commande récupérée dans un enregistrement DNS (TXT) puis exécutée.", true,
                G("n{~}slookup"), G("-q=t{~}xt", "-type=t{~}xt", "-querytype=t{~}xt", "set type=t{~}xt", "set q=t{~}xt"),
                G(".(", "i{~}ex", "i{~}nvoke-expression", "| p{~}owershell", "|p{~}owershell", "&(", "& (")),

            // Contournement du contrôle de compte (UAC) par la variable « windir » de l'utilisateur et une tâche qui s'élève seule.
            AllOf("EVASION.UAC.ENVHIJACK", "Rempart:Evasion/UacBypass.Environment", ThreatCategory.Evasion, 90, ScriptLike,
                "Contournement du contrôle de compte d'utilisateur : la variable « windir » est détournée avant de lancer une tâche qui s'élève seule.", true,
                G("\\e{~}nvironment"), G("/v w{~}indir", "-name w{~}indir", "/v s{~}ystemroot", "-name s{~}ystemroot"),
                G("s{~}ilentcleanup", "\\d{~}iskcleanup")),

            // Code caché dans un flux secondaire NTFS (fichier.txt:flux) puis exécuté. (Pas dans les gros fichiers JavaScript des
            // éditeurs de code, qui citent ces commandes PowerShell séparément : la commande elle-même est jugée à son lancement.)
            Except(JavaScriptLike, AllOf("EXEC.PS.ADS", "Rempart:Evasion/PowerShell.AlternateDataStream", ThreatCategory.Evasion, 70, ScriptLike,
                "Lecture d'un flux caché d'un fichier (flux secondaire NTFS) puis exécution de son contenu.", true,
                G(PsExecute), G("g{~}et-content", "gc "), G("-s{~}tream ", "-s{~}tream:"))),

            // Lancement d'un programme par WMI depuis PowerShell : le programme lancé semble venir de WMI, pas du script.
            AllOf("EXEC.PS.WMIPROCESS", "Rempart:Evasion/PowerShell.WmiProcessCreate", ThreatCategory.Evasion, 70, ScriptLike,
                "Lancement d'un programme par WMI (Win32_Process) depuis PowerShell : le vrai auteur du lancement est caché.", true,
                G("i{~}nvoke-wmimethod", "i{~}nvoke-cimmethod", "management{~}class", "[w{~}miclass]"), G("w{~}in32_process"), G("create")),
            AllOf("EXEC.PS.WMIDERIVE", "Rempart:Evasion/PowerShell.WmiDerivedClass", ThreatCategory.Evasion, 80, ScriptLike,
                "Classe WMI dérivée de Win32_Process pour lancer des programmes sans être reconnu (technique d'évasion).", true,
                G("management{~}class"), G("w{~}in32_process"), G(".d{~}erive(")),

            // Contrôle de compte d'utilisateur (UAC) ou avertissements des macros Office désactivés depuis un script.
            AnyOf("EVASION.SECURITY.WEAKEN", "Rempart:Evasion/SecuritySettingWeakened", ThreatCategory.Evasion, 80, ScriptLike,
                "Désactivation d'une protection de Windows (contrôle de compte d'utilisateur) ou des avertissements des macros Office.", 1, true,
                SecurityWeakeningUsages()),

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
                G("f{~}rombase64string", "g{~}zipstream", "d{~}eflatestream", "d{~}ecompress", "d{~}ownloaddata", "g{~}etbytearrayasync",
                    "i{~}nvoke-webrequest", "i{~}nvoke-restmethod", "n{~}et.webclient", "n{~}et.http.httpclient")),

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
                // Gestes dangereux seulement : CreateObject (« Scripting.Dictionary ») ou Environ (« USERNAME ») servent aussi aux
                // classeurs honnêtes, et le code source décompressé des macros est désormais lu en entier.
                G("w{~}script.shell", "s{~}hell.application", "p{~}owershell", "u{~}rldownloadtofile", "c{~}allbyname", "s{~}hell(", "s{~}hell ",
                    "m{~}sxml2.xmlhttp", "m{~}sxml2.serverxmlhttp", "w{~}inhttp", "a{~}dodb.stream", "w{~}inmgmts", "w{~}in32_process", "c{~}md.exe",
                    "c{~}md /c", "m{~}shta", "r{~}egsvr32", "r{~}undll32", "c{~}ertutil", "b{~}itsadmin")),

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

            // Signes d'une commande CACHÉE seulement. Pas « -ExecutionPolicy Bypass » ni « WScript » nu : ils figurent dans tout
            // installateur PowerShell (relance en administrateur, raccourci créé par l'objet WScript.Shell), et le motif porte sur
            // tout le script. Le 09/12, l'installateur de Rempart lui-même était arrêté pour cette raison, puis retenu par la
            // mémoire immunitaire, qui arrêtait ensuite d'autres scripts d'administration comme « variantes ».
            AllOf("PERSIST.RUNKEY.HIDDEN", "Rempart:Persistence/RunKey.HiddenCommand", ThreatCategory.Trojan, 80, ScriptLike,
                "Inscription au démarrage d'une commande cachée (PowerShell masqué, rundll32, script d'un dossier temporaire).", true,
                G("\\c{~}urrentversion\\run"), G("n{~}ew-itemproperty", "s{~}et-itemproperty", "r{~}eg add", "r{~}egwrite"),
                G("-w{~}indowstyle hidden", "-w{~}indowstyle 1", "-w{~} hidden", "-w{~}in hidden", "r{~}undll32", "m{~}shta",
                  "w{~}script.exe", "w{~}script \"", "w{~}script //", "c{~}script.exe", "c{~}script \"", "c{~}script //",
                  "\\t{~}emp\\", "$e{~}nv:temp", "%t{~}emp%")),

            AllOf("PERSIST.POLICYRUN", "Rempart:Persistence/PolicyRunKey", ThreatCategory.Trojan, 70, ScriptLike,
                "Programme inscrit au démarrage par la clé de stratégie Explorer\\Run (rarement utilisée par les logiciels).", true,
                G("\\p{~}olicies\\explorer\\run"), G("n{~}ew-itemproperty", "s{~}et-itemproperty", "r{~}eg add", "r{~}egwrite", ".s{~}etvalue(")),

            AllOf("PERSIST.STARTUP.SCRIPT", "Rempart:Persistence/StartupFolderScript", ThreatCategory.Trojan, 80, CommandLineOnly,
                "Dépose un script dans le dossier Démarrage : il sera exécuté à chaque ouverture de session.", true,
                G("c{~}opy-item", "c{~}opy ", "c{~}pi ", "m{~}ove-item", "o{~}ut-file", "s{~}et-content", "> "),
                G("\\programs\\s{~}tartup"), G(".v{~}bs", ".j{~}se", ".j{~}s", ".b{~}at", ".c{~}md", ".p{~}s1", ".h{~}ta", ".w{~}sf")),

            AllOf("PERSIST.STARTUP.SHORTCUT", "Rempart:Persistence/StartupShortcut", ThreatCategory.Trojan, 45, CommandLineOnly,
                "Crée un raccourci dans le dossier Démarrage.", true,
                G("c{~}reateshortcut"), G("\\programs\\s{~}tartup")),

            AllOf("EXEC.RUNMRU", "Rempart:Trojan/RunDialogLure", ThreatCategory.Trojan, 80, ScriptLike,
                "Écrit dans l'historique de la boîte « Exécuter » une commande qui va chercher du code sur Internet (piège « copier-coller la commande »).", true,
                G("\\e{~}xplorer\\runmru"), G("s{~}et-itemproperty", "n{~}ew-itemproperty", "r{~}eg add"), G("m{~}shta", "h{~}ttp://", "h{~}ttps://", "-e{~}nc", "c{~}md /c")),

            AllOf("PERSIST.SCHTASK.SCRIPT", "Rempart:Persistence/ScheduledTask", ThreatCategory.Trojan, 35, ScriptLike,
                "Création d'une tâche planifiée exécutant un code depuis un dossier utilisateur ou un interpréteur.", true,
                G("s{~}chtasks /create", "s{~}chtasks.exe /create", "r{~}egister-scheduledtask", "n{~}ew-scheduledtaskaction"),
                G("\\a{~}ppdata\\", "\\t{~}emp\\", "\\p{~}ublic\\", "p{~}owershell", "m{~}shta", "w{~}script", "c{~}script", "%t{~}emp%", "%a{~}ppdata%")),

            AllOf("PERSIST.WMI", "Rempart:Persistence/WmiSubscription", ThreatCategory.Backdoor, 70, ScriptLike,
                "Abonnement WMI permanent (persistance furtive).", true,
                G("__e{~}ventfilter", "c{~}ommandlineeventconsumer", "a{~}ctivescripteventconsumer"),
                G("__f{~}iltertoconsumerbinding", "s{~}et-wmiinstance", "n{~}ew-ciminstance", "c{~}reateinstance")),

            // ------------------------------------------------------------------ Lignes de commande à surveiller (traces)
            AllOf("CMD.PRINTBOMB", "Rempart:Behavior/PrintFlood", ThreatCategory.Trojan, 55, CommandLineOnly,
                "Boucle qui lance des impressions en série (nuisance utilisée par des rançongiciels).", true,
                G("f{~}or /l"), G("s{~}tart "), G(" /{~}p ")),

            AllOf("CMD.ECHO.WSHEXEC", "Rempart:Trojan/EchoScript.Exec", ThreatCategory.Script, 60, CommandLineOnly,
                "Écrit avec « echo » un script Windows qui lance des commandes ou télécharge des fichiers.", true,
                G("e{~}cho "), G("w{~}script.shell", "w{~}script.createobject", "s{~}hell.application", "c{~}reateobject("),
                G(".e{~}xec(", ".r{~}un(", ".r{~}un ", "m{~}sxml2.", "a{~}dodb.stream", "w{~}inhttp."), G(".v{~}bs", ".j{~}s", ".v{~}be", ".w{~}sf")),

            AllOf("DOWNLOADER.ECHO.WSH", "Rempart:Downloader/EchoScript", ThreatCategory.Downloader, 85, CommandLineOnly,
                "Écrit avec « echo » un téléchargeur en JScript ou VBScript.", true,
                G("e{~}cho "), G("m{~}sxml2.serverxmlhttp", "m{~}sxml2.xmlhttp", "w{~}inhttp.winhttprequest", "m{~}icrosoft.xmlhttp"),
                G("a{~}dodb.stream", "s{~}avetofile", ".r{~}un(")),

            AllOf("CMD.ECHO.SCRIPT", "Rempart:Behavior/EchoScript", ThreatCategory.Script, 35, CommandLineOnly,
                "Écrit un script Windows avec « echo ».", true,
                G("e{~}cho "), G("w{~}script.createobject", "a{~}ctivexobject", "c{~}reateobject("), G("> "), G(".j{~}s", ".v{~}bs", ".j{~}se", ".v{~}be", ".w{~}sf")),

            AnyOf("CMD.PSREMOTE", "Rempart:Behavior/PowerShellRemoting", ThreatCategory.Trojan, 35, CommandLineOnly,
                "Ouvre une session PowerShell à distance.", 1, true,
                "n{~}ew-pssession -computername", "e{~}nter-pssession -computername", "i{~}nvoke-command -computername", "n{~}ew-pssession -cn "),

            // ------------------------------------------------------------------ Portes dérobées
            AllOf("BACKDOOR.REVSHELL.PS", "Rempart:Backdoor/PowerShell.ReverseShell", ThreatCategory.Backdoor, 85, ScriptLike,
                "Shell inversé PowerShell (prise de contrôle à distance).", true,
                G("n{~}et.sockets.tcpclient", "s{~}ystem.net.sockets.tcpclient", "n{~}et.sockets.socket"),
                G("g{~}etstream", "s{~}treamreader", ".r{~}ead("),
                G("i{~}nvoke-expression", "i{~}ex(", "i{~}ex (", "i{~}ex $", "|i{~}ex", "| i{~}ex", "| o{~}ut-string")),

            AnyOf("BACKDOOR.REVSHELL.GENERIC", "Rempart:Backdoor/ReverseShell", ThreatCategory.Backdoor, 70, AnyKind,
                "Commande de shell inversé.", 1, true,
                // « -i » seul (shell interactif relié au réseau) : « /bin/sh -ilc commande », courant dans les éditeurs de code, n'en est pas un.
                "/b{~}in/sh -i ", "/b{~}in/sh -i\"", "/b{~}in/sh -i'", "/b{~}in/sh -i`", "/b{~}in/sh -i>", "/b{~}in/sh -i<", "/b{~}in/sh -i|",
                "/b{~}in/sh -i;", "/b{~}in/sh -i&", "/b{~}in/sh -i)", "/b{~}in/sh -i\r", "/b{~}in/sh -i\n", "b{~}ash -i >& /dev/tcp/", "n{~}c -e cmd.exe", "n{~}c.exe -e cmd", "n{~}cat -e cmd",
                "n{~}cat.exe -e cmd", "-e c{~}md.exe ", "n{~}c64.exe -e"),

            // Deux marqueurs distincts exigés, et uniquement des chaînes longues et distinctives : les noms courts
            // (stealc, formbook, vidar...) apparaissent par hasard dans le runtime .NET ou les dictionnaires de compression.
            AnyOf("MALWARE.FAMILY", "Rempart:Trojan/KnownFamily.Strings", ThreatCategory.Trojan, 55, PeOnly | ScriptLike,
                "Chaînes caractéristiques de familles de logiciels malveillants connues.", 2, false,
                "r{~}emcos_mutex", "breaking-security{~}.net", "q{~}uasar.client", "nanocore{~} client", "d{~}arkcomet-rat",
                "a{~}genttesla", "redline{~}stealer", "lumma{~}c2", "warzone{~}rat", "asyncrat{~}client", "njrat{~} client"),

            // ------------------------------------------------------------------ Pages qui attaquent le navigateur
            // Noms que se donnent, d'une attaque à l'autre, les outils qui cassent le moteur JavaScript (lecture et écriture libres
            // de la mémoire) : aucun site n'en a l'usage.
            AnyOf("EXPLOIT.JSENGINE", "Rempart:Exploit/Browser.Engine", ThreatCategory.Exploit, 80, ScriptLike,
                "Page ou script qui attaque le moteur du navigateur pour prendre le contrôle de l'appareil.", 3, false,
                "ad{~}drof(", "fake{~}obj(", "unboxed{~}_arr", " boxed{~}_arr", "rce{~}_begin", "arb{~}_read", "arb{~}_write", "leak{~}obj(", "no{~}_cow", "fake{~}_arr"),

            AllOf("EXPLOIT.JSKIT", "Rempart:Exploit/Browser.Kit", ThreatCategory.Exploit, 80, ScriptLike,
                "Page d'un kit d'attaque contre les navigateurs et les téléphones.", false,
                G("server{~}_log"), G("/log{~}.html?"), G("device{~}_model", "unboxed{~}_arr", "no{~}_cow"), G("off{~}sets")),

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

    /// <summary>
    /// Mots anglais collés au pluriel qui les précède, comme dans les noms de fonctions : « NoLevelsAssociated » (dans tous les jeux faits
    /// avec Unreal), « ToolsAssets », « ItemsAssembly »… Le vrai nom n'est jamais suivi de ces lettres.
    /// </summary>
    private static readonly string[] LsassLookalikes =
    {
        "l{~}sassoci", "l{~}sasset", "l{~}sassert", "l{~}sassess", "l{~}sassembl", "l{~}sassign", "l{~}sassist", "l{~}sassum"
    };

    private static DetectionRule WithoutWords(string[] ordinaryWords, DetectionRule rule)
    {
        rule.OrdinaryWords = ordinaryWords.Select(DetectionRule.Clean).ToArray();
        return rule;
    }

    private static DetectionRule Definitive(DetectionRule rule)
    {
        rule.Definitive = true;
        return rule;
    }
}
