using System.Text;
using System.Text.RegularExpressions;
using Rempart.Core.Engine.Rules;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>
/// Analyse comportementale d'un lancement de processus : ligne de commande (règles + décodage des commandes
/// PowerShell encodées), filiation anormale (Word → PowerShell...), usurpation de processus système.
/// </summary>
public static partial class CommandLineAnalyzer
{
    private static readonly HashSet<string> OfficeApps = new(StringComparer.OrdinalIgnoreCase)
    {
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe", "visio.exe",
        "eqnedt32.exe", "wordpad.exe", "hwp.exe", "acrord32.exe", "acrobat.exe", "foxitreader.exe", "foxitpdfreader.exe"
    };

    private static readonly HashSet<string> ShellLike = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
        "certutil.exe", "bitsadmin.exe", "schtasks.exe", "wmic.exe", "msiexec.exe", "cmstp.exe", "installutil.exe",
        "msbuild.exe", "regasm.exe", "regsvcs.exe", "forfiles.exe", "hh.exe", "curl.exe", "bash.exe", "wsl.exe", "conhost.exe"
    };

    private static readonly HashSet<string> Browsers = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "iexplore.exe", "vivaldi.exe", "browser.exe"
    };

    /// <summary>Navigateur Internet, d'après son nom.</summary>
    public static bool IsBrowser(string imagePath) => Browsers.Contains(Path.GetFileName(imagePath));

    private static readonly HashSet<string> Interpreters = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe", "cscript.exe", "cmd.exe"
    };

    /// <summary>Outils de Windows qui lancent ce qu'on leur écrit : leur ligne se lit comme celle d'un terminal.</summary>
    private static readonly HashSet<string> Launchers = new(StringComparer.OrdinalIgnoreCase)
        { "conhost.exe", "forfiles.exe", "pcalua.exe", "net.exe", "net1.exe", "schtasks.exe", "wmic.exe", "ssh.exe" };

    private static readonly HashSet<string> ScriptHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "wscript.exe", "cscript.exe", "mshta.exe"
    };

    private static readonly Dictionary<string, string[]> SystemBinaryLocations = new(StringComparer.OrdinalIgnoreCase)
    {
        ["svchost.exe"] = new[] { @"\system32\", @"\syswow64\" },
        ["lsass.exe"] = new[] { @"\system32\" },
        ["lsm.exe"] = new[] { @"\system32\" },
        ["csrss.exe"] = new[] { @"\system32\" },
        ["smss.exe"] = new[] { @"\system32\" },
        ["wininit.exe"] = new[] { @"\system32\" },
        ["winlogon.exe"] = new[] { @"\system32\" },
        ["services.exe"] = new[] { @"\system32\" },
        ["spoolsv.exe"] = new[] { @"\system32\" },
        ["taskhostw.exe"] = new[] { @"\system32\" },
        ["lsaiso.exe"] = new[] { @"\system32\" },
        ["dllhost.exe"] = new[] { @"\system32\", @"\syswow64\" },
        ["conhost.exe"] = new[] { @"\system32\" },
        ["rundll32.exe"] = new[] { @"\system32\", @"\syswow64\" },
        ["dwm.exe"] = new[] { @"\system32\" },
        ["sihost.exe"] = new[] { @"\system32\" },
        ["ctfmon.exe"] = new[] { @"\system32\", @"\syswow64\" },
        ["explorer.exe"] = new[] { @"\windows\explorer.exe", @"\syswow64\" },
    };

    private static readonly HashSet<string> Typosquats = new(StringComparer.OrdinalIgnoreCase)
    {
        "scvhost.exe", "svch0st.exe", "svhost.exe", "svchosts.exe", "svchost32.exe", "svcchost.exe", "lsas.exe", "lsasss.exe",
        "isass.exe", "lssas.exe", "csrrs.exe", "crss.exe", "expl0rer.exe", "explorer32.exe", "explore.exe", "winlogin.exe",
        "rundl32.exe", "rundll.exe", "spoolsvc.exe", "taskhost32.exe", "dllhst.exe", "smsss.exe", "wininit32.exe",
        "winlog0n.exe", "taskmgr32.exe", "iexplorer.exe", "chrome32.exe", "csrsss.exe",
        "islass.exe", "ilsass.exe", "lsaas.exe", "lsasse.exe", "lsass32.exe", "svchostt.exe", "svchots.exe", "svch0sts.exe", "scvhosts.exe",
        "winlogom.exe", "wininlt.exe", "runtlmebroker.exe", "runtimebrokers.exe", "conhosts.exe", "dllhosts.exe", "rundll31.exe", "spoolsvv.exe"
    };

    private static string U(string masked) => masked.Replace("{~}", "", StringComparison.Ordinal);

    [GeneratedRegex(@"://(?:[^/\s""'@]{1,200}@)?(?:[a-z0-9-]{1,63}\.){0,6}(?<site>[a-z0-9-]{1,63}\.[a-z]{2,24})(?=[:/\s""'?&]|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ContactedSite();

    /// <summary>Vrais sites de Microsoft dont le nom contient « microsoft » (autre que microsoft.com lui-même).</summary>
    private static readonly HashSet<string> MicrosoftSites = new(StringComparer.OrdinalIgnoreCase)
    {
        "microsoftonline.com", "microsoftonline-p.com", "microsoftonline.us", "microsoftonline.de", "microsoftonline.cn", "microsoftedge.com",
        "microsoftedgeinsider.com", "microsoftstore.com", "microsoftstream.com", "microsoftcasualgames.com", "microsoftpersonalcontent.com",
        "microsofttranslator.com", "microsoft365.com", "microsoftazuread-sso.com", "microsoft-ppe.com", "microsoft-int.com", "microsoftcrmportals.com",
        "microsoftusercontent.com", "microsoftcloud.com", "microsoftcommunity.com", "microsoftready.com", "microsoftadvertising.com",
        "microsoftvolumelicensing.com", "microsoftaccountguard.com", "microsoftevents.com", "microsoftpartnercommunity.com", "microsofticm.com",
        "microsoftalumni.com", "microsofthouse.com", "microsoftbookings.com", "microsoftmetrics.com", "microsoftdynamics.com", "microsoftdynamics.us"
    };

    /// <summary>Site contacté par la commande dont le nom imite Microsoft (« agent.microsoftsigner.net ») sans lui appartenir, ou null.</summary>
    public static string? FakeMicrosoftSite(string commandLine)
    {
        if (!commandLine.Contains("microsoft", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        foreach (Match m in ContactedSite().Matches(commandLine))
        {
            string site = m.Groups["site"].Value;
            string name = site[..site.IndexOf('.')];
            if (name.Contains("microsoft", StringComparison.OrdinalIgnoreCase) && !name.Equals("microsoft", StringComparison.OrdinalIgnoreCase) && !MicrosoftSites.Contains(site))
            {
                return site;
            }
        }

        return null;
    }

    private static readonly Regex ReadsRegistry = new(U(@"(?:get-item{~}property(?:value)?|\bgpv?\b|getval{~}ue\s*\(|reg{~}read)[^;|\r\n]{0,240}?(?:\bhk(?:cu|lm|u)\b|hkey_|registry::)"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    /// <summary>Texte d'une variable exécuté comme du code : iex, bloc de script, ou donné à un second PowerShell (« %X% ($code) »).</summary>
    private static readonly Regex RunsVariable = new(
        U(@"\b(?:i{~}ex|invoke-ex{~}pression)\b|\[script{~}block\]|frombase64{~}string|\s-e(?:c|n|nc\w{0,12})?\s+\(?\$\w|(?:%\w{1,64}%|\b(?:power{~}shell|pwsh)(?:\.exe)?)[""']?\s+(?:-\w+\s+(?:\w+\s+)?){0,6}\(?\s*\$\w{1,64}\b(?!\s*=)"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    [GeneratedRegex(@"\becho(?:\s|\.)\s*[\^""]{0,2}[%!]\^?\w{3,64}\^?[%!]\^?""?\s*\|\s*(?:@?\s*(?<who>[!%]\w{3,64}[!%])|""?(?:[^""|]*\\)?(?:powershell|pwsh)(?:\.exe)?""?)(?:\s+-[^\s|&]*(?:\s+[A-Za-z]\w*)?){0,8}\s+-(?:\s|$|"")",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 250)]
    private static partial Regex EnvironmentPipe();

    /// <summary>La commande va-t-elle chercher son code dans le registre de Windows pour l'exécuter (virus « sans fichier ») ?</summary>
    public static bool RunsRegistryCode(string commandLine)
    {
        try
        {
            string cmd = commandLine.Length > 32_000 ? commandLine[..32_000] : commandLine;
            return ReadsRegistry.IsMatch(cmd) && RunsVariable.IsMatch(cmd);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    [GeneratedRegex(@"(?:^|\s)[-/–—―]e(?:c|n|nc|nco|ncod|ncode|ncoded|ncodedc|ncodedco|ncodedcom|ncodedcomm|ncodedcomma|ncodedcomman|ncodedcommand)?\s+[""']?([A-Za-z0-9+/=]{8,})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EncodedCommand();

    /// <summary>« C:\Windows \System32 » : dossier imitant un dossier système, avec une espace avant la barre.</summary>
    [GeneratedRegex(@"[a-z]:\\(?:windows|program files(?: \(x86\))?) +\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MockTrustedDirectory();

    /// <summary>Fichier exécutable ou script situé DANS une archive ouverte (« …\facture.zip\facture.js »).</summary>
    [GeneratedRegex(@"\.(?:zip|rar|7z|iso|img|vhdx?)\\(?:[^\\""]*\\)*[^\\""]+\.(?:(?<script>js|jse|vbs|vbe|wsf|wsh|hta|bat|cmd|ps1|lnk)|exe|scr|com|pif)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture)]
    private static partial Regex RunFromArchive();

    /// <summary>« %LOCALAPPDATA:~-3,1% » : extrait de variable d'environnement (hors date et heure, d'usage courant).</summary>
    [GeneratedRegex(@"%(?!date:|time:|random:|cd:)[a-z_][a-z0-9_()]{0,40}:~\s*-?\d+\s*,\s*-?\d+%", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EnvironmentSubstring();

    /// <summary>Chemin complet vers un flux secondaire NTFS (« C:\dossier\fichier.txt:flux »), hors flux d'origine des téléchargements.</summary>
    [GeneratedRegex(@"(?<![a-z0-9])[a-z]:\\(?:[^\\/:*?""<>|\r\n]+\\)*[^\\/:*?""<>|\s]+:(?!\$data\b|zone\.identifier\b|smartscreen\b)[a-z_][\w.\-]{0,63}(?![\\/\w])",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AlternateStreamPath();

    /// <summary>
    /// Le programme est-il exécuté depuis un flux secondaire NTFS (« fichier.txt:flux ») ? Un deux-points dans le nom du
    /// fichier, hors flux principal (« ::$DATA »). Publique et sans état pour l'auto-test.
    /// </summary>
    public static bool IsAlternateStreamPath(string? path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return false;
        }

        string p = path.StartsWith(@"\\?\", StringComparison.Ordinal) || path.StartsWith(@"\??\", StringComparison.Ordinal) ? path[4..] : path;
        int slash = p.LastIndexOf('\\');
        string name = slash >= 0 ? p[(slash + 1)..] : p.Length >= 2 && p[1] == ':' ? p[2..] : p;
        int colon = name.IndexOf(':');
        if (colon <= 0 || colon == name.Length - 1)
        {
            return false;
        }

        return !name[(colon + 1)..].Equals(":$DATA", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Outils de développement (Git pour Windows, MSYS2) : ils n'exécutent pas PowerShell eux-mêmes.</summary>
    private static readonly HashSet<string> PosixShells = new(StringComparer.OrdinalIgnoreCase)
        { "bash.exe", "sh.exe", "dash.exe", "zsh.exe", "grep.exe", "rg.exe", "git.exe" };

    private static readonly System.Text.RegularExpressions.Regex InjectionCall = new(
        U(@"(?:v{~}irtualalloc(?:ex)?|n{~}tallocatevirtualmemory|c{~}reate(?:remote)?thread(?:ex)?|g{~}etdelegateforfunctionpointer|q{~}ueueuserapc)\s*\("),
        System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>
    /// Des noms de fonctions d'injection cités sans être appelés ni confiés à PowerShell : une recherche dans du code source
    /// (fausse alerte du 19/12 sur le bash de Git). Un appel s'écrit toujours avec sa parenthèse.
    /// </summary>
    private static bool OnlyNamesCodeInjection(string cmd) =>
        !cmd.Contains("powershell", StringComparison.OrdinalIgnoreCase) && !cmd.Contains("pwsh", StringComparison.OrdinalIgnoreCase) && !InjectionCall.IsMatch(cmd);

    public static bool IsInterpreter(string imagePath) => Interpreters.Contains(Path.GetFileName(imagePath));

    public static bool IsScriptHostOrLolBin(string imagePath) => ShellLike.Contains(Path.GetFileName(imagePath));

    [GeneratedRegex(@"\b(?:powershell|pwsh)(?:\.exe)?""?\s+\S", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 1000)]
    private static partial Regex InnerPowerShell();

    public static CommandLineAnalysis Analyze(RuleEngine rules, string imagePath, string? commandLine, string? parentImagePath, bool running = false)
    {
        var analysis = new CommandLineAnalysis();
        string image = Path.GetFileName(imagePath ?? string.Empty);
        string parent = Path.GetFileName(parentImagePath ?? string.Empty);
        string cmd = commandLine ?? string.Empty;
        string lowerPath = (imagePath ?? string.Empty).ToLowerInvariant();

        void Add(string id, string name, ThreatCategory category, int score, string description)
            => analysis.Findings.Add(new ThreatFinding("CMD." + id, name, category, score, description));

        if (cmd.Length > 0)
        {
            analysis.Findings.AddRange(rules.EvaluateText(cmd, FileKind.Script, commandLine: true));
            if (PosixShells.Contains(image) && OnlyNamesCodeInjection(cmd))
            {
                analysis.Findings.RemoveAll(f => f.RuleId == "SCRIPT.SHELLCODE.PS");
            }
        }

        // Ligne d'installation officielle d'un outil connu (Chocolatey, Scoop…), telle que son éditeur la donne à coller.
        if (analysis.Findings.Any(f => f.RuleId == ScanEngine.Cradle) && Scripts.ScriptTells.OnlyOfficialInstall(cmd))
        {
            foreach (var f in analysis.Findings.Where(f => f.RuleId == ScanEngine.Cradle))
            {
                f.Score = Math.Min(f.Score, ScanEngine.OfficialInstallScore);
                f.Description = "Installe un outil connu avec le script officiel de son éditeur (téléchargé puis exécuté).";
            }
        }

        void JudgeTransfer(string line)
        {
            if (ScriptTransfer.Analyze(ExtractEncodedCommand(line) ?? line) is { } transfer)
            {
                Add("TOOL." + transfer.Id, transfer.ThreatName, transfer.Category, transfer.Score, transfer.Description);
                analysis.TransferDestination ??= transfer.Destination;
            }
        }

        // « cmd /c powershell … » : ce que l'invite de commandes fait lancer est jugé comme un lancement direct (installateur, raccourci,
        // démarrage automatique : le deuxième programme n'existe pas encore).
        if (image.Equals("cmd.exe", StringComparison.OrdinalIgnoreCase) && InnerPowerShell().Match(cmd) is { Success: true } innerShell)
        {
            JudgeTransfer(cmd[innerShell.Index..]);
        }

        // Outils légitimes : ce qu'ils font d'après leurs arguments (détournement = refus, simple transfert = trace).
        foreach (var hit in ToolAbuse.Analyze(imagePath ?? "", cmd, parentImagePath, running: running))
        {
            Add("TOOL." + hit.Id, hit.ThreatName, hit.Category, hit.Score, hit.Description);
            analysis.TransferDestination ??= hit.Destination;
        }

        if (image.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase) || image.Equals("pwsh.exe", StringComparison.OrdinalIgnoreCase))
        {
            JudgeTransfer(cmd);

            // Script écrit dans la commande (« & {…} », -Command) : les guillemets y sont échappés (\"…\"), ce qui masque des
            // motifs aux règles. Le texte rétabli est jugé à son tour (sans compter deux fois une même règle).
            if (InlineScript(cmd) is { } inline && !inline.Equals(cmd, StringComparison.Ordinal))
            {
                var known = analysis.Findings.Select(f => f.RuleId).ToHashSet(StringComparer.Ordinal);
                analysis.Findings.AddRange(rules.EvaluateText(inline, FileKind.Script, commandLine: true).Where(f => known.Add(f.RuleId)));
            }

            string? payload = ExtractEncodedCommand(cmd);
            if (payload is not null)
            {
                analysis.DecodedPayload = payload;
                Add("PS.ENCODED", "Rempart:Behavior/PowerShell.EncodedCommand", ThreatCategory.Script, 15,
                    "Commande PowerShell encodée en Base64 (décodée et analysée).");
                foreach (var f in rules.EvaluateText(payload, FileKind.Script, commandLine: false))
                {
                    f.Description = "Commande encodée : " + f.Description;
                    analysis.Findings.Add(f);
                }

                analysis.Findings.AddRange(ScriptAnalyzer.Analyze(payload, ".ps1"));

                // Dépliée aussi par le cerveau des scripts : un code bâti lettre par lettre (« -join(@(0,2,18)|%{$x[$_]}) ») n'a rien de
                // lisible pour les règles (labo du 18/12 : fichier .bat dont la commande n'était que notée).
                if (Scripts.ScriptBrain.Examine(payload, ".ps1").Finding is { } opinion && analysis.Findings.All(f => f.RuleId != opinion.RuleId))
                {
                    opinion.Description = "Commande encodée : " + opinion.Description;
                    analysis.Findings.Add(opinion);
                }
            }
        }

        if (parent.Length > 0)
        {
            if (OfficeApps.Contains(parent) && ShellLike.Contains(image))
            {
                Add("OFFICE.CHILD", "Rempart:Behavior/OfficeSpawnsShell", ThreatCategory.Trojan, 70,
                    $"{parent} a lancé {image} : comportement typique d'une macro ou d'un document piégé.");
            }
            else if (Browsers.Contains(parent) && image.ToLowerInvariant() is "powershell.exe" or "pwsh.exe" or "mshta.exe" or "wscript.exe" or "cscript.exe")
            {
                Add("BROWSER.CHILD", "Rempart:Behavior/BrowserSpawnsInterpreter", ThreatCategory.Trojan, 40,
                    $"Le navigateur {parent} a lancé l'interpréteur {image}.");
            }
            else if (ScriptHosts.Contains(parent) && image.ToLowerInvariant() is "powershell.exe" or "pwsh.exe" or "cmd.exe")
            {
                Add("SCRIPTHOST.CHILD", "Rempart:Behavior/ScriptChain", ThreatCategory.Script, 35,
                    $"Chaîne de scripts : {parent} → {image}.");
            }
            else if (parent.Equals("wmiprvse.exe", StringComparison.OrdinalIgnoreCase) &&
                     image.ToLowerInvariant() is "powershell.exe" or "pwsh.exe" or "cmd.exe" or "mshta.exe" or "rundll32.exe")
            {
                Add("WMI.CHILD", "Rempart:Behavior/WmiExecution", ThreatCategory.Backdoor, 35,
                    $"Exécution de {image} via WMI (persistance ou mouvement latéral).");
            }
            else if (parent.Equals("services.exe", StringComparison.OrdinalIgnoreCase) && ShellLike.Contains(image) && cmd.Contains(@"\\.\pipe\", StringComparison.Ordinal))
            {
                // Un service éphémère qui parle à un canal nommé : c'est ainsi que les outils d'attaque passent d'administrateur à SYSTEM.
                Add("GETSYSTEM", "Rempart:HackTool/GetSystem", ThreatCategory.HackTool, 90,
                    $"Un service créé à l'instant fait écrire {image} dans un canal nommé : méthode des outils d'attaque pour obtenir tous les droits (SYSTEM).");
            }
            else if (ToolAbuse.ElevatesItself(parent) && ShellLike.Contains(image))
            {
                // Programmes que Windows élève sans demander : ils n'ouvrent jamais d'eux-mêmes un terminal ou un script.
                Add("UAC.CHILD", "Rempart:Evasion/Uac.Bypass", ThreatCategory.Evasion, 85,
                    $"{parent}, programme que Windows élève sans demander, a lancé {image} : contournement du contrôle de compte d'utilisateur (UAC).");
            }
        }

        // Garde-fou : sans chemin complet vérifiable (ex. processus d'un autre compte), aucune conclusion d'usurpation.
        bool fullPathKnown = lowerPath.Length > 3 && lowerPath[1] == ':' && lowerPath[2] == '\\';
        if (fullPathKnown && SystemBinaryLocations.TryGetValue(image, out var locations) &&
            !locations.Any(l => lowerPath.Contains(l)) && !lowerPath.Contains(@"\winsxs\"))
        {
            Add("MASQUERADE", "Rempart:Trojan/Masquerade.SystemProcess", ThreatCategory.Trojan, 85,
                $"« {image} » imite un processus système mais s'exécute depuis {Path.GetDirectoryName(imagePath)}.");
        }

        if (Typosquats.Contains(image))
        {
            Add("TYPOSQUAT", "Rempart:Trojan/Masquerade.Typosquat", ThreatCategory.Trojan, 70,
                $"Nom de processus imitant un processus Windows ({image}).");
        }

        // Programme envoyé vers un site au nom trompeur (« agent.microsoftsigner.net »). Un navigateur, lui, ouvre ce que veut l'utilisateur.
        if (!Browsers.Contains(image) && FakeMicrosoftSite(cmd) is { } fake)
        {
            Add("FAKEHOST", "Rempart:Trojan/Masquerade.MicrosoftSite", ThreatCategory.Trojan, 45,
                $"La commande contacte « {fake} », un site dont le nom imite Microsoft sans lui appartenir.");
        }

        if (RunsRegistryCode(cmd))
        {
            Add("REGISTRYCODE", "Rempart:Behavior/RegistryCode", ThreatCategory.Trojan, 80,
                "La commande lit du code caché dans le registre de Windows puis l'exécute : virus « sans fichier ».");
        }

        // « echo %Truc136% | !Machin! - » : le code est dans une variable d'environnement, donné à un interpréteur dont le nom est
        // lui aussi caché dans une variable (GuLoader, labo du 18/12). Rien n'en paraît dans la commande : c'est le but.
        if (EnvironmentPipe().Match(cmd) is { Success: true } pipe)
        {
            bool unnamed = pipe.Groups["who"].Success;
            Add("ENVPIPE", "Rempart:Trojan/EnvironmentPipe", ThreatCategory.Trojan, unnamed ? 88 : 80,
                unnamed ? "La commande sort un code caché d'une variable d'environnement et le donne à un programme dont le nom est caché lui aussi."
                        : "La commande sort un code caché d'une variable d'environnement et le donne à PowerShell.");
        }

        foreach (var chain in Chains(cmd, Interpreters.Contains(image) || Launchers.Contains(image)).Concat(Theft(cmd, image, imagePath ?? "")))
        {
            analysis.Findings.Add(chain);
        }

        // Faux dossier système (« C:\Windows \System32 ») : Windows le prend pour le vrai et élève sans demander.
        if (MockTrustedDirectory().IsMatch(cmd) || MockTrustedDirectory().IsMatch(imagePath ?? ""))
        {
            Add("MOCKDIR", "Rempart:Evasion/MockTrustedDirectory", ThreatCategory.Evasion, 85,
                "Faux dossier système (nom d'un dossier de Windows suivi d'une espace) : il imite un dossier de confiance pour obtenir les droits d'administrateur sans demande.");
        }

        // Commande collée par l'utilisateur sur l'ordre d'une page web (ClickFix dans « Exécuter », FileFix dans la barre d'adresse
        // de l'Explorateur) : la vraie commande est poussée hors de vue par une longue suite d'espaces, puis suivie d'un
        // commentaire rassurant (« # Je ne suis pas un robot », faux chemin de document). Aucun logiciel n'écrit ses commandes ainsi.
        // Un script de plusieurs lignes donné d'un bloc par un outil de développement a, lui, de vrais commentaires, souvent en
        // retrait : ce n'est pas une commande collée (la boîte « Exécuter » et la barre d'adresse n'ont qu'une ligne).
        bool typed = parent.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase);
        if (ShellLike.Contains(image) && (typed || cmd.AsSpan().Trim().Count('\n') < ScriptLines) && PasteLure(cmd) is { } lure)
        {
            Add("PASTE.LURE", "Rempart:Trojan/PasteAndRun.Lure", ThreatCategory.Trojan, typed ? 85 : 65,
                lure + (typed ? " Lancée depuis l'Explorateur ou la boîte « Exécuter » : c'est la méthode des fausses vérifications (ClickFix/FileFix)." : ""));
        }

        // Programme caché dans un flux secondaire NTFS (« fichier.txt:flux ») : invisible dans l'Explorateur et pour la plupart
        // des outils. Aucun logiciel légitime ne s'exécute de cette façon.
        if (IsAlternateStreamPath(imagePath))
        {
            Add("ADS.IMAGE", "Rempart:Evasion/AlternateDataStream.Exec", ThreatCategory.Evasion, 95,
                $"Programme exécuté depuis un flux caché d'un fichier (« {image} ») : la charge est dissimulée dans un fichier d'apparence anodine.");
        }
        else if (AlternateStreamPath().Match(cmd) is { Success: true } stream)
        {
            Add("ADS.COMMAND", "Rempart:Evasion/AlternateDataStream", ThreatCategory.Evasion, 60,
                $"La commande vise un flux caché d'un fichier (« {Path.GetFileName(stream.Value)} ») : technique pour dissimuler une charge ou des commandes.");
        }

        // Programme ou script lancé depuis l'intérieur d'une archive : piège classique des pièces jointes (Windows extrait
        // le fichier dans un dossier temporaire et l'exécute aussitôt). Visible, pas bloqué : des installateurs passent aussi par là.
        if ((RunFromArchive().Match(cmd) is { Success: true } packed ? packed : RunFromArchive().Match(imagePath ?? "")) is { Success: true } inArchive)
        {
            bool script = inArchive.Groups["script"].Success;
            Add("ARCHIVE.EXEC", "Rempart:Behavior/RunFromArchive", ThreatCategory.Heuristic, script ? 45 : 35,
                script ? "Script lancé directement depuis l'intérieur d'une archive compressée (méthode courante des pièces jointes piégées)."
                       : "Programme lancé directement depuis l'intérieur d'une archive compressée.");
        }

        // Nom de programme reconstitué avec des lettres tirées de variables d'environnement (« %LOCALAPPDATA:~-3,1%md » = cmd).
        var pieces = EnvironmentSubstring().Matches(cmd);
        if (pieces.Count >= 2 || pieces.Any(m => (m.Index > 0 && char.IsLetter(cmd[m.Index - 1])) ||
                                                 (m.Index + m.Length < cmd.Length && char.IsLetter(cmd[m.Index + m.Length]))))
        {
            Add("OBFUSCATION.ENVSUBSTRING", "Rempart:Obfuscation/Cmd.EnvironmentSubstring", ThreatCategory.Evasion, 60,
                "Commande obscurcie : des lettres sont tirées de variables d'environnement (%VARIABLE:~n,m%) pour cacher ce qui est lancé.");
        }

        // Usages d'outils : le plus fort compte (plusieurs petites traces ne font pas une menace).
        int tools = analysis.ToolFinding?.Score ?? 0;
        analysis.Score = Math.Min(100, tools + analysis.Findings.Where(f => !f.RuleId.StartsWith("CMD.TOOL.", StringComparison.Ordinal)).Sum(f => f.Score));
        var top = analysis.Findings.OrderByDescending(f => f.Score).FirstOrDefault();
        analysis.ThreatName = top?.Name;
        analysis.Category = top?.Category ?? ThreatCategory.None;
        return analysis;
    }

    /// <summary>À partir de ce nombre de retours à la ligne, une commande est un script entier, pas une ligne collée.</summary>
    private const int ScriptLines = 5;

    /// <summary>Longue suite d'espaces (ordinaires, insécables ou invisibles) puis un commentaire : commande cachée hors de vue.</summary>
    [GeneratedRegex(@"[\s\u00A0\u2000-\u200B\u2800\u3000\u3164\uFFA0]{20,}(?:#|rem\b|::|//)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PaddedComment();

    /// <summary>Commentaire de fausse vérification (« # ✅ I am not a robot - reCAPTCHA Verification ID: 1234 »).</summary>
    [GeneratedRegex(@"(?=captcha|\brobot\b|\bhuman\b|\bhumain|cloudflare|\bray[ -]?id\b|not a bot|i am not|i'm not|je ne suis pas|verification id|v[ée]rification (?:humaine|de s[ée]curit[ée])|verify you are)(?<=(?:#|\brem\b|::)[^\r\n]{0,120})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)] // les mots d'abord, le signe de commentaire ensuite, à reculons : des milliers de « # » ne coûtent rien
    private static partial Regex LureComment();

    /// <summary>Faux chemin de document en commentaire, à la fin de la commande (FileFix : « # C:\RH\Politique.docx »).</summary>
    [GeneratedRegex(@"#\s*""?[a-z]:\\[^#""\r\n]{0,200}\.(?:docx?|pdf|xlsx?|pptx?|txt|rtf|odt)""?\s*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex FakeDocumentComment();

    /// <summary>
    /// Commande collée à la demande d'une page web : retourne la raison, ou null. Publique pour l'auto-test et pour l'historique
    /// des boîtes « Exécuter » et de la barre d'adresse de l'Explorateur.
    /// </summary>
    public static string? PasteLure(string commandLine)
    {
        if (commandLine.Length < 12)
        {
            return null;
        }

        if (PaddedComment().IsMatch(commandLine))
        {
            return "Commande suivie d'une longue suite d'espaces puis d'un commentaire : la vraie commande est cachée hors de la zone visible.";
        }

        if (LureComment().IsMatch(commandLine))
        {
            return "Commande accompagnée d'un commentaire de fausse vérification (« je ne suis pas un robot », captcha…).";
        }

        return FakeDocumentComment().IsMatch(commandLine)
            ? "Commande déguisée en chemin de document (le commentaire affiche un faux fichier à la place de la commande)."
            : null;
    }

    /// <summary>Script PowerShell passé dans la commande (bloc « & {…} » ou texte après -Command), guillemets échappés rétablis.</summary>
    public static string? InlineScript(string commandLine)
    {
        string? body = null;
        int block = commandLine.IndexOf("& {", StringComparison.Ordinal);
        int end = commandLine.LastIndexOf('}');
        if (block >= 0 && end > block)
        {
            body = commandLine[(block + 3)..end];
        }
        else if (InlineCommand().Match(commandLine) is { Success: true } m)
        {
            body = m.Groups[1].Value;
        }

        return string.IsNullOrWhiteSpace(body) ? null : body.Replace("\\\"\"", "\"", StringComparison.Ordinal).Replace("\\\"", "\"", StringComparison.Ordinal).Trim();
    }

    [GeneratedRegex(@"\s[-/]c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?\s+(.+)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline)]
    private static partial Regex InlineCommand();

    public static string? ExtractEncodedCommand(string commandLine)
    {
        var match = EncodedCommand().Match(commandLine);
        if (!match.Success)
        {
            return null;
        }

        string b64 = match.Groups[1].Value;
        int pad = b64.Length % 4;
        if (pad == 2)
        {
            b64 += "==";
        }
        else if (pad == 3)
        {
            b64 += "=";
        }
        else if (pad == 1)
        {
            return null;
        }

        try
        {
            byte[] bytes = Convert.FromBase64String(b64);
            string text = Encoding.Unicode.GetString(bytes);
            int printable = text.Count(c => c >= 0x20 && c < 0x7F || char.IsWhiteSpace(c));
            return text.Length > 0 && printable > text.Length * 0.8 ? text : Encoding.UTF8.GetString(bytes);
        }
        catch
        {
            return null;
        }
    }
}
