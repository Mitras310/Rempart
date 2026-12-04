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

    private static readonly HashSet<string> Interpreters = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe", "cscript.exe", "cmd.exe"
    };

    private static readonly HashSet<string> ScriptHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "wscript.exe", "cscript.exe", "mshta.exe"
    };

    private static readonly Dictionary<string, string[]> SystemBinaryLocations = new(StringComparer.OrdinalIgnoreCase)
    {
        ["svchost.exe"] = new[] { @"\system32\", @"\syswow64\" },
        ["lsass.exe"] = new[] { @"\system32\" },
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
        "winlog0n.exe", "taskmgr32.exe", "iexplorer.exe", "chrome32.exe", "csrsss.exe"
    };

    [GeneratedRegex(@"(?:^|\s)[-/–—―]e(?:c|n|nc|nco|ncod|ncode|ncoded|ncodedc|ncodedco|ncodedcom|ncodedcomm|ncodedcomma|ncodedcomman|ncodedcommand)?\s+[""']?([A-Za-z0-9+/=]{8,})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EncodedCommand();

    public static bool IsInterpreter(string imagePath) => Interpreters.Contains(Path.GetFileName(imagePath));

    public static bool IsScriptHostOrLolBin(string imagePath) => ShellLike.Contains(Path.GetFileName(imagePath));

    public static CommandLineAnalysis Analyze(RuleEngine rules, string imagePath, string? commandLine, string? parentImagePath)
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
        }

        // Outils légitimes : ce qu'ils font d'après leurs arguments (détournement = refus, simple transfert = trace).
        foreach (var hit in ToolAbuse.Analyze(imagePath ?? "", cmd, parentImagePath))
        {
            Add("TOOL." + hit.Id, hit.ThreatName, hit.Category, hit.Score, hit.Description);
            analysis.TransferDestination ??= hit.Destination;
        }

        if (image.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase) || image.Equals("pwsh.exe", StringComparison.OrdinalIgnoreCase))
        {
            if (ScriptTransfer.Analyze(ExtractEncodedCommand(cmd) ?? cmd) is { } transfer)
            {
                Add("TOOL." + transfer.Id, transfer.ThreatName, transfer.Category, transfer.Score, transfer.Description);
                analysis.TransferDestination ??= transfer.Destination;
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

        // Usages d'outils : le plus fort compte (plusieurs petites traces ne font pas une menace).
        int tools = analysis.ToolFinding?.Score ?? 0;
        analysis.Score = Math.Min(100, tools + analysis.Findings.Where(f => !f.RuleId.StartsWith("CMD.TOOL.", StringComparison.Ordinal)).Sum(f => f.Score));
        var top = analysis.Findings.OrderByDescending(f => f.Score).FirstOrDefault();
        analysis.ThreatName = top?.Name;
        analysis.Category = top?.Category ?? ThreatCategory.None;
        return analysis;
    }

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
