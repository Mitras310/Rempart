using System.Text.RegularExpressions;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>
/// Repère les transferts de fichiers dans un script qui S'EXÉCUTE (PowerShell, VBScript, JScript). Télécharger un fichier
/// est banal : c'est noté et gardé en mémoire. Seules les combinaisons sans usage honnête sont bloquées.
/// </summary>
public static partial class ScriptTransfer
{
    /// <param name="fromFile">Le texte vient d'un fichier (module, script) : il DÉFINIT peut-être des fonctions sans les lancer.</param>
    public static ToolHit? Analyze(string text, bool fromFile = false)
    {
        if (text.Length is < 12 or > 400_000)
        {
            return null;
        }

        try
        {
            string t = text.Replace("`", "", StringComparison.Ordinal);

            // Windows Script Host : objet HTTP + flux binaire + enregistrement = téléchargeur écrit à la main.
            if (WshHttp().IsMatch(t) && t.Contains("adodb.stream", StringComparison.OrdinalIgnoreCase) && t.Contains("savetofile", StringComparison.OrdinalIgnoreCase))
            {
                return new ToolHit("Script.WshDownload", ThreatCategory.Downloader, 80,
                    "Script Windows qui télécharge un fichier et l'enregistre sur le disque (téléchargeur).");
            }

            if (t.Contains("UpdateRingSettingURLFromOC", StringComparison.OrdinalIgnoreCase) && RegistryWrite().IsMatch(t))
            {
                return new ToolHit("OneDrive.UpdateHijack", ThreatCategory.Downloader, 85, "Détournement de l'adresse de mise à jour de OneDrive.");
            }

            if (!fromFile && Propagation(t) is { } spread)
            {
                return spread;
            }

            string? destination = null;
            bool download = false;
            var file = DownloadFile().Match(t);
            if (file.Success)
            {
                (download, destination) = (true, file.Groups[1].Value);
            }

            var outFile = OutFile().Match(t);
            if (!download && outFile.Success)
            {
                (download, destination) = (true, outFile.Groups[1].Value);
            }

            if (!download && t.Contains("Start-BitsTransfer", StringComparison.OrdinalIgnoreCase))
            {
                download = true;
                var d = BitsDestination().Match(t);
                destination = d.Success ? d.Groups[1].Value : null;
            }

            if (!download && ReadRemote().IsMatch(t))
            {
                var w = WriteLocal().Match(t);
                if (w.Success)
                {
                    (download, destination) = (true, w.Groups[1].Value);
                }
            }

            if (download)
            {
                // Guillemets échappés d'une commande imbriquée (\"...\"), parenthèses et points-virgules : pas dans le nom du fichier.
                destination = destination?.Replace("\\\"", "", StringComparison.Ordinal).Trim('"', '\'', ' ', ')', ';').TrimEnd('\\', '"', '\'');
                bool exec = destination is not null && ToolAbuse.IsExecutableName(destination);
                bool ran = RunsSomething().IsMatch(t);
                bool rawIp = RawIp().IsMatch(t);
                bool cmdlet = DefinesFunctions().IsMatch(t);
                if (exec && ran && rawIp && !fromFile)
                {
                    return new ToolHit("Script.DownloadRun", ThreatCategory.Downloader, 85,
                        $"Télécharge un programme depuis une adresse IP brute puis l'exécute ({destination}).", destination);
                }

                // Programme ou script téléchargé puis lancé dans la foulée : la décision revient à l'utilisateur (pause), comme
                // pour un programme lancé juste après avoir été téléchargé par un script.
                if (exec && ran && !fromFile && !cmdlet)
                {
                    return new ToolHit("Script.DownloadRun", ThreatCategory.Downloader, 55,
                        $"Télécharge un programme ou un script ({Short(destination!)}) puis le lance.", destination);
                }

                int score = 25 + (exec ? 12 : 0) + (ran ? 7 : 0) + (rawIp ? 5 : 0);
                score = Math.Min(fromFile || cmdlet ? 30 : 49, score);
                return new ToolHit("Script.Download", ThreatCategory.Downloader, score,
                    $"Téléchargement d'un fichier par un script{(string.IsNullOrEmpty(destination) ? "" : $" vers {Short(destination)}")}{(ran ? ", suivi d'une exécution" : "")}.", destination);
            }

            if (Upload().IsMatch(t))
            {
                return new ToolHit("Script.Upload", ThreatCategory.Downloader, fromFile ? 25 : 40, "Un script envoie un fichier ou des données vers un serveur.");
            }

            if (AdminShareCopy().IsMatch(t))
            {
                return new ToolHit("Script.ShareCopy", ThreatCategory.Trojan, fromFile ? 25 : 45, "Un script copie des fichiers vers le partage administratif d'un ordinateur.");
            }
        }
        catch (RegexMatchTimeoutException)
        {
            // texte trop complexe : les autres analyses s'en chargent
        }

        return null;
    }

    /// <summary>
    /// Propagation : une boucle sur plusieurs machines + une copie vers leurs partages administratifs + un lancement à
    /// distance, dans la même commande. Aucun script personnel ne réunit les trois : c'est ainsi qu'un ver se répand.
    /// </summary>
    internal static ToolHit? Propagation(string text) =>
        text.Length < 400_000 && AdminSharePath().IsMatch(text) && MachineLoop().IsMatch(text) && RemoteLaunch().IsMatch(text)
            ? new ToolHit("Share.Propagation", ThreatCategory.Worm, 88,
                "Copie un fichier vers les partages administratifs de plusieurs ordinateurs et l'y lance (propagation, comme un ver).")
            : null;

    private static string Short(string s) => s.Length <= 120 ? s : s[..120] + "…";

    private const RegexOptions Opt = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
    private const int Timeout = 250;

    [GeneratedRegex(@"(?:msxml2\.(?:server)?xmlhttp|microsoft\.xmlhttp|winhttp\.winhttprequest)", Opt, Timeout)]
    private static partial Regex WshHttp();

    [GeneratedRegex(@"\b(?:Set-ItemProperty|New-ItemProperty|SetValue|reg(?:\.exe)?\s+add|sp)\b", Opt, Timeout)]
    private static partial Regex RegistryWrite();

    [GeneratedRegex(@"\.DownloadFile(?:Async|TaskAsync)?\s*\([^,\r\n]{1,600},\s*([^\r\n)]{1,400})", Opt, Timeout)]
    private static partial Regex DownloadFile();

    [GeneratedRegex(@"\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm|wget|curl)\b[^\r\n;|]{0,600}?\s-(?:OutFile|OutF|OutFi|OutFil|Out|o)\s+(""[^""]{1,300}""|'[^']{1,300}'|[^\s;|]{1,300})", Opt, Timeout)]
    private static partial Regex OutFile();

    [GeneratedRegex(@"-Dest(?:ination)?\s+(""[^""]{1,300}""|'[^']{1,300}'|[^\s;|]{1,300})", Opt, Timeout)]
    private static partial Regex BitsDestination();

    [GeneratedRegex(@"\.Download(?:String|Data)(?:Async|TaskAsync)?\s*\(|\.OpenRead\s*\(|\.Get(?:ByteArray|Stream|String)Async\s*\(", Opt, Timeout)]
    private static partial Regex ReadRemote();

    [GeneratedRegex(@"(?:Out-File|Set-Content|Add-Content|WriteAll(?:Text|Bytes)\s*\(|\[(?:System\.)?IO\.File\]::Create\s*\()\s*(?:-(?:FilePath|Path|LiteralPath)\s+)?(""[^""]{1,300}""|'[^']{1,300}'|[^\s;|,]{1,300})", Opt, Timeout)]
    private static partial Regex WriteLocal();

    [GeneratedRegex(@"\b(?:Start-Process|saps|Invoke-Item|ii|Invoke-Expression|iex|rundll32|regsvr32|msiexec)\b|&\s*[""'$(.]|\[(?:System\.)?Diagnostics\.Process\]::Start", Opt, Timeout)]
    private static partial Regex RunsSomething();

    [GeneratedRegex(@"(?:https?|ftp)://\d{1,3}(?:\.\d{1,3}){3}(?:[:/]|\b)", Opt, Timeout)]
    private static partial Regex RawIp();

    [GeneratedRegex(@"\bfunction\s+[\w:-]{3,}\s*(?:\([^)]{0,400}\))?\s*\{|Export-ModuleMember|\[CmdletBinding", Opt, Timeout)]
    private static partial Regex DefinesFunctions();

    [GeneratedRegex(@"\\\\(?:\$|%|\{|[\w.-])[^\\\s""']{0,60}\\(?:[a-z]\$|admin\$)", Opt, Timeout)]
    private static partial Regex AdminSharePath();

    [GeneratedRegex(@"\bforeach\b|ForEach-Object|\|\s*%\s*\{|\bfor\s+/[fl]?\b|\bfor\s+%", Opt, Timeout)]
    private static partial Regex MachineLoop();

    [GeneratedRegex(@"Invoke-WmiMethod|Invoke-CimMethod|Win32_Process|Invoke-Command\b|New-PSSession|\bpsexec|\bschtasks(?:\.exe)?\b[^\r\n]{0,200}\s/s\b|\bsc(?:\.exe)?\s+\\\\|\bwmic(?:\.exe)?\b[^\r\n]{0,120}/node|Start-Process\s+[""']?\\\\|\bat(?:\.exe)?\s+\\\\", Opt, Timeout)]
    private static partial Regex RemoteLaunch();

    [GeneratedRegex(@"\.Upload(?:File|Data|String|Values)(?:Async|TaskAsync)?\s*\(|\s-InFile\s+\S|Send-MailMessage\b[^\r\n]{0,600}-Attachments?\s|-Method\s+[""']?Post[""']?\b[^\r\n]{0,400}-Body\s|-Body\s[^\r\n]{0,400}-Method\s+[""']?Post\b", Opt, Timeout)]
    private static partial Regex Upload();

    [GeneratedRegex(@"\b(?:Copy-Item|Move-Item|copy|cpi|cp|move|mi)\b[^\r\n;|]{0,400}\\\\[^\\\s""']{1,60}\\(?:[a-z]\$|admin\$)", Opt, Timeout)]
    private static partial Regex AdminShareCopy();
}