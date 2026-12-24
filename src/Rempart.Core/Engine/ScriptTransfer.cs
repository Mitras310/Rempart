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
        if (text.Length > 400_000)
        {
            // Trop long pour être lu ainsi, sauf s'il n'est que gonflé : c'est alors ce qu'il contient vraiment qui est jugé.
            text = Scripts.ScriptCondenser.Condense(text, ".ps1") ?? "";
        }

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

            // Jeton d'accès d'un serveur en nuage recopié dans un dossier web, ou envoyé ailleurs.
            if (Scripts.ScriptTells.CloudSecrets(t) is { } cloud)
            {
                return new ToolHit("Script.CloudCredentials", cloud.Category, cloud.Score, $"Un script {cloud.Text}.");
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

                // Fichier rangé directement dans le dossier Démarrage : lancé à chaque ouverture de session, sans rien demander.
                // Un logiciel honnête y met un raccourci vers son programme installé, jamais un fichier venu d'Internet.
                if (StartupDestination(t) is { } startup)
                {
                    return new ToolHit("Script.DownloadStartup", ThreatCategory.Downloader, fromFile || cmdlet ? 60 : 85,
                        $"Télécharge un fichier directement dans le dossier Démarrage de Windows ({Short(startup)}) : il serait lancé à chaque ouverture de session.", startup);
                }

                if (exec && ran && rawIp && !fromFile)
                {
                    return new ToolHit("Script.DownloadRun", ThreatCategory.Downloader, 85,
                        $"Télécharge un programme depuis une adresse IP brute puis l'exécute ({destination}).", destination);
                }

                // La même chose écrite dans un FICHIER de script : jugée sur les gestes exacts (ce programme-là, pris à cette
                // adresse-là, puis lancé), car un fichier peut aussi définir des fonctions sans les lancer (labo du 19/12, n° 51).
                if (Scripts.ScriptTells.RawDelivery(t) is { } delivery)
                {
                    return new ToolHit("Script.DownloadRun", delivery.Category, cmdlet ? Math.Min(60, delivery.Score) : delivery.Score,
                        $"Un script {delivery.Text}.", destination);
                }

                // Programme ou script téléchargé puis lancé dans la foulée : la décision revient à l'utilisateur (pause), comme
                // pour un programme lancé juste après avoir été téléchargé par un script. Sans fenêtre et effacé ensuite, il
                // pèse plus lourd : c'est la façon de faire d'un chargeur qui ne veut ni être vu ni laisser de trace.
                if (exec && ran && !fromFile && !cmdlet && Scripts.ScriptTells.OnlyFromMicrosoft(t) && RunsOnly(t, destination!))
                {
                    // Composant de Microsoft (WebView2, Visual C++, .NET) qu'un installateur honnête ajoute s'il manque.
                    return new ToolHit("Script.DownloadRun", ThreatCategory.Downloader, 20,
                        $"Télécharge un composant sur le site de Microsoft ({Short(destination!)}) puis l'installe.", destination);
                }

                if (exec && ran && !fromFile && !cmdlet)
                {
                    bool hidden = HiddenWindow().IsMatch(t);
                    bool erased = Erases(t, destination!);
                    string how = (hidden, erased) switch
                    {
                        (true, true) => ", sans fenêtre, et l'efface ensuite",
                        (true, false) => ", sans fenêtre",
                        (false, true) => " et l'efface ensuite",
                        _ => ""
                    };
                    return new ToolHit("Script.DownloadRun", ThreatCategory.Downloader, 55 + (hidden ? 10 : 0) + (erased ? 5 : 0),
                        $"Télécharge un programme ou un script ({Short(destination!)}) puis le lance{how}.", destination);
                }

                // Archive téléchargée sans fenêtre dans le dossier Public puis décompressée : dépôt d'un chargeur.
                if (!fromFile && !cmdlet && destination is not null && Flat(destination).Contains(@"\users\public\", StringComparison.OrdinalIgnoreCase) &&
                    HiddenWindow().IsMatch(t) && Unpacks().IsMatch(t))
                {
                    return new ToolHit("Script.DownloadUnpack", ThreatCategory.Downloader, 60,
                        $"Télécharge une archive dans le dossier Public ({Short(destination)}) puis la décompresse, sans fenêtre.", destination);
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

    private static string U(string masked) => masked.Replace("{~}", "", StringComparison.Ordinal);

    /// <summary>Chemin sans barres doublées ni barres obliques (« Users\\Public » = « Users\Public »).</summary>
    private static string Flat(string path) => SlashRun().Replace(path.Replace('/', '\\'), "\\");

    private static readonly string StartupFolder = U("\\programs\\start{~}up");

    /// <summary>Premier fichier téléchargé que le script range dans un dossier Démarrage, ou null.</summary>
    internal static string? StartupDestination(string text)
    {
        var targets = DownloadFile().Matches(text).Concat(OutFile().Matches(text)).Concat(BitsDestination().Matches(text)).Concat(WriteLocal().Matches(text));
        foreach (Match m in targets.Take(60))
        {
            string target = Flat(m.Groups[1].Value.Replace("\\\"", "", StringComparison.Ordinal).Trim('"', '\'', ' ', ';'));
            if (target.Contains(StartupFolder, StringComparison.OrdinalIgnoreCase) || SpecialStartup().IsMatch(target))
            {
                return target;
            }
        }

        return null;
    }

    /// <summary>Le fichier téléchargé est-il effacé plus loin dans la même commande (Remove-Item, del…) ?</summary>
    private static bool RunsOnly(string text, string destination)
    {
        string name = Path.GetFileName(destination.Replace('/', '\\'));
        var runs = RunsSomething().Matches(text);
        return name.Length > 4 && runs.Count == 1 && text.IndexOf(name, runs[0].Index, StringComparison.OrdinalIgnoreCase) is >= 0 and var at &&
               at - runs[0].Index < 200 && !text.AsSpan(runs[0].Index, at - runs[0].Index).ContainsAny(';', '|', '\n');
    }

    private static bool Erases(string text, string destination)
    {
        string name;
        try
        {
            name = Path.GetFileName(destination.Replace('/', '\\'));
        }
        catch (ArgumentException)
        {
            return false;
        }

        if (name.Length < 3)
        {
            return false;
        }

        foreach (Match m in Erase().Matches(text))
        {
            int end = Math.Min(text.Length, m.Index + m.Length + 300);
            if (text.IndexOf(name, m.Index, end - m.Index, StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return true;
            }
        }

        return false;
    }

    private const RegexOptions Opt = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

    [GeneratedRegex(@"\\{2,}", Opt, Timeout)]
    private static partial Regex SlashRun();

    [GeneratedRegex(@"GetFolderPath\(\s*[""']?(?:Common)?Startup|SpecialFolders\(\s*[""'](?:AllUsers)?Startup|shell:(?:common )?startup", Opt, Timeout)]
    private static partial Regex SpecialStartup();

    [GeneratedRegex(@"\bExpand-Archive\b|ExtractToDirectory|\btar(?:\.exe)?\s+-?[a-z]*x|\.CopyHere\b", Opt, Timeout)]
    private static partial Regex Unpacks();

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

    // Lancement : par PowerShell (Start-Process, &, iex…) ou en confiant le fichier à un interpréteur (powershell -File,
    // wscript, cscript, mshta, cmd /c) — vu au labo le 17/12 : « iwr … -OutFile $env:TEMP\p.ps1; powershell -File … ».
    [GeneratedRegex(@"\b(?:Start-Process|saps|Invoke-Item|ii|Invoke-Expression|iex|rundll32|regsvr32|msiexec)\b|&\s*[""'$(.]|\[(?:System\.)?Diagnostics\.Process\]::Start|\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n;|]{0,400}?\s-(?:f|fi|fil|file)\s|\b(?:wscript|cscript|mshta)(?:\.exe)?\s|\bcmd(?:\.exe)?\s+/[ck]\s", Opt, Timeout)]
    private static partial Regex RunsSomething();

    [GeneratedRegex(@"\s-w(?:i(?:n(?:d(?:o(?:w(?:s(?:t(?:y(?:le?)?)?)?)?)?)?)?)?)?\s+(?:h(?:i(?:d(?:d(?:en?)?)?)?)?|1)\b", Opt, Timeout)]
    private static partial Regex HiddenWindow();

    [GeneratedRegex(@"\b(?:Remove-Item|ri|rm|del|erase|rmdir)\b", Opt, Timeout)]
    private static partial Regex Erase();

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