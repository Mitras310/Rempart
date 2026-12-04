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
            : c.OptPrefix("decode", "encode", "decodehex", "encodehex") && !c.OptPrefix("hashfile")
                ? Note("Certutil.Encode", 45, "certutil code ou décode un fichier (souvent pour masquer un programme)")
                : null,
        ["bitsadmin"] = c => c.OptPrefix("transfer", "addfile") && c.HasRemote
            ? Bad("Bitsadmin.Download", "bitsadmin (outil obsolète) sert ici à transférer un fichier distant")
            : c.OptPrefix("setnotifycmdline") ? Bad("Bitsadmin.Persistence", "bitsadmin programme l'exécution d'une commande") : null,
        ["mpcmdrun"] = c => c.OptPrefix("downloadfile")
            ? Bad("MpCmdRun.Download", "l'outil de l'antivirus Windows est détourné pour télécharger un fichier", 90) : null,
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
            : c.Opt("y") ? Note("Esentutl.LocalCopy", 30, "esentutl copie un fichier") : null,
        ["extrac32"] = c => c.HasUnc || c.HasAds ? Bad("Extrac32.Copy", "extrac32 copie un fichier distant ou caché") : null,
        ["expand"] = c => c.HasUnc || c.HasAds ? Bad("Expand.Copy", "expand extrait un fichier distant ou caché") : null,
        ["diantz"] = c => c.HasUnc || c.HasAds ? Bad("Cab.Copy", "compression détournée vers un emplacement distant ou caché") : null,
        ["makecab"] = c => c.HasAds ? Bad("Cab.Copy", "compression détournée vers un emplacement caché") : null,
        ["findstr"] = c => c.HasUnc && c.Opt("v") ? Note("Findstr.Copy", 30, "findstr lit un fichier distant en entier") : null,
        ["sqlcmd"] = c => c.Args.Any(a => IsOpt(a, "i") || (StripOpt(a) is { } s && s.StartsWith('i'))) && c.HasUrl
            ? Bad("Sqlcmd.Download", "sqlcmd va chercher son script directement sur Internet") : null,
        ["gup"] = c => c.OptPrefix("unzipto") && !c.Parent.Equals("notepad++.exe", StringComparison.OrdinalIgnoreCase)
            ? Bad("Gup.Download", "le programme de mise à jour de Notepad++ est détourné pour télécharger autre chose") : null,
        ["wuauclt"] = c => c.OptPrefix("updatedeploymentprovider") ? Bad("Wuauclt.LoadCode", "Windows Update détourné pour charger du code") : null,

        // ---------------------------------------------------------------- Outils Windows détournés pour exécuter
        ["mshta"] = c => c.HasUrl || c.Args.Any(a => a.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase) ||
                                                    a.StartsWith("vbscript:", StringComparison.OrdinalIgnoreCase) || a.StartsWith("about:", StringComparison.OrdinalIgnoreCase))
            ? Bad("Mshta.Remote", "mshta exécute du code venu d'Internet ou écrit dans la commande", 90)
            : c.HasUnc ? Bad("Mshta.Remote", "mshta exécute une application depuis un partage distant") : null,
        ["regsvr32"] = c => c.Args.Any(a => StripOpt(a) is { } s && s.StartsWith("i:", StringComparison.OrdinalIgnoreCase) && UrlRegex().IsMatch(a)) || c.HasUnc
            ? Bad("Regsvr32.Remote", "regsvr32 charge du code depuis Internet ou un partage distant", 90) : null,
        ["rundll32"] = c => c.Raw.Contains("javascript:", StringComparison.OrdinalIgnoreCase) || c.HasUnc && c.Args.Count > 0 && IsUnc(c.Args[0])
            ? Bad("Rundll32.Remote", "rundll32 exécute du code distant ou écrit dans la commande", 90) : null,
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
                ? Bad("Wmic.Xsl", "wmic exécute une feuille de style contenant du code", 90) : null,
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
        ["reg"] = c => c.Raw.Contains("updateringsettingurlfromoc", StringComparison.OrdinalIgnoreCase)
            ? Bad("OneDrive.UpdateHijack", "détournement de l'adresse de mise à jour de OneDrive") : null,

        // ---------------------------------------------------------------- Attaque des protections (antivirus, mode sans échec, pilotes)
        ["sc"] = c => c.Word("stop", "delete", "config", "pause", "sdset", "failure") && SecurityService(c)
            ? Bad("Security.ServiceTamper", "tentative d'arrêter ou de modifier un service de sécurité", 90) : null,
        ["net"] = c => c.Word("stop") && SecurityService(c) ? Bad("Security.ServiceTamper", "tentative d'arrêter un service de sécurité", 90) : null,
        ["net1"] = c => c.Word("stop") && SecurityService(c) ? Bad("Security.ServiceTamper", "tentative d'arrêter un service de sécurité", 90) : null,
        ["taskkill"] = c => c.Args.Any(a => SecurityProcesses.Any(p => a.Contains(p, StringComparison.OrdinalIgnoreCase)))
            ? Bad("Security.ProcessKill", "tentative d'arrêter un programme de sécurité", 90) : null,
        ["fltmc"] = c => c.Word("unload", "detach") ? Bad("Security.FilterUnload", "tentative de décharger un pilote de protection", 90) : null,
        ["bcdedit"] = c => c.Args.Any(a => a.Equals("safeboot", StringComparison.OrdinalIgnoreCase)) && c.Opt("set")
            ? Bad("Boot.SafeMode", "redémarrage forcé en mode sans échec, où les protections ne tournent pas (technique de rançongiciel)", 85)
            : c.Opt("set") && c.Args.Any(a => a.Equals("testsigning", StringComparison.OrdinalIgnoreCase) || a.Equals("nointegritychecks", StringComparison.OrdinalIgnoreCase))
                ? Note("Boot.TestSigning", 45, "réglage de démarrage qui autorise des pilotes non vérifiés") : null
    };

    private static bool SecurityService(Ctx c) => c.Args.Any(a => SecurityServices.Contains(a.Trim('"'), StringComparer.OrdinalIgnoreCase));

    private static readonly HashSet<string> Shells = new(StringComparer.OrdinalIgnoreCase) { "cmd", "powershell", "pwsh", "powershell_ise" };

    /// <summary>Plafond des outils cités DANS la commande d'un terminal : chacun sera jugé lui-même à son propre lancement.</summary>
    private const int EmbeddedCap = 25;

    /// <summary>Outil connu du juge : son lancement est toujours examiné (même s'il est signé Microsoft).</summary>
    public static bool IsWatchedTool(string imagePath) => Tools.ContainsKey(ToolName(imagePath));

    /// <summary>Extension d'un fichier qui s'exécute (programme, script, raccourci, image disque).</summary>
    public static bool IsExecutableName(string path) => ExecutableExtensions.Contains(SafeExtension(path), StringComparer.OrdinalIgnoreCase);

    /// <summary>Examine le lancement d'un programme. <paramref name="checkRenamed"/> : vérifier aussi qu'il n'est pas un outil renommé.</summary>
    public static List<ToolHit> Analyze(string imagePath, string? commandLine, string? parentImagePath, bool checkRenamed = true)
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

        // Outil Windows copié sous un autre nom : jugé sous son vrai nom.
        if (checkRenamed && !Tools.ContainsKey(name) && !Shells.Contains(name) && OriginalTool(imagePath) is { } original &&
            !original.Equals(name, StringComparison.OrdinalIgnoreCase))
        {
            if (Tools.TryGetValue(original, out var renamedRule))
            {
                var hit = renamedRule(ctx);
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

        if (Tools.TryGetValue(name, out var rule))
        {
            if (rule(ctx) is { } hit)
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

        if (ScriptTransfer.Propagation(body) is { } spread)
        {
            hits.Add(spread);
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

            if (verb is "pushd" or "cd" or "chdir" or "push-location" or "set-location" && tokens.Any(IsAdminShare))
            {
                insideAdminShare = true;
            }

            foreach (Match w in EchoToScript().Matches(segment))
            {
                written.Add(Path.GetFileName(w.Groups[1].Value));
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
                if (tool.Length < 2 || !Tools.TryGetValue(tool, out var rule) || verb is "echo" or "rem" or "where" or "help")
                {
                    continue;
                }

                var ctx = new Ctx { Name = tool, Args = tokens.Skip(i + 1).ToList(), Raw = string.Join(' ', tokens.Skip(i + 1)) };
                if (rule(ctx) is { } hit && (best is null || hit.Score > best.Score))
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

    private static ToolHit Bad(string id, string text, int score = 85) => new(id, CategoryOf(id), Math.Max(80, score), Capital(text) + ".");

    private static ToolHit Note(string id, int score, string text) => new(id, CategoryOf(id), Math.Min(49, score), Capital(text) + ".");

    private static ThreatCategory CategoryOf(string id) =>
        id.StartsWith("Security.", StringComparison.Ordinal) || id.StartsWith("Boot.", StringComparison.Ordinal) ? ThreatCategory.Evasion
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
        return colon > 2 && colon < p.Length - 1 && p.Length > 4 && p[1] == ':' && p[2] == '\\' &&
               p.IndexOf('\\', colon) < 0 && !p.Contains("://", StringComparison.Ordinal);
    }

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
        string t = pathOrToken.Trim('"', '\'', ' ', ',', ';', ')');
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

    [GeneratedRegex(@"\\\\[^\\\s""]+\\(?:[a-z]\$|admin\$|ipc\$)(?:\\|""|\s|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AdminShare();

    [GeneratedRegex(@"(?:^|\s)/[ckr]\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CmdSwitch();

    [GeneratedRegex(@">+\s*""?([^\s""&|<>]+\.(?:js|jse|vbs|vbe|wsf|hta|bat|cmd|ps1))\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EchoToScript();
}
