using Rempart.Core.Engine;
using Rempart.Core.Models;
using Rempart.Core.Util;

namespace Rempart.Service.Shields;

/// <summary>Famille d'emplacement de démarrage automatique (ASEP : « AutoStart Extensibility Point »).</summary>
public enum PersistenceKind
{
    /// <summary>Chaque valeur est une commande lancée à l'ouverture de session (clés Run, RunOnce…).</summary>
    CommandList,

    /// <summary>Valeur système unique, à valeur attendue connue (Winlogon Userinit / Shell, BootExecute…).</summary>
    SensitiveValue,

    /// <summary>Commande d'un menu contextuel ou d'un objet du shell (shell\verbe\command).</summary>
    ShellCommand,

    /// <summary>Détournement d'un programme par un « débogueur » (Image File Execution Options).</summary>
    DebuggerHijack,

    /// <summary>Fichier déposé dans un dossier Démarrage.</summary>
    StartupFile,

    /// <summary>Tâche planifiée (C:\Windows\System32\Tasks) : la commande lancée par son action « Exec ».</summary>
    ScheduledTask,

    /// <summary>Service ou pilote Windows (programme lancé par Windows lui-même, avec tous les droits).</summary>
    Service,

    /// <summary>Bibliothèque chargée par Windows ou par un autre programme (COM, imprimante, netsh, service partagé…).</summary>
    LibraryEntry,

    /// <summary>Liste de modules de sécurité Windows (LSA) : seuls des noms connus ou signés Microsoft y ont leur place.</summary>
    PackageList,

    /// <summary>Abonnement WMI permanent : commande ou script lancé par Windows quand un événement se produit.</summary>
    WmiConsumer,

    /// <summary>Script de profil PowerShell, exécuté à chaque ouverture de PowerShell.</summary>
    ProfileScript
}

/// <summary>Nouvelle inscription (ou modification) dans un emplacement de démarrage automatique.</summary>
public sealed record PersistenceChange(
    PersistenceKind Kind,
    string Label,          // « Clé Run (tous les utilisateurs) »
    string Location,       // HKLM\Software\...\Run, ou chemin du dossier Démarrage
    string Name,           // nom de la valeur (ou du fichier)
    string? NewData,       // commande / contenu après modification
    string? OldData,       // avant modification (null = nouvelle inscription)
    string? Expected,      // valeur attendue (SensitiveValue) ; "" = ne doit pas exister
    int BaseScore);        // gravité propre à l'emplacement

/// <summary>Jugement d'une inscription de démarrage automatique (Exe : le programme lancé ; Target : le script qu'on lui donne, sinon lui-même).</summary>
public sealed record PersistenceVerdict(int Score, string Reason, string? Target, TrustLevel TargetTrust, bool TargetMalicious, bool TargetRisky, string? Exe = null);

/// <summary>
/// Juge une inscription de démarrage automatique : QUOI sera lancé (programme, script, interpréteur et ses arguments),
/// D'OÙ (dossier temporaire, Téléchargements, dossier modifiable par l'utilisateur), SIGNÉ ou non, et l'emplacement
/// lui-même (Winlogon, BootExecute… n'ont presque jamais à changer). Fonction sans effet de bord : testée par --selftest.
/// </summary>
public static class PersistenceAnalyzer
{
    /// <summary>Interpréteurs / outils système souvent détournés pour lancer une charge au démarrage.</summary>
    private static readonly HashSet<string> Hosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
        "conhost.exe", "forfiles.exe", "msiexec.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "msbuild.exe", "bitsadmin.exe",
        "certutil.exe", "schtasks.exe", "explorer.exe",
        // Interpréteurs tiers : un script lancé au démarrage par eux est jugé sur le script lui-même (emplacement…)
        "python.exe", "pythonw.exe", "py.exe", "pyw.exe", "node.exe", "java.exe", "javaw.exe", "wsl.exe", "bash.exe", "autoit3.exe", "AutoHotkey.exe"
    };

    private static readonly string[] ExecutableExtensions =
        { ".exe", ".com", ".scr", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".ps1", ".hta", ".dll", ".cpl", ".lnk", ".msi" };

    private static readonly string[] ScriptExtensions = { ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".ps1", ".hta" };

    private static readonly string[] PeExtensions = { ".exe", ".dll", ".scr", ".com", ".cpl", ".pif", ".ocx", ".sys" };

    /// <summary>Dossiers système protégés en écriture (Windows, Programmes).</summary>
    private static bool IsSystemLocation(string path)
    {
        string full = path.Replace('/', '\\');
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\";
        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) + "\\";
        string programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) + "\\";
        return full.StartsWith(windows, StringComparison.OrdinalIgnoreCase) && !full.Contains(@"\temp\", StringComparison.OrdinalIgnoreCase) ||
               full.StartsWith(programFiles, StringComparison.OrdinalIgnoreCase) ||
               (programFilesX86.Length > 1 && full.StartsWith(programFilesX86, StringComparison.OrdinalIgnoreCase));
    }

    public static PersistenceVerdict Evaluate(PersistenceChange change, ScanEngine scanner, ScanOptions options, ExclusionManagerView? exclusions = null)
    {
        var reasons = new List<string>();
        int score = 0;

        switch (change.Kind)
        {
            case PersistenceKind.PackageList:
                return EvaluatePackages(change, scanner);
            case PersistenceKind.LibraryEntry:
                return EvaluateLibrary(change, scanner, options, exclusions);
            case PersistenceKind.ProfileScript:
                return EvaluateProfile(change, scanner, options, exclusions);
        }

        // 1. Valeurs système à valeur attendue : toute différence est en soi très suspecte.
        if (change.Kind == PersistenceKind.SensitiveValue)
        {
            if (MatchesExpected(change.NewData, change.Expected))
            {
                return new PersistenceVerdict(0, "valeur par défaut de Windows", null, TrustLevel.Unknown, false, false);
            }

            score = change.BaseScore;
            reasons.Add(string.IsNullOrEmpty(change.Expected)
                ? $"{change.Label} ne devrait pas être défini"
                : $"{change.Label} modifié (valeur attendue : « {change.Expected} »)");
        }
        else
        {
            score = change.BaseScore;
            if (change.BaseScore >= 40)
            {
                reasons.Add($"emplacement rarement utilisé par les logiciels légitimes ({change.Label})");
            }
        }

        string command = change.Kind == PersistenceKind.Service ? NormalizeServicePath(change.NewData ?? "") : change.NewData ?? "";
        if (change.Kind == PersistenceKind.SensitiveValue && !string.IsNullOrEmpty(change.Expected) && !string.IsNullOrEmpty(command))
        {
            // Userinit « …userinit.exe,C:\x.exe » : on juge la partie AJOUTÉE à la valeur attendue.
            string extra = command.Replace(change.Expected!, "", StringComparison.OrdinalIgnoreCase).Trim(' ', ',', ';', '\0');
            if (extra.Length > 0 && !extra.EndsWith('\\')) // « C:\ailleurs\WINTRUST.DLL » : le même nom dans un autre dossier, pas un ajout
            {
                command = extra;
            }
        }

        // Variable créée dans le compte de l'utilisateur (« %TORO% » = chemin de PowerShell) : le service ne la connaît pas, il la lit
        // dans le registre de ce compte pour voir ce qui serait vraiment lancé.
        string written = command;
        command = ExpandUserVariables(command, name => UserVariable(name, change.Location));

        // 2. Ce qui sera lancé.
        var (exe, payload) = ExtractTarget(command, change.Kind == PersistenceKind.StartupFile ? change.Location : null);
        string? target = payload ?? exe;
        string exeName = exe is null ? "" : Path.GetFileName(exe).ToLowerInvariant();
        bool host = exe is not null && Hosts.Contains(exeName);
        if (host)
        {
            // Les logiciels légitimes s'inscrivent avec leur propre programme, rarement via un interpréteur.
            score += 25;
            reasons.Add($"lancement par l'interpréteur {Path.GetFileName(exe)}");
            if (!written.Equals(command, StringComparison.Ordinal) && !written.Contains(Path.GetFileNameWithoutExtension(exeName), StringComparison.OrdinalIgnoreCase))
            {
                score += 30;
                reasons.Add("interpréteur caché derrière une variable inventée");
            }

            string lower = command.ToLowerInvariant();
            // PowerShell lancé directement… ou relayé par cmd / start : mêmes indices.
            if (exeName is "powershell.exe" or "pwsh.exe" || lower.Contains("powershell") || lower.Contains("pwsh"))
            {
                if (System.Text.RegularExpressions.Regex.IsMatch(lower, @"-w(in(dow)?(style)?)?\s+(hidden|1)\b"))
                {
                    score += 25;
                    reasons.Add("fenêtre PowerShell cachée");
                }

                if (lower.Contains("bypass") || lower.Contains("unrestricted"))
                {
                    score += 15;
                    reasons.Add("contournement de la stratégie d'exécution");
                }
            }
            else if (exeName is "rundll32.exe" or "regsvr32.exe" && payload is not null && !IsSystemLocation(payload))
            {
                score += 30;
                reasons.Add($"{exeName} charge une bibliothèque située hors de Windows et des Programmes ({payload})");
            }
        }

        if (!string.IsNullOrWhiteSpace(command) && change.Kind != PersistenceKind.StartupFile)
        {
            var cmd = CommandLineAnalyzer.Analyze(scanner.Rules, exe ?? "", command, null);
            if (cmd.Score > 0)
            {
                score += cmd.Score;
                reasons.Add(cmd.Findings.OrderByDescending(f => f.Score).First().Description);
            }
        }

        if (change.Kind == PersistenceKind.StartupFile && ScriptExtensions.Contains(Path.GetExtension(change.Name), StringComparer.OrdinalIgnoreCase))
        {
            score += 55;
            reasons.Add("script déposé dans un dossier Démarrage (les logiciels légitimes y placent des raccourcis)");
        }

        // 3. Le fichier lui-même.
        var trust = TrustLevel.Unknown;
        bool malicious = false;
        bool risky = target is not null && IsRiskyLocation(target);
        bool excluded = target is not null && exclusions is not null && exclusions.IsExcluded(target);
        bool remote = LocalFile.IsRemote(target); // jugé sur son adresse : Rempart ne contacte jamais le serveur
        if (LocalFile.Exists(target) && !excluded)
        {
            var scan = scanner.ScanFile(target, options);
            trust = scan.Trust;
            if (scan.Verdict == Verdict.Malicious)
            {
                malicious = true;
                score = Math.Max(score, 95);
                reasons.Add($"le programme lancé est malveillant ({scan.ThreatName})");
            }
            else if (scan.Score > 0)
            {
                score += scan.Score / 2;
                if (scan.ThreatName is not null)
                {
                    reasons.Add($"programme lancé suspect ({scan.ThreatName})");
                }
            }

            // « BYOVD » : un pilote vulnérable connu inscrit comme service. Déposé dans un dossier ordinaire (Temp, ProgramData,
            // profil), c'est la préparation d'un rançongiciel qui veut éteindre les antivirus depuis le noyau ; installé
            // avec un logiciel (Program Files, System32\drivers), il reste signalé.
            if (change.Kind == PersistenceKind.Service && scan.Findings.FirstOrDefault(f => f.RuleId == "HASH.VULNDRIVER") is { } driver)
            {
                bool dropped = IsUserWritable(target) || risky || IsFresh(target);
                score = dropped ? Math.Max(score + 40, 90) : score + 25;
                reasons.Add(dropped
                    ? $"pilote vulnérable connu ({driver.Name}) déposé dans un dossier ordinaire puis inscrit comme service : sert à éteindre les antivirus"
                    : $"pilote vulnérable connu ({driver.Name})");
            }

            // (Pour un script, « non signé » ne veut rien dire : les scripts le sont rarement. Seuls les programmes comptent.)
            bool executable = PeExtensions.Contains(Path.GetExtension(target), StringComparer.OrdinalIgnoreCase);
            // Programme rebaptisé « x.tmp », « x.dat »… : Windows le lance quand même, aucun logiciel honnête ne s'inscrit ainsi.
            bool disguised = !executable && IsDisguisedExtension(Path.GetExtension(target)) && LooksLikeProgram(target);
            bool program = executable || disguised;
            if (program && (trust is TrustLevel.Unsigned or TrustLevel.Unknown or TrustLevel.InvalidSignature or TrustLevel.UntrustedSignature) &&
                IsUserWritable(target))
            {
                score += 25;
                reasons.Add("programme non signé situé dans un dossier modifiable par l'utilisateur");
            }

            if (disguised)
            {
                score += 40;
                reasons.Add($"programme déguisé (extension « {Path.GetExtension(target)} » au lieu de .exe)");
            }

            // Les programmes de Windows sont tous signés Microsoft (signature intégrée ou catalogue) : un programme non signé
            // dans un dossier de Windows y a été déposé, souvent par un virus lancé avec les droits administrateur.
            bool unsignedProgram = program && trust is TrustLevel.Unsigned or TrustLevel.InvalidSignature or TrustLevel.UntrustedSignature;
            if (unsignedProgram && IsWindowsFolder(target))
            {
                score += 35;
                reasons.Add(change.Kind == PersistenceKind.Service
                    ? "programme non signé déposé dans un dossier de Windows et lancé comme service"
                    : "programme non signé déposé dans un dossier de Windows");
                if (IsFresh(target))
                {
                    score += 20;
                    reasons.Add("déposé il y a quelques minutes");
                }
            }

            if (unsignedProgram && IsSystemNameMasquerade(target))
            {
                score += 40;
                reasons.Add($"porte le nom d'un programme de Windows ({Path.GetFileName(target)}) sans en être un");
            }
        }
        else if (remote && !excluded)
        {
            // Serveur d'Internet : jamais ordinaire. NAS ou serveur d'entreprise : noté, un script de connexion peut y être rangé.
            bool internet = LocalFile.InternetServer(target) is not null;
            score += internet ? 60 : 30;
            reasons.Add($"lancé depuis {(internet ? "un serveur Internet" : "un autre ordinateur")} ({target})");
        }
        else if (target is not null && !excluded && change.Kind != PersistenceKind.StartupFile)
        {
            score += 15;
            reasons.Add($"le fichier lancé est introuvable ({target})");
        }

        if (risky)
        {
            score += 35;
            reasons.Add($"lancé depuis un emplacement à risque ({Path.GetDirectoryName(target)})");
        }

        // Tâche rangée parmi celles de Windows (\Microsoft\…) mais qui lance autre chose qu'un programme Microsoft : déguisement.
        // (Programme introuvable : seulement hors des dossiers système — une vieille tâche de Windows peut viser un composant retiré.)
        if (change.Kind == PersistenceKind.ScheduledTask && change.Name.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase) &&
            target is not null && !excluded && trust != TrustLevel.Microsoft && (!IsSystemLocation(target) || LocalFile.Exists(target)))
        {
            score += 30;
            reasons.Add("tâche rangée parmi celles de Windows mais qui ne lance pas un programme Microsoft");
        }

        // 4. Logiciel signé, lancé directement (sans interpréteur) depuis un emplacement ordinaire : Discord, OneDrive, Teams…
        //    Dans un emplacement rare (stratégies, corbeille…), c'est l'EMPLACEMENT qui est suspect, même si la cible est signée.
        bool signedTarget = trust is TrustLevel.Signed or TrustLevel.Microsoft;
        if (signedTarget && !host && !malicious && !risky && change.BaseScore < 40 &&
            change.Kind is PersistenceKind.CommandList or PersistenceKind.ShellCommand or PersistenceKind.StartupFile or PersistenceKind.ScheduledTask
                or PersistenceKind.Service)
        {
            score = Math.Min(score, 10);
        }
        else if (signedTarget && !host && !malicious && !risky && change.Kind == PersistenceKind.ScheduledTask &&
                 target is not null && IsSystemLocation(target))
        {
            // Tâche masquée / SYSTEM lançant directement un programme signé installé (Windows Update, mises à jour des
            // éditeurs…) : c'est le fonctionnement normal des logiciels, pas une persistance malveillante.
            score = Math.Min(score, 10);
        }
        else if (change.Kind == PersistenceKind.WmiConsumer && signedTarget && !host && !malicious && !risky)
        {
            score = Math.Min(score, 55); // rare sur un PC personnel : signalé, jamais annulé d'office — outils de maintenance de certains constructeurs
        }
        else if (change.Kind == PersistenceKind.Service && host && payload is null && trust == TrustLevel.Microsoft &&
                 exeName is "cmd.exe" or "powershell.exe" or "pwsh.exe" or "mshta.exe" or "wscript.exe" or "cscript.exe" && change.BaseScore >= 20)
        {
            score += 25;
            reasons.Add("service qui lance une commande au lieu d'un programme");
        }
        else if (signedTarget && !host && !malicious && change.Kind == PersistenceKind.DebuggerHijack)
        {
            score = Math.Min(score, 30); // ex. Process Explorer qui remplace le Gestionnaire des tâches
        }

        if (change is { Kind: PersistenceKind.ShellCommand, BaseScore: 0 } && target is not null && !remote && !File.Exists(target))
        {
            score = Math.Min(score, 30); // objet COM ordinaire dont le programme a disparu (désinstallation, installateur terminé)
        }

        if (excluded)
        {
            score = 0;
            reasons.Clear();
            reasons.Add("programme approuvé par l'utilisateur (exclusion)");
        }

        score = Math.Clamp(score, 0, 100);
        string reason = reasons.Count == 0 ? "inscription ordinaire" : string.Join(" ; ", reasons.Distinct());
        return new PersistenceVerdict(score, reason, target, trust, malicious, risky, exe);
    }

    private static readonly HashSet<string> KnownPackages = new(StringComparer.OrdinalIgnoreCase)
    {
        "", "\"\"", "msv1_0", "kerberos", "wdigest", "tspkg", "pku2u", "schannel", "cloudap", "negoexts", "livessp", "scecli", "rassfm", "kdcpw", "msoidssp",
        "negossp", "credssp", "dpapisrv"
    };

    /// <summary>
    /// Noms d'une liste de modules. Windows les sépare par des zéros : un chemin complet peut contenir des espaces et reste entier
    /// (« C:\Program Files (x86)\… » était lu en trois morceaux, d'où une explication fausse au labo du 18/12).
    /// </summary>
    internal static string[] PackageNames(string? data)
    {
        const StringSplitOptions clean = StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries;
        return (data ?? "").Split('\0', clean)
            .SelectMany(part => part.Contains('\\') ? new[] { part.Trim('"') } : part.Split(new[] { ' ', ',' }, clean)).ToArray();
    }

    /// <summary>Modules de sécurité (LSA) : un nom inconnu doit au moins être une bibliothèque signée de System32.</summary>
    private static PersistenceVerdict EvaluatePackages(PersistenceChange change, ScanEngine scanner)
    {
        var old = new HashSet<string>(PackageNames(change.OldData), StringComparer.OrdinalIgnoreCase);
        int score = 0;
        string? target = null;
        var trust = TrustLevel.Unknown;
        var reasons = new List<string>();
        foreach (string name in PackageNames(change.NewData))
        {
            if (KnownPackages.Contains(name) || old.Contains(name))
            {
                continue;
            }

            string dll = name.Contains('\\') ? name : Path.Combine(Environment.SystemDirectory, name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ? name : name + ".dll");
            var level = LocalFile.Exists(dll) ? scanner.Trust.Verify(dll).Level : TrustLevel.Unknown;
            int s = LocalFile.IsRemote(dll) ? 95 : level switch { TrustLevel.Microsoft => 10, TrustLevel.Signed => 45, TrustLevel.Unknown => 60, _ => 90 };
            if (s > score)
            {
                (score, target, trust) = (s, dll, level);
            }

            reasons.Add($"module « {name} » ajouté aux composants qui voient passer les mots de passe" +
                        (level is TrustLevel.Microsoft or TrustLevel.Signed ? "" : " (non signé ou introuvable)"));
        }

        return new PersistenceVerdict(score, reasons.Count == 0 ? "liste habituelle de Windows" : string.Join(" ; ", reasons), target, trust, false, false);
    }

    /// <summary>Bibliothèque que Windows ou d'autres programmes chargeront.</summary>
    private static PersistenceVerdict EvaluateLibrary(PersistenceChange change, ScanEngine scanner, ScanOptions options, ExclusionManagerView? exclusions)
    {
        string path = NormalizeServicePath(change.NewData ?? "").Trim('"', ' ');
        if (path.Length > 0 && !path.Contains('\\'))
        {
            path = Path.Combine(Environment.SystemDirectory, path.Contains('.') ? path : path + ".dll");
        }

        int score = change.BaseScore;
        var reasons = new List<string>();
        if (change.BaseScore >= 40)
        {
            reasons.Add(change.Label);
        }

        if (path.Contains("://", StringComparison.Ordinal) || ToolAbuse.IsUnc(path) || LocalFile.IsRemote(path))
        {
            return new PersistenceVerdict(95, $"code chargé depuis une adresse distante ({path})", path, TrustLevel.Unknown, false, true);
        }

        if (exclusions?.IsExcluded(path) == true)
        {
            return new PersistenceVerdict(0, "programme approuvé par l'utilisateur (exclusion)", path, TrustLevel.Unknown, false, false);
        }

        if (!File.Exists(path))
        {
            return new PersistenceVerdict(Math.Min(score, 45), path.Length == 0 ? "bibliothèque retirée" : "fichier introuvable", path, TrustLevel.Unknown, false, false);
        }

        var scan = scanner.ScanFile(path, options);
        bool risky = IsRiskyLocation(path);
        if (scan.Verdict == Verdict.Malicious)
        {
            return new PersistenceVerdict(95, $"bibliothèque malveillante ({scan.ThreatName})", path, scan.Trust, true, risky);
        }

        var trust = scan.Trust == TrustLevel.Unknown ? scanner.Trust.Verify(path).Level : scan.Trust;
        if (trust == TrustLevel.Microsoft || trust == TrustLevel.Signed && !risky)
        {
            // scrobj.dll / mscoree.dll : c'est Windows, mais ils chargent AUTRE chose — jugée séparément (ScriptletURL, CodeBase).
            return new PersistenceVerdict(Math.Min(score, trust == TrustLevel.Microsoft ? 10 : 25), "bibliothèque signée", path, trust, false, risky);
        }

        score += scan.Score / 2;
        if (IsUserWritable(path))
        {
            score += 20;
            reasons.Add("bibliothèque non signée dans un dossier modifiable par l'utilisateur");
        }

        if (risky)
        {
            score += 35;
            reasons.Add($"chargée depuis un emplacement à risque ({Path.GetDirectoryName(path)})");
        }

        return new PersistenceVerdict(Math.Clamp(score, 0, 100), reasons.Count == 0 ? "bibliothèque non signée" : string.Join(" ; ", reasons), path, trust, false, risky);
    }

    private static PersistenceVerdict EvaluateProfile(PersistenceChange change, ScanEngine scanner, ScanOptions options, ExclusionManagerView? exclusions)
    {
        string path = change.NewData ?? "";
        if (!File.Exists(path) || exclusions?.IsExcluded(path) == true)
        {
            return new PersistenceVerdict(0, "profil absent ou approuvé", path, TrustLevel.Unknown, false, false);
        }

        var scan = scanner.ScanFile(path, options);
        int score = scan.Verdict == Verdict.Malicious ? 95 : Math.Max(change.BaseScore, scan.Score);
        return new PersistenceVerdict(score, scan.IsThreat
            ? $"le profil PowerShell contient du code dangereux ({scan.ThreatName})"
            : "profil PowerShell personnel (exécuté à chaque ouverture de PowerShell)", path, scan.Trust, scan.Verdict == Verdict.Malicious, false);
    }

    /// <summary>Chemins « noyau » des services : \SystemRoot\…, \??\C:\…, system32\… → chemin ordinaire.</summary>
    public static string NormalizeServicePath(string path)
    {
        string p = Environment.ExpandEnvironmentVariables(path).Trim();
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        bool quoted = p.StartsWith('"');
        string body = quoted ? p[1..] : p;
        if (body.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            body = body[4..];
        }

        if (body.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
        {
            body = windows + body[11..];
        }
        else if (body.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase) || body.StartsWith(@"syswow64\", StringComparison.OrdinalIgnoreCase))
        {
            body = windows + "\\" + body;
        }

        return quoted ? "\"" + body : body;
    }

    /// <summary>Racine de Windows, System32, SysWOW64 ou dossiers de Windows où tout le monde peut écrire.</summary>
    private static bool IsWindowsRoot(string path)
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).ToLowerInvariant();
        string dir = (Path.GetDirectoryName(path) ?? "").ToLowerInvariant();
        return dir == windows || dir == windows + @"\system32" || dir == windows + @"\syswow64" || dir == windows + @"\tasks" ||
               dir == windows + @"\tracing" || dir == windows + @"\system32\spool\drivers\color";
    }

    /// <summary>Dossiers de programmes livrés avec Windows (sous Program Files) : seul Microsoft y dépose des programmes.</summary>
    private static readonly string[] MicrosoftProgramFolders =
    {
        "Windows NT", "Windows Mail", "Windows Media Player", "Windows Photo Viewer", "Windows Portable Devices", "Windows Sidebar",
        "Windows Defender", "Windows Defender Advanced Threat Protection", "Windows Security", "Windows Multimedia Platform", "Internet Explorer"
    };

    /// <summary>Dossier de Windows : racine, System32, SysWOW64… ou dossier de programmes livré avec Windows (Windows NT…).</summary>
    public static bool IsWindowsFolder(string path)
    {
        if (IsWindowsRoot(path))
        {
            return true;
        }

        foreach (var special in new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 })
        {
            string root = Environment.GetFolderPath(special);
            if (root.Length > 1 && MicrosoftProgramFolders.Any(f => path.StartsWith(Path.Combine(root, f) + "\\", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        return false;
    }

    private static readonly HashSet<string> WindowsLikeNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "windows", "win32", "win64", "system", "system32", "microsoft", "windowsupdate", "winupdate", "windows update", "microsoftupdate", "windowsdefender",
        "windows defender", "defender", "windowssecurity", "securityhealth", "windowsservice", "winservice", "windowshost", "svhost", "scvhost", "runtimebroker",
        "microsoftedgeupdate", "msupdate", "windowsdriver"
    };

    /// <summary>Nom choisi pour passer pour un morceau de Windows (« windows.exe », « WindowsUpdate.exe ») ou celui d'un vrai programme de Windows.</summary>
    public static bool IsWindowsLikeName(string path) =>
        WindowsLikeNames.Contains(Path.GetFileNameWithoutExtension(path)) || IsSystemNameMasquerade(path);

    /// <summary>
    /// Programme qui porte le nom d'un programme de Windows (svchost.exe, UsoCoreWorker.exe…) mais rangé ailleurs que dans
    /// le dossier de Windows où se trouve l'original : déguisement classique d'un virus.
    /// </summary>
    public static bool IsSystemNameMasquerade(string path)
    {
        string name = Path.GetFileName(path);
        if (Path.GetExtension(name).ToLowerInvariant() is not (".exe" or ".scr" or ".com"))
        {
            return false;
        }

        string dir = (Path.GetDirectoryName(path) ?? "").TrimEnd('\\');
        var systemDirs = new[]
        {
            Environment.SystemDirectory, Environment.GetFolderPath(Environment.SpecialFolder.SystemX86), Environment.GetFolderPath(Environment.SpecialFolder.Windows)
        }.Where(d => d.Length > 1).Select(d => d.TrimEnd('\\')).ToArray();
        if (systemDirs.Any(d => dir.Equals(d, StringComparison.OrdinalIgnoreCase)))
        {
            return false; // à sa place : jugé par IsWindowsFolder (signé ou non)
        }

        return systemDirs.Any(d => File.Exists(Path.Combine(d, name)));
    }

    /// <summary>Remplace les variables que Windows ne définit pas lui-même par leur valeur dans le compte de l'utilisateur.</summary>
    public static string ExpandUserVariables(string command, Func<string, string?> lookup) =>
        command.Contains('%')
            ? System.Text.RegularExpressions.Regex.Replace(command, @"%(?<n>[A-Za-z_]\w{0,63})%", m =>
                Environment.GetEnvironmentVariable(m.Groups["n"].Value) is null && lookup(m.Groups["n"].Value) is { Length: > 0 } value ? value : m.Value)
            : command;

    /// <summary>Valeur d'une variable d'environnement du compte visé par l'inscription (ou, à défaut, d'un compte ouvert).</summary>
    private static string? UserVariable(string name, string location)
    {
        try
        {
            var sid = System.Text.RegularExpressions.Regex.Match(location, @"S-1-(?:5-21|12-1)-[\d-]+");
            var sids = sid.Success
                ? new[] { sid.Value }
                : Microsoft.Win32.Registry.Users.GetSubKeyNames().Where(s => Rempart.Core.Util.UserProfiles.IsPerson(s) && !s.EndsWith("_Classes", StringComparison.Ordinal)).ToArray();
            foreach (string s in sids)
            {
                using var key = Microsoft.Win32.Registry.Users.OpenSubKey(s + @"\Environment");
                if (key?.GetValue(name) is string value && value.Length is > 0 and < 4096)
                {
                    return value;
                }
            }
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException or ObjectDisposedException)
        {
            // compte fermé entre-temps
        }

        return null;
    }

    /// <summary>Extension qui ne désigne pas un programme (.tmp, .dat, .log…) ; sans extension : non (Windows ajoute « .exe »).</summary>
    public static bool IsDisguisedExtension(string extension) =>
        extension.Length > 1 && !ExecutableExtensions.Contains(extension, StringComparer.OrdinalIgnoreCase) &&
        !PeExtensions.Contains(extension, StringComparer.OrdinalIgnoreCase);

    /// <summary>Le fichier commence comme un programme Windows (« MZ »), quelle que soit son extension.</summary>
    public static bool LooksLikeProgram(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return stream.ReadByte() == 'M' && stream.ReadByte() == 'Z';
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>Fichier créé il y a moins de 30 minutes.</summary>
    private static bool IsFresh(string path)
    {
        try
        {
            var age = DateTime.UtcNow - Rempart.Core.Util.Arrival.Utc(path); // la date affichée se falsifie
            return age > TimeSpan.FromMinutes(-1) && age < TimeSpan.FromMinutes(30);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static bool MatchesExpected(string? actual, string? expected)
    {
        string a = Normalize(actual);
        string e = Normalize(expected);
        return a == e || (e.Length > 0 && a == e.TrimEnd(','));
    }

    private static string Normalize(string? value) =>
        Environment.ExpandEnvironmentVariables(value ?? "").Replace('\0', '|').Trim().TrimEnd('|').ToLowerInvariant().TrimEnd(',', ' ');

    /// <summary>Programme lancé par une commande, et éventuel fichier « charge » passé à un interpréteur.</summary>
    public static (string? Exe, string? Payload) ExtractTarget(string command, string? startupFolder = null)
    {
        if (startupFolder is not null)
        {
            return (command.Length > 0 ? command : null, null); // fichier du dossier Démarrage : la commande EST le chemin
        }

        string text = Environment.ExpandEnvironmentVariables(command ?? "").Trim();
        // « %C:\Users\x\AppData\Local%\… » : variable déjà développée mais restée entre % (vu dans des tâches planifiées).
        text = System.Text.RegularExpressions.Regex.Replace(text, @"%([A-Za-z]:\\[^%""]*)%", "$1");
        if (text.Length == 0)
        {
            return (null, null);
        }

        string exe;
        string rest;
        if (text[0] == '"')
        {
            int end = text.IndexOf('"', 1);
            exe = end > 1 ? text[1..end] : text.Trim('"');
            rest = end > 1 && end + 1 < text.Length ? text[(end + 1)..].Trim() : "";
        }
        else
        {
            // Chemin non entre guillemets, éventuellement avec des espaces : on prend le plus long préfixe existant
            // ou se terminant par une extension exécutable.
            // Le PREMIER préfixe qui existe (ou qui ressemble à un chemin complet) l'emporte : « cmd /c … powershell.exe »
            // désigne cmd.exe, pas « cmd /c … powershell.exe » comme un seul nom de fichier.
            string[] parts = text.Split(' ');
            exe = parts[0];
            rest = string.Join(' ', parts.Skip(1));
            for (int i = 1; i <= parts.Length; i++)
            {
                string candidate = string.Join(' ', parts.Take(i)).TrimEnd(',').Trim('"'); // guillemet isolé : « calc.exe" »
                bool remote = LocalFile.IsRemote(candidate);
                bool exists = !remote && (File.Exists(candidate) || File.Exists(ResolveBareName(candidate)));
                bool fullPath = candidate.Length > 3 && (candidate[1] == ':' || remote) &&
                                ExecutableExtensions.Any(x => candidate.EndsWith(x, StringComparison.OrdinalIgnoreCase));
                if (exists || fullPath)
                {
                    exe = candidate;
                    rest = string.Join(' ', parts.Skip(i));
                    break;
                }
            }
        }

        exe = ResolveBareName(exe.Trim().Trim('"'));
        string? payload = null;
        if (Hosts.Contains(Path.GetFileName(exe)) && rest.Length > 0)
        {
            // Premier argument qui ressemble à un fichier : script, DLL, programme (rundll32 « x.dll,Export »).
            foreach (string raw in SplitArguments(rest))
            {
                string arg = raw.Trim('"', '\'').Split(',')[0].Trim();
                if (arg.StartsWith('-') || arg.StartsWith('/'))
                {
                    continue;
                }

                if (arg.Contains('\\') || ExecutableExtensions.Any(x => arg.EndsWith(x, StringComparison.OrdinalIgnoreCase)))
                {
                    payload = ResolveBareName(arg);
                    break;
                }
            }
        }

        return (exe, payload);
    }

    private static IEnumerable<string> SplitArguments(string text)
    {
        var current = new System.Text.StringBuilder();
        bool quoted = false;
        foreach (char c in text)
        {
            if (c == '"')
            {
                quoted = !quoted;
                current.Append(c);
            }
            else if (c == ' ' && !quoted)
            {
                if (current.Length > 0)
                {
                    yield return current.ToString();
                    current.Clear();
                }
            }
            else
            {
                current.Append(c);
            }
        }

        if (current.Length > 0)
        {
            yield return current.ToString();
        }
    }

    private static string ResolveBareName(string path)
    {
        if (path.Length == 0 || path.Contains('\\'))
        {
            return path;
        }

        string withExt = Path.HasExtension(path) ? path : path + ".exe";
        // Comme Windows : dossier système, dossier Windows, puis le PATH de la machine (PowerShell est dans
        // System32\WindowsPowerShell\v1.0, qui n'est trouvé que par le PATH).
        var dirs = new List<string> { Environment.SystemDirectory, Environment.GetFolderPath(Environment.SpecialFolder.Windows) };
        string machinePath = Environment.GetEnvironmentVariable("PATH", EnvironmentVariableTarget.Machine) ?? "";
        dirs.AddRange(machinePath.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(Environment.ExpandEnvironmentVariables));
        foreach (string dir in dirs)
        {
            try
            {
                string candidate = Path.Combine(dir, withExt);
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
            catch (ArgumentException)
            {
                // entrée du PATH invalide
            }
        }

        return withExt;
    }

    /// <summary>Emplacements à risque : temporaires, téléchargements, public, corbeille, VirtualStore.</summary>
    public static bool IsRiskyLocation(string path)
    {
        string p = path.ToLowerInvariant();
        // VirtualStore : copie « virtualisée » réservée aux vieux programmes, jamais un dossier d'installation.
        return p.Contains(@"\appdata\local\temp\") || p.Contains(@"\windows\temp\") || p.Contains(@"\downloads\") || p.Contains(@"\virtualstore\") ||
               p.Contains(@"\users\public\") || p.Contains(@"\$recycle.bin\") || p.Contains(@"\temp\") && p.Contains(@"\users\");
    }

    /// <summary>Dossiers où un programme sans droits administrateur peut écrire (profil utilisateur, ProgramData…).</summary>
    public static bool IsUserWritable(string path)
    {
        string p = path.ToLowerInvariant();
        return p.Contains(@"\users\") || p.StartsWith(@"c:\programdata\", StringComparison.Ordinal) || IsRiskyLocation(path);
    }
}

/// <summary>Vue minimale des exclusions (testable sans service).</summary>
public sealed class ExclusionManagerView
{
    private readonly Func<string, bool> _isExcluded;

    public ExclusionManagerView(Func<string, bool> isExcluded)
    {
        _isExcluded = isExcluded;
    }

    public bool IsExcluded(string path) => _isExcluded(path);
}
