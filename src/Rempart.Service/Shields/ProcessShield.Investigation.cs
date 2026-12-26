using System.Text.RegularExpressions;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Investigation;
using Rempart.Core.Models;
using Rempart.Service.Core;
using Rempart.Service.Native;

namespace Rempart.Service.Shields;

/// <summary>
/// Enquête sur un lancement (voir <see cref="Detective"/>) : le dossier rassemble ce que les boucliers savent déjà, mais
/// séparément, sur le VRAI fichier en cause — le programme lui-même, ou la bibliothèque que rundll32 / regsvr32 exécute, ou
/// le script qu'un interpréteur lit — puis le détective conclut. Il ne fait qu'aggraver une décision (pause, arrêt) : il
/// n'ajoute jamais d'alerte de lui-même et ne relâche jamais ce que les boucliers ont décidé.
/// </summary>
public sealed partial class ProcessShield
{
    /// <summary>Outils de Windows qui exécutent une bibliothèque désignée sur leur ligne de commande.</summary>
    private static readonly string[] LibraryHosts = { "rundll32.exe", "regsvr32.exe" };

    /// <summary>Interpréteurs qui exécutent un script désigné sur leur ligne de commande.</summary>
    private static readonly string[] ScriptHosts = { "wscript.exe", "cscript.exe", "mshta.exe", "powershell.exe", "pwsh.exe", "cmd.exe" };

    private static readonly string[] ProgramExtensions = { ".exe", ".dll", ".scr", ".cpl", ".ocx", ".sys", ".com", ".pif" };

    /// <summary>Ouvre le dossier d'un lancement, ou null s'il n'y a rien à instruire (aucun indice, outil de Windows sain…).</summary>
    internal CaseFile? OpenCase(ProcessRecord rec, ScanResult? image, CommandLineAnalysis cmd)
    {
        string hostName = Path.GetFileName(rec.ImagePath);
        string? subjectPath = rec.ImagePath;
        ScanResult? subject = image;
        Companion? companion = null;
        bool hosted = false;

        if (LibraryHosts.Contains(hostName, StringComparer.OrdinalIgnoreCase))
        {
            subjectPath = LibraryArgument(hostName, rec.CommandLine);
            if (subjectPath is null)
            {
                return null; // bibliothèque de Windows ou d'un logiciel installé : rien à instruire
            }

            hosted = true;
            subject = File.Exists(subjectPath) ? Engine.Scanner.ScanFile(subjectPath, Engine.CurrentScanOptions()) : null;
        }
        else if (ScriptHosts.Contains(hostName, StringComparer.OrdinalIgnoreCase))
        {
            subjectPath = ScriptPathArgument(rec.CommandLine);
            hosted = subjectPath is not null;
            subject = null; // son contenu est déjà jugé par l'analyse de la commande (CMD.SCRIPT)
            if (!hosted && cmd.Score <= 0)
            {
                return null;
            }
        }
        else if (hostName.Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase) && cmd.Score > 0 && PackageArgument(rec.CommandLine) is { } package)
        {
            subjectPath = package; // l'installateur est le fichier en cause, pas l'outil de Windows qui l'ouvre (contenu : CMD.PACKAGE)
            hosted = true;
            subject = null;
        }
        else if ((image?.Score ?? 0) < Detective.LineMinimum && IsUserLocation(rec.ImagePath) && LibraryIdentity.Beside(rec.ImagePath) is { } imposter &&
                 !Engine.Exclusions.IsPathExcluded(imposter))
        {
            // Vrai programme, signé et honnête, à côté d'une fausse bibliothèque qu'il va charger : c'est elle, le fichier en cause.
            subjectPath = imposter;
            hosted = true;
            subject = Engine.Scanner.ScanFile(imposter, Engine.CurrentScanOptions());
        }
        else if ((image?.Score ?? 0) < Detective.LineMinimum && image is { Trust: TrustLevel.Signed or TrustLevel.Microsoft } && IsUserLocation(rec.ImagePath) &&
                 Companions.Beside(rec.ImagePath, image.Trust, image.Signer, p => Engine.Trust.Verify(p) is var t ? (t.Level, t.Signer) : default) is { } neighbour &&
                 !Engine.Exclusions.IsPathExcluded(neighbour.Path))
        {
            // Vrai programme signé, bibliothèque piégée (ou réglage détourné) à côté : la signature du programme n'excuse pas son voisin.
            companion = neighbour;
            subjectPath = neighbour.Path;
            hosted = true;
            subject = Engine.Scanner.ScanFile(neighbour.Path, Engine.CurrentScanOptions());
        }
        else if ((image?.Score ?? 0) <= 0 && cmd.Score <= 0 && image?.BrainDissent is null && LineageOf(rec.ImagePath) is null)
        {
            return null; // sauf un programme né d'un moment à risque : son dossier reste ouvert, un comportement s'y ajoutera
        }

        string shown = subjectPath is null ? hostName : Path.GetFileName(subjectPath);
        var file = new CaseFile(shown, hosted || subjectPath == rec.ImagePath ? subjectPath : null, running: true)
        {
            ThreatName = subject is { Verdict: not Verdict.Clean } ? subject.ThreatName : companion is not null ? "Rempart:Trojan/SideLoaded" : cmd.ThreatName
        };

        // Alibis : ceux du fichier en cause (pour un interpréteur qui ne lit qu'une commande, rien à disculper).
        if (subjectPath is not null && !Excuse(file, subjectPath, subject, hosted ? null : image))
        {
            return null; // alibi absolu : rien n'est retenu
        }

        // Contenu : ce que le fichier en cause est (règles, modèle de détection), sans le contexte compté à part.
        if (subject is { Skipped: false })
        {
            var strongest = subject.Findings.Where(f => f.Score > 0 && !DecisionCenter.IsContext(f)).MaxBy(f => f.Score);
            int content = Math.Min(subject.Score, subject.Findings.Where(f => !DecisionCenter.IsContext(f)).Sum(f => f.Score));
            file.Add(Lens.Content, content, strongest?.Description);
            file.Flawed = strongest is { Score: >= Detective.LineMinimum } && !strongest.RuleId.StartsWith("ARCHIVE.", StringComparison.Ordinal);
            if (subject.BrainDissent is { } dissent && Engine.Scanner.Brain.ToFinding(dissent) is { } doubt)
            {
                file.Doubt = doubt.Description;
            }
        }

        if (companion is not null)
        {
            file.Add(Lens.Execution, companion.Weight, companion.Text);
            if (DateTime.UtcNow - Rempart.Core.Util.Arrival.Utc(companion.Path) < TimeSpan.FromDays(1))
            {
                file.Add(Lens.Origin, 10, "posé à côté du programme il y a moins de 24 heures");
            }
        }

        // Lancement : la commande (outil détourné, fenêtre cachée…) ; le script désigné, lui, est un contenu.
        foreach (var finding in cmd.Findings)
        {
            file.Add(finding.RuleId is "CMD.SCRIPT" or "CMD.PACKAGE" ? Lens.Content : Lens.Execution, finding.Score, finding.Description);
        }

        // Bizarrerie qu'un logiciel honnête montre aussi (outils d'administration, installateurs) : poids faible, elle ne
        // fait que renforcer une piste de lancement déjà ouverte.
        if (IsHiddenUnrestrictedShell(hostName, rec.CommandLine))
        {
            file.Add(Lens.Execution, 20, "PowerShell lancé fenêtre cachée en contournant la stratégie d'exécution");
        }

        if (subjectPath is not null)
        {
            Provenance(file, subjectPath, subject, script: subject is null && hosted, Engine.Settings.VigilanceBrain ? Engine.Vigilance : null);
        }

        Lineage(file, rec);
        Novelty(file, rec, subjectPath, subject);
        return file;
    }

    /// <summary>
    /// Dossier d'un programme qui se fait remarquer sur le réseau : celui ouvert au lancement, sinon un dossier neuf avec ses
    /// alibis, sa provenance et les gestes déjà signalés par les autres boucliers. Null s'il n'y a rien à instruire : alibi absolu,
    /// ou interpréteur (Python, PowerShell…) qui ne lit aucun script venu d'Internet.
    /// </summary>
    internal CaseFile? NetworkCase(ProcessRecord rec)
    {
        if (rec.Case is { } opened)
        {
            return opened;
        }

        bool interpreter = ProcessTracker.IsAbusable(rec.ImagePath);
        string? subject = interpreter ? InternetScript(rec) : rec.ImagePath;
        if (string.IsNullOrEmpty(subject))
        {
            return null;
        }

        var file = new CaseFile(Path.GetFileName(subject), subject, running: true);
        if (!Excuse(file, subject, null, null))
        {
            return null;
        }

        if (!interpreter && Engine.Settings.MemoryBrain && Engine.Memory.Recall(rec.ImageSha256) is { IsHabitual: true } habit)
        {
            file.Excuse(AlibiStrength.Weak, $"habituel sur ce PC : lancé {habit.Launches} fois sur {habit.Days} jours");
        }

        Provenance(file, subject, null, script: interpreter, Engine.Settings.VigilanceBrain ? Engine.Vigilance : null);
        Lineage(file, rec);
        lock (rec.Sync)
        {
            foreach (var (weight, text) in rec.Gestures)
            {
                file.Add(Lens.Behaviour, weight, text);
            }
        }

        return file;
    }

    /// <summary>
    /// Code caché trouvé dans la mémoire d'un programme en marche : trop courant pour agir seul, il est rapproché de ce que l'on sait déjà
    /// du fichier. Au plus une pause et une question.
    /// </summary>
    internal void OnHiddenCode(ProcessRecord rec, string text)
    {
        if (rec.Handled || rec.Suspended || rec.Case is not { } file)
        {
            return;
        }

        lock (rec.Sync)
        {
            if (rec.AllowedThreats.Count > 0)
            {
                return; // l'utilisateur a déjà laissé ce programme continuer
            }
        }

        var (malicious, suspicious) = Engine.Settings.Thresholds;
        var conclusion = Detective.JudgeHiddenCode(file, text, malicious, suspicious);
        if (conclusion.Ruling == Ruling.Pause)
        {
            ApplyConclusion(rec, file, conclusion, conclusion.Weight, null);
        }
    }

    /// <summary>
    /// Premier échange avec Internet d'un programme inconnu : son vrai code est alors déplié. Sa mémoire est examinée tout de suite, sans
    /// attendre l'examen de routine (jusqu'à 14 secondes plus tard).
    /// </summary>
    internal void OnFirstContact(int pid) => _judge?.OnFirstContact(pid);

    /// <summary>Alibis du fichier en cause ; faux si l'un d'eux est absolu (signé Microsoft, approuvé par l'utilisateur).</summary>
    private bool Excuse(CaseFile file, string path, ScanResult? subject, ScanResult? image)
    {
        var scan = subject ?? image;
        if (Engine.Exclusions.IsProcessExcluded(path) || scan?.Sha256 is { } sha && Engine.Exclusions.IsHashExcluded(sha))
        {
            file.Excuse(AlibiStrength.Absolute, "approuvé par vous");
            return false;
        }

        TrustLevel trust = scan?.Trust ?? TrustLevel.Unknown;
        string? signer = scan?.Signer;
        if (scan is null && File.Exists(path) && (IsProgramFile(path) || path.EndsWith(".msi", StringComparison.OrdinalIgnoreCase)))
        {
            var info = Engine.Trust.Verify(path);
            trust = info.Level;
            signer = info.Signer;
        }

        if (trust == TrustLevel.Microsoft)
        {
            file.Excuse(AlibiStrength.Absolute, "signé par Microsoft");
            return false;
        }

        // Une fausse bibliothèque signée l'est par le faussaire : ce n'est pas un alibi.
        // Celle d'un inconnu, sur un programme tout nouveau ici, non plus : un certificat se vole ou s'achète.
        if (trust == TrustLevel.Signed && scan?.Findings.Any(f => f.RuleId == LibraryIdentity.RuleId) != true &&
            !EstablishedPublishers.IsUnproven(trust, signer, path, Engine.Settings.MemoryBrain && Engine.Memory.Recall(scan?.Sha256) is { IsHabitual: true }))
        {
            file.Excuse(AlibiStrength.Strong, string.IsNullOrEmpty(signer) ? "signé par un éditeur reconnu" : $"signé par un éditeur reconnu ({signer})");
        }

        if (ScanEngine.GetLocationTrust(path) != ScanEngine.LocationTrust.None)
        {
            file.Excuse(AlibiStrength.Strong, "installé dans un dossier protégé (Program Files, Windows, applications du Store)");
        }

        try
        {
            var info = new FileInfo(path);
            if (info.Exists)
            {
                DateTime arrived = Rempart.Core.Util.Arrival.Utc(path);
                DateTime since = arrived < info.LastWriteTimeUtc ? info.LastWriteTimeUtc : arrived;
                double days = (DateTime.UtcNow - since).TotalDays;
                if (days >= Detective.SettledAge.TotalDays)
                {
                    file.Excuse(AlibiStrength.Weak, $"présent sur ce PC depuis {(int)days} jours");
                }
            }
        }
        catch
        {
            // dates illisibles : pas d'alibi
        }

        // Mémoire du PC : un programme lancé ici sans aucun indice, régulièrement, depuis des jours.
        if (Engine.Settings.MemoryBrain && Engine.Memory.Recall(scan?.Sha256) is { IsHabitual: true } habit)
        {
            file.Excuse(AlibiStrength.Weak, $"habituel sur ce PC : lancé {habit.Launches} fois sur {habit.Days} jours");
        }

        return true;
    }

    /// <summary>
    /// Mémoire du PC, une fois assez ancienne : ce qui n'a jamais été vu ici pèse un peu (programme inconnu de la mémoire,
    /// ou premier lancement de ce programme par ce parent). Jamais assez pour agir seul.
    /// </summary>
    private void Novelty(CaseFile file, ProcessRecord rec, string? subjectPath, ScanResult? subject)
    {
        var now = DateTime.UtcNow;
        if (!Engine.Settings.MemoryBrain || !Engine.Memory.IsMature(now))
        {
            return;
        }

        int days = (int)(now - Engine.Memory.StartedUtc).TotalDays;
        if (subject?.Sha256 is { Length: 64 } sha && subjectPath is not null && subjectPath.Equals(rec.ImagePath, StringComparison.OrdinalIgnoreCase) &&
            Engine.Memory.Recall(sha) is null)
        {
            file.Add(Lens.Origin, 5, $"jamais vu sur ce PC (mémoire de {days} jours)");
        }

        string? parent = Engine.Processes.GetRecent(rec.ParentPid)?.ImagePath;
        if (!string.IsNullOrEmpty(parent) && !Engine.Memory.KnowsPair(parent, rec.ImagePath))
        {
            file.Add(Lens.Execution, 15, $"première fois que « {Path.GetFileName(parent)} » lance « {Path.GetFileName(rec.ImagePath)} » sur ce PC");
        }
    }

    /// <summary>
    /// Provenance du fichier en cause : Internet, dossier à risque, signature absente, arrivée récente ; avec Vigilance (null si
    /// le cerveau est éteint), sa généalogie quand la marque du Web s'est perdue en route, et ce que dit son chemin (pièce
    /// jointe d'un e-mail, clé USB). Une généalogie de plus d'un jour n'est plus qu'un contexte léger.
    /// </summary>
    internal static void Provenance(CaseFile file, string path, ScanResult? subject, bool script, Vigilance? vigilance = null)
    {
        var now = DateTime.UtcNow;
        bool internet = ScanEngine.HasInternetZone(path);
        bool risky = ScanEngine.IsHighRiskLocation(path);
        var lineage = internet ? null : vigilance?.Recall(path, now);
        var pathClue = vigilance is null ? null : Vigilance.PathClue(path);
        if (internet)
        {
            file.Add(Lens.Origin, 15, "venu d'Internet (marque du Web)");
        }
        else if (lineage is not null)
        {
            file.Add(Lens.Origin, now - lineage.Utc <= Vigilance.FreshLineage ? Detective.DecisiveOrigin : 5, lineage.Clue);
        }

        if (pathClue is { } clue)
        {
            file.Add(Lens.Origin, clue.Weight, clue.Text);
        }

        if (risky)
        {
            file.Add(Lens.Origin, 5, "rangé dans un dossier à risque (Téléchargements ou Temp)");
        }

        if (!script && IsProgramFile(path) && subject?.Trust is null or TrustLevel.Unknown or TrustLevel.Unsigned or TrustLevel.UntrustedSignature)
        {
            file.Add(Lens.Origin, 5, "sans signature numérique : on ne sait pas qui l'a fabriqué");
        }

        try
        {
            if ((internet || risky || lineage is not null || pathClue is not null) && now - Rempart.Core.Util.Arrival.Utc(path) < TimeSpan.FromDays(1))
            {
                file.Add(Lens.Origin, 5, "arrivé il y a moins de 24 heures");
                if (Rempart.Core.Util.Arrival.ClaimsToBeOlder(path))
                {
                    file.Add(Lens.Origin, 5, "sa date affichée le vieillit de plusieurs jours");
                }
            }
        }
        catch
        {
            // date illisible
        }
    }

    /// <summary>Lignée : lancé par un script ou un programme venu d'Internet (le donneur d'ordre compte).</summary>
    private void Lineage(CaseFile file, ProcessRecord rec)
    {
        var parent = Engine.Processes.GetRecent(rec.ParentPid);
        if (parent is null || string.IsNullOrEmpty(parent.ImagePath))
        {
            return;
        }

        string parentName = Path.GetFileName(parent.ImagePath);
        string? origin = ScriptHosts.Contains(parentName, StringComparer.OrdinalIgnoreCase)
            ? ScriptPathArgument(parent.CommandLine ?? ProcessNative.GetCommandLine(parent.Pid))
            : IsUserLocation(parent.ImagePath) ? parent.ImagePath : null;
        if (origin is null || !ScanEngine.HasInternetZone(origin) && LineageOf(origin) is null)
        {
            return; // donneur d'ordre ni marqué du Web, ni né d'un moment à risque (Vigilance)
        }

        bool scriptParent = !origin.Equals(parent.ImagePath, StringComparison.OrdinalIgnoreCase);
        file.Add(Lens.Origin, 15, scriptParent
            ? $"lancé par un script venu d'Internet (« {Path.GetFileName(origin)} »)"
            : $"lancé par un programme venu d'Internet (« {Path.GetFileName(origin)} »)");
    }

    /// <summary>Bibliothèque exécutée par rundll32 / regsvr32 hors des dossiers de Windows et des logiciels installés.</summary>
    internal static string? LibraryArgument(string hostName, string? commandLine)
    {
        if (string.IsNullOrEmpty(commandLine))
        {
            return null;
        }

        var args = ToolAbuse.Split(commandLine).Skip(1).ToList();
        string? candidate = hostName.Equals("regsvr32.exe", StringComparison.OrdinalIgnoreCase)
            ? args.FirstOrDefault(a => a.Length > 0 && a[0] is not ('/' or '-'))
            : args.FirstOrDefault();
        if (candidate is null)
        {
            return null;
        }

        string path = candidate.Split(',')[0].Trim('"', '\'', ' ');
        return IsUserLocation(path) ? path : null;
    }

    /// <summary>Premier script (chemin complet) désigné sur une ligne de commande d'interpréteur.</summary>
    internal static string? ScriptPathArgument(string? commandLine)
    {
        if (string.IsNullOrEmpty(commandLine))
        {
            return null;
        }

        foreach (string raw in ToolAbuse.Split(commandLine).Skip(1).Take(40))
        {
            string arg = raw.Trim('"', '\'', ' ');
            if (arg.Length >= 6 && arg[1] == ':' && arg[2] == '\\' &&
                ScriptExtensions.Contains(Path.GetExtension(arg), StringComparer.OrdinalIgnoreCase))
            {
                return arg;
            }
        }

        return null;
    }

    /// <summary>Script venu d'Internet que cet interpréteur exécute, ou null (autre programme, script de l'utilisateur, commande tapée).</summary>
    internal string? InternetScript(ProcessRecord rec)
    {
        if (!ScriptHosts.Contains(Path.GetFileName(rec.ImagePath), StringComparer.OrdinalIgnoreCase))
        {
            return null;
        }

        string? script = ScriptPathArgument(rec.CommandLine ?? ProcessNative.GetCommandLine(rec.Pid));
        return script is not null && FromInternet(script, DateTime.UtcNow) ? script : null;
    }

    /// <summary>PowerShell lancé à la fois fenêtre cachée et en contournant la stratégie d'exécution (abréviations comprises).</summary>
    internal static bool IsHiddenUnrestrictedShell(string hostName, string? commandLine) =>
        hostName.ToLowerInvariant() is "powershell.exe" or "pwsh.exe" && !string.IsNullOrEmpty(commandLine) &&
        HiddenWindowSwitch().IsMatch(commandLine) && UnrestrictedPolicySwitch().IsMatch(commandLine);

    [GeneratedRegex(@"(?:^|\s)[-/]w(?:i(?:n(?:d(?:o(?:w(?:s(?:t(?:y(?:le?)?)?)?)?)?)?)?)?)?\s+[""']?h(?:i(?:d(?:d(?:en?)?)?)?)?\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HiddenWindowSwitch();

    [GeneratedRegex(@"(?:^|\s)[-/](?:ep|ex(?:e(?:c(?:u(?:t(?:i(?:o(?:n(?:p(?:o(?:l(?:i(?:cy?)?)?)?)?)?)?)?)?)?)?)?)?)\s+[""']?b(?:y(?:p(?:a(?:ss?)?)?)?)?\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UnrestrictedPolicySwitch();

    /// <summary>Chemin complet hors de Windows, de Program Files et des applications du Store.</summary>
    private static bool IsUserLocation(string path) =>
        path.Length >= 4 && path[1] == ':' && path[2] == '\\' && ScanEngine.GetLocationTrust(path) == ScanEngine.LocationTrust.None &&
        !path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase);

    private static bool IsProgramFile(string path) => ProgramExtensions.Contains(Path.GetExtension(path), StringComparer.OrdinalIgnoreCase);

    /// <summary>Vrai si l'enquête va plus loin que la décision des boucliers (arrêt au lieu d'une pause ou d'une alerte…).</summary>
    private static bool Escalates(Conclusion conclusion, bool existingStops, bool existingPauses) =>
        conclusion.Ruling == Ruling.Stop && !existingStops ||
        conclusion.Ruling == Ruling.Pause && !existingStops && !existingPauses;

    /// <summary>Applique la conclusion d'une enquête qui aggrave la décision des boucliers : arrêt (et quarantaine) ou pause.</summary>
    private ActionTaken ApplyConclusion(ProcessRecord rec, CaseFile file, Conclusion conclusion, int total, ScanResult? image)
    {
        var (malicious, suspicious) = Engine.Settings.Thresholds;
        string threat = file.ThreatName ?? image?.ThreatName ?? "Rempart:Behavior/ConvergingClues";
        var category = image is { Verdict: not Verdict.Clean } ? image.Category : ThreatCategory.Heuristic;
        return conclusion.Ruling == Ruling.Stop
            ? Engine.Response.HandleProcessThreat(rec, Math.Max(total, malicious), threat, category, conclusion.Report, this,
                quarantineImage: !ProcessTracker.IsAbusable(rec.ImagePath), suspendOnSuspicious: false, storyFact: false, subjectPath: file.SubjectPath)
            : Engine.Response.HandleProcessThreat(rec, Math.Clamp(total, suspicious, malicious - 1), threat, category, conclusion.Report, this,
                quarantineImage: false, suspendOnSuspicious: true, storyFact: false);
    }
}
