using System.Collections.Concurrent;
using Rempart.Core.Engine;
using Rempart.Core.Models;
using Rempart.Service.Native;

namespace Rempart.Service.Core;

public sealed class ProcessRecord
{
    public int Pid { get; init; }
    public int ParentPid { get; set; }

    /// <summary>
    /// Parent annoncé à Windows quand il est faux : un programme peut désigner n'importe quel autre comme « parent » de ce qu'il lance, pour
    /// faire croire à un geste de l'Explorateur. <see cref="ParentPid"/> est alors le vrai créateur. 0 : aucun mensonge.
    /// </summary>
    public int ClaimedParentPid { get; set; }
    public string ImagePath { get; set; } = "";
    public string Name => string.IsNullOrEmpty(ImagePath) ? $"PID {Pid}" : Path.GetFileName(ImagePath);
    public string? CommandLine { get; set; }
    public DateTime StartUtc { get; set; } = DateTime.UtcNow;
    public DateTime? EndUtc { get; set; }

    /// <summary>
    /// Heure de création annoncée par Windows (null : inconnue). Avec le numéro, elle désigne un seul programme : Windows redonne vite
    /// le numéro d'un programme terminé, et une annonce de lancement peut arriver des secondes plus tard sur un PC chargé.
    /// </summary>
    public DateTime? CreatedUtc { get; set; }
    public TrustInfo? Trust { get; set; }
    public volatile bool Suspended;
    public volatile bool Handled;

    /// <summary>
    /// Mis en pause AU LANCEMENT le temps de l'analyse (pas pour une menace) : <see cref="LaunchHoldUtc"/> date la pause.
    /// Une pause de lancement ne doit jamais durer : passé un délai court, le programme reprend et l'analyse continue.
    /// </summary>
    public volatile bool LaunchHold;
    public DateTime LaunchHoldUtc { get; set; } = DateTime.MinValue;

    /// <summary>Lancement déjà reçu et étudié : un second avis du même lancement ne le fait pas juger deux fois.</summary>
    public volatile bool Announced;

    /// <summary>Pause et reprise de ce programme : une seule à la fois.</summary>
    public object PauseLock { get; } = new();

    /// <summary>Menaces déjà réunies dans la question posée à l'utilisateur : sa réponse vaut pour toutes. Protégé par <see cref="PauseLock"/>.</summary>
    public HashSet<string> Asked { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Score le plus haut de cette question.</summary>
    public int AskedScore { get; set; }

    /// <summary>Programmes gelés avec celui-ci, qui repartiront ou s'arrêteront avec lui : voir <see cref="FamilyPause"/>.</summary>
    internal List<ProcessRecord> Companions { get; } = new();

    /// <summary>Programme en pause avec lequel celui-ci est gelé (null : aucun).</summary>
    internal volatile ProcessRecord? FrozenWith;

    /// <summary>Question à poser sur ce programme si celui avec lequel il est gelé est autorisé.</summary>
    internal PendingAlert? Question { get; set; }
    public DateTime LastRemoteThreadAlertUtc { get; set; } = DateTime.MinValue;
    public HashSet<string> SensitiveStores { get; } = new(StringComparer.OrdinalIgnoreCase);
    public object Sync { get; } = new();
    public string? ImageSha256 { get; set; }
    public DateTime LsassAccessUtc { get; set; } = DateTime.MinValue;
    public uint LsassAccessMask { get; set; }

    /// <summary>Menaces autorisées par l'utilisateur pour ce processus : les AUTRES comportements restent surveillés.</summary>
    public HashSet<string> AllowedThreats { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Processus en train de télécharger ou de copier des fichiers (outil, script) : ses nouveaux fichiers sont suivis.</summary>
    public DateTime TransferUntilUtc { get; set; } = DateTime.MinValue;

    /// <summary>Verdict calculé par le pilote noyau AVANT le démarrage (score et menace), 0 / null s'il n'y en a pas eu.</summary>
    public int PreLaunchScore { get; set; }
    public string? PreLaunchThreat { get; set; }

    /// <summary>Dossier d'enquête ouvert au lancement : rouvert si un comportement vient confirmer (ou non) les soupçons.</summary>
    public Rempart.Core.Engine.Investigation.CaseFile? Case { get; set; }

    /// <summary>Gestes déjà signalés par les boucliers (les plus récents d'abord, huit au plus), pour le gardien du réseau.</summary>
    public List<(int Weight, string Text)> Gestures { get; } = new();

    /// <summary>Fiche du gardien du réseau (null : ce processus n'a encore rien fait sur le réseau).</summary>
    internal Rempart.Service.Network.NetworkWatch? Network { get; set; }
}

/// <summary>Table des processus vivants (ETW en temps réel, ou sondage en mode dégradé) enrichie de la confiance Authenticode.</summary>
public sealed class ProcessTracker
{
    private static readonly HashSet<string> CriticalNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Registry", "Memory Compression", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
        "lsass.exe", "lsaiso.exe", "svchost.exe", "dwm.exe", "fontdrvhost.exe", "MsMpEng.exe", "NisSrv.exe",
        "MpDefenderCoreService.exe", "SecurityHealthService.exe", "explorer.exe", "sihost.exe", "ctfmon.exe", "spoolsv.exe",
        "audiodg.exe", "WUDFHost.exe", "LsaIso.exe", "SgrmBroker.exe", "TrustedInstaller.exe", "TiWorker.exe"
    };

    /// <summary>Binaires signés Microsoft mais régulièrement détournés : jamais considérés « de confiance » pour le comportement.</summary>
    private static readonly HashSet<string> AbusableSignedBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "powershell_ise.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
        "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe", "msiexec.exe", "cmstp.exe", "installutil.exe", "msbuild.exe",
        "regasm.exe", "regsvcs.exe", "forfiles.exe", "hh.exe", "procdump.exe", "procdump64.exe", "psexec.exe", "psexec64.exe",
        "csc.exe", "vbc.exe", "jsc.exe", "msxsl.exe", "odbcconf.exe", "pcalua.exe", "scriptrunner.exe", "dnscmd.exe", "esentutl.exe",
        "curl.exe", "tar.exe", "ftp.exe", "bash.exe", "wsl.exe", "python.exe", "pythonw.exe", "node.exe", "java.exe", "javaw.exe",
        "autoit3.exe", "dotnet.exe", "conhost.exe", "schtasks.exe", "sc.exe", "reg.exe", "vssadmin.exe", "wbadmin.exe", "bcdedit.exe"
    };

    private readonly ConcurrentDictionary<int, ProcessRecord> _processes = new();
    private readonly TrustVerifier _trust;
    private readonly string _windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
    private readonly int _selfPid = Environment.ProcessId;

    public ProcessTracker(TrustVerifier trust)
    {
        _trust = trust;
    }

    public int Count => _processes.Count;

    public int LsassPid { get; private set; }

    public IEnumerable<ProcessRecord> All => _processes.Values;

    public void Initialize()
    {
        foreach (var entry in ProcessNative.Snapshot())
        {
            var rec = new ProcessRecord
            {
                Pid = entry.Pid,
                ParentPid = entry.ParentPid,
                ImagePath = ProcessNative.GetImagePath(entry.Pid) ?? entry.ExeName,
                StartUtc = ProcessNative.GetStartTime(entry.Pid) ?? DateTime.UtcNow.AddMinutes(-10),
                CreatedUtc = ProcessNative.GetStartTime(entry.Pid)
            };
            _processes[entry.Pid] = rec;
            if (entry.ExeName.Equals("lsass.exe", StringComparison.OrdinalIgnoreCase))
            {
                LsassPid = entry.Pid;
            }
        }
    }

    /// <summary>
    /// Lancement annoncé par Windows. Un programme qui agit dès sa première seconde (connexion, fichier) a déjà sa fiche, ouverte
    /// par <see cref="Get"/> : elle est gardée, sinon tout ce que les cerveaux y ont noté serait perdu.
    /// </summary>
    /// <param name="pid">Le nouveau programme.</param>
    /// <param name="parentPid">Parent annoncé.</param>
    /// <param name="imagePath">Son fichier.</param>
    /// <param name="startUtc">Heure du lancement.</param>
    /// <param name="creatorPid">Programme qui l'a réellement créé, vu par le noyau (0 : inconnu).</param>
    public ProcessRecord OnStart(int pid, int parentPid, string imagePath, DateTime startUtc, int creatorPid = 0)
    {
        int claimed = 0;
        if (creatorPid > 4 && creatorPid != parentPid && creatorPid != pid && Get(creatorPid) is { } creator && !IsBroker(creator.ImagePath, _windowsDir))
        {
            (claimed, parentPid) = (parentPid, creatorPid);
        }

        var record = Register(pid, parentPid, imagePath, startUtc);
        if (claimed != 0)
        {
            record.ClaimedParentPid = claimed;
        }

        return record;
    }

    /// <summary>
    /// Composant de Windows qui lance un programme au nom d'un autre (élévation des droits, applications du Store) : le parent qu'il annonce est
    /// le vrai demandeur. Un outil de Windows détournable (PowerShell…) n'en fait pas partie.
    /// </summary>
    internal static bool IsBroker(string imagePath, string windowsDir) =>
        imagePath.StartsWith(windowsDir, StringComparison.OrdinalIgnoreCase) && !IsAbusable(imagePath) &&
        Rempart.Core.Engine.ScanEngine.GetLocationTrust(imagePath) == Rempart.Core.Engine.ScanEngine.LocationTrust.AdminProtected;

    private ProcessRecord Register(int pid, int parentPid, string imagePath, DateTime startUtc)
    {
        var fresh = new ProcessRecord { Pid = pid, ParentPid = parentPid, ImagePath = imagePath, StartUtc = startUtc };
        var rec = _processes.AddOrUpdate(pid, fresh, (_, known) => IsSameProcess(known, imagePath, startUtc, ProcessNative.GetStartTime(pid)) ? known : fresh);
        if (!ReferenceEquals(rec, fresh) && parentPid > 0)
        {
            rec.ParentPid = parentPid; // inconnu quand la fiche a été ouverte en route
        }

        if (Path.GetFileName(imagePath).Equals("lsass.exe", StringComparison.OrdinalIgnoreCase) &&
            imagePath.StartsWith(_windowsDir, StringComparison.OrdinalIgnoreCase))
        {
            LsassPid = pid;
        }

        return rec;
    }

    /// <summary>
    /// Même programme, ou numéro repris par un autre ? Windows ne donne jamais deux fois le même numéro et la même heure de départ.
    /// <paramref name="kernelStartUtc"/> : heure de départ lue dans Windows, null si le programme est déjà terminé.
    /// </summary>
    internal static bool IsSameProcess(ProcessRecord known, string imagePath, DateTime announcedUtc, DateTime? kernelStartUtc) =>
        known.EndUtc is null && known.ImagePath.Equals(imagePath, StringComparison.OrdinalIgnoreCase) &&
        (kernelStartUtc is { } started
            ? (known.StartUtc - started).Duration() < TimeSpan.FromSeconds(2)
            : (known.StartUtc - announcedUtc).Duration() < TimeSpan.FromSeconds(10));

    public void OnStop(int pid)
    {
        if (_processes.TryRemove(pid, out var rec))
        {
            Archive(rec);
        }
    }

    private readonly ConcurrentQueue<ProcessRecord> _ended = new();
    private readonly ConcurrentDictionary<int, ProcessRecord> _endedByPid = new();

    private void Archive(ProcessRecord rec)
    {
        rec.EndUtc = DateTime.UtcNow;
        _ended.Enqueue(rec);
        _endedByPid[rec.Pid] = rec;
        while (_ended.Count > 3000 && _ended.TryDequeue(out var old))
        {
            _endedByPid.TryRemove(new KeyValuePair<int, ProcessRecord>(old.Pid, old));
        }
    }

    /// <summary>Processus terminés récemment (les 3000 derniers), y compris ceux qui n'ont vécu qu'un instant.</summary>
    public IEnumerable<ProcessRecord> Ended => _ended;

    /// <summary>Processus vivant, ou terminé depuis peu (une connexion très brève arrive souvent après la fin de son programme).</summary>
    public ProcessRecord? GetRecent(int pid)
    {
        if (_processes.TryGetValue(pid, out var rec))
        {
            return rec;
        }

        return _endedByPid.TryGetValue(pid, out var ended) && DateTime.UtcNow - ended.EndUtc < TimeSpan.FromSeconds(60) ? ended : Get(pid);
    }

    public ProcessRecord? Get(int pid)
    {
        if (_processes.TryGetValue(pid, out var rec))
        {
            return rec;
        }

        if (pid <= 4)
        {
            return null;
        }

        string? path = ProcessNative.GetImagePath(pid);
        if (path is null)
        {
            return null;
        }

        rec = new ProcessRecord
        {
            Pid = pid,
            ImagePath = path,
            StartUtc = ProcessNative.GetStartTime(pid) ?? DateTime.UtcNow,
            CreatedUtc = ProcessNative.GetStartTime(pid)
        };
        return _processes.GetOrAdd(pid, rec); // le lancement a pu être annoncé entre-temps : sa fiche l'emporte
    }

    public TrustInfo GetTrust(ProcessRecord rec)
    {
        if (rec.Trust is not null)
        {
            return rec.Trust;
        }

        if (string.IsNullOrEmpty(rec.ImagePath) || !rec.ImagePath.Contains('\\'))
        {
            rec.Trust = new TrustInfo(TrustLevel.Unknown, null, "Chemin inconnu");
        }
        else if (Rempart.Core.Util.LocalFile.IsRemote(rec.ImagePath))
        {
            // Fichier d'un autre ordinateur : jamais de confiance par défaut, et jamais d'attente sans fin s'il ne répond plus.
            string path = rec.ImagePath;
            var reading = Task.Run(() => _trust.Verify(path));
            rec.Trust = Rempart.Core.Util.LocalFile.InternetServer(path) is null && reading.Wait(RemoteReadMs) ? reading.Result
                : new TrustInfo(TrustLevel.Unknown, null, "Fichier d'un autre ordinateur");
        }
        else
        {
            rec.Trust = _trust.Verify(rec.ImagePath);
        }

        return rec.Trust;
    }

    /// <summary>Attente maximale d'un fichier rangé sur un autre ordinateur.</summary>
    internal const int RemoteReadMs = 2500;

    public static bool IsAbusable(string imagePath) => AbusableSignedBinaries.Contains(Path.GetFileName(imagePath));

    /// <summary>Terminal (cmd, PowerShell) : c'est l'outil qu'il lance qui est jugé, pas lui.</summary>
    public static bool IsShell(string imagePath) =>
        Path.GetFileName(imagePath).ToLowerInvariant() is "cmd.exe" or "powershell.exe" or "pwsh.exe" or "powershell_ise.exe";

    /// <summary>Signé par un éditeur de confiance ET pas un interpréteur / outil système détournable.</summary>
    public bool IsTrustedForBehavior(ProcessRecord rec)
    {
        if (IsAbusable(rec.ImagePath))
        {
            return false;
        }

        var level = GetTrust(rec).Level;
        return level is TrustLevel.Microsoft or TrustLevel.Signed;
    }

    /// <summary>Programme lancé ici régulièrement depuis des jours, d'après la mémoire du PC (null : mémoire éteinte).</summary>
    public Func<string, bool>? Habitual { get; set; }

    /// <summary>Signé par un inconnu et tout nouveau ici : sa signature ne le dispense pas d'être surveillé.</summary>
    public bool IsUnprovenSigner(ProcessRecord rec)
    {
        var trust = GetTrust(rec);
        return trust.Level == TrustLevel.Signed && EstablishedPublishers.IsUnproven(trust.Level, trust.Signer, rec.ImagePath, habitual: false) &&
               !(Habitual is { } known && HashOf(rec) is { Length: 64 } hash && known(hash));
    }

    /// <summary>Programme dont les gestes graves peuvent être crus honnêtes : signé, et par quelqu'un que l'on connaît.</summary>
    public bool IsProven(ProcessRecord rec) => IsTrustedForBehavior(rec) && !IsUnprovenSigner(rec);

    public bool IsMicrosoftSigned(ProcessRecord rec) => GetTrust(rec).Level == TrustLevel.Microsoft;

    /// <summary>
    /// Programme approuvé par l'utilisateur : exclusion de processus / dossier OU empreinte de l'image approuvée
    /// (ex. fichier restauré depuis la quarantaine). Respecté par TOUS les boucliers comportementaux.
    /// </summary>
    public bool IsUserTrusted(ProcessRecord rec, Rempart.Core.Services.ExclusionManager exclusions)
    {
        if (exclusions.IsProcessExcluded(rec.ImagePath))
        {
            return true;
        }

        if (!HasVerifiablePath(rec))
        {
            return false;
        }

        return HashOf(rec) is { } hash && exclusions.IsHashExcluded(hash);
    }

    /// <summary>Empreinte du fichier du programme (null : illisible, ou rangé sur un autre ordinateur et pas encore lu).</summary>
    private static string? HashOf(ProcessRecord rec)
    {
        if (rec.ImageSha256 is null && !Rempart.Core.Util.LocalFile.IsRemote(rec.ImagePath))
        {
            try
            {
                using var fs = new FileStream(rec.ImagePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                rec.ImageSha256 = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(fs)).ToLowerInvariant();
            }
            catch
            {
                return null;
            }
        }

        return rec.ImageSha256;
    }

    /// <summary>
    /// Chemin complet connu : « C:\… », disque sans lettre (« \\?\GLOBALROOT\… ») ou autre ordinateur (« \\serveur\… »). Un programme lancé
    /// d'un partage réseau est jugé et arrêté comme les autres.
    /// </summary>
    public static bool HasVerifiablePath(ProcessRecord rec) =>
        rec.ImagePath.Length > 4 && (rec.ImagePath[1] == ':' && rec.ImagePath[2] == '\\' ||
                                     rec.ImagePath.StartsWith(@"\\", StringComparison.Ordinal) && rec.ImagePath.IndexOf('\\', 2) > 2);

    /// <summary>Processus qu'il ne faut JAMAIS arrêter automatiquement (stabilité du système).</summary>
    public bool IsCritical(ProcessRecord rec)
    {
        if (rec.Pid <= 4 || rec.Pid == _selfPid)
        {
            return true;
        }

        // Garde-fou : un processus dont on ne peut pas lire le chemin n'est jamais une cible d'action automatique.
        if (!HasVerifiablePath(rec))
        {
            return true;
        }

        if (rec.ImagePath.StartsWith(Rempart.Core.Util.RempartPaths.InstallDirectory.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return CriticalNames.Contains(rec.Name) && rec.ImagePath.StartsWith(_windowsDir, StringComparison.OrdinalIgnoreCase) &&
               IsMicrosoftSigned(rec) && !(IsImpostor(rec, ParentOf(rec), _windowsDir) && !SystemInfoNative.ReadIdentity(rec.Pid).Critical) ||
               IsInstallerService(rec);
    }

    /// <summary>
    /// Vrai fichier de Windows, mais lancé par un programme qui n'a pas à le faire : un virus ouvre volontiers « svchost.exe » pour le vider
    /// et s'y cacher. Ce processus-là ne sert à rien à Windows : il s'arrête comme un autre. L'Explorateur est à part (des outils honnêtes
    /// le relancent). Parent inconnu : dans le doute, il reste protégé.
    /// </summary>
    internal static bool IsImpostor(ProcessRecord rec, ProcessRecord? parent, string windowsDir)
    {
        if (parent is null || !HasVerifiablePath(parent) || rec.Name.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!parent.ImagePath.StartsWith(windowsDir, StringComparison.OrdinalIgnoreCase))
        {
            // Defender et l'installateur de Windows vivent aussi hors du dossier Windows : leurs propres processus ne sont pas concernés.
            return rec.Name.ToLowerInvariant() is "svchost.exe" or "spoolsv.exe" or "sihost.exe" or "ctfmon.exe" or "audiodg.exe" or "dwm.exe" or
                       "fontdrvhost.exe" or "wudfhost.exe" or "tiworker.exe" or "trustedinstaller.exe" &&
                   !parent.ImagePath.Contains(@"\Windows Defender\", StringComparison.OrdinalIgnoreCase);
        }

        return rec.Name.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase) && AbusableSignedBinaries.Contains(parent.Name);
    }

    /// <summary>Créateur d'un processus, vivant ou déjà terminé, si son numéro n'a pas été repris par un autre depuis.</summary>
    internal ProcessRecord? ParentOf(ProcessRecord rec)
    {
        if (rec.ParentPid <= 4)
        {
            return null;
        }

        if (_endedByPid.TryGetValue(rec.ParentPid, out var ended) && Launched(ended, rec))
        {
            return ended;
        }

        return Get(rec.ParentPid) is { } parent && Launched(parent, rec) ? parent : null;
    }

    /// <summary>Vrai si <paramref name="child"/> est né pendant la vie de <paramref name="parent"/> (Windows réutilise les numéros).</summary>
    private static bool Launched(ProcessRecord parent, ProcessRecord child) =>
        child.StartUtc >= parent.StartUtc.AddSeconds(-1) && (parent.EndUtc is not { } end || child.StartUtc <= end.AddSeconds(2));

    /// <summary>
    /// Service Windows Installer (« msiexec.exe /V », lancé par services.exe) : un seul processus sert TOUTES les installations
    /// de la machine (il ouvre chaque programme client, écrit les clés et les fichiers de chaque paquet). Le geler bloquerait
    /// toutes les installations suivantes : ce sont les installations qu'il sert (paquet, actions personnalisées, programmes
    /// déposés) qui sont jugées et arrêtées, jamais lui.
    /// </summary>
    public bool IsInstallerService(ProcessRecord rec)
    {
        if (!rec.Name.Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase) ||
            !rec.ImagePath.StartsWith(_windowsDir, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // Ligne de commande réduite à « msiexec.exe /V » (rien d'autre : « msiexec /i paquet.msi /V » reste un client), ou parent
        // services.exe quand le parent est encore connu.
        string command = (rec.CommandLine ?? "").Trim();
        int end = command.StartsWith('"') ? command.IndexOf('"', 1) + 1 : command.IndexOf(' ');
        string rest = end > 0 && end < command.Length ? command[end..].Trim() : "";
        var parent = Get(rec.ParentPid);
        bool service = rest.Equals("/V", StringComparison.OrdinalIgnoreCase) ||
                       parent is not null && parent.Name.Equals("services.exe", StringComparison.OrdinalIgnoreCase) &&
                       parent.ImagePath.StartsWith(_windowsDir, StringComparison.OrdinalIgnoreCase);
        return service && IsMicrosoftSigned(rec);
    }

    public List<ProcessRecord> Descendants(int pid)
    {
        var result = new List<ProcessRecord>();
        var queue = new Queue<int>();
        queue.Enqueue(pid);
        var seen = new HashSet<int> { pid };
        var root = Get(pid);
        while (queue.Count > 0)
        {
            int current = queue.Dequeue();
            foreach (var child in _processes.Values.Where(p => p.ParentPid == current && !seen.Contains(p.Pid)))
            {
                if (root is not null && child.StartUtc < root.StartUtc)
                {
                    continue; // PID recyclé : pas un vrai descendant
                }

                seen.Add(child.Pid);
                result.Add(child);
                queue.Enqueue(child.Pid);
            }
        }

        return result;
    }

    /// <summary>
    /// Tout ce qu'un programme a lancé et qui tourne encore, y compris à travers un intermédiaire déjà refermé (un virus passe souvent par
    /// une commande qui ne vit qu'un instant). Ce que Windows ou l'Explorateur ont lancé ensuite n'en fait pas partie : un script qui
    /// relance l'Explorateur n'est pas l'auteur des applications ouvertes après.
    /// </summary>
    /// <param name="ask">Demander aussi à Windows la liste des processus : un enfant né à l'instant n'est pas encore annoncé.</param>
    public List<ProcessRecord> Family(ProcessRecord root, bool ask = false)
    {
        if (ask)
        {
            foreach (var entry in ProcessNative.Snapshot().Where(e => !_processes.ContainsKey(e.Pid)))
            {
                if (Get(entry.Pid) is { ParentPid: 0 } found)
                {
                    found.ParentPid = entry.ParentPid;
                }
            }
        }

        return Family(root, _processes.Values.Concat(_ended).ToList(), IsCritical);
    }

    internal static List<ProcessRecord> Family(ProcessRecord root, IReadOnlyCollection<ProcessRecord> known, Func<ProcessRecord, bool> spared)
    {
        var children = known.Where(p => p.ParentPid > 4).ToLookup(p => p.ParentPid);
        var seen = new HashSet<ProcessRecord>(ReferenceEqualityComparer.Instance) { root };
        var result = new List<ProcessRecord>();
        var queue = new Queue<ProcessRecord>();
        queue.Enqueue(root);
        while (queue.Count > 0)
        {
            var parent = queue.Dequeue();
            foreach (var child in children[parent.Pid])
            {
                if (child.Pid == root.Pid || !Launched(parent, child) || !seen.Add(child) || spared(child))
                {
                    continue;
                }

                if (child.EndUtc is null)
                {
                    result.Add(child);
                }

                queue.Enqueue(child);
            }
        }

        return result;
    }

    public List<ProcessRecord> ByImage(string imagePath) =>
        _processes.Values.Where(p => string.Equals(p.ImagePath, imagePath, StringComparison.OrdinalIgnoreCase)).ToList();

    /// <summary>Retire les processus terminés (nécessaire en mode sondage, sans événements d'arrêt ETW).</summary>
    public List<ProcessRecord> Prune()
    {
        var removed = new List<ProcessRecord>();
        var alive = ProcessNative.Snapshot().Select(e => e.Pid).ToHashSet();
        foreach (var rec in _processes.Values)
        {
            if (!alive.Contains(rec.Pid) && _processes.TryRemove(rec.Pid, out _))
            {
                Archive(rec);
                removed.Add(rec);
            }
        }

        return removed;
    }
}
