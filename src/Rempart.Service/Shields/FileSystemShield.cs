using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using Rempart.Core.Engine;
using Rempart.Core.Models;
using Rempart.Core.Util;

namespace Rempart.Service.Shields;

/// <summary>
/// Protection des fichiers en temps réel : tout fichier à risque créé, téléchargé, copié ou renommé sur un disque
/// (y compris clés USB) est analysé dès qu'il est complètement écrit — avant que l'utilisateur ne puisse l'ouvrir.
/// </summary>
public sealed class FileSystemShield : ShieldBase
{
    private sealed class Pending
    {
        public DateTime LastEventUtc;
        public DateTime FirstSeenUtc;
        public int Retries;

        /// <summary>Fichier que Windows n'a pas fini d'installer : pas de nouvelle analyse avant cette heure.</summary>
        public DateTime NotBeforeUtc;

        /// <summary>Remis à l'analyse par un réexamen (fichier déjà présent) : passe après les fichiers qui viennent d'arriver.</summary>
        public bool Background;
    }

    private static readonly HashSet<string> InProgressExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".crdownload", ".part", ".partial", ".download", ".opdownload", ".tmp", ".!ut", ".bc!", ".filepart"
    };

    private readonly ConcurrentDictionary<string, Pending> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, FileSystemWatcher> _zoneWatchers = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTime> _overflowLogged = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTime> _rescanRequested = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _rescanRunning = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _slots = new(Math.Max(2, Environment.ProcessorCount / 2));
    private readonly SemaphoreSlim _backgroundSlot = new(1);
    private int _waitingScans;
    private DateTime _lastPumpUtc;
    private double _maxPumpGapSeconds;
    private DateTime _lastLateLogUtc;
    private string[] _noisePrefixes = Array.Empty<string>();
    private string[] _noiseFragments = Array.Empty<string>();
    private string[] _alwaysNoise = Array.Empty<string>();
    private readonly ConcurrentDictionary<string, string> _media = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Extensions qui s'exécutent directement : jamais ignorées, quel que soit le dossier (cache, projet, journaux…).</summary>
    private static readonly HashSet<string> AlwaysChecked = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".scr", ".com", ".pif", ".cpl", ".msi", ".sys", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".jse", ".wsf", ".wsh", ".hta",
        ".lnk", ".iso", ".img", ".vhd", ".vhdx", ".xll", ".jar"
    };
    private string[] _highRiskRoots = Array.Empty<string>();
    private Timer? _pump;
    private Timer? _drivePoll;
    private int _pumping;

    public FileSystemShield(ProtectionEngine engine) : base(engine)
    {
    }

    public override string Id => ShieldIds.FileSystem;
    public override string Name => "Protection des fichiers";
    public override string Description => "Analyse chaque fichier téléchargé, copié ou créé avant qu'il ne puisse être ouvert.";

    protected override void AddFacts(Dictionary<string, long> facts) => facts[ShieldFacts.Drives] = _watchers.Count;

    protected override void OnStart()
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        _noisePrefixes = new[]
        {
            Path.Combine(windows, "Prefetch"),
            Path.Combine(windows, "Logs"), Path.Combine(windows, "System32", "LogFiles"), Path.Combine(windows, "System32", "winevt"),
            Path.Combine(windows, "System32", "sru"), Path.Combine(windows, "ServiceProfiles"),
            Path.Combine(programData, "Microsoft", "Windows Defender"), Path.Combine(programData, "Microsoft", "Search"),
            Path.Combine(programData, "Microsoft", "Diagnosis"), Path.Combine(programData, "Microsoft", "Windows", "WER")
        }.Where(p => !string.IsNullOrEmpty(p)).Select(p => p.TrimEnd('\\') + "\\").ToArray();

        _alwaysNoise = new[]
        {
            Path.Combine(windows, "WinSxS"), Path.Combine(windows, "SoftwareDistribution"), RempartPaths.DataRoot, RempartPaths.InstallDirectory
        }.Where(p => !string.IsNullOrEmpty(p)).Select(p => p.TrimEnd('\\') + "\\").ToArray();

        _noiseFragments = new[]
        {
            @"\system volume information\", @"\$extend\", @"\.git\", @"\node_modules\", @"\appdata\local\microsoft\windows\explorer\",
            @"\appdata\local\google\chrome\user data\", @"\appdata\local\microsoft\edge\user data\", @"\appdata\local\mozilla\firefox\profiles\",
            @"\appdata\local\packages\", @"\appdata\local\microsoft\windows\inetcache\ie\", @"\appdata\local\nvidia\", @"\appdata\local\d3dscache\",
            @"\obj\debug\", @"\obj\release\", @"\.vs\", @"\__pycache__\", @"\microsoft\windows\recent\"
        };

        _highRiskRoots = UserProfiles.GetAll()
            .SelectMany(p => new[] { p.Downloads, p.Desktop, p.Temp, p.Startup })
            .Concat(new[] { Path.Combine(windows, "Temp"), Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup) })
            .Where(p => !string.IsNullOrEmpty(p))
            .Select(p => p.TrimEnd('\\') + "\\")
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        foreach (var drive in DriveInfo.GetDrives())
        {
            TryWatchDrive(drive, isStartup: true);
        }

        WatchZones();
        _pump = new Timer(_ => Pump(), null, 300, 300);
        _drivePoll = new Timer(_ => PollDrives(), null, 5000, 5000);
        SetStatus(ShieldStatus.Active, $"Actif — {_watchers.Count} lecteur(s) surveillé(s)");
    }

    protected override void OnStop()
    {
        _pump?.Dispose();
        _drivePoll?.Dispose();
        foreach (var watcher in _watchers.Values.Concat(_zoneWatchers.Values))
        {
            watcher.EnableRaisingEvents = false;
            watcher.Dispose();
        }

        _watchers.Clear();
        _zoneWatchers.Clear();
        _pending.Clear();
    }

    private void TryWatchDrive(DriveInfo drive, bool isStartup)
    {
        try
        {
            if (drive.IsReady && drive.DriveType == DriveType.CDRom)
            {
                CheckMedia(drive, isStartup);
                return;
            }

            if (!drive.IsReady || drive.DriveType is not (DriveType.Fixed or DriveType.Removable))
            {
                return;
            }

            if (drive.DriveType == DriveType.Removable && !Engine.Settings.ScanRemovableDrives)
            {
                return;
            }

            string root = drive.RootDirectory.FullName;
            if (_watchers.ContainsKey(root))
            {
                return;
            }

            var watcher = new FileSystemWatcher(root)
            {
                IncludeSubdirectories = true,
                // Taille exclue : elle double le volume d'événements sans apporter d'information (LastWrite suffit).
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite,
                // Disque interne : une installation ou une série de tests écrit des milliers de fichiers en quelques
                // secondes, et 64 Ko (environ 300 notifications) débordaient sans cesse sur C:\. Les lecteurs amovibles,
                // parfois lus par le réseau, gardent la taille maximale permise pour eux.
                InternalBufferSize = drive.DriveType == DriveType.Fixed ? 512 * 1024 : 64 * 1024
            };
            watcher.Created += (_, e) =>
            {
                NoteArrival(e.FullPath);
                OnFileEvent(e.FullPath);
            };
            watcher.Changed += (_, e) =>
            {
                Engine.RansomwareShield.NoteWrite(e.FullPath);
                OnFileEvent(e.FullPath);
            };
            watcher.Renamed += (_, e) =>
            {
                Arrival.Renamed(e.OldFullPath, e.FullPath);
                Engine.ProcessShield.RenameDownload(e.OldFullPath, e.FullPath);
                OnFileEvent(e.FullPath);
            };
            watcher.Error += (_, e) => OnWatcherError(root, e.GetException());
            watcher.EnableRaisingEvents = true;
            _watchers[root] = watcher;

            if (drive.DriveType == DriveType.Removable && !isStartup)
            {
                Engine.Activity.Publish(new ActivityEvent
                {
                    Kind = ActivityKind.FileScan,
                    Severity = Severity.Low,
                    Title = $"Lecteur amovible détecté : {root}",
                    Detail = $"{drive.VolumeLabel} — analyse des fichiers exécutables à la racine.",
                    ShieldId = Id
                });
                Task.Run(() => ScanRemovableRoot(root));
            }
        }
        catch (Exception ex)
        {
            Log.LogWarning(ex, "Surveillance impossible du lecteur {Drive}", drive.Name);
        }
    }

    /// <summary>
    /// Image disque montée (ISO) ou CD : lecture seule, donc rien à surveiller ensuite, mais son contenu est analysé tout de
    /// suite. C'est un moyen courant de livrer un programme piégé sans la marque « venu d'Internet ».
    /// </summary>
    private void CheckMedia(DriveInfo drive, bool isStartup)
    {
        string root = drive.RootDirectory.FullName;
        string identity = $"{drive.VolumeLabel}|{drive.TotalSize}";
        if (_media.TryGetValue(root, out string? known) && known == identity)
        {
            return;
        }

        _media[root] = identity;
        if (!isStartup)
        {
            Engine.Activity.Publish(new ActivityEvent
            {
                Kind = ActivityKind.FileScan,
                Severity = Severity.Low,
                Title = $"Image disque ou CD monté : {root}",
                Detail = $"{drive.VolumeLabel} — analyse de son contenu.",
                ShieldId = Id
            });
        }

        Task.Run(() => ScanRemovableRoot(root));
    }

    private void ScanRemovableRoot(string root)
    {
        try
        {
            var options = new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 2, IgnoreInaccessible = true };
            foreach (string file in Directory.EnumerateFiles(root, "*", options))
            {
                if (FileTypeDetector.IsInteresting(file) || Path.GetFileName(file).Equals("autorun.inf", StringComparison.OrdinalIgnoreCase))
                {
                    Enqueue(file);
                }
            }
        }
        catch (Exception ex)
        {
            Log.LogDebug(ex, "Analyse du lecteur amovible {Root} interrompue", root);
        }
    }

    private void PollDrives()
    {
        try
        {
            var present = DriveInfo.GetDrives().Where(d => d.IsReady).Select(d => d.RootDirectory.FullName)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (string gone in _media.Keys.Where(r => !present.Contains(r)).ToList())
            {
                _media.TryRemove(gone, out string? _);
            }

            foreach (var root in _watchers.Keys.Where(r => !present.Contains(r)).ToList())
            {
                if (_watchers.TryRemove(root, out var w))
                {
                    w.Dispose();
                }
            }

            foreach (var drive in DriveInfo.GetDrives())
            {
                TryWatchDrive(drive, isStartup: false);
            }

            WatchZones();
        }
        catch
        {
            // ignoré
        }
    }

    /// <summary>
    /// Zones à risque (Téléchargements, Bureau, Temp, Démarrage) : chacune a son propre surveillant, en plus de celui du
    /// disque. Quand une installation ou une rafale d'écritures ailleurs sur C:\ fait déborder la surveillance du disque, un
    /// fichier déposé dans Téléchargements reste vu à l'instant. Vu au labo le 11/12 : un script déposé juste après un
    /// débordement n'avait jamais été analysé. Les dossiers absents (pas encore créés) sont repris toutes les 5 secondes.
    /// </summary>
    private void WatchZones()
    {
        foreach (string zone in _highRiskRoots)
        {
            if (_zoneWatchers.ContainsKey(zone) || !Directory.Exists(zone))
            {
                continue;
            }

            try
            {
                var watcher = new FileSystemWatcher(zone)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite,
                    InternalBufferSize = 64 * 1024
                };
                // Pas de NoteWrite ici : le surveillant du disque le fait déjà, et l'anti-rançongiciel compterait chaque
                // écriture deux fois. Une analyse demandée deux fois, elle, ne coûte rien (file d'attente sans doublon).
                watcher.Created += (_, e) => OnFileEvent(e.FullPath);
                watcher.Changed += (_, e) => OnFileEvent(e.FullPath);
                watcher.Renamed += (_, e) =>
                {
                    Engine.ProcessShield.RenameDownload(e.OldFullPath, e.FullPath);
                    OnFileEvent(e.FullPath);
                };
                watcher.Error += (_, e) => OnZoneError(zone, e.GetException());
                watcher.EnableRaisingEvents = true;
                if (!_zoneWatchers.TryAdd(zone, watcher))
                {
                    watcher.Dispose();
                }
            }
            catch (Exception ex)
            {
                Log.LogDebug(ex, "Surveillance impossible de la zone {Zone}", zone);
            }
        }
    }

    private void OnZoneError(string zone, Exception ex)
    {
        Log.LogDebug(ex, "Débordement / erreur de surveillance sur la zone {Zone}", zone);
        if (ex is not InternalBufferOverflowException && _zoneWatchers.TryRemove(zone, out var watcher))
        {
            // Dossier supprimé ou devenu inaccessible : ce surveillant s'est arrêté, il sera recréé au prochain passage.
            watcher.Dispose();
        }

        if (Path.GetPathRoot(zone) is { Length: > 0 } root)
        {
            RequestRescan(root);
        }
    }

    private void OnWatcherError(string root, Exception ex)
    {
        // Un débordement n'est pas une panne (les fichiers récents sont réexaminés) : signalé une fois par quart d'heure,
        // au lieu d'une ligne d'avertissement toutes les quelques secondes pendant une rafale d'écritures.
        bool overflow = ex is InternalBufferOverflowException;
        var now = DateTime.UtcNow;
        if (!_overflowLogged.TryGetValue(root, out var last) || now - last >= TimeSpan.FromMinutes(15))
        {
            _overflowLogged[root] = now;
            Log.LogWarning(ex, overflow
                ? "Débordement de surveillance sur {Root} : réexamen des fichiers récents (les zones à risque gardent leur propre surveillance)"
                : "Erreur de surveillance sur {Root} : redémarrage du surveillant et réexamen des fichiers récents", root);
        }
        else
        {
            Log.LogDebug(ex, "Débordement / erreur de surveillance sur {Root}", root);
        }

        // Après un débordement, Windows continue de surveiller : recréer le surveillant ne ferait qu'ouvrir un trou de plus
        // (c'est ce qui laissait passer des fichiers pendant une longue rafale). Seule une vraie erreur l'arrête.
        if (!overflow && _watchers.TryRemove(root, out var watcher))
        {
            watcher.Dispose();
            var drive = DriveInfo.GetDrives().FirstOrDefault(d => d.RootDirectory.FullName.Equals(root, StringComparison.OrdinalIgnoreCase));
            if (drive is not null)
            {
                TryWatchDrive(drive, isStartup: true);
            }
        }

        RequestRescan(root);
    }

    /// <summary>
    /// Des événements ont été perdus : réexamen des fichiers récents des zones à risque de ce lecteur. Les demandes se
    /// regroupent (un seul réexamen à la fois par lecteur), et une demande arrivée pendant un réexamen en relance un autre
    /// juste après : une rafale plus longue qu'un réexamen ne laisse plus de trou.
    /// </summary>
    private void RequestRescan(string root)
    {
        _rescanRequested[root] = DateTime.UtcNow;
        if (_rescanRunning.TryAdd(root, 0))
        {
            _ = Task.Run(() => RescanLoop(root));
        }
    }

    private async Task RescanLoop(string root)
    {
        var since = DateTime.UtcNow - TimeSpan.FromMinutes(3);
        int queued = 0, passes = 0;
        try
        {
            while (_rescanRequested.TryRemove(root, out _))
            {
                var started = DateTime.UtcNow;
                queued += RescanRecent(root, since);
                passes++;
                // Le passage suivant reprend un peu avant le début de celui-ci (dates des fichiers arrondies par le système).
                since = started - TimeSpan.FromSeconds(10);
                await Task.Delay(1000).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            Log.LogDebug(ex, "Réexamen interrompu : {Root}", root);
        }
        finally
        {
            if (queued > 0)
            {
                Log.LogInformation("Réexamen après débordement sur {Root} : {Count} fichier(s) récent(s) des zones à risque remis à l'analyse ({Passes} passage(s))",
                    root, queued, passes);
            }

            _rescanRunning.TryRemove(root, out _);
            // Demande arrivée entre la dernière vérification et la sortie de la boucle : relancer.
            if (_rescanRequested.ContainsKey(root) && _rescanRunning.TryAdd(root, 0))
            {
                _ = Task.Run(() => RescanLoop(root));
            }
        }
    }

    private int RescanRecent(string root, DateTime since)
    {
        var options = new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 3, IgnoreInaccessible = true };
        int queued = 0;
        foreach (string dir in _highRiskRoots.Where(r => r.StartsWith(root, StringComparison.OrdinalIgnoreCase)))
        {
            try
            {
                if (!Directory.Exists(dir))
                {
                    continue;
                }

                foreach (var file in new DirectoryInfo(dir).EnumerateFiles("*", options))
                {
                    // Date de création aussi : une copie garde la date de modification de l'original, souvent ancienne.
                    if ((file.LastWriteTimeUtc >= since || file.CreationTimeUtc >= since) && !IsNoise(file.FullName) && IsCandidate(file.FullName))
                    {
                        Enqueue(file.FullName, background: true);
                        if (++queued > 2000)
                        {
                            return queued;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Log.LogDebug(ex, "Réexamen impossible : {Dir}", dir);
            }
        }

        return queued;
    }

    private void NoteArrival(string path)
    {
        if (!string.IsNullOrEmpty(path) && !IsNoise(path))
        {
            Arrival.Note(path);
        }
    }

    private void OnFileEvent(string path)
    {
        if (string.IsNullOrEmpty(path) || IsNoise(path))
        {
            return;
        }

        if (!IsCandidate(path))
        {
            return;
        }

        // Le contenu a changé : l'ancien verdict ne vaut plus rien, même si le programme a remis la même date.
        Engine.Scanner.Invalidate(path);
        Enqueue(path);
    }

    /// <summary>Ajoute un fichier à analyser (utilisé aussi par les autres boucliers).</summary>
    public void Enqueue(string path) => Enqueue(path, background: false);

    private void Enqueue(string path, bool background)
    {
        var now = DateTime.UtcNow;
        _pending.AddOrUpdate(path,
            _ => new Pending { LastEventUtc = now, FirstSeenUtc = now, Background = background },
            (_, p) =>
            {
                // Un réexamen ne dit pas que le fichier a changé : il ne retarde pas une analyse déjà prévue.
                if (!background)
                {
                    p.LastEventUtc = now;
                    p.Background = false;
                }

                return p;
            });
    }

    private bool IsNoise(string path)
    {
        foreach (string prefix in _alwaysNoise)
        {
            if (path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        if (AlwaysChecked.Contains(Path.GetExtension(path)))
        {
            return path.Contains(@"\system volume information\", StringComparison.OrdinalIgnoreCase) ||
                   path.Contains(@"\$extend\", StringComparison.OrdinalIgnoreCase);
        }

        foreach (string prefix in _noisePrefixes)
        {
            if (path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        foreach (string fragment in _noiseFragments)
        {
            if (path.Contains(fragment, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        string name = Path.GetFileName(path);
        return name.Equals("pagefile.sys", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("hiberfil.sys", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("swapfile.sys", StringComparison.OrdinalIgnoreCase);
    }

    private bool IsCandidate(string path)
    {
        string ext = Path.GetExtension(path);
        if (InProgressExtensions.Contains(ext))
        {
            return false;
        }

        if (FileTypeDetector.InterestingExtensions.Contains(ext) || Engine.ProcessShield.IsRecentDownload(path, out _))
        {
            return true;
        }

        // Vigilance : né pendant un moment à risque (sorti d'une archive, déposé par un programme venus d'Internet).
        if (Engine.Settings.VigilanceBrain && Engine.Vigilance.FileCount > 0 && Engine.Vigilance.Recall(path, DateTime.UtcNow) is not null)
        {
            return true;
        }

        // Dans les zones à risque, tout fichier est candidat (exécutables renommés, sans extension...).
        foreach (string root in _highRiskRoots)
        {
            if (path.StartsWith(root, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private void Pump()
    {
        if (Interlocked.Exchange(ref _pumping, 1) == 1)
        {
            return;
        }

        try
        {
            var now = DateTime.UtcNow;
            // Minuterie réglée sur 300 ms : un écart bien plus long veut dire que le service manque de fils d'exécution.
            if (_lastPumpUtc != default && (now - _lastPumpUtc).TotalSeconds > _maxPumpGapSeconds)
            {
                _maxPumpGapSeconds = (now - _lastPumpUtc).TotalSeconds;
            }

            _lastPumpUtc = now;
            foreach (var (path, pending) in _pending)
            {
                // Attendre une période de calme (fichier terminé), sauf s'il est modifié en continu depuis longtemps.
                bool quiet = (now - pending.LastEventUtc).TotalMilliseconds >= 600;
                bool overdue = (now - pending.FirstSeenUtc).TotalSeconds >= 20;
                if (!quiet && !overdue || now < pending.NotBeforeUtc)
                {
                    continue;
                }

                if (!_pending.TryRemove(path, out var item))
                {
                    continue;
                }

                _ = Task.Run(() => ScanAsync(path, item));
            }
        }
        finally
        {
            Interlocked.Exchange(ref _pumping, 0);
        }
    }

    private async Task ScanAsync(string path, Pending item)
    {
        // Une seule analyse de réexamen à la fois, sur sa propre file : des centaines de fichiers d'une installation
        // réexaminés après un débordement ne font jamais attendre le fichier qu'on vient de télécharger.
        path = LocalFile.Exact(path); // « virus.exe. » : le nom est pris au mot
        var slots = item.Background ? _backgroundSlot : _slots;
        Interlocked.Increment(ref _waitingScans);
        await slots.WaitAsync().ConfigureAwait(false);
        Interlocked.Decrement(ref _waitingScans);
        try
        {
            if (!Rempart.Core.Native.GuardedFile.Present(path))
            {
                return;
            }

            if (!item.Background && item.Retries == 0)
            {
                ReportIfLate(path, item);
            }

            var fi = new FileInfo(path);
            if (fi.Exists && (fi.Attributes & FileAttributes.Directory) != 0)
            {
                return;
            }

            // Fichier encore ouvert en écriture : on attend un peu, puis on analyse quand même ce qui est déjà écrit (un programme
            // qui garde son fichier ouvert ne doit pas échapper à l'analyse).
            bool locked = IsLockedForWriting(path);
            if (locked && ++item.Retries <= 25)
            {
                item.LastEventUtc = DateTime.UtcNow;
                _pending.TryAdd(path, item);
                return;
            }

            var result = Engine.Scanner.ScanFile(path, Engine.CurrentScanOptions(useCache: !locked));
            if (locked && result.Error is not null && item.Retries <= 400)
            {
                item.LastEventUtc = DateTime.UtcNow.AddSeconds(2); // verrou exclusif : illisible pour l'instant (et non exécutable)
                _pending.TryAdd(path, item);
                return;
            }

            if (result.IsThreat && IsTooEarly(path, result, locked, item.FirstSeenUtc, DateTime.UtcNow) is { } unfinished)
            {
                // Rien n'est oublié : le fichier est relu jusqu'à ce qu'il soit fini, puis jugé ; s'il est lancé avant, il est jugé aussitôt.
                Log.LogInformation("Fichier relu plus tard ({Reason}) : {Path}", unfinished, path);
                Engine.Trust.Forget(path);
                Engine.Scanner.Invalidate(path);
                item.NotBeforeUtc = DateTime.UtcNow.AddSeconds(15);
                _pending.TryAdd(path, item);
                return;
            }

            if (!result.IsThreat && result.Incomplete && DateTime.UtcNow - item.FirstSeenUtc < InstallPatience)
            {
                Log.LogInformation("Script relu plus tard (bac à sable interrompu ou indisponible) : {Path}", path);
                item.NotBeforeUtc = DateTime.UtcNow.AddSeconds(20);
                _pending.TryAdd(path, item);
                return;
            }

            CountEvent();
            Engine.IncrementFilesScanned();
            if (result.Skipped || result.Error is not null)
            {
                return;
            }

            if (IsolatedScript(result, path) is { } setAside)
            {
                result = setAside;
            }

            if (!result.IsThreat && Engine.Settings.ScriptDownloads == TransferPolicy.Isolate && IsolatedDownload(result, path) is { } isolated)
            {
                result = isolated;
            }

            if (result.IsThreat)
            {
                Engine.Response.HandleFileThreat(result, this, Name);
            }
            else
            {
                Engine.Activity.Publish(new ActivityEvent
                {
                    Kind = ActivityKind.FileScan,
                    Severity = Severity.Info,
                    Title = $"Fichier analysé : {Path.GetFileName(path)}",
                    Detail = result.Trust is TrustLevel.Signed or TrustLevel.Microsoft ? $"Sain — signé par {result.Signer}" : "Sain",
                    Path = path,
                    ShieldId = Id,
                    Score = result.Score
                });
            }
        }
        catch (Exception ex)
        {
            Log.LogDebug(ex, "Analyse temps réel impossible : {Path}", path);
        }
        finally
        {
            slots.Release();
        }
    }

    /// <summary>
    /// Un fichier terminé devrait être analysé en moins d'une seconde. S'il a attendu plus de 3 secondes, le journal dit
    /// pourquoi (file d'analyses pleine, ou service à court de fils d'exécution) — au plus une ligne par minute.
    /// </summary>
    private void ReportIfLate(string path, Pending item)
    {
        var now = DateTime.UtcNow;
        double late = (now - item.LastEventUtc).TotalSeconds;
        if (late < 3 || now - _lastLateLogUtc < TimeSpan.FromMinutes(1))
        {
            return;
        }

        _lastLateLogUtc = now;
        double gap = _maxPumpGapSeconds;
        _maxPumpGapSeconds = 0;
        Log.LogInformation(
            "Analyse temps réel en retard de {Late:0.0} s : {File} — {Waiting} analyse(s) en attente, {Pending} fichier(s) en file, " +
            "minuterie en retard de {Gap:0.0} s au plus, {Threads} fil(s) et {Queued} tâche(s) en attente dans le service",
            late, Path.GetFileName(path), Volatile.Read(ref _waitingScans), _pending.Count, gap, ThreadPool.ThreadCount,
            ThreadPool.PendingWorkItemCount);
    }

    /// <summary>Délai au bout duquel un fichier de Windows est jugé tel quel, même si Windows semble encore l'installer.</summary>
    private static readonly TimeSpan InstallPatience = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Fichier jugé trop tôt, ou null : programme encore en cours d'écriture (la signature qu'il annonce n'est pas encore là), ou
    /// fichier que Windows vient d'installer et dont il n'a pas encore enregistré la signature (labo du 18/12, pendant une mise à
    /// jour : l'outil MRT.exe et une bibliothèque de PowerShell pris pour des virus).
    /// </summary>
    internal static string? IsTooEarly(string path, ScanResult result, bool locked, DateTime firstSeenUtc, DateTime now)
    {
        if (now - firstSeenUtc > InstallPatience || result.Trust is TrustLevel.Signed or TrustLevel.Microsoft || (result.Kind & FileKind.PE) == 0)
        {
            return null;
        }

        // Fichier fermé : seulement dans le dossier de Windows (un programme ordinaire n'y écrit pas). Ailleurs, seul un fichier encore
        // ouvert en écriture attend : Windows refuse de toute façon de le charger tant qu'il l'est.
        bool justWritten = locked;
        try
        {
            justWritten |= UnfinishedFile.IsInWindows(path) && now - File.GetLastWriteTimeUtc(path) < TimeSpan.FromSeconds(30) && now - firstSeenUtc < TimeSpan.FromMinutes(2);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // date illisible : seul le verrou compte
        }

        if (justWritten && UnfinishedFile.AwaitsSignature(path))
        {
            return "encore en cours d'écriture";
        }

        return result.Trust == TrustLevel.Unsigned && UnfinishedFile.IsInstalledByWindows(path) ? "installé par Windows, signature pas encore enregistrée" : null;
    }

    /// <summary>
    /// Score à partir duquel un script venu d'Internet est mis de côté dès son arrivée, dont <see cref="ScriptContent"/> au moins pour
    /// son seul contenu : une bibliothèque web honnête atteint 45 par ses textes encodés, et 65 une fois téléchargée.
    /// </summary>
    internal const int ScriptIsolation = 65;
    internal const int ScriptContent = 50;

    internal static bool DeservesIsolation(ScanResult scan, string path) =>
        scan.Verdict == Verdict.Suspicious && scan.Score >= ScriptIsolation && LaunchableScripts.Contains(Path.GetExtension(path)) &&
        scan.Findings.Where(f => !DecisionCenter.IsContext(f)).Sum(f => f.Score) >= ScriptContent;

    private static readonly HashSet<string> LaunchableScripts = new(StringComparer.OrdinalIgnoreCase)
    {
        ".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".hta", ".bat", ".cmd", ".ps1", ".lnk"
    };

    /// <summary>
    /// Script ou raccourci venu d'Internet, très suspect sans être prouvé malveillant : un double-clic suffit à le lancer, et son
    /// contenu disparaît aussitôt. Il est mis de côté (restaurable d'un clic) au lieu d'être seulement signalé.
    /// </summary>
    private ScanResult? IsolatedScript(ScanResult scan, string path)
    {
        if (!DeservesIsolation(scan, path) || Engine.Settings.ResponseMode != ResponseMode.Automatic || ScanEngine.GetLocationTrust(path) != ScanEngine.LocationTrust.None ||
            !Engine.ProcessShield.FromInternet(path, DateTime.UtcNow))
        {
            return null;
        }

        var isolated = new ScanResult
        {
            Path = scan.Path, Size = scan.Size, Sha256 = scan.Sha256, Kind = scan.Kind, Trust = scan.Trust, Signer = scan.Signer, Score = scan.Score,
            RawScore = scan.RawScore, Verdict = Verdict.Malicious, ThreatName = scan.ThreatName, Category = scan.Category
        };
        isolated.Findings.AddRange(scan.Findings);
        isolated.Findings.Add(new ThreatFinding("POLICY.SCRIPT", scan.ThreatName ?? "Rempart:Script/Suspicious", scan.Category, 0,
            "Script venu d'Internet et très suspect : mis de côté avant d'être ouvert. Vous pouvez le restaurer depuis la quarantaine."));
        return isolated;
    }

    /// <summary>Réglage « Isoler » : programme ou script non signé déposé par un script → quarantaine (restaurable d'un clic).</summary>
    private ScanResult? IsolatedDownload(ScanResult scan, string path)
    {
        if (!ToolAbuse.IsExecutableName(path) && (scan.Kind & FileKind.PE) == 0 || scan.SkipReason is not null ||
            !Engine.ProcessShield.IsRecentDownload(path, out string by) ||
            Engine.Trust.Verify(path).Level is TrustLevel.Microsoft or TrustLevel.Signed)
        {
            return null;
        }

        var isolated = new ScanResult
        {
            Path = scan.Path, Size = scan.Size, Sha256 = scan.Sha256, Kind = scan.Kind, Score = 80, Verdict = Verdict.Malicious,
            ThreatName = "Rempart:Policy/ScriptDownload", Category = ThreatCategory.Downloader
        };
        isolated.Findings.Add(new ThreatFinding("POLICY.DOWNLOAD", "Rempart:Policy/ScriptDownload", ThreatCategory.Downloader, 80,
            $"Programme non signé téléchargé par {by} : isolé selon votre réglage « Téléchargements par script »."));
        return isolated;
    }

    private static bool IsLockedForWriting(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            return false;
        }
        catch (IOException)
        {
            return true;
        }
        catch
        {
            return false;
        }
    }
}
