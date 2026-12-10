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
    }

    private static readonly HashSet<string> InProgressExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".crdownload", ".part", ".partial", ".download", ".opdownload", ".tmp", ".!ut", ".bc!", ".filepart"
    };

    private readonly ConcurrentDictionary<string, Pending> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTime> _overflowLogged = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTime> _rescanning = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _slots = new(Math.Max(2, Environment.ProcessorCount / 2));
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

    protected override void OnStart()
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        _noisePrefixes = new[]
        {
            Path.Combine(windows, "Prefetch"),
            Path.Combine(windows, "Logs"), Path.Combine(windows, "System32", "LogFiles"), Path.Combine(windows, "System32", "winevt"),
            Path.Combine(windows, "System32", "sru"), Path.Combine(windows, "ServiceProfiles"), Path.Combine(windows, "assembly", "NativeImages_"),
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

        _pump = new Timer(_ => Pump(), null, 300, 300);
        _drivePoll = new Timer(_ => PollDrives(), null, 5000, 5000);
        SetStatus(ShieldStatus.Active, $"Actif — {_watchers.Count} lecteur(s) surveillé(s)");
    }

    protected override void OnStop()
    {
        _pump?.Dispose();
        _drivePoll?.Dispose();
        foreach (var watcher in _watchers.Values)
        {
            watcher.EnableRaisingEvents = false;
            watcher.Dispose();
        }

        _watchers.Clear();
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
            watcher.Created += (_, e) => OnFileEvent(e.FullPath);
            watcher.Changed += (_, e) =>
            {
                Engine.RansomwareShield.NoteWrite(e.FullPath);
                OnFileEvent(e.FullPath);
            };
            watcher.Renamed += (_, e) =>
            {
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
        }
        catch
        {
            // ignoré
        }
    }

    private void OnWatcherError(string root, Exception ex)
    {
        // Un débordement n'est pas une panne (les fichiers récents sont réexaminés) : signalé une fois par quart d'heure,
        // au lieu d'une ligne d'avertissement toutes les quelques secondes pendant une rafale d'écritures.
        var now = DateTime.UtcNow;
        if (!_overflowLogged.TryGetValue(root, out var last) || now - last >= TimeSpan.FromMinutes(15))
        {
            _overflowLogged[root] = now;
            Log.LogWarning(ex, "Débordement / erreur de surveillance sur {Root} : redémarrage du surveillant et réexamen des fichiers récents", root);
        }
        else
        {
            Log.LogDebug(ex, "Débordement de surveillance sur {Root} : redémarrage du surveillant", root);
        }

        if (_watchers.TryRemove(root, out var watcher))
        {
            watcher.Dispose();
        }

        var drive = DriveInfo.GetDrives().FirstOrDefault(d => d.RootDirectory.FullName.Equals(root, StringComparison.OrdinalIgnoreCase));
        if (drive is not null)
        {
            TryWatchDrive(drive, isStartup: true);
        }

        // Des événements ont pu être perdus pendant le débordement : réexamen des fichiers récents des zones à risque
        // (un seul à la fois par lecteur : la fenêtre de 3 minutes couvre les débordements rapprochés).
        if (!_rescanning.TryGetValue(root, out var started) || now - started >= TimeSpan.FromSeconds(30))
        {
            _rescanning[root] = now;
            Task.Run(() => RescanRecent(root, TimeSpan.FromMinutes(3)));
        }
    }

    private void RescanRecent(string root, TimeSpan window)
    {
        var since = DateTime.UtcNow - window;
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
                    if (file.LastWriteTimeUtc >= since && !IsNoise(file.FullName) && IsCandidate(file.FullName))
                    {
                        Enqueue(file.FullName);
                        if (++queued > 2000)
                        {
                            return;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Log.LogDebug(ex, "Réexamen impossible : {Dir}", dir);
            }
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
    public void Enqueue(string path)
    {
        var now = DateTime.UtcNow;
        _pending.AddOrUpdate(path,
            _ => new Pending { LastEventUtc = now, FirstSeenUtc = now },
            (_, p) =>
            {
                p.LastEventUtc = now;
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
            foreach (var (path, pending) in _pending)
            {
                // Attendre une période de calme (fichier terminé), sauf s'il est modifié en continu depuis longtemps.
                bool quiet = (now - pending.LastEventUtc).TotalMilliseconds >= 600;
                bool overdue = (now - pending.FirstSeenUtc).TotalSeconds >= 20;
                if (!quiet && !overdue)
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
        await _slots.WaitAsync().ConfigureAwait(false);
        try
        {
            if (!File.Exists(path))
            {
                return;
            }

            var fi = new FileInfo(path);
            if ((fi.Attributes & FileAttributes.Directory) != 0)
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

            CountEvent();
            Engine.IncrementFilesScanned();
            if (result.Skipped || result.Error is not null)
            {
                return;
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
            _slots.Release();
        }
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
