using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Rempart.Core.Engine;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Core;

namespace Rempart.Service.Scanning;

/// <summary>Analyses à la demande (rapide, complète, personnalisée) multi-thread avec progression en direct.</summary>
public sealed partial class ScanJobManager
{
    private readonly ProtectionEngine _engine;
    private readonly ILogger _log;
    private readonly object _lock = new();
    private CancellationTokenSource? _cts;
    private ScanProgress? _current;
    private ScanProgress? _last;

    public event Action<ScanProgress>? Progress;

    public ScanJobManager(ProtectionEngine engine)
    {
        _engine = engine;
        _log = engine.LoggerFactory.CreateLogger<ScanJobManager>();
    }

    public ScanProgress? Current
    {
        get
        {
            lock (_lock)
            {
                return _current;
            }
        }
    }

    public ScanProgress? Last
    {
        get
        {
            lock (_lock)
            {
                return _last;
            }
        }
    }

    public string Start(ScanKind kind, List<string>? paths)
    {
        lock (_lock)
        {
            if (_current is not null)
            {
                throw new InvalidOperationException("Une analyse est déjà en cours.");
            }

            _cts = new CancellationTokenSource();
            _current = new ScanProgress
            {
                ScanId = Guid.NewGuid().ToString("N")[..12],
                Kind = kind,
                State = ScanState.Enumerating,
                StartedUtc = DateTime.UtcNow,
                Message = "Préparation de l'analyse…"
            };
        }

        var progress = _current;
        var token = _cts.Token;
        _ = Task.Run(() => Run(progress, kind, paths ?? new List<string>(), token));
        return progress.ScanId;
    }

    public void Cancel()
    {
        lock (_lock)
        {
            _cts?.Cancel();
        }
    }

    private void Run(ScanProgress progress, ScanKind kind, List<string> paths, CancellationToken ct)
    {
        var results = new List<ScanResult>();
        var resultsLock = new object();
        long scanned = 0;
        int unread = 0;
        using var reporter = new Timer(_ =>
        {
            progress.FilesScanned = Interlocked.Read(ref scanned);
            progress.ElapsedSeconds = (DateTime.UtcNow - progress.StartedUtc).TotalSeconds;
            Progress?.Invoke(Clone(progress, includeResults: false));
        }, null, 250, 250);

        try
        {
            Progress?.Invoke(Clone(progress, false));
            var targets = Enumerate(kind, paths, ct, progress);
            progress.TotalFiles = targets.Count;
            progress.State = ScanState.Running;
            progress.Message = $"{targets.Count} éléments à analyser";
            var options = _engine.CurrentScanOptions();
            var quiet = options.Quiet();
            int most = Math.Max(2, Environment.ProcessorCount / 2);
            var lanes = new ScanLanes(() => _engine.Adaptation.Plan, most);

            // Sans « tampon » : avec, chaque tâche réserverait d'avance des fichiers que les voies l'empêcheraient d'ouvrir.
            Parallel.ForEach(System.Collections.Concurrent.Partitioner.Create(targets, System.Collections.Concurrent.EnumerablePartitionerOptions.NoBuffering),
                new ParallelOptions { MaxDegreeOfParallelism = most, CancellationToken = ct },
                file =>
                {
                    using var pass = lanes.Enter(SizeOf(file), AdaptationMonitor.DiskOf(file), ct);
                    progress.CurrentPath = file;
                    bool hush = _engine.Adaptation.Plan?.Rhythm is Rempart.Core.Engine.Adapting.Rhythm.Discret or Rempart.Core.Engine.Adapting.Rhythm.Econome;
                    var result = _engine.Scanner.ScanFile(file, hush ? quiet : options, ct);
                    Interlocked.Increment(ref scanned);
                    _engine.IncrementFilesScanned();
                    if (result.Error is not null && Rempart.Core.Native.GuardedFile.Present(file))
                    {
                        Interlocked.Increment(ref unread); // pas lu n'est pas « sain » : le bilan le dit
                    }

                    if (!result.IsThreat)
                    {
                        return;
                    }

                    if (result.Verdict == Verdict.Malicious)
                    {
                        _engine.Response.HandleFileThreat(result, null, kind switch
                        {
                            ScanKind.Quick => "Analyse rapide",
                            ScanKind.Full => "Analyse complète",
                            _ => "Analyse personnalisée"
                        });
                    }

                    lock (resultsLock)
                    {
                        results.Add(result);
                        progress.ThreatsFound = results.Count;
                    }
                });

            progress.State = ScanState.Completed;
            progress.Message = results.Count == 0 ? "Aucune menace détectée" : $"{results.Count} élément(s) détecté(s)";
        }
        catch (OperationCanceledException)
        {
            progress.State = ScanState.Cancelled;
            progress.Message = "Analyse annulée";
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Échec de l'analyse");
            progress.State = ScanState.Failed;
            progress.Message = "Échec : " + ex.Message;
        }
        finally
        {
            reporter.Change(Timeout.Infinite, Timeout.Infinite);
            progress.FilesScanned = Interlocked.Read(ref scanned);
            progress.ElapsedSeconds = (DateTime.UtcNow - progress.StartedUtc).TotalSeconds;
            progress.CurrentPath = null;
            progress.Results = results.OrderByDescending(r => r.Score).ToList();
            if (progress.State == ScanState.Completed)
            {
                _engine.RecordScanCompleted(kind);
            }

            _engine.Activity.Publish(new ActivityEvent
            {
                Kind = ActivityKind.Scan,
                Severity = results.Any(r => r.Verdict == Verdict.Malicious) ? Severity.High : results.Count > 0 ? Severity.Medium : Severity.Low,
                Title = $"Analyse {KindLabel(kind)} {StateLabel(progress.State)}",
                Detail = unread == 0
                    ? $"{progress.FilesScanned} fichiers en {progress.ElapsedSeconds:F0} s — {progress.Message}"
                    : $"{progress.FilesScanned} fichiers en {progress.ElapsedSeconds:F0} s — {progress.Message}. Pas pu être lus (occupés par Windows ou protégés) : {unread}."
            });

            lock (_lock)
            {
                _last = Clone(progress, includeResults: true);
                _current = null;
                _cts?.Dispose();
                _cts = null;
            }

            Progress?.Invoke(Clone(progress, includeResults: true));
        }
    }

    private static long SizeOf(string file)
    {
        try
        {
            return new FileInfo(file).Length;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return 0; // disparu entre-temps : l'analyse le dira
        }
    }

    private static string KindLabel(ScanKind kind) => kind switch
    {
        ScanKind.Quick => "rapide",
        ScanKind.Full => "complète",
        _ => "personnalisée"
    };

    private static string StateLabel(ScanState state) => state switch
    {
        ScanState.Completed => "terminée",
        ScanState.Cancelled => "annulée",
        ScanState.Failed => "échouée",
        _ => ""
    };

    private static ScanProgress Clone(ScanProgress p, bool includeResults) => new()
    {
        ScanId = p.ScanId,
        Kind = p.Kind,
        State = p.State,
        TotalFiles = p.TotalFiles,
        FilesScanned = p.FilesScanned,
        ThreatsFound = p.ThreatsFound,
        CurrentPath = p.CurrentPath,
        StartedUtc = p.StartedUtc,
        ElapsedSeconds = p.ElapsedSeconds,
        Message = p.Message,
        Results = includeResults ? p.Results?.ToList() : null
    };

    // ------------------------------------------------------------------ Cibles

    private List<string> Enumerate(ScanKind kind, List<string> paths, CancellationToken ct, ScanProgress progress)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void AddFile(string? f)
        {
            if (!string.IsNullOrWhiteSpace(f) && File.Exists(f))
            {
                set.Add(Path.GetFullPath(f));
            }
        }

        switch (kind)
        {
            case ScanKind.Quick:
                progress.Message = "Processus en cours d'exécution…";
                foreach (var p in _engine.Processes.All)
                {
                    AddFile(p.ImagePath);
                }

                progress.Message = "Programmes au démarrage…";
                foreach (var f in StartupEntries())
                {
                    AddFile(f);
                }

                progress.Message = "Tâches planifiées et services…";
                foreach (var f in ScheduledTaskCommands().Concat(ServiceImages()))
                {
                    AddFile(f);
                }

                progress.Message = "Dossiers à risque…";
                foreach (var profile in UserProfiles.GetAll())
                {
                    AddDirectory(set, profile.Downloads, 4, interestingOnly: false, ct);
                    AddDirectory(set, profile.Desktop, 3, interestingOnly: true, ct);
                    AddDirectory(set, profile.Temp, 3, interestingOnly: true, ct);
                    AddDirectory(set, profile.Startup, 2, interestingOnly: false, ct);
                    AddDirectory(set, profile.RoamingAppData, 2, interestingOnly: true, ct);
                    AddDirectory(set, profile.LocalAppData, 1, interestingOnly: true, ct);
                }

                AddDirectory(set, @"C:\Users\Public", 4, true, ct);
                AddDirectory(set, Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), 2, true, ct);
                AddDirectory(set, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp"), 3, true, ct);
                AddDirectory(set, Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), 1, false, ct);
                break;

            case ScanKind.Full:
                foreach (var drive in DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed))
                {
                    progress.Message = $"Inventaire du disque {drive.Name}…";
                    AddDirectory(set, drive.RootDirectory.FullName, int.MaxValue, interestingOnly: true, ct);
                }

                break;

            default:
                foreach (string raw in paths)
                {
                    string path = Wildcard.NormalizePath(raw);
                    if (File.Exists(path))
                    {
                        AddFile(path);
                    }
                    else if (Directory.Exists(path))
                    {
                        progress.Message = $"Inventaire de {path}…";
                        AddDirectory(set, path, int.MaxValue, interestingOnly: false, ct);
                    }
                }

                break;
        }

        return set.Where(f => !_engine.Exclusions.IsPathExcluded(f)).ToList();
    }

    private static readonly string[] FullScanSkip =
    {
        @"\windows\winsxs\", @"\system volume information\", @"\windows\softwaredistribution\download\", @"\$windows.~bt\",
        @"\windows\servicing\lcu\", @"\programdata\rempart\"
    };

    private static void AddDirectory(HashSet<string> set, string? root, int depth, bool interestingOnly, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(root) || !Directory.Exists(root))
        {
            return;
        }

        var options = new EnumerationOptions
        {
            RecurseSubdirectories = depth > 0,
            MaxRecursionDepth = depth == int.MaxValue ? int.MaxValue : depth,
            IgnoreInaccessible = true,
            AttributesToSkip = FileAttributes.ReparsePoint | (FileAttributes)0x00400000 | (FileAttributes)0x00040000,
            ReturnSpecialDirectories = false
        };

        try
        {
            foreach (string file in Directory.EnumerateFiles(root, "*", options))
            {
                ct.ThrowIfCancellationRequested();
                string lower = file.ToLowerInvariant();
                bool skip = false;
                foreach (string s in FullScanSkip)
                {
                    if (lower.Contains(s))
                    {
                        skip = true;
                        break;
                    }
                }

                if (skip)
                {
                    continue;
                }

                if (!interestingOnly || FileTypeDetector.IsInteresting(file))
                {
                    set.Add(file);
                }
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            // Dossier inaccessible
        }
    }

    [GeneratedRegex(@"^\s*""?([a-zA-Z]:\\[^""]+?\.(exe|dll|bat|cmd|ps1|vbs|js|scr|com))""?", RegexOptions.IgnoreCase)]
    private static partial Regex CommandPath();

    private static string? ExtractPath(string? command)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return null;
        }

        string expanded = Environment.ExpandEnvironmentVariables(command.Trim());
        var match = CommandPath().Match(expanded);
        return match.Success ? match.Groups[1].Value : null;
    }

    private static IEnumerable<string> StartupEntries()
    {
        var results = new List<string>();
        string[] runKeys =
        {
            @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
        };

        void ReadKey(RegistryKey? hive, string sub)
        {
            try
            {
                using var key = hive?.OpenSubKey(sub);
                if (key is null)
                {
                    return;
                }

                foreach (string name in key.GetValueNames())
                {
                    if (ExtractPath(key.GetValue(name) as string) is string p)
                    {
                        results.Add(p);
                    }
                }
            }
            catch
            {
                // ignoré
            }
        }

        foreach (string sub in runKeys)
        {
            ReadKey(Registry.LocalMachine, sub);
            ReadKey(Registry.CurrentUser, sub);
        }

        try
        {
            foreach (string sid in Registry.Users.GetSubKeyNames().Where(s => Rempart.Core.Util.UserProfiles.IsPerson(s) && !s.EndsWith("_Classes")))
            {
                foreach (string sub in runKeys)
                {
                    ReadKey(Registry.Users, sid + "\\" + sub);
                }
            }
        }
        catch
        {
            // ignoré
        }

        try
        {
            using var winlogon = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon");
            foreach (string value in new[] { "Shell", "Userinit" })
            {
                foreach (string part in (winlogon?.GetValue(value) as string ?? "").Split(','))
                {
                    if (ExtractPath(part) is string p)
                    {
                        results.Add(p);
                    }
                }
            }
        }
        catch
        {
            // ignoré
        }

        foreach (string dir in UserProfiles.GetAll().Select(p => p.Startup)
                     .Append(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)))
        {
            try
            {
                if (Directory.Exists(dir))
                {
                    results.AddRange(Directory.EnumerateFiles(dir));
                }
            }
            catch
            {
                // ignoré
            }
        }

        return results;
    }

    [GeneratedRegex(@"<Command>([^<]+)</Command>", RegexOptions.IgnoreCase)]
    private static partial Regex TaskCommand();

    private static IEnumerable<string> ScheduledTaskCommands()
    {
        var results = new List<string>();
        string tasks = Path.Combine(Environment.SystemDirectory, "Tasks");
        try
        {
            foreach (string file in Directory.EnumerateFiles(tasks, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true }))
            {
                try
                {
                    var match = TaskCommand().Match(File.ReadAllText(file));
                    if (match.Success && ExtractPath(System.Net.WebUtility.HtmlDecode(match.Groups[1].Value)) is string p)
                    {
                        results.Add(p);
                    }
                }
                catch
                {
                    // ignoré
                }
            }
        }
        catch
        {
            // Nécessite les droits administrateur
        }

        return results;
    }

    private static IEnumerable<string> ServiceImages()
    {
        var results = new List<string>();
        try
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (services is null)
            {
                return results;
            }

            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            foreach (string name in services.GetSubKeyNames())
            {
                try
                {
                    using var svc = services.OpenSubKey(name);
                    string? image = svc?.GetValue("ImagePath") as string;
                    if (string.IsNullOrEmpty(image))
                    {
                        continue;
                    }

                    image = image.Replace(@"\SystemRoot\", windows + "\\", StringComparison.OrdinalIgnoreCase)
                                 .Replace(@"\??\", "", StringComparison.Ordinal);
                    if (image.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase))
                    {
                        image = Path.Combine(windows, image);
                    }

                    if (ExtractPath(image) is string p && !p.StartsWith(windows, StringComparison.OrdinalIgnoreCase))
                    {
                        results.Add(p); // services tiers (ceux de Windows sont protégés par le système)
                    }
                }
                catch
                {
                    // ignoré
                }
            }
        }
        catch
        {
            // ignoré
        }

        return results;
    }
}
