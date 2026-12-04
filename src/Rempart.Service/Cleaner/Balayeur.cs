using System.Diagnostics;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Agents;

namespace Rempart.Service.Cleaner;

internal sealed class JunkScanJob
{
    public int MinAgeHours { get; set; } = 24;
}

internal sealed class JunkCleanJob
{
    public List<string> Categories { get; set; } = new();
    public int MinAgeHours { get; set; } = 24;
}

/// <summary>
/// BALAYEUR : mesure puis vide les fichiers temporaires, caches et restes de mises à jour. Il ne touche qu'à des
/// FICHIERS (jamais à un dossier de structure), assez anciens, jamais à travers un lien, et repasse chacun devant Cerbère.
/// Un fichier verrouillé est simplement laissé en place.
/// </summary>
internal static class Balayeur
{
    private sealed record Zone(string Root, string? Pattern = null, bool Recursive = true, int? MinAgeHours = null, string[]? Extensions = null);

    private sealed record Category(string Id, string Name, string Description, string Glyph, bool Recommended, Func<IEnumerable<Zone>> Zones,
        Func<string?>? Unavailable = null, string? Note = null, bool NoAgeFilter = false);

    private static readonly string Windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

    private static readonly Category[] Categories =
    {
        new("temp", "Fichiers temporaires", "Ce que les programmes et Windows laissent dans les dossiers Temp.", "", true, TempZones),
        new("wu", "Restes de Windows Update", "Mises à jour déjà installées, téléchargées puis oubliées.", "", true,
            () => new[] { new Zone(Path.Combine(Windows, "SoftwareDistribution", "Download")) },
            () => ServiceRunning("TrustedInstaller") ? "Une mise à jour s'installe en ce moment : réessayez plus tard." : null,
            "Windows Update est mis en pause quelques secondes pendant le ménage, puis relancé."),
        new("do", "Cache d'optimisation de livraison", "Morceaux de mises à jour partagés avec d'autres PC.", "", true,
            () => new[] { new Zone(Path.Combine(Windows, @"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache")) }),
        new("dumps", "Vidages mémoire", "Fichiers créés lors des plantages (écrans bleus, programmes).", "", true, DumpZones),
        new("wer", "Rapports d'erreurs Windows", "Rapports de plantage en attente ou déjà envoyés.", "", true, WerZones),
        new("thumbs", "Miniatures de l'Explorateur", "Aperçus d'images : Windows les recrée tout seul.", "", true, ThumbZones,
            Note: "Les aperçus se recréent à la prochaine ouverture des dossiers."),
        new("browsers", "Caches des navigateurs", "Pages et images déjà téléchargées par Chrome, Edge, Firefox, Brave.", "", true, BrowserZones,
            () => BrowserRunning() is { } b ? $"{b} est ouvert : fermez-le pour vider son cache." : null,
            "Vos mots de passe, favoris et sessions ne sont jamais touchés."),
        new("logs", "Anciens journaux", "Journaux de Windows et des programmes de plus de 30 jours.", "", false, LogZones,
            Note: "Utile pour un dépannage : seuls les journaux de plus d'un mois sont proposés."),
        new("recycle", "Corbeille", "Fichiers que vous avez déjà mis à la corbeille.", "", false, RecycleZones,
            Note: "Définitif : vérifiez qu'elle ne contient rien d'important.", NoAgeFilter: true)
    };

    // ------------------------------------------------------------------ Zones

    private static IEnumerable<Zone> TempZones()
    {
        yield return new Zone(Path.Combine(Windows, "Temp"));
        yield return new Zone(Path.Combine(Windows, @"System32\config\systemprofile\AppData\Local\Temp"));
        foreach (var p in UserProfiles.GetAll())
        {
            yield return new Zone(p.Temp);
        }
    }

    private static IEnumerable<Zone> DumpZones()
    {
        yield return new Zone(Path.Combine(Windows, "Minidump"));
        yield return new Zone(Path.Combine(Windows, "LiveKernelReports"), "*.dmp");
        yield return new Zone(Windows, "MEMORY.DMP", Recursive: false);
        foreach (var p in UserProfiles.GetAll())
        {
            yield return new Zone(Path.Combine(p.LocalAppData, "CrashDumps"), "*.dmp");
        }
    }

    private static IEnumerable<Zone> WerZones()
    {
        string common = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        yield return new Zone(Path.Combine(common, @"Microsoft\Windows\WER\ReportArchive"));
        yield return new Zone(Path.Combine(common, @"Microsoft\Windows\WER\ReportQueue"));
        yield return new Zone(Path.Combine(common, @"Microsoft\Windows\WER\Temp"));
        foreach (var p in UserProfiles.GetAll())
        {
            yield return new Zone(Path.Combine(p.LocalAppData, @"Microsoft\Windows\WER\ReportArchive"));
            yield return new Zone(Path.Combine(p.LocalAppData, @"Microsoft\Windows\WER\ReportQueue"));
        }
    }

    private static IEnumerable<Zone> ThumbZones()
    {
        foreach (var p in UserProfiles.GetAll())
        {
            string dir = Path.Combine(p.LocalAppData, @"Microsoft\Windows\Explorer");
            yield return new Zone(dir, "thumbcache_*.db", Recursive: false);
            yield return new Zone(dir, "iconcache_*.db", Recursive: false);
        }
    }

    private static IEnumerable<Zone> BrowserZones()
    {
        string[] chromium =
        {
            @"Google\Chrome\User Data", @"Microsoft\Edge\User Data", @"BraveSoftware\Brave-Browser\User Data", @"Vivaldi\User Data",
            @"Opera Software\Opera Stable"
        };
        string[] cacheDirs = { "Cache", "Code Cache", "GPUCache", @"Service Worker\CacheStorage", "DawnCache", "GrShaderCache", "ShaderCache" };
        foreach (var p in UserProfiles.GetAll())
        {
            foreach (string c in chromium)
            {
                string root = Path.Combine(p.LocalAppData, c);
                if (!Directory.Exists(root))
                {
                    continue;
                }

                // Chaque profil du navigateur (Default, Profile 1…) et le dossier racine (caches partagés).
                var profiles = new List<string> { root };
                try
                {
                    profiles.AddRange(Directory.EnumerateDirectories(root).Where(d =>
                    {
                        string n = Path.GetFileName(d);
                        return n == "Default" || n.StartsWith("Profile ", StringComparison.Ordinal) || n == "Guest Profile";
                    }));
                }
                catch
                {
                    // ignoré
                }

                foreach (string prof in profiles)
                {
                    foreach (string cd in cacheDirs)
                    {
                        yield return new Zone(Path.Combine(prof, cd));
                    }
                }
            }

            string ff = Path.Combine(p.LocalAppData, @"Mozilla\Firefox\Profiles");
            if (Directory.Exists(ff))
            {
                IEnumerable<string> ffProfiles;
                try
                {
                    ffProfiles = Directory.GetDirectories(ff);
                }
                catch
                {
                    ffProfiles = Array.Empty<string>();
                }

                foreach (string prof in ffProfiles)
                {
                    yield return new Zone(Path.Combine(prof, "cache2"));
                    yield return new Zone(Path.Combine(prof, "startupCache"));
                    yield return new Zone(Path.Combine(prof, "thumbnails"));
                }
            }
        }
    }

    private static readonly string[] LogExtensions = { ".log", ".etl", ".old", ".lo_", ".bak" };

    private static IEnumerable<Zone> LogZones()
    {
        yield return new Zone(Path.Combine(Windows, "Logs"), MinAgeHours: 24 * 30, Extensions: LogExtensions);
        string common = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        yield return new Zone(Path.Combine(common, @"Microsoft\Windows\WER\Temp"), MinAgeHours: 24 * 30, Extensions: LogExtensions);
        foreach (var p in UserProfiles.GetAll())
        {
            yield return new Zone(Path.Combine(p.LocalAppData, @"Microsoft\CLR_v4.0\UsageLogs"), MinAgeHours: 24 * 30, Extensions: LogExtensions);
            yield return new Zone(Path.Combine(p.LocalAppData, @"Microsoft\Windows\INetCache\IE"), MinAgeHours: 24 * 30);
        }
    }

    private static IEnumerable<Zone> RecycleZones()
    {
        foreach (var drive in DriveInfo.GetDrives())
        {
            bool ready;
            try
            {
                ready = drive.IsReady && drive.DriveType == DriveType.Fixed;
            }
            catch
            {
                ready = false;
            }

            if (ready)
            {
                yield return new Zone(Path.Combine(drive.RootDirectory.FullName, "$Recycle.Bin"));
            }
        }
    }

    // ------------------------------------------------------------------ Mesure

    public static JunkReport Scan(JunkScanJob job, IAgentReporter report, CancellationToken ct)
    {
        var r = new JunkReport();
        int i = 0;
        foreach (var c in Categories)
        {
            ct.ThrowIfCancellationRequested();
            report.Progress((double)i++ / Categories.Length, "Mesure : " + c.Name);
            var cat = new JunkCategory
            {
                Id = c.Id, Name = c.Name, Description = c.Description, Glyph = c.Glyph, Recommended = c.Recommended, Note = c.Note
            };
            string? unavailable = c.Unavailable?.Invoke();
            if (unavailable is not null)
            {
                cat.Available = false;
                cat.Note = unavailable;
            }

            foreach (var (_, size) in Files(c, job.MinAgeHours, ct))
            {
                cat.SizeBytes += size;
                cat.Files++;
            }

            r.Categories.Add(cat);
            report.Item(cat);
        }

        r.TotalBytes = r.Categories.Where(c => c.Available).Sum(c => c.SizeBytes);
        report.Progress(1, $"{Limier.Format(r.TotalBytes)} peuvent être libérés");
        return r;
    }

    // ------------------------------------------------------------------ Ménage

    public static JunkCleanResult Clean(JunkCleanJob job, IAgentReporter report, CancellationToken ct)
    {
        var r = new JunkCleanResult();
        var chosen = Categories.Where(c => job.Categories.Contains(c.Id, StringComparer.OrdinalIgnoreCase)).ToList();
        int i = 0;
        foreach (var c in chosen)
        {
            ct.ThrowIfCancellationRequested();
            report.Progress((double)i++ / Math.Max(1, chosen.Count), "Ménage : " + c.Name);
            if (c.Unavailable?.Invoke() is not null)
            {
                continue;
            }

            // Windows Update : on le met en pause le temps du ménage (recommandation de Microsoft), puis on le relance.
            bool resumeUpdate = c.Id == "wu" && PauseService("wuauserv");
            try
            {
                foreach (var (file, size) in Files(c, job.MinAgeHours, ct).ToList())
                {
                    ct.ThrowIfCancellationRequested();
                    if (TryDelete(file))
                    {
                        r.Bytes += size;
                        r.Files++;
                    }
                    else
                    {
                        r.Skipped++;
                    }
                }
            }
            finally
            {
                if (resumeUpdate)
                {
                    ResumeService("wuauserv");
                }
            }

            foreach (var zone in c.Zones().Where(z => z.Recursive && z.Pattern is null))
            {
                if (c.Id != "recycle")
                {
                    RemoveEmptyDirectories(zone.Root);
                    continue;
                }

                // Corbeille : on vide les dossiers supprimés ($R…) de chaque compte, jamais les dossiers des comptes eux-mêmes.
                string[] accounts;
                try
                {
                    accounts = Directory.GetDirectories(zone.Root);
                }
                catch
                {
                    continue;
                }

                foreach (string account in accounts)
                {
                    RemoveEmptyDirectories(account);
                }
            }
        }

        r.Summary = r.Files == 0
            ? "Rien à nettoyer : tout est déjà propre."
            : $"{Limier.Format(r.Bytes)} libérés ({r.Files} fichier(s))" + (r.Skipped > 0 ? $", {r.Skipped} en cours d'utilisation laissé(s) en place" : "");
        report.Progress(1, r.Summary);
        return r;
    }

    private static bool TryDelete(string file)
    {
        // MEMORY.DMP est à la racine de Windows : c'est la seule exception (connue et sans risque) aux zones de ménage.
        bool memoryDump = string.Equals(file, Path.Combine(Windows, "MEMORY.DMP"), StringComparison.OrdinalIgnoreCase);
        if (!memoryDump && Cerbere.CheckPath(file, junk: true) is not null)
        {
            return false;
        }

        try
        {
            var lp = Spectre.Long(file);
            var attr = File.GetAttributes(lp);
            if ((attr & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            if ((attr & (FileAttributes.ReadOnly | FileAttributes.System | FileAttributes.Hidden)) != 0)
            {
                File.SetAttributes(lp, FileAttributes.Normal);
            }

            File.Delete(lp);
            return !File.Exists(lp);
        }
        catch
        {
            return false;
        }
    }

    private static void RemoveEmptyDirectories(string root)
    {
        if (!Directory.Exists(root))
        {
            return;
        }

        List<string> dirs;
        try
        {
            dirs = Directories(root).OrderByDescending(d => d.Length).ToList();
        }
        catch
        {
            return;
        }

        foreach (string d in dirs)
        {
            try
            {
                if (!Directory.EnumerateFileSystemEntries(d).Any() && Cerbere.CheckPath(d, junk: true) is null)
                {
                    Directory.Delete(d, false);
                }
            }
            catch
            {
                // dossier en cours d'utilisation
            }
        }
    }

    private static IEnumerable<string> Directories(string root)
    {
        var stack = new Stack<string>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            string d = stack.Pop();
            string[] subs;
            try
            {
                subs = Directory.GetDirectories(d);
            }
            catch
            {
                continue;
            }

            foreach (string s in subs)
            {
                try
                {
                    if ((File.GetAttributes(s) & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }
                }
                catch
                {
                    continue;
                }

                yield return s;
                stack.Push(s);
            }
        }
    }

    /// <summary>Les fichiers d'une catégorie, assez anciens, sans jamais suivre un lien.</summary>
    private static IEnumerable<(string File, long Size)> Files(Category c, int minAgeHours, CancellationToken ct)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var zone in c.Zones())
        {
            if (!Directory.Exists(zone.Root))
            {
                continue;
            }

            int age = c.NoAgeFilter ? 0 : zone.MinAgeHours ?? minAgeHours;
            var limit = DateTime.UtcNow.AddHours(-age);
            var stack = new Stack<string>();
            stack.Push(zone.Root);
            int budget = 400_000;
            while (stack.Count > 0 && budget > 0)
            {
                ct.ThrowIfCancellationRequested();
                var dir = new DirectoryInfo(stack.Pop());
                FileSystemInfo[] entries;
                try
                {
                    entries = dir.GetFileSystemInfos();
                }
                catch
                {
                    continue;
                }

                foreach (var e in entries)
                {
                    budget--;
                    if ((e.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }

                    if (e is DirectoryInfo sub)
                    {
                        if (zone.Recursive)
                        {
                            stack.Push(sub.FullName);
                        }

                        continue;
                    }

                    if (e is not FileInfo f)
                    {
                        continue;
                    }

                    if (zone.Pattern is not null && !Matches(f.Name, zone.Pattern))
                    {
                        continue;
                    }

                    if (zone.Extensions is not null && !zone.Extensions.Contains(f.Extension, StringComparer.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    // Dans la Corbeille, les fichiers « $I… » décrivent les « $R… » : on garde la paire cohérente en prenant tout.
                    if (age > 0 && (f.LastWriteTimeUtc > limit || f.CreationTimeUtc > limit && f.LastAccessTimeUtc > limit))
                    {
                        continue;
                    }

                    if (c.Id == "recycle" && f.Name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    if (seen.Add(f.FullName))
                    {
                        long size;
                        try
                        {
                            size = f.Length;
                        }
                        catch
                        {
                            size = 0;
                        }

                        yield return (f.FullName, size);
                    }
                }
            }
        }
    }

    private static bool Matches(string name, string pattern)
    {
        if (!pattern.Contains('*'))
        {
            return name.Equals(pattern, StringComparison.OrdinalIgnoreCase);
        }

        string[] parts = pattern.Split('*');
        int at = 0;
        for (int i = 0; i < parts.Length; i++)
        {
            string part = parts[i];
            if (part.Length == 0)
            {
                continue;
            }

            int found = name.IndexOf(part, at, StringComparison.OrdinalIgnoreCase);
            if (found < 0 || i == 0 && found != 0)
            {
                return false;
            }

            at = found + part.Length;
        }

        return parts[^1].Length == 0 || name.EndsWith(parts[^1], StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Arrête un service le temps du ménage. Vrai s'il tournait et qu'il faudra le relancer.</summary>
    private static bool PauseService(string name)
    {
        try
        {
            using var sc = new System.ServiceProcess.ServiceController(name);
            if (sc.Status == System.ServiceProcess.ServiceControllerStatus.Stopped)
            {
                return false;
            }

            sc.Stop();
            sc.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
            return true;
        }
        catch
        {
            // pas les droits ou service occupé : les fichiers verrouillés seront simplement laissés en place
            return false;
        }
    }

    private static void ResumeService(string name)
    {
        try
        {
            using var sc = new System.ServiceProcess.ServiceController(name);
            if (sc.Status == System.ServiceProcess.ServiceControllerStatus.Stopped)
            {
                sc.Start();
            }
        }
        catch
        {
            // Windows Update redémarre de lui-même à la prochaine vérification
        }
    }

    private static bool ServiceRunning(string name)
    {
        try
        {
            using var sc = new System.ServiceProcess.ServiceController(name);
            return sc.Status is System.ServiceProcess.ServiceControllerStatus.Running or System.ServiceProcess.ServiceControllerStatus.StartPending;
        }
        catch
        {
            return false;
        }
    }

    private static string? BrowserRunning()
    {
        var names = new (string Process, string Display)[]
        {
            ("chrome", "Chrome"), ("msedge", "Edge"), ("firefox", "Firefox"), ("brave", "Brave"), ("vivaldi", "Vivaldi"), ("opera", "Opera")
        };
        var open = new List<string>();
        foreach (var (process, display) in names)
        {
            try
            {
                var procs = Process.GetProcessesByName(process);
                // Edge garde souvent des processus en arrière-plan (démarrage rapide) : on ne compte que ceux d'une session utilisateur.
                if (procs.Any(p => SessionOf(p) > 0))
                {
                    open.Add(display);
                }

                foreach (var p in procs)
                {
                    p.Dispose();
                }
            }
            catch
            {
                // ignoré
            }
        }

        return open.Count == 0 ? null : string.Join(", ", open);
    }

    private static int SessionOf(Process p)
    {
        try
        {
            return p.SessionId;
        }
        catch
        {
            return -1;
        }
    }
}
