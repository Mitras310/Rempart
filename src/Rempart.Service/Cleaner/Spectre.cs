using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Agents;

namespace Rempart.Service.Cleaner;

/// <summary>
/// SPECTRE : le chasseur de fantômes. Il voit ce que l'Explorateur ne voit pas — noms interdits par Windows (CON, NUL…),
/// noms terminés par un point ou une espace, chemins trop longs, liens, fichiers verrouillés et par qui — et il trouve les
/// restes d'applications déjà désinstallées (entrées, démarrages, tâches, services et raccourcis orphelins).
/// </summary>
internal static class Spectre
{
    private static readonly Regex Reserved = new(@"^(CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³])(\..*)?$", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static string Long(string path) => path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path : @"\\?\" + path;

    /// <summary>Particularités d'un nom qui empêchent l'Explorateur de le supprimer.</summary>
    public static IEnumerable<string> NameProblems(string path)
    {
        string name = Path.GetFileName(path.TrimEnd('\\'));
        if (Reserved.IsMatch(name))
        {
            yield return $"Nom interdit par Windows (« {name} »)";
        }

        if (name.EndsWith('.') || name.EndsWith(' '))
        {
            yield return "Nom terminé par un point ou une espace";
        }

        if (path.Length >= 260)
        {
            yield return $"Chemin trop long ({path.Length} caractères)";
        }
    }

    /// <summary>Fantômes dans un dossier (examen limité pour rester rapide).</summary>
    public static List<string> Ghosts(string path, int budget = 4000)
    {
        var found = new HashSet<string>(NameProblems(path));
        try
        {
            var attr = File.GetAttributes(Long(path));
            if ((attr & FileAttributes.ReparsePoint) != 0)
            {
                found.Add("Lien (seul le lien sera retiré, jamais sa cible)");
            }

            if ((attr & (FileAttributes.ReadOnly | FileAttributes.System)) != 0)
            {
                found.Add("Lecture seule ou fichier système");
            }

            if ((attr & FileAttributes.Directory) != 0 && (attr & FileAttributes.ReparsePoint) == 0)
            {
                int n = 0;
                foreach (string e in Directory.EnumerateFileSystemEntries(Long(path), "*", new EnumerationOptions
                         {
                             IgnoreInaccessible = true, RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint
                         }))
                {
                    if (++n > budget)
                    {
                        break;
                    }

                    foreach (string p in NameProblems(e.StartsWith(@"\\?\") ? e[4..] : e))
                    {
                        found.Add(p.StartsWith("Chemin trop long") ? "Chemins trop longs à l'intérieur" : p + " à l'intérieur");
                    }
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            found.Add("Accès refusé (propriétaire : système ou TrustedInstaller)");
        }
        catch
        {
            // disparu
        }

        return found.ToList();
    }

    // ------------------------------------------------------------------ Inspection d'un fichier récalcitrant

    public static ForceInspection Inspect(string path)
    {
        var r = new ForceInspection { Path = path, Guard = Cerbere.CheckPath(path) };
        string lp = Long(path);
        r.IsDirectory = Directory.Exists(lp);
        r.Exists = r.IsDirectory || File.Exists(lp);
        if (!r.Exists)
        {
            r.Problems.Add("Introuvable : il a peut-être déjà disparu.");
            return r;
        }

        r.Problems.AddRange(Ghosts(path));
        var (bytes, files) = Measure(path);
        r.SizeBytes = bytes;
        r.Files = files;
        try
        {
            FileSystemSecurity sec = r.IsDirectory ? new DirectoryInfo(lp).GetAccessControl() : new FileInfo(lp).GetAccessControl();
            r.Owner = sec.GetOwner(typeof(NTAccount))?.Value;
        }
        catch
        {
            r.Owner = null;
        }

        if (r.Owner is not null && (r.Owner.Contains("TrustedInstaller", StringComparison.OrdinalIgnoreCase) || r.Owner.Contains("SYSTEM", StringComparison.OrdinalIgnoreCase)))
        {
            r.Problems.Add($"Appartient à « {r.Owner} » : l'Explorateur refuse");
        }

        var lockFiles = r.IsDirectory ? SafeFiles(path).Take(300).ToList() : new List<string> { path };
        foreach (var (pid, name) in Lockers(lockFiles))
        {
            r.LockedBy.Add($"{name} (PID {pid})");
        }

        if (r.LockedBy.Count > 0)
        {
            r.Problems.Add("Ouvert par un programme : " + string.Join(", ", r.LockedBy.Take(4)));
        }

        r.Plan.Add("Retirer les attributs lecture seule / système / caché");
        r.Plan.Add("Passer par les chemins étendus de Windows (\\\\?\\) : noms interdits et chemins trop longs deviennent supprimables");
        if (r.Owner is not null && !r.Owner.Contains("Administrat", StringComparison.OrdinalIgnoreCase))
        {
            r.Plan.Add("Prendre possession et s'accorder le contrôle total");
        }

        if (r.LockedBy.Count > 0)
        {
            r.Plan.Add("Fermer le programme qui le bloque (si vous l'autorisez), sinon suppression au prochain redémarrage");
        }

        r.Plan.Add("En dernier recours : suppression programmée au démarrage de Windows, avant tout programme");
        return r;
    }

    public static (long Bytes, int Files) Measure(string path, int limit = 300_000)
    {
        string lp = Long(path);
        try
        {
            if (File.Exists(lp))
            {
                return (new FileInfo(lp).Length, 1);
            }

            long bytes = 0;
            int files = 0;
            foreach (var fi in new DirectoryInfo(lp).EnumerateFiles("*", new EnumerationOptions
                     {
                         IgnoreInaccessible = true, RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint
                     }))
            {
                bytes += fi.Length;
                if (++files >= limit)
                {
                    break;
                }
            }

            return (bytes, files);
        }
        catch
        {
            return (0, 0);
        }
    }

    public static IEnumerable<string> SafeFiles(string dir)
    {
        try
        {
            return Directory.EnumerateFiles(Long(dir), "*", new EnumerationOptions
            {
                IgnoreInaccessible = true, RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint
            }).Select(f => f.StartsWith(@"\\?\") ? f[4..] : f);
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    // ------------------------------------------------------------------ Qui verrouille ? (Restart Manager)

    public static List<(int Pid, string Name)> Lockers(IReadOnlyList<string> files)
    {
        var result = new List<(int, string)>();
        if (files.Count == 0)
        {
            return result;
        }

        var key = new StringBuilder(64);
        if (RmStartSession(out uint session, 0, key) != 0)
        {
            return result;
        }

        try
        {
            if (RmRegisterResources(session, (uint)files.Count, files.ToArray(), 0, IntPtr.Zero, 0, null) != 0)
            {
                return result;
            }

            uint needed = 0, count = 0, reasons = 0;
            int err = RmGetList(session, out needed, ref count, null, ref reasons);
            if (err == 234 /* ERROR_MORE_DATA */ && needed > 0)
            {
                var infos = new RM_PROCESS_INFO[needed];
                count = needed;
                if (RmGetList(session, out needed, ref count, infos, ref reasons) == 0)
                {
                    for (int i = 0; i < count; i++)
                    {
                        result.Add((infos[i].Process.dwProcessId, string.IsNullOrWhiteSpace(infos[i].strAppName) ? $"PID {infos[i].Process.dwProcessId}" : infos[i].strAppName));
                    }
                }
            }
        }
        catch
        {
            // Restart Manager indisponible
        }
        finally
        {
            RmEndSession(session);
        }

        return result;
    }

    private static readonly HashSet<string> NeverClose = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "svchost", "explorer", "dwm", "fontdrvhost", "MsMpEng", "Rempart",
        "Rempart.Service", "audiodg", "spoolsv", "SearchIndexer", "sihost", "ctfmon", "RuntimeBroker", "StartMenuExperienceHost", "ShellExperienceHost"
    };

    /// <summary>Ferme les programmes qui verrouillent (jamais un processus de Windows ni Rempart).</summary>
    public static List<string> CloseLockers(IReadOnlyList<string> files)
    {
        var closed = new List<string>();
        foreach (var (pid, name) in Lockers(files))
        {
            try
            {
                using var p = Process.GetProcessById(pid);
                if (pid <= 4 || NeverClose.Contains(p.ProcessName) || p.ProcessName.StartsWith("Rempart", StringComparison.OrdinalIgnoreCase) ||
                    AgentSupervisor.IsAgent(pid))
                {
                    continue;
                }

                p.Kill(entireProcessTree: false);
                p.WaitForExit(5000);
                closed.Add(name);
            }
            catch
            {
                // déjà fermé ou refusé
            }
        }

        return closed;
    }

    // ------------------------------------------------------------------ Fantômes du système

    private static readonly string[] RunKeys =
    {
        @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
    };

    /// <summary>Restes d'applications déjà désinstallées, partout dans le PC.</summary>
    public static CleanerAnalysis Phantoms(List<InstalledApp> apps, IAgentReporter report, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var a = new CleanerAnalysis { Title = "Fantômes du système" };

        report.Progress(0.05, "Entrées de désinstallation orphelines");
        foreach (var app in apps.Where(x => x.Orphan && !x.Protected && x.Source == AppSource.Bureau))
        {
            a.Items.Add(new LeftoverItem
            {
                Kind = LeftoverKind.Desinstallation, Path = app.RegistryKey, Display = app.Name,
                Detail = app.OrphanReason ?? "Programme de désinstallation absent", Confidence = Confidence.Certain,
                Reason = "Application déjà supprimée : son entrée encombre la liste des programmes.", Agent = "Inspection",
                Guard = Cerbere.CheckRegistry(app.RegistryKey)
            });
        }

        report.Progress(0.2, "Démarrages automatiques orphelins");
        foreach (var (root, label) in Hives())
        {
            foreach (string keyPath in RunKeys)
            {
                try
                {
                    using var key = root.OpenSubKey(keyPath);
                    foreach (string name in key?.GetValueNames() ?? Array.Empty<string>())
                    {
                        string? data = key!.GetValue(name)?.ToString();
                        if (string.IsNullOrWhiteSpace(data))
                        {
                            continue;
                        }

                        string exe = Cerbere.ExtractExe(data);
                        if (exe.Length > 3 && exe[1] == ':' && !File.Exists(exe) && !exe.Contains("%"))
                        {
                            a.Items.Add(new LeftoverItem
                            {
                                Kind = LeftoverKind.Demarrage, Path = $"{label}\\{keyPath}", ValueName = name, Display = name,
                                Detail = data, Confidence = Confidence.Certain, Reason = "Lance un programme qui n'existe plus.", Agent = "Inspection"
                            });
                        }
                    }
                }
                catch
                {
                    // inaccessible
                }
            }
        }

        report.Progress(0.4, "Tâches planifiées orphelines");
        string tasks = Path.Combine(Environment.SystemDirectory, "Tasks");
        foreach (string file in SafeFiles(tasks).Take(4000))
        {
            ct.ThrowIfCancellationRequested();
            string name = file[tasks.Length..];
            if (name.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            try
            {
                string xml = File.ReadAllText(file);
                var m = Regex.Match(xml, @"<Command>\s*""?([^<""]+)""?\s*</Command>", RegexOptions.IgnoreCase);
                if (!m.Success)
                {
                    continue;
                }

                string exe = Environment.ExpandEnvironmentVariables(m.Groups[1].Value.Trim());
                if (exe.Length > 3 && exe[1] == ':' && !File.Exists(exe))
                {
                    a.Items.Add(new LeftoverItem
                    {
                        Kind = LeftoverKind.Tache, Path = name, Display = Path.GetFileName(name), Detail = "Lance " + exe,
                        Confidence = Confidence.Certain, Reason = "Tâche d'une application disparue.", Agent = "Inspection"
                    });
                }
            }
            catch
            {
                // illisible
            }
        }

        report.Progress(0.55, "Services orphelins");
        try
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            foreach (string name in services?.GetSubKeyNames() ?? Array.Empty<string>())
            {
                using var svc = services!.OpenSubKey(name);
                string? image = svc?.GetValue("ImagePath")?.ToString();
                if (string.IsNullOrWhiteSpace(image) || Convert.ToInt32(svc!.GetValue("Type") ?? 0) is not (0x10 or 0x20))
                {
                    continue;
                }

                string exe = Cerbere.ExtractExe(image);
                if (exe.Length > 3 && exe[1] == ':' && !File.Exists(exe) && Cerbere.CheckService(name, image) is null)
                {
                    a.Items.Add(new LeftoverItem
                    {
                        Kind = LeftoverKind.Service, Path = name, Display = svc.GetValue("DisplayName")?.ToString() ?? name, Detail = image,
                        Confidence = Confidence.Probable, Reason = "Service dont le programme a disparu.", Agent = "Inspection"
                    });
                }
            }
        }
        catch
        {
            // inaccessible
        }

        report.Progress(0.7, "Raccourcis morts");
        foreach (string dir in ShortcutFolders())
        {
            foreach (string lnk in SafeFiles(dir).Where(f => f.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase)).Take(3000))
            {
                string? target = LinkTarget(lnk);
                if (target is not null && target.Length > 3 && target[1] == ':' && !File.Exists(target) && !Directory.Exists(target) &&
                    Path.GetPathRoot(target) is { } root && Directory.Exists(root))
                {
                    a.Items.Add(new LeftoverItem
                    {
                        Kind = LeftoverKind.Raccourci, Path = lnk, Display = Path.GetFileNameWithoutExtension(lnk), Detail = "Pointe vers " + target,
                        Confidence = Confidence.Certain, Reason = "Raccourci vers un programme qui n'existe plus.", Agent = "Inspection",
                        Guard = Cerbere.CheckPath(lnk)
                    });
                }
            }
        }

        report.Progress(0.85, "Dossiers vides abandonnés");
        var roots = new List<string>
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
        };
        foreach (var p in UserProfiles.GetAll())
        {
            roots.Add(p.LocalAppData);
            roots.Add(p.RoamingAppData);
        }

        foreach (string root in roots.Where(Directory.Exists))
        {
            string[] dirs;
            try
            {
                dirs = Directory.GetDirectories(root, "*", new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint });
            }
            catch
            {
                continue;
            }

            foreach (string d in dirs)
            {
                try
                {
                    var info = new DirectoryInfo(d);
                    if (DateTime.UtcNow - info.LastWriteTimeUtc < TimeSpan.FromDays(30) || Cerbere.CheckPath(d) is not null)
                    {
                        continue;
                    }

                    string name = Path.GetFileName(d);
                    if (WindowsOwned.Contains(name) || name.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase) ||
                        name.StartsWith("Windows", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    bool empty = !Directory.EnumerateFiles(d, "*", new EnumerationOptions
                    {
                        IgnoreInaccessible = false, RecurseSubdirectories = true, AttributesToSkip = 0
                    }).Any();
                    if (empty && Cerbere.SharedWith(d, apps, null) is null)
                    {
                        // Vide, mais une application installée porte ce nom (ou celui de son éditeur) : elle pourrait s'en resservir.
                        string key = Limier.Key(name);
                        var owner = key.Length >= 4
                            ? apps.FirstOrDefault(x => Limier.Key(x.Name).Contains(key) || Limier.Key(Limier.CompanyCore(x.Publisher)) is { Length: >= 4 } pub && (pub.Contains(key) || key.Contains(pub)))
                            : null;
                        a.Items.Add(new LeftoverItem
                        {
                            Kind = LeftoverKind.Dossier, Path = d, Display = name, Detail = d,
                            Confidence = owner is null ? Confidence.Probable : Confidence.Possible,
                            Reason = owner is null
                                ? "Dossier vide, abandonné depuis plus de 30 jours."
                                : $"Dossier vide, mais « {owner.Name} » est installée et pourrait s'en resservir.",
                            Agent = "Inspection"
                        });
                    }
                }
                catch
                {
                    // accès refusé : on n'y touche pas
                }
            }
        }

        foreach (var item in a.Items)
        {
            item.Guard ??= item.Kind switch
            {
                LeftoverKind.Demarrage or LeftoverKind.Valeur => Cerbere.CheckValue(item.Path, item.ValueName),
                LeftoverKind.Desinstallation => Cerbere.CheckRegistry(item.Path),
                LeftoverKind.Service => Cerbere.CheckService(item.Path, item.Detail),
                LeftoverKind.Tache => null,
                _ => Cerbere.CheckPath(item.Path)
            };
            item.Selected = item.Guard is null && item.Confidence == Confidence.Certain;
        }

        a.Seconds = Math.Round(sw.Elapsed.TotalSeconds, 1);
        a.Summary = a.Items.Count == 0 ? "Aucun fantôme : votre PC est propre." : $"{a.Items.Count} fantôme(s) trouvé(s).";
        report.Progress(1, a.Summary);
        return a;
    }

    /// <summary>Dossiers que Windows crée lui-même (souvent vides) : jamais proposés comme « abandonnés ».</summary>
    private static readonly HashSet<string> WindowsOwned = new(StringComparer.OrdinalIgnoreCase)
    {
        "VirtualStore", "INetHistory", "INetCache", "INetCookies", "OneDrive", "Packages", "Programs", "Temp", "ConnectedDevicesPlatform",
        "D3DSCache", "PeerDistRepub", "CrashDumps", "IsolatedStorage", "Comms", "Publishers", "PlaceholderTileLogoFolder", "History",
        "Downloaded Installations", "ElevatedDiagnostics", "Package Cache", "regid.1991-06.com.microsoft", "USOShared", "USOPrivate",
        "Application Data", "Desktop", "Documents", "Templates", "Start Menu", "Favorites", "Ssh", "SquirrelTemp", "Diagnostics",
        "DeliveryOptimization", "SoftwareDistribution", "WER", "Feedback", "IdentityCRL", "Credentials", "Protect", "Crypto", "SystemCertificates",
        "Vault", "Speech", "Speech_OneCore", "LocalLow", "Internet Explorer", "Intel", "AMD", "NVIDIA", "NVIDIA Corporation", "Realtek"
    };

    public static IEnumerable<(RegistryKey Root, string Label)> Hives()
    {
        yield return (Registry.LocalMachine, "HKLM");
        string[] sids;
        try
        {
            sids = Registry.Users.GetSubKeyNames().Where(s => Rempart.Core.Util.UserProfiles.IsPerson(s) && !s.EndsWith("_Classes")).ToArray();
        }
        catch
        {
            sids = Array.Empty<string>();
        }

        foreach (string sid in sids)
        {
            RegistryKey? k = null;
            try
            {
                k = Registry.Users.OpenSubKey(sid);
            }
            catch
            {
                // inaccessible
            }

            if (k is not null)
            {
                yield return (k, "HKU\\" + sid);
            }
        }

        // HKCU n'est que HKU\<mon SID> : on ne l'ajoute que s'il n'a pas déjà été vu (sinon chaque reste apparaîtrait deux fois).
        string? mine = null;
        try
        {
            using var me = System.Security.Principal.WindowsIdentity.GetCurrent();
            mine = me.IsSystem ? null : me.User?.Value;
        }
        catch
        {
            // ignoré
        }

        if (mine is not null && !sids.Contains(mine, StringComparer.OrdinalIgnoreCase))
        {
            yield return (Registry.CurrentUser, "HKCU");
        }
    }

    public static IEnumerable<string> ShortcutFolders()
    {
        yield return Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
        foreach (var p in UserProfiles.GetAll())
        {
            yield return p.Desktop;
            yield return Path.Combine(p.RoamingAppData, "Microsoft", "Windows", "Start Menu", "Programs");
        }
    }

    /// <summary>Cible d'un raccourci .lnk (lecture du format binaire, sans COM).</summary>
    public static string? LinkTarget(string lnk)
    {
        try
        {
            byte[] b = File.ReadAllBytes(lnk);
            if (b.Length < 0x4C || BitConverter.ToInt32(b, 0) != 0x4C)
            {
                return null;
            }

            int flags = BitConverter.ToInt32(b, 0x14);
            int pos = 0x4C;
            if ((flags & 0x1) != 0)
            {
                pos += 2 + BitConverter.ToUInt16(b, pos);
            }

            if ((flags & 0x2) == 0 || pos + 0x1C > b.Length)
            {
                return null;
            }

            int infoStart = pos;
            int headerSize = BitConverter.ToInt32(b, pos + 4);
            int infoFlags = BitConverter.ToInt32(b, pos + 8);
            if ((infoFlags & 0x1) == 0)
            {
                return null;
            }

            if (headerSize >= 0x24)
            {
                int uni = BitConverter.ToInt32(b, pos + 0x1C);
                if (uni > 0 && infoStart + uni < b.Length)
                {
                    int s = infoStart + uni, e = s;
                    while (e + 1 < b.Length && (b[e] != 0 || b[e + 1] != 0))
                    {
                        e += 2;
                    }

                    return Encoding.Unicode.GetString(b, s, e - s);
                }
            }

            int ansi = BitConverter.ToInt32(b, pos + 0x10);
            if (ansi > 0 && infoStart + ansi < b.Length)
            {
                int s = infoStart + ansi, e = s;
                while (e < b.Length && b[e] != 0)
                {
                    e++;
                }

                return Encoding.Default.GetString(b, s, e - s);
            }
        }
        catch
        {
            // raccourci illisible
        }

        return null;
    }

    // ------------------------------------------------------------------ Natif

    [StructLayout(LayoutKind.Sequential)]
    private struct RM_UNIQUE_PROCESS
    {
        public int dwProcessId;
        public System.Runtime.InteropServices.ComTypes.FILETIME ProcessStartTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RM_PROCESS_INFO
    {
        public RM_UNIQUE_PROCESS Process;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strAppName;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string strServiceShortName;

        public int ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;

        [MarshalAs(UnmanagedType.Bool)]
        public bool bRestartable;
    }

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmStartSession(out uint session, int flags, StringBuilder key);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmEndSession(uint session);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmRegisterResources(uint session, uint nFiles, string[] files, uint nApps, IntPtr apps, uint nServices, string[]? services);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmGetList(uint session, out uint needed, ref uint count, [In, Out] RM_PROCESS_INFO[]? infos, ref uint reasons);
}
