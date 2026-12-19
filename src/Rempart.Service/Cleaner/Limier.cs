using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Agents;

namespace Rempart.Service.Cleaner;

internal sealed class LimierJob
{
    public InstalledApp App { get; set; } = new();
    public List<InstalledApp> Others { get; set; } = new();
    public HuntLevel Level { get; set; } = HuntLevel.Equilibre;
    public bool ShowPossible { get; set; } = true;
}

/// <summary>
/// LIMIER : le chien de Saint-Hubert. Il flaire tout ce qu'une application laisse derrière elle : son dossier, ses
/// données dans chaque profil, ses clés de registre, ses services, tâches, démarrages, raccourcis et fichiers temporaires.
/// Chaque trouvaille reçoit un degré de certitude, et passe devant Cerbère avant d'être proposée.
/// </summary>
internal static class Limier
{
    private static readonly HashSet<string> Generic = new(StringComparer.OrdinalIgnoreCase)
    {
        "microsoft", "windows", "update", "updater", "driver", "drivers", "intel", "nvidia", "amd", "google", "common", "shared", "runtime",
        "tools", "tool", "app", "apps", "program", "programs", "software", "data", "cache", "temp", "setup", "installer", "service", "services",
        "system", "client", "helper", "launcher", "plugin", "plugins", "user", "users", "default", "config", "settings", "logs", "files",
        "the", "free", "pro", "player", "manager", "studio", "center", "assistant", "agent", "host", "security", "support", "online", "desktop",
        "corporation", "inc", "llc", "ltd", "gmbh", "packages", "package", "framework", "library", "redistributable", "sdk"
    };

    private static readonly Regex Noise = new(@"\(x64\)|\(x86\)|\(64[- ]bit\)|\(32[- ]bit\)|\bx64\b|\bx86\b|\b64[- ]bit\b|\b32[- ]bit\b|\bv?\d+(\.\d+)+[a-z]?\b|\bversion\b|\bédition\b|\bedition\b|\(remove only\)|\b(19|20)\d\d\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex Company = new(@"(?:,\s{0,8}|\s{1,8})?\b(inc|incorporated|llc|ltd|limited|gmbh|corp|corporation|co|s\.?a\.?s?|ag|bv|srl|pty|technologies|software|games|studios|entertainment|interactive)\b\.?",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static string Core(string name)
    {
        string n = Noise.Replace(name, " ");
        n = Regex.Replace(n, @"[\[\(].*?[\]\)]", " ");
        n = Regex.Replace(n, @"\s+", " ").Trim(' ', '-', '_', '.', ',');
        return n.Length >= 2 ? n : name.Trim();
    }

    public static string CompanyCore(string publisher)
    {
        string p = Company.Replace(publisher, " ");
        p = Regex.Replace(p, @"\s+", " ").Trim(' ', ',', '.', '-');
        return p;
    }

    /// <summary>Comparaison sans espaces ni ponctuation : « Foo Bar » = « FooBar » = « foo_bar ».</summary>
    public static string Key(string s) => new string(s.Where(char.IsLetterOrDigit).ToArray()).ToLowerInvariant();

    private static bool Distinctive(string s) => Key(s).Length >= 4 && !Generic.Contains(s.Trim()) && !Generic.Contains(Key(s));

    public static CleanerAnalysis Hunt(LimierJob job, IAgentReporter report, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var app = job.App;
        string product = Core(app.Name);
        string company = CompanyCore(app.Publisher);
        string pKey = Key(product), cKey = Key(company), fullKey = Key(app.Name);
        bool productOk = Distinctive(product);
        bool companyOk = Distinctive(company) && cKey != pKey;
        string? location = app.InstallLocation is { Length: > 3 } l && Cerbere.CheckPath(l) is null ? l.TrimEnd('\\') : null;
        var a = new CleanerAnalysis { AppId = app.Id, Title = app.Name, StillInstalled = UninstallKeyExists(app) };
        var items = new Dictionary<string, LeftoverItem>(StringComparer.OrdinalIgnoreCase);

        void Add(LeftoverItem item)
        {
            string id = item.Kind + "|" + item.Path + "|" + item.ValueName;
            if (items.TryGetValue(id, out var existing))
            {
                if (item.Confidence < existing.Confidence)
                {
                    existing.Confidence = item.Confidence;
                    existing.Reason = item.Reason;
                }

                return;
            }

            items[id] = item;
        }

        bool NameMatch(string folder, out Confidence confidence)
        {
            string k = Key(folder);
            confidence = Confidence.Possible;
            if (k.Length == 0)
            {
                return false;
            }

            if (k == fullKey || productOk && k == pKey)
            {
                confidence = Confidence.Probable;
                return true;
            }

            if (job.Level == HuntLevel.Approfondi && productOk && pKey.Length >= 5 && (k.StartsWith(pKey) || k.EndsWith(pKey)))
            {
                confidence = Confidence.Possible;
                return true;
            }

            return false;
        }

        // 1. Le dossier d'installation lui-même.
        report.Progress(0.05, $"Flaire le dossier de « {app.Name} »");
        if (location is not null && Directory.Exists(Spectre.Long(location)))
        {
            Add(new LeftoverItem
            {
                Kind = LeftoverKind.Dossier, Path = location, Display = Path.GetFileName(location), Detail = location, Confidence = Confidence.Certain,
                Reason = a.StillInstalled ? "Dossier d'installation (sera vérifié après la désinstallation)." : "Dossier d'installation resté sur le disque."
            });
        }

        // 2. Dossiers portant son nom (ou éditeur\nom) dans les emplacements habituels.
        report.Progress(0.2, "Flaire les données dans chaque profil");
        var roots = new List<(string Dir, bool Personal)>
        {
            (Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), false), (Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), false),
            (Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), false), (Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), false),
            (Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFiles), false)
        };
        foreach (var p in UserProfiles.GetAll())
        {
            roots.Add((p.RoamingAppData, false));
            roots.Add((p.LocalAppData, false));
            roots.Add((Path.Combine(p.ProfilePath, "AppData", "LocalLow"), false));
            roots.Add((Path.Combine(p.LocalAppData, "Programs"), false));
            roots.Add((Path.Combine(p.RoamingAppData, "Microsoft", "Windows", "Start Menu", "Programs"), false));
            roots.Add((p.Documents, true));
            roots.Add((Path.Combine(p.ProfilePath, "Saved Games"), true));
        }

        foreach (var (root, personal) in roots.Where(r => Directory.Exists(r.Dir)).DistinctBy(r => r.Dir.ToLowerInvariant()))
        {
            ct.ThrowIfCancellationRequested();
            foreach (string dir in Children(root))
            {
                string name = Path.GetFileName(dir);
                if (NameMatch(name, out var conf))
                {
                    Add(Folder(dir, conf, personal, personal ? "Données personnelles à son nom (sauvegardes, réglages) : vérifiez avant de cocher." : $"Dossier à son nom dans {Path.GetFileName(root)}."));
                }
                else if (companyOk && Key(name) == cKey)
                {
                    foreach (string sub in Children(dir))
                    {
                        if (NameMatch(Path.GetFileName(sub), out var c2))
                        {
                            Add(Folder(sub, c2 == Confidence.Probable ? Confidence.Probable : Confidence.Possible, personal,
                                personal ? "Données personnelles de l'éditeur : vérifiez avant de cocher." : $"Dossier « {name}\\{Path.GetFileName(sub)} » (éditeur\\produit)."));
                        }
                    }
                }
            }
        }

        // 3. Registre : Software\Éditeur\Produit et Software\Produit, pour la machine et chaque compte.
        report.Progress(0.45, "Flaire le registre");
        foreach (var (root, label) in Spectre.Hives())
        {
            foreach (string soft in new[] { "SOFTWARE", @"SOFTWARE\WOW6432Node" })
            {
                try
                {
                    using var s = root.OpenSubKey(soft);
                    if (s is null)
                    {
                        continue;
                    }

                    foreach (string child in s.GetSubKeyNames())
                    {
                        if (NameMatch(child, out var conf))
                        {
                            Add(Key(label, soft, child, conf, $"Clé à son nom ({label}\\{soft})."));
                        }
                        else if (companyOk && Key(child) == cKey)
                        {
                            using var pub = s.OpenSubKey(child);
                            foreach (string sub in pub?.GetSubKeyNames() ?? Array.Empty<string>())
                            {
                                if (NameMatch(sub, out var c2))
                                {
                                    Add(Key(label, soft, child + "\\" + sub, c2, "Clé éditeur\\produit."));
                                }
                            }
                        }
                    }
                }
                catch
                {
                    // inaccessible
                }
            }
        }

        // L'entrée de désinstallation restée orpheline.
        if (app.Orphan && a.StillInstalled && app.Source == AppSource.Bureau)
        {
            Add(new LeftoverItem
            {
                Kind = LeftoverKind.Desinstallation, Path = app.RegistryKey, Display = "Entrée « " + app.Name + " »", Detail = app.RegistryKey,
                Confidence = Confidence.Certain, Reason = "Entrée de la liste des programmes restée après la désinstallation."
            });
        }

        // 4. Services, tâches, démarrages et raccourcis qui pointent vers son dossier.
        report.Progress(0.6, "Flaire services, tâches et démarrages");
        bool PointsHere(string? text) => location is not null && text is not null && text.Contains(location, StringComparison.OrdinalIgnoreCase);
        try
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            foreach (string name in services?.GetSubKeyNames() ?? Array.Empty<string>())
            {
                using var svc = services!.OpenSubKey(name);
                string? image = svc?.GetValue("ImagePath")?.ToString();
                if (PointsHere(image) || productOk && Key(name) == pKey)
                {
                    Add(new LeftoverItem
                    {
                        Kind = LeftoverKind.Service, Path = name, Display = svc!.GetValue("DisplayName")?.ToString() ?? name, Detail = image ?? "",
                        Confidence = PointsHere(image) ? Confidence.Certain : Confidence.Probable, Reason = "Service installé par l'application."
                    });
                }
            }
        }
        catch
        {
            // inaccessible
        }

        string tasks = Path.Combine(Environment.SystemDirectory, "Tasks");
        foreach (string file in Spectre.SafeFiles(tasks).Take(4000))
        {
            string tname = file[tasks.Length..];
            if (tname.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            try
            {
                bool byName = productOk && Key(Path.GetFileName(tname)).Contains(pKey);
                string xml = File.ReadAllText(file);
                if (PointsHere(xml) || byName)
                {
                    Add(new LeftoverItem
                    {
                        Kind = LeftoverKind.Tache, Path = tname, Display = Path.GetFileName(tname), Detail = tname,
                        Confidence = PointsHere(xml) ? Confidence.Certain : Confidence.Probable, Reason = "Tâche planifiée de l'application (mises à jour, démarrage)."
                    });
                }
            }
            catch
            {
                // illisible
            }
        }

        foreach (var (root, label) in Spectre.Hives())
        {
            foreach (string keyPath in new[] { @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce", @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run" })
            {
                try
                {
                    using var key = root.OpenSubKey(keyPath);
                    foreach (string name in key?.GetValueNames() ?? Array.Empty<string>())
                    {
                        string? data = key!.GetValue(name)?.ToString();
                        if (PointsHere(data) || productOk && Key(name) == pKey)
                        {
                            Add(new LeftoverItem
                            {
                                Kind = LeftoverKind.Demarrage, Path = $"{label}\\{keyPath}", ValueName = name, Display = name, Detail = data ?? "",
                                Confidence = PointsHere(data) ? Confidence.Certain : Confidence.Probable, Reason = "Démarrage automatique de l'application."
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

        report.Progress(0.75, "Flaire les raccourcis");
        foreach (string dir in Spectre.ShortcutFolders().Where(Directory.Exists))
        {
            foreach (string lnk in Spectre.SafeFiles(dir).Where(f => f.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase)).Take(3000))
            {
                string? target = Spectre.LinkTarget(lnk);
                bool here = PointsHere(target);
                bool byName = productOk && Key(Path.GetFileNameWithoutExtension(lnk)) == pKey;
                if (here || byName)
                {
                    Add(new LeftoverItem
                    {
                        Kind = LeftoverKind.Raccourci, Path = lnk, Display = Path.GetFileNameWithoutExtension(lnk), Detail = target ?? lnk,
                        Confidence = here ? Confidence.Certain : Confidence.Probable, Reason = "Raccourci de l'application."
                    });
                }
            }
        }

        // 5. Fichiers temporaires à son nom.
        report.Progress(0.85, "Flaire les fichiers temporaires");
        var temps = UserProfiles.GetAll().Select(p => p.Temp).Append(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp"));
        foreach (string temp in temps.Where(Directory.Exists))
        {
            foreach (string entry in Entries(temp))
            {
                string name = Path.GetFileName(entry);
                if (productOk && pKey.Length >= 4 && Key(name).Contains(pKey))
                {
                    bool isDir = Directory.Exists(entry);
                    Add(new LeftoverItem
                    {
                        Kind = LeftoverKind.Temporaire, Path = entry, Display = name, Detail = entry, Confidence = Confidence.Probable,
                        Reason = "Fichier temporaire à son nom (installation, mise à jour)."
                    });
                    _ = isDir;
                }
            }
        }

        // 6. Cerbère, tailles, fantômes, et sélection par défaut.
        report.Progress(0.92, $"{AgentCatalog.GuardName} vérifie chaque trouvaille");
        foreach (var item in items.Values)
        {
            switch (item.Kind)
            {
                case LeftoverKind.Dossier or LeftoverKind.Fichier or LeftoverKind.Raccourci or LeftoverKind.Temporaire:
                    item.Guard = Cerbere.CheckPath(item.Path) ?? Cerbere.SharedWith(item.Path, job.Others, app.Id);
                    var (bytes, files) = Spectre.Measure(item.Path);
                    item.SizeBytes = bytes;
                    item.Files = files;
                    if (item.Kind is LeftoverKind.Dossier or LeftoverKind.Temporaire)
                    {
                        item.Ghosts = Spectre.Ghosts(item.Path, 1500);
                    }

                    break;
                case LeftoverKind.Registre or LeftoverKind.Desinstallation:
                    item.Guard = Cerbere.CheckRegistry(item.Path);
                    break;
                case LeftoverKind.Demarrage or LeftoverKind.Valeur:
                    item.Guard = Cerbere.CheckValue(item.Path, item.ValueName);
                    break;
                case LeftoverKind.Service:
                    item.Guard = Cerbere.CheckService(item.Path, item.Detail);
                    break;
            }

            if (a.StillInstalled && item.Kind is LeftoverKind.Service && item.Confidence == Confidence.Certain)
            {
                item.Reason += " (encore utilisé tant que l'application est installée)";
            }

            item.Agent = item.Ghosts.Count > 0 ? "Inspection" : item.Kind == LeftoverKind.Temporaire ? "Nettoyage" : "Analyse";
            item.Selected = item.Guard is null && !item.Personal &&
                            (item.Confidence == Confidence.Certain || item.Confidence == Confidence.Probable && job.Level != HuntLevel.Prudent);
        }

        a.Items = items.Values
            .Where(i => i.Confidence != Confidence.Possible || job.Level == HuntLevel.Approfondi || job.ShowPossible)
            .Where(i => job.Level != HuntLevel.Prudent || i.Confidence == Confidence.Certain || i.Personal)
            .OrderBy(i => i.Confidence).ThenBy(i => i.Kind).ThenBy(i => i.Path).ToList();
        a.TotalBytes = a.Items.Sum(i => i.SizeBytes);
        a.Seconds = Math.Round(sw.Elapsed.TotalSeconds, 1);
        a.Summary = a.Items.Count == 0
            ? "Aucun reste : l'application est partie proprement."
            : $"{a.Items.Count} reste(s), {Format(a.TotalBytes)} — {a.Items.Count(i => i.Selected)} coché(s) d'office.";
        report.Progress(1, a.Summary);
        return a;
    }

    private static LeftoverItem Folder(string dir, Confidence conf, bool personal, string reason) => new()
    {
        Kind = LeftoverKind.Dossier, Path = dir, Display = Path.GetFileName(dir), Detail = dir, Confidence = conf, Personal = personal, Reason = reason
    };

    private static LeftoverItem Key(string label, string soft, string sub, Confidence conf, string reason) => new()
    {
        Kind = LeftoverKind.Registre, Path = $"{label}\\{soft}\\{sub}", Display = sub, Detail = $"{label}\\{soft}\\{sub}", Confidence = conf, Reason = reason
    };

    private static IEnumerable<string> Children(string dir)
    {
        try
        {
            return Directory.GetDirectories(dir, "*", new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = 0 });
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    private static IEnumerable<string> Entries(string dir)
    {
        try
        {
            return Directory.GetFileSystemEntries(dir, "*", new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint });
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    public static bool UninstallKeyExists(InstalledApp app) =>
        app.Source == AppSource.Store ? app.InstallLocation is not null && Directory.Exists(app.InstallLocation) : RegistryKeyExists(app.RegistryKey);

    public static bool RegistryKeyExists(string path)
    {
        try
        {
            using var k = Faucheuse.OpenKey(path, writable: false);
            return k is not null;
        }
        catch
        {
            return false;
        }
    }

    public static string Format(long bytes) => bytes switch
    {
        >= 1L << 30 => $"{bytes / (double)(1L << 30):0.0} Go",
        >= 1L << 20 => $"{bytes / (double)(1L << 20):0.0} Mo",
        >= 1L << 10 => $"{bytes / 1024.0:0} Ko",
        _ => $"{bytes} o"
    };

    /// <summary>Texte utilisé pour reconnaître le produit (diagnostic).</summary>
    public static string Describe(InstalledApp app)
    {
        var sb = new StringBuilder();
        sb.Append("produit « ").Append(Core(app.Name)).Append(" »");
        if (!string.IsNullOrWhiteSpace(app.Publisher))
        {
            sb.Append(", éditeur « ").Append(CompanyCore(app.Publisher)).Append(" »");
        }

        return sb.ToString();
    }
}
