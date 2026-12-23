using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Rempart.Core.Models;
using Rempart.Core.Util;

namespace Rempart.Service.Cleaner;

/// <summary>
/// Inventaire des applications installées : registre de désinstallation de tous les comptes, et applications du Microsoft Store
/// (celles de tous les utilisateurs et celles de chaque compte). Chaque application reçoit sa famille et ses garde-fous :
/// ce qui fait tourner Windows (WebView2, .NET, Visual C++, pilotes…) est protégé, Microsoft Edge a un retrait encadré.
/// </summary>
internal static class AppInventory
{
    private const string UninstallKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall";
    private const string UninstallKey32 = @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

    private static readonly Regex Kb = new(@"\bKB\d{6,8}\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>Composants partagés : désinstallables, mais d'autres programmes en ont souvent besoin.</summary>
    private static readonly string[] SharedPrefixes =
    {
        "Java ", "Java(TM)", "Microsoft XNA", "Vulkan Run Time", "NVIDIA PhysX", "Python Launcher", "Microsoft Access database engine", "Microsoft OLE DB",
        "Microsoft ODBC", "Microsoft System CLR Types", "Windows SDK", "OpenAL", "Epic Online Services", "PlayStation(R) PC SDK Runtime"
    };

    /// <summary>Mots qui désignent un pilote de matériel (son, écran, réseau, manette…).</summary>
    private static readonly Regex DriverWords = new(
        @"\b(driver|drivers|pilote|pilotes|chipset|management engine|serial io|rapid storage|windows driver package)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>Logiciels « de pilotes » qui ne sont pas des pilotes (Driver Booster, Driver Easy…) : désinstallables.</summary>
    private static readonly Regex DriverTools = new(@"\b(booster|easy|updater|genius|talent|pack|max|fix|support assistant|scanner)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static List<InstalledApp> Desktop()
    {
        var list = new List<InstalledApp>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Read(RegistryKey root, string rootLabel, string keyPath, string scope)
        {
            try
            {
                using var key = root.OpenSubKey(keyPath);
                if (key is null)
                {
                    return;
                }

                foreach (string sub in key.GetSubKeyNames())
                {
                    try
                    {
                        using var k = key.OpenSubKey(sub);
                        if (k is null)
                        {
                            continue;
                        }

                        var app = FromKey(k, $"{rootLabel}\\{keyPath}\\{sub}", sub, scope);
                        if (app is not null && seen.Add(app.Name + "|" + app.Version + "|" + scope))
                        {
                            list.Add(app);
                        }
                    }
                    catch
                    {
                        // entrée illisible
                    }
                }
            }
            catch
            {
                // clé inaccessible
            }
        }

        Read(Registry.LocalMachine, "HKLM", UninstallKey, "Tous les utilisateurs");
        Read(Registry.LocalMachine, "HKLM", UninstallKey32, "Tous les utilisateurs");
        var profiles = Profiles();
        try
        {
            foreach (string sid in Registry.Users.GetSubKeyNames().Where(s => Rempart.Core.Util.UserProfiles.IsPerson(s) && !s.EndsWith("_Classes")))
            {
                using var hive = Registry.Users.OpenSubKey(sid);
                if (hive is null)
                {
                    continue;
                }

                string who = profiles.TryGetValue(sid, out string? n) ? n : sid;
                Read(hive, "HKU\\" + sid, UninstallKey, who);
                Read(hive, "HKU\\" + sid, UninstallKey32, who);
            }
        }
        catch
        {
            // profils inaccessibles
        }

        // Mode développement (pas en SYSTEM) : le compte courant.
        if (!RempartPaths.IsSystemAccount())
        {
            Read(Registry.CurrentUser, "HKCU", UninstallKey, Environment.UserName);
        }

        bool webView2 = list.Any(a => a.Name.Contains("WebView2", StringComparison.OrdinalIgnoreCase));
        bool otherBrowser = OtherBrowserInstalled();
        foreach (var app in list)
        {
            Classify(app, webView2, otherBrowser);
            if (app.SizeBytes == 0 && app.InstallLocation is { } dir && FolderSizes.Get(dir) is { } bytes)
            {
                app.SizeBytes = bytes;
            }
        }

        return list;
    }

    private static Dictionary<string, string> Profiles()
    {
        try
        {
            return UserProfiles.GetAll().GroupBy(p => p.Sid, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => Path.GetFileName(g.First().ProfilePath), StringComparer.OrdinalIgnoreCase);
        }
        catch
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }
    }

    private static InstalledApp? FromKey(RegistryKey k, string fullPath, string subName, string scope)
    {
        string? name = k.GetValue("DisplayName") as string;
        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        string? uninstall = k.GetValue("UninstallString") as string;
        string? quiet = k.GetValue("QuietUninstallString") as string;
        bool msi = Convert.ToInt32(k.GetValue("WindowsInstaller") ?? 0) == 1 || (uninstall?.Contains("msiexec", StringComparison.OrdinalIgnoreCase) ?? false);
        string? productCode = msi && System.Guid.TryParse(subName, out _) ? subName : null;
        string? location = Clean(k.GetValue("InstallLocation") as string);
        var (icon, iconIndex) = SplitIcon(k.GetValue("DisplayIcon") as string);
        if (string.IsNullOrEmpty(location) && icon is not null && icon.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            string? dir = Path.GetDirectoryName(icon);
            if (dir is not null && dir.Length > 3 && !Cerbere.Under(dir, Environment.GetFolderPath(Environment.SpecialFolder.Windows)))
            {
                location = dir;
            }
        }

        var app = new InstalledApp
        {
            Id = IdOf(fullPath),
            Name = name.Trim(),
            Publisher = (k.GetValue("Publisher") as string ?? "").Trim(),
            Version = (k.GetValue("DisplayVersion") as string ?? "").Trim(),
            InstallLocation = location,
            IconPath = icon,
            IconIndex = iconIndex,
            UninstallString = uninstall,
            QuietUninstallString = quiet,
            IsMsi = msi,
            ProductCode = productCode,
            RegistryKey = fullPath,
            Scope = scope,
            Source = AppSource.Bureau,
            SystemComponent = Convert.ToInt32(k.GetValue("SystemComponent") ?? 0) == 1,
            IsUpdate = k.GetValue("ParentKeyName") is not null || Kb.IsMatch(name) || (k.GetValue("ReleaseType") as string ?? "").Contains("Update", StringComparison.OrdinalIgnoreCase)
        };
        app.CanQuiet = !string.IsNullOrWhiteSpace(quiet) || productCode is not null;

        if (k.GetValue("EstimatedSize") is int kb && kb > 0)
        {
            app.SizeBytes = kb * 1024L;
        }

        if (k.GetValue("InstallDate") is string date && DateTime.TryParseExact(date.Trim(), "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d))
        {
            app.InstallDate = d;
        }
        else if (location is not null && Directory.Exists(location))
        {
            try
            {
                app.InstallDate = Directory.GetCreationTime(location).Date;
            }
            catch
            {
                // date inconnue
            }
        }

        // Fantôme : son désinstalleur a disparu.
        if (string.IsNullOrWhiteSpace(uninstall))
        {
            app.Orphan = !app.SystemComponent && !app.IsUpdate;
            app.OrphanReason = "Aucun programme de désinstallation déclaré.";
        }
        else if (!msi)
        {
            string exe = Cerbere.ExtractExe(uninstall);
            if (exe.Length > 3 && exe[1] == ':' && !File.Exists(exe))
            {
                app.Orphan = true;
                app.OrphanReason = "Son programme de désinstallation a disparu : " + exe;
            }
        }

        return app;
    }

    // ------------------------------------------------------------------ Garde-fous

    internal const string WebView2Reason =
        "Moteur d'affichage web de Windows : les Widgets, Teams, Outlook et de nombreuses applications s'en servent. Le retirer les casserait.";

    internal const string EdgeRisk =
        "WebView2, dont Windows a besoin, est conservé, ainsi que son outil de mise à jour.\n" +
        "Certaines fonctions de Windows ouvrent encore Edge (Widgets, Copilot, liens de l'aide) : elles utiliseront votre autre navigateur ou ne s'ouvriront plus.\n" +
        "Une grande mise à jour de Windows peut le réinstaller. Rempart active aussi le réglage officiel de Microsoft qui empêche Edge Update de le remettre.\n" +
        "Microsoft n'autorise ce retrait que dans l'Espace économique européen (dont la France) ; ailleurs, Edge refusera et rien ne sera modifié.";

    /// <summary>
    /// Famille et garde-fous d'une application de bureau. Règle d'or : ce qui fait tourner Windows ou d'autres programmes
    /// (WebView2, .NET, Visual C++, pilotes, composants de Windows, Rempart) est protégé ; Edge est retirable avec précautions.
    /// </summary>
    internal static void Classify(InstalledApp app, bool webView2Installed, bool otherBrowser)
    {
        string n = app.Name;
        bool microsoft = app.Publisher.Contains("Microsoft", StringComparison.OrdinalIgnoreCase);

        void Protect(string kind, string reason)
        {
            app.Kind = kind;
            app.Protected = true;
            app.ProtectedReason = reason;
        }

        if (n.StartsWith("Rempart", StringComparison.OrdinalIgnoreCase))
        {
            Protect("systeme", "C'est Rempart lui-même : désinstallez-le avec son propre programme.");
        }
        else if (n.Contains("WebView2", StringComparison.OrdinalIgnoreCase))
        {
            Protect("runtime", WebView2Reason);
        }
        else if (n.StartsWith("Microsoft Edge Update", StringComparison.OrdinalIgnoreCase))
        {
            Protect("windows", webView2Installed
                ? "Il tient WebView2 à jour, et Windows a besoin de WebView2."
                : "Outil de mise à jour de Microsoft Edge et de WebView2.");
        }
        else if (n.Equals("Microsoft Edge", StringComparison.OrdinalIgnoreCase))
        {
            app.Kind = "windows";
            app.Special = "edge";
            app.RiskNote = EdgeRisk;
            if (!otherBrowser)
            {
                app.Protected = true;
                app.ProtectedReason = "C'est votre seul navigateur. Installez-en d'abord un autre (Firefox, Chrome, Brave…) : sans navigateur, " +
                                      "Windows ne pourrait plus ouvrir les liens ni l'aide.";
            }
        }
        else if (IsVisualCpp(n))
        {
            Protect("runtime", "Bibliothèque Visual C++ : des jeux et logiciels en ont besoin pour démarrer, et Windows ne sait pas lesquels. La retirer peut les casser.");
        }
        else if (IsDotNetRuntime(n))
        {
            Protect("runtime", "Bibliothèque .NET : Windows et des applications en ont besoin pour démarrer.");
        }
        else if (n.StartsWith("Microsoft .NET", StringComparison.OrdinalIgnoreCase) || n.StartsWith("Microsoft ASP.NET", StringComparison.OrdinalIgnoreCase))
        {
            app.Kind = "runtime";
            app.Shared = true;
            app.SharedReason = "Outil de développement .NET : il installe aussi des bibliothèques que d'autres programmes utilisent peut-être.";
        }
        else if (n.StartsWith("Universal CRT", StringComparison.OrdinalIgnoreCase) || n.StartsWith("DirectX", StringComparison.OrdinalIgnoreCase) ||
                 n.StartsWith("Microsoft GameInput", StringComparison.OrdinalIgnoreCase) || n.StartsWith("Microsoft Windows App Runtime", StringComparison.OrdinalIgnoreCase))
        {
            Protect("runtime", "Bibliothèque système : Windows, les jeux et les logiciels en dépendent.");
        }
        else if (DriverWords.IsMatch(n) && !DriverTools.IsMatch(n))
        {
            Protect("pilote", "Pilote de matériel : le retirer peut couper un appareil (son, écran, réseau, manette…). Mettez-le plutôt à jour depuis le site du fabricant.");
        }
        else if (n.StartsWith("Microsoft Update Health Tools", StringComparison.OrdinalIgnoreCase) || n.StartsWith("Windows PC Health Check", StringComparison.OrdinalIgnoreCase) ||
                 microsoft && (n.Contains("Windows", StringComparison.OrdinalIgnoreCase) && !n.Contains("Windows App SDK", StringComparison.OrdinalIgnoreCase) &&
                               !n.StartsWith("Windows SDK", StringComparison.OrdinalIgnoreCase) || n.Contains("Update for", StringComparison.OrdinalIgnoreCase)))
        {
            Protect("systeme", "Composant de Windows : il sert au fonctionnement ou aux mises à jour du système.");
        }
        else if (SharedPrefixes.Any(p => n.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
        {
            app.Kind = "runtime";
            app.Shared = true;
            app.SharedReason = "Composant partagé : d'autres programmes (jeux, logiciels) en ont souvent besoin.";
        }
        else if (app.SystemComponent)
        {
            app.Kind = "systeme";
        }
    }

    internal static bool IsVisualCpp(string name) =>
        name.StartsWith("Microsoft VC++", StringComparison.OrdinalIgnoreCase) ||
        name.StartsWith("Microsoft Visual C++", StringComparison.OrdinalIgnoreCase) &&
        (name.Contains("Redistributable", StringComparison.OrdinalIgnoreCase) || name.Contains("Runtime", StringComparison.OrdinalIgnoreCase));

    internal static bool IsDotNetRuntime(string name) =>
        name.StartsWith("Microsoft Windows Desktop Runtime", StringComparison.OrdinalIgnoreCase) ||
        name.Contains(".NET Framework", StringComparison.OrdinalIgnoreCase) ||
        (name.StartsWith("Microsoft .NET", StringComparison.OrdinalIgnoreCase) || name.StartsWith("Microsoft ASP.NET", StringComparison.OrdinalIgnoreCase)) &&
        !name.Contains("SDK", StringComparison.OrdinalIgnoreCase) && !name.Contains("Toolset", StringComparison.OrdinalIgnoreCase) &&
        !name.Contains("Templates", StringComparison.OrdinalIgnoreCase) && !name.Contains("Workload", StringComparison.OrdinalIgnoreCase);

    /// <summary>Un autre navigateur qu'Edge (et qu'Internet Explorer) est-il installé ? Indispensable avant de retirer Edge.</summary>
    internal static bool OtherBrowserInstalled()
    {
        foreach (var (root, path) in new[]
                 {
                     (Registry.LocalMachine, @"SOFTWARE\Clients\StartMenuInternet"), (Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Clients\StartMenuInternet"),
                     (Registry.CurrentUser, @"SOFTWARE\Clients\StartMenuInternet")
                 })
        {
            try
            {
                using var key = root.OpenSubKey(path);
                foreach (string name in key?.GetSubKeyNames() ?? Array.Empty<string>())
                {
                    if (name.Contains("Edge", StringComparison.OrdinalIgnoreCase) || name.StartsWith("IEXPLORE", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    using var cmd = key!.OpenSubKey(name + @"\shell\open\command");
                    string exe = Cerbere.ExtractExe(cmd?.GetValue(null) as string ?? "");
                    if (exe.Length > 3 && File.Exists(exe))
                    {
                        return true;
                    }
                }
            }
            catch
            {
                // clé illisible
            }
        }

        return false;
    }

    /// <summary>« "C:\App\app.exe",2 » → (C:\App\app.exe, 2). Le numéro est facultatif ; négatif, c'est un identifiant de ressource.</summary>
    private static (string? Path, int Index) SplitIcon(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return (null, 0);
        }

        string v = value.Trim();
        int index = 0;
        int comma = v.LastIndexOf(',');
        if (comma > 0 && int.TryParse(v[(comma + 1)..].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int n))
        {
            index = n;
            v = v[..comma];
        }

        return (Clean(v), index);
    }

    private static string? Clean(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        string p = Environment.ExpandEnvironmentVariables(path.Trim().Trim('"')).Replace('/', '\\').TrimEnd('\\');
        return p.Length >= 3 && p[1] == ':' ? p : null;
    }

    public static string IdOf(string text) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text.ToLowerInvariant())))[..16].ToLowerInvariant();

    // ------------------------------------------------------------------ Microsoft Store

    private const string AppxStore = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore";

    /// <summary>
    /// Applications du Store « utilisateur » (pas les frameworks, paquets de ressources ni composants indispensables de Windows) :
    /// celles installées pour tous (Applications) et celles de chaque compte (sous-clé par SID). La version la plus récente l'emporte.
    /// </summary>
    public static List<InstalledApp> Store()
    {
        var candidates = new Dictionary<string, (string Full, string Manifest, Version Version, string Scope)>(StringComparer.OrdinalIgnoreCase);
        string windowsApps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");
        var profiles = Profiles();

        void Consider(string full, string? manifest, string scope)
        {
            string[] parts = full.Split('_');
            if (parts.Length < 5 || parts[3].Length > 0 && parts[3] != "~" || IsSystemPackage(parts[0]))
            {
                return;
            }

            // Un « bundle » (…_neutral_~_éditeur) est installé dans le dossier du paquet de l'architecture du PC (…_x64__éditeur).
            manifest ??= (parts[3] == "~"
                    ? new[] { "x64", "arm64", "x86", "neutral" }.Select(arch => Path.Combine(windowsApps, $"{parts[0]}_{parts[1]}_{arch}__{parts[4]}", "AppxManifest.xml"))
                    : new[] { Path.Combine(windowsApps, full, "AppxManifest.xml") })
                .FirstOrDefault(File.Exists);
            if (manifest is null || !File.Exists(manifest))
            {
                return;
            }

            var version = Version.TryParse(parts[1], out var v) ? v : new Version(0, 0);
            if (!candidates.TryGetValue(parts[0], out var known) || version > known.Version)
            {
                candidates[parts[0]] = (full, manifest, version, scope);
            }
        }

        try
        {
            using var store = Registry.LocalMachine.OpenSubKey(AppxStore);
            using (var all = store?.OpenSubKey("Applications"))
            {
                foreach (string full in all?.GetSubKeyNames() ?? Array.Empty<string>())
                {
                    using var k = all!.OpenSubKey(full);
                    Consider(full, k?.GetValue("Path") as string, "Microsoft Store");
                }
            }

            foreach (string sid in store?.GetSubKeyNames().Where(s => Rempart.Core.Util.UserProfiles.IsPerson(s)) ?? Enumerable.Empty<string>())
            {
                using var user = store!.OpenSubKey(sid);
                string who = profiles.TryGetValue(sid, out string? n) ? $"Microsoft Store · {n}" : "Microsoft Store";
                foreach (string full in user?.GetSubKeyNames() ?? Array.Empty<string>())
                {
                    Consider(full, null, who);
                }
            }
        }
        catch
        {
            // inaccessible
        }

        var list = new List<InstalledApp>();
        foreach (var (name, c) in candidates)
        {
            var app = FromPackage(name, c.Full, c.Manifest, c.Scope);
            if (app is not null)
            {
                list.Add(app);
            }
        }

        return list;
    }

    private static readonly string[] SystemPackages =
    {
        "Microsoft.Windows.", "Microsoft.UI.Xaml", "Microsoft.VCLibs", "Microsoft.NET.", "Microsoft.WindowsAppRuntime", "Microsoft.Services.Store",
        "Microsoft.WindowsStore", "Microsoft.StorePurchaseApp", "Microsoft.DesktopAppInstaller", "Microsoft.SecHealthUI", "Microsoft.AAD.",
        "Microsoft.AccountsControl", "Microsoft.LockApp", "Microsoft.ECApp", "Microsoft.CredDialogHost", "Microsoft.AsyncTextService", "MicrosoftWindows.",
        "Microsoft.BioEnrollment", "Microsoft.Win32WebViewHost", "Microsoft.WindowsAppSDK", "windows.", "Windows.", "Microsoft.Advertising.Xaml",
        "Microsoft.Primitives", "Microsoft.VP9VideoExtensions", "Microsoft.HEIFImageExtension", "Microsoft.WebMediaExtensions", "Microsoft.HEVCVideoExtension",
        "Microsoft.Paint", "Microsoft.WindowsNotepad", "Microsoft.WindowsTerminal", "Microsoft.ScreenSketch", "Microsoft.WindowsCalculator",
        "MicrosoftCorporationII.WinAppRuntime", "Microsoft.ApplicationCompatibilityEnhancements", "Microsoft.Edge", "NcsiUwpApp", "c5e2524a-ea46",
        "1527c705-839a-4832", "E2A4F912-2574-4A75-9BB0-0D023378592B", "F46D4000-FD22-4DB4-AC8E-4E1DDDE828FE", "Microsoft.XboxGameCallableUI",
        "Microsoft.XboxIdentityProvider", "Microsoft.MicrosoftEdgeDevToolsClient", "Microsoft.Ink.", "Microsoft.OneDriveSync", "Microsoft.WidgetsPlatformRuntime",
        "Microsoft.StartExperiencesApp", "Microsoft.ApplicationCompatibility", "Microsoft.Winget.", "Microsoft.WinAppRuntime", "Microsoft.Office.ActionsServer",
        "Microsoft.MicrosoftEdge", "Microsoft.LanguageExperiencePack", "Microsoft.DirectXRuntime", "Microsoft.GameInput"
    };

    /// <summary>Applications de Windows qui commencent comme un composant système mais se désinstallent sans risque.</summary>
    private static readonly string[] RemovableInbox = { "Microsoft.Windows.Photos", "Microsoft.Windows.DevHome", "Microsoft.WindowsFeedbackHub" };

    /// <summary>Outils de base de Windows : retirables, avec un mot d'avertissement (réinstallables depuis le Store).</summary>
    private static readonly string[] BasicTools =
        { "Microsoft.Paint", "Microsoft.WindowsNotepad", "Microsoft.WindowsTerminal", "Microsoft.ScreenSketch", "Microsoft.WindowsCalculator" };

    /// <summary>Applications du Store affichées mais protégées : Windows ou d'autres applications en ont besoin.</summary>
    private static readonly (string Prefix, string Reason)[] StoreGuards =
    {
        ("Microsoft.WindowsStore", "Le Microsoft Store installe, met à jour et répare vos applications : Windows en a besoin."),
        ("Microsoft.StorePurchaseApp", "Il gère les achats du Microsoft Store."),
        ("Microsoft.DesktopAppInstaller", "Programme d'installation de Windows (winget) : il installe et met à jour des applications."),
        ("Microsoft.SecHealthUI", "Sécurité Windows : le centre de sécurité du système."),
        ("Microsoft.GamingServices", "Services de jeu Xbox : les jeux du Store et du Game Pass en ont besoin pour démarrer."),
        ("Microsoft.XboxIdentityProvider", "Connexion Xbox : les jeux en ont besoin pour ouvrir votre session.")
    };

    internal static bool IsSystemPackage(string name) =>
        !RemovableInbox.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase)) &&
        !BasicTools.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase)) &&
        !StoreGuards.Any(g => name.StartsWith(g.Prefix, StringComparison.OrdinalIgnoreCase)) &&
        SystemPackages.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase));

    /// <summary>Applications intégrées à Windows par Microsoft (Actualités, Xbox, Clipchamp…) : retirables, Windows sait les réinstaller depuis le Store.</summary>
    private static bool IsMicrosoftInbox(string name) =>
        name.StartsWith("Microsoft.", StringComparison.OrdinalIgnoreCase) || name.StartsWith("MicrosoftCorporationII.", StringComparison.OrdinalIgnoreCase) ||
        name.StartsWith("Clipchamp.", StringComparison.OrdinalIgnoreCase) || name.StartsWith("MSTeams", StringComparison.OrdinalIgnoreCase);

    private static InstalledApp? FromPackage(string name, string fullName, string manifestPath, string scope)
    {
        string xml;
        try
        {
            xml = File.ReadAllText(manifestPath);
        }
        catch
        {
            return null;
        }

        // Frameworks, paquets de ressources et paquets sans application (extensions, codecs) ne sont pas des applications à désinstaller.
        if (Regex.IsMatch(xml, @"<(\w+:)?Framework>\s*true", RegexOptions.IgnoreCase) || Regex.IsMatch(xml, @"<(\w+:)?ResourcePackage>\s*true", RegexOptions.IgnoreCase) ||
            !Regex.IsMatch(xml, @"<(\w+:)?Application\s", RegexOptions.IgnoreCase))
        {
            return null;
        }

        string location = Path.GetDirectoryName(manifestPath)!;
        string display = Resolve(Tag(xml, "DisplayName"), fullName, name) ?? Friendly(name);
        string publisher = Resolve(Tag(xml, "PublisherDisplayName"), fullName, name) ?? (name.Contains('.') ? name[..name.IndexOf('.')] : "");
        string[] parts = fullName.Split('_');
        var app = new InstalledApp
        {
            Id = IdOf("store|" + name),
            Name = display,
            Publisher = publisher,
            Version = parts.Length > 1 ? parts[1] : "",
            InstallLocation = location,
            RegistryKey = fullName,
            Scope = scope,
            Source = AppSource.Store,
            CanQuiet = true,
            IconPath = StoreLogo(manifestPath),
            Kind = IsMicrosoftInbox(name) ? "windows" : "store"
        };

        foreach (var (prefix, reason) in StoreGuards)
        {
            if (name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                app.Protected = true;
                app.ProtectedReason = reason;
                app.Kind = "windows";
            }
        }

        if (BasicTools.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
        {
            app.RiskNote = "Outil de base de Windows. Vous pourrez le réinstaller gratuitement depuis le Microsoft Store.";
        }

        try
        {
            app.InstallDate = Directory.GetCreationTime(location).Date;
        }
        catch
        {
            // date inconnue
        }

        if (FolderSizes.Get(location) is { } bytes)
        {
            app.SizeBytes = bytes;
        }

        return app;
    }

    private static string? Tag(string xml, string tag) =>
        Regex.Match(xml, $@"<(?:\w+:)?{tag}>\s*([^<]+?)\s*</(?:\w+:)?{tag}>", RegexOptions.IgnoreCase) is { Success: true } m ? m.Groups[1].Value : null;

    /// <summary>Texte du manifeste, ressource « ms-resource: » traduite dans la langue de Windows (null si illisible).</summary>
    private static string? Resolve(string? value, string fullName, string name)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        if (!value.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase))
        {
            return value.Trim();
        }

        string rest = value["ms-resource:".Length..];
        var uris = new List<string>();
        if (rest.StartsWith("//", StringComparison.Ordinal))
        {
            uris.Add("ms-resource:" + rest);
        }
        else if (rest.StartsWith('/'))
        {
            uris.Add($"ms-resource://{name}{rest}");
        }
        else
        {
            uris.Add(rest.Contains('/') ? $"ms-resource://{name}/{rest}" : $"ms-resource://{name}/resources/{rest}");
            uris.Add($"ms-resource://{name}/{rest}");
        }

        var buffer = new StringBuilder(512);
        foreach (string uri in uris)
        {
            try
            {
                buffer.Clear();
                if (SHLoadIndirectString($"@{{{fullName}?{uri}}}", buffer, buffer.Capacity, IntPtr.Zero) == 0 && buffer.Length > 0 &&
                    !buffer.ToString().StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase))
                {
                    return buffer.ToString().Trim();
                }
            }
            catch
            {
                // ressource illisible
            }
        }

        return null;
    }

    [DllImport("shlwapi.dll", CharSet = CharSet.Unicode)]
    private static extern int SHLoadIndirectString(string source, StringBuilder output, int size, IntPtr reserved);

    /// <summary>
    /// Logo d'une application du Store : le petit carré de la liste des applications (Square44x44Logo), à la meilleure taille disponible
    /// (de préférence 48 px sans fond), sinon le logo du paquet. Le manifeste ne donne que le nom de base : les vrais fichiers portent un suffixe
    /// (« .targetsize-48_altform-unplated », « .scale-200 »…).
    /// </summary>
    internal static string? StoreLogo(string? manifestPath)
    {
        try
        {
            if (manifestPath is null || !File.Exists(manifestPath))
            {
                return null;
            }

            string dir = Path.GetDirectoryName(manifestPath)!;
            string xml = File.ReadAllText(manifestPath);
            var candidates = new List<string>();
            foreach (Match m in Regex.Matches(xml, @"Square44x44Logo\s*=\s*""([^""]+)""", RegexOptions.IgnoreCase))
            {
                candidates.Add(m.Groups[1].Value);
            }

            foreach (Match m in Regex.Matches(xml, @"Square150x150Logo\s*=\s*""([^""]+)""", RegexOptions.IgnoreCase))
            {
                candidates.Add(m.Groups[1].Value);
            }

            if (Regex.Match(xml, @"<(?:\w+:)?Logo>\s*([^<]+?)\s*</(?:\w+:)?Logo>", RegexOptions.IgnoreCase) is { Success: true } logo)
            {
                candidates.Add(logo.Groups[1].Value);
            }

            foreach (string relative in candidates)
            {
                if (relative.StartsWith("ms-", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                string exact = Path.Combine(dir, relative.Replace('/', '\\'));
                string folder = Path.GetDirectoryName(exact)!;
                string stem = Path.GetFileNameWithoutExtension(exact);
                string ext = Path.GetExtension(exact);
                if (!Directory.Exists(folder))
                {
                    continue;
                }

                string? best = Directory.EnumerateFiles(folder, stem + "*" + ext)
                    .Select(f => (File: f, Score: LogoScore(Path.GetFileNameWithoutExtension(f)[stem.Length..])))
                    .Where(c => c.Score > 0)
                    .OrderByDescending(c => c.Score)
                    .Select(c => c.File)
                    .FirstOrDefault();
                if (best is not null)
                {
                    return best;
                }

                if (File.Exists(exact))
                {
                    return exact;
                }
            }
        }
        catch
        {
            // manifeste illisible : pas de logo
        }

        return null;
    }

    /// <summary>Note d'un suffixe de logo : 48 px sans fond d'abord, puis les tailles proches, puis les échelles.</summary>
    private static int LogoScore(string suffix)
    {
        string s = suffix.ToLowerInvariant();
        if (s.Contains("contrast-"))
        {
            return 0; // thèmes à contraste élevé
        }

        int score = 10;
        if (Regex.Match(s, @"targetsize-(\d+)") is { Success: true } t)
        {
            int size = int.Parse(t.Groups[1].Value, CultureInfo.InvariantCulture);
            score = size == 48 ? 100 : size is >= 32 and <= 64 ? 80 - Math.Abs(size - 48) : size > 64 ? 40 : 20;
        }
        else if (Regex.Match(s, @"scale-(\d+)") is { Success: true } sc)
        {
            int scale = int.Parse(sc.Groups[1].Value, CultureInfo.InvariantCulture);
            score = scale == 100 ? 50 : scale == 200 ? 60 : 30;
        }

        if (s.Contains("altform-unplated"))
        {
            score += 5;
        }

        if (s.Contains("altform-lightunplated"))
        {
            score -= 3;
        }

        return score;
    }

    /// <summary>« Microsoft.ZuneMusic » → « Zune Music », « SpotifyAB.SpotifyMusic » → « Spotify Music ».</summary>
    private static string Friendly(string packageName)
    {
        string n = packageName.Contains('.') ? packageName[(packageName.IndexOf('.') + 1)..] : packageName;
        n = Regex.Replace(n, "(?<=[a-z])(?=[A-Z])", " ").Replace('.', ' ');
        return n.Trim();
    }
}

/// <summary>
/// Taille réelle d'un dossier d'installation (quand l'application ne la déclare pas), mesurée en arrière-plan et gardée en mémoire :
/// la liste s'affiche tout de suite, les tailles arrivent au chargement suivant.
/// </summary>
internal static class FolderSizes
{
    private static readonly ConcurrentDictionary<string, long> Known = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, byte> Queued = new(StringComparer.OrdinalIgnoreCase);
    private static readonly BlockingCollection<string> Pending = new();
    private static Thread? _worker;

    public static long? Get(string dir)
    {
        if (Known.TryGetValue(dir, out long bytes))
        {
            return bytes > 0 ? bytes : null;
        }

        if (dir.Length > 3 && Queued.TryAdd(dir, 0))
        {
            Pending.Add(dir);
            lock (Pending)
            {
                _worker ??= StartWorker();
            }
        }

        return null;
    }

    private static Thread StartWorker()
    {
        var t = new Thread(() =>
        {
            foreach (string dir in Pending.GetConsumingEnumerable())
            {
                Known[dir] = Measure(dir);
            }
        }) { IsBackground = true, Name = "Rempart tailles des applications", Priority = ThreadPriority.Lowest };
        t.Start();
        return t;
    }

    private static long Measure(string dir)
    {
        long total = 0;
        int files = 0;
        try
        {
            if (!Directory.Exists(dir) || Cerbere.CheckPath(dir) is not null && !dir.Contains("WindowsApps", StringComparison.OrdinalIgnoreCase))
            {
                return 0;
            }

            var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
            foreach (var f in new DirectoryInfo(dir).EnumerateFiles("*", options))
            {
                total += f.Length;
                if (++files > 200_000)
                {
                    break;
                }
            }
        }
        catch
        {
            // dossier illisible
        }

        return total;
    }
}
