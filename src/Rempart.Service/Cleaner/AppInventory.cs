using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Rempart.Core.Models;
using Rempart.Core.Util;

namespace Rempart.Service.Cleaner;

/// <summary>Inventaire des applications installées (registre de désinstallation de tous les comptes, et Microsoft Store).</summary>
internal static class AppInventory
{
    private const string UninstallKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall";
    private const string UninstallKey32 = @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

    private static readonly Regex Kb = new(@"\bKB\d{6,8}\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>Applications que Cerbère refuse de désinstaller (Windows en dépend).</summary>
    private static readonly string[] ProtectedNames =
    {
        "Rempart", "Microsoft Edge", "Microsoft Edge Update", "Microsoft Update Health Tools", "Windows Driver Package", "Intel(R) Management Engine",
        "Microsoft GameInput", "Windows PC Health Check", "Microsoft Windows Desktop Runtime"
    };

    /// <summary>Composants partagés : désinstallables, mais d'autres programmes en ont souvent besoin.</summary>
    private static readonly string[] SharedPrefixes =
    {
        "Microsoft Visual C++", "Microsoft .NET", "Microsoft ASP.NET", "Microsoft Edge WebView2", "Microsoft Windows Desktop Runtime", "Java ",
        "Java(TM)", "DirectX", "Microsoft XNA", "Vulkan Run Time", "NVIDIA PhysX", "Python Launcher", "Microsoft Access database engine",
        "Microsoft OLE DB", "Microsoft ODBC", "Microsoft System CLR Types", "Windows SDK", "Universal CRT", "OpenAL", "Microsoft VC++"
    };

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
        var profiles = UserProfiles.GetAll().ToDictionary(p => p.Sid, p => Path.GetFileName(p.ProfilePath), StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (string sid in Registry.Users.GetSubKeyNames().Where(s => s.StartsWith("S-1-5-21-") && !s.EndsWith("_Classes")))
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

        return list;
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

        if (k.GetValue("InstallDate") is string date && DateTime.TryParseExact(date, "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d))
        {
            app.InstallDate = d;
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

        foreach (string p in ProtectedNames)
        {
            if (app.Name.StartsWith(p, StringComparison.OrdinalIgnoreCase))
            {
                app.Protected = true;
                app.ProtectedReason = app.Name.StartsWith("Rempart", StringComparison.OrdinalIgnoreCase)
                    ? "C'est Rempart lui-même : désinstallez-le avec son propre programme."
                    : "Windows en a besoin pour fonctionner.";
            }
        }

        if (app.Publisher.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) &&
            (app.Name.Contains("Windows", StringComparison.OrdinalIgnoreCase) && !app.Name.Contains("Windows App SDK", StringComparison.OrdinalIgnoreCase) ||
             app.Name.Contains("Update for", StringComparison.OrdinalIgnoreCase)))
        {
            app.Protected = true;
            app.ProtectedReason ??= "Composant de Windows.";
        }

        foreach (string p in SharedPrefixes)
        {
            if (app.Name.StartsWith(p, StringComparison.OrdinalIgnoreCase))
            {
                app.Shared = true;
                app.SharedReason = "Composant partagé : d'autres programmes (jeux, logiciels) en ont souvent besoin.";
            }
        }

        return app;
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

        string p = Environment.ExpandEnvironmentVariables(path.Trim().Trim('"')).TrimEnd('\\');
        return p.Length >= 3 && p[1] == ':' ? p : null;
    }

    public static string IdOf(string text) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text.ToLowerInvariant())))[..16].ToLowerInvariant();

    // ------------------------------------------------------------------ Microsoft Store

    /// <summary>Paquets Store « utilisateur » (pas les frameworks ni les composants de Windows).</summary>
    public static List<InstalledApp> Store()
    {
        var list = new List<InstalledApp>();
        const string all = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications";
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(all);
            foreach (string full in key?.GetSubKeyNames() ?? Array.Empty<string>())
            {
                using var k = key!.OpenSubKey(full);
                string? path = k?.GetValue("Path") as string;
                var app = FromPackage(full, path);
                if (app is not null)
                {
                    list.Add(app);
                }
            }
        }
        catch
        {
            // inaccessible
        }

        return list.GroupBy(a => a.Name).Select(g => g.First()).ToList();
    }

    private static readonly string[] SystemPackages =
    {
        "Microsoft.Windows.", "Microsoft.UI.Xaml", "Microsoft.VCLibs", "Microsoft.NET.", "Microsoft.WindowsAppRuntime", "Microsoft.Services.Store",
        "Microsoft.WindowsStore", "Microsoft.StorePurchaseApp", "Microsoft.DesktopAppInstaller", "Microsoft.SecHealthUI", "Microsoft.AAD.",
        "Microsoft.AccountsControl", "Microsoft.LockApp", "Microsoft.ECApp", "Microsoft.CredDialogHost", "Microsoft.AsyncTextService", "MicrosoftWindows.",
        "Microsoft.BioEnrollment", "Microsoft.Win32WebViewHost", "Microsoft.WindowsAppSDK", "windows.", "Windows.", "Microsoft.Advertising.Xaml",
        "Microsoft.Primitives", "Microsoft.VP9VideoExtensions", "Microsoft.HEIFImageExtension", "Microsoft.WebMediaExtensions", "Microsoft.HEVCVideoExtension",
        "Microsoft.Paint", "Microsoft.WindowsNotepad", "Microsoft.WindowsTerminal", "Microsoft.ScreenSketch", "Microsoft.WindowsCalculator",
        "MicrosoftCorporationII.WinAppRuntime", "Microsoft.ApplicationCompatibilityEnhancements", "Microsoft.Edge", "NcsiUwpApp", "c5e2524a-ea46"
    };

    private static InstalledApp? FromPackage(string fullName, string? manifestPath)
    {
        string[] parts = fullName.Split('_');
        if (parts.Length < 2)
        {
            return null;
        }

        string name = parts[0];
        if (SystemPackages.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase)) || fullName.Contains("_neutral_~_", StringComparison.Ordinal) && name.Contains("Framework"))
        {
            return null;
        }

        string? location = manifestPath is null ? null : Path.GetDirectoryName(manifestPath);
        return new InstalledApp
        {
            Id = IdOf("store|" + name),
            Name = Friendly(name),
            Publisher = name.Contains('.') ? name[..name.IndexOf('.')] : "",
            Version = parts[1],
            InstallLocation = location,
            RegistryKey = fullName,
            Scope = "Microsoft Store",
            Source = AppSource.Store,
            CanQuiet = true,
            IconPath = StoreLogo(manifestPath)
        };
    }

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

            if (Regex.Match(xml, @"<Logo>\s*([^<]+?)\s*</Logo>", RegexOptions.IgnoreCase) is { Success: true } logo)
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
