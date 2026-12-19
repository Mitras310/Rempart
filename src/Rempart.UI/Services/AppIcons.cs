using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;
using Rempart.Core.Engine;
using Rempart.Core.Models;

namespace Rempart.UI.Services;

/// <summary>
/// Vraies icônes des applications installées (Désinstalleur), lues en arrière-plan et gardées en mémoire, avec la signature
/// de leur programme principal. Ordre d'essai pour l'icône :
/// 1. l'icône déclarée par l'application (DisplayIcon « app.exe,2 », .ico, logo PNG du Store) ;
/// 2. l'icône que Windows Installer garde pour le produit (ProductIcon, applications MSI) ;
/// 3. le raccourci du menu Démarrer qui lance l'application (même dossier, ou même nom) ;
/// 4. le programme principal trouvé dans son dossier d'installation ;
/// 5. son désinstalleur, s'il n'est pas générique.
/// Rien de tout cela : l'interface montre un repère sobre (initiales ou pictogramme de la famille).
/// </summary>
public static class AppIcons
{
    private sealed record Job(string Key, InstalledApp App, Action<ImageSource>? IconDone, Action<TrustInfo>? TrustDone);

    private static readonly ConcurrentDictionary<string, ImageSource?> Cache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, string> Sources = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, TrustInfo> Trusts = new(StringComparer.OrdinalIgnoreCase);
    private static readonly BlockingCollection<Job> Pending = new();
    private static readonly BlockingCollection<Job> PendingTrust = new();
    private static readonly object Gate = new();
    private static readonly TrustVerifier Verifier = new();
    private static readonly Lazy<List<Shortcut>> StartMenu = new(ReadStartMenu, LazyThreadSafetyMode.ExecutionAndPublication);
    private static Thread? _worker;

    private const int Size = 64;

    /// <summary>
    /// Demande l'icône de l'application, puis la signature de son programme ; les rappels sont faits sur le fil de l'interface.
    /// </summary>
    public static void Request(InstalledApp app, Action<ImageSource>? iconDone, Action<TrustInfo>? trustDone = null)
    {
        string key = KeyOf(app);
        bool iconKnown = Cache.TryGetValue(key, out var known);
        bool trustKnown = Trusts.TryGetValue(key, out var trust);
        if (iconKnown && known is not null)
        {
            iconDone?.Invoke(known);
        }

        if (trustKnown)
        {
            trustDone?.Invoke(trust!);
        }

        if ((iconKnown || iconDone is null) && (trustKnown || trustDone is null))
        {
            return;
        }

        if (!iconKnown && iconDone is not null)
        {
            Pending.Add(new Job(key, app, iconDone, null));
        }

        if (!trustKnown && trustDone is not null)
        {
            PendingTrust.Add(new Job(key, app, null, trustDone)); // après toutes les icônes : elles s'affichent d'abord
        }

        lock (Gate)
        {
            if (_worker is null)
            {
                _worker = new Thread(Work) { IsBackground = true, Name = "Rempart icônes des applications", Priority = ThreadPriority.BelowNormal };
                _worker.SetApartmentState(ApartmentState.STA); // l'interpréteur de l'Explorateur (shell32) le demande
                _worker.Start();
            }
        }
    }

    /// <summary>Lecture immédiate (sur le fil appelant) : sert à la démonstration et aux captures.</summary>
    public static ImageSource? Load(InstalledApp app)
    {
        string key = KeyOf(app);
        if (Cache.TryGetValue(key, out var known))
        {
            return known;
        }

        var (image, source) = Find(app);
        Cache[key] = image;
        Sources[key] = source;
        return image;
    }

    /// <summary>Signature du programme principal, lue immédiatement (captures, rapport).</summary>
    public static TrustInfo LoadTrust(InstalledApp app)
    {
        string key = KeyOf(app);
        if (!Trusts.TryGetValue(key, out var trust))
        {
            trust = Trust(app);
            Trusts[key] = trust;
        }

        return trust;
    }

    /// <summary>D'où vient l'icône d'une application déjà lue (rapport de couverture des captures).</summary>
    public static string SourceOf(InstalledApp app) => Sources.TryGetValue(KeyOf(app), out var s) ? s : "";

    private static string KeyOf(InstalledApp app) => app.Id.Length > 0 ? app.Id : app.Name;

    private static void Work()
    {
        var queues = new[] { Pending, PendingTrust };
        while (true)
        {
            BlockingCollection<Job>.TakeFromAny(queues, out Job? taken);
            if (taken is not { } job)
            {
                continue;
            }

            if (job.IconDone is { } iconDone)
            {
                if (!Cache.TryGetValue(job.Key, out var image))
                {
                    (image, string source) = Find(job.App);
                    Cache[job.Key] = image;
                    Sources[job.Key] = source;
                }

                if (image is not null)
                {
                    var img = image;
                    Application.Current?.Dispatcher.BeginInvoke(() => iconDone(img));
                }
            }

            if (job.TrustDone is { } trustDone)
            {
                if (!Trusts.TryGetValue(job.Key, out var trust))
                {
                    trust = Trust(job.App);
                    Trusts[job.Key] = trust;
                }

                var t = trust;
                Application.Current?.Dispatcher.BeginInvoke(() => trustDone(t));
            }
        }
    }

    // ------------------------------------------------------------------ Icône

    private static (ImageSource? Image, string Source) Find(InstalledApp app)
    {
        try
        {
            if (app.IconPath is { Length: > 0 } declared && FromFile(declared, app.IconIndex) is { } first)
            {
                return (first, app.Source == AppSource.Store ? "logo du Store" : "icône déclarée");
            }

            if (app.Source == AppSource.Store)
            {
                return (null, "");
            }

            if (InstallerIcon(app) is { } msi && FromFile(msi.Path, msi.Index) is { } second)
            {
                return (second, "Windows Installer");
            }

            if (FromStartMenu(app) is { } third)
            {
                return (third, "menu Démarrer");
            }

            if (MainProgram(app) is { } exe && FromFile(exe, 0) is { } fourth)
            {
                return (fourth, "programme principal");
            }

            if (UninstallerIcon(app) is { } uninstaller && FromFile(uninstaller, 0) is { } fifth)
            {
                return (fifth, "désinstalleur");
            }
        }
        catch
        {
            // pas d'icône lisible : le repère de secours reste affiché
        }

        return (null, "");
    }

    private static ImageSource? FromFile(string path, int index)
    {
        path = Environment.ExpandEnvironmentVariables(path.Trim().Trim('"'));
        if (!Rempart.Core.Util.LocalFile.Exists(path))
        {
            return null;
        }

        string ext = Path.GetExtension(path).ToLowerInvariant();
        if (ext is ".png" or ".jpg" or ".jpeg" or ".bmp")
        {
            var bitmap = new BitmapImage();
            bitmap.BeginInit();
            bitmap.CacheOption = BitmapCacheOption.OnLoad;
            bitmap.CreateOptions = BitmapCreateOptions.IgnoreColorProfile;
            bitmap.DecodePixelWidth = Size * 2;
            bitmap.UriSource = new Uri(path);
            bitmap.EndInit();
            bitmap.Freeze();
            return bitmap;
        }

        if (SHDefExtractIconW(path, index, 0, out IntPtr large, out IntPtr small, (uint)(Size | (16 << 16))) == 0 && large != IntPtr.Zero)
        {
            try
            {
                return FromHandle(large);
            }
            finally
            {
                DestroyIcon(large);
                if (small != IntPtr.Zero)
                {
                    DestroyIcon(small);
                }
            }
        }

        if (index != 0)
        {
            return null;
        }

        var info = new ShFileInfo();
        if (SHGetFileInfoW(path, 0, ref info, (uint)Marshal.SizeOf<ShFileInfo>(), ShgfiIcon | ShgfiLargeIcon) != IntPtr.Zero && info.hIcon != IntPtr.Zero)
        {
            try
            {
                return FromHandle(info.hIcon);
            }
            finally
            {
                DestroyIcon(info.hIcon);
            }
        }

        return null;
    }

    private static ImageSource FromHandle(IntPtr icon)
    {
        var image = Imaging.CreateBitmapSourceFromHIcon(icon, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
        image.Freeze();
        return image;
    }

    /// <summary>
    /// L'icône que Windows Installer a copiée pour un produit MSI (souvent C:\Windows\Installer\{code}\ARPPRODUCTICON.exe),
    /// rangée sous le code produit « compressé » (chaque bloc du GUID retourné).
    /// </summary>
    private static (string Path, int Index)? InstallerIcon(InstalledApp app)
    {
        string? code = app.ProductCode;
        if (string.IsNullOrEmpty(code) && Regex.Match(app.RegistryKey, @"\{[0-9A-Fa-f-]{36}\}$") is { Success: true } m)
        {
            code = m.Value;
        }

        if (code is null || PackGuid(code) is not { } packed)
        {
            return null;
        }

        foreach (var (hive, path) in new[]
                 {
                     (Registry.LocalMachine, @"SOFTWARE\Classes\Installer\Products\" + packed),
                     (Registry.CurrentUser, @"Software\Microsoft\Installer\Products\" + packed)
                 })
        {
            try
            {
                using var key = hive.OpenSubKey(path);
                if (key?.GetValue("ProductIcon") is string icon && icon.Length > 0)
                {
                    return SplitIcon(icon);
                }
            }
            catch
            {
                // clé illisible : source suivante
            }
        }

        return null;
    }

    internal static string? PackGuid(string guid)
    {
        string hex = new string(guid.Where(Uri.IsHexDigit).ToArray());
        if (hex.Length != 32)
        {
            return null;
        }

        var sb = new StringBuilder(32);
        sb.Append(new string(hex[..8].Reverse().ToArray()));
        sb.Append(new string(hex[8..12].Reverse().ToArray()));
        sb.Append(new string(hex[12..16].Reverse().ToArray()));
        for (int i = 16; i < 32; i += 2)
        {
            sb.Append(hex[i + 1]).Append(hex[i]);
        }

        return sb.ToString().ToUpperInvariant();
    }

    private static (string Path, int Index) SplitIcon(string value)
    {
        value = value.Trim();
        var m = Regex.Match(value, @"^""?(?<p>.+?)""?\s*,\s*(?<i>-?\d+)$");
        return m.Success ? (m.Groups["p"].Value, int.Parse(m.Groups["i"].Value)) : (value.Trim('"'), 0);
    }

    // ------------------------------------------------------------------ Menu Démarrer

    private sealed record Shortcut(string File, string Stem, string? Target, string? IconFile, int IconIndex);

    private static readonly string[] NotLaunchers =
    {
        "uninstall", "désinstall", "desinstall", "readme", "lisez", "help", "aide", "manual", "manuel", "website", "site web", "license", "licence",
        "documentation", "release notes", "what's new", "support", "repair", "réparer", "configure", "settings"
    };

    private static List<Shortcut> ReadStartMenu()
    {
        var list = new List<Shortcut>();
        foreach (var folder in new[] { Environment.SpecialFolder.CommonPrograms, Environment.SpecialFolder.Programs })
        {
            string root = Environment.GetFolderPath(folder);
            if (!Directory.Exists(root))
            {
                continue;
            }

            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(root, "*.lnk", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, MaxRecursionDepth = 4 })
                    .Take(4000).ToList();
            }
            catch
            {
                continue;
            }

            foreach (string file in files)
            {
                string stem = Path.GetFileNameWithoutExtension(file);
                if (NotLaunchers.Any(n => stem.Contains(n, StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                var (target, iconFile, iconIndex) = ResolveLink(file);
                list.Add(new Shortcut(file, stem, target, iconFile, iconIndex));
            }
        }

        return list;
    }

    /// <summary>Le raccourci qui lance l'application : celui qui vise son dossier, sinon celui qui porte son nom.</summary>
    private static ImageSource? FromStartMenu(InstalledApp app)
    {
        var shortcuts = StartMenu.Value;
        if (shortcuts.Count == 0)
        {
            return null;
        }

        string? dir = app.InstallLocation is { Length: > 3 } d ? d.TrimEnd('\\') + "\\" : null;
        string name = Simplify(StripVersion(app.Name));
        Shortcut? best = null;
        int bestScore = 0;
        foreach (var s in shortcuts)
        {
            string stem = Simplify(StripVersion(s.Stem));
            int score = 0;
            if (dir is not null && s.Target is { } t && t.StartsWith(dir, StringComparison.OrdinalIgnoreCase) && t.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                && !NotMain.Any(n => Path.GetFileNameWithoutExtension(t).Contains(n, StringComparison.OrdinalIgnoreCase)))
            {
                score = 4;
            }

            if (stem.Length >= 3 && name.Length >= 3)
            {
                if (stem == name)
                {
                    score = Math.Max(score, 5);
                }
                else if (stem.Length >= 4 && (name.StartsWith(stem) || stem.StartsWith(name)))
                {
                    score = Math.Max(score, score > 0 ? 6 : 3);
                }
            }

            if (score > bestScore)
            {
                best = s;
                bestScore = score;
            }
        }

        if (best is null)
        {
            return null;
        }

        if (best.IconFile is { Length: > 0 } icon && FromFile(icon, best.IconIndex) is { } fromIcon)
        {
            return fromIcon;
        }

        return best.Target is { Length: > 0 } target && FromFile(target, 0) is { } fromTarget ? fromTarget : FromFile(best.File, 0);
    }

    private static (string? Target, string? IconFile, int IconIndex) ResolveLink(string file)
    {
        object? link = null;
        try
        {
            link = new ShellLinkCoClass();
            ((IPersistFile)link).Load(file, 0);
            var shell = (IShellLinkW)link;
            var sb = new StringBuilder(1024);
            shell.GetPath(sb, sb.Capacity, IntPtr.Zero, 0);
            string? target = sb.Length > 0 ? Environment.ExpandEnvironmentVariables(sb.ToString()) : null;
            var icon = new StringBuilder(1024);
            shell.GetIconLocation(icon, icon.Capacity, out int index);
            string? iconFile = icon.Length > 0 ? Environment.ExpandEnvironmentVariables(icon.ToString()) : null;
            return (target, iconFile, index);
        }
        catch
        {
            return (null, null, 0);
        }
        finally
        {
            if (link is not null)
            {
                Marshal.FinalReleaseComObject(link);
            }
        }
    }

    private static string Simplify(string s) => new string(s.Where(char.IsLetterOrDigit).ToArray()).ToLowerInvariant();

    /// <summary>« 7-Zip 24.08 (x64) » → « 7-Zip » ; « Mozilla Firefox (x64 fr) » → « Mozilla Firefox ».</summary>
    private static string StripVersion(string name)
    {
        string s = Regex.Replace(name, @"\s*\((?:x64|x86|64-bit|32-bit|64 bits|32 bits|[a-z]{2}(?:-[A-Z]{2})?|x64 [a-z]{2}(?:-[A-Z]{2})?|x86 [a-z]{2}(?:-[A-Z]{2})?)\)", "",
            RegexOptions.IgnoreCase);
        s = Regex.Replace(s, @"\s+v?\d+(?:[.\-]\d+)+.*$", "");
        return s.Trim();
    }

    // ------------------------------------------------------------------ Programme principal

    private static readonly string[] NotMain =
    {
        "unins", "uninst", "setup", "install", "update", "updater", "crash", "report", "helper", "elevat", "service", "svc", "launcher_", "notif",
        "vcredist", "dxsetup", "redist", "repair", "cleanup", "bugreport", "maintenance", "squirrel"
    };

    /// <summary>
    /// Le programme principal de l'application : l'exécutable de son icône déclarée, sinon celui de son dossier dont le nom ressemble
    /// le plus à l'application (un niveau de sous-dossier compris : « app-1.2.3 », « bin », « Application »…), sinon le plus gros.
    /// </summary>
    public static string? MainExecutable(InstalledApp app)
    {
        if (app.IconPath is { Length: > 0 } icon)
        {
            string p = Environment.ExpandEnvironmentVariables(icon.Trim().Trim('"'));
            if (p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(p)
                && !NotMain.Any(n => Path.GetFileNameWithoutExtension(p).Contains(n, StringComparison.OrdinalIgnoreCase)))
            {
                return p;
            }
        }

        return MainProgram(app);
    }

    /// <summary>
    /// Dossier d'une installation qui ne le déclare pas (souvent les paquets MSI) : « Program Files\&lt;nom&gt; », « Program Files\&lt;éditeur&gt;\&lt;nom&gt; »
    /// ou « Program Files\&lt;premier mot&gt;\&lt;nom&gt; »,
    /// seulement si le nom correspond exactement.
    /// </summary>
    private static string? GuessFolder(InstalledApp app)
    {
        string stem = StripVersion(app.Name).Trim();
        if (stem.Length < 3 || stem.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
        {
            return null;
        }

        string publisher = new string(app.Publisher.TakeWhile(c => char.IsLetterOrDigit(c) || c == ' ').ToArray()).Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .FirstOrDefault() ?? "";
        var roots = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs")
        };
        foreach (string root in roots.Where(r => r.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            string direct = Path.Combine(root, stem);
            if (Directory.Exists(direct))
            {
                return direct;
            }

            if (publisher.Length > 1 && Path.Combine(root, publisher, stem) is var nested && Directory.Exists(nested))
            {
                return nested;
            }

            // « EpsonNet Print » → Program Files\EpsonNet\EpsonNet Print
            if (stem.Split(' ', StringSplitOptions.RemoveEmptyEntries) is { Length: > 1 } words && Path.Combine(root, words[0], stem) is var family &&
                Directory.Exists(family))
            {
                return family;
            }
        }

        return null;
    }

    private static string? MainProgram(InstalledApp app)
    {
        if (app.Source != AppSource.Bureau)
        {
            return null;
        }

        string? dir = app.InstallLocation is { Length: > 3 } declared && Directory.Exists(declared) ? declared
            : string.IsNullOrWhiteSpace(app.InstallLocation) ? GuessFolder(app) : null;
        if (dir is null)
        {
            return null;
        }

        string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (dir.StartsWith(win, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var exes = new List<string>();
        try
        {
            exes.AddRange(Directory.EnumerateFiles(dir, "*.exe", SearchOption.TopDirectoryOnly).Take(80));
            foreach (string sub in Directory.EnumerateDirectories(dir).Take(40))
            {
                if (exes.Count > 200)
                {
                    break;
                }

                exes.AddRange(Directory.EnumerateFiles(sub, "*.exe", SearchOption.TopDirectoryOnly).Take(40));
            }
        }
        catch
        {
            if (exes.Count == 0)
            {
                return null;
            }
        }

        var useful = exes.Where(e => !NotMain.Any(n => Path.GetFileNameWithoutExtension(e).Contains(n, StringComparison.OrdinalIgnoreCase))).ToList();
        if (useful.Count == 0)
        {
            return null;
        }

        string name = Simplify(app.Name);
        string? firstWord = app.Name.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() is { } w ? Simplify(w) : null;
        string top = dir.TrimEnd('\\');

        return useful
            .Select(e => (File: e, Stem: Simplify(Path.GetFileNameWithoutExtension(e)), Top: string.Equals(Path.GetDirectoryName(e), top, StringComparison.OrdinalIgnoreCase)))
            .OrderByDescending(c => c.Stem.Length > 1 && name.Contains(c.Stem) ? 3 : firstWord is { Length: > 1 } fw && c.Stem.Contains(fw) ? 2 : 0)
            .ThenByDescending(c => c.Top)
            .ThenByDescending(c => SafeLength(c.File))
            .Select(c => c.File)
            .First();
    }

    private static long SafeLength(string file)
    {
        try
        {
            return new FileInfo(file).Length;
        }
        catch
        {
            return 0;
        }
    }

    /// <summary>Le désinstalleur porte souvent l'icône de l'application (NSIS, offres groupées…), sauf les désinstalleurs génériques.</summary>
    private static string? UninstallerIcon(InstalledApp app)
    {
        if (app.IsMsi || string.IsNullOrWhiteSpace(app.UninstallString))
        {
            return null;
        }

        string cmd = Environment.ExpandEnvironmentVariables(app.UninstallString.Trim());
        string exe = cmd.StartsWith('"') && cmd.IndexOf('"', 1) is > 1 and var end ? cmd[1..end]
            : cmd.IndexOf(".exe", StringComparison.OrdinalIgnoreCase) is >= 0 and var i ? cmd[..(i + 4)] : cmd;
        string stem = Path.GetFileNameWithoutExtension(exe);
        return stem.StartsWith("unins", StringComparison.OrdinalIgnoreCase) || stem.Equals("msiexec", StringComparison.OrdinalIgnoreCase) ||
               stem.Equals("rundll32", StringComparison.OrdinalIgnoreCase) || stem.Equals("MsiExec", StringComparison.OrdinalIgnoreCase)
            ? null
            : exe;
    }

    // ------------------------------------------------------------------ Signature

    private static TrustInfo Trust(InstalledApp app)
    {
        if (app.Source == AppSource.Store)
        {
            return new TrustInfo(TrustLevel.Signed, string.IsNullOrWhiteSpace(app.Publisher) ? null : app.Publisher, "Paquet signé du Microsoft Store");
        }

        try
        {
            if (MainExecutable(app) is { } exe)
            {
                return Verifier.Verify(exe);
            }
        }
        catch
        {
            // signature illisible
        }

        return new TrustInfo(TrustLevel.Unknown, null, "Programme principal introuvable");
    }

    // ------------------------------------------------------------------ shell32

    private const uint ShgfiIcon = 0x100;
    private const uint ShgfiLargeIcon = 0x0;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ShFileInfo
    {
        public IntPtr hIcon;
        public int iIcon;
        public uint dwAttributes;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szDisplayName;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 80)]
        public string szTypeName;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SHDefExtractIconW(string iconFile, int index, uint flags, out IntPtr large, out IntPtr small, uint size);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SHGetFileInfoW(string path, uint attributes, ref ShFileInfo info, uint size, uint flags);

    [DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr icon);

    [ComImport]
    [Guid("00021401-0000-0000-C000-000000000046")]
    private class ShellLinkCoClass
    {
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("000214F9-0000-0000-C000-000000000046")]
    private interface IShellLinkW
    {
        void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder file, int cch, IntPtr findData, uint flags);
        void GetIDList(out IntPtr ppidl);
        void SetIDList(IntPtr pidl);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder name, int cch);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string name);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder dir, int cch);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string dir);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder args, int cch);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string args);
        void GetHotkey(out short hotkey);
        void SetHotkey(short hotkey);
        void GetShowCmd(out int showCmd);
        void SetShowCmd(int showCmd);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder iconPath, int cch, out int iconIndex);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string iconPath, int iconIndex);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string relPath, uint reserved);
        void Resolve(IntPtr hwnd, uint flags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string file);
    }
}
