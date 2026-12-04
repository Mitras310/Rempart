using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Rempart.Core.Models;

namespace Rempart.UI.Services;

/// <summary>
/// Vraies icônes des applications installées (Désinstalleur), lues en arrière-plan et gardées en mémoire.
/// Ordre d'essai : l'icône déclarée par l'application (« app.exe,2 », .ico, logo PNG du Store), puis le programme principal
/// trouvé dans son dossier d'installation, puis son désinstalleur s'il n'est pas générique.
/// </summary>
public static class AppIcons
{
    private sealed record Job(string Key, InstalledApp App, Action<ImageSource> Done);

    private static readonly ConcurrentDictionary<string, ImageSource?> Cache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly BlockingCollection<Job> Pending = new();
    private static readonly object Gate = new();
    private static Thread? _worker;

    private const int Size = 48;

    /// <summary>Demande l'icône de l'application ; <paramref name="done"/> est appelé sur le fil de l'interface quand elle est prête.</summary>
    public static void Request(InstalledApp app, Action<ImageSource> done)
    {
        string key = app.Id.Length > 0 ? app.Id : app.Name;
        if (Cache.TryGetValue(key, out var known))
        {
            if (known is not null)
            {
                done(known);
            }

            return;
        }

        Pending.Add(new Job(key, app, done));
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
        string key = app.Id.Length > 0 ? app.Id : app.Name;
        if (Cache.TryGetValue(key, out var known))
        {
            return known;
        }

        var image = Find(app);
        Cache[key] = image;
        return image;
    }

    private static void Work()
    {
        foreach (var job in Pending.GetConsumingEnumerable())
        {
            ImageSource? image;
            if (!Cache.TryGetValue(job.Key, out image))
            {
                image = Find(job.App);
                Cache[job.Key] = image;
            }

            if (image is not null)
            {
                var done = job.Done;
                var img = image;
                Application.Current?.Dispatcher.BeginInvoke(() => done(img));
            }
        }
    }

    private static ImageSource? Find(InstalledApp app)
    {
        try
        {
            if (app.IconPath is { Length: > 0 } declared && FromFile(declared, app.IconIndex) is { } first)
            {
                return first;
            }

            if (app.Source == AppSource.Bureau && MainProgram(app) is { } exe && FromFile(exe, 0) is { } second)
            {
                return second;
            }

            if (UninstallerIcon(app) is { } uninstaller && FromFile(uninstaller, 0) is { } third)
            {
                return third;
            }
        }
        catch
        {
            // pas d'icône lisible : le monogramme reste affiché
        }

        return null;
    }

    private static ImageSource? FromFile(string path, int index)
    {
        if (!File.Exists(path))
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

    private static readonly string[] NotMain =
    {
        "unins", "uninst", "setup", "install", "update", "updater", "crash", "report", "helper", "elevat", "service", "svc", "launcher_", "notif",
        "vcredist", "dxsetup", "redist", "repair", "cleanup", "bugreport", "maintenance"
    };

    /// <summary>Le programme principal dans le dossier d'installation : celui dont le nom ressemble le plus à l'application, sinon le plus gros.</summary>
    private static string? MainProgram(InstalledApp app)
    {
        if (app.InstallLocation is not { Length: > 3 } dir || !Directory.Exists(dir))
        {
            return null;
        }

        var exes = new List<string>();
        try
        {
            exes.AddRange(Directory.EnumerateFiles(dir, "*.exe", SearchOption.TopDirectoryOnly).Take(80));
            if (exes.Count == 0)
            {
                foreach (string sub in new[] { "bin", "app", "Application", "program" })
                {
                    string p = Path.Combine(dir, sub);
                    if (Directory.Exists(p))
                    {
                        exes.AddRange(Directory.EnumerateFiles(p, "*.exe", SearchOption.TopDirectoryOnly).Take(80));
                    }
                }
            }
        }
        catch
        {
            return null;
        }

        var useful = exes.Where(e => !NotMain.Any(n => Path.GetFileNameWithoutExtension(e).Contains(n, StringComparison.OrdinalIgnoreCase))).ToList();
        if (useful.Count == 0)
        {
            return null;
        }

        string Simplify(string s) => new string(s.Where(char.IsLetterOrDigit).ToArray()).ToLowerInvariant();
        string name = Simplify(app.Name);
        string? firstWord = app.Name.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() is { } w ? Simplify(w) : null;

        return useful
            .Select(e => (File: e, Stem: Simplify(Path.GetFileNameWithoutExtension(e))))
            .OrderByDescending(c => c.Stem.Length > 1 && name.Contains(c.Stem) ? 3 : firstWord is { Length: > 1 } fw && c.Stem.Contains(fw) ? 2 : 0)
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

    /// <summary>Le désinstalleur porte souvent l'icône de l'application (NSIS…), sauf les désinstalleurs génériques (Inno Setup, msiexec).</summary>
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
        return stem.StartsWith("unins", StringComparison.OrdinalIgnoreCase) || stem.Equals("msiexec", StringComparison.OrdinalIgnoreCase) || stem.Equals("rundll32", StringComparison.OrdinalIgnoreCase)
            ? null
            : exe;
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
}
