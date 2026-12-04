using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace Rempart.UI.Services;

/// <summary>Icônes des programmes, lues en arrière-plan (une seule fois par fichier).</summary>
public static class IconCache
{
    private static readonly ConcurrentDictionary<string, ImageSource?> Icons = new(StringComparer.OrdinalIgnoreCase);
    private static readonly BlockingCollection<string> Pending = new();
    private static Thread? _worker;

    /// <summary>Au moins une nouvelle icône est prête (fil d'arrière-plan).</summary>
    public static volatile bool Changed;

    /// <summary>Icône du fichier, ou null (pas encore lue, ou aucune).</summary>
    public static ImageSource? Get(string? path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return null;
        }

        if (Icons.TryGetValue(path, out var icon))
        {
            return icon;
        }

        Icons[path] = null;
        Pending.Add(path);
        if (_worker is null)
        {
            _worker = new Thread(Work) { IsBackground = true, Name = "Rempart icônes", Priority = ThreadPriority.BelowNormal };
            _worker.Start();
        }

        return null;
    }

    private static void Work()
    {
        foreach (string path in Pending.GetConsumingEnumerable())
        {
            try
            {
                if (!File.Exists(path))
                {
                    continue;
                }

                using var icon = System.Drawing.Icon.ExtractAssociatedIcon(path);
                if (icon is not null)
                {
                    var image = Imaging.CreateBitmapSourceFromHIcon(icon.Handle, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
                    image.Freeze();
                    Icons[path] = image;
                    Changed = true;
                }
            }
            catch
            {
                // pas d'icône lisible
            }
        }
    }
}

/// <summary>Fenêtres ouvertes : c'est ce qui distingue une « application » d'un programme en arrière-plan.</summary>
public static class WindowScanner
{
    public sealed record Info(string Title, bool Hung);

    private delegate bool EnumProc(IntPtr hwnd, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumProc proc, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool EnumChildWindows(IntPtr parent, EnumProc proc, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hwnd);

    [DllImport("user32.dll")]
    private static extern bool IsHungAppWindow(IntPtr hwnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowText(IntPtr hwnd, StringBuilder text, int max);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);

    [DllImport("user32.dll")]
    private static extern IntPtr GetWindow(IntPtr hwnd, uint command);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")]
    private static extern IntPtr GetWindowLongPtr(IntPtr hwnd, int index);

    [DllImport("dwmapi.dll")]
    private static extern int DwmGetWindowAttribute(IntPtr hwnd, int attribute, out int value, int size);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hwnd);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hwnd, int command);

    [DllImport("user32.dll")]
    private static extern bool IsIconic(IntPtr hwnd);

    private static readonly Dictionary<int, IntPtr> Handles = new();

    public static Dictionary<int, Info> Scan()
    {
        var found = new Dictionary<int, Info>();
        lock (Handles)
        {
            Handles.Clear();
            try
            {
                EnumWindows((hwnd, _) =>
                {
                    Read(hwnd, found);
                    return true;
                }, IntPtr.Zero);
            }
            catch
            {
                // bureau inaccessible (session verrouillée)
            }
        }

        return found;
    }

    private static void Read(IntPtr hwnd, Dictionary<int, Info> found)
    {
        const int exStyle = -20;
        const long toolWindow = 0x80, appWindow = 0x40000;
        if (!IsWindowVisible(hwnd))
        {
            return;
        }

        long style = GetWindowLongPtr(hwnd, exStyle).ToInt64();
        if ((style & toolWindow) != 0 || GetWindow(hwnd, 4) != IntPtr.Zero && (style & appWindow) == 0)
        {
            return;
        }

        if (DwmGetWindowAttribute(hwnd, 14, out int cloaked, sizeof(int)) == 0 && cloaked != 0)
        {
            return; // application suspendue ou sur un autre bureau virtuel
        }

        var text = new StringBuilder(256);
        GetWindowText(hwnd, text, text.Capacity);
        if (text.Length == 0 || text.ToString() == "Program Manager")
        {
            return;
        }

        GetWindowThreadProcessId(hwnd, out uint pid);
        uint real = pid;
        EnumChildWindows(hwnd, (child, _) =>
        {
            GetWindowThreadProcessId(child, out uint other);
            if (other != pid && other != 0)
            {
                real = other; // application du Store : la vraie fenêtre est celle de l'enfant
                return false;
            }

            return true;
        }, IntPtr.Zero);

        bool hung = IsHungAppWindow(hwnd);
        foreach (uint owner in real == pid ? new[] { pid } : new[] { real })
        {
            if (!found.TryGetValue((int)owner, out var known) || hung && !known.Hung)
            {
                found[(int)owner] = new Info(text.ToString(), hung);
                Handles[(int)owner] = hwnd;
            }
        }
    }

    /// <summary>Met la fenêtre du programme au premier plan.</summary>
    public static bool Activate(int pid)
    {
        IntPtr hwnd;
        lock (Handles)
        {
            if (!Handles.TryGetValue(pid, out hwnd))
            {
                return false;
            }
        }

        if (IsIconic(hwnd))
        {
            ShowWindow(hwnd, 9);
        }

        return SetForegroundWindow(hwnd);
    }
}

/// <summary>Petites actions de l'utilisateur sur un fichier (Explorateur, propriétés).</summary>
public static class ShellActions
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ShellExecuteInfo
    {
        public int cbSize;
        public uint fMask;
        public IntPtr hwnd;
        public string lpVerb;
        public string lpFile;
        public string? lpParameters;
        public string? lpDirectory;
        public int nShow;
        public IntPtr hInstApp;
        public IntPtr lpIDList;
        public string? lpClass;
        public IntPtr hkeyClass;
        public uint dwHotKey;
        public IntPtr hIcon;
        public IntPtr hProcess;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern bool ShellExecuteEx(ref ShellExecuteInfo info);

    [DllImport("shell32.dll", EntryPoint = "#61", CharSet = CharSet.Unicode)]
    private static extern int RunFileDlg(IntPtr owner, IntPtr icon, string? directory, string? title, string? description, uint flags);

    public static void ShowInExplorer(string path)
    {
        if (File.Exists(path))
        {
            System.Diagnostics.Process.Start("explorer.exe", $"/select,\"{path}\"");
        }
        else if (Path.GetDirectoryName(path) is { Length: > 0 } folder && Directory.Exists(folder))
        {
            System.Diagnostics.Process.Start("explorer.exe", $"\"{folder}\"");
        }
        else
        {
            throw new FileNotFoundException("Ce fichier n'existe plus.");
        }
    }

    public static void Properties(string path)
    {
        var info = new ShellExecuteInfo { cbSize = Marshal.SizeOf<ShellExecuteInfo>(), fMask = 0xC, lpVerb = "properties", lpFile = path, nShow = 5 };
        ShellExecuteEx(ref info);
    }

    /// <summary>Boîte « Exécuter » de Windows.</summary>
    public static void RunDialog()
    {
        var owner = Application.Current?.MainWindow is { } w ? new WindowInteropHelper(w).Handle : IntPtr.Zero;
        RunFileDlg(owner, IntPtr.Zero, null, null, null, 0);
    }

    public static void OpenUrl(string url) => System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url) { UseShellExecute = true });
}
