using System.Runtime.InteropServices;
using System.Text;

namespace Rempart.Core.Util;

/// <summary>Convertit les chemins noyau (\Device\HarddiskVolume3\...) fournis par ETW en chemins Win32 (C:\...).</summary>
public static class NtPathConverter
{
    private static volatile KeyValuePair<string, string>[] _map = Array.Empty<KeyValuePair<string, string>>();
    private static DateTime _lastRefresh = DateTime.MinValue;
    private static readonly object Lock = new();

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDeviceW(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);

    public static void Refresh()
    {
        var list = new List<KeyValuePair<string, string>>();
        foreach (var drive in DriveInfo.GetDrives())
        {
            string letter = drive.Name.TrimEnd('\\');
            var sb = new StringBuilder(1024);
            if (QueryDosDeviceW(letter, sb, sb.Capacity) != 0)
            {
                list.Add(new KeyValuePair<string, string>(sb.ToString(), letter));
            }
        }

        _map = list.OrderByDescending(kv => kv.Key.Length).ToArray();
        _lastRefresh = DateTime.UtcNow;
    }

    /// <summary>Chemin Win32 (C:\...) → chemin noyau (\Device\HarddiskVolumeN\...).</summary>
    public static string ToNtPath(string dosPath)
    {
        if (string.IsNullOrEmpty(dosPath) || dosPath.Length < 2 || dosPath[1] != ':')
        {
            return dosPath;
        }

        if (_map.Length == 0 || (DateTime.UtcNow - _lastRefresh).TotalSeconds > 60)
        {
            lock (Lock)
            {
                Refresh();
            }
        }

        string letter = dosPath[..2];
        foreach (var kv in _map)
        {
            if (kv.Value.Equals(letter, StringComparison.OrdinalIgnoreCase))
            {
                return kv.Key + dosPath[2..];
            }
        }

        return dosPath;
    }

    public static string ToDosPath(string? ntPath)
    {
        if (string.IsNullOrEmpty(ntPath))
        {
            return string.Empty;
        }

        if (ntPath.Length >= 3 && ntPath[1] == ':' && ntPath[2] == '\\')
        {
            return ntPath;
        }

        if (ntPath.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            return ntPath[4..];
        }

        if (ntPath.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
        {
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), ntPath[12..]);
        }

        if (ntPath.StartsWith(@"\Device\Mup\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + ntPath[12..];
        }

        if ((DateTime.UtcNow - _lastRefresh).TotalSeconds > 60)
        {
            lock (Lock)
            {
                if ((DateTime.UtcNow - _lastRefresh).TotalSeconds > 60)
                {
                    Refresh();
                }
            }
        }

        foreach (var kv in _map)
        {
            if (ntPath.StartsWith(kv.Key, StringComparison.OrdinalIgnoreCase) &&
                (ntPath.Length == kv.Key.Length || ntPath[kv.Key.Length] == '\\'))
            {
                return kv.Value + ntPath[kv.Key.Length..];
            }
        }

        return ntPath;
    }
}
