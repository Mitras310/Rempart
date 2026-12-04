using System.Runtime.InteropServices;
using System.Text;

namespace Rempart.Service.Network;

/// <summary>
/// Sites bloqués : section balisée du fichier « hosts » de Windows. Le reste du fichier n'est jamais touché.
/// Limite connue : un navigateur réglé sur un DNS chiffré (DoH) n'utilise pas ce fichier.
/// </summary>
internal static class HostsFile
{
    private const string Begin = "# >>> Rempart : sites bloqués (section gérée par Rempart)";
    private const string End = "# <<< Rempart";

    private static string PathOf => Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts");

    [DllImport("dnsapi.dll")]
    private static extern bool DnsFlushResolverCache();

    /// <summary>Texte du fichier une fois la section remplacée (testable sans toucher au système).</summary>
    public static string Merge(string current, IReadOnlyCollection<string> sites)
    {
        string newline = current.Contains("\r\n") || current.Length == 0 ? "\r\n" : "\n";
        var lines = current.Replace("\r\n", "\n").Split('\n').ToList();
        int begin = lines.FindIndex(l => l.StartsWith("# >>> Rempart", StringComparison.Ordinal));
        if (begin >= 0)
        {
            int end = lines.FindIndex(begin, l => l.StartsWith("# <<< Rempart", StringComparison.Ordinal));
            lines.RemoveRange(begin, (end < 0 ? lines.Count : end + 1) - begin);
            while (lines.Count > begin && lines.Count > 0 && lines[^1].Length == 0)
            {
                lines.RemoveAt(lines.Count - 1);
            }

            lines.Add("");
        }

        if (sites.Count > 0)
        {
            while (lines.Count > 0 && lines[^1].Length == 0)
            {
                lines.RemoveAt(lines.Count - 1);
            }

            lines.Add("");
            lines.Add(Begin);
            foreach (string site in sites.SelectMany(s => s.StartsWith("www.", StringComparison.OrdinalIgnoreCase) ? new[] { s } : new[] { s, "www." + s })
                         .Distinct(StringComparer.OrdinalIgnoreCase))
            {
                lines.Add("0.0.0.0 " + site);
                lines.Add(":: " + site);
            }

            lines.Add(End);
            lines.Add("");
        }

        return string.Join(newline, lines);
    }

    /// <summary>Applique la liste. Vrai si le fichier a changé.</summary>
    public static bool Apply(IReadOnlyCollection<string> sites)
    {
        string path = PathOf;
        // Latin1 : chaque octet du reste du fichier est conservé tel quel (la section n'utilise que « é », sans conséquence).
        string current = File.Exists(path) ? File.ReadAllText(path, Encoding.Latin1) : "";
        if (sites.Count == 0 && !current.Contains("# >>> Rempart", StringComparison.Ordinal))
        {
            return false;
        }

        string next = Merge(current, sites);
        if (next == current)
        {
            return false;
        }

        if (File.Exists(path) && File.GetAttributes(path) is var attributes && (attributes & FileAttributes.ReadOnly) != 0)
        {
            File.SetAttributes(path, attributes & ~FileAttributes.ReadOnly);
        }

        File.WriteAllText(path, next, Encoding.Latin1);
        DnsFlushResolverCache();
        return true;
    }
}
