using System.Text.RegularExpressions;

namespace Rempart.Core.Util;

/// <summary>Correspondance de chemins avec jokers * et ? (insensible à la casse).</summary>
public static class Wildcard
{
    public static bool HasWildcards(string pattern) => pattern.IndexOfAny(new[] { '*', '?' }) >= 0;

    public static Regex ToRegex(string pattern)
    {
        string escaped = Regex.Escape(pattern).Replace(@"\*", ".*").Replace(@"\?", ".");
        return new Regex("^" + escaped + "$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    }

    public static string NormalizePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        path = Environment.ExpandEnvironmentVariables(path.Trim().Trim('"'));
        try
        {
            if (!HasWildcards(path))
            {
                path = Path.GetFullPath(path);
            }
        }
        catch
        {
            // Chemin non normalisable : conservé tel quel
        }

        return path.TrimEnd('\\');
    }
}
