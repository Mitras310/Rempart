using System;
using System.Collections.Generic;
using System.Globalization;

namespace Rempart.Setup.Engine;

/// <summary>
/// Numéro de version « 1.2.3 » ou « 1.2.3-preview.2 » (règles de semver.org : une pré-version précède la version finale).
/// La partie « +… » ajoutée par la compilation est ignorée.
/// </summary>
internal sealed class SemVer : IComparable<SemVer>
{
    public int Major { get; }
    public int Minor { get; }
    public int Patch { get; }
    public string Prerelease { get; }

    private SemVer(int major, int minor, int patch, string prerelease)
    {
        Major = major;
        Minor = minor;
        Patch = patch;
        Prerelease = prerelease;
    }

    public bool IsPrerelease => Prerelease.Length > 0;

    /// <summary>« 0.2.0 », sans la pré-version.</summary>
    public string Core => $"{Major}.{Minor}.{Patch}";

    public override string ToString() => IsPrerelease ? $"{Core}-{Prerelease}" : Core;

    public static SemVer? TryParse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string value = text!.Trim();
        if (value.StartsWith("v", StringComparison.OrdinalIgnoreCase))
        {
            value = value.Substring(1);
        }

        int plus = value.IndexOf('+');
        if (plus >= 0)
        {
            value = value.Substring(0, plus);
        }

        string prerelease = "";
        int dash = value.IndexOf('-');
        if (dash >= 0)
        {
            prerelease = value.Substring(dash + 1);
            value = value.Substring(0, dash);
            if (prerelease.Length == 0)
            {
                return null;
            }
        }

        string[] parts = value.Split('.');
        if (parts.Length < 2 || parts.Length > 4)
        {
            return null;
        }

        var numbers = new int[3];
        for (int i = 0; i < Math.Min(3, parts.Length); i++)
        {
            if (!int.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out numbers[i]))
            {
                return null;
            }
        }

        return new SemVer(numbers[0], numbers[1], numbers[2], prerelease);
    }

    public int CompareTo(SemVer? other)
    {
        if (other is null)
        {
            return 1;
        }

        int c = Major.CompareTo(other.Major);
        if (c == 0) c = Minor.CompareTo(other.Minor);
        if (c == 0) c = Patch.CompareTo(other.Patch);
        if (c != 0)
        {
            return c;
        }

        if (!IsPrerelease || !other.IsPrerelease)
        {
            return IsPrerelease == other.IsPrerelease ? 0 : IsPrerelease ? -1 : 1;
        }

        string[] a = Prerelease.Split('.');
        string[] b = other.Prerelease.Split('.');
        for (int i = 0; i < Math.Min(a.Length, b.Length); i++)
        {
            bool aNum = int.TryParse(a[i], NumberStyles.None, CultureInfo.InvariantCulture, out int an);
            bool bNum = int.TryParse(b[i], NumberStyles.None, CultureInfo.InvariantCulture, out int bn);
            c = aNum && bNum ? an.CompareTo(bn)
                : aNum ? -1
                : bNum ? 1
                : string.CompareOrdinal(a[i], b[i]);
            if (c != 0)
            {
                return Math.Sign(c);
            }
        }

        return a.Length.CompareTo(b.Length);
    }

    public static IEnumerable<(string A, string B, int Expected)> TruthTable()
    {
        yield return ("0.1.0", "0.2.0", -1);
        yield return ("0.2.0-preview", "0.2.0", -1);
        yield return ("0.2.0-preview", "0.2.0-preview", 0);
        yield return ("0.2.0-preview+abc123", "0.2.0-preview", 0);
        yield return ("0.2.0-preview.2", "0.2.0-preview.10", -1);
        yield return ("0.2.0-alpha", "0.2.0-beta", -1);
        yield return ("1.0.0", "0.9.9", 1);
        yield return ("v0.3.0", "0.2.9", 1);
        yield return ("0.2.0.0", "0.2.0", 0);
    }
}
