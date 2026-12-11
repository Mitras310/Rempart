using System;
using System.Collections;
using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using Rempart.Core.Models;

namespace Rempart.UI.Infrastructure;

internal static class Res
{
    public static Brush Brush(string key) => Application.Current?.TryFindResource(key) as Brush ?? Brushes.Gray;

    /// <summary>Français, avec une espace insécable normale entre les milliers : l'espace fine
    /// par défaut (U+202F) disparaît presque en petite taille (« 45120 » au lieu de « 45 120 »).</summary>
    public static readonly CultureInfo Fr = CreateFr();

    private static CultureInfo CreateFr()
    {
        var culture = (CultureInfo)new CultureInfo("fr-FR").Clone();
        culture.NumberFormat.NumberGroupSeparator = "\u00A0";
        culture.NumberFormat.PercentGroupSeparator = "\u00A0";
        return culture;
    }
}

/// <summary>Traduit à l'affichage un texte venu du service (explications, conseils) quand il figure dans le dictionnaire.</summary>
public sealed class TranslateConverter : IValueConverter
{
    /// <summary>Sans paramètre : traduit le texte lié. Avec un modèle en paramètre (« · {0} bloquée(s) ») : le modèle traduit, rempli avec la valeur.</summary>
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => parameter is string format
        ? Loc.F(format, value)
        : value is string s ? Loc.T(s) : value;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class BoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        bool b = value is bool v && v;
        if (parameter is string s && s == "invert")
        {
            b = !b;
        }

        return b ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class InverseBoolConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => !(value is bool b && b);

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => !(value is bool b && b);
}

public sealed class NullToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        bool visible = value is not null && !(value is string s && string.IsNullOrWhiteSpace(s));
        if (parameter is string p && p == "invert")
        {
            visible = !visible;
        }

        return visible ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class CountToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        int count = value switch
        {
            int i => i,
            long l => (int)Math.Min(l, int.MaxValue),
            ICollection c => c.Count,
            _ => 0
        };
        bool visible = count > 0;
        if (parameter is string p && p == "invert")
        {
            visible = !visible;
        }

        return visible ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>Liaison bidirectionnelle d'un groupe de boutons radio à une valeur (énumération ou chaîne).</summary>
public sealed class EqualsToBoolConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is not null && parameter is not null && string.Equals(value.ToString(), parameter.ToString(), StringComparison.OrdinalIgnoreCase);

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is not true || parameter is null)
        {
            return Binding.DoNothing;
        }

        if (targetType.IsEnum)
        {
            return Enum.Parse(targetType, parameter.ToString()!, ignoreCase: true);
        }

        return parameter.ToString()!;
    }
}

public sealed class EqualsToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        string? p = parameter?.ToString();
        bool invert = p is not null && p.StartsWith('!');
        if (invert)
        {
            p = p![1..];
        }

        bool equal = value is not null && string.Equals(value.ToString(), p, StringComparison.OrdinalIgnoreCase);
        return equal ^ invert ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class SeverityToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (parameter as string == "tint")
        {
            return Tint(value);
        }

        bool soft = parameter as string == "soft";
        return value switch
        {
            Severity.Critical or Severity.High => Res.Brush(soft ? "DangerSoftBrush" : "DangerBrush"),
            Severity.Medium => Res.Brush(soft ? "WarningSoftBrush" : "WarningBrush"),
            Severity.Low => Res.Brush(soft ? "InfoSoftBrush" : "InfoBrush"),
            _ => Res.Brush(soft ? "NeutralSoftBrush" : "TextMutedBrush")
        };
    }

    /// <summary>Teinte douce de la couleur de gravité, depuis le coin supérieur gauche (fond des bandeaux et notifications).</summary>
    private object Tint(object value)
    {
        var c = Convert(value, typeof(Brush), "", CultureInfo.InvariantCulture) is SolidColorBrush b ? b.Color : Colors.Gray;
        var tint = new RadialGradientBrush { Center = new Point(0, 0), GradientOrigin = new Point(0, 0), RadiusX = 0.95, RadiusY = 1.3 };
        tint.GradientStops.Add(new GradientStop(Color.FromArgb(0x2E, c.R, c.G, c.B), 0));
        tint.GradientStops.Add(new GradientStop(Color.FromArgb(0x00, c.R, c.G, c.B), 1));
        tint.Freeze();
        return tint;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class ActivityGlyphConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        ActivityKind.Detection => "",
        ActivityKind.ProcessStart or ActivityKind.ProcessStop => "",
        ActivityKind.FileScan => "",
        ActivityKind.Network => "",
        ActivityKind.Ransomware => "",
        ActivityKind.Spyware => "",
        ActivityKind.Script => "",
        ActivityKind.Quarantine => "",
        ActivityKind.Scan => "",
        _ => ""
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class ProtectionStateToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        string mode = parameter as string ?? "";
        var state = value is ProtectionState s ? s : ProtectionState.Unknown;
        return mode switch
        {
            "hero" => state switch
            {
                ProtectionState.Protected => Res.Brush("HeroProtectedBrush"),
                ProtectionState.Threat => Res.Brush("HeroDangerBrush"),
                _ => Res.Brush("HeroWarningBrush")
            },
            "soft" => state switch
            {
                ProtectionState.Protected => Res.Brush("AccentSoftBrush"),
                ProtectionState.Threat => Res.Brush("DangerSoftBrush"),
                _ => Res.Brush("WarningSoftBrush")
            },
            _ => state switch
            {
                ProtectionState.Protected => Res.Brush("AccentBrush"),
                ProtectionState.Threat => Res.Brush("DangerBrush"),
                ProtectionState.Unknown => Res.Brush("TextMutedBrush"),
                _ => Res.Brush("WarningBrush")
            }
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class ProtectionStateToGlyphConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        ProtectionState.Protected => "",
        ProtectionState.Threat => "",
        ProtectionState.AtRisk => "",
        _ => ""
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class ProtectionStateToColorConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        ProtectionState.Protected => Color.FromRgb(0x2E, 0xE6, 0xA6),
        ProtectionState.Threat => Color.FromRgb(0xFF, 0x4D, 0x6A),
        ProtectionState.Unknown => Color.FromRgb(0x5E, 0x6A, 0x7E),
        _ => Color.FromRgb(0xFF, 0xB5, 0x47)
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class ShieldStatusToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        bool soft = parameter as string == "soft";
        return value switch
        {
            ShieldStatus.Active => Res.Brush(soft ? "AccentSoftBrush" : "AccentBrush"),
            ShieldStatus.Degraded or ShieldStatus.Starting => Res.Brush(soft ? "WarningSoftBrush" : "WarningBrush"),
            ShieldStatus.Error => Res.Brush(soft ? "DangerSoftBrush" : "DangerBrush"),
            _ => Res.Brush(soft ? "NeutralSoftBrush" : "TextMutedBrush")
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class ShieldStatusToTextConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => Loc.T(value switch
    {
        ShieldStatus.Active => "Actif",
        ShieldStatus.Degraded => "Mode dégradé",
        ShieldStatus.Starting => Loc.IsEnglish ? "Starting" : "Démarrage", // « Démarrage » seul se traduit « Startup » ailleurs
        ShieldStatus.Error => "Erreur",
        _ => "Désactivé"
    });

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class VerdictToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        bool soft = parameter as string == "soft";
        return value switch
        {
            Verdict.Malicious => Res.Brush(soft ? "DangerSoftBrush" : "DangerBrush"),
            Verdict.Suspicious => Res.Brush(soft ? "WarningSoftBrush" : "WarningBrush"),
            _ => Res.Brush(soft ? "AccentSoftBrush" : "AccentBrush")
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class VerdictToTextConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        Verdict.Malicious => "Malveillant",
        Verdict.Suspicious => "Suspect",
        _ => "Sain"
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class ActionToTextConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        ActionTaken.Quarantined => "Mis en quarantaine",
        ActionTaken.Terminated => "Processus arrêté",
        ActionTaken.Suspended => "Mis en pause",
        ActionTaken.Blocked => "Bloqué",
        ActionTaken.NetworkBlocked => "Réseau coupé",
        ActionTaken.Resumed => "Autorisé",
        ActionTaken.Allowed => "Autorisé",
        ActionTaken.Restored => "Restauré",
        ActionTaken.Deleted => "Supprimé",
        ActionTaken.Logged => "Signalé",
        _ => ""
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class TrustToTextConverter : IValueConverter
{
    public static string Format(TrustLevel trust) => Loc.T(trust switch
    {
        TrustLevel.Microsoft => "Microsoft",
        TrustLevel.Signed => "Signé",
        TrustLevel.Unsigned => "Non signé",
        TrustLevel.InvalidSignature => "Signature invalide",
        TrustLevel.UntrustedSignature => "Signature non approuvée",
        _ => "—"
    });

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value is TrustLevel trust ? Format(trust) : "—";

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class TrustToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        TrustLevel.Microsoft or TrustLevel.Signed => Res.Brush("AccentBrush"),
        TrustLevel.InvalidSignature => Res.Brush("DangerBrush"),
        TrustLevel.Unsigned or TrustLevel.UntrustedSignature => Res.Brush("WarningBrush"),
        _ => Res.Brush("TextMutedBrush")
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>« il y a 3 min », « il y a 2 h », « hier »...</summary>
public sealed class TimeAgoConverter : IValueConverter
{
    public static string Format(DateTime? utc)
    {
        if (utc is null || utc.Value == default)
        {
            return Loc.T("jamais");
        }

        var span = DateTime.UtcNow - DateTime.SpecifyKind(utc.Value, DateTimeKind.Utc);
        if (span.TotalSeconds < 45)
        {
            return Loc.T("à l'instant");
        }

        if (span.TotalMinutes < 60)
        {
            return Loc.F("il y a {0} min", (int)Math.Max(1, span.TotalMinutes));
        }

        if (span.TotalHours < 24)
        {
            return Loc.F("il y a {0} h", (int)span.TotalHours);
        }

        if (span.TotalDays < 2)
        {
            return Loc.T("hier");
        }

        if (span.TotalDays < 30)
        {
            return Loc.F("il y a {0} jours", (int)span.TotalDays);
        }

        return DateTime.SpecifyKind(utc.Value, DateTimeKind.Utc).ToLocalTime().ToString(Loc.IsEnglish ? "MMM d, yyyy" : "d MMM yyyy", Loc.Culture);
    }

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => Format(value as DateTime?);

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class LocalTimeConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is not DateTime dt || dt == default)
        {
            return "";
        }

        string format = Loc.T(parameter as string ?? "HH:mm:ss"); // le format de date lui-même a sa version anglaise
        return DateTime.SpecifyKind(dt, DateTimeKind.Utc).ToLocalTime().ToString(format, Loc.Culture);
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class NumberConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        long l => l.ToString("N0", Loc.Culture),
        int i => i.ToString("N0", Loc.Culture),
        double d => d.ToString("N0", Loc.Culture),
        _ => "0"
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class FileNameConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is not string path || path.Length == 0)
        {
            return "";
        }

        string name = System.IO.Path.GetFileName(path.TrimEnd('\\'));
        return name.Length == 0 ? path : name;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class ExclusionTypeToTextConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        ExclusionType.File => "Fichier",
        ExclusionType.Folder => "Dossier",
        ExclusionType.Process => "Processus",
        ExclusionType.Hash => "Empreinte",
        _ => ""
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class BytesConverter : IValueConverter
{
    public static string Format(long bytes)
    {
        string[] units = Loc.IsEnglish ? new[] { "B", "KB", "MB", "GB", "TB" } : new[] { "o", "Ko", "Mo", "Go", "To" };
        double size = bytes;
        int unit = 0;
        while (size >= 1024 && unit < units.Length - 1)
        {
            size /= 1024;
            unit++;
        }

        return unit == 0 ? $"{bytes} {units[0]}" : $"{size.ToString("0.#", Loc.Culture)} {units[unit]}";
    }

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value is long l ? Format(l) : "";

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}
