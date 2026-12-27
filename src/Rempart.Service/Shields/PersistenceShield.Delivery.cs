using System.Diagnostics;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Investigation;

namespace Rempart.Service.Shields;

/// <summary>
/// Ce qui vient d'être livré par un programme venu d'Internet, puis inscrit au démarrage : un interpréteur rien qu'à lui (Python,
/// Node, Java…) avec son script, ou un script seul. Un logiciel honnête inscrit son propre programme. La signature du programme
/// téléchargé n'y change rien : un certificat s'achète ou se vole, et l'interpréteur déposé, lui, est toujours signé et honnête.
/// Rapprochement par les dates (le fichier naît juste après le lancement) : c'est une question posée à l'utilisateur, jamais une preuve.
/// </summary>
public sealed partial class PersistenceShield
{
    /// <summary>Ce qui a été livré : l'interpréteur (null : un script seul), son script s'il est connu, et l'explication.</summary>
    internal sealed record Delivery(string? Interpreter, string? Script, string Reason);

    /// <summary>Au-delà, un fichier n'est plus rapproché du programme lancé avant lui.</summary>
    internal static readonly TimeSpan DeliveryWindow = TimeSpan.FromMinutes(30);

    /// <summary>Script seul : inscrit aussitôt né, donc par un programme (quelqu'un qui écrit son script met plus longtemps).</summary>
    private static readonly TimeSpan RegisteredAtOnce = TimeSpan.FromMinutes(2);

    /// <summary>L'heure d'un lancement est notée à la réception de l'événement, un peu après le vrai départ.</summary>
    private static readonly TimeSpan ClockSlack = TimeSpan.FromSeconds(5);

    private static readonly HashSet<string> PortableInterpreters = new(StringComparer.OrdinalIgnoreCase)
    {
        "python.exe", "pythonw.exe", "node.exe", "java.exe", "javaw.exe", "autoit3.exe", "autoit3_x64.exe", "AutoHotkey.exe",
        "AutoHotkey32.exe", "AutoHotkey64.exe", "AutoHotkeyU32.exe", "AutoHotkeyU64.exe", "php.exe", "php-win.exe", "ruby.exe", "rubyw.exe",
        "perl.exe", "wperl.exe", "lua.exe", "deno.exe", "bun.exe"
    };

    /// <summary>
    /// Windows annonce un lancement jusqu'à une seconde ou deux après coup : un virus rapide est inscrit au démarrage AVANT que Rempart
    /// sache qu'il a été lancé (labo du 22/12 : une seconde entre les deux). Une inscription sans autre indice, dont le fichier vient de
    /// naître, attend donc quelques secondes son explication.
    /// </summary>
    private static readonly TimeSpan ExplanationDelay = TimeSpan.FromSeconds(4);

    /// <summary>Inscriptions qui attendent leur explication (clé → première fois vue). Lu et écrit par la seule comparaison périodique.</summary>
    private readonly Dictionary<string, DateTime> _unexplained = new(StringComparer.OrdinalIgnoreCase);

    private bool StillUnexplained(string key, Entry entry, Entry? previous)
    {
        var now = DateTime.UtcNow;
        bool seen = _unexplained.TryGetValue(key, out var first);
        if (seen && now - first >= ExplanationDelay || ToChange(entry, previous) is not { } change)
        {
            _unexplained.Remove(key);
            return false;
        }

        var exclusions = new ExclusionManagerView(p => Engine.Exclusions.IsPathExcluded(p) || Engine.Exclusions.IsProcessExcluded(p));
        var verdict = PersistenceAnalyzer.Evaluate(change, Engine.Scanner, Engine.CurrentScanOptions(), exclusions);
        if (verdict.Score >= Engine.Settings.Thresholds.Suspicious || !IsNewborn(verdict, change.NewData, now) || JustDelivered(verdict, change.NewData, exclusions) is not null)
        {
            _unexplained.Remove(key);
            return false;
        }

        if (!seen)
        {
            _unexplained[key] = now;
        }

        return true;
    }

    /// <summary>L'interpréteur livré avec son script, ou le script seul, est-il né il y a moins de deux minutes ?</summary>
    internal static bool IsNewborn(PersistenceVerdict verdict, string? command, DateTime now)
    {
        try
        {
            string? file = OwnRuntime(verdict.Exe, command, p => FileVersionInfo.GetVersionInfo(p).OriginalFilename) is { } own ? own.Script ?? own.Interpreter
                : IsLoneScript(verdict.Target) ? verdict.Target : null;
            return file is not null && now - Rempart.Core.Util.Arrival.Utc(file) <= RegisteredAtOnce;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    private static bool IsLoneScript(string? path) =>
        path is not null && (IsScriptFile(path) || Vigilance.PortableScriptExtensions.Contains(Path.GetExtension(path))) &&
        PersistenceAnalyzer.IsUserWritable(path) && File.Exists(path);

    private Delivery? JustDelivered(PersistenceVerdict verdict, string? command, ExclusionManagerView exclusions) =>
        JustDelivered(verdict, command, exclusions, p => Engine.Settings.VigilanceBrain ? Engine.Vigilance.Recall(p, DateTime.UtcNow) : null,
            Engine.ProcessShield.InternetLaunches, DateTime.UtcNow);

    internal static Delivery? JustDelivered(PersistenceVerdict verdict, string? command, ExclusionManagerView exclusions, Func<string, Lineage?> recall,
        IEnumerable<InternetLaunch> launches, DateTime now)
    {
        try
        {
            if (OwnRuntime(verdict.Exe, command, p => FileVersionInfo.GetVersionInfo(p).OriginalFilename) is { } own)
            {
                if (exclusions.IsExcluded(own.Interpreter) || own.Script is not null && exclusions.IsExcluded(own.Script))
                {
                    return null;
                }

                // Sorti d'une archive que l'utilisateur a ouverte lui-même, ou téléchargé par lui : un logiciel portable. Signalé comme avant, sans pause.
                if (recall(own.Script ?? own.Interpreter) is { } lineage && lineage.Kind is not (RiskKind.Archive or RiskKind.Download) && now - lineage.Utc <= Vigilance.FreshLineage)
                {
                    return new Delivery(own.Interpreter, own.Script, $"démarre avec son propre interpréteur, {lineage.Clue}");
                }

                return DeliveredBy(own.Script is null ? [own.Interpreter] : [own.Interpreter, own.Script], launches, now) is { } source
                    ? new Delivery(own.Interpreter, own.Script,
                        $"démarre avec son propre interpréteur, arrivé juste après le lancement de « {source} », un programme venu d'Internet")
                    : null;
            }

            return verdict.Target is { } script && IsLoneScript(script) && !exclusions.IsExcluded(script) &&
                   now - Rempart.Core.Util.Arrival.Utc(script) <= RegisteredAtOnce && DeliveredBy([script], launches, now) is { } from
                ? new Delivery(null, script, $"script arrivé juste après le lancement de « {from} », un programme venu d'Internet")
                : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    /// <summary>Note d'une livraison : la question est posée (script seul), et le programme mis en pause (son propre interpréteur) ; jamais plus.</summary>
    internal static PersistenceVerdict Ask(PersistenceVerdict verdict, Delivery delivery, int malicious, int suspicious) => verdict with
    {
        Score = Math.Max(verdict.Score, delivery.Interpreter is null ? suspicious : Math.Min(malicious - 1, suspicious + 15)),
        Reason = $"{verdict.Reason} ; {delivery.Reason}",
        Target = delivery.Script ?? verdict.Target
    };

    /// <summary>
    /// La commande lance-t-elle un interpréteur rangé dans un dossier de l'utilisateur, avec un script du MÊME logiciel (ou un module,
    /// « -m ») ? Un script à soi, ailleurs que chez l'interpréteur, est l'usage ordinaire de Python ou de Node : non.
    /// </summary>
    internal static (string Interpreter, string? Script)? OwnRuntime(string? exe, string? command, Func<string, string?> originalName)
    {
        if (string.IsNullOrEmpty(exe) || !PersistenceAnalyzer.IsUserWritable(exe) || !File.Exists(exe))
        {
            return null;
        }

        string? script = ToolAbuse.Split(Environment.ExpandEnvironmentVariables(command ?? "")).Select(a => a.Trim('"', '\'', ' '))
            .FirstOrDefault(a => a.Length > 3 && a[1] == ':' && a[2] == '\\' && !a.Equals(exe, StringComparison.OrdinalIgnoreCase) && File.Exists(a));
        if (PortableInterpreters.Contains(Path.GetFileName(exe)))
        {
            return script is null || SameSoftware(exe, script) ? (exe, script) : null;
        }

        // Interpréteur rebaptisé : son vrai nom reste écrit dans le fichier. Seulement avec un script : un logiciel construit à partir
        // d'un interpréteur garde parfois ce nom, mais il se lance tout seul.
        return script is not null && SameSoftware(exe, script) && PortableInterpreters.Contains(originalName(exe)?.Trim() ?? "")
            ? (exe, script)
            : null;
    }

    /// <summary>Les deux fichiers sont-ils rangés dans le dossier d'un même logiciel (et pas seulement dans AppData ou Téléchargements) ?</summary>
    private static bool SameSoftware(string a, string b)
    {
        for (string? folder = Path.GetDirectoryName(a); folder is not null; folder = Path.GetDirectoryName(folder))
        {
            if (b.StartsWith(folder.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
            {
                return !HoldsManyThings(folder);
            }
        }

        return false;
    }

    /// <summary>Dossier où cohabitent des fichiers sans rapport : racine d'un disque, compte de l'utilisateur, AppData, Bureau…</summary>
    private static bool HoldsManyThings(string folder) =>
        Path.GetDirectoryName(folder) is not { } parent || Path.GetFileName(parent).Equals("Users", StringComparison.OrdinalIgnoreCase) ||
        Path.GetFileName(folder).Equals("Users", StringComparison.OrdinalIgnoreCase) || NameOfShared.Contains(Path.GetFileName(folder)) ||
        SharedFolders.Any(s => folder.Equals(s, StringComparison.OrdinalIgnoreCase));

    /// <summary>Nom du dernier programme venu d'Internet lancé juste avant la naissance de ces fichiers (tous nés après lui), ou null.</summary>
    internal static string? DeliveredBy(IReadOnlyList<string> files, IEnumerable<InternetLaunch> launches, DateTime now)
    {
        var births = files.Select(Rempart.Core.Util.Arrival.Utc).ToList();
        var oldest = births.Min();
        if (now - oldest > DeliveryWindow)
        {
            return null;
        }

        return launches.Where(l => now - l.StartUtc <= DeliveryWindow && oldest >= l.StartUtc - ClockSlack && !files.Contains(l.Image, StringComparer.OrdinalIgnoreCase))
            .OrderByDescending(l => l.StartUtc).Select(l => Path.GetFileName(l.Image)).FirstOrDefault();
    }
}

/// <summary>Programme venu d'Internet et lancé récemment (retenu même s'il est déjà terminé, ou s'il a effacé son propre fichier).</summary>
internal sealed record InternetLaunch(string Image, DateTime StartUtc);
