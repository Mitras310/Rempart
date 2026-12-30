using System.Security.Cryptography;
using System.Text.Json;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.Core.Util;

namespace Rempart.Service.Core;

/// <summary>
/// Page « Menaces bloquées » : reconstitue, depuis le journal d'activité, tout ce que Rempart a bloqué, arrêté, mis en
/// quarantaine ou mis en pause, explique chaque menace en clair, donne son état actuel, et sait la débloquer proprement.
/// </summary>
public sealed class ThreatHistory
{
    private static readonly Dictionary<ActionTaken, int> Strength = new()
    {
        [ActionTaken.Quarantined] = 5, [ActionTaken.Deleted] = 5, [ActionTaken.Terminated] = 4, [ActionTaken.Blocked] = 3,
        [ActionTaken.Suspended] = 2
    };

    private readonly ProtectionEngine _engine;
    private readonly Dictionary<string, (DateTime Mtime, string Hash)> _hashes = new(StringComparer.OrdinalIgnoreCase);

    public ThreatHistory(ProtectionEngine engine) => _engine = engine;

    public List<ThreatRecord> Build(int days)
    {
        var since = DateTime.UtcNow.AddDays(-Math.Clamp(days, 1, 30));
        var events = new List<ActivityEvent>();
        if (Directory.Exists(RempartPaths.Logs))
        {
            foreach (string file in Directory.EnumerateFiles(RempartPaths.Logs, "activity-*.jsonl"))
            {
                if (File.GetLastWriteTimeUtc(file) < since)
                {
                    continue;
                }

                foreach (string line in ReadShared(file))
                {
                    ActivityEvent? e;
                    try
                    {
                        e = JsonSerializer.Deserialize<ActivityEvent>(line, IpcProtocol.Json);
                    }
                    catch (JsonException)
                    {
                        continue;
                    }

                    if (e is null || e.TimestampUtc < since || e.ThreatName is null || !Strength.ContainsKey(e.Action) ||
                        e.Title.StartsWith("Programme visé ", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    events.Add(e);
                }
            }
        }

        // Un même programme traité plusieurs fois d'affilée (mis en pause puis arrêté…) = une seule menace.
        var records = new List<ThreatRecord>();
        var lastByKey = new Dictionary<string, ThreatRecord>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in events.OrderBy(e => e.TimestampUtc))
        {
            string key = $"{e.Path ?? e.Title}|{e.ThreatName}";
            if (lastByKey.TryGetValue(key, out var previous) && e.TimestampUtc - previous.TimestampUtc < TimeSpan.FromMinutes(3))
            {
                previous.Occurrences++;
                if (Strength[e.Action] >= Strength[previous.Action])
                {
                    previous.Action = e.Action;
                    previous.Title = e.Title;
                    previous.Detail = e.Detail ?? previous.Detail;
                }

                previous.Score = Math.Max(previous.Score, e.Score);
                previous.TimestampUtc = e.TimestampUtc;
                continue;
            }

            var r = new ThreatRecord
            {
                Id = $"{e.TimestampUtc.Ticks}-{e.Seq}",
                TimestampUtc = e.TimestampUtc,
                Title = e.Title,
                Detail = e.Detail,
                ProcessName = e.ProcessName,
                Path = e.Path,
                ShieldId = e.ShieldId,
                Action = e.Action,
                ThreatName = e.ThreatName,
                Score = e.Score
            };
            records.Add(r);
            lastByKey[key] = r;
        }

        var quarantine = _engine.Quarantine.List();
        var result = records.OrderByDescending(r => r.TimestampUtc).Take(500).ToList();
        foreach (var r in result)
        {
            Enrich(r, quarantine);
        }

        return result;
    }

    private void Enrich(ThreatRecord r, List<QuarantineItem> quarantine)
    {
        r.ShieldName = _engine.Shields.FirstOrDefault(s => s.Id == r.ShieldId)?.Name ?? r.ShieldId;
        (r.Family, r.Explanation) = Explain(r.ThreatName ?? "");

        if (!string.IsNullOrEmpty(r.Path))
        {
            var q = quarantine.Where(i => string.Equals(i.OriginalPath, r.Path, StringComparison.OrdinalIgnoreCase))
                .OrderBy(i => Math.Abs((i.QuarantinedUtc - r.TimestampUtc).TotalMinutes)).FirstOrDefault();
            if (q is not null && (r.Action == ActionTaken.Quarantined || Math.Abs((q.QuarantinedUtc - r.TimestampUtc).TotalMinutes) < 10))
            {
                r.QuarantineId = q.Id;
                r.Sha256 = q.Sha256;
                r.Size = q.Size;
            }

            r.FileExists = LocalFile.Exists(r.Path);
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
            r.SystemTool = r.Path.StartsWith(windows, StringComparison.OrdinalIgnoreCase) || ProcessTracker.IsAbusable(r.Path);
            if (r.FileExists)
            {
                var trust = _engine.Trust.Verify(r.Path);
                r.Trust = trust.Level;
                r.Publisher = trust.Signer;
                r.Size ??= new FileInfo(r.Path).Length;
                r.Sha256 ??= HashOf(r.Path);
            }

            r.Trusted = _engine.Exclusions.IsProcessExcluded(r.Path) || _engine.Exclusions.IsPathExcluded(r.Path) ||
                        (r.Sha256 is not null && _engine.Exclusions.IsHashExcluded(r.Sha256));
        }

        string name = DisplayName(r);
        if (r.Trusted)
        {
            r.State = "Approuvé : Rempart ne le bloque plus";
            r.UnblockHint = "Déjà débloqué. Pour annuler, retirez l'exclusion dans « Exclusions et règles ».";
        }
        else if (r.QuarantineId is not null)
        {
            r.State = "En quarantaine (chiffré, inoffensif)";
            r.CanUnblock = true;
            r.UnblockHint = $"{name} sera remis à sa place d'origine et ajouté aux programmes de confiance.";
        }
        else if (r.Action == ActionTaken.Blocked && r.SystemTool)
        {
            r.State = "Lancement empêché : la commande n'a jamais été exécutée";
            r.CanUnblock = r.FileExists;
            r.UnblockHint = $"Ce blocage visait une COMMANDE lancée avec {name}, un outil de Windows. Le débloquer revient à ne plus " +
                            $"surveiller {name} du tout : déconseillé, sauf si Rempart le bloque à tort de façon répétée.";
        }
        else if (r.FileExists)
        {
            r.State = r.Action switch
            {
                ActionTaken.Suspended => "Mis en pause (votre décision était demandée)",
                ActionTaken.Blocked => "Lancement empêché ; le fichier est toujours sur le disque",
                _ => "Arrêté ; le fichier est toujours sur le disque"
            };
            r.CanUnblock = true;
            r.UnblockHint = r.SystemTool
                ? $"{name} est un outil de Windows : le débloquer revient à ne plus surveiller son comportement du tout (déconseillé)."
                : $"Rempart ne bloquera plus {name} (ses fichiers resteront analysés pour les menaces connues).";
        }
        else
        {
            r.State = r.Action == ActionTaken.Deleted ? "Supprimé" : "Le fichier n'existe plus";
            r.UnblockHint = "Le fichier n'existe plus sur le disque : il n'y a rien à débloquer.";
        }
    }

    /// <summary>Débloque des menaces : restauration de quarantaine, mise en confiance, réseau rétabli. Retourne un compte rendu.</summary>
    public List<string> Unblock(IEnumerable<string> ids, bool allowSystemTools)
    {
        var all = Build(30).ToDictionary(r => r.Id);
        var report = new List<string>();
        foreach (string id in ids.Distinct())
        {
            if (!all.TryGetValue(id, out var r))
            {
                report.Add("Élément introuvable dans l'historique (journal de plus de 30 jours ?)");
                continue;
            }

            string name = DisplayName(r);
            if (r.Trusted)
            {
                report.Add($"{name} : déjà débloqué");
                continue;
            }

            if (!r.CanUnblock)
            {
                report.Add($"{name} : {r.UnblockHint}");
                continue;
            }

            if (r.SystemTool && !allowSystemTools)
            {
                report.Add($"{name} : outil de Windows non débloqué (confirmation demandée)");
                continue;
            }

            string done;
            if (r.QuarantineId is not null)
            {
                string restored = _engine.RestoreFromQuarantine(r.QuarantineId, addExclusion: true);
                _engine.Exclusions.Add(ExclusionType.Process, restored, $"Débloqué depuis « Menaces bloquées » ({r.ThreatName})", bind: true);
                done = $"{name} : restauré dans {Path.GetDirectoryName(restored)} et approuvé";
            }
            else
            {
                _engine.Exclusions.Add(ExclusionType.Process, r.Path!, $"Débloqué depuis « Menaces bloquées » ({r.ThreatName})", bind: true);
                if (!r.SystemTool && r.Sha256 is not null)
                {
                    _engine.Exclusions.Add(ExclusionType.Hash, r.Sha256, $"Débloqué depuis « Menaces bloquées » ({name})");
                }

                _engine.Immune.Pardon(r.Sha256, r.ThreatName);
                _engine.Scanner.Invalidate(r.Path!);
                done = $"{name} : approuvé, il ne sera plus bloqué";
            }

            if (r.Path is not null && _engine.Network.GetRules().BlockedApps.Contains(r.Path, StringComparer.OrdinalIgnoreCase))
            {
                _engine.Network.UnblockApp(r.Path);
                done += " ; accès réseau rétabli";
            }

            if (r.Path is not null && _engine.Response.ReleaseApproved(r.Path) > 0)
            {
                done += " ; il repart";
            }

            report.Add(done);
            _engine.Activity.Publish(new ActivityEvent
            {
                Kind = ActivityKind.System,
                Severity = Severity.Medium,
                Title = $"Menace débloquée par l'utilisateur : {name}",
                Detail = done,
                Path = r.Path,
                ProcessName = r.ProcessName,
                Action = ActionTaken.Allowed,
                ThreatName = r.ThreatName
            });
        }

        return report;
    }

    private static string DisplayName(ThreatRecord r) =>
        r.ProcessName is { Length: > 0 } process ? process : Path.GetFileName(r.Path) is { Length: > 0 } file ? file : r.Title;

    /// <summary>Famille de menace et explication pour un non-spécialiste.</summary>
    public static (string Family, string Explanation) Explain(string threatName) => ThreatExplainer.Explain(threatName);

    private string? HashOf(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (info.Length > 200L * 1024 * 1024)
            {
                return null;
            }

            lock (_hashes)
            {
                if (_hashes.TryGetValue(path, out var cached) && cached.Mtime == info.LastWriteTimeUtc)
                {
                    return cached.Hash;
                }
            }

            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            string hash = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
            lock (_hashes)
            {
                _hashes[path] = (info.LastWriteTimeUtc, hash);
            }

            return hash;
        }
        catch
        {
            return null;
        }
    }

    private static IEnumerable<string> ReadShared(string file)
    {
        var lines = new List<string>();
        try
        {
            using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(fs);
            while (reader.ReadLine() is { } line)
            {
                if (line.Length > 0)
                {
                    lines.Add(line);
                }
            }
        }
        catch (IOException)
        {
            // journal en cours de rotation
        }

        return lines;
    }
}
