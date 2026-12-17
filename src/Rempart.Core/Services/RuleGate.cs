using System.Diagnostics;
using Rempart.Core.Engine;
using Rempart.Core.Models;
using Rempart.Core.Util;

namespace Rempart.Core.Services;

/// <summary>Résultat d'un contrôle local des règles téléchargées.</summary>
public sealed class RuleGateResult
{
    public int FilesChecked { get; set; }
    public bool Complete { get; set; } = true;
    public List<HeldFile> Held { get; } = new();
}

/// <summary>
/// Contrôle local d'un paquet de règles téléchargé (voir <see cref="RuleHold"/>) : chaque fichier du PC où une règle YARA
/// peut changer le verdict est analysé avec le nouveau paquet ; s'il passe la ligne d'alerte, il est analysé avec l'ancien,
/// et s'il ne la passait pas, les règles nouvelles qui ont réagi sur lui sont mises en observation. Tout reste sur le PC.
/// </summary>
public static class RuleGate
{
    public const int MaxFiles = 60_000;
    public static readonly TimeSpan MaxDuration = TimeSpan.FromMinutes(60);

    /// <summary>
    /// Fichiers du PC où une règle peut changer un verdict : les profils des utilisateurs (Téléchargements, Bureau,
    /// Documents, programmes installés par utilisateur, AppData, puis le reste du profil) et ProgramData, hors des dossiers
    /// d'installation et de Windows, et seulement les types de fichiers que la protection surveille.
    /// </summary>
    public static IEnumerable<string> CandidateFiles()
    {
        string systemRoot = Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\";
        string users = Path.Combine(systemRoot, "Users");
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var skipped = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            RempartPaths.DataRoot.TrimEnd('\\'),
            RempartPaths.InstallDirectory.TrimEnd('\\')
        };

        var profiles = new List<string>();
        try
        {
            foreach (string profile in Directory.EnumerateDirectories(users))
            {
                string name = Path.GetFileName(profile);
                if (name is "Default" or "Default User" or "All Users" ||
                    new DirectoryInfo(profile).Attributes.HasFlag(FileAttributes.ReparsePoint))
                {
                    continue;
                }

                profiles.Add(profile);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }

        var roots = new List<string>();
        foreach (string profile in profiles)
        {
            roots.Add(Path.Combine(profile, "Downloads"));
            roots.Add(Path.Combine(profile, "Desktop"));
            roots.Add(Path.Combine(profile, "Documents"));
            roots.Add(Path.Combine(profile, @"AppData\Local\Programs"));
            roots.Add(Path.Combine(profile, @"AppData\Roaming"));
            roots.Add(Path.Combine(profile, @"AppData\Local"));
        }

        foreach (string profile in profiles)
        {
            roots.Add(profile);
        }

        roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));

        foreach (string root in roots)
        {
            foreach (string file in Walk(root, visited, skipped))
            {
                yield return file;
            }
        }
    }

    private static IEnumerable<string> Walk(string root, HashSet<string> visited, HashSet<string> skipped)
    {
        var stack = new Stack<string>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            string dir = stack.Pop().TrimEnd('\\');
            if (!visited.Add(dir) || skipped.Contains(dir))
            {
                continue;
            }

            string[] files;
            string[] dirs;
            try
            {
                var info = new DirectoryInfo(dir);
                if (!info.Exists || (info.Attributes.HasFlag(FileAttributes.ReparsePoint) && dir != root.TrimEnd('\\')))
                {
                    continue;
                }

                files = Directory.GetFiles(dir);
                dirs = Directory.GetDirectories(dir);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                continue;
            }

            foreach (string file in files)
            {
                if (FileTypeDetector.IsInteresting(file))
                {
                    yield return file;
                }
            }

            for (int i = dirs.Length - 1; i >= 0; i--)
            {
                stack.Push(dirs[i]);
            }
        }
    }

    /// <summary>
    /// Compare l'ancien paquet (<paramref name="before"/>, le moteur en service) et le nouveau (<paramref name="after"/>)
    /// sur les fichiers donnés. Les fichiers qui attendent déjà une décision (<paramref name="alreadyPending"/>) sont passés.
    /// </summary>
    public static RuleGateResult Run(ScanEngine before, ScanEngine after, ScanOptions options, IEnumerable<string> files,
        ISet<string> alreadyPending, Action<int>? progress, CancellationToken ct, int maxFiles = MaxFiles, TimeSpan? maxDuration = null)
    {
        var result = new RuleGateResult();
        var limit = maxDuration ?? MaxDuration;
        var clock = Stopwatch.StartNew();
        var gate = new object();
        int counted = 0;
        var parallel = new ParallelOptions { MaxDegreeOfParallelism = 2, CancellationToken = ct };
        try
        {
            Parallel.ForEach(files, parallel, (path, state) =>
            {
                int n = Interlocked.Increment(ref counted);
                if (n > maxFiles || clock.Elapsed > limit)
                {
                    lock (gate)
                    {
                        result.Complete = false;
                    }

                    state.Stop();
                    return;
                }

                if (n % 500 == 0)
                {
                    progress?.Invoke(n);
                }

                if (alreadyPending.Contains(path))
                {
                    return;
                }

                try
                {
                    var withNew = after.ScanFile(path, options, ct);
                    if (withNew.Score < options.SuspiciousThreshold || withNew.Sha256 is not { Length: > 0 })
                    {
                        return;
                    }

                    var withOld = before.ScanFile(path, options, ct);
                    var rules = RuleHold.RulesToHold(withOld, withNew, options.SuspiciousThreshold);
                    if (rules.Count == 0)
                    {
                        return;
                    }

                    lock (gate)
                    {
                        result.Held.Add(new HeldFile
                        {
                            Path = path, Sha256 = withNew.Sha256, Rules = rules, ScoreBefore = withOld.Score, ScoreAfter = withNew.Score,
                            FoundUtc = DateTime.UtcNow,
                            Descriptions = withNew.Findings.Where(f => rules.Contains(f.RuleId))
                                .Select(f => (f.RuleId, Text: RuleHold.RuleDescription(f.Description))).Where(d => d.Text.Length > 0)
                                .GroupBy(d => d.RuleId, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First().Text, StringComparer.Ordinal)
                        });
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
                {
                }
            });
        }
        catch (OperationCanceledException)
        {
            result.Complete = false;
            throw;
        }

        result.FilesChecked = Math.Min(Volatile.Read(ref counted), maxFiles);
        return result;
    }
}
