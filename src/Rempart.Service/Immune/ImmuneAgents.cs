using System.Buffers;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Immune;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Agents;

namespace Rempart.Service.Immune;

// ------------------------------------------------------------------ Messages échangés avec les agents immunitaires

internal sealed class DendraJob
{
    /// <summary>Le contenu lui-même voyage à part : <see cref="AgentPayload"/>.</summary>
    public string Name { get; set; } = "";
}

internal sealed class PlasmaJob
{
    public Specimen Specimen { get; set; } = new();
    public ImmuneSouvenir? Parent { get; set; }
    public string? SelfPath { get; set; }
    public bool NegativeSelection { get; set; } = true;
}

internal sealed class ThymosJob
{
    public SelfDepth Depth { get; set; } = SelfDepth.Standard;
    public string OutPath { get; set; } = "";
    public List<Antibody> Antibodies { get; set; } = new();
}

internal sealed class ThymosResult
{
    public int Files { get; set; }
    public long Fragments { get; set; }
    public long Bytes { get; set; }
    public double Seconds { get; set; }
    public double Fill { get; set; }
    public List<Antibody> Educated { get; set; } = new();
}

internal sealed class NemesisJob
{
    public HuntScope Scope { get; set; }
    public List<ImmuneSouvenir> Souvenirs { get; set; } = new();
    public List<ImmuneTolerance> Tolerances { get; set; } = new();
    public ImmuneSettings Settings { get; set; } = new();

    /// <summary>Chemins précis à examiner (traque ciblée), sinon le territoire de <see cref="Scope"/>.</summary>
    public List<string>? Paths { get; set; }
}

internal sealed class NemesisHit
{
    public string Path { get; set; } = "";
    public string? Sha256 { get; set; }
    public int Score { get; set; }
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
}

internal sealed class NemesisResult
{
    public int Files { get; set; }
    public int Matches { get; set; }
    public double Seconds { get; set; }
}

internal sealed class PhagosJob
{
    public string? Sha256 { get; set; }
    public string? SamplePath { get; set; }
    public bool Clean { get; set; }
}

internal sealed class Debris
{
    public string Kind { get; set; } = "";
    public string Location { get; set; } = "";
    public string Detail { get; set; } = "";
    public bool Removed { get; set; }
}

internal sealed class PhagosResult
{
    public List<Debris> Debris { get; set; } = new();
}

/// <summary>
/// Le travail des agents immunitaires. Chaque fonction tourne dans le programme de l'agent (RempartDendra.exe…), ou dans
/// le service si ce programme manque.
/// </summary>
internal static class ImmuneAgents
{
    public static void Register()
    {
        AgentWork.Register("dendra", Dendra);
        AgentWork.Register("plasma", Plasma);
        AgentWork.Register("thymos", Thymos);
        AgentWork.Register("nemesis", Nemesis);
        AgentWork.Register("phagos", Phagos);
    }

    private static T Read<T>(JsonElement e) where T : new() => e.Deserialize<T>(IpcProtocol.Json) ?? new T();

    // ------------------------------------------------------------------ Dendra : capture et découpage

    private static object? Dendra(JsonElement input, IAgentReporter report, CancellationToken ct)
    {
        var job = Read<DendraJob>(input);
        byte[] data = report.Payload is { Length: > 0 } content ? content : throw new InvalidDataException("Contenu de la menace absent");
        report.Progress(0.2, $"Découpe de {job.Name} en fragments");
        var sp = ImmuneLearner.Extract(data, data.Length, job.Name);
        Array.Clear(data);
        report.Progress(1, $"{sp.Anchors.Length} fragments prélevés");
        return sp;
    }

    // ------------------------------------------------------------------ Plasma : forge des anticorps

    private static object? Plasma(JsonElement input, IAgentReporter report, CancellationToken ct)
    {
        var job = Read<PlasmaJob>(input);
        BloomFilter? self = null;
        if (job.NegativeSelection && !string.IsNullOrEmpty(job.SelfPath) && File.Exists(job.SelfPath))
        {
            report.Progress(0.1, "Chargement des fichiers sains déjà appris");
            using var fs = new FileStream(job.SelfPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20);
            self = BloomFilter.Load(fs);
        }

        report.Progress(0.5, job.Parent is null ? "Création des signatures" : $"Signatures d'une variante (famille {job.Parent.Lineage})");
        var r = ImmuneLearner.Forge(job.Specimen, self, job.Parent, job.NegativeSelection);
        report.Progress(1, $"{r.Antibodies.Count} signature(s) créée(s)");
        return r;
    }

    // ------------------------------------------------------------------ Thymos : apprentissage du soi

    /// <summary>Fichiers sains de référence, du plus sûr au plus large.</summary>
    internal static IEnumerable<string> SelfFiles(SelfDepth depth, Func<bool> stop)
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string sys32 = Path.Combine(windows, "System32");
        var roots = new List<(string Dir, bool Recurse)> { (sys32, false), (Path.Combine(sys32, "drivers"), false) };
        if (depth >= SelfDepth.Standard)
        {
            roots.Add((Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), true));
            roots.Add((Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), true));
            roots.Add((Path.Combine(windows, "Microsoft.NET"), true));
        }

        if (depth >= SelfDepth.Profond)
        {
            roots.Add((Path.Combine(windows, "SysWOW64"), false));
            roots.Add((Path.Combine(windows, "SystemApps"), true));
            foreach (var p in UserProfiles.GetAll())
            {
                roots.Add((Path.Combine(p.LocalAppData, "Programs"), true));
            }
        }

        var options = new EnumerationOptions
        {
            IgnoreInaccessible = true,
            AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Offline | (FileAttributes)0x00400000 | (FileAttributes)0x00040000
        };
        foreach (var (dir, recurse) in roots.DistinctBy(r => r.Dir.ToLowerInvariant()))
        {
            if (!Directory.Exists(dir) || dir.StartsWith(RempartPaths.InstallDirectory, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            options.RecurseSubdirectories = recurse;
            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(dir, "*", options);
            }
            catch
            {
                continue;
            }

            foreach (string f in files)
            {
                if (stop())
                {
                    yield break;
                }

                string ext = Path.GetExtension(f).ToLowerInvariant();
                if (ext is not (".exe" or ".dll" or ".sys" or ".ocx" or ".cpl" or ".drv" or ".scr" or ".winmd"))
                {
                    continue;
                }

                yield return f;
            }
        }
    }

    private static object? Thymos(JsonElement input, IAgentReporter report, CancellationToken ct)
    {
        var job = Read<ThymosJob>(input);
        var sw = Stopwatch.StartNew();
        long budget = job.Depth switch
        {
            SelfDepth.Rapide => 2L << 30,
            SelfDepth.Profond => 16L << 30,
            _ => 6L << 30
        };
        const long maxFile = 48L * 1024 * 1024;

        report.Progress(0, "Recensement des fichiers sains de Windows et de vos programmes");
        var files = new List<(string Path, long Size)>();
        long total = 0;
        foreach (string f in SelfFiles(job.Depth, () => ct.IsCancellationRequested))
        {
            try
            {
                long len = new FileInfo(f).Length;
                if (len < 1024 || len > maxFile)
                {
                    continue;
                }

                if (total + len > budget)
                {
                    break;
                }

                files.Add((f, len));
                total += len;
            }
            catch
            {
                // fichier disparu
            }
        }

        ct.ThrowIfCancellationRequested();
        long expected = Math.Clamp(total / 64, 4_000_000, 96_000_000);
        var bloom = new BloomFilter(expected, 0.01);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(1 << 20);
        long done = 0;
        int count = 0;
        try
        {
            foreach (var (path, size) in files)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan);
                    FileIoPriority.SetLow(fs.SafeFileHandle);
                    var roller = new Fragments.Roller();
                    int read;
                    while ((read = fs.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        roller.Feed(buffer.AsSpan(0, read), bloom.Add);
                    }

                    // Sections de code des programmes sains : un anticorps « section » ne doit jamais les viser.
                    if (Path.GetExtension(path) is ".exe" or ".dll" or ".sys")
                    {
                        fs.Position = 0;
                        var pe = PeAnalyzer.Parse(fs);
                        if (pe is not null)
                        {
                            foreach (ulong h in Fragments.SectionHashes(fs, pe))
                            {
                                bloom.Add(h);
                            }
                        }
                    }

                    count++;
                }
                catch
                {
                    // fichier verrouillé ou illisible : ignoré
                }

                done += size;
                report.Progress(total == 0 ? 1 : (double)done / total * 0.95, $"Apprentissage des fichiers sains : {count:N0} fichiers ({done / 1048576:N0} Mo)");
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }

        report.Progress(0.96, "Vérification des signatures existantes");
        var educated = new List<Antibody>();
        foreach (var a in job.Antibodies)
        {
            if (ImmuneLearner.Educate(a, bloom))
            {
                educated.Add(a);
            }
        }

        Directory.CreateDirectory(Path.GetDirectoryName(job.OutPath)!);
        string temp = job.OutPath + ".tmp";
        using (var outFs = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20))
        {
            bloom.Save(outFs);
        }

        File.Move(temp, job.OutPath, overwrite: true);
        report.Progress(1, $"Soi appris : {count:N0} fichiers");
        return new ThymosResult
        {
            Files = count, Fragments = bloom.Count, Bytes = done, Seconds = Math.Round(sw.Elapsed.TotalSeconds, 1), Fill = Math.Round(bloom.Fill, 3),
            Educated = educated
        };
    }

    // ------------------------------------------------------------------ Némésis : traque

    private static readonly HashSet<string> HuntExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".sys", ".ocx", ".msi", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
        ".hta", ".bat", ".cmd", ".lnk", ".jar", ".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".doc", ".xls", ".rtf", ".pdf", ".iso", ".img",
        ".zip", ".7z", ".rar", ".tmp", ".dat", ".bin", ""
    };

    internal static IEnumerable<string> HuntRoots(HuntScope scope)
    {
        var roots = new List<string>();
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var profiles = UserProfiles.GetAll();
        if (scope == HuntScope.Complet)
        {
            foreach (var d in DriveInfo.GetDrives())
            {
                try
                {
                    if (d.DriveType == DriveType.Fixed && d.IsReady)
                    {
                        roots.Add(d.RootDirectory.FullName);
                    }
                }
                catch
                {
                    // lecteur indisponible
                }
            }

            return roots;
        }

        if (scope == HuntScope.Personnel)
        {
            roots.AddRange(profiles.Select(p => p.ProfilePath));
            roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
            roots.Add(Path.Combine(Path.GetPathRoot(windows) ?? "C:\\", "Users", "Public"));
            roots.Add(Path.Combine(windows, "Temp"));
            return roots;
        }

        foreach (var p in profiles)
        {
            roots.Add(p.Downloads);
            roots.Add(p.Desktop);
            roots.Add(p.Temp);
            roots.Add(p.RoamingAppData);
            roots.Add(Path.Combine(p.LocalAppData, "Programs"));
            roots.Add(p.Startup);
        }

        roots.Add(Path.Combine(windows, "Temp"));
        roots.Add(Path.Combine(Path.GetPathRoot(windows) ?? "C:\\", "Users", "Public"));
        roots.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Windows", "Start Menu", "Programs", "Startup"));
        return roots;
    }

    private static bool SkipDirectory(string dir)
    {
        string d = dir.ToLowerInvariant();
        return d.Contains(@"\windows\winsxs") || d.Contains(@"\system volume information") || d.Contains(@"\$recycle.bin") ||
               d.Contains(@"\windows\softwaredistribution") || d.Contains(@"\windows\installer") ||
               d.StartsWith(RempartPaths.DataRoot.ToLowerInvariant()) || d.StartsWith(RempartPaths.InstallDirectory.ToLowerInvariant()) ||
               d.Contains(@"\windows\system32") || d.Contains(@"\windows\syswow64") || d.Contains(@"\windows\servicing");
    }

    internal static IEnumerable<string> Walk(IEnumerable<string> roots, Func<bool> stop)
    {
        var options = new EnumerationOptions
        {
            IgnoreInaccessible = true,
            RecurseSubdirectories = false,
            AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Offline | (FileAttributes)0x00400000 | (FileAttributes)0x00040000
        };
        var stack = new Stack<string>(roots.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase).Reverse());
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (stack.Count > 0 && !stop())
        {
            string dir = stack.Pop();
            if (!seen.Add(dir) || SkipDirectory(dir))
            {
                continue;
            }

            string[] files, dirs;
            try
            {
                files = Directory.GetFiles(dir, "*", options);
                dirs = Directory.GetDirectories(dir, "*", options);
            }
            catch
            {
                continue;
            }

            foreach (string f in files)
            {
                yield return f;
            }

            for (int i = dirs.Length - 1; i >= 0; i--)
            {
                stack.Push(dirs[i]);
            }
        }
    }

    private static object? Nemesis(JsonElement input, IAgentReporter report, CancellationToken ct)
    {
        var job = Read<NemesisJob>(input);
        var sw = Stopwatch.StartNew();
        var matcher = ImmuneMatcher.Compile(job.Souvenirs, job.Tolerances, job.Settings);
        var result = new NemesisResult();
        if (matcher.IsEmpty)
        {
            return result;
        }

        IEnumerable<string> candidates = job.Paths is { Count: > 0 }
            ? job.Paths
            : Walk(HuntRoots(job.Scope), () => ct.IsCancellationRequested);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(1 << 20);
        byte[]? content = matcher.NeedsContent ? new byte[16 * 1024 * 1024] : null;
        try
        {
            foreach (string path in candidates)
            {
                ct.ThrowIfCancellationRequested();
                string ext = Path.GetExtension(path);
                if (!HuntExtensions.Contains(ext) && job.Paths is null)
                {
                    continue;
                }

                try
                {
                    var fi = new FileInfo(path);
                    if (!fi.Exists || fi.Length < 64 || fi.Length > 64L * 1024 * 1024)
                    {
                        continue;
                    }

                    using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan);
                    FileIoPriority.SetLow(fs.SafeFileHandle);
                    int headLen = fs.Read(buffer, 0, Math.Min(buffer.Length, 0x8010));
                    var kind = FileTypeDetector.Detect(buffer.AsSpan(0, headLen), ext.ToLowerInvariant(), out _);
                    if (ext is "" or ".tmp" or ".dat" or ".bin" && (kind & (FileKind.PE | FileKind.Script)) == 0 && job.Paths is null)
                    {
                        continue;
                    }

                    fs.Position = 0;
                    result.Files++;
                    var session = matcher.Begin();
                    using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    int filled = 0, read;
                    while ((read = fs.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        sha.AppendData(buffer, 0, read);
                        matcher.Feed(session, buffer.AsSpan(0, read));
                        if (content is not null && filled < content.Length)
                        {
                            int n = Math.Min(read, content.Length - filled);
                            Buffer.BlockCopy(buffer, 0, content, filled, n);
                            filled += n;
                        }
                    }

                    string hash = Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();
                    ulong[]? sections = null;
                    if ((kind & FileKind.PE) != 0 && matcher.NeedsSections)
                    {
                        fs.Position = 0;
                        var pe = PeAnalyzer.Parse(fs);
                        sections = pe is null ? null : Fragments.SectionHashes(fs, pe);
                    }

                    string? text = null;
                    if (matcher.NeedsSketch && fi.Length <= 8 * 1024 * 1024 && ((kind & FileKind.Script) != 0 ||
                            ext.ToLowerInvariant() is ".ps1" or ".psm1" or ".vbs" or ".js" or ".bat" or ".cmd" or ".hta" or ".wsf"))
                    {
                        fs.Position = 0;
                        var bytes = new byte[fi.Length];
                        fs.ReadExactly(bytes);
                        text = ScriptAnalyzer.DecodeText(bytes);
                    }

                    var findings = matcher.Evaluate(session, hash, path, sections, text, content, filled, fi.Length, kind);
                    var best = findings.OrderByDescending(f => f.Score).FirstOrDefault();
                    if (best is not null && best.Score >= 50)
                    {
                        result.Matches++;
                        report.Item(new NemesisHit { Path = path, Sha256 = hash, Score = best.Score, Name = best.Name, Description = best.Description });
                    }
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch
                {
                    // fichier verrouillé, disparu ou illisible
                }

                if (result.Files % 25 == 0)
                {
                    report.Progress(-1, $"Traque : {result.Files:N0} fichiers inspectés — {Shorten(Path.GetDirectoryName(path))}");
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }

        result.Seconds = Math.Round(sw.Elapsed.TotalSeconds, 1);
        report.Progress(1, $"Traque terminée : {result.Files:N0} fichiers, {result.Matches} reconnaissance(s)");
        return result;
    }

    private static string Shorten(string? path) => path is null ? "" : path.Length > 70 ? "…" + path[^69..] : path;

    // ------------------------------------------------------------------ Phagos : débris

    private static readonly string[] RunKeys =
    {
        @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
    };

    private static object? Phagos(JsonElement input, IAgentReporter report, CancellationToken ct)
    {
        var job = Read<PhagosJob>(input);
        var result = new PhagosResult();
        string? sample = string.IsNullOrWhiteSpace(job.SamplePath) ? null : job.SamplePath.Trim();
        if (sample is null)
        {
            return result;
        }

        string fileName = Path.GetFileName(sample);
        // Un débris ne se nettoie que si la menace n'est plus là (en quarantaine) : on ne casse jamais un programme présent.
        bool gone = !File.Exists(sample);
        bool Mentions(string? text) => text is not null && text.Contains(sample, StringComparison.OrdinalIgnoreCase);

        report.Progress(0.1, "Démarrages automatiques laissés par la menace");
        var hives = new List<(RegistryKey Root, string Label)> { (Registry.LocalMachine, "HKLM") };
        try
        {
            foreach (string sid in Registry.Users.GetSubKeyNames().Where(s => s.StartsWith("S-1-5-21-") && !s.EndsWith("_Classes")))
            {
                var k = Registry.Users.OpenSubKey(sid);
                if (k is not null)
                {
                    hives.Add((k, "HKU\\" + sid));
                }
            }
        }
        catch
        {
            // profils inaccessibles
        }

        foreach (var (root, label) in hives)
        {
            foreach (string keyPath in RunKeys)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    using var key = root.OpenSubKey(keyPath, writable: job.Clean && gone);
                    if (key is null)
                    {
                        continue;
                    }

                    foreach (string name in key.GetValueNames())
                    {
                        string? value = key.GetValue(name)?.ToString();
                        if (!Mentions(value))
                        {
                            continue;
                        }

                        var d = new Debris { Kind = "Démarrage automatique", Location = $"{label}\\{keyPath} » {name}", Detail = value ?? "" };
                        if (job.Clean && gone)
                        {
                            try
                            {
                                key.DeleteValue(name, throwOnMissingValue: false);
                                d.Removed = true;
                            }
                            catch
                            {
                                // refusé
                            }
                        }

                        result.Debris.Add(d);
                    }
                }
                catch
                {
                    // clé inaccessible
                }
            }
        }

        report.Progress(0.4, "Raccourcis de démarrage");
        var startups = UserProfiles.GetAll().Select(p => p.Startup).ToList();
        startups.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Windows", "Start Menu", "Programs", "Startup"));
        foreach (string dir in startups.Where(Directory.Exists))
        {
            foreach (string lnk in SafeFiles(dir, "*.*"))
            {
                try
                {
                    var bytes = File.ReadAllBytes(lnk);
                    if (bytes.Length > 1024 * 1024)
                    {
                        continue;
                    }

                    string ascii = Encoding.Latin1.GetString(bytes), wide = Encoding.Unicode.GetString(bytes);
                    bool samePath = Mentions(ascii) || Mentions(wide);
                    bool sameName = Path.GetFileName(lnk).Equals(fileName, StringComparison.OrdinalIgnoreCase);
                    bool sameHash = job.Sha256 is not null && Convert.ToHexString(SHA256.HashData(bytes)).Equals(job.Sha256, StringComparison.OrdinalIgnoreCase);
                    if (!samePath && !sameHash && !(sameName && gone))
                    {
                        continue;
                    }

                    var d = new Debris { Kind = sameHash ? "Copie de la menace" : "Raccourci de démarrage", Location = lnk, Detail = samePath ? "Lance " + sample : "Même nom que la menace" };
                    if (job.Clean && gone && (samePath || sameHash))
                    {
                        try
                        {
                            File.Delete(lnk);
                            d.Removed = true;
                        }
                        catch
                        {
                            // refusé
                        }
                    }

                    result.Debris.Add(d);
                }
                catch
                {
                    // illisible
                }
            }
        }

        report.Progress(0.7, "Tâches planifiées");
        string tasks = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks");
        foreach (string task in Walk(new[] { tasks }, () => ct.IsCancellationRequested).Take(5000))
        {
            try
            {
                if (new FileInfo(task).Length > 512 * 1024)
                {
                    continue;
                }

                string xml = File.ReadAllText(task);
                if (!Mentions(xml))
                {
                    continue;
                }

                string name = task[tasks.Length..];
                var d = new Debris { Kind = "Tâche planifiée", Location = name, Detail = "Lance " + sample };
                if (job.Clean && gone)
                {
                    d.Removed = DeleteTask(name);
                }

                result.Debris.Add(d);
            }
            catch
            {
                // illisible
            }
        }

        report.Progress(0.9, "Services");
        try
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            foreach (string name in services?.GetSubKeyNames() ?? Array.Empty<string>())
            {
                using var svc = services!.OpenSubKey(name);
                string? image = svc?.GetValue("ImagePath")?.ToString();
                if (Mentions(image))
                {
                    // Un service n'est jamais supprimé automatiquement : il est signalé.
                    result.Debris.Add(new Debris { Kind = "Service", Location = name, Detail = image ?? "" });
                }
            }
        }
        catch
        {
            // inaccessible
        }

        report.Progress(1, result.Debris.Count == 0 ? "Aucun débris" : $"{result.Debris.Count} débris trouvé(s)");
        return result;
    }

    private static IEnumerable<string> SafeFiles(string dir, string pattern)
    {
        try
        {
            return Directory.GetFiles(dir, pattern, new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint });
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    private static bool DeleteTask(string name)
    {
        try
        {
            var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "schtasks.exe"))
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            psi.ArgumentList.Add("/Delete");
            psi.ArgumentList.Add("/TN");
            psi.ArgumentList.Add(name);
            psi.ArgumentList.Add("/F");
            using var p = Process.Start(psi);
            if (p is null)
            {
                return false;
            }

            p.WaitForExit(15000);
            return p.HasExited && p.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }
}
