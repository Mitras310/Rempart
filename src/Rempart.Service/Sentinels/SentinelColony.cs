using System.Collections.Concurrent;
using System.Diagnostics;
using Microsoft.Extensions.Logging;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Adapting;
using Rempart.Core.Models;
using Rempart.Core.Services;
using Rempart.Core.Util;
using Rempart.Service.Core;

namespace Rempart.Service.Sentinels;

/// <summary>Ce dont la colonie a besoin de son hôte (le service, ou l'auto-test).</summary>
internal interface ISentinelHost
{
    ScanEngine Scanner { get; }
    ExclusionManager Exclusions { get; }
    ScanOptions Options { get; }
    ILogger Log { get; }

    /// <summary>Dossier des données de la colonie (réglages, mémoire, suspects).</summary>
    string DataFolder { get; }

    /// <summary>Empreinte des connaissances de Rempart (un changement vaut vaccination) ; null tant que les règles chargent.</summary>
    ulong? Knowledge { get; }

    /// <summary>Une analyse demandée par l'utilisateur est en cours : la colonie lui laisse la place.</summary>
    bool Busy { get; }

    bool RemovableAllowed { get; }

    /// <summary>Consignes du cerveau « Adaptation » ; null : rythme du mode choisi, sans plus.</summary>
    AdaptationPlan? Plan => null;

    /// <summary>Empreintes des menaces déjà isolées avec certitude (anticorps).</summary>
    IEnumerable<(string Sha256, long Size, string Name)> Antibodies();

    void FileExamined();

    void Threat(ScanResult result, string source);

    void Announce(Severity severity, string title, string detail);
}

/// <summary>
/// SENTINELLES : une colonie de gardiens qui patrouille dans le PC, inspirée du système immunitaire et des sociétés animales.
/// Chaque sentinelle est un thread de priorité réduite qui ne travaille qu'une fraction de son temps. L'intelligence
/// vient de règles simples partagées (voir <see cref="SentinelInstincts"/>), pas d'un chef :
///   • chimiotaxie : une menace attire des sentinelles dans son dossier ;
///   • stigmergie : les territoires délaissés ou agités attirent davantage ;
///   • mémoire immunitaire : un fichier connu et inchangé n'est pas ré-examiné ;
///   • anticorps : une menace isolée est recherchée à l'identique partout ailleurs ;
///   • double signal : un simple soupçon ne déclenche jamais d'alerte, sauf près d'une menace avérée ;
///   • homéostasie et fièvre : l'effort s'adapte au PC, et monte pendant une infection.
/// </summary>
internal sealed class SentinelColony : IDisposable
{
    private static readonly string[] SkipFragments =
    {
        @"\windows\winsxs", @"\system volume information", @"\windows\softwaredistribution\download", @"\$windows.~bt",
        @"\windows\servicing\lcu", @"\$recycle.bin"
    };

    private static readonly EnumerationOptions OneLevel = new()
    {
        IgnoreInaccessible = true,
        RecurseSubdirectories = false,
        // Liens et fichiers « cloud » non téléchargés : jamais suivis. (L'attribut « hors ligne », lui, se pose sur n'importe quel fichier.)
        AttributesToSkip = FileAttributes.ReparsePoint | (FileAttributes)0x00400000 | (FileAttributes)0x00040000
    };

    private readonly ISentinelHost _host;
    private readonly TimeSpan _wakeDelay;
    private readonly TimeSpan _settle;
    private readonly bool _ignoreLoad;
    private readonly int _cores = Environment.ProcessorCount;
    private readonly object _sync = new();
    private readonly List<Sentinel> _squad = new();
    private readonly SentinelMemory _memory = new();
    private readonly DangerField _danger = new();
    private readonly ConcurrentDictionary<string, SentinelSuspect> _suspects = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Fichiers « à examiner » à revoir avant tout le reste : de nouvelles règles peuvent les innocenter ou les condamner.</summary>
    private readonly ConcurrentQueue<string> _review = new();
    private readonly ConcurrentDictionary<string, byte> _hurried = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTime> _quorumAnnounced = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Menaces déjà signalées (chemin → état du fichier) : une menace impossible à isoler n'est pas re-signalée en boucle.</summary>
    private readonly ConcurrentDictionary<string, ulong> _reported = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Gros fichiers : un seul à la fois, quel que soit l'effectif (c'est ce qui borne la mémoire utilisée).</summary>
    private const long HeavyBytes = 4L * 1024 * 1024;
    private readonly SemaphoreSlim _heavy = new(1, 1);

    /// <summary>Fichiers en cours d'examen : jamais deux sentinelles sur la même proie.</summary>
    private readonly ConcurrentDictionary<string, byte> _inHand = new(StringComparer.OrdinalIgnoreCase);
    private readonly Process _self = Process.GetCurrentProcess();

    private List<Territory> _territories = new();
    private SentinelSettings _settings = new();
    private HashSet<string>? _extensions;
    private Dictionary<string, string> _antibodies = new();
    private HashSet<long> _antibodySizes = new();

    /// <summary>Fichiers de même taille qu'un anticorps, déjà comparés aux anticorps actuels.</summary>
    private readonly ConcurrentDictionary<string, ulong> _compared = new(StringComparer.OrdinalIgnoreCase);
    private Timer? _heart;
    private DateTime _awakeUtc = DateTime.MaxValue;
    private DateTime _feverUntilUtc = DateTime.MinValue;
    private DateTime _lastSaveUtc = DateTime.UtcNow;
    private (long Idle, long Total) _cpu;
    private TimeSpan _ownCpuTime;
    private DateTime _cpuUtc;
    private double _otherCpu, _ownCpu;
    private volatile string? _restReason = "Réveil en cours";
    private double _duty = 0.1;
    private int _targetCount;
    private ulong? _pendingKnowledge;
    private DateTime _knowledgeSinceUtc, _knowledgeStableUtc;
    private bool _vigilant;
    private volatile bool _disposed;
    private long _examined, _skipped;
    private int _threats;

    /// <param name="ignoreLoad">Auto-test et mesures : ne pas s'effacer quand le PC est occupé.</param>
    /// <param name="settle">Temps sans nouvelle connaissance avant de tout ré-examiner.</param>
    public SentinelColony(ISentinelHost host, TimeSpan? wakeDelay = null, bool ignoreLoad = false, TimeSpan? settle = null)
    {
        _settle = settle ?? (wakeDelay == TimeSpan.Zero ? TimeSpan.Zero : TimeSpan.FromMinutes(1));
        _host = host;
        _ignoreLoad = ignoreLoad;
        _wakeDelay = wakeDelay ?? TimeSpan.FromSeconds(45); // le temps que Windows et les règles YARA soient prêts
    }

    private string SettingsFile => Path.Combine(_host.DataFolder, "sentinels.json");
    private string MemoryFile => Path.Combine(_host.DataFolder, "sentinels.mem");
    private string SuspectsFile => Path.Combine(_host.DataFolder, "sentinels-suspects.json");

    private bool Fever => DateTime.UtcNow < _feverUntilUtc;

    // ------------------------------------------------------------------ Vie de la colonie

    public void Start()
    {
        var settings = JsonFileStore.Load<SentinelSettings>(SettingsFile);
        settings.Normalize();
        _memory.Load(MemoryFile);
        foreach (var s in JsonFileStore.Load<List<SentinelSuspect>>(SuspectsFile))
        {
            _suspects[s.Path] = s;
        }

        Adopt(settings);
        RefreshAntibodies();
        _awakeUtc = DateTime.UtcNow + _wakeDelay;
        _cpu = SentinelNative.CpuTimes();
        _ownCpuTime = _self.TotalProcessorTime;
        _cpuUtc = DateTime.UtcNow;
        _heart = new Timer(_ => Beat(), null, 500, 2000);
    }

    public void Apply(SentinelSettings settings)
    {
        settings.Normalize();
        Adopt(settings);
        try
        {
            JsonFileStore.Save(SettingsFile, settings);
        }
        catch (Exception ex)
        {
            _host.Log.LogWarning(ex, "Réglages des sentinelles non enregistrés");
        }

        _host.Log.LogInformation("Sentinelles : mode {Mode}, {State}, {Zones} territoire(s)", settings.Mode,
            settings.Enabled ? "déployées" : "au repos", settings.Zones.Count + settings.CustomFolders.Count);
        Beat();
    }

    private void Adopt(SentinelSettings settings)
    {
        lock (_sync)
        {
            var previous = _territories.ToDictionary(t => t.Id);
            var next = new List<Territory>();
            foreach (var zone in SentinelCatalog.Zones.Where(z => settings.Zones.Contains(z.Id)))
            {
                next.Add(previous.TryGetValue(zone.Id, out var kept) ? kept : new Territory(zone.Id, zone.Name, zone.Hot, () => ZoneRoots(zone.Id)));
            }

            foreach (string folder in settings.CustomFolders)
            {
                string id = "perso:" + folder.ToLowerInvariant();
                next.Add(previous.TryGetValue(id, out var kept) ? kept : new Territory(id, folder, true, () => new[] { folder }));
            }

            _territories = next;
            _settings = settings;
            _extensions = settings.Extensions();
        }
    }

    private IEnumerable<string> ZoneRoots(string id)
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        switch (id)
        {
            case "telechargements": return UserProfiles.GetAll().Select(p => p.Downloads);
            case "bureau": return UserProfiles.GetAll().Select(p => p.Desktop).Append(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory));
            case "temporaires": return UserProfiles.GetAll().Select(p => p.Temp).Append(Path.Combine(windows, "Temp"));
            case "demarrage": return UserProfiles.GetAll().Select(p => p.Startup).Append(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup));
            case "applis": return UserProfiles.GetAll().SelectMany(p => new[] { p.RoamingAppData, p.LocalAppData });
            case "partage": return new[] { @"C:\Users\Public", Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) };
            case "documents": return UserProfiles.GetAll().SelectMany(p => new[] { p.Documents, p.Pictures, p.Music, p.Videos });
            case "programmes": return new[] { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) };
            case "windows": return new[] { windows };
            case "amovibles": return _host.RemovableAllowed ? Drives(DriveType.Removable) : Array.Empty<string>();
            case "disques": return Drives(DriveType.Fixed);
            default: return Array.Empty<string>();
        }
    }

    private static IEnumerable<string> Drives(DriveType type)
    {
        try
        {
            return DriveInfo.GetDrives().Where(d => d.DriveType == type && d.IsReady).Select(d => d.RootDirectory.FullName).ToList();
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    /// <summary>Battement de cœur (2 s) : mesure du PC, effectif, humeur, sauvegarde.</summary>
    private void Beat()
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            lock (_sync)
            {
                Measure();
                var (count, pace, calmOnly) = _settings.Effective(_cores);
                var plan = _host.Plan;
                count = SentinelInstincts.Squad(count, _settings.Mode, plan, SentinelSettings.MaxCount(_cores));
                bool vigilant = plan?.Rhythm == Rhythm.Vigilant;
                if (vigilant && !_vigilant)
                {
                    // Moment à risque : tout de suite un tour des nouveautés, là où les menaces arrivent.
                    foreach (var t in _territories.Where(t => t.Hot))
                    {
                        t.LastScoutUtc = DateTime.MinValue;
                    }
                }

                _vigilant = vigilant;
                ulong? knowledge = _host.Knowledge;
                bool fever = Fever;
                calmOnly &= !fever && !vigilant; // une menace ou un moment à risque réveille aussi les modes les plus discrets
                if (fever)
                {
                    count = Math.Min(SentinelSettings.MaxCount(_cores), count + (count + 1) / 2); // renforts
                }

                bool battery = SentinelNative.OnBattery();
                double factor = _ignoreLoad ? 1 : SentinelInstincts.Homeostasis(_otherCpu, battery, fever);
                calmOnly &= !_ignoreLoad;
                _duty = Math.Clamp(pace / 100.0 * factor * (fever ? Math.Max(1.5, plan?.Pace ?? 1) : plan?.Pace ?? 1), 0.01, 0.9);
                _restReason = !_settings.Enabled ? "Sentinelles au repos"
                    : knowledge is null || DateTime.UtcNow < _awakeUtc ? "Réveil en cours"
                    : _host.Busy ? "Une analyse est en cours : les sentinelles lui laissent la place"
                    : _territories.Count == 0 ? "Aucun territoire choisi"
                    : _extensions is { Count: 0 } ? "Aucun type de fichier choisi"
                    : calmOnly && battery ? "Attendent que le PC soit branché sur secteur"
                    : calmOnly && _otherCpu > 15 ? "Attendent que le PC soit au calme"
                    : factor <= 0 ? "PC très sollicité : elles s'effacent"
                    : null;

                _targetCount = _settings.Enabled ? count : 0;
                int baseCount = _settings.Enabled ? Math.Min(count, _settings.Effective(_cores).Count) : 0;
                while (_squad.Count > _targetCount)
                {
                    _squad[^1].Stop();
                    _squad.RemoveAt(_squad.Count - 1);
                }

                while (_squad.Count < _targetCount)
                {
                    int i = _squad.Count;
                    _squad.Add(new Sentinel(this, SentinelCatalog.Names[i % SentinelCatalog.Names.Length], scout: i % 3 == 0 && baseCount > 1, reinforcement: i >= baseCount));
                }

                if (knowledge is { } known && Settled(known) && _memory.Vaccinate(known))
                {
                    _review.Clear();
                    foreach (string suspect in _suspects.Keys)
                    {
                        _review.Enqueue(suspect);
                    }

                    _host.Log.LogInformation("Sentinelles : connaissances mises à jour, tous les fichiers seront ré-examinés ({Count} suspect(s) d'abord)",
                        _review.Count);
                }
            }

            if ((DateTime.UtcNow - _lastSaveUtc).TotalMinutes >= 5)
            {
                Save();
            }
        }
        catch (Exception ex)
        {
            _host.Log.LogDebug(ex, "Sentinelles : battement interrompu");
        }
    }

    /// <summary>
    /// De nouvelles connaissances font tout ré-examiner. Pendant une série de quarantaines, chaque menace en apporte : la patrouille
    /// recommençait de zéro toutes les quelques secondes. Elle attend donc une minute sans nouveauté, cinq au plus. Les copies
    /// exactes et les variantes d'une menace, elles, sont cherchées tout de suite (anticorps, traque).
    /// </summary>
    private bool Settled(ulong knowledge)
    {
        var now = DateTime.UtcNow;
        if (_memory.Generation == knowledge)
        {
            _pendingKnowledge = null;
            return true;
        }

        if (_pendingKnowledge is null)
        {
            _knowledgeSinceUtc = now;
        }

        if (_pendingKnowledge != knowledge)
        {
            (_pendingKnowledge, _knowledgeStableUtc) = (knowledge, now);
        }

        bool ready = now - _knowledgeStableUtc >= _settle || now - _knowledgeSinceUtc >= TimeSpan.FromMinutes(5);
        if (ready)
        {
            _pendingKnowledge = null;
        }

        return ready;
    }

    private void Measure()
    {
        var now = DateTime.UtcNow;
        double seconds = (now - _cpuUtc).TotalSeconds;
        if (seconds < 1)
        {
            return;
        }

        var cpu = SentinelNative.CpuTimes();
        _self.Refresh();
        var own = _self.TotalProcessorTime;
        long total = cpu.Total - _cpu.Total;
        double busy = total <= 0 ? 0 : 100.0 * (1 - (double)(cpu.Idle - _cpu.Idle) / total);
        _ownCpu = Math.Clamp(100 * (own - _ownCpuTime).TotalSeconds / (seconds * _cores), 0, 100);
        _otherCpu = _otherCpu * 0.5 + Math.Clamp(busy - _ownCpu, 0, 100) * 0.5; // lissé : un pic bref ne fige pas la colonie
        (_cpu, _ownCpuTime, _cpuUtc) = (cpu, own, now);
    }

    public void RefreshAntibodies()
    {
        try
        {
            var list = _host.Antibodies().ToList();
            _antibodies = list.GroupBy(a => a.Sha256, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First().Name, StringComparer.OrdinalIgnoreCase);
            _antibodySizes = list.Select(a => a.Size).ToHashSet();
            _compared.Clear();
        }
        catch (Exception ex)
        {
            _host.Log.LogDebug(ex, "Sentinelles : anticorps non actualisés");
        }
    }

    /// <summary>Une menace vient d'être neutralisée quelque part (par n'importe quel bouclier) : signal de danger et fièvre.</summary>
    public void SmellDanger(string filePath)
    {
        string? folder = Path.GetDirectoryName(filePath);
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\";
        if (string.IsNullOrEmpty(folder) || (folder + "\\").StartsWith(windows, StringComparison.OrdinalIgnoreCase) || _host.Exclusions.IsPathExcluded(folder))
        {
            return; // outils de Windows détournés : le danger ne vient pas de System32
        }

        var now = DateTime.UtcNow;
        _danger.Emit(folder, 1, now);
        _feverUntilUtc = now.AddMinutes(10);
        if (_danger.CountRecent(folder, now) >= 3 &&
            (!_quorumAnnounced.TryGetValue(folder, out var last) || (now - last).TotalMinutes > 30))
        {
            _quorumAnnounced[folder] = now;
            _quorumAnnounced.ForgetOld(TimeSpan.FromMinutes(30));
            _host.Announce(Severity.Medium, $"Foyer repéré par les sentinelles : {Path.GetFileName(folder)}",
                $"Plusieurs menaces en quelques minutes dans {folder}. Les sentinelles convergent et y examinent tous les fichiers.");
        }
    }

    // ------------------------------------------------------------------ Missions

    private sealed record Mission(Territory? Territory, string Folder, bool Danger, bool Scout, bool Review = false);

    private Mission? NextMission(bool scout)
    {
        var now = DateTime.UtcNow;
        if (_danger.NextToVisit(now) is { } hotspot && Directory.Exists(hotspot))
        {
            return new Mission(null, hotspot, Danger: true, Scout: false);
        }

        while (_review.TryDequeue(out string? suspect))
        {
            if (File.Exists(suspect) && !_host.Exclusions.IsPathExcluded(suspect))
            {
                return new Mission(null, suspect, Danger: false, Scout: false, Review: true);
            }
        }

        List<Territory> territories;
        lock (_sync)
        {
            territories = _territories;
            if (scout || _vigilant)
            {
                // Éclaireuse : d'abord les nouveautés des zones chaudes, toutes les 5 minutes. À un moment à risque, toutes les
                // sentinelles s'y mettent, chaque minute.
                double every = _vigilant ? 1 : 5;
                var fresh = territories.Where(t => t.Hot && (now - t.LastScoutUtc).TotalMinutes >= every).MinBy(t => t.LastScoutUtc);
                if (fresh is not null)
                {
                    fresh.LastScoutUtc = now;
                    return new Mission(fresh, "", Danger: false, Scout: true);
                }
            }
        }

        foreach (var t in territories.Where(t => t.HasWork(now))
                     .OrderByDescending(t => SentinelInstincts.Attraction(t.Hot, Math.Min(100_000, (now - t.LastVisitUtc).TotalMinutes), t.Churn)))
        {
            if (t.TryNext(now, out string folder))
            {
                return new Mission(t, folder, Danger: false, Scout: false);
            }
        }

        return null;
    }

    private bool Skip(string folder)
    {
        foreach (string fragment in SkipFragments)
        {
            if (folder.Contains(fragment, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return _host.Exclusions.IsPathExcluded(folder);
    }

    private void Patrol(Sentinel s, Mission m)
    {
        if (m.Review)
        {
            Examine(s, m, new FileInfo(m.Folder));
            return;
        }

        if (m.Scout)
        {
            s.Say("Repère les nouveautés", m.Territory!.Name, alert: false);
            var since = DateTime.UtcNow.AddDays(-3);
            foreach (string root in m.Territory.Roots())
            {
                Walk(s, m, root, depth: 3, f => f.LastWriteTimeUtc >= since || f.CreationTimeUtc >= since);
            }

            return;
        }

        if (m.Danger)
        {
            s.Say("Accourt vers un foyer", m.Folder, alert: true);
            Walk(s, m, m.Folder, depth: 1, _ => true);
            return;
        }

        var territory = m.Territory!;
        try
        {
            s.Say("Patrouille", m.Folder, alert: false);
            if (!Skip(m.Folder))
            {
                try
                {
                    territory.Add(new DirectoryInfo(m.Folder).EnumerateDirectories("*", OneLevel).Select(d => d.FullName));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // dossier disparu ou interdit
                }

                ExamineFolder(s, m, m.Folder, _ => true);
            }
        }
        finally
        {
            territory.Complete(DateTime.UtcNow);
        }
    }

    private void Walk(Sentinel s, Mission m, string folder, int depth, Func<FileInfo, bool> filter)
    {
        if (s.Stopping || Skip(folder))
        {
            return;
        }

        ExamineFolder(s, m, folder, filter);
        if (depth <= 0)
        {
            return;
        }

        List<string> children;
        try
        {
            children = new DirectoryInfo(folder).EnumerateDirectories("*", OneLevel).Select(d => d.FullName).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return;
        }

        foreach (string child in children)
        {
            Walk(s, m, child, depth - 1, filter);
        }
    }

    private void ExamineFolder(Sentinel s, Mission m, string folder, Func<FileInfo, bool> filter)
    {
        var watch = Stopwatch.StartNew();
        List<FileInfo> files;
        try
        {
            files = new DirectoryInfo(folder).EnumerateFiles("*", OneLevel).Where(f => Wanted(f, m) && filter(f))
                .OrderByDescending(f => f.LastWriteTimeUtc).ToList(); // le plus récent d'abord
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return;
        }

        s.Rest(SentinelInstincts.RestAfter(watch.Elapsed.TotalMilliseconds, _duty)); // lister un dossier est aussi un effort
        long seen = 0, changed = 0;
        foreach (var file in files)
        {
            if (s.Stopping)
            {
                break;
            }

            while (_restReason is { } reason && !s.Stopping)
            {
                s.Say(reason, null, alert: false);
                s.Rest(1000);
            }

            seen++;
            if (Examine(s, m, file))
            {
                changed++;
            }
        }

        m.Territory?.Note(seen, changed);
    }

    private bool Wanted(FileInfo file, Mission m)
    {
        // Près d'un foyer, on ne se fie plus aux extensions : tout est examiné.
        return m.Danger || _extensions is null || _extensions.Contains(file.Extension);
    }

    /// <summary>Examine un fichier. Retourne false s'il était déjà connu et inchangé.</summary>
    private bool Examine(Sentinel s, Mission m, FileInfo file)
    {
        if (!_inHand.TryAdd(file.FullName, 0))
        {
            return false;
        }

        try
        {
            return ExamineAlone(s, m, file);
        }
        finally
        {
            _inHand.TryRemove(file.FullName, out _);
        }
    }

    private bool ExamineAlone(Sentinel s, Mission m, FileInfo file)
    {
        string path = file.FullName;
        ulong stamp;
        long length;
        try
        {
            length = file.Length;
            ulong known = SentinelMemory.Stamp(length, file.LastWriteTimeUtc);
            if (!m.Danger && _memory.Knows(path, known) &&
                (!_antibodySizes.Contains(length) || _compared.TryGetValue(path, out ulong compared) && compared == known))
            {
                Interlocked.Increment(ref _skipped);
                return false;
            }

            file.Refresh(); // la liste d'un dossier peut être en retard sur le fichier lui-même
            if (!file.Exists)
            {
                return false;
            }

            stamp = SentinelMemory.Stamp(file.Length, file.LastWriteTimeUtc);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }

        s.Say(m.Danger ? "Examine un foyer" : "Examine", path, m.Danger);
        bool heavy = length >= HeavyBytes;
        while (heavy && !_heavy.Wait(500))
        {
            if (s.Stopping)
            {
                return false;
            }
        }

        var watch = Stopwatch.StartNew();
        ScanResult result;
        try
        {
            result = Judge(file);
        }
        finally
        {
            if (heavy)
            {
                _heavy.Release();
            }
        }

        double worked = watch.Elapsed.TotalMilliseconds;
        if (!result.Skipped && result.Error is null)
        {
            Interlocked.Increment(ref _examined);
            s.Examined();
            if (m.Territory is not null)
            {
                Interlocked.Increment(ref m.Territory.FilesExamined);
            }

            _host.FileExamined();
            bool settled = true;
            if (result.Verdict == Verdict.Malicious)
            {
                settled = OnMalicious(s, path, stamp);
            }
            else if (result.Verdict == Verdict.Suspicious)
            {
                OnSuspicious(s, path, stamp, result);
            }
            else
            {
                _suspects.TryRemove(path, out _); // n'est plus suspect (règles affinées, fichier remplacé)
                settled = !result.Incomplete || _hurried.Count >= 5_000 || !_hurried.TryAdd(path, 0); // lu trop vite : revu une fois
            }

            if (settled)
            {
                _memory.Remember(path, stamp);
                if (_antibodySizes.Contains(length))
                {
                    _compared[path] = stamp;
                }
            }
        }

        s.Rest(SentinelInstincts.RestAfter(worked, _duty));
        return true;
    }

    private ScanResult Judge(FileInfo file)
    {
        string path = file.FullName;
        // Sans le cache du moteur : la mémoire de la colonie le remplace, sans gonfler celui de la protection temps réel.
        var o = _host.Options;
        var result = _host.Scanner.ScanFile(path, new ScanOptions
        {
            MaliciousThreshold = o.MaliciousThreshold,
            SuspiciousThreshold = o.SuspiciousThreshold,
            ScanArchives = o.ScanArchives,
            MaxFileSizeBytes = o.MaxFileSizeBytes,
            UseCache = false,
            LowPriorityIo = true,
            UseBrain = o.UseBrain
        });

        // ANTICORPS : copie exacte d'une menace déjà isolée avec certitude, même si rien d'autre ne la trahit.
        if (result.Verdict != Verdict.Malicious && result.Sha256 is not null && !result.Skipped &&
            result.Trust is not (TrustLevel.Microsoft or TrustLevel.Signed) &&
            _antibodies.TryGetValue(result.Sha256, out string? name) && !_host.Exclusions.IsHashExcluded(result.Sha256))
        {
            result.Verdict = Verdict.Malicious;
            result.Score = Math.Max(result.Score, 95);
            result.ThreatName = name;
            result.Findings.Insert(0, new ThreatFinding("SENTINEL.ANTIBODY", name, result.Category, 95,
                "Copie exacte d'une menace déjà isolée par Rempart (mémoire immunitaire)."));
        }

        if (result.Verdict == Verdict.Malicious)
        {
            var since = DateTime.UtcNow.AddDays(-3);
            bool fresh = file.LastWriteTimeUtc >= since || file.CreationTimeUtc >= since;
            bool nearDanger = _danger.StrengthAt(file.DirectoryName ?? "", DateTime.UtcNow) >= 0.3;
            result.Verdict = SentinelInstincts.Weigh(result, o.MaliciousThreshold, fresh, nearDanger);
        }

        return result;
    }

    /// <summary>Retourne false si le doute subsiste (fichier modifié ou illisible entre les deux lectures) : il sera revu.</summary>
    private bool OnMalicious(Sentinel s, string path, ulong stamp)
    {
        if (_reported.TryGetValue(path, out ulong already) && already == stamp)
        {
            return true;
        }

        // Seconde lecture avant d'agir : un fichier en cours d'écriture ou remplacé entre-temps n'est jamais condamné trop vite.
        s.Rest(400);
        var info = new FileInfo(path);
        if (!info.Exists || SentinelMemory.Stamp(info.Length, info.LastWriteTimeUtc) != stamp)
        {
            return false;
        }

        var confirmed = Judge(info);
        if (confirmed.Verdict != Verdict.Malicious)
        {
            return false;
        }

        _reported[path] = stamp;
        Interlocked.Increment(ref _threats);
        s.Caught();
        _host.Log.LogWarning("Sentinelle {Name} : {Threat} dans {Path}", s.Name, confirmed.ThreatName, path);
        _host.Threat(confirmed, $"Sentinelle « {s.Name} »");
        _suspects.TryRemove(path, out _);
        return true;
    }

    private void OnSuspicious(Sentinel s, string path, ulong stamp, ScanResult result)
    {
        if (_reported.TryGetValue(path, out ulong already) && already == stamp)
        {
            return;
        }

        // DOUBLE SIGNAL (comme les lymphocytes) : un soupçon seul ne suffit pas. Près d'une menace avérée, il devient une alerte.
        if (_danger.StrengthAt(Path.GetDirectoryName(path) ?? "", DateTime.UtcNow) >= 0.3)
        {
            _reported[path] = stamp;
            _host.Threat(result, $"Sentinelle « {s.Name} »");
            return;
        }

        if (_suspects.Count < 200)
        {
            _suspects[path] = new SentinelSuspect
            {
                Path = path,
                Sha256 = result.Sha256,
                ThreatName = result.ThreatName,
                Score = result.Score,
                Reason = result.Findings.FirstOrDefault()?.Description ?? "Plusieurs caractéristiques inhabituelles",
                Sentinel = s.Name
            };
        }
    }

    // ------------------------------------------------------------------ État et sauvegarde

    /// <summary>L'utilisateur a statué sur un fichier « à examiner ».</summary>
    public void Forget(string path)
    {
        _suspects.TryRemove(path, out _);
        Save();
    }

    public SentinelStatus GetStatus()
    {
        lock (_sync)
        {
            foreach (string gone in _suspects.Keys.Where(p => !File.Exists(p) || _host.Exclusions.IsPathExcluded(p) ||
                         _host.Exclusions.IsHashExcluded(_suspects.TryGetValue(p, out var x) ? x.Sha256 : null)).ToList())
            {
                _suspects.TryRemove(gone, out _);
            }

            var (count, pace, _) = _settings.Effective(_cores);
            bool fever = Fever && _settings.Enabled;
            var plan = _host.Plan;
            double effectivePace = Math.Min(90, pace * (fever ? Math.Max(1.5, plan?.Pace ?? 1) : plan?.Pace ?? 1));
            count = SentinelInstincts.Squad(count, _settings.Mode, plan, SentinelSettings.MaxCount(_cores));
            string state = _restReason ?? (fever ? "Mobilisation : une menace vient d'être neutralisée" : "En patrouille");
            return new SentinelStatus
            {
                Settings = _settings,
                Cores = _cores,
                MaxCount = SentinelSettings.MaxCount(_cores),
                TargetCount = _targetCount,
                StateText = state,
                Rhythm = _settings.Enabled ? plan?.Reason : null,
                Resting = _restReason is not null,
                Fever = fever,
                CpuCeiling = _settings.Enabled ? SentinelSettings.CpuCeiling(fever ? _targetCount : count, effectivePace, _cores) : 0,
                OwnCpu = Math.Round(_ownCpu, 1),
                OtherCpu = Math.Round(_otherCpu, 1),
                Sentinels = _squad.Select(s => s.Info(_restReason)).ToList(),
                Zones = _territories.Select(t => new SentinelZoneStatus
                {
                    Id = t.Id,
                    FilesExamined = Interlocked.Read(ref t.FilesExamined),
                    Rounds = t.Rounds,
                    LastRoundUtc = t.LastRoundUtc,
                    FoldersWaiting = t.Waiting
                }).ToList(),
                Suspects = _suspects.Values.OrderByDescending(x => x.Score).ToList(),
                DangerFolders = _danger.Active(DateTime.UtcNow),
                FilesExamined = Interlocked.Read(ref _examined),
                SkippedByMemory = Interlocked.Read(ref _skipped),
                MemorySize = _memory.Count,
                Antibodies = _antibodies.Count,
                ThreatsFound = Volatile.Read(ref _threats)
            };
        }
    }

    private void Save()
    {
        _lastSaveUtc = DateTime.UtcNow;
        try
        {
            _memory.Save(MemoryFile);
            JsonFileStore.Save(SuspectsFile, _suspects.Values.ToList());
        }
        catch (Exception ex)
        {
            _host.Log.LogDebug(ex, "Sentinelles : mémoire non enregistrée");
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _heart?.Dispose();
        if (_heart is null)
        {
            return; // jamais démarrée : rien à enregistrer
        }

        List<Sentinel> squad;
        lock (_sync)
        {
            squad = _squad.ToList();
            _squad.Clear();
        }

        foreach (var s in squad)
        {
            s.Stop();
        }

        // Deux secondes pour toute la colonie : l'arrêt du service ne doit jamais attendre un gros fichier.
        var deadline = DateTime.UtcNow.AddSeconds(2);
        foreach (var s in squad)
        {
            var left = deadline - DateTime.UtcNow;
            s.Join(left > TimeSpan.Zero ? left : TimeSpan.Zero);
        }

        Save();
    }

    /// <summary>Une sentinelle : un thread discret, un rôle, une humeur.</summary>
    private sealed class Sentinel
    {
        private readonly SentinelColony _colony;
        private readonly ManualResetEventSlim _stop = new(false);
        private readonly Thread _thread;
        private readonly bool _scout;
        private readonly bool _reinforcement;
        private volatile string _state = "Se réveille";
        private volatile string? _where;
        private volatile bool _alert;
        private long _files;
        private int _caught;

        public Sentinel(SentinelColony colony, string name, bool scout, bool reinforcement)
        {
            _colony = colony;
            Name = name;
            _scout = scout;
            _reinforcement = reinforcement;
            _thread = new Thread(Run) { IsBackground = true, Name = $"Rempart sentinelle {name}", Priority = ThreadPriority.BelowNormal };
            _thread.Start();
        }

        public string Name { get; }
        public bool Stopping => _stop.IsSet;

        public void Say(string state, string? where, bool alert) => (_state, _where, _alert) = (state, where, alert);
        public void Rest(int ms) => _stop.Wait(ms);
        public void Examined() => Interlocked.Increment(ref _files);
        public void Caught() => Interlocked.Increment(ref _caught);
        public void Stop() => _stop.Set();
        public void Join(TimeSpan timeout) => _thread.Join(timeout);

        private void Run()
        {
            while (!Stopping)
            {
                try
                {
                    if (_colony._restReason is { } reason)
                    {
                        Say(reason, null, alert: false);
                        Rest(1500);
                        continue;
                    }

                    var mission = _colony.NextMission(_scout);
                    if (mission is null)
                    {
                        Say("Veille : tous les territoires sont à jour", null, alert: false);
                        Rest(3000);
                        continue;
                    }

                    _colony.Patrol(this, mission);
                }
                catch (Exception ex)
                {
                    _colony._host.Log.LogDebug(ex, "Sentinelle {Name} : patrouille interrompue", Name);
                    Rest(2000);
                }
            }
        }

        public SentinelInfo Info(string? restReason) => new()
        {
            Name = Name,
            Role = _reinforcement ? "Renfort" : _scout ? "Éclaireuse" : "Nettoyeuse",
            State = restReason is null ? _state : "Au repos",
            Where = restReason is null ? _where : null,
            FilesExamined = Interlocked.Read(ref _files),
            ThreatsFound = Volatile.Read(ref _caught),
            Alert = _alert && restReason is null,
            Reinforcement = _reinforcement
        };
    }
}
