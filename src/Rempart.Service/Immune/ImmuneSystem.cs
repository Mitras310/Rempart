using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Immune;
using Rempart.Core.Engine.Yara;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Agents;
using Rempart.Service.Core;

namespace Rempart.Service.Immune;

/// <summary>
/// MÉMOIRE IMMUNITAIRE de Rempart. Chaque menace bloquée laisse un souvenir : ses fragments caractéristiques (anticorps),
/// éduqués contre les fichiers sains du PC (le soi), rangés dans des ganglions. À la rencontre suivante, la menace — ou une
/// variante, un script renommé, la même attaque relancée — est reconnue d'emblée. Les agents :
///   Dendra (capture), Plasma (anticorps), Thymos (éducation), Némésis (traque), Phagos (débris).
/// </summary>
internal sealed class ImmuneSystem : IDisposable
{
    private readonly ProtectionEngine _engine;
    private readonly AgentSupervisor _agents;
    private readonly ILogger _log;
    private readonly object _sync = new();
    private readonly SemaphoreSlim _learnGate = new(1, 1);
    private readonly ConcurrentDictionary<string, DateTime> _recentHits = new(StringComparer.OrdinalIgnoreCase);

    private List<ImmuneSouvenir> _souvenirs = new();
    private List<ImmuneTolerance> _tolerances = new();
    private ImmuneSettings _settings = new();
    private List<ImmuneEvent> _journal = new();
    private SelfInfo _self = new();
    private Counters _counters = new();
    private ImmuneMatcher _matcher = ImmuneMatcher.Empty;
    private Timer? _timer;
    private volatile bool _dirty;
    private volatile string? _testingPath;
    private DateTime _lastInfectionUtc = DateTime.MinValue;
    private DateTime _lastActivityUtc = DateTime.MinValue;
    private int _ticks;
    private volatile bool _disposed;

    private sealed class SelfInfo
    {
        public int Files { get; set; }
        public long Fragments { get; set; }
        public long Bytes { get; set; }
        public DateTime? BuiltUtc { get; set; }
        public double Seconds { get; set; }
        public SelfDepth Depth { get; set; }
    }

    private sealed class Counters
    {
        public int Recognitions { get; set; }
        public string Day { get; set; } = "";
        public int Today { get; set; }
    }

    public ImmuneSystem(ProtectionEngine engine, AgentSupervisor agents, ILogger log)
    {
        _engine = engine;
        _agents = agents;
        _log = log;
    }

    private static string Dir => Path.Combine(RempartPaths.DataRoot, "Lymphe");
    private static string MemoryFile => Path.Combine(Dir, "memoire.json");
    private static string TolerancesFile => Path.Combine(Dir, "tolerance.json");
    private static string SettingsFile => Path.Combine(Dir, "reglages.json");
    private static string JournalFile => Path.Combine(Dir, "chronique.json");
    private static string SelfInfoFile => Path.Combine(Dir, "soi.json");
    private static string CountersFile => Path.Combine(Dir, "compteurs.json");
    internal static string SelfFile => Path.Combine(Dir, "soi.bloom");

    public ImmuneSettings Settings => _settings;

    /// <summary>Adresses IP apprises (coupées par le pare-feu si l'option est active).</summary>
    public IReadOnlyList<string> BlockedAddresses => _settings.BlockIndicators ? _matcher.Addresses : Array.Empty<string>();

    // ------------------------------------------------------------------ Vie

    public void Start()
    {
        Directory.CreateDirectory(Dir);
        _settings = JsonFileStore.Load<ImmuneSettings>(SettingsFile);
        _settings.Normalize();
        _souvenirs = JsonFileStore.Load<List<ImmuneSouvenir>>(MemoryFile);
        _tolerances = JsonFileStore.Load<List<ImmuneTolerance>>(TolerancesFile);
        _journal = JsonFileStore.Load<List<ImmuneEvent>>(JournalFile);
        _self = JsonFileStore.Load<SelfInfo>(SelfInfoFile);
        _counters = JsonFileStore.Load<Counters>(CountersFile);
        if (!File.Exists(SelfFile))
        {
            _self = new SelfInfo();
        }

        Recompile();
        _engine.Quarantine.Added += OnQuarantined;
        _timer = new Timer(_ => Tick(), null, TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30));
        _log.LogInformation("Mémoire immunitaire : {Souvenirs} souvenir(s), {Antibodies} anticorps actifs, soi {Self}",
            _souvenirs.Count, _matcher.AntibodyCount, _self.BuiltUtc is null ? "à apprendre" : $"appris ({_self.Files} fichiers)");
    }

    private void Tick()
    {
        if (_disposed)
        {
            return;
        }

        _ticks++;
        try
        {
            // Premier apprentissage du soi 4 minutes après le démarrage (le PC a fini de s'éveiller), puis tous les 30 jours.
            bool selfDue = _settings.Enabled && _settings.NegativeSelection &&
                           (_self.BuiltUtc is null && _ticks >= 8 || _self.BuiltUtc is { } b && DateTime.UtcNow - b > TimeSpan.FromDays(30));
            if (selfDue && !_agents.IsWorking("thymos"))
            {
                _ = LearnSelfAsync();
            }

            if (_ticks % 120 == 0)
            {
                Prune();
            }

            if (_dirty)
            {
                Save();
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Mémoire immunitaire : battement interrompu");
        }
    }

    public void Dispose()
    {
        _disposed = true;
        _timer?.Dispose();
        _engine.Quarantine.Added -= OnQuarantined;
        if (_dirty)
        {
            Save();
        }
    }

    private void Save()
    {
        lock (_sync)
        {
            _dirty = false;
            JsonFileStore.Save(MemoryFile, _souvenirs);
            JsonFileStore.Save(TolerancesFile, _tolerances);
            JsonFileStore.Save(JournalFile, _journal);
            JsonFileStore.Save(CountersFile, _counters);
        }
    }

    /// <summary>Recompile les anticorps et les confie au moteur d'analyse (et les adresses au pare-feu).</summary>
    private void Recompile()
    {
        List<ImmuneSouvenir> snapshot;
        List<ImmuneTolerance> tolerances;
        lock (_sync)
        {
            snapshot = _souvenirs.ToList();
            tolerances = _tolerances.ToList();
        }

        var matcher = ImmuneMatcher.Compile(snapshot, tolerances, _settings, m => _log.LogDebug("{Message}", m));
        matcher.Recognized += OnRecognized;
        var old = _matcher;
        _matcher = matcher;
        old.Recognized -= OnRecognized;
        _engine.Scanner.Immune = matcher;
        try
        {
            _engine.Network.SetImmuneIps(BlockedAddresses);
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Adresses immunitaires non transmises au pare-feu");
        }

        // Les sentinelles (programme à part) relisent la mémoire depuis le disque : on l'écrit d'abord.
        try
        {
            if (_dirty)
            {
                Save();
            }

            _engine.Sentinels.ImmuneChanged();
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Mémoire immunitaire non transmise aux sentinelles");
        }
    }

    private void Journal(string agent, string text, Severity severity = Severity.Info, string? souvenirId = null)
    {
        lock (_sync)
        {
            _journal.Insert(0, new ImmuneEvent { Agent = agent, Text = text, Severity = severity, SouvenirId = souvenirId });
            if (_journal.Count > 400)
            {
                _journal.RemoveRange(400, _journal.Count - 400);
            }
        }

        _dirty = true;
        _lastActivityUtc = DateTime.UtcNow;
    }

    // ------------------------------------------------------------------ Apprentissage : menaces mises en quarantaine

    private void OnQuarantined(QuarantineItem item)
    {
        if (!_settings.Enabled || !_settings.LearnFromQuarantine || item.Score < _settings.LearnThreshold || _disposed)
        {
            return;
        }

        if (item.Score >= 90)
        {
            _lastInfectionUtc = DateTime.UtcNow;
        }

        _ = Task.Run(async () =>
        {
            await _learnGate.WaitAsync().ConfigureAwait(false);
            try
            {
                await LearnAsync(item).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Mémoire immunitaire : apprentissage de {Name} impossible", item.ThreatName);
                Journal("Cellule dendritique", $"Capture de « {Path.GetFileName(item.OriginalPath)} » impossible : {ex.Message}", Severity.Low);
            }
            finally
            {
                _learnGate.Release();
            }
        });
    }

    private async Task LearnAsync(QuarantineItem item)
    {
        string fileName = Path.GetFileName(item.OriginalPath);
        // Réponse secondaire : la même menace, déjà en mémoire.
        ImmuneSouvenir? known;
        lock (_sync)
        {
            known = _souvenirs.FirstOrDefault(s => s.Sha256 is not null && s.Sha256.Equals(item.Sha256, StringComparison.OrdinalIgnoreCase));
            if (known is not null)
            {
                known.Encounters++;
                known.LastSeenUtc = DateTime.UtcNow;
                known.QuarantineId = item.Id;
            }
        }

        if (known is not null)
        {
            Journal("Mémoire", $"Réponse secondaire : « {known.Name} » reconnue d'emblée ({known.Encounters}ᵉ rencontre).", Severity.Medium, known.Id);
            return;
        }

        Stream? Open() => _engine.Quarantine.OpenContent(item.Id);
        bool readable;
        using (var probe = Open())
        {
            try
            {
                readable = probe is not null && probe.ReadByte() >= 0;
            }
            catch (Exception ex) when (ex is IOException or System.Security.Cryptography.CryptographicException)
            {
                readable = false;
            }
        }

        if (!readable)
        {
            Journal("Cellule dendritique", $"« {fileName} » n'a pas pu être lu dans la quarantaine.", Severity.Low);
            return;
        }

        await LearnContentAsync(Open, fileName, item.ThreatName, item.Category, item.Score, item.Source, item.OriginalPath, item.Id, vaccine: false, weak: item.LoneRule)
            .ConfigureAwait(false);
    }

    /// <summary>Le parcours complet d'une menace : capture (Dendra), forge (Plasma + Thymos), débris (Phagos), traque (Némésis).</summary>
    private async Task<ImmuneSouvenir?> LearnContentAsync(Func<Stream?> open, string fileName, string? threatName, ThreatCategory category, int score,
        string source, string? originalPath, string? quarantineId, bool vaccine, string? vaccineName = null, bool weak = false)
    {
        // 1. Dendra découpe la menace en fragments.
        Specimen? sp = null;
        var dendra = await _agents.RunAsync("dendra", new DendraJob { Name = fileName }, $"Capture de « {fileName} »", payload: open).ConfigureAwait(false);
        if (dendra is { } de)
        {
            sp = de.Deserialize<Specimen>(IpcProtocol.Json);
        }

        if (sp is null)
        {
            byte[] content = AgentPayload.ReadAll(open) ?? throw new IOException("le contenu de la menace n'est plus lisible");
            sp = ImmuneLearner.Extract(content, content.Length, fileName);
            Array.Clear(content);
        }

        _agents.Finish("dendra", $"{sp.Anchors.Length} fragments prélevés sur « {fileName} »");
        Journal("Cellule dendritique", $"A capturé « {fileName} » et prélevé {sp.Anchors.Length:N0} fragments{(sp.Indicators.Count > 0 ? $" et {sp.Indicators.Count} indice(s)" : "")}.");

        if (!vaccine && ImmuneLearner.IsOurs(sp, OwnFiles()))
        {
            Journal("Thymus", $"« {fileName} » est une version de Rempart : rien n'en est retenu.", Severity.Low);
            return null;
        }

        // 2. Lignée : est-ce une variante d'une menace connue ?
        var parent = vaccine ? null : FindParent(threatName, sp);

        // 3. Plasma forge les anticorps, Thymos écarte ce qui existe dans le soi.
        ForgeResult? forge = null;
        var plasma = await _agents.RunAsync("plasma", new PlasmaJob
        {
            Specimen = sp, Parent = parent, SelfPath = File.Exists(SelfFile) ? SelfFile : null, NegativeSelection = _settings.NegativeSelection
        }, parent is null ? "Création des signatures" : $"Signatures d'une variante · famille {parent.Lineage}").ConfigureAwait(false);
        if (plasma is { } pe)
        {
            forge = pe.Deserialize<ForgeResult>(IpcProtocol.Json);
        }

        forge ??= ImmuneLearner.Forge(sp, null, parent, _settings.NegativeSelection);
        if (forge.RejectedBySelf > 0)
        {
            Journal("Thymus", $"A écarté {forge.RejectedBySelf:N0} fragments de « {fileName} » qui existent aussi dans vos fichiers sains (pas de fausse alerte).");
        }

        string lineage = parent?.Lineage ?? (vaccine ? vaccineName ?? fileName : ImmuneLearner.LineageOf(threatName, sp.Sha256));
        var souvenir = new ImmuneSouvenir
        {
            Lineage = lineage,
            Ganglion = vaccine ? "vaccins" : ImmuneCatalog.GanglionOf(sp.Kind, originalPath ?? fileName),
            Source = source,
            SamplePath = originalPath,
            Sha256 = sp.Sha256,
            Size = sp.Size,
            Kind = sp.Kind,
            Category = category == ThreatCategory.None ? ThreatCategory.Heuristic : category,
            Score = score,
            QuarantineId = quarantineId,
            ParentId = parent?.Id,
            Weak = weak,
            Stage = "Actif",
            StageText = weak ? "Une seule règle l'avait désignée : la copie exacte est reconnue, une version voisine est seulement signalée."
                : forge.Antibodies.Any(a => a.State == AntibodyState.Candidat)
                ? "Signature en observation : vos fichiers sains ne sont pas encore appris (seuils plus stricts en attendant)."
                : null,
            Antibodies = forge.Antibodies,
            Indicators = sp.Indicators,
            Fragments = forge.ShownFragments
        };
        foreach (var a in souvenir.Antibodies)
        {
            a.Forger = vaccine ? "Vous" : "Lymphocyte B";
            if (vaccine)
            {
                a.State = AntibodyState.Actif;
            }
        }

        lock (_sync)
        {
            int variants = parent is null ? 0 : _souvenirs.Count(s => s.Lineage == lineage);
            souvenir.Name = vaccine ? vaccineName ?? $"Vaccin · {fileName}" : parent is null ? lineage : $"{lineage} · variante {variants + 1}";
            _souvenirs.Add(souvenir);
            EnforceCapacity();
        }

        Recompile();
        _dirty = true;
        int forged = souvenir.Antibodies.Count;
        _agents.Finish("plasma", $"{forged} signature(s) pour « {souvenir.Name} »");
        Journal("Lymphocyte B", parent is null
                ? $"A créé {forged} signature(s) pour « {souvenir.Name} » ({KindsText(souvenir)}). Classée dans « {GanglionName(souvenir.Ganglion)} »."
                : $"Variante de « {parent.Name} » : {forged} signature(s) créée(s), {forge.Conserved} fragments communs à la famille.",
            parent is null ? Severity.Info : Severity.Medium, souvenir.Id);

        // 4. Phagos nettoie les débris (démarrages, raccourcis, tâches) laissés par la menace.
        if (!vaccine && !string.IsNullOrEmpty(originalPath))
        {
            _ = CleanDebrisAsync(souvenir);
        }

        // 5. Némésis traque les copies et les variantes cachées.
        if (_settings.AutoHunt)
        {
            _ = HuntAsync(_settings.HuntScope, souvenir.Name);
        }

        return souvenir;
    }

    private ImmuneSouvenir? FindParent(string? threatName, Specimen sp)
    {
        lock (_sync)
        {
            // Détectée par un anticorps : la lignée est connue.
            if (threatName?.StartsWith("Rempart:Immunite/", StringComparison.OrdinalIgnoreCase) == true)
            {
                string lineage = threatName["Rempart:Immunite/".Length..].Replace(".Variante", "");
                var byName = _souvenirs.Where(s => s.Lineage.Replace('/', '.').Equals(lineage, StringComparison.OrdinalIgnoreCase))
                    .OrderBy(s => s.FirstSeenUtc).FirstOrDefault();
                if (byName is not null)
                {
                    return byName;
                }
            }

            // Même section de code qu'un souvenir.
            if (sp.Sections.Length > 0)
            {
                var set = sp.Sections.ToHashSet();
                var bySection = _souvenirs.FirstOrDefault(s => s.Antibodies.Any(a => a.Kind == AntibodyKind.Section && a.Hashes?.Any(set.Contains) == true));
                if (bySection is not null)
                {
                    return bySection;
                }
            }

            // Assez d'épitopes en commun.
            var anchors = sp.Anchors.ToHashSet();
            var (share, _) = _settings.Thresholds();
            ImmuneSouvenir? best = null;
            double bestShare = 0;
            foreach (var s in _souvenirs)
            {
                foreach (var a in s.Antibodies.Where(a => a.Kind == AntibodyKind.Epitopes && a.Hashes is { Length: > 0 } && a.State != AntibodyState.Elimine))
                {
                    double c = (double)a.Hashes!.Count(anchors.Contains) / a.Hashes!.Length;
                    if (c >= share && c > bestShare)
                    {
                        best = s;
                        bestShare = c;
                    }
                }
            }

            return best;
        }
    }

    private async Task CleanDebrisAsync(ImmuneSouvenir souvenir)
    {
        try
        {
            var r = await _agents.RunAsync("phagos", new PhagosJob { Sha256 = souvenir.Sha256, SamplePath = souvenir.SamplePath, Clean = _settings.CleanDebris },
                $"Débris de « {souvenir.Name} »").ConfigureAwait(false);
            var result = r?.Deserialize<PhagosResult>(IpcProtocol.Json);
            if (result is null)
            {
                return;
            }

            lock (_sync)
            {
                souvenir.Debris = result.Debris.Select(d => $"{(d.Removed ? "✓ Nettoyé" : "• Signalé")} — {d.Kind} : {d.Location}").ToList();
            }

            int removed = result.Debris.Count(d => d.Removed);
            _agents.Finish("phagos", result.Debris.Count == 0 ? "Aucun débris" : $"{removed}/{result.Debris.Count} débris nettoyés");
            if (result.Debris.Count > 0)
            {
                Journal("Macrophage", removed > 0
                        ? $"A nettoyé {removed} débris laissé(s) par « {souvenir.Name} » ({string.Join(", ", result.Debris.Where(d => d.Removed).Select(d => d.Kind).Distinct())})."
                        : $"A trouvé {result.Debris.Count} débris de « {souvenir.Name} » (nettoyage automatique désactivé ou impossible).",
                    Severity.Medium, souvenir.Id);
            }

            _dirty = true;
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Phagos : débris non traités");
        }
    }

    // ------------------------------------------------------------------ Apprentissage : attaques par ligne de commande

    public void OnProcessThreat(ProcessRecord proc, int score, string threatName, ThreatCategory category)
    {
        if (!_settings.Enabled || !_settings.LearnFromProcesses || score < _settings.LearnThreshold ||
            threatName.StartsWith("Rempart:Immunite/", StringComparison.OrdinalIgnoreCase) || string.IsNullOrWhiteSpace(proc.CommandLine))
        {
            return;
        }

        var antibody = ImmuneLearner.ForgeCommand(proc.CommandLine);
        if (antibody is null)
        {
            return;
        }

        ImmuneSouvenir souvenir;
        lock (_sync)
        {
            var existing = _souvenirs.FirstOrDefault(s => s.Antibodies.Any(a => a.Kind == AntibodyKind.Commande && a.Value == antibody.Value));
            if (existing is not null)
            {
                existing.Encounters++;
                existing.LastSeenUtc = DateTime.UtcNow;
                _dirty = true;
                return;
            }

            string hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(antibody.Value!))).ToLowerInvariant();
            string lineage = ImmuneLearner.LineageOf(threatName, hash);
            souvenir = new ImmuneSouvenir
            {
                Name = $"Attaque par {proc.Name}",
                Lineage = lineage,
                Ganglion = "comportements",
                Source = "Comportement bloqué",
                SamplePath = proc.ImagePath,
                Category = category == ThreatCategory.None ? ThreatCategory.Heuristic : category,
                Score = score,
                Stage = "Actif",
                Antibodies = new List<Antibody> { antibody }
            };
            _souvenirs.Add(souvenir);
            EnforceCapacity();
        }

        _lastInfectionUtc = DateTime.UtcNow;
        Recompile();
        _dirty = true;
        Journal("Lymphocyte B", $"A retenu la ligne de commande de l'attaque « {threatName} » : relancée avec une autre charge, elle sera reconnue.", Severity.Medium, souvenir.Id);
    }

    public ThreatFinding? MatchCommand(string? commandLine, string? exePath)
    {
        var m = _matcher;
        var f = m.MatchCommand(commandLine, exePath);
        if (f is not null)
        {
            m.ReportCommand(f, exePath ?? "");
        }

        return f;
    }

    // ------------------------------------------------------------------ Reconnaissance

    private void OnRecognized(ImmuneHit hit)
    {
        if (_testingPath is not null && hit.Path.StartsWith(_testingPath, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        string key = hit.AntibodyId + "|" + hit.Path;
        var now = DateTime.UtcNow;
        if (_recentHits.TryGetValue(key, out var last) && now - last < TimeSpan.FromMinutes(10))
        {
            return;
        }

        _recentHits[key] = now;
        if (_recentHits.Count > 2000)
        {
            _recentHits.Clear();
        }

        ImmuneSouvenir? s;
        lock (_sync)
        {
            s = _souvenirs.FirstOrDefault(x => x.Id == hit.SouvenirId);
            var a = s?.Antibodies.FirstOrDefault(x => x.Id == hit.AntibodyId);
            if (s is null || a is null)
            {
                return;
            }

            a.Hits++;
            a.LastHitUtc = now;
            a.LastHitPath = hit.Path;
            s.Encounters++;
            s.LastSeenUtc = now;
            string day = DateTime.Now.ToString("yyyy-MM-dd");
            if (_counters.Day != day)
            {
                _counters.Day = day;
                _counters.Today = 0;
            }

            _counters.Today++;
            _counters.Recognitions++;
        }

        _lastInfectionUtc = now;
        Journal("Mémoire", $"A reconnu « {s.Name} » ({ImmuneCatalog.KindName(hit.Kind).ToLowerInvariant()}) : {Path.GetFileName(hit.Path.Split(" › ")[0])}.",
            Severity.High, s.Id);
        _engine.Activity.Publish(new ActivityEvent
        {
            Kind = ActivityKind.Detection,
            Severity = Severity.High,
            Title = $"Mémoire immunitaire : « {s.Name} » reconnue",
            Detail = $"Signature {ImmuneCatalog.KindName(hit.Kind).ToLowerInvariant()} — menace déjà rencontrée le {s.FirstSeenUtc.ToLocalTime():d MMMM yyyy}.",
            Path = hit.Path
        });
    }

    // ------------------------------------------------------------------ Thymos : le soi

    public async Task LearnSelfAsync()
    {
        if (_agents.IsWorking("thymos"))
        {
            return;
        }

        List<Antibody> antibodies;
        lock (_sync)
        {
            antibodies = _souvenirs.SelectMany(s => s.Antibodies)
                .Where(a => a.Kind is AntibodyKind.Epitopes or AntibodyKind.Section && a.Forger != "Vous" && a.State is AntibodyState.Actif or AntibodyState.Candidat)
                .Select(a => new Antibody
                {
                    Id = a.Id, Kind = a.Kind, State = a.State, Hashes = a.Hashes, Forger = a.Forger, Value = a.Value
                }).ToList();
        }

        Journal("Thymus", $"Commence l'apprentissage des fichiers sains ({DepthName(_settings.SelfDepth)}) : Windows et vos programmes.");
        // L'agent travaille dans son propre processus, auquel le pilote interdit (à raison) d'écrire dans le dossier protégé
        // de Rempart : il dépose le soi dans un dossier de travail réservé à SYSTEM et aux administrateurs, puis le service
        // le vérifie et l'installe lui-même.
        string staging = CreateStagingDirectory("thymus");
        string stagedSelf = Path.Combine(staging, Path.GetFileName(SelfFile));
        ThymosResult? result;
        bool installed;
        try
        {
            var r = await _agents.RunAsync("thymos", new ThymosJob { Depth = _settings.SelfDepth, OutPath = stagedSelf, Antibodies = antibodies },
                "Apprentissage des fichiers sains", idle: true, memoryLimitMB: 3072).ConfigureAwait(false);
            result = r?.Deserialize<ThymosResult>(IpcProtocol.Json);
            installed = result is not null && InstallSelf(stagedSelf);
        }
        finally
        {
            try
            {
                Directory.Delete(staging, recursive: true);
            }
            catch
            {
                // dossier temporaire : nettoyé au prochain démarrage de Windows au pire
            }
        }

        if (result is null || !installed)
        {
            Journal("Thymus", "Apprentissage des fichiers sains interrompu : il reprendra plus tard.", Severity.Low);
            return;
        }

        int eliminated = 0, cleaned = 0;
        lock (_sync)
        {
            var map = result.Educated.ToDictionary(a => a.Id);
            foreach (var s in _souvenirs)
            {
                foreach (var a in s.Antibodies)
                {
                    if (!map.TryGetValue(a.Id, out var e))
                    {
                        if (a.State == AntibodyState.Candidat)
                        {
                            a.State = AntibodyState.Actif;
                        }

                        continue;
                    }

                    if (e.State == AntibodyState.Elimine && a.State != AntibodyState.Elimine)
                    {
                        eliminated++;
                    }
                    else if ((e.Hashes?.Length ?? 0) != (a.Hashes?.Length ?? 0))
                    {
                        cleaned++;
                    }

                    a.State = e.State;
                    a.Hashes = e.Hashes;
                    a.RejectReason = e.RejectReason;
                }

                if (s.StageText?.StartsWith("Signature en observation") == true)
                {
                    s.StageText = null;
                }
            }

            _self = new SelfInfo
            {
                Files = result.Files, Fragments = result.Fragments, Bytes = result.Bytes, BuiltUtc = DateTime.UtcNow, Seconds = result.Seconds,
                Depth = _settings.SelfDepth
            };
            JsonFileStore.Save(SelfInfoFile, _self);
        }

        Recompile();
        _dirty = true;
        _agents.Finish("thymos", $"Soi appris : {result.Files:N0} fichiers en {result.Seconds:N0} s");
        Journal("Thymus", $"Soi appris : {result.Files:N0} fichiers sains, {result.Fragments:N0} fragments, en {FormatDuration(result.Seconds)}." +
                          (eliminated + cleaned > 0 ? $" {cleaned} signature(s) affinée(s), {eliminated} écartée(s) (elles auraient visé un fichier sain)." : " Toutes les signatures sont sûres."));
    }

    /// <summary>Dossier de travail temporaire d'un agent : accessible à SYSTEM et aux administrateurs seulement.</summary>
    private static string CreateStagingDirectory(string name)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"Rempart-{name}-{Guid.NewGuid():N}");
        var security = new System.Security.AccessControl.DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { System.Security.Principal.WellKnownSidType.LocalSystemSid, System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid })
        {
            security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                new System.Security.Principal.SecurityIdentifier(sid, null), System.Security.AccessControl.FileSystemRights.FullControl,
                System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                System.Security.AccessControl.PropagationFlags.None, System.Security.AccessControl.AccessControlType.Allow));
        }

        System.IO.FileSystemAclExtensions.Create(new DirectoryInfo(dir), security);
        return dir;
    }

    /// <summary>Installe le soi déposé par l'agent après avoir vérifié qu'il se relit correctement.</summary>
    private bool InstallSelf(string staged)
    {
        try
        {
            using (var fs = new FileStream(staged, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (BloomFilter.Load(fs) is null)
                {
                    _log.LogWarning("Soi déposé par l'agent Thymus illisible : ignoré");
                    return false;
                }
            }

            Directory.CreateDirectory(Dir);
            File.Move(staged, SelfFile, overwrite: true);
            return true;
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Installation du soi appris impossible");
            return false;
        }
    }

    // ------------------------------------------------------------------ Némésis : traque

    public async Task HuntAsync(HuntScope scope, string? reason = null, List<string>? paths = null)
    {
        if (_agents.IsWorking("nemesis") || _matcher.IsEmpty)
        {
            return;
        }

        List<ImmuneSouvenir> snapshot;
        List<ImmuneTolerance> tolerances;
        lock (_sync)
        {
            snapshot = _souvenirs.ToList();
            tolerances = _tolerances.ToList();
        }

        Journal("Lymphocyte T", reason is null
            ? $"Part en traque ({ScopeName(scope)})."
            : $"Part en traque des copies et variantes de « {reason} » ({ScopeName(scope)}).");
        int caught = 0;
        var r = await _agents.RunAsync("nemesis", new NemesisJob { Scope = scope, Souvenirs = snapshot, Tolerances = tolerances, Settings = _settings, Paths = paths },
            $"Traque · {ScopeName(scope)}", item =>
            {
                var hit = item.Deserialize<NemesisHit>(IpcProtocol.Json);
                if (hit is not null && Confirm(hit))
                {
                    Interlocked.Increment(ref caught);
                }
            }, idle: true).ConfigureAwait(false);
        var result = r?.Deserialize<NemesisResult>(IpcProtocol.Json);
        if (result is null)
        {
            return;
        }

        _agents.Finish("nemesis", $"{result.Files:N0} fichiers, {caught} menace(s) neutralisée(s)");
        Journal("Lymphocyte T", caught > 0
                ? $"Traque terminée : {caught} copie(s) ou variante(s) cachée(s) neutralisée(s) parmi {result.Files:N0} fichiers."
                : $"Traque terminée : {result.Files:N0} fichiers inspectés, aucune copie cachée.",
            caught > 0 ? Severity.High : Severity.Info);
    }

    /// <summary>Le service ne croit jamais un agent sur parole : le fichier est ré-analysé par le moteur complet.</summary>
    private bool Confirm(NemesisHit hit)
    {
        try
        {
            var o = _engine.CurrentScanOptions(useCache: false);
            var result = _engine.Scanner.ScanFile(hit.Path, o);
            if (result.Verdict == Verdict.Clean)
            {
                return false;
            }

            var action = _engine.Response.HandleFileThreat(result, null, "Mémoire immunitaire");
            return action is ActionTaken.Quarantined or ActionTaken.Deleted or ActionTaken.Blocked;
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Némésis : {Path} non confirmé", hit.Path);
            return false;
        }
    }

    // ------------------------------------------------------------------ Vos réglages, vaccins et tolérances

    public ImmuneSettings SetSettings(ImmuneSettings next)
    {
        next.Normalize();
        bool depthChanged = next.SelfDepth != _settings.SelfDepth;
        _settings = next;
        JsonFileStore.Save(SettingsFile, next);
        Recompile();
        Journal("Vous", "Réglages de la mémoire immunitaire modifiés.");
        if (depthChanged && next.NegativeSelection)
        {
            _ = LearnSelfAsync();
        }

        return next;
    }

    public async Task<ImmuneVaccineResult> AddVaccineAsync(ImmuneVaccineRequest req)
    {
        string value = (req.Value ?? "").Trim();
        string name = string.IsNullOrWhiteSpace(req.Name) ? "" : req.Name.Trim();
        if (value.Length == 0)
        {
            return new ImmuneVaccineResult { Message = "Rien à apprendre : le champ est vide." };
        }

        if (req.FromFile)
        {
            if (!File.Exists(value))
            {
                return new ImmuneVaccineResult { Message = "Fichier introuvable." };
            }

            var trust = _engine.Trust.Verify(value);
            if (trust.Level is TrustLevel.Microsoft or TrustLevel.Signed)
            {
                return new ImmuneVaccineResult
                {
                    Message = $"Ce fichier est signé par « {trust.Signer ?? "un éditeur reconnu"} ». Rempart refuse de l'apprendre comme une menace : il risquerait de viser des programmes sains."
                };
            }

            string fileName = Path.GetFileName(value);
            var s = await LearnContentAsync(() => new FileStream(value, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete), fileName, null, ThreatCategory.Heuristic, 90, "Vaccin (fichier)", value, null, vaccine: true,
                vaccineName: name.Length > 0 ? name : $"Vaccin · {fileName}").ConfigureAwait(false);
            return s is null
                ? new ImmuneVaccineResult { Message = "Apprentissage impossible." }
                : new ImmuneVaccineResult { Ok = true, SouvenirId = s.Id, Message = $"« {s.Name} » appris : {s.Antibodies.Count} signature(s)." };
        }

        var antibody = new Antibody { Kind = req.Kind, State = AntibodyState.Actif, Forger = "Vous" };
        string label;
        switch (req.Kind)
        {
            case AntibodyKind.Empreinte:
                value = value.ToLowerInvariant();
                if (!ImmuneMatcher.IsSha256(value))
                {
                    return new ImmuneVaccineResult { Message = "Une empreinte SHA-256 compte 64 caractères hexadécimaux (0-9, a-f)." };
                }

                antibody.Value = value;
                label = "empreinte " + value[..12] + "…";
                break;
            case AntibodyKind.Motif:
                if (!ImmuneMatcher.TryParseMotif(value, out _, out bool hex, out string? error))
                {
                    return new ImmuneVaccineResult { Message = error ?? "Motif invalide." };
                }

                antibody.Value = value;
                label = hex ? "suite d'octets" : $"texte « {(value.Length > 30 ? value[..30] + "…" : value)} »";
                break;
            case AntibodyKind.Yara:
            {
                var logs = new List<string>();
                var engine = YaraEngine.Load(new[] { ("vaccin", value) }, logs.Add);
                if (engine.RuleCount == 0)
                {
                    return new ImmuneVaccineResult { Message = "Règle YARA invalide : " + (logs.LastOrDefault() ?? "aucune règle reconnue.") };
                }

                antibody.Value = value;
                label = $"règle YARA ({engine.RuleCount} règle{(engine.RuleCount > 1 ? "s" : "")})";
                break;
            }

            case AntibodyKind.Reseau:
            {
                bool isIp = System.Net.IPAddress.TryParse(value, out var ip);
                if (isIp && !Fragments.IsPublic(ip!))
                {
                    return new ImmuneVaccineResult { Message = "Adresse locale ou réservée : la couper casserait votre réseau." };
                }

                if (!isIp && !System.Text.RegularExpressions.Regex.IsMatch(value, @"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                {
                    return new ImmuneVaccineResult { Message = "Écrivez une adresse IP (ex. 203.0.113.7) ou un nom de domaine (ex. exemple-malveillant.com)." };
                }

                antibody.Value = value.ToLowerInvariant();
                label = isIp ? "adresse " + value : "domaine " + value;
                break;
            }

            case AntibodyKind.Commande:
            {
                var forged = ImmuneLearner.ForgeCommand(value);
                if (forged is null)
                {
                    return new ImmuneVaccineResult { Message = "Commande trop banale : il faut au moins 3 mots fixes (hors chemins et adresses), sinon elle viserait des programmes sains." };
                }

                antibody.Value = forged.Value;
                label = "commande " + forged.Value;
                break;
            }

            default:
                return new ImmuneVaccineResult { Message = "Ce type de vaccin s'apprend à partir d'un fichier." };
        }

        var souvenir = new ImmuneSouvenir
        {
            Name = name.Length > 0 ? name : "Vaccin · " + label,
            Lineage = name.Length > 0 ? name : "Vaccin",
            Ganglion = "vaccins",
            Source = "Vous",
            Category = ThreatCategory.Heuristic,
            Score = 85,
            Stage = "Actif",
            Antibodies = new List<Antibody> { antibody }
        };
        lock (_sync)
        {
            _souvenirs.Add(souvenir);
        }

        Recompile();
        _dirty = true;
        Journal("Vous", $"Vaccin ajouté : {label}.", Severity.Info, souvenir.Id);
        if (_settings.AutoHunt && req.Kind is AntibodyKind.Empreinte or AntibodyKind.Motif or AntibodyKind.Yara)
        {
            _ = HuntAsync(HuntScope.ZonesChaudes, souvenir.Name);
        }

        return new ImmuneVaccineResult { Ok = true, SouvenirId = souvenir.Id, Message = $"Vaccin appris : {label}." };
    }

    public void AddTolerance(ImmuneToleranceRequest req)
    {
        string what;
        lock (_sync)
        {
            var s = req.SouvenirId is null ? null : _souvenirs.FirstOrDefault(x => x.Id == req.SouvenirId);
            if (s is not null && req.AntibodyId is not null)
            {
                var a = s.Antibodies.FirstOrDefault(x => x.Id == req.AntibodyId);
                if (a is not null && a.State != AntibodyState.Elimine)
                {
                    a.State = AntibodyState.Endormi;
                }

                what = $"une signature de « {s.Name} » mise en pause";
            }
            else if (s is not null)
            {
                foreach (var a in s.Antibodies.Where(a => a.State != AntibodyState.Elimine))
                {
                    a.State = AntibodyState.Endormi;
                }

                s.Stage = "Endormi";
                what = $"« {s.Name} » mis en sommeil";
            }
            else
            {
                var t = new ImmuneTolerance
                {
                    Sha256 = string.IsNullOrWhiteSpace(req.Sha256) ? null : req.Sha256.Trim().ToLowerInvariant(),
                    Path = string.IsNullOrWhiteSpace(req.Path) ? null : req.Path.Trim(),
                    Reason = req.Reason
                };
                if (t.Sha256 is null && t.Path is null)
                {
                    throw new ArgumentException("Indiquez une empreinte ou un chemin.");
                }

                _tolerances.Add(t);
                what = t.Path is not null ? $"« {t.Path} » toléré" : $"empreinte {t.Sha256![..12]}… tolérée";
            }
        }

        Recompile();
        _dirty = true;
        Journal("Vous", $"Tolérance : {what}.");
    }

    public void RemoveTolerance(string id)
    {
        lock (_sync)
        {
            _tolerances.RemoveAll(t => t.Id == id);
        }

        Recompile();
        _dirty = true;
        Journal("Vous", "Tolérance retirée.");
    }

    public void SetAntibody(ImmuneAntibodyRequest req)
    {
        lock (_sync)
        {
            var s = _souvenirs.FirstOrDefault(x => x.Id == req.SouvenirId) ?? throw new ArgumentException("Cette menace n'est plus dans la mémoire.");
            var a = s.Antibodies.FirstOrDefault(x => x.Id == req.AntibodyId) ?? throw new ArgumentException("Signature introuvable.");
            if (a.State == AntibodyState.Elimine)
            {
                throw new InvalidOperationException("Cette signature a été écartée : elle viserait un fichier sain.");
            }

            a.State = req.Enabled ? AntibodyState.Actif : AntibodyState.Endormi;
            if (req.Enabled && s.Stage == "Endormi")
            {
                s.Stage = "Actif";
            }
        }

        Recompile();
        _dirty = true;
    }

    public void Annotate(ImmuneNoteRequest req)
    {
        lock (_sync)
        {
            var s = _souvenirs.FirstOrDefault(x => x.Id == req.Id) ?? throw new ArgumentException("Cette menace n'est plus dans la mémoire.");
            if (!string.IsNullOrWhiteSpace(req.Name))
            {
                s.Name = req.Name.Trim();
            }

            if (req.Note is not null)
            {
                s.Note = req.Note.Trim();
            }

            if (req.Pinned is { } pinned)
            {
                s.Pinned = pinned;
            }
        }

        _dirty = true;
    }

    /// <summary>L'utilisateur fait confiance à ce fichier : la mémoire qui le visait s'endort, ses mises à jour ne seront pas reprises.</summary>
    public void Pardon(string? sha256, string? threatName)
    {
        List<ImmuneSouvenir> touched;
        lock (_sync)
        {
            touched = ImmuneLearner.Pardon(_souvenirs, sha256, threatName);
            foreach (var s in touched.Where(s => s.Antibodies.All(a => a.State is AntibodyState.Endormi or AntibodyState.Elimine)))
            {
                s.Stage = "Endormi";
            }
        }

        if (touched.Count == 0)
        {
            return;
        }

        Recompile();
        _dirty = true;
        Journal("Vous", $"Confiance accordée : la mémoire de « {string.Join(" », « ", touched.Select(s => s.Name).Distinct().Take(3))} » s'endort.");
    }

    /// <summary>Les bibliothèques de Rempart en service.</summary>
    private static IEnumerable<string> OwnFiles() =>
        new[] { "Rempart.Service.dll", "Rempart.Core.dll", "Rempart.dll" }.Select(n => Path.Combine(AppContext.BaseDirectory, n)).Where(File.Exists);

    public void Forget(string id)
    {
        string? name;
        lock (_sync)
        {
            var s = _souvenirs.FirstOrDefault(x => x.Id == id);
            name = s?.Name;
            if (s is null)
            {
                return;
            }

            _souvenirs.Remove(s);
            foreach (var child in _souvenirs.Where(x => x.ParentId == id))
            {
                child.ParentId = s.ParentId;
            }
        }

        Recompile();
        _dirty = true;
        Journal("Vous", $"Menace oubliée : « {name} ».");
    }

    public ImmuneTestResult Test(string path)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        if (!File.Exists(path))
        {
            throw new FileNotFoundException("Fichier introuvable", path);
        }

        _testingPath = path;
        try
        {
            var result = _engine.Scanner.ScanFile(path, _engine.CurrentScanOptions(useCache: false));
            var immune = result.Findings?.Where(f => ImmuneMatcher.IsImmuneRule(f.RuleId)).ToList() ?? new();
            return new ImmuneTestResult
            {
                Path = path,
                Recognized = immune.Count > 0,
                Verdict = result.Error ?? (result.Verdict switch
                {
                    Verdict.Malicious => $"Menace ({result.Score}/100)",
                    Verdict.Suspicious => $"Suspect ({result.Score}/100)",
                    _ => $"Sain ({result.Score}/100)"
                }),
                Findings = immune.Select(f => new ImmuneFinding { Name = f.Name, Description = f.Description, Score = f.Score }).ToList(),
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1)
            };
        }
        finally
        {
            _testingPath = null;
        }
    }

    // ------------------------------------------------------------------ Lecture

    public ImmuneStatus GetStatus()
    {
        var st = new ImmuneStatus { Settings = _settings };
        lock (_sync)
        {
            var all = _souvenirs.SelectMany(s => s.Antibodies).ToList();
            st.Souvenirs = _souvenirs.Count;
            st.ActiveAntibodies = all.Count(a => a.State == AntibodyState.Actif);
            st.EliminatedAntibodies = all.Count(a => a.State == AntibodyState.Elimine);
            st.Variants = _souvenirs.Count(s => s.ParentId is not null);
            st.Tolerances = _tolerances.Count;
            st.Recognitions = _counters.Recognitions;
            st.RecognitionsToday = _counters.Day == DateTime.Now.ToString("yyyy-MM-dd") ? _counters.Today : 0;
            st.Journal = _journal.Take(120).ToList();
            foreach (var (id, gname, glyph, desc) in ImmuneCatalog.Ganglions)
            {
                var members = _souvenirs.Where(s => s.Ganglion == id).ToList();
                st.Ganglions.Add(new GanglionInfo
                {
                    Id = id, Name = gname, Glyph = glyph, Description = desc, Souvenirs = members.Count,
                    Antibodies = members.Sum(m => m.Antibodies.Count(a => a.State == AntibodyState.Actif)),
                    Hits = members.Sum(m => m.Antibodies.Sum(a => a.Hits))
                });
            }
        }

        st.SelfReady = _self.BuiltUtc is not null;
        st.SelfFiles = _self.Files;
        st.SelfFragments = _self.Fragments;
        st.SelfBuiltUtc = _self.BuiltUtc;
        st.SelfText = _agents.IsWorking("thymos")
            ? "Apprentissage de vos fichiers sains en cours…"
            : _self.BuiltUtc is { } b
                ? $"{_self.Files:N0} fichiers sains appris le {b.ToLocalTime():d MMMM} ({DepthName(_self.Depth).ToLowerInvariant()})"
                : _settings.NegativeSelection ? "Pas encore appris : ce sera fait dans quelques minutes." : "Vérification contre les fichiers sains désactivée.";
        st.BlockedAddresses = BlockedAddresses.Count;
        st.Agents = _agents.Infos(AgentFamily.Immunite);

        var now = DateTime.UtcNow;
        if (!_settings.Enabled)
        {
            st.Inflammation = 0;
            st.InflammationText = "Désactivée";
            st.StateText = "La mémoire immunitaire est désactivée : les menaces ne sont plus retenues.";
        }
        else if (_settings.FeverAfterInfection && now - _lastInfectionUtc < TimeSpan.FromHours(_settings.FeverHours))
        {
            st.Inflammation = 3;
            st.InflammationText = "Vigilance renforcée";
            st.StateText = "Menace récente : Rempart cherche ses variantes avec plus d'attention pendant quelques heures.";
        }
        else if (now - _lastActivityUtc < TimeSpan.FromMinutes(20) || st.Agents.Any(a => a.Working))
        {
            st.Inflammation = 2;
            st.InflammationText = "Analyse en cours";
            st.StateText = "Analyse en cours : prélèvement, création de signatures ou recherche.";
        }
        else if (st.RecognitionsToday > 0)
        {
            st.Inflammation = 1;
            st.InflammationText = "Menace reconnue";
            st.StateText = $"{st.RecognitionsToday} menace(s) reconnue(s) aujourd'hui grâce à la mémoire.";
        }
        else
        {
            st.Inflammation = 0;
            st.InflammationText = "Au calme";
            st.StateText = st.Souvenirs == 0
                ? "Rien en mémoire pour l'instant : chaque menace bloquée y sera ajoutée."
                : $"{st.Souvenirs} menace(s) mémorisée(s), {st.ActiveAntibodies} signature(s) actives.";
        }

        return st;
    }

    public List<ImmuneSouvenirSummary> List()
    {
        lock (_sync)
        {
            return _souvenirs.OrderByDescending(s => s.Pinned).ThenByDescending(s => s.LastSeenUtc).Select(Summarize).ToList();
        }
    }

    public List<ImmuneTolerance> Tolerances()
    {
        lock (_sync)
        {
            return _tolerances.ToList();
        }
    }

    public ImmuneSouvenirDetail Get(string id)
    {
        lock (_sync)
        {
            var s = _souvenirs.FirstOrDefault(x => x.Id == id) ?? throw new ArgumentException("Cette menace n'est plus dans la mémoire.");
            var family = _souvenirs.Where(x => x.Id != s.Id && x.Lineage == s.Lineage).OrderBy(x => x.FirstSeenUtc).Select(Summarize).ToList();
            return new ImmuneSouvenirDetail
            {
                Summary = Summarize(s),
                Antibodies = s.Antibodies.Select(a => new AntibodyView
                {
                    Id = a.Id, Kind = a.Kind, KindName = ImmuneCatalog.KindName(a.Kind), State = a.State,
                    Value = a.Kind is AntibodyKind.Yara ? a.Value : a.Value is { Length: > 120 } v ? v[..120] + "…" : a.Value,
                    Fragments = a.Hashes?.Length ?? 0, Required = a.Required, Conserved = a.Conserved, Hits = a.Hits, LastHitUtc = a.LastHitUtc,
                    LastHitPath = a.LastHitPath, RejectReason = a.RejectReason, Forger = a.Forger, CreatedUtc = a.CreatedUtc
                }).ToList(),
                Indicators = s.Indicators.ToList(),
                Fragments = s.Fragments.ToList(),
                Debris = s.Debris.ToList(),
                Family = family,
                History = _journal.Where(e => e.SouvenirId == s.Id).Take(30).ToList()
            };
        }
    }

    private ImmuneSouvenirSummary Summarize(ImmuneSouvenir s) => new()
    {
        Id = s.Id, Name = s.Name, Lineage = s.Lineage, Ganglion = s.Ganglion, FirstSeenUtc = s.FirstSeenUtc, LastSeenUtc = s.LastSeenUtc,
        Encounters = s.Encounters, Source = s.Source, SamplePath = s.SamplePath, Sha256 = s.Sha256, Size = s.Size, Category = s.Category,
        Score = s.Score, Stage = s.Stage, StageText = s.StageText, Antibodies = s.Antibodies.Count,
        ActiveAntibodies = s.Antibodies.Count(a => a.State == AntibodyState.Actif), Hits = s.Antibodies.Sum(a => a.Hits),
        IsVariant = s.ParentId is not null, Variants = _souvenirs.Count(x => x.ParentId == s.Id), Pinned = s.Pinned, Note = s.Note,
        Kinds = KindsText(s), Debris = s.Debris.Count
    };

    private static string KindsText(ImmuneSouvenir s) =>
        string.Join(" · ", s.Antibodies.Where(a => a.State != AntibodyState.Elimine).Select(a => ImmuneCatalog.KindName(a.Kind)).Distinct());

    private static string GanglionName(string id) => ImmuneCatalog.Ganglions.FirstOrDefault(g => g.Id == id).Name ?? id;

    private static string ScopeName(HuntScope s) => s switch
    {
        HuntScope.Personnel => "dossiers personnels",
        HuntScope.Complet => "tous les disques",
        _ => "zones chaudes"
    };

    private static string DepthName(SelfDepth d) => d switch
    {
        SelfDepth.Rapide => "Rapide",
        SelfDepth.Profond => "Profond",
        _ => "Standard"
    };

    private static string FormatDuration(double seconds) =>
        seconds < 90 ? $"{seconds:N0} s" : seconds < 5400 ? $"{seconds / 60:N0} min" : $"{seconds / 3600:N1} h";

    // ------------------------------------------------------------------ Entretien

    private void EnforceCapacity()
    {
        int over = _souvenirs.Count - _settings.Capacity;
        if (over <= 0)
        {
            return;
        }

        foreach (var s in _souvenirs.Where(s => !s.Pinned).OrderBy(s => s.Encounters).ThenBy(s => s.LastSeenUtc).Take(over).ToList())
        {
            _souvenirs.Remove(s);
        }
    }

    private void Prune()
    {
        if (_settings.RetentionDays <= 0)
        {
            return;
        }

        int removed;
        lock (_sync)
        {
            var limit = DateTime.UtcNow.AddDays(-_settings.RetentionDays);
            removed = _souvenirs.RemoveAll(s => !s.Pinned && s.LastSeenUtc < limit && s.Ganglion != "vaccins");
        }

        if (removed > 0)
        {
            Recompile();
            _dirty = true;
            Journal("Mémoire", $"{removed} menace(s) jamais revue(s) depuis {_settings.RetentionDays} jours oublié(s).");
        }
    }
}
