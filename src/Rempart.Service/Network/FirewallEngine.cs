using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Core;
using Rempart.Service.Native;

namespace Rempart.Service.Network;

/// <summary>
/// Pare-feu Rempart : applique la configuration choisie par l'utilisateur (modes, règles, droits par programme, protections,
/// listes, sites), tient le journal des refus, pose les questions du mode « Demander ».
/// Il s'ajoute au pare-feu de Windows : il peut fermer, jamais ouvrir ce que Windows ferme.
/// </summary>
public sealed class FirewallEngine : IDisposable
{
    private sealed class KnownProgram
    {
        public string Path { get; set; } = "";
        public TrustLevel Trust { get; set; }
        public string? Signer { get; set; }
        public DateTime FirstUtc { get; set; } = DateTime.UtcNow;
    }

    private readonly ProtectionEngine _engine;
    private readonly ILogger _log;
    private readonly WfpSession _wfp = new();
    private readonly NetworkMonitor _monitor;
    private readonly object _lock = new();
    private readonly ConcurrentDictionary<string, KnownProgram> _known = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, NetPrompt> _prompts = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTime> _muted = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTime> _noticed = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, (FileStamp Stamp, string Hash)> _hashes = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, long> _hits = new();
    private readonly LinkedList<BlockedConnection> _journal = new();
    private Channel<(WfpDrop Drop, PlannedFilter? Filter)>? _drops;
    private readonly ScanDetector _scans = new();
    private volatile HashSet<IPAddress> _exempt = new();
    private const string RiposteNote = "Riposte automatique : balayage de ports";
    private int _scannersBlocked, _sabotagesRemoved, _foreignDrops;
    private string _guardText = "";
    private string _journalText = "";
    private bool _auditOn;
    private DateTime _securityLogUtc;
    private FirewallConfig _config;
    private string? _configText;
    private volatile List<PlannedFilter> _plan = new();
    private HashSet<string> _autoAllowed = new(StringComparer.OrdinalIgnoreCase);
    private HashSet<string> _overQuota = new(StringComparer.OrdinalIgnoreCase);
    private HashSet<string> _replaced = new(StringComparer.OrdinalIgnoreCase);
    private Timer? _timer;
    private int _ticking;
    private int _ticks;
    private int _rebuildWanted;
    private bool _knownDirty;
    private bool _journalDirty;
    private bool _running;
    private string _signature = "";
    private string? _error;
    private int _blockedToday;
    private string _blockedDay = "";

    public FirewallEngine(ProtectionEngine engine, ILogger log)
    {
        _engine = engine;
        _log = log;
        _monitor = new NetworkMonitor(log, pid => engine.Processes.GetRecent(pid));
        _monitor.NewFlow += OnNewFlow;
        _wfp.Dropped += (drop, filter) => _drops?.Writer.TryWrite((drop, filter));
        _wfp.ForeignDrop += drop => _drops?.Writer.TryWrite((drop, null));
        _scans.Exempt = ip => _exempt.Contains(ip);
        _config = LoadConfig();
    }

    private static string ConfigFile => Path.Combine(RempartPaths.DataRoot, "firewall.json");
    private static string KnownFile => Path.Combine(RempartPaths.DataRoot, "firewall-known.json");
    private static string JournalFile => Path.Combine(RempartPaths.DataRoot, "firewall-journal.json");
    private static string AuditFile => Path.Combine(RempartPaths.DataRoot, "firewall-audit.json");

    private sealed class AuditBackup
    {
        public uint PacketDrop { get; set; }
        public uint Connection { get; set; }
    }

    /// <summary>Échange réseau jamais vu (connexion très brève et UDP compris).</summary>
    internal event Action<NetFlow>? NewFlow;

    internal NetworkMonitor Monitor => _monitor;

    /// <summary>Filtres de Rempart posés hors de cette page (adresses dangereuses, programmes coupés) : leurs refus sont notés et annoncés.</summary>
    internal Func<ulong, PlannedFilter?>? Companion { set => _wfp.Companion = value; }

    public FirewallConfig Config => _config;

    // ------------------------------------------------------------------ Démarrage

    private FirewallConfig LoadConfig()
    {
        try
        {
            if (File.Exists(ConfigFile))
            {
                _configText = File.ReadAllText(ConfigFile);
                var config = JsonSerializer.Deserialize<FirewallConfig>(_configText, IpcProtocol.Json);
                if (config is not null)
                {
                    config.Validate();
                    return config;
                }
            }
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Configuration du pare-feu illisible : réglages d'origine");
        }

        return FirewallConfig.CreateDefault();
    }

    public void Start()
    {
        lock (_lock)
        {
            if (_running)
            {
                return;
            }

            _running = true;
            foreach (var k in JsonFileStore.Load<List<KnownProgram>>(KnownFile))
            {
                _known.TryAdd(k.Path, k);
            }

            if (_journal.Count == 0)
            {
                foreach (var b in JsonFileStore.Load<List<BlockedConnection>>(JournalFile))
                {
                    _journal.AddLast(b);
                }
            }

            _drops = Channel.CreateBounded<(WfpDrop, PlannedFilter?)>(new BoundedChannelOptions(4096) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });
            var reader = _drops.Reader;
            _ = Task.Run(() => ConsumeDrops(reader));
            _monitor.Start(_engine.Elevated);
            if (_wfp.Open())
            {
                _ = Task.Run(() =>
                {
                    RefreshExempt();
                    LearnRunning();
                    Rebuild();
                    SyncAudit();
                    ApplySites();
                    Guard();
                });
            }

            _timer = new Timer(_ => Tick(), null, 1000, 1000);
        }
    }

    public void Stop()
    {
        lock (_lock)
        {
            if (!_running)
            {
                return;
            }

            _running = false;
            _timer?.Dispose();
            _timer = null;
            _drops?.Writer.TryComplete();
            RestoreAudit();
            _wfp.Dispose();
            _monitor.Dispose();
            SaveSideFiles();
        }
    }

    public void Dispose() => Stop();

    /// <summary>Programmes déjà en cours : leur confiance est établie AVANT de fermer quoi que ce soit (aucune coupure surprise).</summary>
    private void LearnRunning()
    {
        foreach (var rec in _engine.Processes.All.ToList())
        {
            if (ProcessTracker.HasVerifiablePath(rec))
            {
                Learn(rec.ImagePath);
            }
        }

        foreach (var known in _known.Values.ToList())
        {
            if (known.Path.Contains('\\') && File.Exists(known.Path))
            {
                Learn(known.Path); // remplacé entre-temps ? la signature est revérifiée
            }
        }
    }

    private KnownProgram Learn(string path)
    {
        var trust = path == "System" ? new Rempart.Core.Engine.TrustInfo(TrustLevel.Microsoft, "Microsoft Windows", null) : _engine.Trust.Verify(path);
        var known = _known.GetOrAdd(path, p => new KnownProgram { Path = p });
        if (known.Trust != trust.Level || known.Signer != trust.Signer || known.FirstUtc > DateTime.UtcNow.AddSeconds(-2))
        {
            known.Trust = trust.Level;
            known.Signer = trust.Signer;
            _knownDirty = true;
        }

        return known;
    }

    /// <summary>Nouveau processus : en mode Demander / Strict, un programme signé est autorisé avant sa première connexion.</summary>
    public void OnProcessStarted(ProcessRecord rec)
    {
        if (!_running || !ProcessTracker.HasVerifiablePath(rec) || _known.ContainsKey(rec.ImagePath) && !Closed)
        {
            return;
        }

        bool wildcards = _config.Rules.Any(r => r.Enabled && r.Program.Length > 0 && (Wildcard.HasWildcards(r.Program) || FirewallConfig.IsPublisher(r.Program, out _)));
        if (!Closed && !wildcards || _known.ContainsKey(rec.ImagePath) && (_autoAllowed.Contains(rec.ImagePath) || !Closed))
        {
            return;
        }

        _ = Task.Run(() =>
        {
            bool isNew = !_known.ContainsKey(rec.ImagePath);
            var known = Learn(rec.ImagePath);
            if (Closed && MayAutoAllow(known) && !_autoAllowed.Contains(known.Path) || wildcards && isNew)
            {
                RequestRebuild();
            }
        });
    }

    private bool Closed => _config is { Enabled: true, Mode: FirewallMode.Ask or FirewallMode.Strict };

    private bool MayAutoAllow(KnownProgram known) =>
        known.Path == "System" ? _config.AllowMicrosoft
        : !ProcessTracker.IsAbusable(known.Path) &&
          (known.Trust == TrustLevel.Microsoft && _config.AllowMicrosoft || known.Trust == TrustLevel.Signed && _config.AllowSigned && IsProven(known));

    /// <summary>
    /// Signé par un inconnu, rangé chez l'utilisateur et arrivé il y a moins de cinq jours : sa signature n'ouvre pas Internet toute seule (un
    /// certificat se vole ou s'achète). En mode Demander, la question est posée.
    /// </summary>
    private static bool IsProven(KnownProgram known) =>
        !Rempart.Core.Engine.EstablishedPublishers.IsUnproven(known.Trust, known.Signer, known.Path, habitual: DateTime.UtcNow - known.FirstUtc > TimeSpan.FromDays(5));

    // ------------------------------------------------------------------ Filtres

    private void RequestRebuild() => Interlocked.Exchange(ref _rebuildWanted, 1);

    private void Rebuild()
    {
        lock (_lock)
        {
            if (!_running || !_wfp.IsOpen)
            {
                return;
            }

            try
            {
                var now = DateTime.UtcNow;
                _autoAllowed = Closed
                    ? _known.Values.Where(k => MayAutoAllow(k) && (k.Path == "System" || File.Exists(k.Path))).Select(k => k.Path).Append(_config.AllowMicrosoft ? "System" : "")
                        .Where(p => p.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase)
                    : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                _replaced = _config.Apps.Where(a => a.Policy == AppNetPolicy.Allow && a.Identity.Length > 0 && File.Exists(a.Path) && IdentityOf(a.Path) is { Length: > 0 } identity && identity != a.Identity)
                    .Select(a => a.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
                foreach (string path in _replaced)
                {
                    if (_noticed.TryAdd("replaced|" + path + IdentityOf(path), now))
                    {
                        Publish(Severity.Medium, $"Programme remplacé : {Path.GetFileName(path)}",
                            "Ce programme autorisé n'est plus le même fichier qu'au moment de votre accord : son autorisation réseau ne s'applique plus.", path, ActionTaken.Logged);
                    }
                }

                var plan = FirewallPlanner.Build(_config, new PlanContext
                {
                    NowUtc = now,
                    KnownPrograms = _known.Values.ToDictionary(k => k.Path, k => k.Signer, StringComparer.OrdinalIgnoreCase),
                    AutoAllowed = _autoAllowed,
                    OverQuota = _overQuota,
                    Replaced = _replaced,
                    SelfPath = Environment.ProcessPath
                });
                _wfp.Apply(plan);
                _plan = plan;
                _error = null;
            }
            catch (Exception ex)
            {
                _error = ex.Message;
                _log.LogWarning(ex, "Application du pare-feu impossible");
            }

            _signature = Signature();
        }
    }

    /// <summary>Ce qui change avec le temps : horaires, expirations, quotas.</summary>
    private string Signature()
    {
        var now = DateTime.UtcNow;
        var local = now.ToLocalTime();
        return string.Join('|',
            _config.Rules.Where(r => r.Schedule is not null || r.ExpiresUtc is not null).Select(r => r.IsActive(now) ? "1" : "0")
                .Concat(_config.Apps.Where(a => a.Schedule is not null || a.ExpiresUtc is not null)
                    .Select(a => (a.ExpiresUtc is { } e && e <= now ? "x" : "") + (a.Schedule?.IsActive(local) == false ? "0" : "1")))
                .Concat(_overQuota.Order()));
    }

    private string IdentityOf(string path)
    {
        var trust = _engine.Trust.Verify(path);
        if (trust.Level is TrustLevel.Microsoft or TrustLevel.Signed && trust.Signer is { Length: > 0 })
        {
            return "signature:" + trust.Signer;
        }

        try
        {
            if (FileStamp.TryGet(path, out var stamp) && _hashes.TryGetValue(path, out var cached) && cached.Stamp == stamp)
            {
                return cached.Hash;
            }

            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            string hash = "empreinte:" + Convert.ToHexString(SHA256.HashData(stream));
            _hashes[path] = (stamp, hash);
            return hash;
        }
        catch
        {
            return "";
        }
    }

    private void Tick()
    {
        if (!_running || Interlocked.Exchange(ref _ticking, 1) == 1)
        {
            return;
        }

        try
        {
            _ticks++;
            bool rebuild = Interlocked.Exchange(ref _rebuildWanted, 0) == 1;
            if (_ticks % 5 == 0)
            {
                if (_config.ModeUntilUtc is { } until && until <= DateTime.UtcNow)
                {
                    var next = _config.Clone();
                    next.Mode = next.ModeAfter;
                    next.ModeUntilUtc = null;
                    Store(next);
                    Publish(Severity.Low, $"Pare-feu : retour au mode {Label(next.Mode)}", "La durée choisie est écoulée.", null, ActionTaken.None);
                    rebuild = true;
                }

                _overQuota = _config.Apps.Where(a => a.DailyQuotaMB > 0 && _monitor.TodayOf(a.Path) >= a.DailyQuotaMB * 1024L * 1024L)
                    .Select(a => a.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
                rebuild |= Signature() != _signature;
            }

            if (rebuild)
            {
                Rebuild();
            }

            if (_ticks % 30 == 0)
            {
                if (_config.Enabled && !_wfp.IsOpen && _engine.Elevated && _wfp.Open())
                {
                    Rebuild();
                }

                ApplySites();
                SyncAudit();
            }

            if (_ticks % 10 == 5 && _auditOn)
            {
                ReadSecurityLog();
            }

            if (_ticks % 30 == 15)
            {
                Guard();
                RefreshExempt();
                DropExpiredRipostes();
            }

            if (_ticks % 60 == 0)
            {
                SaveSideFiles();
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Entretien du pare-feu");
        }
        finally
        {
            Interlocked.Exchange(ref _ticking, 0);
        }
    }

    private void ApplySites()
    {
        if (!_engine.RunningAsService)
        {
            return; // mode développement : le fichier hosts n'est jamais touché
        }

        try
        {
            if (HostsFile.Apply(_config.Enabled ? _config.BlockedSites : new List<string>()))
            {
                _log.LogInformation("Sites bloqués appliqués : {Count}", _config.BlockedSites.Count);
            }
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Sites bloqués non appliqués");
        }
    }

    // ------------------------------------------------------------------ Configuration

    public FirewallConfig SetConfig(FirewallConfig next)
    {
        next.Validate();
        lock (_lock)
        {
            if (next.Revision != _config.Revision)
            {
                throw new InvalidOperationException("Le pare-feu a été modifié entre-temps : la page vient d'être rechargée, refaites votre changement.");
            }

            foreach (var app in next.Apps.Where(a => a is { Policy: AppNetPolicy.Allow, Identity.Length: 0 } && File.Exists(a.Path)))
            {
                app.Identity = IdentityOf(app.Path);
            }

            if (next.Mode != _config.Mode || next.Enabled != _config.Enabled)
            {
                Publish(next.Enabled ? Severity.Low : Severity.Medium, next.Enabled ? $"Pare-feu : mode {Label(next.Mode)}" : "Pare-feu désactivé", null, null, ActionTaken.None);
            }

            Store(next);
        }

        if (Closed)
        {
            LearnRunning();
        }

        Rebuild();
        SyncAudit();
        ApplySites();
        ClearAnswered();
        if (_error is not null)
        {
            throw new InvalidOperationException(_error);
        }

        return _config;
    }

    private void Store(FirewallConfig next)
    {
        next.Revision = _config.Revision + 1;
        _config = next;
        try
        {
            JsonFileStore.Save(ConfigFile, next);
            _configText = File.ReadAllText(ConfigFile);
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Configuration du pare-feu non enregistrée");
        }
    }

    /// <summary>Remet le fichier en place si un autre programme l'a modifié. Vrai s'il a fallu le faire.</summary>
    internal bool RestoreFile()
    {
        lock (_lock)
        {
            if (_configText is null || File.Exists(ConfigFile) && File.ReadAllText(ConfigFile) == _configText)
            {
                return false;
            }

            JsonFileStore.Save(ConfigFile, _config);
            _configText = File.ReadAllText(ConfigFile);
            return true;
        }
    }

    public FirewallConfig SetApp(AppNetRule rule)
    {
        var next = _config.Clone();
        next.Apps.RemoveAll(a => a.Path.Equals(rule.Path, StringComparison.OrdinalIgnoreCase));
        if (rule.Policy != AppNetPolicy.Default || rule.DailyQuotaMB > 0 || rule.Schedule is not null)
        {
            rule.Identity = "";
            next.Apps.Add(rule);
        }

        return SetConfig(next);
    }

    public FirewallConfig SetMode(FirewallMode mode, int minutes)
    {
        var next = _config.Clone();
        next.ModeAfter = minutes > 0 ? next.ModeUntilUtc is null ? next.Mode : next.ModeAfter : mode;
        next.ModeUntilUtc = minutes > 0 ? DateTime.UtcNow.AddMinutes(minutes) : null;
        next.Mode = mode;
        next.Enabled = true;
        return SetConfig(next);
    }

    public FirewallConfig Answer(FirewallAnswerRequest request)
    {
        var prompt = _prompts.Values.FirstOrDefault(p => p.Id == request.Id) ?? throw new InvalidOperationException("Cette demande n'existe plus.");
        if (request.Policy == AppNetPolicy.Default)
        {
            _muted[prompt.Path + prompt.Direction] = DateTime.UtcNow.AddMinutes(10); // « Plus tard »
            _muted.ForgetOld(TimeSpan.Zero, above: 100);
            RemovePrompt(prompt);
            return _config;
        }

        var next = _config.Clone();
        DateTime? expires = request.Minutes > 0 ? DateTime.UtcNow.AddMinutes(request.Minutes) : null;
        if (request.RemoteOnly)
        {
            next.Rules.Insert(0, new NetRule
            {
                Name = $"{prompt.Name} → {prompt.Remote}", Program = prompt.Path, Remote = prompt.Remote, Direction = prompt.Direction, ExpiresUtc = expires,
                Action = request.Policy == AppNetPolicy.Block ? NetAction.Block : NetAction.Allow, Note = "Réponse à une demande"
            });
        }
        else
        {
            next.Apps.RemoveAll(a => a.Path.Equals(prompt.Path, StringComparison.OrdinalIgnoreCase));
            next.Apps.Add(new AppNetRule { Path = prompt.Path, Policy = request.Policy, ExpiresUtc = expires, Source = "question" });
        }

        RemovePrompt(prompt);
        return SetConfig(next);
    }

    private void RemovePrompt(NetPrompt prompt)
    {
        foreach (var (key, value) in _prompts)
        {
            if (value.Id == prompt.Id)
            {
                _prompts.TryRemove(key, out _);
            }
        }
    }

    private void ClearAnswered()
    {
        foreach (var (key, prompt) in _prompts)
        {
            if (!Closed || _autoAllowed.Contains(prompt.Path) ||
                _config.Apps.Any(a => a.Path.Equals(prompt.Path, StringComparison.OrdinalIgnoreCase)) && !_replaced.Contains(prompt.Path))
            {
                _prompts.TryRemove(key, out _);
            }
        }
    }

    // ------------------------------------------------------------------ Refus

    private async Task ConsumeDrops(ChannelReader<(WfpDrop Drop, PlannedFilter? Filter)> reader)
    {
        await foreach (var (drop, filter) in reader.ReadAllAsync().ConfigureAwait(false))
        {
            try
            {
                if (drop.Incoming)
                {
                    OnInbound(drop);
                }

                if (filter is null)
                {
                    Interlocked.Increment(ref _foreignDrops);
                }
                else
                {
                    OnDrop(drop, filter);
                }
            }
            catch (Exception ex)
            {
                _log.LogDebug(ex, "Refus non traité");
            }
        }
    }

    private void OnDrop(WfpDrop drop, PlannedFilter filter)
    {
        string path = drop.AppPath.Length == 0 ? "System" : drop.AppPath;
        if (filter.RuleId.Length > 0)
        {
            _hits.AddOrUpdate(filter.RuleId, 1, (_, n) => n + 1);
        }

        string today = DateTime.Now.ToString("yyyy-MM-dd");
        if (today != _blockedDay)
        {
            _blockedDay = today;
            _blockedToday = 0;
        }

        _blockedToday++;
        bool question = filter.Source == FilterSource.Default && _config.Mode == FirewallMode.Ask;
        KnownProgram? known = null;
        if (path.Contains('\\') || path == "System")
        {
            known = !question && _known.TryGetValue(path, out var k) ? k : Learn(path);
        }

        if (question && known is not null && MayAutoAllow(known))
        {
            RequestRebuild(); // signé, mais lancé avant que Rempart ne l'ait vérifié : il passera au prochain essai
            return;
        }

        if (filter.Log)
        {
            Journal(drop, filter, path, known);
        }

        if (question && known is not null)
        {
            Ask(drop, known);
        }
    }

    private void Journal(WfpDrop drop, PlannedFilter filter, string path, KnownProgram? known)
    {
        var now = DateTime.UtcNow;
        var entry = new BlockedConnection
        {
            TimestampUtc = now, Path = path, Name = Path.GetFileName(path), Direction = drop.Incoming ? NetDirection.In : NetDirection.Out,
            Protocol = ProtocolName(drop.Protocol), LocalAddress = drop.Local.ToString(), LocalPort = drop.LocalPort,
            RemoteAddress = drop.Remote.ToString(), RemotePort = drop.RemotePort, Reason = filter.Reason, RuleId = filter.RuleId
        };
        bool repeated;
        lock (_journal)
        {
            var node = _journal.First;
            BlockedConnection? same = null;
            for (int i = 0; node is not null && i < 60; i++, node = node.Next)
            {
                var b = node.Value;
                if (b.Path == entry.Path && b.RemoteAddress == entry.RemoteAddress && b.RemotePort == entry.RemotePort && b.Direction == entry.Direction &&
                    b.Reason == entry.Reason && now - b.TimestampUtc < TimeSpan.FromMinutes(10))
                {
                    same = b;
                    _journal.Remove(node);
                    break;
                }
            }

            if (same is not null)
            {
                same.Count++;
                same.TimestampUtc = now;
                same.LocalPort = entry.LocalPort;
                entry = same;
            }

            _journal.AddFirst(entry);
            while (_journal.Count > 3000)
            {
                _journal.RemoveLast();
            }

            repeated = same is not null;
            _journalDirty = true;
        }

        if (repeated)
        {
            return;
        }

        string key = path + "|" + filter.Reason;
        if (_noticed.TryGetValue(key, out var last) && now - last < TimeSpan.FromHours(1))
        {
            return;
        }

        _noticed[key] = now;
        bool tool = filter.Source == FilterSource.Protection;
        bool threat = ThreatNotice.IsThreat(filter);
        Publish(threat ? Severity.High : tool ? Severity.Medium : Severity.Low,
            $"Connexion refusée : {entry.Name} {(drop.Incoming ? "←" : "→")} {entry.RemoteAddress}:{entry.RemotePort}",
            $"{entry.Protocol} — {filter.Reason}.", path, ActionTaken.NetworkBlocked);
        if (threat && _config.NotifyThreats)
        {
            var trust = known?.Trust ?? TrustLevel.Unknown;
            if (ThreatNotice.For(filter, drop.Incoming, path, entry.RemoteAddress, drop.Incoming ? 0 : entry.RemotePort, trust) is { } notice)
            {
                Warn(notice, key, ThreatNotice.Quiet(trust));
            }

            return;
        }

        if (_config.NotifyBlocked || tool && known is { } k && ProcessTracker.IsAbusable(k.Path))
        {
            _engine.SendFirewallNotice(new FirewallNotice
            {
                Title = "Connexion refusée", Text = $"{entry.Name} {(drop.Incoming ? "a reçu une connexion de" : "voulait joindre")} {entry.RemoteAddress}:{entry.RemotePort}. {filter.Reason}.",
                Path = path, Blocked = true
            });
        }
    }

    /// <summary>Prévient l'utilisateur d'une menace, une seule fois par sujet pendant <paramref name="quiet"/>.</summary>
    internal void Warn(FirewallNotice notice, string subject, TimeSpan quiet)
    {
        string key = "menace|" + subject;
        var now = DateTime.UtcNow;
        if (!_config.NotifyThreats || _noticed.TryGetValue(key, out var last) && now - last < quiet)
        {
            return;
        }

        _noticed[key] = now;
        _engine.SendFirewallNotice(notice);
    }

    private void Ask(WfpDrop drop, KnownProgram known)
    {
        var direction = drop.Incoming ? NetDirection.In : NetDirection.Out;
        string key = known.Path + direction;
        if (_muted.TryGetValue(key, out var until) && until > DateTime.UtcNow)
        {
            return;
        }

        if (_prompts.TryGetValue(key, out var existing))
        {
            existing.Attempts++;
            return;
        }

        if (_prompts.Count >= 50 || _config.Apps.Any(a => a.Path.Equals(known.Path, StringComparison.OrdinalIgnoreCase)) && !_replaced.Contains(known.Path))
        {
            return;
        }

        var prompt = new NetPrompt
        {
            Path = known.Path, Name = Path.GetFileName(known.Path), Direction = direction, Protocol = ProtocolName(drop.Protocol), Remote = drop.Remote.ToString(),
            Port = drop.Incoming ? drop.LocalPort : drop.RemotePort, Trust = known.Trust, Signer = known.Signer
        };
        if (_prompts.TryAdd(key, prompt))
        {
            _engine.SendFirewallPrompt(prompt);
        }
    }

    internal static string ProtocolName(byte protocol) => protocol switch
    {
        1 => "ICMP",
        6 => "TCP",
        17 => "UDP",
        58 => "ICMPv6",
        _ => "IP " + protocol
    };

    internal static string Label(FirewallMode mode) => mode switch
    {
        FirewallMode.Ask => "Demander",
        FirewallMode.Strict => "Strict",
        FirewallMode.LanOnly => "Réseau local",
        FirewallMode.Offline => "Hors ligne",
        _ => "Normal"
    };

    private void Publish(Severity severity, string title, string? detail, string? path, ActionTaken action) =>
        _engine.Activity.Publish(new ActivityEvent
        {
            Kind = ActivityKind.Network, Severity = severity, Title = title, Detail = detail, Path = path, ProcessName = path is null ? null : Path.GetFileName(path),
            ShieldId = ShieldIds.Network, Action = action
        });

    private void OnNewFlow(NetFlow flow)
    {
        NewFlow?.Invoke(flow);
        if (flow.Path.Length == 0 || _known.ContainsKey(flow.Path))
        {
            return;
        }

        _ = Task.Run(() =>
        {
            var known = Learn(flow.Path);
            if (_config.Enabled && _config.NotifyNewApps && known.Trust is not TrustLevel.Microsoft && _noticed.TryAdd("new|" + flow.Path, DateTime.UtcNow))
            {
                _engine.SendFirewallNotice(new FirewallNotice
                {
                    Title = "Nouveau programme sur le réseau",
                    Text = $"{flow.Name}{(known.Signer is { } s ? $" ({s})" : " (non signé)")} communique avec {flow.Remote} pour la première fois.",
                    Path = flow.Path
                });
            }
        });
    }

    // ------------------------------------------------------------------ Journal complet (audit de Windows)

    /// <summary>Windows ne signale les refus que si son audit « Plateforme de filtrage » est actif : on l'active, puis on le rend.</summary>
    private void SyncAudit()
    {
        bool want = _running && _config.Enabled && _config.DetailedJournal && _wfp.IsOpen && _engine.Elevated;
        if (want == _auditOn)
        {
            return;
        }

        try
        {
            if (!want)
            {
                RestoreAudit();
                return;
            }

            if (!File.Exists(AuditFile))
            {
                // Valeur d'origine gardée sur disque : un arrêt brutal ne la fait pas oublier.
                JsonFileStore.Save(AuditFile, new AuditBackup
                {
                    PacketDrop = AuditPolicy.Query(AuditPolicy.PacketDrop) ?? 0, Connection = AuditPolicy.Query(AuditPolicy.Connection) ?? 0
                });
            }

            var backup = JsonFileStore.Load<AuditBackup>(AuditFile);
            bool ok = AuditPolicy.Set(AuditPolicy.PacketDrop, backup.PacketDrop | AuditPolicy.Failure);
            ok &= AuditPolicy.Set(AuditPolicy.Connection, backup.Connection | AuditPolicy.Failure);
            _auditOn = ok;
            _journalText = ok ? "Journal complet : Windows signale chaque connexion refusée." : "Windows a refusé d'activer son audit : le journal des refus peut rester vide.";
        }
        catch (Exception ex)
        {
            _journalText = "Audit de Windows indisponible : " + ex.Message;
            _log.LogDebug(ex, "Audit du pare-feu");
        }
    }

    /// <summary>
    /// Secours du journal : si les événements du moteur se taisent depuis une minute, les refus sont relus dans le journal de
    /// sécurité de Windows (même audit), en ne gardant que ceux de nos filtres.
    /// </summary>
    private void ReadSecurityLog()
    {
        var now = DateTime.UtcNow;
        var since = _securityLogUtc == default ? now.AddSeconds(-15) : _securityLogUtc;
        _securityLogUtc = now;
        if (now - _wfp.LastEngineDropUtc < TimeSpan.FromMinutes(1))
        {
            return; // les événements du moteur arrivent : rien à rattraper
        }

        foreach (var d in SecurityLogDrops.Read(since, 500).Where(d => d.Utc >= since).OrderBy(d => d.Utc))
        {
            if (_wfp.FindFilter(d.FilterId) is not { } filter || !IPAddress.TryParse(d.Remote, out var remote))
            {
                continue;
            }

            _drops?.Writer.TryWrite((new WfpDrop(d.FilterId, !d.Outgoing, (byte)d.Protocol, IPAddress.None, 0, remote, d.RemotePort, d.App), filter));
        }
    }

    private void RestoreAudit()
    {
        try
        {
            if (_engine.Elevated && File.Exists(AuditFile))
            {
                var backup = JsonFileStore.Load<AuditBackup>(AuditFile);
                AuditPolicy.Set(AuditPolicy.PacketDrop, backup.PacketDrop);
                AuditPolicy.Set(AuditPolicy.Connection, backup.Connection);
                File.Delete(AuditFile);
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Audit du pare-feu non rendu");
        }

        _auditOn = false;
        _journalText = _config.DetailedJournal ? "" : "Journal simplifié : seuls les refus que Windows signale de lui-même apparaissent.";
    }

    // ------------------------------------------------------------------ Gardien et riposte

    /// <summary>Retire les filtres posés par un tiers pour couper Rempart ou l'antivirus d'Internet.</summary>
    private void Guard()
    {
        if (!_config.Enabled || !_config.GuardSecurity || !_wfp.IsOpen)
        {
            return;
        }

        foreach (var f in _wfp.ForeignBlocks(SecurityTraffic.IsProtected))
        {
            uint err = _wfp.DeleteForeign(f.Id);
            string name = Path.GetFileName(f.Path);
            if (err == 0)
            {
                Interlocked.Increment(ref _sabotagesRemoved);
                _guardText = $"{DateTime.Now:dd/MM HH:mm} : filtre de sabotage retiré ({name})";
            }

            if (_noticed.TryAdd($"sabotage|{f.Id}", DateTime.UtcNow))
            {
                string label = f.Name.Length > 0 ? $"« {f.Name} »" : $"n° {f.Id}";
                Publish(Severity.High, $"Sabotage du réseau {(err == 0 ? "déjoué" : "détecté")} : {name}",
                    err == 0
                        ? $"Un programme avait posé un filtre Windows {label} pour couper {name} d'Internet (plus de mises à jour, plus d'alertes). Filtre retiré."
                        : $"Un programme a posé un filtre Windows {label} qui coupe {name} d'Internet. Retrait impossible ({WfpNative.Describe(err)}) : il tombera quand ce programme s'arrêtera.",
                    f.Path, err == 0 ? ActionTaken.Blocked : ActionTaken.Logged);
            }
        }
    }

    /// <summary>Box et serveurs de noms : jamais visés par la riposte (une erreur couperait tout le réseau).</summary>
    private void RefreshExempt()
    {
        try
        {
            var set = new HashSet<IPAddress>();
            foreach (var nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                var props = nic.GetIPProperties();
                foreach (var g in props.GatewayAddresses)
                {
                    set.Add(g.Address);
                }

                foreach (var d in props.DnsAddresses)
                {
                    set.Add(d);
                }

                foreach (var d in props.DhcpServerAddresses)
                {
                    set.Add(d);
                }
            }

            _exempt = set;
        }
        catch
        {
            // pas d'interface lisible : on garde la liste précédente
        }
    }

    /// <summary>Paquet entrant refusé (par Rempart ou par Windows) : une adresse qui essaie beaucoup de ports est bloquée une heure.</summary>
    private void OnInbound(WfpDrop drop)
    {
        if (!_config.Enabled || !_config.AutoBlockScanners || !_scans.Note(drop.Remote, drop.LocalPort, DateTime.UtcNow, out int distinct))
        {
            return;
        }

        string ip = drop.Remote.ToString();
        lock (_lock)
        {
            var next = _config.Clone();
            next.Rules.RemoveAll(r => r.Note == RiposteNote && r.Remote == ip);
            next.Rules.Insert(0, new NetRule
            {
                Name = $"Riposte : {ip}", Remote = ip, Direction = NetDirection.Both, Action = NetAction.Block,
                ExpiresUtc = DateTime.UtcNow.AddHours(1), Note = RiposteNote
            });
            Store(next);
        }

        Interlocked.Increment(ref _scannersBlocked);
        Publish(Severity.High, $"Balayage de ports bloqué : {ip}",
            $"{ip} a frappé à {distinct} ports différents de ce PC en moins d'une minute : c'est le début habituel d'une intrusion. Adresse bloquée pendant une heure.",
            null, ActionTaken.NetworkBlocked);
        Warn(ThreatNotice.Scan(ip, distinct), "balayage", TimeSpan.FromHours(1));
        RequestRebuild();
    }

    private void DropExpiredRipostes()
    {
        var now = DateTime.UtcNow;
        if (!_config.Rules.Any(r => r.Note == RiposteNote && r.ExpiresUtc is { } e && e <= now))
        {
            return;
        }

        lock (_lock)
        {
            var next = _config.Clone();
            next.Rules.RemoveAll(r => r.Note == RiposteNote && r.ExpiresUtc is { } e && e <= now);
            Store(next);
        }

        RequestRebuild();
    }

    // ------------------------------------------------------------------ Lecture

    public FirewallState GetState()
    {
        var connections = Connections();
        var apps = _monitor.Apps().ToDictionary(a => a.Path, StringComparer.OrdinalIgnoreCase);
        AppTraffic Get(string path)
        {
            if (!apps.TryGetValue(path, out var app))
            {
                apps[path] = app = new AppTraffic { Path = path };
            }

            return app;
        }

        foreach (var group in connections.Where(c => c.Path.Length > 0).GroupBy(c => c.Path, StringComparer.OrdinalIgnoreCase))
        {
            var app = Get(group.Key);
            app.Connections = group.Count(c => !c.Listening);
            app.Processes = group.Select(c => c.Pid).Distinct().Count();
        }

        foreach (var rule in _config.Apps)
        {
            var app = Get(rule.Path);
            app.Policy = rule.ExpiresUtc is { } e && e <= DateTime.UtcNow ? AppNetPolicy.Default : rule.Policy;
            app.QuotaReached = _overQuota.Contains(rule.Path);
        }

        foreach (var app in apps.Values)
        {
            app.Name = Path.GetFileName(app.Path);
            app.AutoAllowed = _autoAllowed.Contains(app.Path);
            if (_known.TryGetValue(app.Path, out var k))
            {
                (app.Trust, app.Signer) = (k.Trust, k.Signer);
            }
        }

        var history = _monitor.History();
        var last = history.Count > 0 ? history[^1] : new NetSample();
        return new FirewallState
        {
            Available = _wfp.IsOpen,
            StatusText = !_running ? "Bouclier réseau désactivé" : !_wfp.IsOpen ? _wfp.Status : !_config.Enabled ? "Pare-feu désactivé" : _error is not null ? "Erreur" : $"Actif — mode {Label(_config.Mode)}",
            Error = _error,
            Revision = _config.Revision,
            FilterCount = _wfp.FilterCount,
            SentPerSecond = last.Sent,
            ReceivedPerSecond = last.Received,
            TodaySent = apps.Values.Sum(a => a.TodaySent),
            TodayReceived = apps.Values.Sum(a => a.TodayReceived),
            Connections = connections.Count(c => !c.Listening),
            BlockedToday = _blockedDay == DateTime.Now.ToString("yyyy-MM-dd") ? _blockedToday : 0,
            History = history,
            Apps = apps.Values.OrderByDescending(a => a.SentPerSecond + a.ReceivedPerSecond).ThenByDescending(a => a.TodaySent + a.TodayReceived).ToList(),
            Prompts = _prompts.Values.OrderBy(p => p.FirstUtc).ToList(),
            Hits = new Dictionary<string, long>(_hits),
            GuardText = !_config.GuardSecurity ? "Protection anti-sabotage désactivée" : _guardText.Length > 0 ? _guardText : "Aucun sabotage du réseau de Rempart ou de l'antivirus",
            ScannersBlocked = _scannersBlocked,
            SabotagesRemoved = _sabotagesRemoved,
            JournalText = _journalText
        };
    }

    public List<BlockedConnection> GetJournal(int count)
    {
        lock (_journal)
        {
            return _journal.Take(Math.Clamp(count, 1, 3000)).ToList();
        }
    }

    public void ClearJournal()
    {
        lock (_journal)
        {
            _journal.Clear();
            _journalDirty = true;
        }

        _hits.Clear();
    }

    public List<UsageEntry> GetUsage() => _monitor.Usage();

    /// <summary>Connexions TCP, échanges UDP et ports ouverts, avec le trafic de chacun.</summary>
    public List<NetConnection> Connections()
    {
        var flows = new Dictionary<(int, bool, string, int, string, int), NetFlow>();
        foreach (var f in _monitor.Flows)
        {
            flows[(f.Pid, f.Udp, f.Local.ToString(), f.LocalPort, f.Remote.ToString(), f.RemotePort)] = f;
        }

        var list = new List<NetConnection>();
        var seen = new HashSet<(int, bool, string, int, string, int)>();
        foreach (var t in TcpTable.GetConnections())
        {
            if (t.State is 1 or 12 || t.Pid == 0 && t.State == 11)
            {
                continue;
            }

            var local = Unmap(t.LocalAddress);
            var remote = Unmap(t.RemoteAddress);
            bool listening = t.State == 2;
            var key = (t.Pid, false, local.ToString(), t.LocalPort, remote.ToString(), t.RemotePort);
            flows.TryGetValue(key, out var flow);
            seen.Add(key);
            list.Add(Make(t.Pid, t.IsV6 ? "TCP6" : "TCP", local, t.LocalPort, listening ? null : remote, t.RemotePort, t.StateName, listening, flow));
        }

        foreach (var (key, f) in flows)
        {
            if (seen.Contains(key) || !f.Udp && f.ClosedUtc is null && DateTime.UtcNow - f.LastUtc > TimeSpan.FromSeconds(30))
            {
                continue;
            }

            bool v6 = f.Remote.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
            list.Add(Make(f.Pid, (f.Udp ? "UDP" : "TCP") + (v6 ? "6" : ""), f.Local, f.LocalPort, f.Remote, f.RemotePort,
                f.Udp ? "Active" : f.ClosedUtc is null ? "Brève" : "Terminée", false, f));
        }

        foreach (var u in TcpTable.GetUdpEndpoints())
        {
            list.Add(Make(u.Pid, u.IsV6 ? "UDP6" : "UDP", Unmap(u.LocalAddress), u.LocalPort, null, 0, "Écoute", true, null));
        }

        return list.OrderBy(c => c.Listening).ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static IPAddress Unmap(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    private NetConnection Make(int pid, string protocol, IPAddress local, int localPort, IPAddress? remote, int remotePort, string state, bool listening, NetFlow? flow)
    {
        var rec = _engine.Processes.GetRecent(pid);
        string path = flow is { Path.Length: > 0 } ? flow.Path : pid == 4 ? "System" : rec?.ImagePath ?? "";
        _known.TryGetValue(path, out var known);
        return new NetConnection
        {
            Pid = pid, Path = path, Name = path.Length > 0 ? Path.GetFileName(path) : $"PID {pid}", Protocol = protocol,
            LocalAddress = local.ToString(), LocalPort = localPort, RemoteAddress = remote?.ToString() ?? "", RemotePort = remote is null ? 0 : remotePort,
            State = state, Listening = listening, Incoming = flow?.Incoming == true,
            Sent = flow is null ? 0 : Interlocked.Read(ref flow.Sent), Received = flow is null ? 0 : Interlocked.Read(ref flow.Received),
            Trust = known?.Trust ?? rec?.Trust?.Level ?? TrustLevel.Unknown, Signer = known?.Signer ?? rec?.Trust?.Signer,
            Zone = remote is null ? "" : IPAddress.IsLoopback(remote) || remote.Equals(local) ? "Ce PC" : NetAddresses.Lan.Contains(remote) ? "Réseau local" : "Internet"
        };
    }

    public bool CloseConnection(FirewallCloseRequest request) =>
        IPAddress.TryParse(request.LocalAddress, out var local) && IPAddress.TryParse(request.RemoteAddress, out var remote) &&
        TcpTable.Close(local, request.LocalPort, remote, request.RemotePort);

    /// <summary>« Que se passerait-il si… » : décision du pare-feu pour une connexion imaginaire.</summary>
    public string Test(string program, string remote, int port, NetProtocol protocol, bool outgoing)
    {
        if (!IPAddress.TryParse(remote.Trim(), out var ip))
        {
            throw new ArgumentException("Indique une adresse IP (par exemple 1.1.1.1).");
        }

        byte number = protocol switch { NetProtocol.Udp => 17, NetProtocol.Icmp => (byte)(ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 1 : 58), _ => 6 };
        var packet = new PacketProbe(outgoing, program.Trim().Trim('"'), number, ip.ToString(), outgoing ? 50000 : port, outgoing ? port : 50000);
        var filter = FirewallPlanner.Evaluate(_plan, packet);
        return filter is null ? "Autorisé : aucune règle ne s'y oppose." : filter.Action == NetAction.Block ? "Refusé : " + filter.Reason + "." : "Autorisé : " + filter.Reason + ".";
    }

    private void SaveSideFiles()
    {
        try
        {
            if (_knownDirty)
            {
                _knownDirty = false;
                JsonFileStore.Save(KnownFile, _known.Values.Where(k => k.Path.Contains('\\')).OrderByDescending(k => k.FirstUtc).Take(4000).ToList());
            }

            if (_journalDirty)
            {
                _journalDirty = false;
                JsonFileStore.Save(JournalFile, GetJournal(1000));
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Fichiers du pare-feu non enregistrés");
        }
    }
}
