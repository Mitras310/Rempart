using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading.Channels;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Extensions.Logging;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Investigation;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Core;
using Rempart.Service.Etw;

namespace Rempart.Service.Network;

/// <summary>Ce que le gardien retient d'un processus : ignoré (logiciel de confiance), ou suivi avec son dossier réseau.</summary>
internal sealed class NetworkWatch
{
    public volatile bool Ignored;

    /// <summary>Interpréteur sans script suspect pour l'instant : à revoir après cette date (il a pu en ouvrir un).</summary>
    public DateTime RetryUtc = DateTime.MaxValue;

    public string Program = "";
    public readonly NetworkDossier Dossier = new();

    /// <summary>Destinations du processus, pour ses habitudes ; oubliées avec lui.</summary>
    public readonly HashSet<string> Places = new(StringComparer.Ordinal);
    public DateTime LearnedUtc = DateTime.UtcNow;
    public Ruling Highest = Ruling.None;
}

/// <summary>
/// Cerveau 9, « Gardien du réseau » : reçoit de Windows les connexions et les demandes de noms de sites des programmes inconnus,
/// laisse <see cref="NetworkReasoning"/> en tirer des indices, puis rouvre avec eux le dossier d'enquête du programme.
/// <para>
/// Deux modes : OBSERVER (par défaut), il note ce qu'il aurait fait et ne change rien au reste de la protection ; AGIR, ses indices
/// comptent dans l'enquête et dans le fil d'attaque, et le programme peut être mis en pause, réseau coupé.
/// </para>
/// Tout passe par une file unique et bornée : jamais de travail sur le fil des événements de Windows.
/// </summary>
internal sealed class NetworkGuardian : IDisposable
{
    private const string Owner = "guardian";
    private const int QueryCompleted = 3008;
    private const int NameNotFound = 9003;

    internal readonly record struct Signal(ProcessRecord? Process, string? Name, bool NotFound, List<IPAddress>? Addresses,
        IPAddress? Remote, int Port, bool Udp, bool Incoming, DateTime Utc, bool Attempt = false);

    private readonly ProtectionEngine _engine;
    private readonly ILogger _log;
    private readonly Channel<Signal> _queue = Channel.CreateBounded<Signal>(
        new BoundedChannelOptions(4096) { SingleReader = true, FullMode = BoundedChannelFullMode.DropWrite });
    private readonly ConcurrentDictionary<IPAddress, DateTime> _named = new();
    private readonly List<(ProcessRecord Process, NetworkWatch Watch)> _watched = new();

    /// <summary>Programmes déjà notés : relancé dix fois dans la journée, un programme ne compte qu'une fois.</summary>
    private readonly Dictionary<string, DateTime> _noted = new(StringComparer.OrdinalIgnoreCase);
    private volatile bool _running;
    private Timer? _timer;
    private volatile bool _namesSeen;
    private int _watchedCount;
    private DateTime _prunedUtc = DateTime.UtcNow;

    public NetworkGuardian(ProtectionEngine engine, ILogger log)
    {
        _engine = engine;
        _log = log;
        IsMine = address => _engine.Network.Firewall.Monitor.IsMine(address);
        Memory = NetworkMemory.Load(RempartPaths.NetworkMemoryFile, DateTime.UtcNow);
        Task.Run(ConsumeAsync);
    }

    public NetworkMemory Memory { get; }

    private bool Enabled => _engine.Settings.NetworkBrain;

    private bool Acts => _engine.Settings.NetworkBrainActs;

    /// <summary>Null s'il est éteint, ou si le bouclier Réseau l'est : il ne voit alors rien.</summary>
    public GuardianInfo? Info => Enabled && _running
        ? new GuardianInfo
        {
            Acts = Acts, Watched = Volatile.Read(ref _watchedCount), StartedUtc = Memory.StartedUtc, WouldHaveActed = Memory.WouldHaveActed, Acted = Memory.Acted
        }
        : null;

    public void Start(FirewallEngine firewall)
    {
        firewall.NewFlow -= OnFlow;
        firewall.NewFlow += OnFlow;
        firewall.Monitor.NewAttempt -= OnAttempt;
        firewall.Monitor.NewAttempt += OnAttempt;
        _engine.Etw.Subscribe(Owner, EtwHub.DnsClient, ulong.MaxValue, new[] { QueryCompleted }, OnQuery, TraceEventLevel.Informational);
        _running = true;
        LoadServers();
        _timer ??= new Timer(_ => _queue.Writer.TryWrite(default), null, 5000, 5000);
    }

    public void Stop(FirewallEngine firewall)
    {
        _running = false;
        firewall.NewFlow -= OnFlow;
        firewall.Monitor.NewAttempt -= OnAttempt;
        _engine.Etw.Unsubscribe(Owner);
        _timer?.Dispose();
        _timer = null;
        _namesSeen = false;
    }

    public void Dispose()
    {
        _timer?.Dispose();
        _queue.Writer.TryComplete();
    }

    // ------------------------------------------------------------------ Événements de Windows (fils à ne pas retenir)

    private static bool Skip(ProcessRecord process, DateTime utc) => process.Network is { Ignored: true } w && utc < w.RetryUtc;

    private void OnFlow(NetFlow flow) => Receive(flow, attempt: false);

    private void OnAttempt(NetFlow flow) => Receive(flow, attempt: true);

    private void Receive(NetFlow flow, bool attempt)
    {
        if (!Enabled || flow.Pid <= 4 || _engine.Processes.GetRecent(flow.Pid) is not { } process)
        {
            return;
        }

        if (Skip(process, SteadyClock.UtcNow))
        {
            if (!flow.Incoming && Listed.Count > 0 && Listed.Find(NetworkReasoning.Plain(flow.Remote), flow.RemotePort) == ServerKind.Control)
            {
                WarnHidden(process, $"{NetworkReasoning.Plain(flow.Remote)}:{flow.RemotePort}");
            }
        }
        else
        {
            _queue.Writer.TryWrite(new Signal(process, null, false, null, NetworkReasoning.Plain(flow.Remote), flow.RemotePort, flow.Udp, flow.Incoming, flow.SteadyUtc, attempt));
        }
    }

    private void OnQuery(TraceEvent e)
    {
        if (!Enabled || (int)e.ID != QueryCompleted)
        {
            return;
        }

        string? asked = EtwHub.GetString(e, "QueryName");
        var addresses = Answered(asked, NetworkReasoning.ParseAnswer(EtwHub.GetString(e, "QueryResults")));
        var steady = SteadyClock.UtcNow;
        if (e.ProcessID <= 4 || _engine.Processes.GetRecent(e.ProcessID) is not { } process)
        {
            return;
        }

        if (Skip(process, steady))
        {
            if (asked is { Length: > 0 } && Listed.Count > 0 && Listed.Find(asked) == ServerKind.Control)
            {
                WarnHidden(process, asked.Trim().TrimEnd('.').ToLowerInvariant());
            }

            return;
        }

        if (asked is { Length: > 0 } name)
        {
            _queue.Writer.TryWrite(new Signal(process, name, EtwHub.GetInt(e, "QueryStatus") == NameNotFound, addresses, null, 0, false, false, steady));
        }
    }

    /// <summary>Programmes de confiance déjà signalés pour un serveur donné.</summary>
    private readonly ConcurrentDictionary<string, DateTime> _hidden = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Un programme de confiance n'est pas suivi : signé, installé, ou de Windows. Mais un virus peut s'être glissé DANS sa mémoire, et rien
    /// d'honnête n'appelle un serveur qui commande des virus. L'utilisateur est prévenu ; le programme, lui, n'est pas touché. Dans un
    /// navigateur, c'est peut-être seulement une page visitée : c'est noté, sans question.
    /// </summary>
    internal void WarnHidden(ProcessRecord process, string place)
    {
        if (_engine.Exclusions.IsProcessExcluded(process.ImagePath) || !_hidden.TryAdd(process.ImagePath + "|" + place, DateTime.UtcNow))
        {
            return;
        }

        _hidden.ForgetOld(TimeSpan.FromDays(1), above: 500);
        bool browser = CommandLineAnalyzer.IsBrowser(process.ImagePath);
        string title = $"{process.Name} contacte un serveur de virus connu";
        string detail = browser
            ? $"« {place} » commande des virus d'après abuse.ch. Votre navigateur l'a contacté : une page ou une extension en est la cause."
            : $"« {place} » commande des virus d'après abuse.ch. {process.Name} est pourtant un programme de confiance : un virus s'est peut-être glissé dans sa mémoire. Lancez une analyse complète.";
        _log.LogWarning("Gardien du réseau : {Process} (PID {Pid}), programme de confiance, contacte {Place}, serveur de virus connu", process.Name, process.Pid, place);
        _ = Task.Run(() =>
        {
            _engine.Activity.Publish(new ActivityEvent
            {
                Kind = ActivityKind.Network,
                Severity = browser ? Severity.Medium : Severity.High,
                Title = title,
                Detail = detail,
                ProcessName = process.Name,
                Pid = process.Pid,
                Path = process.ImagePath,
                ShieldId = ShieldIds.Network,
                ThreatName = "Rempart:Network/ListedServer",
                Action = ActionTaken.Logged
            });
            if (!browser)
            {
                _engine.Alerts.Raise(new PendingAlert
                {
                    Kind = AlertKind.SuspiciousActivity,
                    Severity = Severity.High,
                    Title = title,
                    Detail = detail,
                    Path = process.ImagePath,
                    ThreatName = "Rempart:Network/ListedServer",
                    Score = 60,
                    ShieldId = ShieldIds.Network
                });
            }
        });
    }

    private static readonly string OwnName = Dns.GetHostName();

    /// <summary>
    /// Retient les adresses qu'un site a données, et les rend. L'adresse seule : le nom demandé par un logiciel de confiance n'est
    /// ni jugé ni gardé. À la question « quelles sont mes adresses ? », Windows répond par toutes celles de ce PC : ce n'est pas
    /// un site, elles ne nomment personne.
    /// </summary>
    internal List<IPAddress> Answered(string? name, List<IPAddress> addresses)
    {
        _namesSeen = true;
        if (IsOwnQuestion(name) || IsOwnList(addresses))
        {
            return new List<IPAddress>();
        }

        var now = DateTime.UtcNow;
        foreach (var address in addresses)
        {
            _named[address] = now;
        }

        return addresses;
    }

    /// <summary>
    /// Windows demande ses propres adresses sous le nom de ce PC, ou sous « ..localmachine » (aucun vrai site ne commence par un point).
    /// Reconnu au nom : la réponse arrive quelques millisecondes après l'arrivée d'une adresse, avant que Rempart ait relu les siennes
    /// (vu en VM le 23/12, journal des noms de Windows).
    /// </summary>
    private static bool IsOwnQuestion(string? name) =>
        name?.Trim() is { Length: > 0 } asked && (asked[0] == '.' || asked.TrimEnd('.').Split('.')[0].Equals(OwnName, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Deux adresses de ce PC ou plus dans une même réponse : c'est la liste de ses adresses, quel que soit le nom demandé (Windows en
    /// connaît plusieurs pour lui-même). Aucun site ne répond cela.
    /// </summary>
    private bool IsOwnList(List<IPAddress> addresses) => addresses.Count >= 2 && addresses.Count(IsMine) >= 2;

    /// <summary>Remplaçable dans les tests.</summary>
    internal Func<IPAddress, bool> IsMine { get; set; }

    /// <summary>Serveurs de virus connus d'abuse.ch, si l'utilisateur a téléchargé leurs listes.</summary>
    internal ServerList Listed { get; set; } = ServerList.Empty;

    /// <summary>Relit la liste des serveurs connus (au démarrage, et après une mise à jour des signatures).</summary>
    public void LoadServers()
    {
        Listed = ServerList.Load(RempartPaths.ServerListFile);
        if (Listed.Count > 0)
        {
            _log.LogInformation("Gardien du réseau : {Count} serveurs de virus connus (abuse.ch)", Listed.Count);
        }
    }

    // ------------------------------------------------------------------ Travail (un seul fil)

    private async Task ConsumeAsync()
    {
        await foreach (var signal in _queue.Reader.ReadAllAsync().ConfigureAwait(false))
        {
            try
            {
                Handle(signal);
            }
            catch (Exception ex)
            {
                _log.LogDebug(ex, "Gardien du réseau : événement non jugé");
            }
        }
    }

    /// <summary>Un événement, ou le point régulier (sans processus). Un seul fil à la fois.</summary>
    internal void Handle(in Signal signal)
    {
        if (signal.Process is null)
        {
            Tick();
        }
        else if (Watch(signal.Process, signal.Utc) is { } watch)
        {
            Read(signal.Process, watch, signal);
        }
    }

    /// <summary>Fiche réseau d'un processus, ou null s'il n'a pas à être suivi.</summary>
    private NetworkWatch? Watch(ProcessRecord process, DateTime utc)
    {
        if (process.Network is { } known)
        {
            if (!known.Ignored)
            {
                return known;
            }

            if (utc < known.RetryUtc)
            {
                return null;
            }
        }

        var watch = new NetworkWatch();
        var processes = _engine.Processes;
        bool interpreter = ProcessTracker.IsAbusable(process.ImagePath);
        if (processes.IsCritical(process) || !interpreter && ScanEngine.GetLocationTrust(process.ImagePath) != ScanEngine.LocationTrust.None ||
            processes.IsProven(process) || processes.IsUserTrusted(process, _engine.Exclusions))
        {
            watch.Ignored = true;
        }
        else if (interpreter && _engine.ProcessShield.NetworkCase(process) is null)
        {
            watch.Ignored = true; // Python, PowerShell… sans script venu d'Internet ni commande suspecte : l'outil de l'utilisateur
            watch.RetryUtc = utc.AddSeconds(20);
        }

        process.Network = watch;
        if (watch.Ignored)
        {
            return null;
        }

        watch.Program = interpreter ? process.CommandLine ?? process.ImagePath : process.ImageSha256 ?? process.ImagePath;
        _watched.Add((process, watch));
        Volatile.Write(ref _watchedCount, _watched.Count);
        return watch;
    }

    private void Read(ProcessRecord process, NetworkWatch watch, Signal signal)
    {
        string place = signal.Name?.Trim().TrimEnd('.').ToLowerInvariant() ?? $"{signal.Remote}:{signal.Port}";
        bool server = signal.Remote is { } remote && Memory.IsKnownServer(remote);
        bool habit = !server && Memory.IsHabitual(watch.Program, place);
        if (watch.Places.Count < 64)
        {
            watch.Places.Add(place);
        }

        var listed = signal.Name is { } asked ? Listed.Find(asked) : signal.Incoming ? ServerKind.Unknown : Listed.Find(signal.Remote!, signal.Port);
        if (NetworkReasoning.OnListed(watch.Dossier, listed, place) is { } found)
        {
            Found(process, watch, found);
        }

        // Une habitude n'est plus un indice ; ses adresses restent « nommées ».
        var clue = signal.Name is { } name
            ? NetworkReasoning.OnName(watch.Dossier, habit ? "habituel.invalid" : name, signal.NotFound && !habit, signal.Addresses ?? new(), signal.Utc)
            : habit ? null
            : signal.Attempt ? NetworkReasoning.OnAttempt(watch.Dossier, signal.Remote!, signal.Port, signal.Utc, server)
            : NetworkReasoning.OnContact(watch.Dossier, signal.Remote!, signal.Port, signal.Udp, signal.Incoming, signal.Utc, server);
        if (clue is not null)
        {
            Found(process, watch, clue);
        }
    }

    private void Tick()
    {
        DateTime now = DateTime.UtcNow, steady = SteadyClock.UtcNow;
        var monitor = _engine.Network.Firewall.Monitor;
        var held = HeldConnections(monitor.Flows);
        for (int i = _watched.Count - 1; i >= 0; i--)
        {
            var (process, watch) = _watched[i];
            foreach (var flow in held.GetValueOrDefault(process.Pid) ?? [])
            {
                OnHeld(process, watch, flow);
            }

            var (_, _, sent, received) = monitor.OfProcess(process.Pid);
            foreach (var clue in NetworkReasoning.OnTick(watch.Dossier, sent, received, steady, _namesSeen, ip => _named.ContainsKey(ip)))
            {
                Found(process, watch, clue);
            }

            bool ended = watch.Ignored || process.EndUtc is not null || ResponseManager.HasEnded(process);
            if (ended || now - watch.LearnedUtc > TimeSpan.FromHours(1))
            {
                watch.LearnedUtc = now;
                if (watch.Dossier.Clues.Count == 0 && !process.Handled && !process.Suspended)
                {
                    Memory.Learn(watch.Program, watch.Places, now);
                }
            }

            if (ended)
            {
                _watched.RemoveAt(i);
            }
        }

        Volatile.Write(ref _watchedCount, _watched.Count);
        if (now - _prunedUtc > TimeSpan.FromMinutes(5))
        {
            _prunedUtc = now;
            _named.ForgetOld(TimeSpan.FromHours(2));
        }
    }

    /// <summary>Connexions gardées ouvertes par les programmes suivis (aucun suivi : rien n'est parcouru).</summary>
    private Dictionary<int, List<NetFlow>> HeldConnections(ICollection<NetFlow> flows)
    {
        var held = new Dictionary<int, List<NetFlow>>();
        if (_watched.Count == 0)
        {
            return held;
        }

        foreach (var flow in flows)
        {
            if (!flow.Udp && !flow.Incoming && flow.Held.Count >= NetworkReasoning.HeartbeatExchanges)
            {
                (CollectionsMarshal.GetValueRefOrAddDefault(held, flow.Pid, out _) ??= new List<NetFlow>()).Add(flow);
            }
        }

        return held;
    }

    /// <summary>Une connexion gardée ouverte par un programme suivi. Une habitude du programme n'est pas un indice.</summary>
    internal void OnHeld(ProcessRecord process, NetworkWatch watch, NetFlow flow)
    {
        var remote = NetworkReasoning.Plain(flow.Remote);
        if (!watch.Ignored && !Memory.IsHabitual(watch.Program, $"{remote}:{flow.RemotePort}") && NetworkReasoning.OnHeld(watch.Dossier, remote, flow.RemotePort,
                flow.Held.Recent(), !_namesSeen || watch.Dossier.IsNamed(remote) || _named.ContainsKey(remote)) is { } clue)
        {
            Found(process, watch, clue);
        }
    }

    // ------------------------------------------------------------------ Conclusion

    private void Found(ProcessRecord process, NetworkWatch watch, NetworkClue clue)
    {
        if (_engine.ProcessShield.NetworkCase(process) is not { } file)
        {
            watch.Ignored = true; // approuvé par l'utilisateur ou signé par Microsoft : rien n'est retenu
            return;
        }

        file = NetworkReasoning.Join(file, watch.Dossier);
        var (malicious, suspicious) = _engine.Settings.Thresholds;
        var conclusion = Detective.Judge(file, malicious, suspicious);
        _log.LogInformation("Gardien du réseau : {Process} (PID {Pid}) {Clue} [{Weight}] → {Ruling} {Total}/100{Mode}",
            process.Name, process.Pid, clue.Text, clue.Weight, conclusion.Ruling, conclusion.Weight, Acts ? "" : " (observation)");
        bool first = conclusion.Ruling > watch.Highest && conclusion.Ruling >= Ruling.Pause && watch.Highest < Ruling.Pause;
        watch.Highest = (Ruling)Math.Max((int)watch.Highest, (int)conclusion.Ruling);

        if (!Acts)
        {
            if (first && !process.Handled && !process.Suspended && IsNew(watch.Program, DateTime.UtcNow))
            {
                Memory.CountDecision(acted: false);
                _engine.Activity.Publish(new ActivityEvent
                {
                    Kind = ActivityKind.Network,
                    Severity = Severity.Low,
                    Title = $"Le gardien du réseau aurait mis en pause : {process.Name}",
                    Detail = conclusion.Report,
                    ProcessName = process.Name,
                    Pid = process.Pid,
                    Path = process.ImagePath,
                    ShieldId = ShieldIds.Network,
                    Action = ActionTaken.Logged
                });
                _engine.Network.Firewall.Warn(ThreatNotice.Observed(process.ImagePath), "gardien|" + process.ImagePath, TimeSpan.FromHours(24));
            }

            return;
        }

        if (file.Clues.Count <= 40)
        {
            process.Case = file; // partagé : un geste suspect vu ensuite par un autre bouclier trouvera ces indices
        }

        var strongest = watch.Dossier.Clues.MaxBy(c => c.Weight)!;
        if (strongest.Weight < Detective.LineMinimum)
        {
            return;
        }

        var action = _engine.Response.HandleProcessThreat(process, strongest.Weight, strongest.Threat, ThreatCategory.Backdoor,
            $"{process.Name} {strongest.Text}.", _engine.Network, quarantineImage: false, suspendOnSuspicious: false, lens: Lens.Network);
        if (first && action is not (ActionTaken.None or ActionTaken.Allowed or ActionTaken.Logged))
        {
            Memory.CountDecision(acted: true);
        }
    }

    private bool IsNew(string program, DateTime utc)
    {
        if (_noted.TryGetValue(program, out var last) && utc - last < TimeSpan.FromDays(1))
        {
            return false;
        }

        _noted.ForgetOld(TimeSpan.FromDays(1), above: 200);
        _noted[program] = utc;
        return true;
    }

    /// <summary>Programme arrêté pour menace, par n'importe quel cerveau : ses serveurs directs sont retenus.</summary>
    public void OnStopped(ProcessRecord process) => Servers(process, s => Memory.Remember(s, DateTime.UtcNow));

    /// <summary>L'utilisateur l'autorise : Rempart s'était trompé, ses serveurs sont oubliés.</summary>
    public void OnAllowed(ProcessRecord process) => Servers(process, Memory.Release);

    private void Servers(ProcessRecord process, Action<List<IPAddress>> then)
    {
        if (Enabled && process.Network is { Ignored: false } watch)
        {
            try
            {
                then(watch.Dossier.DirectAddresses.ToList());
            }
            catch (InvalidOperationException)
            {
                // le dossier changeait au même moment : tant pis pour cette fois
            }
        }
    }
}
