using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Extensions.Logging;
using Rempart.Core.Engine.Investigation;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Core;
using Rempart.Service.Native;

namespace Rempart.Service.Network;

/// <summary>Échange réseau d'un processus (TCP ou UDP), même très bref.</summary>
internal sealed class NetFlow
{
    public required int Pid { get; init; }
    public required bool Udp { get; init; }
    public required IPAddress Local { get; init; }
    public required int LocalPort { get; init; }
    public required IPAddress Remote { get; init; }
    public required int RemotePort { get; init; }
    public bool Incoming { get; init; }
    public string Path { get; set; } = "";
    public string Name { get; set; } = "";
    public DateTime FirstUtc { get; } = DateTime.UtcNow;

    /// <summary>Instant de l'échange d'après l'horloge régulière (<see cref="SteadyClock"/>), et non celui où Rempart l'a appris.</summary>
    public DateTime SteadyUtc { get; init; } = SteadyClock.UtcNow;
    public DateTime LastUtc { get; set; } = DateTime.UtcNow;
    public DateTime? ClosedUtc { get; set; }

    /// <summary>Échanges de la connexion, séparés par un silence (TCP seulement) : pour le gardien du réseau.</summary>
    public HeldConnection Held { get; } = new();
    public long Sent;
    public long Received;
}

/// <summary>
/// Compteur réseau : reçoit du noyau (ETW) chaque envoi et chaque réception, TCP et UDP, avec le processus concerné.
/// Voit donc les connexions de quelques millisecondes et l'UDP, invisibles dans la table de Windows.
/// Session séparée : un gros téléchargement ne retarde pas les boucliers.
/// </summary>
internal sealed class NetworkMonitor : IDisposable
{
    public const string SessionName = "Rempart-Reseau";
    private static readonly Guid KernelNetwork = new("7DD42A49-5329-4832-8DFD-43D979153A88");
    private const int HistoryLength = 120;

    private readonly record struct FlowKey(int Pid, bool Udp, UInt128 Local, UInt128 Remote, int LocalPort, int RemotePort);

    private sealed class Counter
    {
        public string Path = "";
        public long Sent;
        public long Received;
        public long LastSent;
        public long LastReceived;
        public long SentRate;
        public long ReceivedRate;
        public DateTime LastUtc = DateTime.UtcNow;
    }

    private sealed class AppTotal
    {
        public long Sent;
        public long Received;
        public double SentRate;
        public double ReceivedRate;
        public DateTime LastUtc;
    }

    private readonly ILogger _log;
    private readonly Func<int, ProcessRecord?> _process;
    private readonly ConcurrentDictionary<int, Counter> _byPid = new();
    private readonly ConcurrentDictionary<FlowKey, NetFlow> _flows = new();
    private readonly Dictionary<string, AppTotal> _apps = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<(string Day, string Path), (long Sent, long Received)> _usage = new();
    private readonly Queue<NetSample> _history = new();
    private readonly object _lock = new();
    private volatile HashSet<UInt128> _localAddresses = new();
    private TraceEventSession? _session;
    private Thread? _thread;
    private Timer? _timer;
    private int _ticks;
    private DateTime _sessionStart;
    private HashSet<FlowKey> _attempts = new();
    private bool _usageDirty;
    private DateTime _lastTick = DateTime.UtcNow;

    public NetworkMonitor(ILogger log, Func<int, ProcessRecord?> process)
    {
        _log = log;
        _process = process;
    }

    private static string UsageFile => System.IO.Path.Combine(RempartPaths.DataRoot, "network-usage.json");

    /// <summary>Nouvel échange (appelé depuis la boucle ETW : rester bref).</summary>
    public event Action<NetFlow>? NewFlow;

    /// <summary>
    /// Connexion demandée, restée sans réponse au moment du relevé (chaque seconde). Windows n'annonce que les connexions
    /// abouties : sans ce relevé, un ver qui frappe à des portes fermées serait invisible.
    /// </summary>
    public event Action<NetFlow>? NewAttempt;

    public bool IsRunning => _session is not null && _thread?.IsAlive == true;

    public void Start(bool elevated)
    {
        LoadUsage();
        RefreshLocalAddresses();
        _timer ??= new Timer(_ => Tick(), null, 1000, 1000);
        if (!elevated)
        {
            return;
        }

        StartSession();
    }

    private void StartSession()
    {
        try
        {
            var session = new TraceEventSession(SessionName, TraceEventSessionOptions.Create) { StopOnDispose = true, BufferSizeMB = 32 };
            _sessionStart = SteadyClock.UtcNow;
            session.Source.AllEvents += OnEvent;
            session.EnableProvider(KernelNetwork, TraceEventLevel.Informational, 0x30); // IPv4 + IPv6
            _session = session;
            _thread = new Thread(() =>
            {
                try
                {
                    session.Source.Process();
                }
                catch (Exception ex)
                {
                    _log.LogDebug(ex, "Boucle réseau interrompue");
                }
            })
            { IsBackground = true, Name = "Rempart réseau" };
            _thread.Start();
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Compteur réseau indisponible");
        }
    }

    private unsafe void OnEvent(TraceEvent e)
    {
        if (e.ProviderGuid != KernelNetwork)
        {
            return;
        }

        int id = (int)e.ID;
        bool udp = id is 42 or 43 or 58 or 59;
        bool v6 = id is >= 26 and <= 34 or 58 or 59;
        bool receive = id is 11 or 27 or 43 or 59 or 18 or 34;
        bool accept = id is 15 or 31;
        bool data = id is 10 or 11 or 18 or 26 or 27 or 34 or 42 or 43 or 58 or 59;
        bool open = id is 12 or 28 || accept;
        bool close = id is 13 or 29;
        int length = e.EventDataLength;
        if (!(data || open || close) || length < (v6 ? 44 : 20))
        {
            return;
        }

        byte* p = (byte*)e.DataStart;
        int pid = *(int*)p;
        uint size = *(uint*)(p + 4);
        UInt128 a, b; // a = champ « destination », b = champ « source »
        int portA, portB;
        if (v6)
        {
            a = Read16(p + 8);
            b = Read16(p + 24);
            portA = p[40] << 8 | p[41];
            portB = p[42] << 8 | p[43];
        }
        else
        {
            a = Map4(p + 8);
            b = Map4(p + 12);
            portA = p[16] << 8 | p[17];
            portB = p[18] << 8 | p[19];
        }

        if (IsLoopback(a) || IsLoopback(b) || pid <= 0)
        {
            return;
        }

        // Selon l'événement, « source » est ce PC ou l'autre machine : on regarde laquelle des deux adresses est à nous.
        var mine = _localAddresses;
        bool swapped = !mine.Contains(b) && (mine.Contains(a) || receive && udp);
        var key = swapped ? new FlowKey(pid, udp, a, b, portA, portB) : new FlowKey(pid, udp, b, a, portB, portA);
        if (data)
        {
            var counter = _byPid.GetOrAdd(pid, _ => new Counter());
            counter.LastUtc = DateTime.UtcNow;
            Interlocked.Add(ref receive ? ref counter.Received : ref counter.Sent, size);
        }

        if (!_flows.TryGetValue(key, out var flow))
        {
            if (close || _flows.Count > 20_000)
            {
                return;
            }

            flow = new NetFlow
            {
                Pid = pid, Udp = udp, Local = ToAddress(key.Local), LocalPort = key.LocalPort, Remote = ToAddress(key.Remote), RemotePort = key.RemotePort,
                Incoming = accept || udp && receive, SteadyUtc = _sessionStart.AddMilliseconds(e.TimeStampRelativeMSec)
            };
            if (!_flows.TryAdd(key, flow))
            {
                return;
            }

            var rec = _process(pid);
            flow.Path = pid == 4 ? "System" : rec?.ImagePath ?? "";
            flow.Name = pid == 4 ? "System" : rec?.Name ?? $"PID {pid}";
            NewFlow?.Invoke(flow);
        }

        if (data)
        {
            flow.LastUtc = DateTime.UtcNow;
            Interlocked.Add(ref receive ? ref flow.Received : ref flow.Sent, size);
            if (!udp)
            {
                flow.Held.Add(e.TimeStampRelativeMSec, size);
            }
        }
        else if (close)
        {
            flow.ClosedUtc = DateTime.UtcNow;
        }
    }

    private static unsafe UInt128 Read16(byte* p) => System.Buffers.Binary.BinaryPrimitives.ReadUInt128BigEndian(new ReadOnlySpan<byte>(p, 16));

    /// <summary>IPv4 rangée comme ::ffff:a.b.c.d.</summary>
    private static unsafe UInt128 Map4(byte* p) => ((UInt128)0xFFFF << 32) | (uint)(p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]);

    private static bool IsLoopback(UInt128 value) => value == 1 || value >> 32 == 0xFFFF && (uint)(value >> 24 & 0xFF) == 127;

    private static IPAddress ToAddress(UInt128 value)
    {
        Span<byte> bytes = stackalloc byte[16];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt128BigEndian(bytes, value);
        return value >> 32 == 0xFFFF ? new IPAddress(bytes[12..]) : new IPAddress(bytes);
    }

    private static UInt128 ToKey(IPAddress ip) => System.Buffers.Binary.BinaryPrimitives.ReadUInt128BigEndian(ip.MapToIPv6().GetAddressBytes());

    /// <summary>Cette adresse est-elle une de celles de ce PC ?</summary>
    internal bool IsMine(IPAddress address) => _localAddresses.Contains(ToKey(address));

    private void RefreshLocalAddresses()
    {
        try
        {
            var set = new HashSet<UInt128>();
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                foreach (var address in nic.GetIPProperties().UnicastAddresses)
                {
                    set.Add(ToKey(new IPAddress(address.Address.GetAddressBytes())));
                }
            }

            _localAddresses = set;
        }
        catch
        {
            // l'ancienne liste reste valable
        }
    }

    /// <summary>Connexions sans réponse apparues depuis le relevé précédent.</summary>
    internal void ReadAttempts()
    {
        if (NewAttempt is not { } announce)
        {
            return;
        }

        var seen = new HashSet<FlowKey>();
        foreach (var t in TcpTable.GetAttempts())
        {
            var key = new FlowKey(t.Pid, false, ToKey(t.LocalAddress), ToKey(t.RemoteAddress), t.LocalPort, t.RemotePort);
            if (t.Pid <= 4 || IPAddress.IsLoopback(t.RemoteAddress) || !seen.Add(key) || _attempts.Contains(key))
            {
                continue;
            }

            announce(new NetFlow { Pid = t.Pid, Udp = false, Local = t.LocalAddress, LocalPort = t.LocalPort, Remote = t.RemoteAddress, RemotePort = t.RemotePort });
        }

        _attempts = seen;
    }

    // ------------------------------------------------------------------ Chaque seconde

    private void Tick()
    {
        if (!Monitor.TryEnter(_lock))
        {
            return;
        }

        try
        {
            var now = DateTime.UtcNow;
            double seconds = Math.Max(0.2, (now - _lastTick).TotalSeconds);
            _lastTick = now;
            string day = DateTime.Now.ToString("yyyy-MM-dd");
            foreach (var app in _apps.Values)
            {
                app.SentRate = app.ReceivedRate = 0;
            }

            double totalSent = 0, totalReceived = 0;
            foreach (var (pid, c) in _byPid)
            {
                if (c.Path.Length == 0)
                {
                    c.Path = pid == 4 ? "System" : _process(pid)?.ImagePath ?? "";
                }

                long sent = Interlocked.Read(ref c.Sent), received = Interlocked.Read(ref c.Received);
                long ds = sent - c.LastSent, dr = received - c.LastReceived;
                c.LastSent = sent;
                c.LastReceived = received;
                c.SentRate = (long)(ds / seconds);
                c.ReceivedRate = (long)(dr / seconds);
                totalSent += ds;
                totalReceived += dr;
                if (ds > 0 || dr > 0)
                {
                    string path = c.Path.Length > 0 ? c.Path : $"PID {pid}";
                    if (!_apps.TryGetValue(path, out var app))
                    {
                        _apps[path] = app = new AppTotal();
                    }

                    app.Sent += ds;
                    app.Received += dr;
                    app.SentRate += ds / seconds;
                    app.ReceivedRate += dr / seconds;
                    app.LastUtc = now;
                    _usage.TryGetValue((day, path), out var u);
                    _usage[(day, path)] = (u.Sent + ds, u.Received + dr);
                    _usageDirty = true;
                }
                else if (now - c.LastUtc > TimeSpan.FromMinutes(2) && _process(pid) is null)
                {
                    _byPid.TryRemove(pid, out _);
                }
            }

            _history.Enqueue(new NetSample { Sent = totalSent / seconds, Received = totalReceived / seconds });
            while (_history.Count > HistoryLength)
            {
                _history.Dequeue();
            }

            foreach (var (key, flow) in _flows)
            {
                if (flow.ClosedUtc is { } closed && now - closed > TimeSpan.FromSeconds(15) ||
                    now - flow.LastUtc > (flow.Udp ? TimeSpan.FromSeconds(60) : TimeSpan.FromMinutes(10)))
                {
                    _flows.TryRemove(key, out _);
                }
            }

            ReadAttempts();
            _ticks++;
            if (_ticks % 30 == 0)
            {
                RefreshLocalAddresses();
                if (_session is not null && _thread?.IsAlive == false)
                {
                    _session.Dispose();
                    StartSession(); // session arrêtée par un autre programme
                }
            }

            if (_ticks % 60 == 0)
            {
                SaveUsage();
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Compteur réseau");
        }
        finally
        {
            Monitor.Exit(_lock);
        }
    }

    // ------------------------------------------------------------------ Lecture

    public ICollection<NetFlow> Flows => _flows.Values;

    /// <summary>Débit d'un processus (octets par seconde : envoi, réception) et total.</summary>
    public (long SentRate, long ReceivedRate, long Sent, long Received) OfProcess(int pid) =>
        _byPid.TryGetValue(pid, out var c) ? (c.SentRate, c.ReceivedRate, Interlocked.Read(ref c.Sent), Interlocked.Read(ref c.Received)) : default;

    public List<NetSample> History()
    {
        lock (_lock)
        {
            return _history.ToList();
        }
    }

    public List<AppTraffic> Apps()
    {
        string day = DateTime.Now.ToString("yyyy-MM-dd");
        lock (_lock)
        {
            var list = _apps.Select(a => new AppTraffic
            {
                Path = a.Key, Sent = a.Value.Sent, Received = a.Value.Received, SentPerSecond = a.Value.SentRate, ReceivedPerSecond = a.Value.ReceivedRate, LastUtc = a.Value.LastUtc
            }).ToList();
            foreach (var app in list)
            {
                if (_usage.TryGetValue((day, app.Path), out var u))
                {
                    (app.TodaySent, app.TodayReceived) = u;
                }
            }

            foreach (var ((d, path), u) in _usage)
            {
                if (d == day && !_apps.ContainsKey(path))
                {
                    list.Add(new AppTraffic { Path = path, TodaySent = u.Sent, TodayReceived = u.Received });
                }
            }

            return list;
        }
    }

    /// <summary>Volume du jour d'un programme (envoi + réception).</summary>
    public long TodayOf(string path)
    {
        lock (_lock)
        {
            return _usage.Where(u => u.Key.Day == DateTime.Now.ToString("yyyy-MM-dd") && u.Key.Path.Equals(path, StringComparison.OrdinalIgnoreCase))
                .Sum(u => u.Value.Sent + u.Value.Received);
        }
    }

    public List<UsageEntry> Usage()
    {
        lock (_lock)
        {
            return _usage.Select(u => new UsageEntry { Day = u.Key.Day, Path = u.Key.Path, Sent = u.Value.Sent, Received = u.Value.Received })
                .OrderByDescending(u => u.Day).ThenByDescending(u => u.Sent + u.Received).ToList();
        }
    }

    private void LoadUsage()
    {
        lock (_lock)
        {
            foreach (var u in JsonFileStore.Load<List<UsageEntry>>(UsageFile))
            {
                _usage[(u.Day, u.Path)] = (u.Sent, u.Received);
            }
        }
    }

    private void SaveUsage()
    {
        if (!_usageDirty)
        {
            return;
        }

        _usageDirty = false;
        string oldest = DateTime.Now.AddDays(-31).ToString("yyyy-MM-dd");
        foreach (var key in _usage.Keys.Where(k => string.CompareOrdinal(k.Day, oldest) < 0).ToList())
        {
            _usage.Remove(key);
        }

        try
        {
            JsonFileStore.Save(UsageFile, Usage());
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Consommation réseau non enregistrée");
        }
    }

    public void Dispose()
    {
        _timer?.Dispose();
        _timer = null;
        try
        {
            _session?.Dispose();
        }
        catch
        {
            // session déjà fermée
        }

        _session = null;
        lock (_lock)
        {
            SaveUsage();
        }
    }
}
