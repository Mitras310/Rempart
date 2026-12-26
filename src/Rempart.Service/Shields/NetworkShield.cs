using System.Collections.Concurrent;
using System.Net;
using Microsoft.Extensions.Logging;
using Rempart.Core.Engine;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Core;
using Rempart.Service.Native;
using Rempart.Service.Network;

namespace Rempart.Service.Shields;

/// <summary>
/// Pare-feu intelligent : visibilité de chaque connexion par application, blocage d'applications et d'adresses
/// (WFP, session dynamique), liste noire IP locale, coupure automatique du réseau des processus détectés.
/// </summary>
public sealed class NetworkShield : ShieldBase
{
    private static readonly HashSet<int> RemoteControlPorts = new() { 4444, 4445, 1337, 31337, 6666, 6667, 5552, 1604, 3460, 7777, 9999, 1177, 8808 };

    private readonly WfpFirewall _firewall = new();
    private readonly ConcurrentDictionary<string, ConnectionInfo> _connections = new();
    /// <summary>Programmes dont le réseau est coupé d'office, avec les processus qui en sont la cause.</summary>
    private readonly ConcurrentDictionary<string, ConcurrentBag<ProcessRecord>> _temporaryBlocks = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTime> _alerted = new(StringComparer.OrdinalIgnoreCase);
    private HashSet<string> _fileBlocklist = new(StringComparer.OrdinalIgnoreCase);
    private Timer? _poll;
    private readonly ConcurrentDictionary<string, DateTime> _announced = new();
    private int _polling;

    public NetworkShield(ProtectionEngine engine) : base(engine)
    {
        Firewall = new FirewallEngine(engine, Log) { Companion = Explain };
        Firewall.NewFlow += OnFlow;
        Guardian = new NetworkGuardian(engine, Log);
    }

    /// <summary>Refus venu d'un filtre de ce bouclier : dit au journal du pare-feu ce qui a été bloqué, et si c'est une menace ou votre choix.</summary>
    private PlannedFilter? Explain(ulong filterId)
    {
        if (_firewall.Find(filterId) is not { } target)
        {
            return null;
        }

        bool yours = target.Program
            ? !_temporaryBlocks.ContainsKey(target.Name) && Engine.Settings.BlockedApps.Contains(target.Name, StringComparer.OrdinalIgnoreCase)
            : !_fileBlocklist.Contains(target.Name) && !_immuneIps.Contains(target.Name, StringComparer.OrdinalIgnoreCase) &&
              Engine.Settings.BlockedIps.Any(i => IPAddress.TryParse(i.Trim(), out var ip) && ip.ToString() == target.Name);
        return ThreatNotice.Describe(target.Program, target.Outgoing, yours);
    }

    /// <summary>Cerveau 9 : ce que les programmes inconnus font du réseau.</summary>
    internal NetworkGuardian Guardian { get; }

    /// <summary>Pare-feu configurable (page « Pare-feu ») et compteur réseau.</summary>
    public FirewallEngine Firewall { get; }

    public override string Id => ShieldIds.Network;
    public override string Name => "Pare-feu intelligent";
    public override string Description => "Surveille chaque connexion, bloque les applications et adresses dangereuses et empêche l'exfiltration.";

    protected override void AddFacts(Dictionary<string, long> facts)
    {
        if (_firewall.IsAvailable)
        {
            facts[ShieldFacts.BlockedApps] = _firewall.BlockedApps.Count;
            facts[ShieldFacts.BlockedAddresses] = _firewall.BlockedIps.Count;
        }
    }

    public bool FirewallAvailable => _firewall.IsAvailable;
    public string FirewallStatus => _firewall.Status;

    protected override void OnStart()
    {
        bool fw = _firewall.Start();
        if (fw)
        {
            ApplyRules();
        }

        Firewall.Start();
        Guardian.Start(Firewall);

        _poll = new Timer(_ => Poll(), null, 500, 2000);
        if (fw)
        {
            SetStatus(ShieldStatus.Active, $"Actif — pare-feu WFP, {_firewall.BlockedApps.Count} app(s) et {_firewall.BlockedIps.Count} IP bloquée(s)");
        }
        else
        {
            SetStatus(ShieldStatus.Degraded, $"Mode dégradé — surveillance seule ({_firewall.Status})");
        }
    }

    protected override void OnStop()
    {
        _poll?.Dispose();
        Guardian.Stop(Firewall);
        Firewall.Stop();
        _firewall.Dispose();
        _connections.Clear();
        _temporaryBlocks.Clear();
    }

    protected override void OnSettingsChanged()
    {
        if (_firewall.IsAvailable)
        {
            ApplyRules();
            SetStatus(ShieldStatus.Active, $"Actif — pare-feu WFP, {_firewall.BlockedApps.Count} app(s) et {_firewall.BlockedIps.Count} IP bloquée(s)");
        }
    }

    private void ApplyRules()
    {
        var settings = Engine.Settings;
        _fileBlocklist = LoadFileBlocklist();
        var wantedApps = settings.BlockedApps.Concat(_temporaryBlocks.Keys).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var wantedIps = settings.BlockedIps.Concat(_fileBlocklist).Concat(_immuneIps).ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var app in _firewall.BlockedApps.Where(a => !wantedApps.Contains(a)).ToList())
        {
            _firewall.UnblockApp(app);
        }

        foreach (var ip in _firewall.BlockedIps.Where(i => !wantedIps.Contains(i)).ToList())
        {
            _firewall.UnblockIp(ip);
        }

        foreach (var app in wantedApps)
        {
            try
            {
                if (File.Exists(app))
                {
                    _firewall.BlockApp(app);
                }
            }
            catch (Exception ex)
            {
                Log.LogWarning(ex, "Blocage réseau impossible : {App}", app);
            }
        }

        foreach (var ip in wantedIps)
        {
            try
            {
                _firewall.BlockIp(ip);
            }
            catch (Exception ex)
            {
                Log.LogDebug(ex, "Blocage IP impossible : {Ip}", ip);
            }
        }
    }

    /// <summary>Nombre d'adresses de la liste noire chargée depuis les fichiers de signatures.</summary>
    public int FileBlocklistCount => Volatile.Read(ref _fileBlocklist).Count;

    /// <summary>
    /// Liste noire IP : celle mise à jour par l'utilisateur (C:\ProgramData\Rempart\Signatures) si elle existe,
    /// sinon celle livrée avec Rempart. Les adresses privées / locales sont toujours ignorées (aucun risque de couper le réseau local).
    /// </summary>
    private static HashSet<string> LoadFileBlocklist()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string? file = new[] { RempartPaths.IpBlocklistFile, Path.Combine(RempartPaths.BundledSignatures, "ip-blocklist.txt") }
            .FirstOrDefault(File.Exists);
        if (file is null)
        {
            return set;
        }

        try
        {
            foreach (string line in File.ReadLines(file))
            {
                string t = line.Split('#')[0].Trim();
                if (IPAddress.TryParse(t, out var ip) && IsPublic(ip))
                {
                    set.Add(ip.ToString());
                }
            }
        }
        catch
        {
            // ignoré
        }

        return set;
    }

    private static bool IsPublic(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.Broadcast) || ip.Equals(IPAddress.IPv6Any))
        {
            return false;
        }

        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            return !(b[0] == 10 || b[0] == 127 || b[0] == 0 || b[0] >= 224 ||
                     b[0] == 172 && b[1] is >= 16 and <= 31 ||
                     b[0] == 192 && b[1] == 168 ||
                     b[0] == 169 && b[1] == 254 ||
                     b[0] == 100 && b[1] is >= 64 and <= 127);
        }

        return !(ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || ip.IsIPv6UniqueLocal);
    }

    // ------------------------------------------------------------------ API utilisée par le moteur

    public void BlockTemporarily(ProcessRecord proc)
    {
        string imagePath = proc.ImagePath;
        if (string.IsNullOrEmpty(imagePath) || !_firewall.IsAvailable || ProcessTracker.IsAbusable(imagePath) && IsSystemBinary(imagePath))
        {
            // Ne jamais couper le réseau de PowerShell/cmd du système pour tout le monde : le processus est arrêté à la place.
            return;
        }

        try
        {
            _firewall.BlockApp(imagePath);
            _temporaryBlocks.GetOrAdd(imagePath, _ => []).Add(proc);
            Engine.Activity.Publish(new ActivityEvent
            {
                Kind = ActivityKind.Network,
                Severity = Severity.High,
                Title = $"Réseau coupé : {Path.GetFileName(imagePath)}",
                Detail = "Blocage automatique anti-exfiltration.",
                Path = imagePath,
                ProcessName = Path.GetFileName(imagePath),
                ShieldId = Id,
                Action = ActionTaken.NetworkBlocked
            });
        }
        catch (Exception ex)
        {
            Log.LogWarning(ex, "Coupure réseau automatique impossible : {Path}", imagePath);
        }
    }

    /// <summary>
    /// La coupure vise ce que faisait UN processus, mais le pare-feu coupe tout le programme. Un programme que d'autres utilisent
    /// (Python, Git, Node.js, un logiciel signé installé) retrouve Internet quand le processus en cause a fini : sinon il en restait
    /// privé jusqu'au redémarrage du PC. Un programme inconnu, lui, reste coupé.
    /// </summary>
    internal static bool CutIsOver(string imagePath, TrustLevel trust, bool causesEnded)
    {
        if (!causesEnded)
        {
            return false;
        }

        bool installed = new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.Windows }
            .Select(Environment.GetFolderPath).Any(d => d.Length > 3 && imagePath.StartsWith(d.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase));
        return trust is TrustLevel.Signed or TrustLevel.Microsoft && (installed || ProcessTracker.IsAbusable(imagePath));
    }

    private void ReleaseFinishedCuts()
    {
        foreach (var (path, causes) in _temporaryBlocks)
        {
            if (!causes.All(ResponseManager.HasEnded) || !causes.TryPeek(out var cause) ||
                !CutIsOver(path, Engine.Processes.GetTrust(cause).Level, causesEnded: true))
            {
                continue;
            }

            UnblockTemporary(path);
            Engine.Activity.Publish(new ActivityEvent
            {
                Kind = ActivityKind.Network,
                Severity = Severity.Low,
                Title = $"Réseau rendu : {Path.GetFileName(path)}",
                Detail = "Le processus en cause a fini : ce programme, utilisé par d'autres logiciels, retrouve Internet.",
                Path = path,
                ProcessName = Path.GetFileName(path),
                ShieldId = Id
            });
        }
    }

    public void UnblockTemporary(string imagePath)
    {
        if (_temporaryBlocks.TryRemove(imagePath, out _) &&
            !Engine.Settings.BlockedApps.Contains(imagePath, StringComparer.OrdinalIgnoreCase))
        {
            _firewall.UnblockApp(imagePath);
        }
    }

    public void BlockApp(string path)
    {
        if (!File.Exists(path))
        {
            throw new FileNotFoundException("Application introuvable", path);
        }

        _firewall.BlockApp(path);
    }

    public void UnblockApp(string path)
    {
        _temporaryBlocks.TryRemove(path, out _);
        _firewall.UnblockApp(path);
    }

    private volatile string[] _immuneIps = Array.Empty<string>();

    /// <summary>Adresses relevées dans les menaces par la mémoire immunitaire : coupées tant que le souvenir existe.</summary>
    public int ImmuneIpCount => _immuneIps.Length;

    public void SetImmuneIps(IEnumerable<string> ips)
    {
        var list = ips.Where(i => IPAddress.TryParse(i, out var ip) && IsPublic(ip)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (list.Length == _immuneIps.Length && list.All(_immuneIps.Contains))
        {
            return;
        }

        _immuneIps = list;
        if (_firewall.IsAvailable)
        {
            try
            {
                ApplyRules();
            }
            catch (Exception ex)
            {
                Log.LogDebug(ex, "Adresses immunitaires non appliquées");
            }
        }
    }

    public void BlockIp(string ip) => _firewall.BlockIp(ip);

    public void UnblockIp(string ip) => _firewall.UnblockIp(ip);

    public FirewallRules GetRules() => new()
    {
        BlockedApps = Engine.Settings.BlockedApps.Concat(_temporaryBlocks.Keys).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
        BlockedIps = Engine.Settings.BlockedIps.ToList(),
        FirewallAvailable = _firewall.IsAvailable,
        FirewallStatus = _firewall.Status
    };

    public List<ConnectionInfo> GetConnections() =>
        _connections.Values.OrderBy(c => c.ProcessName, StringComparer.OrdinalIgnoreCase).ThenBy(c => c.RemoteAddress).ToList();

    private static bool IsSystemBinary(string path) =>
        path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase);

    // ------------------------------------------------------------------ Surveillance

    private void Poll()
    {
        if (Interlocked.Exchange(ref _polling, 1) == 1)
        {
            return;
        }

        try
        {
            ReleaseFinishedCuts();
            var current = new HashSet<string>();
            foreach (var conn in TcpTable.GetConnections())
            {
                if (conn.State is not (5 or 3) || IPAddress.IsLoopback(conn.RemoteAddress) ||
                    conn.RemoteAddress.Equals(IPAddress.Any) || conn.RemoteAddress.Equals(IPAddress.IPv6Any) || conn.Pid <= 4)
                {
                    continue;
                }

                string key = $"{conn.Pid}|{conn.LocalAddress}:{conn.LocalPort}|{conn.RemoteAddress}:{conn.RemotePort}";
                current.Add(key);
                if (_connections.TryGetValue(key, out var existing))
                {
                    existing.State = conn.StateName;
                    continue;
                }

                var rec = Engine.Processes.Get(conn.Pid);
                string image = rec?.ImagePath ?? "";
                var info = new ConnectionInfo
                {
                    Pid = conn.Pid,
                    ProcessName = rec?.Name ?? $"PID {conn.Pid}",
                    ProcessPath = image,
                    Protocol = conn.IsV6 ? "TCP6" : "TCP",
                    LocalAddress = conn.LocalAddress.ToString(),
                    LocalPort = conn.LocalPort,
                    RemoteAddress = conn.RemoteAddress.ToString(),
                    RemotePort = conn.RemotePort,
                    State = conn.StateName,
                    Blocked = !string.IsNullOrEmpty(image) && _firewall.IsAppBlocked(image),
                    Trust = rec?.Trust?.Level ?? TrustLevel.Unknown
                };
                _connections[key] = info;
                Announce(rec, info, incoming: false);
            }

            foreach (var key in _connections.Keys)
            {
                if (!current.Contains(key))
                {
                    _connections.TryRemove(key, out _);
                }
            }
        }
        catch (Exception ex)
        {
            Log.LogDebug(ex, "Lecture de la table TCP impossible");
        }
        finally
        {
            Interlocked.Exchange(ref _polling, 0);
        }
    }

    /// <summary>Échange vu par le noyau : connexions trop brèves pour la table de Windows, et UDP.</summary>
    private void OnFlow(NetFlow flow)
    {
        if (!IPAddress.IsLoopback(flow.Remote) && IsPublic(flow.Remote) && flow.Pid > 4 && !(flow.Udp && flow.RemotePort is 53 or 123))
        {
            if (!flow.Incoming)
            {
                Engine.ProcessShield.OnFirstContact(flow.Pid);
            }

            Task.Run(() =>
            {
                try
                {
                    var rec = Engine.Processes.GetRecent(flow.Pid);
                    Announce(rec, new ConnectionInfo
                    {
                        Pid = flow.Pid,
                        ProcessName = flow.Name,
                        ProcessPath = flow.Path,
                        Protocol = flow.Udp ? "UDP" : "TCP",
                        LocalAddress = flow.Local.ToString(),
                        LocalPort = flow.LocalPort,
                        RemoteAddress = flow.Remote.ToString(),
                        RemotePort = flow.RemotePort,
                        State = flow.Incoming ? "Entrante" : "Sortante",
                        Trust = rec?.Trust?.Level ?? TrustLevel.Unknown
                    }, flow.Incoming);
                }
                catch (Exception ex)
                {
                    Log.LogDebug(ex, "Échange réseau non jugé");
                }
            });
        }
    }

    /// <summary>Note une connexion (une seule fois, qu'elle vienne de la table de Windows ou du noyau) et la juge.</summary>
    private void Announce(ProcessRecord? rec, ConnectionInfo info, bool incoming)
    {
        string key = $"{info.Pid}|{(info.Protocol.StartsWith("UDP", StringComparison.Ordinal) ? "U" : info.LocalPort)}|{info.RemoteAddress}:{info.RemotePort}";
        if (!_announced.TryAdd(key, DateTime.UtcNow))
        {
            return;
        }

        if (_announced.Count > 10_000)
        {
            _announced.Clear();
        }

        CountEvent();
        Engine.IncrementConnectionsMonitored();
        Engine.Activity.Publish(new ActivityEvent
        {
            Kind = ActivityKind.Network,
            Severity = Severity.Info,
            Title = $"Connexion : {info.ProcessName} {(incoming ? "←" : "→")} {info.RemoteAddress}:{info.RemotePort}",
            Detail = $"{info.Protocol} {info.State}",
            ProcessName = info.ProcessName,
            Pid = info.Pid,
            Path = info.ProcessPath,
            ShieldId = Id
        });
        if (rec is not null)
        {
            Inspect(rec, info);
        }
    }

    private void Inspect(ProcessRecord rec, ConnectionInfo info)
    {
        if (Engine.Exclusions.IsProcessExcluded(rec.ImagePath))
        {
            return;
        }

        if (_fileBlocklist.Contains(info.RemoteAddress) || Engine.Settings.BlockedIps.Contains(info.RemoteAddress))
        {
            Engine.Activity.Publish(new ActivityEvent
            {
                Kind = ActivityKind.Network,
                Severity = Severity.High,
                Title = $"Connexion vers une adresse bloquée : {info.RemoteAddress}",
                Detail = $"{rec.Name} — la connexion existait avant le blocage ou le pare-feu est indisponible.",
                ProcessName = rec.Name,
                Pid = rec.Pid,
                Path = rec.ImagePath,
                ShieldId = Id
            });
            if (!_firewall.IsAvailable)
            {
                Firewall.Warn(ThreatNotice.Passing(rec.ImagePath, info.RemoteAddress), "passage|" + rec.ImagePath, TimeSpan.FromHours(1));
            }
        }

        if (RemoteControlPorts.Contains(info.RemotePort) && !Engine.Processes.IsProven(rec) &&
            ScanEngine.IsHighRiskLocation(rec.ImagePath))
        {
            string alertKey = rec.ImagePath + "|" + info.RemotePort;
            if (_alerted.TryGetValue(alertKey, out var last) && (DateTime.UtcNow - last).TotalHours < 1)
            {
                return;
            }

            _alerted[alertKey] = DateTime.UtcNow;
            _alerted.ForgetOld(TimeSpan.FromHours(1));
            Engine.Response.HandleProcessThreat(rec, 55, "Rempart:Network/RemoteControlPort", ThreatCategory.Backdoor,
                $"{rec.Name} (éditeur inconnu, lancé depuis un dossier à risque) se connecte au port {info.RemotePort}, typique des outils de prise de contrôle à distance.",
                this, quarantineImage: false, suspendOnSuspicious: false);
        }
    }
}
