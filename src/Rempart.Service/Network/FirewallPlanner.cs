using System.Net;
using System.Net.Sockets;
using Rempart.Core.Models;
using Rempart.Core.Util;

namespace Rempart.Service.Network;

/// <summary>Origine d'un filtre : sert à expliquer chaque blocage à l'utilisateur.</summary>
internal enum FilterSource
{
    Loopback,
    Mode,
    Rule,
    List,
    Protection,
    App,
    Essential,
    AutoAllowed,
    Incoming,
    Default,

    /// <summary>Hors de la page « Pare-feu » : adresse dangereuse connue ou programme que Rempart a privé d'Internet.</summary>
    Threat
}

/// <summary>Un filtre à poser dans Windows : une couche (sens + version d'IP), des conditions, une décision.</summary>
internal sealed class PlannedFilter
{
    public required bool Outgoing { get; init; }
    public required bool V6 { get; init; }
    public required NetAction Action { get; init; }
    public required FilterSource Source { get; init; }
    public required string Reason { get; init; }
    public string RuleId { get; init; } = "";
    public bool Log { get; init; } = true;
    public ulong Weight { get; set; }
    public bool LoopbackOnly { get; init; }
    public string? Program { get; init; }
    public byte? Protocol { get; init; }
    public IReadOnlyList<(ushort Low, ushort High)> LocalPorts { get; init; } = Array.Empty<(ushort, ushort)>();
    public IReadOnlyList<(ushort Low, ushort High)> RemotePorts { get; init; } = Array.Empty<(ushort, ushort)>();
    public IReadOnlyList<(uint Low, uint High)> V4Addresses { get; init; } = Array.Empty<(uint, uint)>();
    public IReadOnlyList<(byte[] Address, int Prefix)> V6Addresses { get; init; } = Array.Empty<(byte[], int)>();
}

/// <summary>Paquet décrit pour l'auto-test : le planificateur dit ce qui lui arriverait.</summary>
internal sealed record PacketProbe(bool Outgoing, string Program, byte Protocol, string Remote, int LocalPort, int RemotePort);

/// <summary>Contexte utile à la traduction des règles en filtres.</summary>
internal sealed class PlanContext
{
    public DateTime NowUtc { get; init; } = DateTime.UtcNow;

    /// <summary>Programmes connus (vus sur le réseau ou en cours) : servent aux jokers et aux règles par éditeur.</summary>
    public IReadOnlyDictionary<string, string?> KnownPrograms { get; init; } = new Dictionary<string, string?>();

    /// <summary>Programmes autorisés d'office (signés) en mode Demander / Strict.</summary>
    public IReadOnlyCollection<string> AutoAllowed { get; init; } = Array.Empty<string>();

    /// <summary>Programmes ayant épuisé leur volume du jour.</summary>
    public IReadOnlyCollection<string> OverQuota { get; init; } = Array.Empty<string>();

    /// <summary>Programmes remplacés depuis leur autorisation : leur « Autoriser » ne vaut plus.</summary>
    public IReadOnlyCollection<string> Replaced { get; init; } = Array.Empty<string>();

    /// <summary>Programme de Rempart : jamais coupé (mise à jour des signatures demandée par l'utilisateur).</summary>
    public string? SelfPath { get; init; }
}

/// <summary>
/// Traduit la configuration (modes, règles, programmes, protections, listes) en filtres ordonnés, sans toucher au système :
/// le même code sert au pare-feu réel et à l'auto-test.
/// Ordre de décision : ce PC lui-même, mode coupé, règles personnalisées, listes, protections, programmes, composants
/// essentiels, entrées refusées, réseau local, défaut du mode.
/// </summary>
internal static class FirewallPlanner
{
    private const byte Tcp = 6, Udp = 17, Icmp4 = 1, Icmp6 = 58;
    private const int ListChunk = 200;

    private static readonly string SystemRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    private static readonly string Svchost = Path.Combine(SystemRoot, @"System32\svchost.exe");

    public static List<PlannedFilter> Build(FirewallConfig config, PlanContext context)
    {
        var filters = new List<PlannedFilter>();
        if (!config.Enabled)
        {
            return filters;
        }

        // Ce PC avec lui-même : jamais coupé (des dizaines de programmes en dépendent).
        Add(filters, NetDirection.Both, NetAction.Allow, FilterSource.Loopback, "Ce PC", loopback: true, log: false);

        if (config.Mode is FirewallMode.Offline or FirewallMode.LanOnly)
        {
            if (config.Mode == FirewallMode.LanOnly)
            {
                Add(filters, NetDirection.Both, NetAction.Block, FilterSource.Mode, "Mode Réseau local", addresses: NetAddresses.Internet, ruleId: "mode");
            }
            else
            {
                Add(filters, NetDirection.Both, NetAction.Block, FilterSource.Mode, "Mode Hors ligne", ruleId: "mode");
            }
        }

        foreach (var rule in config.Rules.Where(r => r.IsActive(context.NowUtc)))
        {
            AddRule(filters, rule, context);
        }

        foreach (var list in config.Lists.Where(l => l.Enabled && l.Entries.Count > 0))
        {
            var set = NetAddresses.ParseLenient(list.Entries, out _);
            foreach (var v4 in set.V4.Chunk(ListChunk))
            {
                AddAddresses(filters, list, v4, Array.Empty<(byte[], int)>());
            }

            foreach (var v6 in set.V6.Chunk(ListChunk))
            {
                AddAddresses(filters, list, Array.Empty<(uint, uint)>(), v6);
            }
        }

        foreach (string id in config.Protections)
        {
            if (FirewallCatalog.Protections.FirstOrDefault(p => p.Id == id) is { } protection)
            {
                AddProtection(filters, protection);
            }
        }

        foreach (var app in config.Apps)
        {
            AddApp(filters, app, context);
        }

        if (config.Mode is FirewallMode.Ask or FirewallMode.Strict)
        {
            AddEssentials(filters, context);
            foreach (string path in context.AutoAllowed)
            {
                Add(filters, NetDirection.Both, NetAction.Allow, FilterSource.AutoAllowed, "Autorisé d'office (signé)", program: path, log: false);
            }
        }

        if (config.BlockIncomingInternet)
        {
            Add(filters, NetDirection.In, NetAction.Block, FilterSource.Incoming, "Entrées depuis Internet refusées", addresses: NetAddresses.Internet, ruleId: "in-internet");
        }

        if (config.BlockIncomingLan)
        {
            foreach (var (protocol, ports) in new[] { (Udp, "67,68,546,547") })
            {
                Add(filters, NetDirection.In, NetAction.Allow, FilterSource.Essential, "Adresse réseau (DHCP)", protocol: protocol, localPorts: NetPorts.Parse(ports), log: false);
            }

            foreach (byte protocol in new[] { Tcp, Udp })
            {
                Add(filters, NetDirection.In, NetAction.Block, FilterSource.Incoming, "Entrées depuis le réseau local refusées", addresses: NetAddresses.Lan, protocol: protocol, ruleId: "in-lan");
            }
        }

        if (config.Mode is FirewallMode.Ask or FirewallMode.Strict)
        {
            string reason = config.Mode == FirewallMode.Ask ? "En attente de votre décision" : "Mode Strict : programme non autorisé";
            if (config.AllowLan)
            {
                Add(filters, NetDirection.Both, NetAction.Allow, FilterSource.Essential, "Réseau local autorisé", addresses: NetAddresses.Lan, log: false);
            }

            Add(filters, NetDirection.Out, NetAction.Block, FilterSource.Default, reason, ruleId: "default");
            if (config.Mode == FirewallMode.Strict || config.AskIncoming)
            {
                Add(filters, NetDirection.In, NetAction.Block, FilterSource.Default, reason, ruleId: "default");
            }
        }

        // Plus un filtre est tôt dans la liste, plus il pèse : le premier qui correspond décide.
        // Poids explicites sous 2^60 : la plage que Windows documente pour les poids 64 bits.
        ulong weight = 0x0FFF_0000_0000_0000;
        foreach (var filter in filters)
        {
            filter.Weight = weight;
            weight -= 0x10000;
        }

        return filters;
    }

    private static void AddRule(List<PlannedFilter> filters, NetRule rule, PlanContext context)
    {
        NetAddresses addresses;
        List<(ushort, ushort)> local, remote;
        try
        {
            addresses = NetAddresses.Parse(rule.Remote);
            local = NetPorts.Parse(rule.LocalPorts);
            remote = NetPorts.Parse(rule.RemotePorts);
        }
        catch (FormatException)
        {
            return; // règle illisible (fichier modifié à la main) : ignorée plutôt que mal appliquée
        }

        string name = rule.Name.Length > 0 ? rule.Name : "sans nom";
        foreach (string? program in ResolvePrograms(rule.Program, context))
        {
            foreach (byte? protocol in Protocols(rule.Protocol))
            {
                Add(filters, rule.Direction, rule.Action, FilterSource.Rule, $"Règle « {name} »", program, protocol, local, remote, addresses, ruleId: rule.Id, log: rule.Log);
            }
        }
    }

    private static void AddAddresses(List<PlannedFilter> filters, NetIpList list, (uint Low, uint High)[] v4, (byte[] Address, int Prefix)[] v6)
    {
        foreach (bool outgoing in Directions(list.Direction))
        {
            filters.Add(new PlannedFilter
            {
                Outgoing = outgoing, V6 = v6.Length > 0, Action = NetAction.Block, Source = FilterSource.List, Reason = $"Liste « {list.Name} »", RuleId = list.Id,
                V4Addresses = v4, V6Addresses = v6
            });
        }
    }

    private static void AddProtection(List<PlannedFilter> filters, NetProtection protection)
    {
        foreach (var rule in protection.Rules)
        {
            var programs = rule.Programs is null ? new string?[] { null } : rule.Programs.Select(p => (string?)Environment.ExpandEnvironmentVariables(p)).ToArray();
            foreach (string? program in programs)
            {
                foreach (byte? protocol in Protocols(rule.Protocol))
                {
                    Add(filters, rule.Direction, NetAction.Block, FilterSource.Protection, $"Protection « {protection.Title} »", program, protocol,
                        NetPorts.Parse(rule.LocalPorts), NetPorts.Parse(rule.RemotePorts), NetAddresses.Parse(rule.Remote), ruleId: protection.Id);
                }
            }
        }
    }

    private static void AddApp(List<PlannedFilter> filters, AppNetRule app, PlanContext context)
    {
        if (app.ExpiresUtc is { } expires && expires <= context.NowUtc)
        {
            return;
        }

        bool over = context.OverQuota.Contains(app.Path, StringComparer.OrdinalIgnoreCase);
        bool outside = app.Schedule is { } schedule && !schedule.IsActive(context.NowUtc.ToLocalTime());
        bool replaced = context.Replaced.Contains(app.Path, StringComparer.OrdinalIgnoreCase);
        foreach (string? program in ResolvePrograms(app.Path, context))
        {
            string name = Path.GetFileNameWithoutExtension(program ?? app.Path);
            void Filter(NetDirection direction, NetAction action, string reason, NetAddresses? addresses = null) =>
                Add(filters, direction, action, FilterSource.App, reason, program, addresses: addresses, ruleId: "app:" + app.Path);

            if (over)
            {
                Filter(NetDirection.Both, NetAction.Block, $"{name} : volume du jour épuisé ({app.DailyQuotaMB} Mo)");
                continue;
            }

            if (outside)
            {
                Filter(NetDirection.Both, NetAction.Block, $"{name} : en dehors de ses heures ({app.Schedule!.From} – {app.Schedule.To})");
                continue;
            }

            switch (app.Policy)
            {
                case AppNetPolicy.Block:
                    Filter(NetDirection.Both, NetAction.Block, $"{name} : bloqué par vous");
                    break;
                case AppNetPolicy.LanOnly:
                    Filter(NetDirection.Both, NetAction.Allow, $"{name} : réseau local seulement", NetAddresses.Lan);
                    Filter(NetDirection.Both, NetAction.Block, $"{name} : réseau local seulement");
                    break;
                case AppNetPolicy.InternetOnly:
                    Filter(NetDirection.Both, NetAction.Block, $"{name} : Internet seulement", NetAddresses.Lan);
                    Filter(NetDirection.Both, NetAction.Allow, $"{name} : Internet seulement");
                    break;
                case AppNetPolicy.OutOnly:
                    Filter(NetDirection.In, NetAction.Block, $"{name} : sorties seulement");
                    Filter(NetDirection.Out, NetAction.Allow, $"{name} : sorties seulement");
                    break;
                case AppNetPolicy.InOnly:
                    Filter(NetDirection.Out, NetAction.Block, $"{name} : entrées seulement");
                    Filter(NetDirection.In, NetAction.Allow, $"{name} : entrées seulement");
                    break;
                case AppNetPolicy.Allow when !replaced:
                    Filter(NetDirection.Both, NetAction.Allow, $"{name} : autorisé par vous");
                    break;
            }
        }
    }

    /// <summary>Sans ces échanges, Windows n'a plus ni adresse réseau ni traduction des noms.</summary>
    private static void AddEssentials(List<PlannedFilter> filters, PlanContext context)
    {
        Add(filters, NetDirection.Both, NetAction.Allow, FilterSource.Essential, "Adresse réseau (DHCP)", Svchost, Udp, remotePorts: NetPorts.Parse("67,68,546,547"), log: false);
        Add(filters, NetDirection.Both, NetAction.Allow, FilterSource.Essential, "Noms de domaine (DNS)", Svchost, Udp, remotePorts: NetPorts.Parse("53"), log: false);
        Add(filters, NetDirection.Both, NetAction.Allow, FilterSource.Essential, "Noms de domaine (DNS)", Svchost, Tcp, remotePorts: NetPorts.Parse("53"), log: false);
        foreach (byte icmp in new[] { Icmp4, Icmp6 })
        {
            foreach (bool outgoing in new[] { true, false })
            {
                filters.Add(new PlannedFilter
                {
                    Outgoing = outgoing, V6 = icmp == Icmp6, Action = NetAction.Allow, Source = FilterSource.Essential, Reason = "Contrôle du réseau (ICMP)", Protocol = icmp, Log = false
                });
            }
        }

        if (context.SelfPath is { Length: > 0 } self)
        {
            Add(filters, NetDirection.Both, NetAction.Allow, FilterSource.Essential, "Rempart", self, log: false);
        }
    }

    /// <summary>Chemins visés par un champ « programme » : tel quel, joker, ou tous les programmes d'un éditeur.</summary>
    private static IEnumerable<string?> ResolvePrograms(string program, PlanContext context)
    {
        if (program.Length == 0)
        {
            return new string?[] { null };
        }

        if (FirewallConfig.IsPublisher(program, out string publisher))
        {
            return context.KnownPrograms.Where(k => k.Value?.Contains(publisher, StringComparison.OrdinalIgnoreCase) == true).Select(k => (string?)k.Key).ToList();
        }

        string path = Environment.ExpandEnvironmentVariables(program);
        if (Wildcard.HasWildcards(path))
        {
            var regex = Wildcard.ToRegex(path);
            return context.KnownPrograms.Keys.Where(k => regex.IsMatch(k)).Select(k => (string?)k).ToList();
        }

        return new string?[] { path };
    }

    private static IEnumerable<byte?> Protocols(NetProtocol protocol) => protocol switch
    {
        NetProtocol.Tcp => new byte?[] { Tcp },
        NetProtocol.Udp => new byte?[] { Udp },
        NetProtocol.Icmp => new byte?[] { Icmp4 },
        _ => new byte?[] { null }
    };

    private static IEnumerable<bool> Directions(NetDirection direction) => direction switch
    {
        NetDirection.Out => new[] { true },
        NetDirection.In => new[] { false },
        _ => new[] { true, false }
    };

    private static void Add(List<PlannedFilter> filters, NetDirection direction, NetAction action, FilterSource source, string reason, string? program = null,
        byte? protocol = null, IReadOnlyList<(ushort, ushort)>? localPorts = null, IReadOnlyList<(ushort, ushort)>? remotePorts = null, NetAddresses? addresses = null,
        bool loopback = false, string ruleId = "", bool log = true)
    {
        bool restricted = addresses is { Any: false };
        bool ping = protocol == Icmp4;
        foreach (bool outgoing in Directions(direction))
        {
            foreach (bool v6 in new[] { false, true })
            {
                if (restricted && (v6 ? addresses!.V6.Count : addresses!.V4.Count) == 0)
                {
                    continue;
                }

                // ICMP : seule la demande de « ping » est visée (type 8 en IPv4, 128 en IPv6) ; couper le reste casserait IPv6.
                ushort type = v6 ? (ushort)128 : (ushort)8;
                filters.Add(new PlannedFilter
                {
                    Outgoing = outgoing,
                    V6 = v6,
                    Action = action,
                    Source = source,
                    Reason = reason,
                    RuleId = ruleId,
                    Log = log,
                    LoopbackOnly = loopback,
                    Program = program,
                    Protocol = ping && v6 ? Icmp6 : protocol,
                    LocalPorts = ping ? new[] { (type, type) } : localPorts ?? Array.Empty<(ushort, ushort)>(),
                    RemotePorts = remotePorts ?? Array.Empty<(ushort, ushort)>(),
                    V4Addresses = restricted && !v6 ? addresses!.V4 : Array.Empty<(uint, uint)>(),
                    V6Addresses = restricted && v6 ? addresses!.V6 : Array.Empty<(byte[], int)>()
                });
            }
        }
    }

    /// <summary>Décision pour un paquet donné (auto-test et bouton « Tester une connexion »). Null : rien ne s'y oppose.</summary>
    public static PlannedFilter? Evaluate(IEnumerable<PlannedFilter> filters, PacketProbe packet)
    {
        var ip = IPAddress.Parse(packet.Remote);
        bool v6 = ip.AddressFamily == AddressFamily.InterNetworkV6;
        foreach (var f in filters.OrderByDescending(f => f.Weight))
        {
            if (f.Outgoing != packet.Outgoing || f.V6 != v6 || f.LoopbackOnly && !IPAddress.IsLoopback(ip) ||
                f.Program is not null && !f.Program.Equals(packet.Program, StringComparison.OrdinalIgnoreCase) ||
                f.Protocol is { } protocol && protocol != packet.Protocol ||
                f.LocalPorts.Count > 0 && !f.LocalPorts.Any(p => packet.LocalPort >= p.Low && packet.LocalPort <= p.High) ||
                f.RemotePorts.Count > 0 && !f.RemotePorts.Any(p => packet.RemotePort >= p.Low && packet.RemotePort <= p.High))
            {
                continue;
            }

            if (f.V4Addresses.Count > 0)
            {
                uint value = NetAddresses.ToUInt(ip);
                if (!f.V4Addresses.Any(a => value >= a.Low && value <= a.High))
                {
                    continue;
                }
            }

            if (f.V6Addresses.Count > 0)
            {
                byte[] bytes = ip.GetAddressBytes();
                if (!f.V6Addresses.Any(a => SamePrefix(bytes, a.Address, a.Prefix)))
                {
                    continue;
                }
            }

            return f;
        }

        return null;
    }

    private static bool SamePrefix(byte[] a, byte[] b, int prefix)
    {
        for (int bit = 0; bit < prefix; bit++)
        {
            int mask = 0x80 >> (bit % 8);
            if ((a[bit / 8] & mask) != (b[bit / 8] & mask))
            {
                return false;
            }
        }

        return true;
    }
}
