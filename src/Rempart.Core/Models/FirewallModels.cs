using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Serialization;

namespace Rempart.Core.Models;

/// <summary>Comportement général du pare-feu Rempart, du plus ouvert au plus fermé.</summary>
public enum FirewallMode
{
    /// <summary>Tout passe, sauf ce qui est bloqué.</summary>
    Normal,

    /// <summary>Un programme inconnu qui veut sortir est retenu et vous décidez.</summary>
    Ask,

    /// <summary>Seuls les programmes autorisés sortent ; les autres sont refusés en silence.</summary>
    Strict,

    /// <summary>Réseau local seulement : plus aucun accès à Internet.</summary>
    LanOnly,

    /// <summary>Plus aucun trafic, ni entrant ni sortant.</summary>
    Offline
}

public enum NetAction
{
    Allow,
    Block
}

public enum NetDirection
{
    Both,
    Out,
    In
}

public enum NetProtocol
{
    Any,
    Tcp,
    Udp,
    Icmp
}

/// <summary>Ce qu'un programme a le droit de faire sur le réseau.</summary>
public enum AppNetPolicy
{
    Default,
    Allow,
    Block,
    LanOnly,
    InternetOnly,
    OutOnly,
    InOnly
}

/// <summary>Plage horaire hebdomadaire (jours + heures, une plage peut passer minuit).</summary>
public sealed class NetSchedule
{
    /// <summary>Jours actifs : bit 0 = lundi … bit 6 = dimanche.</summary>
    public int Days { get; set; } = 0x7F;

    public string From { get; set; } = "00:00";
    public string To { get; set; } = "24:00";

    public bool IsActive(DateTime local)
    {
        int from = Minutes(From, 0), to = Minutes(To, 1440);
        int now = local.Hour * 60 + local.Minute;
        bool Day(int offset) => (Days & (1 << (((int)local.AddDays(offset).DayOfWeek + 6) % 7))) != 0;
        return from < to ? Day(0) && now >= from && now < to
            : from == to ? Day(0)
            : Day(0) && now >= from || Day(-1) && now < to; // « 22:00 → 07:00 »
    }

    public static int Minutes(string? text, int fallback)
    {
        var parts = (text ?? "").Split(':', 'h', 'H');
        return parts.Length == 2 && int.TryParse(parts[0], out int h) && int.TryParse(parts[1].Length == 0 ? "0" : parts[1], out int m) &&
               h is >= 0 and <= 24 && m is >= 0 and < 60 ? Math.Min(1440, h * 60 + m) : fallback;
    }
}

/// <summary>Règle de pare-feu personnalisée. Les règles sont lues de haut en bas : la première qui correspond décide.</summary>
public sealed class NetRule
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public NetAction Action { get; set; } = NetAction.Block;
    public NetDirection Direction { get; set; } = NetDirection.Out;
    public NetProtocol Protocol { get; set; } = NetProtocol.Any;

    /// <summary>Programme visé : chemin complet (jokers * acceptés), ou « éditeur:Nom ». Vide = tous les programmes.</summary>
    public string Program { get; set; } = "";

    /// <summary>« 80, 443, 6000-7000 » ; vide = tous.</summary>
    public string LocalPorts { get; set; } = "";
    public string RemotePorts { get; set; } = "";

    /// <summary>« 1.2.3.4, 10.0.0.0/8, 1.1.1.1-1.1.1.9, LAN, Internet » ; vide = partout.</summary>
    public string Remote { get; set; } = "";

    public NetSchedule? Schedule { get; set; }
    public DateTime? ExpiresUtc { get; set; }
    public bool Log { get; set; } = true;
    public string Note { get; set; } = "";
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;

    public bool IsActive(DateTime utc) => Enabled && (ExpiresUtc is null || ExpiresUtc > utc) && (Schedule is null || Schedule.IsActive(utc.ToLocalTime()));
}

/// <summary>Droits réseau d'un programme.</summary>
public sealed class AppNetRule
{
    public string Path { get; set; } = "";
    public AppNetPolicy Policy { get; set; } = AppNetPolicy.Allow;
    public string Note { get; set; } = "";

    /// <summary>« vous » ou « question » (réponse donnée à une demande).</summary>
    public string Source { get; set; } = "vous";

    public DateTime? ExpiresUtc { get; set; }

    /// <summary>Volume autorisé par jour (Mo, envoi + réception) ; 0 = illimité.</summary>
    public int DailyQuotaMB { get; set; }

    /// <summary>Identité au moment de l'autorisation (« signature:… » ou « empreinte:… ») : un programme remplacé n'est plus autorisé.</summary>
    public string Identity { get; set; } = "";

    /// <summary>Heures où le programme a accès au réseau ; null = toujours.</summary>
    public NetSchedule? Schedule { get; set; }

    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
}

/// <summary>Liste d'adresses bloquées (adresses, plages, réseaux), importable et exportable.</summary>
public sealed class NetIpList
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public NetDirection Direction { get; set; } = NetDirection.Both;
    public List<string> Entries { get; set; } = new();
}

/// <summary>Configuration complète du pare-feu (C:\ProgramData\Rempart\firewall.json).</summary>
public sealed class FirewallConfig
{
    /// <summary>Numéro de version : empêche deux fenêtres d'écraser mutuellement leurs changements.</summary>
    public int Revision { get; set; }

    public bool Enabled { get; set; } = true;
    public FirewallMode Mode { get; set; } = FirewallMode.Normal;

    /// <summary>Mode temporaire : retour automatique à <see cref="ModeAfter"/> à cette heure.</summary>
    public DateTime? ModeUntilUtc { get; set; }
    public FirewallMode ModeAfter { get; set; } = FirewallMode.Normal;

    /// <summary>Modes Demander / Strict : composants Windows signés Microsoft autorisés d'office (hors terminaux et interpréteurs).</summary>
    public bool AllowMicrosoft { get; set; } = true;

    /// <summary>Modes Demander / Strict : logiciels signés par un éditeur reconnu autorisés d'office.</summary>
    public bool AllowSigned { get; set; } = true;

    /// <summary>Modes Demander / Strict : le réseau local reste libre.</summary>
    public bool AllowLan { get; set; } = true;

    /// <summary>Mode Demander : demander aussi pour les connexions entrantes.</summary>
    public bool AskIncoming { get; set; }

    /// <summary>Refuser toute connexion entrante venant d'Internet.</summary>
    public bool BlockIncomingInternet { get; set; }

    /// <summary>Refuser toute connexion entrante venant du réseau local.</summary>
    public bool BlockIncomingLan { get; set; }

    /// <summary>
    /// Notification quand le pare-feu arrête une menace : adresse connue pour servir à des virus, programme privé d'Internet par
    /// Rempart, canal de virus, balayage de ports. Au plus une par programme et par heure (par jour s'il est signé).
    /// </summary>
    public bool NotifyThreats { get; set; } = true;

    /// <summary>Notification quand une connexion est bloquée, quelle que soit la raison (au plus une par programme et par heure).</summary>
    public bool NotifyBlocked { get; set; }

    /// <summary>Notification quand un programme inconnu se connecte pour la première fois (mode Normal).</summary>
    public bool NotifyNewApps { get; set; }

    /// <summary>Journal des refus complet : active l'audit « Plateforme de filtrage » de Windows tant que Rempart tourne.</summary>
    public bool DetailedJournal { get; set; } = true;

    /// <summary>Riposte : une adresse qui balaie les ports de ce PC est bloquée une heure.</summary>
    public bool AutoBlockScanners { get; set; } = true;

    /// <summary>Gardien : retire les filtres posés par un autre programme pour couper Rempart ou l'antivirus d'Internet.</summary>
    public bool GuardSecurity { get; set; } = true;

    public List<NetRule> Rules { get; set; } = new();
    public List<AppNetRule> Apps { get; set; } = new();
    public List<string> Protections { get; set; } = new();
    public List<NetIpList> Lists { get; set; } = new();
    public List<string> BlockedSites { get; set; } = new();

    public static FirewallConfig CreateDefault() => new()
    {
        Protections = FirewallCatalog.Protections.Where(p => p.DefaultOn).Select(p => p.Id).ToList()
    };

    public FirewallConfig Clone() =>
        System.Text.Json.JsonSerializer.Deserialize<FirewallConfig>(System.Text.Json.JsonSerializer.Serialize(this, Ipc.IpcProtocol.Json), Ipc.IpcProtocol.Json)!;

    /// <summary>Remet en ordre et vérifie ; lève une erreur lisible si une règle n'a pas de sens.</summary>
    public void Validate()
    {
        Rules ??= new();
        Apps ??= new();
        Protections ??= new();
        Lists ??= new();
        BlockedSites ??= new();
        foreach (var rule in Rules)
        {
            string label = rule.Name.Length == 0 ? "sans nom" : rule.Name;
            try
            {
                NetAddresses.Parse(rule.Remote);
                NetPorts.Parse(rule.LocalPorts);
                NetPorts.Parse(rule.RemotePorts);
            }
            catch (FormatException ex)
            {
                throw new ArgumentException($"Règle « {label} » : {ex.Message}");
            }

            if (rule.Protocol == NetProtocol.Icmp && (rule.LocalPorts.Trim().Length > 0 || rule.RemotePorts.Trim().Length > 0))
            {
                throw new ArgumentException($"Règle « {label} » : le ping (ICMP) n'utilise pas de port.");
            }

            rule.Program = rule.Program.Trim().Trim('"');
            if (rule.Program.Length > 0 && !IsPublisher(rule.Program, out _) && (rule.Program.Length < 4 || rule.Program[1] != ':' && rule.Program[0] is not ('%' or '*')))
            {
                throw new ArgumentException($"Règle « {label} » : indique le chemin complet du programme (par exemple C:\\Programmes\\app.exe) ou « éditeur:Nom ».");
            }
        }

        foreach (var list in Lists)
        {
            list.Entries = list.Entries.Select(e => e.Split('#')[0].Trim()).Where(e => e.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).Take(50_000).ToList();
        }

        Apps = Apps.Where(a => a.Path.Length > 3).GroupBy(a => a.Path, StringComparer.OrdinalIgnoreCase).Select(g => g.Last()).ToList();
        Protections = Protections.Distinct().Where(id => FirewallCatalog.Protections.Any(p => p.Id == id)).ToList();
        BlockedSites = BlockedSites.Select(CleanDomain).Where(d => d.Length > 3 && d.Contains('.')).Distinct(StringComparer.OrdinalIgnoreCase).Take(20_000).ToList();
    }

    /// <summary>« éditeur:Mozilla » → « Mozilla ».</summary>
    public static bool IsPublisher(string program, out string publisher)
    {
        foreach (string prefix in new[] { "éditeur:", "editeur:", "signature:" })
        {
            if (program.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                publisher = program[prefix.Length..].Trim();
                return publisher.Length > 0;
            }
        }

        publisher = "";
        return false;
    }

    public static string CleanDomain(string text)
    {
        string d = (text ?? "").Split('#')[0].Trim().ToLowerInvariant();
        int scheme = d.IndexOf("://", StringComparison.Ordinal);
        if (scheme >= 0)
        {
            d = d[(scheme + 3)..];
        }

        // « 0.0.0.0 domaine » (format des listes publiques)
        var parts = d.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        d = parts.Length > 1 && IPAddress.TryParse(parts[0], out _) ? parts[1] : parts.Length > 0 ? parts[0] : "";
        d = d.Split('/', ':', '?')[0].Trim('.', '*', '|', '^');
        return d.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_') ? d : "";
    }

    /// <summary>La nouvelle configuration protège-t-elle moins que l'ancienne ? (code de protection exigé)</summary>
    public static bool Weakens(FirewallConfig before, FirewallConfig after) =>
        before.Enabled && !after.Enabled ||
        after.Mode < before.Mode ||
        before.BlockIncomingInternet && !after.BlockIncomingInternet ||
        before.BlockIncomingLan && !after.BlockIncomingLan ||
        before.AutoBlockScanners && !after.AutoBlockScanners || before.GuardSecurity && !after.GuardSecurity ||
        !before.AllowMicrosoft && after.AllowMicrosoft || !before.AllowSigned && after.AllowSigned || !before.AllowLan && after.AllowLan ||
        before.Protections.Except(after.Protections).Any() ||
        before.BlockedSites.Except(after.BlockedSites, StringComparer.OrdinalIgnoreCase).Any() ||
        before.Lists.Where(l => l.Enabled).Any(l => after.Lists.FirstOrDefault(x => x.Id == l.Id) is not { Enabled: true } n || l.Entries.Except(n.Entries).Any()) ||
        before.Rules.Where(r => r.Enabled && r.Action == NetAction.Block).Any(r => after.Rules.FirstOrDefault(x => x.Id == r.Id) is not { Enabled: true, Action: NetAction.Block }) ||
        after.Rules.Any(r => r.Enabled && r.Action == NetAction.Allow && before.Rules.All(x => x.Id != r.Id || !x.Enabled || x.Action != NetAction.Allow)) ||
        before.Apps.Where(a => a.Policy is not (AppNetPolicy.Allow or AppNetPolicy.Default))
            .Any(a => after.Apps.FirstOrDefault(x => x.Path.Equals(a.Path, StringComparison.OrdinalIgnoreCase)) is not { } n || n.Policy is AppNetPolicy.Allow or AppNetPolicy.Default);
}

/// <summary>Programme inconnu retenu en attendant une décision (mode Demander).</summary>
public sealed class NetPrompt
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Path { get; set; } = "";
    public string Name { get; set; } = "";
    public NetDirection Direction { get; set; } = NetDirection.Out;
    public string Protocol { get; set; } = "TCP";
    public string Remote { get; set; } = "";
    public int Port { get; set; }
    public TrustLevel Trust { get; set; }
    public string? Signer { get; set; }
    public DateTime FirstUtc { get; set; } = DateTime.UtcNow;
    public int Attempts { get; set; } = 1;
}

/// <summary>Connexion refusée par le pare-feu.</summary>
public sealed class BlockedConnection
{
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
    public string Path { get; set; } = "";
    public string Name { get; set; } = "";
    public NetDirection Direction { get; set; }
    public string Protocol { get; set; } = "";
    public string LocalAddress { get; set; } = "";
    public int LocalPort { get; set; }
    public string RemoteAddress { get; set; } = "";
    public int RemotePort { get; set; }

    /// <summary>Pourquoi : nom de la règle, de la protection ou du mode.</summary>
    public string Reason { get; set; } = "";
    public string RuleId { get; set; } = "";
    public int Count { get; set; } = 1;
}

/// <summary>Trafic d'un programme.</summary>
public sealed class AppTraffic
{
    public string Path { get; set; } = "";
    public string Name { get; set; } = "";
    public long Sent { get; set; }
    public long Received { get; set; }
    public double SentPerSecond { get; set; }
    public double ReceivedPerSecond { get; set; }
    public long TodaySent { get; set; }
    public long TodayReceived { get; set; }
    public int Connections { get; set; }
    public int Processes { get; set; }
    public TrustLevel Trust { get; set; }
    public string? Signer { get; set; }
    public AppNetPolicy Policy { get; set; }
    public bool AutoAllowed { get; set; }
    public bool QuotaReached { get; set; }
    public DateTime LastUtc { get; set; }
}

public sealed class NetSample
{
    public double Sent { get; set; }
    public double Received { get; set; }
}

/// <summary>État du pare-feu envoyé à l'interface (chaque seconde quand la page est ouverte).</summary>
public sealed class FirewallState
{
    public bool Available { get; set; }
    public string StatusText { get; set; } = "";
    public string? Error { get; set; }
    public int Revision { get; set; }
    public int FilterCount { get; set; }
    public double SentPerSecond { get; set; }
    public double ReceivedPerSecond { get; set; }
    public long TodaySent { get; set; }
    public long TodayReceived { get; set; }
    public int Connections { get; set; }
    public int BlockedToday { get; set; }
    public List<NetSample> History { get; set; } = new();
    public List<AppTraffic> Apps { get; set; } = new();
    public List<NetPrompt> Prompts { get; set; } = new();
    public Dictionary<string, long> Hits { get; set; } = new();

    /// <summary>Gardien anti-sabotage et riposte : ce qu'ils ont fait depuis le démarrage.</summary>
    public string GuardText { get; set; } = "";
    public int ScannersBlocked { get; set; }
    public int SabotagesRemoved { get; set; }

    /// <summary>Le journal des refus reçoit-il bien les événements de Windows ?</summary>
    public string JournalText { get; set; } = "";
}

/// <summary>Connexion ou port ouvert, avec son programme et son trafic.</summary>
public sealed class NetConnection
{
    public int Pid { get; set; }
    public string Name { get; set; } = "";
    public string Path { get; set; } = "";
    public string Protocol { get; set; } = "TCP";
    public string LocalAddress { get; set; } = "";
    public int LocalPort { get; set; }
    public string RemoteAddress { get; set; } = "";
    public int RemotePort { get; set; }
    public string State { get; set; } = "";
    public bool Listening { get; set; }
    public bool Incoming { get; set; }
    public long Sent { get; set; }
    public long Received { get; set; }
    public TrustLevel Trust { get; set; }
    public string? Signer { get; set; }

    /// <summary>« Internet », « Réseau local » ou « Ce PC ».</summary>
    public string Zone { get; set; } = "";
}

/// <summary>Information à montrer (programme bloqué, nouveau programme sur le réseau).</summary>
public sealed class FirewallNotice
{
    public string Title { get; set; } = "";
    public string Text { get; set; } = "";
    public string Path { get; set; } = "";
    public bool Blocked { get; set; }

    /// <summary>Menace (et non simple refus) : la notification est rouge si elle est bloquée, orange si elle ne l'est pas.</summary>
    public bool Threat { get; set; }

    /// <summary>Qui est en cause : programme ou adresse (vide : le nom du fichier).</summary>
    public string Target { get; set; } = "";

    /// <summary>Explication en une phrase (vide : l'emplacement du programme).</summary>
    public string Detail { get; set; } = "";
}

/// <summary>Réponse à une demande. <c>Policy</c> : droits donnés ; <c>Minutes</c> : 0 = pour toujours ; <c>RemoteOnly</c> : cette adresse seulement.</summary>
public sealed record FirewallAnswerRequest(string Id, AppNetPolicy Policy, int Minutes, bool RemoteOnly);

/// <summary>Changement rapide des droits d'un programme (<c>Default</c> = retirer la règle).</summary>
public sealed record FirewallAppRequest(AppNetRule Rule);

/// <summary>Changement rapide de mode (<c>Minutes</c> : 0 = durable).</summary>
public sealed record FirewallModeRequest(FirewallMode Mode, int Minutes);

public sealed record FirewallCloseRequest(string LocalAddress, int LocalPort, string RemoteAddress, int RemotePort);

/// <summary>Consommation d'un programme sur une journée.</summary>
public sealed class UsageEntry
{
    public string Day { get; set; } = "";
    public string Path { get; set; } = "";
    public long Sent { get; set; }
    public long Received { get; set; }
}

// ------------------------------------------------------------------ Adresses et ports

/// <summary>Ensemble d'adresses lu depuis un texte (« 10.0.0.0/8, 1.2.3.4-1.2.3.9, LAN, Internet »).</summary>
public sealed class NetAddresses
{
    public List<(uint Low, uint High)> V4 { get; } = new();
    public List<(byte[] Address, int Prefix)> V6 { get; } = new();

    /// <summary>Aucune restriction (champ vide).</summary>
    public bool Any { get; private set; }

    private static readonly (string Low, string High)[] LanRanges =
    {
        ("10.0.0.0", "10.255.255.255"), ("100.64.0.0", "100.127.255.255"), ("127.0.0.0", "127.255.255.255"), ("169.254.0.0", "169.254.255.255"),
        ("172.16.0.0", "172.31.255.255"), ("192.168.0.0", "192.168.255.255"), ("224.0.0.0", "239.255.255.255"), ("255.255.255.255", "255.255.255.255")
    };

    private static readonly (string Low, string High)[] InternetRanges =
    {
        ("1.0.0.0", "9.255.255.255"), ("11.0.0.0", "100.63.255.255"), ("100.128.0.0", "126.255.255.255"), ("128.0.0.0", "169.253.255.255"),
        ("169.255.0.0", "172.15.255.255"), ("172.32.0.0", "192.167.255.255"), ("192.169.0.0", "223.255.255.255")
    };

    public static readonly NetAddresses Lan = Parse("LAN");
    public static readonly NetAddresses Internet = Parse("Internet");

    public static NetAddresses Parse(string? text)
    {
        var set = new NetAddresses();
        var tokens = (text ?? "").Split(new[] { ',', ';', ' ', '\r', '\n', '\t' }, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length == 0)
        {
            set.Any = true;
            return set;
        }

        foreach (string token in tokens)
        {
            set.Add(token);
        }

        return set;
    }

    /// <summary>Lit une liste en ignorant les lignes illisibles (listes importées).</summary>
    public static NetAddresses ParseLenient(IEnumerable<string> entries, out int ignored)
    {
        var set = new NetAddresses();
        ignored = 0;
        foreach (string entry in entries)
        {
            try
            {
                foreach (string token in entry.Split(new[] { ',', ';', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries).Take(1))
                {
                    set.Add(token);
                }
            }
            catch (FormatException)
            {
                ignored++;
            }
        }

        return set;
    }

    private void Add(string token)
    {
        switch (token.ToLowerInvariant())
        {
            case "lan" or "local" or "localsubnet" or "réseau-local" or "reseau-local":
                V4.AddRange(LanRanges.Select(r => (ToUInt(IPAddress.Parse(r.Low)), ToUInt(IPAddress.Parse(r.High)))));
                V6.Add((IPAddress.Parse("fe80::").GetAddressBytes(), 10));
                V6.Add((IPAddress.Parse("fc00::").GetAddressBytes(), 7));
                V6.Add((IPAddress.Parse("ff00::").GetAddressBytes(), 8));
                V6.Add((IPAddress.IPv6Loopback.GetAddressBytes(), 128));
                return;
            case "internet":
                V4.AddRange(InternetRanges.Select(r => (ToUInt(IPAddress.Parse(r.Low)), ToUInt(IPAddress.Parse(r.High)))));
                V6.Add((IPAddress.Parse("2000::").GetAddressBytes(), 3));
                V6.Add((IPAddress.Parse("64:ff9b::").GetAddressBytes(), 96));
                return;
            case "tout" or "any" or "*":
                Any = true;
                return;
        }

        int dash = token.IndexOf('-');
        if (dash > 0 && IPAddress.TryParse(token[..dash], out var a) && IPAddress.TryParse(token[(dash + 1)..], out var b) &&
            a.AddressFamily == AddressFamily.InterNetwork && b.AddressFamily == AddressFamily.InterNetwork)
        {
            uint low = ToUInt(a), high = ToUInt(b);
            V4.Add(low <= high ? (low, high) : (high, low));
            return;
        }

        int slash = token.IndexOf('/');
        string ipText = slash > 0 ? token[..slash] : token;
        if (!IPAddress.TryParse(ipText, out var ip) || ip.AddressFamily == AddressFamily.InterNetwork && ipText.Count(c => c == '.') != 3)
        {
            throw new FormatException($"adresse illisible : « {token} » (exemples : 192.168.1.20, 10.0.0.0/8, 1.1.1.1-1.1.1.9, LAN, Internet).");
        }

        int max = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        int prefix = max;
        if (slash > 0 && (!int.TryParse(token[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out prefix) || prefix > max))
        {
            throw new FormatException($"masque illisible : « {token} ».");
        }

        if (max == 32)
        {
            uint mask = prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);
            uint low = ToUInt(ip) & mask;
            V4.Add((low, low | ~mask));
        }
        else
        {
            byte[] bytes = ip.GetAddressBytes();
            for (int bit = prefix; bit < 128; bit++)
            {
                bytes[bit / 8] &= (byte)~(0x80 >> (bit % 8));
            }

            V6.Add((bytes, prefix));
        }
    }

    public bool Contains(IPAddress ip)
    {
        if (Any)
        {
            return true;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            uint value = ToUInt(ip);
            return V4.Any(r => value >= r.Low && value <= r.High);
        }

        byte[] bytes = ip.GetAddressBytes();
        return V6.Any(p => SamePrefix(bytes, p.Address, p.Prefix));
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

    public static uint ToUInt(IPAddress ip)
    {
        byte[] b = ip.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }
}

/// <summary>Ports (« 80, 443, 6000-7000 »).</summary>
public static class NetPorts
{
    public static List<(ushort Low, ushort High)> Parse(string? text)
    {
        var list = new List<(ushort, ushort)>();
        foreach (string token in (text ?? "").Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = token.Split('-');
            if (parts.Length > 2 || !ushort.TryParse(parts[0], out ushort low) || !ushort.TryParse(parts[^1], out ushort high) || low > high)
            {
                throw new FormatException($"port illisible : « {token} » (exemples : 443, 6000-7000).");
            }

            list.Add((low, high));
        }

        return list;
    }
}

// ------------------------------------------------------------------ Protections prêtes à l'emploi

/// <summary>Une règle d'une protection prête à l'emploi.</summary>
public sealed record NetProtectionRule(NetDirection Direction, NetProtocol Protocol, string LocalPorts = "", string RemotePorts = "", string Remote = "", string[]? Programs = null);

/// <summary>Protection activable d'un clic.</summary>
public sealed record NetProtection(string Id, string Group, string Title, string Description, bool DefaultOn, NetProtectionRule[] Rules);

/// <summary>Réglage complet prêt à l'emploi (« Équilibré », « Jeu », « Wi-Fi public »…).</summary>
public sealed record NetPreset(string Id, string Title, string Description, FirewallMode Mode, bool BlockIncomingInternet, bool BlockIncomingLan, bool AllowLan,
    bool AllowSigned, bool AskIncoming, string[] Protections);

/// <summary>Catalogue des protections prêtes à l'emploi de la page « Pare-feu ».</summary>
public static class FirewallCatalog
{
    private const string GroupDoors = "Portes d'entrée du PC";
    private const string GroupLan = "Réseau local bavard";
    private const string GroupTools = "Outils Windows souvent détournés";
    private const string GroupThreats = "Canaux des logiciels malveillants";
    private const string GroupPrivacy = "Vie privée";

    private static string[] Sys(params string[] names) =>
        names.SelectMany(n => new[] { $@"%SystemRoot%\System32\{n}", $@"%SystemRoot%\SysWOW64\{n}" }).ToArray();

    private static string[] Net(params string[] names) =>
        names.SelectMany(n => new[] { $@"%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\{n}", $@"%SystemRoot%\Microsoft.NET\Framework\v4.0.30319\{n}" }).ToArray();

    private static string[] Office(params string[] names) =>
        names.SelectMany(n => new[] { $@"%ProgramFiles%\Microsoft Office\root\Office16\{n}", $@"%ProgramFiles(x86)%\Microsoft Office\root\Office16\{n}" }).ToArray();

    /// <summary>Protection qui ferme un canal de virus (prise de contrôle, minage, Tor…) : un refus y est une menace, pas un réglage.</summary>
    public static bool IsThreatChannel(string id) => Protections.Any(p => p.Id == id && p.Group == GroupThreats);

    private static string[] DefaultProtections => Protections.Where(p => p.DefaultOn).Select(p => p.Id).ToArray();

    /// <summary>Réglages complets prêts à l'emploi.</summary>
    public static NetPreset[] Presets => new NetPreset[]
    {
        new("balanced", "Équilibré", "Tout fonctionne, et les portes dangereuses sont fermées. Conseillé.", FirewallMode.Normal, false, false, true, true, false, DefaultProtections),
        new("public", "Wi-Fi public", "Hôtel, café, gare : personne ne peut entrer ni vous repérer sur le réseau.", FirewallMode.Normal, true, true, true, true, false,
            DefaultProtections.Concat(new[] { "smb-lan", "rdp-in", "winrm", "remote-tools", "ping-in", "llmnr", "mdns", "ssdp" }).ToArray()),
        new("game", "Jeu", "Aucune question, découverte du réseau autorisée, entrées libres pour les parties en ligne.", FirewallMode.Normal, false, false, true, true, false, DefaultProtections),
        new("curious", "Je veux tout voir", "Rempart vous demande avant qu'un programme non signé n'aille sur Internet.", FirewallMode.Ask, true, false, true, true, false,
            DefaultProtections.Concat(new[] { "tool-loaders", "c2-ports", "mining" }).ToArray()),
        new("paranoid", "Blindé", "Chaque programme doit être autorisé par vous, même signé. Les outils détournables n'ont pas Internet.", FirewallMode.Ask, true, true, false, false, true,
            Protections.Where(p => p.Id is not ("tool-curl" or "office-internet")).Select(p => p.Id).ToArray())
    };

    public static readonly NetProtection[] Protections =
    {
        new("smb-internet", GroupDoors, "Partage de fichiers fermé à Internet",
            "Empêche un serveur d'Internet de récupérer votre empreinte de mot de passe Windows, et personne ne peut entrer par le partage de fichiers. Votre réseau local n'est pas touché.", true, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Tcp, RemotePorts: "139,445", Remote: "Internet"),
                new(NetDirection.In, NetProtocol.Tcp, LocalPorts: "139,445", Remote: "Internet"),
                new(NetDirection.In, NetProtocol.Udp, LocalPorts: "137,138", Remote: "Internet")
            }),
        new("smb-lan", GroupDoors, "Partage de fichiers fermé partout",
            "Plus aucun partage de fichiers ni d'imprimante Windows, même sur le réseau local. À éviter si vous utilisez un NAS ou une imprimante partagée.", false, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Tcp, RemotePorts: "139,445"),
                new(NetDirection.In, NetProtocol.Tcp, LocalPorts: "139,445")
            }),
        new("rdp-in", GroupDoors, "Bureau à distance fermé",
            "Personne ne peut prendre la main sur ce PC par le Bureau à distance Windows.", false, new NetProtectionRule[]
            {
                new(NetDirection.In, NetProtocol.Tcp, LocalPorts: "3389"),
                new(NetDirection.In, NetProtocol.Udp, LocalPorts: "3389")
            }),
        new("winrm", GroupDoors, "Administration à distance fermée",
            "Bloque WinRM et l'appel de procédures à distance (RPC) venant d'autres machines : des portes utilisées pour se propager dans un réseau.", false, new NetProtectionRule[]
            {
                new(NetDirection.In, NetProtocol.Tcp, LocalPorts: "135,593,5985,5986")
            }),
        new("remote-tools", GroupDoors, "VNC, SSH et Telnet entrants fermés",
            "Aucune prise en main par VNC, SSH ou Telnet.", false, new NetProtectionRule[]
            {
                new(NetDirection.In, NetProtocol.Tcp, LocalPorts: "22,23,5800-5810,5900-5910")
            }),
        new("ping-in", GroupDoors, "PC invisible au ping",
            "Votre PC ne répond plus aux « ping » : il est plus difficile à repérer.", false, new NetProtectionRule[]
            {
                new(NetDirection.In, NetProtocol.Icmp)
            }),

        new("llmnr", GroupLan, "Anciennes recherches de noms coupées (LLMNR, NetBIOS)",
            "Ces vieux protocoles permettent à un pirate du même réseau de se faire passer pour une autre machine et de voler des mots de passe.", false, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Udp, RemotePorts: "137,138,5355"),
                new(NetDirection.In, NetProtocol.Udp, LocalPorts: "137,138,5355")
            }),
        new("mdns", GroupLan, "Découverte mDNS coupée",
            "Coupe la découverte automatique d'appareils (Chromecast, AirPrint…). À éviter si vous utilisez ces appareils.", false, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Udp, RemotePorts: "5353"),
                new(NetDirection.In, NetProtocol.Udp, LocalPorts: "5353")
            }),
        new("ssdp", GroupLan, "UPnP et SSDP coupés",
            "Empêche les programmes d'ouvrir tout seuls des ports sur votre box et d'annoncer votre PC. Peut gêner certains jeux en ligne.", false, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Udp, RemotePorts: "1900,3702"),
                new(NetDirection.In, NetProtocol.Tcp, LocalPorts: "2869,5357,5358")
            }),

        new("tool-downloaders", GroupTools, "Outils obsolètes privés d'Internet",
            "certutil, bitsadmin, finger et d'autres outils que les virus utilisent pour télécharger leur charge. Vous ne vous en servez presque jamais.", true, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Any, Remote: "Internet", Programs: Sys("certutil.exe", "bitsadmin.exe", string.Concat("fing", "er.exe"), "certreq.exe", "cmdl32.exe",
                    "desktopimgdownldr.exe", "hh.exe", "extrac32.exe", "tftp.exe", "ftp.exe", "presentationhost.exe", "xwizard.exe"))
            }),
        new("tool-scripts", GroupTools, "Scripts Windows privés d'Internet",
            "wscript, cscript et mshta ne peuvent plus joindre Internet : la plupart des pièces jointes piégées deviennent inoffensives.", true, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Any, Remote: "Internet", Programs: Sys("wscript.exe", "cscript.exe", "mshta.exe"))
            }),
        new("tool-powershell", GroupTools, "PowerShell privé d'Internet",
            "PowerShell ne peut plus rien télécharger. Gênant si vous installez des modules ou si vous développez.", false, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Any, Remote: "Internet", Programs: new[]
                {
                    @"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe", @"%SystemRoot%\SysWOW64\WindowsPowerShell\v1.0\powershell.exe",
                    @"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell_ise.exe", @"%ProgramFiles%\PowerShell\7\pwsh.exe"
                })
            }),
        new("tool-loaders", GroupTools, "Chargeurs de bibliothèques privés d'Internet",
            "rundll32, regsvr32, MSBuild, InstallUtil… servent à faire tourner du code caché derrière un programme signé Microsoft.", false, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Any, Remote: "Internet",
                    Programs: Sys("rundll32.exe", "regsvr32.exe", "cmstp.exe", "odbcconf.exe", "wbem\\WMIC.exe").Concat(Net("InstallUtil.exe", "RegAsm.exe", "RegSvcs.exe", "MSBuild.exe")).ToArray())
            }),
        new("tool-curl", GroupTools, "curl et tar privés d'Internet",
            "Les outils de téléchargement en ligne de commande livrés avec Windows ne sortent plus. Gênant si vous développez.", false, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Any, Remote: "Internet", Programs: Sys("curl.exe", "tar.exe"))
            }),
        new("office-internet", GroupTools, "Word, Excel et PowerPoint privés d'Internet",
            "Un document piégé ne peut plus rien télécharger. Coupe aussi les modèles en ligne et l'enregistrement automatique OneDrive.", false, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Any, Remote: "Internet", Programs: Office("WINWORD.EXE", "EXCEL.EXE", "POWERPNT.EXE", "MSPUB.EXE", "ONENOTE.EXE"))
            }),

        new("c2-ports", GroupThreats, "Ports des outils de prise de contrôle",
            "Ferme vers Internet les ports utilisés par défaut par les chevaux de Troie connus.", false, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Tcp, RemotePorts: "1177,1337,1604,3460,4444,4445,5552,6606,7707,8808,31337", Remote: "Internet")
            }),
        new("irc", GroupThreats, "IRC fermé",
            "Vieux réseau de discussion, encore utilisé pour commander des PC piratés.", false, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Tcp, RemotePorts: "194,6660-6669,6697,7000", Remote: "Internet")
            }),
        new("telnet", GroupThreats, "Telnet fermé",
            "Connexion sans aucune protection, utilisée par les virus des objets connectés.", true, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Tcp, RemotePorts: "23,2323", Remote: "Internet"),
                new(NetDirection.In, NetProtocol.Tcp, LocalPorts: "23,2323", Remote: "Internet")
            }),
        new("smtp", GroupThreats, "Envoi direct de courriels fermé (port 25)",
            "Un PC infecté ne peut pas servir à envoyer du spam. Votre messagerie habituelle (ports 465 et 587) n'est pas touchée.", false, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Tcp, RemotePorts: "25", Remote: "Internet")
            }),
        new("mining", GroupThreats, "Serveurs de minage fermés",
            "Bloque les ports habituels des mineurs de cryptomonnaie cachés.", false, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Tcp, RemotePorts: "3333-3335,5555,7777,14433,14444,45560,45700", Remote: "Internet")
            }),
        new("tor", GroupThreats, "Réseau Tor fermé",
            "Bloque les ports du réseau Tor, utilisé par certains rançongiciels. À laisser éteint si vous utilisez ce réseau.", false, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Tcp, RemotePorts: "9001,9030,9040,9050,9051,9150", Remote: "Internet")
            }),

        new("telemetry", GroupPrivacy, "Programmes de télémétrie Windows coupés",
            "Les programmes qui envoient des statistiques d'utilisation à Microsoft n'ont plus accès à Internet.", false, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Any, Remote: "Internet", Programs: Sys("CompatTelRunner.exe", "DeviceCensus.exe", "wsqmcons.exe", "dmclient.exe"))
            }),
        new("error-report", GroupPrivacy, "Rapports d'erreurs coupés",
            "Les rapports de plantage ne sont plus envoyés à Microsoft.", false, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Any, Remote: "Internet", Programs: Sys("WerFault.exe", "wermgr.exe", "WerFaultSecure.exe"))
            }),
        new("widgets", GroupPrivacy, "Widgets et recherche Internet de Windows coupés",
            "Le menu Démarrer ne cherche plus que sur votre PC, et les widgets ne chargent plus rien.", false, new NetProtectionRule[]
            {
                new(NetDirection.Out, NetProtocol.Any, Remote: "Internet", Programs: new[]
                {
                    @"%SystemRoot%\SystemApps\Microsoft.Windows.Search_cw5n1h2txyewy\SearchApp.exe", @"%SystemRoot%\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe"
                })
            })
    };
}
