using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Rempart.Core.Engine.Ml;

namespace Rempart.Core.Engine.Investigation;

/// <summary>Ce qu'un nom de site dit de l'usage qu'en fait un programme inconnu.</summary>
public enum SiteKind
{
    Ordinary,

    /// <summary>Service qui répond « votre adresse publique est… » : premier geste de beaucoup de voleurs de données.</summary>
    PublicAddress,

    /// <summary>Messagerie dont l'interface pour robots sert souvent de boîte aux lettres aux voleurs de données.</summary>
    MessagingRobot,

    /// <summary>Texte collé anonymement : un virus y lit l'adresse de son serveur.</summary>
    Paste,

    /// <summary>Dépôt de fichiers anonyme.</summary>
    FileDrop,

    /// <summary>Tunnel vers le PC de quelqu'un.</summary>
    Tunnel,

    /// <summary>Nom gratuit qui suit une adresse changeante.</summary>
    DynamicName,

    /// <summary>Groupe de minage de cryptomonnaie.</summary>
    Mining,

    /// <summary>Passerelle vers le réseau Tor.</summary>
    TorGateway,

    /// <summary>Espace de stockage loué chez un hébergeur, sous un nom choisi librement : un virus y range la suite de son code.</summary>
    Storage,
}

/// <summary>Un indice du réseau : son poids, sa phrase, et le nom de menace qui le rattache au fil d'attaque.</summary>
public sealed record NetworkClue(string Key, int Weight, string Threat, string Text);

/// <summary>
/// Ce qu'UN processus fait du réseau, retenu en mémoire tant qu'il tourne : ses contacts, leur rythme, ce qu'il envoie.
/// Aucun nom de site n'est conservé, sauf celui qui devient un indice. Utilisé par un seul fil à la fois.
/// </summary>
public sealed class NetworkDossier
{
    private const int MaxDestinations = 64;
    private const int MaxAddresses = 1024;
    private const int KeptTimes = 12;

    /// <summary>
    /// Contacts d'un même serveur : tels quels, et par « visites » (des connexions ouvertes ensemble n'en font qu'une).
    /// </summary>
    internal sealed class Visits
    {
        internal readonly Queue<DateTime> Contacts = new(KeptTimes + 1);
        internal readonly Queue<DateTime> Steps = new();
        internal DateTime Last;
    }

    internal readonly Dictionary<string, Visits> Rhythm = new(StringComparer.Ordinal);
    internal readonly Dictionary<IPAddress, (int Port, DateTime Utc, bool Judged)> Direct = new();
    internal readonly HashSet<ulong> Failures = new();
    internal readonly Dictionary<ulong, DateTime> Missing = new();
    internal readonly Dictionary<int, Dictionary<IPAddress, DateTime>> Doors = new();
    private readonly Dictionary<string, NetworkClue> _clues = new(StringComparer.Ordinal);
    private readonly HashSet<IPAddress> _named = new();

    /// <summary>Indices déjà trouvés, chacun une seule fois.</summary>
    public IReadOnlyCollection<NetworkClue> Clues => _clues.Values;

    public long Sent { get; internal set; }
    public long Received { get; internal set; }

    /// <summary>Partage entre particuliers reconnu : ses adresses directes et ses envois sont normaux.</summary>
    internal bool Peers { get; set; }

    /// <summary>Adresses contactées directement, sans nom de site : celles qui désignent un serveur précis.</summary>
    public IEnumerable<IPAddress> DirectAddresses => Direct.Where(d => d.Value.Judged).Select(d => d.Key);

    internal bool Keep(NetworkClue clue) => _clues.TryAdd(clue.Key, clue);

    internal bool Has(string key) => _clues.ContainsKey(key);

    /// <summary>Un indice plus précis raconte la même chose : le premier ne compte plus.</summary>
    internal void Replace(string key) => _clues.Remove(key);

    public bool IsNamed(IPAddress address) => _named.Contains(address);

    internal void Name(IPAddress address)
    {
        if (_named.Count < MaxAddresses)
        {
            _named.Add(address);
        }
    }

    /// <summary>Un contact de plus. <c>NewStep</c> : il commence une nouvelle visite.</summary>
    internal (Visits Visits, bool NewStep)? Beat(string destination, DateTime utc)
    {
        if (!Rhythm.TryGetValue(destination, out var visits))
        {
            if (Rhythm.Count >= MaxDestinations)
            {
                return null;
            }

            Rhythm[destination] = visits = new Visits();
        }

        Add(visits.Contacts, utc, KeptTimes);
        bool step = visits.Steps.Count == 0 || (utc - visits.Last).Duration() >= NetworkReasoning.SameVisit;
        if (step)
        {
            visits.Last = utc;
            Add(visits.Steps, utc, NetworkReasoning.LooseContacts);
        }

        return (visits, step);

        static void Add(Queue<DateTime> times, DateTime utc, int kept)
        {
            times.Enqueue(utc);
            while (times.Count > kept)
            {
                times.Dequeue();
            }
        }
    }
}

/// <summary>
/// Cerveau 9, « Gardien du réseau » : ce qu'un programme INCONNU fait d'Internet et du réseau local. Il ne juge jamais seul :
/// chaque indice rejoint le dossier du détective (angle « Réseau »), à côté de ce que les autres cerveaux savent du même
/// programme — son contenu, sa provenance, ses gestes.
/// <para>
/// Ne sont jamais observés : les navigateurs et logiciels signés, les logiciels installés dans un dossier protégé, les
/// programmes approuvés par l'utilisateur. Le contenu des échanges n'est jamais lu.
/// </para>
/// </summary>
public static class NetworkReasoning
{
    private static string U(string masked) => masked.Replace("{~}", "", StringComparison.Ordinal);

    /// <summary>Contacts réguliers : nombre minimal, pas trop rapprochés (rafale) ni trop espacés (hasard).</summary>
    public const int BeaconContacts = 6;
    public static readonly TimeSpan BeaconFastest = TimeSpan.FromSeconds(4);
    public static readonly TimeSpan BeaconSlowest = TimeSpan.FromMinutes(70);

    /// <summary>Écart accepté autour du rythme (les outils de prise de contrôle ajoutent un peu de hasard).</summary>
    public const double BeaconJitter = 0.25;

    /// <summary>
    /// Rappels brouillés exprès : les outils de prise de contrôle savent ajouter jusqu'à 70 % de hasard. Il faut alors beaucoup
    /// plus de visites, toutes groupées autour du même écart ; un usage humain laisse des trous bien plus longs. Réglé sur
    /// TQH-C2 (Zenodo 21523144, CC BY 4.0), de vrais outils sur 48 réglages.
    /// </summary>
    public const int LooseContacts = 20;
    public const double LooseSpread = 0.46;
    public const double LooseShortest = 0.2;
    public const double LooseLongest = 1.8;
    public static readonly TimeSpan LooseFastest = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Battement de cœur dans une connexion gardée ouverte (<see cref="HeldConnection"/>) : nombre d'échanges, hasard accepté, taille. Réglé sur
    /// CESNET-CC25 (Zenodo 16753890, CC BY 4.0) : 30 des 32 vraies prises de contrôle battent ainsi, mais aussi 24 % des connexions tenues d'un
    /// trafic ordinaire (navigateurs, notifications, messageries). Ce qui les sépare : la porte (<see cref="KnownServices"/>, hors desquelles
    /// il ne reste que 0,1 % du trafic ordinaire) et l'absence de nom de site.
    /// </summary>
    public const int HeartbeatExchanges = 9;
    public const double HeartbeatJitter = 0.12;
    public const int HeartbeatBytes = 400;
    public static readonly TimeSpan HeartbeatFastest = TimeSpan.FromSeconds(8);
    public static readonly TimeSpan HeartbeatSlowest = TimeSpan.FromMinutes(30);

    /// <summary>Connexions ouvertes ensemble : une seule visite.</summary>
    public static readonly TimeSpan SameVisit = TimeSpan.FromSeconds(2);

    public const long UploadBytes = 3L * 1024 * 1024;

    /// <summary>
    /// Tant d'adresses sans nom, sur autant de portes différentes : partage de fichiers entre particuliers (torrent), où chacun
    /// choisit sa porte. Un virus, lui, retrouve son serveur toujours à la même.
    /// </summary>
    public const int PeerToPeer = 12;
    public const int PeerPorts = 8;

    /// <summary>Annuaires publics d'Internet, que beaucoup de logiciels honnêtes appellent par leur numéro : jamais le serveur d'un pirate.</summary>
    private static readonly HashSet<IPAddress> Resolvers = new[]
    {
        "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
        "2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111", "2606:4700:4700::1001", "2620:fe::fe"
    }.Select(IPAddress.Parse).ToHashSet();

    /// <summary>Postes du réseau local (ou d'Internet) essayés sur la même porte en une minute.</summary>
    public const int LocalSweep = 12;
    public const int PublicSweep = 30;

    /// <summary>Noms de sites introuvables et d'allure tirée au hasard.</summary>
    public const int GeneratedNames = 8;

    /// <summary>
    /// Sites différents, tous introuvables, demandés en peu de temps. Des familles de virus composent leurs noms avec de vrais
    /// mots : aucun de ces noms n'est suspect, seul leur nombre l'est.
    /// </summary>
    public const int MissingSites = 15;
    public static readonly TimeSpan MissingWindow = TimeSpan.FromMinutes(10);

    /// <summary>Terminaisons des réseaux privés : une imprimante éteinte n'est pas un site introuvable.</summary>
    private static readonly HashSet<string> PrivateEndings = new(StringComparer.Ordinal)
    {
        "local", "lan", "home", "internal", "intranet", "corp", "localdomain", "arpa", "box", "maison", "private", "test", "invalid", "localhost", "onion"
    };

    /// <summary>Délai avant de conclure « aucun nom demandé » : les deux flux d'événements n'arrivent pas en même temps.</summary>
    public static readonly TimeSpan NameDelay = TimeSpan.FromSeconds(5);

    /// <summary>Portes par lesquelles un ver se propage : partage de fichiers, bureau à distance, administration.</summary>
    private static readonly HashSet<int> SpreadPorts = new() { 22, 23, 135, 139, 445, 1433, 3389, 5900, 5985 };

    private static readonly HashSet<int> WebPorts = new() { 80, 443, 8080, 8443 };

    /// <summary>
    /// Portes des services où un signe de vie régulier est la règle : sites, notifications des téléphones, messageries, objets connectés,
    /// boîtes aux lettres, musique en ligne.
    /// </summary>
    private static readonly HashSet<int> KnownServices = new() { 80, 443, 8080, 8443, 143, 993, 995, 1883, 3478, 4070, 5222, 5223, 5228, 5229, 5230, 5671, 5672, 8883 };

    private static readonly (string Name, SiteKind Kind)[] Sites = new (string, SiteKind)[]
    {
        ("api.ipi{~}fy.org", SiteKind.PublicAddress), ("ip-{~}api.com", SiteKind.PublicAddress), ("ipin{~}fo.io", SiteKind.PublicAddress),
        ("ifcon{~}fig.me", SiteKind.PublicAddress), ("icanhaz{~}ip.com", SiteKind.PublicAddress), ("checkip.amazon{~}aws.com", SiteKind.PublicAddress),
        ("checkip.dyn{~}dns.org", SiteKind.PublicAddress), ("ipec{~}ho.net", SiteKind.PublicAddress), ("myexternal{~}ip.com", SiteKind.PublicAddress),
        ("ident{~}.me", SiteKind.PublicAddress), ("ipw{~}ho.is", SiteKind.PublicAddress), ("freegeo{~}ip.app", SiteKind.PublicAddress),
        ("geolocation-db{~}.com", SiteKind.PublicAddress), ("wtfis{~}myip.com", SiteKind.PublicAddress), ("api.my-{~}ip.io", SiteKind.PublicAddress),

        ("api.tele{~}gram.org", SiteKind.MessagingRobot), ("disc{~}ord.com", SiteKind.MessagingRobot), ("disc{~}ordapp.com", SiteKind.MessagingRobot),
        ("hooks.sl{~}ack.com", SiteKind.MessagingRobot),

        ("paste{~}bin.com", SiteKind.Paste), ("rent{~}ry.co", SiteKind.Paste), ("rent{~}ry.org", SiteKind.Paste), ("paste{~}.ee", SiteKind.Paste),
        ("haste{~}bin.com", SiteKind.Paste), ("dpaste{~}.com", SiteKind.Paste), ("controlc{~}.com", SiteKind.Paste), ("tele{~}gra.ph", SiteKind.Paste),

        ("transfer{~}.sh", SiteKind.FileDrop), ("file{~}.io", SiteKind.FileDrop), ("gofi{~}le.io", SiteKind.FileDrop), ("cat{~}box.moe", SiteKind.FileDrop),
        ("anon{~}files.com", SiteKind.FileDrop), ("temp{~}.sh", SiteKind.FileDrop), ("0x{~}0.st", SiteKind.FileDrop), ("bash{~}upload.com", SiteKind.FileDrop),

        ("ngr{~}ok.io", SiteKind.Tunnel), ("ngr{~}ok.app", SiteKind.Tunnel), ("ngr{~}ok-free.app", SiteKind.Tunnel), ("ngr{~}ok.com", SiteKind.Tunnel),
        ("trycloud{~}flare.com", SiteKind.Tunnel), ("ser{~}veo.net", SiteKind.Tunnel), ("local{~}host.run", SiteKind.Tunnel), ("port{~}map.io", SiteKind.Tunnel),
        ("port{~}map.host", SiteKind.Tunnel), ("ply{~}.gg", SiteKind.Tunnel), ("loca{~}.lt", SiteKind.Tunnel), ("pin{~}ggy.io", SiteKind.Tunnel),

        ("duck{~}dns.org", SiteKind.DynamicName), ("no-{~}ip.org", SiteKind.DynamicName), ("no-{~}ip.biz", SiteKind.DynamicName), ("dd{~}ns.net", SiteKind.DynamicName),
        ("hop{~}to.org", SiteKind.DynamicName), ("zap{~}to.org", SiteKind.DynamicName), ("syt{~}es.net", SiteKind.DynamicName), ("server{~}beer.com", SiteKind.DynamicName),
        ("my{~}ftp.org", SiteKind.DynamicName), ("dy{~}nu.net", SiteKind.DynamicName), ("kozow{~}.com", SiteKind.DynamicName), ("access{~}cam.org", SiteKind.DynamicName),
        ("dynu{~}ddns.net", SiteKind.DynamicName), ("ddns{~}geek.com", SiteKind.DynamicName), ("goote{~}rs.com", SiteKind.DynamicName),

        ("nano{~}pool.org", SiteKind.Mining), ("mine{~}xmr.com", SiteKind.Mining), ("support{~}xmr.com", SiteKind.Mining), ("mone{~}roocean.stream", SiteKind.Mining),
        ("hashvault{~}.pro", SiteKind.Mining), ("2mi{~}ners.com", SiteKind.Mining), ("f2p{~}ool.com", SiteKind.Mining), ("ethermi{~}ne.org", SiteKind.Mining),
        ("nice{~}hash.com", SiteKind.Mining), ("unmi{~}neable.com", SiteKind.Mining), ("herom{~}iners.com", SiteKind.Mining),

        ("onion{~}.ws", SiteKind.TorGateway), ("onion{~}.pet", SiteKind.TorGateway), ("onion{~}.ly", SiteKind.TorGateway), ("onion{~}.cab", SiteKind.TorGateway),
        ("tor2{~}web.org", SiteKind.TorGateway), ("onion{~}.to", SiteKind.TorGateway),
    }.Select(s => (U(s.Item1), s.Item2)).ToArray();

    private static readonly Dictionary<string, SiteKind> SiteIndex = Sites.ToDictionary(s => s.Name, s => s.Kind, StringComparer.OrdinalIgnoreCase);

    /// <summary>Catégorie d'un nom de site : lui-même ou l'un de ses domaines parents.</summary>
    public static SiteKind Classify(string name)
    {
        string rest = name.Trim().TrimEnd('.');
        while (rest.Contains('.'))
        {
            if (SiteIndex.TryGetValue(rest, out var kind))
            {
                return kind;
            }

            rest = rest[(rest.IndexOf('.') + 1)..];
        }

        return IsRentedStorage(name.Trim().TrimEnd('.')) ? SiteKind.Storage : SiteKind.Ordinary;
    }

    private static readonly string[] StorageHosts =
    {
        ".blob.core.windows.net", ".web.core.windows.net", ".storage.googleapis.com", ".r2.dev", ".r2.cloudflarestorage.com", ".digitaloceanspaces.com",
        ".backblazeb2.com", ".wasabisys.com", ".bcebos.com"
    };

    /// <summary>« nom-choisi.s3.région.amazonaws.com » et ses équivalents chez les autres hébergeurs.</summary>
    private static bool IsRentedStorage(string name)
    {
        bool Host(string end) => name.EndsWith(end, StringComparison.OrdinalIgnoreCase);
        bool Label(Func<string, bool> test) => name.Split('.').Any(l => test(l.ToLowerInvariant()));
        return StorageHosts.Any(Host)
            || (Host(".amazonaws.com") || Host(".amazonaws.com.cn")) && Label(l => l == "s3" || l.StartsWith("s3-", StringComparison.Ordinal))
            || Host(".aliyuncs.com") && Label(l => l.StartsWith("oss-", StringComparison.Ordinal))
            || Host(".myqcloud.com") && Label(l => l == "cos")
            || Host(".myhuaweicloud.com") && Label(l => l == "obs");
    }

    /// <summary>Le nom d'un service partagé lui-même (et non celui d'un de ses clients, « nom.service.org »).</summary>
    internal static bool IsServiceItself(string name) => SiteIndex.ContainsKey(name.Trim().TrimEnd('.'));

    internal static bool IsResolver(IPAddress address) => Resolvers.Contains(address);

    // ------------------------------------------------------------------ Événements

    /// <summary>Le site demandé, ou le serveur contacté, est dans une liste publique de serveurs de virus (<see cref="ServerList"/>).</summary>
    public static NetworkClue? OnListed(NetworkDossier dossier, ServerKind kind, string place) => kind switch
    {
        ServerKind.Control => New(dossier, "listed", 60, "Rempart:Network/ListedServer", $"contacte un serveur qui commande des virus, connu d'abuse.ch ({place})"),
        ServerKind.Delivery => New(dossier, "delivery", 35, "Rempart:Network/ListedDelivery", $"contacte un site signalé pour distribuer des virus, connu d'abuse.ch ({place})"),
        _ => null
    };

    /// <summary>Le programme a demandé l'adresse d'un site. Rend l'indice nouveau, s'il y en a un.</summary>
    public static NetworkClue? OnName(NetworkDossier dossier, string name, bool notFound, IEnumerable<IPAddress> addresses, DateTime utc = default)
    {
        name = name.Trim().TrimEnd('.');
        if (name.Length is 0 or > 253 || !name.Contains('.'))
        {
            return null; // nom d'un appareil du réseau local
        }

        foreach (var address in addresses)
        {
            dossier.Name(address);
        }

        if (notFound)
        {
            if (dossier.Failures.Count < GeneratedNames && LooksGenerated(name))
            {
                dossier.Failures.Add(Print(name));
            }

            if (dossier.Failures.Count < GeneratedNames)
            {
                return TooManyMissing(dossier, name, utc)
                    ? New(dossier, "missing", 20, "Rempart:Network/MissingSites",
                        $"demande à la suite beaucoup de sites qui n'existent pas ({MissingSites} en moins de dix minutes)")
                    : null;
            }

            dossier.Replace("missing");
            return New(dossier, "generated", 35, "Rempart:Network/GeneratedNames",
                "cherche son serveur parmi des noms de sites tirés au hasard qui n'existent pas");
        }

        string site = name.ToLowerInvariant();
        return Classify(site) switch
        {
            SiteKind.PublicAddress => New(dossier, "public", 15, "Rempart:Network/PublicAddress", $"demande l'adresse publique de votre connexion ({site})"),
            SiteKind.MessagingRobot => New(dossier, "messaging", 30, "Rempart:Network/MessagingRobot", $"parle à une messagerie sans être cette messagerie ({site})"),
            SiteKind.Paste => New(dossier, "paste", 25, "Rempart:Network/Paste", $"lit un texte déposé anonymement sur Internet ({site})"),
            SiteKind.FileDrop => New(dossier, "drop", 25, "Rempart:Network/FileDrop", $"contacte un dépôt de fichiers anonyme ({site})"),
            SiteKind.Tunnel => New(dossier, "tunnel", 30, "Rempart:Network/Tunnel", $"passe par un tunnel vers le PC de quelqu'un ({site})"),
            SiteKind.DynamicName => New(dossier, "dynamic", 30, "Rempart:Network/DynamicName", $"contacte un nom gratuit qui change d'adresse ({site})"),
            SiteKind.Mining => New(dossier, "mining", 45, "Rempart:Network/Mining", $"se connecte à un groupe de minage de cryptomonnaie ({site})"),
            SiteKind.Storage => New(dossier, StorageKey, StorageWeight, "Rempart:Network/Storage", $"va chercher des données dans un espace de stockage loué par un inconnu ({site})"),
            SiteKind.TorGateway => New(dossier, "tor", 40, "Rempart:Network/TorGateway", $"passe par une passerelle du réseau Tor ({site})"),
            _ => null
        };
    }

    /// <summary>Nouvelle connexion du programme. Rend l'indice nouveau, s'il y en a un.</summary>
    public static NetworkClue? OnContact(NetworkDossier dossier, IPAddress remote, int port, bool udp, bool incoming, DateTime utc, bool knownServer = false)
    {
        bool isPublic = IsPublic(remote);
        if (knownServer && isPublic)
        {
            return New(dossier, "known", 60, "Rempart:Network/KnownServer", $"contacte le serveur d'un virus déjà arrêté sur ce PC ({remote})");
        }

        if (udp || Resolvers.Contains(remote))
        {
            return null; // jeux, appels, découverte d'appareils : ni rythme ni adresse directe n'y ont de sens
        }

        if (incoming)
        {
            return isPublic ? New(dossier, "incoming", 20, "Rempart:Network/Incoming", $"laisse entrer une connexion venue d'Internet ({remote})") : null;
        }

        if (OnDoor(dossier, remote, port, utc, isPublic) is { } sweep)
        {
            return sweep;
        }

        if (!isPublic)
        {
            return null;
        }

        if (port is 25 or 465 or 587 or 2525)
        {
            return New(dossier, "mail", 30, "Rempart:Network/MailUpload", $"envoie des e-mails sans être un logiciel de messagerie (porte {port})");
        }

        if (port == 21)
        {
            return New(dossier, "ftp", 25, "Rempart:Network/FtpUpload", "ouvre un transfert de fichiers vers un serveur (FTP)");
        }

        if (!dossier.IsNamed(remote) && dossier.Direct.Count < 256)
        {
            dossier.Direct.TryAdd(remote, (port, utc, false));
        }

        return dossier.Has("beacon") ? null : OnRhythm(dossier, $"{remote}:{port}", utc);
    }

    private static NetworkClue? OnRhythm(NetworkDossier dossier, string destination, DateTime utc)
    {
        if (dossier.Beat(destination, utc) is not var (visits, step))
        {
            return null;
        }

        var period = Period(visits.Contacts);
        if (period is null && step && Period(visits.Steps.TakeLast(12)) is { } grouped && grouped >= LooseFastest)
        {
            period = grouped;
        }

        if (period is { } exact)
        {
            dossier.Replace("rhythm");
            dossier.Replace("heartbeat");
            return New(dossier, "beacon", 30, "Rempart:Network/Beacon", $"rappelle le même serveur à intervalle régulier (toutes les {Duration(exact)})");
        }

        return step && !dossier.Has("heartbeat") && LoosePeriod(visits.Steps) is { } about
            ? New(dossier, "rhythm", 25, "Rempart:Network/Beacon", $"rappelle sans relâche le même serveur, à intervalle à peu près régulier (environ toutes les {Duration(about)})")
            : null;
    }

    /// <summary>
    /// Connexion gardée ouverte vers un serveur d'Internet. Beaucoup de logiciels honnêtes en gardent une : vers un site qui a un nom, par la
    /// porte habituelle de ce service, ce n'est pas un indice. Vers un simple numéro et une porte choisie au hasard, c'est la façon de faire
    /// d'un virus piloté à distance.
    /// </summary>
    public static NetworkClue? OnHeld(NetworkDossier dossier, IPAddress remote, int port, IReadOnlyList<(double At, long Bytes)> exchanges, bool named)
    {
        if (dossier.Peers || dossier.Has("beacon") || dossier.Has("heartbeat") || !IsPublic(remote) || Resolvers.Contains(remote) || Heartbeat(exchanges) is not { } period)
        {
            return null;
        }

        bool known = KnownServices.Contains(port);
        if (named && known)
        {
            return null;
        }

        dossier.Replace("rhythm");
        return named
            ? New(dossier, "heartbeat", 15, "Rempart:Network/Heartbeat", $"garde une connexion ouverte et y donne un signe de vie régulier (toutes les {Duration(period)}, porte {port})")
            : New(dossier, "heartbeat", known ? 20 : 30, "Rempart:Network/Heartbeat",
                $"garde une connexion ouverte avec un serveur sans nom et y donne un signe de vie régulier (toutes les {Duration(period)}, {remote}, porte {port})");
    }

    /// <summary>Rythme des derniers échanges s'ils sont petits et réguliers (un écart sur six peut manquer), ou null.</summary>
    public static TimeSpan? Heartbeat(IReadOnlyList<(double At, long Bytes)> exchanges)
    {
        if (exchanges.Count < HeartbeatExchanges)
        {
            return null;
        }

        var last = exchanges.Skip(exchanges.Count - HeartbeatExchanges).ToList();
        var gaps = last.Zip(last.Skip(1), (a, b) => (b.At - a.At) / 1000).ToList();
        double period = Median(gaps);
        if (period < HeartbeatFastest.TotalSeconds || period > HeartbeatSlowest.TotalSeconds || Median(last.Select(e => (double)e.Bytes)) > HeartbeatBytes)
        {
            return null;
        }

        double allowed = Math.Max(HeartbeatJitter * period, 1);
        return gaps.Count(g => Math.Abs(g - period) > allowed) <= gaps.Count / 6 ? TimeSpan.FromSeconds(period) : null;

        static double Median(IEnumerable<double> values)
        {
            var sorted = values.Order().ToList();
            return sorted.Count % 2 == 1 ? sorted[sorted.Count / 2] : (sorted[sorted.Count / 2 - 1] + sorted[sorted.Count / 2]) / 2;
        }
    }

    /// <summary>
    /// Connexion demandée, restée sans réponse. Elle ne dit rien d'un rythme ni d'un envoi (si elle finit par aboutir,
    /// <see cref="OnContact"/> suivra), mais elle compte pour un balayage, et désigne aussi bien un serveur déjà connu.
    /// </summary>
    public static NetworkClue? OnAttempt(NetworkDossier dossier, IPAddress remote, int port, DateTime utc, bool knownServer = false)
    {
        bool isPublic = IsPublic(remote);
        return knownServer && isPublic
            ? New(dossier, "known", 60, "Rempart:Network/KnownServer", $"cherche à joindre le serveur d'un virus déjà arrêté sur ce PC ({remote})")
            : OnDoor(dossier, remote, port, utc, isPublic);
    }

    /// <summary>La même porte essayée chez beaucoup d'appareils en une minute.</summary>
    private static NetworkClue? OnDoor(NetworkDossier dossier, IPAddress remote, int port, DateTime utc, bool isPublic) =>
        SpreadPorts.Contains(port) && Sweep(dossier, remote, port, utc) >= (isPublic ? PublicSweep : LocalSweep)
            ? New(dossier, "sweep", 45, "Rempart:Network/Sweep", isPublic
                ? $"essaie d'entrer dans de nombreux PC d'Internet (porte {port})"
                : $"essaie d'entrer dans les autres appareils de votre réseau (porte {port})")
            : null;

    /// <summary>
    /// Point régulier (toutes les quelques secondes) : volumes envoyés, et contacts restés sans nom de site.
    /// <paramref name="namesSeen"/> : les demandes de noms sont bien reçues sur ce PC ; <paramref name="namedElsewhere"/> : adresse
    /// obtenue par un autre programme (service de Windows).
    /// </summary>
    public static List<NetworkClue> OnTick(NetworkDossier dossier, long sent, long received, DateTime utc, bool namesSeen,
        Func<IPAddress, bool> namedElsewhere)
    {
        var found = new List<NetworkClue>();
        dossier.Sent = Math.Max(dossier.Sent, sent);
        dossier.Received = Math.Max(dossier.Received, received);
        dossier.Peers |= dossier.Direct.Count >= PeerToPeer &&
                         dossier.Direct.Values.Select(d => d.Port).Where(p => !WebPorts.Contains(p)).Distinct().Count() >= PeerPorts;
        if (!dossier.Peers && dossier.Sent >= UploadBytes && dossier.Sent > 4 * dossier.Received)
        {
            Take(New(dossier, "upload", 25, "Rempart:Network/Upload",
                $"envoie beaucoup plus de données qu'il n'en reçoit ({dossier.Sent / (1024 * 1024)} Mo)"));
        }

        if (dossier.Peers)
        {
            return found;
        }

        foreach (var (address, contact) in dossier.Direct.ToList())
        {
            if (contact.Judged || utc - contact.Utc < NameDelay)
            {
                continue;
            }

            if (!namesSeen || dossier.IsNamed(address) || namedElsewhere(address))
            {
                dossier.Direct.Remove(address);
                continue;
            }

            dossier.Direct[address] = contact with { Judged = true };
            bool web = WebPorts.Contains(contact.Port);
            Take(New(dossier, "direct", web ? 15 : 20, "Rempart:Network/DirectAddress",
                $"contacte un serveur par son numéro, sans nom de site ({address}, porte {contact.Port})"));
        }

        return found;

        void Take(NetworkClue? clue)
        {
            if (clue is not null)
            {
                found.Add(clue);
            }
        }
    }

    // ------------------------------------------------------------------ Conclusion

    /// <summary>Dossier du détective augmenté de tout ce que le réseau a montré.</summary>
    public static CaseFile Join(CaseFile file, NetworkDossier dossier)
    {
        // Un espace de stockage loué sert aussi à des logiciels honnêtes : il ne devient un témoin que si le contenu du programme est
        // déjà douteux. C'est alors le portrait d'un téléchargeur, qui va chercher la suite de son code (labo du 24/12).
        bool doubtful = file.Clues.Any(c => c.Lens == Lens.Content && c.Weight >= Detective.LineMinimum);
        foreach (var clue in dossier.Clues)
        {
            if (!file.Clues.Any(c => c.Lens == Lens.Network && c.Text == Detective.Clean(clue.Text)))
            {
                file = file.With(Lens.Network, clue.Key == StorageKey && doubtful ? Detective.LineMinimum : clue.Weight, clue.Text);
            }
        }

        return file;
    }

    // ------------------------------------------------------------------ Aides

    private const string StorageKey = "storage";
    private const int StorageWeight = 15;

    private static NetworkClue? New(NetworkDossier dossier, string key, int weight, string threat, string text)
    {
        var clue = new NetworkClue(key, weight, threat, text);
        return dossier.Keep(clue) ? clue : null;
    }

    private static int Sweep(NetworkDossier dossier, IPAddress remote, int port, DateTime utc)
    {
        if (!dossier.Doors.TryGetValue(port, out var tried))
        {
            dossier.Doors[port] = tried = new Dictionary<IPAddress, DateTime>();
        }

        if (tried.Count > PublicSweep)
        {
            return tried.Count; // déjà un balayage : inutile de tout recompter à chaque essai
        }

        tried[remote] = utc;
        foreach (var old in tried.Where(t => utc - t.Value > TimeSpan.FromMinutes(1)).Select(t => t.Key).ToList())
        {
            tried.Remove(old);
        }

        return tried.Count;
    }

    /// <summary>Rythme d'une suite de contacts, ou null si elle n'est pas régulière.</summary>
    public static TimeSpan? Period(IEnumerable<DateTime> contacts)
    {
        var times = contacts.OrderBy(t => t).ToList();
        if (times.Count < BeaconContacts)
        {
            return null;
        }

        var gaps = times.Zip(times.Skip(1), (a, b) => (b - a).TotalSeconds).OrderBy(g => g).ToList();
        double median = gaps[gaps.Count / 2];
        if (median < BeaconFastest.TotalSeconds || median > BeaconSlowest.TotalSeconds)
        {
            return null;
        }

        // Un seul contact hors du rythme est pardonné (PC en veille, coupure de la connexion).
        int off = gaps.Count(g => Math.Abs(g - median) > BeaconJitter * median);
        return off <= (gaps.Count >= 8 ? 1 : 0) ? TimeSpan.FromSeconds(median) : null;
    }

    /// <summary>Rythme moyen de visites irrégulières mais tenues, ou null (voir <see cref="LooseContacts"/>).</summary>
    public static TimeSpan? LoosePeriod(IEnumerable<DateTime> steps)
    {
        var times = steps.OrderBy(t => t).ToList();
        if (times.Count < LooseContacts)
        {
            return null;
        }

        var gaps = times.Zip(times.Skip(1), (a, b) => (b - a).TotalSeconds).ToList();
        double mean = gaps.Average();
        if (mean < LooseFastest.TotalSeconds || mean > BeaconSlowest.TotalSeconds)
        {
            return null;
        }

        double spread = Math.Sqrt(gaps.Average(g => (g - mean) * (g - mean))) / mean;
        return spread <= LooseSpread && gaps.Min() >= LooseShortest * mean && gaps.Max() <= LooseLongest * mean ? TimeSpan.FromSeconds(mean) : null;
    }

    private static string Duration(TimeSpan period) =>
        period.TotalSeconds < 90 ? $"{(int)Math.Round(period.TotalSeconds)} s" : $"{(int)Math.Round(period.TotalMinutes)} min";

    /// <summary>Services de noms gratuits où des virus fabriquent leurs adresses : la partie choisie est celle d'avant.</summary>
    private static readonly HashSet<string> SharedParents = new(StringComparer.Ordinal) { "mooo.com", "yi.org", "dyndns.org", "dynserv.com" };

    /// <summary>Le nom choisi (« exemple » dans www.exemple.co.uk), ou la plus longue partie, semble fabriqué par un programme.</summary>
    public static bool LooksGenerated(string name)
    {
        var labels = name.ToLowerInvariant().Split('.');
        if (labels.Length < 2)
        {
            return false;
        }

        string chosen = labels[Chosen(labels)], longest = labels[..^1].MaxBy(l => l.Length)!;
        return SiteNameBrain.LooksGenerated(chosen) || longest != chosen && SiteNameBrain.LooksGenerated(longest);
    }

    /// <summary>Place de la partie choisie par le propriétaire du site : « exemple » dans www.exemple.co.uk.</summary>
    private static Index Chosen(string[] labels)
    {
        string parent = labels[^2] + "." + labels[^1];
        bool shared = labels.Length > 2 && (labels[^1].Length == 2 && labels[^2].Length <= 3 || SharedParents.Contains(parent) || Classify(parent) == SiteKind.DynamicName);
        return shared ? ^3 : ^2;
    }

    /// <summary>Compte les sites introuvables différents : dix noms d'un même site n'en font qu'un.</summary>
    private static bool TooManyMissing(NetworkDossier dossier, string name, DateTime utc)
    {
        var labels = name.ToLowerInvariant().Split('.');
        if (dossier.Has("missing") || PrivateEndings.Contains(labels[^1]))
        {
            return false;
        }

        var missing = dossier.Missing;
        missing[Print(string.Join('.', labels[Chosen(labels)..]))] = utc;
        if (missing.Count >= MissingSites)
        {
            foreach (var old in missing.Where(m => utc - m.Value > MissingWindow).Select(m => m.Key).ToList())
            {
                missing.Remove(old);
            }
        }

        if (missing.Count < MissingSites)
        {
            return false;
        }

        missing.Clear();
        return true;
    }

    /// <summary>Empreinte d'un nom : sert à compter des noms différents sans les garder.</summary>
    internal static ulong Print(string text) => BitConverter.ToUInt64(SHA256.HashData(Encoding.UTF8.GetBytes(text.ToLowerInvariant())), 0);

    /// <summary>Adresses d'une réponse de Windows : « type:  5 alias.exemple.fr;::ffff:93.184.215.14;2606:… ».</summary>
    public static List<IPAddress> ParseAnswer(string? results)
    {
        var list = new List<IPAddress>();
        foreach (string part in (results ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Take(64))
        {
            if (IPAddress.TryParse(part, out var address))
            {
                list.Add(Plain(address));
            }
        }

        return list;
    }

    /// <summary>Forme unique d'une adresse (IPv4 écrite en IPv6 ramenée à l'IPv4).</summary>
    public static IPAddress Plain(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    public static bool IsPublic(IPAddress ip)
    {
        ip = Plain(ip);
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.Broadcast) || ip.Equals(IPAddress.IPv6Any))
        {
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            return !(b[0] is 0 or 10 or 127 or >= 224 || b[0] == 172 && b[1] is >= 16 and <= 31 || b[0] == 192 && b[1] == 168 ||
                     b[0] == 169 && b[1] == 254 || b[0] == 100 && b[1] is >= 64 and <= 127);
        }

        return !(ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || ip.IsIPv6UniqueLocal);
    }
}
