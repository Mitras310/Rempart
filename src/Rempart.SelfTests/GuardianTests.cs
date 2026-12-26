using System.Net;
using Rempart.Core.Engine.Investigation;
using Rempart.Core.Engine.Ml;
using Rempart.Core.Engine.Story;
using Rempart.Core.Models;
using Rempart.Service.Core;

namespace Rempart.Service.Cli;

/// <summary>
/// Cerveau 9, « Gardien du réseau » : indices tirés des contacts, conclusions du détective sur des attaques imitées et sur des
/// logiciels honnêtes, habitudes et serveurs retenus. Aucune connexion n'est ouverte : adresses de documentation et dates inventées.
/// </summary>
internal static class GuardianTests
{
    private const int Malicious = 80, Suspicious = 50; // sensibilité normale

    /// <summary>Nom de site en morceaux : aucun n'apparaît en entier dans le programme.</summary>
    private static string S(params string[] parts) => string.Concat(parts);

    private static readonly IPAddress Server = IPAddress.Parse("203.0.113.7");
    private static readonly IPAddress Web = IPAddress.Parse("198.51.100.20");

    private static CaseFile Downloaded(string name = "outil.exe") => new CaseFile(name, @"C:\Users\u\Downloads\" + name, running: true)
        .Add(Lens.Origin, 15, "venu d'Internet (marque du Web)").Add(Lens.Origin, 5, "rangé dans un dossier à risque (Téléchargements ou Temp)")
        .Add(Lens.Origin, 5, "sans signature numérique : on ne sait pas qui l'a fabriqué");

    private static Conclusion Judge(CaseFile file, NetworkDossier dossier) => Detective.Judge(NetworkReasoning.Join(file, dossier), Malicious, Suspicious);

    private static void Name(NetworkDossier d, string name, params IPAddress[] answer) => NetworkReasoning.OnName(d, name, answer.Length == 0, answer);

    private static void Beat(NetworkDossier d, IPAddress remote, int port, DateTime from, double seconds, int count, double jitter = 0)
    {
        var at = from;
        for (int i = 0; i < count; i++)
        {
            NetworkReasoning.OnContact(d, remote, port, false, false, at);
            at = at.AddSeconds(seconds * (1 + (i % 2 == 0 ? jitter : -jitter)));
        }
    }

    private static List<NetworkClue> Tick(NetworkDossier d, DateTime at, long sent = 0, long received = 0, bool names = true) =>
        NetworkReasoning.OnTick(d, sent, received, at, names, _ => false);

    /// <summary>Listes d'abuse.ch : lignes inventées, au format décrit par leur site. Aucun téléchargement.</summary>
    private static void Lists(Action<string, bool, string> truth, DateTime now)
    {
        string day = now.AddDays(-3).ToString("yyyy-MM-dd HH:mm:ss"), old = now.AddDays(-120).ToString("yyyy-MM-dd HH:mm:ss"), web = S("ht", "tp://");
        string fox = string.Join("\n",
            "################", "# \"first_seen_utc\",\"ioc_id\",\"ioc_value\",\"ioc_type\",\"threat_type\",\"fk_malware\",\"malware_alias\",\"malware_printable\",\"last_seen_utc\",\"confidence_level\",\"reference\"",
            $"\"{day}\", \"1\", \"203.0.113.9:4782\", \"ip:port\", \"botnet_cc\", \"win.x\", \"None\", \"X, le virus\", \"\", \"100\", \"\"",
            $"\"{old}\", \"2\", \"203.0.113.10:80\", \"ip:port\", \"botnet_cc\", \"win.x\", \"None\", \"X\", \"\", \"100\", \"\"",
            $"\"{old}\", \"3\", \"Chef.Exemple.org\", \"domain\", \"botnet_cc\", \"win.x\", \"None\", \"X\", \"\", \"75\", \"\"",
            $"\"{day}\", \"4\", \"douteux.exemple.org\", \"domain\", \"botnet_cc\", \"win.x\", \"None\", \"X\", \"\", \"50\", \"\"",
            $"\"{day}\", \"5\", \"git{""}hub.com\", \"domain\", \"payload_delivery\", \"win.x\", \"None\", \"X\", \"\", \"100\", \"\"",
            $"\"{day}\", \"6\", \"192.168.1.4:443\", \"ip:port\", \"botnet_cc\", \"win.x\", \"None\", \"X\", \"\", \"100\", \"\"",
            $"\"{day}\", \"7\", \"{new string('a', 64)}\", \"sha256_hash\", \"payload\", \"win.x\", \"None\", \"X\", \"\", \"100\", \"\"");
        string haus = string.Join("\n", "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter",
            $"\"1\",\"{old}\",\"{web}203.0.113.20:8080/bin.sh\",\"online\",\"{day}\",\"malware_download\",\"a,b\",\"\",\"x\"",
            $"\"2\",\"{old}\",\"{web}ancien.exemple.net/a.exe\",\"offline\",\"{old}\",\"malware_download\",\"\",\"\",\"x\"",
            $"\"3\",\"{old}\",\"{web}depot.exemple.net/a.exe\",\"online\",\"{day}\",\"malware_download\",\"\",\"\",\"x\"",
            $"\"4\",\"{old}\",\"{web}drive.goo{""}gle.com/uc?id=1\",\"online\",\"{day}\",\"malware_download\",\"\",\"\",\"x\"");
        var control = ServerList.ReadThreatFox(new StringReader(fox), now).ToList();
        var delivery = ServerList.ReadUrlHaus(new StringReader(haus), now).ToList();
        truth("Liste ThreatFox lue", control.SequenceEqual(["c;203.0.113.9|4782", "c;chef.exemple.org"]), "sans les adresses trop anciennes, les signalements douteux, les grands sites ni les fichiers");
        truth("Liste URLhaus lue", delivery.SequenceEqual(["d;203.0.113.20|8080", "d;depot.exemple.net"]), "seulement ce qui sert encore des virus, sans les sites de partage");

        string file = Path.Combine(Path.GetTempPath(), "rempart-serveurs-" + Guid.NewGuid().ToString("N")[..8] + ".list");
        try
        {
            File.WriteAllLines(file, control.Concat(delivery).Prepend("# essai"));
            var list = ServerList.Load(file);
            truth("Serveurs connus retrouvés", list.Count == 4 && list.Find("a.chef.exemple.org.") == ServerKind.Control && list.Find(IPAddress.Parse("203.0.113.9"), 4782) == ServerKind.Control &&
                  list.Find("Depot.exemple.net") == ServerKind.Delivery && list.Find(IPAddress.Parse("::ffff:203.0.113.20"), 8080) == ServerKind.Delivery, "sous-domaines, majuscules et adresses compris");
            truth("Serveurs ordinaires laissés tranquilles", list.Find("exemple.org") == ServerKind.Unknown && list.Find("monchef.exemple.org") == ServerKind.Unknown &&
                  list.Find(IPAddress.Parse("203.0.113.9"), 443) == ServerKind.Unknown && ServerList.Load(file + ".absent").Count == 0, "autre site, ou autre porte de la même adresse");
        }
        finally
        {
            File.Delete(file);
        }

        var known = new NetworkDossier();
        NetworkReasoning.OnListed(known, ServerKind.Control, "chef.exemple.org");
        var spread = new NetworkDossier();
        NetworkReasoning.OnListed(spread, ServerKind.Delivery, "depot.exemple.net");
        truth("Serveur connu : décision", Judge(Downloaded(), known).Ruling == Ruling.Pause && Judge(Downloaded(), spread).Ruling == Ruling.Alert && NetworkReasoning.OnListed(new(), ServerKind.Unknown, "x") is null,
            "commande de virus : pause ; site de distribution seul (peut-être piraté) : alerte");

        string a = new('a', 64), b = new('b', 64), c = new('c', 64);
        var merged = Rempart.Core.Services.SignatureUpdater.MergeHashes([$"{a};MalwareBazaar", "# note", $"{b};MalwareBazaar"],
            Rempart.Core.Services.SignatureUpdater.ReadHashes(new StringReader($"# \"first_seen_utc\",\"sha256_hash\"\n\"{day}\", \"{b.ToUpperInvariant()}\", \"x\"\n\"{day}\", \"{c}\", \"x\"")));
        truth("Empreintes ajoutées à celles déjà reçues", merged is { Count: 3, Added: 1 } && merged.Text.Contains(c + ";MalwareBazaar"), "la nouvelle liste ne couvre que deux jours");
    }

    public static void Run(Action<string, bool, string> truth)
    {
        var now = DateTime.UtcNow;
        string telegram = S("api.tele", "gram.org"), dynamic = S("maison.duck", "dns.org"), address = S("api.ipi", "fy.org");

        // ---------------------------------------------------------------- Lecture
        truth("Gardien : sites de rendez-vous reconnus", NetworkReasoning.Classify(dynamic) == SiteKind.DynamicName &&
              NetworkReasoning.Classify(telegram.ToUpperInvariant() + ".") == SiteKind.MessagingRobot && NetworkReasoning.Classify(address) == SiteKind.PublicAddress &&
              NetworkReasoning.Classify(S("0.tcp.eu.ngr", "ok.io")) == SiteKind.Tunnel, "sous-domaines, majuscules et point final compris");
        truth("Gardien : sites ordinaires", NetworkReasoning.Classify("www.exemple.fr") == SiteKind.Ordinary &&
              NetworkReasoning.Classify(S("monduck", "dns.org")) == SiteKind.Ordinary && NetworkReasoning.Classify(S("tele", "gram.org")) == SiteKind.Ordinary,
            "un nom qui se termine pareil n'est pas un sous-domaine");
        // Labo du 24/12 : téléchargeur douteux, mais sous le seuil, qui va chercher sa suite dans un espace loué chez un grand hébergeur.
        string[] rented = { "nom-libre.s3.ap-northeast-1.amazonaws.com", "s3-eu-west-1.amazonaws.com", "boite.oss-cn-hongkong.aliyuncs.com", "a-1.cos.ap-tokyo.myqcloud.com", "compte.blob.core.windows.net", "pub-1.r2.dev" };
        string[] usual = { "dynamodb.eu-west-1.amazonaws.com", "s3.exemple.fr", "www.aliyun.com", "update.microsoft.com", "fakeamazonaws.com", "www.googleapis.com" };
        truth("Gardien : espaces de stockage loués reconnus", rented.All(n => NetworkReasoning.Classify(n) == SiteKind.Storage) && usual.All(n => NetworkReasoning.Classify(n) == SiteKind.Ordinary),
            $"{rented.Length} hébergeurs, {usual.Length} noms voisins laissés de côté");
        var fetch = new NetworkDossier();
        Name(fetch, rented[0], Web);
        var doubtful = Downloaded().Add(Lens.Content, 25, "Le modèle de détection juge ce programme inhabituel");
        truth("Gardien : programme douteux qui va chercher sa suite", Judge(doubtful, fetch).Ruling == Ruling.Pause && Judge(doubtful, new NetworkDossier()).Ruling < Ruling.Pause, $"{Judge(doubtful, fetch).Weight}/100");
        truth("Contre-épreuve : logiciel inconnu mais ordinaire, même hébergeur", Judge(Downloaded(), fetch).Ruling < Ruling.Alert &&
              Judge(Downloaded().Add(Lens.Content, 10, "détail sans importance"), fetch).Ruling < Ruling.Alert, "aucune alerte");
        var answer = NetworkReasoning.ParseAnswer("type:  5 alias.exemple.fr;::ffff:198.51.100.20;2001:db8::5;");
        truth("Gardien : réponse de Windows lue", answer.Count == 2 && answer[0].Equals(Web), string.Join(", ", answer));

        Lists(truth, now);

        var regular = new NetworkDossier();
        Beat(regular, Server, 4000, now, 30, 6, 0.1);
        truth("Gardien : rappel régulier repéré", regular.Clues.Any(c => c.Key == "beacon") &&
              NetworkReasoning.Period(Enumerable.Range(0, 6).Select(i => now.AddSeconds(i * 30))) == TimeSpan.FromSeconds(30), "6 contacts toutes les 30 s, à 10 % près");
        var human = new NetworkDossier();
        foreach (double s in new[] { 0.0, 3, 41, 44, 190, 200, 470, 477, 900 })
        {
            NetworkReasoning.OnContact(human, Server, 443, false, false, now.AddSeconds(s));
        }

        var burst = new NetworkDossier();
        Beat(burst, Server, 443, now, 0.4, 12);
        truth("Gardien : usage normal, pas un rappel", human.Clues.Count == 0 && burst.Clues.Count == 0, "contacts au hasard ; rafale au chargement d'une page");

        // Vrais rappels, brouillés à 70 % : outil Mythic réglé sur 5 minutes (écarts en secondes, TQH-C2, CC BY 4.0).
        int[] mythic = { 201, 486, 231, 111, 426, 99, 408, 396, 387, 456, 396, 342, 366, 318, 243, 255, 183, 147, 111, 126, 432 };
        var masked = new NetworkDossier();
        Follow(masked, mythic.Select(s => (double)s));
        truth("Gardien : vrai rappel brouillé à 70 %", masked.Clues.SingleOrDefault() is { Key: "rhythm", Weight: 25 } && Judge(Downloaded(), masked).Ruling < Ruling.Pause,
            masked.Clues.FirstOrDefault()?.Text ?? "rien");
        var relay = new NetworkDossier();
        Name(relay, dynamic, Server);
        Follow(relay, mythic.Select(s => (double)s));
        truth("Gardien : rappel brouillé vers un site de rendez-vous", Judge(Downloaded(), relay).Ruling == Ruling.Pause, $"{Judge(Downloaded(), relay).Weight}/100");

        Heartbeats(truth);

        var pairs = new NetworkDossier();
        Follow(pairs, Enumerable.Range(0, 7).SelectMany(_ => new[] { 0.3, 59.7 }));
        truth("Gardien : deux connexions à chaque rappel", pairs.Clues.Any(c => c.Key == "beacon"), pairs.Clues.FirstOrDefault()?.Text ?? "rien");

        // Personne qui consulte le même site : pauses très inégales, même hasard à chaque essai.
        var chance = new Random(7);
        int wrong = Enumerable.Range(0, 200).Count(_ =>
        {
            var reader = new NetworkDossier();
            Follow(reader, Enumerable.Range(0, 60).Select(_ => 40 * Math.Exp(1.2 * Math.Sqrt(-2 * Math.Log(1 - chance.NextDouble())) * Math.Cos(2 * Math.PI * chance.NextDouble()))));
            return reader.Clues.Count > 0;
        });
        truth("Gardien : usage humain, 200 essais de 60 visites", wrong <= 4, $"{wrong} pris pour un rappel");

        void Follow(NetworkDossier dossier, IEnumerable<double> gaps)
        {
            var at = now;
            NetworkReasoning.OnContact(dossier, Server, 443, false, false, at);
            foreach (double gap in gaps)
            {
                NetworkReasoning.OnContact(dossier, Server, 443, false, false, at = at.AddSeconds(gap));
            }
        }

        var direct = new NetworkDossier();
        NetworkReasoning.OnContact(direct, Server, 4000, false, false, now);
        bool early = Tick(direct, now.AddSeconds(2)).Count > 0;
        bool late = Tick(direct, now.AddSeconds(6)).Any(c => c.Key == "direct");
        var named = new NetworkDossier();
        NetworkReasoning.OnContact(named, Web, 443, false, false, now); // la connexion est annoncée avant la demande de nom
        Name(named, "www.exemple.fr", Web);
        var blind = new NetworkDossier();
        NetworkReasoning.OnContact(blind, Server, 4000, false, false, now);
        truth("Gardien : serveur contacté par son numéro", !early && late && direct.DirectAddresses.Single().Equals(Server) && Tick(named, now.AddSeconds(9)).Count == 0 &&
              Tick(blind, now.AddSeconds(9), names: false).Count == 0, "attend la demande de nom ; se tait si Windows ne les annonce pas");

        var lost = new NetworkDossier();
        foreach (string n in new[] { "xkqjvzwp", "qzxvkjtr", "wvxqzkjp", "zkxqvwjt", "jqxzvkwp", "vkzxqjwt", "pxqzjvkw", "tzqxkvjw" })
        {
            Name(lost, n + ".com");
        }

        var typo = new NetworkDossier();
        foreach (string n in new[] { "exemple", "bibliotheque", "telechargement", "imprimante", "photographie", "restaurant", "calendrier", "messagerie", "boutique" })
        {
            Name(typo, n + ".fr");
        }

        truth("Gardien : noms tirés au hasard", lost.Clues.Any(c => c.Key == "generated") && typo.Clues.Count == 0, "8 noms introuvables sans aucun mot ; de vrais mots mal écrits, non");

        // Noms composés de vrais mots : aucun n'est suspect, leur nombre l'est.
        string[] words = { "maison", "jardin", "soleil", "montagne", "riviere", "voiture", "fenetre", "musique", "lumiere", "histoire", "couleur", "village", "chemin", "nuage", "hiver", "orange" };
        NetworkDossier Ask(double seconds, Func<int, string> site, int count = 16)
        {
            var dossier = new NetworkDossier();
            for (int i = 0; i < count; i++)
            {
                NetworkReasoning.OnName(dossier, site(i), notFound: true, Array.Empty<IPAddress>(), now.AddSeconds(i * seconds));
            }

            return dossier;
        }

        var composed = Ask(4, i => words[i] + words[(i + 5) % 16] + ".net");
        truth("Gardien : sites introuvables à la suite", composed.Clues.SingleOrDefault() is { Key: "missing", Weight: 20 } && Judge(Downloaded(), composed).Ruling < Ruling.Alert,
            $"{composed.Clues.FirstOrDefault()?.Text} ; indice faible, jamais une alerte à lui seul");
        Beat(composed, Server, 443, now.AddMinutes(2), 30, 7);
        truth("Gardien : sites introuvables puis rappels réguliers", Judge(Downloaded(), composed).Ruling == Ruling.Pause, $"{Judge(Downloaded(), composed).Weight}/100 : le virus a trouvé son serveur");
        truth("Gardien : sites introuvables, usage normal", Ask(120, i => words[i] + ".fr").Clues.Count == 0 && Ask(1, i => words[i] + ".exemple.com").Clues.Count == 0 &&
              Ask(1, i => words[i] + ".lan").Clues.Count == 0 && Ask(1, i => words[i] + ".fr", NetworkReasoning.MissingSites - 1).Clues.Count == 0,
            "étalés dans le temps, d'un même site, ou du réseau de la maison : rien");
        var both15 = Ask(1, i => i < 15 ? words[i] + ".fr" : "a.b");
        foreach (string n in new[] { "xkqjvzwp", "qzxvkjtr", "wvxqzkjp", "zkxqvwjt", "jqxzvkwp", "vkzxqjwt", "pxqzjvkw", "tzqxkvjw" })
        {
            Name(both15, n + ".com");
        }

        truth("Gardien : le même fait ne compte pas deux fois", both15.Clues.SingleOrDefault()?.Key == "generated", string.Join(", ", both15.Clues.Select(c => c.Key)));

        // Modèle des noms de sites : mêmes notes qu'à l'entraînement, et noms introuvables qu'un logiciel honnête demande vraiment.
        var learnt = new (string Name, double Score)[] { ("ogicapitalinc", 0.18898551864052032), ("enterprisenetworkingplanet", 0.29370727763622195), ("gabfvxnrwdlwmwo", 0.9997696871819874), ("xgqbtdeaipclyln", 0.9997375041884824) };
        truth("Noms de sites : le modèle note comme à l'entraînement", SiteNameBrain.IsLoaded && learnt.All(l => Math.Abs(SiteNameBrain.Score(l.Name) - l.Score) < 1e-6),
            string.Join(", ", learnt.Select(l => $"{l.Name} {SiteNameBrain.Score(l.Name):0.00}")));
        string[] honest =
        {
            "wpad.home", "isatap.lan", "imprimante-hp.local", "serveur-fichiers.entreprise.local", "www.exemple-inexistant.fr", "telemetry.exemple.com", "crash-reports.exemple.net",
            "update.monlogiciel.com", "googel.com", "facebok.com", "youtub.com", "wikipedai.org", "credit-agricole-banque.fr", "minecraft-serveur.net", "api.studio-independant.io",
            "db5sch101110114.exemple.com", "r3---sn-25ge7nzs.exemple.com", "xn--bibliothque-46a.fr", "a.b", "nas.maison", "cdn-assets.jeu-video.gg", "vpn2.universite.ac.uk"
        };
        var accused = honest.Where(NetworkReasoning.LooksGenerated).ToList();
        truth("Noms de sites : fautes de frappe, réseau de la maison et d'entreprise", accused.Count <= 1, accused.Count == 0 ? $"{honest.Length} noms, aucun signalé" : string.Join(", ", accused));
        string[] made =
        {
            "qkdchxxxzn.com", "sauyxsjmubqmdjtrdm.com", "1cfci3lpp2g03jym.ru", "f3x1n345petw4wp30uhu." + S("dd", "ns.net"), "isquiavtmorxgg.co.uk", "ibbwnhgh.mooo.com",
            "xd5c0a80e19a374b8980c4fc0df846e39b.cn", "ftqwmkragsyvkrbxjpmnw.nu", "mfcbaofdekellddb.net", "3w52nwpyr89e.net", "vhobmdkwchobjitcn.me", "xuconvvoonqr.us"
        };
        int found = made.Count(NetworkReasoning.LooksGenerated);
        truth("Noms de sites : fabriqués par douze familles de virus", found >= 11, $"{found} sur {made.Length}, co.uk et noms gratuits compris");

        // ---------------------------------------------------------------- Attaques imitées
        var remote = new NetworkDossier();
        Name(remote, dynamic, Server);
        Beat(remote, Server, 6000, now, 10, 7);
        var r = Judge(Downloaded("facture.exe"), remote);
        truth("Gardien : prise de contrôle à distance", r.Ruling == Ruling.Pause && r.Report.Contains("Réseau : "), $"{r.Ruling} {r.Weight}/100");

        var thief = new NetworkDossier();
        Name(thief, address, Web);
        Name(thief, telegram, Server);
        var t = Judge(Downloaded(), thief);
        truth("Gardien : voleur de données vers une messagerie", t.Ruling == Ruling.Pause, $"{t.Ruling} {t.Weight}/100");

        var upload = new NetworkDossier();
        Tick(upload, now, sent: 6 << 20, received: 40_000);
        var u = Judge(Downloaded().Add(Lens.Behaviour, 45, "outil.exe a accédé aux mots de passe de Chrome"), upload);
        truth("Gardien : mots de passe lus puis données envoyées", u.Ruling == Ruling.Stop, $"{u.Ruling} {u.Weight}/100 : deux cerveaux d'accord");

        var worm = new NetworkDossier();
        for (int i = 1; i <= NetworkReasoning.LocalSweep; i++)
        {
            NetworkReasoning.OnContact(worm, IPAddress.Parse($"192.168.1.{i}"), 445, false, false, now.AddSeconds(i));
        }

        var w = Judge(Downloaded(), worm);
        truth("Gardien : ver sur le réseau local", w.Ruling == Ruling.Pause && StoryStages.Of("Rempart:Network/Sweep", ThreatCategory.Backdoor) == AttackStage.Lateral,
            $"{w.Ruling} {w.Weight}/100");

        var closed = new NetworkDossier();
        for (int i = 1; i <= NetworkReasoning.LocalSweep; i++)
        {
            NetworkReasoning.OnAttempt(closed, IPAddress.Parse($"192.168.1.{i}"), 445, now.AddSeconds(i));
        }

        var knock = new NetworkDossier();
        for (int i = 0; i < 40; i++)
        {
            NetworkReasoning.OnAttempt(knock, IPAddress.Parse($"203.0.113.{i + 1}"), 20000 + i * 37, now.AddSeconds(i)); // torrent
            NetworkReasoning.OnAttempt(knock, IPAddress.Parse("192.168.1.50"), 445, now.AddSeconds(i)); // disque réseau éteint
        }

        var cw = Judge(Downloaded(), closed);
        truth("Gardien : ver devant des portes fermées", cw.Ruling == Ruling.Pause && knock.Clues.Count == 0,
            $"{cw.Ruling} {cw.Weight}/100 ; disque réseau éteint et partage de fichiers : rien");

        // Fiche ouverte avant l'annonce du lancement (programme qui se connecte dès sa première seconde).
        const string app = @"C:\Users\u\Downloads\outil.exe";
        ProcessRecord Seen(string path, double seconds) => new() { Pid = 4242, ImagePath = path, StartUtc = now.AddSeconds(seconds) };
        truth("Gardien : dossier gardé quand le lancement est annoncé en retard",
            ProcessTracker.IsSameProcess(Seen(app, 0), app.ToUpperInvariant(), now.AddSeconds(4), now) && ProcessTracker.IsSameProcess(Seen(app, 0), app, now.AddSeconds(4), null) &&
            !ProcessTracker.IsSameProcess(Seen(app, -600), app, now, now) && !ProcessTracker.IsSameProcess(Seen(app, 0), @"C:\autre.exe", now, now),
            "même numéro et même départ ; un numéro repris par un autre programme repart de zéro");
        var tracker = new ProcessTracker(new Rempart.Core.Engine.TrustVerifier());
        int self = Environment.ProcessId;
        var before = tracker.Get(self)!;
        before.Network = new Network.NetworkWatch();
        var after = tracker.OnStart(self, 77, before.ImagePath, DateTime.UtcNow);
        truth("Gardien : fiche conservée, parent complété", ReferenceEquals(before, after) && after is { ParentPid: 77, Network: not null } &&
              !ReferenceEquals(before, tracker.OnStart(self, 77, @"C:\autre.exe", DateTime.UtcNow)), "essai sur le processus de ce test");

        var miner = new NetworkDossier();
        Name(miner, S("pool.support", "xmr.com"), Server);
        var m = Judge(Downloaded(), miner);
        truth("Gardien : mineur caché", m.Ruling == Ruling.Pause, $"{m.Ruling} {m.Weight}/100");

        var brain = Judge(Downloaded().Add(Lens.Content, 50, "Le modèle de détection juge ce programme suspect"), remote);
        truth("Gardien : programme déjà soupçonné par un autre cerveau", brain.Ruling == Ruling.Stop, $"{brain.Ruling} {brain.Weight}/100");

        // ---------------------------------------------------------------- Logiciels honnêtes
        var game = new NetworkDossier();
        Name(game, "jeu.exemple.com", Web);
        Name(game, S("ip-", "api.com"), Web);
        for (int i = 0; i < 40; i++)
        {
            NetworkReasoning.OnContact(game, IPAddress.Parse($"203.0.113.{i + 1}"), 27015 + i, udp: true, false, now.AddSeconds(i * 5));
        }

        NetworkReasoning.OnContact(game, Web, 443, false, false, now);
        Tick(game, now.AddSeconds(30), sent: 20 << 20, received: 15 << 20);
        truth("Honnête : jeu téléchargé, non signé", Judge(Downloaded("jeu.exe"), game).Ruling < Ruling.Alert, $"{Judge(Downloaded("jeu.exe"), game).Ruling}");

        var updater = new NetworkDossier();
        Name(updater, "maj.exemple.com", Web);
        Beat(updater, Web, 443, now, 600, 8);
        truth("Honnête : mise à jour toutes les 10 minutes", Judge(Downloaded(), updater).Ruling < Ruling.Pause, $"{Judge(Downloaded(), updater).Ruling} au plus, jamais de pause");

        var torrent = new NetworkDossier();
        for (int i = 1; i <= 40; i++)
        {
            NetworkReasoning.OnContact(torrent, IPAddress.Parse($"203.0.113.{i}"), 20000 + i * 37, false, i % 3 == 0, now.AddMilliseconds(i * 90));
        }

        Tick(torrent, now.AddSeconds(8), sent: 900L << 20, received: 100L << 20);
        truth("Honnête : partage de fichiers (torrent)", Judge(Downloaded("torrent-portable.exe"), torrent).Ruling < Ruling.Alert,
            $"{torrent.Clues.Count} indice, {Judge(Downloaded(), torrent).Ruling}");

        var fan = new NetworkDossier();
        for (int i = 1; i <= 20; i++)
        {
            NetworkReasoning.OnContact(fan, IPAddress.Parse($"203.0.113.{i}"), 443, false, false, now);
        }

        truth("Gardien : beaucoup de serveurs sur une même porte", Tick(fan, now.AddSeconds(9), sent: 90L << 20).Any(c => c.Key == "upload"),
            "ce n'est pas un torrent : l'envoi compte");
        var resolver = new NetworkDossier();
        Beat(resolver, IPAddress.Parse("8.8.8.8"), 443, now, 30, 8);
        truth("Honnête : annuaire public appelé par son numéro", Tick(resolver, now.AddMinutes(9)).Count == 0 && resolver.Clues.Count == 0 && !resolver.DirectAddresses.Any(),
            "Google, Cloudflare, Quad9");

        var backup = new NetworkDossier();
        Name(backup, "sauvegarde.exemple.com", Web);
        NetworkReasoning.OnContact(backup, Web, 443, false, false, now);
        Tick(backup, now.AddSeconds(30), sent: 5L << 30, received: 1 << 20);
        truth("Honnête : sauvegarde en ligne non signée", Judge(Downloaded(), backup).Ruling < Ruling.Pause, $"{Judge(Downloaded(), backup).Ruling}");

        var installed = new CaseFile("logiciel.exe", @"C:\Program Files\Logiciel\logiciel.exe", running: true).Excuse(AlibiStrength.Strong, "signé par un éditeur reconnu");
        truth("Honnête : logiciel signé, même très bavard", Judge(installed, remote).Ruling <= Ruling.Alert, $"{Judge(installed, remote).Ruling}");

        var weak = Judge(Downloaded().Add(Lens.Content, 26, "Petite bizarrerie"), regular);
        truth("Gardien : deux indices faibles ne condamnent pas", weak.Ruling == Ruling.Pause && weak.Weight >= Malicious,
            $"{weak.Weight}/100 : pause et question, jamais de quarantaine sur la seule foi du réseau");
        truth("Gardien : sans provenance Internet, pas de pause", Judge(new CaseFile("essai.exe", @"D:\Projets\essai.exe", running: true)
            .Add(Lens.Origin, 5, "sans signature numérique : on ne sait pas qui l'a fabriqué"), remote).Ruling < Ruling.Pause, "programme fait maison");

        // ---------------------------------------------------------------- Mémoire
        string file = Path.Combine(Path.GetTempPath(), $"rempart-gardien-{Environment.ProcessId}.json");
        try
        {
            var memory = new NetworkMemory();
            for (int day = 0; day < NetworkMemory.HabitDays; day++)
            {
                truth($"Gardien : habitude, jour {day + 1}", !memory.IsHabitual("programme", "maj.exemple.com"), "pas encore habituelle");
                memory.Learn("programme", new[] { "maj.exemple.com" }, now.AddDays(day - 5));
                memory.Learn("programme", new[] { "maj.exemple.com" }, now.AddDays(day - 5));
            }

            memory.Remember(new[] { Server, IPAddress.Parse("192.168.1.1") }, now);
            memory.CountDecision(acted: false);
            memory.Save(file);
            string text = File.ReadAllText(file);
            var again = NetworkMemory.Load(file, now);
            truth("Gardien : habitude retenue, par programme", again.IsHabitual("programme", "maj.exemple.com") && !again.IsHabitual("autre", "maj.exemple.com") && again.WouldHaveActed == 1,
                "3 jours différents ; un autre programme n'en profite pas");
            truth("Gardien : aucun nom enregistré", !text.Contains("exemple") && !text.Contains("programme"), "empreintes seulement");
            truth("Gardien : serveur d'un virus arrêté", again.IsKnownServer(Server) && !again.IsKnownServer(IPAddress.Parse("192.168.1.1")) &&
                  !NetworkMemory.Load(file, now.AddDays(31)).IsKnownServer(Server), "retenu 30 jours ; jamais un appareil de la maison");
            var accomplice = new NetworkDossier();
            NetworkReasoning.OnContact(accomplice, Server, 443, false, false, now, knownServer: true);
            truth("Gardien : complice reconnu", Judge(Downloaded(), accomplice).Ruling == Ruling.Pause, "même serveur qu'un virus déjà arrêté");
            again.Release(new[] { Server });
            truth("Gardien : programme autorisé par l'utilisateur", !again.IsKnownServer(Server), "ses serveurs sont oubliés");
            again.Remember(new[] { Server }, now);
            again.Forget(now);
            truth("Gardien : mémoire effacée", !again.IsHabitual("programme", "maj.exemple.com") && again.IsKnownServer(Server), "les serveurs des virus arrêtés restent");
            File.WriteAllText(file, "{ illisible");
            truth("Gardien : fichier abîmé", NetworkMemory.Load(file, now).WouldHaveActed == 0, "repart de zéro sans erreur");
        }
        finally
        {
            File.Delete(file);
        }

        var defaults = new AppSettings();
        truth("Gardien : observe avant d'agir", defaults.NetworkBrain && !defaults.NetworkBrainActs, "réglage de départ : allumé, sans droit d'agir");
    }

    /// <summary>--site-names liste.tsv (nom, note attendue) : mêmes notes qu'à l'entraînement, à la virgule près, et vitesse du modèle.</summary>
    public static int SiteNames(string path)
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        var lines = File.ReadLines(path).Select(l => l.Split('\t')).Where(p => p.Length == 2)
            .Select(p => (Name: p[0], Expected: double.Parse(p[1], System.Globalization.CultureInfo.InvariantCulture))).ToList();
        long before = GC.GetTotalMemory(true);
        var load = System.Diagnostics.Stopwatch.StartNew();
        SiteNameBrain.Score("premier-appel");
        double ready = load.Elapsed.TotalMilliseconds;
        double mb = (GC.GetTotalMemory(true) - before) / 1048576.0;
        var clock = System.Diagnostics.Stopwatch.StartNew();
        double worst = lines.Max(l => Math.Abs(SiteNameBrain.Score(l.Name) - l.Expected));
        Console.WriteLine($"{lines.Count} noms, écart maximal {worst:E2}, {clock.Elapsed.TotalMicroseconds / lines.Count:0.0} millionièmes de seconde par nom, modèle prêt en {ready:0} ms, {mb:0.00} Mo");
        return worst < 1e-6 ? 0 : 1;
    }

    /// <summary>Connexion gardée ouverte avec un signe de vie régulier (vrais écarts et vraies tailles : CESNET-CC25, CC BY 4.0).</summary>
    private static HeldConnection Held(IEnumerable<double> gaps, params int[] sizes)
    {
        var held = new HeldConnection();
        double at = 5000;
        int i = 0;
        held.Add(at, sizes[0]);
        foreach (double gap in gaps)
        {
            at += gap * 1000;
            held.Add(at, sizes[++i % sizes.Length]);
            held.Add(at + 40, 2); // la réponse du serveur : même échange
        }

        return held;
    }

    private static void Heartbeats(Action<string, bool, string> truth)
    {
        double[] alive = [60.1, 59.9, 60, 60.2, 59.8, 60, 60.1, 60, 59.9];
        var virus = new NetworkDossier();
        var held = Held(alive, 2);
        var clue = NetworkReasoning.OnHeld(virus, Server, 1440, held.Recent(), named: false);
        truth("Gardien : signe de vie dans une connexion gardée ouverte", clue is { Key: "heartbeat", Weight: 30 } && held.Count == 10, clue?.Text ?? "rien");
        truth("Gardien : signe de vie, une seule fois", NetworkReasoning.OnHeld(virus, Server, 1440, held.Recent(), false) is null, "le même indice n'est pas compté deux fois");
        truth("Gardien : signe de vie, programme venu d'Internet", Judge(Downloaded(), virus).Ruling == Ruling.Alert, $"{Judge(Downloaded(), virus).Weight}/100 : alerte ; il faut un autre indice pour mettre en pause");

        var game = new NetworkDossier();
        NetworkReasoning.OnHeld(game, Server, 27015, held.Recent(), named: true);
        truth("Gardien : messagerie ou jeu qui garde le contact", NetworkReasoning.OnHeld(new(), Server, 443, held.Recent(), named: true) is null &&
            NetworkReasoning.OnHeld(new(), Server, 5228, held.Recent(), named: true) is null && game.Clues.SingleOrDefault() is { Weight: 15 } && Judge(Downloaded(), game).Ruling < Ruling.Alert,
            "site qui a un nom, porte habituelle : rien ; autre porte : petit indice, pas une alerte");
        truth("Gardien : signe de vie vers un numéro, porte du Web", NetworkReasoning.OnHeld(new(), Server, 443, held.Recent(), named: false) is { Weight: 20 }, "plus rare chez un virus, plus fréquent chez un logiciel honnête");
        truth("Gardien : connexion occupée, pas un signe de vie", NetworkReasoning.Heartbeat(Held(alive, 90_000).Recent()) is null &&
            NetworkReasoning.Heartbeat(Held([3, 41, 9, 146, 10, 270, 7, 33, 80, 12], 60).Recent()) is null && NetworkReasoning.Heartbeat(Held(alive.Take(6), 2).Recent()) is null,
            "gros échanges, écarts au hasard, ou trop peu d'échanges");
        truth("Gardien : signe de vie, un message au milieu", NetworkReasoning.Heartbeat(Held([60, 60, 60, 23, 60, 60, 60, 60, 60], 2, 2, 2, 2, 310).Recent()) is not null, "un écart différent est permis");
        truth("Gardien : signe de vie sur le réseau local", NetworkReasoning.OnHeld(new(), System.Net.IPAddress.Parse("192.168.1.20"), 1440, held.Recent(), false) is null, "imprimante, box, maison connectée : jamais");
    }

    /// <summary>--heartbeats battements.json : vraies connexions tenues (CESNET-CC25, préparé par entrainement\cesnet\battements.py).</summary>
    public static int HeartbeatsReplay(string path)
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        using var json = System.Text.Json.JsonDocument.Parse(File.ReadAllText(path));
        var tally = new SortedDictionary<string, (int All, int Found)>(StringComparer.Ordinal);
        foreach (var link in json.RootElement.EnumerateArray())
        {
            string label = link[0][0].GetString()!;
            var held = new HeldConnection();
            bool found = false;
            double start = link[1][0][0].GetDouble();
            if (NetworkReasoning.OnHeld(new(), Server, link[0][3].GetInt32(), Held([60, 60, 60, 60, 60, 60, 60, 60, 60], 2).Recent(), named: true) is null)
            {
                label += " (service connu)";
            }

            foreach (var exchange in link[1].EnumerateArray())
            {
                held.Add((exchange[0].GetDouble() - start) * 1000, exchange[1].GetInt64());
                found |= NetworkReasoning.Heartbeat(held.Recent()) is not null;
            }

            var (all, hits) = tally.GetValueOrDefault(label);
            tally[label] = (all + 1, hits + (found ? 1 : 0));
        }

        int virus = tally.Count(t => t.Key.StartsWith("virus", StringComparison.Ordinal));
        if (virus > 0)
        {
            Console.WriteLine($"  {tally.Count(t => t.Key.StartsWith("virus", StringComparison.Ordinal) && t.Value.Found > 0)} virus repérés sur {virus} ; ratés : " +
                              string.Join(", ", tally.Where(t => t.Value.Found == 0).Select(t => t.Key)));
        }

        foreach (var (key, (all, found)) in tally.Where(t => !t.Key.StartsWith("virus", StringComparison.Ordinal)))
        {
            Console.WriteLine($"  {key} : {found} connexions tenues sur {all} ({100.0 * found / all:0.00} %)");
        }

        return 0;
    }

    /// <summary>--rhythms liens.json : ce que le gardien voit de vrais rappels (TQH-C2, préparé par entrainement\c2\rythmes.py), réglage par réglage.</summary>
    public static int Rhythms(string path)
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        using var json = System.Text.Json.JsonDocument.Parse(File.ReadAllText(path));
        var tally = new SortedDictionary<string, (int All, int Exact, int Loose)>(StringComparer.Ordinal);
        foreach (var cell in json.RootElement.EnumerateObject())
        {
            foreach (var link in cell.Value.EnumerateArray())
            {
                string label = link[0][0].GetString()!;
                int port = link[0][3].GetInt32();
                bool hostile = label == "malicious_c2" && port is (80 or 8443);
                bool cesnet = label.StartsWith("sain:", StringComparison.Ordinal) || label.StartsWith("virus:", StringComparison.Ordinal);
                if (link[1].GetArrayLength() < BeaconMinimum || link[0][4].GetString() != "tcp" || !hostile && !cesnet && !label.StartsWith("benign", StringComparison.Ordinal))
                {
                    continue;
                }

                var dossier = new NetworkDossier();
                foreach (var time in link[1].EnumerateArray())
                {
                    NetworkReasoning.OnContact(dossier, Server, 443, false, false, DateTime.UnixEpoch.AddSeconds(time.GetDouble()));
                }

                string key = cesnet ? label : hostile ? $"{cell.Name[0]}, hasard {cell.Name[(cell.Name.LastIndexOf('j') + 1)..]} %" : "trafic ordinaire";
                var (all, exact, loose) = tally.GetValueOrDefault(key);
                tally[key] = (all + 1, exact + (dossier.Clues.Any(c => c.Key == "beacon") ? 1 : 0), loose + (dossier.Clues.Any(c => c.Key == "rhythm") ? 1 : 0));
            }
        }

        foreach (var (key, (all, exact, loose)) in tally)
        {
            Console.WriteLine($"  {key,-20} {all,5} liens : {100.0 * exact / all,5:0.0} % réguliers, {100.0 * loose / all,5:0.0} % irréguliers mais tenus");
        }

        return tally.Count > 0 ? 0 : 1;
    }

    private const int BeaconMinimum = NetworkReasoning.BeaconContacts;

    /// <summary>
    /// --guardian-check : le vrai moteur, protection NON démarrée et en surveillance seule. Des processus inventés (aucun n'est lancé)
    /// font des gestes réseau inventés ; on vérifie ce que le gardien publie, partage avec l'enquête et le fil d'attaque.
    /// </summary>
    public static int Check()
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        int failures = 0;
        void Truth(string name, bool ok, string detail)
        {
            failures += ok ? 0 : 1;
            Console.WriteLine($"  {(ok ? "RÉUSSI" : "ÉCHEC ")} {name} → {detail}");
        }

        string folder = Path.Combine(Path.GetTempPath(), "rempart-gardien-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(folder);
        try
        {
            using var engine = new ProtectionEngine(Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance);
            var settings = engine.Settings; // en mémoire seulement, jamais enregistré
            (settings.ResponseMode, settings.NetworkBrain, settings.NetworkBrainActs, settings.Sensitivity) = (ResponseMode.AuditOnly, true, false, Sensitivity.Standard);
            var events = new List<ActivityEvent>();
            engine.Activity.Published += e => { lock (events) { events.Add(e); } };
            var guardian = engine.Network.Guardian;
            int pid = 3_999_000;
            ProcessRecord Fake(string name, bool internet)
            {
                string path = Path.Combine(folder, name);
                File.WriteAllBytes(path, new byte[2048 + pid % 97]);
                if (internet)
                {
                    File.WriteAllText(path + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\n");
                }

                return new ProcessRecord { Pid = pid += 4, ImagePath = path, CommandLine = $"\"{path}\"" };
            }

            void Name(ProcessRecord p, string site) => guardian.Handle(new Network.NetworkGuardian.Signal(p, site, false, new() { Server }, null, 0, false, false, DateTime.UtcNow));
            void Calls(ProcessRecord p)
            {
                for (int i = 0; i < 7; i++)
                {
                    guardian.Handle(new Network.NetworkGuardian.Signal(p, null, false, null, Server, 6000, false, false, DateTime.UtcNow.AddSeconds(i * 10)));
                }
            }

            string dynamic = S("maison.duck", "dns.org");
            var observed = Fake("facture.exe", internet: true);
            Name(observed, dynamic);
            Calls(observed);
            var notes = events.Where(e => e.Pid == observed.Pid).ToList();
            Truth("Observation : la décision est notée une seule fois", notes.Count == 1 && notes[0].Title.StartsWith("Le gardien du réseau aurait mis en pause", StringComparison.Ordinal),
                notes.Count == 0 ? "rien" : notes[0].Title);
            Truth("Observation : rien d'autre ne change", observed is { Case: null, Handled: false, Suspended: false }, "aucun indice partagé, aucune action");

            var again = new ProcessRecord { Pid = pid += 4, ImagePath = observed.ImagePath, CommandLine = observed.CommandLine, ImageSha256 = observed.ImageSha256 };
            Name(again, dynamic);
            Calls(again);
            Truth("Observation : relancé, le même programme ne compte qu'une fois", again.Network is { Ignored: false, Highest: Ruling.Pause } &&
                  events.All(e => e.Pid != again.Pid), "un programme par jour");

            var own = Fake("projet.exe", internet: false);
            Name(own, dynamic);
            Calls(own);
            Truth("Programme fait maison : aucune note", events.All(e => e.Pid != own.Pid), "pas venu d'Internet");

            string windows = Path.Combine(Environment.SystemDirectory, "notepad.exe");
            var signed = new ProcessRecord { Pid = pid += 4, ImagePath = windows };
            Name(signed, dynamic);
            Calls(signed);
            var shell = new ProcessRecord { Pid = pid += 4, ImagePath = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"), CommandLine = "powershell.exe -File D:\\Projets\\sauvegarde.ps1" };
            Name(shell, dynamic);
            Calls(shell);
            Truth("Logiciel de Windows et script de l'utilisateur : pas suivis", signed.Network is { Ignored: true } && shell.Network is { Ignored: true } &&
                  events.All(e => e.Pid != signed.Pid && e.Pid != shell.Pid), guardian.Info is null ? "gardien non démarré : l'interface le montre éteint" : "ÉTAT FAUX");

            // Serveur appelé par son numéro : le nom de ce PC, demandé par n'importe qui, ne lui donne pas un nom ; un vrai site, si.
            IPAddress bare = IPAddress.Parse("203.0.113.50"), known = IPAddress.Parse("203.0.113.51");
            guardian.Answered(Dns.GetHostName().ToLowerInvariant() + ".maison.", new() { bare });
            guardian.Answered(Dns.GetHostName(), new() { bare });
            // « ..localmachine », tel que Windows l'a demandé en VM : l'adresse vient d'arriver, Rempart ne la connaît pas encore comme sienne.
            var mine = guardian.IsMine;
            guardian.IsMine = _ => false;
            guardian.Answered("..localmachine", new() { bare });
            guardian.Answered("..localmachine", new() { Server, bare });

            // Autre nom inconnu, ou vide : reconnu à ce que la réponse contient plusieurs adresses de ce PC.
            guardian.IsMine = ip => ip.Equals(bare) || ip.Equals(Server);
            guardian.Answered("ce-pc", new() { Server, bare });
            guardian.Answered(null, new() { bare, Server });
            guardian.IsMine = mine;
            guardian.Answered("www.exemple.fr", new() { known });
            var numbers = new[] { bare, known }.Select((ip, i) =>
            {
                var p = Fake($"numero{i}.exe", internet: true);
                guardian.Handle(new Network.NetworkGuardian.Signal(p, null, false, null, ip, 7707, false, false, Rempart.Core.Util.SteadyClock.UtcNow.AddSeconds(-20)));
                return p;
            }).ToList();
            guardian.Handle(default);
            Truth("Serveur appelé par son numéro, malgré le nom de ce PC", numbers[0].Network!.Dossier.Clues.Any(c => c.Key == "direct") && numbers[1].Network!.Dossier.Clues.Count == 0,
                "le serveur d'un vrai site, nommé par un autre programme, reste sans indice");

            // Serveur d'une liste d'abuse.ch.
            string list = Path.Combine(folder, "serveurs.list");
            File.WriteAllLines(list, ["# essai", "c;203.0.113.80|443", "d;depot.exemple.org"]);
            guardian.Listed = ServerList.Load(list);
            var caller = Fake("lecteur.exe", internet: true);
            guardian.Handle(new Network.NetworkGuardian.Signal(caller, null, false, null, IPAddress.Parse("203.0.113.80"), 443, false, false, DateTime.UtcNow));
            Truth("Serveur de virus connu d'abuse.ch", caller.Network is { Highest: Ruling.Pause } w && w.Dossier.Clues.Any(c => c.Key == "listed"), "pause demandée dès le premier contact");
            guardian.Listed = ServerList.Empty;

            // Un virus caché dans la mémoire d'un programme de confiance : celui-ci n'est pas suivi, mais son appel n'est pas honnête.
            var inside = new ProcessRecord { Pid = pid += 4, ImagePath = windows };
            guardian.WarnHidden(inside, "203.0.113.80:443");
            guardian.WarnHidden(inside, "203.0.113.80:443");
            var browsing = new ProcessRecord { Pid = pid += 4, ImagePath = @"C:\Program Files\Mozilla Firefox\firefox.exe" };
            guardian.WarnHidden(browsing, "chef.exemple.org");
            SpinWait.SpinUntil(() => { lock (events) { return events.Count(e => e.Pid == inside.Pid || e.Pid == browsing.Pid) >= 2; } }, 3000);
            Truth("Programme de confiance qui appelle un serveur de virus : signalé, pas touché", events.Count(e => e.Pid == inside.Pid && e.Severity == Severity.High) == 1 && inside is { Handled: false, Suspended: false } &&
                  events.Count(e => e.Pid == browsing.Pid && e.Severity == Severity.Medium) == 1, "une seule fois ; dans un navigateur, simple note");

            settings.NetworkBrainActs = true;
            var acting = Fake("relais.exe", internet: true);
            Name(acting, dynamic);
            Calls(acting);
            var action = events.LastOrDefault(e => e.Pid == acting.Pid);
            Truth("Droit d'agir : l'enquête conclut", action is { Kind: ActivityKind.Detection } && action.Detail?.Contains("Réseau : ") == true, action?.Title ?? "rien");
            Truth("Droit d'agir : indices partagés avec le détective", acting.Case?.Clues.Count(c => c.Lens == Lens.Network) == 2, $"{acting.Case?.Clues.Count} indices au dossier");

            // Un autre bouclier voit ensuite un geste : les deux ensemble suffisent.
            engine.Response.HandleProcessThreat(acting, 45, "Rempart:Infostealer/CredentialAccess", ThreatCategory.Infostealer, "relais.exe a accédé aux mots de passe de Chrome.",
                engine.Network, quarantineImage: false, suspendOnSuspicious: false);
            var both = events.LastOrDefault(e => e.Pid == acting.Pid);
            Truth("Deux cerveaux d'accord : arrêt demandé", both is { Severity: Severity.High } && both.Detail?.Contains("arrêt et quarantaine") == true, $"{both?.Title} ({both?.Score}/100)");

            // L'inverse : le geste d'abord, le réseau ensuite.
            var late = Fake("voleur.exe", internet: true);
            engine.Response.HandleProcessThreat(late, 45, "Rempart:Infostealer/CredentialAccess", ThreatCategory.Infostealer, "voleur.exe a accédé aux mots de passe de Chrome.",
                engine.Network, quarantineImage: false, suspendOnSuspicious: false);
            Name(late, dynamic);
            Truth("Geste d'abord, réseau ensuite : même conclusion", events.LastOrDefault(e => e.Pid == late.Pid) is { Severity: Severity.High }, "l'ordre ne compte pas");

            // Porte fermée de ce PC : Windows insiste environ deux secondes avant de renoncer, sans rien annoncer.
            var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int door = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();
            using (var client = new System.Net.Sockets.TcpClient())
            {
                var attempt = client.ConnectAsync(IPAddress.Loopback, door);
                bool seen = false;
                for (int i = 0; i < 40 && !seen && !attempt.IsCompleted; i++)
                {
                    Thread.Sleep(25);
                    seen = Native.TcpTable.GetAttempts().Any(a => a.Pid == Environment.ProcessId && a.RemotePort == door);
                }

                try
                {
                    attempt.Wait();
                }
                catch (AggregateException)
                {
                    // refusée, comme prévu
                }

                Truth("Connexion sans réponse : visible dans la table de Windows", seen, $"porte {door} de ce PC");
            }

            var read = System.Diagnostics.Stopwatch.StartNew();
            for (int i = 0; i < 50; i++)
            {
                Native.TcpTable.GetAttempts();
            }

            double cost = read.Elapsed.TotalMilliseconds / 50;
            Truth("Relevé des connexions sans réponse", cost < 5, $"{cost:0.00} ms, une fois par seconde");

            var clock = System.Diagnostics.Stopwatch.StartNew();
            for (int i = 0; i < 200_000; i++)
            {
                guardian.Handle(new Network.NetworkGuardian.Signal(own, null, false, null, Web, 443, false, false, DateTime.UtcNow));
            }

            double each = clock.Elapsed.TotalMicroseconds / 200_000;
            Truth("Vitesse", each < 50, $"{each:0.0} millionièmes de seconde par connexion");

            // Pire cas : cent programmes inconnus qui parlent chacun à 2 000 serveurs différents.
            long before = GC.GetTotalMemory(forceFullCollection: true);
            var crowd = Enumerable.Range(0, 100).Select(_ => new NetworkDossier()).ToList();
            foreach (var dossier in crowd)
            {
                for (int i = 0; i < 2000; i++)
                {
                    var ip = new IPAddress(new byte[] { 198, 51, (byte)(i >> 8), (byte)i });
                    NetworkReasoning.OnName(dossier, $"s{i}.exemple.com", false, new[] { ip });
                    NetworkReasoning.OnContact(dossier, new IPAddress(new byte[] { 203, 0, (byte)(i >> 8), (byte)i }), 445, false, false, DateTime.UtcNow);
                }
            }

            double mb = (GC.GetTotalMemory(forceFullCollection: true) - before) / 1048576.0;
            Truth("Mémoire, pire cas", mb < 25, $"{mb:0.0} Mo pour {crowd.Count} programmes très bavards");
        }
        finally
        {
            foreach (string f in Directory.GetFiles(folder))
            {
                File.Delete(f);
            }

            Directory.Delete(folder);
        }

        Console.WriteLine(failures == 0 ? "\nTous les essais du gardien sont réussis." : $"\n{failures} essai(s) en échec.");
        return failures == 0 ? 0 : 1;
    }
}
