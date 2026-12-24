using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Native;
using Rempart.Service.Network;

namespace Rempart.Service.Cli;

/// <summary>Auto-test du pare-feu : décisions (sans droits), et vérification réelle (--firewall-check, administrateur).</summary>
internal static class FirewallTests
{
    private const byte Tcp = 6, Udp = 17;
    private const string App = @"C:\Programmes\App\app.exe";

    public static void Run(Action<string, bool, string> truth)
    {
        List<PlannedFilter> Plan(FirewallConfig c, PlanContext? context = null) => FirewallPlanner.Build(c, context ?? new PlanContext());
        string Decide(FirewallConfig c, bool outgoing, string remote, int port, string program = App, byte protocol = Tcp, PlanContext? context = null)
        {
            var f = FirewallPlanner.Evaluate(Plan(c, context), new PacketProbe(outgoing, program, protocol, remote, outgoing ? 50000 : port, outgoing ? port : 50000));
            return f is null ? "libre" : f.Action == NetAction.Block ? "refusé" : "permis";
        }

        void Case(string name, string actual, string expected) => truth($"Pare-feu : {name}", actual == expected, expected + (actual == expected ? "" : $" (obtenu : {actual})"));

        var normal = FirewallConfig.CreateDefault();
        Case("navigation ordinaire", Decide(normal, true, "93.184.216.34", 443), "libre");
        Case("partage de fichiers vers Internet", Decide(normal, true, "93.184.216.34", 445), "refusé");
        Case("partage de fichiers vers un NAS", Decide(normal, true, "192.168.1.20", 445), "libre");
        Case("partage de fichiers vers Internet en IPv6", Decide(normal, true, "2606:4700::1111", 445), "refusé");
        Case("ce PC avec lui-même", Decide(normal, true, "127.0.0.1", 445), "permis");
        string certutil = Path.Combine(Environment.SystemDirectory, "cert" + "util.exe");
        Case("outil obsolète vers Internet", Decide(normal, true, "93.184.216.34", 443, certutil), "refusé");
        Case("outil obsolète vers le réseau local", Decide(normal, true, "10.0.0.5", 443, certutil), "libre");

        var offline = new FirewallConfig { Mode = FirewallMode.Offline };
        Case("hors ligne : Internet", Decide(offline, true, "1.1.1.1", 443), "refusé");
        Case("hors ligne : réseau local entrant", Decide(offline, false, "192.168.1.2", 80), "refusé");
        Case("hors ligne : ce PC", Decide(offline, true, "::1", 80), "permis");
        Case("hors ligne : une règle personnelle n'ouvre rien", Decide(new FirewallConfig
        {
            Mode = FirewallMode.Offline, Rules = { new NetRule { Action = NetAction.Allow } }
        }, true, "1.1.1.1", 443), "refusé");
        var lan = new FirewallConfig { Mode = FirewallMode.LanOnly };
        Case("réseau local seul : Internet", Decide(lan, true, "8.8.8.8", 53, protocol: Udp), "refusé");
        Case("réseau local seul : imprimante", Decide(lan, true, "192.168.0.9", 9100), "libre");

        var ask = new FirewallConfig { Mode = FirewallMode.Ask };
        Case("demander : programme inconnu vers Internet", Decide(ask, true, "1.1.1.1", 443), "refusé");
        Case("demander : programme inconnu vers le réseau local", Decide(ask, true, "192.168.1.1", 80), "permis");
        Case("demander : programme signé", Decide(ask, true, "1.1.1.1", 443, context: new PlanContext { AutoAllowed = new[] { App } }), "permis");
        string svchost = Path.Combine(Environment.SystemDirectory, "svchost.exe");
        Case("demander : noms de domaine", Decide(ask, true, "1.1.1.1", 53, svchost, Udp), "permis");
        Case("demander : entrées libres par défaut", Decide(ask, false, "1.1.1.1", 8080), "libre");
        Case("strict : entrées refusées", Decide(new FirewallConfig { Mode = FirewallMode.Strict }, false, "1.1.1.1", 8080), "refusé");

        FirewallConfig WithApp(AppNetPolicy policy, FirewallMode mode = FirewallMode.Normal) => new() { Mode = mode, Apps = { new AppNetRule { Path = App, Policy = policy } } };
        Case("programme bloqué", Decide(WithApp(AppNetPolicy.Block), true, "1.1.1.1", 443), "refusé");
        Case("programme bloqué : les autres passent", Decide(WithApp(AppNetPolicy.Block), true, "1.1.1.1", 443, @"C:\autre.exe"), "libre");
        Case("programme autorisé (mode Strict)", Decide(WithApp(AppNetPolicy.Allow, FirewallMode.Strict), true, "1.1.1.1", 443), "permis");
        Case("réseau local seulement : Internet", Decide(WithApp(AppNetPolicy.LanOnly), true, "1.1.1.1", 443), "refusé");
        Case("réseau local seulement : NAS", Decide(WithApp(AppNetPolicy.LanOnly), true, "192.168.1.5", 445), "permis");
        Case("Internet seulement : NAS", Decide(WithApp(AppNetPolicy.InternetOnly), true, "192.168.1.5", 445), "refusé");
        Case("sorties seulement : entrée", Decide(WithApp(AppNetPolicy.OutOnly), false, "1.1.1.1", 80), "refusé");
        Case("entrées seulement : sortie", Decide(WithApp(AppNetPolicy.InOnly), true, "1.1.1.1", 80), "refusé");
        Case("volume du jour épuisé", Decide(WithApp(AppNetPolicy.Allow), true, "1.1.1.1", 443, context: new PlanContext { OverQuota = new[] { App } }), "refusé");
        Case("programme remplacé depuis l'accord (mode Strict)", Decide(WithApp(AppNetPolicy.Allow, FirewallMode.Strict), true, "1.1.1.1", 443,
            context: new PlanContext { Replaced = new[] { App } }), "refusé");
        var expired = WithApp(AppNetPolicy.Block);
        expired.Apps[0].ExpiresUtc = DateTime.UtcNow.AddMinutes(-1);
        Case("droit expiré", Decide(expired, true, "1.1.1.1", 443), "libre");

        var rules = new FirewallConfig
        {
            Rules =
            {
                new NetRule { Name = "exception", Action = NetAction.Allow, Remote = "203.0.113.10", RemotePorts = "8000-8010" },
                new NetRule { Name = "tout ce réseau", Action = NetAction.Block, Remote = "203.0.113.0/24", Direction = NetDirection.Both }
            }
        };
        Case("règles dans l'ordre : l'exception passe", Decide(rules, true, "203.0.113.10", 8005), "permis");
        Case("règles dans l'ordre : le reste est refusé", Decide(rules, true, "203.0.113.10", 443), "refusé");
        Case("règle par réseau : entrées comprises", Decide(rules, false, "203.0.113.77", 22), "refusé");
        var publisher = new FirewallConfig { Rules = { new NetRule { Program = "éditeur:Exemple", Action = NetAction.Block } } };
        Case("règle par éditeur", Decide(publisher, true, "1.1.1.1", 443, context: new PlanContext { KnownPrograms = new Dictionary<string, string?> { [App] = "Exemple SARL" } }), "refusé");
        var list = new FirewallConfig { Lists = { new NetIpList { Name = "liste", Entries = { "198.51.100.0/24", "2001:db8::/32", "pas une adresse" } } } };
        Case("liste d'adresses (IPv4)", Decide(list, true, "198.51.100.9", 443), "refusé");
        Case("liste d'adresses (IPv6)", Decide(list, true, "2001:db8::1", 443), "refusé");
        Case("ping refusé", Decide(new FirewallConfig { Protections = { "ping-in" } }, false, "1.1.1.1", 8, protocol: 1), "refusé");
        var disabled = FirewallConfig.CreateDefault();
        disabled.Enabled = false;
        truth("Pare-feu : désactivé, aucun filtre", Plan(disabled).Count == 0, "0 filtre");

        var night = new NetSchedule { From = "22:00", To = "07:00", Days = 1 << 4 }; // vendredi soir
        truth("Pare-feu : horaire qui passe minuit", night.IsActive(new DateTime(2026, 12, 4, 23, 0, 0)) && night.IsActive(new DateTime(2026, 12, 5, 6, 0, 0)) &&
                                                     !night.IsActive(new DateTime(2026, 12, 5, 23, 0, 0)), "vendredi 22 h → samedi 7 h");
        bool refused = false;
        try
        {
            new FirewallConfig { Rules = { new NetRule { Remote = "300.1.1.1" } } }.Validate();
        }
        catch (ArgumentException)
        {
            refused = true;
        }

        truth("Pare-feu : adresse impossible refusée", refused, "message clair");
        truth("Pare-feu : site copié d'un navigateur", FirewallConfig.CleanDomain("https://www.Exemple.com/page?x=1") == "www.exemple.com", "www.exemple.com");
        truth("Pare-feu : ligne de liste publique", FirewallConfig.CleanDomain("0.0.0.0 pub.exemple.com # pub") == "pub.exemple.com", "pub.exemple.com");

        const string hosts = "# commentaire\r\n127.0.0.1 localhost\r\n";
        string with = HostsFile.Merge(hosts, new[] { "exemple.com" });
        truth("Pare-feu : sites ajoutés sans toucher au reste", with.StartsWith(hosts, StringComparison.Ordinal) && with.Contains("0.0.0.0 www.exemple.com"), "section ajoutée");
        truth("Pare-feu : sites retirés proprement", HostsFile.Merge(with, Array.Empty<string>()).TrimEnd() == hosts.TrimEnd(), "fichier d'origine");

        var loose = normal.Clone();
        loose.Protections.Remove("smb-internet");
        var tight = normal.Clone();
        tight.Mode = FirewallMode.Strict;
        truth("Pare-feu : retirer une protection exige le code", FirewallConfig.Weakens(normal, loose), "code exigé");
        truth("Pare-feu : durcir n'exige rien", !FirewallConfig.Weakens(normal, tight), "pas de code");
        truth("Pare-feu : lever un blocage exige le code", SelfDefense.Citadel.Loosens(WithApp(AppNetPolicy.Block), new AppNetRule { Path = App, Policy = AppNetPolicy.Allow }), "code exigé");
        foreach (var preset in FirewallCatalog.Presets)
        {
            truth($"Pare-feu : réglage « {preset.Title} » complet", preset.Protections.All(id => FirewallCatalog.Protections.Any(p => p.Id == id)), "protections connues");
        }
    }

    /// <summary>Logique du gardien et de la riposte (sans droits).</summary>
    /// <summary>Ce qui mérite une notification (une menace), et ce qui doit rester dans le journal (un réglage).</summary>
    private static void RunNotices(Action<string, bool, string> truth)
    {
        const string remote = "203.0.113.66";
        FirewallNotice? Say(PlannedFilter filter, TrustLevel trust = TrustLevel.Unsigned) => ThreatNotice.For(filter, !filter.Outgoing, App, remote, 443, trust);
        PlannedFilter Outside(bool program, bool yours, bool outgoing = true) => ThreatNotice.Describe(program, outgoing, yours);
        void Told(string name, FirewallNotice? notice, string expected) =>
            truth($"Pare-feu : prévenir, {name}", notice is { Threat: true, Blocked: true } n && (n.Title + n.Text + n.Detail).Contains(expected) && n.Target.Length > 0,
                notice is null ? "rien n'est annoncé" : $"{notice.Title} : {notice.Text}");
        void Silent(string name, FirewallNotice? notice) => truth($"Pare-feu : ne pas déranger, {name}", notice is null, notice?.Title ?? "journal seulement");

        Told("adresse connue pour servir à des virus", Say(Outside(program: false, yours: false)), remote + ":443");
        Told("la même, en entrée", Say(Outside(program: false, yours: false, outgoing: false)), "entrer sur ce PC");
        Told("un navigateur n'est pas accusé", Say(Outside(program: false, yours: false), TrustLevel.Signed), "un site, une publicité");
        Told("programme privé d'Internet par Rempart", Say(Outside(program: true, yours: false)), "coupé le réseau");
        Told("balayage de ports", ThreatNotice.Scan(remote, 24), "24 portes");
        Silent("adresse bloquée par l'utilisateur", Say(Outside(program: false, yours: true)));
        Silent("programme bloqué par l'utilisateur", Say(Outside(program: true, yours: true)));
        Silent("entrée chez un programme déjà coupé", Say(Outside(program: true, yours: false, outgoing: false)));
        truth("Pare-feu : prévenir, une connexion non bloquée n'est jamais dite bloquée",
            ThreatNotice.Passing(App, remote) is { Threat: true, Blocked: false } && ThreatNotice.Observed(App) is { Threat: true, Blocked: false }, "annoncées comme non bloquées");

        // Les vrais filtres du planificateur : canal de virus = annoncé, porte fermée ou mode choisi = journal.
        FirewallNotice? Planned(FirewallConfig config, int port, string program = App)
        {
            var filter = FirewallPlanner.Evaluate(FirewallPlanner.Build(config, new PlanContext()), new PacketProbe(true, program, Tcp, remote, 50000, port));
            return filter is { Action: NetAction.Block } ? ThreatNotice.For(filter, false, program, remote, port, TrustLevel.Unsigned) : null;
        }

        var all = new FirewallConfig { Protections = FirewallCatalog.Protections.Select(p => p.Id).ToList() };
        Told("minage de cryptomonnaie", Planned(new FirewallConfig { Protections = { "mining" } }, MiningPort()), "cryptomonnaie");
        Silent("partage de fichiers vers Internet", Planned(all, 445));
        Silent("mode Hors ligne", Planned(new FirewallConfig { Mode = FirewallMode.Offline }, 443));

        var old = System.Text.Json.JsonSerializer.Deserialize<FirewallConfig>("{}", Rempart.Core.Ipc.IpcProtocol.Json)!;
        truth("Pare-feu : prévenir, allumé aussi après une mise à jour", old.NotifyThreats && !old.NotifyBlocked, "réglage absent du fichier = allumé");
        truth("Pare-feu : prévenir, pas de rafale", ThreatNotice.Quiet(TrustLevel.Unsigned) >= TimeSpan.FromHours(1) && ThreatNotice.Quiet(TrustLevel.Signed) >= TimeSpan.FromHours(24),
            "1 h par programme, 24 h s'il est signé");

        static int MiningPort()
        {
            var rule = FirewallCatalog.Protections.First(p => p.Id == "mining").Rules.First(r => r.RemotePorts.Length > 0);
            return NetPorts.Parse(rule.RemotePorts)[0].Low;
        }
    }

    public static void RunGuards(Action<string, bool, string> truth)
    {
        string defender = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows Defender\Platform\4.18.1\MsMpEng.exe");
        truth("Pare-feu : gardien, antivirus de Windows protégé", SecurityTraffic.IsProtected(defender), "protégé");
        truth("Pare-feu : gardien, faux antivirus dans Téléchargements ignoré", !SecurityTraffic.IsProtected(@"C:\Users\x\Downloads\MsMpEng.exe"), "ignoré");
        truth("Pare-feu : gardien, programme ordinaire ignoré", !SecurityTraffic.IsProtected(@"C:\Program Files\App\app.exe"), "ignoré");

        RunNotices(truth);

        var detector = new ScanDetector();
        var now = new DateTime(2026, 12, 3, 12, 0, 0, DateTimeKind.Utc);
        var attacker = IPAddress.Parse("203.0.113.66");
        bool fired = false;
        int firedAt = 0;
        for (int port = 1; port <= 40 && !fired; port++)
        {
            fired = detector.Note(attacker, port, now.AddSeconds(port), out _);
            firedAt = port;
        }

        truth("Pare-feu : riposte au balayage de ports", fired && firedAt == ScanDetector.Threshold, $"au {ScanDetector.Threshold}e port");
        truth("Pare-feu : une seule riposte par balayage", !detector.Note(attacker, 99, now.AddSeconds(45), out _), "pas de doublon");
        bool quiet = false;
        for (int i = 0; i < 200; i++)
        {
            quiet |= detector.Note(IPAddress.Parse("198.51.100.7"), 443, now.AddSeconds(i % 50), out _);
        }

        truth("Pare-feu : connexions répétées au même port ≠ balayage", !quiet, "aucune riposte");
        bool slow = false;
        for (int port = 1; port <= 40; port++)
        {
            slow |= detector.Note(IPAddress.Parse("198.51.100.8"), port, now.AddMinutes(port * 2), out _);
        }

        truth("Pare-feu : essais très espacés ≠ balayage", !slow, "aucune riposte");
        var box = IPAddress.Parse("192.168.1.1");
        var exempt = new ScanDetector { Exempt = ip => ip.Equals(box) };
        bool boxFired = false;
        for (int port = 1; port <= 40; port++)
        {
            boxFired |= exempt.Note(box, port, now, out _);
        }

        truth("Pare-feu : la box n'est jamais visée", !boxFired, "jamais bloquée");
    }

    /// <summary>Vérification réelle, en administrateur : pose de vrais filtres (session dynamique, retirés à la fin) et mesure leur effet.</summary>
    public static int Check()
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.WriteLine("Rempart — vérification réelle du pare-feu");
        Console.WriteLine();
        if (!RempartPaths.IsElevated())
        {
            Console.WriteLine("À lancer en administrateur.");
            return 2;
        }

        int failures = 0;
        void Step(string name, bool ok, string detail = "")
        {
            failures += ok ? 0 : 1;
            Console.ForegroundColor = ok ? ConsoleColor.Green : ConsoleColor.Red;
            Console.Write(ok ? "  RÉUSSI " : "  ÉCHEC  ");
            Console.ResetColor();
            Console.WriteLine(name + (detail.Length > 0 ? " — " + detail : ""));
        }

        void Info(string text) => Console.WriteLine("         " + text);

        int me = Environment.ProcessId;
        var service = System.Diagnostics.Process.GetProcessesByName("Rempart.Service").Where(p => p.Id != me).Select(p => p.Id).ToList();
        Info(service.Count > 0
            ? $"Service Rempart en marche (PID {string.Join(", ", service)}) : la vérification utilise sa propre couche et ne le dérange pas."
            : "Service Rempart arrêté : la vérification est seule.");

        // Windows ne signale les refus que si son audit « Plateforme de filtrage » est actif : on l'allume pendant l'essai.
        uint? auditDrop = AuditPolicy.Query(AuditPolicy.PacketDrop), auditConnection = AuditPolicy.Query(AuditPolicy.Connection);
        bool auditSet = AuditPolicy.Set(AuditPolicy.PacketDrop, (auditDrop ?? 0) | AuditPolicy.Failure) &
                        AuditPolicy.Set(AuditPolicy.Connection, (auditConnection ?? 0) | AuditPolicy.Failure);
        Info(auditSet ? "Audit de la plateforme de filtrage allumé pendant l'essai (rendu à la fin)." : "Audit de Windows impossible à allumer : le journal des refus risque d'échouer.");

        using var session = new WfpSession(isolated: true);
        var startedUtc = DateTime.UtcNow;
        var ourIds = new HashSet<ulong>();
        try
        {
            Step("Ouverture de la session", session.Open(), $"{session.Status}, couche {session.SubLayer.ToString()[..8]}…");
            if (!session.IsOpen)
            {
                return 1;
            }

            Info($"Collecte des refus par Windows : {session.NetEventsStatus}.");
            string self = Environment.ProcessPath ?? "";
            var drops = new List<string>();
            session.Dropped += (drop, filter) =>
            {
                lock (drops)
                {
                    drops.Add($"{Path.GetFileName(drop.AppPath)} → {drop.Remote}:{drop.RemotePort} ({filter.Reason})");
                }
            };

            void Apply(string name, FirewallConfig config)
            {
                try
                {
                    var plan = FirewallPlanner.Build(config, new PlanContext { SelfPath = self });
                    var watch = System.Diagnostics.Stopwatch.StartNew();
                    session.Apply(plan);
                    Step(name, true, $"{session.FilterCount} filtres posés en {watch.ElapsedMilliseconds} ms, {session.Skipped} sautés (programmes absents)");
                }
                catch (Exception ex)
                {
                    Step(name, false, ex.Message);
                }
            }

            Apply("Configuration d'origine acceptée par Windows", FirewallConfig.CreateDefault());
            Apply("Toutes les protections, une règle et 1000 adresses acceptées", new FirewallConfig
            {
                Protections = FirewallCatalog.Protections.Select(p => p.Id).ToList(), BlockIncomingInternet = true, BlockIncomingLan = true,
                Rules = { new NetRule { Name = "essai", Remote = "203.0.113.0/24, 2001:db8::/32", RemotePorts = "1-10, 8080", Protocol = NetProtocol.Tcp } },
                Lists = { new NetIpList { Name = "essai", Entries = Enumerable.Range(0, 1000).Select(i => $"198.51.{i / 250}.{i % 250}").ToList() } }
            });

            CheckGuard(session, Step);

            var gateway = NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up)
                .SelectMany(n => n.GetIPProperties().GatewayAddresses).Select(g => g.Address)
                .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any));
            if (gateway is null)
            {
                Info("(aucune passerelle réseau : essais de blocage impossibles)");
                return failures > 0 ? 1 : 0;
            }

            Info($"Essais : une demande de connexion TCP vers le port 9 (« discard ») de la box {gateway} — rien n'est envoyé au-delà.");

            // Pourquoi TCP : un petit paquet UDP est accepté tout de suite par Windows (envoi « rapide ») puis filtré en silence,
            // l'envoi paraît donc toujours réussi. Une connexion TCP, elle, est autorisée ou refusée par le pare-feu AVANT de partir :
            // refus = « accès refusé » (10013), immédiat. Réponse de la box, refus de connexion ou délai dépassé = le paquet est sorti.
            SocketError Try()
            {
                using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    var connect = socket.ConnectAsync(new IPEndPoint(gateway, 9));
                    return connect.Wait(1500) ? SocketError.Success : SocketError.TimedOut;
                }
                catch (AggregateException ex) when (ex.InnerException is SocketException s)
                {
                    return s.SocketErrorCode;
                }
                catch (SocketException ex)
                {
                    return ex.SocketErrorCode;
                }
            }

            bool guardNoticed = false;
            void Expect(string name, FirewallConfig config, bool allowed)
            {
                try
                {
                    // La vérification bloque son propre programme (Rempart.Service.exe) : le gardien anti-sabotage du service
                    // installé y voit une coupure de Rempart et retire le filtre s'il passe à ce moment-là (toutes les 30 s).
                    // C'est son rôle : on refait alors l'essai, la mesure ne vaut que si nos filtres sont restés en place.
                    var result = SocketError.Success;
                    for (int attempt = 0; attempt < 4; attempt++)
                    {
                        session.Apply(FirewallPlanner.Build(config, new PlanContext()));
                        ourIds.UnionWith(session.FilterIds);
                        Thread.Sleep(200);
                        result = Try();
                        if (session.MissingFilters() == 0)
                        {
                            break;
                        }

                        if (!guardNoticed)
                        {
                            guardNoticed = true;
                            Info("Le gardien anti-sabotage du service a retiré un filtre de la vérification qui coupait Rempart : c'est son rôle, essai refait.");
                        }
                    }

                    bool refused = result == SocketError.AccessDenied;
                    bool ok = allowed ? !refused : refused;
                    string seen = result switch
                    {
                        SocketError.AccessDenied => "refusé par le pare-feu",
                        SocketError.Success => "passe (la box a répondu)",
                        SocketError.ConnectionRefused => "passe (la box a répondu : port fermé)",
                        SocketError.TimedOut => "passe (pas de réponse de la box)",
                        _ => $"passe ({result})"
                    };
                    Step(name, ok, $"attendu : {(allowed ? "passe" : "refusé")}, obtenu : {seen}");
                }
                catch (Exception ex)
                {
                    Step(name, false, ex.Message);
                }
            }

            Expect("Sans règle : le paquet passe", new FirewallConfig(), true);
            Expect("Programme bloqué", new FirewallConfig { Apps = { new AppNetRule { Path = self, Policy = AppNetPolicy.Block } } }, false);
            Expect("Programme « Internet seulement » : box refusée", new FirewallConfig { Apps = { new AppNetRule { Path = self, Policy = AppNetPolicy.InternetOnly } } }, false);
            Expect("Programme « réseau local seulement » : box permise", new FirewallConfig { Apps = { new AppNetRule { Path = self, Policy = AppNetPolicy.LanOnly } } }, true);
            Expect("Règle par adresse et port", new FirewallConfig { Rules = { new NetRule { Name = "essai", Remote = gateway.ToString(), RemotePorts = "9", Protocol = NetProtocol.Tcp } } }, false);
            Expect("Règle sur un autre port : passe", new FirewallConfig { Rules = { new NetRule { Name = "essai", Remote = gateway.ToString(), RemotePorts = "10", Protocol = NetProtocol.Tcp } } }, true);
            Expect("Règle sur un autre protocole : passe", new FirewallConfig { Rules = { new NetRule { Name = "essai", Remote = gateway.ToString(), RemotePorts = "9", Protocol = NetProtocol.Udp } } }, true);
            Expect("Exception placée avant un blocage", new FirewallConfig
            {
                Rules =
                {
                    new NetRule { Name = "exception", Action = NetAction.Allow, Remote = gateway.ToString(), RemotePorts = "9" },
                    new NetRule { Name = "tout", Remote = gateway.ToString() }
                }
            }, true);
            Expect("Mode Strict sans réseau local", new FirewallConfig { Mode = FirewallMode.Strict, AllowLan = false }, false);
            Expect("Mode Réseau local : box permise", new FirewallConfig { Mode = FirewallMode.LanOnly }, true);
            Expect("Mode Hors ligne", new FirewallConfig { Mode = FirewallMode.Offline }, false);
            Expect("Retour à la normale", new FirewallConfig(), true);

            // Deux sources : les événements du moteur (immédiats) et le journal de sécurité de Windows (audit allumé plus haut).
            string exe = Path.GetFileName(self);
            List<string> mine = new();
            for (int wait = 0; wait < 10 && mine.Count == 0; wait++)
            {
                Thread.Sleep(500);
                lock (drops)
                {
                    mine = drops.Where(d => d.StartsWith(exe, StringComparison.OrdinalIgnoreCase)).ToList();
                }
            }

            var logged = SecurityLogDrops.Read(startedUtc).Where(d => ourIds.Contains(d.FilterId)).ToList();
            Step("Journal des refus (événements de Windows)", mine.Count > 0 || logged.Count > 0,
                $"{mine.Count} par le moteur, {logged.Count} dans le journal de sécurité");
            foreach (string d in mine.Take(2))
            {
                Info("· " + d);
            }

            foreach (var d in logged.Take(2))
            {
                Info($"· {Path.GetFileName(d.App)} → {d.Remote}:{d.RemotePort} (journal de sécurité, filtre {d.FilterId})");
            }

            CheckDangerousAddress(session, gateway, Try, drops, startedUtc, Step);

            session.Dispose();
            Step("Session fermée : tout est rendu", Try() != SocketError.AccessDenied);
        }
        finally
        {
            if (auditDrop is { } d1)
            {
                AuditPolicy.Set(AuditPolicy.PacketDrop, d1);
            }

            if (auditConnection is { } d2)
            {
                AuditPolicy.Set(AuditPolicy.Connection, d2);
            }
        }

        Console.WriteLine();
        Console.WriteLine(failures == 0 ? "Pare-feu vérifié : tout fonctionne." : $"{failures} échec(s).");
        return failures > 0 ? 1 : 0;
    }

    /// <summary>
    /// Adresse dangereuse : bloquée par une AUTRE session de Rempart que celle de la page « Pare-feu ». Le refus doit quand même
    /// arriver jusqu'au journal, reconnu comme une menace (jusqu'au 24/12/2026, il n'était noté nulle part). La box joue le rôle
    /// de l'adresse dangereuse, pendant une seconde.
    /// </summary>
    private static void CheckDangerousAddress(WfpSession session, IPAddress gateway, Func<SocketError> attempt, List<string> drops, DateTime sinceUtc, Action<string, bool, string> step)
    {
        const string name = "Adresse dangereuse : bloquée, notée et annoncée";
        using var threats = new WfpFirewall();
        try
        {
            if (!threats.Start())
            {
                step(name, false, threats.Status);
                return;
            }

            session.Companion = id => threats.Find(id) is { } t ? ThreatNotice.Describe(t.Program, t.Outgoing, yours: false) : null;
            string reason = ThreatNotice.Describe(program: false, outgoing: true, yours: false).Reason;
            threats.BlockIp(gateway.ToString());
            Thread.Sleep(200);
            bool refused = attempt() == SocketError.AccessDenied;
            int seen = 0, logged = 0;
            for (int wait = 0; wait < 10 && seen + logged == 0; wait++)
            {
                Thread.Sleep(500);
                lock (drops)
                {
                    seen = drops.Count(d => d.Contains(reason, StringComparison.Ordinal));
                }

                logged = SecurityLogDrops.Read(sinceUtc).Count(d => threats.Find(d.FilterId) is not null);
            }

            step(name, refused && seen + logged > 0, $"{(refused ? "refusée" : "passe")}, {seen} signalement(s) par le moteur, {logged} dans le journal de sécurité");
            threats.UnblockIp(gateway.ToString());
        }
        catch (Exception ex)
        {
            step(name, false, ex.Message);
        }
        finally
        {
            session.Companion = null;
        }
    }

    /// <summary>
    /// Saboteur simulé : une session ORDINAIRE (comme les outils malveillants) pose un filtre qui coupe un faux antivirus
    /// d'Internet. Le gardien doit le trouver et le retirer. Le faux antivirus est un fichier vide dans un dossier temporaire.
    /// </summary>
    private static void CheckGuard(WfpSession guard, Action<string, bool, string> step)
    {
        string folder = Path.Combine(Path.GetTempPath(), "RempartGardien-" + Environment.ProcessId);
        string decoy = Path.Combine(folder, "MsMpEng.exe");
        Directory.CreateDirectory(folder);
        File.WriteAllBytes(decoy, Array.Empty<byte>());
        using var saboteur = new WfpSession(isolated: true, dynamic: false, register: false);
        try
        {
            if (!saboteur.Open())
            {
                step("Gardien anti-sabotage", false, "saboteur simulé impossible à ouvrir : " + saboteur.Status);
                return;
            }

            saboteur.Apply(new[]
            {
                new PlannedFilter { Outgoing = true, V6 = false, Action = NetAction.Block, Source = FilterSource.Rule, Reason = "saboteur simulé", Program = decoy, Weight = 1000 }
            });
            var found = guard.ForeignBlocks(path => path.Equals(decoy, StringComparison.OrdinalIgnoreCase));
            uint removed = found.Count > 0 ? guard.DeleteForeign(found[0].Id) : 1;
            bool gone = found.Count > 0 && removed == 0 && guard.ForeignBlocks(path => path.Equals(decoy, StringComparison.OrdinalIgnoreCase)).Count == 0;
            step("Gardien anti-sabotage : filtre ennemi trouvé et retiré", gone,
                found.Count == 0 ? "filtre du saboteur introuvable" : removed != 0 ? $"retrait refusé ({Native.WfpNative.Describe(removed)})" : "faux antivirus libéré");
        }
        catch (Exception ex)
        {
            step("Gardien anti-sabotage", false, ex.Message);
        }
        finally
        {
            saboteur.Dispose(); // supprime ce qui resterait du saboteur (session ordinaire : rien ne part tout seul)
            try
            {
                Directory.Delete(folder, true);
            }
            catch
            {
                // dossier temporaire : sans importance
            }
        }
    }
}
