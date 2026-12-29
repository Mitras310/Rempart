using System.Text;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Ml;
using Rempart.Core.Models;

namespace Rempart.Service.Cli;

/// <summary>
/// Fausses alertes corrigées, avec à chaque fois la contre-épreuve : la vraie menace voisine reste vue.
/// </summary>
internal static class FalseAlertTests
{
    public static void Run(ScanEngine engine, Action<string, bool, string> truth)
    {
        // Les mots d'attaque sont lus dans les règles elles-mêmes : écrits ici, ils feraient prendre Rempart pour un virus.
        string Word(string rule, int group) => engine.Rules.Rules.First(r => r.Id == rule).Groups[group][^1];
        string dump = Word("CRED.LSASS.API", 0), target = Word("CRED.LSASS.API", 1), tool = Word("CRED.LSASS.TOOL", 0);

        // Moteur de jeu Unreal : « No Levels Associated » contient, par hasard, le nom du programme qui garde les mots de passe.
        bool Seen(string text, FileKind kind, Encoding encoding, int block = int.MaxValue)
        {
            var state = engine.Rules.NewState();
            byte[] data = encoding.GetBytes(text);
            for (int i = 0; i < data.Length; i += Math.Min(block, data.Length))
            {
                engine.Rules.Feed(state, data.AsSpan(i, Math.Min(block, data.Length - i)));
            }

            return engine.Rules.Evaluate(state, kind).Any(f => f.RuleId is "CRED.LSASS.API" or "CRED.LSASS.TOOL");
        }

        string game = dump + "\0LevelStreamingVolume\0NoLevelsAssociated\0EditorToolsAssets\0NoLevelsAssociated\0";
        var encodings = new[] { Encoding.UTF8, Encoding.Unicode };
        truth("Fausse alerte : jeu fait avec Unreal (« levels associated »)",
            encodings.All(e => !Seen(game, FileKind.PE, e) && !Seen(game, FileKind.PE, e, 7)),
            "mots anglais ordinaires, en un ou deux octets par lettre, même coupés entre deux lectures");
        truth("Contre-épreuve : le vrai nom, seul ou caché au milieu de ces mots",
            encodings.All(e => Seen(game + target + ".exe\0", FileKind.PE, e) && Seen(dump + "\0" + target + "\0", FileKind.PE, e, 5) &&
                               Seen(target + "Handle\0" + game, FileKind.PE, e) && Seen(dump + "\0find" + target + "\0", FileKind.PE, e)),
            "une seule vraie mention suffit, comme avant");
        truth("Contre-épreuve : script de vidage", Seen(tool + " " + target + ".exe", FileKind.Script, Encoding.UTF8) &&
                                                  !Seen(tool + " \"tools assets\" toolsassets levelsassociated", FileKind.Script, Encoding.UTF8),
            "la commande est vue, les mots ordinaires non");

        // Programmes officiels reconnus à leur empreinte exacte.
        const string official = "75e06ac5b7c1adb01ab994633466685e3dcef31d635eba1734fe16c7893ffe12";
        truth("Programme officiel : empreinte exacte seulement", KnownPrograms.IsOfficial(official) && KnownPrograms.IsOfficial(official.ToUpperInvariant()) &&
              !KnownPrograms.IsOfficial("8" + official[1..]) && !KnownPrograms.IsOfficial(null) && !KnownPrograms.IsOfficial(""),
            "un caractère changé : le modèle juge de nouveau");
        truth("Programmes officiels : liste livrée", KnownPrograms.PublishedCount > 4000, $"{KnownPrograms.PublishedCount} empreintes");
        Archives(engine, truth);
        MadeInGo(engine, truth);
        Hiding(truth);
        Returning(truth);
        Decided(truth);
        Authors(truth);
        Journal(truth);
    }

    /// <summary>
    /// Journal du 27/12/2026 : à chaque démarrage du PC, les logiciels habituels étaient annoncés comme nouveaux, parce que la session
    /// (et ses réglages) n'est pas encore ouverte quand Rempart démarre.
    /// </summary>
    private static void Returning(Action<string, bool, string> truth)
    {
        const string key = @"REG|HKU\S-1-5-21-1\Run|Atelier", other = @"REG|HKU\S-1-5-21-1\Run|Autre", data = @"C:\Program Files\Atelier\atelier.exe";
        var first = new Shields.FamiliarEntries();
        bool Back(Shields.FamiliarEntries memory, string which, string what, bool absent, int score) => Shields.PersistenceShield.IsReturning(memory, which, what, absent, score);
        bool announced = !Back(first, key, data, true, 0);
        first.Learn(new Dictionary<string, string> { [key] = Shields.PersistenceShield.Fingerprint(data), [other] = "0" });
        truth("Démarrage : un logiciel nouveau est annoncé une fois", announced && Back(first, key, data, true, 0), "puis plus à chaque ouverture de session");

        // Session fermée, PC éteint, puis rallumé : ce qui n'est pas là en ce moment est gardé à part, et retrouvé.
        var away = first.Absent(new HashSet<string> { other });
        var second = new Shields.FamiliarEntries();
        second.Learn(away);
        truth("Démarrage : retenu d'un allumage du PC à l'autre", away.Count == 1 && Back(second, key, data, true, 10), "seulement ce qui est absent de la référence");
        truth("Contre-épreuve : le moindre changement ou le moindre doute est annoncé",
            !Back(second, key, data + " -k", true, 0) && !Back(second, key, data, true, 25) && !Back(second, key, data, false, 0) && !Back(second, other, data, true, 0),
            "autre commande, note de 25 ou plus, valeur modifiée, autre nom");

        var crowded = new Shields.FamiliarEntries();
        crowded.Learn(Enumerable.Range(0, 5001).Select(i => new KeyValuePair<string, string>("k" + i, "0")));
        truth("Démarrage : mémoire bornée", crowded.Absent(new HashSet<string>()).Count == 0 && crowded.Count == 0, "au-delà de 5 000 absents, on repart de zéro");
    }

    /// <summary>
    /// Journal du 29/12/2026 : un réglage affaibli depuis longtemps posait la même question à chaque ouverture de session, et une
    /// inscription dont le fichier a disparu était annoncée comme nouvelle à chaque démarrage.
    /// </summary>
    private static void Decided(Action<string, bool, string> truth)
    {
        const string root = @"HKU\S-1-5-21-1", id = root + @"\Reglages\Fichiers|Marque", key = Shields.PersistenceShield.Decided + id;
        string Print(string value) => Shields.PersistenceShield.Fingerprint(value);
        bool Quiet(Shields.FamiliarEntries memory, string value, bool absent = true, bool written = false) => Shields.PersistenceShield.IsDecided(memory, id, value, absent, written);

        // La réponse passe par la vraie file des questions : ignorée ou non, c'est une réponse.
        var memory = new Shields.FamiliarEntries();
        var alerts = new Core.AlertManager();
        var question = new PendingAlert { Kind = AlertKind.SuspiciousActivity, Title = "essai", Path = id };
        alerts.Answered += a => memory.Tell(key, a.Id == question.Id ? Print("1") : "");
        bool raised = ReferenceEquals(alerts.Raise(question), question), before = Quiet(memory, "1");
        alerts.Take(question.Id);
        truth("Réglage déjà affaibli : la question revient jusqu'à la réponse, puis plus", raised && !before && Quiet(memory, "1"), "une réponse suffit, même « ignorer »");

        var next = new Shields.FamiliarEntries();
        next.Recall(memory.AllTold());
        truth("Réponse retenue d'un allumage du PC à l'autre", Quiet(next, "1"), "la même mémoire que les inscriptions au démarrage");
        truth("Contre-épreuve : autre valeur, réglage écrit à l'instant ou changé session ouverte", !Quiet(next, "2") && !Quiet(next, "1", written: true) && !Quiet(next, "1", absent: false),
            "la question est reposée");

        // Corrigé session ouverte : oublié. Session fermée : gardé.
        var none = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var there = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { id };
        List<string> Old(ISet<string> seen, params string[] open) => Shields.PersistenceShield.Outdated(next.ToldKeys, seen, open);
        truth("Réglage corrigé : la réponse est oubliée, un nouvel affaiblissement sera signalé",
            Old(none, "HKLM", root).SequenceEqual(new[] { key }) && Old(there, "HKLM", root).Count == 0 && Old(none, "HKLM").Count == 0 && Old(none, root + "0").Count == 0,
            "gardée tant que le réglage est là, ou que la session est fermée");
        truth("Oubliée pour de bon", next.Forget(key) && !next.Forget(key) && !Quiet(next, "1"), "la question revient");

        // Inscription douteuse, déjà annoncée avec exactement le même doute.
        const string entry = @"DEEP|HKU\S-1-5-21-1_Classes\CLSID\{1}\LocalServer32|", data = @"C:\Users\Vous\Temp\notif.exe -Toast", doubt = "le fichier lancé est introuvable";
        bool Back(int score, string reason, string what = data) => Shields.PersistenceShield.IsReturning(memory, entry, what, true, score, reason);
        memory.Learn(new Dictionary<string, string> { [entry] = Print(data) });
        bool first = !Back(30, doubt);
        memory.Tell(entry, Shields.PersistenceShield.Judgement(30, doubt));
        truth("Inscription douteuse annoncée une fois", first && Back(30, doubt), "pas à chaque démarrage du PC");
        truth("Contre-épreuve : le doute change, elle est annoncée de nouveau", !Back(35, doubt) && !Back(30, "lancé depuis un emplacement à risque") && !Back(30, doubt, data + " -k"),
            "autre note, autre raison (le fichier est revenu), autre commande");
        truth("Une inscription n'est jamais prise pour un réglage", Shields.PersistenceShield.Outdated(memory.ToldKeys, none, new[] { root, root + "_Classes" }).SequenceEqual(new[] { key }),
            "chacun sa place dans la mémoire");
    }

    /// <summary>
    /// Même journal : une seule inscription, attribuée tour à tour à quatre programmes innocents, parce que la valeur par défaut d'une clé
    /// n'a pas de nom et que tout le monde en écrit.
    /// </summary>
    private static void Authors(Action<string, bool, string> truth)
    {
        var now = DateTime.UtcNow;
        const string tail = @"{1}\LocalServer32";
        Shields.PersistenceShield.Author Who(string value, params (int Ago, int Pid, string Key, string Value)[] writes) => Shields.PersistenceShield.WriterOf(
            writes.Select(w => (now.AddSeconds(-w.Ago), w.Pid, w.Key, w.Value)).ToArray(), tail, value, now, pid => pid < 100);

        var crowd = Who("", (9, 500, "", ""), (6, 10, "", ""), (3, 20, "", ""));
        truth("Auteur d'une valeur sans nom : jamais certain", !crowd.Sure && crowd.Pid == 500 && crowd.Possible.SequenceEqual(new[] { 20, 10, 500 }), "le programme inconnu, pas les composants de Windows");
        truth("Seulement des composants de Windows : personne n'est soupçonné", Who("", (6, 10, "", ""), (3, 20, "", "")) is { Pid: 0, Sure: false, Possible.Count: 2 }, "aucun nom affiché");
        truth("Clé connue ou valeur nommée : l'auteur est certain",
            Who("", (9, 500, @"\Classes\CLSID\{1}\LocalServer32", ""), (3, 600, "", "")) is { Pid: 500, Sure: true } &&
            Who("Atelier", (9, 500, "", "Atelier"), (3, 600, "", "Autre")) is { Pid: 500, Sure: true } &&
            Who("Atelier", (9, 500, @"\CLSID\{2}\LocalServer32", "Atelier")) is { Pid: 0 }, "comme avant");
        truth("Trop ancien ou rien : personne", Who("", (31, 500, "", "")) is { Pid: 0, Possible.Count: 0 } && Who("") is { Pid: 0, Sure: false }, "30 secondes au plus");
    }

    /// <summary>Journal du 27/12/2026 : 103 lignes « Sous surveillance : cmd.exe », une par commande. À l'écran, une ligne et un compteur.</summary>
    private static void Journal(Action<string, bool, string> truth)
    {
        var noon = DateTime.Now.Date.AddHours(12).ToUniversalTime();
        ActivityEvent Line(int minute, string detail, string? subject = "règle < C:\\a.exe", Severity severity = Severity.Medium, ActionTaken action = ActionTaken.Logged, int score = 40) => new()
        {
            Title = "Sous surveillance : cmd.exe", Detail = detail, Subject = subject, Severity = severity, Action = action, Score = score, TimestampUtc = noon.AddMinutes(minute),
            Kind = ActivityKind.Script, Path = @"C:\Windows\System32\cmd.exe", ShieldId = "process", ThreatName = "Rempart:Technique/T1059"
        };

        List<ActivityEvent> Show(params ActivityEvent[] added)
        {
            var lines = new List<ActivityEvent>();
            foreach (var e in added)
            {
                ActivityEvent.AddTo(lines, e, 1500);
            }

            return lines;
        }

        var many = Show(Enumerable.Range(0, 103).Select(i => Line(i, "commande " + i)).ToArray());
        truth("Journal : 103 fois la même chose, une seule ligne", many.Count == 1 && many[0].Repeats == 103 && many[0].FirstUtc == noon && many[0].Detail == "commande 102" &&
              many[0].Earlier.Count == 8 && many[0].Earlier[0].Detail == "commande 101", many[0].RepeatText);
        truth("Journal : la plus récente reste en tête", Show(Line(0, "a"), Line(1, "x", "autre < C:\\a.exe"), Line(2, "b")) is { Count: 2 } two && two[0].Detail == "b" && two[0].Repeats == 2 && !two[1].IsRepeated,
            "les autres lignes ne bougent pas");
        truth("Contre-épreuve : autre demandeur, autre règle, autre gravité ou autre note",
            Show(Line(0, "a"), Line(1, "a", "règle < C:\\b.exe"), Line(2, "a", "autre < C:\\a.exe"), Line(3, "a", severity: Severity.High), Line(4, "a", score: 41)).Count == 5, "chacune garde sa ligne");
        truth("Contre-épreuve : sans sujet, seul le même détail se regroupe", Show(Line(0, "a", null), Line(1, "b", null), Line(2, "a", null)) is { Count: 2 } plain && plain[0].Repeats == 2, "un script différent reste visible");
        truth("Ce que Rempart a arrêté, bloqué ou isolé n'est jamais regroupé",
            new[] { ActionTaken.Blocked, ActionTaken.Quarantined, ActionTaken.Terminated, ActionTaken.Suspended, ActionTaken.NetworkBlocked }
                .All(a => Show(Line(0, "a", action: a), Line(1, "a", action: a)).Count == 2) && Show(Line(0, "a", severity: Severity.Critical), Line(1, "a", severity: Severity.Critical)).Count == 2, "chaque fois compte");
        truth("Un autre jour, une autre ligne", Show(Line(-24 * 60, "a"), Line(0, "a")).Count == 2, "le compteur repart chaque matin");
        var told = Show(Line(0, "Règle. Demandé par a.exe. Commande : un"), Line(1, "Règle. Demandé par a.exe. Commande : deux"), Line(2, "Règle. Demandé par a.exe. Commande : deux"))[0].EarlierLines;
        truth("Bulle : l'heure et ce qui change", told.Select(l => l.Text).SequenceEqual(new[] { "", "un" }) && told[1].TimestampUtc == noon, "la commande seule, rien si c'est la même");
        var brief = new List<ActivityEvent>();
        for (int i = 0; i < 9; i++)
        {
            ActivityEvent.AddTo(brief, Line(i, "a", "règle " + i), 6, absorb: false);
        }

        truth("Accueil : six lignes différentes au plus", brief.Count == 6 && brief[0].Subject == "règle 8" && brief.All(e => e.Repeats == 1), "sans compter deux fois");

        ThreatFinding Rule(string id, string text) => new(id, "Rempart:Technique/T1059", ThreatCategory.Heuristic, 40, text);
        string Of(string id, string text, string origin) => Shields.ProcessShield.TraceSubject(Rule(id, text), origin);
        truth("Sujet d'une ligne : règle et demandeur", Of("CMD.SIGMA", "règle Un", "a.exe") != Of("CMD.SIGMA", "règle Deux", "a.exe") && Of("CMD.TOOL.X", "fichier 1", "a.exe") == Of("CMD.TOOL.X", "fichier 2", "a.exe") &&
              Of("CMD.TOOL.X", "", "a.exe") != Of("CMD.TOOL.X", "", "b.exe"), "le titre pour les règles Sigma, l'identifiant pour les autres");
    }

    /// <summary>
    /// Outils d'intrusion écrits en Go, reconnus à leur fiche de fabrication (labo du 24/12 : trois copies recompilées, aucune reconnue),
    /// et programmes Go honnêtes laissés tranquilles. Les fiches d'essai sont inventées : aucun outil réel n'est utilisé.
    /// </summary>
    private static void MadeInGo(ScanEngine engine, Action<string, bool, string> truth)
    {
        static string S(params string[] parts) => string.Concat(parts);
        byte[] open = Convert.FromHexString("3077af0c9274080241e1c107e6d618e6"), close = Convert.FromHexString("f932433186182072008242104116d8f2");
        byte[] Card(string text) => new byte[64].Concat(open).Concat(Encoding.UTF8.GetBytes(text)).Concat(close).Concat(new byte[64]).ToArray();
        ThreatFinding? Read(string program, string module, params string[] parts) =>
            GoProgram.Examine(Card($"path\t{program}\nmod\t{module}\t(devel)\t\n" + string.Concat(parts.Select(p => $"dep\t{p}\tv1.0.0\th1:x=\n"))));

        string hub = "github.com/", pivot = S("nico", "cha30/ligo", "lo-ng"), spy = S("Bishop", "Fox/sli", "ver"), hide = S("C-S", "to/Banana", "Phone"), tunnel = S("jpil", "lora/chi", "sel");
        truth("Programme Go : outil d'intrusion reconnu", Read(hub + pivot + "/cmd/agent", hub + pivot) is { Score: >= 50 and < 80, RuleId: "GO.PIVOT" } &&
              Read(hub + spy + "/implant", hub + spy) is { Score: >= 80 } && Read("command-line-arguments", "", hub + spy) is { Score: >= 50 }, "programme lui-même ou brique embarquée");
        truth("Programme Go : camouflage et tunnel", Read("main", "outil", hub + "autre/chose", hub + hide) is { RuleId: "GO.EVASION" } && Read(hub + tunnel, hub + tunnel) is { Score: < 50 }, "question pour l'un, simple indice pour l'autre");
        truth("Programme Go honnête", Read("github.com/cli/cli/v2/cmd/gh", "github.com/cli/cli/v2", "github.com/spf13/cobra", "golang.org/x/crypto") is null &&
              Read("example.com/" + pivot, "example.com/x") is null && GoProgram.Examine(new byte[4096]) is null && GoProgram.Examine(open) is null && GoProgram.Examine(Card("n'importe quoi")) is null, "aucune remarque");

        byte[] shell = File.ReadAllBytes(Path.Combine(Environment.SystemDirectory, "where.exe"));
        List<ThreatFinding> Scan(byte[] extra) => engine.ScanBuffer(shell.Concat(extra).ToArray(), "agent.exe", new ScanOptions { UseCache = false }, null, 1).Findings;
        var tool = Scan(Card($"path\t{hub}{pivot}/cmd/agent\nmod\t{hub}{pivot}\t(devel)\t\n"));
        truth("Programme Go : reconnu dans une analyse complète", tool.Count(f => f.Name == GoProgram.PivotName) == 1, "compté une seule fois");
        truth("Outil d'intrusion sans fiche : sa phrase d'aide suffit", Scan(Encoding.ASCII.GetBytes(S("\0please, specify the target host user -con", "nect host:port\0"))).Any(f => f.RuleId == "HACKTOOL.PIVOT") &&
              Scan(Encoding.ASCII.GetBytes("\0please, specify the target host\0")).All(f => f.RuleId != "HACKTOOL.PIVOT"), "phrase entière seulement");
    }

    /// <summary>
    /// Programmes qui se cachent (ratés du labo du 29/12) : bloc chiffré, fonctions cherchées en cachette, fiche d'un autre logiciel. Et les
    /// programmes honnêtes qui leur ressemblent un peu, laissés tranquilles. Tout est inventé ici, aucun virus n'est utilisé.
    /// </summary>
    private static void Hiding(Action<string, bool, string> truth)
    {
        static PeInfo Program(params (string Name, uint Size, double Entropy, uint Flags)[] parts)
        {
            var pe = new PeInfo { Is64 = true, Subsystem = 3, ImportCount = 60 };
            pe.Sections.AddRange(parts.Select(p => new PeSection { Name = p.Name, RawSize = p.Size, VirtualSize = p.Size, Entropy = p.Entropy, Characteristics = p.Flags }));
            return pe;
        }

        const uint code = 0x60000020, read = 0x40000040, write = 0xC0000040;
        bool Sealed(PeInfo pe) => PeAnalyzer.Analyze(pe).Any(f => f.RuleId == "PE.SEALED");
        var loader = Program((".text", 18_432, 5.7, code), (".rdata", 131_584, 7.8, read), (".rsrc", 17_408, 5.3, read));
        var library = Program((".text", 18_432, 5.7, code), (".rdata", 131_584, 7.8, read));
        library.IsDll = true;
        var bundle = Program((".text", 145_408, 6.5, code), (".rdata", 28_464_640, 8.0, read));
        bundle.Sections[1].IsPythonBundle = true;
        truth("Bloc chiffré caché : vu", Sealed(loader) && PeAnalyzer.Analyze(loader).Sum(f => f.Score) < 50, "un indice, pas une condamnation");
        truth("Bloc chiffré : programmes honnêtes laissés tranquilles", !Sealed(library) && !Sealed(bundle) &&
              !Sealed(Program((".text", 400_000, 6.4, code), (".rdata", 300_000, 7.8, read))) && !Sealed(Program((".text", 18_432, 5.7, code), (".rsrc", 900_000, 7.9, read))) && !Sealed(Program((".text", 1_474_048, 6.1, code), (".rdata", 20_451_328, 7.7, read))),
            "bibliothèque, Python empaqueté, petite part du programme, images rangées dans un vrai logiciel");

        PeInfo Small(string from, params string[] functions)
        {
            var pe = Program((".text", 18_944, 5.9, code));
            pe.ImportCount = functions.Length;
            pe.ImportsByDll[from] = new HashSet<string>(functions);
            pe.AllImports.UnionWith(functions);
            return pe;
        }

        byte[] names = Encoding.ASCII.GetBytes("\0WinHTTP.dll\0bcrypt.dll\0kernel32.dll\0"), wide = Encoding.Unicode.GetBytes("\0winhttp.dll\0ntdll.dll\0");
        truth("Fonctions cherchées en cachette : vu", HiddenImports.Examine(Small("KERNEL32.dll", "GetCurrentProcess", "Sleep"), names) is { Score: >= 25 and < 50 } &&
              HiddenImports.Examine(Small("KERNEL32.dll", "GetCurrentProcess"), wide) is not null, "deux bibliothèques nommées, aucune annoncée");
        truth("Petits programmes honnêtes laissés tranquilles", HiddenImports.Examine(Small("KERNEL32.dll", "LoadLibraryA", "GetProcAddress"), names) is null &&
              HiddenImports.Examine(Small("KERNEL32.dll", "Sleep"), Encoding.ASCII.GetBytes("\0kernel32.dll\0bcrypt.dll\0")) is null &&
              HiddenImports.Examine(Small("MSVBVM60.DLL", "DllFunctionCall"), names) is null, "chargement annoncé, un seul nom, Visual Basic");

        // Rançongiciel resté calme (labo du 29/12, n° 23) : l'adresse de paiement et les sauvegardes. L'adresse d'essai est inventée.
        string site = string.Concat(Enumerable.Repeat("exemple2inventé3".Replace("é", "e"), 4))[..56], onion = string.Concat(".on", "ion");
        byte[] note = Encoding.ASCII.GetBytes($"\0http://{site}{onion}/\0"), wideNote = Encoding.Unicode.GetBytes($"http://{site}{onion}/");
        byte[] demand = Encoding.ASCII.GetBytes($"\0All your files are encrypted and your data was stolen. http://{site}{onion}/\0");
        PeInfo saver = Small(string.Concat("VSS", "API.DLL"), "Exemple"), plain = Small("KERNEL32.dll", "Sleep");
        truth("Rançongiciel resté calme : adresse de paiement et sauvegardes", RansomPortal.Examine(saver, note) is { Score: >= 50 and < 80 } && RansomPortal.Examine(saver, wideNote) is not null &&
              RansomPortal.Examine(plain, demand) is not null, "sauvegardes, ou texte de demande de rançon");
        truth("Navigateur ou messagerie Tor, logiciel de sauvegarde : laissés tranquilles", RansomPortal.Examine(plain, note) is null && RansomPortal.Examine(saver, new byte[4096]) is null &&
              RansomPortal.Examine(saver, Encoding.ASCII.GetBytes($"exemple{onion} a{site}{onion} {new string('a', 56)}{onion}")) is null, "adresse seule, sauvegardes seules, adresses incomplètes ou d'exemple");

        byte[] card = new byte[2048].Concat(Convert.FromHexString("3077af0c9274080241e1c107e6d618e6")).Concat(Encoding.UTF8.GetBytes("path\tgithub.com/exemple/outil\nmod\tgithub.com/exemple/outil\t(devel)\t\n"))
            .Concat(Convert.FromHexString("f932433186182072008242104116d8f2")).Concat(new byte[64]).ToArray();
        byte[] table = card.Concat(Convert.FromHexString("f1ffffff00000108")).Concat(new byte[64]).ToArray();
        byte[] inner = table.Concat(Encoding.ASCII.GetBytes("This program cannot be run in DOS mode")).ToArray();
        var go = Program((".text", 2_934_784, 6.2, code), (".rdata", 3_001_856, 5.7, read), (".data", 316_928, 6.3, write));
        var pasted = Program((".text", 470_528, 6.5, code), (".gxfg", 12_288, 5.1, read), ("_RDATA", 512, 4.2, read), (".data", 34_225_664, 0.9, write));
        bool Taken(PeInfo pe, byte[] file) => GoProgram.Borrowed(pe, file, file.Length) is { Score: >= 25 and < 50 };
        truth("Fiche d'un autre logiciel collée dedans : vu", Taken(go, card) && Taken(pasted, table) &&
              GoProgram.Borrowed(go, card.AsSpan(0, 100), card.Length, () => card) is null && GoProgram.Borrowed(pasted, new byte[100], 40_000_000, () => table) is not null,
            "table de fonctions absente, ou autre compilateur ; grand fichier relu seulement si sa forme est suspecte");
        truth("Vrais programmes Go laissés tranquilles", !Taken(go, table) && !Taken(pasted, inner) && !Taken(pasted, new byte[4096]), "programme Go, installateur qui en contient un, programme sans fiche");
    }

    /// <summary>Archive officielle : son programme est reconnu une fois extrait, mais un virus glissé dedans reste vu.</summary>
    private static void Archives(ScanEngine engine, Action<string, bool, string> truth)
    {
        static string Sha(byte[] data) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data)).ToLowerInvariant();
        static byte[] Zip(params (string Name, byte[] Data)[] files)
        {
            using var ms = new MemoryStream();
            using (var zip = new System.IO.Compression.ZipArchive(ms, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
            {
                foreach (var (name, data) in files)
                {
                    using var entry = zip.CreateEntry(name).Open();
                    entry.Write(data);
                }
            }

            return ms.ToArray();
        }

        string folder = Directory.CreateTempSubdirectory("rempart-officiels-").FullName;
        KnownPrograms.ForgetLearned();
        try
        {
            byte[] program = File.ReadAllBytes(typeof(KnownPrograms).Assembly.Location);
            program[^1] ^= 1; // un fichier que personne ne connaît
            byte[] script = Encoding.UTF8.GetBytes("Write-Host 'bonjour'");
            var options = new ScanOptions();

            byte[] unknown = Zip(("outil/outil.exe", program), ("lisez-moi.ps1", script));
            engine.ScanBuffer(unknown, "outil.zip", options);
            bool before = KnownPrograms.IsOfficial(Sha(program));
            KnownPrograms.Learn(Sha(unknown)); // l'archive devient « officielle »
            engine.ScanBuffer(unknown, "outil.zip", options);
            truth("Archive officielle : programme reconnu une fois extrait", !before && KnownPrograms.IsOfficial(Sha(program)) && !KnownPrograms.IsOfficial(Sha(script)),
                "le programme seulement, et seulement si l'archive est officielle");

            string known = engine.Rules.Rules.First(r => r.Id == "TEST.EICAR").Groups[0][0]; // fichier de test des antivirus
            byte[] trapped = Zip(("outil.exe", program), ("test.com", Encoding.ASCII.GetBytes(known)));
            KnownPrograms.Learn(Sha(trapped));
            var result = engine.ScanBuffer(trapped, "piege.zip", options);
            truth("Contre-épreuve : menace connue dans une archive officielle", result.Verdict == Verdict.Malicious, "vue comme partout ailleurs");

            string file = Path.Combine(folder, "officiels.bin");
            int count = KnownPrograms.LearnedCount;
            KnownPrograms.Save(file);
            KnownPrograms.ForgetLearned();
            bool forgotten = !KnownPrograms.IsOfficial(Sha(program));
            File.SetLastWriteTimeUtc(file, DateTime.UtcNow.AddSeconds(-5));
            KnownPrograms.Refresh(file);
            truth("Programmes appris : gardés après un redémarrage", forgotten && count == 3 && KnownPrograms.LearnedCount == 3 && KnownPrograms.IsOfficial(Sha(program)) &&
                  new FileInfo(file).Length == 48, "enregistrés puis relus");
        }
        finally
        {
            KnownPrograms.ForgetLearned();
            Directory.Delete(folder, recursive: true);
        }
    }
}
