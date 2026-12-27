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
        Returning(truth);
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
