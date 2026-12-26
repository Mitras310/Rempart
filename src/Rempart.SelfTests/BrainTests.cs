using System.Text;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Ml;
using Rempart.Core.Engine.Rules;
using Rempart.Core.Models;
using Rempart.Core.Services;
using Rempart.Core.Util;

namespace Rempart.Service.Cli;

/// <summary>
/// Contrôle du modèle de détection : modèle intégré lisible, puis branchement dans le moteur d'analyse avec un mini-modèle
/// écrit à la main (un arbre : « gros fichier » → malveillant) pour vérifier les paliers, l'explication, l'interrupteur et
/// les garde-fous (contenu exécuté, non-programme, binaire Microsoft). Lecture seule, aucun fichier dangereux.
/// </summary>
internal static class BrainTests
{
    private const string TinyModel = """
        tree
        version=v4
        num_class=1
        num_tree_per_iteration=1
        label_index=0
        max_feature_idx=2479
        objective=binary sigmoid:1

        Tree=0
        num_leaves=2
        num_cat=0
        split_feature=0
        threshold=1000
        decision_type=2
        left_child=-1
        right_child=-2
        leaf_value=-5 {0}
        internal_value=0

        end of trees
        """;

    private const string TinySettings = """
        { "version": "essai", "maxBytes": 104857600,
          "notice": { "probability": 0.5, "score": 15 },
          "suspicious": { "probability": 0.9, "score": 50 },
          "malicious": { "probability": 0.99, "score": 80 },
          "certain": { "probability": 0.999, "score": 80 } }
        """;

    /// <summary>Second arbre du mini-modèle : la correction, qui rassure sur tous les programmes. Le premier est alors « le modèle d'avant ».</summary>
    private const string TinyCorrection = """
        Tree=1
        num_leaves=2
        num_cat=0
        split_feature=0
        threshold=1000
        decision_type=2
        left_child=-1
        right_child=-2
        leaf_value=-5 -8
        internal_value=0

        end of trees
        """;

    /// <summary>Cabinet Microsoft minimal, sans compression : un dossier, un fichier, blocs de 32 Ko.</summary>
    private static byte[] StoredCab(string name, byte[] content)
    {
        int blocks = (content.Length + 32767) / 32768;
        byte[] nameBytes = Encoding.ASCII.GetBytes(name);
        int filesOffset = 36 + 8;
        int dataOffset = filesOffset + 16 + nameBytes.Length + 1;
        var cab = new byte[dataOffset + blocks * 8 + content.Length];
        var span = cab.AsSpan();
        "MSCF"u8.CopyTo(span);
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(span[8..], cab.Length);
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(span[16..], filesOffset);
        cab[24] = 3;
        cab[25] = 1;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(span[26..], 1);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(span[28..], 1);
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(span[36..], dataOffset);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(span[40..], (ushort)blocks);
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(span[filesOffset..], content.Length);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(span[(filesOffset + 14)..], 0x20);
        nameBytes.CopyTo(span[(filesOffset + 16)..]);
        int at = dataOffset;
        for (int offset = 0; offset < content.Length; offset += 32768)
        {
            int n = Math.Min(32768, content.Length - offset);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(span[(at + 4)..], (ushort)n);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(span[(at + 6)..], (ushort)n);
            content.AsSpan(offset, n).CopyTo(span[(at + 8)..]);
            at += 8 + n;
        }

        return cab;
    }

    public static int Check()
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.WriteLine("Rempart - modèle de détection (apprentissage automatique)");
        int failures = 0;
        void Truth(string label, bool ok, string detail)
        {
            Console.ForegroundColor = ok ? ConsoleColor.Green : ConsoleColor.Red;
            Console.Write(ok ? "  OK    " : "  ÉCHEC ");
            Console.ResetColor();
            Console.WriteLine($"{label} — {detail}");
            failures += ok ? 0 : 1;
        }

        // 1. Modèle livré dans Rempart.Core.dll.
        var embedded = ProgramBrain.LoadEmbedded();
        Truth("Modèle intégré chargé", embedded.IsLoaded, embedded.IsLoaded ? $"version {embedded.Version}" : "absent de cette version");
        if (embedded.IsLoaded)
        {
            var s = embedded.Settings;
            Truth("Paliers croissants", s.Notice.Probability <= s.Suspicious.Probability && s.Suspicious.Probability <= s.Malicious.Probability &&
                                        s.Malicious.Probability <= s.Certain.Probability && s.Certain.Probability < 1,
                $"{s.Notice.Probability:F4} / {s.Suspicious.Probability:F4} / {s.Malicious.Probability:F4} / {s.Certain.Probability:F4}");
            var old = embedded.Earlier(File.ReadAllBytes(Path.Combine(Environment.SystemDirectory, "notepad.exe")));
            Truth("Avis du modèle d'avant gardé à côté", s.Before is null || old is { Level: BrainLevel.Clean }, old is { } o ? $"{o.Version}, bloc-notes à {o.Probability:F4}" : "aucun");
            foreach (var (name, value) in s.Measures)
            {
                Console.WriteLine($"          {name} : {value}");
            }
        }

        // Décodeurs des boîtes : exemples publiés.
        foreach (var (label, ok, detail) in Rempart.Core.Engine.Containers.ContainerReader.SelfTest())
        {
            Truth(label, ok, detail);
        }

        // 2. Centre de décision, sur des indices fabriqués : le témoin unique alerte, mais ne condamne pas seul.
        static List<ThreatFinding> Clues(params (string Id, int Score, bool Witness)[] clues) =>
            clues.Select(c => new ThreatFinding(c.Id, c.Id, ThreatCategory.Heuristic, c.Score, c.Id) { NeedsWitness = c.Witness }).ToList();
        Truth("Témoin unique + contexte seulement : retenu", DecisionCenter.IsLoneWitness(Clues(("ML.PE", 80, true), ("CTX.MOTW", 10, false),
            ("CTX.LOCATION", 10, false))), "le contexte ne confirme rien");
        Truth("Témoin unique + second indice (25) : confirmé", !DecisionCenter.IsLoneWitness(Clues(("ML.PE", 80, true), ("INJECT.REMOTE.API", 25, false))),
            "quarantaine possible");
        Truth("Témoin unique + indice faible (15) : retenu", DecisionCenter.IsLoneWitness(Clues(("ML.PE", 80, true), ("PE.WX", 15, false))),
            $"il faut {DecisionCenter.WitnessMinimum} points");
        Truth("Sans témoin unique : rien ne change", !DecisionCenter.IsLoneWitness(Clues(("DOWNLOADER.PS.CRADLE", 75, false), ("CTX.MOTW", 10, false))),
            "règle propre aux témoins uniques");
        Truth("Plafond sous la quarantaine", DecisionCenter.CapBelowQuarantine(0, 100, 80) == 79 && DecisionCenter.CapBelowQuarantine(0, 70, 80) == 70 &&
                                            DecisionCenter.CapBelowQuarantine(0, 70, 60) == 59, "80 → 79 ; 70 gardé ; 70 → 59 en sensibilité maximale");

        // 3. Branchement, avec un mini-modèle : tout programme de plus de 1 000 octets est « malveillant » (probabilité 0,993).
        string dir = Path.Combine(Path.GetTempPath(), "rempart-brain-check-" + Environment.ProcessId);
        Directory.CreateDirectory(dir);
        try
        {
            string bad = Path.Combine(dir, "mini.txt");
            File.WriteAllText(bad, TinyModel.Replace("{0}", "5"));
            File.WriteAllText(Path.Combine(dir, "mini.json"), TinySettings);
            string calm = Path.Combine(dir, "calme.txt");
            File.WriteAllText(calm, TinyModel.Replace("{0}", "-5"));
            File.WriteAllText(Path.Combine(dir, "calme.json"), TinySettings);

            var engine = new ScanEngine(new SignatureDatabase(), RuleEngine.LoadDefault(RempartPaths.Rules), new TrustVerifier(),
                new ExclusionManager(storePath: null)) { Brain = ProgramBrain.LoadFile(bad) };
            var options = new ScanOptions { UseCache = false };

            // Un vrai programme non signé : l'exe de ce service tel que compilé en développement.
            byte[] program = File.ReadAllBytes(Environment.ProcessPath!);
            var r = engine.ScanBuffer(program, "outil.exe", options);
            var ml = r.Findings.FirstOrDefault(f => f.RuleId == ProgramBrain.RuleId);
            Truth("Programme jugé « malveillant » par le mini-modèle (compté comme « suspect » : seul indice)", ml is { Score: 50, Name: "Rempart:AI/Program.Malicious" },
                ml is null ? "aucun avis" : $"+{ml.Score} {ml.Name} (probabilité {r.BrainProbability:F3})");
            Truth("Avis expliqué (raisons après « · »)", ml?.Description.Contains(" · ", StringComparison.Ordinal) == true &&
                                                         ml.Description.Contains("Taille", StringComparison.Ordinal),
                ml?.Description ?? "");
            // Seul avis (pas de second indice) : alerte, sans quarantaine, et la retenue est expliquée.
            Truth("Avis « malveillant » seul : retenu en « suspect »", r.Verdict == Verdict.Suspicious && r.AwaitsWitness && r.Score < 80,
                $"{r.Verdict} ({r.Score})");
            Truth("Retenue expliquée", r.Findings.Any(f => f.Description.Contains(ProgramBrain.WitnessNote, StringComparison.Ordinal)),
                r.Findings.FirstOrDefault(f => f.RuleId == ProgramBrain.RuleId)?.Description ?? "");

            // Palier « quasi certain » : peut agir seul.
            string sure = Path.Combine(dir, "sur.txt");
            File.WriteAllText(sure, TinyModel.Replace("{0}", "9"));
            File.WriteAllText(Path.Combine(dir, "sur.json"), TinySettings);
            var sureEngine = new ScanEngine(new SignatureDatabase(), RuleEngine.LoadDefault(RempartPaths.Rules), new TrustVerifier(),
                new ExclusionManager(storePath: null)) { Brain = ProgramBrain.LoadFile(sure) };
            var certain = sureEngine.ScanBuffer(program, "outil.exe", options);
            Truth("Avis « quasi certain » : quarantaine possible seul", certain.Verdict == Verdict.Malicious && !certain.AwaitsWitness,
                $"{certain.Verdict} ({certain.Score}), probabilité {certain.BrainProbability:F5}");

            // Modèle corrigé : la correction fait taire un doute, jamais une certitude (lot du 26/12, n° 19).
            ScanEngine Corrected(string name, string first)
            {
                string model = Path.Combine(dir, name + ".txt");
                File.WriteAllText(model, TinyModel.Replace("{0}", first).Replace("end of trees", TinyCorrection));
                File.WriteAllText(Path.ChangeExtension(model, ".json"), TinySettings.TrimEnd()[..^1] +
                    ", \"before\": { \"version\": \"avant\", \"trees\": 1, \"notice\": 0.5, \"suspicious\": 0.9, \"malicious\": 0.99, \"certain\": 0.999 } }");
                return new ScanEngine(new SignatureDatabase(), RuleEngine.LoadDefault(RempartPaths.Rules), new TrustVerifier(),
                    new ExclusionManager(storePath: null)) { Brain = ProgramBrain.LoadFile(model) };
            }

            var kept = Corrected("garde", "8").ScanBuffer(program, "outil.exe", options);
            Truth("« Quasi certain » pour le modèle d'avant : la correction ne l'efface pas",
                kept.Verdict == Verdict.Malicious && kept.BrainDissent is null, $"{kept.Verdict} ({kept.Score}), probabilité {kept.BrainProbability:F4}");
            var severe = Corrected("severe", "5").ScanBuffer(program, "outil.exe", options);
            Truth("« Malveillant » pour le modèle d'avant seulement : gardé en attente", severe.BrainDissent is { Level: BrainLevel.Malicious } && severe.Verdict == Verdict.Clean,
                $"{severe.Verdict} ({severe.Score})");
            var hushed = Corrected("doute", "3");
            var doubted = hushed.ScanBuffer(program, "outil.exe", options);
            Truth("« Suspect » pour le modèle d'avant seulement : gardé en attente, sans alerte",
                doubted.BrainDissent is { Level: BrainLevel.Suspicious } && doubted.Findings.All(f => f.RuleId != ProgramBrain.RuleId), $"score {doubted.Score}");
            if (doubted.BrainDissent is { } dissent)
            {
                var alone = Clues(("PE.OVERLAY", 10, false), ("ARCHIVE.CONTENT", 20, false), ("CTX.MOTW", 10, false));
                var broken = Clues(("PE.OVERLAY", 10, false), ("TRUST.INVALID", 30, false), ("ML.PE", 15, true));
                Truth("Avis en attente sans vrai second indice : pas rétabli", !DecisionCenter.Settle(alone, hushed.Brain, dissent) && alone.Count == 3, "le contexte ne confirme rien");
                Truth("Avis en attente + signature cassée : rétabli", DecisionCenter.Settle(broken, hushed.Brain, dissent) &&
                    broken.Count(f => f.RuleId == ProgramBrain.RuleId) == 1 && broken.Single(f => f.RuleId == ProgramBrain.RuleId).Score == 50, "l'avis sévère remplace le plus doux");
            }

            var off = engine.ScanBuffer(program, "outil.exe", new ScanOptions { UseCache = false, UseBrain = false });
            Truth("Interrupteur coupé : aucun avis", off.BrainProbability is null && off.Findings.All(f => f.RuleId != ProgramBrain.RuleId),
                $"score {off.Score}");

            var executed = engine.ScanBuffer(program, "memoire.bin", options, executed: true);
            Truth("Contenu exécuté vu par AMSI : pas d'avis", executed.Findings.All(f => f.RuleId != ProgramBrain.RuleId), "non réglé pour ce cas");

            var notPe = new byte[20_000];
            notPe[0] = (byte)'M';
            notPe[1] = (byte)'Z';
            var fake = engine.ScanBuffer(notPe, "faux.exe", options);
            Truth("« MZ » sans vrai programme : pas d'avis", fake.BrainProbability is null, "le modèle ne juge que des programmes");

            var calmEngine = new ScanEngine(new SignatureDatabase(), RuleEngine.LoadDefault(RempartPaths.Rules), new TrustVerifier(),
                new ExclusionManager(storePath: null)) { Brain = ProgramBrain.LoadFile(calm) };
            var quiet = calmEngine.ScanBuffer(program, "outil.exe", options);
            Truth("Avis rassurant : aucun constat", quiet.BrainProbability < 0.5 && quiet.Findings.All(f => f.RuleId != ProgramBrain.RuleId),
                $"probabilité {quiet.BrainProbability:F3}");

            // Garde-fous sur fichier : un binaire Microsoft n'est même pas soumis au modèle.
            string notepad = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "notepad.exe");
            if (File.Exists(notepad))
            {
                var ms = engine.ScanFile(notepad, options);
                Truth("Binaire Microsoft (notepad.exe) : modèle non consulté", ms.BrainProbability is null && ms.Verdict == Verdict.Clean,
                    $"{ms.Verdict}, confiance {ms.Trust}");
            }

            // Programme rangé dans une boîte (cabinet sans compression fabriqué ici) : jugé, et l'avis remonte à la boîte.
            byte[] cab = StoredCab("outil.exe", program);
            var boxed = engine.ScanBuffer(cab, "paquet.cab", options);
            var inside = boxed.Findings.FirstOrDefault(f => f.RuleId == "ARCHIVE.CONTENT");
            Truth("Programme dans un cabinet : jugé, l'avis remonte", inside is { Name: "Rempart:AI/Program.Malicious" } && boxed.InnerPath == "outil.exe",
                inside?.Description ?? $"aucun constat ({boxed.Score})");
            Truth("Cabinet : la retenue suit le contenu", inside is { NeedsWitness: true } && boxed.Verdict != Verdict.Malicious,
                $"{boxed.Verdict} ({boxed.Score})");
            var boxedOff = engine.ScanBuffer(cab, "paquet.cab", new ScanOptions { UseCache = false, ScanArchives = false });
            Truth("Boîtes non ouvertes (réglage coupé) : rien", boxedOff.Findings.All(f => f.RuleId != "ARCHIVE.CONTENT"), $"score {boxedOff.Score}");

            // Fichier non signé hors des dossiers protégés : soumis au modèle.
            string copy = Path.Combine(dir, "outil.exe");
            File.WriteAllBytes(copy, program);
            var onDisk = engine.ScanFile(copy, options);
            Truth("Programme non signé dans un dossier ordinaire : jugé", onDisk.Findings.Any(f => f.RuleId == ProgramBrain.RuleId),
                $"{onDisk.Verdict} ({onDisk.Score}), confiance {onDisk.Trust}");
        }
        finally
        {
            try
            {
                Directory.Delete(dir, recursive: true);
            }
            catch (IOException)
            {
                // dossier temporaire encore ouvert : laissé au nettoyage de Windows
            }
        }

        Console.WriteLine(failures == 0 ? "Tout est conforme." : $"{failures} échec(s).");
        return failures == 0 ? 0 : 1;
    }
}
