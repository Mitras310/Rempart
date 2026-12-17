using System.Security.Cryptography;
using System.Text;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Rules;
using Rempart.Core.Engine.Yara;
using Rempart.Core.Models;
using Rempart.Core.Services;
using Rempart.Core.Util;

namespace Rempart.Service.Cli;

/// <summary>
/// Contrôle local des règles téléchargées (promesse publique du 15/12) : une règle en observation alerte mais ne fait pas
/// mettre en quarantaine à elle seule ; une preuve indépendante garde la quarantaine ; la confiance accordée à un fichier ne
/// vaut que pour CE fichier et cette règle ; le contrôle ne retient que les fichiers qui passent la ligne d'alerte avec le
/// nouveau paquet seulement. Règles de test inoffensives compilées en mémoire, aucun fichier écrit.
/// </summary>
internal static class RuleHoldTests
{
    private const string Rules = """
        rule RH_Test_Nouvelle { meta: score = 85 strings: $a = "RH-ESSAI-ALPHA-7Q" condition: $a }
        rule RH_Test_Independante { meta: score = 90 strings: $g = "RH-ESSAI-GAMMA-5K" condition: $g }
        """;

    private static byte[] Sample(params string[] markers)
    {
        // Contenu binaire (YARA n'examine pas les simples textes) avec les marqueurs voulus.
        var data = new byte[8192];
        for (int i = 0; i < data.Length; i++)
        {
            data[i] = (byte)((i * 151 + 7) & 0xFF);
        }

        int at = 1024;
        foreach (string m in markers)
        {
            Encoding.ASCII.GetBytes(m).CopyTo(data, at);
            at += 512;
        }

        return data;
    }

    private static RuleHold Hold(IEnumerable<string> heldRules, params (string Sha, string Rule)[] trusted)
    {
        var state = new RuleHoldState();
        var rules = heldRules.ToList();
        if (rules.Count > 0)
        {
            state.Pending.Add(new HeldFile { Path = @"C:\essai\outil.exe", Sha256 = new string('a', 64), Rules = rules, ScoreBefore = 10, ScoreAfter = 85 });
        }

        foreach (var (sha, rule) in trusted)
        {
            state.Trusted.Add(new TrustedRuleFile { Sha256 = sha, Rule = rule });
        }

        return new RuleHold(state);
    }

    public static void Run(Action<string, bool, string> truth)
    {
        var engine = new ScanEngine(new SignatureDatabase(), RuleEngine.LoadDefault(RempartPaths.Rules), new TrustVerifier(), new ExclusionManager(null))
        {
            Yara = YaraEngine.Load(new[] { ("essai-controle-local.yar", Rules) })
        };
        var options = new ScanOptions { UseCache = false, UseBrain = false };
        byte[] alpha = Sample("RH-ESSAI-ALPHA-7Q");
        byte[] both = Sample("RH-ESSAI-ALPHA-7Q", "RH-ESSAI-GAMMA-5K");
        string alphaSha = Convert.ToHexString(SHA256.HashData(alpha)).ToLowerInvariant();

        var free = engine.ScanBuffer(alpha, "outil.bin", options);
        truth($"Contrôle local : règle adoptée normalement ({free.Score})", free.Verdict == Verdict.Malicious, "quarantaine");

        engine.Hold = Hold(new[] { "YARA.RH_Test_Nouvelle" });
        var held = engine.ScanBuffer(alpha, "outil.bin", options);
        truth($"Contrôle local : règle en observation = alerte sans quarantaine ({held.Score})",
            held.Verdict == Verdict.Suspicious && held.RuleHeld && held.Findings.Any(f => f.Description.Contains(RuleHold.Note, StringComparison.Ordinal)),
            "alerte expliquée, pas de quarantaine");

        var proven = engine.ScanBuffer(both, "outil.bin", options);
        truth($"Contrôle local : preuve indépendante = quarantaine maintenue ({proven.Score})", proven.Verdict == Verdict.Malicious && !proven.RuleHeld,
            "l'observation ne protège pas un fichier condamné par d'autres règles");

        engine.Hold = Hold(Array.Empty<string>(), (alphaSha, "YARA.RH_Test_Nouvelle"));
        var trusted = engine.ScanBuffer(alpha, "outil.bin", options);
        truth($"Contrôle local : fichier approuvé pour cette règle ({trusted.Score})", trusted.Verdict == Verdict.Clean, "ce fichier précis ne déclenche plus la règle");

        byte[] other = Sample("RH-ESSAI-ALPHA-7Q");
        other[5000] ^= 0x55;
        var stillActive = engine.ScanBuffer(other, "autre.bin", options);
        truth($"Contrôle local : la règle reste active pour les autres fichiers ({stillActive.Score})", stillActive.Verdict == Verdict.Malicious,
            "confiance limitée à une empreinte");
        engine.Hold = RuleHold.None;

        // Essai complet sur un vrai dossier : ancien paquet sans la règle, nouveau paquet avec.
        string dir = Path.Combine(Path.GetTempPath(), "rempart-controle-" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            Directory.CreateDirectory(dir);
            string flagged = Path.Combine(dir, "outil.bin");
            File.WriteAllBytes(flagged, alpha);
            File.WriteAllBytes(Path.Combine(dir, "sain.bin"), Sample());
            var oldPack = new ScanEngine(new SignatureDatabase(), engine.Rules, new TrustVerifier(), new ExclusionManager(null));
            var gate = RuleGate.Run(oldPack, engine, options, Directory.GetFiles(dir), new HashSet<string>(), null, CancellationToken.None);
            truth($"Contrôle local : essai sur un dossier ({gate.FilesChecked} fichiers, {gate.Held.Count} retenu)",
                gate.Complete && gate.FilesChecked == 2 && gate.Held.Count == 1 && gate.Held[0].Path == flagged &&
                gate.Held[0].Rules.SequenceEqual(new[] { "YARA.RH_Test_Nouvelle" }) && gate.Held[0].Sha256 == alphaSha,
                "seul le fichier qui n'alerte qu'avec la nouvelle règle");
            var again = RuleGate.Run(oldPack, engine, options, Directory.GetFiles(dir), new HashSet<string>(StringComparer.OrdinalIgnoreCase) { flagged },
                null, CancellationToken.None);
            truth("Contrôle local : fichier déjà en attente de décision", again.Held.Count == 0, "pas compté deux fois");
        }
        finally
        {
            try
            {
                Directory.Delete(dir, recursive: true);
            }
            catch (IOException)
            {
            }
        }

        // Ce que le contrôle retient.
        static ScanResult R(int score, params (string Rule, int Score)[] yara) => new()
        {
            Score = score,
            Findings = yara.Select(y => new ThreatFinding(y.Rule, "Rempart:Yara/" + y.Rule, ThreatCategory.Trojan, y.Score, "")).ToList()
        };

        var crossed = RuleHold.RulesToHold(R(15), R(65, ("YARA.Neuve", 65)), 50);
        truth("Contrôle local : fichier qui n'alerte qu'avec le nouveau paquet", crossed.SequenceEqual(new[] { "YARA.Neuve" }), "règle nouvelle en observation");
        truth("Contrôle local : fichier qui alertait déjà", RuleHold.RulesToHold(R(55, ("YARA.Ancienne", 55)), R(70, ("YARA.Ancienne", 55), ("YARA.Neuve", 65)), 50).Count == 0,
            "rien de nouveau à retenir");
        truth("Contrôle local : fichier toujours sous la ligne d'alerte", RuleHold.RulesToHold(R(10), R(40, ("YARA.Neuve", 40)), 50).Count == 0, "rien à retenir");
        var stronger = RuleHold.RulesToHold(R(30, ("YARA.Modifiee", 30), ("YARA.Stable", 20)), R(60, ("YARA.Modifiee", 60), ("YARA.Stable", 20)), 50);
        truth("Contrôle local : règle modifiée qui réagit plus fort", stronger.SequenceEqual(new[] { "YARA.Modifiee" }), "retenue ; la règle inchangée ne l'est pas");

        truth("Contrôle local : ce que la règle recherche", RuleHold.RuleDescription("Detects packed installers — règle YARA SUSP_X.") == "Detects packed installers" &&
                                                            RuleHold.RuleDescription("Règle YARA SUSP_X (forge.yar).") == "" && RuleHold.RuleDescription(null) == "",
            "sa propre description, sans le nom ajouté par le moteur ; rien si la règle n'en a pas");

        string sha = new string('c', 64);
        var approved = new HeldFile
        {
            Path = @"C:\essai\photo.exe", Sha256 = sha, Rules = { "YARA.A", "YARA.B" }, ScoreBefore = 15, ScoreAfter = 65,
            Descriptions = { ["YARA.A"] = "Detects A" }
        };
        var trustedState = new RuleHoldState { Trusted = RuleHold.TrustFor(approved).ToList() };
        trustedState.Trusted.Add(new TrustedRuleFile { Sha256 = new string('d', 64), Rule = "YARA.A", Path = @"C:\essai\autre.exe" });
        var revoked = RuleHold.Revoke(trustedState, sha.ToUpperInvariant());
        var back = revoked?.Pending.SingleOrDefault();
        truth("Contrôle local : reprendre une réponse repose la question",
            back is not null && back.Path == approved.Path && back.Rules.SequenceEqual(approved.Rules) && back.ScoreAfter == 65 &&
            back.Descriptions.GetValueOrDefault("YARA.A") == "Detects A" && revoked!.Trusted.Count == 1 && revoked.Trusted[0].Path.EndsWith("autre.exe") &&
            new RuleHold(revoked).IsHeld("YARA.B") && !new RuleHold(revoked).IsTrusted(sha, "YARA.A") && new RuleHold(revoked).IsTrusted(new string('d', 64), "YARA.A"),
            "ses règles de nouveau en observation ; les autres fichiers approuvés ne bougent pas");
        truth("Contrôle local : reprendre une réponse inexistante", RuleHold.Revoke(new RuleHoldState(), sha) is null, "rien à reprendre");

        string before = Hold(new[] { "YARA.A" }).Stamp;
        truth("Contrôle local : les sentinelles voient chaque décision", before != Hold(Array.Empty<string>(), (new string('b', 64), "YARA.A")).Stamp &&
                                                                       before == Hold(new[] { "YARA.A" }).Stamp, "empreinte de l'état");
    }
}
