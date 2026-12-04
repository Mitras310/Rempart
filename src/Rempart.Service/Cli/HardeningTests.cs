using System.Text;
using Rempart.Core.Engine;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Shields;

namespace Rempart.Service.Cli;

/// <summary>Auto-test des défauts corrigés lors de l'audit complet (cache, propagation, persistance, rançongiciel, réglages).</summary>
internal static class HardeningTests
{
    private static string S(params string[] parts) => string.Concat(parts);

    public static void Run(ScanEngine engine, ScanOptions options, Action<string, bool, string> truth)
    {
        // Cache : un fichier modifié puis redaté doit être réanalysé.
        string file = Path.Combine(Path.GetTempPath(), "rempart-essai-" + Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            File.WriteAllText(file, "contenu un");
            var date = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            File.SetLastWriteTimeUtc(file, date);
            bool first = FileStamp.TryGet(file, out var before);
            Thread.Sleep(20);
            File.WriteAllText(file, "contenu 2!");
            File.SetLastWriteTimeUtc(file, date);
            bool second = FileStamp.TryGet(file, out var after);
            truth("Cache : fichier remplacé, même taille et même date", first && second && before != after && before.Size == after.Size && before.LastWrite == after.LastWrite, "réanalysé");
        }
        finally
        {
            File.Delete(file);
        }

        // Propagation vers plusieurs machines : bloquée ; une copie simple vers un partage : notée.
        string spread = S("foreach ($m in $machines) { Copy-Item C:\\a.exe \"\\\\$m\\", "c$\\Windows\\Temp\\a.exe\"; Invoke-Wmi", "Method -ComputerName $m -Class Win32_", "Process -Name Create }");
        truth($"Ver : copie + lancement sur plusieurs machines ({ScriptTransfer.Analyze(spread)?.Score ?? 0})", ScriptTransfer.Analyze(spread) is { Score: >= 80 }, "bloqué");
        string single = S("Copy-Item C:\\a.txt \\\\SERVEUR\\", "c$\\Temp\\a.txt");
        truth($"Copie simple vers un partage ({ScriptTransfer.Analyze(single)?.Score ?? 0})", ScriptTransfer.Analyze(single) is { Score: < 50 }, "notée");

        // Commentaire magique : ne fait plus taire l'analyse.
        string magic = "Microsoft.PowerShell.Cmdlet" + "ization";
        truth("Script : un mot magique en commentaire ne suffit plus", !ScriptShield.IsGeneratedProxy($"# {magic}\nStart-" + "Process calc"), "analysé");

        // Chiffrement en place : en-tête disparu + contenu aléatoire.
        byte[] noise = new byte[4096];
        new Random(42).NextBytes(noise);
        byte[] png = noise.ToArray();
        new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }.CopyTo(png, 0);
        byte[] zip = noise.ToArray();
        new byte[] { 0x50, 0x4B, 0x03, 0x04 }.CopyTo(zip, 0);
        byte[] text = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("Bonjour, voici une ligne de texte tout à fait ordinaire.\r\n", 40)));
        truth("Rançongiciel : photo détruite sur place", RansomwareShield.LooksDestroyed(".png", noise), "reconnue");
        truth("Rançongiciel : document détruit sur place", RansomwareShield.LooksDestroyed(".docx", noise), "reconnu");
        truth("Rançongiciel : texte détruit sur place", RansomwareShield.LooksDestroyed(".txt", noise), "reconnu");
        truth("Rançongiciel : vraie photo", !RansomwareShield.LooksDestroyed(".png", png), "intacte");
        truth("Rançongiciel : vrai document", !RansomwareShield.LooksDestroyed(".docx", zip), "intact");
        truth("Rançongiciel : vrai texte", !RansomwareShield.LooksDestroyed(".txt", text), "intact");
        truth("Rançongiciel : format inconnu", !RansomwareShield.LooksDestroyed(".xyz", noise), "jamais accusé");

        // Persistance : emplacements ajoutés.
        PersistenceVerdict Judge(PersistenceKind kind, string label, string name, string? data, string? old = null, string? expected = null, int score = 30) =>
            PersistenceAnalyzer.Evaluate(new PersistenceChange(kind, label, @"HKLM\SYSTEM\essai", name, data, old, expected, score), engine, options);

        truth("Service : chemin système normalisé", PersistenceAnalyzer.NormalizeServicePath(@"\SystemRoot\System32\drivers\x.sys")
            .EndsWith(@"\System32\drivers\x.sys", StringComparison.OrdinalIgnoreCase) && !PersistenceAnalyzer.NormalizeServicePath(@"\SystemRoot\System32\drivers\x.sys").StartsWith('\\'), "chemin complet");
        var svc = Judge(PersistenceKind.Service, "Service Windows", "Essai", Path.Combine(Environment.SystemDirectory, "svchost.exe") + " -k netsvcs", score: 10);
        truth($"Service ordinaire de Windows ({svc.Score})", svc.Score < options.SuspiciousThreshold, "aucune remarque");
        var shell = Judge(PersistenceKind.Service, "Service Windows", "Essai", S("cmd.exe /c power", "shell -w hidden -enc QQBBAEEA"), score: 30);
        truth($"Service qui lance un interpréteur caché ({shell.Score})", shell.Score >= options.SuspiciousThreshold, "suspect ou bloqué");
        var wmi = Judge(PersistenceKind.WmiConsumer, "Abonnement WMI", "Essai", S("power", "shell.exe -nop -w hidden -enc QQBBAEEA"), score: 50);
        truth($"Abonnement WMI avec commande cachée ({wmi.Score})", wmi.Score >= options.SuspiciousThreshold, "suspect ou bloqué");
        var packages = Judge(PersistenceKind.PackageList, "Modules de sécurité LSA", "Security Packages", "kerberos msv1_0 schannel wdigest tspkg pku2u", score: 60);
        truth($"Modules LSA de Windows ({packages.Score})", packages.Score < options.SuspiciousThreshold, "aucune remarque");

        // Téléchargements par script : réglage.
        var strict = new AppSettings { ScriptDownloads = TransferPolicy.Block };
        truth("Réglage : revenir à « Surveiller » affaiblit la protection", SelfDefense.Citadel.Weakens(strict, new AppSettings()), "code exigé");
    }
}
