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
        Console.WriteLine($"Signature : {signature.Level}{(signature.Signer is { Length: > 0 } by ? " · " + Short(by, 100) : "")} · {signature.Detail}{(signature.FalseCertificate ? " · le certificat se contredit : sa propre signature est fausse" : "")}");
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
}
