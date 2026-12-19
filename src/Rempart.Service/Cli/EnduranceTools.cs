#if DEBUG // outils de développement : absents de la version livrée
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Text;
using System.Text.RegularExpressions;
using Rempart.Core.Engine;

namespace Rempart.Service.Cli;

/// <summary>
/// Épreuves d'endurance, à passer avant chaque version. Un antivirus lit des fichiers écrits par des adversaires : un fichier
/// abîmé exprès ne doit ni l'arrêter, ni le bloquer, ni lui faire abandonner son analyse en silence.
/// </summary>
internal static class EnduranceTools
{
    // ------------------------------------------------------------------ Fichiers abîmés

    private sealed record Seed(string Name, byte[] Data);

    /// <summary>
    /// --endurance-memory &lt;dossier&gt; [--seconds 40] : analyse des fichiers en parallèle, comme la protection temps réel, puis pèse une à
    /// une les mémoires internes (en les vidant). Montre laquelle grossit. Aucun fichier n'est modifié.
    /// </summary>
    public static int Memory(string folder, int seconds)
    {
        Console.OutputEncoding = Encoding.UTF8;
        static double Heap()
        {
            for (int i = 0; i < 3; i++)
            {
                GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
                GC.WaitForPendingFinalizers();
            }

            return GC.GetTotalMemory(forceFullCollection: true) / 1048576.0;
        }

        double empty = Heap();
        var engine = CliTools.CreateEngine(quiet: true);
        var files = Directory.EnumerateFiles(folder, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true }).Take(60_000).ToList();
        foreach (string file in files.Take(60))
        {
            engine.ScanFile(file, new ScanOptions());
        }

        double start = Heap();
        Console.WriteLine($"Moteur chargé : {start - empty:0} Mo");
        var watch = Stopwatch.StartNew();
        int done = 0;
        Parallel.ForEach(files, new ParallelOptions { MaxDegreeOfParallelism = 8 }, (file, loop) =>
        {
            if (watch.Elapsed.TotalSeconds > seconds)
            {
                loop.Stop();
                return;
            }

            engine.ScanFile(file, new ScanOptions());
            Interlocked.Increment(ref done);
        });
        double full = Heap();
        Console.WriteLine($"Après {done} fichiers en {watch.Elapsed.TotalSeconds:0} s : {full - empty:0} Mo, soit {(full - start) * 1024 / Math.Max(1, done):0.00} Ko par fichier");

        // Toutes les listes atteignables depuis le moteur et les champs statiques : les plus longues d'abord, pesées en les vidant.
        var found = new List<(string Where, object List, int Count)>();
        var visited = new HashSet<object>(ReferenceEqualityComparer.Instance);
        const System.Reflection.BindingFlags Any = System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public;
        void Look(object? value, string where, int depth)
        {
            if (value is null || value is string || value.GetType().IsPrimitive || depth > 6 || !visited.Add(value))
            {
                return;
            }

            var type = value.GetType();
            if (type.GetProperty("Count")?.GetValue(value) is int count && type.GetMethod("Clear", Type.EmptyTypes) is not null)
            {
                found.Add((where, value, count));
                return;
            }

            if (type.Assembly.GetName().Name?.StartsWith("Rempart", StringComparison.Ordinal) != true)
            {
                return;
            }

            foreach (var field in type.GetFields(Any | System.Reflection.BindingFlags.Instance).Where(f => !f.FieldType.IsPrimitive && !f.FieldType.IsValueType))
            {
                Look(field.GetValue(value), where + "." + field.Name, depth + 1);
            }
        }

        Look(engine, "moteur", 0);
        foreach (var type in typeof(ScanEngine).Assembly.GetTypes().Where(t => !t.ContainsGenericParameters))
        {
            foreach (var field in type.GetFields(Any | System.Reflection.BindingFlags.Static).Where(f => !f.IsLiteral && !f.FieldType.IsValueType))
            {
                Look(field.GetValue(null), type.Name + "." + field.Name, 0);
            }
        }

        double now = full;
        foreach (var (where, list, count) in found.Where(f => f.Count > 0 && (f.Where.Contains("ache", StringComparison.Ordinal) || f.Where.Contains("cratch", StringComparison.Ordinal) || f.Count > 500))
                     .OrderByDescending(f => f.Count).Take(25))
        {
            list.GetType().GetMethod("Clear", Type.EmptyTypes)!.Invoke(list, null);
            double after = Heap();
            Console.WriteLine($"  {now - after,7:0.0} Mo  {count,8} élément(s)  {where}");
            now = after;
        }

        Console.WriteLine($"Reste : {now - empty:0} Mo");
        GC.KeepAlive(engine);
        return 0;
    }

    /// <summary>
    /// --endurance &lt;dossier ou @liste&gt; [--seconds 60] [--seed 1] [--only n] : chaque fichier est abîmé au hasard puis analysé. Aucun
    /// fichier n'est exécuté ni écrit. Affiche les analyses trop longues et les erreurs du code, même rattrapées.
    /// </summary>
    public static int Files(string source, int seconds, int seed, int? only = null)
    {
        Console.OutputEncoding = Encoding.UTF8;
        var paths = source.StartsWith('@') ? File.ReadAllLines(source[1..]).Where(File.Exists) : Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories);
        var seeds = new List<Seed>();
        foreach (string path in paths)
        {
            try
            {
                if (new FileInfo(path).Length is > 0 and < 3 << 20)
                {
                    seeds.Add(new Seed(Path.GetFileName(path), File.ReadAllBytes(path)));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // illisible : un de moins
            }
        }

        if (seeds.Count == 0)
        {
            Console.Error.WriteLine("Aucun fichier de départ.");
            return 2;
        }

        var engine = CliTools.CreateEngine(quiet: true);
        Rempart.Core.Engine.Scripts.ScriptEmulator.IsolatedRunner = null; // pas de bac à sable ici : un programme par script, trop lent
        var options = new ScanOptions { UseCache = false };
        if (only is { } chosen)
        {
            // Rejoue un cas signalé (« fichier #n ») et montre son temps.
            foreach (var origin in seeds)
            {
                byte[] data = Damage(origin.Data, new Random(chosen));
                for (int i = 0; i < 2; i++)
                {
                    var sw = Stopwatch.StartNew();
                    var result = engine.ScanBuffer(data, origin.Name, options);
                    Console.WriteLine($"  {sw.Elapsed.TotalSeconds,6:F2} s  {origin.Name} #{chosen}  {data.Length} octets  score {result.Score}  {string.Join(" + ", result.Findings.Take(4).Select(f => f.RuleId))}");
                }
            }

            return 0;
        }

        var errors = new ConcurrentDictionary<string, (int Count, string Example)>();
        var slow = new ConcurrentBag<(double Seconds, string Case)>();
        long runs = 0;
        int escaped = 0;
        var watch = Stopwatch.StartNew();
        int handling = 0;
        var current = new ThreadLocal<string>(() => "");

        void Seen(object? sender, FirstChanceExceptionEventArgs e)
        {
            if (Expected(e.Exception) || current.Value is not { Length: > 0 } name || Interlocked.Increment(ref handling) > 50_000)
            {
                return;
            }

            current.Value = ""; // pas d'erreur dans l'erreur
            try
            {
                var frames = new StackTrace(1, false).GetFrames().Select(f => f.GetMethod())
                    .Where(m => m?.DeclaringType?.FullName?.StartsWith("Rempart.", StringComparison.Ordinal) == true && m.DeclaringType != typeof(EnduranceTools) &&
                                m.DeclaringType.DeclaringType != typeof(EnduranceTools))
                    .Take(3).Select(m => $"{m!.DeclaringType!.Name}.{m.Name}");
                string key = $"{e.Exception.GetType().Name} : {string.Join(" < ", frames)}";
                errors.AddOrUpdate(key, (1, name), (_, v) => (v.Count + 1, v.Example));
            }
            finally
            {
                current.Value = name;
            }
        }

        AppDomain.CurrentDomain.FirstChanceException += Seen;
        var threads = Enumerable.Range(0, Math.Max(1, Math.Min(6, Environment.ProcessorCount / 2))).Select(n => new Thread(() =>
        {
            var random = new Random(seed * 1000 + n);
            while (watch.Elapsed.TotalSeconds < seconds)
            {
                var origin = seeds[random.Next(seeds.Count)];
                int draw = random.Next();
                byte[] data = Damage(origin.Data, new Random(draw));
                string name = $"{origin.Name} #{draw}";
                current.Value = name;
                var sw = Stopwatch.StartNew();
                try
                {
                    engine.ScanBuffer(data, origin.Name, options);
                }
                catch (Exception ex)
                {
                    Interlocked.Increment(ref escaped);
                    errors.AddOrUpdate($"NON RATTRAPÉE {ex.GetType().Name}", (1, name), (_, v) => (v.Count + 1, v.Example));
                }

                current.Value = "";
                Interlocked.Increment(ref runs);
                if (sw.Elapsed.TotalSeconds > 5)
                {
                    slow.Add((sw.Elapsed.TotalSeconds, name));
                }
            }
        }, 8 << 20) { IsBackground = true, Priority = ThreadPriority.BelowNormal }).ToList();
        threads.ForEach(t => t.Start());
        threads.ForEach(t => t.Join(TimeSpan.FromSeconds(seconds + 120)));
        AppDomain.CurrentDomain.FirstChanceException -= Seen;

        int stuck = threads.Count(t => t.IsAlive);
        Console.WriteLine($"{runs} fichiers abîmés analysés ({seeds.Count} modèles) en {watch.Elapsed.TotalSeconds:F0} s ; " +
                          $"{escaped} erreur(s) non rattrapée(s), {slow.Count} analyse(s) de plus de 5 s, {stuck} bloquée(s).");
        foreach (var (time, name) in slow.OrderByDescending(s => s.Seconds).Take(12))
        {
            Console.WriteLine($"  LENT {time,6:F1} s  {name}");
        }

        foreach (var (key, value) in errors.OrderByDescending(e => e.Value.Count).Take(40))
        {
            Console.WriteLine($"  {value.Count,6} × {key}   (ex. {value.Example})");
        }

        return escaped + stuck > 0 ? 1 : 0;
    }

    /// <summary>Erreurs normales devant un fichier abîmé : le lecteur dit « format invalide » et s'arrête proprement.</summary>
    private static bool Expected(Exception ex) => ex is IOException or InvalidDataException or OperationCanceledException or FormatException or
        System.Security.Cryptography.CryptographicException or System.Text.Json.JsonException or UnauthorizedAccessException or DecoderFallbackException or
        System.Xml.XmlException;

    /// <summary>Abîme une copie : octets changés, valeurs extrêmes, morceaux copiés, coupés ou ajoutés.</summary>
    private static byte[] Damage(byte[] original, Random random)
    {
        byte[] data = (byte[])original.Clone();
        int edits = 1 + random.Next(6);
        for (int i = 0; i < edits && data.Length > 8; i++)
        {
            // Une fois sur deux dans les premiers kilo-octets : c'est là que sont les en-têtes.
            int at = random.Next(2) == 0 ? random.Next(Math.Min(data.Length - 4, 2048)) : random.Next(data.Length - 4);
            switch (random.Next(7))
            {
                case 0:
                    data[at] ^= (byte)(1 << random.Next(8));
                    break;
                case 1:
                    int value = new[] { -1, int.MaxValue, int.MinValue, 0, 0x7FFF, 0xFFFF, 0x10000 }[random.Next(7)];
                    BitConverter.TryWriteBytes(data.AsSpan(at, 4), value);
                    break;
                case 2:
                    random.NextBytes(data.AsSpan(at, Math.Min(data.Length - at, 1 + random.Next(64))));
                    break;
                case 3:
                    int to = random.Next(data.Length), length = Math.Min(Math.Min(data.Length - at, data.Length - to), 1 + random.Next(4096));
                    Array.Copy(data, at, data, to, length);
                    break;
                case 4:
                    data = data[..Math.Max(8, at)];
                    break;
                case 5:
                    data.AsSpan(at, Math.Min(data.Length - at, 1 + random.Next(1024))).Fill(random.Next(2) == 0 ? (byte)0 : (byte)0xFF);
                    break;
                default:
                    int count = Math.Min(data.Length - at, 1 + random.Next(2048));
                    data = [.. data.AsSpan(0, at), .. data.AsSpan(at, count), .. data.AsSpan(at)];
                    break;
            }
        }

        return data;
    }

    // ------------------------------------------------------------------ Scripts gonflés

    /// <summary>
    /// --endurance-padding &lt;paquet d'imitations&gt; [--shard n/m] [--plain] : chaque script est noyé dans du remplissage (commentaires, lignes
    /// répétées, une seule ligne sans fin), de 300 000 à 12 millions de caractères. Il doit être jugé aussi sévèrement qu'avant.
    /// </summary>
    /// <remarks>
    /// Le paquet range une imitation par ligne (nom, puis contenu brouillé) : posées en clair sur le disque, elles seraient mises
    /// en quarantaine par l'antivirus du PC. Avec --plain, affiche seulement la note de chacune, sans remplissage.
    /// </remarks>
    public static int Padding(string source, string? shard, bool plain)
    {
        Console.OutputEncoding = Encoding.UTF8;
        var parts = (shard ?? "1/1").Split('/');
        int which = int.Parse(parts[0]) - 1, of = int.Parse(parts[1]);
        var samples = File.ReadAllLines(source).Select(l => l.Split('\t')).Where(l => l.Length == 2)
            .Select(l => new Seed(l[0], Convert.FromBase64String(l[1]).Select(b => (byte)(b ^ 0x5A)).ToArray()))
            .Where(s => plain || Comment(Path.GetExtension(s.Name).ToLowerInvariant()) is not null).Where((_, i) => i % of == which).ToList();
        var engine = CliTools.CreateEngine(quiet: true);
        var options = new ScanOptions { UseCache = false, LaunchedByScriptHost = true }; // comme au double-clic : bac à sable compris
        if (plain)
        {
            foreach (var sample in samples)
            {
                var result = engine.ScanBuffer(sample.Data, sample.Name, options);
                Console.WriteLine($"{sample.Name}\t{result.Score}\t{string.Join(",", result.Findings.Select(f => $"{f.RuleId}:{f.Score}"))}");
            }

            return 0;
        }

        var watch = Stopwatch.StartNew();
        var weaker = new ConcurrentBag<string>();
        var calm = new ConcurrentBag<string>();
        double slowest = 0;
        int judged = 0;
        Parallel.ForEach(samples, new ParallelOptions { MaxDegreeOfParallelism = 2 }, sample =>
        {
            string name = sample.Name, extension = Path.GetExtension(name).ToLowerInvariant(), text = ScriptAnalyzer.DecodeText(sample.Data);
            var before = engine.ScanBuffer(Encoding.UTF8.GetBytes(text), name, options);
            if (before.Score < 50)
            {
                calm.Add($"{name} ({before.Score})");
                return;
            }

            Interlocked.Increment(ref judged);
            var (open, close) = Comment(extension)!.Value;
            foreach (var (label, head, tail) in Fillers(open, close).Concat(UselessCode(extension)))
            {
                var sw = Stopwatch.StartNew();
                var after = engine.ScanBuffer(Encoding.UTF8.GetBytes(head + text + "\n" + tail), name, options);
                lock (weaker)
                {
                    slowest = Math.Max(slowest, sw.Elapsed.TotalSeconds);
                }

                if (after.Score < Math.Min(before.Score, 80))
                {
                    weaker.Add($"{name,-34} {label,-34} {before.Score,3} → {after.Score,3}   {string.Join(" + ", before.Findings.Where(f => !after.Findings.Any(a => a.RuleId == f.RuleId && a.Score >= f.Score)).Select(f => $"{f.RuleId} {f.Score}").Take(4))}");
                }
            }
        });

        Console.WriteLine($"{judged} script(s) gonflés de 6 à 9 façons en {watch.Elapsed.TotalSeconds:F0} s ; {weaker.Count} moins bien jugé(s) ; analyse la plus longue {slowest:F1} s.");
        foreach (string line in weaker.OrderBy(l => l))
        {
            Console.WriteLine("  " + line);
        }

        Console.WriteLine($"Laissés de côté, car pas jugés dangereux au départ ({calm.Count}) : {string.Join(", ", calm.OrderBy(c => c))}");

        return weaker.IsEmpty ? 0 : 1;
    }

    private static (string Open, string Close)? Comment(string extension) => extension switch
    {
        ".bat" or ".cmd" => ("rem ", ""),
        ".ps1" or ".psm1" or ".py" => ("# ", ""),
        ".vbs" => ("' ", ""),
        ".js" or ".jse" or ".mjs" => ("// ", ""),
        ".hta" or ".html" => ("<!-- ", " -->"),
        _ => null
    };

    /// <summary>Du code qui ne sert à rien (« var lampe17 = "nuage"; » par milliers) : ce n'est pas un commentaire, donc plus dur à écarter.</summary>
    private static IEnumerable<(string Label, string Head, string Tail)> UselessCode(string extension)
    {
        // Avant le nom, entre le nom et la valeur, après la valeur.
        (string Before, string Between, string After)? shape = extension switch
        {
            ".js" or ".jse" or ".mjs" => ("var ", " = '", "';"),
            ".ps1" => ("$", " = '", "'"),
            ".bat" or ".cmd" => ("set ", "=", ""),
            ".vbs" => ("", " = \"", "\""),
            _ => null
        };
        if (shape is not { } s)
        {
            yield break;
        }

        string Lines(int length, int seed)
        {
            var random = new Random(seed);
            var sb = new StringBuilder(length + 100);
            for (int i = 0; sb.Length < length; i++)
            {
                sb.Append(s.Before).Append(Words[random.Next(Words.Length)]).Append(i).Append(s.Between).Append(Words[random.Next(Words.Length)]).Append(random.Next(1000)).Append(s.After)
                    .Append("\r\n");
            }

            return sb.ToString();
        }

        yield return ("code inutile, 300 000 avant", Lines(300_000, 7), "");
        yield return ("code inutile, 2 millions autour", Lines(1_000_000, 8), Lines(1_000_000, 9));
        yield return ("code inutile, 12 millions avant", Lines(12_000_000, 10), "");
        if (extension is ".js" or ".jse" or ".mjs" or ".ps1")
        {
            yield return ("code inutile sur une ligne, 400 000", Lines(400_000, 11).Replace("\r\n", extension == ".ps1" ? ";" : "") + "\r\n", "");
        }
    }

    private static readonly string[] Words = ["maison", "jardin", "rivage", "lampe", "chemin", "table", "nuage", "pierre", "cloche", "fenetre", "marche", "soleil"];

    private static IEnumerable<(string Label, string Head, string Tail)> Fillers(string open, string close)
    {
        string Lines(int length, int seed)
        {
            var random = new Random(seed);
            var sb = new StringBuilder(length + 200);
            while (sb.Length < length)
            {
                sb.Append(open);
                for (int i = 0; i < 8; i++)
                {
                    sb.Append(Words[random.Next(Words.Length)]).Append(random.Next(1000)).Append(' ');
                }

                sb.Append(close).Append("\r\n");
            }

            return sb.ToString();
        }

        yield return ("300 000 avant", Lines(300_000, 1), "");
        yield return ("300 000 après", "", Lines(300_000, 2));
        yield return ("3 millions avant", Lines(3_000_000, 3), "");
        yield return ("12 millions avant", Lines(12_000_000, 4), "");
        yield return ("12 millions autour", Lines(6_000_000, 5), Lines(6_000_000, 6));
        yield return ("une seule ligne, 400 000", open + Repeat("a ", 400_000) + close + "\r\n", "");
    }

    // ------------------------------------------------------------------ Textes pièges

    private static readonly string[] Baits =
    [
        "a", " ", "\\", "\"", "'", "%", "a\\", "a.", "a:", "://", "://a.", "http://a", "\\\\a\\", "c:\\a\\", "c:\\a ", "(", "((", "$a", "$a ", "[char]1", "a`a",
        "=", "a=", "set a", "set \"a", "&set ", "%a%", "%a:~1,1%", "!a!", "{", "}", "{a", "function a", "<script ", "<script>", "<", ">", "> a", ">a.", "#", "# ",
        "//", "/*", "a,", ",", ";", "\r\n", "\n", "\t", "-e ", " -e", "-", "/c ", "1.", "1.1.1.1", "AAAA", "+", "'+'", "'a'+", "\u00a0", "a b ", "echo a", "|", "^", "a^"
    ];

    /// <summary>
    /// --endurance-text [--shard n/m] : chaque motif de texte du moteur contre des textes pièges (le même morceau répété des
    /// milliers de fois). Un motif dont le temps explose bloquerait l'analyse d'un script fait exprès.
    /// </summary>
    public static int Texts(string? shard)
    {
        Console.OutputEncoding = Encoding.UTF8;
        var patterns = Patterns().DistinctBy(p => p.Regex.ToString() + p.Regex.Options).ToList();
        var parts = (shard ?? "1/1").Split('/');
        int which = int.Parse(parts[0]) - 1, of = int.Parse(parts[1]);
        var mine = patterns.Where((_, i) => i % of == which).ToList();
        var worst = new ConcurrentBag<(double Ms, double Growth, string Name, string Bait)>();
        var watch = Stopwatch.StartNew();
        Parallel.ForEach(mine, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, Math.Min(6, Environment.ProcessorCount / 2)) }, p =>
        {
            var literals = Regex.Matches(p.Regex.ToString(), @"[A-Za-z0-9$%:/=<\-]{2,}").Select(m => m.Value).Distinct().Take(12).ToList();
            // Le même morceau répété, puis un début de motif suivi d'une longue suite : les deux façons de faire tourner un motif à vide.
            var baits = Baits.Concat(literals).Concat(literals.SelectMany(l => new[] { l + " ", l + "a", l + "\"", l + "(", " " + l })).Distinct()
                .Select(b => (Name: b, Text: (Func<int, string>)(n => Repeat(b, n))))
                .Concat(literals.SelectMany(l => new[] { " ", "a", "(", "\\", "=  " }.Select(r => (Name: l + "…" + r, Text: (Func<int, string>)(n => l + Repeat(r, n))))));
            foreach (var (name, text) in baits)
            {
                if (p.Regex.MatchTimeout != Regex.InfiniteMatchTimeout && p.Regex.MatchTimeout <= TimeSpan.FromSeconds(2))
                {
                    break; // a déjà sa propre limite de temps
                }

                string sample = text(16_000);
                if (Math.Min(Time(p.Regex, sample), Time(p.Regex, sample)) < 0.2)
                {
                    continue;
                }

                // Mesuré pour de bon : un quart de million de caractères, puis la croissance donne le temps pour un million.
                double small = Time(p.Regex, text(64_000)), big = small > 1500 ? small * 16 : Time(p.Regex, text(256_000)), growth = big / small;
                double million = big * Math.Max(4, Math.Min(growth, 64));
                if (million > 3000)
                {
                    worst.Add((million, growth, p.Name, name));
                }
            }
        });

        int unbounded = worst.Select(w => w.Name).Distinct().Count();
        Console.WriteLine($"{mine.Count} motif(s) de texte sur {patterns.Count} éprouvés en {watch.Elapsed.TotalSeconds:F0} s ; {unbounded} trop lent(s) et sans limite de temps.");
        foreach (var group in worst.GroupBy(w => w.Name).OrderByDescending(g => g.Max(w => w.Ms)))
        {
            var w = group.MaxBy(x => x.Ms);
            Console.WriteLine($"  {w.Ms / 1000,8:F0} s prévues pour un million de caractères (×{w.Growth:F0} quand le texte est 4 fois plus long)  {w.Name}  piège « {w.Bait.Replace("\r", "\\r").Replace("\n", "\\n")} »");
        }

        return unbounded > 0 ? 1 : 0;
    }

    private static string Repeat(string bait, int length) => new StringBuilder(length + bait.Length).Insert(0, bait, Math.Max(1, length / bait.Length)).ToString();

    private static double Time(Regex regex, string text)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            int count = 0;
            for (var m = regex.Match(text); m.Success && ++count < 100_000 && sw.Elapsed.TotalSeconds < 5; m = m.NextMatch())
            {
            }
        }
        catch (RegexMatchTimeoutException)
        {
            return 0; // ce motif a déjà sa limite de temps
        }

        return sw.Elapsed.TotalMilliseconds;
    }

    private static IEnumerable<(string Name, Regex Regex)> Patterns()
    {
        const BindingFlags Any = BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;
        foreach (var type in new[] { typeof(ScanEngine).Assembly, typeof(EnduranceTools).Assembly }.SelectMany(a => a.GetTypes())
                     .Where(t => t.Namespace?.StartsWith("Rempart", StringComparison.Ordinal) == true && t.Namespace != typeof(EnduranceTools).Namespace && !t.ContainsGenericParameters))
        {
            foreach (var m in type.GetMethods(Any).Where(m => m.ReturnType == typeof(Regex) && m.GetParameters().Length == 0 && !m.IsSpecialName))
            {
                if (m.Invoke(null, null) is Regex r)
                {
                    yield return ($"{type.Name}.{m.Name}", r);
                }
            }

            foreach (var f in type.GetFields(Any))
            {
                object? value;
                try
                {
                    value = typeof(Regex).IsAssignableFrom(f.FieldType) || typeof(IEnumerable<Regex>).IsAssignableFrom(f.FieldType) ? f.GetValue(null) : null;
                }
                catch (TypeInitializationException)
                {
                    continue;
                }

                foreach (var r in value as IEnumerable<Regex> ?? (value is Regex one ? [one] : []))
                {
                    yield return ($"{type.Name}.{f.Name}", r);
                }
            }
        }
    }
}
#endif
