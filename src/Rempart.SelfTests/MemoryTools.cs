#if DEBUG // outils de développement : absents de la version livrée
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Tracing;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using Rempart.Core.Engine;
using Rempart.Core.Util;

namespace Rempart.Service.Cli;

/// <summary>
/// --memory-profile &lt;dossier&gt; [--seconds 25] : ce que Rempart occupe vraiment. Pèse le moteur chargé partie par partie, puis analyse
/// des fichiers en parallèle comme la protection temps réel, en suivant la mémoire et ce qui la remplit. Aucun fichier n'est modifié.
/// </summary>
internal static class MemoryTools
{
    private const double Megabyte = 1048576;

    public static int Profile(string folder, int seconds, int lanes)
    {
        Console.OutputEncoding = Encoding.UTF8;
        double bare = Private();
        var engine = CliTools.CreateEngine(quiet: true);
        MemoryTrim.AfterLoading();
        Console.WriteLine($"Programme vide : {bare:0} Mo ; moteur chargé : {Private():0} Mo occupés, dont {GC.GetTotalMemory(false) / Megabyte:0} Mo d'objets");
        Weigh(engine);

        var files = Directory.EnumerateFiles(folder, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true }).Take(60_000).ToList();
        MemoryTrim.Watch(text => Console.WriteLine("    " + text));
        using var allocations = new Allocations();
        long allocated = GC.GetTotalAllocatedBytes();
        var samples = new List<double>();
        using var sampler = new Timer(_ => { lock (samples) { samples.Add(Private()); } }, null, 500, 500);
        var watch = Stopwatch.StartNew();
        var cpu = Process.GetCurrentProcess().TotalProcessorTime;
        int done = 0;
        Parallel.ForEach(files, new ParallelOptions { MaxDegreeOfParallelism = lanes }, (file, loop) =>
        {
            if (watch.Elapsed.TotalSeconds > seconds)
            {
                loop.Stop();
                return;
            }

            engine.ScanFile(file, new ScanOptions());
            Interlocked.Increment(ref done);
        });
        double spent = (Process.GetCurrentProcess().TotalProcessorTime - cpu).TotalSeconds;
        sampler.Change(Timeout.Infinite, Timeout.Infinite);
        lock (samples)
        {
            Console.WriteLine($"{done} fichiers en {watch.Elapsed.TotalSeconds:0.0} s ({spent:0.0} s de processeur) : {samples.Average():0} Mo en moyenne, {samples.Max():0} Mo au plus, " +
                              $"{(GC.GetTotalAllocatedBytes() - allocated) / Megabyte / 1024:0.0} Go créés puis jetés, {GC.CollectionCount(2)} grands ménages, {GC.GetTotalPauseDuration().TotalMilliseconds:0} ms de pause");
        }

        allocations.Print();
        Console.WriteLine($"Expressions prêtes : {Rempart.Core.Engine.Yara.YaraPattern.ReadyCount} ; tampons gardés : {ScanBuffers.Kept / Megabyte:0} Mo");
        Generations("Juste après");
        MemoryTrim.AfterLoading();
        Generations("Après un rangement");
        Console.WriteLine("Moteur après ces analyses (ce qu'il a gardé) :");
        Weigh(engine);
        GC.KeepAlive(engine);
        return 0;
    }

    /// <summary>--regex-weight : ce que coûte une expression régulière des règles une fois préparée (mémoire et temps), sur un échantillon.</summary>
    public static int RegexWeight(int sample)
    {
        Console.OutputEncoding = Encoding.UTF8;
        var engine = CliTools.CreateEngine(quiet: true);
        var all = engine.Yara.Rules.SelectMany(r => r.Strings).Where(s => s.Regex is not null).Select(s => s.Regex!.Source).Distinct().ToList();
        var random = new Random(1);
        var chosen = all.OrderBy(_ => random.Next()).Take(sample).ToList();
        string window = string.Concat(Enumerable.Range(0, 4096).Select(_ => (char)random.Next(256)));
        string words = string.Join(' ', Enumerable.Range(0, 700).Select(i => "mot" + i));
        Console.WriteLine($"{all.Count} expressions différentes pour {engine.Yara.Rules.Sum(r => r.Strings.Count(s => s.Regex is not null))} chaînes, {chosen.Count} pesées");
        var results = new List<(string Pattern, bool NoCase, double KB, double BuildMs, double MatchMs)>();
        var kept = new List<object>();
        foreach (var (pattern, options) in chosen)
        {
            long before = GC.GetTotalMemory(true);
            var watch = Stopwatch.StartNew();
            var ready = new Rempart.Core.Engine.Yara.YaraPattern(pattern, options);
            var regex = ready.Get();
            double built = watch.Elapsed.TotalMilliseconds;
            watch.Restart();
            _ = regex.Match(window, 1).Success;
            _ = regex.Match(words, 1).Success;
            double matched = watch.Elapsed.TotalMilliseconds;
            results.Add((pattern, options.HasFlag(System.Text.RegularExpressions.RegexOptions.IgnoreCase), (GC.GetTotalMemory(true) - before) / 1024.0, built, matched));
            kept.Add(regex);
        }

        void Line(string name, IEnumerable<(string Pattern, bool NoCase, double KB, double BuildMs, double MatchMs)> part)
        {
            var list = part.ToList();
            if (list.Count > 0)
            {
                Console.WriteLine($"  {name,-28} {list.Count,5} : {list.Average(r => r.KB),7:0} Ko, préparation {list.Average(r => r.BuildMs):0.00} ms (médiane {list.Select(r => r.BuildMs).Order().ElementAt(list.Count / 2):0.00}), premier usage {list.Average(r => r.MatchMs):0.00} ms");
            }
        }

        Line("toutes", results);
        Line("avec \\w \\W", results.Where(r => r.Pattern.Contains("\\w") || r.Pattern.Contains("\\W")));
        Line("avec \\s \\S", results.Where(r => r.Pattern.Contains("\\s") || r.Pattern.Contains("\\S")));
        Line("avec \\d \\D", results.Where(r => r.Pattern.Contains("\\d") || r.Pattern.Contains("\\D")));
        Line("avec \\b \\B", results.Where(r => r.Pattern.Contains("\\b") || r.Pattern.Contains("\\B")));
        Line("sans ces raccourcis", results.Where(r => !System.Text.RegularExpressions.Regex.IsMatch(r.Pattern, @"\\[wWsSdDbB]")));
        Line("  dont sans casse", results.Where(r => r.NoCase && !System.Text.RegularExpressions.Regex.IsMatch(r.Pattern, @"\\[wWsSdDbB]")));
        foreach (var r in results.OrderByDescending(r => r.KB).Take(4).Concat(results.OrderBy(r => r.KB).Take(4)))
        {
            Console.WriteLine($"  {r.KB,6:0} Ko  {r.BuildMs + r.MatchMs,6:0.0} ms  {r.Pattern.Length} caractères, sans casse : {r.NoCase}, raccourcis : {string.Join("", System.Text.RegularExpressions.Regex.Matches(r.Pattern, @"\\[a-zA-Z]").Select(m => m.Value).Distinct())}");
        }

        GC.KeepAlive(kept);
        return 0;
    }

    private static double Private()
    {
        using var self = Process.GetCurrentProcess();
        return self.PrivateMemorySize64 / Megabyte;
    }

    private static void Generations(string when)
    {
        var info = GC.GetGCMemoryInfo(GCKind.Any);
        string[] names = ["0", "1", "2", "gros", "fixes"];
        Console.WriteLine($"{when} : {Private():0} Mo occupés ; tas {info.HeapSizeBytes / Megabyte:0} Mo, réservé {info.TotalCommittedBytes / Megabyte:0} Mo, trous {info.FragmentedBytes / Megabyte:0} Mo ; " +
                          string.Join(", ", info.GenerationInfo.ToArray().Select((g, i) => $"{names[i]} {g.SizeAfterBytes / Megabyte:0}")));
    }

    /// <summary>Taille exacte des objets atteignables, champ par champ du moteur (un objet partagé compte pour le premier qui l'atteint).</summary>
    private static void Weigh(ScanEngine engine)
    {
        const BindingFlags All = BindingFlags.NonPublic | BindingFlags.Public;
        var seen = new HashSet<object>(ReferenceEqualityComparer.Instance);
        var fields = new Dictionary<Type, FieldInfo[]>();
        var types = new Dictionary<Type, (long Size, int Count)>();
        long Size(object root)
        {
            long total = 0;
            var stack = new Stack<object>();
            stack.Push(root);
            while (stack.TryPop(out var o))
            {
                if (o is Type or Assembly or MemberInfo or Module or Thread or Delegate || !seen.Add(o))
                {
                    continue;
                }

                var type = o.GetType();
                long size = SizeOf(o, type);
                total += size;
                var sum = types.GetValueOrDefault(type);
                types[type] = (sum.Size + size, sum.Count + 1);
                if (o is Array array)
                {
                    var element = type.GetElementType()!;
                    if (!element.IsPrimitive && !element.IsPointer && RuntimeHelpers.IsReferenceOrContainsReferences<object>() && !element.IsEnum)
                    {
                        if (element.IsValueType && Fields(element).Length == 0)
                        {
                            continue;
                        }

                        foreach (object? item in array)
                        {
                            Follow(item, element);
                        }
                    }

                    continue;
                }

                Members(o, type);
            }

            return total;

            void Members(object o, Type type)
            {
                foreach (var f in Fields(type))
                {
                    Follow(f.GetValue(o), f.FieldType);
                }
            }

            void Follow(object? value, Type declared)
            {
                if (value is null)
                {
                    return;
                }

                if (declared.IsValueType)
                {
                    Members(value, declared);
                }
                else
                {
                    stack.Push(value);
                }
            }
        }

        // Champs qui mènent à d'autres objets (les nombres sont déjà comptés dans la taille).
        FieldInfo[] Fields(Type type)
        {
            if (fields.TryGetValue(type, out var known))
            {
                return known;
            }

            var list = new List<FieldInfo>();
            for (Type? t = type; t is not null && t != typeof(object); t = t.BaseType)
            {
                list.AddRange(t.GetFields(All | BindingFlags.Instance | BindingFlags.DeclaredOnly).Where(f => !f.FieldType.IsPointer && !f.FieldType.IsByRefLike && !f.FieldType.IsPrimitive &&
                                                                                                             !f.FieldType.IsEnum && f.FieldType != t && !(f.FieldType.IsValueType && f.FieldType.Namespace == "System" && !f.FieldType.IsGenericType)));
            }

            return fields[type] = list.ToArray();
        }

        var parts = new List<(string Name, long Size)>();
        foreach (var f in engine.GetType().GetFields(All | BindingFlags.Instance))
        {
            if (f.GetValue(engine) is not { } value || f.FieldType.IsValueType)
            {
                continue;
            }

            if (value.GetType().Name is "YaraEngine" or "ProgramBrain")
            {
                foreach (var inner in value.GetType().GetFields(All | BindingFlags.Instance))
                {
                    if (!inner.FieldType.IsValueType && inner.GetValue(value) is { } part)
                    {
                        parts.Add(($"{value.GetType().Name}.{inner.Name}", Size(part)));
                    }
                }
            }

            parts.Add((f.Name, Size(value)));
        }

        foreach (var type in typeof(ScanEngine).Assembly.GetTypes().Where(t => !t.ContainsGenericParameters))
        {
            foreach (var f in type.GetFields(All | BindingFlags.Static).Where(f => !f.IsLiteral && !f.FieldType.IsValueType))
            {
                if (f.GetValue(null) is { } value)
                {
                    parts.Add(($"{type.Name}.{f.Name} (commun)", Size(value)));
                }
            }
        }

        foreach (var (name, size) in parts.Where(p => p.Size > 300_000).OrderByDescending(p => p.Size))
        {
            Console.WriteLine($"  {size / Megabyte,6:0.0} Mo  {name}");
        }

        Console.WriteLine("  par type : " + string.Join(" ; ", types.OrderByDescending(t => t.Value.Size).Take(14).Select(t => $"{Name(t.Key)} {t.Value.Size / Megabyte:0.0} Mo ({t.Value.Count})")));
    }

    private static string Name(Type t) => t.IsGenericType ? t.Name.Split('`')[0] + "<" + string.Join(",", t.GetGenericArguments().Select(Name)) + ">" : t.Name;

    private static unsafe long SizeOf(object o, Type type)
    {
        nint table = type.TypeHandle.Value;
        long size = *(int*)(table + 4);
        long component = *(ushort*)table;
        size += o switch
        {
            string s => component * s.Length,
            Array a => component * a.LongLength,
            _ => 0
        };
        return (size + 7) & ~7L;
    }

    /// <summary>Ce qui est créé pendant les analyses, par type (échantillon : un relevé tous les 100 Ko, tous les gros objets).</summary>
    private sealed class Allocations : EventListener
    {
        private readonly ConcurrentDictionary<string, long> _bytes = new();

        protected override void OnEventSourceCreated(EventSource source)
        {
            if (source.Name == "Microsoft-Windows-DotNETRuntime")
            {
                EnableEvents(source, EventLevel.Verbose, (EventKeywords)0x1);
            }
        }

        protected override void OnEventWritten(EventWrittenEventArgs e)
        {
            if (e.EventName?.StartsWith("GCAllocationTick", StringComparison.Ordinal) == true && e.Payload is { Count: > 5 } p)
            {
                bool large = Convert.ToInt64(p[1]) == 1;
                long size = Convert.ToInt64(p[3]);
                _bytes.AddOrUpdate($"{p[5]}{(large ? " (gros)" : "")}", size, (_, n) => n + size);
            }
        }

        public void Print()
        {
            foreach (var (type, size) in _bytes.OrderByDescending(b => b.Value).Take(10))
            {
                Console.WriteLine($"  {size / Megabyte,7:0} Mo créés : {type}");
            }
        }
    }
}
#endif
