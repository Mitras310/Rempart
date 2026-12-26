using System.Diagnostics;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Monitoring;
using Rempart.Service.Native;

namespace Rempart.Service.Cli;

/// <summary>Auto-test du gestionnaire des tâches (lecture seule) et --monitor-check, son essai réel sur ce PC.</summary>
internal static class MonitorTests
{
    public static void Run(Action<string, bool, string> truth)
    {
        int self = Environment.ProcessId;
        var list = SystemInfoNative.Processes(self);
        var me = list.FirstOrDefault(p => p.Pid == self);
        using var process = Process.GetCurrentProcess();
        truth("Moniteur : liste du noyau", list.Count > 20 && list.Any(p => p.Pid == 4) && me is not null, "complète");
        truth("Moniteur : mesures exactes", me is not null && me.ThreadCount > 0 && me.Handles > 0 && Math.Abs(me.WorkingSet - process.WorkingSet64) < 80L << 20 &&
              me.Create > 0 && Math.Abs((DateTime.FromFileTimeUtc(me.Create) - process.StartTime.ToUniversalTime()).TotalSeconds) < 1, "mémoire, fils et date de création");
        truth("Moniteur : fils d'exécution", me?.Threads is { Count: > 0 } threads && threads.All(t => t.Tid > 0), "lus");
        truth("Moniteur : pas en pause", me is { Suspended: false }, "un programme actif n'est pas « en pause »");
        var id = SystemInfoNative.ReadIdentity(self);
        truth("Moniteur : identité", id.User.Equals(Environment.UserName, StringComparison.OrdinalIgnoreCase) && id.Integrity.Length > 0 && !id.Critical && id.Architecture.Length > 0, "utilisateur, droits");
        truth("Moniteur : processeurs", SystemInfoNative.Processors().Count > 0 && SystemInfoNative.PhysicalCores() > 0, "lus");
        truth("Moniteur : mémoire", SystemInfoNative.Memory().TotalPhys > 1UL << 30 && SystemInfoNative.Performance().CommitLimit.ToUInt64() > 0, "lue");
        truth("Moniteur : services", SystemInfoNative.Services().Any(s => s.Name.Equals("RpcSs", StringComparison.OrdinalIgnoreCase) && s.State == 4), "lus");
        truth("Moniteur : pilotes", SystemInfoNative.KernelModules().Count > 20, "lus");
        TestSearch(truth);
        truth("Moniteur : aucun processus caché inventé", SystemMonitor.ProbeHidden().Count == 0, "aucune fausse alerte");
    }

    /// <summary>Recherche des tableaux : grandeurs, unités, exclusions, alternatives, accents.</summary>
    private static void TestSearch(Action<string, bool, string> truth)
    {
        object? Field(string name) => name switch
        {
            "nom" => "Éditeur de vidéo",
            "cpu" => 12.5,
            "mem" => new FilterQuery.Quantity(700d * 1024 * 1024, 1024 * 1024),
            "admin" => true,
            "signature" => "Non signé",
            _ => null
        };
        bool Match(string query) => FilterQuery.Parse(query, f => Field(f) is not null).Matches(Field, () => "Éditeur de vidéo Non signé C:\\Outils");
        truth("Recherche : mots et accents", Match("editeur vidéo") && !Match("editeur absent") && Match("-absent editeur") && !Match("-editeur"), "ET, sauf, sans accents");
        truth("Recherche : nombres et unités", Match("cpu>10") && !Match("cpu>=13") && Match("mem>500") && Match("mem>0,5go") && !Match("mem>1go") && Match("mem<800mo"), "unité sous-entendue");
        truth("Recherche : champs et alternatives", Match("admin:oui") && !Match("admin:non") && Match("signature:\"non signé\"") && Match("cpu>90 ou nom:video") && Match("cpu>") && Match("C:\\Outils"), "ou, guillemets, saisie en cours");
    }

    public static int Check()
    {
        Console.OutputEncoding = Encoding.UTF8;
        using var engine = new ProtectionEngine(NullLoggerFactory.Instance);
        var watch = Stopwatch.StartNew();
        engine.Monitor.Snapshot(0);
        long first = watch.ElapsedMilliseconds;
        Thread.Sleep(1500);
        watch.Restart();
        var snap = engine.Monitor.Snapshot(0);
        long second = watch.ElapsedMilliseconds;
        Thread.Sleep(4000);
        snap = engine.Monitor.Snapshot(0);
        var byPid = snap.Details.ToDictionary(d => (d.Pid, d.Start));
        Console.WriteLine($"Mesure : {first} ms la première fois, {second} ms ensuite — {snap.Usage.Count} processus");
        var p = snap.Perf;
        Console.WriteLine($"{p.CpuName} {p.CpuMhz} MHz, {p.PhysicalCores} cœurs / {p.LogicalCores} fils : {p.Cpu} % (noyau {p.CpuKernel} %)");
        Console.WriteLine($"Mémoire {(p.MemoryTotal - p.MemoryAvailable) >> 20} / {p.MemoryTotal >> 20} Mo, validée {p.CommitTotal >> 20} / {p.CommitLimit >> 20} Mo, cache {p.Cached >> 20} Mo, compressée {p.Compressed >> 20} Mo");
        foreach (var d in p.Disks)
        {
            Console.WriteLine($"{d.Name} : actif {d.Active} %, lecture {d.ReadRate / 1024:N0} Ko/s, écriture {d.WriteRate / 1024:N0} Ko/s, {d.LatencyMs} ms — {string.Join(" ", d.Volumes.Select(v => $"{v.Name} {v.Free >> 30}/{v.Total >> 30} Go"))}");
        }

        foreach (var a in p.Adapters)
        {
            Console.WriteLine($"{a.Kind} {a.Name} : ↑ {a.Sent / 1024:N0} Ko/s ↓ {a.Received / 1024:N0} Ko/s, {a.LinkSpeed / 1_000_000} Mbit/s");
        }

        foreach (var g in p.Gpus)
        {
            Console.WriteLine($"{g.Name} : {g.Usage} % ({string.Join(", ", g.Engines.Where(e => e.Value > 0).Select(e => $"{e.Key} {e.Value} %"))}), {g.Dedicated >> 20} Mo dédiés");
        }

        foreach (var u in snap.Usage.OrderByDescending(u => u.Cpu).ThenByDescending(u => u.Memory).Take(12))
        {
            var d = byPid.GetValueOrDefault((u.Pid, u.Start));
            Console.WriteLine($"  {u.Pid,6} {d?.Name,-28} cpu {u.Cpu,5:0.0} %  mem {u.Memory >> 20,5} Mo  gpu {u.Gpu,4:0.0} %  {d?.User,-16} {d?.Integrity,-24} {d?.Trust} {d?.Description}");
        }

        Console.WriteLine("Remarques :");
        foreach (var d in snap.Details.Where(d => d.Notes.Any(n => n.Severity >= Severity.Low)))
        {
            Console.WriteLine($"  {d.Pid,6} {d.Name} — {string.Join(" ; ", d.Notes.Where(n => n.Severity >= Severity.Low).Select(n => n.Text))}");
        }

        watch.Restart();
        int hidden = SystemMonitor.ProbeHidden().Count;
        Console.WriteLine($"Recherche de processus cachés : {hidden} trouvé(s), {watch.ElapsedMilliseconds} ms");
        watch.Restart();
        var drivers = engine.Monitor.Drivers();
        Console.WriteLine($"{drivers.Count} pilotes en {watch.ElapsedMilliseconds} ms, {drivers.Count(d => d.Trust == TrustLevel.Microsoft)} Microsoft, non signés : {string.Join(", ", drivers.Where(d => d.Trust is not (TrustLevel.Microsoft or TrustLevel.Signed) && !d.Missing).Select(d => d.Name))}");
        Console.WriteLine($"Fichiers absents : {string.Join(", ", drivers.Where(d => d.Missing).Select(d => d.Path))}");
        watch.Restart();
        var services = engine.Actions.Services();
        Console.WriteLine($"{services.Count} services en {watch.ElapsedMilliseconds} ms, {services.Count(s => s.Running)} en cours, {services.Count(s => s.Trust == TrustLevel.Unknown)} sans signature lue");
        watch.Restart();
        var startup = engine.Actions.Startup();
        Console.WriteLine($"{startup.Count} démarrages en {watch.ElapsedMilliseconds} ms, {startup.Count(s => s.CanToggle)} désactivables, {startup.Count(s => !s.Enabled)} déjà désactivés");
        watch.Restart();
        var me = engine.Monitor.Inspect(Environment.ProcessId, 0);
        Console.WriteLine($"Examen de soi-même : {me.Modules.Count} bibliothèques, {me.Threads.Count} fils, {me.Ancestors.Count} ancêtres, {me.CodeRegions} zones hors fichier, {watch.ElapsedMilliseconds} ms");
        Console.WriteLine($"Processus terminés connus : {engine.Monitor.Ended(100).Count}");
        return 0;
    }
}
