using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Extensions.Logging.Abstractions;
using Rempart.Service.Etw;

namespace Rempart.Service.Cli;

/// <summary>
/// --launch-check : essai réel, sans pilote, de ce qui permet de juger les programmes très brefs (labo : setup sans pilote).
/// Lance des programmes inoffensifs qui se ferment aussitôt (cmd /c rem, reg query d'une clé absente, where) et vérifie que
/// le noyau a bien livré leur ligne de commande, et que la session principale retrouve leur chemin (lu dans l'événement,
/// le programme étant déjà terminé). Dit aussi si le pilote noyau est absent et si le service Rempart a ouvert sa propre
/// session. Rien n'est modifié sur le PC.
/// </summary>
internal static class LaunchTests
{
    private const string TestSession = "Rempart-KernelProcess-Essai";

    public static int Check()
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.WriteLine("Rempart - lancements sans pilote (essai réel, programmes inoffensifs)");
        bool ok = true;

        string driver = DriverState();
        Console.WriteLine($"  Pilote noyau ............ {driver}");
        if (driver.StartsWith("chargé", StringComparison.Ordinal))
        {
            Console.WriteLine("    -> Le pilote est chargé : la mesure ne sera pas celle des utilisateurs.");
            ok = false;
        }

        string? serviceSession = null;
        try
        {
            var active = TraceEventSession.GetActiveSessionNames();
            // La session à notre nom, ou la session historique du noyau que le service prend en secours.
            serviceSession = active.FirstOrDefault(n => n.Equals(KernelProcessTrace.DefaultSessionName, StringComparison.OrdinalIgnoreCase)) ??
                             active.FirstOrDefault(n => n.Equals("NT Kernel Logger", StringComparison.OrdinalIgnoreCase));
        }
        catch
        {
            // liste des sessions illisible
        }

        Console.WriteLine($"  Session du service ...... {(serviceSession is not null ? $"active ({serviceSession})" : "ABSENTE (service arrêté, ancienne version, ou session refusée par Windows)")}");
        ok &= serviceSession is not null;

        using var trace = new KernelProcessTrace(NullLogger.Instance, TestSession);
        if (!trace.Start())
        {
            Console.WriteLine($"  Essai ................... impossible : {trace.LastError}");
            Console.WriteLine("RÉSULTAT : ÉCHEC");
            return 1;
        }

        // Session principale, ouverte comme celle du service (même fournisseur, même décodeur) : retrouve-t-elle le chemin du
        // programme alors qu'il a déjà pris fin ? Le 09/12, ce chemin manquait (champ ImageName non décodé) et 11 tests
        // sans pilote n'étaient pas analysés du tout, alors que les lignes de commande arrivaient bien.
        var mainPaths = new ConcurrentDictionary<int, string>();
        TraceEventSession? main = null;
        Thread? mainThread = null;
        string? mainError = null;
        try
        {
            main = new TraceEventSession(TestSession + "-Principale", TraceEventSessionOptions.Create) { StopOnDispose = true, BufferSizeMB = 16 };
            var parser = new Microsoft.Diagnostics.Tracing.Parsers.RegisteredTraceEventParser(main.Source);
            parser.All += e =>
            {
                if (e.ProviderGuid == EtwHub.KernelProcess && (int)e.ID == 1)
                {
                    int pid = EtwHub.GetInt(e, "ProcessID", 0);
                    string path = Rempart.Core.Util.NtPathConverter.ToDosPath(EtwHub.GetLaunchImagePath(e));
                    if (pid > 4 && path.Length > 0)
                    {
                        mainPaths[pid] = path;
                    }
                }
            };
            main.EnableProvider(EtwHub.KernelProcess, Microsoft.Diagnostics.Tracing.TraceEventLevel.Informational, 0x10);
            var captured = main;
            mainThread = new Thread(() =>
            {
                try
                {
                    captured.Source.Process();
                }
                catch
                {
                    // session fermée
                }
            }) { IsBackground = true };
            mainThread.Start();
        }
        catch (Exception ex)
        {
            mainError = ex.Message;
        }

        using var flush = new Timer(_ =>
        {
            try
            {
                main?.Flush();
            }
            catch
            {
                // ignoré
            }
        }, null, 100, 100);

        string id = Guid.NewGuid().ToString("N")[..8];
        var probes = new List<Probe>();
        for (int i = 1; i <= 4; i++)
        {
            // Un repère distinct par programme (aucun n'est le début d'un autre).
            string c = $"rempart-sonde-{id}-c{i}", r = $"rempart-sonde-{id}-r{i}", w = $"rempart-sonde-{id}-w{i}";
            probes.Add(new Probe("cmd.exe", $"/d /c rem {c}", c));
            probes.Add(new Probe("reg.exe", $"query \"HKCU\\Software\\{r}\"", r));
            probes.Add(new Probe("where.exe", $"/q {w}.introuvable", w));
        }

        var arrived = new ConcurrentDictionary<Probe, long>();
        var clock = Stopwatch.StartNew();
        trace.Launched += launch =>
        {
            foreach (var p in probes)
            {
                if (launch.CommandLine.Contains(p.Marker, StringComparison.OrdinalIgnoreCase))
                {
                    arrived.TryAdd(p, clock.ElapsedMilliseconds);
                }
            }
        };

        Thread.Sleep(1000); // la session commence à livrer
        foreach (var p in probes)
        {
            try
            {
                p.StartedMs = clock.ElapsedMilliseconds;
                using var process = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, p.Exe), p.Args)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                });
                if (process is not null)
                {
                    p.Pid = process.Id;
                    if (process.WaitForExit(5000))
                    {
                        p.LifeMs = (int)(process.ExitTime - process.StartTime).TotalMilliseconds;
                    }
                }
            }
            catch (Exception ex)
            {
                p.Error = ex.Message;
            }
        }

        bool PathFound(Probe p) => p.Pid > 0 && mainPaths.TryGetValue(p.Pid, out string? path) &&
                                   Path.GetFileName(path).Equals(p.Exe, StringComparison.OrdinalIgnoreCase);

        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < deadline &&
               (arrived.Count < probes.Count(p => p.Error is null) || (main is not null && probes.Any(p => p.Error is null && !PathFound(p)))))
        {
            Thread.Sleep(50);
        }

        int seen = 0;
        var delays = new List<long>();
        foreach (var p in probes)
        {
            if (arrived.TryGetValue(p, out long at))
            {
                seen++;
                delays.Add(at - p.StartedMs);
            }
            else
            {
                Console.WriteLine($"    MANQUÉ : {p.Exe} {p.Args}{(p.Error is null ? "" : $" ({p.Error})")}");
            }
        }

        var lives = probes.Where(p => p.LifeMs >= 0).Select(p => p.LifeMs).ToList();
        string life = lives.Count > 0 ? $"vie moyenne {lives.Average():0} ms" : "durée de vie inconnue";
        string delay = delays.Count > 0 ? $", commande reçue en {delays.Average():0} ms en moyenne (au pire {delays.Max()} ms)" : "";
        Console.WriteLine($"  Programmes éphémères .... {seen}/{probes.Count} vus avec leur ligne de commande ({life}{delay})");
        ok &= seen == probes.Count;

        int located = probes.Count(PathFound);
        if (main is null)
        {
            Console.WriteLine($"  Chemin des éphémères .... impossible à vérifier ({mainError})");
            ok = false;
        }
        else
        {
            foreach (var p in probes.Where(p => p.Error is null && !PathFound(p)))
            {
                Console.WriteLine($"    CHEMIN MANQUANT : {p.Exe} (PID {p.Pid}){(mainPaths.TryGetValue(p.Pid, out string? other) ? $" -> {other}" : "")}");
            }

            Console.WriteLine($"  Chemin des éphémères .... {located}/{probes.Count} retrouvés par la session principale, programme déjà terminé");
            ok &= located == probes.Count;
        }

        try
        {
            main?.Dispose();
        }
        catch
        {
            // déjà fermée
        }

        Console.WriteLine(ok ? "RÉSULTAT : OK" : "RÉSULTAT : ÉCHEC");
        return ok ? 0 : 1;
    }

    /// <summary>
    /// Essai hors ligne (--selftest) : chemin du programme lu dans les octets d'un événement Kernel-Process 1 de schéma v3,
    /// construit comme celui de Windows 10/11 (champs fixes, SID d'intégrité, puis ImageName). Le décodeur d'ETW s'arrête au
    /// SID ; sans lecture des octets, ce chemin manquait et le lancement d'un programme bref n'était pas analysé (09/12).
    /// </summary>
    public static void RunOffline(Action<string, bool, string> truth)
    {
        string image = @"\Device\HarddiskVolume3\Windows\System32\cmd.exe";
        var data = new List<byte>();
        data.AddRange(BitConverter.GetBytes(4242));          // ProcessID
        data.AddRange(BitConverter.GetBytes(77L));           // ProcessSequenceNumber
        data.AddRange(BitConverter.GetBytes(DateTime.UtcNow.ToFileTimeUtc())); // CreateTime
        data.AddRange(BitConverter.GetBytes(1000));          // ParentProcessID
        data.AddRange(BitConverter.GetBytes(76L));           // ParentProcessSequenceNumber
        data.AddRange(BitConverter.GetBytes(1));             // SessionID
        data.AddRange(BitConverter.GetBytes(0));             // Flags
        data.AddRange(BitConverter.GetBytes(3));             // ProcessTokenElevationType
        data.AddRange(BitConverter.GetBytes(0));             // ProcessTokenIsElevated
        data.AddRange(new byte[] { 1, 1, 0, 0, 0, 0, 0, 16, 0, 0x20, 0, 0 }); // MandatoryLabel : S-1-16-8192 (niveau moyen)
        data.AddRange(Encoding.Unicode.GetBytes(image + "\0"));
        data.AddRange(Encoding.Unicode.GetBytes("\0\0"));    // PackageFullName, PackageRelativeAppId (vides)
        string? found = EtwHub.FindNtPath(data.ToArray());
        truth("Sans pilote : chemin du programme lu dans l'événement (schéma v3)", found == image, found ?? "introuvable");
        truth("Sans pilote : événement sans chemin reconnu comme tel", EtwHub.FindNtPath(data.Take(60).ToArray()) is null, "aucun chemin");
    }

    private static string DriverState()
    {
        try
        {
            using var sc = new System.ServiceProcess.ServiceController("RempartDrv");
            return sc.Status == System.ServiceProcess.ServiceControllerStatus.Running
                ? "chargé"
                : "installé mais non chargé (sans effet)";
        }
        catch (InvalidOperationException)
        {
            return "absent (comme chez les utilisateurs)";
        }
        catch (Exception ex)
        {
            return $"état illisible ({ex.Message})";
        }
    }

    private sealed class Probe
    {
        public Probe(string exe, string args, string marker)
        {
            Exe = exe;
            Args = args;
            Marker = marker;
        }

        public string Exe { get; }
        public string Args { get; }
        public string Marker { get; }
        public long StartedMs { get; set; }
        public int Pid { get; set; }
        public int LifeMs { get; set; } = -1;
        public string? Error { get; set; }
    }
}
