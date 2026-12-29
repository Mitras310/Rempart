using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Win32;
using Rempart.Core.Util;

namespace Rempart.LabSim;

/// <summary>
/// Labo « vrais virus » : ce que chaque virus laisse derrière lui, une fois arrêté. Mesure seulement : rien n'est supprimé, et le
/// Rempart testé n'en sait rien. Sert à décider si un « nettoyage après un virus » vaut la peine d'être construit.
/// <code>
///   restes-suivre &lt;journal&gt; [--racine C:\]   suit, jusqu'à sa fermeture, les fichiers créés sur le disque. Deux sources séparées :
///                                            Windows dit CE QUI est créé (surveillance du disque), le noyau dit PAR QUI (mêmes
///                                            événements que Rempart). Leur écart = ce que Rempart ne saurait pas relier au virus.
///   restes-etat &lt;fichier&gt;                    ce qui démarre avec Windows (registre, dossiers, tâches, services, abonnements)
///   restes-bilan &lt;dossier&gt; &lt;n&gt; &lt;pid&gt; &lt;début&gt; &lt;fin&gt; &lt;échantillon&gt; [--msi]
///                                            juste après le virus n : ce qu'il a créé, ce qui existe encore, ce qui démarre en plus
///   restes-final &lt;dossier&gt;                   à la fin de la série : ce qui est toujours là (Rempart nettoie en différé)
///   restes-temoin &lt;dossier&gt;                  programme inoffensif : le suivi voit-il bien ses fichiers et ceux de son enfant ?
///   restes-essai &lt;résultat&gt;                  essais de développement (journal fabriqué, puis suivi réel si administrateur)
/// </code>
/// </summary>
internal static class Leftovers
{
    private const string SessionName = "RempartLab-Restes";
    private const string Kernel = "noyau"; // le suivi connaît l'auteur de chaque fichier
    private const string JournalName = "evenements.tsv";
    private const string BeforeName = "demarrages.txt";

    private static readonly UTF8Encoding Utf8 = new(false);

    // ================================================================== Commandes

    /// <summary>Commande de ce fichier ? Rend son code de sortie, sinon null.</summary>
    public static int? Command(string[] args)
    {
        switch (args[0])
        {
            case "restes-suivre" when args.Length >= 2:
                return Follow(args[1], Program.Option(args, "--racine") ?? @"C:\", Timeout.Infinite);
            case "restes-etat" when args.Length >= 2:
                WriteLines(args[1], StartupEntries());
                return 0;
            case "restes-bilan" when args.Length >= 7:
                return Assess(args[1], int.Parse(args[2], CultureInfo.InvariantCulture), int.Parse(args[3], CultureInfo.InvariantCulture),
                    ParseUtc(args[4]), ParseUtc(args[5]), args[6], args.Contains("--msi"));
            case "restes-final" when args.Length >= 2:
                return Final(args[1]);
            case "restes-temoin" when args.Length >= 2:
                return Witness(args[1], Path.Combine(Path.GetTempPath(), "rempart-temoin-restes"));
            case "restes-enfant" when args.Length >= 3:
                return Child(args[1], args[2] == "2");
            case "restes-essai" when args.Length >= 2:
                return Trial(args[1]);
            default:
                return null;
        }
    }

    private static DateTime ParseUtc(string text) =>
        DateTime.Parse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime();

    private static void WriteLines(string file, IEnumerable<string> lines)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(file))!);
        File.WriteAllLines(file, lines, Utf8);
    }

    // ================================================================== Suivi

    // Une ligne = heure (ticks UTC), nature, PID, PID du parent, chemin, nouveau chemin.
    //   P programme lancé ; C fichier créé, R renommé ou déplacé, D supprimé, vus par le noyau (avec leur auteur) ;
    //   N fichier créé, vu sur le disque ; M fichier renommé, vu sur le disque ; X battement (état du suivi).
    // Toutes les heures viennent d'une seule horloge, celle du noyau ; un battement porte en plus celle du PC (dernière colonne).

    private static int Follow(string journal, string root, int milliseconds)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(journal))!);
        string self = Path.GetDirectoryName(Path.GetFullPath(journal))! + "\\";

        // Personne d'autre ne peut écrire dans ce fichier pendant le test (un rançongiciel, par exemple) ; on peut le lire.
        using var stream = new FileStream(journal, FileMode.Append, FileAccess.Write, FileShare.Read);
        using var writer = new StreamWriter(stream, Utf8) { AutoFlush = false };
        var queue = new BlockingCollection<string>(500_000);
        long lost = 0;

        void Add(DateTime utc, char kind, int pid, int parent, string path, string to = "")
        {
            if (path.StartsWith(self, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            if (!queue.TryAdd($"{utc.Ticks}\t{kind}\t{pid}\t{parent}\t{Clean(path)}\t{Clean(to)}"))
            {
                Interlocked.Increment(ref lost);
            }
        }

        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                Add(DateTime.UtcNow, 'P', p.Id, 0, ImageOf(p));
            }
        }

        string prefix = root.TrimEnd('\\') + "\\";
        using var watcher = new FileSystemWatcher(prefix)
        {
            IncludeSubdirectories = true, InternalBufferSize = 1024 * 1024, NotifyFilter = NotifyFilters.FileName
        };
        var kernelClock = new KernelClock();
        watcher.Created += (_, e) => Add(kernelClock.Now, 'N', 0, 0, e.FullPath);
        watcher.Renamed += (_, e) => Add(kernelClock.Now, 'M', 0, 0, e.OldFullPath ?? "", e.FullPath);
        watcher.Error += (_, _) => Interlocked.Increment(ref lost);
        watcher.EnableRaisingEvents = true;

        TraceEventSession? session = null;
        string kernel;
        try
        {
            session = OpenSession(prefix, Add, kernelClock);
            kernel = Kernel;
        }
        catch (Exception ex)
        {
            kernel = "sans noyau : " + (TraceEventSession.IsElevated() == true ? ex.Message : "droits administrateur requis");
        }

        // Battement : avec le noyau, il passe par lui. Le voir revenir prouve que tout ce qui le précède est déjà arrivé.
        void Beat(DateTime utc, DateTime real) => Add(utc, 'X', Environment.ProcessId, (int)Math.Min(int.MaxValue, Interlocked.Read(ref lost) + (session?.EventsLost ?? 0)), kernel,
            real.Ticks.ToString(CultureInfo.InvariantCulture));
        if (session is not null)
        {
            _onBeat = Beat;
        }

        Console.WriteLine($"Suivi en marche ({kernel}).");
        var clock = Stopwatch.StartNew();
        long nextBeat = 0;
        using (session)
        {
            while (milliseconds == Timeout.Infinite || clock.ElapsedMilliseconds < milliseconds)
            {
                if (queue.TryTake(out string? line, 100))
                {
                    writer.WriteLine(line);
                    for (int i = 0; i < 5000 && queue.TryTake(out line); i++)
                    {
                        writer.WriteLine(line);
                    }
                }

                if (clock.ElapsedMilliseconds < nextBeat)
                {
                    continue;
                }

                nextBeat = clock.ElapsedMilliseconds + 300;
                if (session is null || kernel != Kernel)
                {
                    Beat(kernelClock.Now, DateTime.UtcNow);
                }
                else
                {
                    try
                    {
                        BeatSource.Log.Beat(DateTime.UtcNow.Ticks, Stopwatch.GetTimestamp());
                        session.Flush(); // les événements du noyau arrivent par paquets
                    }
                    catch (Exception ex) when (ex is COMException or InvalidOperationException)
                    {
                        kernel = "noyau coupé pendant le test";
                    }
                }

                writer.Flush();
            }
        }

        return 0;
    }

    private static Action<DateTime, DateTime>? _onBeat;

    /// <summary>Événement que le suivi s'envoie à lui-même à travers Windows : il porte l'heure du PC et le compteur du processeur, Windows y ajoute l'heure du noyau.</summary>
    [System.Diagnostics.Tracing.EventSource(Name = "Rempart-LabSim-Battement")]
    private sealed class BeatSource : System.Diagnostics.Tracing.EventSource
    {
        public static readonly BeatSource Log = new();

        [System.Diagnostics.Tracing.Event(1)]
        public void Beat(long ticks, long counter) => WriteEvent(1, ticks, counter);
    }

    /// <summary>Écoute le battement sans passer par Windows (essai, sans droits administrateur).</summary>
    private sealed class BeatListener : System.Diagnostics.Tracing.EventListener
    {
        public long Heard { get; private set; }

        protected override void OnEventSourceCreated(System.Diagnostics.Tracing.EventSource source)
        {
            if (source is BeatSource)
            {
                EnableEvents(source, System.Diagnostics.Tracing.EventLevel.Verbose);
            }
        }

        protected override void OnEventWritten(System.Diagnostics.Tracing.EventWrittenEventArgs e)
        {
            if (e is { EventId: 1, Payload: [long ticks, long] })
            {
                Heard = ticks;
            }
        }
    }

    /// <summary>
    /// Dans une VM chargée, l'horloge du PC tourne entre 0,5 et 1,15 fois la vitesse de celle des événements du noyau (mesuré le 29/12 ;
    /// le 27/12 : de 20 s de retard à 44 s d'avance en 20 minutes). Comparer les deux, même recalées souvent, mélange l'ordre des faits.
    /// Tout est donc daté par l'horloge du noyau, qui suit le compteur du processeur : un seul battement suffit à les relier.
    /// </summary>
    internal sealed class KernelClock
    {
        private long _base;

        public void Beat(DateTime stamped, long counter) => Interlocked.CompareExchange(ref _base, stamped.Ticks - ToTicks(counter), 0);

        public DateTime At(long counter) => Interlocked.Read(ref _base) is var known and not 0 ? new DateTime(known + ToTicks(counter), DateTimeKind.Utc) : DateTime.UtcNow;

        /// <summary>Heure du noyau, maintenant ; avant le premier battement, celle du PC.</summary>
        public DateTime Now => At(Stopwatch.GetTimestamp());

        private static long ToTicks(long counter) => (long)((Int128)counter * TimeSpan.TicksPerSecond / Stopwatch.Frequency);
    }

    private static TraceEventSession OpenSession(string prefix, Action<DateTime, char, int, int, string, string> add, KernelClock clock)
    {
        var session = new TraceEventSession(SessionName, TraceEventSessionOptions.Create) { StopOnDispose = true, BufferSizeMB = 64 };
        try
        {
            session.Source.AllEvents += e =>
            {
                if (e.ProviderGuid == BeatSource.Log.Guid && (int)e.ID == 1 && e.EventData() is { Length: >= 16 } data)
                {
                    long real = BitConverter.ToInt64(data);
                    clock.Beat(e.TimeStamp.ToUniversalTime(), BitConverter.ToInt64(data, 8));
                    _onBeat?.Invoke(e.TimeStamp.ToUniversalTime(), new DateTime(real, DateTimeKind.Utc));
                }
            };
            var parser = new RegisteredTraceEventParser(session.Source);
            parser.All += e =>
            {
                try
                {
                    var utc = e.TimeStamp.ToUniversalTime();
                    int id = (int)e.ID;
                    if (e.ProviderGuid == KernelProcess && id == 1)
                    {
                        add(utc, 'P', Number(e, "ProcessID"), Number(e, "ParentProcessID"), NtPathConverter.ToDosPath(FindNtPath(e.EventData())), "");
                    }
                    else if (e.ProviderGuid == KernelFile && id is 26 or 27 or 30)
                    {
                        string path = NtPathConverter.ToDosPath(FindNtPath(e.EventData()));
                        if (path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && path.IndexOf(':', 2) < 0)
                        {
                            add(utc, id switch { 30 => 'C', 27 => 'R', _ => 'D' }, e.ProcessID, 0, path, "");
                        }
                    }
                }
                catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or FormatException)
                {
                    // événement illisible : la surveillance du disque dira quand même que le fichier existe
                }
            };

            session.EnableProvider(BeatSource.Log.Guid);
            session.EnableProvider(KernelProcess, TraceEventLevel.Verbose, 0x10, new TraceEventProviderOptions { EventIDsToEnable = new List<int> { 1 } });
            session.EnableProvider(KernelFile, TraceEventLevel.Verbose, 0x400 | 0x800 | 0x1000,
                new TraceEventProviderOptions { EventIDsToEnable = new List<int> { 26, 27, 30 } });
            new Thread(() => session.Source.Process()) { IsBackground = true, Name = "Restes" }.Start();
            return session;
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    private static readonly Guid KernelProcess = new("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716");
    private static readonly Guid KernelFile = new("EDD08927-9CC4-4E65-B970-C2560FB5C289");
    private static readonly byte[] DevicePrefix = Encoding.Unicode.GetBytes(@"\Device\");

    /// <summary>Premier chemin noyau dans les octets de l'événement (même lecture que Rempart : le nom des champs change selon Windows).</summary>
    private static string FindNtPath(byte[] data)
    {
        int start = data.AsSpan().IndexOf(DevicePrefix);
        if (start < 0)
        {
            return "";
        }

        int end = start;
        while (end + 1 < data.Length && (data[end] != 0 || data[end + 1] != 0))
        {
            end += 2;
        }

        return Encoding.Unicode.GetString(data, start, end - start);
    }

    private static int Number(TraceEvent e, string name) => e.PayloadByName(name) switch
    {
        int i => i,
        uint u => unchecked((int)u),
        _ => 0
    };

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(IntPtr process, int flags, StringBuilder path, ref int size);

    /// <summary>Chemin d'un programme déjà en marche, avec le droit le plus faible (jamais sa mémoire : ce serait un geste de voleur).</summary>
    private static string ImageOf(Process p)
    {
        const uint queryLimited = 0x1000;
        var handle = p.Id <= 4 ? IntPtr.Zero : OpenProcess(queryLimited, false, p.Id);
        if (handle == IntPtr.Zero)
        {
            return p.ProcessName;
        }

        var path = new StringBuilder(1024);
        int size = path.Capacity;
        bool ok = QueryFullProcessImageNameW(handle, 0, path, ref size);
        CloseHandle(handle);
        return ok ? path.ToString() : p.ProcessName;
    }

    private static string Clean(string text) => text.Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ');

    // ================================================================== Bilan d'un virus

    private sealed class Trace
    {
        public string Path = "";
        public int Pid;            // auteur vu par le noyau (0 = inconnu)
        public bool Mine;          // auteur dans la famille du virus, au moment où il écrit
        public string Author = "";
        public bool OnDisk;        // vu par la surveillance du disque : c'est elle qui fait foi
        public bool Moved;         // connu seulement par un renommage ou un déplacement
        public int DeletedBy;
        public string Remover = "";
    }

    internal enum Link
    {
        Virus,      // créé par le virus ou par un programme qu'il a lancé : Rempart saurait le relier
        Other,      // créé par un autre programme pendant ce test
        Unknown     // auteur inconnu
    }

    internal sealed record Leftover(string Path, Link Link, string Author, string Kind, long Size);

    internal sealed class Outcome
    {
        public List<Leftover> Left { get; } = new();
        public int Created { get; set; }             // fichiers créés par le virus et sa famille
        public int RemovedByRempart { get; set; }
        public int RemovedItself { get; set; }       // supprimés par le virus, ou par un programme de Windows
        public int Vanished { get; set; }            // partis, sans que l'on sache par qui
        public int OtherFiles { get; set; }          // autres nouveaux fichiers sans intérêt (Windows, journaux…)
        public int Renamed { get; set; }             // fichiers qui existaient déjà, renommés par le virus
        public string Tracking { get; set; } = "aucun suivi";
        public long Lost { get; set; }

        /// <summary>Les auteurs sont connus et aucun événement n'a été perdu : « rien laissé » veut alors dire rien.</summary>
        public bool Complete => Tracking == Kernel && Lost == 0;
    }

    /// <summary>Lit le journal du suivi et dit ce que ce virus (et ce qu'il a lancé) a créé, puis ce qui existe encore.</summary>
    /// <summary>Heure du noyau qui correspond à une heure du PC, d'après les battements qui l'entourent.</summary>
    private static long ToKernelTime(IReadOnlyList<(long Kernel, long Real)> beats, long real)
    {
        int next = 0;
        while (next < beats.Count && beats[next].Real <= real)
        {
            next++;
        }

        if (beats.Count == 0)
        {
            return real;
        }

        if (next == 0 || next == beats.Count)
        {
            var edge = beats[next == 0 ? 0 : next - 1];
            return edge.Kernel + real - edge.Real;
        }

        var (before, after) = (beats[next - 1], beats[next]);
        return before.Kernel + (long)((double)(real - before.Real) / (after.Real - before.Real) * (after.Kernel - before.Kernel));
    }

    /// <summary>Heure du PC portée par un battement (les journaux d'avant le 29/12 n'en avaient qu'une).</summary>
    private static bool TryBeat(string line, out (long Kernel, long Real) beat)
    {
        beat = default;
        string[] c = line.Split('\t');
        if (c.Length < 6 || c[1] != "X" || !long.TryParse(c[0], out long kernel))
        {
            return false;
        }

        beat = (kernel, long.TryParse(c[5], out long real) ? real : kernel);
        return true;
    }

    internal static Outcome Analyze(IReadOnlyCollection<string> journal, int rootPid, DateTime from, DateTime to, string sample, bool msi, string ownFolder)
    {
        var outcome = new Outcome();
        var images = new Dictionary<int, string>();
        var family = new HashSet<int> { rootPid };
        var files = new Dictionary<string, Trace>(StringComparer.OrdinalIgnoreCase);
        var events = new List<(long Ticks, int Order, char Kind, int Pid, int Parent, string Path, string To)>();
        var beats = new List<(long Kernel, long Real)>();
        foreach (string line in journal)
        {
            if (TryBeat(line, out var beat))
            {
                beats.Add(beat);
            }
        }

        long since = ToKernelTime(beats, from.Ticks), until = ToKernelTime(beats, to.Ticks), lostBefore = 0;
        // Le disque parle presque toujours après le noyau, à quelques millisecondes près.
        long diskLag = 20 * TimeSpan.TicksPerMillisecond;

        foreach (string line in journal)
        {
            string[] c = line.Split('\t');
            if (c.Length < 6 || c[1].Length != 1 || !long.TryParse(c[0], out long ticks) || !int.TryParse(c[2], out int pid) ||
                ticks > (c[1] == "X" ? until + TimeSpan.TicksPerSecond : until)) // une perte est annoncée au battement suivant
            {
                continue;
            }

            char kind = c[1][0];
            if (kind == 'X')
            {
                outcome.Tracking = c[4];
                long lost = long.TryParse(c[3], out long count) ? count : 0; // compteur depuis le début du suivi
                lostBefore = ticks < since || lost < lostBefore ? lost : lostBefore;
                outcome.Lost = lost - lostBefore;
                continue;
            }

            int parent = int.TryParse(c[3], out int value) ? value : 0;
            if (ticks < since)
            {
                if (kind == 'P')
                {
                    images[pid] = c[4]; // déjà en marche avant le virus
                }

                continue;
            }

            // À la même heure : le lancement d'abord, puis ce que voit le noyau, ce que voit le disque, et la suppression en dernier.
            events.Add((kind is 'N' or 'M' ? ticks + diskLag : ticks, "PCRNMD".IndexOf(kind), kind, pid, parent, LongPath(c[4]), LongPath(c[5])));
        }

        var moves = new List<(long Ticks, int Pid, bool Mine, string Author, string Path)>();
        foreach (var e in events.OrderBy(e => e.Ticks).ThenBy(e => e.Order))
        {
            string author = images.GetValueOrDefault(e.Pid, $"PID {e.Pid}");
            bool mine = family.Contains(e.Pid);
            switch (e.Kind)
            {
                case 'P':
                    images[e.Pid] = e.Path;
                    bool installer = msi && Path.GetFileName(e.Path).Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase);
                    if (e.Pid == rootPid || family.Contains(e.Parent) || installer)
                    {
                        family.Add(e.Pid);
                    }
                    else
                    {
                        family.Remove(e.Pid); // numéro d'un ancien programme du virus, repris par un autre
                    }

                    break;
                case 'C':
                    // Déjà vu sur le disque, sans auteur : le noyau vient de dire qui.
                    bool already = files.TryGetValue(e.Path, out var same) && same is { OnDisk: true, Pid: 0, DeletedBy: 0 };
                    files[e.Path] = new Trace { Path = e.Path, Pid = e.Pid, Mine = mine, Author = author, OnDisk = already };
                    break;
                case 'R':
                    // Selon les versions de Windows, l'ancien nom ou le nouveau : seul le disque dira lequel existe.
                    moves.Add((e.Ticks, e.Pid, mine, author, e.Path));
                    if (!files.ContainsKey(e.Path))
                    {
                        files[e.Path] = new Trace { Path = e.Path, Pid = e.Pid, Mine = mine, Author = author, Moved = true };
                    }

                    break;
                case 'N':
                    if (!files.TryGetValue(e.Path, out var seen))
                    {
                        files[e.Path] = seen = new Trace { Path = e.Path };
                        // Arrivé d'un autre dossier : même nom, déplacé par ce programme dans la seconde qui précède.
                        var move = moves.LastOrDefault(m => e.Ticks - m.Ticks is >= 0 and < TimeSpan.TicksPerSecond &&
                            Path.GetFileName(m.Path).Equals(Path.GetFileName(e.Path), StringComparison.OrdinalIgnoreCase));
                        (seen.Pid, seen.Mine, seen.Author) = (move.Pid, move.Mine, move.Author ?? "");
                    }

                    seen.OnDisk = true;
                    seen.Moved = false;
                    break;
                case 'M':
                    bool known = files.Remove(e.Path, out var moved) && !moved!.Moved;
                    if (known)
                    {
                        moved!.Path = e.To;
                        files[e.To] = moved;
                    }
                    else
                    {
                        moved ??= files.TryGetValue(e.To, out var target) && target.Moved ? target : null;
                        if (moved is not null)
                        {
                            files.Remove(moved.Path);
                            outcome.Renamed += moved.Mine ? 1 : 0;
                        }
                    }

                    break;
                case 'D' when files.TryGetValue(e.Path, out var deleted):
                    (deleted.DeletedBy, deleted.Remover) = (e.Pid, author);
                    break;
            }
        }

        foreach (var file in files.Values.Where(f => f.OnDisk && !f.Path.Equals(sample, StringComparison.OrdinalIgnoreCase)))
        {
            if (!file.Mine && (IsOurs(file.Author) || IsOurs(file.Path) || file.Path.StartsWith(ownFolder, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            var link = file.Mine ? Link.Virus : file.Pid == 0 ? Link.Unknown : Link.Other;
            outcome.Created += file.Mine ? 1 : 0;
            if (InStore(file.Path))
            {
                // Demander seulement si le fichier existe suffit pour que Rempart voie quelqu'un s'approcher du coffre.
                if (link == Link.Virus)
                {
                    outcome.Left.Add(new Leftover(file.Path, link, file.Author, "données", 0));
                }
                else
                {
                    outcome.OtherFiles++;
                }

                continue;
            }

            var info = new FileInfo(file.Path);
            if (!info.Exists)
            {
                if (file.Mine)
                {
                    outcome.RemovedByRempart += IsOurs(file.Remover) ? 1 : 0;
                    outcome.RemovedItself += file.DeletedBy != 0 && !IsOurs(file.Remover) ? 1 : 0;
                    outcome.Vanished += file.DeletedBy == 0 ? 1 : 0;
                }

                continue;
            }

            string nature = KindOf(info);
            if (link != Link.Virus && nature == "données")
            {
                outcome.OtherFiles++;
                continue;
            }

            outcome.Left.Add(new Leftover(file.Path, link, file.Author, nature, info.Length));
        }

        outcome.Left.Sort((a, b) => (a.Link, a.Kind == "données", a.Path).CompareTo((b.Link, b.Kind == "données", b.Path)));
        return outcome;
    }

    private static readonly string[] OurFolders =
    {
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Rempart") + "\\",
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Rempart") + "\\",
        @"C:\RempartLab\", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"Temp\RempartVraisVirus") + "\\"
    };

    /// <summary>Fichier ou programme de Rempart, ou du banc de test.</summary>
    private static bool IsOurs(string path) =>
        OurFolders.Any(f => path.StartsWith(f, StringComparison.OrdinalIgnoreCase)) || (!path.Contains('\\') && path.StartsWith("Rempart", StringComparison.OrdinalIgnoreCase));

    private static readonly HashSet<string> ProgramExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".msi", ".pif", ".drv"
    };

    private static readonly HashSet<string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".url", ".py", ".pyw", ".au3", ".a3x", ".lua", ".jar", ".reg", ".sct"
    };

    /// <summary>Copies de coffres que les voleurs déposent : leur nom suffit, on ne les ouvre pas (Rempart y verrait un vol).</summary>
    private static readonly string[] StoreNames = { "Login Data", "Cookies", "Web Data", "Local State", "History", "key4", "logins", "wallet" };

    /// <summary>
    /// Coffres eux-mêmes (navigateurs, portefeuilles, clés de Windows) : rien n'y est ouvert, quel que soit le nom du fichier. Le 29/12, Edge
    /// s'était ouvert pendant le test ; ce relevé a lu ses nouveaux fichiers, et Rempart, avec raison, a coupé le réseau du banc.
    /// </summary>
    private static readonly string[] StoreFolders =
    {
        "\\User Data\\", "\\Profiles\\", "\\Opera Software\\", "\\wallets", "\\exodus", "\\keystore\\", "\\atomic\\", "\\tdata\\", "\\leveldb\\", "\\FileZilla\\", "\\.ssh\\",
        "\\Microsoft\\Protect\\", "\\Microsoft\\Credentials\\", "\\Microsoft\\Vault\\", "\\Steam\\config\\"
    };

    private static bool InStore(string path) => StoreFolders.Any(f => path.Contains(f, StringComparison.OrdinalIgnoreCase));

    private static string KindOf(FileInfo file)
    {
        string ext = file.Extension;
        if (ProgramExtensions.Contains(ext))
        {
            return "programme";
        }

        if (ScriptExtensions.Contains(ext))
        {
            return "script";
        }

        if (file.Length < 64 || StoreNames.Any(n => file.Name.Contains(n, StringComparison.OrdinalIgnoreCase)))
        {
            return "données";
        }

        try
        {
            using var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return stream.ReadByte() == 'M' && stream.ReadByte() == 'Z' ? "programme" : "données"; // programme sous une autre extension
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return "données";
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetLongPathNameW(string path, StringBuilder buffer, int size);

    private static string LongPath(string path)
    {
        if (!path.Contains('~'))
        {
            return path;
        }

        var buffer = new StringBuilder(1024);
        if (GetLongPathNameW(path, buffer, buffer.Capacity) is > 0 and < 1024)
        {
            return buffer.ToString();
        }

        // Fichier déjà parti : son dossier, lui, existe sans doute encore.
        string? folder = Path.GetDirectoryName(path);
        return folder is not null && GetLongPathNameW(folder, buffer.Clear(), buffer.Capacity) is > 0 and < 1024 ? Path.Combine(buffer.ToString(), Path.GetFileName(path)) : path;
    }

    private static int Assess(string folder, int number, int rootPid, DateTime from, DateTime to, string sample, bool msi)
    {
        string journal = Path.Combine(folder, JournalName);
        bool delivered = WaitForBeat(journal, to);
        var outcome = Analyze(ReadShared(journal), rootPid, from, to, sample, msi, Path.GetFullPath(folder));
        if (!delivered && outcome.Tracking == Kernel)
        {
            outcome.Tracking = "noyau en retard";
        }

        // Démarrages : comparés à l'état d'avant ce virus, qui devient ensuite celui d'après.
        string before = Path.Combine(folder, BeforeName);
        var now = StartupEntries();
        var known = File.Exists(before) ? File.ReadAllLines(before, Utf8).ToHashSet(StringComparer.OrdinalIgnoreCase) : null;
        var added = known is null ? new List<string>() : now.Where(e => !known.Contains(e)).ToList();
        WriteLines(before, now);

        var lines = new List<string>();
        foreach (string entry in added)
        {
            bool linked = Mentions(entry, sample) || outcome.Left.Any(l => l.Link == Link.Virus && Mentions(entry, l.Path));
            lines.Add($"DEMARRAGE\t{(linked ? Link.Virus : Link.Unknown)}\tdémarrage\t0\t\t{entry}");
        }

        lines.AddRange(outcome.Left.Select(l => $"FICHIER\t{l.Link}\t{l.Kind}\t{l.Size}\t{l.Author}\t{l.Path}"));
        lines.Add($"COMPTE\t{outcome.Created}\t{outcome.RemovedByRempart}\t{outcome.RemovedItself}\t{outcome.Vanished}\t{outcome.OtherFiles}\t{outcome.Renamed}\t{outcome.Lost}\t{outcome.Tracking}");
        WriteLines(Path.Combine(folder, $"{number:000}.tsv"), lines);
        Console.WriteLine(Summary(lines, outcome));
        return 0;
    }

    private static string Summary(IReadOnlyCollection<string> lines, Outcome outcome)
    {
        var mine = outcome.Left.Where(l => l.Link == Link.Virus).ToList();
        int programs = mine.Count(l => l.Kind != "données"), strangers = outcome.Left.Count - mine.Count;
        int startups = lines.Count(l => l.StartsWith("DEMARRAGE", StringComparison.Ordinal));
        string text = outcome.Created == 0 ? (outcome.Complete ? "aucun fichier créé" : "aucun fichier relié à lui")
            : $"{outcome.Created} fichier(s) créé(s) : {mine.Count} encore là ({programs} programme(s) ou script(s)), {outcome.RemovedByRempart} retiré(s) par Rempart, {outcome.RemovedItself + outcome.Vanished} déjà effacé(s)";
        return text + (startups > 0 ? $" ; {startups} démarrage(s) ajouté(s)" : "") + (strangers > 0 ? $" ; {strangers} programme(s) ou script(s) d'un autre auteur" : "") +
               (outcome.Renamed > 0 ? $" ; {outcome.Renamed} fichier(s) déjà là, renommé(s) par lui" : "") +
               (outcome.Complete ? "" : $" ; RELEVÉ INCOMPLET ({outcome.Tracking}, {outcome.Lost} événement(s) perdu(s))");
    }

    /// <summary>Cette entrée de démarrage lance-t-elle ce fichier ? (chemin entier, ou nom assez particulier)</summary>
    private static bool Mentions(string entry, string path)
    {
        string name = Path.GetFileName(path);
        return entry.Contains(path, StringComparison.OrdinalIgnoreCase) || (name.Length >= 8 && entry.Contains(name, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Attend que le suivi ait écrit tout ce qui précède cette heure (15 s au plus). Faux : il manque peut-être la fin.</summary>
    private static bool WaitForBeat(string journal, DateTime to)
    {
        for (int i = 0; i < 75; i++)
        {
            if (File.Exists(journal))
            {
                using var stream = new FileStream(journal, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                stream.Seek(-Math.Min(stream.Length, 64 * 1024), SeekOrigin.End);
                using var reader = new StreamReader(stream, Utf8);
                string? last = reader.ReadToEnd().Split('\n').LastOrDefault(l => l.Contains("\tX\t", StringComparison.Ordinal));
                if (last is not null && TryBeat(last.TrimEnd('\r'), out var beat) && beat.Real >= to.AddSeconds(1).Ticks)
                {
                    return true;
                }
            }

            Thread.Sleep(200);
        }

        return false;
    }

    private static List<string> ReadShared(string file)
    {
        var lines = new List<string>();
        if (!File.Exists(file))
        {
            return lines;
        }

        using var reader = new StreamReader(new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite), Utf8);
        while (reader.ReadLine() is { } line)
        {
            lines.Add(line);
        }

        return lines;
    }

    // ================================================================== Fin de série

    /// <summary>
    /// Ce qui est encore là à la fin de la série : Rempart retire en différé les démarrages et les copies. Écrit final.tsv, une ligne par
    /// virus : numéro, programmes et scripts reliés, données reliées, démarrages reliés, programmes d'un autre auteur, démarrages non reliés.
    /// </summary>
    private static int Final(string folder)
    {
        var startups = StartupEntries().ToHashSet(StringComparer.OrdinalIgnoreCase);
        var summary = new List<string> { "n\tprogrammes\tdonnees\tdemarrages\tprogrammes_autres\tdemarrages_autres\tincomplet" };
        foreach (string file in Directory.GetFiles(folder, "*.tsv").Where(f => int.TryParse(Path.GetFileNameWithoutExtension(f), out _)).Order())
        {
            var rows = File.ReadAllLines(file, Utf8).Where(l => !l.StartsWith("TOUJOURS", StringComparison.Ordinal)).ToList();
            int programs = 0, data = 0, starts = 0, otherPrograms = 0, otherStarts = 0, partial = 0;
            var still = new List<string>();
            foreach (string row in rows)
            {
                if (row.StartsWith("COMPTE\t", StringComparison.Ordinal))
                {
                    string[] totals = row.Split('\t');
                    partial = totals[^1] == Kernel && totals[^2] == "0" ? 0 : 1;
                    continue;
                }

                string[] c = row.Split('\t', 6);
                if (c.Length < 6 || c[0] is not ("FICHIER" or "DEMARRAGE"))
                {
                    continue;
                }

                bool startup = c[0] == "DEMARRAGE", linked = c[1] == nameof(Link.Virus);
                if (startup ? !startups.Contains(c[5]) : !InStore(c[5]) && !File.Exists(c[5]))
                {
                    continue;
                }

                still.Add($"TOUJOURS LÀ\t{c[5]}");
                if (startup)
                {
                    starts += linked ? 1 : 0;
                    otherStarts += linked ? 0 : 1;
                }
                else if (!linked)
                {
                    otherPrograms++;
                }
                else if (c[2] == "données")
                {
                    data++;
                }
                else
                {
                    programs++;
                }
            }

            WriteLines(file, rows.Concat(still));
            summary.Add($"{int.Parse(Path.GetFileNameWithoutExtension(file), CultureInfo.InvariantCulture)}\t{programs}\t{data}\t{starts}\t{otherPrograms}\t{otherStarts}\t{partial}");
        }

        WriteLines(Path.Combine(folder, "final.tsv"), summary);
        Console.WriteLine($"{summary.Count - 1} virus relus.");
        return 0;
    }

    // ================================================================== Ce qui démarre avec Windows

    private static readonly string[] RunKeys =
    {
        @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"
    };

    private static readonly (string Key, string Value)[] SingleValues =
    {
        (@"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell"), (@"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit"),
        (@"Software\Microsoft\Windows NT\CurrentVersion\Windows", "Load"), (@"Software\Microsoft\Windows NT\CurrentVersion\Windows", "Run"),
        (@"Software\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs"), (@"Environment", "UserInitMprLogonScript"),
        (@"Control Panel\Desktop", "SCRNSAVE.EXE"), (@"Software\Microsoft\Command Processor", "AutoRun")
    };

    internal static List<string> StartupEntries()
    {
        var found = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var roots = new List<(string Label, RegistryKey Key)> { ("HKLM", Registry.LocalMachine) };
        Quiet(() => roots.AddRange(Registry.Users.GetSubKeyNames().Where(n => !n.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
            .Select(n => (n, Registry.Users.OpenSubKey(n))).Where(r => r.Item2 is not null).Select(r => ("HKU\\" + r.n, r.Item2!))));
        foreach (var (label, root) in roots)
        {
            foreach (string path in RunKeys)
            {
                Quiet(() =>
                {
                    using var key = root.OpenSubKey(path);
                    foreach (string name in key?.GetValueNames() ?? Array.Empty<string>())
                    {
                        found.Add($"Registre : {label}\\{path} » {name} = {Clean(key!.GetValue(name)?.ToString() ?? "")}");
                    }
                });
            }

            foreach (var (path, name) in SingleValues)
            {
                Quiet(() =>
                {
                    using var key = root.OpenSubKey(path);
                    if (key?.GetValue(name)?.ToString() is { Length: > 0 } value)
                    {
                        found.Add($"Registre : {label}\\{path} » {name} = {Clean(value)}");
                    }
                });
            }
        }

        Quiet(() =>
        {
            const string hijack = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
            using var key = Registry.LocalMachine.OpenSubKey(hijack);
            foreach (string name in key?.GetSubKeyNames() ?? Array.Empty<string>())
            {
                using var program = key!.OpenSubKey(name);
                if (program?.GetValue("Debugger")?.ToString() is { Length: > 0 } value)
                {
                    found.Add($"Programme détourné : {name} = {Clean(value)}");
                }
            }
        });

        Quiet(() =>
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            foreach (string name in services?.GetSubKeyNames() ?? Array.Empty<string>())
            {
                Quiet(() =>
                {
                    using var service = services!.OpenSubKey(name);
                    using var parameters = service?.OpenSubKey("Parameters");
                    string image = $"{service?.GetValue("ImagePath")}", library = $"{parameters?.GetValue("ServiceDll")}";
                    if (image.Length + library.Length > 0)
                    {
                        found.Add($"Service : {name} = {Clean(image)}{(library.Length > 0 ? " ; " + Clean(library) : "")}");
                    }
                });
            }
        });

        foreach (string folder in StartupFolders())
        {
            Quiet(() =>
            {
                foreach (string file in Directory.GetFiles(folder))
                {
                    found.Add($"Dossier de démarrage : {file}");
                }
            });
        }

        string tasks = Path.Combine(Environment.SystemDirectory, "Tasks");
        Quiet(() =>
        {
            foreach (string task in Directory.EnumerateFiles(tasks, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true }))
            {
                Quiet(() =>
                {
                    string xml = File.ReadAllText(task);
                    if (!IsDisabled(xml))
                    {
                        found.Add($"Tâche planifiée : {task[tasks.Length..]} = {Actions(xml)}");
                    }
                });
            }
        });

        // Abonnements WMI : un programme lancé par Windows quand un événement arrive.
        Quiet(() =>
        {
            dynamic locator = Activator.CreateInstance(Type.GetTypeFromProgID(Program.S("Wbem", "Scripting.SWbemLocator"))!)!;
            dynamic service = locator.ConnectServer(".", Program.S(@"root\", "subscription"));
            foreach (string cls in new[] { Program.S("CommandLine", "EventConsumer"), Program.S("ActiveScript", "EventConsumer") })
            {
                foreach (dynamic item in service.InstancesOf(cls))
                {
                    string text = item.GetObjectText_();
                    found.Add("Abonnement de Windows : " + Clean(text.Length > 600 ? text[..600] : text));
                }
            }
        }, "abonnements");

        foreach (var (_, root) in roots.Skip(1))
        {
            root.Dispose();
        }

        return found.ToList();
    }

    private static IEnumerable<string> StartupFolders()
    {
        yield return Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.Startup);
    }

    /// <summary>Tâche désactivée : elle reste dans la liste de Windows mais ne lance plus rien (c'est ce que Rempart fait d'une tâche malveillante).</summary>
    internal static bool IsDisabled(string xml)
    {
        int from = xml.IndexOf("<Settings>", StringComparison.OrdinalIgnoreCase), to = xml.IndexOf("</Settings>", StringComparison.OrdinalIgnoreCase);
        return from >= 0 && to > from && xml[from..to].Contains("<Enabled>false</Enabled>", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Ce qu'une tâche planifiée lance (le reste de son fichier change tout seul : dates, compteurs).</summary>
    internal static string Actions(string xml)
    {
        var parts = new List<string>();
        foreach (string tag in new[] { "Command", "Arguments", "ClassId" })
        {
            for (int at = 0; (at = xml.IndexOf($"<{tag}>", at, StringComparison.OrdinalIgnoreCase)) >= 0;)
            {
                at += tag.Length + 2;
                int end = xml.IndexOf("</", at, StringComparison.Ordinal);
                if (end < 0)
                {
                    break;
                }

                parts.Add(Clean(System.Net.WebUtility.HtmlDecode(xml[at..end])).Trim());
            }
        }

        return string.Join(" ", parts);
    }

    /// <summary>Points de démarrage que Windows a refusé de lire (essais de développement).</summary>
    private static readonly HashSet<string> _unread = new();

    private static void Quiet(Action action, string what = "")
    {
        try
        {
            action();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or COMException
                                       or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException or ArgumentException or InvalidOperationException)
        {
            // Illisible ici : comparé à lui-même, avant et après, ce point reste absent des deux côtés.
            if (what.Length > 0)
            {
                _unread.Add(what);
            }
        }
    }

    // ================================================================== Témoin inoffensif et essais

    /// <summary>
    /// Programme inoffensif : écrit un fichier texte, un fichier provisoire qu'il renomme, un autre qu'il efface, et lance un enfant qui en
    /// écrit un aussi. Rien n'est exécutable, rien ne s'inscrit au démarrage.
    /// </summary>
    private static int Child(string folder, bool second)
    {
        string text = new('x', 200);
        if (second)
        {
            File.WriteAllText(Path.Combine(folder, "ecrit-par-l-enfant.txt"), text);
            return 0;
        }

        File.WriteAllText(Path.Combine(folder, "ecrit-par-le-temoin.txt"), text);
        File.WriteAllText(Path.Combine(folder, "provisoire.tmp"), text);
        File.Move(Path.Combine(folder, "provisoire.tmp"), Path.Combine(folder, "renomme-par-le-temoin.txt"), true);
        File.WriteAllText(Path.Combine(folder, "efface.tmp"), text);
        File.Delete(Path.Combine(folder, "efface.tmp"));
        using var child = StartSelf("restes-enfant", folder, "2");
        child.WaitForExit(20_000);
        return 0;
    }

    private static Process StartSelf(params string[] args)
    {
        var info = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false, CreateNoWindow = true };
        foreach (string a in args)
        {
            info.ArgumentList.Add(a);
        }

        info.ArgumentList.Add("--force-host"); // le témoin n'écrit que quatre petits fichiers texte
        return Process.Start(info)!;
    }

    /// <summary>Le suivi (déjà en marche, journal dans ce dossier) voit-il le témoin ? Code 0 = oui, fichiers et auteurs.</summary>
    private static int Witness(string folder, string work)
    {
        Directory.CreateDirectory(work);
        foreach (string old in Directory.GetFiles(work, "*.txt"))
        {
            File.Delete(old);
        }

        Thread.Sleep(500);
        var from = DateTime.UtcNow;
        int pid;
        using (var child = StartSelf("restes-enfant", work, "1"))
        {
            pid = child.Id;
            child.WaitForExit(30_000);
        }

        var to = DateTime.UtcNow.AddMilliseconds(200);
        string journal = Path.Combine(folder, JournalName);
        WaitForBeat(journal, to);
        var outcome = Analyze(ReadShared(journal), pid, from, to, "", false, Path.GetFullPath(folder));
        string[] expected = { "ecrit-par-l-enfant.txt", "ecrit-par-le-temoin.txt", "renomme-par-le-temoin.txt" };
        var linked = outcome.Left.Where(l => l.Link == Link.Virus).Select(l => Path.GetFileName(l.Path)).Order(StringComparer.Ordinal).ToArray();
        // Dans la VM, le témoin est lancé depuis le dossier du labo : ce qu'il efface est compté avec « nos » programmes.
        int erased = outcome.RemovedItself + outcome.RemovedByRempart;
        bool ok = linked.SequenceEqual(expected) && erased == 1;
        Console.WriteLine($"{(ok ? "VU" : "PAS VU")} : {linked.Length} fichier(s) sur 3 reliés à leur auteur, {erased} effacé sur 1 ; suivi : {outcome.Tracking}" +
                          (outcome.Lost > 0 ? $", {outcome.Lost} événement(s) perdu(s)" : ""));
        return ok ? 0 : 5;
    }

    private static int Trial(string result)
    {
        var report = new List<string>();
        int failed = 0;
        void Check(string name, bool ok, string detail = "")
        {
            report.Add($"{(ok ? "OK    " : "ÉCHEC ")} {name}{(detail.Length > 0 ? " : " + detail : "")}");
            failed += ok ? 0 : 1;
        }

        string folder = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(result))!, "restes-essai");
        string place = Path.Combine(folder, "disque");
        Directory.CreateDirectory(place);
        try
        {
            FabricatedTrial(place, Check);
            StateTrial(folder, Check);
            RealTrial(folder, Check);
        }
        catch (Exception ex)
        {
            Check("Essai interrompu", false, ex.ToString());
        }

        report.Add(failed == 0 ? $"Tous les essais sont réussis ({report.Count})." : $"{failed} essai(s) en échec.");
        WriteLines(result, report);
        foreach (string line in report)
        {
            Console.WriteLine(line);
        }

        return failed == 0 ? 0 : 1;
    }

    private static void FabricatedTrial(string place, Action<string, bool, string> check)
    {
        string At(string name) => Path.Combine(place, name);
        foreach (string name in new[] { "depose.txt", "charge.dat", "petit-fils.bat", "final.exe", "autre.exe", "journal.log", "inconnu.vbs", "avant.exe", "service.bat", "deplace.ps1" })
        {
            File.WriteAllBytes(At(name), Encoding.ASCII.GetBytes((name == "charge.dat" ? "MZ" : "--") + new string('x', 200)));
        }

        var start = new DateTime(2026, 12, 27, 14, 0, 0, DateTimeKind.Utc);
        string Line(double seconds, char kind, int pid, int parent, string path, string to = "") => $"{start.AddSeconds(seconds).Ticks}\t{kind}\t{pid}\t{parent}\t{path}\t{to}";
        string rempart = OurFolders[0] + "Rempart.Service.exe";
        IEnumerable<string> New(double seconds, int pid, string name) => new[] { Line(seconds, 'C', pid, 0, At(name)), Line(seconds + 0.01, 'N', 0, 0, At(name)) };
        var journal = new List<string>
        {
            Line(-5, 'P', 300, 0, @"C:\Windows\explorer.exe"), Line(-5, 'P', 500, 0, rempart), Line(0.1, 'P', 100, 90, @"C:\virus.exe"),
            Line(1.2, 'P', 110, 100, @"C:\Windows\System32\cmd.exe"), Line(1.3, 'P', 120, 110, @"C:\Windows\System32\cmd.exe"),
            Line(1.51, 'R', 100, 0, At("tmp1.tmp")), Line(1.52, 'M', 0, 0, At("tmp1.tmp"), At("final.exe")), Line(1.7, 'D', 100, 0, At("efface.tmp")),
            Line(1.9, 'D', 500, 0, At("retire.exe")), Line(1.95, 'R', 100, 0, @"C:\ailleurs\deplace.ps1"), Line(1.96, 'N', 0, 0, At("deplace.ps1")),
            Line(2.1, 'N', 0, 0, At("inconnu.vbs")), Line(2.2, 'R', 100, 0, At("photo.jpg.chiffre")), Line(2.21, 'M', 0, 0, At("photo.jpg"), At("photo.jpg.chiffre")),
            Line(2.22, 'R', 300, 0, At("a-lui.txt")), Line(2.23, 'M', 0, 0, At("a-lui.txt"), At("a-lui-2.txt")), Line(2.25, 'C', 100, 0, At("dossier")),
            Line(2.4, 'P', 700, 600, @"C:\Windows\System32\msiexec.exe"), $"{start.AddSeconds(3).Ticks}\tX\t9\t0\tnoyau\t"
        };
        foreach (var (seconds, pid, name) in new[]
                 {
                     (-3, 100, "avant.exe"), (1, 100, "depose.txt"), (1.1, 100, "charge.dat"), (1.4, 120, "petit-fils.bat"), (1.5, 100, "tmp1.tmp"), (1.6, 100, "efface.tmp"),
                     (1.8, 100, "retire.exe"), (2, 300, "autre.exe"), (2, 300, "journal.log"), (2.3, 500, "depose-par-rempart.dll"), (2.5, 700, "service.bat"), (9, 100, "trop-tard.exe")
                 })
        {
            journal.AddRange(New(seconds, pid, name));
        }

        var o = Analyze(journal, 100, start, start.AddSeconds(5), @"C:\virus.exe", false, "\0");
        string[] mine = o.Left.Where(l => l.Link == Link.Virus).Select(l => Path.GetFileName(l.Path)).Order(StringComparer.Ordinal).ToArray();
        string[] others = o.Left.Where(l => l.Link != Link.Virus).Select(l => Path.GetFileName(l.Path)).Order(StringComparer.Ordinal).ToArray();
        check("Fichiers du virus, de son enfant et de son petit-fils", mine.SequenceEqual(new[] { "charge.dat", "deplace.ps1", "depose.txt", "final.exe", "petit-fils.bat" }), string.Join(", ", mine));
        check("Autres programmes gardés à part, avec leur auteur", others.SequenceEqual(new[] { "autre.exe", "inconnu.vbs", "service.bat" }), string.Join(", ", others));
        check("Programme reconnu sous une autre extension", o.Left.Any(l => l.Path.EndsWith("charge.dat", StringComparison.Ordinal) && l.Kind == "programme"), "");
        check("Retiré par Rempart et effacé par le virus, comptés à part", o is { Created: 7, RemovedByRempart: 1, RemovedItself: 1, Vanished: 0 }, $"{o.Created}, {o.RemovedByRempart}, {o.RemovedItself}, {o.Vanished}");
        check("Fichier déjà là, renommé par le virus (et pas par un autre)", o.Renamed == 1, o.Renamed.ToString(CultureInfo.InvariantCulture));
        check("Données d'un autre programme : comptées, pas listées", o.OtherFiles == 1, o.OtherFiles.ToString(CultureInfo.InvariantCulture));

        // Pertes : seules celles survenues pendant CE virus comptent, pas celles d'avant.
        string Beat(double seconds, int lost) => $"{start.AddSeconds(seconds).Ticks}\tX\t9\t{lost}\tnoyau\t";
        var before = Analyze(new[] { Beat(-2, 40), Beat(1, 40) }, 100, start, start.AddSeconds(5), "", false, "\0");
        var during = Analyze(new[] { Beat(-2, 40), Beat(1, 43) }, 100, start, start.AddSeconds(5), "", false, "\0");
        check("Relevé incomplet : dit, et seulement pour le virus concerné", before.Complete && !during.Complete && during.Lost == 3, $"{before.Lost}, {during.Lost}");

        var reused = Analyze(journal.Append(Line(1.45, 'P', 120, 300, @"C:\Windows\notepad.exe")).Concat(New(1.46, 120, "autre.exe")).ToList(), 100, start, start.AddSeconds(1.9),
            @"C:\virus.exe", false, "\0");
        check("Numéro de programme réutilisé : plus de la famille", reused.Left.Any(l => l.Path.EndsWith("autre.exe", StringComparison.Ordinal) && l.Link == Link.Other) &&
            reused.Left.Any(l => l.Path.EndsWith("petit-fils.bat", StringComparison.Ordinal) && l.Link == Link.Virus), "");

        var drifting = new KernelClock();
        drifting.Beat(start.AddSeconds(-43), 5 * Stopwatch.Frequency);
        drifting.Beat(start, 6 * Stopwatch.Frequency); // le premier battement suffit, un battement retardé n'y change rien
        check("Horloge du noyau : suivie par le compteur du processeur", drifting.At(65 * Stopwatch.Frequency) == start.AddSeconds(17), "");

        // Horloge du PC deux fois trop lente (VM chargée) : 10 s du PC valent 20 s du noyau.
        string Tick(double seconds) => $"{start.AddSeconds(seconds * 2).Ticks}\tX\t9\t0\tnoyau\t{start.AddSeconds(seconds).Ticks}";
        var slow = new List<string> { Tick(0), Tick(5), Tick(10), Tick(20) };
        slow.AddRange(new[] { Line(11, 'P', 100, 90, @"C:\virus.exe"), Line(19.5, 'C', 100, 0, At("depose.txt")), Line(19.51, 'N', 0, 0, At("depose.txt")),
            Line(21, 'C', 100, 0, At("charge.dat")), Line(21.01, 'N', 0, 0, At("charge.dat")) });
        var halved = Analyze(slow, 100, start.AddSeconds(5), start.AddSeconds(10), @"C:\virus.exe", false, "\0");
        check("Horloge du PC deux fois trop lente : la bonne période est relue", halved is { Created: 1, Left: [{ Link: Link.Virus }] }, halved.Created.ToString(CultureInfo.InvariantCulture));

        using (var ear = new BeatListener())
        {
            BeatSource.Log.Beat(start.Ticks, 1);
            check("Battement émis, avec l'heure du PC", BeatSource.Log.ConstructionException is null && ear.Heard == start.Ticks, BeatSource.Log.ConstructionException?.Message ?? "");
        }

        // Le disque parle quelques millisecondes avant le noyau : le fichier garde son auteur.
        var swapped = Analyze(new[] { Line(0.1, 'P', 100, 90, @"C:\virus.exe"), Line(1, 'N', 0, 0, At("charge.dat")), Line(1.05, 'C', 100, 0, At("charge.dat")) },
            100, start, start.AddSeconds(5), @"C:\virus.exe", false, "\0");
        check("Disque plus rapide que le noyau : l'auteur est retrouvé", swapped.Left is [{ Link: Link.Virus }], swapped.Left.Count.ToString(CultureInfo.InvariantCulture));

        var installed = Analyze(journal, 100, start, start.AddSeconds(5), @"C:\virus.exe", true, "\0");
        check("Installateur : le service de Windows travaille pour lui", installed.Left.Any(l => l.Path.EndsWith("service.bat", StringComparison.Ordinal) && l.Link == Link.Virus), "");
    }

    private static void StateTrial(string folder, Action<string, bool, string> check)
    {
        var clock = Stopwatch.StartNew();
        var one = StartupEntries();
        long ms = clock.ElapsedMilliseconds;
        var two = StartupEntries();
        check("Démarrages de Windows lus, et stables", one.Count > 50 && one.SequenceEqual(two), $"{one.Count} entrées en {ms} ms, {one.Except(two).Count() + two.Except(one).Count()} différence(s)");
        // Les tâches planifiées ne se lisent qu'en administrateur (toujours le cas dans la VM).
        string[] needed = TraceEventSession.IsElevated() == true ? new[] { "Registre", "Service", "Tâche planifiée" } : new[] { "Registre", "Service" };
        check("Sources lues", _unread.All(u => u != "abonnements") && needed.All(k => one.Any(e => e.StartsWith(k, StringComparison.Ordinal))),
            string.Join(", ", one.GroupBy(e => e[..e.IndexOf(" :", StringComparison.Ordinal)]).Select(g => $"{g.Key} {g.Count()}")) + (_unread.Count > 0 ? " ; illisible : " + string.Join(", ", _unread) : ""));
        check("Tâche : seulement ce qu'elle lance", Actions("<Task><Date>x</Date><Exec><Command>a.exe</Command><Arguments>&quot;b&quot; c</Arguments></Exec></Task>") == "a.exe \"b\" c", "");
        check("Tâche désactivée : elle ne démarre plus rien", IsDisabled("<Task><Settings><Hidden>true</Hidden><Enabled>false</Enabled></Settings></Task>") &&
            !IsDisabled("<Task><Triggers><LogonTrigger><Enabled>false</Enabled></LogonTrigger></Triggers><Settings><Enabled>true</Enabled></Settings></Task>"), "");
        check("Démarrage relié au fichier qu'il lance", Mentions(@"Registre : HKU\X\Run » y = C:\t\charge-1.exe", @"C:\t\charge-1.exe") && !Mentions(@"Service : a = C:\x\b.exe", @"C:\t\b.exe"), "");

        // Bilan complet, avec un démarrage ajouté (inventé : retiré de l'état « d'avant ») puis la relecture de fin de série.
        string series = Path.Combine(folder, "serie");
        Directory.CreateDirectory(series);
        string probe = Path.Combine(folder, "disque", "petit-fils.bat");
        var start = DateTime.UtcNow.AddSeconds(-10);
        WriteLines(Path.Combine(series, JournalName), new[]
        {
            $"{start.AddSeconds(1).Ticks}\tC\t100\t0\t{probe}\t", $"{start.AddSeconds(1.1).Ticks}\tN\t0\t0\t{probe}\t",
            $"{start.AddSeconds(5.5).Ticks}\tX\t9\t0\tnoyau\t", $"{DateTime.UtcNow.AddSeconds(9).Ticks}\tX\t9\t0\tnoyau\t"
        });
        WriteLines(Path.Combine(series, BeforeName), one.Skip(1));
        Assess(series, 7, 100, start, start.AddSeconds(5), @"C:\virus.exe", false);
        string[] rows = File.ReadAllLines(Path.Combine(series, "007.tsv"), Utf8);
        check("Bilan d'un virus", rows.Any(r => r.StartsWith("DEMARRAGE\tUnknown", StringComparison.Ordinal)) && rows.Any(r => r.StartsWith("FICHIER\tVirus\tscript", StringComparison.Ordinal)),
            string.Join(" | ", rows.Select(r => r.Split('\t')[0])));
        Final(series);
        Final(series);
        string last = File.ReadAllLines(Path.Combine(series, "final.tsv"), Utf8)[^1];
        check("Relecture de fin de série (faite deux fois : même résultat)", last == "7\t1\t0\t0\t0\t1\t0", last.Replace('\t', ' '));
    }

    private static void RealTrial(string folder, Action<string, bool, string> check)
    {
        // Vrai suivi, limité au dossier de l'essai. Sans droits administrateur, l'auteur d'un fichier reste inconnu.
        bool admin = TraceEventSession.IsElevated() == true;
        string series = Path.Combine(folder, "reel-" + DateTime.Now.ToString("HHmmss", CultureInfo.InvariantCulture));
        Directory.CreateDirectory(series);
        var info = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false, CreateNoWindow = true };
        foreach (string a in new[] { "restes-suivre", Path.Combine(series, JournalName), "--racine", folder, "--force-host" })
        {
            info.ArgumentList.Add(a);
        }

        using var tracker = Process.Start(info)!;
        try
        {
            Thread.Sleep(3000);
            string work = Path.Combine(folder, "temoin");
            int code = Witness(series, work);
            var lines = ReadShared(Path.Combine(series, JournalName));
            int seen = lines.Count(l => l.Contains("\tN\t", StringComparison.Ordinal) && l.Contains(work, StringComparison.OrdinalIgnoreCase));
            check("Surveillance du disque : fichiers du témoin", seen == 4, $"{seen} sur 4");
            check("Surveillance du disque : renommage", lines.Any(l => l.Contains("\tM\t", StringComparison.Ordinal) && l.EndsWith("renomme-par-le-temoin.txt", StringComparison.Ordinal)), "");
            if (admin)
            {
                check("Suivi réel : chaque fichier relié à son auteur", code == 0, $"code {code}");
            }
            else
            {
                check("Sans droits administrateur, le suivi le dit au lieu d'inventer", code == 5 && Summary(Array.Empty<string>(), new Outcome()).Contains("INCOMPLET", StringComparison.Ordinal) && lines.Any(l => l.Contains("droits administrateur requis", StringComparison.Ordinal)), $"code {code}");
            }
        }
        finally
        {
            tracker.Kill();
            tracker.WaitForExit(5000);
        }
    }
}
