using System.Diagnostics;
using System.Runtime;

namespace Rempart.Core.Util;

/// <summary>
/// Rend à Windows la mémoire qui ne sert plus. Analyser un fichier de 100 Mo demande de gros blocs de travail ; .NET les garde
/// longtemps en réserve tant que le PC a de la mémoire libre (19/12 : 2,5 Go pour les sentinelles, dont 250 Mo utiles).
/// </summary>
public static class MemoryTrim
{
    private const long Megabyte = 1 << 20;
    private static readonly object Gate = new();
    private static Timer? _watch;
    private static long _useful, _lastTick;
    private static long _lowest = long.MaxValue;
    private static bool _confirmed = true;

    /// <summary>Réserve habituelle : au-delà, la mémoire est rendue à Windows.</summary>
    public const int DefaultReserveMB = 500;

    private static int _reserve = DefaultReserveMB;

    /// <summary>
    /// Réserve tolérée avant de ranger, selon la mémoire du PC. Ranger fige le programme une fraction de seconde : seules les
    /// sentinelles la baissent, jamais le service, dont dépend la protection en temps réel.
    /// </summary>
    public static int ReserveMB
    {
        get => Volatile.Read(ref _reserve);
        set => Volatile.Write(ref _reserve, Math.Clamp(value, 50, DefaultReserveMB));
    }
    private static int _busy;

    /// <summary>Après un gros chargement (bases de règles). Le programme s'arrête une fraction de seconde.</summary>
    public static void AfterLoading()
    {
        LetGo(TimeSpan.Zero, TimeSpan.Zero);
        Release();
    }

    /// <summary>Ce qui ne sert plus est d'abord lâché, sinon le rangement le prendrait pour de la mémoire utile.</summary>
    private static void LetGo(TimeSpan patterns, TimeSpan buffers)
    {
        Engine.Yara.YaraPattern.ReleaseIdle(patterns);
        ScanBuffers.ReleaseIdle(buffers);
    }

    /// <summary>
    /// Surveille la mémoire de ce programme pendant toute sa vie. <paramref name="log"/> : reçoit une phrase quand au moins 500 Mo
    /// ont été rendus.
    /// </summary>
    public static void Watch(Action<string>? log = null)
    {
        lock (Gate)
        {
            _watch ??= new Timer(_ => Check(log), null, TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(15));
        }
    }

    /// <summary>
    /// Faut-il ranger maintenant ? <paramref name="now"/> : mémoire occupée ; <paramref name="useful"/> : ce qui restait après le
    /// dernier rangement, donc vraiment utilisé. Beaucoup de trop : au plus toutes les 30 secondes ; un peu : toutes les 5 minutes.
    /// </summary>
    public static bool ShouldTrim(long now, long useful, TimeSpan sinceLast, int reserveMB = DefaultReserveMB)
    {
        long extra = now - useful, reserve = reserveMB * Megabyte;
        return extra > reserve && sinceLast >= TimeSpan.FromSeconds(30) || extra > reserve * 2 / 5 && sinceLast >= TimeSpan.FromMinutes(5);
    }

    /// <summary>
    /// Second rangement, au calme. Un rangement fait en pleine activité (des dizaines de fichiers en cours d'analyse) prend leurs blocs
    /// de travail pour de la mémoire utile : le programme resterait gros ensuite (19/12 : 600 Mo au lieu de 380). Une seule fois, trois
    /// minutes après, et seulement si la mémoire est restée nettement plus haute que d'habitude.
    /// </summary>
    public static bool ShouldConfirm(long now, long lowest, TimeSpan sinceLast, bool confirmed) =>
        !confirmed && sinceLast >= TimeSpan.FromMinutes(3) && lowest != long.MaxValue && now > lowest + Math.Max(lowest / 4, 100 * Megabyte);

    /// <summary>
    /// Plus aucune analyse en cours : la pause d'un rangement ne retarde rien, donc 60 Mo de trop suffisent, une fois par minute au plus.
    /// </summary>
    public static bool ShouldTrimQuiet(long now, long useful, TimeSpan sinceLast, TimeSpan quiet) =>
        quiet >= TimeSpan.FromSeconds(10) && sinceLast >= TimeSpan.FromMinutes(1) && now - useful > 60 * Megabyte;

    private static void Check(Action<string>? log)
    {
        if (Interlocked.Exchange(ref _busy, 1) != 0)
        {
            return;
        }

        try
        {
            LetGo(TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(10));
            long before = Occupied();
            var sinceLast = TimeSpan.FromMilliseconds(Environment.TickCount64 - Interlocked.Read(ref _lastTick));
            bool trim = ShouldTrim(before, Interlocked.Read(ref _useful), sinceLast, ReserveMB) ||
                        ShouldTrimQuiet(before, Interlocked.Read(ref _useful), sinceLast, ScanBuffers.Quiet);
            if (!trim && !ShouldConfirm(before, _lowest, sinceLast, _confirmed))
            {
                return;
            }

            var pause = Stopwatch.StartNew();
            long after = Release();
            _confirmed = !trim;
            pause.Stop();
            if (before - after >= 500 * Megabyte)
            {
                log?.Invoke($"Mémoire rendue à Windows : {before / Megabyte} → {after / Megabyte} Mo en {pause.ElapsedMilliseconds} ms");
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            // mesure impossible : rien à ranger cette fois
        }
        finally
        {
            Volatile.Write(ref _busy, 0);
        }
    }

    private static long Release()
    {
        GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        long after = Occupied();
        Interlocked.Exchange(ref _useful, after);
        _lowest = Math.Min(_lowest, after);
        Interlocked.Exchange(ref _lastTick, Environment.TickCount64);
        return after;
    }

    private static long Occupied()
    {
        using var self = Process.GetCurrentProcess();
        return self.PrivateMemorySize64;
    }
}
