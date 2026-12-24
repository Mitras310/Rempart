using System.Collections.Concurrent;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Extensions.Logging;
using Rempart.Core.Util;

namespace Rempart.Service.Etw;

/// <summary>
/// Lignes de commande vues par le noyau à la création de chaque processus, sans pilote.
/// <para>
/// Le fournisseur Microsoft-Windows-Kernel-Process (session <see cref="EtwHub"/>) ne donne pas la ligne de commande : sans
/// pilote, Rempart la lisait dans la mémoire du processus… qui a souvent déjà disparu quand l'événement arrive (reg, cmd /c,
/// wmic ne vivent que quelques millisecondes). L'analyse se faisait alors à l'aveugle et ne voyait rien.
/// </para>
/// <para>
/// Cette seconde session reçoit les événements « Process » du fournisseur noyau classique, en mode « journal système »
/// (Windows 8 et plus, sans prendre la place unique « NT Kernel Logger »). La ligne de commande y est figée par Windows à la
/// création : elle reste lisible même si le programme ne vit qu'un instant, et il ne peut plus la maquiller après coup dans sa
/// propre mémoire.
/// </para>
/// </summary>
public sealed class KernelProcessTrace : IDisposable
{
    public const string DefaultSessionName = "Rempart-KernelProcess";

    /// <summary>
    /// Un lancement vu par le noyau. <see cref="ImageName"/> : nom du fichier (le noyau le tronque à 14-15 caractères) ;
    /// <see cref="ImagePath"/> : chemin complet quand Windows le fournit (sinon vide).
    /// </summary>
    public readonly record struct Launch(int Pid, int ParentPid, string ImageName, string ImagePath, string CommandLine, DateTime AtUtc);

    /// <summary>Durée pendant laquelle un lancement reste consultable (l'analyse arrive toujours bien avant).</summary>
    private static readonly TimeSpan Retention = TimeSpan.FromMinutes(2);

    private readonly ILogger _log;
    private readonly string _sessionName;
    private readonly object _lock = new();
    private readonly object _arrived = new();
    private readonly ConcurrentDictionary<int, Launch> _launches = new();
    private TraceEventSession? _session;
    private Thread? _thread;
    private Timer? _flushTimer;
    private Timer? _pruneTimer;
    private long _count;
    private bool _disposed;

    public KernelProcessTrace(ILogger log, string sessionName = DefaultSessionName)
    {
        _log = log;
        _sessionName = sessionName;
    }

    /// <summary>Session ouverte et boucle de lecture vivante.</summary>
    public bool IsRunning => _session is not null && _thread is { IsAlive: true };

    public string? LastError { get; private set; }

    /// <summary>Lancements reçus depuis le démarrage.</summary>
    public long Count => Interlocked.Read(ref _count);

    /// <summary>Chaque lancement reçu (fil ETW : rester rapide).</summary>
    public event Action<Launch>? Launched;

    public bool Start()
    {
        lock (_lock)
        {
            if (_disposed)
            {
                return false;
            }

            if (_session is not null)
            {
                return true;
            }

            if (TraceEventSession.IsElevated() != true)
            {
                LastError = "Droits administrateur requis";
                return false;
            }

            // Session à notre nom (mode « journal système », Windows 8+). Refusée (rare : trop de sessions de ce type) : la session
            // historique « NT Kernel Logger », seulement si aucun autre programme ne s'en sert déjà.
            var session = TryOpen(_sessionName, out string? firstError);
            if (session is null && !IsActive(KernelTraceEventParser.KernelSessionName))
            {
                session = TryOpen(KernelTraceEventParser.KernelSessionName, out _);
            }

            if (session is null)
            {
                LastError = firstError;
                _log.LogWarning("Lignes de commande du noyau indisponibles ({Error}) : les programmes très brefs seront jugés sans leur commande",
                    firstError);
                return false;
            }

            try
            {
                session.Source.Kernel.ProcessStart += OnProcessStart;
                _session = session;
                ActiveSessionName = session.SessionName;

                var captured = session;
                _thread = new Thread(() =>
                {
                    try
                    {
                        captured.Source.Process();
                    }
                    catch (Exception ex)
                    {
                        LastError = ex.Message;
                        _log.LogError(ex, "Arrêt inattendu de la lecture des lancements du noyau");
                    }
                })
                {
                    IsBackground = true,
                    Name = "Rempart ETW noyau (lancements)",
                    Priority = ThreadPriority.AboveNormal
                };
                _thread.Start();

                // Livraison rapide : l'analyse d'un lancement attend parfois cette ligne de commande.
                _flushTimer = new Timer(_ =>
                {
                    try
                    {
                        _session?.Flush();
                    }
                    catch
                    {
                        // ignoré
                    }
                }, null, 100, 100);
                _pruneTimer = new Timer(_ => Prune(), null, 30_000, 30_000);

                LastError = null;
                _log.LogInformation("Lignes de commande du noyau : session {Name} démarrée (analyse des lancements sans pilote)", session.SessionName);
                return true;
            }
            catch (Exception ex)
            {
                LastError = ex.Message;
                _log.LogWarning(ex, "Lignes de commande du noyau indisponibles : les programmes très brefs seront jugés sans leur commande");
                StopLocked();
                try
                {
                    session.Dispose();
                }
                catch
                {
                    // déjà fermée
                }

                return false;
            }
        }
    }

    /// <summary>Nom de la session effectivement ouverte (la nôtre, ou « NT Kernel Logger » en secours).</summary>
    public string? ActiveSessionName { get; private set; }

    private TraceEventSession? TryOpen(string name, out string? error)
    {
        error = null;
        TraceEventSession? session = null;
        try
        {
            session = new TraceEventSession(name, TraceEventSessionOptions.Create)
            {
                StopOnDispose = true,
                BufferSizeMB = 16
            };

            // Hors de « NT Kernel Logger », TraceEvent ouvre la session en mode journal système (Windows 8+) : le fournisseur
            // noyau doit y être activé en premier et seul.
            session.EnableKernelProvider(KernelTraceEventParser.Keywords.Process);
            return session;
        }
        catch (Exception ex)
        {
            error = $"{name} : {ex.Message}";
            try
            {
                session?.Dispose();
            }
            catch
            {
                // ignoré
            }

            return null;
        }
    }

    private static bool IsActive(string name)
    {
        try
        {
            return TraceEventSession.GetActiveSessionNames().Any(n => n.Equals(name, StringComparison.OrdinalIgnoreCase));
        }
        catch
        {
            return true; // dans le doute, ne jamais prendre la place d'un autre programme
        }
    }

    /// <summary>Relance la session si un autre programme l'a arrêtée. Vrai si elle vient d'être rétablie.</summary>
    public bool EnsureAlive(out string? reason)
    {
        reason = null;
        lock (_lock)
        {
            if (_disposed || _thread is null || _thread.IsAlive)
            {
                return false;
            }

            reason = LastError ?? "session fermée par un autre programme";
            StopLocked();
            return Start();
        }
    }

    /// <summary>
    /// Lancement de ce PID vu par le noyau, s'il correspond bien à ce programme (même nom, même moment) : un PID est
    /// réutilisé par Windows, une entrée ancienne ne doit jamais prêter sa commande à un autre programme.
    /// </summary>
    public bool TryGet(int pid, string? imagePath, DateTime? startUtc, out Launch launch)
    {
        if (_launches.TryGetValue(pid, out launch) && Matches(launch, imagePath, startUtc))
        {
            return true;
        }

        launch = default;
        return false;
    }

    /// <summary>
    /// Ligne de commande de ce lancement, en attendant au plus <paramref name="timeoutMs"/> que l'événement du noyau arrive
    /// (les deux sessions ETW livrent leurs événements chacune à son rythme). Null si la session ne tourne pas.
    /// </summary>
    public string? WaitForCommandLine(int pid, string? imagePath, DateTime? startUtc, int timeoutMs)
    {
        if (TryGet(pid, imagePath, startUtc, out var found))
        {
            return found.CommandLine;
        }

        if (!IsRunning || timeoutMs <= 0)
        {
            return null;
        }

        var watch = System.Diagnostics.Stopwatch.StartNew();
        lock (_arrived)
        {
            while (true)
            {
                if (TryGet(pid, imagePath, startUtc, out found))
                {
                    return found.CommandLine;
                }

                int left = timeoutMs - (int)watch.ElapsedMilliseconds;
                if (left <= 0 || !IsRunning)
                {
                    return null;
                }

                Monitor.Wait(_arrived, Math.Min(left, 50));
            }
        }
    }

    private static bool Matches(Launch launch, string? imagePath, DateTime? startUtc)
    {
        if (startUtc is { } start && Math.Abs((launch.AtUtc - start).TotalSeconds) > 30)
        {
            return false;
        }

        if (string.IsNullOrEmpty(imagePath) || string.IsNullOrEmpty(launch.ImageName))
        {
            return true;
        }

        // Le noyau ne garde que les 14-15 premiers caractères du nom du fichier.
        string name = Path.GetFileName(imagePath);
        return name.StartsWith(launch.ImageName, StringComparison.OrdinalIgnoreCase) ||
               launch.ImageName.StartsWith(name, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Heure d'un événement sur l'horloge de Windows. Le noyau date ses événements avec une horloge à lui : quand celle de Windows est remise
    /// à l'heure (veille, machine virtuelle), les deux s'écartent, et chaque lancement paraissait manqué, donc étudié une seconde fois. Les
    /// événements arrivent en une fraction de seconde : au-delà de quelques secondes d'écart, l'heure de réception est la bonne.
    /// </summary>
    internal static DateTime EventUtc(DateTime stamped, DateTime received) => (received - stamped).Duration() > TimeSpan.FromSeconds(3) ? received : stamped;

    private void OnProcessStart(ProcessTraceData data)
    {
        try
        {
            int pid = data.ProcessID;
            if (pid <= 4)
            {
                return;
            }

            string kernelPath = "";
            try
            {
                kernelPath = data.KernelImageFileName ?? "";
            }
            catch
            {
                // champ absent de cette version de l'événement
            }

            string image = data.ImageFileName ?? "";
            if (string.IsNullOrEmpty(image))
            {
                image = kernelPath;
            }

            image = image.Length == 0 ? "" : Path.GetFileName(image.TrimEnd('\0', ' '));
            string path = kernelPath.Length == 0 ? "" : NtPathConverter.ToDosPath(kernelPath.TrimEnd('\0', ' '));
            if (path.Length < 3 || path[1] != ':' && !path.StartsWith(@"\\", StringComparison.Ordinal))
            {
                path = ""; // chemin du noyau non converti : inutilisable tel quel
            }

            var launch = new Launch(pid, data.ParentID, image, path, data.CommandLine ?? "", EventUtc(data.TimeStamp.ToUniversalTime(), DateTime.UtcNow));
            _launches[pid] = launch;
            Interlocked.Increment(ref _count);
            lock (_arrived)
            {
                Monitor.PulseAll(_arrived);
            }

            Launched?.Invoke(launch);
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Lancement du noyau illisible");
        }
    }

    private void Prune()
    {
        var limit = DateTime.UtcNow - Retention;
        foreach (var (pid, launch) in _launches)
        {
            if (launch.AtUtc < limit)
            {
                _launches.TryRemove(new KeyValuePair<int, Launch>(pid, launch));
            }
        }
    }

    private void StopLocked()
    {
        _flushTimer?.Dispose();
        _flushTimer = null;
        _pruneTimer?.Dispose();
        _pruneTimer = null;
        try
        {
            _session?.Dispose();
        }
        catch
        {
            // session déjà fermée
        }

        _session = null;
    }

    public void Dispose()
    {
        Thread? thread;
        lock (_lock)
        {
            _disposed = true;
            StopLocked();
            thread = _thread;
        }

        thread?.Join(TimeSpan.FromSeconds(3));
    }
}
