using System.Collections.Concurrent;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Extensions.Logging;

namespace Rempart.Service.Etw;

/// <summary>
/// Session ETW temps réel unique partagée par tous les boucliers (noyau : processus, fichiers, API sensibles ;
/// AMSI ; PowerShell). Chaque bouclier s'abonne aux fournisseurs dont il a besoin ; les ID d'événements sont fusionnés.
/// </summary>
public sealed class EtwHub : IDisposable
{
    public const string SessionName = "Rempart-RealTime";

    public static readonly Guid KernelProcess = new("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716");
    public static readonly Guid KernelFile = new("EDD08927-9CC4-4E65-B970-C2560FB5C289");
    public static readonly Guid KernelAudit = new("E02A841C-75A3-4FA7-AFC8-AE09CF9B7F23");
    public static readonly Guid Amsi = new("2A576B87-09A7-520E-C21A-4942F0271D67");
    public static readonly Guid PowerShell = new("A0C1853B-5C40-4B15-8766-3CF1C58F985A");
    public static readonly Guid KernelRegistry = new("70EB4F03-C1DE-4F73-A051-33D13D5413BD");
    public static readonly Guid DnsClient = new("1C95126E-7EEA-49A9-A3FE-A378B03DDB4D");

    private static readonly Dictionary<Guid, string> ProviderNames = new()
    {
        [KernelProcess] = "Processus",
        [KernelFile] = "Fichiers",
        [KernelAudit] = "API sensibles",
        [Amsi] = "AMSI",
        [PowerShell] = "PowerShell",
        [KernelRegistry] = "Registre",
        [DnsClient] = "Noms de sites"
    };

    private sealed class ProviderConfig
    {
        public ulong Keywords;
        public TraceEventLevel Level = TraceEventLevel.Verbose;
        public readonly Dictionary<string, HashSet<int>?> EventIdsByOwner = new();
        public readonly List<(string Owner, Action<TraceEvent> Handler)> Handlers = new();
        public Action<TraceEvent>[] HandlerSnapshot = Array.Empty<Action<TraceEvent>>();
        public long Count;
    }

    private readonly ILogger _log;
    private readonly object _lock = new();
    private readonly ConcurrentDictionary<Guid, ProviderConfig> _providers = new();
    private TraceEventSession? _session;
    private Thread? _thread;
    private Timer? _flushTimer;
    private long _errors;
    private bool _disposed;

    public EtwHub(ILogger log)
    {
        _log = log;
    }

    public bool IsRunning => _session is not null;

    public string? LastError { get; private set; }

    public Dictionary<string, long> Counters()
    {
        var result = new Dictionary<string, long>();
        foreach (var (guid, cfg) in _providers)
        {
            result[ProviderNames.TryGetValue(guid, out var n) ? n : guid.ToString()] = Interlocked.Read(ref cfg.Count);
        }

        result["Erreurs de traitement"] = Interlocked.Read(ref _errors);
        return result;
    }

    public bool Start()
    {
        lock (_lock)
        {
            if (_session is not null)
            {
                return true;
            }

            if (TraceEventSession.IsElevated() != true)
            {
                LastError = "Droits administrateur requis pour ETW";
                return false;
            }

            try
            {
                var session = new TraceEventSession(SessionName, TraceEventSessionOptions.Create)
                {
                    StopOnDispose = true,
                    BufferSizeMB = 64
                };

                var parser = new RegisteredTraceEventParser(session.Source);
                parser.All += Dispatch;
                _session = session;

                foreach (var (guid, _) in _providers)
                {
                    ApplyProvider(guid);
                }

                _thread = new Thread(() =>
                {
                    try
                    {
                        session.Source.Process();
                    }
                    catch (Exception ex)
                    {
                        LastError = ex.Message;
                        _log.LogError(ex, "Arrêt inattendu de la boucle ETW");
                    }
                })
                {
                    IsBackground = true,
                    Name = "Rempart ETW",
                    Priority = ThreadPriority.AboveNormal
                };
                _thread.Start();

                // Réduit la latence de livraison des événements (blocage au lancement plus rapide). Sans pilote, c'est ce délai
                // qui sépare le lancement d'un programme de sa mise en pause : 100 ms plutôt que 250.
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

                _log.LogInformation("Session ETW démarrée");
                return true;
            }
            catch (Exception ex)
            {
                LastError = ex.Message;
                _log.LogError(ex, "Impossible de démarrer la session ETW");
                _session?.Dispose();
                _session = null;
                return false;
            }
        }
    }

    /// <summary>Relance la session si un autre programme l'a arrêtée (tentative d'aveuglement). Vrai si elle vient d'être rétablie.</summary>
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
            _flushTimer?.Dispose();
            _flushTimer = null;
            try
            {
                _session?.Dispose();
            }
            catch
            {
                // session déjà fermée
            }

            _session = null;
            return Start();
        }
    }

    /// <summary>Réactive toutes les sources (un programme a pu en couper une sans arrêter la session).</summary>
    public void RefreshProviders()
    {
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            foreach (var (guid, _) in _providers)
            {
                ApplyProvider(guid);
            }
        }
    }

    /// <summary>Abonne un bouclier à un fournisseur. <paramref name="eventIds"/> null = tous les événements.</summary>
    public void Subscribe(string owner, Guid provider, ulong keywords, IEnumerable<int>? eventIds, Action<TraceEvent> handler,
        TraceEventLevel level = TraceEventLevel.Verbose)
    {
        lock (_lock)
        {
            var cfg = _providers.GetOrAdd(provider, _ => new ProviderConfig());
            cfg.Keywords |= keywords;
            cfg.Level = (TraceEventLevel)Math.Max((int)cfg.Level, (int)level);
            cfg.EventIdsByOwner[owner] = eventIds is null ? null : new HashSet<int>(eventIds);
            cfg.Handlers.RemoveAll(h => h.Owner == owner);
            cfg.Handlers.Add((owner, handler));
            cfg.HandlerSnapshot = cfg.Handlers.Select(h => h.Handler).ToArray();
            if (_session is not null)
            {
                ApplyProvider(provider);
            }
        }
    }

    public void Unsubscribe(string owner)
    {
        lock (_lock)
        {
            foreach (var (guid, cfg) in _providers)
            {
                if (cfg.Handlers.RemoveAll(h => h.Owner == owner) == 0)
                {
                    continue;
                }

                cfg.EventIdsByOwner.Remove(owner);
                cfg.HandlerSnapshot = cfg.Handlers.Select(h => h.Handler).ToArray();
                if (_session is null)
                {
                    continue;
                }

                if (cfg.Handlers.Count == 0)
                {
                    try
                    {
                        _session.DisableProvider(guid);
                    }
                    catch
                    {
                        // ignoré
                    }
                }
                else
                {
                    ApplyProvider(guid);
                }
            }
        }
    }

    private void ApplyProvider(Guid provider)
    {
        if (_session is null || !_providers.TryGetValue(provider, out var cfg) || cfg.Handlers.Count == 0)
        {
            return;
        }

        try
        {
            TraceEventProviderOptions? options = null;
            if (cfg.EventIdsByOwner.Count > 0 && cfg.EventIdsByOwner.Values.All(v => v is not null))
            {
                var ids = cfg.EventIdsByOwner.Values.SelectMany(v => v!).Distinct().ToList();
                options = new TraceEventProviderOptions { EventIDsToEnable = ids };
            }

            ulong keywords = cfg.Keywords == 0 ? ulong.MaxValue : cfg.Keywords;
            _session.EnableProvider(provider, cfg.Level, keywords, options);
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
            _log.LogWarning(ex, "Activation du fournisseur ETW {Provider} impossible", provider);
        }
    }

    private void Dispatch(TraceEvent e)
    {
        if (!_providers.TryGetValue(e.ProviderGuid, out var cfg))
        {
            return;
        }

        Interlocked.Increment(ref cfg.Count);
        LogSchemaOnce(e);
        var handlers = cfg.HandlerSnapshot;
        for (int i = 0; i < handlers.Length; i++)
        {
            try
            {
                handlers[i](e);
            }
            catch (Exception ex)
            {
                if (Interlocked.Increment(ref _errors) % 1000 == 1)
                {
                    _log.LogWarning(ex, "Erreur de traitement d'un événement ETW ({Provider}/{Id})", e.ProviderName, (int)e.ID);
                }
            }
        }
    }

    private readonly ConcurrentDictionary<(Guid, int, int), byte> _schemasLogged = new();

    /// <summary>Diagnostic : consigne une fois la structure réelle de chaque type d'événement reçu.</summary>
    private void LogSchemaOnce(TraceEvent e)
    {
        var key = (e.ProviderGuid, (int)e.ID, (int)e.Version);
        if (!_schemasLogged.TryAdd(key, 0))
        {
            return;
        }

        try
        {
            _log.LogInformation("Schéma ETW {Provider} / événement {Id} v{Version} : {Fields}",
                ProviderNames.TryGetValue(e.ProviderGuid, out var n) ? n : e.ProviderName, (int)e.ID, (int)e.Version,
                string.Join(", ", e.PayloadNames));
        }
        catch
        {
            // ignoré
        }
    }

    // ---- Lecture tolérante des champs (noms selon les versions de Windows) ----

    public static int GetInt(TraceEvent e, string name, int fallbackIndex = -1)
    {
        object? value = SafePayload(e, name, fallbackIndex);
        return value switch
        {
            int i => i,
            uint u => unchecked((int)u),
            long l => (int)l,
            ulong ul => (int)ul,
            ushort us => us,
            short s => s,
            byte b => b,
            string str when int.TryParse(str, out int parsed) => parsed,
            _ => -1
        };
    }

    public static long GetLong(TraceEvent e, string name, int fallbackIndex = -1)
    {
        object? value = SafePayload(e, name, fallbackIndex);
        return value switch
        {
            int i => i,
            uint u => u,
            long l => l,
            ulong ul => unchecked((long)ul),
            _ => -1
        };
    }

    /// <summary>Date d'un événement, en temps universel (null : absente ou illisible).</summary>
    public static DateTime? GetTime(TraceEvent e, string name) => SafePayload(e, name, -1) switch
    {
        DateTime d when d.Year > 2000 => d.ToUniversalTime(),
        long l when l > 0 => DateTime.FromFileTimeUtc(l),
        _ => null
    };

    public static string? GetString(TraceEvent e, string name, int fallbackIndex = -1) => SafePayload(e, name, fallbackIndex) as string;

    public static byte[]? GetBytes(TraceEvent e, string name)
    {
        object? value = SafePayload(e, name, -1);
        return value as byte[];
    }

    /// <summary>
    /// Premier champ texte ressemblant à un chemin (\Device\..., C:\...). Repli robuste quand le nom du champ
    /// diffère selon la version du manifeste (ex. Kernel-Process v3/v4 : ImageName est le 11e champ).
    /// </summary>
    public static string? GetPath(TraceEvent e, params string[] names)
    {
        foreach (string name in names)
        {
            if (SafePayload(e, name, -1) is string s && s.Length > 0)
            {
                return s;
            }
        }

        try
        {
            for (int i = 0; i < e.PayloadNames.Length; i++)
            {
                if (e.PayloadValue(i) is string s && s.Length > 3 &&
                    (s.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase) || s.StartsWith(@"\??\", StringComparison.Ordinal) ||
                     (s.Length > 2 && s[1] == ':' && s[2] == '\\')))
                {
                    return s;
                }
            }
        }
        catch
        {
            // ignoré
        }

        return null;
    }

    /// <summary>
    /// Chemin de l'image d'un lancement (Kernel-Process, événement 1), lu directement dans les octets de l'événement.
    /// Le décodeur ETW s'arrête au champ MandatoryLabel (un SID, de longueur variable) : ImageName, qui le suit, n'apparaît
    /// pas dans les champs décodés (schéma v3 de Windows 10/11). Sans ce repli, le chemin d'un programme déjà terminé à
    /// l'arrivée de l'événement (cmd /c, reg…) restait inconnu, et ce lancement n'était jamais analysé.
    /// </summary>
    public static string? GetLaunchImagePath(TraceEvent e)
    {
        string? decoded = GetPath(e, "ImageName");
        if (!string.IsNullOrEmpty(decoded))
        {
            return decoded;
        }

        try
        {
            return FindNtPath(e.EventData());
        }
        catch
        {
            return null;
        }
    }

    private static readonly byte[] DevicePrefix = System.Text.Encoding.Unicode.GetBytes(@"\Device\");

    /// <summary>Premier chemin noyau (« \Device\… », UTF-16, terminé par un zéro) dans des octets bruts d'événement.</summary>
    public static string? FindNtPath(byte[]? data)
    {
        if (data is null || data.Length < DevicePrefix.Length + 2)
        {
            return null;
        }

        int start = data.AsSpan().IndexOf(DevicePrefix);
        if (start < 0)
        {
            return null;
        }

        int end = start;
        while (end + 1 < data.Length && (data[end] != 0 || data[end + 1] != 0))
        {
            end += 2;
        }

        string path = System.Text.Encoding.Unicode.GetString(data, start, end - start);
        return path.Length > DevicePrefix.Length / 2 ? path : null;
    }

    private static object? SafePayload(TraceEvent e, string name, int fallbackIndex)
    {
        try
        {
            string[] names = e.PayloadNames;
            for (int i = 0; i < names.Length; i++)
            {
                if (string.Equals(names[i], name, StringComparison.OrdinalIgnoreCase))
                {
                    return e.PayloadValue(i);
                }
            }

            if (fallbackIndex >= 0 && fallbackIndex < names.Length)
            {
                return e.PayloadValue(fallbackIndex);
            }

            return null;
        }
        catch
        {
            return null;
        }
    }

    public void Dispose()
    {
        lock (_lock)
        {
            _disposed = true;
            _flushTimer?.Dispose();
            _flushTimer = null;
            try
            {
                _session?.Dispose();
            }
            catch
            {
                // ignoré
            }

            _session = null;
        }

        _thread?.Join(TimeSpan.FromSeconds(3));
    }
}
