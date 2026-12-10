using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;
using Rempart.Core.Util;
using Rempart.Service.Native;

namespace Rempart.Service.Driver;

/// <summary>Demande du pilote : un processus est en cours de création et n'a encore exécuté aucune instruction.</summary>
public sealed record LaunchRequest(int ProcessId, int ParentProcessId, int CreatingProcessId, string ImagePath, string? CommandLine,
    int CreatingThreadId = 0);

/// <summary>Résultat de l'analyse faite avant le démarrage (réutilisé quand ETW signale ensuite le processus).</summary>
public readonly record struct PreLaunchAnalysis(DateTime AtUtc, int Score, bool Blocked, string? Threat = null, string? CommandLine = null);

/// <summary>
/// Canal avec le pilote noyau rempartdrv.sys (port du gestionnaire de filtres « \RempartPort »).
/// • Reçoit les demandes de verdict avant chaque création de processus et y répond (plusieurs en parallèle).
/// • Confie au pilote l'autodéfense du service et la protection en écriture des dossiers de Rempart.
/// Sans pilote (cas normal hors machine de test), le canal réessaie discrètement et Rempart fonctionne avec ETW.
/// Les structures reproduisent octet pour octet src\Rempart.Driver\RempartProtocol.h.
/// </summary>
public sealed class DriverChannel : IDisposable
{
    // ------------------------------------------------------------------ RempartProtocol.h
    private const string PortName = @"\RempartPort";
    private const uint MinProtocolVersion = 1;
    private const uint MaxProtocolVersion = 2;
    private const int MaxExtraProtected = 4;
    private const int MaxPathChars = 1024;
    private const int MaxCommandLineChars = 2048;
    private const int MaxProtectedPaths = 4;
    private const int MaxProtectedPathChars = 260;
    private const uint FlagBlockProcesses = 0x1;
    private const uint FlagProtectSelf = 0x2;
    private const uint FlagProtectFiles = 0x4;
    private const uint FlagProtectRegistry = 0x8;    // protocole 2
    private const uint FlagAllowUnload = 0x10;       // protocole 2
    private const uint CommandHello = 1;
    private const uint CommandSetConfig = 2;
    private const int MessageProcessCreate = 1;

    // Tailles et positions (FILTER_MESSAGE_HEADER / FILTER_REPLY_HEADER = 16 octets avec l'alignement 8).
    private const int MessageHeaderSize = 16;
    private const int ReplyHeaderSize = 16;
    private const int ProcessCreateSize = 24 + MaxPathChars * 2 + MaxCommandLineChars * 2;            // 6168
    private const int VerdictSize = 8;
    private const int CommandSizeV1 = 20 + MaxProtectedPaths * MaxProtectedPathChars * 2;               // 2100
    private const int CommandSize = CommandSizeV1 + MaxExtraProtected * 4;                              // 2116 (protocole 2)
    private const int CommandReplySize = 8;

    // Assez de lecteurs pour qu'une rafale de lancements ne fasse pas attendre une demande dans la file du pilote : une
    // demande non lue dans son délai (4 s) laisse démarrer le programme sans verdict.
    private const int WorkerCount = 8;
    private const int HResultIoPending = unchecked((int)0x800703E5);

    [DllImport("fltlib.dll", CharSet = CharSet.Unicode)]
    private static extern int FilterConnectCommunicationPort(string lpPortName, uint dwOptions, IntPtr lpContext, ushort wSizeOfContext,
        IntPtr lpSecurityAttributes, out SafeFileHandle hPort);

    [DllImport("fltlib.dll")]
    private static extern int FilterGetMessage(SafeFileHandle hPort, IntPtr lpMessageBuffer, uint dwMessageBufferSize, IntPtr lpOverlapped);

    [DllImport("fltlib.dll")]
    private static extern int FilterReplyMessage(SafeFileHandle hPort, IntPtr lpReplyBuffer, uint dwReplyBufferSize);

    [DllImport("fltlib.dll")]
    private static extern int FilterSendMessage(SafeFileHandle hPort, IntPtr lpInBuffer, uint dwInBufferSize, IntPtr lpOutBuffer,
        uint dwOutBufferSize, out uint lpBytesReturned);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetOverlappedResult(SafeFileHandle hFile, IntPtr lpOverlapped, out uint lpNumberOfBytesTransferred, bool bWait);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CancelIoEx(SafeFileHandle hFile, IntPtr lpOverlapped);

    private readonly ProtectionEngine _engine;
    private readonly ILogger _log;
    private readonly ManualResetEvent _stop = new(false);
    private readonly ConcurrentDictionary<int, PreLaunchAnalysis> _preLaunch = new();
    private readonly object _sendLock = new();
    private Thread? _supervisor;
    private volatile SafeFileHandle? _port;
    private volatile bool _connected;
    private int _trustedPid;
    private long _verdicts;
    private long _blocked;
    private bool _loggedUnavailable;

    public DriverChannel(ProtectionEngine engine)
    {
        _engine = engine;
        _log = engine.LoggerFactory.CreateLogger<DriverChannel>();
    }

    /// <summary>Analyse avant démarrage, fournie par le bouclier Processus (true = autoriser).</summary>
    public Func<LaunchRequest, bool>? Decide { get; set; }

    /// <summary>Appelé à la connexion / déconnexion du pilote (mise à jour des statuts).</summary>
    public event Action? ConnectionChanged;

    public bool Connected => _connected;

    /// <summary>Version du protocole du pilote connecté (0 = aucun pilote).</summary>
    public uint Version => _connected ? _version : 0;

    private volatile uint _version;
    private readonly ConcurrentDictionary<int, byte> _extraProtected = new();

    /// <summary>Interface de Rempart connectée au service : le pilote la protège aussi (protocole 2).</summary>
    public void SetProtected(int pid, bool add)
    {
        bool changed = add ? _extraProtected.TryAdd(pid, 0) : _extraProtected.TryRemove(pid, out _);
        if (changed && Version >= 2)
        {
            UpdateConfig();
        }
    }

    public string StatusText => _connected
        ? $"Pilote noyau connecté — {Interlocked.Read(ref _verdicts):N0} lancement(s) contrôlé(s) avant démarrage, {Interlocked.Read(ref _blocked):N0} bloqué(s)"
        : "Pilote noyau non chargé (protection ETW)";

    public void Start()
    {
        _supervisor = new Thread(Supervise) { IsBackground = true, Name = "Rempart Driver" };
        _supervisor.Start();
    }

    public void Dispose()
    {
        _stop.Set();
        // Fermer le port interrompt les attentes du pilote : il suspend aussitôt ses protections.
        _port?.Dispose();
        _supervisor?.Join(TimeSpan.FromSeconds(5));
        _stop.Dispose();
    }

    // ------------------------------------------------------------------ analyses faites avant démarrage

    public void RecordPreLaunch(int pid, int score, bool blocked, string? threat = null, string? commandLine = null)
    {
        _preLaunch[pid] = new PreLaunchAnalysis(DateTime.UtcNow, score, blocked, threat, commandLine);
        if (_preLaunch.Count > 2048)
        {
            foreach (var (key, value) in _preLaunch)
            {
                if ((DateTime.UtcNow - value.AtUtc).TotalMinutes > 2)
                {
                    _preLaunch.TryRemove(key, out _);
                }
            }
        }
    }

    /// <summary>Verdicts en cours de calcul, par PID (le pilote attend la réponse).</summary>
    private readonly ConcurrentDictionary<int, ManualResetEventSlim> _pending = new();

    /// <summary>Vrai si le pilote attend en ce moment le verdict de ce processus.</summary>
    public bool IsPending(int pid) => _pending.ContainsKey(pid);

    /// <summary>Attend la fin du verdict en cours pour ce processus (sans effet s'il n'y en a pas).</summary>
    public void WaitPending(int pid, TimeSpan timeout)
    {
        if (_pending.TryGetValue(pid, out var done))
        {
            done.Wait(timeout);
        }
    }

    /// <summary>Actions à faire dès la réponse remise au pilote, sur le même fil et sans délai (pause d'un lancement suspect).</summary>
    private readonly ConcurrentDictionary<int, Action> _afterReply = new();

    /// <summary>
    /// À appeler pendant <see cref="Decide"/> : <paramref name="action"/> s'exécute juste après la réponse au pilote pour ce
    /// processus, avant que le chemin ETW ne reprenne la main. Windows n'a pas encore relancé le premier fil du programme.
    /// </summary>
    public void RunAfterReply(int pid, Action action) => _afterReply[pid] = action;

    /// <summary>
    /// Le pilote a-t-il refusé la création de ce processus ? Attend d'abord un éventuel verdict en cours. Permet au chemin
    /// ETW de ne pas traiter une seconde fois un lancement déjà bloqué (sinon double arrêt, double alerte, double comptage).
    /// </summary>
    public bool WasBlockedBeforeLaunch(int pid)
    {
        WaitPending(pid, TimeSpan.FromSeconds(5));
        return _preLaunch.TryGetValue(pid, out var analysis) && analysis.Blocked && (DateTime.UtcNow - analysis.AtUtc).TotalMinutes < 2;
    }

    public bool TryTakePreLaunch(int pid, out PreLaunchAnalysis analysis)
    {
        if (_preLaunch.TryRemove(pid, out analysis) && (DateTime.UtcNow - analysis.AtUtc).TotalMinutes < 2)
        {
            return true;
        }

        analysis = default;
        return false;
    }

    // ------------------------------------------------------------------ connexion

    private void Supervise()
    {
        while (!_stop.WaitOne(0))
        {
            int hr = FilterConnectCommunicationPort(PortName, 0, IntPtr.Zero, 0, IntPtr.Zero, out var port);
            if (hr != 0 || port.IsInvalid)
            {
                port.Dispose();
                if (!_loggedUnavailable)
                {
                    _loggedUnavailable = true;
                    _log.LogInformation("Pilote noyau Rempart non disponible (0x{Hr:X8}) : protection assurée par ETW", hr);
                }

                if (_stop.WaitOne(TimeSpan.FromSeconds(15)))
                {
                    break;
                }

                continue;
            }

            _loggedUnavailable = false;
            _port = port;
            try
            {
                _version = 1;
                uint version = SendCommand(CommandHello, out _);
                if (version is < MinProtocolVersion or > MaxProtocolVersion)
                {
                    _log.LogWarning("Pilote noyau de version {Version} incompatible (attendue : {Expected}) : non utilisé", version, MaxProtocolVersion);
                    port.Dispose();
                    _port = null;
                    _stop.WaitOne(TimeSpan.FromMinutes(5));
                    continue;
                }

                _version = version;
                _trustedPid = ProcessNative.Snapshot().FirstOrDefault(p => p.Pid == Environment.ProcessId).ParentPid;
                _connected = true;
                UpdateConfig();
                _log.LogInformation("Pilote noyau connecté : blocage avant démarrage, autodéfense et protection des fichiers actifs");
                ConnectionChanged?.Invoke();

                var workers = Enumerable.Range(0, WorkerCount)
                    .Select(i => new Thread(() => ReceiveLoop(port)) { IsBackground = true, Name = $"Rempart Driver #{i}" })
                    .ToList();
                workers.ForEach(t => t.Start());
                workers.ForEach(t => t.Join());
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Canal du pilote noyau interrompu");
            }
            finally
            {
                bool wasConnected = _connected;
                _connected = false;
                _port = null;
                port.Dispose();
                if (wasConnected)
                {
                    _log.LogWarning("Pilote noyau déconnecté : retour à la protection ETW");
                    ConnectionChanged?.Invoke();
                }
            }

            _stop.WaitOne(TimeSpan.FromSeconds(5));
        }
    }

    /// <summary>Envoie la configuration au pilote (après connexion et à chaque changement de réglages).</summary>
    public void UpdateConfig()
    {
        if (!_connected)
        {
            return;
        }

        try
        {
            SendCommand(CommandSetConfig, out _);
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Configuration du pilote noyau non transmise");
        }
    }

    private (uint Flags, List<string> Paths) BuildConfig()
    {
        var settings = _engine.Settings;
        uint flags = 0;
        if (settings.IsShieldEnabled(Rempart.Core.Models.ShieldIds.Process) && settings.LaunchBlocking &&
            settings.ResponseMode == Rempart.Core.Models.ResponseMode.Automatic)
        {
            flags |= FlagBlockProcesses;
        }

        // Maintenance autorisée : le pilote lâche les verrous (mise à jour, désinstallation), puis les reprend.
        bool maintenance = _engine.Citadel.MaintenanceActive;
        if (maintenance && _version >= 2)
        {
            flags |= FlagAllowUnload;
        }

        var paths = new List<string>();
        if (_engine.RunningAsService && !maintenance)
        {
            if (_version >= 2)
            {
                flags |= FlagProtectRegistry;
            }

            // Hors service (mode console de développement), on ne protège ni le processus ni les dossiers de travail.
            flags |= FlagProtectSelf | FlagProtectFiles;
            string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (RempartPaths.InstallDirectory.StartsWith(programFiles + "\\", StringComparison.OrdinalIgnoreCase))
            {
                paths.Add(NtPathConverter.ToNtPath(RempartPaths.InstallDirectory));
            }

            paths.Add(NtPathConverter.ToNtPath(RempartPaths.DataRoot));
            if (_version >= 2)
            {
                paths.Add(NtPathConverter.ToNtPath(Path.Combine(Environment.SystemDirectory, @"drivers\rempartdrv.sys")));
            }
        }

        return (flags, paths.Where(p => p.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase) && p.Length < MaxProtectedPathChars)
            .Take(MaxProtectedPaths).ToList());
    }

    private uint SendCommand(uint type, out int status)
    {
        var port = _port ?? throw new InvalidOperationException("Pilote non connecté");
        IntPtr input = Marshal.AllocHGlobal(CommandSize);
        IntPtr output = Marshal.AllocHGlobal(CommandReplySize);
        try
        {
            ZeroMemory(input, CommandSize);
            ZeroMemory(output, CommandReplySize);
            Marshal.WriteInt32(input, 0, (int)type);
            if (type == CommandSetConfig)
            {
                var (flags, paths) = BuildConfig();
                Marshal.WriteInt32(input, 4, Environment.ProcessId);
                Marshal.WriteInt32(input, 8, _trustedPid);
                Marshal.WriteInt32(input, 12, (int)flags);
                Marshal.WriteInt32(input, 16, paths.Count);
                for (int i = 0; i < paths.Count; i++)
                {
                    char[] chars = paths[i].ToCharArray();
                    Marshal.Copy(chars, 0, input + 20 + i * MaxProtectedPathChars * 2, Math.Min(chars.Length, MaxProtectedPathChars - 1));
                }

                if (_version >= 2 && !_engine.Citadel.MaintenanceActive)
                {
                    int slot = 0;
                    foreach (int pid in _extraProtected.Keys.Take(MaxExtraProtected))
                    {
                        Marshal.WriteInt32(input, CommandSizeV1 + slot++ * 4, pid);
                    }
                }

                _log.LogInformation("Pilote noyau : options 0x{Flags:X}, dossiers protégés {Paths}", flags, string.Join(" ; ", paths));
            }

            int hr;
            uint returned;
            lock (_sendLock)
            {
                hr = FilterSendMessage(port, input, (uint)(_version >= 2 ? CommandSize : CommandSizeV1), output, CommandReplySize, out returned);
            }

            if (hr != 0)
            {
                throw new InvalidOperationException($"Commande refusée par le pilote (0x{hr:X8})");
            }

            status = returned >= CommandReplySize ? Marshal.ReadInt32(output, 4) : 0;
            return returned >= 4 ? (uint)Marshal.ReadInt32(output, 0) : 0;
        }
        finally
        {
            Marshal.FreeHGlobal(input);
            Marshal.FreeHGlobal(output);
        }
    }

    // ------------------------------------------------------------------ demandes de verdict

    private void ReceiveLoop(SafeFileHandle port)
    {
        int messageSize = MessageHeaderSize + ProcessCreateSize;
        int replySize = ReplyHeaderSize + VerdictSize;
        IntPtr message = Marshal.AllocHGlobal(messageSize);
        IntPtr reply = Marshal.AllocHGlobal(replySize);
        IntPtr overlapped = Marshal.AllocHGlobal(Marshal.SizeOf<NativeOverlapped>());
        using var completed = new ManualResetEvent(false);
        try
        {
            while (!_stop.WaitOne(0))
            {
                ZeroMemory(overlapped, Marshal.SizeOf<NativeOverlapped>());
                Marshal.StructureToPtr(new NativeOverlapped { EventHandle = completed.SafeWaitHandle.DangerousGetHandle() }, overlapped, false);
                completed.Reset();

                int hr = FilterGetMessage(port, message, (uint)messageSize, overlapped);
                if (hr == HResultIoPending)
                {
                    int signaled = WaitHandle.WaitAny(new WaitHandle[] { completed, _stop });
                    if (signaled == 1)
                    {
                        CancelIoEx(port, overlapped);
                        GetOverlappedResult(port, overlapped, out _, true);
                        return;
                    }

                    if (!GetOverlappedResult(port, overlapped, out _, false))
                    {
                        return; // port fermé (pilote déchargé)
                    }
                }
                else if (hr != 0)
                {
                    return;
                }

                HandleMessage(port, message, reply, replySize);
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Réception des demandes du pilote interrompue");
        }
        finally
        {
            Marshal.FreeHGlobal(message);
            Marshal.FreeHGlobal(reply);
            Marshal.FreeHGlobal(overlapped);
        }
    }

    private void HandleMessage(SafeFileHandle port, IntPtr message, IntPtr reply, int replySize)
    {
        long messageId = Marshal.ReadInt64(message, 8);
        IntPtr body = message + MessageHeaderSize;
        bool allow = true;
        int pendingPid = 0;
        ManualResetEventSlim? done = null;
        try
        {
            try
            {
                if (Marshal.ReadInt32(body, 0) == MessageProcessCreate)
                {
                    int pid = Marshal.ReadInt32(body, 4);
                    int ppid = Marshal.ReadInt32(body, 8);
                    int creator = Marshal.ReadInt32(body, 12);
                    int creatorThread = Marshal.ReadInt32(body, 16);
                    int imageLength = Math.Min((int)(ushort)Marshal.ReadInt16(body, 20), MaxPathChars - 1);
                    int commandLength = Math.Min((int)(ushort)Marshal.ReadInt16(body, 22), MaxCommandLineChars - 1);
                    string image = Marshal.PtrToStringUni(body + 24, imageLength);
                    string? command = commandLength > 0 ? Marshal.PtrToStringUni(body + 24 + MaxPathChars * 2, commandLength) : null;

                    Interlocked.Increment(ref _verdicts);
                    pendingPid = pid;
                    done = new ManualResetEventSlim(false);
                    _pending[pid] = done;
                    allow = Decide?.Invoke(new LaunchRequest(pid, ppid, creator, image, command, creatorThread)) ?? true;
                    if (!allow)
                    {
                        Interlocked.Increment(ref _blocked);
                    }
                }
            }
            catch (Exception ex)
            {
                allow = true; // en cas d'erreur d'analyse, jamais de blocage aveugle
                _log.LogWarning(ex, "Analyse avant démarrage impossible : processus autorisé");
            }

            ZeroMemory(reply, replySize);
            Marshal.WriteInt32(reply, 0, 0);                 // FILTER_REPLY_HEADER.Status
            Marshal.WriteInt64(reply, 8, messageId);         // FILTER_REPLY_HEADER.MessageId
            Marshal.WriteInt32(reply, ReplyHeaderSize, allow ? 1 : 0);
            int hr = FilterReplyMessage(port, reply, (uint)replySize);
            if (hr != 0)
            {
                // Réponse trop tardive (délai du pilote dépassé) : le processus a déjà été autorisé.
                _log.LogDebug("Réponse au pilote non remise (0x{Hr:X8})", hr);
                if (!allow && pendingPid != 0 && _preLaunch.TryGetValue(pendingPid, out var analysis) && analysis.Blocked)
                {
                    // Le refus n'a pas été appliqué : le programme a démarré. Le chemin habituel doit le traiter (arrêt),
                    // au lieu de le croire bloqué avant démarrage.
                    _preLaunch[pendingPid] = analysis with { Blocked = false };
                    _log.LogWarning("Refus avant démarrage arrivé après le délai du pilote : PID {Pid} traité après son démarrage", pendingPid);
                }
            }
        }
        finally
        {
            // Pause d'un lancement suspect : posée tout de suite, sur ce fil. Le premier fil du programme, créé en pause par
            // Windows, n'a pas encore été relancé par le lanceur : il restera en pause, sans avoir exécuté une instruction.
            if (pendingPid != 0 && _afterReply.TryRemove(pendingPid, out var after))
            {
                try
                {
                    after();
                }
                catch (Exception ex)
                {
                    _log.LogDebug(ex, "Action après la réponse au pilote impossible : PID {Pid}", pendingPid);
                }
            }

            // Le chemin ETW, qui attend ce verdict, ne reprend qu'APRÈS la réponse au pilote : avant, Windows est encore en
            // train de créer le processus, et un arrêt à ce moment-là fait échouer la création sans trace.
            if (done is not null)
            {
                done.Set();
                _pending.TryRemove(new KeyValuePair<int, ManualResetEventSlim>(pendingPid, done));
            }
        }
    }

    private static void ZeroMemory(IntPtr buffer, int size)
    {
        for (int i = 0; i < size; i += 8)
        {
            if (size - i >= 8)
            {
                Marshal.WriteInt64(buffer, i, 0);
            }
            else
            {
                for (int j = i; j < size; j++)
                {
                    Marshal.WriteByte(buffer, j, 0);
                }
            }
        }
    }
}
