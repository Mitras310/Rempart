using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using Rempart.Core.Models;
using Rempart.Core.Util;
using static Rempart.Service.Native.WfpNative;

namespace Rempart.Service.Network;

/// <summary>Connexion refusée, telle que Windows la signale.</summary>
internal sealed record WfpDrop(ulong FilterId, bool Incoming, byte Protocol, IPAddress Local, int LocalPort, IPAddress Remote, int RemotePort, string AppPath);

/// <summary>Filtre de blocage posé par un AUTRE programme et qui vise un logiciel de sécurité (sabotage façon « EDR silencer »).</summary>
internal sealed record ForeignFilter(ulong Id, string Path, string Name, bool Persistent);

/// <summary>
/// Session Windows Filtering Platform DYNAMIQUE du pare-feu : tous les filtres sont posés d'un bloc (tout ou rien), et
/// Windows les retire de lui-même si le service s'arrête : le réseau ne peut pas rester bloqué.
/// Chaque session possède SA sous-couche : Windows refuse (0x8032000C) qu'une session pose des filtres dans la sous-couche
/// dynamique d'une autre, ce qui arrivait quand la vérification tournait à côté du service installé.
/// </summary>
internal sealed class WfpSession : IDisposable
{
    private static readonly Guid SharedSubLayer = new("8c1f6d52-3a7e-4b09-b6d4-9e20c5f7a1b8");

    /// <summary>Sous-couches de Rempart (toutes sessions confondues) : le gardien ne s'en prend jamais à elles.</summary>
    internal static readonly ConcurrentDictionary<Guid, byte> OwnSubLayers = new();

    private static readonly Guid[] GuardedLayers =
    {
        FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
    };

    private readonly object _lock = new();
    private readonly bool _isolated;
    private readonly bool _dynamic;
    private readonly bool _register;
    private Guid _subLayer;
    private IntPtr _engine;
    private IntPtr _subscription;
    private NetEventCallback? _callback; // gardé en vie tant que Windows peut l'appeler
    private Dictionary<ulong, PlannedFilter> _filters = new();

    /// <param name="isolated">Sous-couche neuve, jamais partagée (vérification à côté du service).</param>
    /// <param name="dynamic">Faux uniquement pour simuler un saboteur pendant la vérification.</param>
    /// <param name="register">Faux : la sous-couche n'est pas déclarée comme appartenant à Rempart (saboteur simulé).</param>
    public WfpSession(bool isolated = false, bool dynamic = true, bool register = true)
    {
        _isolated = isolated;
        _dynamic = dynamic;
        _register = register;
    }

    public bool IsOpen => _engine != IntPtr.Zero;

    public string Status { get; private set; } = "Non démarré";

    /// <summary>Sous-couche réellement utilisée (affichée par la vérification).</summary>
    public Guid SubLayer => _subLayer;

    /// <summary>Vrai si la sous-couche habituelle était déjà prise par une autre session de Rempart.</summary>
    public bool FellBack { get; private set; }

    /// <summary>Fichiers absents lors de la dernière pose : leurs filtres ont été sautés.</summary>
    public int Skipped { get; private set; }

    public int FilterCount => Volatile.Read(ref _filters).Count;

    /// <summary>Appelé par Windows à chaque connexion refusée par l'un de NOS filtres (thread Windows : rester bref).</summary>
    public event Action<WfpDrop, PlannedFilter>? Dropped;

    /// <summary>Paquet ENTRANT refusé par un autre filtre (pare-feu de Windows) : sert à repérer les balayages de ports.</summary>
    public event Action<WfpDrop>? ForeignDrop;

    public bool Open()
    {
        lock (_lock)
        {
            if (_engine != IntPtr.Zero)
            {
                return true;
            }

            IntPtr name = Marshal.StringToHGlobalUni("Rempart Pare-feu");
            try
            {
                var session = new FWPM_SESSION0 { displayName = name, displayDescription = name, flags = _dynamic ? FWPM_SESSION_FLAG_DYNAMIC : 0, txnWaitTimeoutInMSec = 5000 };
                uint err = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, ref session, out _engine);
                if (err != 0)
                {
                    _engine = IntPtr.Zero;
                    Status = err == 5 ? "Droits administrateur requis" : $"Ouverture impossible ({Describe(err)})";
                    return false;
                }

                _subLayer = _isolated ? Guid.NewGuid() : SharedSubLayer;
                err = AddSubLayer(name);
                if (err == FWP_E_ALREADY_EXISTS)
                {
                    // Sous-couche tenue par une autre session (service installé pendant une vérification, ancien processus
                    // pas encore nettoyé par Windows…) : on en prend une neuve plutôt que de voir chaque filtre refusé.
                    _subLayer = Guid.NewGuid();
                    FellBack = true;
                    err = AddSubLayer(name);
                }

                if (err != 0)
                {
                    FwpmEngineClose0(_engine);
                    _engine = IntPtr.Zero;
                    Status = $"Couche du pare-feu refusée ({Describe(err)})";
                    return false;
                }

                if (_register)
                {
                    OwnSubLayers[_subLayer] = 0;
                }

                Status = "Actif";
                if (_dynamic)
                {
                    Subscribe();
                }

                return true;
            }
            finally
            {
                Marshal.FreeHGlobal(name);
            }
        }
    }

    private uint AddSubLayer(IntPtr name)
    {
        var subLayer = new FWPM_SUBLAYER0 { subLayerKey = _subLayer, displayName = name, displayDescription = name, weight = 0x7FFE };
        return FwpmSubLayerAdd0(_engine, ref subLayer, IntPtr.Zero);
    }

    /// <summary>
    /// Session ORDINAIRE, ouverte le temps d'un appel. Windows interdit à une session dynamique (0x8032000B) de toucher à ce
    /// qui lui survit : options du moteur, filtres posés par un autre programme. Le gardien et le journal passent donc par ici.
    /// </summary>
    private static uint WithPlainSession(Func<IntPtr, uint> action)
    {
        IntPtr name = Marshal.StringToHGlobalUni("Rempart Gardien");
        try
        {
            var session = new FWPM_SESSION0 { displayName = name, displayDescription = name, flags = 0, txnWaitTimeoutInMSec = 5000 };
            uint err = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, ref session, out IntPtr engine);
            if (err != 0)
            {
                return err;
            }

            try
            {
                return action(engine);
            }
            finally
            {
                FwpmEngineClose0(engine);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(name);
        }
    }

    /// <summary>Collecte des refus par Windows : « active », ou la raison de l'échec (affiché par la vérification).</summary>
    public string NetEventsStatus { get; private set; } = "non demandée";

    private void Subscribe()
    {
        IntPtr option = Marshal.AllocHGlobal(16);
        IntPtr subscription = Marshal.AllocHGlobal(32);
        try
        {
            for (int i = 0; i < 32; i++)
            {
                Marshal.WriteByte(subscription, i, 0);
            }

            Marshal.WriteInt64(option, 0, FWP_UINT32);
            Marshal.WriteInt64(option, 8, 1);
            uint set = WithPlainSession(engine => FwpmEngineSetOption0(engine, FWPM_ENGINE_COLLECT_NET_EVENTS, option));
            NetEventsStatus = set == 0 ? "active" : $"option refusée ({Describe(set)})";
            _callback = OnNetEvent;
            uint err = FwpmNetEventSubscribe1(_engine, subscription, _callback, IntPtr.Zero, out _subscription);
            if (err != 0)
            {
                _subscription = IntPtr.Zero;
                Status = $"Actif, sans journal des blocages ({Describe(err)})";
                NetEventsStatus = $"abonnement refusé ({Describe(err)})";
            }
        }
        finally
        {
            Marshal.FreeHGlobal(option);
            Marshal.FreeHGlobal(subscription);
        }
    }

    /// <summary>Remplace tous les filtres d'un coup. En cas d'échec, les anciens restent en place.</summary>
    public void Apply(IReadOnlyList<PlannedFilter> plan)
    {
        lock (_lock)
        {
            if (_engine == IntPtr.Zero)
            {
                throw new InvalidOperationException(Status);
            }

            var appIds = new Dictionary<string, IntPtr>(StringComparer.OrdinalIgnoreCase);
            var added = new Dictionary<ulong, PlannedFilter>();
            int skipped = 0;
            Check(FwpmTransactionBegin0(_engine, 0), "transaction");
            bool committed = false;
            try
            {
                foreach (ulong id in _filters.Keys)
                {
                    uint err = FwpmFilterDeleteById0(_engine, id);
                    if (err != 0 && err != FWP_E_FILTER_NOT_FOUND) // filtre déjà absent
                    {
                        Check(err, "retrait d'un filtre");
                    }
                }

                foreach (var filter in plan)
                {
                    IntPtr appId = IntPtr.Zero;
                    if (filter.Program is { } program && !appIds.TryGetValue(program, out appId))
                    {
                        appId = program == "System" ? SystemId() : FwpmGetAppIdFromFileName0(program, out IntPtr id) == 0 ? id : IntPtr.Zero;
                        appIds[program] = appId;
                    }

                    if (filter.Program is not null && appId == IntPtr.Zero)
                    {
                        skipped++;
                        continue; // programme absent de ce PC : rien à filtrer
                    }

                    added[AddFilter(filter, appId)] = filter;
                }

                Check(FwpmTransactionCommit0(_engine), "validation");
                committed = true;
                Skipped = skipped;
                Volatile.Write(ref _filters, added);
            }
            finally
            {
                if (!committed)
                {
                    FwpmTransactionAbort0(_engine);
                }

                foreach (var (program, id) in appIds)
                {
                    IntPtr p = id;
                    if (p == IntPtr.Zero)
                    {
                        continue;
                    }

                    if (program == "System")
                    {
                        Marshal.FreeHGlobal(p);
                    }
                    else
                    {
                        FwpmFreeMemory0(ref p);
                    }
                }
            }
        }
    }

    /// <summary>Le noyau (processus System) n'a pas de fichier : FWP_BYTE_BLOB { taille, pointeur } construit à la main.</summary>
    private static IntPtr SystemId()
    {
        const string name = "System\0";
        IntPtr blob = Marshal.AllocHGlobal(16 + name.Length * 2);
        Marshal.WriteInt64(blob, 0, name.Length * 2);
        Marshal.WriteIntPtr(blob, 8, blob + 16);
        Marshal.Copy(name.ToCharArray(), 0, blob + 16, name.Length);
        return blob;
    }

    private static void Check(uint err, string what)
    {
        if (err != 0)
        {
            throw new InvalidOperationException($"Windows a refusé le pare-feu ({what} : {Describe(err)})");
        }
    }

    private ulong AddFilter(PlannedFilter f, IntPtr appId)
    {
        var memory = new List<IntPtr>();
        IntPtr Alloc(int size)
        {
            IntPtr p = Marshal.AllocHGlobal(size);
            memory.Add(p);
            return p;
        }

        try
        {
            var conditions = new List<FWPM_FILTER_CONDITION0>();
            void Condition(Guid field, int match, int type, ulong value) =>
                conditions.Add(new FWPM_FILTER_CONDITION0 { fieldKey = field, matchType = match, valueType = type, value = value });

            void Range(Guid field, int type, ulong low, ulong high)
            {
                if (low == high)
                {
                    Condition(field, FWP_MATCH_EQUAL, type, low);
                    return;
                }

                // FWP_RANGE0 : deux FWP_VALUE0 de 16 octets (type à 0, valeur à 8)
                IntPtr range = Alloc(32);
                Marshal.WriteInt64(range, 0, type);
                Marshal.WriteInt64(range, 8, (long)low);
                Marshal.WriteInt64(range, 16, type);
                Marshal.WriteInt64(range, 24, (long)high);
                Condition(field, FWP_MATCH_RANGE, FWP_RANGE_TYPE, (ulong)range.ToInt64());
            }

            if (f.LoopbackOnly)
            {
                Condition(FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT32, FWP_CONDITION_FLAG_IS_LOOPBACK);
            }

            if (appId != IntPtr.Zero)
            {
                Condition(FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL, FWP_BYTE_BLOB_TYPE, (ulong)appId.ToInt64());
            }

            if (f.Protocol is { } protocol)
            {
                Condition(FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, FWP_UINT8, protocol);
            }

            foreach (var (low, high) in f.LocalPorts)
            {
                Range(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, low, high);
            }

            foreach (var (low, high) in f.RemotePorts)
            {
                Range(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, low, high);
            }

            foreach (var (low, high) in f.V4Addresses)
            {
                Range(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_UINT32, low, high);
            }

            foreach (var (address, prefix) in f.V6Addresses)
            {
                // FWP_V6_ADDR_AND_MASK : 16 octets d'adresse + longueur du préfixe
                IntPtr v6 = Alloc(24);
                Marshal.Copy(address, 0, v6, 16);
                Marshal.WriteInt64(v6, 16, prefix);
                Condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V6_ADDR_MASK, (ulong)v6.ToInt64());
            }

            int size = Marshal.SizeOf<FWPM_FILTER_CONDITION0>();
            IntPtr block = conditions.Count > 0 ? Alloc(size * conditions.Count) : IntPtr.Zero;
            for (int i = 0; i < conditions.Count; i++)
            {
                Marshal.StructureToPtr(conditions[i], block + i * size, false);
            }

            IntPtr weight = Alloc(8);
            Marshal.WriteInt64(weight, unchecked((long)f.Weight));
            string label = "Rempart - " + f.Reason;
            IntPtr name = Alloc((label.Length + 1) * 2);
            Marshal.Copy((label + "\0").ToCharArray(), 0, name, label.Length + 1);
            var filter = new FWPM_FILTER0
            {
                filterKey = Guid.NewGuid(),
                displayName = name,
                displayDescription = name,
                layerKey = f.Outgoing
                    ? f.V6 ? FWPM_LAYER_ALE_AUTH_CONNECT_V6 : FWPM_LAYER_ALE_AUTH_CONNECT_V4
                    : f.V6 ? FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 : FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                subLayerKey = _subLayer,
                weightType = FWP_UINT64,
                weightValue = (ulong)weight.ToInt64(),
                numFilterConditions = (uint)conditions.Count,
                filterCondition = block,
                actionType = f.Action == NetAction.Block ? FWP_ACTION_BLOCK : FWP_ACTION_PERMIT
            };
            uint err = FwpmFilterAdd0(_engine, ref filter, IntPtr.Zero, out ulong id);
            Check(err, f.Reason);
            return id;
        }
        finally
        {
            foreach (IntPtr p in memory)
            {
                Marshal.FreeHGlobal(p);
            }
        }
    }

    /// <summary>FWPM_NET_EVENT2 : en-tête de 104 octets, type à 104, pointeur vers le détail à 112.</summary>
    private void OnNetEvent(IntPtr context, IntPtr e)
    {
        try
        {
            if (e == IntPtr.Zero || Marshal.ReadInt32(e, 104) != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP)
            {
                return;
            }

            IntPtr detail = Marshal.ReadIntPtr(e, 112);
            if (detail == IntPtr.Zero)
            {
                return;
            }

            // FWPM_NET_EVENT_CLASSIFY_DROP1 : filterId à 0, msFwpDirection à 24, isLoopback à 28.
            ulong filterId = unchecked((ulong)Marshal.ReadInt64(detail, 0));
            var filter = FindFilter(filterId);
            bool ours = filter is not null;
            bool incoming = ours ? !filter!.Outgoing : unchecked((uint)Marshal.ReadInt32(detail, 24)) == MS_FWP_DIRECTION_IN;
            if (!ours && (!incoming || ForeignDrop is null || Marshal.ReadInt32(detail, 28) != 0))
            {
                return; // refus sortant d'un autre pare-feu : ne nous regarde pas
            }

            int version = Marshal.ReadInt32(e, 12); // 0 = IPv4, 1 = IPv6
            byte protocol = Marshal.ReadByte(e, 16);
            var local = ReadAddress(e + 20, version);
            var remote = ReadAddress(e + 36, version);
            int localPort = (ushort)Marshal.ReadInt16(e, 52);
            int remotePort = (ushort)Marshal.ReadInt16(e, 54);
            if (!ours)
            {
                if (protocol is 6 or 17)
                {
                    ForeignDrop?.Invoke(new WfpDrop(filterId, true, protocol, local, localPort, remote, remotePort, ""));
                }

                return;
            }

            int blobSize = Marshal.ReadInt32(e, 64);
            IntPtr blob = Marshal.ReadIntPtr(e, 72);
            string path = blob != IntPtr.Zero && blobSize is > 2 and < 4096 ? Marshal.PtrToStringUni(blob, blobSize / 2).TrimEnd('\0') : "";
            LastEngineDropUtc = DateTime.UtcNow;
            Dropped?.Invoke(new WfpDrop(filterId, incoming, protocol, local, localPort, remote, remotePort, NtPathConverter.ToDosPath(path)), filter!);
        }
        catch
        {
            // jamais d'exception vers Windows
        }
    }

    private static IPAddress ReadAddress(IntPtr p, int version)
    {
        if (version == 1)
        {
            byte[] bytes = new byte[16];
            Marshal.Copy(p, bytes, 0, 16);
            return new IPAddress(bytes);
        }

        uint v = unchecked((uint)Marshal.ReadInt32(p)); // ordre machine
        return new IPAddress(new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v });
    }

    // ------------------------------------------------------------------ Gardien anti-sabotage

    /// <summary>
    /// Filtres de BLOCAGE posés hors de Rempart qui visent un programme protégé (Rempart, Defender, autre antivirus) :
    /// c'est ainsi que des outils malveillants coupent un antivirus d'Internet sans l'arrêter.
    /// </summary>
    public List<ForeignFilter> ForeignBlocks(Func<string, bool> isProtected)
    {
        var found = new List<ForeignFilter>();
        lock (_lock)
        {
            if (_engine == IntPtr.Zero || FwpmFilterCreateEnumHandle0(_engine, IntPtr.Zero, out IntPtr handle) != 0)
            {
                return found;
            }

            try
            {
                for (int page = 0; page < 200; page++)
                {
                    if (FwpmFilterEnum0(_engine, handle, 500, out IntPtr entries, out uint count) != 0 || entries == IntPtr.Zero)
                    {
                        break;
                    }

                    try
                    {
                        for (int i = 0; i < count; i++)
                        {
                            IntPtr f = Marshal.ReadIntPtr(entries, i * IntPtr.Size);
                            if (f != IntPtr.Zero && Inspect(f, isProtected) is { } hit)
                            {
                                found.Add(hit);
                            }
                        }
                    }
                    finally
                    {
                        FwpmFreeMemory0(ref entries);
                    }

                    if (count < 500)
                    {
                        break;
                    }
                }
            }
            finally
            {
                FwpmFilterDestroyEnumHandle0(_engine, handle);
            }
        }

        return found;
    }

    private static ForeignFilter? Inspect(IntPtr f, Func<string, bool> isProtected)
    {
        var layer = Marshal.PtrToStructure<Guid>(f + 64);
        if (Array.IndexOf(GuardedLayers, layer) < 0 || OwnSubLayers.ContainsKey(Marshal.PtrToStructure<Guid>(f + 80)) ||
            unchecked((uint)Marshal.ReadInt32(f, 128)) != FWP_ACTION_BLOCK)
        {
            return null;
        }

        int conditions = Marshal.ReadInt32(f, 112);
        IntPtr list = Marshal.ReadIntPtr(f, 120);
        for (int c = 0; c < conditions && c < 64 && list != IntPtr.Zero; c++)
        {
            IntPtr cond = list + c * 40;
            if (Marshal.PtrToStructure<Guid>(cond) != FWPM_CONDITION_ALE_APP_ID || Marshal.ReadInt32(cond, 24) != FWP_BYTE_BLOB_TYPE)
            {
                continue;
            }

            IntPtr blob = Marshal.ReadIntPtr(cond, 32);
            if (blob == IntPtr.Zero)
            {
                continue;
            }

            int size = Marshal.ReadInt32(blob, 0);
            IntPtr data = Marshal.ReadIntPtr(blob, 8);
            if (data == IntPtr.Zero || size is < 4 or > 4096)
            {
                continue;
            }

            string path = NtPathConverter.ToDosPath(Marshal.PtrToStringUni(data, size / 2).TrimEnd('\0'));
            if (isProtected(path))
            {
                IntPtr name = Marshal.ReadIntPtr(f, 16);
                return new ForeignFilter(unchecked((ulong)Marshal.ReadInt64(f, 176)), path, name == IntPtr.Zero ? "" : Marshal.PtrToStringUni(name) ?? "",
                    (unchecked((uint)Marshal.ReadInt32(f, 32)) & FWPM_FILTER_FLAG_PERSISTENT) != 0);
            }
        }

        return null;
    }

    /// <summary>
    /// Retire un filtre posé par un autre programme. 0 = retiré. Passe par une session ordinaire : depuis la session dynamique,
    /// Windows refuse (0x8032000B) de retirer un filtre qui ne lui appartient pas.
    /// </summary>
    public uint DeleteForeign(ulong id)
    {
        lock (_lock)
        {
            if (_engine == IntPtr.Zero)
            {
                return 5u;
            }
        }

        return WithPlainSession(engine => FwpmFilterDeleteById0(engine, id));
    }

    /// <summary>Identifiants des filtres posés en ce moment (la vérification les cherche dans le journal de sécurité).</summary>
    public IReadOnlyCollection<ulong> FilterIds => Volatile.Read(ref _filters).Keys;

    /// <summary>
    /// Filtres de cette session retirés par un autre programme. Pendant la vérification, le gardien anti-sabotage du service
    /// installé retire tout filtre qui coupe Rempart d'Internet, y compris ceux de la vérification : l'essai est alors refait.
    /// </summary>
    public int MissingFilters()
    {
        lock (_lock)
        {
            if (_engine == IntPtr.Zero)
            {
                return 0;
            }

            int missing = 0;
            foreach (ulong id in _filters.Keys)
            {
                uint err = FwpmFilterGetById0(_engine, id, out IntPtr filter);
                if (err == 0)
                {
                    FwpmFreeMemory0(ref filter);
                }
                else if (err == FWP_E_FILTER_NOT_FOUND)
                {
                    missing++;
                }
            }

            return missing;
        }
    }

    /// <summary>Filtre de Rempart portant cet identifiant (refus lu dans le journal de sécurité).</summary>
    public PlannedFilter? FindFilter(ulong id) => Volatile.Read(ref _filters).GetValueOrDefault(id) ?? Companion?.Invoke(id);

    /// <summary>
    /// Filtres de Rempart posés par une autre session (adresses dangereuses, programmes coupés) : leurs refus passaient pour ceux
    /// d'un autre pare-feu et n'étaient notés nulle part. Appelé depuis un thread de Windows : rester bref.
    /// </summary>
    public Func<ulong, PlannedFilter?>? Companion { get; set; }

    /// <summary>Dernier refus signalé par les événements du moteur : s'ils se taisent, le service lit le journal de sécurité.</summary>
    public DateTime LastEngineDropUtc { get; private set; }

    public void Dispose()
    {
        lock (_lock)
        {
            if (_engine != IntPtr.Zero)
            {
                if (_subscription != IntPtr.Zero)
                {
                    FwpmNetEventUnsubscribe0(_engine, _subscription);
                    _subscription = IntPtr.Zero;
                }

                if (!_dynamic)
                {
                    // Session ordinaire : rien ne part tout seul, on nettoie à la main.
                    foreach (ulong id in _filters.Keys)
                    {
                        FwpmFilterDeleteById0(_engine, id);
                    }

                    Guid key = _subLayer;
                    FwpmSubLayerDeleteByKey0(_engine, ref key);
                }

                FwpmEngineClose0(_engine); // session dynamique : Windows retire tous les filtres
                _engine = IntPtr.Zero;
            }

            OwnSubLayers.TryRemove(_subLayer, out _);
            Volatile.Write(ref _filters, new Dictionary<ulong, PlannedFilter>());
            Status = "Arrêté";
        }
    }
}
