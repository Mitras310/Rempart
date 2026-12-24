using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using static Rempart.Service.Native.WfpNative;

namespace Rempart.Service.Network;

/// <summary>
/// Pare-feu Rempart basé sur Windows Filtering Platform, en session DYNAMIQUE : si le service s'arrête ou plante,
/// Windows retire automatiquement tous nos filtres (impossible de « casser » le réseau du PC).
/// </summary>
public sealed class WfpFirewall : IDisposable
{
    private static readonly Guid DefaultSubLayer = new("5e9a1f3c-7b2d-4c8e-9a61-2f7d3b4c5a60");
    private Guid SubLayerKey = DefaultSubLayer;

    private readonly object _lock = new();
    private readonly Dictionary<string, List<ulong>> _appFilters = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<ulong>> _ipFilters = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>À quoi sert chaque filtre posé : quand Windows signale un refus, il n'en donne que le numéro.</summary>
    private readonly ConcurrentDictionary<ulong, BlockedTarget> _targets = new();
    private IntPtr _engine;

    public bool IsAvailable => _engine != IntPtr.Zero;

    /// <summary>Filtre portant ce numéro, ou null s'il n'est pas à nous (appelé à chaque refus de Windows : sans verrou).</summary>
    internal BlockedTarget? Find(ulong id) => _targets.TryGetValue(id, out var target) ? target : null;

    /// <summary>Les filtres sont posés dans l'ordre : programme = 2 sortants puis 2 entrants, adresse = 1 sortant puis 1 entrant.</summary>
    private void Remember(List<ulong> ids, string name, bool program)
    {
        for (int i = 0; i < ids.Count; i++)
        {
            _targets[ids[i]] = new BlockedTarget(name, program, Outgoing: i < ids.Count / 2);
        }
    }

    private void Remove(List<ulong> ids)
    {
        foreach (ulong id in ids)
        {
            FwpmFilterDeleteById0(_engine, id);
            _targets.TryRemove(id, out _);
        }
    }

    public string Status { get; private set; } = "Non démarré";

    public IReadOnlyCollection<string> BlockedApps
    {
        get
        {
            lock (_lock)
            {
                return _appFilters.Keys.ToList();
            }
        }
    }

    public IReadOnlyCollection<string> BlockedIps
    {
        get
        {
            lock (_lock)
            {
                return _ipFilters.Keys.ToList();
            }
        }
    }

    public bool Start()
    {
        lock (_lock)
        {
            if (_engine != IntPtr.Zero)
            {
                return true;
            }

            IntPtr name = Marshal.StringToHGlobalUni("Rempart");
            IntPtr description = Marshal.StringToHGlobalUni("Session dynamique du pare-feu Rempart");
            try
            {
                var session = new FWPM_SESSION0
                {
                    displayName = name,
                    displayDescription = description,
                    flags = FWPM_SESSION_FLAG_DYNAMIC,
                    txnWaitTimeoutInMSec = 5000
                };
                uint err = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, ref session, out _engine);
                if (err != 0)
                {
                    _engine = IntPtr.Zero;
                    Status = err == 5 ? "Droits administrateur requis" : $"Ouverture WFP impossible (0x{err:X8})";
                    return false;
                }

                var subLayer = new FWPM_SUBLAYER0
                {
                    subLayerKey = SubLayerKey,
                    displayName = name,
                    displayDescription = description,
                    weight = 0x7FFF
                };
                err = FwpmSubLayerAdd0(_engine, ref subLayer, IntPtr.Zero);
                if (err == FWP_E_ALREADY_EXISTS)
                {
                    // Tenue par une autre session (vérification, ancien processus) : ses filtres nous seraient refusés.
                    SubLayerKey = Guid.NewGuid();
                    subLayer.subLayerKey = SubLayerKey;
                    err = FwpmSubLayerAdd0(_engine, ref subLayer, IntPtr.Zero);
                }

                if (err == 0)
                {
                    WfpSession.OwnSubLayers[SubLayerKey] = 0;
                }

                if (err != 0)
                {
                    FwpmEngineClose0(_engine);
                    _engine = IntPtr.Zero;
                    Status = $"Création de la sous-couche WFP impossible (0x{err:X8})";
                    return false;
                }

                Status = "Actif (WFP, session dynamique)";
                return true;
            }
            finally
            {
                Marshal.FreeHGlobal(name);
                Marshal.FreeHGlobal(description);
            }
        }
    }

    public bool IsAppBlocked(string path)
    {
        lock (_lock)
        {
            return _appFilters.ContainsKey(path);
        }
    }

    /// <summary>Bloque tout trafic entrant et sortant (IPv4 + IPv6) de l'application.</summary>
    public void BlockApp(string path)
    {
        lock (_lock)
        {
            EnsureStarted();
            if (_appFilters.ContainsKey(path))
            {
                return;
            }

            uint err = FwpmGetAppIdFromFileName0(path, out IntPtr appId);
            if (err != 0)
            {
                throw new InvalidOperationException($"Identifiant d'application WFP introuvable pour {path} (0x{err:X8})");
            }

            var ids = new List<ulong>();
            try
            {
                var condition = new FWPM_FILTER_CONDITION0
                {
                    fieldKey = FWPM_CONDITION_ALE_APP_ID,
                    matchType = FWP_MATCH_EQUAL,
                    valueType = FWP_BYTE_BLOB_TYPE,
                    value = (ulong)appId.ToInt64()
                };
                string label = "Rempart - blocage " + Path.GetFileName(path);
                foreach (var layer in new[] { FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                             FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 })
                {
                    ids.Add(AddFilter(layer, label, condition));
                }
            }
            catch
            {
                foreach (ulong id in ids)
                {
                    FwpmFilterDeleteById0(_engine, id);
                }

                throw;
            }
            finally
            {
                FwpmFreeMemory0(ref appId);
            }

            _appFilters[path] = ids;
            Remember(ids, path, program: true);
        }
    }

    public bool UnblockApp(string path)
    {
        lock (_lock)
        {
            if (_engine == IntPtr.Zero || !_appFilters.Remove(path, out var ids))
            {
                return false;
            }

            Remove(ids);

            return true;
        }
    }

    public void BlockIp(string ipText)
    {
        if (!IPAddress.TryParse(ipText.Trim(), out var ip))
        {
            throw new ArgumentException("Adresse IP invalide : " + ipText);
        }

        string key = ip.ToString();
        lock (_lock)
        {
            EnsureStarted();
            if (_ipFilters.ContainsKey(key))
            {
                return;
            }

            var ids = new List<ulong>();
            IntPtr v6 = IntPtr.Zero;
            try
            {
                string label = "Rempart - IP bloquée " + key;
                if (ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    byte[] b = ip.GetAddressBytes();
                    uint hostOrder = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                    var condition = new FWPM_FILTER_CONDITION0
                    {
                        fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType = FWP_MATCH_EQUAL,
                        valueType = FWP_UINT32,
                        value = hostOrder
                    };
                    ids.Add(AddFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, label, condition));
                    ids.Add(AddFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, label, condition));
                }
                else
                {
                    v6 = Marshal.AllocHGlobal(16);
                    Marshal.Copy(ip.GetAddressBytes(), 0, v6, 16);
                    var condition = new FWPM_FILTER_CONDITION0
                    {
                        fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType = FWP_MATCH_EQUAL,
                        valueType = FWP_BYTE_ARRAY16_TYPE,
                        value = (ulong)v6.ToInt64()
                    };
                    ids.Add(AddFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, label, condition));
                    ids.Add(AddFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, label, condition));
                }
            }
            catch
            {
                foreach (ulong id in ids)
                {
                    FwpmFilterDeleteById0(_engine, id);
                }

                throw;
            }
            finally
            {
                if (v6 != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(v6);
                }
            }

            _ipFilters[key] = ids;
            Remember(ids, key, program: false);
        }
    }

    public bool UnblockIp(string ipText)
    {
        string key = IPAddress.TryParse(ipText.Trim(), out var ip) ? ip.ToString() : ipText.Trim();
        lock (_lock)
        {
            if (_engine == IntPtr.Zero || !_ipFilters.Remove(key, out var ids))
            {
                return false;
            }

            Remove(ids);

            return true;
        }
    }

    private void EnsureStarted()
    {
        if (_engine == IntPtr.Zero)
        {
            throw new InvalidOperationException("Pare-feu indisponible : " + Status);
        }
    }

    private ulong AddFilter(Guid layer, string label, FWPM_FILTER_CONDITION0 condition)
    {
        IntPtr name = Marshal.StringToHGlobalUni(label);
        IntPtr description = Marshal.StringToHGlobalUni("Rempart Antivirus");
        IntPtr conditionPtr = Marshal.AllocHGlobal(Marshal.SizeOf<FWPM_FILTER_CONDITION0>());
        try
        {
            Marshal.StructureToPtr(condition, conditionPtr, false);
            var filter = new FWPM_FILTER0
            {
                filterKey = Guid.NewGuid(),
                displayName = name,
                displayDescription = description,
                layerKey = layer,
                subLayerKey = SubLayerKey,
                weightType = FWP_UINT8,
                weightValue = 15,
                numFilterConditions = 1,
                filterCondition = conditionPtr,
                actionType = FWP_ACTION_BLOCK
            };
            uint err = FwpmFilterAdd0(_engine, ref filter, IntPtr.Zero, out ulong id);
            if (err != 0)
            {
                throw new InvalidOperationException($"Ajout du filtre WFP refusé (0x{err:X8})");
            }

            return id;
        }
        finally
        {
            Marshal.FreeHGlobal(conditionPtr);
            Marshal.FreeHGlobal(name);
            Marshal.FreeHGlobal(description);
        }
    }

    public void Dispose()
    {
        lock (_lock)
        {
            if (_engine != IntPtr.Zero)
            {
                // Session dynamique : la fermeture supprime tous les filtres et la sous-couche.
                FwpmEngineClose0(_engine);
                _engine = IntPtr.Zero;
            }

            _appFilters.Clear();
            _ipFilters.Clear();
            _targets.Clear();
            Status = "Arrêté";
        }
    }
}

/// <summary>Ce que vise un filtre de <see cref="WfpFirewall"/> : un programme (son chemin) ou une adresse.</summary>
internal readonly record struct BlockedTarget(string Name, bool Program, bool Outgoing);
