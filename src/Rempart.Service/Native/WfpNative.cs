using System.Runtime.InteropServices;

namespace Rempart.Service.Native;

/// <summary>
/// Interop Windows Filtering Platform (fwpuclnt.dll) en mode utilisateur : aucun pilote requis.
/// Structures x64 décrites avec des décalages explicites (vérifiés par rapport à fwpmtypes.h).
/// </summary>
internal static class WfpNative
{
    public const uint RPC_C_AUTHN_WINNT = 10;
    public const uint FWPM_SESSION_FLAG_DYNAMIC = 0x00000001;
    public const int FWP_MATCH_EQUAL = 0;
    public const uint FWP_ACTION_BLOCK = 0x00000001 | 0x00001000;
    public const uint FWP_ACTION_PERMIT = 0x00000002 | 0x00001000;

    public const int FWP_MATCH_RANGE = 5;
    public const int FWP_MATCH_FLAGS_ALL_SET = 6;
    public const uint FWP_CONDITION_FLAG_IS_LOOPBACK = 0x00000001;
    public const int FWP_V4_ADDR_MASK = 0x100;
    public const int FWP_V6_ADDR_MASK = 0x101;
    public const int FWP_RANGE_TYPE = 0x102;

    public const int FWPM_ENGINE_COLLECT_NET_EVENTS = 0;
    public const int FWPM_NET_EVENT_TYPE_CLASSIFY_DROP = 3;

    public const int FWP_EMPTY = 0;
    public const int FWP_UINT8 = 1;
    public const int FWP_UINT16 = 2;
    public const int FWP_UINT32 = 3;
    public const int FWP_UINT64 = 4;
    public const int FWP_BYTE_ARRAY16_TYPE = 11;
    public const int FWP_BYTE_BLOB_TYPE = 12;

    public static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    public static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    public static readonly Guid FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 = new("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
    public static readonly Guid FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 = new("a3b42c97-9f04-4672-b87e-cee9c483257f");

    public static readonly Guid FWPM_CONDITION_ALE_APP_ID = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    public static readonly Guid FWPM_CONDITION_IP_PROTOCOL = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    public static readonly Guid FWPM_CONDITION_IP_LOCAL_PORT = new("0c1ba1af-5765-453f-af22-a8f791ac775b");
    public static readonly Guid FWPM_CONDITION_IP_REMOTE_PORT = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    public static readonly Guid FWPM_CONDITION_FLAGS = new("632ce23b-5167-435c-86d7-e903684aa80c");
    public static readonly Guid FWPM_CONDITION_IP_REMOTE_ADDRESS = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");

    [StructLayout(LayoutKind.Explicit, Size = 72)]
    public struct FWPM_SESSION0
    {
        [FieldOffset(0)] public Guid sessionKey;
        [FieldOffset(16)] public IntPtr displayName;
        [FieldOffset(24)] public IntPtr displayDescription;
        [FieldOffset(32)] public uint flags;
        [FieldOffset(36)] public uint txnWaitTimeoutInMSec;
        [FieldOffset(40)] public uint processId;
        [FieldOffset(48)] public IntPtr sid;
        [FieldOffset(56)] public IntPtr username;
        [FieldOffset(64)] public int kernelMode;
    }

    [StructLayout(LayoutKind.Explicit, Size = 72)]
    public struct FWPM_SUBLAYER0
    {
        [FieldOffset(0)] public Guid subLayerKey;
        [FieldOffset(16)] public IntPtr displayName;
        [FieldOffset(24)] public IntPtr displayDescription;
        [FieldOffset(32)] public uint flags;
        [FieldOffset(40)] public IntPtr providerKey;
        [FieldOffset(48)] public uint providerDataSize;
        [FieldOffset(56)] public IntPtr providerData;
        [FieldOffset(64)] public ushort weight;
    }

    [StructLayout(LayoutKind.Explicit, Size = 40)]
    public struct FWPM_FILTER_CONDITION0
    {
        [FieldOffset(0)] public Guid fieldKey;
        [FieldOffset(16)] public int matchType;
        [FieldOffset(24)] public int valueType;
        [FieldOffset(32)] public ulong value;
    }

    [StructLayout(LayoutKind.Explicit, Size = 200)]
    public struct FWPM_FILTER0
    {
        [FieldOffset(0)] public Guid filterKey;
        [FieldOffset(16)] public IntPtr displayName;
        [FieldOffset(24)] public IntPtr displayDescription;
        [FieldOffset(32)] public uint flags;
        [FieldOffset(40)] public IntPtr providerKey;
        [FieldOffset(48)] public uint providerDataSize;
        [FieldOffset(56)] public IntPtr providerData;
        [FieldOffset(64)] public Guid layerKey;
        [FieldOffset(80)] public Guid subLayerKey;
        [FieldOffset(96)] public int weightType;
        [FieldOffset(104)] public ulong weightValue;
        [FieldOffset(112)] public uint numFilterConditions;
        [FieldOffset(120)] public IntPtr filterCondition;
        [FieldOffset(128)] public uint actionType;
        [FieldOffset(132)] public Guid actionFilterType;
        [FieldOffset(152)] public ulong rawContext;
        [FieldOffset(160)] public ulong rawContextHigh;
        [FieldOffset(168)] public IntPtr reserved;
        [FieldOffset(176)] public ulong filterId;
        [FieldOffset(184)] public int effectiveWeightType;
        [FieldOffset(192)] public ulong effectiveWeightValue;
    }

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    public static extern uint FwpmEngineOpen0(string? serverName, uint authnService, IntPtr authIdentity, ref FWPM_SESSION0 session,
        out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FWPM_SUBLAYER0 subLayer, IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FWPM_FILTER0 filter, IntPtr sd, out ulong id);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterGetById0(IntPtr engineHandle, ulong id, out IntPtr filter);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    public static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);

    [DllImport("fwpuclnt.dll")]
    public static extern void FwpmFreeMemory0(ref IntPtr p);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    /// <summary>FWP_VALUE0 : type à 0, valeur à 8 (16 octets).</summary>
    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmEngineSetOption0(IntPtr engineHandle, int option, IntPtr newValue);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    public delegate void NetEventCallback(IntPtr context, IntPtr netEvent);

    /// <summary>FWPM_NET_EVENT_SUBSCRIPTION0 (32 octets) : enumTemplate à 0, flags à 8, sessionKey à 12.</summary>
    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmNetEventSubscribe1(IntPtr engineHandle, IntPtr subscription, NetEventCallback callback, IntPtr context, out IntPtr handle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmNetEventUnsubscribe0(IntPtr engineHandle, IntPtr handle);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);

    /// <summary>Énumération de TOUS les filtres posés dans Windows (modèle nul) : sert au gardien anti-sabotage.</summary>
    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterCreateEnumHandle0(IntPtr engineHandle, IntPtr enumTemplate, out IntPtr enumHandle);

    /// <summary>entries : tableau de pointeurs FWPM_FILTER0*, à libérer par FwpmFreeMemory0.</summary>
    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterEnum0(IntPtr engineHandle, IntPtr enumHandle, uint numEntriesRequested, out IntPtr entries, out uint numEntriesReturned);

    [DllImport("fwpuclnt.dll")]
    public static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engineHandle, IntPtr enumHandle);

    public const uint FWPM_FILTER_FLAG_PERSISTENT = 0x00000001;
    public const uint FWP_E_FILTER_NOT_FOUND = 0x80320003;
    public const uint FWP_E_ALREADY_EXISTS = 0x80320009;
    public const uint FWP_E_WRONG_SESSION = 0x8032000C;
    public const uint FWP_E_DYNAMIC_SESSION_IN_PROGRESS = 0x8032000B;

    /// <summary>MS_FWP_DIRECTION_IN : sens « entrant » dans FWPM_NET_EVENT_CLASSIFY_DROP1.msFwpDirection.</summary>
    public const uint MS_FWP_DIRECTION_IN = 0x3900;

    public static string Describe(uint err) => err switch
    {
        5 => "droits administrateur requis",
        FWP_E_WRONG_SESSION => "objet tenu par une autre session",
        FWP_E_DYNAMIC_SESSION_IN_PROGRESS => "interdit depuis une session dynamique",
        FWP_E_ALREADY_EXISTS => "déjà présent",
        FWP_E_FILTER_NOT_FOUND => "filtre introuvable",
        0x80320025 => "poids refusé",
        0x80320016 => "type de condition refusé",
        0x8032000F => "transaction annulée",
        _ => $"0x{err:X8}"
    };
}
