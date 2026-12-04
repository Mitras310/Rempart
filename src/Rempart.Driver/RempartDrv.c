/*
 * Rempart - pilote noyau (minifiltre du système de fichiers), rempartdrv.sys
 *
 * Quatre protections, toutes pilotées par le service Rempart via un port de communication :
 *
 *  1. Blocage AVANT exécution : PsSetCreateProcessNotifyRoutineEx est appelé pendant la création de chaque
 *     processus, avant sa première instruction. Le pilote demande le verdict du service (délai maximal
 *     RP_VERDICT_TIMEOUT_MS) et refuse la création (STATUS_ACCESS_DENIED) si le service le demande.
 *     Sans réponse (service absent, occupé, arrêté) : le processus démarre — jamais de blocage du PC.
 *
 *  2. Autodéfense : ObRegisterCallbacks retire des poignées ouvertes sur le processus du service (et ses threads)
 *     les droits d'arrêt, de suspension, d'injection et d'écriture mémoire. Seuls le service lui-même, le noyau
 *     et le gestionnaire de services (arrêt normal par services.exe) gardent tous les droits.
 *
 *  3. Protection des fichiers : refus de toute ouverture en écriture / suppression / modification des droits
 *     dans les dossiers déclarés par le service (C:\Program Files\Rempart, C:\ProgramData\Rempart), sauf pour
 *     le service lui-même et le noyau.
 *
 *  4. Forteresse : refus de modifier les clés de registre du service et du pilote, refus d'être déchargé ou détaché
 *     pendant que le service le lui confie (sauf maintenance autorisée), port réservé à l'exécutable du service.
 *
 * Toutes les protections sont désactivées automatiquement dès que le service se déconnecte (arrêt normal,
 * mise à jour par install.ps1) : le pilote ne protège que ce que le service lui confie.
 *
 * Chargement : uniquement sur une machine de test (VM) en mode « test signing » (bcdedit /set testsigning on).
 */

#include <fltKernel.h>
#include <ntstrsafe.h>
#include "RempartProtocol.h"

#define RP_TAG 'trpR'   /* « Rprt » dans les outils d'analyse mémoire */

/* Droits d'accès retirés pour l'autodéfense (définis ici : tous ne sont pas exposés par les en-têtes noyau). */
#define RP_PROCESS_TERMINATE        0x0001
#define RP_PROCESS_CREATE_THREAD    0x0002
#define RP_PROCESS_VM_OPERATION     0x0008
#define RP_PROCESS_VM_WRITE         0x0020
#define RP_PROCESS_SUSPEND_RESUME   0x0800
#define RP_PROCESS_DUP_HANDLE       0x0040
#define RP_PROCESS_CREATE_PROCESS   0x0080
#define RP_PROCESS_SET_QUOTA        0x0100
#define RP_PROCESS_SET_INFORMATION  0x0200
#define RP_THREAD_TERMINATE         0x0001
#define RP_THREAD_SUSPEND_RESUME    0x0002
#define RP_THREAD_SET_CONTEXT       0x0010
#define RP_THREAD_SET_INFORMATION   0x0020

#define RP_PROCESS_STRIP (RP_PROCESS_TERMINATE | RP_PROCESS_CREATE_THREAD | RP_PROCESS_VM_OPERATION | \
                          RP_PROCESS_VM_WRITE | RP_PROCESS_SUSPEND_RESUME)
/* Le service perd aussi les voies détournées (duplication de poignées, quotas, parent usurpé). */
#define RP_SERVICE_STRIP (RP_PROCESS_STRIP | RP_PROCESS_DUP_HANDLE | RP_PROCESS_CREATE_PROCESS | RP_PROCESS_SET_QUOTA | \
                          RP_PROCESS_SET_INFORMATION)
#define RP_THREAD_STRIP  (RP_THREAD_TERMINATE | RP_THREAD_SUSPEND_RESUME | RP_THREAD_SET_CONTEXT | RP_THREAD_SET_INFORMATION)

/* Ouverture « avec intention d'écrire » dans un dossier protégé. */
#define RP_WRITE_ACCESS (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | \
                         DELETE | WRITE_DAC | WRITE_OWNER | MAXIMUM_ALLOWED | GENERIC_WRITE | GENERIC_ALL)

#define RP_SYSTEM_PID 4

/* Seul exécutable admis à se connecter au port (chemin sous \Device\<volume>). */
#define RP_SERVICE_IMAGE L"\\Program Files\\Rempart\\Rempart.Service.exe"

/* Exportées par le noyau depuis Windows 8.1, absentes des en-têtes publics. */
NTKERNELAPI BOOLEAN PsIsProtectedProcess(_In_ PEPROCESS Process);
NTKERNELAPI BOOLEAN PsIsProtectedProcessLight(_In_ PEPROCESS Process);

/* Journal noyau (DbgView / WinDbg) : messages en ASCII, toujours au moins un argument. */
#define RpLog(level, fmt, ...) DbgPrintEx(DPFLTR_IHVDRIVER_ID, (level), "Rempart: " fmt "\n", __VA_ARGS__)

typedef struct _RP_GLOBALS
{
    PFLT_FILTER Filter;
    PFLT_PORT ServerPort;
    PFLT_PORT ClientPort;               /* protégé par PortLock */
    EX_PUSH_LOCK PortLock;

    PVOID ObRegistrationHandle;
    BOOLEAN ProcessNotifyRegistered;
    BOOLEAN RegistryCallbackRegistered;
    LARGE_INTEGER RegistryCookie;

    volatile LONG ProtectedPid;         /* service Rempart */
    volatile LONG TrustedPid;           /* services.exe */
    volatile LONG Flags;                /* RP_FLAG_* */
    volatile LONG Extra[RP_MAX_EXTRA_PROTECTED];    /* interfaces de Rempart */

    EX_PUSH_LOCK ConfigLock;            /* protège les chemins */
    ULONG PathCount;
    UNICODE_STRING Paths[RP_MAX_PROTECTED_PATHS];
    WCHAR PathBuffers[RP_MAX_PROTECTED_PATHS][RP_MAX_PROTECTED_PATH_CHARS];
} RP_GLOBALS;

static RP_GLOBALS Globals;

DRIVER_INITIALIZE DriverEntry;
static NTSTATUS RpUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);
static NTSTATUS RpQueryTeardown(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags);
static FLT_PREOP_CALLBACK_STATUS RpPreCreate(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                             _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);
static NTSTATUS RpPortConnect(_In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerPortCookie,
                              _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext, _In_ ULONG SizeOfContext,
                              _Outptr_result_maybenull_ PVOID *ConnectionCookie);
static VOID RpPortDisconnect(_In_opt_ PVOID ConnectionCookie);
static NTSTATUS RpPortMessage(_In_opt_ PVOID PortCookie, _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
                              _In_ ULONG InputBufferLength, _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
                              _In_ ULONG OutputBufferLength, _Out_ PULONG ReturnOutputBufferLength);
static VOID RpProcessNotify(_Inout_ PEPROCESS Process, _In_ HANDLE ProcessId, _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo);
static OB_PREOP_CALLBACK_STATUS RpPreHandle(_In_ PVOID RegistrationContext, _Inout_ POB_PRE_OPERATION_INFORMATION Info);
static EX_CALLBACK_FUNCTION RpRegistry;

#ifdef ALLOC_PRAGMA
#pragma alloc_text(INIT, DriverEntry)
#pragma alloc_text(PAGE, RpUnload)
#pragma alloc_text(PAGE, RpQueryTeardown)
#pragma alloc_text(PAGE, RpPortConnect)
#pragma alloc_text(PAGE, RpPortDisconnect)
#pragma alloc_text(PAGE, RpPortMessage)
#pragma alloc_text(PAGE, RpProcessNotify)
#endif

static const FLT_OPERATION_REGISTRATION Callbacks[] =
{
    { IRP_MJ_CREATE, 0, RpPreCreate, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION FilterRegistration =
{
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP, /* « sc stop » ignoré ; fltmc unload passe par RpUnload, qui décide */
    NULL,                       /* Contexts */
    Callbacks,
    RpUnload,
    NULL,                       /* InstanceSetup : attachement à tous les volumes */
    RpQueryTeardown,
    NULL, NULL, NULL, NULL, NULL
};

/* ------------------------------------------------------------------ utilitaires */

static BOOLEAN RpIsActive(_In_ LONG flag)
{
    return (Globals.Flags & flag) != 0 && Globals.ProtectedPid != 0;
}

/* Déchargement ou détachement refusé : le service confie sa protection au pilote et aucune maintenance n'est en cours. */
static BOOLEAN RpRefusesUnload(VOID)
{
    return RpIsActive(RP_FLAG_PROTECT_SELF) && (Globals.Flags & RP_FLAG_ALLOW_UNLOAD) == 0;
}

static VOID RpCopyUnicode(_Out_writes_(capacity) PWCH dest, _In_ USHORT capacity, _Out_ PUSHORT length, _In_opt_ PCUNICODE_STRING source)
{
    *length = 0;
    dest[0] = L'\0';
    if (source == NULL || source->Buffer == NULL || source->Length == 0)
    {
        return;
    }

    USHORT chars = (USHORT)(source->Length / sizeof(WCHAR));
    if (chars > (USHORT)(capacity - 1))
    {
        chars = (USHORT)(capacity - 1);   /* tronqué : le service le sait (longueur maximale atteinte) */
    }

    RtlCopyMemory(dest, source->Buffer, chars * sizeof(WCHAR));
    dest[chars] = L'\0';
    *length = chars;
}

/* Vrai si le nom (chemin NT normalisé) est un dossier protégé ou se trouve dedans. */
static BOOLEAN RpMatchesProtectedPath(_In_ PCUNICODE_STRING name)
{
    BOOLEAN hit = FALSE;
    FltAcquirePushLockShared(&Globals.ConfigLock);
    for (ULONG i = 0; i < Globals.PathCount && !hit; i++)
    {
        PCUNICODE_STRING prefix = &Globals.Paths[i];
        if (prefix->Length == 0 || name->Length < prefix->Length)
        {
            continue;
        }

        if (RtlPrefixUnicodeString(prefix, name, TRUE))
        {
            /* Égalité exacte (le dossier lui-même) ou élément situé dessous (séparateur juste après le préfixe). */
            hit = (BOOLEAN)(name->Length == prefix->Length || name->Buffer[prefix->Length / sizeof(WCHAR)] == L'\\');
        }
    }

    FltReleasePushLock(&Globals.ConfigLock);
    return hit;
}

static VOID RpApplyConfig(_In_ const RP_COMMAND *cmd)
{
    ULONG count = cmd->PathCount > RP_MAX_PROTECTED_PATHS ? RP_MAX_PROTECTED_PATHS : cmd->PathCount;

    FltAcquirePushLockExclusive(&Globals.ConfigLock);
    Globals.PathCount = 0;
    for (ULONG i = 0; i < count; i++)
    {
        size_t chars = 0;
        if (!NT_SUCCESS(RtlStringCchLengthW(cmd->Paths[i], RP_MAX_PROTECTED_PATH_CHARS, &chars)) || chars < 4)
        {
            continue;   /* chemin non terminé ou trop court : ignoré */
        }

        while (chars > 0 && cmd->Paths[i][chars - 1] == L'\\')
        {
            chars--;    /* le dossier est stocké sans séparateur final */
        }

        ULONG slot = Globals.PathCount;
        RtlCopyMemory(Globals.PathBuffers[slot], cmd->Paths[i], chars * sizeof(WCHAR));
        Globals.PathBuffers[slot][chars] = L'\0';
        Globals.Paths[slot].Buffer = Globals.PathBuffers[slot];
        Globals.Paths[slot].Length = (USHORT)(chars * sizeof(WCHAR));
        Globals.Paths[slot].MaximumLength = (USHORT)sizeof(Globals.PathBuffers[slot]);
        Globals.PathCount++;
    }

    FltReleasePushLock(&Globals.ConfigLock);

    for (ULONG i = 0; i < RP_MAX_EXTRA_PROTECTED; i++)
    {
        InterlockedExchange(&Globals.Extra[i], (LONG)cmd->ExtraProtected[i]);
    }

    InterlockedExchange(&Globals.TrustedPid, (LONG)cmd->TrustedProcessId);
    InterlockedExchange(&Globals.ProtectedPid, (LONG)cmd->ProtectedProcessId);
    InterlockedExchange(&Globals.Flags, (LONG)cmd->Flags);
    RpLog(DPFLTR_INFO_LEVEL, "configuration: service pid %lu, flags 0x%lx, %lu protected folder(s)",
          cmd->ProtectedProcessId, cmd->Flags, Globals.PathCount);
}

/* ------------------------------------------------------------------ 1. blocage avant exécution */

static VOID RpProcessNotify(_Inout_ PEPROCESS Process, _In_ HANDLE ProcessId, _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    UNREFERENCED_PARAMETER(Process);
    PAGED_CODE();

    ULONG pid = HandleToULong(ProcessId);
    if (CreateInfo == NULL)
    {
        /* Fin d'un processus : si c'est le service, l'autodéfense n'a plus d'objet. */
        if (pid != 0 && (LONG)pid == Globals.ProtectedPid)
        {
            InterlockedExchange(&Globals.ProtectedPid, 0);
        }

        for (ULONG i = 0; i < RP_MAX_EXTRA_PROTECTED; i++)
        {
            InterlockedCompareExchange(&Globals.Extra[i], 0, (LONG)pid);
        }

        return;
    }

    if (!RpIsActive(RP_FLAG_BLOCK_PROCESSES))
    {
        return;
    }

    ULONG creator = HandleToULong(CreateInfo->CreatingThreadId.UniqueProcess);
    if ((LONG)creator == Globals.ProtectedPid || creator == RP_SYSTEM_PID || creator == 0)
    {
        return;     /* créé par le service lui-même ou par le noyau : jamais d'aller-retour (évite tout interblocage) */
    }

    RP_PROCESS_CREATE *msg = (RP_PROCESS_CREATE *)ExAllocatePool2(POOL_FLAG_PAGED, sizeof(RP_PROCESS_CREATE), RP_TAG);
    if (msg == NULL)
    {
        return;
    }

    msg->Type = RpMsgProcessCreate;
    msg->ProcessId = pid;
    msg->ParentProcessId = HandleToULong(CreateInfo->ParentProcessId);
    msg->CreatingProcessId = creator;
    msg->CreatingThreadId = HandleToULong(CreateInfo->CreatingThreadId.UniqueThread);
    RpCopyUnicode(msg->ImagePath, RP_MAX_PATH_CHARS, &msg->ImagePathLength, CreateInfo->ImageFileName);
    RpCopyUnicode(msg->CommandLine, RP_MAX_CMDLINE_CHARS, &msg->CommandLineLength, CreateInfo->CommandLine);

    RP_VERDICT verdict = { 1, 0 };
    ULONG replyLength = sizeof(verdict);
    LARGE_INTEGER timeout;
    timeout.QuadPart = -10000LL * RP_VERDICT_TIMEOUT_MS;   /* relatif, unités de 100 ns */

    NTSTATUS status = STATUS_PORT_DISCONNECTED;
    FltAcquirePushLockShared(&Globals.PortLock);
    if (Globals.ClientPort != NULL)
    {
        status = FltSendMessage(Globals.Filter, &Globals.ClientPort, msg, sizeof(RP_PROCESS_CREATE),
                                &verdict, &replyLength, &timeout);
    }

    FltReleasePushLock(&Globals.PortLock);

    /* STATUS_TIMEOUT est un code de réussite pour NT_SUCCESS : seule une vraie réponse peut bloquer. */
    if (status == STATUS_SUCCESS && replyLength >= sizeof(ULONG) && verdict.Allow == 0)
    {
        CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
        RpLog(DPFLTR_WARNING_LEVEL, "process %lu creation denied by the service", pid);
    }
    else if (status == STATUS_TIMEOUT)
    {
        RpLog(DPFLTR_INFO_LEVEL, "no verdict for process %lu in time: allowed", pid);
    }

    ExFreePoolWithTag(msg, RP_TAG);
}

/* ------------------------------------------------------------------ 2. autodéfense */

static OB_PREOP_CALLBACK_STATUS RpPreHandle(_In_ PVOID RegistrationContext, _Inout_ POB_PRE_OPERATION_INFORMATION Info)
{
    UNREFERENCED_PARAMETER(RegistrationContext);

    if (Info->KernelHandle || !RpIsActive(RP_FLAG_PROTECT_SELF))
    {
        return OB_PREOP_SUCCESS;
    }

    LONG protectedPid = Globals.ProtectedPid;
    BOOLEAN isProcess = (BOOLEAN)(Info->ObjectType == *PsProcessType);
    ULONG targetPid = isProcess
        ? HandleToULong(PsGetProcessId((PEPROCESS)Info->Object))
        : HandleToULong(PsGetThreadProcessId((PETHREAD)Info->Object));
    BOOLEAN isService = (BOOLEAN)((LONG)targetPid == protectedPid);
    BOOLEAN isInterface = FALSE;
    for (ULONG i = 0; i < RP_MAX_EXTRA_PROTECTED && !isService && !isInterface; i++)
    {
        isInterface = (BOOLEAN)(targetPid != 0 && (LONG)targetPid == Globals.Extra[i]);
    }

    if (!isService && !isInterface)
    {
        return OB_PREOP_SUCCESS;
    }

    ULONG caller = HandleToULong(PsGetCurrentProcessId());
    if ((LONG)caller == protectedPid || caller == RP_SYSTEM_PID || (LONG)caller == Globals.TrustedPid || caller == targetPid)
    {
        return OB_PREOP_SUCCESS;
    }

    /* Processus protégés de Windows (csrss, lsass...) : Windows en répond, les gêner déstabiliserait le PC. */
    if (PsIsProtectedProcess(PsGetCurrentProcess()) || PsIsProtectedProcessLight(PsGetCurrentProcess()))
    {
        return OB_PREOP_SUCCESS;
    }

    ACCESS_MASK strip = !isProcess ? RP_THREAD_STRIP : isService ? RP_SERVICE_STRIP : RP_PROCESS_STRIP;
    if (Info->Operation == OB_OPERATION_HANDLE_CREATE)
    {
        Info->Parameters->CreateHandleInformation.DesiredAccess &= ~strip;
    }
    else if (Info->Operation == OB_OPERATION_HANDLE_DUPLICATE)
    {
        Info->Parameters->DuplicateHandleInformation.DesiredAccess &= ~strip;
    }

    return OB_PREOP_SUCCESS;
}

/* ------------------------------------------------------------------ 3. protection des fichiers */

static FLT_PREOP_CALLBACK_STATUS RpPreCreate(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                             _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;

    if (!RpIsActive(RP_FLAG_PROTECT_FILES) || Globals.PathCount == 0)
    {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (Data->RequestorMode == KernelMode ||
        FlagOn(Data->Iopb->OperationFlags, SL_OPEN_PAGING_FILE) ||
        (Data->Iopb->TargetFileObject != NULL && FlagOn(Data->Iopb->TargetFileObject->Flags, FO_VOLUME_OPEN)))
    {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* Filtre rapide (aucune requête de nom) : la grande majorité des ouvertures sont en lecture seule. */
    ACCESS_MASK access = Data->Iopb->Parameters.Create.SecurityContext != NULL
        ? Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess
        : 0;
    ULONG options = Data->Iopb->Parameters.Create.Options;
    ULONG disposition = (options >> 24) & 0xFF;
    BOOLEAN writeIntent = (BOOLEAN)((access & RP_WRITE_ACCESS) != 0 ||
                                    disposition != FILE_OPEN ||
                                    FlagOn(options, FILE_DELETE_ON_CLOSE));
    if (!writeIntent)
    {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    ULONG requestor = FltGetRequestorProcessId(Data);
    if ((LONG)requestor == Globals.ProtectedPid || requestor == RP_SYSTEM_PID)
    {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);
    if (!NT_SUCCESS(status))
    {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;   /* nom introuvable : on laisse passer (jamais de blocage aveugle) */
    }

    BOOLEAN deny = RpMatchesProtectedPath(&nameInfo->Name);
    if (deny)
    {
        RpLog(DPFLTR_WARNING_LEVEL, "write denied in a protected folder (process %lu): %wZ", requestor, &nameInfo->Name);
    }

    FltReleaseFileNameInformation(nameInfo);

    if (deny)
    {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

/* ------------------------------------------------------------------ 4. clés de registre du service et du pilote */

/* Vrai pour ...\Services\Rempart, ...\Services\RempartDrv et ce qu'elles contiennent. */
static BOOLEAN RpIsOwnServiceKey(_In_ PCUNICODE_STRING name)
{
    static const UNICODE_STRING machine = RTL_CONSTANT_STRING(L"\\REGISTRY\\MACHINE\\SYSTEM\\");
    static const UNICODE_STRING marker = RTL_CONSTANT_STRING(L"\\Services\\Rempart");
    static const UNICODE_STRING suffix = RTL_CONSTANT_STRING(L"Drv");

    if (!RtlPrefixUnicodeString(&machine, name, TRUE) || name->Length < machine.Length + marker.Length)
    {
        return FALSE;
    }

    USHORT chars = (USHORT)(name->Length / sizeof(WCHAR));
    USHORT markerChars = (USHORT)(marker.Length / sizeof(WCHAR));

    /* \REGISTRY\MACHINE\SYSTEM\<ControlSet>\Services\Rempart... : le marqueur suit exactement un composant. */
    USHORT i = (USHORT)(machine.Length / sizeof(WCHAR));
    while (i < chars && name->Buffer[i] != L'\\')
    {
        i++;
    }

    if ((ULONG)i + markerChars > chars)
    {
        return FALSE;
    }

    UNICODE_STRING part;
    part.Buffer = name->Buffer + i;
    part.Length = marker.Length;
    part.MaximumLength = marker.Length;
    if (!RtlEqualUnicodeString(&part, &marker, TRUE))
    {
        return FALSE;
    }

    i = (USHORT)(i + markerChars);
    if (i == chars || name->Buffer[i] == L'\\')
    {
        return TRUE;
    }

    USHORT suffixChars = (USHORT)(suffix.Length / sizeof(WCHAR));
    if ((ULONG)i + suffixChars > chars)
    {
        return FALSE;
    }

    part.Buffer = name->Buffer + i;
    part.Length = suffix.Length;
    part.MaximumLength = suffix.Length;
    i = (USHORT)(i + suffixChars);
    return (BOOLEAN)(RtlEqualUnicodeString(&part, &suffix, TRUE) && (i == chars || name->Buffer[i] == L'\\'));
}

static NTSTATUS RpRegistry(_In_ PVOID CallbackContext, _In_opt_ PVOID Argument1, _In_opt_ PVOID Argument2)
{
    UNREFERENCED_PARAMETER(CallbackContext);
    if (Argument2 == NULL || !RpIsActive(RP_FLAG_PROTECT_REGISTRY) || ExGetPreviousMode() == KernelMode)
    {
        return STATUS_SUCCESS;
    }

    PVOID key = NULL;
    switch ((REG_NOTIFY_CLASS)(ULONG_PTR)Argument1)
    {
    case RegNtPreSetValueKey:
        key = ((PREG_SET_VALUE_KEY_INFORMATION)Argument2)->Object;
        break;
    case RegNtPreDeleteValueKey:
        key = ((PREG_DELETE_VALUE_KEY_INFORMATION)Argument2)->Object;
        break;
    case RegNtPreDeleteKey:
        key = ((PREG_DELETE_KEY_INFORMATION)Argument2)->Object;
        break;
    case RegNtPreRenameKey:
        key = ((PREG_RENAME_KEY_INFORMATION)Argument2)->Object;
        break;
    case RegNtPreSetKeySecurity:
        key = ((PREG_SET_KEY_SECURITY_INFORMATION)Argument2)->Object;
        break;
    default:
        return STATUS_SUCCESS;
    }

    ULONG caller = HandleToULong(PsGetCurrentProcessId());
    if (key == NULL || (LONG)caller == Globals.ProtectedPid || caller == RP_SYSTEM_PID || (LONG)caller == Globals.TrustedPid)
    {
        return STATUS_SUCCESS;
    }

    PCUNICODE_STRING name = NULL;
    if (!NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&Globals.RegistryCookie, key, NULL, &name, 0)) || name == NULL)
    {
        return STATUS_SUCCESS;
    }

    BOOLEAN deny = RpIsOwnServiceKey(name);
    CmCallbackReleaseKeyObjectIDEx(name);
    if (deny)
    {
        RpLog(DPFLTR_WARNING_LEVEL, "registry change denied on a Rempart service key (process %lu)", caller);
        return STATUS_ACCESS_DENIED;
    }

    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ port de communication */

/* Vrai si l'appelant est l'exécutable installé du service : \Device\<volume>\Program Files\Rempart\Rempart.Service.exe. */
static BOOLEAN RpCallerIsService(VOID)
{
    static const UNICODE_STRING device = RTL_CONSTANT_STRING(L"\\Device\\");
    static const UNICODE_STRING image = RTL_CONSTANT_STRING(RP_SERVICE_IMAGE);

    PUNICODE_STRING name = NULL;
    if (!NT_SUCCESS(SeLocateProcessImageName(PsGetCurrentProcess(), &name)) || name == NULL)
    {
        return FALSE;
    }

    BOOLEAN ok = FALSE;
    if (name->Buffer != NULL && name->Length > device.Length + image.Length && RtlPrefixUnicodeString(&device, name, TRUE))
    {
        USHORT start = (USHORT)((name->Length - image.Length) / sizeof(WCHAR));
        UNICODE_STRING tail;
        tail.Buffer = name->Buffer + start;
        tail.Length = image.Length;
        tail.MaximumLength = image.Length;
        ok = RtlEqualUnicodeString(&tail, &image, TRUE);
        for (USHORT i = (USHORT)(device.Length / sizeof(WCHAR)); ok && i < start; i++)
        {
            ok = (BOOLEAN)(name->Buffer[i] != L'\\');   /* un seul composant : la racine du volume */
        }
    }

    ExFreePool(name);
    return ok;
}


static NTSTATUS RpPortConnect(_In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerPortCookie,
                              _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext, _In_ ULONG SizeOfContext,
                              _Outptr_result_maybenull_ PVOID *ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    PAGED_CODE();

    *ConnectionCookie = NULL;
    if (!RpCallerIsService())
    {
        RpLog(DPFLTR_WARNING_LEVEL, "connection refused: process %lu is not the Rempart service", HandleToULong(PsGetCurrentProcessId()));
        return STATUS_ACCESS_DENIED;
    }

    FltAcquirePushLockExclusive(&Globals.PortLock);
    Globals.ClientPort = ClientPort;
    FltReleasePushLock(&Globals.PortLock);
    RpLog(DPFLTR_INFO_LEVEL, "service connected (process %lu)", HandleToULong(PsGetCurrentProcessId()));
    return STATUS_SUCCESS;
}

static VOID RpPortDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    PAGED_CODE();

    /* Plus de service : toutes les protections s'arrêtent (mise à jour, désinstallation, arrêt normal). */
    InterlockedExchange(&Globals.Flags, 0);
    InterlockedExchange(&Globals.ProtectedPid, 0);
    InterlockedExchange(&Globals.TrustedPid, 0);
    for (ULONG i = 0; i < RP_MAX_EXTRA_PROTECTED; i++)
    {
        InterlockedExchange(&Globals.Extra[i], 0);
    }

    FltAcquirePushLockExclusive(&Globals.PortLock);
    FltCloseClientPort(Globals.Filter, &Globals.ClientPort);
    FltReleasePushLock(&Globals.PortLock);
    RpLog(DPFLTR_INFO_LEVEL, "%s", "service disconnected: protections suspended");
}

static NTSTATUS RpPortMessage(_In_opt_ PVOID PortCookie, _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
                              _In_ ULONG InputBufferLength, _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
                              _In_ ULONG OutputBufferLength, _Out_ PULONG ReturnOutputBufferLength)
{
    UNREFERENCED_PARAMETER(PortCookie);
    PAGED_CODE();

    *ReturnOutputBufferLength = 0;
    if (InputBuffer == NULL || InputBufferLength < RP_COMMAND_V1_SIZE)
    {
        return STATUS_INVALID_PARAMETER;
    }

    /* Les tampons sont des adresses du processus appelant : vérification et copie sous protection. */
    RP_COMMAND *cmd = (RP_COMMAND *)ExAllocatePool2(POOL_FLAG_PAGED, sizeof(RP_COMMAND), RP_TAG);
    if (cmd == NULL)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    NTSTATUS status = STATUS_SUCCESS;
    ULONG size = InputBufferLength < sizeof(RP_COMMAND) ? RP_COMMAND_V1_SIZE : (ULONG)sizeof(RP_COMMAND);   /* le reste est déjà à zéro */
    __try
    {
        ProbeForRead(InputBuffer, size, sizeof(ULONG));
        RtlCopyMemory(cmd, InputBuffer, size);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        status = GetExceptionCode();
    }

    if (NT_SUCCESS(status))
    {
        switch (cmd->Type)
        {
        case RpCmdHello:
            break;
        case RpCmdSetConfig:
            RpApplyConfig(cmd);
            break;
        default:
            status = STATUS_INVALID_PARAMETER;
            break;
        }
    }

    ExFreePoolWithTag(cmd, RP_TAG);

    if (NT_SUCCESS(status) && OutputBuffer != NULL && OutputBufferLength >= sizeof(RP_COMMAND_REPLY))
    {
        RP_COMMAND_REPLY reply = { RP_PROTOCOL_VERSION, STATUS_SUCCESS };
        __try
        {
            ProbeForWrite(OutputBuffer, sizeof(RP_COMMAND_REPLY), sizeof(ULONG));
            RtlCopyMemory(OutputBuffer, &reply, sizeof(RP_COMMAND_REPLY));
            *ReturnOutputBufferLength = sizeof(RP_COMMAND_REPLY);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            status = GetExceptionCode();
        }
    }

    return status;
}

/* ------------------------------------------------------------------ chargement / déchargement */

static NTSTATUS RpQueryTeardown(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    PAGED_CODE();
    return RpRefusesUnload() ? STATUS_FLT_DO_NOT_DETACH : STATUS_SUCCESS;
}

static VOID RpCleanup(VOID)
{
    InterlockedExchange(&Globals.Flags, 0);

    if (Globals.RegistryCallbackRegistered)
    {
        CmUnRegisterCallback(Globals.RegistryCookie);
        Globals.RegistryCallbackRegistered = FALSE;
    }

    if (Globals.ProcessNotifyRegistered)
    {
        /* Attend la fin des notifications en cours (au plus RP_VERDICT_TIMEOUT_MS). */
        PsSetCreateProcessNotifyRoutineEx(RpProcessNotify, TRUE);
        Globals.ProcessNotifyRegistered = FALSE;
    }

    if (Globals.ObRegistrationHandle != NULL)
    {
        ObUnRegisterCallbacks(Globals.ObRegistrationHandle);
        Globals.ObRegistrationHandle = NULL;
    }

    if (Globals.ServerPort != NULL)
    {
        FltCloseCommunicationPort(Globals.ServerPort);
        Globals.ServerPort = NULL;
    }

    if (Globals.Filter != NULL)
    {
        /* Ferme aussi la connexion du service (appel de RpPortDisconnect). */
        FltUnregisterFilter(Globals.Filter);
        Globals.Filter = NULL;
    }

    FltDeletePushLock(&Globals.PortLock);
    FltDeletePushLock(&Globals.ConfigLock);
}

static NTSTATUS RpUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    PAGED_CODE();
    if (!FlagOn(Flags, FLTFL_FILTER_UNLOAD_MANDATORY) && RpRefusesUnload())
    {
        RpLog(DPFLTR_WARNING_LEVEL, "unload refused (process %lu)", HandleToULong(PsGetCurrentProcessId()));
        return STATUS_FLT_DO_NOT_DETACH;
    }

    RpLog(DPFLTR_INFO_LEVEL, "%s", "unloading");
    RpCleanup();
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    RtlZeroMemory(&Globals, sizeof(Globals));
    FltInitializePushLock(&Globals.PortLock);
    FltInitializePushLock(&Globals.ConfigLock);

    NTSTATUS status = FltRegisterFilter(DriverObject, &FilterRegistration, &Globals.Filter);
    if (!NT_SUCCESS(status))
    {
        RpLog(DPFLTR_ERROR_LEVEL, "FltRegisterFilter: 0x%08X", status);
        FltDeletePushLock(&Globals.PortLock);
        FltDeletePushLock(&Globals.ConfigLock);
        return status;
    }

    /* Port réservé à SYSTEM et aux Administrateurs, une seule connexion. */
    PSECURITY_DESCRIPTOR sd = NULL;
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(status))
    {
        UNICODE_STRING portName = RTL_CONSTANT_STRING(RP_PORT_NAME);
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &portName, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, sd);
        status = FltCreateCommunicationPort(Globals.Filter, &Globals.ServerPort, &oa, NULL,
                                            RpPortConnect, RpPortDisconnect, RpPortMessage, 1);
        FltFreeSecurityDescriptor(sd);
    }

    if (!NT_SUCCESS(status))
    {
        RpLog(DPFLTR_ERROR_LEVEL, "communication port: 0x%08X", status);
        RpCleanup();
        return status;
    }

    /* Les deux enregistrements suivants exigent une image signée liée avec /INTEGRITYCHECK. En cas d'échec,
       le pilote fonctionne quand même (protection des fichiers seule) : on journalise sans abandonner. */
    status = PsSetCreateProcessNotifyRoutineEx(RpProcessNotify, FALSE);
    if (NT_SUCCESS(status))
    {
        Globals.ProcessNotifyRegistered = TRUE;
    }
    else
    {
        RpLog(DPFLTR_ERROR_LEVEL, "process creation notification unavailable: 0x%08X", status);
    }

    /* Champ par champ : PsProcessType / PsThreadType ne sont pas des constantes de compilation (C4204). */
    OB_OPERATION_REGISTRATION operations[2];
    RtlZeroMemory(operations, sizeof(operations));
    operations[0].ObjectType = PsProcessType;
    operations[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operations[0].PreOperation = RpPreHandle;
    operations[1].ObjectType = PsThreadType;
    operations[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operations[1].PreOperation = RpPreHandle;
    OB_CALLBACK_REGISTRATION registration;
    RtlZeroMemory(&registration, sizeof(registration));
    registration.Version = OB_FLT_REGISTRATION_VERSION;
    registration.OperationRegistrationCount = 2;
    RtlInitUnicodeString(&registration.Altitude, L"328777");
    registration.RegistrationContext = NULL;
    registration.OperationRegistration = operations;
    status = ObRegisterCallbacks(&registration, &Globals.ObRegistrationHandle);
    if (!NT_SUCCESS(status))
    {
        Globals.ObRegistrationHandle = NULL;
        RpLog(DPFLTR_ERROR_LEVEL, "self-protection unavailable (ObRegisterCallbacks): 0x%08X", status);
    }

    UNICODE_STRING altitude = RTL_CONSTANT_STRING(L"328777");
    status = CmRegisterCallbackEx(RpRegistry, &altitude, DriverObject, NULL, &Globals.RegistryCookie, NULL);
    if (NT_SUCCESS(status))
    {
        Globals.RegistryCallbackRegistered = TRUE;
    }
    else
    {
        RpLog(DPFLTR_ERROR_LEVEL, "registry protection unavailable: 0x%08X", status);
    }

    status = FltStartFiltering(Globals.Filter);
    if (!NT_SUCCESS(status))
    {
        RpLog(DPFLTR_ERROR_LEVEL, "FltStartFiltering: 0x%08X", status);
        RpCleanup();
        return status;
    }

    RpLog(DPFLTR_INFO_LEVEL, "driver loaded (protocol %d)", RP_PROTOCOL_VERSION);
    return STATUS_SUCCESS;
}
