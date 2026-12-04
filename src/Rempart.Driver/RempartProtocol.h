/*
 * Rempart - protocole entre le pilote noyau (rempartdrv.sys) et le service (Rempart.Service.exe).
 *
 * Canal : port de communication du gestionnaire de filtres (FltCreateCommunicationPort), accessible uniquement
 * à SYSTEM et aux Administrateurs, une seule connexion à la fois (le service).
 *
 * IMPORTANT : ces structures sont recopiées à l'identique côté C# (Rempart.Service\Driver\DriverChannel.cs).
 * Toute modification doit être faite des deux côtés et RP_PROTOCOL_VERSION incrémenté.
 */
#pragma once

#define RP_PORT_NAME            L"\\RempartPort"
#define RP_PROTOCOL_VERSION     2

#define RP_MAX_PATH_CHARS               1024    /* chemin de l'image d'un processus */
#define RP_MAX_CMDLINE_CHARS            2048    /* ligne de commande (tronquée au-delà) */
#define RP_MAX_PROTECTED_PATHS          4       /* dossiers protégés en écriture */
#define RP_MAX_PROTECTED_PATH_CHARS     260
#define RP_MAX_EXTRA_PROTECTED          4       /* interfaces de Rempart protégées en plus du service (v2) */

/* Délai maximal d'attente du verdict du service avant de laisser démarrer le processus (fail-open). */
#define RP_VERDICT_TIMEOUT_MS   4000

/* Options envoyées par le service (RP_COMMAND.Flags). */
#define RP_FLAG_BLOCK_PROCESSES 0x00000001  /* demander un verdict avant chaque création de processus */
#define RP_FLAG_PROTECT_SELF    0x00000002  /* interdire l'arrêt / l'injection dans le processus du service */
#define RP_FLAG_PROTECT_FILES   0x00000004  /* interdire l'écriture dans les dossiers protégés */
#define RP_FLAG_PROTECT_REGISTRY 0x00000008 /* v2 : interdire la modification des clés Services\Rempart et Services\RempartDrv */
#define RP_FLAG_ALLOW_UNLOAD    0x00000010  /* v2 : maintenance autorisée par l'utilisateur, déchargement permis */

/* ------------------------------------------------------------------ pilote -> service (avec réponse) */

typedef enum _RP_MESSAGE_TYPE
{
    RpMsgProcessCreate = 1
} RP_MESSAGE_TYPE;

typedef struct _RP_PROCESS_CREATE
{
    ULONG  Type;                /* RpMsgProcessCreate */
    ULONG  ProcessId;           /* processus en cours de création (n'a pas encore exécuté une instruction) */
    ULONG  ParentProcessId;
    ULONG  CreatingProcessId;   /* peut différer du parent (création avec parent usurpé) */
    ULONG  CreatingThreadId;
    USHORT ImagePathLength;     /* en caractères, sans zéro final */
    USHORT CommandLineLength;   /* en caractères, sans zéro final */
    WCHAR  ImagePath[RP_MAX_PATH_CHARS];       /* forme \??\C:\... ou \Device\... */
    WCHAR  CommandLine[RP_MAX_CMDLINE_CHARS];
} RP_PROCESS_CREATE;            /* 6168 octets */

typedef struct _RP_VERDICT
{
    ULONG Allow;                /* 1 = autoriser, 0 = refuser (STATUS_ACCESS_DENIED) */
    ULONG Reserved;             /* bourrage : taille multiple de 8, identique des deux côtés */
} RP_VERDICT;

/* ------------------------------------------------------------------ service -> pilote */

typedef enum _RP_COMMAND_TYPE
{
    RpCmdHello     = 1,         /* lecture de la version du protocole */
    RpCmdSetConfig = 2          /* configuration complète (remplace la précédente) */
} RP_COMMAND_TYPE;

typedef struct _RP_COMMAND
{
    ULONG Type;                 /* RP_COMMAND_TYPE */
    ULONG ProtectedProcessId;   /* PID du service Rempart (autodéfense, exempté des contrôles) */
    ULONG TrustedProcessId;     /* PID du gestionnaire de services (services.exe) : peut arrêter le service */
    ULONG Flags;                /* RP_FLAG_* */
    ULONG PathCount;            /* nombre d'entrées valides dans Paths */
    WCHAR Paths[RP_MAX_PROTECTED_PATHS][RP_MAX_PROTECTED_PATH_CHARS]; /* chemins NT : \Device\HarddiskVolumeN\... */
    ULONG ExtraProtected[RP_MAX_EXTRA_PROTECTED]; /* v2 : PID des interfaces de Rempart (0 = emplacement libre) */
} RP_COMMAND;                   /* 2116 octets (2100 sans le dernier champ, version 1) */

#define RP_COMMAND_V1_SIZE      ((ULONG)FIELD_OFFSET(RP_COMMAND, ExtraProtected))

typedef struct _RP_COMMAND_REPLY
{
    ULONG ProtocolVersion;
    LONG  Status;               /* NTSTATUS */
} RP_COMMAND_REPLY;
