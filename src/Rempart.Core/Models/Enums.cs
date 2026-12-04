namespace Rempart.Core.Models;

/// <summary>Verdict final d'une analyse.</summary>
public enum Verdict
{
    Clean,
    Suspicious,
    Malicious
}

public enum ThreatCategory
{
    None,
    Test,
    Virus,
    Trojan,
    Ransomware,
    Spyware,
    Infostealer,
    Keylogger,
    Backdoor,
    Downloader,
    Dropper,
    Exploit,
    HackTool,
    Script,
    PUA,
    Injector,
    Rootkit,
    Miner,
    Worm,
    Heuristic,
    Evasion,
    Persistence
}

public enum Severity
{
    Info,
    Low,
    Medium,
    High,
    Critical
}

/// <summary>Niveau de confiance d'un fichier d'après sa signature numérique Authenticode.</summary>
public enum TrustLevel
{
    Unknown,
    Unsigned,
    InvalidSignature,
    UntrustedSignature,
    Signed,
    Microsoft
}

public enum ActionTaken
{
    None,
    Allowed,
    Logged,
    Blocked,
    Quarantined,
    Terminated,
    Suspended,
    Resumed,
    NetworkBlocked,
    Restored,
    Deleted
}

public enum ActivityKind
{
    System,
    FileScan,
    ProcessStart,
    ProcessStop,
    Detection,
    Network,
    Ransomware,
    Script,
    Spyware,
    Quarantine,
    Scan
}

public enum ShieldStatus
{
    Active,
    Disabled,
    Starting,
    Degraded,
    Error
}

public enum ScanKind
{
    Quick,
    Full,
    Custom,
    File
}

public enum ScanState
{
    Idle,
    Enumerating,
    Running,
    Completed,
    Cancelled,
    Failed
}

public enum ProtectionState
{
    Protected,
    AtRisk,
    Threat,
    Unknown
}

public enum Sensitivity
{
    Standard,
    High,
    Maximum
}

public enum ResponseMode
{
    /// <summary>Les menaces sont bloquées / mises en quarantaine automatiquement.</summary>
    Automatic,
    /// <summary>Surveillance seule : tout est journalisé, rien n'est bloqué (idéal pour valider l'absence de faux positifs).</summary>
    AuditOnly
}

public enum ExclusionType
{
    File,
    Folder,
    Process,
    Hash
}

public enum AlertKind
{
    SuspendedProcess,
    SuspiciousFile,
    SuspiciousActivity
}

[Flags]
public enum FileKind
{
    Unknown = 0,
    PE = 1,
    Script = 2,
    Document = 4,
    Archive = 8,
    Shortcut = 16,
    Text = 32,
    DiskImage = 64,
    Html = 128
}

/// <summary>Que faire quand un script ou un outil en ligne de commande télécharge un fichier ?</summary>
public enum TransferPolicy
{
    /// <summary>Le téléchargement passe, il est noté ; le fichier est suivi et jugé au moment où il est lancé.</summary>
    Watch,

    /// <summary>Le téléchargement passe, mais tout programme ou script non signé qu'il dépose part aussitôt en quarantaine (restaurable).</summary>
    Isolate,

    /// <summary>L'outil qui télécharge est refusé ; un script PowerShell qui télécharge est mis en pause et vous décidez.</summary>
    Block
}