namespace Rempart.Core.Models;

/// <summary>Mesures d'un processus (envoyées à chaque actualisation).</summary>
public sealed class ProcUsage
{
    public int Pid { get; set; }
    public int ParentPid { get; set; }

    /// <summary>Date de création (ticks UTC) : avec le PID, identifie le processus sans confusion si Windows réutilise le numéro.</summary>
    public long Start { get; set; }

    public double Cpu { get; set; }
    public long CpuTimeMs { get; set; }

    /// <summary>Mémoire propre au processus (ce que montre le gestionnaire des tâches).</summary>
    public long Memory { get; set; }
    public long WorkingSet { get; set; }
    public long Committed { get; set; }
    public long PeakMemory { get; set; }

    public double ReadRate { get; set; }
    public double WriteRate { get; set; }
    public long ReadTotal { get; set; }
    public long WriteTotal { get; set; }

    public double NetSent { get; set; }
    public double NetReceived { get; set; }
    public long NetSentTotal { get; set; }
    public long NetReceivedTotal { get; set; }

    public double Gpu { get; set; }
    public long GpuMemory { get; set; }

    public int Threads { get; set; }
    public int Handles { get; set; }
    public int Session { get; set; }
    public int Priority { get; set; }

    /// <summary>Tous ses fils sont en pause.</summary>
    public bool Suspended { get; set; }
}

/// <summary>Remarque de Rempart sur un processus.</summary>
public sealed class ProcNote
{
    public string Id { get; set; } = "";
    public string Text { get; set; } = "";
    public Severity Severity { get; set; } = Severity.Info;
}

/// <summary>Identité d'un processus (envoyée une fois, puis seulement si elle change).</summary>
public sealed class ProcDetails
{
    public int Pid { get; set; }
    public long Start { get; set; }
    public string Name { get; set; } = "";
    public string Path { get; set; } = "";
    public string CommandLine { get; set; } = "";
    public string Description { get; set; } = "";
    public string Company { get; set; } = "";
    public string Version { get; set; } = "";
    public string User { get; set; } = "";
    public string Integrity { get; set; } = "";
    public bool Elevated { get; set; }
    public string Architecture { get; set; } = "";
    public string Package { get; set; } = "";
    public string Protection { get; set; } = "";
    public TrustLevel Trust { get; set; }
    public string? Signer { get; set; }

    /// <summary>Windows s'arrête si on le ferme.</summary>
    public bool Critical { get; set; }

    /// <summary>Fait partie de Windows (groupe « Processus Windows »).</summary>
    public bool Windows { get; set; }

    public bool Rempart { get; set; }

    /// <summary>Absent de la liste de Windows alors qu'il est vivant.</summary>
    public bool Hidden { get; set; }

    /// <summary>Services Windows hébergés.</summary>
    public List<string> Services { get; set; } = new();
    public List<ProcNote> Notes { get; set; } = new();

    /// <summary>L'éditeur, la signature et la description sont connus.</summary>
    public bool Complete { get; set; }
}

public sealed class DiskUsage
{
    public string Name { get; set; } = "";
    public double Active { get; set; }
    public double ReadRate { get; set; }
    public double WriteRate { get; set; }
    public double LatencyMs { get; set; }
    public List<VolumeUsage> Volumes { get; set; } = new();
}

public sealed class VolumeUsage
{
    public string Name { get; set; } = "";
    public string Label { get; set; } = "";
    public long Total { get; set; }
    public long Free { get; set; }
}

public sealed class AdapterUsage
{
    public string Name { get; set; } = "";
    public string Kind { get; set; } = "";
    public string Description { get; set; } = "";
    public double Sent { get; set; }
    public double Received { get; set; }
    public long SentTotal { get; set; }
    public long ReceivedTotal { get; set; }
    public long LinkSpeed { get; set; }
    public string Addresses { get; set; } = "";
}

public sealed class GpuUsage
{
    public string Name { get; set; } = "";
    public double Usage { get; set; }
    public long Dedicated { get; set; }
    public long Shared { get; set; }
    public Dictionary<string, double> Engines { get; set; } = new();
}

/// <summary>Mesures de l'ordinateur entier.</summary>
public sealed class PerfSnapshot
{
    public double Cpu { get; set; }
    public double CpuKernel { get; set; }
    public List<double> Cores { get; set; } = new();
    public string CpuName { get; set; } = "";
    public int CpuMhz { get; set; }
    public int CpuMaxMhz { get; set; }
    public int PhysicalCores { get; set; }
    public int LogicalCores { get; set; }
    public int Processes { get; set; }
    public int Threads { get; set; }
    public int Handles { get; set; }
    public long UptimeSeconds { get; set; }

    public long MemoryTotal { get; set; }
    public long MemoryAvailable { get; set; }
    public long CommitTotal { get; set; }
    public long CommitLimit { get; set; }
    public long Cached { get; set; }
    public long PagedPool { get; set; }
    public long NonPagedPool { get; set; }
    public long Compressed { get; set; }

    public List<DiskUsage> Disks { get; set; } = new();
    public List<AdapterUsage> Adapters { get; set; } = new();
    public List<GpuUsage> Gpus { get; set; } = new();
}

/// <summary><c>Since</c> : dernière révision des identités déjà reçue (0 = tout).</summary>
public sealed record MonitorRequest(long Since);

public sealed class MonitorSnapshot
{
    public long Revision { get; set; }
    public DateTime Utc { get; set; }
    public List<ProcUsage> Usage { get; set; } = new();
    public List<ProcDetails> Details { get; set; } = new();
    public PerfSnapshot Perf { get; set; } = new();

    /// <summary>Dernière recherche de processus cachés.</summary>
    public DateTime? HiddenScanUtc { get; set; }
    public int HiddenCount { get; set; }

    /// <summary>Le compteur réseau par programme fonctionne (service élevé).</summary>
    public bool NetworkPerProcess { get; set; }
}

/// <summary>Action sur un processus : end, endTree, suspend, resume, priority, eco, noeco, affinity.</summary>
public sealed record ProcessActionRequest(int Pid, long Start, string Action, long Value = 0);

public sealed record ProcessIdRequest(int Pid, long Start);

public sealed class ModuleItem
{
    public string Name { get; set; } = "";
    public string Path { get; set; } = "";
    public string Company { get; set; } = "";
    public long Size { get; set; }
    public TrustLevel Trust { get; set; }
    public string? Signer { get; set; }
}

public sealed class ThreadItem
{
    public int Tid { get; set; }
    public string Origin { get; set; } = "";

    /// <summary>Démarré dans de la mémoire qui ne vient d'aucun fichier.</summary>
    public bool OutsideFiles { get; set; }
    public long CpuTimeMs { get; set; }
    public string State { get; set; } = "";
    public int Priority { get; set; }
}

public sealed class AncestorItem
{
    public int Pid { get; set; }
    public string Name { get; set; } = "";
    public string Path { get; set; } = "";
    public string CommandLine { get; set; } = "";
    public bool Alive { get; set; }
}

/// <summary>Examen approfondi d'un processus (panneau de détails).</summary>
public sealed class ProcInspection
{
    public int Pid { get; set; }
    public List<AncestorItem> Ancestors { get; set; } = new();
    public List<ModuleItem> Modules { get; set; } = new();
    public string? ModulesError { get; set; }
    public List<ThreadItem> Threads { get; set; } = new();
    public long CodeOutsideFiles { get; set; }
    public int CodeRegions { get; set; }
    public bool HasJit { get; set; }
    public bool MemoryRead { get; set; }
    public List<ActivityEvent> Events { get; set; } = new();
    public List<FileEvent> Files { get; set; } = new();
    public string Sha256 { get; set; } = "";
    public DateTime? FileCreatedUtc { get; set; }
    public DateTime? FileModifiedUtc { get; set; }
    public long FileSize { get; set; }
}

/// <summary>Processus déjà terminé (onglet « Éclairs »).</summary>
public sealed class EndedProcess
{
    public int Pid { get; set; }
    public int ParentPid { get; set; }
    public string Name { get; set; } = "";
    public string Path { get; set; } = "";
    public string CommandLine { get; set; } = "";
    public string ParentName { get; set; } = "";
    public DateTime StartUtc { get; set; }
    public DateTime EndUtc { get; set; }
    public double DurationMs { get; set; }
    public TrustLevel Trust { get; set; }
    public string? Signer { get; set; }
}

public enum FileOperation
{
    Open,
    Create,
    Delete,
    Rename
}

/// <summary>Opération sur un fichier, vue par le noyau.</summary>
public sealed class FileEvent
{
    public long Id { get; set; }
    public DateTime Utc { get; set; }
    public int Pid { get; set; }
    public string Process { get; set; } = "";
    public FileOperation Operation { get; set; }
    public string Path { get; set; } = "";
    public int Count { get; set; } = 1;
}

public sealed record FileEventsRequest(long Since, bool Opens);

public sealed class ServiceItem
{
    public string Name { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string Description { get; set; } = "";
    public string State { get; set; } = "";
    public bool Running { get; set; }
    public int Pid { get; set; }

    /// <summary>boot, system, auto, delayed, manual, disabled.</summary>
    public string StartType { get; set; } = "";
    public string Account { get; set; } = "";
    public string Command { get; set; } = "";
    public string Path { get; set; } = "";
    public TrustLevel Trust { get; set; }
    public string? Signer { get; set; }
    public bool Locked { get; set; }
}

/// <summary>start, stop, restart, auto, delayed, manual, disabled.</summary>
public sealed record ServiceActionRequest(string Name, string Action);

public sealed class DriverItem
{
    public string Name { get; set; } = "";
    public string Path { get; set; } = "";
    public string Description { get; set; } = "";
    public string Company { get; set; } = "";
    public string Version { get; set; } = "";
    public long Size { get; set; }
    public string Service { get; set; } = "";
    public TrustLevel Trust { get; set; }
    public string? Signer { get; set; }
    public DateTime? FileUtc { get; set; }
    public bool Missing { get; set; }
}

public sealed class StartupItem
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Category { get; set; } = "";
    public string Location { get; set; } = "";
    public string Command { get; set; } = "";
    public string Path { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public bool CanToggle { get; set; }
    public bool Judged { get; set; }
    public int Score { get; set; }
    public Verdict Verdict { get; set; }
    public string Reason { get; set; } = "";
    public TrustLevel Trust { get; set; }
    public string? Signer { get; set; }
    public string Company { get; set; } = "";
}

public sealed record StartupToggleRequest(string Id, bool Enabled);
