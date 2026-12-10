namespace Rempart.Core.Models;

/// <summary>
/// DÉSINSTALLEUR : les applications, leurs restes, les fichiers que Windows refuse de supprimer et le nettoyage.
/// Chaque suppression passe par la protection du système (qui protège Windows) et, si vous le souhaitez, par une sauvegarde (annulable).
/// </summary>
public enum AppSource
{
    /// <summary>Programme classique (installé par un setup ou un MSI).</summary>
    Bureau,

    /// <summary>Application du Microsoft Store.</summary>
    Store
}

public sealed class InstalledApp
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Publisher { get; set; } = "";
    public string Version { get; set; } = "";
    public string? InstallLocation { get; set; }
    public DateTime? InstallDate { get; set; }
    public long SizeBytes { get; set; }
    public string? IconPath { get; set; }

    /// <summary>Numéro de l'icône dans le fichier (« app.exe,2 ») ; négatif = identifiant de ressource.</summary>
    public int IconIndex { get; set; }
    public string? UninstallString { get; set; }
    public string? QuietUninstallString { get; set; }
    public bool IsMsi { get; set; }
    public string? ProductCode { get; set; }

    /// <summary>Clé de désinstallation (HKLM\…\Uninstall\…) ou nom complet du paquet Store.</summary>
    public string RegistryKey { get; set; } = "";

    /// <summary>« Tous les utilisateurs » ou le nom du compte.</summary>
    public string Scope { get; set; } = "";
    public AppSource Source { get; set; }
    public bool SystemComponent { get; set; }
    public bool IsUpdate { get; set; }

    /// <summary>Fantôme : le programme de désinstallation a disparu (application cassée ou à moitié supprimée).</summary>
    public bool Orphan { get; set; }
    public string? OrphanReason { get; set; }

    /// <summary>Protégé (Windows, pilotes essentiels, Rempart…) : la désinstallation est refusée.</summary>
    public bool Protected { get; set; }
    public string? ProtectedReason { get; set; }

    /// <summary>Composant partagé (Java, XNA, SDK…) : d'autres programmes en ont souvent besoin.</summary>
    public bool Shared { get; set; }
    public string? SharedReason { get; set; }
    public bool CanQuiet { get; set; }

    /// <summary>
    /// Famille, pour les catégories de l'interface : « programme », « store », « windows » (composant de Windows facultatif, retrait
    /// possible avec précaution), « runtime » (bibliothèque dont Windows et les applications dépendent), « pilote », « systeme ».
    /// </summary>
    public string Kind { get; set; } = "programme";

    /// <summary>Retrait particulier géré par Rempart (« edge » : Microsoft Edge), null sinon.</summary>
    public string? Special { get; set; }

    /// <summary>Retrait risqué : ce qu'il faut savoir avant (affiché dans l'avertissement). Un point de restauration est proposé.</summary>
    public string? RiskNote { get; set; }
}

public enum LeftoverKind
{
    Dossier,
    Fichier,
    Registre,
    Valeur,
    Service,
    Tache,
    Demarrage,
    Raccourci,
    Temporaire,
    Desinstallation
}

public enum Confidence
{
    /// <summary>Appartient sans aucun doute à l'application (dans son dossier, pointe vers elle…).</summary>
    Certain,

    /// <summary>Porte son nom ou celui de son éditeur, à un emplacement typique.</summary>
    Probable,

    /// <summary>Ressemblance plus lointaine : à vérifier avant de cocher.</summary>
    Possible
}

public sealed class LeftoverItem
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];
    public LeftoverKind Kind { get; set; }

    /// <summary>Chemin du fichier/dossier, chemin de registre (HKLM\…), nom de service ou de tâche.</summary>
    public string Path { get; set; } = "";

    /// <summary>Pour une valeur de registre : son nom.</summary>
    public string? ValueName { get; set; }
    public string Display { get; set; } = "";
    public string Detail { get; set; } = "";
    public long SizeBytes { get; set; }
    public int Files { get; set; }
    public Confidence Confidence { get; set; }
    public string Reason { get; set; } = "";

    /// <summary>Refus de la protection du système (null = suppression permise).</summary>
    public string? Guard { get; set; }

    /// <summary>Particularités qui empêchent Windows de le supprimer (nom interdit, chemin trop long, verrou…).</summary>
    public List<string> Ghosts { get; set; } = new();

    /// <summary>Données personnelles (sauvegardes de jeux, documents) : jamais cochées d'office.</summary>
    public bool Personal { get; set; }
    public bool Selected { get; set; }
    public string Agent { get; set; } = "Analyse";
}

public sealed class CleanerAnalysis
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];
    public string? AppId { get; set; }
    public string Title { get; set; } = "";
    public List<LeftoverItem> Items { get; set; } = new();
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
    public double Seconds { get; set; }
    public long TotalBytes { get; set; }
    public string Summary { get; set; } = "";

    /// <summary>L'application est-elle encore installée (désinstalleur officiel pas encore lancé ou annulé) ?</summary>
    public bool StillInstalled { get; set; }
}

public enum ItemOutcome
{
    Supprime,
    AuRedemarrage,
    Refuse,
    Echec,
    Absent
}

public sealed class RemovalOutcome
{
    public string Id { get; set; } = "";
    public string Display { get; set; } = "";
    public string Path { get; set; } = "";
    public ItemOutcome Outcome { get; set; }
    public string Detail { get; set; } = "";
    public long Bytes { get; set; }
}

public sealed class CleanerRemoveRequest
{
    public string Label { get; set; } = "";

    /// <summary>Application dont viennent ces restes (null pour les fantômes) : exclue du contrôle « partagé avec ».</summary>
    public string? AppId { get; set; }
    public List<LeftoverItem> Items { get; set; } = new();
    public bool? Backup { get; set; }
}

public sealed class CleanerRemoveResult
{
    public int Removed { get; set; }
    public int AtReboot { get; set; }
    public int Refused { get; set; }
    public int Failed { get; set; }
    public long Bytes { get; set; }
    public string? VaultId { get; set; }
    public List<RemovalOutcome> Items { get; set; } = new();
    public string Summary { get; set; } = "";
}

public sealed class JunkCategory
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public string Glyph { get; set; } = "";
    public long SizeBytes { get; set; }
    public int Files { get; set; }

    /// <summary>Cochée par défaut (sans risque).</summary>
    public bool Recommended { get; set; } = true;
    public string? Note { get; set; }
    public bool Available { get; set; } = true;
}

public sealed class JunkReport
{
    public List<JunkCategory> Categories { get; set; } = new();
    public long TotalBytes { get; set; }
    public DateTime ScannedUtc { get; set; } = DateTime.UtcNow;
}

public sealed class JunkCleanRequest
{
    public List<string> Categories { get; set; } = new();
}

public sealed class JunkCleanResult
{
    public long Bytes { get; set; }
    public int Files { get; set; }
    public int Skipped { get; set; }
    public string Summary { get; set; } = "";
}

/// <summary>Ce que l'inspection voit d'un fichier ou dossier récalcitrant.</summary>
public sealed class ForceInspection
{
    public string Path { get; set; } = "";
    public bool Exists { get; set; }
    public bool IsDirectory { get; set; }
    public long SizeBytes { get; set; }
    public int Files { get; set; }
    public string? Owner { get; set; }
    public List<string> LockedBy { get; set; } = new();
    public List<string> Problems { get; set; } = new();
    public List<string> Plan { get; set; } = new();
    public string? Guard { get; set; }
}

public sealed class ForceRequest
{
    public string Path { get; set; } = "";
    public bool CloseLockers { get; set; }
    public bool? Backup { get; set; }
}

public sealed class VaultEntry
{
    public string Id { get; set; } = "";
    public DateTime CreatedUtc { get; set; }
    public DateTime ExpiresUtc { get; set; }
    public string Label { get; set; } = "";
    public int Items { get; set; }
    public long SizeBytes { get; set; }
    public bool Restored { get; set; }
    public List<string> Preview { get; set; } = new();
}

public enum HuntLevel
{
    /// <summary>Seulement ce qui est certain.</summary>
    Prudent,

    /// <summary>Recommandé : certain et probable.</summary>
    Equilibre,

    /// <summary>Tout ce qui ressemble, à vérifier.</summary>
    Approfondi
}

public sealed class CleanerSettings
{
    public HuntLevel HuntLevel { get; set; } = HuntLevel.Equilibre;

    /// <summary>Tout ce qui est supprimé passe d'abord par une sauvegarde (annulable).</summary>
    public bool Backup { get; set; } = true;
    public int VaultDays { get; set; } = 7;
    public bool ShowSystemComponents { get; set; }
    public bool ShowUpdates { get; set; }
    public bool PreferQuiet { get; set; }
    public bool ShowStoreApps { get; set; } = true;
    public int JunkMinAgeHours { get; set; } = 24;
    public List<string> JunkCategories { get; set; } = new();

    /// <summary>Les restes « possibles » sont proposés (décochés).</summary>
    public bool ShowPossible { get; set; } = true;

    public void Normalize()
    {
        VaultDays = Math.Clamp(VaultDays, 1, 90);
        JunkMinAgeHours = Math.Clamp(JunkMinAgeHours, 0, 24 * 30);
    }
}

public enum CleanerJobState
{
    EnCours,
    Termine,
    Echec
}

public sealed class CleanerJob
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];

    /// <summary>analyze, uninstall, phantoms, remove, junk, clean, inspect, force, restore, purge.</summary>
    public string Kind { get; set; } = "";
    public string Title { get; set; } = "";
    public string Agent { get; set; } = "";
    public string? AppId { get; set; }
    public CleanerJobState State { get; set; }
    public string? Error { get; set; }
    public string? Summary { get; set; }
    public DateTime StartedUtc { get; set; } = DateTime.UtcNow;
    public DateTime? EndedUtc { get; set; }
}

public sealed class CleanerJobResult
{
    public CleanerJob Job { get; set; } = new();

    /// <summary>Selon le type : CleanerAnalysis, CleanerUninstallOutcome, CleanerRemoveResult, JunkReport, JunkCleanResult, ForceInspection.</summary>
    public System.Text.Json.JsonElement? Data { get; set; }
}

/// <summary>Désinstallation silencieuse puis traque des restes.</summary>
public sealed class CleanerUninstallOutcome
{
    public bool Ok { get; set; }
    public int ExitCode { get; set; }
    public string Message { get; set; } = "";
    public CleanerAnalysis? Analysis { get; set; }

    /// <summary>Le point de restauration demandé n'a pas pu être créé : rien n'a été retiré.</summary>
    public bool RestorePointFailed { get; set; }

    /// <summary>Ce qui s'est passé pour le point de restauration (créé, déjà récent, impossible…), null s'il n'était pas demandé.</summary>
    public string? RestorePointText { get; set; }
}

public sealed class CleanerEvent
{
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
    public string Agent { get; set; } = "";
    public string Text { get; set; } = "";
    public Severity Severity { get; set; } = Severity.Info;
}

public sealed class CleanerStatus
{
    public CleanerSettings Settings { get; set; } = new();
    public List<AgentInfo> Agents { get; set; } = new();
    public string GuardName { get; set; } = AgentCatalog.GuardName;
    public int VaultEntries { get; set; }
    public long VaultBytes { get; set; }
    public long TotalFreedBytes { get; set; }
    public int TotalRemovedItems { get; set; }
    public int GuardRefusals { get; set; }
    public List<CleanerJob> Jobs { get; set; } = new();
    public List<CleanerEvent> Journal { get; set; } = new();
}

public sealed record CleanerAppRequest(string AppId, bool AfterUninstall);

/// <summary>Désinstallation par le service ; <paramref name="RestorePoint"/> crée d'abord un point de restauration (retraits risqués).</summary>
public sealed record CleanerUninstallRequest(string AppId, bool RestorePoint = false, bool PrepareOnly = false);

public sealed record CleanerJobRequest(string JobId);

public sealed record CleanerPathRequest(string Path);

public sealed record CleanerVaultRequest(string Id);