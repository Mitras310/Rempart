using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Rempart.Core.Ipc;

/// <summary>
/// Enveloppe de message échangée entre l'interface et le service via un canal nommé local.
/// t = "req" (requête), "res" (réponse), "evt" (événement poussé par le service).
/// </summary>
public sealed class IpcMessage
{
    public string T { get; set; } = "req";
    public int Id { get; set; }
    public string Cmd { get; set; } = "";
    public JsonElement? Data { get; set; }
    public bool Ok { get; set; } = true;
    public string? Err { get; set; }
}

public static class IpcProtocol
{
    /// <summary>Canal nommé local uniquement (\\.\pipe\...), jamais exposé au réseau.</summary>
    public const string PipeName = "Rempart.Control.v1";

    public const int MaxMessageBytes = 32 * 1024 * 1024;

    public static readonly JsonSerializerOptions Json = CreateOptions();

    private static JsonSerializerOptions CreateOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            WriteIndented = false,
            DefaultIgnoreCondition = JsonIgnoreCondition.Never,
            NumberHandling = JsonNumberHandling.AllowReadingFromString
        };
        options.Converters.Add(new JsonStringEnumConverter());
        return options;
    }

    public static readonly JsonSerializerOptions JsonIndented = new(Json) { WriteIndented = true };

    public static async Task WriteAsync(Stream stream, IpcMessage message, CancellationToken ct)
    {
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(message, Json);
        if (payload.Length > MaxMessageBytes)
        {
            throw new InvalidOperationException("Message IPC trop volumineux.");
        }

        byte[] frame = new byte[4 + payload.Length];
        BinaryPrimitives.WriteInt32LittleEndian(frame, payload.Length);
        payload.CopyTo(frame, 4);
        await stream.WriteAsync(frame, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    public static async Task<IpcMessage?> ReadAsync(Stream stream, CancellationToken ct)
    {
        byte[] header = new byte[4];
        if (!await ReadExactAsync(stream, header, ct).ConfigureAwait(false))
        {
            return null;
        }

        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > MaxMessageBytes)
        {
            throw new InvalidDataException($"Longueur de message IPC invalide : {length}");
        }

        byte[] payload = new byte[length];
        if (!await ReadExactAsync(stream, payload, ct).ConfigureAwait(false))
        {
            return null;
        }

        return JsonSerializer.Deserialize<IpcMessage>(payload, Json);
    }

    private static async Task<bool> ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset), ct).ConfigureAwait(false);
            if (read == 0)
            {
                return false;
            }

            offset += read;
        }

        return true;
    }

    public static JsonElement ToElement<T>(T value) => JsonSerializer.SerializeToElement(value, Json);

    public static T? FromElement<T>(JsonElement? element)
    {
        if (element is null || element.Value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
        {
            return default;
        }

        return element.Value.Deserialize<T>(Json);
    }
}

/// <summary>Voir <see cref="IpcCommands.Presence"/>.</summary>
public sealed record PresenceRequest(bool FullScreen);

/// <summary>Noms des commandes et événements IPC.</summary>
public static class IpcCommands
{
    public const string StatusGet = "status.get";
    public const string ShieldSet = "shield.set";
    public const string ScanStart = "scan.start";
    public const string ScanCancel = "scan.cancel";
    public const string ScanLast = "scan.last";
    public const string FileScan = "file.scan";
    public const string QuarantineList = "quarantine.list";
    public const string QuarantineRestore = "quarantine.restore";
    public const string QuarantineDelete = "quarantine.delete";
    public const string QuarantineFile = "quarantine.file";
    public const string ExclusionsList = "exclusions.list";
    public const string ExclusionsAdd = "exclusions.add";
    public const string ExclusionsRemove = "exclusions.remove";
    public const string SettingsGet = "settings.get";
    public const string SettingsSet = "settings.set";
    public const string ActivityRecent = "activity.recent";
    public const string AlertResolve = "alert.resolve";
    public const string NetworkConnections = "network.connections";
    public const string NetworkRules = "network.rules";
    public const string NetworkBlockApp = "network.blockApp";
    public const string NetworkUnblockApp = "network.unblockApp";
    public const string NetworkBlockIp = "network.blockIp";
    public const string NetworkUnblockIp = "network.unblockIp";
    public const string FirewallGet = "firewall.get";
    public const string FirewallSet = "firewall.set";
    public const string FirewallState = "firewall.state";
    public const string FirewallMode = "firewall.mode";
    public const string FirewallApp = "firewall.app";
    public const string FirewallAnswer = "firewall.answer";
    public const string FirewallJournal = "firewall.journal";
    public const string FirewallJournalClear = "firewall.journalClear";
    public const string FirewallConnections = "firewall.connections";
    public const string FirewallClose = "firewall.close";
    public const string FirewallUsage = "firewall.usage";
    public const string FirewallTest = "firewall.test";
    public const string MonitorSnapshot = "monitor.snapshot";
    public const string MonitorInspect = "monitor.inspect";
    public const string MonitorAction = "monitor.action";
    public const string MonitorEnded = "monitor.ended";
    public const string MonitorFiles = "monitor.files";
    public const string MonitorServices = "monitor.services";
    public const string MonitorServiceAction = "monitor.serviceAction";
    public const string MonitorDrivers = "monitor.drivers";
    public const string MonitorStartup = "monitor.startup";
    public const string MonitorStartupToggle = "monitor.startupToggle";
    public const string SignaturesUpdate = "signatures.update";
    public const string SignaturesReload = "signatures.reload";
    /// <summary>Décision sur un fichier qui n'alerte qu'avec des règles téléchargées en observation.</summary>
    public const string SignaturesHoldDecide = "signatures.holdDecide";
    /// <summary>Reprendre une réponse « c'est un fichier sain » : la question est reposée (renforce la protection).</summary>
    public const string SignaturesHoldRevoke = "signatures.holdRevoke";
    /// <summary>Efface la mémoire du PC (cerveau 6) : l'apprentissage recommence (rend la protection plus stricte, pas moins).</summary>
    public const string MemoryClear = "memory.clear";
    /// <summary>Une application occupe tout l'écran (oui ou non, jamais laquelle) : le travail de fond se fait discret.</summary>
    public const string Presence = "ui.presence";
    public const string ThreatsHistory = "threats.history";
    public const string ThreatsUnblock = "threats.unblock";
    public const string SentinelsGet = "sentinels.get";
    public const string SentinelsSet = "sentinels.set";
    public const string SentinelsDismiss = "sentinels.dismiss";
    public const string ImmuneStatus = "immune.status";
    public const string ImmuneList = "immune.list";
    public const string ImmuneGet = "immune.get";
    public const string ImmuneSettings = "immune.settings";
    public const string ImmuneVaccine = "immune.vaccine";
    public const string ImmuneTolerances = "immune.tolerances";
    public const string ImmuneToleranceAdd = "immune.tolerance.add";
    public const string ImmuneToleranceRemove = "immune.tolerance.remove";
    public const string ImmuneForget = "immune.forget";
    public const string ImmuneNote = "immune.note";
    public const string ImmuneAntibody = "immune.antibody";
    public const string ImmuneHunt = "immune.hunt";
    public const string ImmuneSelf = "immune.self";
    public const string ImmuneTest = "immune.test";
    public const string AgentCancel = "agent.cancel";
    public const string CleanerStatus = "cleaner.status";
    public const string CleanerApps = "cleaner.apps";
    public const string CleanerAnalyze = "cleaner.analyze";
    public const string CleanerUninstall = "cleaner.uninstall";
    public const string CleanerRemove = "cleaner.remove";
    public const string CleanerJunk = "cleaner.junk";
    public const string CleanerClean = "cleaner.clean";
    public const string CleanerForce = "cleaner.force";
    public const string CleanerInspect = "cleaner.inspect";
    public const string CleanerVault = "cleaner.vault";
    public const string CleanerVaultRestore = "cleaner.vault.restore";
    public const string CleanerVaultPurge = "cleaner.vault.purge";
    public const string CleanerSettings = "cleaner.settings";
    public const string CleanerResult = "cleaner.result";
    public const string CleanerPhantoms = "cleaner.phantoms";
    public const string CitadelGet = "citadel.get";
    public const string CitadelSetCode = "citadel.setCode";
    public const string CitadelUnlock = "citadel.unlock";
    public const string CitadelMaintenance = "citadel.maintenance";

    /// <summary>Réponse du service quand une action qui affaiblit la protection exige d'abord le code de protection.</summary>
    public const string CodeRequired = "CODE_REQUIRED";

    /// <summary>Réponse du service quand cette action attend l'accord de Windows (fenêtre « Voulez-vous autoriser… »).</summary>
    public const string ConsentRequired = "CONSENT_REQUIRED";

    /// <summary>Accord donné par un administrateur, à travers Windows, pour l'interface qui l'a demandé.</summary>
    public const string CitadelApprove = "citadel.approve";

    public const string Ping = "ping";

    // Événements poussés
    public const string EvtActivity = "evt.activity";
    public const string EvtStatus = "evt.status";
    public const string EvtScanProgress = "evt.scan";
    public const string EvtAlert = "evt.alert";
    public const string EvtDetection = "evt.detection";
    public const string EvtFirewallPrompt = "evt.firewall.prompt";
    public const string EvtFirewallNotice = "evt.firewall.notice";
}

// ---- Charges utiles des requêtes ----

public sealed record ShieldSetRequest(string Id, bool Enabled);

public sealed record ScanStartRequest(ScanKindDto Kind, List<string>? Paths);

public enum ScanKindDto
{
    Quick,
    Full,
    Custom
}

public sealed record PathRequest(string Path);

public sealed record IdRequest(string Id);

public sealed record QuarantineRestoreRequest(string Id, bool AddExclusion);

/// <param name="Bind">Approuver ce fichier tel qu'il est : remplacé par un autre, il n'est plus approuvé.</param>
public sealed record ExclusionAddRequest(Models.ExclusionType Type, string Value, string? Note, bool Bind = false);

public sealed record CountRequest(int Count);

/// <summary>Code de protection : <c>Current</c> (si un code existe déjà) puis <c>New</c> (vide = supprimer le code).</summary>
public sealed record CitadelCodeRequest(string? Current, string? New);

public sealed record CitadelUnlockRequest(string Code);

/// <summary>Interface (processus) pour laquelle l'accord est donné.</summary>
public sealed record CitadelApproveRequest(int Pid);

/// <summary>Maintenance (installation, mise à jour, désinstallation) : les verrous sont levés pour quelques minutes.</summary>
public sealed record CitadelMaintenanceRequest(bool Begin, string? Code, int Minutes, bool StopService);

public sealed record AlertResolveRequest(string Id, string Action);

public sealed record IpRequest(string Ip);

/// <summary>« Que ferait le pare-feu pour cette connexion ? »</summary>
public sealed record FirewallTestRequest(string Program, string Remote, int Port, Models.NetProtocol Protocol, bool Outgoing);

/// <summary>Historique des menaces traitées sur les <c>Days</c> derniers jours (30 au plus : durée de conservation du journal).</summary>
public sealed record ThreatsHistoryRequest(int Days);

/// <summary>
/// Déblocage de menaces. <c>AllowSystemTools</c> : l'utilisateur a confirmé vouloir approuver un outil de Windows (PowerShell,
/// cmd…), ce qui supprime toute surveillance de son comportement.
/// </summary>
public sealed record ThreatsUnblockRequest(List<string> Ids, bool AllowSystemTools);

/// <summary>
/// Mise à jour des signatures. <c>AbuseChKey</c> : null = conserver la clé enregistrée, "" = l'effacer,
/// sinon nouvelle clé (stockée chiffrée DPAPI, lisible uniquement par SYSTEM / Administrateurs).
/// </summary>
public sealed record SignatureUpdateRequest(string? AbuseChKey);

/// <summary>Trust : faire confiance à CE fichier pour les règles qui l'ont signalé ; sinon le traiter comme une menace.</summary>
public sealed record RuleHoldDecisionRequest(string Path, string Sha256, bool Trust);

public sealed record RuleHoldRevokeRequest(string Path, string Sha256);
