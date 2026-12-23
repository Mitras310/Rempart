using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Core;

namespace Rempart.Service.SelfDefense;

/// <summary>
/// « Forteresse » : Rempart se protège lui-même.
///   • le service refuse l'ordre d'arrêt et verrouille ses propres droits (ni arrêt, ni modification, ni suppression) ;
///   • son processus refuse l'injection et les bibliothèques douteuses ;
///   • un gardien vérifie en continu son démarrage automatique, ses réglages, ses fichiers, son pilote et sa
///     surveillance, et répare ce qui a été touché ;
///   • le pilote noyau, quand il est installé, verrouille le tout depuis le noyau.
/// Une seule porte : la maintenance, demandée par un administrateur dans l'interface de Rempart (et protégée par un code
/// si l'utilisateur en a choisi un). En mode sans échec, la forteresse s'efface : c'est la sortie de secours.
/// </summary>
public sealed class Citadel : IDisposable
{
    public const string ServiceName = "Rempart";
    public const string DriverName = "RempartDrv";

    private const string ServicesRoot = @"SYSTEM\CurrentControlSet\Services\";
    private const string IfeoRoot = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\";
    private const string RunKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string SafeBootKey = @"SYSTEM\CurrentControlSet\Control\SafeBoot\Network\Rempart";

    // Verrouillé : administrateurs et utilisateurs peuvent consulter (et démarrer, pour les administrateurs), rien d'autre.
    private const string LockedSddl = "D:(A;;CCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

    // Droits ordinaires d'un service Windows (maintenance, mode sans échec).
    private const string OpenSddl = "D:(A;;CCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

    private const int CodeIterations = 310_000;

    private readonly ProtectionEngine _engine;
    private readonly ILogger _log;
    private readonly object _sync = new();
    private readonly ConcurrentQueue<CitadelEvent> _events = new();
    private readonly ConcurrentDictionary<string, DateTime> _recent = new();
    private Dictionary<string, (long Length, DateTime Mtime, string Hash)> _files = new(StringComparer.OrdinalIgnoreCase);
    private Timer? _timer;
    private int _ticking;
    private int _ticks;
    private int _attempts;
    private bool _active;
    private bool _processHardened;
    private bool _serviceLocked;
    private bool _filesReady;
    private int _etwRestarts;
    private string? _expectedImagePath;
    private string? _expectedRun;
    private int? _expectedDriverStart;
    private bool _driverWasConnected;
    private DateTime _driverLostUtc = DateTime.MinValue;
    private DateTime _maintenanceUntilUtc = DateTime.MinValue;
    private CodeFile _code;
    private int _codeFailures;
    private DateTime _codeLockedUntilUtc = DateTime.MinValue;

    private sealed class CodeFile
    {
        public string? Salt { get; set; }
        public string? Hash { get; set; }
        public int Iterations { get; set; }
    }

    public Citadel(ProtectionEngine engine)
    {
        _engine = engine;
        _log = engine.LoggerFactory.CreateLogger("Forteresse");
        _code = JsonFileStore.Load<CodeFile>(CodePath);
    }

    private static string CodePath => Path.Combine(RempartPaths.DataRoot, "citadel.json");

    private static string DriverGuardPath => Path.Combine(RempartPaths.DataRoot, "pilote-essais.txt");

    public bool MaintenanceActive => DateTime.UtcNow < _maintenanceUntilUtc;

    public bool CodeSet => !string.IsNullOrEmpty(_code.Hash) && !string.IsNullOrEmpty(_code.Salt);

    /// <summary>Arrêt propre du service, demandé par une maintenance autorisée.</summary>
    public Action? StopService { get; set; }

    // ------------------------------------------------------------------ Démarrage

    public void Start()
    {
        if (!_engine.RunningAsService || !_engine.Elevated)
        {
            return; // mode développement : aucun verrou
        }

        if (CitadelNative.SafeMode)
        {
            _log.LogWarning("Mode sans échec : la forteresse s'efface pour permettre de réparer l'ordinateur");
            OpenServices();
            return;
        }

        _active = true;
        _processHardened = CitadelNative.HardenProcess();
        ReadBaseline();
        LockService();
        RegisterSafeBoot();
        LoadDriverOnce();
        _ = Task.Run(HashFiles);
        _timer = new Timer(_ => Tick(), null, TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(10));
        _log.LogInformation("Forteresse dressée : service verrouillé = {Service}, processus durci = {Process}", _serviceLocked, _processHardened);
    }

    public void Dispose()
    {
        _timer?.Dispose();
        _timer = null;
        ClearDriverGuard(); // arrêt propre : le pilote n'a pas fait planter l'ordinateur
    }

    private void ReadBaseline()
    {
        try
        {
            string exe = Environment.ProcessPath ?? "";
            using var key = Registry.LocalMachine.OpenSubKey(ServicesRoot + ServiceName);
            string? imagePath = ReadRaw(key, "ImagePath");
            // Une référence qui ne désigne pas CE programme ne vaut rien (service détourné avant le démarrage).
            _expectedImagePath = imagePath is not null && exe.Length > 0 && imagePath.Contains(exe, StringComparison.OrdinalIgnoreCase)
                ? imagePath
                : exe.Length > 0 ? $"\"{exe}\"" : null;

            using var run = Registry.LocalMachine.OpenSubKey(RunKey);
            _expectedRun = run?.GetValue("Rempart") as string;

            using var driver = Registry.LocalMachine.OpenSubKey(ServicesRoot + DriverName);
            _expectedDriverStart = driver?.GetValue("Start") is int start && start != 4 ? start : null;
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Lecture de la configuration de démarrage impossible");
        }
    }

    private static string? ReadRaw(RegistryKey? key, string value) =>
        key?.GetValue(value, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;

    private void LockService()
    {
        _serviceLocked = CitadelNative.SetServiceSddl(ServiceName, LockedSddl);
        if (_expectedDriverStart is not null)
        {
            CitadelNative.SetServiceSddl(DriverName, LockedSddl);
        }

        if (!_serviceLocked)
        {
            _log.LogWarning("Droits du service non verrouillés");
        }
    }

    private void OpenServices()
    {
        CitadelNative.SetServiceSddl(ServiceName, OpenSddl);
        CitadelNative.SetServiceSddl(DriverName, OpenSddl);
        _serviceLocked = false;
    }

    private void RegisterSafeBoot()
    {
        try
        {
            using var key = Registry.LocalMachine.CreateSubKey(SafeBootKey);
            key.SetValue("", "Service");
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Inscription au mode sans échec impossible");
        }
    }

    /// <summary>
    /// Charge le pilote déjà installé. Témoin anti-boucle : après deux arrêts brutaux dans les deux minutes suivant le
    /// chargement, Rempart n'insiste plus (le pilote se réactive avec install-driver.ps1).
    /// </summary>
    private void LoadDriverOnce()
    {
        if (_expectedDriverStart is null)
        {
            return;
        }

        try
        {
            int failures = File.Exists(DriverGuardPath) && int.TryParse(File.ReadAllText(DriverGuardPath), out int n) ? n : 0;
            if (failures >= 2)
            {
                Report("driver-guard", "Pilote non rechargé par prudence",
                    "L'ordinateur s'est arrêté brutalement deux fois juste après le chargement du pilote. Relancez install-driver.ps1 pour le réactiver.",
                    Severity.Medium, attack: false);
                return;
            }

            File.WriteAllText(DriverGuardPath, (failures + 1).ToString());
            int hr = CitadelNative.LoadDriver(DriverName);
            if (hr == unchecked((int)0x80070420))
            {
                _log.LogInformation("Pilote déjà chargé : rien à faire"); // il tourne déjà : c'est normal
            }
            else
            {
                _log.LogInformation("Chargement automatique du pilote : 0x{Hr:X8}", hr);
            }

            _ = Task.Delay(TimeSpan.FromMinutes(2)).ContinueWith(_ => ClearDriverGuard());
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Chargement automatique du pilote impossible");
        }
    }

    private static void ClearDriverGuard()
    {
        try
        {
            File.Delete(DriverGuardPath);
        }
        catch
        {
            // ignoré
        }
    }

    // ------------------------------------------------------------------ Gardien (toutes les 10 secondes)

    private void Tick()
    {
        if (!_active || Interlocked.Exchange(ref _ticking, 1) == 1)
        {
            return;
        }

        try
        {
            _ticks++;
            if (MaintenanceActive)
            {
                return;
            }

            if (_maintenanceUntilUtc != DateTime.MinValue)
            {
                EndMaintenance();
            }

            Guard("service", CheckServiceKey);
            Guard("pilote", CheckDriver);
            Guard("détournement", CheckHijack);
            Guard("démarrage", CheckRunEntry);
            Guard("surveillance", CheckSensors);
            if (_ticks % 6 == 0)
            {
                Guard("sources", () => _engine.Etw.RefreshProviders()); // une source coupée sans arrêter la session
                Guard("droits", CheckServiceRights);
                Guard("réglages", CheckSettings);
            }

            if (_ticks % 30 == 0)
            {
                Guard("fichiers", CheckFiles);
            }
        }
        finally
        {
            Interlocked.Exchange(ref _ticking, 0);
        }
    }

    private void Guard(string what, Action check)
    {
        try
        {
            check();
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Contrôle de la forteresse interrompu ({What})", what);
        }
    }

    private void CheckServiceKey()
    {
        using var key = Registry.LocalMachine.OpenSubKey(ServicesRoot + ServiceName, writable: true);
        if (key is null)
        {
            Report("service-deleted", "Service Rempart supprimé du registre",
                "La protection reste active jusqu'au prochain redémarrage : relancez install.ps1.", Severity.Critical, attack: true);
            return;
        }

        if (key.GetValue("DeleteFlag") is int flag && flag != 0)
        {
            Report("service-flag", "Suppression du service Rempart programmée",
                "Un programme a demandé sa suppression au prochain arrêt : relancez install.ps1.", Severity.Critical, attack: true);
        }

        if (key.GetValue("Start") is not int start || start != 2)
        {
            key.SetValue("Start", 2, RegistryValueKind.DWord);
            Report("service-start", "Démarrage automatique de Rempart rétabli",
                "Un programme avait désactivé le démarrage de la protection avec Windows.", Severity.Critical, attack: true);
        }

        if (_expectedImagePath is not null && !string.Equals(ReadRaw(key, "ImagePath"), _expectedImagePath, StringComparison.OrdinalIgnoreCase))
        {
            key.SetValue("ImagePath", _expectedImagePath, RegistryValueKind.ExpandString);
            Report("service-path", "Service Rempart remis en place",
                "Un programme avait remplacé le programme lancé par le service de protection.", Severity.Critical, attack: true);
        }
    }

    private void CheckServiceRights()
    {
        if (CitadelNative.GetServiceSddl(ServiceName) is { } sddl && BroadAdmin(sddl))
        {
            LockService();
            Report("sddl", "Verrou du service reposé",
                "Les droits du service avaient été élargis pour permettre de l'arrêter.", Severity.High, attack: true);
        }
    }

    /// <summary>Un compte autre que SYSTEM peut-il arrêter, modifier ou supprimer le service ?</summary>
    internal static bool BroadAdmin(string sddl)
    {
        foreach (string ace in sddl.Split('('))
        {
            string[] parts = ace.Split(')')[0].Split(';');
            if (parts.Length < 6 || parts[0] != "A" || parts[5] is "SY" or "S-1-5-18")
            {
                continue;
            }

            string rights = parts[2];
            if (rights.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                if (uint.TryParse(rights[2..], System.Globalization.NumberStyles.HexNumber, null, out uint mask) && (mask & 0x500D0022) != 0)
                {
                    return true;
                }

                continue;
            }

            for (int i = 0; i + 1 < rights.Length; i += 2)
            {
                if (rights.Substring(i, 2) is "WP" or "DC" or "SD" or "WD" or "WO" or "GA" or "GW")
                {
                    return true;
                }
            }
        }

        return false;
    }

    private void CheckDriver()
    {
        bool connected = _engine.Driver?.Connected == true;
        if (connected)
        {
            _driverWasConnected = true;
            _driverLostUtc = DateTime.MinValue;
        }
        else if (_driverWasConnected)
        {
            if (_driverLostUtc == DateTime.MinValue)
            {
                _driverLostUtc = DateTime.UtcNow;
            }
            else if (DateTime.UtcNow - _driverLostUtc > TimeSpan.FromSeconds(25))
            {
                _driverLostUtc = DateTime.UtcNow.AddMinutes(5); // nouvel essai dans cinq minutes
                int hr = CitadelNative.LoadDriver(DriverName);
                Report("driver-lost", "Pilote noyau déconnecté",
                    hr == 0 ? "Il avait été déchargé : Rempart l'a rechargé aussitôt." : hr == unchecked((int)0x80070420) ? "Il tourne toujours : la liaison est rétablie." : $"Rechargement impossible (0x{hr:X8}) : la protection continue sans lui.",
                    Severity.High, attack: true);
            }
        }

        if (_expectedDriverStart is int expected)
        {
            using var key = Registry.LocalMachine.OpenSubKey(ServicesRoot + DriverName, writable: true);
            if (key?.GetValue("Start") is int start && start != expected)
            {
                key.SetValue("Start", expected, RegistryValueKind.DWord);
                Report("driver-start", "Démarrage du pilote rétabli", "Un programme avait désactivé le pilote de protection.", Severity.High, attack: true);
            }
        }
    }

    /// <summary>Détournement du lancement de Rempart (débogueur imposé, options de démarrage forcées).</summary>
    private void CheckHijack()
    {
        foreach (string name in new[] { "Rempart.exe", "Rempart.Service.exe" })
        {
            string what;
            using (var key = Registry.LocalMachine.OpenSubKey(IfeoRoot + name))
            {
                if (key is null)
                {
                    continue;
                }

                what = string.Join(", ", key.GetValueNames().Concat(key.GetSubKeyNames()));
            }

            Registry.LocalMachine.DeleteSubKeyTree(IfeoRoot + name, throwOnMissingSubKey: false);
            Report("ifeo-" + name, $"Piège retiré sur {name}",
                $"Un programme avait imposé des options de lancement ({(what.Length > 0 ? what : "clé vide")}) pour empêcher Rempart de démarrer.",
                Severity.Critical, attack: true);
        }
    }

    private void CheckRunEntry()
    {
        if (_expectedRun is null)
        {
            return;
        }

        using var run = Registry.LocalMachine.OpenSubKey(RunKey, writable: true);
        if (run is not null && run.GetValue("Rempart") is null)
        {
            run.SetValue("Rempart", _expectedRun);
            Report("run", "Démarrage de l'interface rétabli", "L'icône de Rempart avait été retirée du démarrage de Windows.", Severity.Medium, attack: true);
        }
    }

    private void CheckSensors()
    {
        if (_engine.Etw.EnsureAlive(out string? reason))
        {
            _etwRestarts++;
            Report("etw", "Surveillance rétablie",
                $"La session de surveillance de Rempart avait été arrêtée ({reason}). Elle a été relancée aussitôt.", Severity.High, attack: true);
        }

        if (_engine.KernelProcesses.EnsureAlive(out string? kernelReason))
        {
            _etwRestarts++;
            Report("etw", "Surveillance des lancements rétablie",
                $"La session qui lit les lignes de commande des programmes lancés avait été arrêtée ({kernelReason}). Elle a été relancée aussitôt.",
                Severity.High, attack: true);
        }
    }

    /// <summary>Réglages, exclusions et code : le fichier sur disque doit rester celui que Rempart a écrit.</summary>
    private void CheckSettings()
    {
        var restored = new List<string>();
        if (_engine.RestoreSettingsFile())
        {
            restored.Add("réglages");
        }

        if (_engine.Exclusions.RestoreFile())
        {
            restored.Add("exclusions");
        }

        if (_engine.Network.Firewall.RestoreFile())
        {
            restored.Add("pare-feu");
        }

        lock (_sync)
        {
            if (CodeSet && JsonFileStore.Load<CodeFile>(CodePath).Hash != _code.Hash)
            {
                JsonFileStore.Save(CodePath, _code);
                restored.Add("code de protection");
            }
        }

        if (restored.Count > 0)
        {
            Report("settings", "Réglages de Rempart remis en place",
                $"Un programme avait modifié ou supprimé : {string.Join(", ", restored)}. Rempart a rétabli les siens.", Severity.High, attack: true);
        }
    }

    private void HashFiles()
    {
        var found = new Dictionary<string, (long, DateTime, string)>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (string path in Directory.EnumerateFiles(RempartPaths.InstallDirectory)
                         .Where(p => p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || p.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)))
            {
                var info = new FileInfo(path);
                found[path] = (info.Length, info.LastWriteTimeUtc, HashOf(path));
            }

            lock (_sync)
            {
                _files = found;
                _filesReady = true;
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Empreintes des fichiers de Rempart indisponibles");
        }
    }

    private static string HashOf(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    private void CheckFiles()
    {
        Dictionary<string, (long Length, DateTime Mtime, string Hash)> known;
        lock (_sync)
        {
            known = _files;
        }

        var changed = new List<string>();
        foreach (var (path, expected) in known)
        {
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                changed.Add(Path.GetFileName(path) + " (supprimé)");
            }
            else if ((info.Length != expected.Length || info.LastWriteTimeUtc != expected.Mtime) && HashOf(path) != expected.Hash)
            {
                changed.Add(Path.GetFileName(path) + " (modifié)");
            }
        }

        if (changed.Count > 0)
        {
            Report("files", "Fichiers de Rempart altérés",
                $"{string.Join(", ", changed.Take(6))}. Relancez install.ps1 pour les remettre en état.", Severity.Critical, attack: true);
        }
    }

    /// <summary>Journal, notification et tableau de la forteresse (une fois par tranche de dix minutes pour un même fait).</summary>
    public void Report(string key, string title, string detail, Severity severity, bool attack)
    {
        var now = DateTime.UtcNow;
        if (_recent.TryGetValue(key, out var last) && now - last < TimeSpan.FromMinutes(10))
        {
            return;
        }

        _recent[key] = now;
        _recent.ForgetOld(TimeSpan.FromMinutes(10));
        if (attack)
        {
            Interlocked.Increment(ref _attempts);
        }

        _events.Enqueue(new CitadelEvent { Utc = now, Title = title, Detail = detail });
        while (_events.Count > 50)
        {
            _events.TryDequeue(out _);
        }

        _log.LogWarning("{Title} — {Detail}", title, detail);
        _engine.Activity.Publish(new ActivityEvent
        {
            Kind = attack ? ActivityKind.Detection : ActivityKind.System,
            Severity = severity,
            Title = "Forteresse : " + title,
            Detail = detail,
            Action = attack ? ActionTaken.Blocked : ActionTaken.Logged,
            ThreatName = attack ? "Rempart:Behavior/AntivirusTampering" : null,
            ShieldId = ShieldIds.Process
        });
        if (attack && severity >= Severity.High)
        {
            _engine.BroadcastDetection("Attaque contre Rempart", title, "Repoussée");
        }

        _engine.NotifyStatusChanged();
    }

    // ------------------------------------------------------------------ Code de protection

    public void SetCode(string? current, string? next)
    {
        if (!VerifyCode(current))
        {
            throw new InvalidOperationException("Code actuel incorrect.");
        }

        string code = next?.Trim() ?? "";
        if (code.Length is > 0 and < 4)
        {
            throw new ArgumentException("Choisissez un code d'au moins 4 caractères.");
        }

        lock (_sync)
        {
            if (code.Length == 0)
            {
                _code = new CodeFile();
            }
            else
            {
                byte[] salt = RandomNumberGenerator.GetBytes(16);
                _code = new CodeFile
                {
                    Salt = Convert.ToBase64String(salt),
                    Hash = Convert.ToBase64String(Derive(code, salt, CodeIterations)),
                    Iterations = CodeIterations
                };
            }

            JsonFileStore.Save(CodePath, _code);
        }

        _engine.Activity.Publish(new ActivityEvent
        {
            Kind = ActivityKind.System,
            Severity = Severity.Low,
            Title = code.Length == 0 ? "Code de protection retiré" : "Code de protection enregistré"
        });
        _engine.NotifyStatusChanged();
    }

    private static byte[] Derive(string code, byte[] salt, int iterations) =>
        Rfc2898DeriveBytes.Pbkdf2(code, salt, iterations, HashAlgorithmName.SHA256, 32);

    /// <summary>Vérifie le code (vrai si aucun code n'est défini). Cinq erreurs : plus aucun essai pendant cinq minutes.</summary>
    public bool VerifyCode(string? code)
    {
        lock (_sync)
        {
            if (!CodeSet)
            {
                return true;
            }

            var wait = _codeLockedUntilUtc - DateTime.UtcNow;
            if (wait > TimeSpan.Zero)
            {
                throw new InvalidOperationException($"Trop d'essais : réessayez dans {(int)Math.Ceiling(wait.TotalMinutes)} min.");
            }

            byte[] actual = Derive(code?.Trim() ?? "", Convert.FromBase64String(_code.Salt!), Math.Max(_code.Iterations, 1));
            if (CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(_code.Hash!), actual))
            {
                _codeFailures = 0;
                return true;
            }

            if (++_codeFailures >= 5)
            {
                _codeFailures = 0;
                _codeLockedUntilUtc = DateTime.UtcNow.AddMinutes(5);
                _ = Task.Run(() => Report("code", "Essais répétés sur le code de protection",
                    "Cinq codes faux : les essais sont bloqués cinq minutes.", Severity.High, attack: true));
            }

            return false;
        }
    }

    /// <summary>Commandes qui AFFAIBLISSENT la protection : elles exigent le code, s'il y en a un.</summary>
    public bool RequiresCode(string command, JsonElement? data) => CodeSet && LowersProtection(command, data);

    /// <summary>
    /// Cette demande attend-elle l'accord de Windows ? (Sans code choisi : le code, lui, suffit.) Les réponses du pare-feu à une connexion
    /// n'en ont pas besoin : elles ne concernent qu'un programme, et reviennent souvent.
    /// </summary>
    public bool RequiresConsent(string command, JsonElement? data) =>
        _active && !CodeSet && _engine.Settings.ConfirmWeakening &&
        command is not (IpcCommands.FirewallAnswer or IpcCommands.FirewallApp or IpcCommands.NetworkUnblockApp or IpcCommands.NetworkUnblockIp) &&
        LowersProtection(command, data);

    /// <summary>Cette demande affaiblit-elle la protection ?</summary>
    private bool LowersProtection(string command, JsonElement? data)
    {
        try
        {
            return command switch
            {
                IpcCommands.ExclusionsAdd or IpcCommands.ThreatsUnblock or IpcCommands.QuarantineRestore => true,
                IpcCommands.ShieldSet => IpcProtocol.FromElement<ShieldSetRequest>(data) is { Enabled: false },
                IpcCommands.AlertResolve => IpcProtocol.FromElement<AlertResolveRequest>(data)?.Action is "allow" or "exclude",
                IpcCommands.SentinelsSet => IpcProtocol.FromElement<SentinelSettings>(data) is { Enabled: false },
                IpcCommands.NetworkUnblockApp or IpcCommands.NetworkUnblockIp => true,
                IpcCommands.SignaturesHoldDecide => IpcProtocol.FromElement<RuleHoldDecisionRequest>(data) is not { Trust: false },
                IpcCommands.FirewallSet => IpcProtocol.FromElement<FirewallConfig>(data) is { } nextConfig && FirewallConfig.Weakens(_engine.Network.Firewall.Config, nextConfig),
                IpcCommands.FirewallMode => IpcProtocol.FromElement<FirewallModeRequest>(data) is { } mode && mode.Mode < _engine.Network.Firewall.Config.Mode,
                IpcCommands.FirewallAnswer => IpcProtocol.FromElement<FirewallAnswerRequest>(data)?.Policy is not (AppNetPolicy.Block or AppNetPolicy.Default),
                IpcCommands.FirewallApp => IpcProtocol.FromElement<FirewallAppRequest>(data)?.Rule is { } rule && Loosens(_engine.Network.Firewall.Config, rule),
                IpcCommands.SettingsSet => IpcProtocol.FromElement<AppSettings>(data) is { } next && Weakens(_engine.Settings, next),
                _ => false
            };
        }
        catch
        {
            return true; // demande illisible : prudence
        }
    }

    internal static bool Loosens(FirewallConfig config, AppNetRule rule)
    {
        var after = config.Clone();
        after.Apps.RemoveAll(a => a.Path.Equals(rule.Path, StringComparison.OrdinalIgnoreCase));
        after.Apps.Add(rule);
        bool closed = config.Mode is FirewallMode.Ask or FirewallMode.Strict;
        return FirewallConfig.Weakens(config, after) || closed && rule.Policy is not (AppNetPolicy.Block or AppNetPolicy.Default);
    }

    internal static bool Weakens(AppSettings before, AppSettings after) =>
        (after.ResponseMode == ResponseMode.AuditOnly && before.ResponseMode != ResponseMode.AuditOnly) ||
        (before.LaunchBlocking && !after.LaunchBlocking) ||
        (before.AutoBlockNetworkOnThreat && !after.AutoBlockNetworkOnThreat) ||
        (before.CanaryFiles && !after.CanaryFiles) ||
        (before.ScanRemovableDrives && !after.ScanRemovableDrives) ||
        (before.ScanArchives && !after.ScanArchives) ||
        (before.ProgramBrain && !after.ProgramBrain) ||
        (before.ScriptBrain && !after.ScriptBrain) ||
        (before.AttackStory && !after.AttackStory) ||
        (before.VigilanceBrain && !after.VigilanceBrain) ||
        (before.NetworkBrain && !after.NetworkBrain) ||
        (before.NetworkBrainActs && !after.NetworkBrainActs) ||
        (before.ConfirmWeakening && !after.ConfirmWeakening) ||
        (after.MaxFileSizeMB < before.MaxFileSizeMB && after.MaxFileSizeMB < 100) ||
        after.Sensitivity < before.Sensitivity ||
        after.ScriptDownloads < before.ScriptDownloads ||
        ShieldIds.All.Any(id => before.IsShieldEnabled(id) && !after.IsShieldEnabled(id));

    // ------------------------------------------------------------------ Maintenance

    public CitadelStatus Maintenance(CitadelMaintenanceRequest request, int clientPid)
    {
        if (!request.Begin)
        {
            if (MaintenanceActive)
            {
                EndMaintenance();
            }

            return GetStatus();
        }

        if (_active && !CitadelNative.IsElevated(clientPid))
        {
            throw new InvalidOperationException("La maintenance demande les droits administrateur.");
        }

        if (!VerifyCode(request.Code))
        {
            throw new InvalidOperationException("Code de protection incorrect.");
        }

        int minutes = Math.Clamp(request.Minutes, 1, 30);
        _maintenanceUntilUtc = DateTime.UtcNow.AddMinutes(minutes);
        if (_active)
        {
            OpenServices();
        }

        _engine.Driver?.UpdateConfig(); // le pilote rend les clés le temps de la maintenance
        _engine.Activity.Publish(new ActivityEvent
        {
            Kind = ActivityKind.System,
            Severity = Severity.Medium,
            Title = "Maintenance de Rempart autorisée",
            Detail = request.StopService
                ? "Le service s'arrête pour une installation, une mise à jour ou une désinstallation."
                : $"Verrous ouverts pendant {minutes} min."
        });
        _engine.NotifyStatusChanged();
        if (request.StopService)
        {
            _ = Task.Delay(700).ContinueWith(_ => StopService?.Invoke());
        }

        return GetStatus();
    }

    private void EndMaintenance()
    {
        _maintenanceUntilUtc = DateTime.MinValue;
        if (_active)
        {
            ReadBaseline(); // la maintenance a pu modifier légitimement l'installation
            LockService();
            _ = Task.Run(HashFiles);
        }

        _engine.Driver?.UpdateConfig();
        _engine.NotifyStatusChanged();
    }

    // ------------------------------------------------------------------ État

    public CitadelStatus GetStatus()
    {
        var layers = new List<CitadelLayer>();
        void Add(string id, string name, string state, string detail) =>
            layers.Add(new CitadelLayer { Id = id, Name = name, State = state, Detail = detail });

        uint driver = _engine.Driver?.Version ?? 0;
        if (_active)
        {
            Add("service", "Service verrouillé", _serviceLocked ? "ok" : "partial", _serviceLocked
                ? "Il refuse l'ordre d'arrêt, et un programme administrateur ne peut ni le modifier ni le supprimer."
                : "Il refuse l'ordre d'arrêt, mais ses droits sont ouverts pour le moment.");
            Add("process", "Processus blindé", driver >= 1 ? "ok" : _processHardened ? "partial" : "off", driver >= 1
                ? "Le noyau retire aux autres programmes le droit de l'arrêter, de le figer ou d'y injecter du code."
                : "Durci contre l'injection. Sans le pilote, un programme administrateur déterminé peut encore le tuer ; Windows le relance alors.");
            Add("kernel", "Pilote noyau", driver >= 2 ? "ok" : driver == 1 ? "partial" : "off", driver >= 2
                ? "Verrouille processus, fichiers et registre depuis le noyau, et refuse d'être déchargé."
                : driver == 1
                    ? "Ancienne version : protège le processus et les fichiers, mais pas le registre ni son propre déchargement."
                    : "Non installé. Hors machine de test, il lui faut une signature de Microsoft.");
            Add("boot", "Démarrage garanti", "ok", "Vérifié toutes les 10 secondes et réparé : service, pilote, détournements, icône.");
            Add("files", "Fichiers et réglages scellés", _filesReady ? "ok" : "partial", _filesReady
                ? $"{_files.Count} programmes suivis par empreinte ; réglages et exclusions remis en place s'ils sont modifiés."
                : "Calcul des empreintes en cours…");
            Add("sensors", "Surveillance sans angle mort", _engine.Etw.IsRunning ? "ok" : "off", _engine.Etw.IsRunning
                ? "Relancée toute seule si un programme tente de la couper." + (_etwRestarts > 0 ? $" Relances : {_etwRestarts}." : "")
                : "La session de surveillance est arrêtée.");
            Add("code", "Code de protection", CodeSet ? "ok" : "partial", CodeSet
                ? "Demandé avant toute action qui affaiblit la protection."
                : "Aucun code : choisissez-en un pour que personne d'autre ne puisse désactiver Rempart.");
        }
        else
        {
            Add("mode", "Forteresse", "off", CitadelNative.SafeMode
                ? "Mode sans échec : les verrous sont ouverts pour permettre de réparer l'ordinateur."
                : "Active quand Rempart est installé comme service.");
        }

        int standing = layers.Count(l => l.State == "ok");
        return new CitadelStatus
        {
            Active = _active,
            Summary = !_active ? "Forteresse en attente"
                : MaintenanceActive ? "Maintenance en cours : verrous ouverts"
                : standing == layers.Count ? "Tous les murs sont debout"
                : $"{standing} murs sur {layers.Count} au complet",
            Layers = layers,
            Events = _events.Reverse().ToList(),
            Attempts = Volatile.Read(ref _attempts),
            CodeSet = CodeSet,
            MaintenanceActive = MaintenanceActive,
            MaintenanceUntilUtc = MaintenanceActive ? _maintenanceUntilUtc : null
        };
    }
}
