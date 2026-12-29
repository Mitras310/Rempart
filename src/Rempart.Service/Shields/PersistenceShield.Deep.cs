using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Rempart.Core.Models;
using Rempart.Core.Util;

namespace Rempart.Service.Shields;

/// <summary>
/// Partie « profonde » du bouclier de démarrage automatique (toutes les 10 s) : services et pilotes, objets COM détournés par
/// utilisateur, abonnements WMI permanents, profils PowerShell. Une référence enregistrée sur le disque permet aussi de voir
/// ce qui a changé PENDANT que Rempart ne tournait pas.
/// </summary>
public sealed partial class PersistenceShield
{
    private const int DeepMilliseconds = 10_000;
    private const string ServicesKey = @"SYSTEM\CurrentControlSet\Services";

    /// <summary>Inscription profonde : ce qui sera lancé, d'où elle vient, comment l'annuler.</summary>
    private sealed record DeepInfo(PersistenceKind Kind, string Label, string Where, string Command, int BaseScore,
        string? Service = null, string? WmiClass = null);

    private sealed class ReferenceFile
    {
        public Dictionary<string, Dictionary<string, string>> Parts { get; set; } = new();

        /// <summary>Inscriptions déjà vues, absentes à cet instant (session fermée, tâche recréée par son logiciel).</summary>
        public Dictionary<string, string> Away { get; set; } = new();

        /// <summary>Déjà dit à l'utilisateur, à l'identique (<see cref="FamiliarEntries.Told"/>).</summary>
        public Dictionary<string, string> Told { get; set; } = new();
    }

    private static string ReferencePath => Path.Combine(RempartPaths.DataRoot, "startup-reference.json");

    private Dictionary<string, Entry> _deepSnapshot = new(StringComparer.OrdinalIgnoreCase);
    private Timer? _deepTimer;
    private int _deepPolling;
    private bool _deepReady;
    private bool _firstRun;
    private readonly object _referenceLock = new();
    private readonly FamiliarEntries _familiar = new();

    private void StartDeep()
    {
        _ = Task.Run(() =>
        {
            try
            {
                var deep = AdoptReference(CaptureDeep(m => Log.LogDebug("{Message}", m)), "deep");
                foreach (var (key, entry) in AdoptHidden(CaptureHidden(m => Log.LogDebug("{Message}", m))))
                {
                    deep[key] = entry;
                }

                _deepSnapshot = deep;
                _deepReady = true;
                SaveReference();
                _deepTimer = new Timer(_ => PollDeep(), null, DeepMilliseconds, DeepMilliseconds);
                SetStatus(ShieldStatus.Active, $"Actif — {_snapshot.Count + _deepSnapshot.Count} inscription(s) surveillée(s) : démarrage, services, pilotes, WMI, COM" +
                                               (Engine.Etw.IsRunning ? "" : " (auteur non identifiable sans ETW)"));
                if (_firstRun)
                {
                    Thread.Sleep(TimeSpan.FromSeconds(90)); // laisser les règles se charger
                    ReviewExisting();
                }
            }
            catch (Exception ex)
            {
                Log.LogWarning(ex, "Surveillance profonde du démarrage non démarrée");
            }
        });
    }

    private void StopDeep()
    {
        _deepTimer?.Dispose();
        _deepTimer = null;
        _deepReady = false;
    }

    private void PollDeep()
    {
        if (Interlocked.Exchange(ref _deepPolling, 1) == 1)
        {
            return;
        }

        PollDoors();
        try
        {
            var current = CaptureDeep(m => Log.LogDebug("{Message}", m));
            var hidden = CaptureHidden(m => Log.LogDebug("{Message}", m));
            _hiddenKeys = hidden.Keys.ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var (key, entry) in hidden)
            {
                current[key] = entry;
            }

            var next = new Dictionary<string, Entry>(current, StringComparer.OrdinalIgnoreCase);
            bool changed = current.Count != _deepSnapshot.Count;
            foreach (var (key, entry) in current)
            {
                _deepSnapshot.TryGetValue(key, out var previous);
                if (previous is not null && previous.Data == entry.Data)
                {
                    continue;
                }

                changed = true;
                bool reverted = Judge(entry, previous);
                DoubtSignatures(entry);
                if (reverted)
                {
                    if (entry.Deep?.Service is not null && previous is null)
                    {
                        continue; // service désactivé (toujours présent) : son état actuel devient la référence
                    }

                    if (previous is null)
                    {
                        next.Remove(key);
                    }
                    else
                    {
                        next[key] = previous;
                    }
                }
            }

            _deepSnapshot = next;
            if (changed)
            {
                SaveReference();
            }
        }
        catch (Exception ex)
        {
            Log.LogDebug(ex, "Surveillance profonde du démarrage interrompue");
        }
        finally
        {
            Interlocked.Exchange(ref _deepPolling, 0);
        }
    }

    // ------------------------------------------------------------------ Référence conservée entre deux démarrages

    internal static string Fingerprint(string data) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(data)), 0, 8);

    /// <summary>
    /// Compare l'état actuel à la référence enregistrée : ce qui a été ajouté ou modifié pendant que Rempart était arrêté est
    /// retiré de l'état connu, donc jugé au premier passage.
    /// </summary>
    private Dictionary<string, Entry> AdoptReference(Dictionary<string, Entry> current, string part)
    {
        ReferenceFile reference;
        try
        {
            if (!File.Exists(ReferencePath))
            {
                _firstRun = true;
                return current;
            }

            reference = JsonFileStore.Load<ReferenceFile>(ReferencePath);
        }
        catch
        {
            return current;
        }

        if (part == "base")
        {
            _familiar.Recall(reference.Told); // une seule fois : relu plus tard, il ferait revenir ce qui vient d'être oublié
        }

        _familiar.Learn(reference.Away);
        _familiar.Learn(reference.Parts.GetValueOrDefault(part));
        if (!reference.Parts.TryGetValue(part, out var known) || known.Count == 0)
        {
            return current;
        }

        var lookup = new Dictionary<string, string>(known, StringComparer.OrdinalIgnoreCase);
        var changed = current.Where(p => p.Value.Data.Length > 0 && (!lookup.TryGetValue(p.Key, out string? f) || f != Fingerprint(p.Value.Data)))
            .Select(p => p.Key).ToList();
        if (changed.Count == 0)
        {
            return current;
        }

        if (changed.Count > 80)
        {
            Log.LogInformation("Démarrage automatique : {Count} changements depuis la dernière fois (mise à niveau de Windows ?) — nouvelle référence", changed.Count);
            _firstRun = true; // trop de changements pour les juger un par un : examen silencieux, seules les vraies menaces sont signalées
            return current;
        }

        Log.LogInformation("Démarrage automatique : {Count} changement(s) survenus pendant l'arrêt de Rempart, examen en cours", changed.Count);
        var adopted = new Dictionary<string, Entry>(current, StringComparer.OrdinalIgnoreCase);
        foreach (string key in changed)
        {
            adopted.Remove(key);
        }

        return adopted;
    }

    private static bool HasReference(string part)
    {
        try
        {
            return File.Exists(ReferencePath) && JsonFileStore.Load<ReferenceFile>(ReferencePath).Parts.TryGetValue(part, out var known) && known.Count > 0;
        }
        catch
        {
            return false;
        }
    }

    private void SaveReference()
    {
        if (!_deepReady || !Engine.Elevated)
        {
            return;
        }

        lock (_referenceLock)
        {
            try
            {
                var parts = new Dictionary<string, Dictionary<string, string>>
                {
                    ["base"] = _snapshot.Where(p => p.Value.Data.Length > 0).ToDictionary(p => p.Key, p => Fingerprint(p.Value.Data)),
                    ["deep"] = _deepSnapshot.Where(p => !_hiddenKeys.Contains(p.Key)).ToDictionary(p => p.Key, p => Fingerprint(p.Value.Data)),
                    ["hidden"] = _deepSnapshot.Where(p => _hiddenKeys.Contains(p.Key)).ToDictionary(p => p.Key, p => Fingerprint(p.Value.Data))
                };
                foreach (var part in parts.Values)
                {
                    _familiar.Learn(part);
                }

                JsonFileStore.Save(ReferencePath, new ReferenceFile
                {
                    Parts = parts,
                    Away = _familiar.Absent(parts.Values.SelectMany(p => p.Keys).ToHashSet(StringComparer.OrdinalIgnoreCase)),
                    Told = _familiar.AllTold()
                });
            }
            catch (Exception ex)
            {
                Log.LogDebug(ex, "Référence du démarrage automatique non enregistrée");
            }
        }
    }

    /// <summary>Premier démarrage de Rempart sur ce PC : ce qui est DÉJÀ inscrit est examiné une fois ; seul le malveillant est signalé.</summary>
    private void ReviewExisting()
    {
        var options = Engine.CurrentScanOptions();
        var exclusions = new ExclusionManagerView(p => Engine.Exclusions.IsPathExcluded(p) || Engine.Exclusions.IsProcessExcluded(p));
        foreach (var entry in _snapshot.Values.Concat(_deepSnapshot.Values).ToList())
        {
            if (!IsRunning)
            {
                return;
            }

            try
            {
                if (ToChange(entry, null) is not { } change)
                {
                    continue;
                }

                var verdict = PersistenceAnalyzer.Evaluate(change, Engine.Scanner, options, exclusions);
                if (verdict.Score < Engine.Settings.Thresholds.Malicious)
                {
                    continue;
                }

                bool file = verdict.Target is not null && LocalFile.Exists(verdict.Target) && verdict.TargetTrust != TrustLevel.Microsoft;
                Engine.Alerts.Raise(new PendingAlert
                {
                    Kind = file ? AlertKind.SuspiciousFile : AlertKind.SuspiciousActivity,
                    Severity = Severity.High,
                    Title = $"Déjà présent au démarrage de Windows : {DisplayName(entry)}",
                    Detail = $"{change.Label} : {Truncate(change.NewData ?? "", 200)}. {verdict.Reason}. Cette inscription existait avant Rempart : vérifiez que vous la connaissez.",
                    Path = file ? verdict.Target : entry.Task?.XmlPath ?? entry.FilePath ?? $"{entry.Root}\\{entry.SubKey}",
                    ThreatName = "Rempart:Persistence/ExistingAutoStart",
                    Score = verdict.Score,
                    ShieldId = Id
                });
            }
            catch (Exception ex)
            {
                Log.LogDebug(ex, "Examen impossible : {Key}", entry.Key);
            }
        }
    }

    // ------------------------------------------------------------------ Capture

    private static Dictionary<string, Entry> CaptureDeep(Action<string>? log)
    {
        var map = new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);
        Try(() => CaptureServices(map), log, "services");
        Try(() => CaptureCom(map), log, "objets COM");
        Try(() => CaptureProfiles(map), log, "profils PowerShell");
        Try(() => CaptureWmi(map), log, "abonnements WMI");
        Try(() => CaptureAssistants(map), log, "assistants de programmation");
        return map;
    }

    private static void Try(Action action, Action<string>? log, string what)
    {
        try
        {
            action();
        }
        catch (Exception ex)
        {
            log?.Invoke($"Lecture impossible ({what}) : {ex.Message}");
        }
    }

    private static void CaptureServices(Dictionary<string, Entry> map)
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var services = hklm.OpenSubKey(ServicesKey);
        foreach (string name in services?.GetSubKeyNames() ?? Array.Empty<string>())
        {
            RegistryKey? key;
            try
            {
                key = services!.OpenSubKey(name);
            }
            catch
            {
                continue; // service protégé
            }

            using (key)
            {
                if (key?.GetValue("Type") is not int type || (type & 0x80) != 0)
                {
                    continue; // 0x80 : copie par utilisateur d'un service Windows (nom changeant à chaque session)
                }

                bool driver = (type & 0x0B) != 0;
                string sub = $"{ServicesKey}\\{name}";
                AddDeep(map, key, sub, "ImagePath", name, driver
                    ? new DeepInfo(PersistenceKind.LibraryEntry, "Pilote Windows", $"HKLM\\{sub}", "", 20, name)
                    : new DeepInfo(PersistenceKind.Service, "Service Windows", $"HKLM\\{sub}", "", 20, name));
                AddDeep(map, key, sub, "FailureCommand", name, new DeepInfo(PersistenceKind.Service, "Commande de secours d'un service", $"HKLM\\{sub}", "", 10, name));
                try
                {
                    using var parameters = key.OpenSubKey("Parameters");
                    if (parameters is not null)
                    {
                        AddDeep(map, parameters, sub + @"\Parameters", "ServiceDll", name,
                            new DeepInfo(PersistenceKind.LibraryEntry, "Bibliothèque d'un service partagé", $"HKLM\\{sub}\\Parameters", "", 40));
                    }
                }
                catch
                {
                    // paramètres protégés
                }
            }
        }
    }

    private static void AddDeep(Dictionary<string, Entry> map, RegistryKey key, string subKey, string valueName, string owner, DeepInfo info, string root = "HKLM")
    {
        if (key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not { } raw || raw.ToString() is not { Length: > 0 } data)
        {
            return;
        }

        string k = $"DEEP|{root}\\{subKey}|{valueName}";
        map[k] = new Entry(k, root, subKey, valueName, data, raw, key.GetValueKind(valueName), null, null, null, info with { Command = data });
    }

    private static void CaptureCom(Dictionary<string, Entry> map)
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(@"Software\Classes\CLSID");
        using var users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64);
        foreach (string sid in users.GetSubKeyNames().Where(s => Rempart.Core.Util.UserProfiles.IsPerson(s) && s.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase)))
        {
            foreach (string branch in new[] { "CLSID", @"WOW6432Node\CLSID" })
            {
                using var classes = users.OpenSubKey($"{sid}\\{branch}");
                foreach (string clsid in classes?.GetSubKeyNames() ?? Array.Empty<string>())
                {
                    using var item = classes!.OpenSubKey(clsid);
                    if (item is null)
                    {
                        continue;
                    }

                    bool? hijack = null;
                    foreach (string server in item.GetSubKeyNames())
                    {
                        bool inproc = server.Equals("InprocServer32", StringComparison.OrdinalIgnoreCase);
                        bool local = server.Equals("LocalServer32", StringComparison.OrdinalIgnoreCase);
                        bool scriptlet = server.Equals("ScriptletURL", StringComparison.OrdinalIgnoreCase);
                        if (!inproc && !local && !scriptlet)
                        {
                            continue;
                        }

                        // Objet de Windows ou d'un logiciel « de la machine » redéfini pour l'utilisateur : détournement possible.
                        if (hijack is null)
                        {
                            using var original = machine?.OpenSubKey(clsid);
                            hijack = original is not null;
                        }

                        using var key = item.OpenSubKey(server);
                        if (key is null)
                        {
                            continue;
                        }

                        string sub = $"{branch}\\{clsid}\\{server}";
                        string label = hijack == true ? "Objet Windows (COM) redéfini pour l'utilisateur" : "Objet COM de l'utilisateur";
                        AddDeep(map, key, sub, "", clsid, new DeepInfo(local ? PersistenceKind.ShellCommand : PersistenceKind.LibraryEntry, label,
                            $"HKU\\{sid}\\{sub}", "", scriptlet ? 85 : hijack == true ? local ? 35 : 55 : 0), $"HKU\\{sid}");
                    }
                }
            }
        }
    }

    private static void CaptureProfiles(Dictionary<string, Entry> map)
    {
        var folders = new List<string>
        {
            Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"PowerShell\7")
        };
        foreach (var profile in UserProfiles.GetAll())
        {
            folders.Add(Path.Combine(profile.Documents, "WindowsPowerShell"));
            folders.Add(Path.Combine(profile.Documents, "PowerShell"));
        }

        foreach (string folder in folders.Distinct(StringComparer.OrdinalIgnoreCase).Where(Directory.Exists))
        {
            foreach (string name in new[] { "profile.ps1", "Microsoft.PowerShell_profile.ps1", "Microsoft.PowerShellISE_profile.ps1" })
            {
                var file = new FileInfo(Path.Combine(folder, name));
                if (file.Exists)
                {
                    string k = "FILE|" + file.FullName;
                    map[k] = new Entry(k, folder, "", name, $"{file.Length}|{file.LastWriteTimeUtc.Ticks}", null, RegistryValueKind.Unknown, null, file.FullName, null,
                        new DeepInfo(PersistenceKind.ProfileScript, "Profil PowerShell", folder, file.FullName, 10));
                }
            }
        }
    }

    private static DateTime _wmiReadUtc = DateTime.MinValue;
    private static List<(string Class, string Name, string Command)> _wmi = new();

    private static void CaptureWmi(Dictionary<string, Entry> map)
    {
        if ((DateTime.UtcNow - _wmiReadUtc).TotalSeconds > 40)
        {
            _wmi = ReadWmi();
            _wmiReadUtc = DateTime.UtcNow;
        }

        foreach (var (cls, name, command) in _wmi)
        {
            string k = $"WMI|{cls}|{name}";
            bool script = cls.StartsWith("ActiveScript", StringComparison.Ordinal);
            map[k] = new Entry(k, @"WMI root\subscription", "", name, command, null, RegistryValueKind.Unknown, null, null, null,
                new DeepInfo(PersistenceKind.WmiConsumer, script ? "Script lancé par un événement Windows (WMI)" : "Commande lancée par un événement Windows (WMI)",
                    @"root\subscription", command, script ? 55 : 60, null, cls));
        }
    }

    private static List<(string, string, string)> ReadWmi()
    {
        var list = new List<(string, string, string)>();
        dynamic wmi = ConnectWmi();
        foreach (string cls in new[] { "CommandLineEventConsumer", "ActiveScriptEventConsumer" })
        {
            foreach (dynamic c in wmi.ExecQuery("SELECT * FROM " + cls))
            {
                string name = (string?)c.Name ?? "";
                string command = cls.StartsWith("Command", StringComparison.Ordinal)
                    ? (string?)c.CommandLineTemplate is { Length: > 0 } line ? line : (string?)c.ExecutablePath ?? ""
                    : (string?)c.ScriptText is { Length: > 0 } text ? text : (string?)c.ScriptFileName ?? "";
                list.Add((cls, name, command.Length > 4000 ? command[..4000] : command));
            }
        }

        return list;
    }

    private static dynamic ConnectWmi()
    {
        var type = Type.GetTypeFromProgID("WbemScripting.SWbemLocator") ?? throw new InvalidOperationException("WMI indisponible");
        dynamic locator = Activator.CreateInstance(type)!;
        return locator.ConnectServer(".", @"root\subscription");
    }

    // ------------------------------------------------------------------ Annulation

    /// <summary>Annulation propre aux inscriptions profondes ; null = annulation ordinaire (valeur de registre, fichier).</summary>
    private bool? RevertDeep(Entry entry, DeepInfo deep, Entry? previous)
    {
        if (entry.Key.StartsWith(AssistantPrefix, StringComparison.Ordinal))
        {
            return false; // réglages d'une application de l'utilisateur : signalés, jamais modifiés
        }

        if (deep.WmiClass is { } cls)
        {
            return RemoveWmi(cls, entry.ValueName);
        }

        if (deep.Service is { } service && previous?.Raw is null)
        {
            // Nouveau service : désactivé (réversible), jamais supprimé.
            using var key = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey($"{ServicesKey}\\{service}", writable: true);
            if (key is null)
            {
                return false;
            }

            key.SetValue("Start", 4, RegistryValueKind.DWord);
            Log.LogWarning("Service désactivé : {Service}", service);
            return true;
        }

        return null;
    }

    private bool RemoveWmi(string cls, string name)
    {
        try
        {
            dynamic wmi = ConnectWmi();
            foreach (dynamic binding in wmi.ExecQuery("SELECT * FROM __FilterToConsumerBinding"))
            {
                string consumer = (string?)binding.Consumer ?? "";
                if (consumer.Contains(cls, StringComparison.OrdinalIgnoreCase) && consumer.Contains($"\"{name}\"", StringComparison.OrdinalIgnoreCase))
                {
                    binding.Delete_();
                }
            }

            foreach (dynamic c in wmi.ExecQuery("SELECT * FROM " + cls))
            {
                if (string.Equals((string?)c.Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    c.Delete_();
                }
            }

            _wmiReadUtc = DateTime.MinValue;
            Log.LogWarning("Abonnement WMI retiré : {Class} « {Name} »", cls, name);
            return true;
        }
        catch (Exception ex)
        {
            Log.LogWarning(ex, "Abonnement WMI non retiré : {Class} « {Name} »", cls, name);
            return false;
        }
    }
}