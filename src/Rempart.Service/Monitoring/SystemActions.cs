using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Rempart.Core.Engine;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Core;
using Rempart.Service.Native;
using Rempart.Service.Shields;

using ActivityEvent = Rempart.Core.Models.ActivityEvent;
using ActivityKind = Rempart.Core.Models.ActivityKind;

namespace Rempart.Service.Monitoring;

/// <summary>Actions du gestionnaire des tâches de Rempart, avec des garde-fous : rien qui puisse arrêter Windows ou la protection.</summary>
internal sealed class SystemActions
{
    private static readonly HashSet<string> LockedServices = new(StringComparer.OrdinalIgnoreCase)
    {
        "Rempart", "RempartDrv", "RpcSs", "RpcEptMapper", "DcomLaunch", "LSM", "SamSs", "EventLog", "PlugPlay", "Power", "BrokerInfrastructure", "CoreMessagingRegistrar",
        "ProfSvc", "UserManager", "SystemEventsBroker", "StateRepository", "gpsvc", "BFE", "mpssvc", "WinDefend", "WdNisSvc", "Sense", "SecurityHealthService", "wscsvc",
        "CryptSvc", "Schedule", "Winmgmt", "AppXSvc", "TrustedInstaller", "nsi", "Dhcp", "Dnscache", "KeyIso", "VaultSvc", "Themes", "AudioEndpointBuilder"
    };

    private readonly ProtectionEngine _engine;
    private readonly ILogger _log;

    public SystemActions(ProtectionEngine engine, ILogger log)
    {
        _engine = engine;
        _log = log;
    }

    // ------------------------------------------------------------------ Processus

    public string Execute(ProcessActionRequest r)
    {
        var started = ProcessNative.GetStartTime(r.Pid);
        if (started is null && !ProcessNative.IsAlive(r.Pid) || started is not null && r.Start != 0 && Math.Abs(started.Value.Ticks - r.Start) > TimeSpan.TicksPerMillisecond)
        {
            throw new InvalidOperationException("Ce processus est déjà terminé.");
        }

        var rec = _engine.Processes.Get(r.Pid);
        string name = rec?.Name ?? $"PID {r.Pid}";
        string done;
        switch (r.Action)
        {
            case "end":
                Guard(r.Pid, rec, name, "arrêter");
                Kill(r.Pid, name);
                done = $"{name} arrêté";
                break;

            case "endTree":
            {
                Guard(r.Pid, rec, name, "arrêter");
                var children = _engine.Processes.Descendants(r.Pid).Where(c => Refusal(c.Pid, c) is null).Reverse().ToList();
                Kill(r.Pid, name);
                int count = children.Count(c => ProcessNative.Terminate(c.Pid, 1));
                done = $"{name} et {count} processus enfant{(count > 1 ? "s" : "")} arrêtés";
                break;
            }

            case "suspend":
                Guard(r.Pid, rec, name, "mettre en pause");
                if (!ProcessNative.Suspend(r.Pid))
                {
                    throw new InvalidOperationException($"Windows refuse de mettre {name} en pause.");
                }

                done = $"{name} mis en pause";
                break;

            case "resume":
                if (_engine.Alerts.HasPendingForPid(r.Pid))
                {
                    throw new InvalidOperationException($"Rempart a mis {name} en pause : décidez dans le tableau de bord (Autoriser ou Arrêter).");
                }

                if (rec?.FrozenWith is { } head)
                {
                    throw new InvalidOperationException($"{name} est en pause avec {head.Name} : décidez dans le tableau de bord (Autoriser ou Arrêter).");
                }

                if (!ProcessNative.Resume(r.Pid))
                {
                    throw new InvalidOperationException($"Windows refuse de reprendre {name}.");
                }

                done = $"{name} reprend";
                break;

            case "priority":
                Guard(r.Pid, rec, name, "changer la priorité de");
                uint priority = r.Value switch { 0 => 0x40, 1 => 0x4000, 2 => 0x20, 3 => 0x8000, 4 => 0x80, _ => throw new ArgumentException("Priorité inconnue.") };
                Require(SystemInfoNative.SetPriority(r.Pid, priority), name);
                done = $"Priorité de {name} changée";
                break;

            case "affinity":
                Guard(r.Pid, rec, name, "changer les cœurs de");
                ulong all = Environment.ProcessorCount >= 64 ? ulong.MaxValue : (1UL << Environment.ProcessorCount) - 1;
                ulong mask = (ulong)r.Value & all;
                if (mask == 0)
                {
                    throw new ArgumentException("Choisis au moins un cœur.");
                }

                Require(SystemInfoNative.SetAffinity(r.Pid, mask), name);
                done = $"Cœurs de {name} changés";
                break;

            case "eco" or "noeco":
                Guard(r.Pid, rec, name, "changer le mode de");
                Require(SystemInfoNative.SetEco(r.Pid, r.Action == "eco"), name);
                done = r.Action == "eco" ? $"{name} passe en mode économe" : $"{name} retrouve toute sa puissance";
                break;

            default:
                throw new ArgumentException("Action inconnue.");
        }

        _engine.Activity.Publish(new ActivityEvent
        {
            Kind = ActivityKind.System,
            Severity = Severity.Low,
            Title = done,
            Detail = "À votre demande, depuis Activité en direct.",
            Path = rec?.ImagePath,
            ProcessName = name,
            Pid = r.Pid
        });
        return done;
    }

    private static void Require(bool ok, string name)
    {
        if (!ok)
        {
            throw new InvalidOperationException($"Windows refuse cette action sur {name}.");
        }
    }

    private static void Kill(int pid, string name)
    {
        if (!ProcessNative.Terminate(pid, 1))
        {
            throw new InvalidOperationException($"Windows refuse d'arrêter {name} (processus protégé).");
        }
    }

    private void Guard(int pid, ProcessRecord? rec, string name, string verb)
    {
        if (Refusal(pid, rec) is { } reason)
        {
            throw new InvalidOperationException($"Impossible de {verb} {name} : {reason}");
        }
    }

    /// <summary>Pourquoi il ne faut pas toucher à ce processus (null = permis).</summary>
    private static string? Refusal(int pid, ProcessRecord? rec)
    {
        if (pid <= 4)
        {
            return "c'est le cœur de Windows.";
        }

        if (pid == Environment.ProcessId || rec is not null && rec.ImagePath.StartsWith(RempartPaths.InstallDirectory.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
        {
            return "c'est Rempart, votre protection.";
        }

        var id = SystemInfoNative.ReadIdentity(pid);
        if (id.Critical)
        {
            return "Windows s'arrêterait aussitôt (écran bleu).";
        }

        string name = rec?.Name ?? "";
        return name.ToLowerInvariant() is "winlogon.exe" or "lsass.exe" or "csrss.exe" or "services.exe" or "smss.exe" or "wininit.exe" or "msmpeng.exe"
            ? "Windows ou sa sécurité en dépend."
            : null;
    }

    // ------------------------------------------------------------------ Services

    public List<ServiceItem> Services()
    {
        var list = SystemInfoNative.Services().Select(s =>
        {
            var item = new ServiceItem
            {
                Name = s.Name,
                DisplayName = s.DisplayName,
                Pid = s.Pid,
                Running = s.State == 4,
                Locked = LockedServices.Contains(s.Name),
                State = s.State switch { 1 => "Arrêté", 2 => "Démarrage…", 3 => "Arrêt…", 4 => "En cours", 5 => "Reprise…", 6 => "Pause…", 7 => "En pause", _ => "" }
            };
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + s.Name);
                if (key is not null)
                {
                    int start = key.GetValue("Start") is int st ? st : 3;
                    bool delayed = key.GetValue("DelayedAutostart") is 1;
                    item.StartType = start switch { 0 => "boot", 1 => "system", 2 => delayed ? "delayed" : "auto", 4 => "disabled", _ => "manual" };
                    item.Account = AccountLabel(key.GetValue("ObjectName") as string);
                    item.Command = Environment.ExpandEnvironmentVariables(key.GetValue("ImagePath") as string ?? "");
                    item.Description = Indirect(key.GetValue("Description") as string);
                    using var parameters = key.OpenSubKey("Parameters");
                    string? dll = (parameters?.GetValue("ServiceDll") ?? key.GetValue("ServiceDll")) as string;
                    item.Path = dll is { Length: > 0 } ? Environment.ExpandEnvironmentVariables(dll) : ExePath(item.Command);
                }
            }
            catch
            {
                // service illisible : montré sans détail
            }

            return item;
        }).ToList();
        Parallel.ForEach(list.Where(i => i.Path.Length > 3), new ParallelOptions { MaxDegreeOfParallelism = 4 }, i =>
        {
            try
            {
                if (File.Exists(i.Path))
                {
                    var trust = _engine.Trust.Verify(i.Path);
                    i.Trust = trust.Level;
                    i.Signer = trust.Signer;
                }
            }
            catch
            {
                // signature illisible
            }
        });
        return list;
    }

    private static string AccountLabel(string? account) => (account ?? "").ToLowerInvariant() switch
    {
        "" or "localsystem" => "Système",
        "nt authority\\localservice" => "Service local",
        "nt authority\\networkservice" => "Service réseau",
        _ => account!
    };

    /// <summary>« @%SystemRoot%\system32\x.dll,-123 » : texte rangé dans une bibliothèque.</summary>
    private static string Indirect(string? text)
    {
        if (string.IsNullOrEmpty(text) || text[0] != '@')
        {
            return text ?? "";
        }

        var buffer = new System.Text.StringBuilder(2048);
        return SHLoadIndirectString(text, buffer, buffer.Capacity, IntPtr.Zero) == 0 ? buffer.ToString() : "";
    }

    [System.Runtime.InteropServices.DllImport("shlwapi.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int SHLoadIndirectString(string source, System.Text.StringBuilder output, int size, IntPtr reserved);

    private static string ExePath(string command)
    {
        string path = PersistenceAnalyzer.NormalizeServicePath(command);
        if (path.StartsWith('"'))
        {
            int end = path.IndexOf('"', 1);
            return end > 1 ? path[1..end] : path.Trim('"');
        }

        int exe = path.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        return exe > 0 ? path[..(exe + 4)] : path;
    }

    public string Execute(ServiceActionRequest r)
    {
        var row = SystemInfoNative.Services().FirstOrDefault(s => s.Name.Equals(r.Name, StringComparison.OrdinalIgnoreCase));
        if (row.Name is null)
        {
            throw new InvalidOperationException("Service introuvable.");
        }

        string label = row.DisplayName.Length > 0 ? row.DisplayName : row.Name;
        bool weakens = r.Action is "stop" or "restart" or "disabled" or "manual" or "delayed";
        if (weakens && LockedServices.Contains(row.Name))
        {
            throw new InvalidOperationException($"« {label} » est nécessaire à Windows, à sa sécurité ou à Rempart : il reste actif.");
        }

        string done;
        try
        {
            switch (r.Action)
            {
                case "start":
                    SystemInfoNative.StartServiceByName(row.Name);
                    done = $"Service « {label} » démarré";
                    break;
                case "stop":
                    SystemInfoNative.StopServiceByName(row.Name);
                    done = $"Service « {label} » arrêté";
                    break;
                case "restart":
                    SystemInfoNative.StopServiceByName(row.Name);
                    SystemInfoNative.StartServiceByName(row.Name);
                    done = $"Service « {label} » redémarré";
                    break;
                case "auto" or "delayed":
                    SystemInfoNative.SetServiceStart(row.Name, 2, r.Action == "delayed");
                    done = $"Service « {label} » : démarrage automatique{(r.Action == "delayed" ? " différé" : "")}";
                    break;
                case "manual":
                    SystemInfoNative.SetServiceStart(row.Name, 3, false);
                    done = $"Service « {label} » : démarrage manuel";
                    break;
                case "disabled":
                    SystemInfoNative.SetServiceStart(row.Name, 4, false);
                    done = $"Service « {label} » : désactivé";
                    break;
                default:
                    throw new ArgumentException("Action inconnue.");
            }
        }
        catch (Win32Exception ex)
        {
            throw new InvalidOperationException($"« {label} » : {ex.Message}");
        }

        _engine.Activity.Publish(new ActivityEvent { Kind = ActivityKind.System, Severity = Severity.Low, Title = done, Detail = "À votre demande, depuis Activité en direct." });
        return done;
    }

    // ------------------------------------------------------------------ Démarrage

    private sealed record Judgement(string Data, PersistenceVerdict Verdict);

    private readonly ConcurrentDictionary<string, Judgement> _judged = new(StringComparer.OrdinalIgnoreCase);
    private int _judging;

    /// <summary>Ce qui se lance tout seul. Les verdicts arrivent en arrière-plan (<see cref="StartupItem.Judged"/>).</summary>
    public List<StartupItem> Startup()
    {
        var entries = PersistenceShield.CurrentEntries()
            .Where(c => c.Kind is not (PersistenceKind.Service or PersistenceKind.PackageList or PersistenceKind.ShellCommand) &&
                        !string.IsNullOrEmpty(c.NewData) && !(c.Kind == PersistenceKind.SensitiveValue && string.Equals(c.NewData, c.Expected, StringComparison.OrdinalIgnoreCase)))
            .ToList();
        var items = new List<StartupItem>(entries.Count);
        bool unjudged = false;
        foreach (var c in entries)
        {
            string id = Key(c);
            var item = new StartupItem
            {
                Id = id,
                Name = DisplayName(c),
                Category = Category(c),
                Location = c.Label + " — " + c.Location,
                Command = c.NewData ?? ""
            };
            (item.Enabled, item.CanToggle) = ReadState(c);
            if (_judged.TryGetValue(id, out var judged) && judged.Data == c.NewData)
            {
                item.Judged = true;
                item.Score = judged.Verdict.Score;
                item.Reason = judged.Verdict.Reason;
                item.Path = judged.Verdict.Target ?? "";
                item.Trust = judged.Verdict.TargetTrust;
                var options = _engine.CurrentScanOptions();
                item.Verdict = item.Score >= options.MaliciousThreshold ? Verdict.Malicious : item.Score >= options.SuspiciousThreshold ? Verdict.Suspicious : Verdict.Clean;
                if (item.Path.Length > 0 && File.Exists(item.Path))
                {
                    item.Signer = _engine.Trust.Verify(item.Path).Signer;
                    item.Company = item.Signer ?? "";
                }
            }

            unjudged |= !item.Judged;

            // Pilotes et bibliothèques de services : ils ont leurs onglets. Ici, seulement s'ils sont douteux.
            if (c.Name is not ("ImagePath" or "ServiceDll") || item.Verdict != Verdict.Clean)
            {
                items.Add(item);
            }
        }

        if (unjudged && Interlocked.Exchange(ref _judging, 1) == 0)
        {
            _ = Task.Run(() => JudgeAll(entries));
        }

        return items;
    }

    private static string Key(PersistenceChange c) => $"{c.Kind}|{c.Location}|{c.Name}";

    private void JudgeAll(List<PersistenceChange> entries)
    {
        try
        {
            var options = _engine.CurrentScanOptions();
            // Ce que l'utilisateur regarde en premier d'abord : clés Run et dossier Démarrage, puis les tâches.
            foreach (var c in entries.OrderBy(c => c.Kind is PersistenceKind.CommandList or PersistenceKind.StartupFile ? 0 : c.Kind == PersistenceKind.ScheduledTask ? 1 : 2))
            {
                string key = Key(c);
                if (!_judged.TryGetValue(key, out var known) || known.Data != c.NewData)
                {
                    _judged[key] = new Judgement(c.NewData ?? "", PersistenceAnalyzer.Evaluate(c, _engine.Scanner, options));
                }
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Examen du démarrage interrompu");
        }
        finally
        {
            Interlocked.Exchange(ref _judging, 0);
        }
    }

    /// <summary>Nom parlant : « StubPath » ou « Debugger » ne disent rien, le nom de la clé qui les contient, si.</summary>
    private static string DisplayName(PersistenceChange c)
    {
        if (c.Kind == PersistenceKind.ScheduledTask)
        {
            return c.Name.TrimStart('\\');
        }

        string parent = c.Location.TrimEnd('\\');
        parent = parent[(parent.LastIndexOf('\\') + 1)..];
        if (parent.Equals("Parameters", StringComparison.OrdinalIgnoreCase))
        {
            parent = Path.GetFileName(Path.GetDirectoryName(c.Location.TrimEnd('\\'))) ?? parent;
        }

        switch (c.Name)
        {
            case "StubPath":
                int hive = c.Location.IndexOf('\\');
                if (hive > 0 && c.Location.StartsWith("HKLM", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        using var key = Registry.LocalMachine.OpenSubKey(c.Location[(hive + 1)..]);
                        if (key?.GetValue(null) is string { Length: > 0 } label && !label.StartsWith('@'))
                        {
                            return label;
                        }
                    }
                    catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException or ArgumentException)
                    {
                        // Clé illisible : son nom suffit.
                    }
                }

                return parent;
            case "ImagePath" or "ServiceDll" or "Driver" or "DllName" or "Debugger":
                return c.Name == "Debugger" ? $"{parent} (débogueur imposé)" : parent;
            case "":
                return parent;
            default:
                return c.Name;
        }
    }

    private static string Category(PersistenceChange c) => c.Kind switch
    {
        _ when c.Name == "ImagePath" => "Services et pilotes",
        _ when c.Name == "ServiceDll" => "Services et pilotes",
        PersistenceKind.ScheduledTask => "Tâches planifiées",
        PersistenceKind.CommandList when c.Label.Contains("Run", StringComparison.Ordinal) || c.Label.Contains("Démarrage", StringComparison.Ordinal) => "Ouverture de session",
        PersistenceKind.StartupFile => "Ouverture de session",
        PersistenceKind.LibraryEntry => "Bibliothèques chargées par Windows",
        _ => "Emplacements sensibles"
    };

    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string RunKey32 = @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";

    private static (bool Enabled, bool CanToggle) ReadState(PersistenceChange c)
    {
        try
        {
            if (c.Kind == PersistenceKind.ScheduledTask)
            {
                var doc = System.Xml.Linq.XDocument.Load(Path.Combine(Environment.SystemDirectory, "Tasks", c.Name.TrimStart('\\')));
                var enabled = doc.Root?.Elements().FirstOrDefault(e => e.Name.LocalName == "Settings")?.Elements().FirstOrDefault(e => e.Name.LocalName == "Enabled");
                return (enabled is null || enabled.Value.Trim() != "false", true);
            }

            if (Approval(c, false) is not { } approval)
            {
                return (true, false);
            }

            using (approval.Key)
            {
                return (approval.Key.GetValue(approval.Name) is not byte[] { Length: > 0 } state || (state[0] & 1) == 0, true);
            }
        }
        catch
        {
            return (true, false);
        }
    }

    /// <summary>Interrupteur de Windows pour cette inscription (le même que celui du gestionnaire des tâches).</summary>
    private static (RegistryKey Key, string Name)? Approval(PersistenceChange c, bool writable)
    {
        const string approved = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\";
        string? folder = null;
        RegistryKey? hive = null;
        string sub = "";
        if (c.Kind == PersistenceKind.StartupFile || c.Label.Contains("dossier Démarrage", StringComparison.Ordinal))
        {
            folder = "StartupFolder";
            string common = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
            if (c.Location.StartsWith(common, StringComparison.OrdinalIgnoreCase))
            {
                hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            }
            else if (SidOfProfile(c.Location) is { } sid)
            {
                hive = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64);
                sub = sid + "\\";
            }
        }
        else if (c.Kind == PersistenceKind.CommandList)
        {
            bool is32 = c.Location.EndsWith(RunKey32, StringComparison.OrdinalIgnoreCase);
            if (!is32 && !c.Location.EndsWith(RunKey, StringComparison.OrdinalIgnoreCase) || c.Location.Contains("Policies", StringComparison.OrdinalIgnoreCase) ||
                c.Location.Contains("Terminal Server", StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            folder = is32 ? "Run32" : "Run";
            if (c.Location.StartsWith("HKLM", StringComparison.OrdinalIgnoreCase))
            {
                hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            }
            else if (c.Location.StartsWith(@"HKU\", StringComparison.OrdinalIgnoreCase))
            {
                hive = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64);
                sub = c.Location[4..].Split('\\')[0] + "\\";
            }
        }

        if (folder is null || hive is null)
        {
            return null;
        }

        using (hive)
        {
            var key = writable ? hive.CreateSubKey(sub + approved + folder) : hive.OpenSubKey(sub + approved + folder);
            // Aucun interrupteur enregistré : l'inscription est active et pourra être désactivée.
            return key is not null ? (key, c.Name) : writable ? null : (hive.OpenSubKey(sub + "Software") ?? RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64), "\u0001");
        }
    }

    private static string? SidOfProfile(string folder)
    {
        using var list = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList");
        foreach (string sid in list?.GetSubKeyNames() ?? Array.Empty<string>())
        {
            using var key = list!.OpenSubKey(sid);
            if (key?.GetValue("ProfileImagePath") is string profile && folder.StartsWith(Environment.ExpandEnvironmentVariables(profile) + "\\", StringComparison.OrdinalIgnoreCase))
            {
                return sid;
            }
        }

        return null;
    }

    public string Toggle(StartupToggleRequest r)
    {
        var change = PersistenceShield.CurrentEntries().FirstOrDefault(c => Key(c).Equals(r.Id, StringComparison.OrdinalIgnoreCase)) ??
                     throw new InvalidOperationException("Cette inscription n'existe plus.");
        if (!r.Enabled && (change.NewData ?? "").Contains(RempartPaths.InstallDirectory, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Rempart doit démarrer avec Windows pour vous protéger.");
        }

        if (change.Kind == PersistenceKind.ScheduledTask)
        {
            var type = Type.GetTypeFromProgID("Schedule.Service") ?? throw new InvalidOperationException("Planificateur de tâches indisponible.");
            dynamic service = Activator.CreateInstance(type)!;
            service.Connect();
            int split = change.Name.LastIndexOf('\\');
            dynamic task = service.GetFolder(split <= 0 ? "\\" : change.Name[..split]).GetTask(change.Name[(split + 1)..]);
            task.Enabled = r.Enabled;
        }
        else
        {
            var approval = Approval(change, true) ?? throw new InvalidOperationException("Cette inscription ne peut pas être désactivée d'ici.");
            using (approval.Key)
            {
                byte[] state = new byte[12];
                state[0] = r.Enabled ? (byte)2 : (byte)3;
                if (!r.Enabled)
                {
                    BitConverter.GetBytes(DateTime.UtcNow.ToFileTimeUtc()).CopyTo(state, 4);
                }

                approval.Key.SetValue(approval.Name, state, RegistryValueKind.Binary);
            }
        }

        string done = $"{change.Name.TrimStart('\\')} {(r.Enabled ? "se lancera à nouveau" : "ne se lancera plus")} au démarrage";
        _engine.Activity.Publish(new ActivityEvent { Kind = ActivityKind.System, Severity = Severity.Low, Title = done, Detail = "À votre demande, depuis Activité en direct." });
        return done;
    }
}
