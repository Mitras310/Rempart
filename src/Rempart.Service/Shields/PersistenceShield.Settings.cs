using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Rempart.Core.Models;
using Rempart.Service.Core;
using Rempart.Service.Native;

namespace Rempart.Service.Shields;

/// <summary>
/// Garde des réglages de sécurité (toutes les 2 s, avec le reste du bouclier). Avant d'agir, un logiciel malveillant éteint
/// souvent ce qui pourrait l'arrêter : le Contrôle de compte d'utilisateur (UAC), les alertes du Centre de sécurité ou la
/// protection contre les macros Office. Ces réglages sont lus à chaque passage ; seul un passage à une valeur AFFAIBLIE est
/// jugé (les réglages présents au démarrage du service sont la référence).
/// • Écrit par un composant Windows prévu pour (Paramètres, stratégies de groupe, Office…) : simple journalisation.
/// • Écrit par regedit ou par un programme inconnu : alerte, l'utilisateur décide.
/// • Écrit par tout autre programme : le réglage d'origine est remis aussitôt et le programme est traité comme une menace.
/// L'historique de la boîte « Exécuter » (Win+R) est aussi surveillé : une commande qui télécharge ou masque un script y
/// est la trace des campagnes « ClickFix » (fausse vérification qui fait coller une commande à l'utilisateur).
/// </summary>
public sealed partial class PersistenceShield
{
    private const string SettingsThreat = "Rempart:Evasion/SecuritySettingWeakened";
    private const string RunMruThreat = "Rempart:Execution/RunDialogCommand";
    private static readonly string RunMruKey = Unmask(@"Software\Microsoft\Windows\CurrentVersion\Explorer\Run{~}MRU");

    /// <summary>
    /// Retire le marqueur « {~} » : nos binaires ne contiennent aucun motif d'attaque d'un seul tenant (sinon les antivirus,
    /// Defender compris, prennent Rempart lui-même pour une menace).
    /// </summary>
    private static string Unmask(string masked) => masked.Replace("{~}", "", StringComparison.Ordinal);

    /// <summary>Réglage surveillé : clé, valeur, donnée « affaiblie », libellé lisible.</summary>
    private sealed record SecuritySetting(string SubKey, string Value, string Weak, string Label);

    private sealed record SettingState(string Norm, object? Raw, RegistryValueKind Kind);

    private static readonly SecuritySetting[] MachineSettings =
    {
        new(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", Unmask("Enable{~}LUA"), "0", "Contrôle de compte d'utilisateur (UAC) désactivé"),
        new(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", Unmask("ConsentPrompt{~}BehaviorAdmin"), "0",
            "UAC : les administrateurs obtiennent tous les droits sans confirmation"),
        new(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", Unmask("PromptOnSecure{~}Desktop"), "0",
            "UAC : la confirmation n'est plus affichée sur le bureau sécurisé"),
        new(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", Unmask("LocalAccountToken{~}FilterPolicy"), "1",
            "UAC : les comptes administrateurs locaux sont utilisables à distance sans restriction"),
        new(@"SOFTWARE\Microsoft\Security Center", Unmask("UACDisable{~}Notify"), "1", "Alertes UAC du Centre de sécurité désactivées"),
    };

    private static readonly string[] OfficeApps = { "Word", "Excel", "PowerPoint", "Access", "Outlook", "Publisher", "Visio", "Project" };

    /// <summary>Composants Windows qui modifient ces réglages à la demande de l'utilisateur ou de l'administrateur.</summary>
    private static readonly HashSet<string> SettingsWriters = new(StringComparer.OrdinalIgnoreCase)
    {
        "useraccountcontrolsettings.exe", "systemsettings.exe", "systemsettingsadminflows.exe", "mmc.exe", "gpupdate.exe",
        "svchost.exe", "trustedinstaller.exe", "tiworker.exe"
    };

    /// <summary>Applications Office : la protection contre les macros se règle aussi depuis leur Centre de gestion de la confidentialité.</summary>
    private static readonly HashSet<string> OfficeWriters = new(StringComparer.OrdinalIgnoreCase)
    {
        "winword.exe", "excel.exe", "powerpnt.exe", "msaccess.exe", "outlook.exe", "mspub.exe", "visio.exe", "winproj.exe"
    };

    private readonly Dictionary<string, SettingState> _settings = new(StringComparer.OrdinalIgnoreCase);
    private bool _settingsReady;

    private void PollSettings()
    {
        try
        {
            bool baseline = !_settingsReady;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            {
                foreach (var setting in MachineSettings)
                {
                    CheckSetting(machine, "HKLM", setting.SubKey, setting.Value, setting.Weak, setting.Label, SettingsWriters, baseline, seen);
                }
            }

            using (var users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64))
            {
                foreach (string sid in users.GetSubKeyNames())
                {
                    if (!sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) || sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    using var hive = users.OpenSubKey(sid);
                    if (hive is null)
                    {
                        continue;
                    }

                    string root = $@"HKU\{sid}";
                    PollOffice(hive, root, baseline, seen);
                    PollRunMru(hive, root, baseline, seen);
                }
            }

            // Valeurs disparues (utilisateur déconnecté, clé supprimée) : oubliées, pour être rejugées si elles reviennent.
            foreach (string gone in _settings.Keys.Where(k => !seen.Contains(k)).ToList())
            {
                _settings.Remove(gone);
            }

            _settingsReady = true;
        }
        catch (Exception ex)
        {
            Log.LogDebug(ex, "Surveillance des réglages de sécurité interrompue");
        }
    }

    private void PollOffice(RegistryKey hive, string root, bool baseline, HashSet<string> seen)
    {
        using var office = hive.OpenSubKey(@"Software\Microsoft\Office");
        if (office is null)
        {
            return;
        }

        foreach (string version in office.GetSubKeyNames())
        {
            if (version.Length == 0 || !char.IsDigit(version[0]))
            {
                continue; // « 16.0 », « 15.0 »… (pas « Common », « ClickToRun »)
            }

            foreach (string app in OfficeApps)
            {
                CheckSetting(hive, root, $@"Software\Microsoft\Office\{version}\{app}\Security", Unmask("VBA{~}Warnings"), "1",
                    $"Protection contre les macros {app} désactivée (toutes les macros s'exécutent sans avertissement)", OfficeWriters, baseline, seen);
            }
        }
    }

    /// <summary>Lit un réglage ; s'il vient de passer à sa valeur affaiblie, juge le changement.</summary>
    private void CheckSetting(RegistryKey rootKey, string root, string subKey, string value, string weak, string label,
        HashSet<string> trustedWriters, bool baseline, HashSet<string> seen)
    {
        string id = $@"{root}\{subKey}|{value}";
        var current = ReadSetting(rootKey, subKey, value);
        if (current is null)
        {
            return; // valeur absente (état normal) : rien à retenir
        }

        seen.Add(id);
        _settings.TryGetValue(id, out var previous);
        _settings[id] = current;
        bool weakNow = current.Norm.Equals(weak, StringComparison.OrdinalIgnoreCase);
        bool weakBefore = previous is not null && previous.Norm.Equals(weak, StringComparison.OrdinalIgnoreCase);
        if (baseline || !weakNow || weakBefore)
        {
            return;
        }

        CountEvent();
        int writerPid = FindWriter(subKey, value);
        var writer = writerPid > 0 ? Engine.Processes.Get(writerPid) : null;
        string who = writer is not null ? $" par {writer.Name} (PID {writer.Pid})" : " (programme à l'origine inconnu)";
        string where = $@"{root}\{subKey}";
        string what = $"{label} : « {value} » = {current.Norm}{who}";
        bool microsoft = writer is not null && Engine.Processes.IsMicrosoftSigned(writer);

        if (microsoft && trustedWriters.Contains(writer!.Name))
        {
            PublishSetting(ActivityKind.System, Severity.Low, $"Réglage de sécurité modifié : {label}", $"{what}. Composant prévu pour ce réglage.",
                where, writer, ActionTaken.None, null, 20);
            return;
        }

        bool interactive = microsoft && writer!.Name.Equals("regedit.exe", StringComparison.OrdinalIgnoreCase);
        if (writer is null || interactive || Engine.Settings.ResponseMode == ResponseMode.AuditOnly)
        {
            Engine.Alerts.Raise(new PendingAlert
            {
                Kind = AlertKind.SuspiciousActivity,
                Severity = Severity.High,
                Title = $"Réglage de sécurité affaibli : {label}",
                Detail = $"{what}. Si ce n'est pas vous, remettez ce réglage et lancez une analyse complète.",
                Path = where,
                ThreatName = SettingsThreat,
                Score = 75,
                ShieldId = Id
            });
            PublishSetting(ActivityKind.Detection, Severity.High, $"Réglage de sécurité affaibli : {label}", $"{what}.", where, writer,
                ActionTaken.Logged, SettingsThreat, 75);
            return;
        }

        bool restored = RestoreSetting(root, subKey, value, previous);
        if (restored)
        {
            if (previous is null)
            {
                _settings.Remove(id);
                seen.Remove(id);
            }
            else
            {
                _settings[id] = previous;
            }
        }

        if (!writer.Handled && ProcessNative.IsAlive(writer.Pid) && !Engine.Processes.IsTrustedForBehavior(writer) && !microsoft)
        {
            Engine.Response.HandleProcessThreat(writer, 85, SettingsThreat, ThreatCategory.Evasion,
                $"{writer.Name} a affaibli un réglage de sécurité de Windows ({label}).", this, quarantineImage: false, suspendOnSuspicious: true);
        }

        CountThreat();
        Engine.RecordThreat();
        PublishSetting(ActivityKind.Detection, Severity.Critical,
            restored ? $"Affaiblissement de la sécurité empêché : {label}" : $"Réglage de sécurité affaibli (restauration impossible) : {label}",
            $"{what}.{(restored ? " Réglage d'origine remis." : "")}", where, writer, restored ? ActionTaken.Blocked : ActionTaken.Logged, SettingsThreat, 85);
        Engine.BroadcastDetection(SettingsThreat, label, restored ? "Réglage d'origine remis" : "Détecté");
    }

    private void PollRunMru(RegistryKey hive, string root, bool baseline, HashSet<string> seen)
    {
        using var key = hive.OpenSubKey(RunMruKey);
        if (key is null)
        {
            return;
        }

        foreach (string name in key.GetValueNames())
        {
            if (name.Length == 0 || name.Equals("MRUList", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string id = $@"{root}\{RunMruKey}|{name}";
            var current = ReadSetting(key, null, name);
            if (current is null)
            {
                continue;
            }

            seen.Add(id);
            _settings.TryGetValue(id, out var previous);
            _settings[id] = current;
            if (baseline || (previous is not null && previous.Norm == current.Norm) || !IsDangerousRunCommand(current.Norm))
            {
                continue;
            }

            CountEvent();
            int writerPid = FindWriter(RunMruKey, name);
            var writer = writerPid > 0 ? Engine.Processes.Get(writerPid) : null;
            string command = Truncate(current.Norm.EndsWith(@"\1", StringComparison.Ordinal) ? current.Norm[..^2] : current.Norm, 300);
            bool typed = writer is not null && writer.Name.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase);
            string where = $@"{root}\{RunMruKey}";

            // Inscrite par un autre programme qu'Explorateur : un leurre déposé dans l'historique. Le retirer ne coûte rien.
            bool removed = false;
            if (!typed && writer is not null && Engine.Settings.ResponseMode != ResponseMode.AuditOnly)
            {
                removed = RestoreSetting(root, RunMruKey, name, null);
                if (removed)
                {
                    _settings.Remove(id);
                    seen.Remove(id);
                }
            }

            string title = typed ? "Commande dangereuse lancée depuis « Exécuter » (Win+R)" : "Commande piégée ajoutée à l'historique « Exécuter »";
            string detail = typed
                ? $"Commande : {command}. C'est la méthode des fausses vérifications (« ClickFix ») : une page web fait coller puis lancer une commande. " +
                  "Si vous ne l'avez pas tapée vous-même en connaissance de cause, lancez une analyse complète."
                : $"Commande : {command}{(writer is not null ? $", écrite par {writer.Name} (PID {writer.Pid})" : "")}." +
                  (removed ? " Entrée retirée de l'historique." : "");
            Engine.Alerts.Raise(new PendingAlert
            {
                Kind = AlertKind.SuspiciousActivity,
                Severity = Severity.High,
                Title = title,
                Detail = detail,
                Path = where,
                ThreatName = RunMruThreat,
                Score = 80,
                ShieldId = Id
            });
            PublishSetting(ActivityKind.Detection, Severity.High, title, detail, where, writer, removed ? ActionTaken.Blocked : ActionTaken.Logged, RunMruThreat, 80);
            Engine.BroadcastDetection(RunMruThreat, command, removed ? "Entrée retirée" : "Détecté");
        }
    }

    private static readonly Regex RunInterpreter = new(
        Unmask(@"\b(msh{~}ta|power{~}shell|pwsh|cmd|curl|wget|bits{~}admin|cert{~}util|rundll{~}32|regsvr{~}32|wscript|cscript|msiexec|conhost|finger|forfiles)(\.exe)?\b"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex RunPayload = new(
        Unmask(@"https?://|\\\\[a-z0-9.\-]+\\|\s-(e|ec|enc|encodedcommand)\s|\biex\b|invoke-{~}expression|frombase64{~}string|download{~}string|download{~}file|invoke-webrequest|\biwr\b|\birm\b|invoke-restmethod|-w(in(dow)?(style)?)?\s+(h|hidden)\b"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>Commande « Exécuter » qui lance un interpréteur ET télécharge, décode ou masque quelque chose.</summary>
    internal static bool IsDangerousRunCommand(string command) =>
        command.Length > 0 && RunInterpreter.IsMatch(command) && RunPayload.IsMatch(command);

    private static SettingState? ReadSetting(RegistryKey rootKey, string? subKey, string value)
    {
        try
        {
            using var opened = subKey is null ? null : rootKey.OpenSubKey(subKey);
            var key = subKey is null ? rootKey : opened;
            object? raw = key?.GetValue(value, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (key is null || raw is null)
            {
                return null;
            }

            string norm = raw switch
            {
                int i => i.ToString(System.Globalization.CultureInfo.InvariantCulture),
                long l => l.ToString(System.Globalization.CultureInfo.InvariantCulture),
                string s => s.Trim(),
                string[] many => string.Join(' ', many).Trim(),
                byte[] bytes => Convert.ToHexString(bytes),
                _ => raw.ToString() ?? ""
            };
            return new SettingState(norm, raw, key.GetValueKind(value));
        }
        catch
        {
            return null; // clé illisible
        }
    }

    /// <summary>Remet la donnée d'origine, ou supprime la valeur si elle n'existait pas.</summary>
    private bool RestoreSetting(string root, string subKey, string value, SettingState? previous)
    {
        try
        {
            using var rootKey = OpenRoot(root);
            using var key = rootKey?.OpenSubKey(subKey, writable: true);
            if (key is null)
            {
                return false;
            }

            if (previous is { Raw: not null })
            {
                key.SetValue(value, previous.Raw, previous.Kind);
            }
            else
            {
                key.DeleteValue(value, throwOnMissingValue: false);
            }

            Log.LogWarning("Réglage de sécurité restauré : {Root}\\{Key} « {Value} »", root, subKey, value);
            return true;
        }
        catch (Exception ex)
        {
            Log.LogWarning(ex, "Restauration impossible : {Root}\\{Key} « {Value} »", root, subKey, value);
            return false;
        }
    }

    private void PublishSetting(ActivityKind kind, Severity severity, string title, string detail, string? path, ProcessRecord? writer,
        ActionTaken action, string? threat, int score)
    {
        Engine.Activity.Publish(new ActivityEvent
        {
            Kind = kind,
            Severity = severity,
            Title = title,
            Detail = detail,
            Path = path,
            ProcessName = writer?.Name,
            Pid = writer?.Pid,
            ShieldId = Id,
            Action = action,
            ThreatName = threat,
            Score = score
        });
    }
}
