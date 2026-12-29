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

    /// <summary>Historique de la barre d'adresse de l'Explorateur : la variante « FileFix » y fait coller la commande.</summary>
    private static readonly string TypedPathsKey = Unmask(@"Software\Microsoft\Windows\CurrentVersion\Explorer\Typed{~}Paths");

    private const string ExtensionThreat = "Rempart:Browser/ForcedExtension";

    /// <summary>Stratégies qui imposent une extension au navigateur (installée d'office, impossible à retirer pour l'utilisateur).</summary>
    private static readonly string[] ForcedExtensionKeys =
    {
        @"SOFTWARE\Policies\Google\Chrome\ExtensionInstall{~}Forcelist", @"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstall{~}Forcelist",
        @"SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstall{~}Forcelist", @"SOFTWARE\Policies\Chromium\ExtensionInstall{~}Forcelist",
        @"SOFTWARE\Policies\Vivaldi\ExtensionInstall{~}Forcelist", @"SOFTWARE\Policies\Opera Software\Opera\ExtensionInstall{~}Forcelist",
        @"SOFTWARE\Policies\Mozilla\Firefox\Extensions\Install"
    };

    /// <summary>Adresses de mise à jour des boutiques officielles (Chrome Web Store, Edge Add-ons, Mozilla).</summary>
    private static readonly string[] OfficialStores =
        { "https://clients2.google.com/service/update2/crx", "https://edge.microsoft.com/extensionwebstorebase/v1/crx", "https://addons.mozilla.org/" };

    /// <summary>
    /// Retire le marqueur « {~} » : nos binaires ne contiennent aucun motif d'attaque d'un seul tenant (sinon les antivirus,
    /// Defender compris, prennent Rempart lui-même pour une menace).
    /// </summary>
    private static string Unmask(string masked) => masked.Replace("{~}", "", StringComparison.Ordinal);

    /// <summary>Réglage surveillé : clé, valeur, donnée « affaiblie », libellé lisible.</summary>
    private sealed record SecuritySetting(string SubKey, string Value, string Weak, string Label, bool AlertOnly = false);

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
        // Chiffrement lié à l'application (Chrome 127+) : il empêche un programme quelconque de déchiffrer cookies et mots de
        // passe. Les voleurs de mots de passe le désactivent par cette stratégie quand ils ont les droits d'administrateur.
        new(@"SOFTWARE\Policies\Google\Chrome", Unmask("ApplicationBound{~}EncryptionEnabled"), "0",
            "Chrome : protection des cookies et des mots de passe enregistrés (chiffrement lié à l'application) désactivée"),
        new(@"SOFTWARE\Policies\BraveSoftware\Brave", Unmask("ApplicationBound{~}EncryptionEnabled"), "0",
            "Brave : protection des cookies et des mots de passe enregistrés désactivée"),
        new(@"SOFTWARE\Policies\Chromium", Unmask("ApplicationBound{~}EncryptionEnabled"), "0",
            "Chromium : protection des cookies et des mots de passe enregistrés désactivée"),
        // Mots de passe gardés en clair dans la mémoire de Windows, ou mémoire des mots de passe laissée sans protection.
        new(@"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", Unmask("UseLogon{~}Credential"), "1", "Windows garde le mot de passe en clair dans sa mémoire"),
        new(@"SYSTEM\CurrentControlSet\Control\Lsa", Unmask("RunAs{~}PPL"), "0", "Protection de la mémoire des mots de passe de Windows désactivée"),
        // Avertissement de Windows devant un programme inconnu venu d'Internet.
        new(@"SOFTWARE\Policies\Microsoft\Windows\System", Unmask("Enable{~}SmartScreen"), "0", "SmartScreen (avertissement devant un programme inconnu) désactivé"),
        new(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", Unmask("SmartScreen{~}Enabled"), "Off", "SmartScreen (avertissement devant un programme inconnu) désactivé"),
        // Microsoft Defender éteint par une stratégie : l'utilisateur, lui, passe par la fenêtre de Windows.
        new(@"SOFTWARE\Policies\Microsoft\Windows Defender", Unmask("Disable{~}AntiSpyware"), "1", "Microsoft Defender désactivé par une stratégie"),
        new(@"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", Unmask("Disable{~}RealtimeMonitoring"), "1",
            "Protection en temps réel de Microsoft Defender désactivée par une stratégie"),
        // Journaux de Windows : éteints, plus aucune trace.
        new(@"SYSTEM\CurrentControlSet\Control\WMI\Autologger\EventLog-Security", "Start", "0", "Journal de sécurité de Windows éteint"),
        new(@"SYSTEM\CurrentControlSet\Control\WMI\Autologger\EventLog-System", "Start", "0", "Journal système de Windows éteint"),
        new(@"SYSTEM\CurrentControlSet\Control\WMI\Autologger\EventLog-Application", "Start", "0", "Journal des applications de Windows éteint"),
        // Prise de contrôle à distance : l'utilisateur peut la vouloir, il est seulement prévenu.
        new(@"SYSTEM\CurrentControlSet\Control\Terminal Server", Unmask("fDeny{~}TSConnections"), "0", "Bureau à distance ouvert : ce PC accepte d'être contrôlé depuis un autre", AlertOnly: true),
    };

    /// <summary>Réglages propres à chaque compte.</summary>
    private static readonly SecuritySetting[] UserSettings =
    {
        new(@"Software\Microsoft\Windows Script\Settings", Unmask("Amsi{~}Enable"), "0", "Analyse des scripts par l'antivirus désactivée"),
        new(@"Software\Microsoft\Windows\CurrentVersion\Policies\System", Unmask("DisableTask{~}Mgr"), "1", "Gestionnaire des tâches interdit"),
        new(@"Software\Microsoft\Windows\CurrentVersion\Policies\System", Unmask("DisableRegistry{~}Tools"), "1", "Éditeur du registre interdit"),
        new(@"Software\Microsoft\Windows\CurrentVersion\Policies\Attachments", Unmask("SaveZone{~}Information"), "1",
            "Fichiers venus d'Internet : Windows n'en garde plus la trace"),
    };

    private static readonly string DefenderExclusions = Unmask(@"SOFTWARE\Microsoft\Windows Defender\Exclu{~}sions");
    private const string ExclusionThreat = "Rempart:Evasion/DefenderExclusion";

    private static readonly string[] OfficeApps = { "Word", "Excel", "PowerPoint", "Access", "Outlook", "Publisher", "Visio", "Project" };

    /// <summary>Composants Windows qui modifient ces réglages à la demande de l'utilisateur ou de l'administrateur.</summary>
    private static readonly HashSet<string> SettingsWriters = new(StringComparer.OrdinalIgnoreCase)
    {
        "useraccountcontrolsettings.exe", "systemsettings.exe", "systemsettingsadminflows.exe", "mmc.exe", "gpupdate.exe",
        "svchost.exe", "trustedinstaller.exe", "tiworker.exe", "securityhealthservice.exe", "sechealthui.exe"
    };

    /// <summary>Applications Office : la protection contre les macros se règle aussi depuis leur Centre de gestion de la confidentialité.</summary>
    private static readonly HashSet<string> OfficeWriters = new(StringComparer.OrdinalIgnoreCase)
    {
        "winword.exe", "excel.exe", "powerpnt.exe", "msaccess.exe", "outlook.exe", "mspub.exe", "visio.exe", "winproj.exe"
    };

    private readonly Dictionary<string, SettingState> _settings = new(StringComparer.OrdinalIgnoreCase);
    private bool _settingsReady;

    /// <summary>Rangées à part des inscriptions au démarrage, dans la même mémoire.</summary>
    internal const string Decided = "SET|";

    /// <summary>Questions posées sur un réglage, en attente d'une réponse : alerte → réglage et valeur.</summary>
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (string Id, string Value)> _asked = new();

    /// <summary>
    /// Les réglages d'un compte ne sont lisibles que session ouverte : à chaque démarrage du PC, celui qui était déjà affaibli paraissait
    /// l'être à l'instant, et la même question revenait (journal du 29/12/2026). Elle revient toujours tant que personne n'a répondu ;
    /// une fois la réponse donnée, seul un changement la repose.
    /// </summary>
    private void AskAboutSetting(PendingAlert alert, string id, string value)
    {
        if (ReferenceEquals(Engine.Alerts.Raise(alert), alert)) // une autre question l'a remplacée : celle-ci n'a pas été vue
        {
            _asked[alert.Id] = (Decided + id, Fingerprint(value));
        }
    }

    private void OnAnswered(PendingAlert alert)
    {
        if (_asked.TryRemove(alert.Id, out var setting))
        {
            _familiar.Tell(setting.Id, setting.Value);
            SaveReference();
        }
    }

    /// <summary>Réglage revenu avec la session, à l'identique, sans que personne l'écrive, et dont l'utilisateur a déjà décidé.</summary>
    private bool AlreadyDecided(string id, string value, SettingState? previous, ProcessRecord? writer) =>
        IsDecided(_familiar, id, value, previous is null, writer is not null);

    internal static bool IsDecided(FamiliarEntries familiar, string id, string value, bool absentBefore, bool written) =>
        absentBefore && !written && familiar.Told(Decided + id, Fingerprint(value));

    /// <summary>
    /// Une réponse ne vaut que pour le réglage laissé en place : corrigé ou effacé pendant que la session est ouverte, il est oublié, et
    /// un nouvel affaiblissement repose la question. Session fermée, on ne sait rien : la réponse est gardée.
    /// </summary>
    internal static List<string> Outdated(IEnumerable<string> told, ISet<string> seen, IReadOnlyCollection<string> open) =>
        told.Where(key => key.StartsWith(Decided, StringComparison.Ordinal) && key[Decided.Length..] is var id && !seen.Contains(id) &&
                          open.Any(root => id.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase))).ToList();

    private void PollSettings()
    {
        try
        {
            bool baseline = !_settingsReady;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var open = new List<string> { "HKLM" };

            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            {
                foreach (var setting in MachineSettings)
                {
                    CheckSetting(machine, "HKLM", setting.SubKey, setting.Value, setting.Weak, setting.Label, SettingsWriters, baseline, seen, setting.AlertOnly);
                }

                PollDefenderExclusions(machine, baseline, seen);

                PollForcedExtensions(machine, "HKLM", baseline, seen);
            }

            using (var users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64))
            {
                foreach (string sid in users.GetSubKeyNames())
                {
                    if (!Rempart.Core.Util.UserProfiles.IsPerson(sid) || sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    using var hive = users.OpenSubKey(sid);
                    if (hive is null)
                    {
                        continue;
                    }

                    string root = $@"HKU\{sid}";
                    open.Add(root);
                    foreach (var setting in UserSettings)
                    {
                        CheckSetting(hive, root, setting.SubKey, setting.Value, setting.Weak, setting.Label, SettingsWriters, baseline, seen, setting.AlertOnly);
                    }

                    PollOffice(hive, root, baseline, seen);
                    PollProxy(hive, root, baseline, seen);
                    PollRunMru(hive, root, RunMruKey, baseline, seen);
                    PollRunMru(hive, root, TypedPathsKey, baseline, seen);
                    PollForcedExtensions(hive, root, baseline, seen);
                }
            }

            // Valeurs disparues (utilisateur déconnecté, clé supprimée) : oubliées, pour être rejugées si elles reviennent.
            foreach (string gone in _settings.Keys.Where(k => !seen.Contains(k)).ToList())
            {
                _settings.Remove(gone);
            }

            if (Outdated(_familiar.ToldKeys, seen, open).Count(_familiar.Forget) > 0)
            {
                SaveReference();
            }

            _settingsReady = true;
        }
        catch (Exception ex)
        {
            Log.LogDebug(ex, "Surveillance des réglages de sécurité interrompue");
        }
    }

    /// <summary>
    /// Nouvelle exclusion de Microsoft Defender : le premier geste de beaucoup de virus (« n'analyse plus C:\ »). Elle passe par Defender
    /// lui-même, qui l'écrit : l'auteur est inconnu. Rempart prévient et ne touche pas aux réglages de Defender.
    /// </summary>
    private void PollDefenderExclusions(RegistryKey machine, bool baseline, HashSet<string> seen)
    {
        foreach (string list in new[] { "Paths", "Processes", "Extensions" })
        {
            string subKey = $@"{DefenderExclusions}\{list}";
            string[] names;
            try
            {
                using var key = machine.OpenSubKey(subKey);
                names = key?.GetValueNames() ?? Array.Empty<string>();
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
            {
                continue; // Windows ne montre cette liste qu'aux administrateurs
            }

            foreach (string name in names.Where(n => n.Length > 0))
            {
                string id = $@"HKLM\{subKey}|{name}";
                seen.Add(id);
                if (!_settings.TryAdd(id, new SettingState(name, null, RegistryValueKind.None)) || baseline || name.StartsWith(Rempart.Core.Util.RempartPaths.InstallDirectory, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                CountEvent();
                string title = $"Microsoft Defender n'analysera plus « {Truncate(name, 120)} »";
                const string detail = "Une exclusion vient d'être ajoutée à Microsoft Defender. Si ce n'est pas vous, c'est le geste d'un virus qui veut passer inaperçu : " +
                                      "retirez-la dans Sécurité Windows et lancez une analyse complète. Rempart, lui, analyse toujours cet endroit.";
                Engine.Alerts.Raise(new PendingAlert
                {
                    Kind = AlertKind.SuspiciousActivity,
                    Severity = Severity.High,
                    Title = title,
                    Detail = detail,
                    Path = $@"HKLM\{subKey}",
                    ThreatName = ExclusionThreat,
                    Score = 70,
                    ShieldId = Id
                });
                PublishSetting(ActivityKind.Detection, Severity.High, title, detail, $@"HKLM\{subKey}", null, ActionTaken.Logged, ExclusionThreat, 70);
            }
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
        HashSet<string> trustedWriters, bool baseline, HashSet<string> seen, bool alertOnly = false)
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
        if (!weakNow && _familiar.Forget(Decided + id))
        {
            SaveReference(); // remis comme il faut : affaibli de nouveau, il sera signalé
        }

        if (baseline || !weakNow || weakBefore)
        {
            return;
        }

        int writerPid = FindWriter(subKey, value);
        var writer = writerPid > 0 ? Engine.Processes.Get(writerPid) : null;
        if (AlreadyDecided(id, current.Norm, previous, writer))
        {
            return;
        }

        CountEvent();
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
        if (writer is null || interactive || alertOnly || Engine.Settings.ResponseMode == ResponseMode.AuditOnly)
        {
            AskAboutSetting(new PendingAlert
            {
                Kind = AlertKind.SuspiciousActivity,
                Severity = Severity.High,
                Title = $"Réglage de sécurité affaibli : {label}",
                Detail = $"{what}. Si ce n'est pas vous, remettez ce réglage et lancez une analyse complète.",
                Path = where,
                ThreatName = SettingsThreat,
                Score = 75,
                ShieldId = Id
            }, id, current.Norm);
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

    /// <summary>Historique d'une boîte où l'utilisateur colle des commandes : « Exécuter » (Win+R) ou barre d'adresse de l'Explorateur.</summary>
    private void PollRunMru(RegistryKey hive, string root, string historyKey, bool baseline, HashSet<string> seen)
    {
        bool addressBar = ReferenceEquals(historyKey, TypedPathsKey);
        using var key = hive.OpenSubKey(historyKey);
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

            string id = $@"{root}\{historyKey}|{name}";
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

            int writerPid = FindWriter(historyKey, name);
            var writer = writerPid > 0 ? Engine.Processes.Get(writerPid) : null;
            if (AlreadyDecided(id, current.Norm, previous, writer))
            {
                continue;
            }

            CountEvent();
            string command = Truncate(current.Norm.EndsWith(@"\1", StringComparison.Ordinal) ? current.Norm[..^2] : current.Norm, 300);
            bool typed = writer is not null && writer.Name.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase);
            string where = $@"{root}\{historyKey}";

            // Inscrite par un autre programme qu'Explorateur : un leurre déposé dans l'historique. Le retirer ne coûte rien.
            bool removed = false;
            if (!typed && writer is not null && Engine.Settings.ResponseMode != ResponseMode.AuditOnly)
            {
                removed = RestoreSetting(root, historyKey, name, null);
                if (removed)
                {
                    _settings.Remove(id);
                    seen.Remove(id);
                }
            }

            string box = addressBar ? "la barre d'adresse de l'Explorateur" : "« Exécuter » (Win+R)";
            string title = typed ? $"Commande dangereuse lancée depuis {box}" : $"Commande piégée ajoutée à l'historique de {box}";
            string detail = typed
                ? $"Commande : {command}. C'est la méthode des fausses vérifications (« {(addressBar ? "FileFix" : "ClickFix")} ») : une page web fait coller puis lancer une commande. " +
                  "Si vous ne l'avez pas tapée vous-même en connaissance de cause, lancez une analyse complète."
                : $"Commande : {command}{(writer is not null ? $", écrite par {writer.Name} (PID {writer.Pid})" : "")}." +
                  (removed ? " Entrée retirée de l'historique." : "");
            AskAboutSetting(new PendingAlert
            {
                Kind = AlertKind.SuspiciousActivity,
                Severity = Severity.High,
                Title = title,
                Detail = detail,
                Path = where,
                ThreatName = RunMruThreat,
                Score = 80,
                ShieldId = Id
            }, id, current.Norm);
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

    /// <summary>« nslookup nom 203.0.113.7 » : serveur DNS désigné à la main (ClickFix par DNS, la commande est dans la réponse).</summary>
    private static readonly Regex RunDnsServer = new(Unmask(@"\bnsl{~}ookup\b[^|&\r\n]*\s\d{1,3}(?:\.\d{1,3}){3}\b"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>
    /// Commande « Exécuter » (ou barre d'adresse) qui lance un interpréteur ET télécharge, décode, masque quelque chose ou
    /// interroge un serveur DNS désigné ; ou toute commande déguisée par des espaces et un commentaire rassurant.
    /// </summary>
    internal static bool IsDangerousRunCommand(string command) =>
        command.Length > 0 && RunInterpreter.IsMatch(command) &&
        (RunPayload.IsMatch(command) || RunDnsServer.IsMatch(command) || Rempart.Core.Engine.CommandLineAnalyzer.PasteLure(command) is not null);

    /// <summary>
    /// Extensions imposées au navigateur par stratégie. Hors boutique officielle : retirée et l'auteur traité comme une menace
    /// (ChromeLoader, Rilide, Shampoo… procèdent ainsi). Depuis la boutique : alerte (des logiciels de l'entreprise le font).
    /// </summary>
    private void PollForcedExtensions(RegistryKey rootKey, string root, bool baseline, HashSet<string> seen)
    {
        foreach (string masked in ForcedExtensionKeys)
        {
            string subKey = Unmask(masked);
            using var key = rootKey.OpenSubKey(subKey);
            if (key is null)
            {
                continue;
            }

            foreach (string name in key.GetValueNames())
            {
                if (name.Length == 0 || ReadSetting(key, null, name) is not { } current)
                {
                    continue;
                }

                string id = $@"{root}\{subKey}|{name}";
                seen.Add(id);
                _settings.TryGetValue(id, out var previous);
                _settings[id] = current;
                if (baseline || (previous is not null && previous.Norm == current.Norm))
                {
                    continue;
                }

                int writerPid = FindWriter(subKey, name);
                var writer = writerPid > 0 ? Engine.Processes.Get(writerPid) : null;
                if (AlreadyDecided(id, current.Norm, previous, writer))
                {
                    continue;
                }

                CountEvent();
                bool policyTool = writer is not null && Engine.Processes.IsMicrosoftSigned(writer) && SettingsWriters.Contains(writer.Name);
                string entry = Truncate(current.Norm, 200);
                string source = entry.Contains(';') ? entry[(entry.IndexOf(';') + 1)..].Trim() : entry;
                bool official = !source.Contains("://", StringComparison.Ordinal) && !source.Contains('\\') ||
                                OfficialStores.Any(s => source.StartsWith(s, StringComparison.OrdinalIgnoreCase));
                string where = $@"{root}\{subKey}";
                string who = writer is not null ? $", écrite par {writer.Name} (PID {writer.Pid})" : "";
                if (policyTool)
                {
                    PublishSetting(ActivityKind.System, Severity.Low, "Extension de navigateur imposée par une stratégie", $"{entry}{who}.", where, writer, ActionTaken.None, null, 20);
                    continue;
                }

                if (official || writer is null || Engine.Settings.ResponseMode == ResponseMode.AuditOnly)
                {
                    AskAboutSetting(new PendingAlert
                    {
                        Kind = AlertKind.SuspiciousActivity,
                        Severity = Severity.High,
                        Title = "Extension imposée au navigateur",
                        Detail = $"Une stratégie installe d'office l'extension « {entry} » et empêche de la retirer{who}. " +
                                 "Si ce n'est ni vous ni votre entreprise, c'est la méthode des extensions espionnes (vol de mots de passe, publicités).",
                        Path = where,
                        ThreatName = ExtensionThreat,
                        Score = official ? 70 : 85,
                        ShieldId = Id
                    }, id, current.Norm);
                    PublishSetting(ActivityKind.Detection, Severity.High, "Extension imposée au navigateur", $"{entry}{who}.", where, writer, ActionTaken.Logged, ExtensionThreat, official ? 70 : 85);
                    continue;
                }

                bool removed = RestoreSetting(root, subKey, name, null);
                if (removed)
                {
                    _settings.Remove(id);
                    seen.Remove(id);
                }

                if (!writer.Handled && ProcessNative.IsAlive(writer.Pid) && !Engine.Processes.IsTrustedForBehavior(writer))
                {
                    Engine.Response.HandleProcessThreat(writer, 85, ExtensionThreat, ThreatCategory.Spyware,
                        $"{writer.Name} impose au navigateur une extension venue d'ailleurs que la boutique officielle ({source}).", this, quarantineImage: false, suspendOnSuspicious: true);
                }

                CountThreat();
                Engine.RecordThreat();
                PublishSetting(ActivityKind.Detection, Severity.Critical,
                    removed ? "Extension imposée hors boutique retirée" : "Extension imposée hors boutique (retrait impossible)",
                    $"{entry}{who}.{(removed ? " Stratégie retirée." : "")}", where, writer, removed ? ActionTaken.Blocked : ActionTaken.Logged, ExtensionThreat, 85);
                Engine.BroadcastDetection(ExtensionThreat, entry, removed ? "Stratégie retirée" : "Détecté");
            }
        }
    }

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
