using Microsoft.Diagnostics.Tracing;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Rempart.Core.Engine;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Core;
using Rempart.Service.Etw;
using Rempart.Service.Native;

namespace Rempart.Service.Shields;

/// <summary>
/// Bouclier « Démarrage automatique » : surveille les emplacements où un programme s'inscrit pour se relancer à chaque
/// démarrage ou ouverture de session (presque tous les logiciels malveillants le font pour survivre à un redémarrage).
/// • Toutes les 2 s, l'état des emplacements est comparé au précédent (registre de la machine ET de chaque utilisateur,
///   dossiers Démarrage) ; le fournisseur ETW du registre indique quel processus a écrit.
/// • Chaque nouvelle inscription est jugée (PersistenceAnalyzer) : malveillante → annulée (valeur supprimée ou restaurée,
///   programme lancé mis en quarantaine) ; suspecte → alerte ; ordinaire (logiciel signé…) → simple journalisation.
/// Les inscriptions présentes au démarrage du service sont la référence : seules les NOUVELLES sont jugées.
/// </summary>
public sealed partial class PersistenceShield : ShieldBase
{
    private const string Owner = "persistence";
    private const int PollMilliseconds = 2000;

    /// <summary>Emplacement de registre surveillé (relatif à HKLM, à la ruche d'un utilisateur ou à ses classes).</summary>
    private sealed record RegLocation(Scope Scope, string SubKey, PersistenceKind Kind, string Label, int BaseScore,
        string[]? Values = null, string? Expected = null, bool Recursive = false, string? SubKeyValue = null,
        bool Certain = true); // faux : cette différence peut venir d'une autre version de Windows, on demande sans rien changer

    private enum Scope { Machine, User, UserClasses, MachineClasses }

    /// <summary>Instantané d'une inscription : données lisibles + valeur brute pour pouvoir la restaurer.</summary>
    private sealed record Entry(string Key, string Root, string SubKey, string ValueName, string Data, object? Raw, RegistryValueKind ValueKind,
        RegLocation? Location, string? FilePath, TaskInfo? Task = null, DeepInfo? Deep = null);

    /// <summary>Tâche planifiée lue dans C:\Windows\System32\Tasks.</summary>
    private sealed record TaskInfo(string TaskPath, string XmlPath, string Command, bool Hidden, bool AtLogonOrBoot, bool Repeats,
        bool RunsAsSystem, bool HighestPrivileges, string Triggers, string Author);

    private static readonly string TasksRoot = Path.Combine(Environment.SystemDirectory, "Tasks");

    /// <summary>Tâches déjà lues (chemin → date de modification) : seules les tâches modifiées sont relues.</summary>
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, (DateTime Mtime, TaskInfo? Info)> TaskCache =
        new(StringComparer.OrdinalIgnoreCase);

    private const string ExpectedUserinit = @"C:\Windows\system32\userinit.exe,";
    private const string Ifeo = @"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    private const string RecycleBinShell = @"CLSID\{645FF040-5081-101B-9F08-00AA002F954E}\shell";

    /// <summary>Variables qui font charger une bibliothèque dans chaque programme .NET (greffon de mesure, crochet de démarrage).</summary>
    private static readonly string[] DotNetHooks =
    {
        "COR_PROFILER_PATH", "COR_PROFILER_PATH_64", "COR_PROFILER_PATH_32", "CORECLR_PROFILER_PATH", "CORECLR_PROFILER_PATH_64",
        "CORECLR_PROFILER_PATH_32", "DOTNET_STARTUP_HOOKS"
    };

    private static readonly RegLocation[] Locations =
    {
        // Listes de commandes lancées à l'ouverture de session
        new(Scope.Machine, @"Software\Microsoft\Windows\CurrentVersion\Run", PersistenceKind.CommandList, "Clé Run (tous les utilisateurs)", 0),
        new(Scope.Machine, @"Software\Microsoft\Windows\CurrentVersion\RunOnce", PersistenceKind.CommandList, "Clé RunOnce (tous les utilisateurs)", 0),
        new(Scope.Machine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", PersistenceKind.CommandList, "Clé Run 32 bits (tous les utilisateurs)", 0),
        new(Scope.Machine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", PersistenceKind.CommandList, "Clé RunOnce 32 bits", 0),
        new(Scope.User, @"Software\Microsoft\Windows\CurrentVersion\Run", PersistenceKind.CommandList, "Clé Run (utilisateur)", 0),
        new(Scope.User, @"Software\Microsoft\Windows\CurrentVersion\RunOnce", PersistenceKind.CommandList, "Clé RunOnce (utilisateur)", 0),
        new(Scope.Machine, @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", PersistenceKind.CommandList, "Clé Run des stratégies (machine)", 55),
        new(Scope.User, @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", PersistenceKind.CommandList, "Clé Run des stratégies (utilisateur)", 55),
        // RunOnceEx : sous-clés (0001\Depend…) dont chaque valeur est une commande ou une DLL chargée.
        new(Scope.Machine, @"Software\Microsoft\Windows\CurrentVersion\RunOnceEx", PersistenceKind.CommandList, "Clé RunOnceEx", 55, Recursive: true),
        // Exécutées à chaque ouverture de session Bureau à distance
        new(Scope.Machine, @"Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run",
            PersistenceKind.CommandList, "Clé Run des sessions Bureau à distance", 55),
        new(Scope.Machine, @"Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            PersistenceKind.CommandList, "Clé RunOnce des sessions Bureau à distance", 55),

        // Valeurs système à valeur attendue
        new(Scope.Machine, @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", PersistenceKind.SensitiveValue, "Winlogon Userinit", 90,
            new[] { "Userinit" }, ExpectedUserinit),
        new(Scope.Machine, @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", PersistenceKind.SensitiveValue, "Winlogon Shell", 90,
            new[] { "Shell" }, "explorer.exe"),
        new(Scope.User, @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", PersistenceKind.SensitiveValue, "Winlogon Shell (utilisateur)", 90,
            new[] { "Shell", "Userinit" }, ""),
        new(Scope.Machine, @"SYSTEM\CurrentControlSet\Control\Session Manager", PersistenceKind.SensitiveValue, "BootExecute", 90,
            new[] { "BootExecute" }, "autocheck autochk *"),
        new(Scope.Machine, @"SYSTEM\CurrentControlSet\Control\BootVerificationProgram", PersistenceKind.SensitiveValue, "BootVerificationProgram", 85,
            new[] { "ImagePath" }, ""),
        new(Scope.Machine, @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", PersistenceKind.SensitiveValue,
            "Programme initial des sessions Bureau à distance", 75, new[] { "InitialProgram" }, ""),
        new(Scope.Machine, @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", PersistenceKind.SensitiveValue,
            "Programme initial Bureau à distance (stratégie)", 75, new[] { "InitialProgram" }, ""),
        new(Scope.Machine, @"SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\rdpwd", PersistenceKind.SensitiveValue,
            "Programmes lancés à chaque connexion Bureau à distance", 85, new[] { "StartupPrograms" }, "rdpclip"),
        new(Scope.Machine, @"Software\Microsoft\Windows NT\CurrentVersion\Windows", PersistenceKind.SensitiveValue, "AppInit_DLLs", 85,
            new[] { "AppInit_DLLs" }, ""),
        new(Scope.User, @"Software\Microsoft\Windows NT\CurrentVersion\Windows", PersistenceKind.SensitiveValue, "Windows Load / Run (utilisateur)", 75,
            new[] { "Load", "Run" }, ""),
        new(Scope.Machine, @"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", PersistenceKind.SensitiveValue,
            "Emplacement du dossier Démarrage commun", 85, new[] { "Common Startup" }, @"%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup"),
        new(Scope.User, @"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", PersistenceKind.SensitiveValue,
            "Emplacement du dossier Démarrage", 85, new[] { "Startup" }, @"%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"),

        new(Scope.Machine, @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", PersistenceKind.SensitiveValue, "Winlogon Taskman", 85,
            new[] { "Taskman" }, ""),
        // Lancée par Windows avant l'ouverture de session, avec tous les droits : ne sert qu'à l'installation de Windows.
        new(Scope.Machine, @"SYSTEM\Setup", PersistenceKind.SensitiveValue, "Commande lancée avant l'ouverture de session (installation de Windows)", 60,
            new[] { "CmdLine" }, ""),
        // Bibliothèques chargées par Office et par l'aide de Windows : réglages d'essai que personne n'utilise.
        new(Scope.User, @"Software\Microsoft\Office test\Special\Perf", PersistenceKind.SensitiveValue, "Bibliothèque chargée par Office (réglage d'essai)", 85, new[] { "" }, ""),
        new(Scope.Machine, @"Software\Microsoft\Office test\Special\Perf", PersistenceKind.SensitiveValue, "Bibliothèque chargée par Office (réglage d'essai)", 85, new[] { "" }, ""),
        new(Scope.User, @"Software\Microsoft\HtmlHelp Author", PersistenceKind.SensitiveValue, "Bibliothèque chargée par l'aide de Windows", 85, new[] { "location" }, ""),
        new(Scope.User, @"Software\Microsoft\Windows\CurrentVersion\App Paths\control.exe", PersistenceKind.SensitiveValue,
            "Panneau de configuration remplacé (contournement UAC via sdclt)", 90, new[] { "" }, ""),

        // Commandes du shell (menus contextuels, corbeille)
        new(Scope.MachineClasses, @"*\shell", PersistenceKind.ShellCommand, "Menu contextuel des fichiers", 20),
        new(Scope.MachineClasses, @"Directory\Background\shell", PersistenceKind.ShellCommand, "Menu contextuel du bureau / des dossiers", 20),
        new(Scope.UserClasses, @"*\shell", PersistenceKind.ShellCommand, "Menu contextuel des fichiers (utilisateur)", 20),
        new(Scope.UserClasses, @"Directory\shell", PersistenceKind.ShellCommand, "Menu contextuel des dossiers (utilisateur)", 20),
        new(Scope.UserClasses, @"Directory\Background\shell", PersistenceKind.ShellCommand, "Menu contextuel du bureau (utilisateur)", 20),
        // Détournement de la façon dont Windows ouvre certains types (contournement de l'UAC via eventvwr, compmgmt,
        // fodhelper, sdclt…) : la ruche de l'UTILISATEUR ne redéfinit jamais ces types légitimement.
        new(Scope.UserClasses, @"mscfile\shell", PersistenceKind.ShellCommand, "Ouverture des consoles .msc détournée (contournement UAC)", 90),
        new(Scope.UserClasses, @"ms-settings\shell", PersistenceKind.ShellCommand, "Ouverture des Paramètres Windows détournée (contournement UAC)", 90),
        // « ms-settings\CurVer » renvoie les Paramètres vers un autre type défini par l'attaquant (contournement UAC via fodhelper).
        new(Scope.UserClasses, @"ms-settings\CurVer", PersistenceKind.SensitiveValue, "Redirection des Paramètres Windows (contournement UAC)", 90,
            new[] { "" }, ""),
        new(Scope.UserClasses, @"exefile\shell", PersistenceKind.ShellCommand, "Ouverture des programmes .exe détournée", 90),
        new(Scope.UserClasses, @"batfile\shell", PersistenceKind.ShellCommand, "Ouverture des scripts .bat détournée", 90),
        new(Scope.UserClasses, @"cmdfile\shell", PersistenceKind.ShellCommand, "Ouverture des scripts .cmd détournée", 90),
        new(Scope.UserClasses, @"Folder\shell", PersistenceKind.ShellCommand, "Ouverture des dossiers détournée (contournement UAC)", 90),
        new(Scope.UserClasses, @"Launcher.SystemSettings\shell", PersistenceKind.ShellCommand, "Ouverture des Paramètres détournée (contournement UAC)", 90),
        new(Scope.UserClasses, @"AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\Shell", PersistenceKind.ShellCommand,
            "Ouverture du Microsoft Store détournée (contournement UAC via wsreset)", 90),
        new(Scope.UserClasses, @"exefile\shell\runas\command", PersistenceKind.SensitiveValue, "Commande d'élévation détournée (contournement UAC via sdclt)", 90,
            new[] { "IsolatedCommand" }, ""),
        // Côté machine, ces commandes existent : on vérifie qu'elles gardent leur valeur Windows.
        new(Scope.MachineClasses, @"exefile\shell\open\command", PersistenceKind.SensitiveValue, "Ouverture des programmes .exe (machine)", 90,
            new[] { "" }, "\"%1\" %*"),
        new(Scope.MachineClasses, @"exefile\shell\runas\command", PersistenceKind.SensitiveValue, "Exécution en administrateur des .exe (machine)", 90,
            new[] { "" }, "\"%1\" %*"),

        // Détourner l'action « ouvrir » de la corbeille n'a aucun usage légitime.
        new(Scope.MachineClasses, RecycleBinShell, PersistenceKind.ShellCommand, "Commande de la corbeille", 85),
        new(Scope.UserClasses, RecycleBinShell, PersistenceKind.ShellCommand, "Commande de la corbeille (utilisateur)", 85),

        // Débogueurs « détournant » un programme au lancement
        new(Scope.Machine, Ifeo, PersistenceKind.DebuggerHijack, "Débogueur imposé (Image File Execution Options)", 70),
        new(Scope.Machine, @"Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", PersistenceKind.DebuggerHijack,
            "Débogueur imposé 32 bits (IFEO)", 70),
        new(Scope.Machine, Ifeo, PersistenceKind.DebuggerHijack, "Bibliothèque de vérification imposée (IFEO)", 80, new[] { "VerifierDlls" }),
        new(Scope.Machine, @"Software\Microsoft\Windows NT\CurrentVersion\SilentProcessExit", PersistenceKind.DebuggerHijack,
            "Programme lancé à la fermeture d'un autre (SilentProcessExit)", 75, new[] { "MonitorProcess" }),

        new(Scope.Machine, @"Software\Microsoft\Windows NT\CurrentVersion\AeDebug", PersistenceKind.CommandList, "Programme lancé quand un autre plante", 30, new[] { "Debugger" }),
        new(Scope.Machine, @"Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\AeDebug", PersistenceKind.CommandList, "Programme lancé quand un autre plante", 30,
            new[] { "Debugger" }),

        // Autres démarrages discrets
        new(Scope.User, @"Environment", PersistenceKind.SensitiveValue, "Script d'ouverture de session caché (UserInitMprLogonScript)", 80,
            new[] { "UserInitMprLogonScript" }, ""),
        // Bibliothèque que Windows charge dans tous les programmes .NET de l'utilisateur, dont ceux lancés en administrateur (contournement UAC).
        new(Scope.User, @"Environment", PersistenceKind.SensitiveValue, "Bibliothèque imposée aux programmes .NET (utilisateur)", 60, DotNetHooks, ""),
        new(Scope.Machine, @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", PersistenceKind.SensitiveValue,
            "Bibliothèque imposée aux programmes .NET (machine)", 30, DotNetHooks, ""),
        new(Scope.User, @"Control Panel\Desktop", PersistenceKind.CommandList, "Écran de veille", 15, new[] { "SCRNSAVE.EXE" }),
        new(Scope.Machine, @"Software\Microsoft\Command Processor", PersistenceKind.SensitiveValue, "Commande lancée à chaque terminal (AutoRun)", 30,
            new[] { "AutoRun" }, ""),
        new(Scope.User, @"Software\Microsoft\Command Processor", PersistenceKind.SensitiveValue, "Commande lancée à chaque terminal (AutoRun, utilisateur)", 30,
            new[] { "AutoRun" }, ""),
        new(Scope.Machine, @"SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls", PersistenceKind.LibraryEntry,
            "Bibliothèque injectée dans tous les programmes (AppCertDLLs)", 70),
        new(Scope.Machine, @"SYSTEM\CurrentControlSet\Control\Lsa", PersistenceKind.PackageList, "Modules de mots de passe (LSA)", 0,
            new[] { "Authentication Packages", "Notification Packages", "Security Packages" }),
        new(Scope.Machine, @"SYSTEM\CurrentControlSet\Control\Lsa\OSConfig", PersistenceKind.PackageList, "Modules de sécurité (LSA)", 0,
            new[] { "Security Packages" }),
        new(Scope.Machine, @"Software\Microsoft\NetSh", PersistenceKind.LibraryEntry, "Extension de netsh", 30),
        new(Scope.Machine, @"SYSTEM\CurrentControlSet\Control\Print\Monitors", PersistenceKind.LibraryEntry, "Module d'impression (chargé par Windows)", 35,
            SubKeyValue: "Driver"),
        new(Scope.Machine, @"SYSTEM\CurrentControlSet\Control\Print\Providers", PersistenceKind.LibraryEntry, "Fournisseur d'impression (chargé par Windows)", 40,
            SubKeyValue: "Name"),
        new(Scope.Machine, @"SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders", PersistenceKind.LibraryEntry, "Fournisseur d'heure (chargé par Windows)", 45,
            SubKeyValue: "DllName"),
        new(Scope.Machine, @"Software\Microsoft\Active Setup\Installed Components", PersistenceKind.CommandList, "Active Setup (une fois par utilisateur)", 15,
            SubKeyValue: "StubPath"),
        new(Scope.Machine, @"Software\WOW6432Node\Microsoft\Active Setup\Installed Components", PersistenceKind.CommandList, "Active Setup 32 bits", 15,
            SubKeyValue: "StubPath")
    };

    private readonly object _pollLock = new();
    private readonly Queue<(DateTime When, int Pid, string Key, string Value)> _writes = new();
    private Dictionary<string, Entry> _snapshot = new(StringComparer.OrdinalIgnoreCase);
    private Timer? _timer;
    private int _polling;

    public PersistenceShield(ProtectionEngine engine) : base(engine)
    {
    }

    public override string Id => ShieldIds.Persistence;
    public override string Name => "Démarrage automatique";
    public override string Description => "Surveille les clés Run, Winlogon, le dossier Démarrage et les autres emplacements de démarrage : annule les inscriptions malveillantes.";

    protected override void AddFacts(Dictionary<string, long> facts)
    {
        // Les photographies sont remplacées d'un bloc, jamais modifiées sur place : les lire ici est sans danger.
        (facts[ShieldFacts.StartupEntries], facts[ShieldFacts.TasksAndServices]) = CountFacts(_snapshot.Values, _deepSnapshot.Values);
    }

    /// <summary>
    /// Ce qui se lance vraiment avec Windows (clés Run, dossiers Démarrage), puis les tâches planifiées et les services. Les autres
    /// emplacements surveillés (Winlogon, menus, bibliothèques…) ne sont pas comptés : la plupart ne lancent rien.
    /// </summary>
    private static (long Startup, long TasksAndServices) CountFacts(IReadOnlyCollection<Entry> entries, IReadOnlyCollection<Entry> deep) =>
        (entries.Count(e => e.Key.StartsWith("FILE|", StringComparison.Ordinal) || e.Location?.Kind == PersistenceKind.CommandList && !string.IsNullOrWhiteSpace(e.Data)),
         entries.Count(e => e.Task is not null) + deep.Count(e => e.Deep is { Kind: PersistenceKind.Service } && e.ValueName == "ImagePath"));

    /// <summary>Les mêmes chiffres, lus maintenant sur ce PC (audit en ligne de commande).</summary>
    public static (long Startup, long TasksAndServices) CurrentFacts() => CountFacts(CaptureAll(null).Values, CaptureDeep(null).Values);

    protected override void OnStart()
    {
        if (Engine.Etw.IsRunning)
        {
            // 0x100 = SetValueKey : quel processus écrit dans le registre (pour désigner l'auteur d'une inscription).
            Engine.Etw.Subscribe(Owner, EtwHub.KernelRegistry, 0x100, new[] { 5 }, OnRegistryWrite);
        }

        _snapshot = AdoptReference(Capture(), "base");
        Engine.Alerts.Answered += OnAnswered;
        _timer = new Timer(_ => Poll(), null, PollMilliseconds, PollMilliseconds);
        StartDeep();
        SetStatus(ShieldStatus.Active, $"Actif — {_snapshot.Count} inscription(s) de démarrage surveillée(s)" +
                                       (Engine.Etw.IsRunning ? "" : " (auteur des modifications non identifiable sans ETW)"));
    }

    protected override void OnStop()
    {
        Engine.Etw.Unsubscribe(Owner);
        Engine.Alerts.Answered -= OnAnswered;
        _timer?.Dispose();
        _timer = null;
        StopDeep();
    }

    // ------------------------------------------------------------------ Attribution (thread ETW)

    private static readonly string[] InterestingKeys =
        { @"\run", "winlogon", "session manager", "user shell folders", "bootverification", "terminal server", @"\shell\", "image file execution",
          @"currentversion\windows", "policies", @"\services\", "clsid", @"control\lsa", "netsh", "silentprocessexit", "active setup",
          "command processor", @"\environment", @"control panel\desktop", "appcertdlls", @"control\print",
          "security center", @"\office\", "runmru", "curver", "securityproviders", "networkprovider", @"cryptography\", "winsock2", @"system\setup", "safeboot",
          @"amsi\providers", "authentication", "app paths", "office test", "htmlhelp author", "autologger", "windows defender", "windows script",
          "currentversion\\explorer", "telemetrycontroller", "aedebug", "typedpaths", "internet settings", "systemcertificates" };

    private void OnRegistryWrite(TraceEvent e)
    {
        int pid = e.ProcessID;
        if (pid <= 4 || (pid == Environment.ProcessId || Rempart.Service.Agents.AgentSupervisor.IsAgent(pid)))
        {
            return;
        }

        string key = EtwHub.GetString(e, "KeyName") ?? "";
        if (key.Length > 0)
        {
            string lower = key.ToLowerInvariant();
            if (!InterestingKeys.Any(lower.Contains))
            {
                return;
            }
        }

        string value = EtwHub.GetString(e, "ValueName") ?? "";
        lock (_writes)
        {
            _writes.Enqueue((DateTime.UtcNow, pid, key, value));
            while (_writes.Count > 4096)
            {
                _writes.Dequeue();
            }
        }
    }

    /// <summary>Processus qui a écrit cette valeur dans les 30 dernières secondes (0 si inconnu).</summary>
    private int FindWriter(string subKey, string valueName) => FindAuthor(subKey, valueName).Pid;

    /// <summary>
    /// Auteur d'une écriture. Pas sûr : seulement le plus probable, surveillé mais jamais désigné à l'utilisateur ; « Possible » contient
    /// alors tous ceux qui ont pu l'écrire.
    /// </summary>
    internal readonly record struct Author(int Pid, bool Sure, IReadOnlyList<int> Possible);

    private Author FindAuthor(string subKey, string valueName)
    {
        (DateTime When, int Pid, string Key, string Value)[] writes;
        lock (_writes)
        {
            writes = _writes.ToArray();
        }

        return WriterOf(writes, string.Join('\\', subKey.Split('\\').TakeLast(2)), valueName, DateTime.UtcNow,
            pid => Engine.Processes.Get(pid) is { } p && Engine.Processes.IsMicrosoftSigned(p) && !ProcessTracker.IsAbusable(p.ImagePath));
    }

    /// <summary>
    /// L'écriture la plus récente d'abord. Windows ne donne pas toujours la clé : le nom de la valeur suffit alors, sauf pour la valeur
    /// par défaut, qui n'en a pas. N'importe quel programme en écrit au même moment (journal du 29/12/2026 : la même inscription attribuée
    /// tour à tour à quatre programmes innocents) : le dernier qui n'est pas un composant de Windows n'est qu'un candidat.
    /// </summary>
    internal static Author WriterOf(IReadOnlyList<(DateTime When, int Pid, string Key, string Value)> writes, string tail, string valueName, DateTime now,
        Func<int, bool> windows)
    {
        var possible = new List<int>();
        for (int i = writes.Count - 1; i >= 0 && (now - writes[i].When).TotalSeconds <= 30; i--)
        {
            var w = writes[i];
            if (!string.Equals(w.Value, valueName, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (w.Key.Length > 0 ? w.Key.Contains(tail, StringComparison.OrdinalIgnoreCase) : valueName.Length > 0)
            {
                return new Author(w.Pid, true, new[] { w.Pid });
            }

            if (w.Key.Length == 0 && !possible.Contains(w.Pid))
            {
                possible.Add(w.Pid);
            }
        }

        return new Author(possible.FirstOrDefault(pid => !windows(pid)), false, possible);
    }

    /// <summary>Tous ceux qui ont pu l'écrire sont de confiance : un seul inconnu parmi eux, et l'inscription est jugée sans indulgence.</summary>
    private bool WrittenByTrusted(Author author) =>
        author.Possible.Count > 0 && author.Possible.All(pid => Engine.Processes.Get(pid) is { } p && Engine.Processes.IsTrustedForBehavior(p));

    // ------------------------------------------------------------------ Capture de l'état

    /// <summary>
    /// Audit : toutes les inscriptions de démarrage ACTUELLES, jugées comme si elles venaient d'apparaître
    /// (Rempart.Service.exe --persistence-audit). Sert à vérifier l'absence de faux positifs sur un vrai PC.
    /// </summary>
    public static List<PersistenceChange> CurrentEntries()
    {
        return CaptureAll(null).Values.Concat(CaptureDeep(null).Values).Concat(CaptureHidden((Action<string>?)null).Values).Select(e => ToChangeStatic(e, null)).Where(c => c is not null).Select(c => c!).ToList();
    }

    private Dictionary<string, Entry> Capture() => CaptureAll(m => Log.LogDebug("{Message}", m));

    private static Dictionary<string, Entry> CaptureAll(Action<string>? log)
    {
        var map = new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);
        foreach (var (rootLabel, scope, rootKey) in Roots())
        {
            using (rootKey)
            {
                foreach (var location in Locations.Where(l => l.Scope == scope))
                {
                    try
                    {
                        CaptureLocation(map, rootLabel, rootKey, location);
                    }
                    catch (Exception ex)
                    {
                        log?.Invoke($"Lecture impossible : {rootLabel}\\{location.SubKey} ({ex.Message})");
                    }
                }
            }
        }

        foreach (string folder in StartupFolders())
        {
            try
            {
                foreach (string file in Directory.EnumerateFiles(folder))
                {
                    if (Path.GetFileName(file).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var info = new FileInfo(file);
                    string key = "FILE|" + file;
                    map[key] = new Entry(key, folder, "", info.Name, $"{info.Length}|{info.LastWriteTimeUtc.Ticks}", null, RegistryValueKind.Unknown, null, file);
                }
            }
            catch
            {
                // dossier absent ou inaccessible
            }
        }

        CaptureScheduledTasks(map, log);
        return map;
    }

    /// <summary>Tâches planifiées : ce qu'elles lancent, quand, sous quel compte, masquées ou non.</summary>
    private static void CaptureScheduledTasks(Dictionary<string, Entry> map, Action<string>? log)
    {
        IEnumerable<string> files;
        try
        {
            files = Directory.EnumerateFiles(TasksRoot, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true });
        }
        catch (Exception ex)
        {
            log?.Invoke("Tâches planifiées illisibles : " + ex.Message);
            return;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string file in files)
        {
            seen.Add(file);
            TaskInfo? info;
            try
            {
                var mtime = File.GetLastWriteTimeUtc(file);
                if (TaskCache.TryGetValue(file, out var cached) && cached.Mtime == mtime)
                {
                    info = cached.Info;
                }
                else
                {
                    info = ParseTask(file);
                    TaskCache[file] = (mtime, info);
                }
            }
            catch
            {
                continue; // tâche illisible (droits, écriture en cours)
            }

            if (info is null || info.Command.Length == 0)
            {
                continue; // tâche sans programme lancé (gestionnaire COM interne de Windows)
            }

            string key = "TASK|" + info.TaskPath;
            // L'état activé / désactivé n'entre pas dans la comparaison : désactiver une tâche ne doit pas la faire rejuger.
            string data = $"{info.Command}|{info.Hidden}|{info.Triggers}|{info.RunsAsSystem}";
            map[key] = new Entry(key, "Tâches planifiées", "", info.TaskPath, data, null, RegistryValueKind.Unknown, null, null, info);
        }

        foreach (string gone in TaskCache.Keys.Where(k => !seen.Contains(k)).ToList())
        {
            TaskCache.TryRemove(gone, out _);
        }
    }

    private static TaskInfo? ParseTask(string xmlPath)
    {
        var doc = System.Xml.Linq.XDocument.Load(xmlPath);
        var root = doc.Root;
        if (root is null)
        {
            return null;
        }

        IEnumerable<System.Xml.Linq.XElement> Find(string localName) => root.Descendants().Where(e => e.Name.LocalName == localName);
        string Child(System.Xml.Linq.XElement parent, string localName) =>
            parent.Elements().FirstOrDefault(e => e.Name.LocalName == localName)?.Value.Trim() ?? "";

        var commands = Find("Exec")
            .Select(e => (Command: Child(e, "Command"), Arguments: Child(e, "Arguments")))
            .Where(x => x.Command.Length > 0)
            .Select(x => (x.Command.Contains(' ') && !x.Command.StartsWith('"') ? $"\"{x.Command}\"" : x.Command) + " " + x.Arguments)
            .Select(s => s.Trim())
            .ToList();

        var triggers = Find("Triggers").SelectMany(t => t.Elements()).Select(e => e.Name.LocalName).Distinct().ToList();
        string userId = Find("UserId").FirstOrDefault()?.Value.Trim() ?? "";
        string relative = Path.GetRelativePath(TasksRoot, xmlPath);
        return new TaskInfo(
            TaskPath: "\\" + relative,
            XmlPath: xmlPath,
            Command: string.Join(" && ", commands),
            Hidden: Find("Hidden").Any(e => e.Value.Trim().Equals("true", StringComparison.OrdinalIgnoreCase)),
            AtLogonOrBoot: triggers.Any(t => t is "LogonTrigger" or "BootTrigger" or "SessionStateChangeTrigger"),
            Repeats: Find("Repetition").Any() || triggers.Contains("CalendarTrigger"),
            RunsAsSystem: userId is "S-1-5-18" or "SYSTEM" || userId.EndsWith("\\SYSTEM", StringComparison.OrdinalIgnoreCase),
            HighestPrivileges: Find("RunLevel").Any(e => e.Value.Trim() == "HighestAvailable"),
            Triggers: string.Join(",", triggers),
            Author: Find("Author").FirstOrDefault()?.Value.Trim() ?? "");
    }

    private static IEnumerable<(string Label, Scope Scope, RegistryKey Key)> Roots()
    {
        yield return ("HKLM", Scope.Machine, RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64));
        var classes = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(@"Software\Classes");
        if (classes is not null)
        {
            yield return (@"HKLM\Software\Classes", Scope.MachineClasses, classes);
        }

        using var users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64);
        foreach (string sid in users.GetSubKeyNames())
        {
            if (!Rempart.Core.Util.UserProfiles.IsPerson(sid))
            {
                continue;
            }

            var hive = users.OpenSubKey(sid);
            if (hive is null)
            {
                continue;
            }

            yield return (sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase) ? $"HKU\\{sid}" : $"HKU\\{sid}",
                sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase) ? Scope.UserClasses : Scope.User, hive);
        }
    }

    private static void CaptureLocation(Dictionary<string, Entry> map, string rootLabel, RegistryKey root, RegLocation location)
    {
        using var key = root.OpenSubKey(location.SubKey);
        switch (location.Kind)
        {
            case PersistenceKind.CommandList:
            case PersistenceKind.LibraryEntry:
            case PersistenceKind.PackageList:
                if (key is null)
                {
                    return;
                }

                if (location.SubKeyValue is { } wanted)
                {
                    foreach (string child in key.GetSubKeyNames())
                    {
                        using var sub = key.OpenSubKey(child);
                        if (sub?.GetValue(wanted) is not null)
                        {
                            AddValue(map, rootLabel, sub, location, $"{location.SubKey}\\{child}", wanted);
                        }
                    }

                    break;
                }

                foreach (string name in key.GetValueNames())
                {
                    if (location.Values is null || location.Values.Contains(name, StringComparer.OrdinalIgnoreCase))
                    {
                        AddValue(map, rootLabel, key, location, location.SubKey, name);
                    }
                }

                if (location.Recursive)
                {
                    // Deux niveaux de sous-clés (RunOnceEx\0001\Depend).
                    foreach (string child in key.GetSubKeyNames())
                    {
                        using var sub = key.OpenSubKey(child);
                        if (sub is null)
                        {
                            continue;
                        }

                        foreach (string name in sub.GetValueNames())
                        {
                            AddValue(map, rootLabel, sub, location, $"{location.SubKey}\\{child}", name);
                        }

                        foreach (string grandChild in sub.GetSubKeyNames())
                        {
                            using var leaf = sub.OpenSubKey(grandChild);
                            if (leaf is null)
                            {
                                continue;
                            }

                            foreach (string name in leaf.GetValueNames())
                            {
                                AddValue(map, rootLabel, leaf, location, $"{location.SubKey}\\{child}\\{grandChild}", name);
                            }
                        }
                    }
                }

                break;

            case PersistenceKind.SensitiveValue:
                foreach (string name in location.Values ?? Array.Empty<string>())
                {
                    if (key is null || key.GetValue(name) is null)
                    {
                        // Absente : on la note quand même (vide) pour détecter sa création.
                        string k = $"REG|{rootLabel}\\{location.SubKey}|{name}";
                        map[k] = new Entry(k, rootLabel, location.SubKey, name, "", null, RegistryValueKind.Unknown, location, null);
                    }
                    else
                    {
                        AddValue(map, rootLabel, key, location, location.SubKey, name);
                    }
                }

                break;

            case PersistenceKind.ShellCommand:
                if (key is null)
                {
                    return;
                }

                foreach (string verb in key.GetSubKeyNames())
                {
                    using var command = key.OpenSubKey(verb + @"\command");
                    if (command?.GetValue("") is not null)
                    {
                        AddValue(map, rootLabel, command, location, $"{location.SubKey}\\{verb}\\command", "");
                    }
                }

                break;

            case PersistenceKind.DebuggerHijack:
                if (key is null)
                {
                    return;
                }

                string hijack = location.Values?.FirstOrDefault() ?? "Debugger";
                foreach (string image in key.GetSubKeyNames())
                {
                    using var sub = key.OpenSubKey(image);
                    if (sub?.GetValue(hijack) is not null)
                    {
                        AddValue(map, rootLabel, sub, location, $"{location.SubKey}\\{image}", hijack);
                    }
                }

                break;
        }
    }

    private static void AddValue(Dictionary<string, Entry> map, string rootLabel, RegistryKey key, RegLocation location, string subKey, string name)
    {
        object? raw = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        if (raw is null)
        {
            return;
        }

        var kind = key.GetValueKind(name);
        string data = raw switch
        {
            string s => s,
            string[] arr => string.Join("\0", arr),
            byte[] bytes => Convert.ToHexString(bytes.Take(64).ToArray()),
            _ => raw.ToString() ?? ""
        };
        string k = $"REG|{rootLabel}\\{subKey}|{name}";
        map[k] = new Entry(k, rootLabel, subKey, name, data, raw, kind, location, null);
    }

    private static IEnumerable<string> StartupFolders()
    {
        var folders = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows\Start Menu\Programs\StartUp")
        };
        foreach (var profile in UserProfiles.GetAll())
        {
            folders.Add(profile.Startup);
        }

        return folders.Where(Directory.Exists);
    }

    // ------------------------------------------------------------------ Comparaison et jugement

    private void Poll()
    {
        if (Interlocked.Exchange(ref _polling, 1) == 1)
        {
            return;
        }

        try
        {
            var current = Capture();
            var next = new Dictionary<string, Entry>(current, StringComparer.OrdinalIgnoreCase);
            lock (_pollLock)
            {
                foreach (var (key, entry) in current)
                {
                    _snapshot.TryGetValue(key, out var previous);
                    if (previous is not null && previous.Data == entry.Data)
                    {
                        continue;
                    }

                    if (entry.Data.Length == 0 && (previous is null || previous.Data.Length == 0))
                    {
                        continue; // valeur sensible toujours absente
                    }

                    if (StillUnexplained(key, entry, previous))
                    {
                        // Comme si elle n'était pas encore là : rejugée au prochain passage, dans deux secondes.
                        if (previous is null)
                        {
                            next.Remove(key);
                        }
                        else
                        {
                            next[key] = previous;
                        }

                        continue;
                    }

                    bool reverted = Judge(entry, previous);
                    if (reverted && entry.Task is not null)
                    {
                        // Tâche désactivée (pas supprimée) : son état actuel devient la référence, sans la rejuger.
                        next[key] = entry;
                    }
                    else if (reverted)
                    {
                        // Inscription annulée : l'état de référence reste l'ancien.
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

                bool changed = next.Count != _snapshot.Count || next.Any(p => !_snapshot.TryGetValue(p.Key, out var o) || o.Data != p.Value.Data);
                _snapshot = next;
                if (changed)
                {
                    SaveReference();
                }
            }

            PollSettings();
        }
        catch (Exception ex)
        {
            Log.LogDebug(ex, "Surveillance du démarrage automatique interrompue");
        }
        finally
        {
            Interlocked.Exchange(ref _polling, 0);
        }
    }

    /// <summary>Juge une nouvelle inscription ; retourne true si elle a été annulée.</summary>
    private bool Judge(Entry entry, Entry? previous)
    {
        CountEvent();
        var change = ToChange(entry, previous);
        if (change is null)
        {
            return false;
        }

        var options = Engine.CurrentScanOptions();
        var exclusions = new ExclusionManagerView(p => Engine.Exclusions.IsPathExcluded(p) || Engine.Exclusions.IsProcessExcluded(p));
        var verdict = PersistenceAnalyzer.Evaluate(change, Engine.Scanner, options, exclusions);
        var (malicious, suspicious) = Engine.Settings.Thresholds;

        // Programme sans signature, arrivé d'Internet il y a moins d'un jour (marque du Web, ou déposé par une archive, un
        // installateur ou un script venus d'Internet), qui s'inscrit au démarrage depuis un dossier de l'utilisateur : c'est le
        // moment le plus typique d'une infection. Signalé (jamais retiré sur ce seul motif).
        if (verdict.Score < suspicious && verdict.Target is { } fresh && verdict.TargetTrust is not (TrustLevel.Microsoft or TrustLevel.Signed) &&
            PersistenceAnalyzer.IsUserWritable(fresh) && FreshFromInternet(fresh) is { } arrival)
        {
            verdict = verdict with { Score = suspicious, Reason = $"{verdict.Reason} ; {arrival}" };
        }

        // Copie d'un programme venu d'Internet, inscrite au démarrage : il s'est installé tout seul. Une signature ne l'excuse pas
        // (un certificat s'achète ou se vole) : seule celle de Microsoft écarte cette règle.
        bool selfInstalled = false;
        if (verdict.Target is { } settled && verdict.TargetTrust != TrustLevel.Microsoft && PersistenceAnalyzer.IsUserWritable(settled) &&
            !exclusions.IsExcluded(settled) && SelfInstalled(settled, verdict.TargetTrust == TrustLevel.Signed) is { } copy)
        {
            selfInstalled = true;
            verdict = verdict with { Score = Math.Max(verdict.Score, Math.Min(100, suspicious + copy.Weight)), Reason = $"{verdict.Reason} ; {copy.Reason}" };
        }

        // Livré à l'instant par un programme venu d'Internet, signé ou non : son propre interpréteur, ou un script (labo du 22/12 : un
        // programme signé dépose Python et l'inscrit au démarrage). Rempart demande ; il n'annule jamais sur ce seul motif.
        var delivery = JustDelivered(verdict, change.NewData, exclusions);
        if (delivery is not null)
        {
            verdict = Ask(verdict, delivery, malicious, suspicious);
        }

        // SCRIPT déposé par un installateur (ou une archive) venu d'Internet, qui s'inscrit au démarrage : un logiciel inscrit son
        // programme, pas un script. À côté d'un fichier déjà suspect, sous des noms tirés au hasard ou inscrit plusieurs fois, ce
        // n'est plus une question (labo du 18/12 : deux installateurs seulement signalés).
        bool droppedScript = false;
        if (verdict.Target is { } script && IsScriptFile(script) && PersistenceAnalyzer.IsUserWritable(script) && !exclusions.IsExcluded(script) &&
            (delivery is not null || FreshFromInternet(script) is not null) && ScriptClues(script, NeighbourSuspect(script, options, suspicious), CountFrom(script)) is { } clues)
        {
            droppedScript = suspicious + clues.Weight >= malicious;
            verdict = verdict with { Score = Math.Max(verdict.Score, Math.Min(100, suspicious + clues.Weight)), Reason = $"{verdict.Reason} ; {clues.Reason}" };
        }

        // Logiciel de prise de contrôle à distance réglé pour entrer sans demander : l'outil est honnête et signé, c'est son réglage qui
        // ne l'est peut-être pas. La décision revient à l'utilisateur. Relié à un nom de site (cas ordinaire d'un service de dépannage),
        // la question n'est posée que s'il vient d'arriver d'Internet.
        var relay = change.Kind == PersistenceKind.Service && (verdict.Target is null || !exclusions.IsExcluded(verdict.Target)) ? RemoteControl.Unattended(entry.Data) : null;
        if (relay is { Named: true } && (verdict.Target is null || FreshFromInternet(verdict.Target) is null))
        {
            relay = null;
        }

        if (relay is not null)
        {
            verdict = verdict with { Score = Math.Max(verdict.Score, Math.Min(malicious - 1, suspicious + 20)), Reason = relay.Text };
        }

        var found = entry.FilePath is null && entry.Task is null ? FindAuthor(entry.SubKey, entry.ValueName) : new Author(0, false, Array.Empty<int>());
        var writer = found.Pid > 0 ? Engine.Processes.Get(found.Pid) : null;
        var author = found.Sure ? writer : null; // seul un auteur certain est nommé
        string who = author is not null ? $" par {author.Name} (PID {author.Pid})" : "";
        string what = entry.Task is { } task
            ? $"{change.Label} « {task.TaskPath} » lance : {Truncate(task.Command, 200)}{(task.Author.Length > 0 ? $" (auteur déclaré : {task.Author})" : "")}"
            : entry.FilePath is not null
            ? $"{change.Label} : {entry.ValueName}"
            : $"{change.Label} : « {(entry.ValueName.Length == 0 ? "(par défaut)" : entry.ValueName)} » = {Truncate(entry.Data, 200)}";
        if (verdict.Score < malicious)
        {
            // Inscription sous le seuil : un maillon possible d'un fil d'attaque (au-dessus, elle est annulée et son auteur traité).
            Engine.Stories.OnAutoStart(writer, verdict.Target, verdict.Score, Truncate(what, 160));
        }

        // Programme de confiance (installateur signé, composant Windows) qui inscrit un logiciel signé : rien à signaler.
        // Sauf services.exe pour un service : il écrit TOUS les services, à la demande de n'importe quel programme (virus compris).
        bool serviceProxy = writer is not null && change.Kind == PersistenceKind.Service &&
                            writer.Name.Equals("services.exe", StringComparison.OrdinalIgnoreCase);
        if (!serviceProxy && verdict.Score < malicious && WrittenByTrusted(found) && !verdict.TargetRisky && !selfInstalled && relay is null && delivery is null)
        {
            verdict = verdict with { Score = Math.Min(verdict.Score, suspicious - 1) };
        }

        if (verdict.Score >= malicious && previous is null && entry.Location is { Certain: false })
        {
            AskUnknownSetting(entry);
            return false;
        }

        if (verdict.Score >= malicious)
        {
            if (Engine.Settings.ResponseMode == ResponseMode.AuditOnly)
            {
                Publish(ActivityKind.Detection, Severity.High, $"Démarrage automatique malveillant (surveillance seule) : {entry.ValueName}",
                    $"{what}{who}. {verdict.Reason}.", verdict.Target, author, ActionTaken.Logged, verdict.Score);
                return false;
            }

            bool reverted = Revert(entry, previous);
            string extra = "";
            if (verdict.Target is not null && LocalFile.Exists(verdict.Target) &&
                (verdict.TargetTrust is not (TrustLevel.Microsoft or TrustLevel.Signed) || selfInstalled) &&
                (verdict.TargetMalicious || verdict.TargetRisky || PersistenceAnalyzer.IsUserWritable(verdict.Target) ||
                 PersistenceAnalyzer.IsWindowsFolder(verdict.Target)) &&
                !Engine.Exclusions.IsBuiltInExcluded(verdict.Target))
            {
                try
                {
                    Engine.Quarantine.Quarantine(verdict.Target, "Rempart:Persistence/AutoStartPayload", ThreatCategory.Persistence, verdict.Score, Name, null);
                    extra = " Programme lancé mis en quarantaine.";
                }
                catch (Exception ex)
                {
                    Log.LogWarning(ex, "Quarantaine impossible : {Path}", verdict.Target);
                }
            }

            if (writer is not null && !writer.Handled && ProcessNative.IsAlive(writer.Pid) &&
                (selfInstalled || !Engine.Processes.IsTrustedForBehavior(writer)) &&
                !Engine.Processes.IsMicrosoftSigned(writer))
            {
                Engine.Response.HandleProcessThreat(writer, verdict.Score, "Rempart:Persistence/MaliciousAutoStart", ThreatCategory.Persistence,
                    $"{writer.Name} a inscrit un programme malveillant au démarrage de Windows ({change.Label}).", this,
                    quarantineImage: true, suspendOnSuspicious: true);
            }

            if (droppedScript && verdict.Target is { } started)
            {
                StopRunning(p => WorksWith(p.ImagePath, p.CommandLine, started), verdict.Score,
                    "Rempart:Persistence/DroppedScript", ThreatCategory.Persistence, "travaille dans le dossier d'un script malveillant inscrit au démarrage");
            }

            if (delivery?.Interpreter is { } runtime)
            {
                StopRunning(p => p.ImagePath.Equals(runtime, StringComparison.OrdinalIgnoreCase), verdict.Score,
                    "Rempart:Persistence/OwnInterpreter", ThreatCategory.Persistence, delivery.Reason);
            }

            CountThreat();
            Engine.RecordThreat();
            Publish(ActivityKind.Detection, Severity.Critical,
                reverted ? $"Démarrage automatique malveillant annulé : {DisplayName(entry)}" : $"Démarrage automatique malveillant (annulation impossible) : {DisplayName(entry)}",
                $"{what}{who}. {verdict.Reason}.{(!reverted ? "" : entry.Task is null ? " Inscription retirée." : " Tâche désactivée : elle ne lancera plus rien.")}{extra}", verdict.Target, author,
                reverted ? ActionTaken.Blocked : ActionTaken.Logged, verdict.Score);
            Engine.BroadcastDetection("Rempart:Persistence/MaliciousAutoStart", DisplayName(entry), reverted ? "Inscription au démarrage annulée" : "Détecté");
            return reverted;
        }

        if (verdict.Score >= suspicious)
        {
            if (relay is not null && verdict.Target is { } remote)
            {
                // Le programme démarre juste après son inscription : il est mis en pause dès qu'il paraît, et l'utilisateur choisit.
                // Jamais un outil de Windows qui ne ferait que le lancer : seulement lui, ou ce qui porte la même adresse.
                bool tool = verdict.TargetTrust == TrustLevel.Microsoft;
                string host = relay.Host;
                PauseWhenSeen(p => (!tool && p.ImagePath.Equals(remote, StringComparison.OrdinalIgnoreCase)) ||
                                   p.CommandLine?.Contains("h=" + host, StringComparison.OrdinalIgnoreCase) == true,
                    verdict.Score, "Rempart:RemoteAccess/Unattended", ThreatCategory.Backdoor, relay.Text);
            }

            if (delivery?.Interpreter is { } own)
            {
                PauseWhenSeen(p => p.ImagePath.Equals(own, StringComparison.OrdinalIgnoreCase), verdict.Score,
                    "Rempart:Persistence/OwnInterpreter", ThreatCategory.Persistence, delivery.Reason);
            }

            bool fileTarget = verdict.Target is not null && LocalFile.Exists(verdict.Target) && verdict.TargetTrust != TrustLevel.Microsoft;
            Engine.Alerts.Raise(new PendingAlert
            {
                Kind = fileTarget ? AlertKind.SuspiciousFile : AlertKind.SuspiciousActivity,
                Severity = Severity.High,
                Title = $"Nouveau programme au démarrage de Windows : {DisplayName(entry)}",
                Detail = $"{what}{who}. Rempart n'est pas certain (score {verdict.Score}/100) : {verdict.Reason}. " +
                         (fileTarget ? "Si vous ne l'avez pas installé vous-même, isolez-le." : "Si vous ne l'avez pas installé vous-même, lancez une analyse complète."),
                Path = fileTarget ? verdict.Target : entry.FilePath ?? entry.Task?.XmlPath ?? $"{entry.Root}\\{entry.SubKey}",
                ThreatName = "Rempart:Persistence/SuspiciousAutoStart",
                Score = verdict.Score,
                ShieldId = Id
            });
            Publish(ActivityKind.Detection, Severity.High, $"Démarrage automatique suspect : {DisplayName(entry)}",
                $"{what}{who}. {verdict.Reason}.", verdict.Target, author, ActionTaken.Logged, verdict.Score);
            return false;
        }

        if (IsReturning(_familiar, entry.Key, entry.Data, previous is null, verdict.Score, verdict.Reason))
        {
            return false; // déjà annoncée, revenue à l'identique et de nouveau jugée : rien de plus à en dire
        }

        if (verdict.Score >= 25)
        {
            _familiar.Tell(entry.Key, Judgement(verdict.Score, verdict.Reason));
        }


        Publish(ActivityKind.System, Severity.Low, $"{(previous is null ? "Nouveau" : "Modifié")} au démarrage de Windows : {DisplayName(entry)}",
            $"{what}{who}. {verdict.Reason}.", verdict.Target, author, ActionTaken.None, verdict.Score);
        return false;
    }

    /// <summary>
    /// Inscription déjà connue qui revient à l'identique : session rouverte, ou tâche recréée par son logiciel. Si son jugement contient
    /// le moindre doute, elle est annoncée, à moins que ce même doute, mot pour mot, l'ait déjà été.
    /// </summary>
    internal static bool IsReturning(FamiliarEntries familiar, string key, string data, bool absentBefore, int score, string reason = "") =>
        absentBefore && familiar.Knows(key, Fingerprint(data)) && (score < 25 || familiar.Told(key, Judgement(score, reason)));

    internal static string Judgement(int score, string reason) => Fingerprint($"{score}|{reason}");

    /// <summary>Met en pause le programme désigné dès qu'il paraît (il démarre souvent juste avant ou juste après son inscription), pendant 20 secondes.</summary>
    private void PauseWhenSeen(Func<ProcessRecord, bool> which, int score, string threat, ThreatCategory category, string why) => _ = Task.Run(async () =>
    {
        for (int i = 0; i < 20 && StopRunning(which, score, threat, category, why) == 0; i++)
        {
            await Task.Delay(TimeSpan.FromSeconds(1)).ConfigureAwait(false);
        }
    });

    /// <summary>Traite (arrêt ou pause selon la note) les programmes en cours que désigne le critère ; retourne leur nombre.</summary>
    private int StopRunning(Func<ProcessRecord, bool> which, int score, string threat, ThreatCategory category, string why)
    {
        int handled = 0;
        try
        {
            foreach (var p in Engine.Processes.All.Where(p => !p.Handled && which(p) && ProcessNative.IsAlive(p.Pid)).Take(12).ToList())
            {
                Engine.Response.HandleProcessThreat(p, score, threat, category, $"{p.Name} : {why}.", this, quarantineImage: false, suspendOnSuspicious: true);
                handled++;
            }
        }
        catch (Exception ex)
        {
            Log.LogDebug(ex, "Programmes liés à une inscription : traitement interrompu");
        }

        return handled;
    }

    /// <summary>
    /// Ce programme travaille-t-il avec ce script malveillant ? Interpréteur à qui on a donné un fichier de son dossier, ou
    /// programme rangé dans ce dossier. Un dossier commun (Téléchargements, Bureau, Temp…) contient aussi des fichiers honnêtes :
    /// là, seul le script lui-même compte.
    /// </summary>
    internal static bool WorksWith(string image, string? commandLine, string script)
    {
        string folder = Path.GetDirectoryName(script) ?? "";
        bool shared = SharedFolders.Any(s => folder.Equals(s, StringComparison.OrdinalIgnoreCase)) || NameOfShared.Contains(Path.GetFileName(folder)) ||
                      folder.Split('\\', StringSplitOptions.RemoveEmptyEntries).Length < 5;
        string seen = shared ? script : folder + "\\";
        return (CommandLineAnalyzer.IsInterpreter(image) && commandLine?.Contains(seen, StringComparison.OrdinalIgnoreCase) == true) ||
               (!shared && image.StartsWith(seen, StringComparison.OrdinalIgnoreCase));
    }

    private static readonly string[] SharedFolders =
    [
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)
    ];

    private static readonly HashSet<string> NameOfShared = new(StringComparer.OrdinalIgnoreCase)
    {
        "Downloads", "Desktop", "Documents", "Temp", "Public", "Local", "Roaming", "LocalLow", "ProgramData", "Startup", "OneDrive", "Programs"
    };

    private static readonly HashSet<string> ScriptFiles = new(StringComparer.OrdinalIgnoreCase)
    {
        ".vbs", ".vbe", ".js", ".jse", ".mjs", ".cjs", ".wsf", ".ps1", ".bat", ".cmd", ".hta", ".py", ".pyw"
    };

    private static bool IsScriptFile(string path) => ScriptFiles.Contains(Path.GetExtension(path));

    /// <summary>Dossiers dont un script s'est inscrit au démarrage (dossier → dernière fois et nombre d'inscriptions).</summary>
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (DateTime Utc, int Count)> _scriptFolders = new(StringComparer.OrdinalIgnoreCase);

    private int CountFrom(string script)
    {
        var now = DateTime.UtcNow;
        return _scriptFolders.AddOrUpdate(Path.GetDirectoryName(script) ?? script, (now, 1),
            (_, old) => now - old.Utc < TimeSpan.FromMinutes(30) ? (now, old.Count + 1) : (now, 1)).Count;
    }

    /// <summary>Nom du premier script ou programme suspect rangé à côté de celui-ci (lui compris), ou null.</summary>
    private string? NeighbourSuspect(string script, ScanOptions options, int suspicious)
    {
        try
        {
            string? folder = Path.GetDirectoryName(script);
            if (folder is null)
            {
                return null;
            }

            foreach (string file in Directory.EnumerateFiles(folder).Where(IsScriptFile).Take(12).Prepend(script))
            {
                if (File.Exists(file) && Engine.Scanner.ScanFile(file, options).Score >= suspicious)
                {
                    return Path.GetFileName(file);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            // dossier illisible : cet indice manque, les autres restent
        }

        return null;
    }

    /// <summary>
    /// Poids ajouté au seuil d'alerte pour un script venu d'Internet qui s'inscrit au démarrage : fichier suspect dans le même
    /// dossier (+30), rangé sous un nom tiré au hasard (+15), même dossier inscrit plusieurs fois (+15). Rien de cela : null.
    /// </summary>
    internal static (int Weight, string Reason)? ScriptClues(string path, string? suspect, int inscriptions)
    {
        int weight = 0;
        var reasons = new List<string>();
        if (suspect is not null)
        {
            weight += 30;
            reasons.Add(suspect.Equals(Path.GetFileName(path), StringComparison.OrdinalIgnoreCase) ? "script lui-même suspect" : $"rangé à côté d'un fichier suspect (« {suspect} »)");
        }

        if (NameShape.RandomFolders(path) > 0 || NameShape.LooksRandom(Path.GetFileNameWithoutExtension(path)))
        {
            weight += 15;
            reasons.Add("rangé sous un nom tiré au hasard");
        }

        if (inscriptions > 1)
        {
            weight += 15;
            reasons.Add("même dossier inscrit plusieurs fois au démarrage");
        }

        return weight == 0 ? null : (weight, "script venu d'Internet inscrit au démarrage : " + string.Join(", ", reasons));
    }

    /// <summary>Copies déjà inscrites au démarrage (chemin → dernière fois et nombre d'inscriptions) : s'inscrire deux fois aggrave.</summary>
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (DateTime Utc, int Count)> _selfInstalled = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Le programme inscrit est-il la copie conforme (même empreinte) d'un programme lancé récemment depuis un AUTRE endroit, et
    /// venu d'Internet ? Poids ajouté au seuil d'alerte : nom qui imite Windows (+30), deuxième inscription de la même copie (+15).
    /// Un programme signé qui garde un nom honnête s'installe souvent ainsi : rien à signaler.
    /// </summary>
    private (int Weight, string Reason)? SelfInstalled(string path, bool signed)
    {
        try
        {
            bool disguised = PersistenceAnalyzer.IsWindowsLikeName(path);
            var info = new FileInfo(path);
            if ((signed && !disguised) || !info.Exists || info.Length > 512L * 1024 * 1024)
            {
                return null;
            }

            var now = DateTime.UtcNow;
            var source = CopySource(path, info.Length, Engine.Processes.All, p => Engine.Scanner.ScanFile(p, Engine.CurrentScanOptions()).Sha256,
                p => Rempart.Core.Engine.ScanEngine.HasInternetZone(p) || FreshFromInternet(p) is not null, now);
            if (source is null)
            {
                return null;
            }

            int count = _selfInstalled.AddOrUpdate(path, (now, 1), (_, old) => now - old.Utc < TimeSpan.FromHours(1) ? (now, old.Count + 1) : (now, 1)).Count;
            return ((disguised ? 30 : 0) + (count > 1 ? 15 : 0),
                $"copie de « {source.Name} », un programme venu d'Internet qui s'est installé tout seul" +
                (disguised ? " ; nom choisi pour ressembler à Windows" : "") + (count > 1 ? " ; inscrit plusieurs fois" : ""));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    /// <summary>Programme lancé depuis moins d'une heure, ailleurs, venu d'Internet et dont « path » est la copie conforme (sinon null).</summary>
    internal static ProcessRecord? CopySource(string path, long length, IEnumerable<ProcessRecord> processes, Func<string, string?> hashOf,
        Func<string, bool> fromInternet, DateTime now)
    {
        string? hash = null;
        foreach (var p in processes)
        {
            // Même taille d'abord : l'empreinte n'est calculée que pour un vrai candidat.
            if (now - p.StartUtc >= TimeSpan.FromHours(1) || p.ImagePath.Equals(path, StringComparison.OrdinalIgnoreCase) ||
                !PersistenceAnalyzer.IsUserWritable(p.ImagePath) || new FileInfo(p.ImagePath) is not { Exists: true } image || image.Length != length)
            {
                continue;
            }

            hash ??= hashOf(path);
            if (hash is null)
            {
                return null;
            }

            if (hash.Equals(p.ImageSha256 ?? hashOf(p.ImagePath), StringComparison.OrdinalIgnoreCase) && fromInternet(p.ImagePath))
            {
                return p;
            }
        }

        return null;
    }

    /// <summary>Provenance récente d'un programme inscrit au démarrage, s'il vient d'arriver d'Internet (sinon null).</summary>
    private string? FreshFromInternet(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return null;
            }

            var now = DateTime.UtcNow;
            if (Engine.Settings.VigilanceBrain && Engine.Vigilance.Recall(path, now) is { } lineage &&
                now - lineage.Utc <= Rempart.Core.Engine.Investigation.Vigilance.FreshLineage)
            {
                return "programme " + lineage.Clue + " il y a moins d'un jour";
            }

            return Rempart.Core.Engine.ScanEngine.HasInternetZone(path) && now - Rempart.Core.Util.Arrival.Utc(path) <= TimeSpan.FromDays(1)
                ? "programme venu d'Internet (marque du Web) il y a moins d'un jour"
                : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    private static PersistenceChange? ToChange(Entry entry, Entry? previous) => ToChangeStatic(entry, previous);

    private static PersistenceChange? ToChangeStatic(Entry entry, Entry? previous)
    {
        if (entry.Task is { } task)
        {
            // Gravité propre à la tâche : masquée (dissimulation) > lancée au démarrage / à la session > compte SYSTEM.
            int baseScore = 10 + (task.Hidden ? 40 : 0) + (task.AtLogonOrBoot || task.Repeats ? 5 : 0) + (task.RunsAsSystem ? 5 : 0);
            var traits = new List<string>();
            if (task.Hidden)
            {
                traits.Add("masquée");
            }

            if (task.AtLogonOrBoot)
            {
                traits.Add("au démarrage / à l'ouverture de session");
            }
            else if (task.Repeats)
            {
                traits.Add("répétée");
            }

            if (task.RunsAsSystem)
            {
                traits.Add("compte SYSTEM");
            }
            else if (task.HighestPrivileges)
            {
                traits.Add("privilèges les plus élevés");
            }

            string label = traits.Count == 0 ? "Tâche planifiée" : $"Tâche planifiée ({string.Join(", ", traits)})";
            return new PersistenceChange(PersistenceKind.ScheduledTask, label, task.TaskPath, task.TaskPath, task.Command, previous?.Data, null, baseScore);
        }

        if (entry.Deep is { } deep)
        {
            return new PersistenceChange(deep.Kind, deep.Label, deep.Where, entry.ValueName, deep.Command, previous?.Data, null,
                deep.BaseScore + (previous is not null && deep.Kind == PersistenceKind.Service ? 15 : 0));
        }

        if (entry.FilePath is not null)
        {
            string ext = Path.GetExtension(entry.FilePath).ToLowerInvariant();
            if (ext == ".lnk")
            {
                // Raccourci : on juge la commande qu'il lance.
                string? command = ResolveShortcut(entry.FilePath);
                return new PersistenceChange(PersistenceKind.CommandList, "Raccourci du dossier Démarrage", Path.GetDirectoryName(entry.FilePath)!,
                    entry.ValueName, command ?? entry.FilePath, previous?.Data, null, 10);
            }

            return new PersistenceChange(PersistenceKind.StartupFile, "Fichier du dossier Démarrage", Path.GetDirectoryName(entry.FilePath)!,
                entry.ValueName, entry.FilePath, previous?.Data, null, ext is ".exe" or ".scr" or ".com" or ".pif" ? 30 : 10);
        }

        if (entry.Location is null)
        {
            return null;
        }

        string? expected = entry.Location.Expected;
        if (entry.Location.Kind == PersistenceKind.SensitiveValue && entry.Location.Scope == Scope.User && entry.ValueName.Equals("Shell", StringComparison.OrdinalIgnoreCase))
        {
            expected = "";
        }

        return new PersistenceChange(entry.Location.Kind, entry.Location.Label, $"{entry.Root}\\{entry.SubKey}", entry.ValueName,
            entry.Data.Replace('\0', ' ').Trim(), previous?.Data, expected, entry.Location.BaseScore);
    }

    private static string? ResolveShortcut(string lnk)
    {
        try
        {
            // Cible sur un autre ordinateur : lue dans le fichier, sans passer par Windows (qui irait la chercher).
            if (new FileInfo(lnk).Length <= 1 << 20 && ShortcutReader.Read(File.ReadAllBytes(lnk)) is { } raw && LocalFile.IsRemote(raw.Target))
            {
                return $"\"{raw.Target}\" {raw.Arguments}".Trim();
            }

            var shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType is null)
            {
                return null;
            }

            dynamic shell = Activator.CreateInstance(shellType)!;
            dynamic link = shell.CreateShortcut(lnk);
            string target = link.TargetPath ?? "";
            string args = link.Arguments ?? "";
            return target.Length == 0 ? null : $"\"{target}\" {args}".Trim();
        }
        catch
        {
            return null;
        }
    }

    // ------------------------------------------------------------------ Annulation

    /// <summary>Annule une inscription : supprime la nouvelle valeur / le nouveau fichier, ou restaure l'ancienne valeur.</summary>
    private bool Revert(Entry entry, Entry? previous)
    {
        try
        {
            if (entry.Task is { } task)
            {
                return DisableTask(task.TaskPath);
            }

            if (entry.Deep is { } deep && RevertDeep(entry, deep, previous) is { } done)
            {
                return done;
            }

            if (entry.FilePath is not null)
            {
                if (File.Exists(entry.FilePath))
                {
                    Engine.Quarantine.Quarantine(entry.FilePath, "Rempart:Persistence/StartupFile", ThreatCategory.Persistence, 90, Name, null);
                }

                return true;
            }

            using var root = OpenRoot(entry.Root);
            using var key = root?.OpenSubKey(entry.SubKey, writable: true);
            if (key is null)
            {
                return false;
            }

            if (previous is { Raw: not null })
            {
                key.SetValue(entry.ValueName, previous.Raw, previous.ValueKind);
            }
            else if (entry.Location is { Kind: PersistenceKind.SensitiveValue, Expected: { Length: > 0 } expected })
            {
                // Valeur d'origine inconnue (modifiée pendant que Rempart ne tournait pas) : on remet celle de Windows.
                key.SetValue(entry.ValueName, entry.ValueKind == RegistryValueKind.MultiString ? new[] { expected } : (object)expected,
                    entry.ValueKind == RegistryValueKind.MultiString ? RegistryValueKind.MultiString : RegistryValueKind.ExpandString);
            }
            else if (entry.Location?.Kind == PersistenceKind.ShellCommand && entry.ValueName.Length == 0)
            {
                // Nouveau verbe de menu contextuel : on retire le verbe entier (…\shell\<verbe>).
                string verbPath = entry.SubKey[..entry.SubKey.LastIndexOf('\\')];
                string parentPath = verbPath[..verbPath.LastIndexOf('\\')];
                string verb = verbPath[(verbPath.LastIndexOf('\\') + 1)..];
                using var parent = root!.OpenSubKey(parentPath, writable: true);
                parent?.DeleteSubKeyTree(verb, throwOnMissingSubKey: false);
            }
            else
            {
                key.DeleteValue(entry.ValueName, throwOnMissingValue: false);
            }

            Log.LogWarning("Inscription au démarrage annulée : {Root}\\{Key} « {Value} »", entry.Root, entry.SubKey, entry.ValueName);
            return true;
        }
        catch (Exception ex)
        {
            Log.LogWarning(ex, "Annulation impossible : {Root}\\{Key} « {Value} »", entry.Root, entry.SubKey, entry.ValueName);
            return false;
        }
    }

    /// <summary>
    /// Désactive une tâche planifiée (et arrête ses instances en cours) via le Planificateur de tâches : réversible en un
    /// clic (Planificateur de tâches → clic droit → Activer), contrairement à une suppression.
    /// </summary>
    private bool DisableTask(string taskPath)
    {
        try
        {
            var type = Type.GetTypeFromProgID("Schedule.Service") ?? throw new InvalidOperationException("Planificateur de tâches indisponible");
            dynamic service = Activator.CreateInstance(type)!;
            service.Connect();
            int split = taskPath.LastIndexOf('\\');
            string folderPath = split <= 0 ? "\\" : taskPath[..split];
            string name = taskPath[(split + 1)..];
            dynamic folder = service.GetFolder(folderPath);
            dynamic task = folder.GetTask(name);
            task.Enabled = false;
            try
            {
                task.Stop(0);
            }
            catch
            {
                // aucune instance en cours
            }

            Log.LogWarning("Tâche planifiée désactivée : {Task}", taskPath);
            return true;
        }
        catch (Exception ex)
        {
            Log.LogWarning(ex, "Désactivation impossible de la tâche {Task}", taskPath);
            return false;
        }
    }

    private static RegistryKey? OpenRoot(string rootLabel)
    {
        if (rootLabel.Equals("HKLM", StringComparison.OrdinalIgnoreCase))
        {
            return RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        }

        if (rootLabel.Equals(@"HKLM\Software\Classes", StringComparison.OrdinalIgnoreCase))
        {
            return RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(@"Software\Classes", writable: true);
        }

        if (rootLabel.StartsWith(@"HKU\", StringComparison.OrdinalIgnoreCase))
        {
            return RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64).OpenSubKey(rootLabel[4..], writable: true);
        }

        return null;
    }

    // ------------------------------------------------------------------ Journal

    private static string DisplayName(Entry entry) =>
        entry.Deep?.Service is { } service ? service
        : entry.Deep is { Kind: PersistenceKind.LibraryEntry or PersistenceKind.ShellCommand } library ? $"{library.Label} ({entry.SubKey.Split('\\').Skip(1).FirstOrDefault()})"
        : entry.Task is { } task ? task.TaskPath.TrimStart('\\')
        : entry.FilePath is not null ? entry.ValueName
        : entry.ValueName.Length > 0 ? entry.ValueName
        : entry.SubKey.Split('\\').Reverse().Skip(1).FirstOrDefault() ?? entry.SubKey;

    private static string Truncate(string text, int max) => text.Length <= max ? text : text[..max] + "…";

    private void Publish(ActivityKind kind, Severity severity, string title, string detail, string? path, ProcessRecord? writer, ActionTaken action, int score)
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
            ThreatName = severity >= Severity.High ? "Rempart:Persistence/AutoStart" : null,
            Score = score
        });
    }
}
