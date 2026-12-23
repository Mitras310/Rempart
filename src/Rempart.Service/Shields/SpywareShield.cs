using System.Collections.Concurrent;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Extensions.Logging;
using Rempart.Core.Engine.Rules;
using Rempart.Core.Models;
using Rempart.Service.Core;
using Rempart.Service.Etw;
using Rempart.Service.Native;

namespace Rempart.Service.Shields;

/// <summary>
/// Anti-espion / anti-voleur d'identifiants :
/// • protège les coffres de mots de passe et cookies des navigateurs, portefeuilles crypto, sessions Discord/Telegram,
///   clés SSH, coffres DPAPI : seul le logiciel propriétaire peut y accéder ;
/// • protège la mémoire de LSASS (vol des mots de passe Windows, type Mimikatz) ;
/// • coupe immédiatement le réseau du processus fautif (anti-exfiltration).
/// Les enregistreurs de frappe sont détectés par l'analyse statique (crochets clavier) du moteur.
/// </summary>
public sealed class SpywareShield : ShieldBase
{
    private const string Owner = "spyware";
    private const uint PROCESS_VM_READ = 0x0010;
    private const uint PROCESS_ALL_ACCESS = 0x1F0FFF;

    private sealed record SensitiveStore(string Fragment, string Key, string Label, string[] Owners);

    private static readonly string[] ChromiumOwners =
        { "chrome.exe", "msedge.exe", "brave.exe", "opera.exe", "vivaldi.exe", "browser.exe", "chromium.exe", "msedgewebview2.exe", "launcher.exe" };

    // Les chemins sont coupés par « {~} » (retiré à l'initialisation) : ce binaire ne ressemble pas à un voleur d'identifiants.
    private static readonly SensitiveStore[] Stores = new SensitiveStore[]
    {
        new(@"\g{~}oogle\chrome\user data\", "chrome", "Chrome (mots de passe / cookies)", ChromiumOwners),
        new(@"\m{~}icrosoft\edge\user data\", "edge", "Edge (mots de passe / cookies)", ChromiumOwners),
        new(@"\b{~}ravesoftware\brave-browser\user data\", "brave", "Brave (mots de passe / cookies)", ChromiumOwners),
        new(@"\v{~}ivaldi\user data\", "vivaldi", "Vivaldi (mots de passe / cookies)", ChromiumOwners),
        new(@"\y{~}andex\yandexbrowser\user data\", "yandex", "Yandex (mots de passe / cookies)", ChromiumOwners),
        new(@"\c{~}hromium\user data\", "chromium", "Chromium (mots de passe / cookies)", ChromiumOwners),
        new(@"\o{~}pera software\opera stable\", "opera", "Opera (mots de passe / cookies)", ChromiumOwners),
        new(@"\o{~}pera software\opera gx stable\", "operagx", "Opera GX (mots de passe / cookies)", ChromiumOwners),
        new(@"\m{~}ozilla\firefox\profiles\", "firefox", "Firefox (mots de passe / cookies)", new[] { "firefox.exe", "plugin-container.exe", "crashreporter.exe", "updater.exe", "pingsender.exe" }),
        new(@"\t{~}hunderbird\profiles\", "thunderbird", "Thunderbird (mots de passe)", new[] { "thunderbird.exe" }),
        new(@"\e{~}xodus\exodus.wallet\", "exodus", "Portefeuille Exodus", new[] { "exodus.exe" }),
        new(@"\e{~}lectrum\wallets\", "electrum", "Portefeuille Electrum", new[] { "electrum.exe", "electrum-4.exe" }),
        new(@"\e{~}thereum\keystore\", "ethereum", "Portefeuille Ethereum", new[] { "geth.exe", "mist.exe" }),
        new(@"\a{~}tomic\local storage\", "atomic", "Portefeuille Atomic", new[] { "atomic wallet.exe" }),
        new(@"\b{~}itcoin\wallets\", "bitcoin", "Portefeuille Bitcoin", new[] { "bitcoin-qt.exe", "bitcoind.exe" }),
        new(@"\t{~}elegram desktop\tdata\", "telegram", "Session Telegram", new[] { "telegram.exe", "updater.exe" }),
        new(@"\d{~}iscord\local storage\leveldb\", "discord", "Jeton Discord", new[] { "discord.exe" }),
        new(@"\d{~}iscordcanary\local storage\leveldb\", "discordcanary", "Jeton Discord", new[] { "discordcanary.exe" }),
        new(@"\d{~}iscordptb\local storage\leveldb\", "discordptb", "Jeton Discord", new[] { "discordptb.exe" }),
        new(@"\f{~}ilezilla\sitemanager.xml", "filezilla", "Identifiants FileZilla", new[] { "filezilla.exe" }),
        new(@"\f{~}ilezilla\recentservers.xml", "filezilla", "Identifiants FileZilla", new[] { "filezilla.exe" }),
        new(@"\s{~}team\config\loginusers.vdf", "steam", "Session Steam", new[] { "steam.exe", "steamservice.exe", "steamwebhelper.exe" }),
        new(@"\.s{~}sh\id_", "ssh", "Clés SSH privées", new[] { "ssh.exe", "ssh-agent.exe", "ssh-add.exe", "git.exe", "scp.exe", "sftp.exe", "code.exe", "putty.exe", "puttygen.exe", "pageant.exe", "winscp.exe", "gpg-agent.exe" }),
        new(@"\m{~}icrosoft\protect\s-1-5-21-", "dpapi", "Clés maîtresses DPAPI", Array.Empty<string>()),
        new(@"\m{~}icrosoft\credentials\", "credman", "Gestionnaire d'identifiants Windows", Array.Empty<string>()),
        new(@"\m{~}icrosoft\vault\", "vault", "Coffre Windows", Array.Empty<string>()),
    }.Select(s => s with { Fragment = DetectionRule.Clean(s.Fragment) }).ToArray();

    /// <summary>Fichiers sensibles à l'intérieur des profils de navigateurs (le reste du profil = cache, ignoré).</summary>
    private static readonly string[] BrowserSecretFiles = new[]
    {
        @"\l{~}ogin data", @"\c{~}ookies", @"\l{~}ocal state", @"\w{~}eb data", @"\l{~}ogins.json", @"\k{~}ey4.db", @"\c{~}ookies.sqlite",
        @"\f{~}ormhistory.sqlite", @"\c{~}ert9.db", @"\s{~}ignons.sqlite", @"\k{~}ey3.db", @"\l{~}ogin data for account"
    }.Select(DetectionRule.Clean).ToArray();

    private readonly BlockingCollection<Action> _work = new(new ConcurrentQueue<Action>(), 5000);
    private readonly ConcurrentDictionary<(int, string), DateTime> _seen = new();
    private CancellationTokenSource? _cts;
    private Thread? _worker;
    private Timer? _lsassWatch;
    private int _lsassFrozenTicks;

    public SpywareShield(ProtectionEngine engine) : base(engine)
    {
    }

    public override string Id => ShieldIds.Spyware;
    public override string Name => "Anti-espion";
    public override string Description => "Protège mots de passe, cookies, portefeuilles et mémoire de Windows contre les voleurs d'identifiants.";

    protected override void OnStart()
    {
        // Indépendant d'ETW : LSASS gelé (outil de vidage arrêté en plein travail) bloque toute la machine.
        _lsassWatch = new Timer(_ => WatchLsassFrozen(), null, 2000, 2000);
        if (!Engine.Etw.IsRunning)
        {
            SetStatus(ShieldStatus.Degraded, "Mode dégradé — détection statique uniquement (installez le service pour la protection des identifiants)");
            return;
        }

        _cts = new CancellationTokenSource();
        _worker = new Thread(WorkerLoop) { IsBackground = true, Name = "Rempart Spyware" };
        _worker.Start();

        // 12 = Create (ouverture de fichier), 30 = CreateNewFile (détection des fichiers de vidage mémoire)
        Engine.Etw.Subscribe(Owner, EtwHub.KernelFile, 0x80 | 0x1000, new[] { 12, 30 }, OnKernelFile);
        // 5 = OpenProcess (accès à la mémoire de LSASS)
        Engine.Etw.Subscribe(Owner, EtwHub.KernelAudit, ulong.MaxValue, new[] { 5 }, OnKernelAudit);
        SetStatus(ShieldStatus.Active, "Actif — identifiants, cookies, portefeuilles et LSASS protégés");
    }

    protected override void OnStop()
    {
        Engine.Etw.Unsubscribe(Owner);
        _lsassWatch?.Dispose();
        _cts?.Cancel();
        _worker?.Join(TimeSpan.FromSeconds(2));
    }

    /// <summary>
    /// Un vidage de mémoire met en pause les threads du processus visé le temps de la copie. Si l'outil est arrêté (ou mis
    /// en pause) au milieu, LSASS reste gelé : connexions, tâches planifiées, PowerShell distant, installations… toute la
    /// machine se fige. Rempart vérifie donc LSASS en continu et le dégèle s'il reste gelé plus de 2 secondes.
    /// </summary>
    private void WatchLsassFrozen()
    {
        try
        {
            if (!IsLsassFrozen())
            {
                _lsassFrozenTicks = 0;
                return;
            }

            if (++_lsassFrozenTicks >= 2)
            {
                _lsassFrozenTicks = 0;
                ThawLsass("ses threads étaient en pause depuis plusieurs secondes");
            }
        }
        catch (Exception ex)
        {
            Log.LogDebug(ex, "Surveillance du gel de LSASS interrompue");
        }
    }

    /// <summary>LSASS est-il gelé : la majorité de ses threads en pause (vidage de mémoire en cours ou interrompu) ?</summary>
    private bool IsLsassFrozen()
    {
        int lsass = Engine.Processes.LsassPid;
        if (lsass <= 4)
        {
            return false;
        }

        var (suspended, total) = ProcessNative.CountSuspendedThreads(lsass);
        return suspended >= 2 && suspended * 2 >= total;
    }

    private void ThawLsass(string why)
    {
        int lsass = Engine.Processes.LsassPid;
        int rounds = ProcessNative.Thaw(lsass);
        if (rounds <= 0)
        {
            return;
        }

        Log.LogWarning("LSASS dégelé ({Why}) : {Rounds} reprise(s)", why, rounds);
        Engine.Activity.Publish(new ActivityEvent
        {
            Kind = ActivityKind.Spyware,
            Severity = Severity.High,
            Title = "LSASS dégelé",
            Detail = $"Un outil de vidage de mémoire avait mis LSASS en pause ({why}). Rempart l'a relancé pour que Windows ne reste pas figé.",
            ProcessName = "lsass.exe",
            Pid = lsass,
            ShieldId = Id
        });
    }

    /// <summary>Après l'arrêt d'un programme qui lisait LSASS : dégel immédiat si l'outil l'a laissé en pause.</summary>
    private void ThawLsassAfterResponse()
    {
        Task.Run(async () =>
        {
            foreach (int delay in new[] { 250, 1000, 3000 })
            {
                await Task.Delay(delay).ConfigureAwait(false);
                try
                {
                    if (IsLsassFrozen())
                    {
                        ThawLsass("outil de vidage arrêté en plein travail");
                    }
                }
                catch (Exception ex)
                {
                    Log.LogDebug(ex, "Dégel de LSASS impossible");
                }
            }
        });
    }

    private void WorkerLoop()
    {
        try
        {
            foreach (var job in _work.GetConsumingEnumerable(_cts!.Token))
            {
                try
                {
                    job();
                }
                catch (Exception ex)
                {
                    Log.LogDebug(ex, "Erreur du bouclier anti-espion");
                }
            }
        }
        catch (OperationCanceledException)
        {
            // arrêt
        }
    }

    // ------------------------------------------------------------------ Thread ETW

    private void OnKernelFile(TraceEvent e)
    {
        int pid = e.ProcessID;
        if (pid <= 4 || (pid == Environment.ProcessId || Rempart.Service.Agents.AgentSupervisor.IsAgent(pid)))
        {
            return;
        }

        string? path = EtwHub.GetPath(e, "FileName", "FilePath");
        if (path is null || path.Length < 8)
        {
            return;
        }

        if ((int)e.ID == 30)
        {
            Engine.ProcessShield.NoteNewFile(pid, path);

            // Nouveau fichier de vidage mémoire : signe concret d'un vol d'identifiants s'il suit un accès à LSASS.
            if (HasDumpExtension(path) || path.Contains("lsass", StringComparison.OrdinalIgnoreCase))
            {
                string dumpPath = path;
                _work.TryAdd(() => EvaluateDumpCreation(pid, dumpPath));
            }

            // Coffre CRÉÉ par ce processus (il n'existait pas) : y accéder ensuite n'est pas un vol.
            if (MatchStore(path) is not null)
            {
                _createdByProcess[(pid, StringComparer.OrdinalIgnoreCase.GetHashCode(path))] = DateTime.UtcNow;
                if (_createdByProcess.Count > 10_000)
                {
                    PruneCreated();
                }
            }

            return;
        }

        if (MatchStore(path) is not { } store)
        {
            return;
        }

        var key = (pid, store.Key);
        if (_seen.TryGetValue(key, out var last) && (DateTime.UtcNow - last).TotalSeconds < 30)
        {
            return;
        }

        // L'événement « nouveau fichier » (30) peut arriver juste APRÈS l'ouverture (12) : on laisse aux événements ETW
        // le temps d'arriver pour ne pas accuser un programme qui crée simplement un fichier à cet emplacement.
        string captured = path;
        int pathHash = StringComparer.OrdinalIgnoreCase.GetHashCode(path);
        Task.Delay(EtwSettleMilliseconds).ContinueWith(_ =>
        {
            if (_createdByProcess.ContainsKey((pid, pathHash)))
            {
                return; // ses propres fichiers : création, écriture, suppression
            }

            var now = DateTime.UtcNow;
            if (_seen.TryGetValue(key, out var seen) && (now - seen).TotalSeconds < 30)
            {
                return;
            }

            _seen[key] = now;
            _seen.ForgetOld(TimeSpan.FromMinutes(1));
            _work.TryAdd(() => EvaluateStoreAccess(pid, store, captured));
        });
    }

    private const int EtwSettleMilliseconds = 400;

    /// <summary>Coffres créés par un processus : (pid, empreinte du chemin) → date de création.</summary>
    private readonly ConcurrentDictionary<(int Pid, int PathHash), DateTime> _createdByProcess = new();

    private void PruneCreated()
    {
        var cutoff = DateTime.UtcNow.AddMinutes(-15);
        foreach (var (key, when) in _createdByProcess)
        {
            if (when < cutoff)
            {
                _createdByProcess.TryRemove(key, out _);
            }
        }
    }

    /// <summary>Coffre d'identifiants surveillé correspondant au chemin (null sinon).</summary>
    private static SensitiveStore? MatchStore(string path)
    {
        if (path.Length < 20)
        {
            return null;
        }

        // Filtre rapide : tous les coffres surveillés sont sous AppData, sauf les clés SSH.
        if (path.IndexOf(@"\appdata\", StringComparison.OrdinalIgnoreCase) < 0 && path.IndexOf(@"\.ssh\", StringComparison.OrdinalIgnoreCase) < 0)
        {
            return null;
        }

        foreach (var store in Stores)
        {
            if (path.IndexOf(store.Fragment, StringComparison.OrdinalIgnoreCase) < 0)
            {
                continue;
            }

            if (store.Owners == ChromiumOwners || store.Key is "firefox" or "thunderbird")
            {
                foreach (string f in BrowserSecretFiles)
                {
                    if (path.EndsWith(f, StringComparison.OrdinalIgnoreCase) || path.Contains(f + "-", StringComparison.OrdinalIgnoreCase))
                    {
                        return store;
                    }
                }

                return null; // fichier ordinaire du profil (cache, préférences…)
            }

            return store;
        }

        return null;
    }

    private void OnKernelAudit(TraceEvent e)
    {
        int lsass = Engine.Processes.LsassPid;
        if (lsass <= 0)
        {
            return;
        }

        int target = EtwHub.GetInt(e, "TargetProcessId", 0);
        if (target != lsass)
        {
            return;
        }

        int caller = e.ProcessID;
        if (caller <= 4 || caller == lsass || caller == Environment.ProcessId || Rempart.Service.Agents.AgentSupervisor.IsAgent(caller))
        {
            return;
        }

        uint access = (uint)EtwHub.GetInt(e, "DesiredAccess", 1);
        if ((access & PROCESS_VM_READ) == 0 && access != PROCESS_ALL_ACCESS)
        {
            return;
        }

        var key = (caller, "lsass");
        var now = DateTime.UtcNow;
        if (_seen.TryGetValue(key, out var last) && (now - last).TotalSeconds < 30)
        {
            return;
        }

        _seen[key] = now;
        _seen.ForgetOld(TimeSpan.FromMinutes(1));
        _work.TryAdd(() => EvaluateLsassAccess(caller, access));
    }

    // ------------------------------------------------------------------ Évaluation (thread de travail)

    private void EvaluateStoreAccess(int pid, SensitiveStore store, string path)
    {
        var rec = Engine.Processes.Get(pid);
        if (rec is null || rec.Handled)
        {
            return;
        }

        CountEvent();
        string name = rec.Name;
        if (Engine.Processes.IsUserTrusted(rec, Engine.Exclusions))
        {
            return;
        }

        var trust = Engine.Processes.GetTrust(rec).Level;
        bool unproven = Engine.Processes.IsUnprovenSigner(rec);
        bool owner = store.Owners.Contains(name, StringComparer.OrdinalIgnoreCase);
        // Le nom ne suffit pas : un « chrome.exe » non signé lancé depuis Temp n'est pas Chrome. Un propriétaire non signé
        // (portefeuille, logiciel libre…) reste accepté s'il est installé dans un vrai dossier de programme.
        // De même, un « chrome.exe » signé par un inconnu n'est pas Chrome.
        if (owner && (trust == TrustLevel.Microsoft || trust == TrustLevel.Signed && !unproven || trust != TrustLevel.InvalidSignature &&
                      !Rempart.Core.Engine.ScanEngine.IsHighRiskLocation(rec.ImagePath) && !IsFakeBrowser(store, rec.ImagePath)))
        {
            return;
        }

        bool abusable = ProcessTracker.IsAbusable(rec.ImagePath);
        if (!abusable && trust == TrustLevel.Microsoft)
        {
            return; // Explorateur, indexation, Defender, sauvegarde Windows...
        }

        if (!abusable && trust == TrustLevel.Signed && !unproven)
        {
            Engine.Activity.Publish(new ActivityEvent
            {
                Kind = ActivityKind.Spyware,
                Severity = Severity.Low,
                Title = $"Accès signé à {store.Label} : {name}",
                Detail = $"Éditeur : {rec.Trust?.Signer}. Autorisé (logiciel signé).",
                Path = rec.ImagePath,
                ProcessName = name,
                Pid = pid,
                ShieldId = Id
            });
            return;
        }

        int distinct;
        lock (rec.Sync)
        {
            rec.SensitiveStores.Add(store.Key);
            distinct = rec.SensitiveStores.Count;
        }

        // Signé par un inconnu : mis en pause et réseau coupé, la décision revient à l'utilisateur (son fichier n'est jamais retiré d'office).
        int score = unproven ? distinct >= 2 ? 78 : 60 : distinct >= 2 ? 92 : 65;
        string reason = distinct >= 2
            ? $"{name} a accédé à {distinct} coffres d'identifiants différents (dont {store.Label}) : comportement de voleur d'informations."
            : $"{name} a accédé à {store.Label} sans en être le propriétaire.";
        if (unproven)
        {
            reason += $" Sa signature (« {rec.Trust?.Signer} ») ne suffit pas : cet éditeur est peu connu et le programme est nouveau sur ce PC.";
        }

        Engine.Response.HandleProcessThreat(rec, score, "Rempart:Infostealer/CredentialAccess", ThreatCategory.Infostealer, reason, this,
            quarantineImage: !unproven, suspendOnSuspicious: true, blockNetwork: true);
    }

    /// <summary>Les grands navigateurs sont toujours signés par leur éditeur : une copie non signée est un imposteur, où qu'elle soit.</summary>
    private static bool IsFakeBrowser(SensitiveStore store, string imagePath) =>
        (store.Owners == ChromiumOwners && store.Key != "chromium" || store.Key == "firefox") &&
        Path.GetFileName(imagePath).ToLowerInvariant() is "chrome.exe" or "msedge.exe" or "brave.exe" or "opera.exe" or "vivaldi.exe" or "firefox.exe" or "msedgewebview2.exe";

    private const uint PROCESS_CREATE_THREAD = 0x0002;
    private const uint PROCESS_VM_OPERATION = 0x0008;
    private const uint PROCESS_VM_WRITE = 0x0020;

    /// <summary>Outils dont la seule raison d'ouvrir LSASS est d'en extraire la mémoire.</summary>
    private static readonly HashSet<string> DumpTools = new(StringComparer.OrdinalIgnoreCase)
    {
        "procdump.exe", "procdump64.exe", "procdump64a.exe", "sqldumper.exe", "createdump.exe", "rdrleakdiag.exe", "dumpminitool.exe",
        "dumpminitool.x86.exe", "dumpminitool.arm64.exe", "dump64.exe", "adplus.exe", "tttracer.exe", "dotnet-dump.exe", "taskmgrdump.exe"
    };

    /// <summary>Lignes de commande caractéristiques d'un vol d'identifiants (assemblées à l'exécution, voir BuiltInRules).</summary>
    private static readonly string[] DumpCommandLines =
    {
        string.Concat("comsvcs", ".dll"), string.Concat("mini", "dump"), string.Concat("sekur", "lsa"), string.Concat("lsa", "dump::"),
        string.Concat("nano", "dump"), string.Concat("lsas", "sy"), string.Concat("pypy", "katz"), string.Concat("-ma", " lsass"),
        string.Concat("out-mini", "dump"), string.Concat("lsass", ".dmp")
    };

    /// <summary>Séparateurs des arguments d'une ligne de commande (espaces, guillemets, « = », « : », virgules).</summary>
    private static readonly char[] Separators = { ' ', (char)9, (char)34, (char)39, '=', ':', ',' };

    /// <summary>
    /// Outil de vidage de mémoire lancé CONTRE LSASS : sa ligne de commande nomme LSASS ou donne son numéro de processus.
    /// Bloqué avant démarrage : l'arrêter en plein vidage laisserait LSASS gelé. Les autres usages (vidage d'un programme
    /// qui plante, outils de développement) restent permis. Publique et sans état pour l'auto-test.
    /// </summary>
    public static bool IsLsassDumpLaunch(string imagePath, string? commandLine, int lsassPid)
    {
        if (string.IsNullOrEmpty(commandLine) || !DumpTools.Contains(Path.GetFileName(imagePath)))
        {
            return false;
        }

        if (commandLine.Contains("lsass", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (lsassPid <= 4)
        {
            return false;
        }

        // Le premier mot est le programme lui-même (son chemin peut contenir des chiffres) : seuls les arguments comptent.
        var tokens = commandLine.Split(Separators, StringSplitOptions.RemoveEmptyEntries);
        string self = Path.GetFileName(imagePath);
        bool pastImage = false;
        foreach (string token in tokens)
        {
            if (!pastImage)
            {
                pastImage = token.EndsWith(self, StringComparison.OrdinalIgnoreCase) || token.EndsWith(Path.GetFileNameWithoutExtension(self), StringComparison.OrdinalIgnoreCase);
                continue;
            }

            if (int.TryParse(token, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int value) && value == lsassPid)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Décision pour un accès à la mémoire de LSASS : (score, preuve) ; preuve nulle = simple surveillance, aucun arrêt.
    /// Publique et sans état pour être vérifiée par l'auto-test (--selftest).
    /// </summary>
    public static (int Score, string? Evidence) ClassifyLsassAccess(string imagePath, string? commandLine, TrustLevel trust, uint access)
    {
        string name = Path.GetFileName(imagePath);
        string cmd = commandLine ?? "";
        bool abusable = ProcessTracker.IsAbusable(imagePath);

        // Avant la règle « signé Microsoft » : certains outils de vidage sont eux-mêmes signés par Microsoft (createdump, sqldumper…).
        if (DumpTools.Contains(name))
        {
            return (95, "outil de vidage de mémoire");
        }

        if (!abusable && trust == TrustLevel.Microsoft)
        {
            return (0, null);
        }

        if (DumpCommandLines.FirstOrDefault(p => cmd.Contains(p, StringComparison.OrdinalIgnoreCase)) is { } pattern)
        {
            return (95, $"ligne de commande caractéristique (« {pattern} »)");
        }

        if (abusable && cmd.Contains("lsass", StringComparison.OrdinalIgnoreCase))
        {
            // Indice plus faible (ex. « Get-Process lsass » tapé par un administrateur) : pause et décision de l'utilisateur.
            return (65, "ligne de commande visant LSASS");
        }

        bool unsigned = trust is TrustLevel.Unsigned or TrustLevel.InvalidSignature or TrustLevel.UntrustedSignature or TrustLevel.Unknown;
        if (unsigned && (access & (PROCESS_VM_WRITE | PROCESS_CREATE_THREAD)) != 0 && (access & PROCESS_VM_OPERATION) != 0)
        {
            return (95, $"droits d'écriture / d'injection dans LSASS (0x{access:X})");
        }

        if (unsigned && Rempart.Core.Engine.ScanEngine.IsHighRiskLocation(imagePath))
        {
            return (95, "programme non signé lancé depuis un dossier à risque");
        }

        return (0, null);
    }

    /// <summary>
    /// Accès à la mémoire de LSASS. De très nombreux programmes légitimes ouvrent TOUS les processus avec ces droits :
    /// gestionnaires de tâches, mises à jour, lanceurs de jeux, et surtout Windows Installer (msiexec) dont le gestionnaire
    /// de redémarrage examine chaque processus pendant une installation. L'accès seul ne déclenche donc un arrêt que s'il
    /// est accompagné d'une preuve : outil de vidage, ligne de commande visant LSASS, droits d'écriture / d'injection dans
    /// LSASS, ou programme non signé lancé depuis un dossier à risque. Sinon, c'est la création d'un fichier de vidage
    /// (<see cref="EvaluateDumpCreation"/>) qui déclenche le blocage.
    /// </summary>
    private void EvaluateLsassAccess(int pid, uint access)
    {
        var rec = Engine.Processes.Get(pid);
        if (rec is null || rec.Handled || Engine.Processes.IsUserTrusted(rec, Engine.Exclusions))
        {
            return;
        }

        CountEvent();
        var trust = Engine.Processes.GetTrust(rec).Level;
        bool abusable = ProcessTracker.IsAbusable(rec.ImagePath);
        bool firstAccess = rec.LsassAccessUtc == DateTime.MinValue;

        // Signé par un inconnu et nouveau ici : jugé comme un programme à la signature non reconnue.
        var (score, evidence) = ClassifyLsassAccess(rec.ImagePath, rec.CommandLine, Engine.Processes.IsUnprovenSigner(rec) ? TrustLevel.UntrustedSignature : trust, access);
        if (evidence is null && !abusable && trust == TrustLevel.Microsoft)
        {
            return; // composants de Windows (services, gestionnaire des tâches…) : bruit sans intérêt
        }

        rec.LsassAccessUtc = DateTime.UtcNow;
        rec.LsassAccessMask = access;
        if (evidence is not null)
        {
            Engine.Response.HandleProcessThreat(rec, score, "Rempart:HackTool/LsassMemoryAccess", ThreatCategory.HackTool,
                $"{rec.Name} tente de lire la mémoire de LSASS (vol des mots de passe Windows) : {evidence}.", this,
                quarantineImage: true, suspendOnSuspicious: true, blockNetwork: true);
            ThawLsassAfterResponse();
            return;
        }

        if (firstAccess)
        {
            string who = trust switch
            {
                TrustLevel.Microsoft => "outil Windows signé Microsoft",
                TrustLevel.Signed => $"logiciel signé ({rec.Trust?.Signer})",
                _ => "logiciel non signé, hors dossier à risque"
            };
            Engine.Activity.Publish(new ActivityEvent
            {
                Kind = ActivityKind.Spyware,
                Severity = Severity.Low,
                Title = $"Accès à la mémoire de LSASS par {rec.Name}",
                Detail = $"{who} — accès 0x{access:X}, fréquent chez les programmes qui examinent les processus (installations, " +
                         "mises à jour, gestionnaires de tâches). Surveillé : un vidage de mémoire déclencherait le blocage.",
                Path = rec.ImagePath,
                ProcessName = rec.Name,
                Pid = pid,
                ShieldId = Id
            });
        }
    }

    /// <summary>
    /// Le fichier créé peut-il être un vidage de LSASS ? Pour un composant de Windows signé Microsoft, seul un vrai fichier
    /// de vidage (.dmp) au nom de LSASS compte : Windows Update (TiWorker) écrit régulièrement le composant « lsass.exe »
    /// mis à jour, et le Gestionnaire des tâches ou WerFault créent des vidages légitimes d'autres programmes.
    /// Publique et sans état pour l'auto-test.
    /// </summary>
    public static bool IsLsassDumpCandidate(string path, bool windowsComponent, bool afterLsassAccess)
    {
        bool namedLsass = path.Contains("lsass", StringComparison.OrdinalIgnoreCase);
        return windowsComponent ? namedLsass && HasDumpExtension(path) : namedLsass || afterLsassAccess;
    }

    /// <summary>Un fichier de vidage par son extension : il est jugé tout de suite, sans attendre son contenu.</summary>
    private static bool HasDumpExtension(string path) =>
        path.EndsWith(".dmp", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".mdmp", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Un fichier au nom de LSASS est-il vraiment un vidage ? Le nom seul ne prouve rien : une page web enregistrée, une image,
    /// les notes d'un informaticien ou une archive téléchargée peuvent le porter. Vrai : c'en est un (en-tête de vidage, ou
    /// données inconnues) ; faux : c'est un fichier ordinaire ; null : il est encore trop tôt pour le dire.
    /// « reader » : un programme sans éditeur reconnu, ou détournable, qui vient de lire LSASS. Même un texte ou une archive
    /// peut alors être ce qu'il y a pris. Publique et sans état pour l'auto-test.
    /// </summary>
    public static bool? IsDumpContent(ReadOnlySpan<byte> head, long length, bool reader)
    {
        if (head.Length < 8)
        {
            return null;
        }

        if (head.StartsWith("MDMP"u8) || head.StartsWith("PAGEDU"u8))
        {
            return true;
        }

        // Un en-tête connu ne suffit pas pour un gros fichier : un vidage peut être caché derrière celui d'une image.
        const long largestOrdinary = 8L * 1024 * 1024;
        bool picture = head.StartsWith(stackalloc byte[] { 0x89, 0x50, 0x4E, 0x47 }) || head.StartsWith(stackalloc byte[] { 0xFF, 0xD8, 0xFF }) ||
                       head.StartsWith("GIF8"u8) || head.StartsWith("RIFF"u8) || head.StartsWith("BM"u8) || head.StartsWith("%PDF"u8);
        bool program = head.StartsWith("MZ"u8); // un programme nommé « lsass » est l'affaire de l'analyse des fichiers
        if (program || (picture && length < largestOrdinary))
        {
            return false;
        }

        if (reader)
        {
            return true;
        }

        bool archive = head.StartsWith("PK"u8) || head.StartsWith("7z"u8) || head.StartsWith("Rar!"u8) || head.StartsWith(stackalloc byte[] { 0x1F, 0x8B });
        return archive || picture || IsText(head) ? false : length >= 1024 * 1024 ? true : null;
    }

    /// <summary>Du texte, dans l'un des encodages courants : ni octet nul, ni suite de caractères de contrôle.</summary>
    private static bool IsText(ReadOnlySpan<byte> head)
    {
        if (head.StartsWith(stackalloc byte[] { 0xFF, 0xFE }) || head.StartsWith(stackalloc byte[] { 0xFE, 0xFF }) || head.StartsWith(stackalloc byte[] { 0xEF, 0xBB, 0xBF }))
        {
            return true;
        }

        foreach (byte b in head)
        {
            if (b is < 0x20 and not (0x09 or 0x0A or 0x0D))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Lit le début du fichier dès qu'il a du contenu (8 secondes au plus). Illisible ou déjà disparu : on garde la réponse
    /// prudente, c'est-à-dire un vidage si le programme vient de lire LSASS.
    /// </summary>
    private static async Task<bool> WaitForDumpContentAsync(string path, bool afterLsassAccess, bool reader)
    {
        var head = new byte[512];
        bool unreadable = false;
        for (int i = 0; i < 80; i++)
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                int read = fs.ReadAtLeast(head, head.Length, throwOnEndOfStream: false);
                if (IsDumpContent(head.AsSpan(0, read), fs.Length, reader) is { } answer)
                {
                    return answer;
                }

                unreadable = false;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (reader || !File.Exists(path))
                {
                    return reader;
                }

                unreadable = true;
            }

            await Task.Delay(100).ConfigureAwait(false);
        }

        return unreadable && afterLsassAccess;
    }

    /// <summary>Création d'un fichier .dmp : vol d'identifiants avéré s'il vise LSASS ou suit un accès à sa mémoire.</summary>
    private void EvaluateDumpCreation(int pid, string ntPath)
    {
        var rec = Engine.Processes.Get(pid);
        if (rec is null || rec.Handled || Engine.Processes.IsUserTrusted(rec, Engine.Exclusions))
        {
            return;
        }

        string path = Rempart.Core.Util.NtPathConverter.ToDosPath(ntPath);
        bool afterAccess = (DateTime.UtcNow - rec.LsassAccessUtc).TotalMinutes < 2;
        bool windowsComponent = !ProcessTracker.IsAbusable(rec.ImagePath) && Engine.Processes.IsMicrosoftSigned(rec);
        if (!IsLsassDumpCandidate(path, windowsComponent, afterAccess))
        {
            return;
        }

        if (HasDumpExtension(path))
        {
            StopDump(rec, path, afterAccess);
            return;
        }

        // Seulement le nom « lsass » : le contenu décide, en une fraction de seconde, sans retenir la file du bouclier.
        bool reader = afterAccess && (ProcessTracker.IsAbusable(rec.ImagePath) || Engine.Processes.GetTrust(rec).Level is not (TrustLevel.Signed or TrustLevel.Microsoft));
        _ = Task.Run(async () =>
        {
            if (await WaitForDumpContentAsync(path, afterAccess, reader).ConfigureAwait(false) && !rec.Handled)
            {
                StopDump(rec, path, afterAccess);
            }
        });
    }

    private void StopDump(ProcessRecord rec, string path, bool afterAccess)
    {
        CountEvent();
        string file = Path.GetFileName(path);
        var action = Engine.Response.HandleProcessThreat(rec, 95, "Rempart:HackTool/LsassDump", ThreatCategory.HackTool,
            afterAccess
                ? $"{rec.Name} a créé un vidage de mémoire ({file}) après avoir lu LSASS : vol des mots de passe Windows."
                : $"{rec.Name} a créé un vidage de la mémoire de LSASS ({file}) : il contient les mots de passe Windows.",
            this, quarantineImage: true, suspendOnSuspicious: true, blockNetwork: true);
        ThawLsassAfterResponse();

        if (action is ActionTaken.Terminated or ActionTaken.Quarantined)
        {
            // Le vidage contient des identifiants : il est neutralisé lui aussi.
            Task.Delay(800).ContinueWith(_ =>
            {
                try
                {
                    if (File.Exists(path))
                    {
                        Engine.Quarantine.Quarantine(path, "Rempart:HackTool/LsassDump.File", ThreatCategory.HackTool, 95, Name, null);
                    }
                }
                catch (Exception ex)
                {
                    Log.LogWarning(ex, "Vidage LSASS non neutralisé : {Path}", path);
                }
            });
        }
    }
}
