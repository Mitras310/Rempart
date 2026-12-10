using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Agents;

namespace Rempart.Service.Cleaner;

/// <summary>
/// MÉGA DÉSINSTALLEUR : l'orchestrateur. Il dresse l'inventaire des applications, confie les travaux aux quatre agents
/// nettoyeurs (Limier, Spectre, Balayeur, Faucheuse — chacun dans son propre programme), garde les résultats pour
/// l'interface, tient le journal et vide le Coffre quand les sauvegardes expirent. Cerbère veille dans chaque agent.
/// </summary>
internal sealed class CleanerSystem : IDisposable
{
    private readonly ProtectionEngine _engine;
    private readonly AgentSupervisor _agents;
    private readonly ILogger _log;
    private readonly object _sync = new();
    private readonly ConcurrentDictionary<string, CleanerJob> _jobs = new();
    private readonly ConcurrentDictionary<string, JsonElement?> _results = new();
    private readonly ConcurrentDictionary<string, InstalledApp> _known = new(StringComparer.OrdinalIgnoreCase);

    private CleanerSettings _settings = new();
    private List<CleanerEvent> _journal = new();
    private Counters _counters = new();
    private List<VaultEntry> _vault = new();
    private Timer? _timer;
    private volatile bool _dirty;
    private volatile bool _disposed;
    private DateTime _lastPurgeUtc = DateTime.MinValue;

    private sealed class Counters
    {
        public long FreedBytes { get; set; }
        public int RemovedItems { get; set; }
        public int GuardRefusals { get; set; }
        public int Uninstalls { get; set; }
    }

    public CleanerSystem(ProtectionEngine engine, AgentSupervisor agents, ILogger log)
    {
        _engine = engine;
        _agents = agents;
        _log = log;
    }

    private static string Dir => Path.Combine(RempartPaths.DataRoot, "Desinstalleur");
    private static string SettingsFile => Path.Combine(Dir, "reglages.json");
    private static string JournalFile => Path.Combine(Dir, "journal.json");
    private static string CountersFile => Path.Combine(Dir, "compteurs.json");

    // ------------------------------------------------------------------ Vie

    public void Start()
    {
        Directory.CreateDirectory(Dir);
        _settings = JsonFileStore.Load<CleanerSettings>(SettingsFile);
        _settings.Normalize();
        _journal = JsonFileStore.Load<List<CleanerEvent>>(JournalFile);
        _counters = JsonFileStore.Load<Counters>(CountersFile);
        RefreshVault();
        _timer = new Timer(_ => Tick(), null, TimeSpan.FromMinutes(2), TimeSpan.FromMinutes(10));
        _log.LogInformation("Désinstalleur prêt : {Entries} sauvegarde(s)", _vault.Count);
    }

    private void Tick()
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            if (DateTime.UtcNow - _lastPurgeUtc > TimeSpan.FromHours(12) && _vault.Any(v => v.ExpiresUtc <= DateTime.UtcNow))
            {
                _lastPurgeUtc = DateTime.UtcNow;
                var (entries, bytes) = Vault.Purge(null, expiredOnly: true);
                if (entries > 0)
                {
                    Journal("Suppression", $"{entries} sauvegarde(s) expirée(s) supprimée(s) ({Limier.Format(bytes)}).");
                }

                RefreshVault();
            }

            // Les résultats de plus de 2 heures sont oubliés (l'interface les a lus depuis longtemps).
            foreach (var job in _jobs.Values.Where(j => j.State != CleanerJobState.EnCours && j.EndedUtc < DateTime.UtcNow.AddHours(-2)).ToList())
            {
                _jobs.TryRemove(job.Id, out _);
                _results.TryRemove(job.Id, out _);
            }

            if (_dirty)
            {
                Save();
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Désinstalleur : entretien interrompu");
        }
    }

    public void Dispose()
    {
        _disposed = true;
        _timer?.Dispose();
        if (_dirty)
        {
            Save();
        }
    }

    private void Save()
    {
        lock (_sync)
        {
            _dirty = false;
            JsonFileStore.Save(JournalFile, _journal);
            JsonFileStore.Save(CountersFile, _counters);
        }
    }

    private void Journal(string agent, string text, Severity severity = Severity.Info)
    {
        lock (_sync)
        {
            _journal.Insert(0, new CleanerEvent { Agent = agent, Text = text, Severity = severity });
            if (_journal.Count > 300)
            {
                _journal.RemoveRange(300, _journal.Count - 300);
            }

            _dirty = true;
        }
    }

    private void RefreshVault()
    {
        try
        {
            _vault = Vault.List();
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Sauvegardes illisibles");
        }
    }

    // ------------------------------------------------------------------ Inventaire

    /// <summary>Toutes les applications installées (avec les filtres des réglages).</summary>
    public List<InstalledApp> Apps()
    {
        var all = AllApps();
        return all.Where(a => (_settings.ShowSystemComponents || !a.SystemComponent) && (_settings.ShowUpdates || !a.IsUpdate) &&
                              (_settings.ShowStoreApps || a.Source != AppSource.Store))
            .OrderBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
    }

    private List<InstalledApp> AllApps()
    {
        var list = new List<InstalledApp>();
        try
        {
            list.AddRange(AppInventory.Desktop());
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Inventaire des programmes incomplet");
        }

        try
        {
            list.AddRange(AppInventory.Store());
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Inventaire des applications du Store incomplet");
        }

        // On garde la mémoire des applications vues : après leur désinstallation, le Limier sait encore ce qu'il cherche.
        foreach (var a in list)
        {
            _known[a.Id] = a;
        }

        return list;
    }

    private InstalledApp App(string id)
    {
        var current = AllApps().FirstOrDefault(a => a.Id == id);
        if (current is not null)
        {
            return current;
        }

        return _known.TryGetValue(id, out var known) ? known : throw new InvalidOperationException("Application introuvable (la liste a peut-être changé).");
    }

    // ------------------------------------------------------------------ Travaux

    private CleanerJob StartJob(string kind, string agent, string title, string? appId, Func<CancellationToken, Task<(object? Result, string Summary)>> work)
    {
        var job = new CleanerJob { Kind = kind, Agent = agent, Title = title, AppId = appId, State = CleanerJobState.EnCours };
        _jobs[job.Id] = job;
        _ = Task.Run(async () =>
        {
            try
            {
                var (result, summary) = await work(CancellationToken.None).ConfigureAwait(false);
                _results[job.Id] = result is null ? null : IpcProtocol.ToElement(result);
                job.Summary = summary;
                job.State = result is null ? CleanerJobState.Echec : CleanerJobState.Termine;
                if (result is null)
                {
                    job.Error = _agents.Info(agent).LastResult ?? "Le travail n'a pas abouti.";
                }
            }
            catch (Exception ex)
            {
                job.State = CleanerJobState.Echec;
                job.Error = ex.Message;
                _log.LogWarning(ex, "Désinstalleur : {Title} a échoué", title);
            }
            finally
            {
                job.EndedUtc = DateTime.UtcNow;
            }
        });
        return job;
    }

    private async Task<T?> Run<T>(string agent, string op, object data, string activity, bool idle = false) where T : class
    {
        var element = await _agents.RunAsync(agent, CleanerOrder.Of(op, data), activity, idle: idle).ConfigureAwait(false);
        return element is { } e ? e.Deserialize<T>(IpcProtocol.Json) : null;
    }

    private LimierJob HuntJob(InstalledApp app) => new()
    {
        App = app,
        Others = AllApps().Where(a => a.Id != app.Id).ToList(),
        Level = _settings.HuntLevel,
        ShowPossible = _settings.ShowPossible
    };

    /// <summary>Le Limier flaire les restes d'une application (avant ou après sa désinstallation).</summary>
    public CleanerJob Analyze(CleanerAppRequest req)
    {
        var app = App(req.AppId);
        return StartJob("analyze", "limier", $"Restes de « {app.Name} »", app.Id, async _ =>
        {
            var a = await Run<CleanerAnalysis>("limier", "hunt", HuntJob(app), $"Flaire les restes de « {app.Name} »").ConfigureAwait(false);
            if (a is null)
            {
                return (null, "");
            }

            if (req.AfterUninstall)
            {
                Journal("Analyse", a.Items.Count == 0
                    ? $"« {app.Name} » est partie proprement : aucun reste."
                    : $"« {app.Name} » : {a.Items.Count} reste(s) trouvé(s), {Limier.Format(a.TotalBytes)}.");
            }

            return (a, a.Summary);
        });
    }

    /// <summary>Désinstallation silencieuse (Store, MSI, ou programme qui le permet), puis traque des restes.</summary>
    public CleanerJob Uninstall(CleanerUninstallRequest req)
    {
        var app = App(req.AppId);
        if (app.Protected)
        {
            throw new InvalidOperationException($"{AgentCatalog.GuardName} refuse : {app.ProtectedReason}");
        }

        return StartJob("uninstall", "faucheuse", $"Désinstallation de « {app.Name} »", app.Id, async _ =>
        {
            var job = new UninstallJob { App = app, RestorePoint = req.RestorePoint, PrepareOnly = req.PrepareOnly };
            string what = req.PrepareOnly ? $"Point de restauration avant « {app.Name} »" : $"Désinstalle « {app.Name} »";
            var u = await Run<UninstallResult>("faucheuse", "uninstall", job, what).ConfigureAwait(false);
            if (u is null)
            {
                return (null, "");
            }

            var outcome = new CleanerUninstallOutcome
            {
                Ok = u.Ok, ExitCode = u.ExitCode, Message = u.Message, RestorePointFailed = u.RestorePointFailed, RestorePointText = u.RestorePointText
            };
            if (u.RestorePointText is not null)
            {
                Journal("Suppression", $"« {app.Name} » : {u.RestorePointText}", u.RestorePointFailed ? Severity.Medium : Severity.Info);
            }

            if (req.PrepareOnly)
            {
                return (outcome, u.Message);
            }

            if (!u.Ok)
            {
                Journal("Suppression", $"« {app.Name} » : {u.Message}", Severity.Medium);
                return (outcome, u.Message);
            }

            lock (_sync)
            {
                _counters.Uninstalls++;
                _dirty = true;
            }

            Journal("Suppression", $"« {app.Name} » désinstallée sans fenêtre.");
            await Task.Delay(1500).ConfigureAwait(false);
            outcome.Analysis = await Run<CleanerAnalysis>("limier", "hunt", HuntJob(app), $"Flaire les restes de « {app.Name} »").ConfigureAwait(false);
            if (outcome.Analysis is { } a)
            {
                Journal("Analyse", a.Items.Count == 0
                    ? $"« {app.Name} » est partie proprement : aucun reste."
                    : $"« {app.Name} » : {a.Items.Count} reste(s) trouvé(s), {Limier.Format(a.TotalBytes)}.");
            }

            return (outcome, outcome.Analysis?.Summary ?? u.Message);
        });
    }

    /// <summary>Spectre cherche les applications fantômes : entrées cassées, dossiers orphelins, raccourcis morts.</summary>
    public CleanerJob Phantoms()
    {
        return StartJob("phantoms", "spectre", "Chasse aux fantômes", null, async _ =>
        {
            var a = await Run<CleanerAnalysis>("spectre", "phantoms", new PhantomsJob { Apps = AllApps() }, "Chasse aux applications fantômes").ConfigureAwait(false);
            if (a is null)
            {
                return (null, "");
            }

            Journal("Inspection", a.Items.Count == 0 ? "Aucun fichier bloqué : tout est en ordre." : $"{a.Items.Count} fichier(s) bloqué(s) trouvé(s).");
            return (a, a.Summary);
        });
    }

    /// <summary>La Faucheuse supprime les éléments cochés (après Cerbère, via le Coffre si activé).</summary>
    public CleanerJob Remove(CleanerRemoveRequest req)
    {
        if (req.Items.Count == 0)
        {
            throw new InvalidOperationException("Rien n'est coché.");
        }

        var job = new FaucheuseJob
        {
            Label = string.IsNullOrWhiteSpace(req.Label) ? "Nettoyage" : req.Label,
            Items = req.Items,
            Backup = req.Backup ?? _settings.Backup,
            VaultDays = _settings.VaultDays,
            Others = AllApps().Where(a => a.Id != req.AppId).ToList(),
            OwnerAppId = req.AppId
        };
        return StartJob("remove", "faucheuse", job.Label, req.AppId, async _ =>
        {
            var r = await Run<CleanerRemoveResult>("faucheuse", "remove", job, $"Fauche {req.Items.Count} élément(s)").ConfigureAwait(false);
            if (r is null)
            {
                return (null, "");
            }

            Account(r);
            Journal("Suppression", $"{job.Label} : {r.Summary}.", r.Failed > 0 ? Severity.Medium : Severity.Info);
            if (r.Refused > 0)
            {
                Journal(AgentCatalog.GuardName, $"{r.Refused} suppression(s) refusée(s) pour protéger Windows ou d'autres programmes.", Severity.Low);
            }

            RefreshVault();
            return (r, r.Summary);
        });
    }

    private void Account(CleanerRemoveResult r)
    {
        lock (_sync)
        {
            _counters.FreedBytes += r.Bytes;
            _counters.RemovedItems += r.Removed + r.AtReboot;
            _counters.GuardRefusals += r.Refused;
            _dirty = true;
        }
    }

    public CleanerJob JunkScan() =>
        StartJob("junk", "balayeur", "Mesure du grand ménage", null, async _ =>
        {
            var r = await Run<JunkReport>("balayeur", "scan", new JunkScanJob { MinAgeHours = _settings.JunkMinAgeHours }, "Mesure les fichiers inutiles",
                idle: true).ConfigureAwait(false);
            if (r is null)
            {
                return (null, "");
            }

            // Les catégories choisies la dernière fois restent cochées.
            if (_settings.JunkCategories.Count > 0)
            {
                foreach (var c in r.Categories)
                {
                    c.Recommended = _settings.JunkCategories.Contains(c.Id, StringComparer.OrdinalIgnoreCase);
                }
            }

            return (r, $"{Limier.Format(r.TotalBytes)} peuvent être libérés");
        });

    public CleanerJob JunkClean(JunkCleanRequest req)
    {
        if (req.Categories.Count == 0)
        {
            throw new InvalidOperationException("Aucune catégorie cochée.");
        }

        lock (_sync)
        {
            _settings.JunkCategories = req.Categories.ToList();
            JsonFileStore.Save(SettingsFile, _settings);
        }

        return StartJob("clean", "balayeur", "Grand ménage", null, async _ =>
        {
            var r = await Run<JunkCleanResult>("balayeur", "clean", new JunkCleanJob { Categories = req.Categories, MinAgeHours = _settings.JunkMinAgeHours },
                "Grand ménage en cours").ConfigureAwait(false);
            if (r is null)
            {
                return (null, "");
            }

            lock (_sync)
            {
                _counters.FreedBytes += r.Bytes;
                _dirty = true;
            }

            Journal("Nettoyage", "Grand ménage : " + r.Summary + ".");
            return (r, r.Summary);
        });
    }

    public CleanerJob Inspect(CleanerPathRequest req)
    {
        string path = Normalize(req.Path);
        return StartJob("inspect", "spectre", $"Examen de « {Path.GetFileName(path.TrimEnd('\\'))} »", null, async _ =>
        {
            var r = await Run<ForceInspection>("spectre", "inspect", new InspectJob { Path = path }, "Examine un fichier récalcitrant").ConfigureAwait(false);
            return (r, r is null ? "" : r.Guard ?? (r.Problems.Count == 0 ? "Aucune particularité" : $"{r.Problems.Count} particularité(s)"));
        });
    }

    public CleanerJob Force(ForceRequest req)
    {
        string path = Normalize(req.Path);
        string? guard = Cerbere.CheckPath(path);
        if (guard is not null)
        {
            lock (_sync)
            {
                _counters.GuardRefusals++;
                _dirty = true;
            }

            Journal(AgentCatalog.GuardName, $"Suppression forcée refusée : {path} — {guard}", Severity.Low);
            throw new InvalidOperationException($"{AgentCatalog.GuardName} refuse : {guard}");
        }

        var job = new ForceJob { Path = path, CloseLockers = req.CloseLockers, Backup = req.Backup ?? _settings.Backup, VaultDays = _settings.VaultDays };
        return StartJob("force", "faucheuse", $"Suppression forcée de « {Path.GetFileName(path.TrimEnd('\\'))} »", null, async _ =>
        {
            var r = await Run<CleanerRemoveResult>("faucheuse", "force", job, "Suppression forcée").ConfigureAwait(false);
            if (r is null)
            {
                return (null, "");
            }

            Account(r);
            Journal("Suppression", $"Suppression forcée de {path} : {r.Summary}.");
            RefreshVault();
            return (r, r.Summary);
        });
    }

    public List<VaultEntry> VaultList()
    {
        RefreshVault();
        return _vault;
    }

    public CleanerJob VaultRestore(CleanerVaultRequest req)
    {
        var entry = _vault.FirstOrDefault(v => v.Id == req.Id) ?? throw new InvalidOperationException("Sauvegarde introuvable.");
        return StartJob("restore", "faucheuse", $"Restauration : {entry.Label}", null, async _ =>
        {
            var r = await Run<CleanerRemoveResult>("faucheuse", "vault-restore", new VaultJob { Id = entry.Id }, "Remet en place une sauvegarde").ConfigureAwait(false);
            if (r is null)
            {
                return (null, "");
            }

            Journal("Suppression", $"Sauvegarde « {entry.Label} » — {r.Summary}");
            RefreshVault();
            return (r, r.Summary);
        });
    }

    /// <summary>Vide une sauvegarde du Coffre (Id), ou tout le Coffre (Id vide ou « * »).</summary>
    public CleanerJob VaultPurge(CleanerVaultRequest req)
    {
        string? id = string.IsNullOrWhiteSpace(req.Id) || req.Id == "*" ? null : req.Id;
        return StartJob("purge", "faucheuse", id is null ? "Vider les sauvegardes" : "Supprimer une sauvegarde", null, async _ =>
        {
            var r = await Run<VaultPurgeResult>("faucheuse", "vault-purge", new VaultJob { Id = id }, "Vide les sauvegardes").ConfigureAwait(false);
            if (r is null)
            {
                return (null, "");
            }

            string summary = r.Entries == 0 ? "Rien à vider." : $"{r.Entries} sauvegarde(s) supprimée(s), {Limier.Format(r.Bytes)} libérés";
            Journal("Suppression", "Sauvegardes : " + summary + ".");
            RefreshVault();
            return (r, summary);
        });
    }

    public CleanerJobResult Result(CleanerJobRequest req)
    {
        var job = _jobs.TryGetValue(req.JobId, out var j) ? j : throw new InvalidOperationException("Travail inconnu (trop ancien ?).");
        return new CleanerJobResult { Job = job, Data = _results.TryGetValue(req.JobId, out var d) ? d : null };
    }

    public CleanerSettings SetSettings(CleanerSettings settings)
    {
        settings.Normalize();
        lock (_sync)
        {
            if (settings.JunkCategories.Count == 0)
            {
                settings.JunkCategories = _settings.JunkCategories;
            }

            _settings = settings;
            JsonFileStore.Save(SettingsFile, _settings);
        }

        return _settings;
    }

    public CleanerStatus GetStatus()
    {
        lock (_sync)
        {
            return new CleanerStatus
            {
                Settings = _settings,
                Agents = _agents.Infos(AgentFamily.Nettoyeur),
                VaultEntries = _vault.Count(v => !v.Restored),
                VaultBytes = _vault.Where(v => !v.Restored).Sum(v => v.SizeBytes),
                TotalFreedBytes = _counters.FreedBytes,
                TotalRemovedItems = _counters.RemovedItems,
                GuardRefusals = _counters.GuardRefusals,
                Jobs = _jobs.Values.OrderByDescending(j => j.StartedUtc).Take(20).ToList(),
                Journal = _journal.Take(100).ToList()
            };
        }
    }

    private static string Normalize(string path)
    {
        string p = Environment.ExpandEnvironmentVariables(path.Trim().Trim('"'));
        if (p.Length == 0)
        {
            throw new InvalidOperationException("Chemin vide.");
        }

        return Path.GetFullPath(p.StartsWith(@"\\?\", StringComparison.Ordinal) ? p[4..] : p);
    }
}
