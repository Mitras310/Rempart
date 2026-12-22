using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.ServiceProcess;
using System.Threading;

namespace Rempart.Setup.Engine;

internal enum StepState
{
    Pending,
    Running,
    Done,
    Skipped,
    Failed
}

/// <summary>Ce que le moteur raconte à l'interface (ou au journal, en mode silencieux).</summary>
internal interface ISetupReporter
{
    void Step(string id, StepState state);
    void Detail(string text);
    void Progress(double fraction);
    void WaitingForUser(bool waiting);
}

internal sealed class InstallOptions
{
    public bool StartMenu { get; set; } = true;
    public bool Desktop { get; set; }
    public bool TrayAtLogon { get; set; } = true;

    /// <summary>Choix de l'utilisateur pour l'Accès contrôlé aux dossiers ; null = ne pas y toucher.</summary>
    public bool? AllowCfa { get; set; }
}

internal sealed class SetupResult
{
    public bool Success { get; set; }

    /// <summary>L'utilisateur a refusé l'arrêt de la protection : rien n'a été modifié.</summary>
    public bool Refused { get; set; }

    public string? Error { get; set; }
    public string? FailedStep { get; set; }
    public bool RolledBack { get; set; }
    public bool RollbackOk { get; set; }
    public int PendingReboot { get; set; }
    public List<string> Warnings { get; } = new();
    public bool ServiceRunning { get; set; }
}

/// <summary>
/// Installation, mise à jour, réparation et désinstallation de Rempart.
///
/// Une mise à jour ne perd rien : C:\ProgramData\Rempart (réglages, quarantaine, mémoire immunitaire, journaux) n'est jamais
/// touché, et l'ancien dossier du programme est mis de côté jusqu'à ce que la nouvelle version tourne. Si une étape échoue,
/// l'ancienne version est remise en place et redémarrée.
/// </summary>
internal sealed class SetupEngine
{
    public static readonly string[] InstallSteps = { "verify", "stop", "backup", "copy", "service", "integrate", "start", "finish" };
    public static readonly string[] UninstallSteps = { "u.stop", "u.service", "u.clean", "u.files", "u.data" };

    private static readonly Dictionary<string, (double Start, double Weight)> InstallWeights = new()
    {
        ["verify"] = (0.00, 0.08),
        ["stop"] = (0.08, 0.07),
        ["backup"] = (0.15, 0.04),
        ["copy"] = (0.19, 0.56),
        ["service"] = (0.75, 0.04),
        ["integrate"] = (0.79, 0.05),
        ["start"] = (0.84, 0.13),
        ["finish"] = (0.97, 0.03)
    };

    private readonly SetupLog _log;
    private readonly ISetupReporter _ui;

    public SetupEngine(SetupLog log, ISetupReporter ui)
    {
        _log = log;
        _ui = ui;
    }

    public static string BackupDir => InstalledProduct.InstallDir + ".backup";

    // ================================================================ Installation / mise à jour / réparation
    public SetupResult Install(Payload payload, InstalledProduct installed, InstallOptions options, string version, bool cfaWasAllowed,
        CancellationToken token)
    {
        var result = new SetupResult();
        string installDir = InstalledProduct.InstallDir;
        bool wasRunning = installed.ServiceRunning;
        bool hadInstall = installed.IsInstalled;
        string? previousEntry = SafeRead(WindowsIntegration.ReadUninstallVersion);
        bool stopped = false, backedUp = false, copyStarted = false, serviceCreated = false, integrated = false;
        string current = "verify";
        _log.Info($"Installation de Rempart {version} (installé : {(hadInstall ? installed.VersionText : "rien")}).");

        try
        {
            RecoverInterruptedUpdate();

            current = "verify";
            Begin(current);
            _ui.Detail(Ui.Loc.Get("detail.verify"));
            if (!payload.HasServiceProgram || !payload.Verify(p => Report(current, p), token))
            {
                throw new InvalidDataException(Ui.Loc.Get("err.payload"));
            }

            End(current);
            token.ThrowIfCancellationRequested();   // dernier moment où annuler ne demande aucun retour en arrière

            current = "stop";
            if (hadInstall)
            {
                Begin(current);
                _ui.Detail(Ui.Loc.Get("detail.stop"));
                ServiceOps.StopInstalled(_log, _ui.WaitingForUser, token);
                stopped = true;
                ServiceOps.CloseProgramsUnder(installDir, _log);
                End(current);
            }
            else
            {
                Skip(current);
            }

            current = "backup";
            if (Directory.Exists(installDir))
            {
                Begin(current);
                _ui.Detail(Ui.Loc.Get("detail.backup"));
                MoveDirectory(installDir, BackupDir);
                backedUp = true;
                End(current);
            }
            else
            {
                Skip(current);
            }

            current = "copy";
            Begin(current);
            copyStarted = true;
            payload.ExtractTo(installDir, (bytes, total, files, count) =>
            {
                Report(current, total > 0 ? (double)bytes / total : 0);
                _ui.Detail(string.Format(Ui.Loc.Get("detail.copy"), files, count, Ui.Format.Size(bytes), Ui.Format.Size(total)));
            }, CancellationToken.None);
            End(current);

            current = "service";
            Begin(current);
            _ui.Detail(Ui.Loc.Get("detail.service"));
            serviceCreated = ServiceOps.CreateOrUpdate(InstalledProduct.ServiceExe, _log);
            End(current);

            current = "integrate";
            Begin(current);
            _ui.Detail(Ui.Loc.Get("detail.integrate"));
            integrated = true;
            Integrate(options, version, payload.UncompressedSize, cfaWasAllowed, result);
            End(current);

            current = "start";
            Begin(current);
            _ui.Detail(Ui.Loc.Get("detail.start"));
            ServiceOps.StartAndVerify(_log, token);
            result.ServiceRunning = true;
            End(current);

            current = "finish";
            Begin(current);
            _ui.Detail(Ui.Loc.Get("detail.finish"));
            if (backedUp)
            {
                result.PendingReboot += WindowsIntegration.DeleteDirectory(BackupDir, _log);
            }

            End(current);
            _ui.Progress(1);
            result.Success = true;
            _log.Info("Installation terminée.");
        }
        catch (MaintenanceRefusedException)
        {
            _ui.Step(current, StepState.Failed);
            result.Refused = true;
            result.FailedStep = current;
            _log.Warn("Arrêt de la protection refusé : rien n'a été modifié.");
        }
        catch (Exception ex)
        {
            _ui.Step(current, StepState.Failed);
            result.FailedStep = current;
            result.Error = Describe(ex);
            _log.Error($"Échec à l'étape « {current} »", ex);
            if (stopped || backedUp || copyStarted || serviceCreated)
            {
                result.RolledBack = true;
                result.RollbackOk = Rollback(hadInstall, wasRunning, backedUp, copyStarted, serviceCreated, integrated, previousEntry);
            }
        }

        return result;
    }

    private void Integrate(InstallOptions options, string version, long size, bool cfaWasAllowed, SetupResult result)
    {
        string ui = InstalledProduct.UiExe;
        string description = Ui.Loc.Get("shortcut.description");
        WindowsIntegration.SetShortcut(InstalledProduct.StartMenuShortcut, options.StartMenu, ui, description);
        WindowsIntegration.SetShortcut(InstalledProduct.DesktopShortcut, options.Desktop, ui, description);
        try
        {
            // Logo : le raccourci épinglé à la barre des tâches est une copie, que les deux lignes ci-dessus ne changent pas.
            var pinned = WindowsIntegration.RefreshPinned(WindowsIntegration.PinnedFolder, ui);
            WindowsIntegration.AnnounceLogo(pinned.Concat(new[] { InstalledProduct.StartMenuShortcut, InstalledProduct.DesktopShortcut, ui }));
            _log.Info($"Logo : {pinned.Count} raccourci(s) épinglé(s) à jour, Windows prévenu.");
        }
        catch (Exception ex)
        {
            _log.Warn($"Logo des raccourcis non rafraîchi : {ex.Message}"); // affaire d'apparence : jamais un échec d'installation
        }

        WindowsIntegration.SetTrayAtLogon(options.TrayAtLogon, ui);
        WindowsIntegration.WriteUninstallEntry(InstalledProduct.InstallDir, version, size);
        WindowsIntegration.SetDefaultLanguage(Ui.Loc.Language);
        _log.Info($"Raccourcis : menu Démarrer {options.StartMenu}, Bureau {options.Desktop} ; icône à l'ouverture de session {options.TrayAtLogon} ; langue {Ui.Loc.Language}.");

        if (options.AllowCfa is bool allow && allow != cfaWasAllowed)
        {
            try
            {
                SystemInfo.SetCfaAllowed(InstalledProduct.ServiceExe, allow);
                _log.Info(allow ? "Rempart autorisé dans l'Accès contrôlé aux dossiers (choix de l'utilisateur)."
                                : "Autorisation de l'Accès contrôlé aux dossiers retirée (choix de l'utilisateur).");
            }
            catch (Exception ex)
            {
                result.Warnings.Add(Ui.Loc.Get("warn.cfa"));
                _log.Warn($"Accès contrôlé aux dossiers non modifié : {ex.Message}");
            }
        }
    }

    /// <summary>Remet la version précédente en place (ou retire l'installation partielle) et la redémarre.</summary>
    private bool Rollback(bool hadInstall, bool wasRunning, bool backedUp, bool copyStarted, bool serviceCreated, bool integrated,
        string? previousEntry)
    {
        _ui.Detail(Ui.Loc.Get("detail.rollback"));
        _log.Info("Retour à l'état précédent…");
        bool ok = true;
        string installDir = InstalledProduct.InstallDir;
        try
        {
            using var service = new ServiceController(InstalledProduct.ServiceName);
            service.Refresh();
            if (service.Status != ServiceControllerStatus.Stopped && service.CanStop)
            {
                service.Stop();
                ServiceOps.WaitFor(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
            }
        }
        catch
        {
            // service absent ou injoignable
        }

        try
        {
            ServiceOps.CloseProgramsUnder(installDir, _log);
            if (copyStarted && (backedUp || !hadInstall))
            {
                WindowsIntegration.DeleteDirectory(installDir, _log);
            }

            if (backedUp)
            {
                MoveDirectory(BackupDir, installDir);
            }
        }
        catch (Exception ex)
        {
            ok = false;
            _log.Error("Fichiers de la version précédente non remis en place", ex);
        }

        try
        {
            if (serviceCreated || !hadInstall)
            {
                ServiceOps.Delete(_log);
            }

            if (integrated && !hadInstall)
            {
                WindowsIntegration.CleanSystem(_log, cfaWasAllowed: false);
            }
            else if (integrated)
            {
                if (previousEntry is null)
                {
                    WindowsIntegration.RemoveUninstallEntry();
                }
                else
                {
                    WindowsIntegration.WriteUninstallEntry(installDir, previousEntry, WindowsIntegration.DirectorySize(installDir));
                }
            }
        }
        catch (Exception ex)
        {
            ok = false;
            _log.Error("Configuration précédente non rétablie", ex);
        }

        if (hadInstall && wasRunning)
        {
            try
            {
                using var service = new ServiceController(InstalledProduct.ServiceName);
                service.Start();
                service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
                _log.Info("Version précédente redémarrée.");
            }
            catch (Exception ex)
            {
                ok = false;
                _log.Error("Version précédente non redémarrée", ex);
            }
        }

        return ok;
    }

    /// <summary>Une mise à jour interrompue (coupure de courant) a pu laisser l'ancien dossier de côté : on le remet en place.</summary>
    private void RecoverInterruptedUpdate()
    {
        string installDir = InstalledProduct.InstallDir;
        if (!Directory.Exists(BackupDir))
        {
            return;
        }

        if (!File.Exists(InstalledProduct.ServiceExe))
        {
            _log.Warn("Mise à jour interrompue détectée : l'ancien dossier est remis en place.");
            if (Directory.Exists(installDir))
            {
                WindowsIntegration.DeleteDirectory(installDir, _log);
            }

            MoveDirectory(BackupDir, installDir);
        }
        else
        {
            _log.Info("Ancienne sauvegarde de dossier retirée.");
            WindowsIntegration.DeleteDirectory(BackupDir, _log);
        }
    }

    /// <summary>Déplace un dossier (opération immédiate sur le même disque), en réessayant si un fichier est encore ouvert.</summary>
    private void MoveDirectory(string from, string to)
    {
        if (Directory.Exists(to))
        {
            WindowsIntegration.DeleteDirectory(to, _log);
        }

        for (int attempt = 1; ; attempt++)
        {
            try
            {
                Directory.Move(from, to);
                return;
            }
            catch (IOException) when (attempt < 8)
            {
                _log.Warn($"Dossier encore utilisé ({from}), nouvel essai…");
                ServiceOps.CloseProgramsUnder(from, _log);
                Thread.Sleep(750);
            }
            catch (IOException ex)
            {
                throw new IOException(string.Format(Ui.Loc.Get("err.inuse"), from), ex);
            }
        }
    }

    // ================================================================ Désinstallation
    public SetupResult Uninstall(bool purgeData, bool cfaWasAllowed, CancellationToken token)
    {
        var result = new SetupResult();
        string current = "u.stop";
        _log.Info($"Désinstallation de Rempart (données {(purgeData ? "supprimées" : "conservées")}).");
        try
        {
            Begin(current);
            _ui.Detail(Ui.Loc.Get("detail.stop"));
            ServiceOps.StopInstalled(_log, _ui.WaitingForUser, token);
            ServiceOps.CloseProgramsUnder(InstalledProduct.InstallDir, _log);
            End(current, 0.25);

            current = "u.service";
            Begin(current);
            ServiceOps.Delete(_log);
            End(current, 0.35);

            current = "u.clean";
            Begin(current);
            _ui.Detail(Ui.Loc.Get("detail.clean"));
            WindowsIntegration.CleanSystem(_log, cfaWasAllowed);
            End(current, 0.5);

            current = "u.files";
            Begin(current);
            _ui.Detail(Ui.Loc.Get("detail.files"));
            result.PendingReboot += WindowsIntegration.DeleteDirectory(InstalledProduct.InstallDir, _log);
            if (Directory.Exists(BackupDir))
            {
                result.PendingReboot += WindowsIntegration.DeleteDirectory(BackupDir, _log);
            }

            End(current, 0.8);

            current = "u.data";
            if (purgeData)
            {
                Begin(current);
                _ui.Detail(Ui.Loc.Get("detail.data"));
                result.PendingReboot += WindowsIntegration.DeleteDirectory(InstalledProduct.DataDir, _log);
                End(current, 1);
            }
            else
            {
                Skip(current);
            }

            _ui.Progress(1);
            result.Success = true;
            _log.Info($"Désinstallation terminée ({result.PendingReboot} élément(s) effacé(s) au prochain redémarrage).");
        }
        catch (MaintenanceRefusedException)
        {
            _ui.Step(current, StepState.Failed);
            result.Refused = true;
            result.FailedStep = current;
            _log.Warn("Arrêt de la protection refusé : Rempart reste installé.");
        }
        catch (Exception ex)
        {
            _ui.Step(current, StepState.Failed);
            result.FailedStep = current;
            result.Error = Describe(ex);
            _log.Error($"Échec à l'étape « {current} »", ex);
        }

        return result;
    }

    // ================================================================ Outils
    private void Begin(string step)
    {
        _ui.Step(step, StepState.Running);
        if (InstallWeights.TryGetValue(step, out var w))
        {
            _ui.Progress(w.Start);
        }
    }

    private void End(string step, double? overall = null)
    {
        _ui.Step(step, StepState.Done);
        if (overall is double value)
        {
            _ui.Progress(value);
        }
        else if (InstallWeights.TryGetValue(step, out var w))
        {
            _ui.Progress(w.Start + w.Weight);
        }
    }

    private void Skip(string step)
    {
        _ui.Step(step, StepState.Skipped);
        if (InstallWeights.TryGetValue(step, out var w))
        {
            _ui.Progress(w.Start + w.Weight);
        }
    }

    private void Report(string step, double fraction)
    {
        if (InstallWeights.TryGetValue(step, out var w))
        {
            _ui.Progress(w.Start + w.Weight * Math.Max(0, Math.Min(1, fraction)));
        }
    }

    private static string Describe(Exception ex) => ex switch
    {
        UnauthorizedAccessException => Ui.Loc.Get("err.access") + " " + ex.Message,
        Win32Exception w => $"{w.Message} (code {w.NativeErrorCode})",
        System.ServiceProcess.TimeoutException => Ui.Loc.Get("err.start.timeout"),
        _ => ex.Message
    };

    private static T? SafeRead<T>(Func<T?> read) where T : class
    {
        try
        {
            return read();
        }
        catch
        {
            return null;
        }
    }
}
