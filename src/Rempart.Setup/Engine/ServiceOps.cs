using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Threading;

namespace Rempart.Setup.Engine;

/// <summary>L'utilisateur a refusé d'arrêter la protection dans la fenêtre de Rempart : rien n'a été modifié.</summary>
internal sealed class MaintenanceRefusedException : Exception
{
    public MaintenanceRefusedException() : base("Maintenance refusée par l'utilisateur.")
    {
    }
}

/// <summary>Le service de Rempart, créé et piloté par les appels Windows (sans sc.exe).</summary>
internal static class ServiceOps
{
    public const string DisplayName = "Rempart - Protection en temps réel";
    public const string Description =
        "Antivirus local et souverain : protection en temps réel des fichiers, processus, scripts, réseau et anti-rançongiciel. Aucune télémétrie.";

    public static ServiceControllerStatus? Status()
    {
        try
        {
            using var service = new ServiceController(InstalledProduct.ServiceName);
            return service.Status;
        }
        catch (InvalidOperationException)
        {
            return null;   // service absent
        }
    }

    public static bool Exists() => Status() is not null;

    /// <summary>
    /// Arrête la version installée. Rempart se protège (forteresse) : il refuse l'ordre d'arrêt et ne s'arrête qu'avec l'accord
    /// de l'utilisateur, donné dans SA fenêtre (« Rempart.exe --maintenance », seul programme que son canal accepte).
    /// </summary>
    public static void StopInstalled(SetupLog log, Action<bool> waitingForUser, CancellationToken token)
    {
        using var service = TryOpen();
        if (service is null || service.Status == ServiceControllerStatus.Stopped)
        {
            log.Info("Service absent ou déjà arrêté.");
            return;
        }

        service.Refresh();
        if (service.CanStop)
        {
            log.Info("Arrêt du service (ordre d'arrêt accepté).");
            service.Stop();
        }
        else
        {
            string ui = InstalledProduct.UiExe;
            if (!System.IO.File.Exists(ui))
            {
                throw new InvalidOperationException(Ui.Loc.Get("err.locked.noui"));
            }

            log.Info("Rempart se protège : demande de maintenance dans sa fenêtre.");
            waitingForUser(true);
            int code;
            try
            {
                // On attend la réponse de l'utilisateur, sans limite : sa fenêtre ne doit jamais être fermée à sa place.
                using var process = Process.Start(new ProcessStartInfo(ui, "--maintenance") { UseShellExecute = false })!;
                process.WaitForExit();
                code = process.ExitCode;
            }
            finally
            {
                waitingForUser(false);
            }

            log.Info($"Fenêtre de maintenance fermée (code {code}).");
            if (code == 1)
            {
                throw new MaintenanceRefusedException();
            }
        }

        if (!WaitFor(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(60)))
        {
            throw new InvalidOperationException(Ui.Loc.Get("err.stop.timeout"));
        }

        log.Info("Service arrêté.");
        Thread.Sleep(800);   // le temps que le programme libère ses fichiers
    }

    public static bool WaitFor(ServiceControllerStatus status, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            var current = Status();
            if (current == status || (status == ServiceControllerStatus.Stopped && current is null))
            {
                return true;
            }

            Thread.Sleep(300);
        }

        return false;
    }

    /// <summary>Crée le service, ou met à jour celui qui existe (même nom, même programme, démarrage automatique).</summary>
    /// <returns>true si le service vient d'être créé.</returns>
    public static bool CreateOrUpdate(string serviceExe, SetupLog log)
    {
        IntPtr manager = Native.OpenSCManager(null, null, Native.ScManagerAllAccess);
        if (manager == IntPtr.Zero)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenSCManager");
        }

        try
        {
            string binary = $"\"{serviceExe}\"";
            bool created = false;
            IntPtr service = Native.OpenService(manager, InstalledProduct.ServiceName, Native.ServiceAllAccess);
            if (service == IntPtr.Zero)
            {
                int error = Marshal.GetLastWin32Error();
                if (error != Native.ErrorServiceDoesNotExist)
                {
                    throw new Win32Exception(error, Ui.Loc.Get("err.service.open"));
                }

                service = Native.CreateService(manager, InstalledProduct.ServiceName, DisplayName, Native.ServiceAllAccess,
                    Native.ServiceWin32OwnProcess, Native.ServiceAutoStart, Native.ServiceErrorNormal, binary,
                    null, IntPtr.Zero, null, null, null);
                if (service == IntPtr.Zero)
                {
                    int createError = Marshal.GetLastWin32Error();
                    throw new Win32Exception(createError, createError == Native.ErrorServiceMarkedForDelete
                        ? Ui.Loc.Get("err.service.marked") : "CreateService");
                }

                created = true;
                log.Info("Service créé.");
            }
            else if (!Native.ChangeServiceConfig(service, Native.ServiceWin32OwnProcess, Native.ServiceAutoStart, Native.ServiceErrorNormal,
                         binary, null, IntPtr.Zero, null, "LocalSystem", null, DisplayName))
            {
                int error = Marshal.GetLastWin32Error();
                Native.CloseServiceHandle(service);
                throw new Win32Exception(error, "ChangeServiceConfig");
            }
            else
            {
                log.Info("Service existant mis à jour.");
            }

            try
            {
                ConfigureRecovery(service, log);
            }
            finally
            {
                Native.CloseServiceHandle(service);
            }

            return created;
        }
        finally
        {
            Native.CloseServiceHandle(manager);
        }
    }

    /// <summary>Description, et redémarrage automatique en cas d'arrêt anormal (5 s, 10 s, puis 30 s).</summary>
    private static void ConfigureRecovery(IntPtr service, SetupLog log)
    {
        var description = new Native.ServiceDescription { Description = Description };
        if (!Native.ChangeServiceConfig2(service, Native.ServiceConfigDescription, ref description))
        {
            log.Warn($"Description du service non écrite ({Marshal.GetLastWin32Error()}).");
        }

        var actions = new[]
        {
            new Native.ScAction { Type = 1, Delay = 5000 },
            new Native.ScAction { Type = 1, Delay = 10000 },
            new Native.ScAction { Type = 1, Delay = 30000 }
        };
        int size = Marshal.SizeOf<Native.ScAction>();
        IntPtr buffer = Marshal.AllocHGlobal(size * actions.Length);
        try
        {
            for (int i = 0; i < actions.Length; i++)
            {
                Marshal.StructureToPtr(actions[i], buffer + i * size, false);
            }

            var failure = new Native.ServiceFailureActions { ResetPeriod = 86400, ActionCount = actions.Length, Actions = buffer };
            if (!Native.ChangeServiceConfig2(service, Native.ServiceConfigFailureActions, ref failure))
            {
                log.Warn($"Redémarrage automatique non configuré ({Marshal.GetLastWin32Error()}).");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        var flag = new Native.ServiceFailureActionsFlag { FailureActionsOnNonCrashFailures = 1 };
        if (!Native.ChangeServiceConfig2(service, Native.ServiceConfigFailureActionsFlag, ref flag))
        {
            log.Warn($"Redémarrage sur erreur non configuré ({Marshal.GetLastWin32Error()}).");
        }
    }

    public static void Delete(SetupLog log)
    {
        IntPtr manager = Native.OpenSCManager(null, null, Native.ScManagerAllAccess);
        if (manager == IntPtr.Zero)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenSCManager");
        }

        try
        {
            IntPtr service = Native.OpenService(manager, InstalledProduct.ServiceName, Native.ServiceAllAccess);
            if (service == IntPtr.Zero)
            {
                int error = Marshal.GetLastWin32Error();
                if (error == Native.ErrorServiceDoesNotExist)
                {
                    return;
                }

                throw new Win32Exception(error, Ui.Loc.Get("err.service.open"));
            }

            try
            {
                if (!Native.DeleteService(service))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error != Native.ErrorServiceMarkedForDelete)
                    {
                        throw new Win32Exception(error, "DeleteService");
                    }
                }

                log.Info("Service supprimé.");
            }
            finally
            {
                Native.CloseServiceHandle(service);
            }
        }
        finally
        {
            Native.CloseServiceHandle(manager);
        }
    }

    /// <summary>Démarre le service et vérifie qu'il tient (un service qui s'arrête aussitôt est un échec).</summary>
    public static void StartAndVerify(SetupLog log, CancellationToken token)
    {
        using var service = new ServiceController(InstalledProduct.ServiceName);
        if (service.Status != ServiceControllerStatus.Running)
        {
            service.Start();
        }

        service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(45));
        for (int i = 0; i < 10; i++)
        {
            token.ThrowIfCancellationRequested();
            Thread.Sleep(300);
            service.Refresh();
            if (service.Status != ServiceControllerStatus.Running)
            {
                throw new InvalidOperationException(Ui.Loc.Get("err.start.died"));
            }
        }

        log.Info("Service démarré.");
    }

    /// <summary>Ferme les programmes lancés depuis le dossier de Rempart (interface, agents), sauf l'installateur lui-même.</summary>
    public static void CloseProgramsUnder(string directory, SetupLog log)
    {
        string root = System.IO.Path.GetFullPath(directory).TrimEnd('\\') + "\\";
        int self = Process.GetCurrentProcess().Id;
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                if (process.Id == self || process.Id <= 4)
                {
                    continue;
                }

                string? path = ImagePath(process.Id);
                if (path is null || !path.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                // Lancé depuis Paramètres > Applications, le programme de désinstallation non élevé attend sa copie
                // élevée : il ne faut pas le fermer (Windows croirait la désinstallation interrompue).
                if (string.Equals(System.IO.Path.GetFileName(path), WindowsIntegration.UninstallerName, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                try
                {
                    process.Kill();
                    process.WaitForExit(5000);
                    log.Info($"Programme fermé : {System.IO.Path.GetFileName(path)} (PID {process.Id}).");
                }
                catch (Exception ex)
                {
                    log.Warn($"Impossible de fermer {System.IO.Path.GetFileName(path)} : {ex.Message}");
                }
            }
        }
    }

    public static string? ImagePath(int pid)
    {
        IntPtr handle = Native.OpenProcess(Native.ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            var buffer = new StringBuilder(1024);
            int size = buffer.Capacity;
            return Native.QueryFullProcessImageName(handle, 0, buffer, ref size) ? buffer.ToString(0, size) : null;
        }
        finally
        {
            Native.CloseHandle(handle);
        }
    }

    private static ServiceController? TryOpen()
    {
        var service = new ServiceController(InstalledProduct.ServiceName);
        try
        {
            _ = service.Status;
            return service;
        }
        catch (InvalidOperationException)
        {
            service.Dispose();
            return null;
        }
    }

    internal static bool AnyProcessUnder(string directory)
    {
        string root = System.IO.Path.GetFullPath(directory).TrimEnd('\\') + "\\";
        int self = Process.GetCurrentProcess().Id;
        return Process.GetProcesses().Any(p =>
        {
            using (p)
            {
                string? path = p.Id == self ? null : ImagePath(p.Id);
                return path is not null && path.StartsWith(root, StringComparison.OrdinalIgnoreCase);
            }
        });
    }
}
