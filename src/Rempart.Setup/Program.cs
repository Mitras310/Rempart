using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Principal;
using System.Threading;
using System.Windows;
using Rempart.Setup.Engine;
using Rempart.Setup.Ui;

namespace Rempart.Setup;

/// <summary>Options de la ligne de commande (voir « help.text »).</summary>
internal sealed class CommandLine
{
    public bool Quiet, Uninstall, Purge, Desktop, NoStartMenu, NoTray, AllowCfa, AllowDowngrade, Help, SelfTest;
    public string? Language, LogPath, SnapshotDir;

    public static CommandLine Parse(string[] args)
    {
        var options = new CommandLine();
        for (int i = 0; i < args.Length; i++)
        {
            string raw = args[i];
            string arg = raw.TrimStart('/', '-').ToLowerInvariant();
            string? Next() => i + 1 < args.Length ? args[++i] : null;
            if (arg.StartsWith("lang:", StringComparison.Ordinal) || arg.StartsWith("lang=", StringComparison.Ordinal))
            {
                options.Language = arg.Substring(5);
                continue;
            }

            switch (arg)
            {
                case "quiet" or "q" or "silent" or "s":
                    options.Quiet = true;
                    break;
                case "uninstall" or "u" or "x":
                    options.Uninstall = true;
                    break;
                case "purge":
                    options.Purge = true;
                    break;
                case "desktop":
                    options.Desktop = true;
                    break;
                case "nostartmenu":
                    options.NoStartMenu = true;
                    break;
                case "notray":
                    options.NoTray = true;
                    break;
                case "allowcfa":
                    options.AllowCfa = true;
                    break;
                case "allowdowngrade":
                    options.AllowDowngrade = true;
                    break;
                case "lang":
                    options.Language = Next();
                    break;
                case "log":
                    options.LogPath = Next();
                    break;
                case "?" or "h" or "help":
                    options.Help = true;
                    break;
                case "selftest":
                    options.SelfTest = true;
                    break;
                case "snapshot":
                    options.SnapshotDir = Next() ?? Path.Combine(Path.GetTempPath(), "Rempart-Setup-snapshots");
                    break;
            }
        }

        return options;
    }

    /// <summary>Les arguments à transmettre tels quels au programme relancé en administrateur.</summary>
    public static string Quote(string[] args) =>
        string.Join(" ", args.Select(a => a.Length > 0 && a.IndexOfAny(new[] { ' ', '\t', '"' }) < 0 ? a : "\"" + a.Replace("\"", "\\\"") + "\""));
}

internal static class Program
{
    public const int ExitOk = 0;
    public const int ExitCancelled = 1602;
    public const int ExitFailed = 1603;
    public const int ExitAlreadyRunning = 1618;
    public const int ExitNewerInstalled = 1638;

    [STAThread]
    public static int Main(string[] args)
    {
        var options = CommandLine.Parse(args);
        Loc.SetLanguage(options.Language ?? Loc.SystemLanguage());

        if (options.SelfTest)
        {
            return SelfTest.Run();
        }

        if (options.SnapshotDir is not null)
        {
            return Snapshot.Run(options.SnapshotDir);
        }

        if (options.Help)
        {
            MessageBox.Show(Loc.Get("help.text"), Loc.Get("help.title"), MessageBoxButton.OK, MessageBoxImage.Information);
            return ExitOk;
        }

        // Rempart s'installe dans Program Files et crée un service : il faut les droits d'administrateur.
        if (!IsAdministrator())
        {
            return RelaunchElevated(args);
        }

        using var mutex = new Mutex(false, @"Global\RempartSetup", out _);
        bool owned;
        try
        {
            owned = mutex.WaitOne(0);
        }
        catch (AbandonedMutexException)
        {
            owned = true;
        }

        if (!owned)
        {
            if (!options.Quiet)
            {
                MessageBox.Show(Loc.Get("err.single"), Loc.Get("app.title"), MessageBoxButton.OK, MessageBoxImage.Information);
            }

            return ExitAlreadyRunning;
        }

        try
        {
            var log = new SetupLog(options.LogPath);
            var setupVersion = CurrentVersion();
            log.Info($"Rempart.Setup {setupVersion} — {Environment.OSVersion} — arguments : {CommandLine.Quote(args)}");
            Payload? payload;
            try
            {
                payload = Payload.OpenEmbedded();
            }
            catch (Exception ex)
            {
                log.Error("Paquet illisible", ex);
                if (!options.Quiet)
                {
                    MessageBox.Show(Loc.Get("err.payload"), Loc.Get("app.title"), MessageBoxButton.OK, MessageBoxImage.Error);
                }

                return ExitFailed;
            }

            var installed = InstalledProduct.Detect();
            var system = SystemInfo.Detect();
            log.Info($"Installé : {(installed.IsInstalled ? installed.VersionText : "non")} ; service : {(installed.ServicePresent ? installed.ServiceRunning ? "démarré" : "arrêté" : "absent")}" +
                     $" ; forteresse : {installed.ServiceLocked} ; paquet : {(payload is null ? "aucun" : $"{payload.FileCount} fichiers")}" +
                     $" ; Windows {system.Build} ; Accès contrôlé aux dossiers : {system.CfaEnabled?.ToString() ?? "?"}");

            return options.Quiet
                ? RunQuiet(options, payload, setupVersion, installed, system, log)
                : RunWindow(options, payload, setupVersion, installed, system, log);
        }
        finally
        {
            mutex.ReleaseMutex();
        }
    }

    public static SemVer CurrentVersion()
    {
        var assembly = Assembly.GetExecutingAssembly();
        string? text = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        return SemVer.TryParse(text) ?? SemVer.TryParse(assembly.GetName().Version?.ToString()) ?? SemVer.TryParse("0.0.0")!;
    }

    private static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    /// <summary>Relance l'installateur en administrateur (fenêtre UAC) et renvoie son code de sortie.</summary>
    private static int RelaunchElevated(string[] args)
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = Assembly.GetExecutingAssembly().Location,
                Arguments = CommandLine.Quote(args),
                UseShellExecute = true,
                Verb = "runas"
            });
            if (process is null)
            {
                return ExitFailed;
            }

            process.WaitForExit();
            return process.ExitCode;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return ExitCancelled; // UAC refusé
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, Loc.Get("app.title"), MessageBoxButton.OK, MessageBoxImage.Error);
            return ExitFailed;
        }
    }

    private static Application CreateApplication()
    {
        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        app.Resources.MergedDictionaries.Add(new ResourceDictionary
        {
            Source = new Uri("pack://application:,,,/Rempart.Setup;component/Ui/Theme.xaml", UriKind.Absolute)
        });
        return app;
    }

    private static int RunWindow(CommandLine options, Payload? payload, SemVer setupVersion, InstalledProduct installed, SystemInfo system, SetupLog log)
    {
        var app = CreateApplication();
        var vm = new SetupViewModel(payload, setupVersion, installed, system, log, options.Uninstall);
        if (options.Uninstall && options.Purge)
        {
            vm.KeepData = false;
        }

        var window = new MainWindow(vm);
        window.Closed += (_, _) => app.Shutdown();
        app.Run(window);
        log.Info("Fenêtre fermée.");
        return vm.ExitCode;
    }

    /// <summary>Installation, mise à jour ou désinstallation sans fenêtre (déploiement par script).</summary>
    private static int RunQuiet(CommandLine options, Payload? payload, SemVer setupVersion, InstalledProduct installed, SystemInfo system, SetupLog log)
    {
        var engine = new SetupEngine(log, new LogReporter(log));
        SetupResult result;
        if (options.Uninstall || payload is null)
        {
            if (!installed.IsInstalled)
            {
                log.Info("Rien à désinstaller.");
                return ExitOk;
            }

            result = engine.Uninstall(options.Purge, system.CfaAllowsRempart, CancellationToken.None);
        }
        else
        {
            if (installed.Compare(setupVersion) == InstallState.Newer && !options.AllowDowngrade)
            {
                log.Warn($"Version plus récente installée ({installed.VersionText}) : rien n'est changé (/allowdowngrade pour forcer).");
                return ExitNewerInstalled;
            }

            if (!system.WindowsSupported)
            {
                log.Error("Windows non pris en charge (64 bits, build 14393 ou plus récent).");
                return ExitFailed;
            }

            var install = new InstallOptions
            {
                StartMenu = !options.NoStartMenu && (!installed.IsInstalled || installed.HasStartMenuShortcut),
                Desktop = options.Desktop || (installed.IsInstalled && installed.HasDesktopShortcut),
                TrayAtLogon = !options.NoTray && (!installed.IsInstalled || installed.HasTrayAtLogon),
                // Sans /allowcfa, le réglage de l'Accès contrôlé aux dossiers n'est jamais touché.
                AllowCfa = options.AllowCfa ? true : null
            };
            result = engine.Install(payload, installed, install, setupVersion.ToString(), system.CfaAllowsRempart, CancellationToken.None);
            if (result.Success && install.TrayAtLogon && File.Exists(InstalledProduct.UiExe))
            {
                DesktopLauncher.Launch(InstalledProduct.UiExe, "--tray", log);
            }
        }

        foreach (string warning in result.Warnings)
        {
            log.Warn(warning);
        }

        log.Info(result.Success ? "Terminé." : result.Refused ? "Refusé par l'utilisateur." : $"Échec : {result.Error}");
        log.Publish();
        return result.Success ? ExitOk : result.Refused ? ExitCancelled : ExitFailed;
    }

    private sealed class LogReporter : ISetupReporter
    {
        private readonly SetupLog _log;

        public LogReporter(SetupLog log) => _log = log;

        public void Step(string id, StepState state)
        {
            if (state != StepState.Pending)
            {
                _log.Info($"Étape {id} : {state}");
            }
        }

        public void Detail(string text)
        {
        }

        public void Progress(double fraction)
        {
        }

        public void WaitingForUser(bool waiting)
        {
            if (waiting)
            {
                _log.Info("En attente de l'accord de l'utilisateur dans la fenêtre de Rempart.");
            }
        }
    }
}
