using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows;
using System.Windows.Threading;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;
using Rempart.UI.Services;
using Rempart.UI.ViewModels;

namespace Rempart.UI;

public partial class App : Application
{
    private const string MutexName = @"Local\Rempart.UI.Instance";
    private const string ShowEventName = @"Local\Rempart.UI.Show";

    private Mutex? _mutex;
    private EventWaitHandle? _showEvent;
    private TrayIcon? _tray;
    private MainViewModel? _vm;
    private string? _snapshots;

    /// <summary>Avant toute autre instruction : plus aucun programme du même utilisateur ne peut glisser son code dans cette fenêtre.</summary>
    [System.Runtime.CompilerServices.ModuleInitializer]
    internal static void Guard()
    {
        BrokenInstall.StopIfEngineMissing(); // avant de nommer le moteur : sans lui, l'instruction suivante arrêterait tout, sans message
        ProtectWindow();
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void ProtectWindow() => Rempart.Core.Native.InterfaceGuard.Apply();

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += OnUnhandledException;

        Loc.Hook();
        int snapshotIndex = Array.FindIndex(e.Args, a => a.Equals("--snapshot", StringComparison.OrdinalIgnoreCase));
        if (snapshotIndex >= 0)
        {
            Loc.Initialize(Environment.GetEnvironmentVariable("REMPART_SNAPSHOT_LANG") ?? "fr");
            string dir = snapshotIndex + 1 < e.Args.Length ? e.Args[snapshotIndex + 1] : Path.Combine(Path.GetTempPath(), "rempart-snapshots");
            _snapshots = dir;
            SnapshotRenderer.Run(dir);
            Shutdown();
            return;
        }

        if (e.Args.Any(a => a.Equals("--maintenance", StringComparison.OrdinalIgnoreCase)))
        {
            // Arrêt autorisé de la protection (installation, désinstallation) : indépendant de l'interface déjà ouverte.
            Loc.Initialize();
            ThemeManager.ApplySaved();
            _ = Dispatcher.InvokeAsync(async () => Shutdown(await MaintenanceMode.RunAsync()));
            return;
        }

        int approve = Array.FindIndex(e.Args, a => a.Equals(ConsentMode.Option, StringComparison.OrdinalIgnoreCase));
        if (approve >= 0)
        {
            // Lancé en administrateur par l'interface déjà ouverte : Windows vient de recueillir l'accord de l'utilisateur.
            int asker = approve + 1 < e.Args.Length && int.TryParse(e.Args[approve + 1], out int pid) ? pid : 0;
            _ = Dispatcher.InvokeAsync(async () => Shutdown(await ConsentMode.RunAsync(asker)));
            return;
        }

        _mutex = new Mutex(true, MutexName, out bool firstInstance);
        if (!firstInstance)
        {
            // Une interface est déjà ouverte : on lui demande de s'afficher.
            try
            {
                using var existing = EventWaitHandle.OpenExisting(ShowEventName);
                existing.Set();
            }
            catch
            {
                // ignoré
            }

            Shutdown();
            return;
        }

        bool demo = e.Args.Any(a => a.Equals("--demo", StringComparison.OrdinalIgnoreCase));
        bool startHidden = e.Args.Any(a => a.Equals("--tray", StringComparison.OrdinalIgnoreCase));
        Loc.Initialize();
        ThemeManager.ApplySaved();

        _vm = new MainViewModel(demo);
        var window = new MainWindow { DataContext = _vm };
        MainWindow = window;
        _tray = new TrayIcon(window, _vm);

        _showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowEventName);
        var listener = new Thread(() =>
        {
            while (_showEvent.WaitOne())
            {
                Dispatcher.BeginInvoke(window.ShowAndActivate);
            }
        })
        {
            IsBackground = true,
            Name = "Rempart UI activation"
        };
        listener.Start();

        if (!startHidden)
        {
            window.Show();
        }

        _vm.Start();
        Rempart.Core.Util.MemoryTrim.Watch();
    }

    private void OnUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        bool first = ErrorLog.Write(e.Exception, ErrorLog.DefaultDirectory);

        if (_snapshots is not null)
        {
            // Captures : une page en erreur arrête tout, avec la raison à côté des images (rien ne reste ouvert en arrière-plan).
            File.WriteAllText(Path.Combine(_snapshots, "erreur.txt"), e.Exception.ToString());
            Environment.Exit(3);
        }

        if (first)
        {
            _vm?.ShowToast("Erreur inattendue", e.Exception.Message, Severity.High);
        }

        e.Handled = true;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _tray?.Dispose();
        _vm?.Client.Dispose();
        _showEvent?.Dispose();
        try
        {
            _mutex?.ReleaseMutex();
        }
        catch
        {
            // ignoré
        }

        base.OnExit(e);
    }
}
