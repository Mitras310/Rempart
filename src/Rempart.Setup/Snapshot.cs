using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Rempart.Setup.Engine;
using Rempart.Setup.Ui;

namespace Rempart.Setup;

/// <summary>
/// Captures de chaque page (« Rempart.Setup.exe --snapshot &lt;dossier&gt; ») avec des données de démonstration.
/// Rien n'est installé ni lu sur le système : l'état du PC est simulé.
/// </summary>
internal static class Snapshot
{
    private static string _dir = "";
    private static Payload? _payload;

    public static int Run(string dir)
    {
        _dir = Path.GetFullPath(dir);
        Directory.CreateDirectory(_dir);
        string work = Path.Combine(Path.GetTempPath(), "Rempart-Setup-snapshot-" + Guid.NewGuid().ToString("N").Substring(0, 8));
        Directory.CreateDirectory(work);
        try
        {
            _payload = DemoPayload(work);
            var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            app.Resources.MergedDictionaries.Add(new ResourceDictionary
            {
                Source = new Uri("pack://application:,,,/Rempart.Setup;component/Ui/Theme.xaml", UriKind.Absolute)
            });
            // Interrupteurs dessinés directement dans leur état final (pas d'animation en cours sur la capture).
            app.Resources["ToggleSwitch"] = app.Resources["ToggleSwitchStatic"];
            MainWindow.Animations = false;

            var log = new SetupLog(Path.Combine(work, "setup.log"));
            log.Info("Capture de démonstration.");

            Loc.SetLanguage("fr");
            Shoot("01-accueil", Vm(null, cfa: true));
            Shoot("02-licence", Vm(null, cfa: true), vm => vm.Page = SetupViewModel.PageLicense);
            Shoot("03-options", Vm(null, cfa: true), vm => vm.Page = SetupViewModel.PageOptions);
            Shoot("04-progression", Vm(null, cfa: true), vm =>
            {
                vm.Mode = SetupMode.Install;
                StartRun(vm);
                Steps(vm, "copy");
                vm.Overall = 46;
                vm.Detail = "Copie des fichiers… 212 sur 498 (36,4 Mo sur 79,2 Mo)";
            });
            Shoot("05-mise-a-jour", Vm("0.1.0", cfa: true));
            Shoot("06-attente-accord", Vm("0.1.0", cfa: true), vm =>
            {
                vm.Mode = SetupMode.Update;
                StartRun(vm);
                Steps(vm, "stop");
                vm.Overall = 9;
                vm.WaitingForUser = true;
                vm.Detail = "Arrêt de la protection : en attente de votre accord dans la fenêtre de Rempart…";
            });
            Shoot("07-termine", Vm(null, cfa: true), vm =>
            {
                vm.Mode = SetupMode.Install;
                vm.ApplyResult(new SetupResult { Success = true, ServiceRunning = true });
            });
            Shoot("08-meme-version", Vm("0.2.0-preview", cfa: false));
            Shoot("09-version-plus-recente", Vm("0.3.0", cfa: false));
            Shoot("10-erreur", Vm("0.1.0", cfa: false), vm =>
            {
                vm.Mode = SetupMode.Update;
                vm.ApplyResult(new SetupResult
                {
                    Error = "Le service Rempart n'a pas démarré dans le temps imparti.",
                    FailedStep = "start",
                    RolledBack = true,
                    RollbackOk = true
                });
            });
            Shoot("11-refus", Vm("0.1.0", cfa: false), vm =>
            {
                vm.Mode = SetupMode.Update;
                vm.ApplyResult(new SetupResult { Refused = true, FailedStep = "stop" });
            });
            Shoot("12-desinstaller", Vm("0.2.0-preview", cfa: false, uninstall: true));
            Shoot("13-desinstaller-tout", Vm("0.2.0-preview", cfa: false, uninstall: true), vm => vm.KeepData = false);
            Shoot("14-desinstalle", Vm("0.2.0-preview", cfa: false, uninstall: true), vm =>
                vm.ApplyResult(new SetupResult { Success = true }));
            Shoot("15-rien-a-desinstaller", Vm(null, cfa: false, uninstall: true, lite: true));

            Loc.SetLanguage("en");
            Shoot("16-en-welcome", Vm(null, cfa: true));
            Shoot("17-en-options", Vm("0.1.0", cfa: true), vm =>
            {
                vm.Mode = SetupMode.Update;
                vm.Page = SetupViewModel.PageOptions;
            });
            Shoot("18-en-done", Vm("0.1.0", cfa: true), vm =>
            {
                vm.Mode = SetupMode.Update;
                vm.ApplyResult(new SetupResult { Success = true, ServiceRunning = true });
            });

            app.Shutdown();
            Console.Out.WriteLine($"Captures : {_dir}");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex);
            File.WriteAllText(Path.Combine(_dir, "erreur.txt"), ex.ToString());
            return 1;
        }
        finally
        {
            try
            {
                Directory.Delete(work, true);
            }
            catch
            {
                // dossier temporaire
            }
        }
    }

    private static SetupViewModel Vm(string? installedVersion, bool cfa, bool uninstall = false, bool lite = false)
    {
        var log = new SetupLog(Path.Combine(Path.GetTempPath(), "Rempart-Setup-snapshot.log"));
        var system = SystemInfo.Fake(cfa, "Windows Defender");
        var vm = new SetupViewModel(lite ? null : _payload, SemVer.TryParse("0.2.0-preview")!, InstalledProduct.Fake(installedVersion), system, log, uninstall)
        {
            PublishLog = false,
            PayloadSizeOverride = 241L * 1024 * 1024
        };
        return vm;
    }

    private static void StartRun(SetupViewModel vm)
    {
        vm.Busy = true;
        vm.Page = SetupViewModel.PageProgress;
    }

    /// <summary>Étapes terminées jusqu'à <paramref name="current"/>, qui est en cours.</summary>
    private static void Steps(SetupViewModel vm, string current)
    {
        bool before = true;
        foreach (var step in vm.Steps)
        {
            if (step.Id == current)
            {
                step.State = StepState.Running;
                before = false;
            }
            else
            {
                step.State = before ? StepState.Done : StepState.Pending;
            }
        }
    }

    private static void Shoot(string name, SetupViewModel vm, Action<SetupViewModel>? setup = null)
    {
        setup?.Invoke(vm);
        var window = new MainWindow(vm)
        {
            WindowStartupLocation = WindowStartupLocation.Manual,
            Left = -30000,
            Top = -30000,
            ShowActivated = false,
            ShowInTaskbar = false
        };
        window.Show();
        Pump();
        Render(window, Path.Combine(_dir, name + ".png"));
        vm.Busy = false;
        window.Close();
        Pump();
    }

    private static void Pump()
    {
        for (int i = 0; i < 4; i++)
        {
            Dispatcher.CurrentDispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
        }
    }

    private static void Render(Window window, string path)
    {
        if (window.Content is not FrameworkElement root)
        {
            return;
        }

        root.UpdateLayout();
        var dpi = VisualTreeHelper.GetDpi(window);
        int width = (int)Math.Ceiling(root.ActualWidth * dpi.DpiScaleX);
        int height = (int)Math.Ceiling(root.ActualHeight * dpi.DpiScaleY);
        var bitmap = new RenderTargetBitmap(width, height, dpi.PixelsPerInchX, dpi.PixelsPerInchY, PixelFormats.Pbgra32);
        var visual = new DrawingVisual();
        using (var dc = visual.RenderOpen())
        {
            var bounds = new Rect(0, 0, root.ActualWidth, root.ActualHeight);
            dc.DrawRectangle(new SolidColorBrush(Color.FromRgb(0x09, 0x0C, 0x12)), null, bounds);
            dc.DrawRectangle(new VisualBrush(root) { Viewbox = bounds, ViewboxUnits = BrushMappingMode.Absolute, Stretch = Stretch.None }, null, bounds);
        }

        bitmap.Render(visual);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var stream = File.Create(path);
        encoder.Save(stream);
    }

    /// <summary>Un petit paquet factice : les pages d'installation ont besoin d'un paquet présent.</summary>
    private static Payload DemoPayload(string work)
    {
        string zipPath = Path.Combine(work, "demo.zip");
        using (var zip = new ZipArchive(File.Create(zipPath), ZipArchiveMode.Create))
        {
            using var writer = new StreamWriter(zip.CreateEntry("Rempart-0.2.0-preview-win-x64/Rempart.Service.exe").Open());
            writer.Write("demo");
        }

        using var sha = SHA256.Create();
        using var stream = File.OpenRead(zipPath);
        return Payload.FromFile(zipPath, string.Concat(sha.ComputeHash(stream).Select(b => b.ToString("x2"))));
    }
}
