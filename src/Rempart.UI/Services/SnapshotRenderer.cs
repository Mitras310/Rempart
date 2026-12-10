using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Rempart.UI.ViewModels;

namespace Rempart.UI.Services;

/// <summary>
/// Outil de développement (option --snapshot &lt;dossier&gt;) : rend chaque page en PNG avec les données de démonstration,
/// pour vérifier visuellement l'interface sans interaction.
/// </summary>
public static class SnapshotRenderer
{
    private static readonly string[] Pages = { "dashboard", "scan", "protection", "activity", "firewall", "sentinels", "immune", "threats", "quarantine", "cleaner", "rules", "settings" };

    /// <summary>Limite le rendu à certaines pages (variable REMPART_SNAPSHOT_ONLY=immune,cleaner…), pour itérer vite.</summary>
    private static bool Wanted(string page)
    {
        string? only = Environment.GetEnvironmentVariable("REMPART_SNAPSHOT_ONLY");
        return string.IsNullOrWhiteSpace(only) || only.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Any(p => page.StartsWith(p, StringComparison.OrdinalIgnoreCase));
    }

    public static void Run(string directory)
    {
        Directory.CreateDirectory(directory);
        MainWindow.DisableAnimations = true;
        Infrastructure.LayoutStore.Disabled = true;
        var vm = new MainViewModel(demoMode: true);
        vm.Start();
        vm.DismissToastCommand.Execute(null);
        var window = new MainWindow
        {
            DataContext = vm,
            Width = 1360,
            Height = 900,
            WindowStartupLocation = WindowStartupLocation.Manual,
            Left = -30000,
            Top = -30000,
            ShowInTaskbar = false,
            ShowActivated = false,
            ReallyClose = true
        };
        window.Show();

        foreach (string page in Pages.Where(Wanted))
        {
            vm.CurrentPageKey = page;
            Pump();
            Render(window, Path.Combine(directory, $"{page}.png"));
        }

        if (Wanted("immune"))
        {
            vm.CurrentPageKey = "immune";
            foreach (string tab in new[] { "history", "stats", "learn", "exceptions", "guide" })
            {
                vm.Immune.Tab = tab;
                Pump();
                Render(window, Path.Combine(directory, $"immune-{tab}.png"));
            }

            vm.Immune.Tab = "memory";
            if (vm.Immune.Souvenirs.FirstOrDefault(s => s.Id == "s2") is { } withVariants)
            {
                vm.Immune.Expand(withVariants);
            }

            Pump();
            Render(window, Path.Combine(directory, "immune-variants.png"));
            foreach (string sheet in new[] { "settings", "tech", "test" })
            {
                if (sheet == "test")
                {
                    _ = vm.Immune.TestPathAsync(@"C:\Users\Vous\Downloads\setup-v2.exe");
                }
                else
                {
                    vm.Immune.Sheet = sheet;
                }

                Pump();
                Render(window, Path.Combine(directory, $"immune-{sheet}.png"));
                vm.Immune.Sheet = "";
            }

            vm.Immune.Selected = vm.Immune.Souvenirs.FirstOrDefault();
        }

        foreach (string page in new[] { "threats", "quarantine" }.Where(Wanted))
        {
            vm.CurrentPageKey = page;
            if (page == "threats")
            {
                vm.Threats.Tab = "guide";
            }
            else
            {
                vm.Quarantine.Tab = "guide";
            }

            Pump();
            Render(window, Path.Combine(directory, $"{page}-guide.png"));
            vm.Threats.Tab = "journal";
            vm.Quarantine.Tab = "files";
        }

        if (Wanted("cleaner"))
        {
            vm.CurrentPageKey = "cleaner";
            Pump();
            _ = vm.Cleaner.InspectAsync(@"C:\Users\Vous\Downloads\aux.tmp");
            foreach (string tab in new[] { "junk", "force", "guide" })
            {
                vm.Cleaner.Tab = tab;
                Pump();
                Render(window, Path.Combine(directory, $"cleaner-{tab}.png"));
            }

            vm.Cleaner.Tab = "apps";
            foreach (string category in new[] { "windows", "runtime" })
            {
                vm.Cleaner.Category = category;
                Pump();
                Render(window, Path.Combine(directory, $"cleaner-{category}.png"));
            }

            vm.Cleaner.Category = "all";

            // Désinstallation groupée : la confirmation (avec Edge et ses conditions), puis le bilan des restes réunis.
            foreach (var app in vm.Cleaner.Apps.Where(a => a.Name is "Discord" or "VLC media player" or "Spotify" or "Microsoft Edge"))
            {
                app.IsChecked = true;
            }

            Pump();
            Render(window, Path.Combine(directory, "cleaner-selection.png"));
            vm.Cleaner.UninstallSelectedCommand.Execute(null);
            Pump();
            Render(window, Path.Combine(directory, "cleaner-plan.png"));
            vm.Cleaner.CloseSheetCommand.Execute(null);
            if (vm.Cleaner.Apps.FirstOrDefault(a => a.IsEdge) is { } edgeRow)
            {
                vm.Cleaner.UninstallCommand.Execute(edgeRow);
                Pump();
                Render(window, Path.Combine(directory, "cleaner-edge.png"));
                vm.Cleaner.CloseSheetCommand.Execute(null);
            }

            vm.Cleaner.UninstallSelectedCommand.Execute(null);
            Pump();
            vm.Cleaner.StartPlanCommand.Execute(null);
            Pump();
            Render(window, Path.Combine(directory, "cleaner-leftovers.png"));
            vm.Cleaner.Sheet = "";

            foreach (string sheet in new[] { "phantoms", "vault", "settings" })
            {
                if (sheet == "phantoms")
                {
                    vm.Cleaner.PhantomsCommand.Execute(null);
                }
                else
                {
                    vm.Cleaner.Sheet = sheet;
                }

                Pump();
                Render(window, Path.Combine(directory, $"cleaner-{sheet}.png"));
                vm.Cleaner.Sheet = "";
            }

            // Les vraies applications de ce PC (inventaire écrit par « Rempart.Service --cleaner-audit --json <fichier> ») : icônes et rapport de couverture.
            if (Environment.GetEnvironmentVariable("REMPART_SNAPSHOT_APPS") is { Length: > 0 } inventory && File.Exists(inventory))
            {
                var apps = System.Text.Json.JsonSerializer.Deserialize<List<Rempart.Core.Models.InstalledApp>>(File.ReadAllText(inventory),
                    new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? new List<Rempart.Core.Models.InstalledApp>();
                vm.Cleaner.LoadSnapshotApps(apps);
                foreach (string category in new[] { "all", "programs", "store", "windows", "runtime", "system" })
                {
                    vm.Cleaner.Category = category;
                    Pump();
                    Render(window, Path.Combine(directory, $"cleaner-host-{category}.png"));
                }

                vm.Cleaner.Category = "all";
                var lines = new List<string>();
                foreach (var group in vm.Cleaner.Apps.GroupBy(a => a.Kind).OrderBy(g => g.Key))
                {
                    int real = group.Count(a => a.HasIcon);
                    lines.Add($"== {group.Key} : {real}/{group.Count()} avec une icône");
                    foreach (var a in group.OrderBy(a => a.HasIcon).ThenBy(a => a.IsHidden).ThenBy(a => a.Name))
                    {
                        string source = a.IconSource;
                        lines.Add($"   {(a.HasIcon ? "icône " : "SANS  ")} {(a.IsHidden ? "[caché] " : "")}{a.Name} | {(source.Length > 0 ? source : "-")} | {a.SignatureText} {a.SignerText}");
                    }
                }

                int listed = vm.Cleaner.Apps.Count(a => !a.IsHidden);
                int withIcon = vm.Cleaner.Apps.Count(a => !a.IsHidden && a.HasIcon);
                int own = vm.Cleaner.Apps.Count(a => !a.IsHidden && a.HasOwnIcon);
                lines.Insert(0, $"Liste principale (hors composants que Windows cache) : {withIcon}/{listed} avec une icône, dont {own} propres ; " +
                                $"tout l'inventaire : {vm.Cleaner.Apps.Count(a => a.HasIcon)}/{vm.Cleaner.Apps.Count}");
                File.WriteAllLines(Path.Combine(directory, "cleaner-host-icons.txt"), lines);
            }

            Pump();
        }

        if (!Wanted("activity"))
        {
            window.Close();
            return;
        }

        vm.CurrentPageKey = "activity";
        vm.ActivityPage.Processes.Selected = vm.ActivityPage.Processes.Rows.First(r => r.Item is ProcRow { Title: null } p && p.FriendlyName.StartsWith("Visual"));
        Pump();
        Render(window, Path.Combine(directory, "activity-details.png"));
        vm.ActivityPage.Processes.Selected = null;
        foreach (string mode in new[] { "tree", "list", "groups" })
        {
            vm.ActivityPage.Processes.Mode = mode;
            Pump();
            Render(window, Path.Combine(directory, $"activity-{mode}.png"));
        }

        vm.ActivityPage.Processes.Query = "cpu>1 ou signe:non";
        Pump();
        Render(window, Path.Combine(directory, "activity-search.png"));
        vm.ActivityPage.Processes.Query = "";
        foreach (string tab in new[] { "performance", "network", "files", "ended", "services", "startup", "drivers", "journal" })
        {
            vm.ActivityPage.Tab = tab;
            Pump();
            Render(window, Path.Combine(directory, $"activity-{tab}.png"));
        }

        vm.ActivityPage.Tab = "performance";
        foreach (var tile in vm.ActivityPage.Performance.Tiles.ToList())
        {
            vm.ActivityPage.Performance.Selected = tile;
            vm.ActivityPage.Performance.PerCore = tile.Kind == "cpu";
            Pump();
            Render(window, Path.Combine(directory, $"perf-{tile.Kind}.png"));
        }

        vm.CurrentPageKey = "firewall";
        foreach (string tab in new[] { "apps", "protections", "rules", "connections", "journal", "lists", "sites", "usage", "test" })
        {
            vm.Firewall.Tab = tab;
            if (tab == "apps")
            {
                vm.Firewall.Apps.Selected = vm.Firewall.Apps.Rows[0];
            }
            else if (tab == "rules")
            {
                vm.Firewall.EditRuleCommand.Execute(vm.Firewall.Rules[0]);
            }
            else if (tab == "lists")
            {
                vm.Firewall.EditListCommand.Execute(vm.Firewall.Lists[0]);
            }

            Pump();
            Render(window, Path.Combine(directory, $"firewall-{tab}.png"));
        }

        vm.CurrentPageKey = "sentinels";
        foreach (string tab in new[] { "mode", "zones", "suspects", "guide" })
        {
            vm.Sentinels.Tab = tab;
            Pump();
            Render(window, Path.Combine(directory, $"sentinels-{tab}.png"));
        }

        vm.Sentinels.Tab = "mode";
        vm.Sentinels.Mode = Rempart.Core.Models.SentinelMode.Personnalise;
        Pump();
        Render(window, Path.Combine(directory, "sentinels-custom.png"));

        // Notifications de bureau
        Views.NotificationWindow.DisableAnimations = true;
        var samples = new[]
        {
            ("notification-bloquee.png", new DesktopNotice(NoticeKind.Blocked, "Menace bloquée", "InjectView.exe", "Injection de code",
                "Arrêté et mis en quarantaine", "Rempart:Behavior/CodeInjection", 95, "threats")),
            ("notification-pause.png", new DesktopNotice(NoticeKind.Decision, "Programme mis en pause", "powershell.exe", "Téléchargeur",
                "En pause : rien ne s'exécute tant que vous n'avez pas décidé",
                "Téléchargement puis exécution de code PowerShell en mémoire. Autorisez-le si vous lui faites confiance, sinon arrêtez-le.", 75)),
            ("notification-parefeu.png", new DesktopNotice(NoticeKind.Decision, "Pare-feu : autoriser ce programme ?", "OutilMaison.exe", "Non signé", "veut se connecter à 51.91.12.40:443", @"D:\Outils\OutilMaison.exe", 0, "firewall")
            {
                Choices = new[] { new NoticeChoice("Autoriser", () => System.Threading.Tasks.Task.CompletedTask), new NoticeChoice("1 heure", () => System.Threading.Tasks.Task.CompletedTask), new NoticeChoice("Bloquer", () => System.Threading.Tasks.Task.CompletedTask, true) }
            })
        };
        foreach (var (file, notice) in samples)
        {
            var popup = new Views.NotificationWindow(notice) { Left = -30000, Top = -30000 };
            popup.Show();
            Pump();
            Render(popup, Path.Combine(directory, file));
            popup.Close();
        }

        // Forteresse : choix du code et demande de maintenance
        foreach (var (file, code) in new[]
                 {
                     ("forteresse-code.png", new Views.CodeWindow("Choisir un code de protection", "Rempart le demandera avant toute action qui affaiblit la protection.", "Enregistrer", false, true)),
                     ("forteresse-maintenance.png", new Views.CodeWindow("Maintenance de Rempart", "Un programme d'installation demande d'arrêter la protection quelques instants.", "Arrêter la protection", true, false))
                 })
        {
            code.WindowStartupLocation = WindowStartupLocation.Manual;
            code.Left = code.Top = -30000;
            code.ShowActivated = false;
            code.Show();
            Pump();
            Render(code, Path.Combine(directory, file));
            code.Close();
        }

        // Un autre thème
        ThemeManager.ApplyPreset(ThemeManager.Presets[2], save: false);
        vm.CurrentPageKey = "settings";
        Pump();
        Render(window, Path.Combine(directory, "theme-amethyste-settings.png"));
        vm.CurrentPageKey = "dashboard";
        Pump();
        Render(window, Path.Combine(directory, "theme-amethyste-dashboard.png"));
        ThemeManager.ApplyPreset(ThemeManager.Presets[0], save: false);

        vm.CurrentPageKey = "dashboard";
        _ = vm.ConfirmAsync("Restaurer ce fichier ?", "Exemple de boîte de confirmation intégrée à l'interface.", "Restaurer");
        vm.ShowToast("Menace bloquée : facture.pdf.exe", "Rempart:Heur/DoubleExtension — Mis en quarantaine", Rempart.Core.Models.Severity.Critical);
        Pump();
        Render(window, Path.Combine(directory, "overlays.png"));

        window.Close();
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
            dc.DrawRectangle(new SolidColorBrush(Color.FromRgb(0x09, 0x0C, 0x12)), null, new Rect(0, 0, root.ActualWidth, root.ActualHeight));
            // Viewbox fixé à la fenêtre : un élément qui déborde (rogné à l'écran) ne doit pas rétrécir toute la capture.
            var bounds = new Rect(0, 0, root.ActualWidth, root.ActualHeight);
            dc.DrawRectangle(new VisualBrush(root) { Viewbox = bounds, ViewboxUnits = BrushMappingMode.Absolute, Stretch = Stretch.None }, null, bounds);
        }

        bitmap.Render(visual);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var stream = File.Create(path);
        encoder.Save(stream);
    }
}
