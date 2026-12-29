using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Rempart.Core.Engine.Adapting;
using Rempart.UI.Infrastructure;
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
        InterfacePrefs.ReadOnly = true;
        AlertSounds.Muted = true;
        // REMPART_SNAPSHOT_QUALITY=balanced ou light : ce que voient les PC moins puissants (haute par défaut, quel que soit ce PC).
        CitadelQuality.Forced = Enum.TryParse(Environment.GetEnvironmentVariable("REMPART_SNAPSHOT_QUALITY"), true, out DisplayLevel level) ? level : DisplayLevel.High;
        Loc.MissingLog = Loc.IsEnglish ? new HashSet<string>() : null;

        // REMPART_SNAPSHOT_THEME=jour : les mêmes pages sur la palette claire (nuit par défaut, quelle que soit l'heure du PC).
        ThemeManager.SetMode(Environment.GetEnvironmentVariable("REMPART_SNAPSHOT_THEME") == "jour" ? ThemeMode.Day : ThemeMode.Night, save: false);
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

            // Le tableau de bord dépasse la fenêtre : on rend aussi le bas de la page.
            if (page == "dashboard")
            {
                var viewer = Descendants(window).OfType<System.Windows.Controls.ScrollViewer>()
                    .FirstOrDefault(v => v.ScrollableHeight > 0 && v.TemplatedParent is null);
                if (viewer is not null)
                {
                    viewer.ScrollToEnd();
                    Pump();
                    Render(window, Path.Combine(directory, "dashboard-bottom.png"));
                    viewer.ScrollToHome();
                    Pump();
                }
            }
        }

        // Les signaux sonores, en WAV, pour les écouter sans déclencher d'alerte.
        if (Wanted("sounds"))
        {
            AlertSounds.Export(Path.Combine(directory, "sounds"));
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
                // Le dossier d'une menace déjà arrêtée, une sélection multiple et la feuille de filtres.
                vm.Threats.Selected = vm.Threats.Items.FirstOrDefault();
                Pump();
                Render(window, Path.Combine(directory, "threats-file.png"));
                foreach (var item in vm.Threats.Items.Where(i => i.Selectable).Take(2))
                {
                    item.IsSelected = true;
                }

                vm.Threats.Filter = "quarantine";
                Pump();
                Render(window, Path.Combine(directory, "threats-picked.png"));
                vm.Threats.Filter = "all";
                vm.Threats.ClearSelectionCommand.Execute(null);
                if (Descendants(window).OfType<System.Windows.Controls.Primitives.Popup>().FirstOrDefault(p => p.Name == "FilterSheet") is { } sheet)
                {
                    sheet.IsOpen = true;
                    Pump();
                    RenderElement(sheet.Child as FrameworkElement, Path.Combine(directory, "threats-filters.png"));
                    sheet.IsOpen = false;
                }
            }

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

        if (Wanted("activity"))
        {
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

            // Bulles d'une ligne qui s'est répétée.
            int bubble = 0;
            foreach (var repeated in Descendants(window).OfType<System.Windows.Controls.TextBlock>()
                         .Where(t => t.DataContext is Rempart.Core.Models.ActivityEvent { IsRepeated: true } && t.ToolTip is FrameworkElement).ToList())
            {
                var tip = new System.Windows.Controls.ToolTip { Content = repeated.ToolTip, PlacementTarget = repeated, DataContext = repeated.DataContext, IsOpen = true };
                Pump();
                RenderElement(tip, Path.Combine(directory, $"activity-journal-bulle{++bubble}.png"));
                tip.IsOpen = false;
            }

            vm.ActivityPage.Tab = "performance";
            foreach (var tile in vm.ActivityPage.Performance.Tiles.ToList())
            {
                vm.ActivityPage.Performance.Selected = tile;
                vm.ActivityPage.Performance.PerCore = tile.Kind == "cpu";
                Pump();
                Render(window, Path.Combine(directory, $"perf-{tile.Kind}.png"));
            }
        }

        if (Wanted("firewall"))
        {
            vm.CurrentPageKey = "firewall";
            vm.Firewall.Tab = "overview";
            Pump();
            ScrollTo(window, fe => fe is System.Windows.Controls.Primitives.ToggleButton toggle &&
                                   System.Windows.Data.BindingOperations.GetBinding(toggle, System.Windows.Controls.Primitives.ToggleButton.IsCheckedProperty)?.Path?.Path == "NotifyThreats");
            Pump();
            Render(window, Path.Combine(directory, "firewall-options.png"));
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
        }

        if (Wanted("sentinels"))
        {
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
        }

        if (Wanted("notification"))
        {
            // Notifications de bureau
            Views.NotificationWindow.DisableAnimations = true;
            var samples = new[]
            {
                ("notification-bloquee.png", new DesktopNotice(NoticeKind.Blocked, "Menace bloquée", "InjectView.exe", "Injection de code",
                    "Arrêté et mis en quarantaine", "Rempart:Behavior/CodeInjection", 95, "threats")),
                ("notification-mots-de-passe.png", new DesktopNotice(NoticeKind.Blocked, "Menace bloquée", "powershell.exe", "Vol de mots de passe",
                "Arrêté", "Rempart:HackTool/LsassDump.Tool", 0, "threats")),
            ("notification-attaque.png", new DesktopNotice(NoticeKind.Blocked, "Attaque en cours", Loc.F("{0} menaces bloquées en {1} min", 7, 2), null,
                "Rempart s'en occupe : tout est arrêté", Loc.F("Dernière : {0} — {1}", "powershell.exe", Loc.T("Vol de mots de passe")), 0, "threats")),
            ("notification-veille.png", new DesktopNotice(NoticeKind.Info, "Toujours en veille", "Rempart vous protège en arrière-plan",
                Detail: "Double-cliquez sur l'icône près de l'horloge pour rouvrir Rempart.")),
            ("notification-parefeu-menace.png", new DesktopNotice(NoticeKind.Blocked, "Connexion dangereuse bloquée", "convertisseur.exe", null,
                "Il a voulu joindre 203.0.113.66:443, une adresse connue pour servir à des virus. Rien n'est passé.",
                "Ce programme n'est pas signé : si vous ne le connaissez pas, analysez-le avec Rempart.", 0, "firewall")),
            ("notification-fichier-disparu.png", ServiceHealth.Notice(filesRemoved: true)),
            ("notification-service-arrete.png", ServiceHealth.Notice(filesRemoved: false)),
            ("notification-fichier-retire.png", ServiceHealth.StillRunningNotice()),
            ("notification-parefeu-suspect.png", new DesktopNotice(NoticeKind.Suspect, "Programme suspect sur le réseau", "convertisseur.exe", null,
                "Rempart n'a rien arrêté : vérifiez si vous connaissez ce programme.",
                "Le gardien du réseau est encore en observation. Le détail est dans l'activité.", 0, "activity")),
            ("notification-pause.png", new DesktopNotice(NoticeKind.Decision, "Programme mis en pause", "powershell.exe", "Téléchargeur",
                    "En pause : rien ne s'exécute tant que vous n'avez pas décidé",
                    "Téléchargement puis exécution de code PowerShell en mémoire. Autorisez-le si vous lui faites confiance, sinon arrêtez-le.", 75)),
                ("notification-parefeu.png", new DesktopNotice(NoticeKind.Decision, "Pare-feu : autoriser ce programme ?", "OutilMaison.exe", "Non signé", Loc.T("veut se connecter à") + " 51.91.12.40:443", @"D:\Outils\OutilMaison.exe", 0, "firewall")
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
        }

        if (Wanted("forteresse"))
        {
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
        }

        if (Wanted("theme"))
        {
            // Une autre couleur d'accent, puis l'autre ambiance, page ouverte : tout doit suivre sans rien laisser de l'ancienne.
            ThemeManager.ApplyPreset(ThemeManager.Presets[3], save: false);
            vm.CurrentPageKey = "settings";
            Pump();
            Render(window, Path.Combine(directory, "theme-accent-settings.png"));
            vm.CurrentPageKey = "dashboard";
            Pump();
            Render(window, Path.Combine(directory, "theme-accent-dashboard.png"));
            ThemeManager.ApplyPreset(ThemeManager.Presets[0], save: false);
            var mode = ThemeManager.Mode;
            foreach (string page in new[] { "settings", "dashboard", "activity", "firewall", "threats" })
            {
                vm.CurrentPageKey = page;
                Pump();
                ThemeManager.SetMode(mode == ThemeMode.Day ? ThemeMode.Night : ThemeMode.Day, save: false);
                Pump();
                Render(window, Path.Combine(directory, $"theme-bascule-{page}.png"));
                ThemeManager.SetMode(mode, save: false);
                Pump();
            }
        }

        // Changement de langue à chaud, comme depuis Paramètres : page ouverte retraduite, puis retour à la langue de départ
        // Modèle de détection : son interrupteur (Paramètres) et une alerte expliquée (Analyse), en français puis en anglais.
        if (Wanted("brain"))
        {
            string start = Loc.Language, other = Loc.IsEnglish ? "fr" : "en";
            vm.CurrentPageKey = "settings";
            Pump();
            ScrollTo(window, fe => fe is System.Windows.Controls.Primitives.ToggleButton toggle &&
                                   System.Windows.Data.BindingOperations.GetBinding(toggle, System.Windows.Controls.Primitives.ToggleButton.IsCheckedProperty)?.Path?.Path == "ProgramBrain");
            Pump();
            Render(window, Path.Combine(directory, $"brain-settings-{start}.png"));
            vm.Scan.ShowDemoResult(new Rempart.Core.Models.ScanResult
            {
                Path = @"C:\Users\Demo\Downloads\facture-2026.exe",
                Size = 1_482_240,
                Verdict = Rempart.Core.Models.Verdict.Malicious,
                Score = 90,
                ThreatName = "Rempart:AI/Program.Malicious",
                Category = Rempart.Core.Models.ThreatCategory.Heuristic,
                BrainProbability = 0.9987,
                Findings =
                [
                    new Rempart.Core.Models.ThreatFinding("ML.PE", "Rempart:AI/Program.Malicious", Rempart.Core.Models.ThreatCategory.Heuristic, 80,
                        "Le modèle de détection reconnaît l'allure d'un programme malveillant (confiance 99,9 %) · " +
                        "Contenu très brouillé (désordre 7,9 sur 8) : code compressé ou chiffré, souvent pour se cacher · " +
                        "Demande très peu de fonctions à Windows (6) : typique d'un programme compressé qui se déballe en mémoire · " +
                        "Aucune signature numérique : on ne sait pas qui l'a fabriqué"),
                    new Rempart.Core.Models.ThreatFinding("CTX.MOTW", "Rempart:Heur/DownloadedFromInternet", Rempart.Core.Models.ThreatCategory.Heuristic, 10,
                        "Fichier téléchargé depuis Internet (marque du Web)."),
                ],
            });
            vm.CurrentPageKey = "scan";
            Pump();
            Render(window, Path.Combine(directory, $"brain-scan-{start}.png"));
            vm.CurrentPageKey = "threats";
            Pump();
            Render(window, Path.Combine(directory, $"brain-story-{start}.png"));
            Loc.SetLanguage(other, save: false);
            Pump();
            Render(window, Path.Combine(directory, $"brain-story-{other}.png"));
            vm.CurrentPageKey = "scan";
            Pump();
            Render(window, Path.Combine(directory, $"brain-scan-{other}.png"));
            vm.CurrentPageKey = "settings";
            Pump();
            ScrollTo(window, fe => fe is System.Windows.Controls.Primitives.ToggleButton toggle &&
                                   System.Windows.Data.BindingOperations.GetBinding(toggle, System.Windows.Controls.Primitives.ToggleButton.IsCheckedProperty)?.Path?.Path == "ProgramBrain");
            Pump();
            Render(window, Path.Combine(directory, $"brain-settings-{other}.png"));
            Loc.SetLanguage(start, save: false);
            vm.Scan.ShowDemoResult(null);
            Pump();
        }

        // Contrôle local des règles téléchargées (Paramètres > Base de signatures), en français puis en anglais.
        if (Wanted("rulehold"))
        {
            string start = Loc.Language, other = Loc.IsEnglish ? "fr" : "en";
            vm.CurrentPageKey = "settings";
            Pump();
            ScrollTo(window, fe => fe is System.Windows.Controls.TextBlock tb &&
                                   System.Windows.Data.BindingOperations.GetBinding(tb, System.Windows.Controls.TextBlock.TextProperty)?.Path?.Path == "SignatureSummary");
            Pump();
            Render(window, Path.Combine(directory, $"rulehold-settings-{start}.png"));
            Loc.SetLanguage(other, save: false);
            Pump();
            Render(window, Path.Combine(directory, $"rulehold-settings-{other}.png"));
            Loc.SetLanguage(start, save: false);
            Pump();
        }

        if (Wanted("brains"))
        {
            string start = Loc.Language, other = Loc.IsEnglish ? "fr" : "en";
            vm.CurrentPageKey = "settings";
            Pump();
            ScrollTo(window, fe => fe is System.Windows.Controls.Primitives.ToggleButton tb &&
                                   System.Windows.Data.BindingOperations.GetBinding(tb, System.Windows.Controls.Primitives.ToggleButton.IsCheckedProperty)?.Path?.Path == "ProgramBrain");
            Pump();
            Render(window, Path.Combine(directory, $"brains-settings-{start}.png"));
            Loc.SetLanguage(other, save: false);
            Pump();
            Render(window, Path.Combine(directory, $"brains-settings-{other}.png"));
            foreach (string language in new[] { other, start })
            {
                Loc.SetLanguage(language, save: false);
                Pump();
                ScrollTo(window, fe => fe is System.Windows.Controls.Primitives.ToggleButton tb &&
                                       System.Windows.Data.BindingOperations.GetBinding(tb, System.Windows.Controls.Primitives.ToggleButton.IsCheckedProperty)?.Path?.Path == "AdaptationBrain");
                Pump();
                Render(window, Path.Combine(directory, $"brains-adaptation-{language}.png"));
            }

            Loc.SetLanguage(other, save: false);
            Pump();
            // Explications du cerveau « scripts » telles que l'écran des menaces les affichera dans l'autre langue.
            File.WriteAllLines(Path.Combine(directory, $"brains-explications-{other}.txt"), new[]
            {
                "Script Windows (JScript) : commandes cachées · procédés : texte découpé en morceaux, codes de caractères · une fois déplié : " +
                "lance des commandes ou des programmes, télécharge depuis Internet, travaille sans fenêtre · rien de cela n'apparaît en clair dans le fichier",
                "Script (PowerShell) : programme Windows caché à l'intérieur · procédés : Base64, contenu compressé · ce qu'il fait : écrit des fichiers · dépliage partiel (fichier très long)",
                "Script (Batch) : commandes cachées · procédés : commandes reconstituées par fragments de variables, caractères d'échappement insérés dans les commandes",
                "Commande cachée : Détournement d'un utilitaire Windows légitime pour télécharger ou exécuter du code.",
                "Code caché : Détournement d'un utilitaire Windows légitime pour télécharger ou exécuter du code."
            }.Select(Loc.T));
            Loc.SetLanguage(start, save: false);
            Pump();
        }

        if (Wanted("gardien"))
        {
            string start = Loc.Language, other = Loc.IsEnglish ? "fr" : "en";
            vm.CurrentPageKey = "settings";
            foreach (string language in new[] { start, other })
            {
                Loc.SetLanguage(language, save: false);
                Pump();
                ScrollTo(window, fe => fe is System.Windows.Controls.Primitives.ToggleButton tb &&
                                       System.Windows.Data.BindingOperations.GetBinding(tb, System.Windows.Controls.Primitives.ToggleButton.IsCheckedProperty)?.Path?.Path == "NetworkBrain");
                Pump();
                Render(window, Path.Combine(directory, $"gardien-{language}.png"));
                // Un rapport complet du gardien, tel que l'activité et les alertes l'affichent.
                var dossier = new Rempart.Core.Engine.Investigation.NetworkDossier();
                var server = System.Net.IPAddress.Parse("203.0.113.7");
                Rempart.Core.Engine.Investigation.NetworkReasoning.OnContact(dossier, server, 445, false, false, DateTime.UtcNow, knownServer: true);
                for (int i = 0; i < 7; i++)
                {
                    Rempart.Core.Engine.Investigation.NetworkReasoning.OnContact(dossier, server, 6000, false, false, DateTime.UtcNow.AddSeconds(i * 10));
                }

                var file = new Rempart.Core.Engine.Investigation.CaseFile("facture.exe", null, running: true)
                    .Add(Rempart.Core.Engine.Investigation.Lens.Origin, 15, "venu d'Internet (marque du Web)");
                string report = Rempart.Core.Engine.Investigation.Detective.Judge(Rempart.Core.Engine.Investigation.NetworkReasoning.Join(file, dossier), 80, 50).Report;
                File.WriteAllLines(Path.Combine(directory, $"gardien-{language}.txt"), new[]
                {
                    "Le gardien du réseau aurait mis en pause : facture.exe", report, "facture.exe rappelle le même serveur à intervalle régulier (toutes les 10 s)."
                }.Select(Loc.T));
            }

            Loc.SetLanguage(start, save: false);
            Pump();
        }

        if (Wanted("langswitch"))
        {
            string start = Loc.Language, other = Loc.IsEnglish ? "fr" : "en";
            vm.CurrentPageKey = "settings";
            Pump();
            ScrollTo(window, fe => fe is System.Windows.Controls.RadioButton { GroupName: "UiLanguage" });
            Pump();
            Render(window, Path.Combine(directory, $"langswitch-settings-{start}.png"));
            Loc.SetLanguage(other, save: false);
            Pump();
            Render(window, Path.Combine(directory, $"langswitch-settings-{other}.png"));
            vm.CurrentPageKey = "threats";
            Pump();
            Render(window, Path.Combine(directory, $"langswitch-threats-{other}.png"));
            Loc.SetLanguage(start, save: false);
            Pump();
            Render(window, Path.Combine(directory, $"langswitch-threats-{start}.png"));
            vm.CurrentPageKey = "dashboard";
            Pump();
        }

        if (Wanted("overlays"))
        {
            vm.CurrentPageKey = "dashboard";
            _ = vm.ConfirmAsync(Loc.F("Restaurer {0} ?", "facture.pdf.exe"),
                "Il sera remis à son emplacement d'origine, sans être approuvé : si Rempart l'analyse à nouveau, il pourra le bloquer encore.", "Restaurer");
            vm.ShowToast(Loc.F("Menace bloquée : {0}", "facture.pdf.exe"), "Rempart:Heur/DoubleExtension — " + Loc.T("Mis en quarantaine"), Rempart.Core.Models.Severity.Critical);
            Pump();
            Render(window, Path.Combine(directory, "overlays.png"));
        }

        // Attaque en cours : une seule carte sur le tableau de bord, décisions en tête de « Menaces bloquées », « ! » au menu
        if (Wanted("situation"))
        {
            vm.SimulateBlocks(("powershell.exe", "Vol de mots de passe", Rempart.Core.Models.ShieldIds.Spyware), ("rundll32.exe", "Vol de mots de passe", Rempart.Core.Models.ShieldIds.Spyware),
                ("InjectView.exe", "Injection de code", Rempart.Core.Models.ShieldIds.Ransomware), ("svchost.exe", "Injection de code", Rempart.Core.Models.ShieldIds.Ransomware));
            // Rapport d'enquête du détective, composé par le vrai code du moteur (même texte que le service enverrait).
            var enquetes = DemoInvestigations();
            vm.Alerts.Add(new Rempart.Core.Models.PendingAlert
            {
                Kind = Rempart.Core.Models.AlertKind.SuspendedProcess,
                Severity = Rempart.Core.Models.Severity.High,
                Title = "setup-crack.exe a été mis en pause",
                Detail = $"{enquetes[0]} (Rempart:AI/Program.Malicious, score 75/100). Autorisez-le si vous lui faites confiance, sinon arrêtez-le.",
                Path = @"C:\Users\Vous\Downloads\setup-crack.exe",
                ProcessName = "setup-crack.exe",
                Score = 75
            });
            string other = Loc.IsEnglish ? "fr" : "en", start = Loc.Language;
            Loc.SetLanguage(other, save: false);
            File.WriteAllLines(Path.Combine(directory, $"situation-enquetes-{other}.txt"),
                enquetes.Select(r => Loc.T($"{r} (Rempart:AI/Program.Malicious, score 75/100). Autorisez-le si vous lui faites confiance, sinon arrêtez-le.")));
            Loc.SetLanguage(start, save: false);
            vm.Quarantine.Set(vm.Quarantine.Rows.Select(r => r.Item).Append(new Rempart.Core.Models.QuarantineItem
            {
                Id = "q-new", OriginalPath = @"C:\Users\Vous\AppData\Local\Temp\svchost.exe", ThreatName = "Rempart:Behavior/CodeInjection", Score = 95,
                Size = 88_064, Source = "Contrôle des processus", QuarantinedUtc = DateTime.UtcNow.AddMinutes(1)
            }).ToList());
            vm.CurrentPageKey = "dashboard";
            Pump();
            Render(window, Path.Combine(directory, "situation-dashboard.png"));
            // Beaucoup de décisions en attente : la carte défile, et parcourir le journal la replie sur une ligne.
            foreach (string tool in new[] { "cmd.exe", "msiexec.exe", "powershell.exe", "wscript.exe" })
            {
                vm.Alerts.Add(new Rempart.Core.Models.PendingAlert
                {
                    Kind = Rempart.Core.Models.AlertKind.SuspendedProcess,
                    Severity = Rempart.Core.Models.Severity.Medium,
                    Title = "Programme mis en pause : " + tool,
                    Detail = "Injection de code dans un autre programme (certitude 63 %).",
                    Path = @"C:\Windows\System32\" + tool,
                    ProcessName = tool,
                    Score = 63
                });
            }

            vm.CurrentPageKey = "threats";
            Pump();
            Render(window, Path.Combine(directory, "situation-threats.png"));
            var journal = Descendants(window).OfType<System.Windows.Controls.ListBox>().FirstOrDefault(l => l.Name == "JournalList");
            var scroller = journal is null ? null : Descendants(journal).OfType<System.Windows.Controls.ScrollViewer>().FirstOrDefault();
            scroller?.ScrollToVerticalOffset(160);
            Pump();
            Render(window, Path.Combine(directory, "situation-threats-scrolled.png"));
            vm.CurrentPageKey = "dashboard";
        }

        // L'accueil dans ses autres états : tout va bien, surveillance seule, boucliers éteints, et la plus petite fenêtre permise.
        if (Wanted("etats"))
        {
            vm.CurrentPageKey = "dashboard";
            void Show(string name, Action<Rempart.Core.Models.StatusSnapshot> change)
            {
                var status = System.Text.Json.JsonSerializer.Deserialize<Rempart.Core.Models.StatusSnapshot>(System.Text.Json.JsonSerializer.Serialize(vm.Status))!;
                change(status);
                vm.ApplyStatus(status);
                Pump();
                Render(window, Path.Combine(directory, $"etats-{name}.png"));
            }

            Show("calme", s => s.Alerts.Clear());
            Show("surveillance", s =>
            {
                s.ResponseMode = Rempart.Core.Models.ResponseMode.AuditOnly;
                s.State = Rempart.Core.Models.ProtectionState.AtRisk;
                s.StateText = "Mode surveillance seule : rien n'est bloqué";
            });
            Show("eteints", s =>
            {
                s.ResponseMode = Rempart.Core.Models.ResponseMode.Automatic;
                s.State = Rempart.Core.Models.ProtectionState.AtRisk;
                s.StateText = "2 boucliers sont désactivés";
                foreach (var shield in s.Shields.Where(x => x.Id is Rempart.Core.Models.ShieldIds.Ransomware or Rempart.Core.Models.ShieldIds.Script))
                {
                    shield.Enabled = false;
                    shield.Status = Rempart.Core.Models.ShieldStatus.Disabled;
                }
            });
            (window.Width, window.Height) = (window.MinWidth, window.MinHeight);
            Show("petite", s =>
            {
                s.State = Rempart.Core.Models.ProtectionState.Protected;
                s.StateText = "Votre PC est protégé";
                foreach (var shield in s.Shields)
                {
                    shield.Enabled = true;
                    shield.Status = Rempart.Core.Models.ShieldStatus.Active;
                }
            });
            foreach (string page in Pages.Skip(1))
            {
                vm.CurrentPageKey = page;
                Pump();
                Render(window, Path.Combine(directory, $"etats-petite-{page}.png"));
            }

            (window.Width, window.Height) = (1360, 900);
            vm.CurrentPageKey = "dashboard";
        }

        // Les bastions vus de près : chacun, une chose de tout près, éteint, en surveillance seule, et dans la plus petite fenêtre.
        if (Wanted("bastions"))
        {
            vm.CurrentPageKey = "dashboard";
            Pump();
            var closeUp = Descendants(window).OfType<Views.CitadelCloseUp>().First();
            void Shoot(string name)
            {
                Pump();
                Render(window, Path.Combine(directory, $"bastions-{name}.png"));
            }

            // La souris sur un bastion, puis sur le donjon : ils s'éclairent, leur étiquette répond.
            var labels = Descendants(window).OfType<System.Windows.Controls.Button>().Where(b => b.DataContext is BastionViewModel).ToList();
            foreach (int i in new[] { 0, Infrastructure.Relief.Keep })
            {
                void Mouse(RoutedEvent what) => labels[i].RaiseEvent(new System.Windows.Input.MouseEventArgs(System.Windows.Input.Mouse.PrimaryDevice, 0) { RoutedEvent = what });
                Mouse(System.Windows.Input.Mouse.MouseEnterEvent);
                Shoot($"survol-{i}");
                Mouse(System.Windows.Input.Mouse.MouseLeaveEvent);
            }

            for (int i = 0; i < Infrastructure.Relief.Count; i++)
            {
                closeUp.Open(i);
                Shoot(i.ToString());
                for (int k = 0; k < 3; k++)
                {
                    vm.Dashboard.CloseUp.Focus = k;
                    Shoot($"{i}-{k}");
                }
            }

            void Change(Action<Rempart.Core.Models.StatusSnapshot> change) => ChangeStatus(vm, change);

            // Jour et nuit, puis la langue, changés pendant une vue rapprochée : la page se reconstruit et y reste.
            var mode = ThemeManager.Mode;
            string language = Loc.Language;
            vm.Dashboard.CloseUp.Focus = -1;
            ThemeManager.SetMode(mode == ThemeMode.Day ? ThemeMode.Night : ThemeMode.Day, save: false);
            Shoot("bascule");
            ThemeManager.SetMode(mode, save: false);
            Loc.SetLanguage(language == "en" ? "fr" : "en", save: false);
            Shoot("langue");
            Loc.SetLanguage(language, save: false);
            Pump();
            closeUp = Descendants(window).OfType<Views.CitadelCloseUp>().First();

            // Le programme en pause est arrêté depuis la fiche : le bastion redevient calme.
            closeUp.Open(3);
            vm.Dashboard.CloseUp.Focus = 1;
            Pump();
            if (vm.Dashboard.CloseUp.Focused?.Decision is { } decision)
            {
                decision.Primary.Execute(decision.Alert);
                Live(600);
            }

            Shoot("decide");
            closeUp.Open(4);
            Change(s =>
            {
                var shield = s.Shields.First(x => x.Id == Rempart.Core.Models.ShieldIds.Ransomware);
                shield.Enabled = false;
                shield.Status = Rempart.Core.Models.ShieldStatus.Disabled;
            });
            Shoot("eteint");
            closeUp.Open(6);
            Change(s => s.ResponseMode = Rempart.Core.Models.ResponseMode.AuditOnly);
            Shoot("surveillance");
            (window.Width, window.Height) = (window.MinWidth, window.MinHeight);
            for (int i = 0; i < Infrastructure.Relief.Count; i++)
            {
                closeUp.Open(i);
                Shoot($"petite-{i}");
            }

            (window.Width, window.Height) = (2300, 1000);
            closeUp.Open(3);
            Shoot("large");
            (window.Width, window.Height) = (1360, 900);
            closeUp.Back(all: true);
            Shoot("retour");
        }

        // Le voyage de la caméra, animations allumées : régularité des images, coût de la garnison, et quelques instants du vol.
        // Seulement sur demande (REMPART_SNAPSHOT_ONLY=vol) : il dure une trentaine de secondes.
        if (Environment.GetEnvironmentVariable("REMPART_SNAPSHOT_ONLY")?.Contains("vol", StringComparison.OrdinalIgnoreCase) == true)
        {
            vm.CurrentPageKey = "dashboard";
            MainWindow.DisableAnimations = false;
            Views.CitadelLife.AlwaysLive = true;
            MeasureFlights(window, directory);
            Views.CitadelLife.AlwaysLive = false;
            MainWindow.DisableAnimations = true;
        }

        // La mémoire de la fenêtre, comme elle vit chez l'utilisateur (REMPART_SNAPSHOT_ONLY=memoire, une quarantaine de secondes).
        if (Environment.GetEnvironmentVariable("REMPART_SNAPSHOT_ONLY")?.Contains("memoire", StringComparison.OrdinalIgnoreCase) == true)
        {
            MainWindow.DisableAnimations = false;
            Views.CitadelLife.AlwaysLive = true;
            MeasureMemory(window, vm, directory);
            Views.CitadelLife.AlwaysLive = false;
            MainWindow.DisableAnimations = true;
        }

        // Service absent (état réel de ce PC, lu sans rien toucher), puis les deux bandeaux possibles.
        if (Wanted("coupure"))
        {
            var offline = new MainViewModel(demoMode: false) { CurrentPageKey = "dashboard" };
            window.DataContext = offline;
            File.WriteAllText(Path.Combine(directory, "coupure.txt"), $"service installé : {offline.ServiceInstalled} ; fichier disparu : {offline.ServiceBroken}");
            foreach (bool broken in new[] { true, false })
            {
                offline.ServiceBroken = broken;
                Pump();
                Render(window, Path.Combine(directory, broken ? "coupure-fichier.png" : "coupure-arret.png"));
            }

            window.DataContext = vm;
        }

        if (Loc.MissingLog is { Count: > 0 } missing)
        {
            File.WriteAllLines(Path.Combine(directory, "missing-en.txt"), missing.OrderBy(s => s));
        }

        window.Close();
    }

    /// <summary>Trois enquêtes de démonstration : pause (témoin unique + provenance), arrêt (bibliothèque par rundll32), alibi.</summary>
    private static List<string> DemoInvestigations()
    {
        static Rempart.Core.Engine.Investigation.CaseFile Downloaded(Rempart.Core.Engine.Investigation.CaseFile f) => f
            .Add(Rempart.Core.Engine.Investigation.Lens.Origin, 15, "venu d'Internet (marque du Web)")
            .Add(Rempart.Core.Engine.Investigation.Lens.Origin, 5, "rangé dans un dossier à risque (Téléchargements ou Temp)")
            .Add(Rempart.Core.Engine.Investigation.Lens.Origin, 5, "sans signature numérique : on ne sait pas qui l'a fabriqué")
            .Add(Rempart.Core.Engine.Investigation.Lens.Origin, 5, "arrivé il y a moins de 24 heures");
        const string Brain = "Le modèle de détection reconnaît l'allure d'un programme malveillant (confiance 99,6 %)";
        var pause = Downloaded(new Rempart.Core.Engine.Investigation.CaseFile("setup-crack.exe", @"C:\Users\Vous\Downloads\setup-crack.exe", running: true)
            .Add(Rempart.Core.Engine.Investigation.Lens.Content, 50, Brain));
        var stop = Downloaded(new Rempart.Core.Engine.Investigation.CaseFile("a1b2.dll", @"C:\Users\Vous\Downloads\a1b2.dll", running: true)
            .Add(Rempart.Core.Engine.Investigation.Lens.Content, 50, "Le modèle de détection juge ce programme suspect (confiance 98 %)")
            .Add(Rempart.Core.Engine.Investigation.Lens.Execution, 45, "Rundll32 charge une bibliothèque d'un dossier ordinaire (a1b2.dll)."));
        var alibi = Downloaded(new Rempart.Core.Engine.Investigation.CaseFile("outil.exe", @"C:\Users\Vous\Downloads\outil.exe", running: true)
            .Add(Rempart.Core.Engine.Investigation.Lens.Content, 50, Brain))
            .Excuse(Rempart.Core.Engine.Investigation.AlibiStrength.Strong, "signé par un éditeur reconnu (Exemple SARL)");
        return new[] { pause, stop, alibi }.Select(f => Rempart.Core.Engine.Investigation.Detective.Judge(f, 80, 50).Report).ToList();
    }

    /// <summary>Fait défiler la page jusqu'au premier élément voulu (le laisse à ~140 px du haut).</summary>
    private static void ScrollTo(DependencyObject root, Func<FrameworkElement, bool> match)
    {
        var target = Descendants(root).OfType<FrameworkElement>().FirstOrDefault(match);
        DependencyObject? up = target;
        while (up is not null and not System.Windows.Controls.ScrollViewer)
        {
            up = VisualTreeHelper.GetParent(up);
        }

        if (target is not null && up is System.Windows.Controls.ScrollViewer viewer)
        {
            double y = target.TransformToAncestor(viewer).Transform(new Point(0, 0)).Y;
            viewer.ScrollToVerticalOffset(Math.Max(0, viewer.VerticalOffset + y - 140));
        }
    }

    private static IEnumerable<DependencyObject> Descendants(DependencyObject root)
    {
        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            yield return child;
            foreach (var grand in Descendants(child))
            {
                yield return grand;
            }
        }
    }

    /// <summary>Laisse l'interface vivre pendant ce temps ; appelle « frame » à chaque image de l'écran.</summary>
    private static void Live(double milliseconds, Action<double>? frame = null)
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var wait = new DispatcherFrame();
        void Tick(object? sender, EventArgs e) => frame?.Invoke(clock.Elapsed.TotalMilliseconds);
        if (frame is not null)
        {
            CompositionTarget.Rendering += Tick;
        }

        var timer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(milliseconds) };
        timer.Tick += (_, _) => wait.Continue = false;
        timer.Start();
        Dispatcher.PushFrame(wait);
        timer.Stop();
        CompositionTarget.Rendering -= Tick;
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern bool QueryProcessCycleTime(IntPtr process, out ulong cycles);

    private static void ChangeStatus(MainViewModel vm, Action<Rempart.Core.Models.StatusSnapshot> change)
    {
        var status = System.Text.Json.JsonSerializer.Deserialize<Rempart.Core.Models.StatusSnapshot>(System.Text.Json.JsonSerializer.Serialize(vm.Status))!;
        change(status);
        vm.ApplyStatus(status);
    }

    /// <summary>Mémoire à chaque moment : accueil, survol, bastion, pages, fenêtre rangée puis rouverte. « utile » : après un ménage forcé.</summary>
    private static void MeasureMemory(MainWindow window, MainViewModel vm, string directory)
    {
        var report = new List<string>();
        var me = System.Diagnostics.Process.GetCurrentProcess();
        void Note(string moment)
        {
            me.Refresh();
            var info = GC.GetGCMemoryInfo(GCKind.Any);
            report.Add($"{moment,-34} : {me.PrivateMemorySize64 >> 20,4} Mo (affichés dans Windows : {me.WorkingSet64 >> 20} Mo) ; .NET {GC.GetTotalMemory(false) >> 20} Mo d'objets, {info.TotalCommittedBytes >> 20} Mo réservés");
        }

        Note("au lancement");
        (window.Width, window.Height) = (1920, 1040); // plein écran courant
        vm.CurrentPageKey = "dashboard";
        Live(4000);
        Note("accueil, 4 s");
        Live(3000);
        Note("accueil, 7 s");
        // Des boucliers changent d'état : la citadelle est recomposée à chaque fois.
        foreach (string shield in new[] { Rempart.Core.Models.ShieldIds.Ransomware, Rempart.Core.Models.ShieldIds.Script, Rempart.Core.Models.ShieldIds.Ransomware, Rempart.Core.Models.ShieldIds.Script })
        {
            ChangeStatus(vm, s =>
            {
                var one = s.Shields.First(x => x.Id == shield);
                one.Enabled = !one.Enabled;
                one.Status = one.Enabled ? Rempart.Core.Models.ShieldStatus.Active : Rempart.Core.Models.ShieldStatus.Disabled;
            });
            Live(1200);
        }

        Live(4000);
        Note("après 4 changements, 4 s");
        var closeUp = Descendants(window).OfType<Views.CitadelCloseUp>().First();
        closeUp.Open(3);
        Live(2500);
        Note("devant la forge");
        closeUp.Back(all: true);
        Live(6000);
        Note("de retour, 6 s");
        foreach (string page in new[] { "scan", "protection", "activity", "firewall", "threats", "settings", "dashboard" })
        {
            vm.CurrentPageKey = page;
            Live(500);
        }

        Live(5000);
        Note("après sept pages, 5 s");
        window.ReallyClose = false;
        window.SleepAfter = TimeSpan.FromMilliseconds(500);
        window.Close();
        Live(5000);
        Note("fenêtre rangée, 5 s");
        window.ShowForMeasure();
        Live(4000);
        Note("rouverte, 4 s");
        Render(window, Path.Combine(directory, "rouverte-accueil.png"));
        // Rangée devant un bastion : elle doit se rouvrir au même endroit.
        Descendants(window).OfType<Views.CitadelCloseUp>().First().Open(3);
        Live(2500);
        Render(window, Path.Combine(directory, "bastion-avant.png"));
        window.Close();
        Live(1500);
        window.ShowForMeasure();
        Live(2500);
        Render(window, Path.Combine(directory, "bastion-rouvert.png"));
        window.ReallyClose = true;
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        Note("après un ménage forcé");
        report.Add($"Dernier ménage : affichage arrêté {WindowMemory.LastPause.TotalMilliseconds:0.0} ms ; réglage économe : {GC.GetConfigurationVariables().GetValueOrDefault("GCConserveMem")}");
        File.WriteAllLines(Path.Combine(directory, "memoire.txt"), report);
    }

    private static void MeasureFlights(Window window, string directory)
    {
        var report = new List<string>();
        var me = System.Diagnostics.Process.GetCurrentProcess();
        // En cycles du processeur : le temps donné par Windows ignore les petits travaux calés sur son horloge, comme ceux-ci.
        QueryProcessCycleTime(me.Handle, out ulong idle);
        var spin = System.Diagnostics.Stopwatch.StartNew();
        while (spin.ElapsedMilliseconds < 300)
        {
        }

        QueryProcessCycleTime(me.Handle, out ulong busy);
        double perMillisecond = (busy - idle) / spin.Elapsed.TotalMilliseconds;
        double Cost(double milliseconds, Action<double>? frame = null)
        {
            QueryProcessCycleTime(me.Handle, out ulong before);
            var clock = System.Diagnostics.Stopwatch.StartNew();
            Live(milliseconds, frame);
            QueryProcessCycleTime(me.Handle, out ulong after);
            return (after - before) / clock.Elapsed.TotalMilliseconds / perMillisecond * 100;
        }

        double Megabytes()
        {
            me.Refresh();
            return me.PrivateMemorySize64 / 1048576.0;
        }

        Live(2500);
        Views.CitadelLife.AlwaysLive = false;
        CitadelMotion.Pause(true);
        double still = Cost(5000);
        CitadelMotion.Pause(false);
        Views.CitadelLife.AlwaysLive = true;
        CitadelMotion.Pause(false);
        // Les premières secondes d'un programme coûtent dix fois plus (code compilé à la volée) : la mesure juste est la dernière ligne.
        report.Add($"Accueil immobile : {still:F1} % d'un coeur ; garnison animée : {Cost(5000):F1} % ; mémoire {Megabytes():F0} Mo");
        var closeUp = Descendants(window).OfType<Views.CitadelCloseUp>().First();
        void Watch(string name, Action start, double milliseconds)
        {
            var times = new List<double>();
            double peak = 0;
            int missed = Views.CitadelCloseUp.Missed;
            start();
            double cost = Cost(milliseconds, t =>
            {
                if (times.Count == 0 || t > times[^1])
                {
                    times.Add(t);
                }

                peak = Math.Max(peak, times.Count % 20 == 0 ? Megabytes() : 0);
            });
            var gaps = times.Zip(times.Skip(1), (a, b) => b - a).OrderBy(g => g).ToList();
            report.Add($"{name} : {Views.CitadelCloseUp.Missed - missed} en retard, {times.Count * 1000 / milliseconds:F0} images/s, médiane {gaps[gaps.Count / 2]:F1} ms, 99 % sous {gaps[(int)(gaps.Count * 0.99)]:F1} ms, pire {gaps[^1]:F1} ms, {cost:F0} % d'un coeur, mémoire {peak:F0} Mo");
        }

        for (int round = 0; round < 2; round++)
        {
            Watch($"Vers la forge ({round + 1})", () => closeUp.Open(3), 1700);
            Live(400);
            Watch("Vers la poudrière", () => closeUp.Open(4), 2300);
            Live(400);
            Watch("Retour", () => closeUp.Back(all: true), 1500);
            Live(400);
        }

        closeUp.Open(6);
        Live(2500);
        string lives = string.Join(", ", Descendants(window).OfType<Views.CitadelLife>().Select(l => $"{(l.IsVisible ? "visible" : "cachée")}/{(l.IsLive ? "vivante" : "immobile")}"));
        report.Add($"Devant le donjon ({lives}), garnison animée : {Cost(4000):F1} % d'un coeur ; mémoire {Megabytes():F0} Mo");
        for (int i = 0; i < 3; i++)
        {
            Render(window, Path.Combine(directory, $"vol-donjon-{i}.png"));
            Live(700);
        }
        closeUp.Back(all: true);
        Live(2000);
        GC.Collect();
        report.Add($"De retour sur l'accueil : garnison animée {Cost(4000):F1} % d'un coeur, mémoire {Megabytes():F0} Mo");
        File.WriteAllLines(Path.Combine(directory, "vol.txt"), report);

        // Quelques instants, figés en image (la capture ralentit le vol : elle ne compte pas dans les mesures).
        int shot = 0;
        double next = 0;
        void Film(string name, Action start)
        {
            (shot, next) = (0, 0);
            start();
            Live(2300, t =>
            {
                if (t >= next && shot < 12)
                {
                    next = t + 110;
                    Render(window, Path.Combine(directory, $"vol-{name}-{shot++:00}.png"));
                }
            });
        }

        Film("aller", () => closeUp.Open(3));
        Film("retour", () => closeUp.Back(all: true));
        Live(800);
    }

    private static void Pump()
    {
        for (int i = 0; i < 4; i++)
        {
            Dispatcher.CurrentDispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
        }
    }

    private static void Render(Window window, string path) => RenderElement(window.Content as FrameworkElement, path);

    private static void RenderElement(FrameworkElement? root, string path)
    {
        if (root is null)
        {
            return;
        }

        root.UpdateLayout();
        var dpi = VisualTreeHelper.GetDpi(root);
        // REMPART_SNAPSHOT_SCALE=2 : captures en double résolution (site, écrans haute densité), rendu vectoriel net.
        double factor = double.TryParse(Environment.GetEnvironmentVariable("REMPART_SNAPSHOT_SCALE"), System.Globalization.NumberStyles.Float,
            System.Globalization.CultureInfo.InvariantCulture, out double f) && f is >= 1 and <= 4 ? f : 1;
        double scaleX = dpi.DpiScaleX * factor, scaleY = dpi.DpiScaleY * factor;
        // Une carte flottante garde une marge autour d'elle pour son ombre : elle fait partie de l'image.
        double fullWidth = root.ActualWidth + root.Margin.Left + root.Margin.Right, fullHeight = root.ActualHeight + root.Margin.Top + root.Margin.Bottom;
        int width = (int)Math.Ceiling(fullWidth * scaleX);
        int height = (int)Math.Ceiling(fullHeight * scaleY);
        var bitmap = new RenderTargetBitmap(width, height, 96 * scaleX, 96 * scaleY, PixelFormats.Pbgra32);
        var visual = new DrawingVisual();
        using (var dc = visual.RenderOpen())
        {
            dc.DrawRectangle(Res.Brush("Bg0Brush"), null, new Rect(0, 0, fullWidth, fullHeight));
            // Viewbox fixé à la fenêtre : un élément qui déborde (rogné à l'écran) ne doit pas rétrécir toute la capture.
            var bounds = new Rect(0, 0, fullWidth, fullHeight);
            dc.DrawRectangle(new VisualBrush(root) { Viewbox = bounds, ViewboxUnits = BrushMappingMode.Absolute, Stretch = Stretch.None }, null, bounds);
        }

        bitmap.Render(visual);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var stream = File.Create(path);
        encoder.Save(stream);
    }
}
