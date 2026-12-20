using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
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
