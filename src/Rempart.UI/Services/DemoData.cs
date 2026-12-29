using System;
using System.Collections.Generic;
using System.Linq;
using Rempart.Core.Models;
using Rempart.UI.ViewModels;

namespace Rempart.UI.Services;

/// <summary>Données de démonstration (option --demo) : permet de découvrir l'interface sans service installé.</summary>
public static class DemoData
{
    public static void Load(MainViewModel vm)
    {
        var now = DateTime.UtcNow;
        var status = new StatusSnapshot
        {
            State = ProtectionState.Protected,
            StateText = "Votre PC est protégé",
            Version = "0.1.0",
            Elevated = true,
            RunningAsService = true,
            RuleCount = 47 + 4827,
            YaraRuleCount = 4827,
            SignatureCount = 1,
            QuarantineCount = 3,
            RuleHold = new RuleHoldInfo
            {
                CheckedUtc = now.AddMinutes(-12), FilesChecked = 38_412, Complete = true, HeldRuleCount = 1, PendingCount = 1, TrustedCount = 2,
                Pending =
                {
                    new Rempart.Core.Engine.HeldFile
                    {
                        Path = @"C:\Users\Demo\AppData\Local\Programs\Atelier Photo\atelier-photo.exe",
                        Sha256 = "0f3c5a9e2b7d41c8a6e9f0b1d2c3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1",
                        Rules = { "YARA.SUSP_Packed_Installer_Demo" }, ScoreBefore = 15, ScoreAfter = 65, FoundUtc = now.AddMinutes(-12),
                        Descriptions = { ["YARA.SUSP_Packed_Installer_Demo"] = "Detects installers packed with an uncommon packer and an overlay larger than the program itself" }
                    }
                },
                Trusted =
                {
                    new Rempart.Core.Engine.TrustedRuleFile
                    {
                        Path = @"C:\Users\Demo\AppData\Local\Programs\Lecteur Audio\lecteur.exe",
                        Sha256 = "7a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9", Rule = "YARA.SUSP_Uncommon_Resource_Demo",
                        Description = "Detects programs that carry an encrypted resource in an uncommon section", AddedUtc = now.AddDays(-3),
                        ScoreBefore = 20, ScoreAfter = 55
                    },
                    new Rempart.Core.Engine.TrustedRuleFile
                    {
                        Path = @"C:\Users\Demo\AppData\Local\Programs\Lecteur Audio\lecteur.exe",
                        Sha256 = "7a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9", Rule = "YARA.SUSP_NoVersionInfo_Demo",
                        AddedUtc = now.AddDays(-3), ScoreBefore = 20, ScoreAfter = 55
                    }
                }
            },
            MemoryProgramCount = 214,
            MemoryStartedUtc = now.AddDays(-23),
            VigilanceFileCount = 37,
            Guardian = new GuardianInfo { Watched = 2, StartedUtc = now.AddDays(-4) },
            Adaptation = new Rempart.Core.Engine.Adapting.AdaptationInfo
            {
                Power = Rempart.Core.Engine.Adapting.PcPower.Puissant, Threads = 16, MemoryMB = 16 * 1024, Disk = Rempart.Core.Engine.Adapting.DiskKind.Ssd,
                Reason = "PC au calme : les sentinelles prennent de l'avance"
            },
            ResponseMode = ResponseMode.Automatic,
            Sensitivity = Sensitivity.Standard,
            StartedUtc = now.AddHours(-5),
            Stats = new Statistics
            {
                FilesScanned = 184_233,
                ThreatsBlocked = 7,
                ProcessesMonitored = 12_890,
                ConnectionsMonitored = 45_120,
                ScriptsAnalyzed = 3_021,
                LastQuickScanUtc = now.AddHours(-2),
                LastFullScanUtc = now.AddDays(-3),
                LastThreatUtc = now.AddMinutes(-42)
            },
            Shields = new List<ShieldInfo>
            {
                Shield(ShieldIds.FileSystem, "Protection des fichiers", "Analyse chaque fichier téléchargé, copié ou créé avant qu'il ne puisse être ouvert.", "Actif — 3 lecteur(s) surveillé(s)", 52_311, 3, (ShieldFacts.Drives, 3)),
                Shield(ShieldIds.Process, "Contrôle des processus", "Met en pause chaque programme inconnu au lancement, le temps de l'analyser. Bloque injections et usurpations.", "Actif — blocage au lancement (ETW noyau)", 12_890, 2),
                Shield(ShieldIds.Ransomware, "Anti-ransomware", "Fichiers leurres et analyse comportementale : arrête un chiffrement en cours en quelques fichiers.", "Actif — 6 leurres, comportement noyau surveillé", 418, 1, (ShieldFacts.Decoys, 6)),
                Shield(ShieldIds.Spyware, "Anti-espion", "Protège mots de passe, cookies, portefeuilles et mémoire de Windows contre les voleurs d'identifiants.", "Actif — identifiants, cookies, portefeuilles et LSASS protégés", 1_204, 1),
                Shield(ShieldIds.Script, "Protection des scripts", "Analyse en mémoire PowerShell, VBScript, JScript, macros et code .NET : bloque les attaques sans fichier.", "Actif — AMSI et PowerShell analysés en mémoire", 3_021, 0),
                Shield(ShieldIds.Network, "Pare-feu intelligent", "Surveille chaque connexion, bloque les applications et adresses dangereuses et empêche l'exfiltration.", "Actif — pare-feu WFP, 1 app(s) et 2 IP bloquée(s)", 45_120, 0, (ShieldFacts.BlockedApps, 1), (ShieldFacts.BlockedAddresses, 2)),
                Shield(ShieldIds.Persistence, "Démarrage automatique", "Surveille les clés Run, Winlogon, le dossier Démarrage et les autres emplacements de démarrage : annule les inscriptions malveillantes.", "Actif", 4, 0, (ShieldFacts.StartupEntries, 14), (ShieldFacts.TasksAndServices, 486)),
            },
            Alerts = new List<PendingAlert>
            {
                new()
                {
                    Kind = AlertKind.SuspendedProcess,
                    Severity = Severity.High,
                    Title = "facture-2026.exe a été mis en pause",
                    Detail = $"{StoryNarrative()} (Rempart:Behavior/AttackChain, score 79/100). Autorisez-le si vous lui faites confiance, sinon arrêtez-le.",
                    Path = @"C:\Users\Vous\Downloads\facture-2026.exe",
                    ProcessName = "facture-2026.exe",
                    Pid = 7412,
                    ThreatName = "Rempart:Behavior/AttackChain",
                    Score = 79,
                    CreatedUtc = now.AddMinutes(-1)
                },
                new()
                {
                    Kind = AlertKind.SuspiciousFile,
                    Severity = Severity.Medium,
                    Title = "Fichier suspect : outil-crack-v2.exe",
                    Detail = "Rempart:Heur/Suspicious.Multi (score 62/100). Exécutable compressé avec un empaqueteur et capacités d'injection de code.",
                    Path = @"C:\Users\Vous\Downloads\outil-crack-v2.exe",
                    ThreatName = "Rempart:Heur/Suspicious.Multi",
                    Score = 62,
                    CreatedUtc = now.AddMinutes(-3)
                }
            },
            EtwCounters = new Dictionary<string, long>
            {
                ["Processus"] = 48_211, ["Fichiers"] = 2_918_554, ["API sensibles"] = 77_310, ["AMSI"] = 3_021, ["PowerShell"] = 512, ["Erreurs de traitement"] = 0
            }
        };
        vm.ApplyStatus(status);
        vm.Protection.Citadel.Apply(new CitadelStatus
        {
            Active = true,
            Summary = "6 murs sur 7 au complet",
            Attempts = 2,
            Layers = new List<CitadelLayer>
            {
                new() { Id = "service", Name = "Service verrouillé", State = "ok", Detail = "Il refuse l'ordre d'arrêt, et un programme administrateur ne peut ni le modifier ni le supprimer." },
                new() { Id = "process", Name = "Processus blindé", State = "ok", Detail = "Le noyau retire aux autres programmes le droit de l'arrêter, de le figer ou d'y injecter du code." },
                new() { Id = "kernel", Name = "Pilote noyau", State = "ok", Detail = "Verrouille processus, fichiers et registre depuis le noyau, et refuse d'être déchargé." },
                new() { Id = "boot", Name = "Démarrage garanti", State = "ok", Detail = "Vérifié toutes les 10 secondes et réparé : service, pilote, détournements, icône." },
                new() { Id = "files", Name = "Fichiers et réglages scellés", State = "ok", Detail = "214 programmes suivis par empreinte ; réglages et exclusions remis en place s'ils sont modifiés." },
                new() { Id = "sensors", Name = "Surveillance sans angle mort", State = "ok", Detail = "Relancée toute seule si un programme tente de la couper. Relances : 1." },
                new() { Id = "code", Name = "Code de protection", State = "partial", Detail = "Aucun code : choisissez-en un pour que personne d'autre ne puisse désactiver Rempart." }
            },
            Events = new List<CitadelEvent>
            {
                new() { Utc = now.AddMinutes(-12), Title = "Surveillance rétablie", Detail = "La session de surveillance de Rempart avait été arrêtée. Elle a été relancée aussitôt." },
                new() { Utc = now.AddHours(-3), Title = "Démarrage automatique de Rempart rétabli", Detail = "Un programme avait désactivé le démarrage de la protection avec Windows." }
            }
        });

        var events = new List<ActivityEvent>
        {
            Ev(ActivityKind.System, Severity.Low, "Protection Rempart démarrée", "6/6 boucliers actifs — 4 874 règles (dont 4 827 YARA), 1 signature.", now.AddHours(-5)),
            Ev(ActivityKind.Scan, Severity.Low, "Analyse rapide terminée", "2 418 fichiers en 48 s — Aucune menace détectée", now.AddHours(-2)),
            Ev(ActivityKind.Spyware, Severity.Low, "Accès signé à Chrome (mots de passe / cookies) : 1Password.exe", "Éditeur : AgileBits Inc. Autorisé (logiciel signé).", now.AddMinutes(-74)),
            Ev(ActivityKind.Spyware, Severity.Low, "Accès signé à Chrome (mots de passe / cookies) : 1Password.exe", "Éditeur : AgileBits Inc. Autorisé (logiciel signé).", now.AddMinutes(-58)),
            Curl("notes.zip", now.AddMinutes(-54)), Curl("photos.zip", now.AddMinutes(-53)), Curl("cartes.zip", now.AddMinutes(-52)),
            Ev(ActivityKind.Network, Severity.Info, "Connexion : msedge.exe → 13.107.21.200:443", "TCP Établie", now.AddMinutes(-50)),
            Ev(ActivityKind.Detection, Severity.Critical, "Menace neutralisée : facture-mars.pdf.exe", "Rempart:Heur/DoubleExtension — mis en quarantaine.", now.AddMinutes(-42), ActionTaken.Quarantined, "Rempart:Heur/DoubleExtension"),
            Ev(ActivityKind.ProcessStart, Severity.Info, "Processus lancé : Code.exe", "\"C:\\Users\\Vous\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe\"", now.AddMinutes(-30)),
            Ev(ActivityKind.Detection, Severity.Critical, "Processus malveillant arrêté : powershell.exe", "Rempart:Downloader/PowerShell.HiddenEncoded — PowerShell lancé caché avec une commande encodée.", now.AddMinutes(-21), ActionTaken.Terminated, "Rempart:Downloader/PowerShell.HiddenEncoded"),
            Ev(ActivityKind.FileScan, Severity.Info, "Fichier analysé : setup-jeu.exe", "Sain — signé par Valve Corp.", now.AddMinutes(-15)),
            Ev(ActivityKind.Spyware, Severity.Low, "Accès signé à Chrome (mots de passe / cookies) : 1Password.exe", "Éditeur : AgileBits Inc. Autorisé (logiciel signé).", now.AddMinutes(-9)),
            Ev(ActivityKind.Network, Severity.High, "Réseau coupé : updater-x.exe", "Blocage automatique anti-exfiltration.", now.AddMinutes(-6), ActionTaken.NetworkBlocked),
            Ev(ActivityKind.Detection, Severity.Medium, "Fichier suspect : outil-crack-v2.exe", "Rempart:Heur/Suspicious.Multi", now.AddMinutes(-3), ActionTaken.Logged),
            Ev(ActivityKind.ProcessStart, Severity.Info, "Processus lancé : steam.exe", "\"C:\\Program Files (x86)\\Steam\\steam.exe\" -silent", now.AddMinutes(-2)),
            Ev(ActivityKind.FileScan, Severity.Info, "Fichier analysé : rapport-T3.docx", "Sain", now.AddMinutes(-1)),
        };
        foreach (var e in events)
        {
            vm.AddActivity(e);
        }

        DemoMonitor.Load(vm, now);

        vm.Quarantine.Set(new List<QuarantineItem>
        {
            new() { Id = "demo1", OriginalPath = @"C:\Users\Vous\Downloads\facture-mars.pdf.exe", ThreatName = "Rempart:Heur/DoubleExtension", Score = 85, Size = 482_304, Source = "Protection des fichiers", QuarantinedUtc = now.AddMinutes(-42), Category = ThreatCategory.Trojan, Sha256 = "9f2c1e5b7a4d3c2b1a0f9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b" },
            new() { Id = "demo2", OriginalPath = @"C:\Users\Vous\AppData\Local\Temp\svchost.exe", ThreatName = "Rempart:Trojan/Masquerade.SystemProcess", Score = 95, Size = 1_204_224, Source = "Blocage au lancement", QuarantinedUtc = now.AddDays(-1), Category = ThreatCategory.Trojan },
            new() { Id = "demo3", OriginalPath = @"C:\Users\Vous\Downloads\rempart-test-104512.txt", ThreatName = "Rempart:Test/RempartTestFile", Score = 100, Size = 136, Source = "Protection des fichiers", QuarantinedUtc = now.AddDays(-2), Category = ThreatCategory.Test },
        });

        vm.Rules.SetData(new List<Exclusion>
        {
            new() { Type = ExclusionType.Folder, Value = @"D:\Jeux\*", Note = "Bibliothèque de jeux", CreatedUtc = now.AddDays(-10) },
            new() { Type = ExclusionType.Process, Value = "obs64.exe", Note = "Capture vidéo", CreatedUtc = now.AddDays(-4) },
        });

        vm.Scan.OnProgress(new ScanProgress
        {
            ScanId = "demo",
            Kind = ScanKind.Quick,
            State = ScanState.Completed,
            TotalFiles = 2418,
            FilesScanned = 2418,
            ThreatsFound = 2,
            ElapsedSeconds = 48,
            StartedUtc = now.AddHours(-2),
            Message = "2 élément(s) détecté(s)",
            Results = new List<ScanResult>
            {
                new() { Path = @"C:\Users\Vous\Downloads\facture-mars.pdf.exe", Verdict = Verdict.Malicious, Score = 85, ThreatName = "Rempart:Heur/DoubleExtension", Action = ActionTaken.Quarantined },
                new() { Path = @"C:\Users\Vous\Downloads\outil-crack-v2.exe", Verdict = Verdict.Suspicious, Score = 62, ThreatName = "Rempart:Heur/Suspicious.Multi" },
            }
        });
    }

    private static ShieldInfo Shield(string id, string name, string description, string text, long events, long threats,
        params (string Name, long Value)[] facts) => new()
    {
        Id = id,
        Name = name,
        Description = description,
        Enabled = true,
        Status = ShieldStatus.Active,
        StatusText = text,
        EventsProcessed = events,
        ThreatsBlocked = threats,
        Facts = facts.ToDictionary(f => f.Name, f => f.Value)
    };

    /// <summary>Récit d'un fil d'attaque, composé par le vrai moteur (même format que dans le service).</summary>
    private static string StoryNarrative()
    {
        var t = new DateTime(2026, 12, 15, 9, 0, 0, DateTimeKind.Utc);
        var book = new Rempart.Core.Engine.Story.StoryBook(n => n.Pid == 1, () => t);
        string image = @"C:\Users\Vous\Downloads\facture-2026.exe";
        book.Launch(1, 0, @"C:\Windows\explorer.exe", t.AddHours(-1), null);
        book.Launch(7412, 1, image, t, null);
        var scan = new ScanResult { Kind = FileKind.PE, Trust = TrustLevel.Unsigned, Score = 50 };
        scan.Findings.Add(new ThreatFinding("ML.PE", "Rempart:AI/Program.Suspicious", ThreatCategory.Heuristic, 50,
            "Le modèle de détection juge ce programme suspect (confiance 98,1 %) · Aucune signature numérique : on ne sait pas qui l'a fabriqué"));
        var facts = Rempart.Core.Engine.Story.StoryStages.FromLaunch(t, 7412, image, null, null, scan);
        int pid = 7413;
        foreach (string exe in new[] { "whoami", "ipconfig", "systeminfo", "tasklist", "net" })
        {
            t = t.AddSeconds(2);
            string args = exe switch { "ipconfig" => " /all", "net" => " user", _ => "" };
            book.Launch(pid, 7412, $@"C:\Windows\System32\{exe}.exe", t, exe + args);
            facts.AddRange(Rempart.Core.Engine.Story.StoryStages.FromLaunch(t, pid++, $@"C:\Windows\System32\{exe}.exe", exe + args, null, null));
        }

        facts.Add(new Rempart.Core.Engine.Story.StoryFact(t.AddSeconds(5), 7412, "facture-2026.exe", Rempart.Core.Engine.Story.AttackStage.Persistence, 30,
            "AUTOSTART", "facture-2026.exe s'est inscrit lui-même au démarrage de Windows"));
        string narrative = "";
        foreach (var fact in facts)
        {
            narrative = book.Add(fact)?.Narrative ?? narrative;
        }

        return narrative;
    }

    private static ActivityEvent Curl(string file, DateTime when) => new()
    {
        Kind = ActivityKind.Network, Severity = Severity.Low, Title = "Sous surveillance : curl.exe", TimestampUtc = when, Action = ActionTaken.Logged,
        Detail = $"Curl télécharge « {file} ». Demandé par Code.exe. Commande : \"C:\\Windows\\System32\\curl.exe\" -L -o {file} https://example.com/{file}",
        ThreatName = "Rempart:Tool/Curl.Download", Subject = "CMD.TOOL.Curl.Download < Code.exe"
    };

    private static ActivityEvent Ev(ActivityKind kind, Severity severity, string title, string? detail, DateTime when,
        ActionTaken action = ActionTaken.None, string? threat = null) => new()
    {
        Kind = kind,
        Severity = severity,
        Title = title,
        Detail = detail,
        TimestampUtc = when,
        Action = action,
        ThreatName = threat
    };
}
