using Rempart.Core.Engine;
using Rempart.Core.Engine.Investigation;
using Rempart.Core.Models;
using Rempart.Service.Shields;

namespace Rempart.Service.Cli;

/// <summary>
/// Cerveau 7, « Vigilance » : moments à risque (ouverture, enfants, service Windows Installer, fin de fenêtre), généalogie des
/// fichiers (suivi, renommage, plafonds, oubli après 7 jours, enregistrement), ce que l'enquête et l'analyse en font. Aucun
/// programme n'est lancé : numéros de processus et dates inventés, fichiers inoffensifs dans un dossier temporaire.
/// </summary>
internal static class VigilanceTests
{
    public static void Run(ScanEngine engine, ScanOptions options, Action<string, bool, string> truth)
    {
        var now = DateTime.UtcNow;
        const string Folder = @"C:\Users\u\AppData\Local\Atelier\";

        // Fichiers suivis : ce qui s'exécute ou se charge, pas les données ordinaires.
        truth("Vigilance : fichiers suivis",
            Vigilance.IsWorthTracking(Folder + "outil.exe") && Vigilance.IsWorthTracking(Folder + "main.py") && Vigilance.IsWorthTracking(Folder + "charge.dat") &&
            Vigilance.IsWorthTracking(Folder + "sansextension") && Vigilance.IsWorthTracking(Folder + "lien.lnk") && Vigilance.IsWorthTracking(Folder + "script.a3x"),
            "programme, script Python ou AutoIt, charge .dat, fichier sans extension, raccourci");
        truth("Vigilance : données ordinaires ignorées",
            !Vigilance.IsWorthTracking(Folder + "photo.png") && !Vigilance.IsWorthTracking(Folder + "notes.txt") && !Vigilance.IsWorthTracking(Folder + ".gitignore") &&
            !Vigilance.IsWorthTracking(Folder), "images, textes, réglages, dossiers");

        // Moment ouvert par un programme venu d'Internet ; son enfant en fait partie, un inconnu non.
        var v = new Vigilance();
        v.Open(1000, RiskKind.Program, @"C:\Users\u\Downloads\setup, final.exe", now);
        v.Join(1001, 1000, now.AddSeconds(2));
        bool kept = v.NoteNewFile(1000, Folder + "outil.exe", now.AddSeconds(3)) && v.NoteNewFile(1001, Folder + "charge.dat", now.AddSeconds(4));
        bool stranger = v.NoteNewFile(2000, Folder + "autre.exe", now.AddSeconds(4));
        bool data = v.NoteNewFile(1000, Folder + "image.png", now.AddSeconds(5));
        var lineage = v.Recall(Folder + "OUTIL.EXE", now.AddMinutes(1));
        truth("Vigilance : fichier déposé par un programme venu d'Internet", kept && !stranger && !data && lineage is { Kind: RiskKind.Program } &&
              lineage.Clue == "déposé par le programme « setup final.exe » venu d'Internet",
            lineage?.Clue ?? "rien");
        truth("Vigilance : l'enfant du programme hérite du moment", v.Recall(Folder + "charge.dat", now.AddMinutes(1)) is { Source: "setup final.exe" } &&
              v.IsWatched(1001, now.AddMinutes(1)) && !v.IsWatched(2000, now), "même source, même fenêtre");
        truth("Vigilance : phrase pour l'analyse", lineage?.Sentence == "Déposé par le programme « setup final.exe » venu d'Internet.", lineage?.Sentence ?? "rien");

        // Fin de la fenêtre : plus rien n'est retenu, le moment est refermé.
        bool late = v.NoteNewFile(1000, Folder + "tard.exe", now + Vigilance.MomentWindow + TimeSpan.FromSeconds(1));
        truth("Vigilance : moment refermé après 30 minutes", !late && !v.IsWatched(1000, now + Vigilance.MomentWindow + TimeSpan.FromSeconds(2)),
            "les fichiers créés ensuite ne sont plus rattachés");

        // Le programme se ferme, Windows redonne son numéro à un autre : celui-ci n'hérite de rien. Annoncé deux fois, le même garde son moment.
        var reuse = new Vigilance();
        reuse.Open(2500, RiskKind.Script, @"C:\Users\u\Downloads\recette.ps1", now);
        reuse.Renew(2500, now.AddSeconds(-1));
        bool same = reuse.IsWatched(2500, now.AddSeconds(5));
        reuse.Join(2501, 2500, now.AddSeconds(6));
        reuse.Renew(2501, now.AddMinutes(3));
        truth("Vigilance : numéro repris par un autre programme", same && !reuse.NoteNewFile(2501, Folder + "a-moi.ps1", now.AddMinutes(3)) &&
              reuse.Recall(Folder + "a-moi.ps1", now.AddMinutes(4)) is null && reuse.IsWatched(2500, now.AddMinutes(4)), "la provenance ne passe pas d'un programme fermé à un autre");

        // Installation MSI : le service Windows Installer (pas un enfant) travaille pour elle.
        v.Open(3000, RiskKind.Installer, @"C:\Users\u\Downloads\outil.msi", now);
        bool service = v.JoinInstallation(3100, now.AddSeconds(5));
        v.NoteNewFile(3100, Folder + "service.exe", now.AddSeconds(6));
        truth("Vigilance : fichier déposé par le service Windows Installer", service &&
              v.Recall(Folder + "service.exe", now) is { Kind: RiskKind.Installer, Clue: "déposé par l'installateur « outil.msi » venu d'Internet" },
            "rattaché à l'installation MSI en cours");

        // Archive : renommage suivi ; oubli après 7 jours.
        v.Open(4000, RiskKind.Archive, @"C:\Users\u\Downloads\jeu.zip", now);
        v.NoteNewFile(4000, Folder + "lanceur.tmp", now);
        v.Rename(Folder + "lanceur.tmp", Folder + "lanceur.exe");
        truth("Vigilance : la généalogie suit le renommage", v.Recall(Folder + "lanceur.tmp", now) is null &&
              v.Recall(Folder + "lanceur.exe", now) is { Clue: "sorti de l'archive « jeu.zip » venue d'Internet" }, "« a.tmp » renommé « a.exe »");
        truth("Vigilance : oubliée après 7 jours", v.Recall(Folder + "lanceur.exe", now + Vigilance.LineageMemory + TimeSpan.FromHours(1)) is null,
            "un fichier ancien n'est plus une livraison du jour");

        // Fin d'un téléchargement : le nom provisoire du navigateur suffit, même si Windows ne pose plus la marque du Web.
        var web = new Vigilance();
        foreach (string partial in new[] { ".crdownload", ".opdownload", ".part", ".partial" })
        {
            web.Rename(Folder + "outil" + partial, Folder + "outil-" + partial[1..] + ".exe", now);
        }

        web.Rename(Folder + "Non confirmé 482913.crdownload", Folder + "jeu.7z", now);
        truth("Vigilance : téléchargement terminé, sans marque du Web", web.FileCount == 5 && web.IsDirty &&
              web.Recall(Folder + "jeu.7z", now) is { Kind: RiskKind.Download, Clue: "téléchargé d'Internet", Sentence: "Téléchargé d'Internet." } &&
              web.Recall(Folder + "OUTIL-CRDOWNLOAD.EXE", now.AddHours(3)) is not null, "Chrome, Edge, Opera, Firefox, JDownloader : programmes et archives");
        web.Rename(Folder + "photo.jpg.crdownload", Folder + "photo.jpg", now);
        web.Rename(Folder + "film.mp4.part", Folder + "film.mp4", now);
        web.Rename(Folder + "brouillon.tmp", Folder + "projet.exe", now);
        web.Rename(Folder + "ancien.exe", Folder + "nouveau.exe", now);
        web.Rename(Folder + "a.tmp", Folder + "a.exe.crdownload", now);
        truth("Contre-épreuve : photo, film, fichier compilé ou simple renommage ne sont pas retenus", web.FileCount == 5,
            "ni ce que l'utilisateur regarde, ni ce qu'il fabrique");
        web.Rename(Folder + "jeu.7z", Folder + "jeu (1).7z", now);
        truth("Vigilance : un téléchargement renommé garde son origine", web.Recall(Folder + "jeu (1).7z", now) is { Kind: RiskKind.Download } && web.FileCount == 5,
            "la généalogie suit");

        // Plafond par moment : une énorme extraction ne remplit pas la mémoire.
        var big = new Vigilance();
        big.Open(5000, RiskKind.Archive, "enorme.7z", now);
        int recorded = Enumerable.Range(0, Vigilance.MaxFilesPerMoment + 50).Count(i => big.NoteNewFile(5000, $@"{Folder}f{i}.dll", now));
        truth("Vigilance : plafond par moment", recorded == Vigilance.MaxFilesPerMoment && big.FileCount == Vigilance.MaxFilesPerMoment,
            $"{recorded} fichiers retenus au plus pour une même extraction");

        // Chemin qui parle de lui-même.
        truth("Vigilance : pièce jointe d'un e-mail", Vigilance.PathClue(@"C:\Users\u\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\AB12CD34\facture.exe") is
              { Weight: Detective.DecisiveOrigin, Text: "pièce jointe d'un e-mail" } && Vigilance.PathClue(Environment.SystemDirectory + @"\notepad.exe") is null,
            "aussi décisif qu'Internet ; un dossier ordinaire ne dit rien");

        // Arguments des programmes d'extraction et de msiexec.
        truth("Vigilance : noms d'archives", ProcessShield.IsArchiveName("a.zip") && ProcessShield.IsArchiveName("a.part1.rar") && ProcessShield.IsArchiveName("a.r01") &&
              ProcessShield.IsArchiveName("a.7z") && !ProcessShield.IsArchiveName("a.exe") && !ProcessShield.IsArchiveName("a.rtf"), "zip, rar en plusieurs parties, 7z");

        string folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Rempart-Vigilance-" + Environment.ProcessId);
        var previousHook = ScanEngine.LineageOf;
        try
        {
            Directory.CreateDirectory(folder);
            string msi = Path.Combine(folder, "outil.msi");
            File.WriteAllBytes(msi, new byte[16]);
            ScanResult Installer(Verdict verdict, int score) => new() { Path = msi, Verdict = verdict, Score = score, ThreatName = "Rempart:Essai", Findings = { new ThreatFinding("ESSAI", "Rempart:Essai", ThreatCategory.Backdoor, score, "essai") } };
            truth("Installateur suspect mis en pause au lancement", ProcessShield.PackageFinding(Installer(Verdict.Clean, 45)) is null && ProcessShield.PackageFinding(Installer(Verdict.Suspicious, 54)) is { Score: 54 } &&
                  ProcessShield.PackageFinding(Installer(Verdict.Malicious, 82)) is { Score: >= 85 }, "sain : rien ; suspect : pause ; malveillant : arrêt");
            truth("Vigilance : paquet désigné à msiexec", ProcessShield.PackageArgument($"\"C:\\Windows\\System32\\msiexec.exe\" /i \"{msi}\" /qn") == msi &&
                  ProcessShield.PackageArgument("msiexec.exe /x {12345678-1234-1234-1234-123456789012} /qn") is null, "« /i paquet.msi » ; une désinstallation n'en a pas");

            // Enregistrement et relecture.
            string file = Path.Combine(folder, "vigilance.json");
            var saved = new Vigilance();
            saved.Open(6000, RiskKind.Script, @"C:\Users\u\Downloads\facture.js", now);
            saved.NoteNewFile(6000, Folder + "relais.exe", now);
            saved.Open(6001, RiskKind.Archive, "vieille.zip", now.AddDays(-10));
            saved.NoteNewFile(6001, Folder + "ancien.exe", now.AddDays(-10));
            saved.Rename(Folder + "recu.exe.crdownload", Folder + "recu.exe", now);
            saved.Save(file, now);
            var loaded = Vigilance.Load(file, now.AddMinutes(5));
            truth("Vigilance : enregistrée puis relue", !saved.IsDirty && loaded.FileCount == 2 && loaded.Recall(Folder + "recu.exe", now) is { Kind: RiskKind.Download } &&
                  loaded.Recall(Folder + "relais.exe", now) is { Kind: RiskKind.Script, Clue: "déposé par le script « facture.js » venu d'Internet" },
                "les généalogies de plus de 7 jours ne sont pas gardées");

            // Enquête : un programme déposé par un programme venu d'Internet, sans marque du Web, garde sa provenance.
            string payload = Path.Combine(folder, "relais.exe");
            File.WriteAllBytes(payload, new byte[64]);
            var watch = new Vigilance();
            watch.Open(7000, RiskKind.Program, @"C:\Users\u\Downloads\installe-moi.exe", now);
            watch.NoteNewFile(7000, payload, now);

            CaseFile Case(Vigilance? brain)
            {
                var c = new CaseFile("relais.exe", payload, running: true).Add(Lens.Content, 45, "Capacités d'injection dans un autre programme.");
                ProcessShield.Provenance(c, payload, null, script: false, brain);
                return c;
            }

            var (malicious, suspicious) = (80, 50);
            var with = Detective.Judge(Case(watch), malicious, suspicious);
            var without = Detective.Judge(Case(null), malicious, suspicious);
            truth($"Vigilance : enquête avec la généalogie ({with.Ruling}, {with.Weight})", with.Ruling == Ruling.Pause &&
                  with.Report.Contains("déposé par le programme « installe-moi.exe » venu d'Internet", StringComparison.Ordinal),
                "la provenance retrouvée confirme la piste du contenu : mis en pause");
            truth($"Vigilance : même enquête sans le cerveau ({without.Ruling}, {without.Weight})", without.Ruling < Ruling.Alert,
                "sans provenance connue, la piste seule ne suffit pas");

            var old = new Vigilance();
            old.Open(7100, RiskKind.Program, "installe-moi.exe", now.AddDays(-2));
            old.NoteNewFile(7100, payload, now.AddDays(-2));
            var aged = Detective.Judge(Case(old), malicious, suspicious);
            truth($"Vigilance : généalogie de 2 jours, simple contexte ({aged.Ruling})", aged.Ruling < Ruling.Pause,
                "elle n'est plus décisive : pas de pause sur cette seule piste");

            var alone = new CaseFile("relais.exe", payload, running: true);
            ProcessShield.Provenance(alone, payload, null, script: false, watch);
            truth("Vigilance : la provenance seule ne condamne jamais", Detective.Judge(alone, malicious, suspicious).Ruling < Ruling.Alert,
                "aucune piste de contenu, de lancement ni de comportement");

            // Analyse d'un fichier : la généalogie compte comme la marque du Web (contexte, une seule fois).
            string script = Path.Combine(folder, "relais.ps1");
            // Calculs sans effet, écrits comme le font les scripts camouflés : inoffensif, et aucun autre antivirus n'y touche
            // (l'imitation de téléchargeur utilisée avant était effacée par Defender avant d'être lue).
            File.WriteAllText(script, string.Concat(Enumerable.Range(1, 60).Select(k => $"$v{k} = ([int]((((0x{k * 7919:X}L) + {k + 400}L + {k + 90}L) - {k + 90}L - {k + 400}L)))\r\n")));
            var scriptLineage = new Lineage(RiskKind.Archive, "colis.zip", now);
            var fresh = new ScanOptions
            {
                MaliciousThreshold = options.MaliciousThreshold, SuspiciousThreshold = options.SuspiciousThreshold, UseCache = false,
                UseBrain = options.UseBrain, UseScriptBrain = options.UseScriptBrain
            };
            ScanEngine.LineageOf = p => p.Equals(script, StringComparison.OrdinalIgnoreCase) ? scriptLineage : null;
            var scanned = engine.ScanFile(script, fresh);
            ScanEngine.LineageOf = null;
            var plain = engine.ScanFile(script, fresh);
            bool context = scanned.Findings.Any(f => f.RuleId == "CTX.LINEAGE" && f.Description == "Sorti de l'archive « colis.zip » venue d'Internet.");
            truth($"Vigilance : analyse d'un script sorti d'une archive venue d'Internet ({plain.Score} → {scanned.Score})",
                context && plain.Findings.All(f => f.RuleId != "CTX.LINEAGE") && scanned.Findings.Count(f => f.RuleId.StartsWith("CTX.", StringComparison.Ordinal)) <=
                plain.Findings.Count(f => f.RuleId.StartsWith("CTX.", StringComparison.Ordinal)) + 1,
                "contexte « venu d'Internet » ajouté une fois, sans la marque du Web");
        }
        finally
        {
            ScanEngine.LineageOf = previousHook;
            try
            {
                Directory.Delete(folder, recursive: true);
            }
            catch
            {
                // dossier de test : tant pis
            }
        }
    }
}
