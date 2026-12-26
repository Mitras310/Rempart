using Rempart.Core.Engine.Investigation;
using Rempart.Core.Models;
using Rempart.Service.Shields;

namespace Rempart.Service.Cli;

/// <summary>
/// Le détective (centre de décision, 2e partie) : dossiers inventés, sans aucun fichier dangereux. Chaque vérité dit ce
/// qu'un enquêteur sérieux ferait — y compris ne rien faire de plus quand un alibi tient ou qu'un indice reste seul.
/// Les mots sensibles des commandes sont découpés (S) pour que ce programme ne contienne aucun motif d'attaque complet.
/// </summary>
internal static class DetectiveTests
{
    private static string S(params string[] parts) => string.Concat(parts);

    public static void Run(Action<string, bool, string> truth)
    {
        const int malicious = 80, suspicious = 50;
        Conclusion Judge(CaseFile f) => Detective.Judge(f, malicious, suspicious);

        // Provenance complète d'un fichier arrivé d'Internet aujourd'hui (plafonnée à 25).
        CaseFile FromInternet(CaseFile f) => f
            .Add(Lens.Origin, 15, "venu d'Internet (marque du Web)")
            .Add(Lens.Origin, 5, "rangé dans un dossier à risque (Téléchargements ou Temp)")
            .Add(Lens.Origin, 5, "sans signature numérique : on ne sait pas qui l'a fabriqué")
            .Add(Lens.Origin, 5, "arrivé il y a moins de 24 heures");

        CaseFile Brain(bool running) => FromInternet(new CaseFile("facture.exe", @"C:\Users\u\Downloads\facture.exe", running)
            .Add(Lens.Content, 50, "Le modèle de détection reconnaît l'allure d'un programme malveillant (confiance 99,6 %) · Sections inhabituelles"));

        // 1. Témoin unique (le modèle) + provenance, pendant qu'il s'exécute : pause et question, jamais un arrêt.
        var paused = Judge(Brain(running: true));
        truth("Détective : avis du modèle + venu d'Internet, lancé → pause", paused.Ruling == Ruling.Pause,
            "un seul témoin dur, confirmé par sa provenance : réversible, l'utilisateur décide");
        truth("Détective : le rapport dit pistes, alibi et conclusion",
            paused.Report.StartsWith("Enquête sur « facture.exe »", StringComparison.Ordinal) && paused.Report.Contains(" · Contenu : Le modèle", StringComparison.Ordinal) &&
            !paused.Report.Contains("Sections inhabituelles", StringComparison.Ordinal) && paused.Report.Contains(" · Provenance : venu d'Internet", StringComparison.Ordinal) &&
            paused.Report.Contains(Detective.NoAlibi, StringComparison.Ordinal) && paused.Report.Contains("mis en pause", StringComparison.Ordinal),
            "phrases courtes séparées par « · », raisons détaillées laissées à l'alerte d'origine");

        // 1 bis. Doute du modèle d'avant, que le nouveau n'a pas confirmé : muet seul, il compte à côté d'une autre piste, sans jamais condamner.
        CaseFile Doubted(int execution)
        {
            var file = FromInternet(new CaseFile("outil.exe", @"C:\Users\u\Downloads\outil.exe", running: true) { Doubt = "Le modèle de détection juge ce programme suspect (confiance 99 %)" });
            return file.Add(Lens.Execution, execution, "programme non reconnu, téléchargé à l'instant, puis lancé");
        }

        truth("Détective : doute seul, venu d'Internet → rien de plus", Judge(Doubted(0)).Ruling < Ruling.Alert, "la correction du modèle garde son effet");
        var question = Judge(Doubted(35));
        truth("Détective : doute + lancement suspect → pause, jamais un arrêt", question.Ruling == Ruling.Pause && question.Report.Contains("Contenu : Le modèle", StringComparison.Ordinal),
            $"{question.Ruling} ({question.Weight})");
        truth("Détective : doute, puis un comportement → pause", Judge(Doubted(0).With(Lens.Behaviour, 40, "injecte du code dans un autre programme")).Ruling == Ruling.Pause, "le doute suit le dossier rouvert");

        // 1 ter. Code caché en mémoire : rien seul, une question dans un programme d'Internet dont le fichier a déjà un vrai défaut, jamais un arrêt.
        const string Hidden = "garde en mémoire 1 zone(s) de code qui n'appartiennent à aucun fichier (200 Ko)";
        CaseFile Homemade(int content, bool flawed) => FromInternet(new CaseFile("outil.exe", @"C:\Users\u\Downloads\outil.exe", running: true) { Flawed = flawed }
            .Add(Lens.Content, content, "Signé avec un certificat que son auteur s'est fabriqué lui-même quelques jours plus tôt : aucune autorité ne dit qui il est."));
        Conclusion Memory(CaseFile f) => Detective.JudgeHiddenCode(f, Hidden, 80, 50);
        truth("Détective : certificat fait maison seul → pas de question", Judge(Homemade(25, true)).Ruling < Ruling.Pause, "un indice de 25 points ne suffit pas");
        var secondWitness = Memory(Homemade(25, true));
        truth("Détective : certificat fait maison + code caché en mémoire → pause", secondWitness.Ruling == Ruling.Pause && secondWitness.Report.Contains("Comportement : ", StringComparison.Ordinal), $"{secondWitness.Ruling} ({secondWitness.Weight})");
        truth("Détective : défaut plus lourd + code caché → toujours une pause, jamais un arrêt", Memory(Homemade(45, true)).Ruling == Ruling.Pause, "la question, pas la quarantaine");
        truth("Détective : petites bizarreries additionnées + code caché → rien", Memory(Homemade(35, false)).Ruling == Ruling.None, "114 programmes sains sur 998 sont dans ce cas");
        truth("Détective : programme ancien, ou d'un éditeur reconnu, + code caché → rien",
            Memory(Homemade(25, true).Excuse(AlibiStrength.Weak, "présent sur ce PC depuis 60 jours")).Ruling == Ruling.None &&
            Memory(Homemade(25, true).Excuse(AlibiStrength.Strong, "signé par un éditeur reconnu (Exemple SARL)")).Ruling == Ruling.None, "l'alibi compte");
        truth("Détective : programme qui ne vient pas d'Internet + code caché → rien",
            Memory(new CaseFile("outil.exe", @"D:\projets\outil.exe", running: true) { Flawed = true }.Add(Lens.Content, 25, "défaut")).Ruling == Ruling.None, "outil fabriqué sur ce PC");

        // 2. Même dossier à l'arrivée (rien ne s'exécute) : le détective n'en fait pas plus que l'alerte.
        truth("Détective : même dossier à l'arrivée → alerte seulement", Judge(Brain(running: false)).Ruling == Ruling.Alert,
            "un fichier qui dort n'est pas mis en pause");

        // 3. Alibis.
        var signed = Brain(running: true).Excuse(AlibiStrength.Strong, "signé par un éditeur reconnu (Exemple SARL)");
        var signedVerdict = Judge(signed);
        truth("Détective : éditeur reconnu → l'alibi l'emporte (alerte)", signedVerdict.Ruling == Ruling.Alert &&
            signedVerdict.Report.Contains("Alibi : signé par un éditeur reconnu", StringComparison.Ordinal) &&
            signedVerdict.Report.Contains("l'alibi l'emporte", StringComparison.Ordinal), "la provenance ne compte plus, aucune pause");
        var settled = Brain(running: true).Excuse(AlibiStrength.Weak, "présent sur ce PC depuis 200 jours");
        truth("Détective : présent depuis 200 jours → pas de pause", Judge(settled).Ruling == Ruling.Alert,
            "ce n'est pas une livraison du jour : la provenance ne compte plus");
        truth("Détective : signé Microsoft → rien", Judge(Brain(running: true).Excuse(AlibiStrength.Absolute, "signé par Microsoft")).Ruling == Ruling.None,
            "alibi absolu");
        truth("Détective : approuvé par vous → rien", Judge(Brain(running: true).Excuse(AlibiStrength.Absolute, "approuvé par vous")).Ruling == Ruling.None,
            "la décision de l'utilisateur est respectée");

        // 4. Bibliothèque lancée par rundll32 depuis Téléchargements.
        CaseFile Library(int content) => FromInternet(new CaseFile("a1b2.dll", @"C:\Users\u\Downloads\a1b2.dll", running: true)
            .Add(Lens.Content, content, "Le modèle de détection juge ce programme suspect (confiance 98 %)")
            .Add(Lens.Execution, 45, "rundll32 charge une bibliothèque d'un dossier ordinaire (a1b2.dll)"));
        var stopped = Judge(Library(50));
        truth("Détective : bibliothèque soupçonnée + lancée par rundll32 → arrêt", stopped.Ruling == Ruling.Stop &&
            stopped.Report.Contains("3 pistes indépendantes concordent", StringComparison.Ordinal) &&
            stopped.Report.Contains(" · Lancement : rundll32 charge", StringComparison.Ordinal),
            "deux témoins durs indépendants (contenu, lancement) + provenance : arrêt et quarantaine de la bibliothèque");
        truth("Détective : bibliothèque non soupçonnée venue d'Internet, lancée par rundll32 → pause", Judge(Library(0)).Ruling == Ruling.Pause,
            "lancement détourné + provenance Internet");
        var temp = new CaseFile("helper.dll", @"C:\Users\u\AppData\Local\Temp\x\helper.dll", running: true)
            .Add(Lens.Execution, 45, "rundll32 charge une bibliothèque d'un dossier ordinaire (helper.dll)")
            .Add(Lens.Origin, 5, "rangé dans un dossier à risque (Téléchargements ou Temp)")
            .Add(Lens.Origin, 5, "sans signature numérique : on ne sait pas qui l'a fabriqué")
            .Add(Lens.Origin, 5, "arrivé il y a moins de 24 heures");
        truth("Détective : bibliothèque d'un dossier temporaire sans marque du Web → pas de pause", Judge(temp).Ruling < Ruling.Pause,
            "de vieux installateurs le font aussi : reste surveillé");

        // 5. Indices faibles : rien de plus.
        var weak = FromInternet(new CaseFile("outil.exe", @"C:\Users\u\Downloads\outil.exe", running: true)
            .Add(Lens.Content, 20, "Contenu très brouillé (désordre 7,9 sur 8)"));
        truth("Détective : indice faible + provenance → pas de pause", Judge(weak).Ruling < Ruling.Pause,
            "la provenance ne condamne jamais seule, un indice sous 25 points n'est pas une piste");
        truth("Détective : provenance seule → rien de plus qu'une surveillance",
            Judge(FromInternet(new CaseFile("setup.exe", @"C:\Users\u\Downloads\setup.exe", running: true))).Ruling <= Ruling.Watch,
            "un logiciel honnête téléchargé a la même provenance");
        var sameLens = new CaseFile("x.exe", null, running: true)
            .Add(Lens.Content, 30, "Règle A").Add(Lens.Content, 30, "Règle B").Add(Lens.Content, 30, "Règle C");
        truth("Détective : trois indices du même angle = une seule piste", Judge(sameLens).Ruling < Ruling.Pause,
            "trois règles qui lisent le même fichier se recoupent");

        // 5 bis. Script d'Internet qui lance PowerShell caché sur un script frais du dossier temporaire.
        CaseFile Chain(bool lineage)
        {
            var f = new CaseFile("a.ps1", @"C:\Users\u\AppData\Local\Temp\a.ps1", running: true)
                .Add(Lens.Execution, 35, "Chaîne de scripts : wscript.exe → powershell.exe.")
                .Add(Lens.Execution, 20, "PowerShell lancé fenêtre cachée en contournant la stratégie d'exécution")
                .Add(Lens.Origin, 5, "rangé dans un dossier à risque (Téléchargements ou Temp)")
                .Add(Lens.Origin, 5, "arrivé il y a moins de 24 heures");
            return lineage ? f.Add(Lens.Origin, 15, "lancé par un script venu d'Internet (« facture.js »)") : f;
        }

        truth("Détective : script d'Internet → PowerShell caché → pause", Judge(Chain(lineage: true)).Ruling == Ruling.Pause,
            "deux bizarreries de lancement qui se renforcent + lignée venue d'Internet");
        truth("Détective : même chaîne sans lignée Internet → pas de pause", Judge(Chain(lineage: false)).Ruling < Ruling.Pause,
            "outils d'administration et installateurs font pareil");
        var admin = new CaseFile("maj.ps1", @"C:\ProgramData\Editeur\maj.ps1", running: true)
            .Add(Lens.Execution, 20, "PowerShell lancé fenêtre cachée en contournant la stratégie d'exécution");
        truth("Détective : tâche d'administration cachée seule → rien de plus", Judge(admin).Ruling <= Ruling.Watch,
            "une bizarrerie seule n'est pas une piste");
        string bp = S("By", "pass"), ep = S("-Execution", "Policy"), hidden = S("Hid", "den");
        truth("Détective : PowerShell caché qui contourne la stratégie (abréviations comprises)",
            ProcessShield.IsHiddenUnrestrictedShell("powershell.exe", $"powershell.exe -NoP {ep} {bp} -WindowStyle {hidden} -File x.ps1") &&
            ProcessShield.IsHiddenUnrestrictedShell("pwsh.exe", $"pwsh -w h -ep {bp.ToLowerInvariant()} -c 1") &&
            ProcessShield.IsHiddenUnrestrictedShell("PowerShell.EXE", $"powershell -win hid -exec b -f x.ps1") &&
            !ProcessShield.IsHiddenUnrestrictedShell("powershell.exe", $"powershell.exe -WindowStyle {hidden} -File x.ps1") &&
            !ProcessShield.IsHiddenUnrestrictedShell("powershell.exe", $"powershell.exe {ep} RemoteSigned -w {hidden} -File x.ps1") &&
            !ProcessShield.IsHiddenUnrestrictedShell("powershell.exe", "powershell.exe -EncodedCommand ZQBjAGgAbwA= -w h") &&
            !ProcessShield.IsHiddenUnrestrictedShell("cmd.exe", $"cmd /c powershell -w h -ep {bp}"),
            "les deux ensemble, pour PowerShell seulement");

        // 6. Dossier rouvert par un comportement observé après le lancement.
        var acted = Brain(running: true).With(Lens.Behaviour, 30, "Inscrit au démarrage de Windows");
        var reopened = Judge(acted);
        truth("Détective : soupçonné puis passe aux actes → arrêt", reopened.Ruling == Ruling.Stop &&
            reopened.Report.Contains(" · Comportement : Inscrit au démarrage de Windows", StringComparison.Ordinal),
            "contenu + comportement + provenance");
        truth("Détective : éditeur reconnu qui passe aux actes → alerte seulement",
            Judge(signed.With(Lens.Behaviour, 30, "Inscrit au démarrage de Windows")).Ruling == Ruling.Alert,
            "un comportement moyen ne renverse pas un alibi fort");
        var installer = new CaseFile("helper.exe", @"C:\Users\u\AppData\Local\Temp\is-AB12\helper.exe", running: true)
            .Add(Lens.Origin, 5, "rangé dans un dossier à risque (Téléchargements ou Temp)")
            .Add(Lens.Origin, 5, "sans signature numérique : on ne sait pas qui l'a fabriqué")
            .Add(Lens.Origin, 5, "arrivé il y a moins de 24 heures")
            .With(Lens.Behaviour, 50, "Inscrit au démarrage de Windows");
        truth("Détective : programme frais du dossier Temp sans marque du Web qui agit → alerte, pas de pause",
            Judge(installer).Ruling == Ruling.Alert, "ce que déposent les installateurs honnêtes : seule une provenance Internet confirme une piste unique");
        truth("Détective : le même venu d'Internet → pause",
            Judge(FromInternet(new CaseFile("helper.exe", @"C:\Users\u\Downloads\helper.exe", running: true)).With(Lens.Behaviour, 50, "Inscrit au démarrage de Windows")).Ruling == Ruling.Pause,
            "comportement + marque du Web");
        truth("Détective : le dossier rouvert est une copie", Brain(running: true).Clues.Count == 5 && acted.Clues.Count == 6,
            "le dossier du lancement reste tel quel");

        // 7. Lecture des lignes de commande : le vrai fichier en cause.
        string dll = @"C:\Users\u\Downloads\a1b2.dll";
        truth("Détective : bibliothèque désignée à rundll32",
            ProcessShield.LibraryArgument("rundll32.exe", $"\"C:\\Windows\\SysWOW64\\rundll32.exe\" \"{dll}\",#1") == dll &&
            ProcessShield.LibraryArgument("rundll32.exe", $"rundll32.exe {dll},Start") == dll,
            "avec ou sans guillemets, point d'entrée retiré");
        truth("Détective : bibliothèque de Windows → aucune enquête",
            ProcessShield.LibraryArgument("rundll32.exe", "rundll32.exe shell32.dll,Control_RunDLL desk.cpl") is null &&
            ProcessShield.LibraryArgument("rundll32.exe", @"rundll32.exe C:\Windows\System32\shell32.dll,Control_RunDLL") is null &&
            ProcessShield.LibraryArgument("rundll32.exe", @"rundll32.exe ""C:\Program Files\App\x.dll"",Run") is null,
            "Windows et logiciels installés : pas de dossier à ouvrir");
        truth("Détective : bibliothèque désignée à regsvr32",
            ProcessShield.LibraryArgument("regsvr32.exe", @"regsvr32.exe /s /u C:\Users\u\AppData\Roaming\x.ocx") == @"C:\Users\u\AppData\Roaming\x.ocx",
            "options sautées");
        string ps1 = @"C:\Users\u\AppData\Local\Temp\a.ps1";
        truth("Détective : script désigné à PowerShell",
            ProcessShield.ScriptPathArgument($"powershell.exe -NoP {S("-Execution", "Policy By", "pass")} -WindowStyle Hidden -File {ps1}") == ps1 &&
            ProcessShield.ScriptPathArgument(@"wscript.exe ""C:\Users\u\Downloads\facture.js""") == @"C:\Users\u\Downloads\facture.js" &&
            ProcessShield.ScriptPathArgument("powershell.exe -NoP -Command Get-Date") is null,
            "le script lu, pas l'interpréteur");

        // 8. Provenance lue sur le disque : fichier inoffensif marqué « venu d'Internet » dans un dossier temporaire.
        string folder = Path.Combine(Path.GetTempPath(), "Rempart-Detective-" + Environment.ProcessId);
        try
        {
            Directory.CreateDirectory(folder);
            string sample = Path.Combine(folder, "inoffensif.dll");
            File.WriteAllBytes(sample, new byte[] { 0x4D, 0x5A, 0, 0 });
            File.WriteAllText(sample + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\n");
            var origin = new CaseFile("inoffensif.dll", sample, running: true);
            ProcessShield.Provenance(origin, sample, null, script: false);
            var texts = origin.Clues.Select(c => c.Text).ToList();
            truth("Détective : provenance lue sur le disque", texts.Contains("venu d'Internet (marque du Web)") &&
                texts.Contains("arrivé il y a moins de 24 heures") && texts.Contains("sans signature numérique : on ne sait pas qui l'a fabriqué") &&
                origin.Clues.All(c => c.Lens == Lens.Origin), $"marque du Web, arrivée récente, signature absente ({string.Join(" | ", texts)})");
        }
        catch (Exception ex)
        {
            truth("Détective : provenance lue sur le disque", false, ex.Message);
        }
        finally
        {
            try
            {
                Directory.Delete(folder, recursive: true);
            }
            catch
            {
                // dossier de test laissé : sans danger
            }
        }
    }
}
