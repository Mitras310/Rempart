using Rempart.Core.Engine.Investigation;

namespace Rempart.Service.Cli;

/// <summary>
/// Cerveau 6, « Mémoire du PC » : apprentissage, habitude, oubli d'une menace, maturité, plafonds, enregistrement, et ce que
/// le détective en fait (alibi faible, nouveauté qui pèse peu). Aucun programme n'est lancé : dates et empreintes inventées.
/// </summary>
internal static class PcMemoryTests
{
    public static void Run(Action<string, bool, string> truth)
    {
        var start = new DateTime(2026, 11, 1, 9, 0, 0, DateTimeKind.Utc);
        string sha = new string('a', 64), other = new string('b', 64);
        const string Image = @"C:\Users\u\AppData\Local\Programs\Atelier\atelier.exe";
        const string Parent = @"C:\Windows\explorer.exe";

        var memory = new PcMemory(start);
        for (int day = 0; day < 4; day++)
        {
            memory.Learn(sha, Image, Parent, start.AddDays(day));
            memory.Learn(sha, Image, Parent, start.AddDays(day).AddHours(2));
        }

        truth("Mémoire du PC : 8 lancements sur 4 jours → pas encore habituel", memory.Recall(sha) is { Launches: 8, Days: 4, IsHabitual: false },
            $"il faut {PcMemory.FamiliarLaunches} lancements sur {PcMemory.FamiliarDays} jours différents");
        memory.Learn(sha, Image, Parent, start.AddDays(4));
        truth("Mémoire du PC : 5e jour → habituel", memory.Recall(sha) is { Days: 5, IsHabitual: true }, "lancé régulièrement, sans indice");
        truth("Mémoire du PC : couple parent → enfant connu", memory.KnowsPair(@"c:\windows\EXPLORER.EXE", Image) && !memory.KnowsPair(@"C:\x\winword.exe", Image),
            "par noms de fichiers, sans tenir compte de la casse");
        truth("Mémoire du PC : programme inconnu", memory.Recall(other) is null && memory.Recall(null) is null, "rien à rappeler");
        memory.Learn(null, @"C:\Tools\outil-admin.exe", @"C:\Windows\System32\cmd.exe", start.AddDays(4));
        truth("Mémoire du PC : lancement avec un petit indice → seul le couple est retenu",
            memory.KnowsPair(@"C:\Windows\System32\cmd.exe", @"C:\Tools\outil-admin.exe") && memory.ProgramCount == 1,
            "le programme lui-même n'apprend aucune habitude");

        truth("Mémoire du PC : jeune → « jamais vu » ne compte pas", !memory.IsMature(start.AddDays(6)) && memory.IsMature(start.AddDays(7)),
            "7 jours d'apprentissage d'abord");

        memory.Forget(sha.ToUpperInvariant());
        truth("Mémoire du PC : menace signalée → oubliée", memory.Recall(sha) is null, "jamais un alibi pour une menace connue");

        // Enregistrement et relecture.
        string folder = Path.Combine(Path.GetTempPath(), "Rempart-Memoire-" + Environment.ProcessId);
        try
        {
            Directory.CreateDirectory(folder);
            string file = Path.Combine(folder, "pc-memory.json");
            var saved = new PcMemory(start);
            for (int day = 0; day < 6; day++)
            {
                saved.Learn(other, Image, Parent, start.AddDays(day));
            }

            saved.Save(file);
            var loaded = PcMemory.Load(file, start.AddDays(30));
            truth("Mémoire du PC : enregistrée puis relue", loaded.StartedUtc == start && loaded.Recall(other) is { Launches: 6, Days: 6, IsHabitual: true } &&
                                                         loaded.KnowsPair(Parent, Image) && !saved.IsDirty, "même contenu, même date de début");
            loaded.Learn(other, Image, Parent, start.AddDays(5).AddHours(3));
            truth("Mémoire du PC : un 2e lancement le même jour ne compte pas un jour de plus", loaded.Recall(other) is { Launches: 7, Days: 6 },
                "jours différents");
            File.WriteAllText(file, "{ pas du json");
            truth("Mémoire du PC : fichier abîmé → apprentissage recommencé", PcMemory.Load(file, start.AddDays(40)) is { ProgramCount: 0 } m &&
                                                                               m.StartedUtc == start.AddDays(40), "jamais d'erreur au démarrage");
        }
        catch (Exception ex)
        {
            truth("Mémoire du PC : enregistrée puis relue", false, ex.Message);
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

        var cleared = new PcMemory(start);
        cleared.Learn(sha, Image, Parent, start);
        cleared.Clear(start.AddDays(10));
        truth("Mémoire du PC : effacée", cleared.ProgramCount == 0 && !cleared.KnowsPair(Parent, Image) && cleared.StartedUtc == start.AddDays(10),
            "l'apprentissage recommence");

        var capped = new PcMemory(start);
        for (int i = 0; i < PcMemory.MaxPrograms + 50; i++)
        {
            capped.Learn(i.ToString("x64"), $@"C:\p\{i}.exe", null, start.AddMinutes(i));
        }

        truth("Mémoire du PC : plafond respecté", capped.ProgramCount <= PcMemory.MaxPrograms && capped.Recall((PcMemory.MaxPrograms + 49).ToString("x64")) is not null &&
                                                  capped.Recall(0.ToString("x64")) is null, "les souvenirs les plus anciens s'effacent d'abord");

        // Ce que le détective en fait.
        const int malicious = 80, suspicious = 50;
        CaseFile Brain() => new CaseFile("atelier.exe", @"C:\Users\u\Downloads\atelier.exe", running: true)
            .Add(Lens.Content, 50, "Le modèle de détection reconnaît l'allure d'un programme malveillant (confiance 99,6 %)")
            .Add(Lens.Origin, 15, "venu d'Internet (marque du Web)")
            .Add(Lens.Origin, 5, "rangé dans un dossier à risque (Téléchargements ou Temp)");
        truth("Mémoire du PC : programme habituel soupçonné par le modèle → alerte, pas de pause",
            Detective.Judge(Brain().Excuse(AlibiStrength.Weak, "habituel sur ce PC : lancé 40 fois sur 12 jours"), malicious, suspicious).Ruling == Ruling.Alert,
            "ce n'est pas une livraison du jour ; contenu toujours signalé");
        var acting = Brain().Excuse(AlibiStrength.Weak, "habituel sur ce PC : lancé 40 fois sur 12 jours")
            .With(Lens.Behaviour, 45, "Tente d'ouvrir la mémoire d'autres programmes");
        truth("Mémoire du PC : programme habituel qui passe aux actes → arrêt quand même", Detective.Judge(acting, malicious, suspicious).Ruling == Ruling.Stop,
            "l'habitude n'excuse ni le contenu ni le comportement");
        var novel = new CaseFile("outil.exe", @"C:\Users\u\AppData\Local\Temp\outil.exe", running: true)
            .Add(Lens.Origin, 5, "jamais vu sur ce PC (mémoire de 23 jours)")
            .Add(Lens.Execution, 15, "première fois que « winword.exe » lance « outil.exe » sur ce PC");
        truth("Mémoire du PC : nouveauté seule → rien de plus qu'une surveillance", Detective.Judge(novel, malicious, suspicious).Ruling <= Ruling.Watch,
            "jamais assez pour agir seule");
    }
}
