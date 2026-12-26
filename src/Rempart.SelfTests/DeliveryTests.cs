using Rempart.Core.Engine;
using Rempart.Core.Engine.Investigation;
using Rempart.Core.Models;
using Rempart.Service.Shields;

namespace Rempart.Service.Cli;

/// <summary>
/// Interpréteur ou script livré par un programme venu d'Internet puis inscrit au démarrage (labo du 22/12 : programme signé qui dépose
/// Python). Les cas honnêtes comptent autant que le cas malveillant. Fichiers vides de sens dans un dossier temporaire, lancements
/// inventés : aucun programme n'est démarré, rien n'est inscrit.
/// </summary>
internal static class DeliveryTests
{
    public static void Run(ScanEngine engine, ScanOptions options, Action<string, bool, string> truth)
    {
        const int Malicious = 80, Suspicious = 50;
        string home = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Rempart-Livraison-" + Environment.ProcessId);
        try
        {
            var now = DateTime.UtcNow;
            string programs = Path.Combine(home, "Programs"); // comme AppData\Local\Programs : plusieurs logiciels y cohabitent
            string Put(string relative, string text = "print('bonjour')\r\n")
            {
                string path = Path.Combine(programs, relative);
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.WriteAllText(path, text);
                return path;
            }

            string python = Put(@"Atelier\runtime\pythonw.exe"), script = Put(@"Atelier\runtime\Lib\site-packages\launch.py");
            string renamed = Put(@"Atelier\runtime\atelier.exe"), beside = Put(@"Atelier\app\main.py"), mine = Put(@"MesScripts\sauvegarde.py");
            string command = $"\"{python}\" \"{script}\"", downloaded = @"C:\Users\essai\Downloads\Atelier.exe";
            var none = new ExclusionManagerView(_ => false);
            InternetLaunch Launch(TimeSpan ago) => new(downloaded, now - ago);
            PersistenceShield.Delivery? Judge(PersistenceVerdict v, string line, InternetLaunch[] launches, DateTime at, Lineage? lineage = null, ExclusionManagerView? view = null) =>
                PersistenceShield.JustDelivered(v, line, view ?? none, _ => lineage, launches, at);

            // Le cas du labo, de bout en bout : la même tâche, la même forme de dossier.
            var task = new PersistenceChange(PersistenceKind.ScheduledTask, "Tâche planifiée (au démarrage / à l'ouverture de session)", @"\Atelier", @"\Atelier", command, null, null, 15);
            var plain = PersistenceAnalyzer.Evaluate(task, engine, options, none);
            var found = Judge(plain, command, [Launch(TimeSpan.FromSeconds(1))], now);
            var asked = found is null ? plain : PersistenceShield.Ask(plain, found, Malicious, Suspicious);
            truth($"Livraison : Python déposé par un programme venu d'Internet ({plain.Score} → {asked.Score})", plain.Score < Suspicious && asked.Score is >= Suspicious and < Malicious &&
                found is { } f && f.Interpreter == python && f.Script == script && f.Reason.Contains("« Atelier.exe »", StringComparison.Ordinal), "mis en pause et question posée ; jamais annulé sur ce seul motif");
            truth("Livraison : la même chose à la sensibilité la plus forte", found is not null && PersistenceShield.Ask(plain, found, 60, 30).Score < 60, "toujours une question");

            // Windows annonce parfois le lancement après l'inscription : celle-ci attend son explication, mais seulement si ses fichiers viennent de naître.
            var service = PersistenceAnalyzer.Evaluate(task with { NewData = "\"" + Environment.SystemDirectory + "\\notepad.exe\"" }, engine, options, none);
            truth("Livraison : inscription qui attend son explication", PersistenceShield.IsNewborn(plain, command, now) && !PersistenceShield.IsNewborn(plain, command, now.AddMinutes(5)) &&
                !PersistenceShield.IsNewborn(service, "notepad.exe", now), "fichiers tout neufs seulement ; un logiciel ordinaire est jugé aussitôt");

            // Honnête : personne ne vient d'arriver d'Internet, ou bien avant, ou après la naissance des fichiers.
            truth("Livraison : logiciel installé sans rien d'Internet", Judge(plain, command, [], now) is null, "aucun programme venu d'Internet lancé");
            truth("Livraison : programme d'Internet lancé APRÈS", Judge(plain, command, [new InternetLaunch(downloaded, now.AddMinutes(1))], now.AddMinutes(2)) is null, "les fichiers existaient déjà");
            truth("Livraison : logiciel installé depuis longtemps", Judge(plain, command, [Launch(TimeSpan.FromSeconds(1))], now.AddHours(1)) is null, "réglage changé plus tard par l'utilisateur");
            truth("Livraison : approuvé par l'utilisateur", Judge(plain, command, [Launch(TimeSpan.FromSeconds(1))], now, null, new ExclusionManagerView(p => p == script)) is null, "sa décision est respectée");

            // Honnête : Python installé depuis Internet, puis un script à soi inscrit au démarrage.
            string own = $"\"{python}\" \"{mine}\"";
            var personal = PersistenceAnalyzer.Evaluate(task with { NewData = own }, engine, options, none);
            truth("Livraison : son propre script, rangé ailleurs", PersistenceShield.OwnRuntime(python, own, _ => null) is null &&
                Judge(personal, own, [Launch(TimeSpan.FromMinutes(10))], now.AddMinutes(5)) is null, "usage ordinaire de Python");
            truth("Livraison : interpréteur installé dans Programmes", PersistenceShield.OwnRuntime(@"C:\Program Files\Atelier\node.exe", @"""C:\Program Files\Atelier\node.exe"" app.js", _ => null) is null,
                "dossier protégé : installé avec les droits de l'administrateur");

            // Formes voisines.
            truth("Livraison : script rangé à côté du dossier de l'interpréteur", PersistenceShield.OwnRuntime(python, $"\"{python}\" \"{beside}\"", _ => null) is { } n && n.Script == beside, "même logiciel, autre sous-dossier");
            truth("Livraison : module au lieu d'un script", PersistenceShield.OwnRuntime(python, $"\"{python}\" -m atelier", _ => null) is { Script: null }, "« pythonw -m … »");
            truth("Livraison : interpréteur rebaptisé", PersistenceShield.OwnRuntime(renamed, $"\"{renamed}\" \"{script}\"", _ => "pythonw.exe") is { } r && r.Script == script &&
                PersistenceShield.OwnRuntime(renamed, $"\"{renamed}\"", _ => "pythonw.exe") is null && PersistenceShield.OwnRuntime(renamed, $"\"{renamed}\" \"{script}\"", _ => "atelier.exe") is null,
                "son vrai nom reste écrit dedans ; un logiciel ordinaire non");

            // Origine déjà connue de Vigilance : un programme oui, une archive ouverte par l'utilisateur non.
            truth("Livraison : origine connue de Vigilance", Judge(plain, command, [], now, new Lineage(RiskKind.Program, "atelier.exe", now)) is { Interpreter: not null } &&
                Judge(plain, command, [], now, new Lineage(RiskKind.Archive, "atelier.zip", now)) is null, "un logiciel portable sorti d'une archive n'est pas mis en pause");

            // Script seul : inscrit aussitôt né → question, sans pause ; écrit puis inscrit plus tard par l'utilisateur → rien.
            string alone = $"wscript.exe \"{mine}\"";
            var simple = PersistenceAnalyzer.Evaluate(task with { NewData = alone }, engine, options, none) with { Exe = null, Target = mine };
            truth("Livraison : script seul inscrit aussitôt", Judge(simple, alone, [Launch(TimeSpan.FromSeconds(1))], now) is { Interpreter: null } s && PersistenceShield.Ask(simple, s, Malicious, Suspicious).Score is >= Suspicious and < Malicious,
                "signalé, rien n'est arrêté");
            truth("Livraison : script écrit puis inscrit par l'utilisateur", Judge(simple, alone, [Launch(TimeSpan.FromSeconds(1))], now.AddMinutes(4)) is null, "pas inscrit aussitôt né");
        }
        finally
        {
            try
            {
                Directory.Delete(home, recursive: true);
            }
            catch
            {
                // dossier de test : tant pis
            }
        }
    }
}
