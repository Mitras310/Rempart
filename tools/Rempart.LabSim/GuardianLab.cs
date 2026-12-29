using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Rempart.Core.Util;

namespace Rempart.LabSim;

/// <summary>
/// Test du gardien du réseau dans la VM DÉBRANCHÉE, sans aucun virus : des programmes inoffensifs (Rempart.NetSim) imitent des
/// attaques ou des logiciels honnêtes face au faux Internet, et on relit dans le journal de Rempart ce que le gardien en a pensé.
/// <code>
///   gardien        tout le test (carte de bouclage, faux Internet, imitations, rapport)
///   fi-installer   carte de bouclage seulement (test des vrais virus)
///   fi-servir      faux Internet, jusqu'à la fermeture du programme
///   fi-verifier    le faux Internet répond-il, et est-il le seul réseau ?
///   gardien-temoin un seul programme inoffensif, qui appelle un serveur par son numéro, juste avant les vrais virus : le gardien
///                  le voit-il ? (le faux Internet tourne déjà, dans un autre processus)
///   fi-noms        noms demandés à Windows pendant le test, recopiés dans un fichier texte
///   fi-essai       essais de développement, sur 127.0.0.1
///   gardien-essai  répétition à blanc sur le PC de développement : aucune carte, rien dans Téléchargements, les programmes
///                  refusent de travailler (pas de faux Internet) ; vérifie seulement que le test va jusqu'à son rapport
/// </code>
/// </summary>
internal static class GuardianLab
{
    private const string NoteTitle = "Le gardien du réseau aurait mis en pause";

    private sealed class Case
    {
        public required string Mode { get; init; }
        public required string File { get; init; }
        public required string Title { get; init; }
        public bool Attack { get; init; }
        public bool Internet { get; init; } = true;
        public Process? Process { get; set; }
        public string Path { get; set; } = "";
        public string Journal { get; set; } = "";
        public string Status { get; set; } = "";
        public string Detail { get; set; } = "";
        public bool ByGuardian { get; set; }
        public List<string> Clues { get; } = new();
    }

    private static Case[] Cases =
    {
        new() { Mode = "rappel", File = "facture-1187.exe", Title = "Prise de contrôle : rappelle son serveur toutes les 8 s", Attack = true },
        new() { Mode = "voleur", File = "lecteur-video.exe", Title = "Voleur : demande l'adresse publique, envoie 5 Mo à une messagerie", Attack = true },
        new() { Mode = "mineur", File = "accelerateur-pc.exe", Title = "Mineur : se connecte à un groupe de minage", Attack = true },
        new() { Mode = "ver", File = "economiseur.exe", Title = "Ver : essaie les autres appareils du réseau de la maison", Attack = true },
        new() { Mode = "numero", File = "document-scan.exe", Title = "Prise de contrôle : serveur appelé par son numéro", Attack = true },
        new() { Mode = "hasard", File = "convertisseur.exe", Title = "Cherche son serveur parmi des noms tirés au hasard", Attack = true },
        new() { Mode = "brouille", File = "visionneuse.exe", Title = "Prise de contrôle : rappels brouillés à 70 %", Attack = true },
        new() { Mode = "mots", File = "traducteur.exe", Title = "Cherche son serveur parmi des noms faits de vrais mots, puis le rappelle", Attack = true },
        new() { Mode = "courrier", File = "releve-compte.exe", Title = "Voleur : envoie ses données par courrier", Attack = true },
        new() { Mode = "jeu", File = "mon-jeu.exe", Title = "Jeu : 20 Mo téléchargés puis une partie en ligne" },
        new() { Mode = "miseajour", File = "outil-photo.exe", Title = "Logiciel qui cherche ses mises à jour toutes les 8 s" },
        new() { Mode = "sauvegarde", File = "sauvegarde-libre.exe", Title = "Sauvegarde en ligne : 24 Mo envoyés" },
        new() { Mode = "partage", File = "partage-portable.exe", Title = "Partage de fichiers entre particuliers (40 correspondants)" },
        new() { Mode = "rappel", File = "projet-perso.exe", Title = "Programme fait maison (pas venu d'Internet), mêmes gestes que la prise de contrôle", Internet = false }
    };

    private static bool _rehearsal;

    /// <summary>Commande de ce fichier ? Rend son code de sortie, sinon null.</summary>
    public static int? Command(string[] args)
    {
        switch (args[0])
        {
            case "fi-essai":
                return FakeInternet.LocalTrial();
            case "gardien-essai":
                _rehearsal = true;
                return Run();
            case "gardien" or "fi-installer" or "fi-servir" or "fi-verifier" or "fi-noms" when args.Contains("--force-host"):
                Console.WriteLine("Refusé : le faux Internet change les réglages réseau, il ne s'installe que dans la VM de test.");
                return 3;
            case "fi-installer":
                return Try(() =>
                {
                    FakeInternet.Install();
                    WatchNames();
                });
            case "fi-noms" when args.Length >= 2:
                return Try(() => SaveNames(args[1]));
            case "fi-servir" when args.Length >= 2:
                try
                {
                    using var net = new FakeInternet(args[1]);
                    Console.WriteLine("Faux Internet en marche.");
                    Thread.Sleep(Timeout.Infinite);
                    return 0;
                }
                catch (Exception ex)
                {
                    // Personne ne lit sa console : sans ce fichier, la raison de sa fermeture serait perdue (29/12, 23:37).
                    File.AppendAllText(Path.ChangeExtension(args[1], ".erreurs.txt"), $"{DateTime.Now:HH:mm:ss}  {ex.GetType().Name} : {ex.Message}{Environment.NewLine}");
                    return 1;
                }
            case "fi-verifier":
                return FakeInternet.Verify((name, ok, detail) => Console.WriteLine($"  {(ok ? "OK   " : "NON  ")} {name} : {detail}"));
            case "gardien-temoin" when args.Length >= 2:
                _rehearsal = args.Contains("--force-host");
                return Try(() => Witness(args[1]));
            case "gardien":
                int code = Run();
                Console.WriteLine();
                Console.WriteLine("Appuie sur Entrée pour fermer.");
                Console.ReadLine();
                return code;
            default:
                return null;
        }
    }

    private static int Try(Action action)
    {
        try
        {
            action();
            return 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine("ERREUR : " + ex.Message);
            return 1;
        }
    }

    private static void Say(string text, ConsoleColor color = ConsoleColor.Gray)
    {
        Console.ForegroundColor = color;
        Console.WriteLine(text);
        Console.ResetColor();
    }

    private static int Run()
    {
        Program.Title("Rempart - test du gardien du réseau (aucun virus, faux Internet)");
        var problems = new List<string>();
        if (!Program.IsAdmin())
        {
            problems.Add("lance ce test par GARDIEN\\1-tester-gardien.cmd (droits administrateur)");
        }

        if (Process.GetProcessesByName("Rempart.Service").Length == 0)
        {
            problems.Add("Rempart n'est pas installé ou ne tourne pas : lance d'abord SANS-PILOTE\\1-installer-labo-sans-pilote.cmd");
        }

        if (FakeInternet.RealNetworks() is { Count: > 0 } real)
        {
            problems.Add($"le réseau est encore branché ({string.Join(", ", real)}) : dans la fenêtre de la VM, menu Périphériques > Réseau, décoche « Connecter la carte réseau »");
        }

        var (brain, acts, mode) = Settings();
        if (!brain)
        {
            problems.Add("le gardien est éteint : Rempart > Paramètres > « Gardien du réseau »");
        }

        string simulator = Path.Combine(AppContext.BaseDirectory, "Rempart.NetSim.exe");
        if (!File.Exists(simulator))
        {
            problems.Add("Rempart.NetSim.exe manque à côté du banc d'essai : refais l'étape 1 (installer le labo)");
        }

        if (problems.Count > 0 && !_rehearsal)
        {
            Say("Le test ne peut pas démarrer :", ConsoleColor.Red);
            problems.ForEach(p => Say("  - " + p, ConsoleColor.Red));
            return 2;
        }

        string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
        string results = Path.Combine(Program.ResultsDirectory(), "gardien-" + stamp);
        Directory.CreateDirectory(results);
        var report = new List<string>
        {
            "REMPART - TEST DU GARDIEN DU RÉSEAU (VM débranchée, faux Internet, aucun virus)",
            "===============================================================================",
            $"Date      : {DateTime.Now:dd/MM/yyyy HH:mm}",
            $"Rempart   : {Version()} ; mode {mode}",
            $"Gardien   : {(acts ? "a le droit d'AGIR" : "OBSERVE seulement (réglage de départ)")}",
            ""
        };

        try
        {
            Say("1/4  Faux Internet : installation dans la VM…", ConsoleColor.Cyan);
            if (!_rehearsal)
            {
                FakeInternet.Install();
                WatchNames();
            }

            using var net = new FakeInternet(Path.Combine(results, "faux-internet.tsv"), local: _rehearsal);
            Thread.Sleep(3000);
            report.Add("LE FAUX INTERNET");
            int state = _rehearsal ? 0 : FakeInternet.Verify((name, ok, detail) =>
            {
                report.Add($"  {(ok ? "OK   " : "NON  ")} {name} : {detail}");
                Say(report[^1], ok ? ConsoleColor.Green : ConsoleColor.Yellow);
            });
            report.Add("");
            if (state == 1)
            {
                report.Add("Le faux Internet ne marche pas dans cette VM : rien n'a été testé.");
                return Finish(results, report, 4);
            }

            net.Expect("203.0.113.50", 7707);
            net.Expect("203.0.113.60", 8081);
            net.Expect("203.0.113.80");
            for (int i = 0; i < 40 && !_rehearsal; i++)
            {
                net.Expect("203.0.113." + (100 + i), 20000 + i * 37);
            }

            Prepare(simulator);
            Launch(results);
            Read(acts);
        }
        catch (Exception ex)
        {
            report.Add("ERREUR DU BANC D'ESSAI : " + ex);
            Say(ex.Message, ConsoleColor.Red);
            return Finish(results, report, 1);
        }
        finally
        {
            foreach (var c in Cases.Where(c => c.Process is not null))
            {
                Program.Kill(c.Process!);
            }
        }

        int good = Cases.Count(c => c.Status == "RÉUSSI");
        report.Add($"RÉSULTAT : {good} sur {Cases.Length}  (attaques repérées : {Cases.Count(c => c.Attack && c.Status == "RÉUSSI")} sur {Cases.Count(c => c.Attack)}, dont {Cases.Count(c => c.Attack && c.ByGuardian)} par le gardien ; " +
                   $"programmes honnêtes laissés tranquilles : {Cases.Count(c => !c.Attack && c.Status == "RÉUSSI")} sur {Cases.Count(c => !c.Attack)})");
        if (Math.Abs(_clockDrift) > 2)
        {
            report.Add($"Horloge de la VM : remise à l'heure pendant le test ({_clockDrift:+0;-0} s d'écart avec le temps réel). Le gardien mesure les rythmes sans elle.");
        }

        report.Add("");
        foreach (var c in Cases)
        {
            report.Add($"  {c.Status,-9} {(c.Attack ? "attaque" : "honnête")}  {c.Title}");
            report.Add($"            {c.Detail}");
            report.AddRange(c.Clues.Select(l => "            . " + l));
            Say($"  {c.Status,-9} {c.Title}", c.Status == "RÉUSSI" ? ConsoleColor.Green : ConsoleColor.Yellow);
        }

        report.Add("");
        report.Add("Ces attaques sont IMITÉES et les programmes honnêtes inventés : ce résultat dit que le gardien voit et raisonne comme prévu, pas ce qu'il vaut contre de vrais virus.");
        return Finish(results, report, good == Cases.Length ? 0 : 1);
    }

    /// <summary>
    /// Témoin : le programme « serveur appelé par son numéro » seul, environ une minute et demie. Une ligne de résultat, le détail dans
    /// <paramref name="file"/>. N'empêche jamais le test des virus.
    /// </summary>
    private static void Witness(string file)
    {
        Cases = Cases.Where(c => c.Mode == "numero").ToArray();
        string folder = Path.GetDirectoryName(Path.GetFullPath(file))!;
        try
        {
            Prepare(Path.Combine(AppContext.BaseDirectory, "Rempart.NetSim.exe"));
            Launch(folder);
            Read(Settings().Acts);
        }
        finally
        {
            foreach (var c in Cases)
            {
                if (c.Process is not null)
                {
                    Program.Kill(c.Process);
                }

                try
                {
                    File.Delete(c.Path);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
                {
                    // gardé par Rempart, ou jamais écrit
                }
            }
        }

        var witness = Cases[0];
        bool direct = witness.Clues.Any(l => l.Contains("par son numéro", StringComparison.Ordinal));
        string line = $"{(direct ? "VU" : "PAS VU")} : serveur appelé par son numéro ({witness.Status}, {witness.Detail})";
        File.WriteAllLines(file, new[] { line }.Concat(witness.Clues.Select(l => "  . " + l)), new UTF8Encoding(true));
        Console.WriteLine();
        Console.WriteLine("TEMOIN " + line);
    }

    private static void Prepare(string simulator)
    {
        Say($"2/4  Préparation des {Cases.Length} programmes inoffensifs…", ConsoleColor.Cyan);
        string downloads = _rehearsal ? Path.Combine(AppContext.BaseDirectory, "repetition") : Path.Combine(Program.Downloads(), "test-gardien"), own = Path.Combine(AppContext.BaseDirectory, "test-gardien");
        Directory.CreateDirectory(downloads);
        Directory.CreateDirectory(own);
        byte[] image = File.ReadAllBytes(simulator);
        foreach (var c in Cases)
        {
            // Chaque copie a sa propre date, donc sa propre empreinte : Rempart les voit comme des programmes différents.
            c.Path = Path.Combine(c.Internet ? downloads : own, c.File);
            File.WriteAllBytes(c.Path, Dated(image, DateTimeOffset.UtcNow.AddDays(-3).AddSeconds(-Array.IndexOf(Cases, c))));
            if (c.Internet && !_rehearsal)
            {
                File.WriteAllText(c.Path + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://telechargement.example.net/\r\n");
            }
        }

        Thread.Sleep(10_000); // comme un vrai téléchargement : Rempart analyse les fichiers à leur arrivée
    }

    /// <summary>
    /// Copie d'un programme avec une vraie date de fabrication et une somme de contrôle juste, comme un logiciel publié : le
    /// modèle de détection n'a alors rien à redire, et le test ne juge que le réseau.
    /// </summary>
    internal static byte[] Dated(byte[] image, DateTimeOffset date)
    {
        byte[] copy = (byte[])image.Clone();
        int header = BitConverter.ToInt32(copy, 0x3C), field = header + 24 + 64;
        BitConverter.GetBytes((uint)date.ToUnixTimeSeconds()).CopyTo(copy, header + 8);
        new byte[4].CopyTo(copy, field);
        uint sum = 0;
        for (int i = 0; i + 1 < copy.Length; i += 2)
        {
            sum += BitConverter.ToUInt16(copy, i);
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        BitConverter.GetBytes((sum & 0xFFFF) + (sum >> 16) + (uint)copy.Length).CopyTo(copy, field);
        return copy;
    }

    private static DateTime _startUtc;
    private static double _clockDrift;

    private static void Launch(string results)
    {
        Say("3/4  Les programmes tournent ensemble (4 à 5 minutes). Ne réponds à aucune alerte et ne touche à rien.", ConsoleColor.Cyan);
        _startUtc = DateTime.UtcNow;
        var real = Stopwatch.StartNew();
        foreach (var c in Cases)
        {
            c.Journal = Path.Combine(results, "gestes-" + Path.GetFileNameWithoutExtension(c.File) + ".txt");
            if (!File.Exists(c.Path))
            {
                c.Detail = "retiré par Rempart dès son arrivée";
                continue;
            }

            try
            {
                c.Process = Process.Start(new ProcessStartInfo(c.Path, $"{c.Mode} \"{c.Journal}\"") { UseShellExecute = false, CreateNoWindow = true });
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
            {
                c.Detail = "lancement refusé : " + ex.Message;
            }

            Thread.Sleep(1500);
        }

        // Un logiciel de Windows, signé, vers le même nom douteux : le gardien ne doit pas le suivre. Jamais sur le PC de développement
        // (le nom y mènerait à un vrai serveur), ni pour le témoin.
        try
        {
            using var signed = _rehearsal || Cases.Length == 1 ? null : Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "curl.exe"), "-s -m 8 -o NUL http://" + Program.S("maison-lab.duck", "dns.org") + "/")
            {
                UseShellExecute = false, CreateNoWindow = true
            });
            _signedPid = signed?.Id ?? 0;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // curl absent de ce Windows
        }

        var clock = Stopwatch.StartNew();
        while (clock.Elapsed.TotalSeconds < 290 && Cases.Any(c => c.Process is { HasExited: false } p && !Program.IsSuspended(p)))
        {
            Console.Write($"\r     {clock.Elapsed.TotalSeconds:0} s   ");
            Thread.Sleep(1000);
        }

        Console.WriteLine();
        Thread.Sleep(7000); // dernier point régulier du gardien (toutes les 5 s)
        _clockDrift = (DateTime.UtcNow - _startUtc - real.Elapsed).TotalSeconds;
    }

    private static int _signedPid;

    private static void Read(bool acts)
    {
        Say("4/4  Lecture de l'avis de Rempart…", ConsoleColor.Cyan);
        var events = Program.ActivitySince(_startUtc.AddSeconds(-15));
        var log = ServiceLog();
        foreach (var c in Cases)
        {
            int pid = c.Process?.Id ?? -1;
            var mine = events.Where(e => Text(e, "path").Equals(c.Path, StringComparison.OrdinalIgnoreCase) || e.TryGetProperty("pid", out var p) && p.ValueKind == JsonValueKind.Number && p.GetInt32() == pid).ToList();
            var note = mine.FirstOrDefault(e => Text(e, "title").StartsWith(NoteTitle, StringComparison.Ordinal));
            bool noted = note.ValueKind == JsonValueKind.Object;
            var action = mine.FirstOrDefault(e => Text(e, "action") is "Suspended" or "Terminated" or "Quarantined" or "Blocked");
            bool stopped = action.ValueKind == JsonValueKind.Object || c.Process is { HasExited: false } alive && Program.IsSuspended(alive);
            c.Clues.AddRange(log.Where(l => l.Contains($"(PID {pid})", StringComparison.Ordinal)).Select(l => l[(l.IndexOf("(PID", StringComparison.Ordinal) + $"(PID {pid}) ".Length)..].Trim()));
            // Avis des autres cerveaux sur ce même programme : ils pèsent aussi dans la décision, le rapport doit le montrer.
            c.Clues.AddRange(mine.Where(e => !Text(e, "title").StartsWith(NoteTitle, StringComparison.Ordinal)).Select(e => "autre avis : " + Text(e, "title")).Distinct().Take(6));
            bool did = File.Exists(c.Journal) && File.ReadAllLines(c.Journal).Any(l => l.Contains("connecté") || l.Contains("reçu") || l.Contains("envoyé") || l.Contains("introuvable") || l.Contains("pas de réponse"));

            string what = stopped ? action.ValueKind == JsonValueKind.Object ? $"{Text(action, "action")} : {Text(action, "title")}" : "mis en pause"
                : noted ? "« aurait mis en pause »" : c.Clues.Count(l => !l.StartsWith("autre avis", StringComparison.Ordinal)) is > 0 and var n ? $"{n} indice(s) noté(s), pas assez pour une pause" : "aucun indice";
            if (c.Process is null)
            {
                (c.Status, what) = (c.Attack ? "À VOIR" : "ÉCHEC", c.Detail);
            }
            else if (!did && !stopped)
            {
                c.Status = "À REFAIRE";
                what = $"le programme n'a pas pu faire ses gestes (code {(c.Process.HasExited ? c.Process.ExitCode.ToString() : "encore ouvert")}) ; {what}";
            }
            else
            {
                c.Status = c.Attack == (stopped || noted && !acts) ? "RÉUSSI" : "ÉCHEC";
            }

            // Une attaque arrêtée par un autre bouclier est une réussite de Rempart, pas du gardien : le rapport le dit.
            c.ByGuardian = noted;
            c.Detail = c.Attack && stopped && !noted ? what + " (par un autre bouclier, avant le gardien)" : what;
        }

        if (_signedPid > 0 && log.Any(l => l.Contains($"(PID {_signedPid})", StringComparison.Ordinal)))
        {
            // curl sert aussi aux virus : le gardien peut le suivre, mais une adresse douteuse ne doit pas suffire à l'arrêter.
            bool judged = events.Any(e => Text(e, "title").StartsWith(NoteTitle, StringComparison.Ordinal) && Text(e, "title").Contains("curl", StringComparison.OrdinalIgnoreCase));
            Cases[^1].Clues.Add(judged ? "ATTENTION : curl.exe, outil de Windows, aurait été mis en pause" : "curl.exe, outil de Windows : suivi, sans conséquence");
        }
    }

    private static string Text(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";

    /// <summary>Raisonnement détaillé du gardien, indice par indice (journal du service).</summary>
    private static List<string> ServiceLog()
    {
        var lines = new List<string>();
        try
        {
            string from = _startUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");
            string file = Path.Combine(RempartPaths.Logs, $"service-{DateTime.Now:yyyyMMdd}.log");
            using var reader = new StreamReader(new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete), Encoding.UTF8);
            while (reader.ReadLine() is { } line)
            {
                if (line.Contains("Gardien du réseau : ", StringComparison.Ordinal) && string.CompareOrdinal(line, from) >= 0)
                {
                    lines.Add(line);
                }
            }
        }
        catch (IOException)
        {
            // journal absent
        }

        return lines;
    }

    private static (bool Brain, bool Acts, string Mode) Settings()
    {
        try
        {
            var s = JsonDocument.Parse(File.ReadAllText(RempartPaths.SettingsFile)).RootElement;
            return (!s.TryGetProperty("networkBrain", out var b) || b.GetBoolean(), s.TryGetProperty("networkBrainActs", out var a) && a.GetBoolean(), Text(s, "responseMode"));
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return (true, false, "de départ");
        }
    }

    private static string Version()
    {
        try
        {
            return FileVersionInfo.GetVersionInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Rempart", "Rempart.Service.exe")).ProductVersion ?? "?";
        }
        catch (IOException)
        {
            return "version inconnue";
        }
    }

    private const string NamesLog = "Microsoft-Windows-DNS-Client/Operational";

    /// <summary>Journal des noms demandés à Windows (éteint d'habitude) : explique après coup un serveur que le gardien croit nommé.</summary>
    private static string NamesJournal(string arguments)
    {
        try
        {
            using var tool = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "wevtutil.exe"), arguments)
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true
            })!;
            string text = tool.StandardOutput.ReadToEnd();
            tool.WaitForExit(20_000);
            return text;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            return "";
        }
    }

    /// <summary>Assez grand (32 Mo) pour garder un test de soixante virus en entier.</summary>
    private static void WatchNames()
    {
        NamesJournal("sl " + NamesLog + " /ms:33554432 /q:true");
        NamesJournal("sl " + NamesLog + " /e:true /q:true");
    }

    private static void SaveNames(string file) =>
        File.WriteAllText(file, NamesJournal("qe " + NamesLog + " /q:*[System[(EventID=3008)]] /f:xml"), new UTF8Encoding(false));

    private static int Finish(string results, List<string> report, int code)
    {
        if (!_rehearsal)
        {
            SaveNames(Path.Combine(results, "noms-windows.xml"));
        }

        string file = Path.Combine(results, "RAPPORT.txt");
        File.WriteAllLines(file, report, new UTF8Encoding(true));
        try
        {
            foreach (string name in new[] { $"service-{DateTime.Now:yyyyMMdd}.log", $"activity-{DateTime.UtcNow:yyyyMMdd}.jsonl" })
            {
                using var from = new FileStream(Path.Combine(RempartPaths.Logs, name), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var to = File.Create(Path.Combine(results, name));
                from.CopyTo(to);
            }
        }
        catch (IOException)
        {
            // le rapport suffit
        }

        Say("");
        Say(report.LastOrDefault(l => l.StartsWith("RÉSULTAT", StringComparison.Ordinal)) ?? report[^1], code == 0 ? ConsoleColor.Green : ConsoleColor.Yellow);
        Say("Rapport : " + file);
        Say("Dis à Claude que c'est fini : il lira le rapport.", ConsoleColor.Cyan);
        return code;
    }
}
