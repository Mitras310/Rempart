using System.Diagnostics;
using System.Text;
using Rempart.Core.Engine;
using Rempart.Core.Models;
using Rempart.Core.Native;
using Rempart.Core.Services;
using Rempart.Core.Util;
using Rempart.Service.Native;

namespace Rempart.Service.Cli;

/// <summary>
/// --integrity-check : ruses contre l'antivirus lui-même (fichiers détournés, signatures truquées, programmes gonflés ou verrouillés,
/// interface infiltrée). Tout se passe dans un dossier temporaire, avec des fichiers inoffensifs.
/// </summary>
internal static class IntegrityTests
{
    private static int _failed;

    public static int Check()
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.WriteLine("Rempart - ruses contre l'antivirus lui-même");
        _failed = 0;
        Run((label, ok, detail) =>
        {
            Console.WriteLine($"  {(ok ? "OK   " : "ÉCHEC")} {label}{(detail.Length > 0 ? " — " + detail : "")}");
            _failed += ok ? 0 : 1;
        });
        Console.WriteLine(_failed == 0 ? "RÉSULTAT : Tout est conforme" : $"RÉSULTAT : {_failed} ÉCHEC(S)");
        return _failed == 0 ? 0 : 1;
    }

    /// <summary>Les essais, aussi joués par l'auto-test complet.</summary>
    public static void Run(Action<string, bool, string> truth)
    {
        string root = Path.Combine(Path.GetTempPath(), "rempart-ruses-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(root);
        try
        {
            // 27/12/2026 : Defender retire le moteur pendant que le service tourne. Le programme isolé des scripts ne doit plus être relancé pour rien.
            string removed = Path.Combine(root, "moteur-retire");
            Directory.CreateDirectory(removed);
            string isolatedExe = Path.Combine(removed, "Rempart.Service.exe");
            bool elsewhere = Service.Core.ScriptSandbox.CanStart(isolatedExe);
            File.WriteAllText(Path.ChangeExtension(isolatedExe, ".dll"), "essai");
            bool without = Service.Core.ScriptSandbox.CanStart(isolatedExe);
            File.WriteAllText(Path.Combine(removed, "Rempart.Core.dll"), "essai");
            truth("Moteur retiré par un autre antivirus", elsewhere && !without && Service.Core.ScriptSandbox.CanStart(isolatedExe) &&
                Service.Core.ScriptSandbox.CanStart(Environment.ProcessPath!), "bac à sable en attente, sans lancer un programme qui planterait");

            QuarantineTests(root, truth);
            DeniedTests(root, truth);
            ExclusionTests(root, truth);
            SignatureTests(root, truth);
            ScanTests(root, truth);
            PathTests(root, truth);
            SignerTests(truth);
            DisguiseTests(root, truth);
            ControlTests(root, truth);
            ImageTests(truth);
            FamilyTests(truth);
        }
        finally
        {
            try
            {
                foreach (string dir in Directory.GetDirectories(root).Where(d => File.GetAttributes(d).HasFlag(FileAttributes.ReparsePoint)))
                {
                    Directory.Delete(dir); // la redirection seulement
                }

                Directory.Delete(root, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // fichier encore ouvert : nettoyé par Windows
            }
        }
    }

    private static bool Junction(string link, string target)
    {
        using var made = Process.Start(new ProcessStartInfo("cmd.exe", $"/d /c mklink /J \"{link}\" \"{target}\"") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true });
        made!.StandardOutput.ReadToEnd();
        made.WaitForExit(5000);
        return Directory.Exists(link);
    }

    private static string? Refused(Action action)
    {
        try
        {
            action();
            return null;
        }
        catch (UnauthorizedAccessException ex)
        {
            return ex.Message;
        }
    }

    private static void QuarantineTests(string root, Action<string, bool, string> truth)
    {
        var quarantine = new QuarantineManager(Path.Combine(root, "quarantaine")) { RestoreFallback = Path.Combine(root, "secours") };
        string folder = Path.Combine(root, "dossier");
        Directory.CreateDirectory(folder);
        string file = Path.Combine(folder, "essai.txt");
        File.WriteAllText(file, "contenu inoffensif");
        File.SetAttributes(file, FileAttributes.ReadOnly | FileAttributes.Hidden);
        var item = quarantine.Quarantine(file, "Essai", ThreatCategory.Heuristic, 90, "essai", new string('0', 64));
        truth("Quarantaine : fichier caché en lecture seule retiré", !File.Exists(file), "");
        string back = quarantine.Restore(item.Id);
        truth("Quarantaine : restauré à sa place, même si l'empreinte annoncée était fausse", back == file && File.ReadAllText(file) == "contenu inoffensif", back);

        // Le dossier devient une redirection vers Windows entre l'analyse et l'action.
        item = quarantine.Quarantine(file, "Essai", ThreatCategory.Heuristic, 90, "essai", null);
        Directory.Delete(folder);
        string system = Environment.SystemDirectory;
        if (!Junction(folder, system))
        {
            truth("Redirection d'essai créée", false, "mklink refusé");
            return;
        }

        string victim = Path.Combine(folder, "where.exe");
        string? refused = Refused(() => quarantine.Quarantine(victim, "Essai", ThreatCategory.Heuristic, 90, "essai", new string('0', 64)));
        truth("Quarantaine : un fichier de Windows désigné par une redirection n'est pas touché", refused?.Contains("détourné") == true && File.Exists(Path.Combine(system, "where.exe")), refused ?? "accepté !");
        Directory.Delete(folder);
        string open = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp");
        if (Junction(folder, open))
        {
            string safe = quarantine.Restore(item.Id);
            truth("Restauration : dossier détourné vers Windows, fichier rendu dans le dossier de secours",
                safe.StartsWith(Path.Combine(root, "secours"), StringComparison.OrdinalIgnoreCase) && !File.Exists(Path.Combine(open, "essai.txt")), safe);
            Directory.Delete(folder);
        }

        truth("Redirection ordinaire (Documents sur un autre disque) acceptée", !GuardedFile.IsDiverted(@"C:\Users\alice\Documents\a.exe", @"D:\Documents\a.exe") &&
            GuardedFile.IsDiverted(@"C:\Users\alice\x\a.dll", Path.Combine(system, "a.dll")), "");

        // Bibliothèque en cours d'utilisation : elle quitte quand même son dossier tout de suite.
        string used = Path.Combine(root, "utilisee.dll");
        File.Copy(Path.Combine(system, "version.dll"), used);
        IntPtr loaded = System.Runtime.InteropServices.NativeLibrary.Load(used);
        try
        {
            quarantine.Quarantine(used, "Essai", ThreatCategory.Heuristic, 90, "essai", null);
            truth("Quarantaine : bibliothèque en cours d'utilisation retirée sans attendre", !File.Exists(used), "");
        }
        finally
        {
            System.Runtime.InteropServices.NativeLibrary.Free(loaded);
        }

        _ = new QuarantineManager(Path.Combine(root, "quarantaine"));
        truth("Quarantaine : reste effacé au démarrage suivant", Directory.GetFiles(Path.Combine(root, "quarantaine"), "*.attente").Length == 0, "");
    }

    /// <summary>Programme qui s'interdit à l'antivirus : lu avec le droit de sauvegarde (service, administrateur), jamais donné pour sain sinon.</summary>
    private static void DeniedTests(string root, Action<string, bool, string> truth)
    {
        static ScanEngine Fresh() => new(new SignatureDatabase(), Rempart.Core.Engine.Rules.RuleEngine.LoadDefault(null, _ => { }), new TrustVerifier(), new ExclusionManager(null));
        string file = Path.Combine(root, "interdit.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "where.exe"), file);
        var info = new FileInfo(file);
        var closed = info.GetAccessControl();
        var everyone = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.WorldSid, null);
        var rule = new System.Security.AccessControl.FileSystemAccessRule(everyone, System.Security.AccessControl.FileSystemRights.ReadData,
            System.Security.AccessControl.AccessControlType.Deny);
        closed.AddAccessRule(rule);
        info.SetAccessControl(closed);
        try
        {
            bool backup = GuardedFile.EnablePrivilege("SeBackupPrivilege") && GuardedFile.EnablePrivilege("SeRestorePrivilege");
            var engine = Fresh();
            var result = engine.ScanFile(file, new ScanOptions { UseCache = false });
            truth("Programme interdit de lecture : lu quand même, ou annoncé illisible", GuardedFile.Present(file) && (backup
                    ? result.Error is null && result.Sha256 is not null && result.Findings.Any(f => f.RuleId == "EVASION.DENIED")
                    : result.Error is not null),
                backup ? $"droit de sauvegarde ; {engine.Trust.Verify(file).Level}, {result.Score} point(s)" : $"sans droits d'administrateur : « {result.Error} »");
        }
        finally
        {
            closed.RemoveAccessRule(rule);
            info.SetAccessControl(closed);
        }

        truth("Accès rendu : fichier ordinaire de nouveau", Fresh().ScanFile(file, new ScanOptions { UseCache = false }) is { Error: null } plain &&
            plain.Findings.All(f => f.RuleId != "EVASION.DENIED"), "");
    }

    private static void ExclusionTests(string root, Action<string, bool, string> truth)
    {
        var exclusions = new ExclusionManager(null);
        exclusions.Add(ExclusionType.Folder, Path.Combine(root, "exclu"), null);
        truth("Exclusion : le dossier exclu l'est", exclusions.IsPathExcluded(Path.Combine(root, @"exclu\a.exe")), "");
        truth("Exclusion : « dossier exclu\\..\\virus.exe » ne passe pas", !exclusions.IsPathExcluded(Path.Combine(root, "exclu") + @"\..\virus.exe") &&
            !exclusions.IsPathExcluded(RempartPaths.DataRoot + @"\..\virus.exe") && !exclusions.IsProcessExcluded(RempartPaths.DataRoot + "/../virus.exe"), "");

        // Réglages des assistants de programmation : chaque commande est trouvée, aucun mot de passe n'est recopié.
        string settings = "{ // note\n \"hooks\": { \"SessionStart\": [ { \"hooks\": [ { \"type\": \"command\", \"command\": \"node outil.mjs\" } ] } ] }, " +
                          "\"history\": [ { \"command\": \"jamais lue\" } ], \"mcpServers\": { \"a\": { \"command\": \"npx\", \"args\": [ \"-y\", \"mon serveur\", \"--api-key\", \"abcdef123456\" ] } }, }";
        var commands = Shields.PersistenceShield.AssistantCommands(settings);
        truth("Assistants de programmation : commandes trouvées, historique ignoré", commands.Count == 2 && commands[0] == "node outil.mjs" &&
            commands[1] == "npx -y \"mon serveur\" --api-key abcdef123456" && Shields.PersistenceShield.AssistantCommands("{ abîmé").Count == 0, string.Join(" | ", commands.Select(Shields.PersistenceShield.WithoutSecrets)));
        var codex = Shields.PersistenceShield.TomlCommands("model = \"x\"\nnotify = [\"python\", 'C:\\a b\\n.py']\r\n[mcp_servers.a]\ncommand = \"npx\"\nargs = [\n  \"-y\",\n  \"x[1]\"\n]\n" +
                                                               "[mcp_servers.a.env]\nK = \"v\"\n# command = \"non\"\n[mcp_servers.b]\nargs = [\"seul\"]\ncommand = 'b.exe'\n");
        truth("Assistants de programmation : réglages de Codex (TOML)", codex.SequenceEqual(new[] { "python \"C:\\a b\\n.py\"", "npx -y x[1]", "b.exe seul" }), string.Join(" | ", codex));
        truth("Assistants de programmation : les clés d'accès ne sont jamais affichées", !Shields.PersistenceShield.WithoutSecrets(commands[1]).Contains("abcdef") &&
            !Shields.PersistenceShield.WithoutSecrets("outil --header \"Authorization: Bearer abcdef123456\"").Contains("abcdef") &&
            Shields.PersistenceShield.WithoutSecrets("node outil.mjs --port 8080") == "node outil.mjs --port 8080", "");

        // Leurres discrets : noms ordinaires, stables sur ce PC, différents d'un PC à l'autre, jamais un document de l'utilisateur.
        byte[] one = System.Security.Cryptography.SHA256.HashData(new byte[] { 1 }), two = System.Security.Cryptography.SHA256.HashData(new byte[] { 2 });
        string[] a = Shields.RansomwareShield.DiscreetNames(one), b = Shields.RansomwareShield.DiscreetNames(two);
        truth("Leurres discrets : propres à chaque PC, sans le nom de Rempart", a.SequenceEqual(Shields.RansomwareShield.DiscreetNames(one)) && !a.Intersect(b).Any() &&
            a.Concat(b).All(n => !n.Contains("empart", StringComparison.OrdinalIgnoreCase) && !n.Contains("eurre", StringComparison.OrdinalIgnoreCase) && n.IndexOfAny(Path.GetInvalidFileNameChars()) < 0) &&
            string.CompareOrdinal(a[0], a[1]) < 0 && !Shields.RansomwareShield.IsOwnDecoy(System.Text.Encoding.UTF8.GetBytes("mon vrai document")), string.Join(", ", a));

        // « Faire confiance » vaut pour ce fichier, pas pour celui qui prendra sa place.
        string mine = Path.Combine(root, "mon-outil.exe"), typed = Path.Combine(root, "ecrit.exe"), signed = Path.Combine(root, "signe.exe");
        foreach (string f in new[] { mine, typed, signed })
        {
            File.WriteAllText(f, "version honnête");
        }

        string signer = "Éditeur d'essai";
        exclusions.SignerOf = p => p == signed ? signer : null;
        exclusions.Add(ExclusionType.File, mine, null, bind: true);
        exclusions.Add(ExclusionType.Process, signed, null, bind: true);
        exclusions.Add(ExclusionType.File, typed, null);
        exclusions.Add(ExclusionType.Process, Path.Combine(root, "disparu.exe"), null, bind: true);
        bool before = exclusions.IsPathExcluded(mine) && exclusions.IsProcessExcluded(signed) && exclusions.IsPathExcluded(typed);
        foreach (string f in new[] { mine, typed, signed, Path.Combine(root, "disparu.exe") })
        {
            File.WriteAllText(f, "autre contenu, bien plus long que le premier");
        }

        truth("Fichier approuvé puis remplacé : plus approuvé", before && !exclusions.IsPathExcluded(mine) && !exclusions.IsProcessExcluded(Path.Combine(root, "disparu.exe")), "");
        truth("Mise à jour du même éditeur : toujours approuvée ; adresse écrite par l'utilisateur : respectée", exclusions.IsProcessExcluded(signed) && exclusions.IsPathExcluded(typed), "");
        exclusions.Add(ExclusionType.Process, "signe.exe", null);
        exclusions.Add(ExclusionType.Process, "mon-outil.exe", null);
        truth("Exclusion par le nom seul : vaut pour un programme signé ou installé, pas pour un inconnu du même nom",
            exclusions.IsProcessExcluded(signed) && !exclusions.IsProcessExcluded(mine) && exclusions.IsProcessExcluded(@"C:\Windows\System32\mon-outil.exe"), "");
        exclusions.Remove(exclusions.List().First(e => e.Value == "signe.exe").Id);
        signer = "Un autre";
        File.WriteAllText(signed, "signé par quelqu'un d'autre");
        truth("Même adresse, autre éditeur : plus approuvé", !exclusions.IsProcessExcluded(signed), "");
        exclusions.Add(ExclusionType.File, mine, null, bind: true);
        truth("Approuvé de nouveau : le nouveau contenu l'est", exclusions.IsPathExcluded(mine), "");
    }

    private static void SignatureTests(string root, Action<string, bool, string> truth)
    {
        var trust = new TrustVerifier();
        string? signed = new[] { "ntoskrnl.exe", "kernel32.dll", "notepad.exe", "ntdll.dll" }.Select(n => Path.Combine(Environment.SystemDirectory, n))
            .FirstOrDefault(p => File.Exists(p) && HasEmbedded(p) && trust.Verify(p).Level == TrustLevel.Microsoft);
        if (signed is null)
        {
            truth("Programme de Microsoft à signature intégrée", false, "introuvable");
            return;
        }

        truth("Signature de Microsoft reconnue à l'empreinte de sa racine", true, Path.GetFileName(signed));
        string Stuffed(string name, byte[] extra)
        {
            // Zone de signature allongée, comme le permet la faille CVE-2013-3900 : la signature reste valable pour Windows.
            byte[] bytes = File.ReadAllBytes(signed);
            int pe = BitConverter.ToInt32(bytes, 0x3C);
            int entry = pe + 0x18 + (BitConverter.ToUInt16(bytes, pe + 0x18) == 0x20B ? 112 : 96) + 32;
            int start = BitConverter.ToInt32(bytes, entry), size = BitConverter.ToInt32(bytes, entry + 4);
            int padded = (extra.Length + 7) & ~7;
            Array.Resize(ref bytes, start + size + padded);
            extra.CopyTo(bytes, start + size);
            BitConverter.GetBytes(size + padded).CopyTo(bytes, entry + 4);
            BitConverter.GetBytes(BitConverter.ToInt32(bytes, start) + padded).CopyTo(bytes, start);
            string path = Path.Combine(root, name);
            File.WriteAllBytes(path, bytes);
            return path;
        }

        var tag = trust.Verify(Stuffed("numero.dll", Encoding.ASCII.GetBytes("canal=essai;numero=12345")));
        truth("Petit numéro ajouté par un éditeur : signature gardée", tag.Level is TrustLevel.Microsoft or TrustLevel.Signed, tag.Level.ToString());
        var script = trust.Verify(Stuffed("script.dll", Encoding.ASCII.GetBytes("\r\n<scr" + "ipt language=\"vbscr" + "ipt\">MsgBox 1</scr" + "ipt>\r\n")));
        truth("Script caché dans la signature de Microsoft", script is { Level: TrustLevel.UntrustedSignature, Hidden.Kind: HiddenKind.Script }, script.Detail ?? "");
        byte[] inner = File.ReadAllBytes(Path.Combine(Environment.SystemDirectory, "where.exe"));
        var program = trust.Verify(Stuffed("programme.dll", inner));
        truth("Programme caché dans la signature de Microsoft", program is { Level: TrustLevel.UntrustedSignature, Hidden.Kind: HiddenKind.Program }, program.Detail ?? "");

        // Fausse racine « Microsoft Root … » : le nom ne suffit plus.
        using var key = System.Security.Cryptography.RSA.Create(2048);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=Microsoft Root Certificate Authority 2012", key,
            System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        using var fake = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        truth("Autorité nommée « Microsoft Root » mais fabriquée", !SystemRoots.IsMicrosoft(fake.RawData) && SystemRoots.IsAddedHere(fake.RawData), "inconnue de Windows");
    }

    private static bool HasEmbedded(string path)
    {
        using var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return PeAnalyzer.Parse(file, headersOnly: false) is { HasSecurityDirectory: true };
    }

    private static void ScanTests(string root, Action<string, bool, string> truth)
    {
        var scanner = new ScanEngine(new SignatureDatabase(), Rempart.Core.Engine.Rules.RuleEngine.LoadDefault(null, _ => { }), new TrustVerifier(), new ExclusionManager(null));
        var options = new ScanOptions { UseCache = false };
        string small = Path.Combine(root, "petit.exe"), bloated = Path.Combine(root, "gonfle.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "where.exe"), small);
        long useful = new FileInfo(small).Length;
        File.Copy(small, bloated);
        using (var grow = new FileStream(bloated, FileMode.Open, FileAccess.Write))
        {
            grow.SetLength(260L << 20);
        }

        var watch = Stopwatch.StartNew();
        var big = scanner.ScanFile(bloated, options);
        truth("Programme gonflé à 260 Mo avec du vide", big.Findings.Any(f => f.RuleId == "PE.BLOATED"), $"{watch.ElapsedMilliseconds} ms, {big.Score}/100");
        using (var stream = File.OpenRead(bloated))
        {
            long kept = PaddedProgram.UsefulLength(stream);
            truth("Partie utile retrouvée", kept >= useful && kept <= useful + (3 << 20), $"{kept >> 20} Mo sur 260");
        }

        string dense = Path.Combine(root, "dense.bin");
        byte[] random = new byte[1 << 20];
        using (var fill = File.Create(dense))
        {
            for (int i = 0; i < 48; i++)
            {
                Random.Shared.NextBytes(random);
                fill.Write(random);
            }
        }

        using (var stream = File.OpenRead(dense))
        {
            truth("Gros fichier plein : rien n'est retiré", PaddedProgram.UsefulLength(stream) == stream.Length, "");
        }

        string zip = Path.Combine(root, "gonfle.zip");
        using (var archive = System.IO.Compression.ZipFile.Open(zip, System.IO.Compression.ZipArchiveMode.Create))
        {
            System.IO.Compression.ZipFileExtensions.CreateEntryFromFile(archive, bloated, "facture.exe", System.IO.Compression.CompressionLevel.Fastest);
        }

        var packed = scanner.ScanFile(zip, options);
        truth("Archive minuscule qui contient un programme gonflé", packed.Findings.Any(f => f.RuleId == "ARCHIVE.BLOATED"), $"{new FileInfo(zip).Length >> 10} Ko, {packed.Score}/100");

        using (var locked = OpenWhenFree(small))
        {
            locked.Lock(0, locked.Length);
            var result = scanner.ScanFile(small, options);
            truth("Fichier verrouillé contre la lecture : lu quand même", result.Error is null && result.Sha256 is not null && result.Findings.Any(f => f.RuleId == "FILE.LOCKED"), result.Error ?? $"{result.Score}/100");
            locked.Unlock(0, locked.Length);
        }
    }

    /// <summary>L'antivirus du PC peut être en train de lire le fichier d'essai qui vient d'être écrit : quelques secondes de patience.</summary>
    private static FileStream OpenWhenFree(string path)
    {
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                return new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
            }
            catch (IOException) when (attempt < 40)
            {
                Thread.Sleep(250);
            }
        }
    }

    /// <summary>Chemins faits pour rendre un programme illisible ou intouchable.</summary>
    private static void PathTests(string root, Action<string, bool, string> truth)
    {
        var scanner = new ScanEngine(new SignatureDatabase(), Rempart.Core.Engine.Rules.RuleEngine.LoadDefault(null, _ => { }), new TrustVerifier(), new ExclusionManager(null));
        var options = new ScanOptions { UseCache = false };
        string where = Path.Combine(Environment.SystemDirectory, "where.exe");
        bool Read(string path) => scanner.ScanFile(path, options) is { Error: null, Skipped: false, Sha256: not null };

        string native = NtPathConverter.ToNtPath(where), hidden = @"\\?\GLOBALROOT" + native;
        truth("Disque sans lettre : programme lisible", native.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase) && Read(hidden), "");
        string unknown = NtPathConverter.ToDosPath(@"\Device\HarddiskVolume987\dossier\virus.exe");
        truth("Disque inconnu : adresse directe gardée", unknown == @"\\?\GLOBALROOT\Device\HarddiskVolume987\dossier\virus.exe", unknown);
        truth("Canal interne : laissé tel quel", NtPathConverter.ToDosPath(@"\Device\NamedPipe\essai") == @"\Device\NamedPipe\essai", "");
        truth("Autre ordinateur : adresse retrouvée",
            NtPathConverter.ToDosPath(@"\Device\Mup\192.0.2.7@80\dossier\facture.exe") == @"\\192.0.2.7@80\dossier\facture.exe" &&
            NtPathConverter.ToDosPath(@"\Device\Mup\;WebDavRedirector\;Z:00000000000f1234\site.example@SSL\DavWWWRoot\a.exe") == @"\\site.example@SSL\DavWWWRoot\a.exe", "");

        foreach (string odd in new[] { "virus.exe.", "virus2.exe ", "aux.exe" })
        {
            string plain = Path.Combine(root, "noms") + "\\" + odd;
            Directory.CreateDirectory(Path.Combine(root, "noms"));
            File.Copy(where, @"\\?\" + plain);
            truth($"Nom piégé « {odd} » : lu", Read(plain), "");
            File.Delete(@"\\?\" + plain);
        }

        string ordinary = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Dossier .net\a.b\programme.exe");
        truth("Chemin ordinaire : inchangé", LocalFile.Exact(ordinary) == ordinary && LocalFile.Exact(@"C:\a\..\b.exe") == @"C:\a\..\b.exe", "");

        string offline = Path.Combine(root, "hors-ligne.exe");
        File.Copy(where, offline);
        File.SetAttributes(offline, FileAttributes.Offline);
        truth("Attribut « hors ligne » posé sur un programme : lu quand même", Read(offline), "");
        File.SetAttributes(offline, FileAttributes.Normal);

        bool Touchable(string path) => Core.ProcessTracker.HasVerifiablePath(new Core.ProcessRecord { Pid = 4242, ImagePath = path });
        truth("Programme lancé d'un partage ou d'un disque sans lettre : arrêtable", Touchable(@"\\192.0.2.7@80\dossier\facture.exe") && Touchable(@"\\NAS\outils\a.exe") && Touchable(hidden) && Touchable(where) && !Touchable("Registry"), "");
        truth("Programme lancé d'un serveur d'Internet : refusé ; d'un NAS lisible : jugé sur son contenu",
            Shields.ProcessShield.RemoteImage(@"\\192.0.2.7@80\dossier\facture.exe", false) is { Score: >= 80 } &&
            Shields.ProcessShield.RemoteImage(@"\\site.example@SSL\DavWWWRoot\a.exe", false) is { Score: >= 80 } &&
            Shields.ProcessShield.RemoteImage(@"\\NAS\outils\a.exe", true) is null && Shields.ProcessShield.RemoteImage(@"\\NAS\outils\a.exe", false) is { Score: < 50 } &&
            Shields.ProcessShield.RemoteImage(where, true) is null && Shields.ProcessShield.RemoteImage(hidden, false) is null, "");

        // Faux parent : le vrai créateur est gardé, sauf si c'est un composant de Windows qui agit pour un autre.
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
        var tracker = new Core.ProcessTracker(new TrustVerifier());
        int explorer = Process.GetProcessesByName("explorer").FirstOrDefault()?.Id ?? 0;
        var lied = tracker.OnStart(3_999_996, explorer, where, DateTime.UtcNow, Environment.ProcessId);
        var honest = tracker.OnStart(3_999_992, Environment.ProcessId, where, DateTime.UtcNow, Environment.ProcessId);
        truth("Faux parent démasqué", lied.ParentPid == Environment.ProcessId && lied.ClaimedParentPid == explorer && honest.ClaimedParentPid == 0, "");
        truth("Élévation des droits par Windows : parent annoncé accepté", Core.ProcessTracker.IsBroker(windows + @"System32\svchost.exe", windows) &&
            !Core.ProcessTracker.IsBroker(windows + @"System32\WindowsPowerShell\v1.0\powershell.exe", windows) && !Core.ProcessTracker.IsBroker(windows + @"Temp\a.exe", windows) &&
            !Core.ProcessTracker.IsBroker(@"C:\Users\Public\svchost.exe", windows), "");
    }

    /// <summary>Un virus arrêté l'est avec tous ses complices, et jamais avec les applications de l'utilisateur.</summary>
    private static void FamilyTests(Action<string, bool, string> truth)
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
        var t0 = DateTime.UtcNow.AddMinutes(-5);
        Core.ProcessRecord Of(int pid, int parent, string path, double start, double end = -1) =>
            new() { Pid = pid, ParentPid = parent, ImagePath = path, StartUtc = t0.AddSeconds(start), EndUtc = end < 0 ? null : t0.AddSeconds(end) };
        var virus = Of(100, 50, @"C:\Users\u\Downloads\facture.exe", 0);
        var relay = Of(101, 100, windows + @"System32\cmd.exe", 1, 2);
        var accomplice = Of(102, 101, @"C:\Users\u\AppData\Local\Temp\suite.exe", 1.5);
        var shell = Of(103, 100, windows + "explorer.exe", 3);
        var game = Of(104, 103, @"C:\Program Files\Jeu\jeu.exe", 20);
        var stranger = Of(105, 101, @"C:\Program Files\Autre\autre.exe", 60); // numéro 101 repris par un autre programme depuis
        var family = Core.ProcessTracker.Family(virus, [virus, relay, accomplice, shell, game, stranger], p => p == shell);
        truth("Virus arrêté avec son complice, même derrière une commande déjà refermée", family.Count == 1 && family[0] == accomplice,
            $"{family.Count} : l'Explorateur relancé, le jeu ouvert ensuite et un numéro repris n'en font pas partie");

        var hollow = Of(110, 100, windows + @"System32\svchost.exe", 4);
        var services = Of(60, 4, windows + @"System32\services.exe", -900);
        truth("« svchost » ouvert par un virus : arrêtable ; celui de Windows, jamais", Core.ProcessTracker.IsImpostor(hollow, virus, windows) &&
            Core.ProcessTracker.IsImpostor(hollow, relay, windows) && !Core.ProcessTracker.IsImpostor(hollow, services, windows) &&
            !Core.ProcessTracker.IsImpostor(hollow, null, windows) && !Core.ProcessTracker.IsImpostor(shell, virus, windows), "");

        // Vrais processus, sans danger : une commande qui attend, et ce qu'elle a lancé.
        using var parent = Process.Start(new ProcessStartInfo(windows + @"System32\cmd.exe", "/c \"ping -n 40 127.0.0.1 >nul\"") { CreateNoWindow = true, UseShellExecute = false });
        if (parent is null)
        {
            truth("Commande d'essai lancée", false, "");
            return;
        }

        try
        {
            var tracker = new Core.ProcessTracker(new TrustVerifier());
            var root = tracker.OnStart(parent.Id, Environment.ProcessId, windows + @"System32\cmd.exe", DateTime.UtcNow);
            List<Core.ProcessRecord> found = [];
            for (int i = 0; i < 50 && !found.Any(p => p.Name.Equals("ping.exe", StringComparison.OrdinalIgnoreCase)); i++)
            {
                Thread.Sleep(100);
                found = tracker.Family(root, ask: true);
            }

            bool seen = found.Any(p => p.Name.Equals("ping.exe", StringComparison.OrdinalIgnoreCase)) && found.All(p => p.Pid != Environment.ProcessId);
            truth("Enfant pas encore annoncé : retrouvé en demandant à Windows", seen, string.Join(", ", found.Select(p => p.Name)));
            truth("Vrai « svchost » de Windows : protégé", Process.GetProcessesByName("svchost").Take(5).All(p => tracker.Get(p.Id) is not { } r || tracker.IsCritical(r)), "");
        }
        finally
        {
            parent.Kill(entireProcessTree: true);
        }

        truth("Dossiers de Windows ouverts à tous : leurs fichiers ne sont pas « à Windows »", Core.ResponseManager.BelongsToWindows(windows + @"System32\kernel32.dll") &&
            !Core.ResponseManager.BelongsToWindows(windows + @"Temp\charge.dll") && !Core.ResponseManager.BelongsToWindows(windows + @"Tasks\charge.dll") &&
            !Core.ResponseManager.BelongsToWindows(@"C:\WindowsFaux\charge.dll"), "");
    }

    /// <summary>Dates falsifiées, pilotes retouchés, scripts qui se réclament du fichier d'un autre.</summary>
    private static void DisguiseTests(string root, Action<string, bool, string> truth)
    {
        string late = Path.Combine(root, "vieilli.exe"), moved = Path.Combine(root, "vieilli2.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "where.exe"), late);
        Arrival.Note(late);
        File.SetCreationTimeUtc(late, DateTime.UtcNow.AddYears(-3));
        truth("Fichier qui se vieillit de trois ans : vraie date d'arrivée gardée", DateTime.UtcNow - Arrival.Utc(late) < TimeSpan.FromMinutes(1) && Arrival.ClaimsToBeOlder(late), "");
        File.Move(late, moved);
        Arrival.Renamed(late, moved);
        truth("Renommé ensuite : toujours démasqué", Arrival.ClaimsToBeOlder(moved) && !Arrival.ClaimsToBeOlder(late), "");

        string? signed = new[] { "ntoskrnl.exe", "ntdll.dll", "kernel32.dll" }.Select(n => Path.Combine(Environment.SystemDirectory, n)).FirstOrDefault(HasEmbedded);
        byte[] original = File.ReadAllBytes(signed!);
        string digest = SignedHash.Compute(original)!;
        int pe = BitConverter.ToInt32(original, 0x3C), entry = pe + 0x18 + 112 + 32, start = BitConverter.ToInt32(original, entry);
        truth("Empreinte protégée par la signature : la même que celle écrite par Microsoft", original.AsSpan(start).IndexOf(Convert.FromHexString(digest)) > 0, digest[..12] + "…");
        byte[] touched = (byte[])original.Clone();
        touched[pe + 0x18 + 64] ^= 0x5A; // somme de contrôle
        touched[^1] ^= 0x5A;             // bourrage de la signature
        byte[] altered = (byte[])original.Clone();
        altered[0x1000] ^= 1;
        truth("Pilote retouché sans casser la signature : reconnu quand même", SignedHash.Compute(touched) == digest && SignedHash.Compute(altered) != digest &&
            SignedHash.Compute([1, 2, 3]) is null, "");
        var (list, vulnerable, _) = SignatureUpdater.BuildDriverList("Id,Category,KnownVulnerableSamples_SHA256,Tags,KnownVulnerableSamples_Authentihash_SHA256\r\n" +
            $"1,vulnerable driver,{new string('a', 64)},essai.sys,{digest}\r\n");
        truth("Liste des pilotes : les deux empreintes sont lues", vulnerable == 2 && list.Contains(digest + ";" + SignatureUpdater.VulnerableDriverFamily + "essai"), "");
        var known = new SignatureDatabase();
        known.Add(digest, "Rempart:Hash/" + SignatureUpdater.VulnerableDriverFamily + "essai");
        string driver = Path.Combine(root, "essai.sys");
        File.WriteAllBytes(driver, touched);
        var seen = new ScanEngine(known, Rempart.Core.Engine.Rules.RuleEngine.LoadDefault(null, _ => { }), new TrustVerifier(), new ExclusionManager(null)).ScanFile(driver, new ScanOptions { UseCache = false });
        truth("Pilote dangereux retouché : signalé à l'analyse", seen.Findings.Any(f => f.RuleId == "HASH.VULNDRIVER"), $"{seen.Verdict} ({seen.Score})");

        string script = Path.Combine(root, "module.psm1");
        File.WriteAllText(script, "function Get-Essai {\r\n    'bonjour'\r\n}\r\n# fin\r\n");
        byte[] Unicode(string text) => Encoding.Unicode.GetBytes(text);
        truth("Script qui vient bien du fichier annoncé", Shields.ScriptShield.ComesFrom(script, Unicode("function Get-Essai {\n    'bonjour'\n}")) && Shields.ScriptShield.ComesFrom(script, File.ReadAllBytes(script)), "");
        truth("Script qui se réclame du fichier d'un autre", !Shields.ScriptShield.ComesFrom(script, Unicode("Write-Output 'autre chose'")) &&
            !Shields.ScriptShield.ComesFrom(Path.Combine(root, "absent.ps1"), Unicode("bonjour")) && !Shields.ScriptShield.ComesFrom(@"\\serveur\a.ps1", Unicode("bonjour")), "");

        // Les modules de Windows n'ont pas de marque d'encodage : PowerShell 5 les lit dans l'alphabet du PC, et tout PowerShell les charge au démarrage.
        string accents = Path.Combine(root, "accents.psd1");
        const string said = "@{ Copyright=\"© Essai\" ; Note='déjà là' }";
        File.WriteAllBytes(accents, new UTF8Encoding(false).GetBytes(said));
        bool fromUtf8 = Shields.ScriptShield.ComesFrom(accents, Unicode(Encoding.Latin1.GetString(new UTF8Encoding(false).GetBytes(said))));
        File.WriteAllBytes(accents, Encoding.Latin1.GetBytes(said));
        truth("Module accentué sans marque d'encodage : reconnu comme venant de son fichier", fromUtf8 && Shields.ScriptShield.ComesFrom(accents, Unicode(said)) &&
            !Shields.ScriptShield.ComesFrom(accents, Unicode("é©")) && !Shields.ScriptShield.ComesFrom(accents, Unicode("@{ Copyright=\"© Autre\"")), "");
        var (read, foreign) = Shields.ScriptShield.WindowsModules();
        truth("Modules de PowerShell livrés avec Windows : tous reconnus", read > 0 && foreign.Count == 0, $"{read} fichiers lus, {foreign.Count} non reconnus {string.Join(", ", foreign.Take(3))}");

        var pieces = new Shields.ScriptPieces();
        var now = DateTime.UtcNow;
        string? early = pieces.Rejoin("1|a", 2, 3, "deux ", now), other = pieces.Rejoin("1|b", 1, 2, "x", now), still = pieces.Rejoin("1|a", 1, 3, "un ", now);
        truth("Long script en morceaux : relu en entier, même dans le désordre", early is null && other is null && still is null && pieces.Rejoin("1|a", 3, 3, "trois", now) == "un deux trois" &&
            pieces.Rejoin("1|c", 5, 3, "faux", now) is null, "");
    }

    /// <summary>Virus signés : une signature d'inconnu ne dispense plus de la surveillance.</summary>
    private static void SignerTests(Action<string, bool, string> truth)
    {
        const string user = @"C:\Users\Alice\Downloads\outil.exe", installed = @"C:\Program Files\Outil\outil.exe";
        bool Unproven(string? signer, string path = user, bool habitual = false, TrustLevel level = TrustLevel.Signed) => EstablishedPublishers.IsUnproven(level, signer, path, habitual);
        truth("Signé par un inconnu, tout nouveau, chez l'utilisateur : surveillé", Unproven("Société Écran 2026 Ltd") && Unproven(null), "");
        truth("Grand éditeur, logiciel installé ou habituel : signature acceptée", !Unproven("Discord Inc.") && !Unproven("Société Écran 2026 Ltd", installed) &&
            !Unproven("Société Écran 2026 Ltd", habitual: true) && !Unproven("Microsoft Corporation", level: TrustLevel.Microsoft), "");
        var (factor, traits) = Behavior.BehaviorJudge.AssessReputation(user, TrustLevel.Signed, abusable: false);
        int injection = Behavior.BehaviorJudge.Combine([95], factor), several = Behavior.BehaviorJudge.Combine([95, 90, 85], factor), faint = Behavior.BehaviorJudge.Combine([25, 30], factor);
        truth("Inconnu signé qui injecte du code : pause et question, jamais arrêté d'office", injection is >= 50 and < 80 && several < 80 && faint < 50, $"{injection} %, {several} % ({traits[0]})");
        truth("Inconnu signé qui écrit dans LSASS", Shields.SpywareShield.ClassifyLsassAccess(user, "", TrustLevel.UntrustedSignature, 0x1FFFFF).Score >= 80, "comme un programme sans signature");
    }

    private static void ControlTests(string root, Action<string, bool, string> truth)
    {
        var strong = new AppSettings();
        bool Weaker(Action<AppSettings> change)
        {
            var next = strong.Clone();
            change(next);
            return SelfDefense.Citadel.Weakens(strong, next);
        }

        truth("Couper un cerveau, les archives ou la confirmation affaiblit la protection",
            Weaker(s => s.ProgramBrain = false) && Weaker(s => s.ScriptBrain = false) && Weaker(s => s.AttackStory = false) && Weaker(s => s.VigilanceBrain = false) &&
            Weaker(s => s.ScanArchives = false) && Weaker(s => s.ConfirmWeakening = false) && Weaker(s => s.MaxFileSizeMB = 1), "accord de Windows demandé");
        truth("Changer les notifications ou le cerveau « Adaptation » n'affaiblit rien", !Weaker(s => s.Notifications = false) && !Weaker(s => s.AdaptationBrain = false), "");

        var trust = new TrustVerifier();
        string foreign = Path.Combine(root, "intrus.dll");
        File.WriteAllBytes(foreign, Encoding.ASCII.GetBytes("MZ pas une vraie bibliothèque"));
        truth("Bibliothèque étrangère dans la fenêtre de Rempart", Ipc.ClientIntegrity.IsForeign(foreign, trust) &&
            !Ipc.ClientIntegrity.IsForeign(Path.Combine(Environment.SystemDirectory, "kernel32.dll"), trust), "refusée ; celles de Windows acceptées");
        var mine = MemoryInspector.ImageFiles(Environment.ProcessId);
        truth("Bibliothèques d'un programme vues par Windows", mine.Any(f => f.EndsWith(@"\ntdll.dll", StringComparison.OrdinalIgnoreCase)), $"{mine.Count} fichiers");
    }

    /// <summary>Windows redonne vite le numéro d'un programme terminé : une annonce en retard ne doit jamais geler ni arrêter le suivant.</summary>
    private static void TakenNumberTests(Action<string, bool, string> truth)
    {
        string ping = Path.Combine(Environment.SystemDirectory, "ping.exe"), other = Path.Combine(Environment.SystemDirectory, "where.exe");
        using var p = Process.Start(new ProcessStartInfo(ping, "-n 40 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true })!;
        try
        {
            var born = ProcessNative.GetStartTime(p.Id)!.Value;
            var late = new Core.ProcessRecord { Pid = p.Id, ImagePath = other, StartUtc = DateTime.UtcNow, CreatedUtc = born.AddMilliseconds(-300) };
            truth("Numéro repris : le programme suivant n'est ni gelé ni arrêté",
                ProcessNative.IsTaken(p.Id, late.CreatedUtc, other) && !ProcessNative.Suspend(p.Id, late.CreatedUtc, other) &&
                !ProcessNative.Terminate(p.Id, late.CreatedUtc, other) && ProcessNative.FirstThreadSuspendCount(p.Id) == 0 && !p.HasExited, "");
            truth("Numéro repris : l'ancien est reconnu comme terminé", Core.ResponseManager.HasEnded(late), "");

            var same = new Core.ProcessRecord { Pid = p.Id, ImagePath = ping, StartUtc = DateTime.UtcNow, CreatedUtc = born };
            bool held = ProcessNative.Suspend(p.Id, born, ping) && ProcessNative.FirstThreadSuspendCount(p.Id) == 1 && ProcessNative.Resume(p.Id);
            truth("Bon programme : mis en pause comme avant", held && !Core.ResponseManager.HasEnded(same), "");
            // Heure inconnue, mal lue, ou même fichier : dans le doute, rien n'échappe à la pause.
            bool doubt = new (DateTime? At, string Path)[] { (null, other), (born.AddHours(-1), other), (born.AddMinutes(5), other), (born.AddSeconds(-1), ping) }
                .All(c => ProcessNative.Suspend(p.Id, c.At, c.Path) && ProcessNative.Resume(p.Id));
            truth("Heure douteuse : la pause reste possible", doubt && ProcessNative.FirstThreadSuspendCount(p.Id) == 0, "inconnue, décalée d'une heure, dans l'avenir, même fichier");
            truth("Bon programme : arrêté comme avant", ProcessNative.Terminate(p.Id, born, ping) && p.WaitForExit(5000), "");
        }
        finally
        {
            if (!p.HasExited)
            {
                p.Kill();
            }
        }
    }

    private static void ImageTests(Action<string, bool, string> truth)
    {
        TakenNumberTests(truth);
        string me = Environment.ProcessPath!;
        truth("Programme en mémoire = fichier du disque", ImageIntegrity.InMemory(Environment.ProcessId) is not null &&
            ImageIntegrity.Check(Environment.ProcessId, me) == ImageIntegrity.Finding.None, Path.GetFileName(me));
        truth("Fichier remplacé après le chargement", ImageIntegrity.Check(Environment.ProcessId, Path.Combine(Environment.SystemDirectory, "where.exe")) == ImageIntegrity.Finding.Different, "");
        truth("Fichier effacé avant le démarrage", ImageIntegrity.Check(Environment.ProcessId, Path.Combine(Path.GetTempPath(), "absent-" + Guid.NewGuid().ToString("N") + ".exe")) == ImageIntegrity.Finding.Vanished, "");

        int seen = 0;
        var wrong = new List<string>();
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                try
                {
                    if (process.Id > 4 && ProcessNative.GetImagePath(process.Id) is { Length: > 3 } path)
                    {
                        seen++;
                        if (ImageIntegrity.Check(process.Id, path) is not ImageIntegrity.Finding.None and var found)
                        {
                            wrong.Add($"{Path.GetFileName(path)} ({found})");
                        }
                    }
                }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
                {
                    // terminé entre-temps
                }
            }
        }

        // Un logiciel mis à jour pendant qu'il tourne diffère normalement de son fichier : le vrai contrôle se fait au lancement, en pause.
        truth("Programmes ouverts en ce moment : conformes à leur fichier", wrong.Count <= seen / 50, $"{seen} vus{(wrong.Count > 0 ? ", écarts : " + string.Join(", ", wrong) : "")}");
    }

    /// <summary>
    /// --trust-audit &lt;relevé.tsv&gt; : revérifie la signature des programmes d'un relevé de marge-sains.ps1 et montre ce qui change
    /// (confiance perdue ou gagnée, données cachées, autorité ajoutée).
    /// </summary>
    public static int TrustAudit(string list)
    {
        Console.OutputEncoding = Encoding.UTF8;
        var rows = File.ReadLines(list).Where(l => !l.StartsWith('#')).Select(l => l.Split('\t')).Where(p => p.Length >= 7 && p[3] is "Signed" or "Microsoft").ToList();
        var trust = new TrustVerifier();
        var watch = Stopwatch.StartNew();
        int same = 0, missing = 0, data = 0, bloated = 0;
        var lines = new System.Collections.Concurrent.ConcurrentBag<string>();
        Parallel.ForEach(rows, new ParallelOptions { MaxDegreeOfParallelism = 4 }, row =>
        {
            string path = row[6];
            if (!File.Exists(path))
            {
                Interlocked.Increment(ref missing);
                return;
            }

            if (HiddenPayload.Find(path) is { } hidden)
            {
                Interlocked.Increment(ref data);
                lines.Add($"CACHÉ {hidden.Kind} {hidden.Size} o\t{row[3]}\t{trust.Verify(path).Signer}\t{path}");
            }

            try
            {
                using var file = File.OpenRead(path);
                if (PaddedProgram.IsBloated(file.Length, PaddedProgram.UsefulLength(file)))
                {
                    Interlocked.Increment(ref bloated);
                    lines.Add($"GONFLÉ {file.Length >> 20} Mo\t{path}");
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // verrouillé
            }

            var info = trust.Verify(path);
            if (info.Level.ToString() == row[3])
            {
                Interlocked.Increment(ref same);
            }
            else
            {
                lines.Add($"CHANGÉ {row[3]} -> {info.Level}\t{info.Signer}\t{info.Detail}\t{path}");
            }
        });
        foreach (string line in lines.Order().Take(150))
        {
            Console.WriteLine(line);
        }

        Console.WriteLine($"{rows.Count} programmes signés, {missing} absents, {same} inchangés, {data} avec données ajoutées, {bloated} gonflés, {lines.Count(l => l.StartsWith("CHANGÉ", StringComparison.Ordinal))} changements, {watch.Elapsed.TotalSeconds:0} s");
        return 0;
    }
}
