using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Immune;
using Rempart.Core.Models;
using Rempart.Service.Agents;
using Rempart.Service.Cleaner;

namespace Rempart.Service.Cli;

/// <summary>
/// Auto-test de la mémoire immunitaire (fragments, anticorps, variantes, sélection négative), des agents (icônes, nom
/// affiché par le Gestionnaire des tâches) et du méga désinstalleur (Cerbère, Faucheuse, Coffre, fichiers indestructibles).
/// Tout se passe en mémoire ou dans un dossier temporaire ; rien de dangereux n'est écrit.
/// </summary>
internal static class CleanerImmuneTests
{
    private sealed class QuietReporter : IAgentReporter
    {
        public void Progress(double fraction, string text)
        {
        }

        public void Item(object item)
        {
        }

        public void Log(string text)
        {
        }
    }

    private static string S(params string[] parts) => string.Concat(parts);

    public static void Run(ScanEngine engine, ScanOptions options, Action<string, bool, string> truth)
    {
        Immune(engine, options, truth);
        Console.WriteLine();
        Agents(truth);
        Console.WriteLine();
        Guard(truth);
        Console.WriteLine();
        Reaper(truth);
    }

    // ------------------------------------------------------------------ Mémoire immunitaire

    private static string Sha(byte[] data) => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    private static List<ThreatFinding> Probe(ImmuneMatcher m, byte[] data, string name = "echantillon.bin", string? script = null)
    {
        var session = m.Begin();
        // Lecture par morceaux de taille irrégulière : les fragments à cheval sur deux morceaux doivent être retrouvés.
        int offset = 0, step = 4093;
        while (offset < data.Length)
        {
            int n = Math.Min(step, data.Length - offset);
            m.Feed(session, data.AsSpan(offset, n));
            offset += n;
            step = step * 3 % 70001 + 1000;
        }

        return m.Evaluate(session, Sha(data), @"C:\Essai\" + name, null, script, null, 0, data.Length, FileKind.Unknown);
    }

    private static void Immune(ScanEngine engine, ScanOptions options, Action<string, bool, string> truth)
    {
        var rng = new Random(20261203);
        byte[] threat = new byte[384 * 1024];
        rng.NextBytes(threat);

        // Dendra : découpage en fragments (ancres définies par le contenu, indépendantes de la position).
        var sp = ImmuneLearner.Extract(threat, threat.Length, "echantillon.bin");
        truth("Immunité : la menace est découpée en fragments", sp.Anchors.Length >= 1500 && sp.Sha256 == Sha(threat), $"{sp.Anchors.Length} fragments");

        var shifted = new byte[threat.Length + 7];
        rng.NextBytes(shifted.AsSpan(0, 7));
        threat.CopyTo(shifted, 7);
        var all = Fragments.AnchorSet(threat);
        var allShifted = Fragments.AnchorSet(shifted);
        int common = all.Count(allShifted.Contains);
        truth("Immunité : fragments indépendants de la position (fichier décalé)", common >= all.Count * 0.99, $"{common}/{all.Count} communs");

        // Plasma : forge (soi pas encore appris, sélection négative coupée pour le test).
        var forged = ImmuneLearner.Forge(sp, null, null, negativeSelection: false);
        bool hasEpitopes = forged.Antibodies.Any(a => a.Kind == AntibodyKind.Epitopes && a.Hashes is { Length: ImmuneLearner.EpitopeCount });
        truth("Immunité : empreinte + fragments caractéristiques créés", forged.Antibodies.Any(a => a.Kind == AntibodyKind.Empreinte) && hasEpitopes,
            $"{forged.Antibodies.Count} signature(s)");

        var souvenir = new ImmuneSouvenir
        {
            Name = "Souche d'essai", Lineage = "Essai.Souche", Sha256 = sp.Sha256, Size = sp.Size, Category = ThreatCategory.Trojan,
            Antibodies = forged.Antibodies
        };
        var settings = new ImmuneSettings();
        var matcher = ImmuneMatcher.Compile(new[] { souvenir }, Array.Empty<ImmuneTolerance>(), settings);

        var exact = Probe(matcher, threat);
        truth("Immunité : copie exacte reconnue (empreinte, certitude)", exact.Any(f => ImmuneMatcher.IsDefinitiveRule(f.RuleId) && f.Score == 100),
            string.Join(", ", exact.Select(f => $"{f.RuleId.Split('.')[1]} {f.Score}")));

        // Variante : 3 insertions, 12 % du contenu réécrit par blocs (recompilation, configuration différente…).
        var variant = new List<byte>(threat);
        foreach (int at in new[] { 300_000, 150_000, 40_000 })
        {
            var junk = new byte[777];
            rng.NextBytes(junk);
            variant.InsertRange(at, junk);
        }

        byte[] v = variant.ToArray();
        for (int block = 0; block < v.Length / 512; block++)
        {
            if (rng.NextDouble() < 0.12)
            {
                rng.NextBytes(v.AsSpan(block * 512, 512));
            }
        }

        var vf = Probe(matcher, v, "variante.bin");
        var epi = vf.FirstOrDefault(f => f.RuleId.StartsWith("IMMUNE.EPITOPES.", StringComparison.Ordinal));
        truth("Immunité : variante reconnue (épitopes, sans empreinte)", epi is not null && epi.Score >= 80 && !vf.Any(f => ImmuneMatcher.IsDefinitiveRule(f.RuleId)),
            epi is null ? "non reconnue" : $"score {epi.Score} — {epi.Description}");
        truth("Immunité : nom de variante lisible", epi?.Name == "Rempart:Immunite/Essai.Souche.Variante", epi?.Name ?? "—");

        // Une seule règle publique l'avait désignée : la copie exacte reste une certitude, la version voisine n'est que signalée.
        static ThreatFinding F(string id, int score) => new(id, "x", ThreatCategory.Trojan, score, "");
        truth("Immunité : une règle publique seule ne condamne pas une famille", ImmuneLearner.RestsOnOneRule(new[] { F("YARA.a", 81) }) &&
            ImmuneLearner.RestsOnOneRule(new[] { F("IMMUNE.EPITOPES.1", 90) }) && !ImmuneLearner.RestsOnOneRule(new[] { F("YARA.a", 81), F("YARA.b", 60) }) &&
            !ImmuneLearner.RestsOnOneRule(new[] { F("YARA.a", 81), F("ML.PE", 40) }) && !ImmuneLearner.RestsOnOneRule(new[] { F("ML.PE", 85) }), "règle seule, deux règles, règle et cerveau");
        souvenir.Weak = true;
        var weak = ImmuneMatcher.Compile(new[] { souvenir }, Array.Empty<ImmuneTolerance>(), settings);
        int near = Probe(weak, v, "variante.bin").Sum(f => f.Score);
        truth("Immunité : souvenir d'une règle seule, version voisine signalée sans être retirée", near is >= 50 and < 80 &&
            Probe(weak, threat).Any(f => ImmuneMatcher.IsDefinitiveRule(f.RuleId)), $"score {near}");
        souvenir.Weak = false;

        // « Faire confiance » endort ce qui visait le fichier et ses versions voisines, pas les vaccins de l'utilisateur.
        var trusted = new ImmuneSouvenir { Lineage = "Essai.Pardon", Sha256 = sp.Sha256, Antibodies = ImmuneLearner.Forge(sp, null, null, negativeSelection: false).Antibodies };
        var own = new ImmuneSouvenir { Lineage = "Essai.Vaccin", Sha256 = sp.Sha256, Antibodies = { new Antibody { Kind = AntibodyKind.Empreinte, State = AntibodyState.Actif, Value = sp.Sha256, Forger = "Vous" } } };
        var both = new[] { trusted, own };
        ImmuneLearner.Pardon(both, null, "Rempart:Immunite/Essai.Pardon.Variante");
        bool half = Probe(ImmuneMatcher.Compile(both.Take(1), Array.Empty<ImmuneTolerance>(), settings), v, "variante.bin").Count == 0 &&
            Probe(ImmuneMatcher.Compile(both.Take(1), Array.Empty<ImmuneTolerance>(), settings), threat).Any(f => ImmuneMatcher.IsDefinitiveRule(f.RuleId));
        truth("Immunité : variante pardonnée, la menace d'origine reste reconnue", half, "");
        ImmuneLearner.Pardon(both, sp.Sha256, null);
        truth("Immunité : fichier pardonné oublié, vaccin de l'utilisateur gardé",
            Probe(ImmuneMatcher.Compile(both.Take(1), Array.Empty<ImmuneTolerance>(), settings), threat).Count == 0 && own.Antibodies[0].State == AntibodyState.Actif, "");

        // Rempart ne s'apprend pas lui-même.
        string mine = Path.Combine(AppContext.BaseDirectory, "Rempart.Core.dll");
        byte[] ourselves = File.ReadAllBytes(mine);
        truth("Immunité : une version de Rempart n'est jamais apprise", ImmuneLearner.IsOurs(ImmuneLearner.Extract(ourselves, ourselves.Length, "copie.dll"), new[] { mine }) &&
            !ImmuneLearner.IsOurs(sp, new[] { mine }), "");

        // Ce qui ne doit PAS être reconnu.
        byte[] unrelated = new byte[threat.Length];
        new Random(7).NextBytes(unrelated);
        truth("Immunité : fichier sans rapport ignoré", Probe(matcher, unrelated, "autre.bin").Count == 0, "aucune réaction");

        byte[] remote = (byte[])threat.Clone();
        for (int block = 0; block < remote.Length / 512; block++)
        {
            if (rng.NextDouble() < 0.80)
            {
                rng.NextBytes(remote.AsSpan(block * 512, 512));
            }
        }

        truth("Immunité : parenté trop lointaine ignorée (80 % réécrit)", !Probe(matcher, remote, "lointain.bin").Any(), "aucune réaction");

        var tolerant = ImmuneMatcher.Compile(new[] { souvenir }, new[] { new ImmuneTolerance { Sha256 = sp.Sha256, Reason = "essai" } }, settings);
        truth("Immunité : tolérance respectée", Probe(tolerant, threat).Count == 0, "tolérée");

        var off = ImmuneMatcher.Compile(new[] { souvenir }, Array.Empty<ImmuneTolerance>(), new ImmuneSettings { Enabled = false });
        truth("Immunité : mémoire désactivée = aucune reconnaissance", off.IsEmpty && Probe(off, threat).Count == 0, "inactive");

        // Thymos : sélection négative. Un « soi » qui contient tous les fragments de la menace interdit les épitopes.
        var self = new BloomFilter(200_000, 0.001);
        foreach (ulong h in sp.Anchors)
        {
            self.Add(h);
        }

        var educated = ImmuneLearner.Forge(sp, self, null);
        truth("Immunité : les fragments présents dans les fichiers sains sont écartés",
            educated.RejectedBySelf == sp.Anchors.Length && !educated.Antibodies.Any(a => a.Kind == AntibodyKind.Epitopes), $"{educated.RejectedBySelf} écartés");

        var epitopes = forged.Antibodies.First(a => a.Kind == AntibodyKind.Epitopes);
        var copy = new Antibody { Kind = AntibodyKind.Epitopes, State = AntibodyState.Actif, Hashes = epitopes.Hashes!.ToArray() };
        var partialSelf = new BloomFilter(10_000, 0.0001);
        foreach (ulong h in copy.Hashes!.Take(56))
        {
            partialSelf.Add(h);
        }

        ImmuneLearner.Educate(copy, partialSelf);
        truth("Immunité : signature trop proche d'un fichier sain écartée", copy.State == AntibodyState.Elimine, copy.RejectReason ?? copy.State.ToString());

        // Filtre de Bloom : aucun faux négatif, peu de faux positifs, sauvegarde fidèle.
        var bloom = new BloomFilter(20_000, 0.01);
        var values = Enumerable.Range(0, 20_000).Select(i => Fragments.Mix((ulong)i * 2654435761UL + 17)).ToArray();
        foreach (ulong x in values)
        {
            bloom.Add(x);
        }

        int falsePositives = Enumerable.Range(0, 20_000).Count(i => bloom.MayContain(Fragments.Mix((ulong)i * 40503UL + 99_999_999)));
        using var ms = new MemoryStream();
        bloom.Save(ms);
        ms.Position = 0;
        var loaded = BloomFilter.Load(ms);
        truth("Immunité : index du soi (Bloom) fiable", values.All(bloom.MayContain) && falsePositives < 600 && loaded is not null && values.All(loaded.MayContain),
            $"{falsePositives * 100.0 / 20_000:0.0} % de faux positifs");

        // Esquisse de script : un script retouché (variable renommée, commentaire ajouté) reste reconnu.
        string script = string.Join("\n", Enumerable.Range(0, 40).Select(i =>
            $"$compteur{i % 5} = Get-ChildItem -Path $dossier -Filter '*.txt' | Where-Object {{ $_.Length -gt {i * 10} }} | Measure-Object -Property Length -Sum"));
        byte[] scriptBytes = Encoding.UTF8.GetBytes(script);
        var ssp = ImmuneLearner.Extract(scriptBytes, scriptBytes.Length, "essai.ps1");
        var sforged = ImmuneLearner.Forge(ssp, null, null, negativeSelection: false);
        var ssouvenir = new ImmuneSouvenir { Name = "Script d'essai", Lineage = "Essai.Script", Ganglion = "scripts", Antibodies = sforged.Antibodies };
        var smatcher = ImmuneMatcher.Compile(new[] { ssouvenir }, Array.Empty<ImmuneTolerance>(), settings);
        string retouched = "# version retouchée\n" + script.Replace("$dossier", "$repertoire") + "\nWrite-Output 'fin'";
        var sf = Probe(smatcher, Encoding.UTF8.GetBytes(retouched), "retouche.ps1", retouched);
        truth("Immunité : script retouché reconnu (esquisse)", ssp.Sketch is not null && sf.Any(f => f.RuleId.StartsWith("IMMUNE.ESQUISSE.", StringComparison.Ordinal) && f.Score >= 85),
            string.Join(", ", sf.Select(f => $"{f.RuleId.Split('.')[1]} {f.Score}")));

        // Commande relancée avec une autre charge et depuis un autre dossier.
        string first = S("rundll32.exe \"C:\\Users\\Public\\a1.dll\",", "DemarrerTacheFactice /mode silencieux /jeton QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=");
        string again = S("rundll32.exe \"D:\\Autre\\Dossier\\b2.dll\",", "DemarrerTacheFactice /mode silencieux /jeton WllYV1ZVVFNSUVBPTk1MS0pJSEdGRURDQkE=");
        var cmd = ImmuneLearner.ForgeCommand(first);
        var csouvenir = new ImmuneSouvenir { Name = "Commande d'essai", Lineage = "Essai.Commande", Ganglion = "comportements" };
        if (cmd is not null)
        {
            csouvenir.Antibodies.Add(cmd);
        }

        var cmatcher = ImmuneMatcher.Compile(new[] { csouvenir }, Array.Empty<ImmuneTolerance>(), settings);
        truth("Immunité : attaque relancée avec une autre charge reconnue", cmd is not null && cmatcher.MatchCommand(again, @"C:\Windows\System32\rundll32.exe") is { Score: >= 70 },
            cmd?.Value ?? "commande trop banale");
        truth("Immunité : commande banale jamais apprise", ImmuneLearner.ForgeCommand("cmd.exe /c \"C:\\Outils\\script.bat\"") is null, "refusée");
        // Simple lancement d'un script : c'est son contenu qui compte (le 09/12, ce modèle arrêtait l'installateur et les outils du labo).
        truth("Immunité : simple lancement de script jamais appris",
            ImmuneLearner.ForgeCommand(S("powershell.exe -NoProfile -Execution", "Policy Bypass -File \"C:\\Outils\\installer.ps1\"")) is null, "refusé");

        // Intégration au moteur d'analyse : la variante est bloquée par une vraie analyse.
        var previous = engine.Immune;
        try
        {
            engine.Immune = matcher;
            var r = engine.ScanBuffer(v, "variante.bin", options);
            truth("Immunité : le moteur d'analyse bloque la variante", r.Verdict != Verdict.Clean && r.Findings.Any(f => ImmuneMatcher.IsImmuneRule(f.RuleId)),
                $"{r.Verdict} ({r.Score})");
            var clean = engine.ScanBuffer(unrelated, "autre.bin", options);
            truth("Immunité : le moteur laisse passer un fichier sans rapport", !clean.Findings.Any(f => ImmuneMatcher.IsImmuneRule(f.RuleId)), clean.Verdict.ToString());
        }
        finally
        {
            engine.Immune = previous;
        }
    }

    // ------------------------------------------------------------------ Agents

    private static void Agents(Action<string, bool, string> truth)
    {
        var exes = AgentCatalog.Profiles.Select(p => p.Exe).ToList();
        truth("Agents : un programme distinct par agent", exes.Distinct(StringComparer.OrdinalIgnoreCase).Count() == exes.Count && exes.All(e => e.StartsWith("Rempart")),
            $"{exes.Count} agents");

        var icons = Enum.GetValues<AgentFamily>().Select(AgentIcons.Ico).ToList();
        bool headers = icons.All(i => i.Length > 1000 && i[0] == 0 && i[1] == 0 && i[2] == 1 && i[3] == 0 && i[4] >= 4);
        bool distinct = icons.Select(i => Convert.ToHexString(SHA256.HashData(i))).Distinct().Count() == icons.Count;
        truth("Agents : une icône différente par famille", headers && distinct, $"{icons.Count} familles, {icons[0][4]} tailles chacune");

        string launcher = Path.Combine(AppContext.BaseDirectory, "Rempart.Service.exe");
        if (!File.Exists(launcher))
        {
            truth("Agents : forge (lanceur absent, test ignoré)", true, "ignoré");
            return;
        }

        string dir = Path.Combine(Path.GetTempPath(), "rempart-forge-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        try
        {
            var profile = AgentCatalog.Find("faucheuse")!;
            string exe = Path.Combine(dir, profile.Exe);
            File.Copy(launcher, exe);
            AgentForge.Stamp(exe, profile);
            string? description = AgentForge.ReadDescription(exe);
            truth("Agents : nom affiché dans le Gestionnaire des tâches", description == AgentCatalog.TaskManagerName(profile), description ?? "aucun");

            var info = System.Diagnostics.FileVersionInfo.GetVersionInfo(exe);
            truth("Agents : même nom de produit que les autres programmes (signature)", info.ProductName == "Rempart Antivirus", info.ProductName ?? "aucun");

            // Version signée : un programme signé n'est jamais retouché (la forge effacerait sa signature).
            string runtimeSigned = Path.Combine(System.Runtime.InteropServices.RuntimeEnvironment.GetRuntimeDirectory(), "coreclr.dll");
            bool keepsSigned = !File.Exists(runtimeSigned) || AgentForge.IsSigned(runtimeSigned);
            truth("Agents : programme signé reconnu (jamais reforgé), copie forgée non signée", keepsSigned && !AgentForge.IsSigned(exe),
                File.Exists(runtimeSigned) ? "coreclr.dll signé, agent forgé non signé" : "coreclr.dll absent, agent forgé non signé");
        }
        catch (Exception ex)
        {
            truth("Agents : forge d'un programme d'agent", false, ex.Message);
        }
        finally
        {
            try
            {
                Directory.Delete(dir, true);
            }
            catch
            {
                // ignoré
            }
        }
    }

    // ------------------------------------------------------------------ Cerbère

    private static void Guard(Action<string, bool, string> truth)
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string drive = Path.GetPathRoot(windows)!;
        string documents = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);

        void Refused(string what, string path, bool junk = false) =>
            truth($"Protection du système : refuse {what}", Cerbere.CheckPath(path, junk) is not null, Cerbere.CheckPath(path, junk) ?? "AUTORISÉ !");

        void Allowed(string what, string path, bool junk = false) =>
            truth($"Protection du système : autorise {what}", Cerbere.CheckPath(path, junk) is null, Cerbere.CheckPath(path, junk) ?? "autorisé");

        Refused("la racine du disque", drive);
        Refused("le dossier Windows", windows);
        Refused("un fichier de System32", Path.Combine(Environment.SystemDirectory, "kernel32.dll"));
        Refused("les pilotes", Path.Combine(Environment.SystemDirectory, "drivers"));
        Refused("Program Files", programFiles);
        Refused("Common Files (partagé)", Path.Combine(programFiles, "Common Files"));
        Refused("le dossier Documents", documents);
        Refused("le fichier d'échange", Path.Combine(drive, "pagefile.sys"));
        Refused("les dossiers de Windows Update eux-mêmes", Path.Combine(windows, "SoftwareDistribution"));
        Refused("Rempart lui-même", Path.Combine(AppContext.BaseDirectory, "Rempart.Service.dll"));
        Allowed("le dossier d'une application", Path.Combine(programFiles, "Editeur Fictif", "Application Fictive"));
        Allowed("un fichier temporaire de Windows (ménage)", Path.Combine(windows, "Temp", "fichier.tmp"), junk: true);
        Allowed("un reste de Windows Update (ménage)", Path.Combine(windows, @"SoftwareDistribution\Download\abc123\paquet.cab"), junk: true);

        void KeyRefused(string what, string key) =>
            truth($"Protection du système : protège {what}", Cerbere.CheckRegistry(key) is not null, Cerbere.CheckRegistry(key) ?? "AUTORISÉ !");

        KeyRefused("HKLM\\SOFTWARE\\Microsoft", @"HKLM\SOFTWARE\Microsoft");
        KeyRefused("la liste des services", @"HKLM\SYSTEM\CurrentControlSet\Services");
        KeyRefused("la configuration du système", @"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager");
        KeyRefused("le logiciel d'un autre compte (HKU\\SID\\Software)", @"HKU\S-1-5-21-1-2-3-1001\Software");
        KeyRefused("les classes d'un autre compte", @"HKU\S-1-5-21-1-2-3-1001\Software\Classes");
        KeyRefused("un réglage de Windows", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced");
        truth("Protection du système : autorise la clé d'une application", Cerbere.CheckRegistry(@"HKLM\SOFTWARE\Editeur Fictif\Application Fictive") is null, "autorisé");
        truth("Protection du système : autorise une entrée de démarrage", Cerbere.CheckRegistry(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\x") is null, "autorisé");
        truth("Protection du système : protège les services de Windows et de sécurité", Cerbere.CheckService("WinDefend", null) is not null &&
                                                                         Cerbere.CheckService("ServiceFictif", @"C:\Windows\System32\svchost.exe -k netsvcs") is not null, "protégés");

        var other = new InstalledApp { Id = "autre", Name = "Autre application", InstallLocation = Path.Combine(programFiles, "Editeur Fictif", "Autre") };
        truth("Protection du système : refuse un dossier qui contient une autre application",
            Cerbere.SharedWith(Path.Combine(programFiles, "Editeur Fictif"), new[] { other }, "moi") is not null &&
            Cerbere.SharedWith(Path.Combine(programFiles, "Editeur Fictif", "Moi"), new[] { other }, "moi") is null, "partage détecté");

        truth("Analyse : nom nettoyé des versions et architectures", Limier.Core("Application Fictive 12.4.1 (x64)") == "Application Fictive",
            Limier.Core("Application Fictive 12.4.1 (x64)"));

        // Garde-fous du désinstalleur : ce qui fait tourner Windows est protégé, Edge est retirable avec précautions.
        InstalledApp Classified(string name, string publisher = "Microsoft Corporation", bool webView2 = true, bool otherBrowser = true)
        {
            var app = new InstalledApp { Name = name, Publisher = publisher };
            AppInventory.Classify(app, webView2, otherBrowser);
            return app;
        }

        string[] critical =
        {
            "Microsoft Edge WebView2 Runtime", "Microsoft Edge Update", "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.40.33810",
            "Microsoft Visual C++ 2013 x86 Additional Runtime - 12.0.21005", "Microsoft .NET Runtime - 8.0.11 (x64)", "Microsoft Windows Desktop Runtime - 8.0.11 (x64)",
            "Microsoft ASP.NET Core 8.0.11 - Shared Framework (x64)", "Microsoft .NET Framework 4.8.1", "Realtek High Definition Audio Driver",
            "Intel(R) Management Engine Components", "Microsoft Update Health Tools", "Windows PC Health Check", "Microsoft GameInput", "Rempart"
        };
        var unprotected = critical.Where(n => !Classified(n, n.StartsWith("Realtek") ? "Realtek" : n.StartsWith("Intel") ? "Intel Corporation" : "Microsoft Corporation").Protected).ToList();
        truth("Désinstalleur : WebView2, Visual C++, .NET, pilotes et composants de Windows protégés", unprotected.Count == 0,
            unprotected.Count == 0 ? $"{critical.Length} protégés" : "NON PROTÉGÉS : " + string.Join(", ", unprotected));

        var edge = Classified("Microsoft Edge");
        truth("Désinstalleur : Microsoft Edge retirable avec avertissement", !edge.Protected && edge.Special == "edge" && edge.RiskNote is not null && edge.Kind == "windows",
            edge.Protected ? edge.ProtectedReason ?? "protégé" : "retirable");
        var lonely = Classified("Microsoft Edge", otherBrowser: false);
        truth("Désinstalleur : Edge protégé s'il est le seul navigateur", lonely.Protected, lonely.ProtectedReason ?? "NON PROTÉGÉ");

        var sdk = Classified("Microsoft .NET SDK 8.0.404 (x64)");
        var tool = Classified("Driver Booster 11", "IObit");
        var plain = Classified("Application Fictive", "Editeur Fictif");
        truth("Désinstalleur : SDK partagé, outils « Driver » et programmes ordinaires retirables",
            !sdk.Protected && sdk.Shared && !tool.Protected && !plain.Protected && plain.Kind == "programme" && Classified("Microsoft Visual C++ 2022 x64 Minimum Runtime - 14.40").Protected,
            $"SDK partagé : {sdk.Shared}, Driver Booster : {(tool.Protected ? "protégé" : "retirable")}");
        truth("Désinstalleur : les composants indispensables du Store sont exclus",
            AppInventory.IsSystemPackage("Microsoft.VCLibs.140.00") && AppInventory.IsSystemPackage("Microsoft.MicrosoftEdge.Stable") &&
            AppInventory.IsSystemPackage("Microsoft.LanguageExperiencePackfr-FR") && !AppInventory.IsSystemPackage("SpotifyAB.SpotifyMusic"),
            "bibliothèques, doublon d'Edge et langues exclus");
    }

    // ------------------------------------------------------------------ Audit en lecture seule (--cleaner-audit)

    /// <summary>
    /// Ce que le désinstalleur VERRAIT sur ce PC, sans rien supprimer : inventaire, restes flairés pour une application
    /// (--app « nom »), fantômes, et mesure du grand ménage. Sert à traquer les faux positifs sur une vraie machine.
    /// </summary>
    public static int Audit(string? appName, bool junk)
    {
        var reporter = new QuietReporter();
        var desktop = AppInventory.Desktop();
        var store = AppInventory.Store();
        var all = desktop.Concat(store).ToList();
        Console.WriteLine($"Inventaire : {desktop.Count} programme(s), {store.Count} application(s) du Store");
        Console.WriteLine($"  protégées : {all.Count(a => a.Protected)}, partagées : {all.Count(a => a.Shared)}, fantômes : {all.Count(a => a.Orphan)}, " +
                          $"silencieuses possibles : {all.Count(a => a.CanQuiet)}");
        foreach (var a in all.Where(a => !a.SystemComponent && !a.IsUpdate).OrderBy(a => a.Name).Take(400))
        {
            string flags = (a.Protected ? " [protégée]" : "") + (a.Shared ? " [partagée]" : "") + (a.Orphan ? " [fantôme]" : "") + (a.CanQuiet ? " [silencieuse]" : "") +
                           (a.Special is null ? "" : $" [{a.Special}]");
            Console.WriteLine($"  - {a.Name} {a.Version} — {a.Publisher} ({a.Source}, {a.Kind}, {Limier.Format(a.SizeBytes)}){flags}");
        }

        // --json <fichier> : l'inventaire complet, pour que les captures de l'interface montrent les vraies applications de ce PC.
        string[] cli = Environment.GetCommandLineArgs();
        int json = Array.FindIndex(cli, a => a.Equals("--json", StringComparison.OrdinalIgnoreCase));
        if (json >= 0 && json + 1 < cli.Length)
        {
            File.WriteAllText(cli[json + 1], System.Text.Json.JsonSerializer.Serialize(all, new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
            Console.WriteLine($"Inventaire écrit dans {cli[json + 1]}");
        }

        if (!string.IsNullOrWhiteSpace(appName))
        {
            var app = all.FirstOrDefault(a => a.Name.Contains(appName, StringComparison.OrdinalIgnoreCase));
            Console.WriteLine();
            if (app is null)
            {
                Console.WriteLine($"Aucune application ne contient « {appName} ».");
            }
            else
            {
                foreach (var level in new[] { HuntLevel.Equilibre, HuntLevel.Approfondi })
                {
                    var a = Limier.Hunt(new LimierJob { App = app, Others = all.Where(o => o.Id != app.Id).ToList(), Level = level, ShowPossible = true },
                        reporter, CancellationToken.None);
                    Console.WriteLine($"Analyse ({level}) sur « {app.Name} » : {a.Summary} en {a.Seconds:0.0} s (encore installée : {a.StillInstalled})");
                    foreach (var i in a.Items)
                    {
                        string guard = i.Guard is null ? "" : $"  ⛔ {i.Guard}";
                        Console.WriteLine($"  {(i.Selected ? "[x]" : "[ ]")} {i.Confidence,-8} {i.Kind,-15} {i.Path}{(i.ValueName is null ? "" : " » " + i.ValueName)} " +
                                          $"({Limier.Format(i.SizeBytes)}) — {i.Reason}{guard}");
                    }
                }
            }
        }

        Console.WriteLine();
        var phantoms = Spectre.Phantoms(all, reporter, CancellationToken.None);
        Console.WriteLine($"Traces : {phantoms.Summary}");
        foreach (var i in phantoms.Items.Take(60))
        {
            Console.WriteLine($"  {(i.Selected ? "[x]" : "[ ]")} {i.Confidence,-8} {i.Kind,-15} {i.Path}{(i.ValueName is null ? "" : " » " + i.ValueName)} — {i.Reason}" +
                              (i.Guard is null ? "" : $"  ⛔ {i.Guard}"));
        }

        if (junk)
        {
            Console.WriteLine();
            var r = Balayeur.Scan(new JunkScanJob { MinAgeHours = 24 }, reporter, CancellationToken.None);
            Console.WriteLine($"Nettoyage : {Limier.Format(r.TotalBytes)} libérables");
            foreach (var c in r.Categories)
            {
                Console.WriteLine($"  {(c.Recommended ? "[x]" : "[ ]")} {c.Name,-36} {Limier.Format(c.SizeBytes),10} ({c.Files} fichiers){(c.Available ? "" : " — " + c.Note)}");
            }
        }

        return 0;
    }

    // ------------------------------------------------------------------ Faucheuse et Coffre

    private static void Reaper(Action<string, bool, string> truth)
    {
        string root = Path.Combine(Path.GetTempPath(), "rempart-faucheuse-" + Guid.NewGuid().ToString("N")[..8]);
        const string keyRoot = @"Software\EssaiFaucheuseRpt";
        var reporter = new QuietReporter();
        Directory.CreateDirectory(root);
        Vault.RootOverride = Path.Combine(root, "Coffre");
        try
        {
            // Fichiers « indestructibles » : nom interdit, nom terminé par un point, chemin de plus de 260 caractères, lecture seule.
            string bad = Path.Combine(root, "Indestructible");
            string lbad = Spectre.Long(bad);
            Directory.CreateDirectory(lbad);
            File.WriteAllText(Spectre.Long(Path.Combine(bad, "con.txt")), "essai");
            File.WriteAllText(Spectre.Long(Path.Combine(bad, "fin.")), "essai");
            string deep = bad;
            while (deep.Length < 300)
            {
                deep = Path.Combine(deep, "sous-dossier-tres-long-pour-l-essai");
            }

            Directory.CreateDirectory(Spectre.Long(deep));
            File.WriteAllText(Spectre.Long(Path.Combine(deep, "profond.txt")), "essai");
            string ro = Path.Combine(bad, "lecture-seule.txt");
            File.WriteAllText(Spectre.Long(ro), "essai");
            File.SetAttributes(Spectre.Long(ro), FileAttributes.ReadOnly | FileAttributes.Hidden);

            var inspection = Spectre.Inspect(bad);
            truth("Inspection : repère les fichiers que l'Explorateur ne sait pas supprimer",
                inspection.Problems.Any(p => p.Contains("interdit")) && inspection.Problems.Any(p => p.Contains("point")) && inspection.Problems.Any(p => p.Contains("long")),
                string.Join(" ; ", inspection.Problems.Take(4)));

            var forced = Faucheuse.RemovePath(bad, null, closeLockers: false);
            truth("Suppression : supprime les fichiers indestructibles", forced.Outcome == ItemOutcome.Supprime && !Directory.Exists(lbad), $"{forced.Outcome} — {forced.Detail}");

            // Restes d'une application : dossier, clé, valeur de démarrage — supprimés via le Coffre puis restaurés.
            string app = Path.Combine(root, "Application Fictive");
            Directory.CreateDirectory(Path.Combine(app, "donnees"));
            File.WriteAllText(Path.Combine(app, "donnees", "reglages.ini"), "langue=fr");
            File.WriteAllBytes(Path.Combine(app, "programme.bin"), new byte[4096]);
            File.SetAttributes(Path.Combine(app, "programme.bin"), FileAttributes.ReadOnly);
            using (var k = Registry.CurrentUser.CreateSubKey(keyRoot + @"\Application"))
            {
                k.SetValue("Texte", "valeur");
                k.SetValue("Nombre", unchecked((int)0xDEADBEEF), RegistryValueKind.DWord);
                k.SetValue("Liste", new[] { "a", "b" }, RegistryValueKind.MultiString);
                k.SetValue("Octets", new byte[] { 1, 2, 3 }, RegistryValueKind.Binary);
                k.SetValue("Chemin", "%TEMP%\\x", RegistryValueKind.ExpandString);
                k.CreateSubKey("Sous-cle")!.SetValue("Profond", 42, RegistryValueKind.DWord);
            }

            using (var k = Registry.CurrentUser.CreateSubKey(keyRoot + @"\Demarrage"))
            {
                k.SetValue("ApplicationFictive", "\"" + Path.Combine(app, "programme.bin") + "\" /arriere-plan");
            }

            var job = new FaucheuseJob
            {
                Label = "Essai de suppression",
                Backup = true,
                VaultDays = 1,
                Items =
                {
                    new LeftoverItem { Kind = LeftoverKind.Dossier, Path = app, Display = "Dossier" },
                    new LeftoverItem { Kind = LeftoverKind.Registre, Path = @"HKCU\" + keyRoot + @"\Application", Display = "Clé" },
                    new LeftoverItem { Kind = LeftoverKind.Demarrage, Path = @"HKCU\" + keyRoot + @"\Demarrage", ValueName = "ApplicationFictive", Display = "Démarrage" },
                    new LeftoverItem { Kind = LeftoverKind.Dossier, Path = Environment.SystemDirectory, Display = "System32 (piège)" }
                }
            };
            var removed = Faucheuse.Remove(job, reporter, CancellationToken.None);
            bool gone = !Directory.Exists(app) && Registry.CurrentUser.OpenSubKey(keyRoot + @"\Application") is null &&
                        Registry.CurrentUser.OpenSubKey(keyRoot + @"\Demarrage")?.GetValue("ApplicationFictive") is null;
            truth("Suppression : supprime les restes (dossier, clé, démarrage)", removed.Removed == 3 && gone && removed.VaultId is not null, removed.Summary);
            truth("Suppression : la protection du système bloque le piège (System32)", removed.Refused == 1 && Directory.Exists(Environment.SystemDirectory),
                removed.Items.FirstOrDefault(i => i.Outcome == ItemOutcome.Refuse)?.Detail ?? "pas de refus !");

            var entries = Vault.List();
            truth("Sauvegardes : sauvegarde listée", entries.Count == 1 && entries[0].Items == 3, $"{entries.Count} sauvegarde(s)");

            var restored = Vault.Restore(removed.VaultId!, reporter);
            bool fileBack = File.Exists(Path.Combine(app, "donnees", "reglages.ini")) && File.ReadAllText(Path.Combine(app, "donnees", "reglages.ini")) == "langue=fr";
            bool keyBack;
            using (var k = Registry.CurrentUser.OpenSubKey(keyRoot + @"\Application"))
            using (var sub = Registry.CurrentUser.OpenSubKey(keyRoot + @"\Application\Sous-cle"))
            {
                keyBack = k is not null && (string?)k.GetValue("Texte") == "valeur" && k.GetValue("Nombre") is int n && unchecked((uint)n) == 0xDEADBEEF &&
                          k.GetValue("Liste") is string[] { Length: 2 } && k.GetValue("Octets") is byte[] { Length: 3 } &&
                          k.GetValueKind("Chemin") == RegistryValueKind.ExpandString && sub?.GetValue("Profond") is 42;
            }

            bool runBack = Registry.CurrentUser.OpenSubKey(keyRoot + @"\Demarrage")?.GetValue("ApplicationFictive") is string;
            truth("Sauvegardes : tout est remis en place à l'identique", restored.Failed == 0 && fileBack && keyBack && runBack,
                $"{restored.Summary} (fichiers {fileBack}, clé {keyBack}, démarrage {runBack})");

            var (purged, _) = Vault.Purge(removed.VaultId, expiredOnly: false);
            truth("Sauvegardes : sauvegarde vidée", purged == 1 && Vault.List().Count == 0, $"{purged} vidée(s)");
        }
        catch (Exception ex)
        {
            truth("Suppression et sauvegardes", false, ex.GetType().Name + " : " + ex.Message);
        }
        finally
        {
            Vault.RootOverride = null;
            try
            {
                Registry.CurrentUser.DeleteSubKeyTree(keyRoot, false);
            }
            catch
            {
                // ignoré
            }

            try
            {
                foreach (var f in Directory.EnumerateFiles(Spectre.Long(root), "*", SearchOption.AllDirectories))
                {
                    File.SetAttributes(f, FileAttributes.Normal);
                }

                Directory.Delete(Spectre.Long(root), true);
            }
            catch
            {
                // ignoré
            }
        }
    }
}
