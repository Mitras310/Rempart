using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Rempart.Setup.Engine;
using Rempart.Setup.Ui;

namespace Rempart.Setup;

/// <summary>
/// Auto-test (« Rempart.Setup.exe --selftest ») : versions, extraction du paquet, protections, textes. Ne touche ni au
/// système ni à une installation existante : tout se passe dans un dossier temporaire.
/// </summary>
internal static class SelfTest
{
    private static int _passed, _failed;
    private static readonly StringBuilder Report = new();

    public static int Run()
    {
        string work = Path.Combine(Path.GetTempPath(), "Rempart-Setup-selftest-" + Guid.NewGuid().ToString("N").Substring(0, 8));
        Directory.CreateDirectory(work);
        try
        {
            Section("Versions", Versions);
            Section("Paquet", () => PayloadTests(work));
            Section("Fichier hosts", Hosts);
            Section("Textes", Texts);
            Section("Ligne de commande", Arguments);
            Section("État installé", States);
            Section("Logo des raccourcis", () => Logo(work));
            Section("Service verrouillé", LockedService);
            Section("Paquet embarqué", Embedded);
        }
        finally
        {
            try
            {
                Directory.Delete(work, true);
            }
            catch
            {
                // dossier temporaire
            }
        }

        Report.AppendLine();
        Report.AppendLine(_failed == 0 ? $"Tous les tests sont réussis ({_passed})." : $"ÉCHEC : {_failed} test(s) en échec sur {_passed + _failed}.");
        using (var stdout = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)))
        {
            stdout.Write(Report.ToString());
        }
        try
        {
            File.WriteAllText(Path.Combine(Path.GetTempPath(), "Rempart-Setup-selftest.txt"), Report.ToString(), new UTF8Encoding(false));
        }
        catch
        {
            // ignoré
        }

        return _failed == 0 ? 0 : 1;
    }

    /// <summary>Raccourcis épinglés : ceux de Rempart prennent le nouveau logo, les autres ne bougent pas.</summary>
    private static void Logo(string work)
    {
        string product = Path.Combine(work, "produit"), pinned = Path.Combine(work, "epingles");
        Directory.CreateDirectory(product);
        Directory.CreateDirectory(pinned);
        string target = Path.Combine(product, "Rempart.exe"), other = Path.Combine(product, "Autre.exe"), logo = Path.Combine(product, InstalledProduct.LogoFile);
        Check(WindowsIntegration.LogoOf(target) == target, "sans fichier de logo : l'icône du programme");
        string mine = Path.Combine(pinned, "Rempart.lnk"), foreign = Path.Combine(pinned, "Autre.lnk");
        WindowsIntegration.SetShortcut(mine, true, target, "essai");
        WindowsIntegration.SetShortcut(foreign, true, other, "essai");
        Check(IconOf(mine) == target, "raccourci créé avec l'icône du programme");
        File.WriteAllText(logo, "logo");
        byte[] before = File.ReadAllBytes(foreign);
        var updated = WindowsIntegration.RefreshPinned(pinned, target);
        Check(updated.Count == 1 && updated[0] == mine, "le raccourci de Rempart est le seul mis à jour");
        Check(IconOf(mine) == logo, "il montre le fichier du logo");
        Check(before.SequenceEqual(File.ReadAllBytes(foreign)), "l'autre raccourci est intact");
        WindowsIntegration.SetShortcut(mine, true, target, "essai");
        Check(IconOf(mine) == logo, "un nouveau raccourci montre le fichier du logo");
        Check(WindowsIntegration.RefreshPinned(Path.Combine(work, "absent"), target).Count == 0, "dossier absent : rien à faire");
    }

    private static string IconOf(string shortcut)
    {
        var link = (Native.IShellLinkW)new Native.ShellLink();
        try
        {
            ((System.Runtime.InteropServices.ComTypes.IPersistFile)link).Load(shortcut, 0);
            var text = new StringBuilder(1024);
            link.GetIconLocation(text, text.Capacity, out _);
            return text.ToString();
        }
        finally
        {
            System.Runtime.InteropServices.Marshal.FinalReleaseComObject(link);
        }
    }

    private static void Section(string name, Action body)
    {
        Report.AppendLine($"== {name}");
        try
        {
            body();
        }
        catch (Exception ex)
        {
            Check(false, $"{name} : exception {ex.GetType().Name} : {ex.Message}");
        }
    }

    private static void Check(bool ok, string label)
    {
        if (ok)
        {
            _passed++;
        }
        else
        {
            _failed++;
            Report.AppendLine("  ÉCHEC  " + label);
        }
    }

    // ------------------------------------------------------------------ Versions
    private static void Versions()
    {
        foreach (var (a, b, expected) in SemVer.TruthTable())
        {
            var va = SemVer.TryParse(a);
            var vb = SemVer.TryParse(b);
            int actual = va is null || vb is null ? 99 : Math.Sign(va.CompareTo(vb));
            Check(actual == expected, $"{a} comparé à {b} : {actual}, attendu {expected}");
        }

        Check(SemVer.TryParse("v0.2.0-preview+abc123")?.ToString() == "0.2.0-preview", "préfixe v et métadonnées +build");
        Check(SemVer.TryParse("0.2.0.0")?.ToString() == "0.2.0", "version à quatre nombres");
        Check(SemVer.TryParse("pas une version") is null, "texte invalide refusé");
        Check(SemVer.TryParse("") is null, "texte vide refusé");
        Check(Program.CurrentVersion().Major >= 0, "version de l'installateur lisible");
    }

    // ------------------------------------------------------------------ Paquet
    private static void PayloadTests(string work)
    {
        string zipPath = Path.Combine(work, "paquet.zip");
        var files = new Dictionary<string, string>
        {
            ["Rempart-9.9.9-win-x64/Rempart.Service.exe"] = "service",
            ["Rempart-9.9.9-win-x64/Rempart.exe"] = "interface",
            ["Rempart-9.9.9-win-x64/rules/yara/base.yar"] = "rule demo { condition: false }",
            ["Rempart-9.9.9-win-x64/Données/é.txt"] = "accents"
        };
        using (var zip = new ZipArchive(File.Create(zipPath), ZipArchiveMode.Create))
        {
            foreach (var pair in files)
            {
                var entry = zip.CreateEntry(pair.Key);
                using var writer = new StreamWriter(entry.Open(), new UTF8Encoding(false));
                writer.Write(pair.Value);
            }
        }

        string sha = Sha256(zipPath);
        var payload = Payload.FromFile(zipPath, sha);
        Check(payload.FileCount == 4, $"nombre de fichiers : {payload.FileCount}");
        Check(payload.Root == "Rempart-9.9.9-win-x64/", $"dossier racine : « {payload.Root} »");
        Check(payload.HasServiceProgram, "Rempart.Service.exe trouvé dans le paquet");
        Check(payload.Verify(null, CancellationToken.None), "empreinte correcte acceptée");
        Check(!Payload.FromFile(zipPath, new string('0', 64)).Verify(null, CancellationToken.None), "empreinte fausse refusée");
        Check(!Payload.FromFile(zipPath, "").Verify(null, CancellationToken.None), "empreinte absente refusée");

        string target = Path.Combine(work, "Rempart");
        int lastCount = 0;
        payload.ExtractTo(target, (_, _, done, count) => lastCount = count, CancellationToken.None);
        Check(File.ReadAllText(Path.Combine(target, "Rempart.Service.exe")) == "service", "extraction : racine retirée");
        Check(File.Exists(Path.Combine(target, "rules", "yara", "base.yar")), "extraction : sous-dossiers");
        Check(File.Exists(Path.Combine(target, "Données", "é.txt")), "extraction : noms accentués");
        Check(lastCount == 4, "extraction : progression jusqu'au bout");

        // Une entrée « ../ » ne doit jamais sortir du dossier d'installation (zip-slip).
        string root = target + "\\";
        Check(Payload.SafeCombine(root, @"..\evil.txt") is null, "zip-slip : ..\\ refusé");
        Check(Payload.SafeCombine(root, @"a\..\..\evil.txt") is null, "zip-slip : a\\..\\..\\ refusé");
        Check(Payload.SafeCombine(root, @"C:\Windows\evil.txt") is null, "zip-slip : chemin absolu refusé");
        Check(Payload.SafeCombine(root, @"\\serveur\partage\evil.txt") is null, "zip-slip : chemin réseau refusé");
        Check(Payload.SafeCombine(root, @"rules\ok.yar") is not null, "chemin normal accepté");

        string evilZip = Path.Combine(work, "piege.zip");
        using (var zip = new ZipArchive(File.Create(evilZip), ZipArchiveMode.Create))
        {
            using (var writer = new StreamWriter(zip.CreateEntry("Rempart/Rempart.Service.exe").Open()))
            {
                writer.Write("x");
            }

            using (var writer = new StreamWriter(zip.CreateEntry("Rempart/../../piege.txt").Open()))
            {
                writer.Write("x");
            }
        }

        string evilTarget = Path.Combine(work, "cible", "Rempart");
        bool refused;
        try
        {
            Payload.FromFile(evilZip, Sha256(evilZip)).ExtractTo(evilTarget, null, CancellationToken.None);
            refused = false;
        }
        catch (InvalidDataException)
        {
            refused = true;
        }

        Check(refused && !File.Exists(Path.Combine(work, "piege.txt")), "zip piégé refusé, rien d'écrit en dehors");
    }

    // ------------------------------------------------------------------ Fichier hosts
    private static void Hosts()
    {
        const string before = "127.0.0.1 localhost\r\n";
        const string after = "::1 localhost\r\n";
        string section = "# >>> Rempart (ne pas modifier)\r\n0.0.0.0 exemple.invalid\r\n# <<< Rempart\r\n";
        Check(WindowsIntegration.RemoveHostsSection(before + section + after) == before + after, "section Rempart retirée (CRLF)");
        Check(WindowsIntegration.RemoveHostsSection(before.Replace("\r", "") + section.Replace("\r", "")) == before.Replace("\r", ""), "section Rempart retirée (LF)");
        Check(WindowsIntegration.RemoveHostsSection(before + after) == before + after, "fichier sans section inchangé");
        Check(WindowsIntegration.RemoveHostsSection("#>>> Rempart\n1.2.3.4 x\n") == "#>>> Rempart\n1.2.3.4 x\n", "faux marqueur ignoré");
    }

    // ------------------------------------------------------------------ Textes
    private static void Texts()
    {
        var fr = new HashSet<string>(Loc.FrenchKeys);
        var en = new HashSet<string>(Loc.EnglishKeys);
        Check(fr.SetEquals(en), "mêmes clés en français et en anglais");
        foreach (string id in SetupEngine.InstallSteps.Concat(SetupEngine.UninstallSteps))
        {
            Check(fr.Contains("step." + id), $"titre de l'étape {id}");
        }

        string language = Loc.Language;
        foreach (string lang in new[] { "fr", "en" })
        {
            Loc.SetLanguage(lang);
            foreach (string key in fr)
            {
                string text = Loc.Get(key);
                Check(text.Length > 0 && text != key, $"texte {lang}/{key} vide");
                int holes = CountPlaceholders(text);
                if (holes > 0)
                {
                    try
                    {
                        string.Format(Loc.Culture, text, Enumerable.Range(0, holes).Select(i => (object)"x").ToArray());
                    }
                    catch (FormatException)
                    {
                        Check(false, $"texte {lang}/{key} mal formé");
                    }
                }
            }

            Check(Format.Size(0).Length > 0 && Format.Size(75L * 1024 * 1024).Contains(lang == "fr" ? "Mo" : "MB"), $"tailles en {lang}");
        }

        Loc.SetLanguage(language);
        Check(Loc.Get("clé.inconnue") == "clé.inconnue", "clé inconnue rendue telle quelle");
    }

    private static int CountPlaceholders(string text)
    {
        int max = -1;
        for (int i = 0; i + 2 < text.Length; i++)
        {
            if (text[i] == '{' && char.IsDigit(text[i + 1]) && (text[i + 2] == '}' || text[i + 2] == ':' || text[i + 2] == ','))
            {
                max = Math.Max(max, text[i + 1] - '0');
            }
        }

        return max + 1;
    }

    // ------------------------------------------------------------------ Ligne de commande
    private static void Arguments()
    {
        var o = CommandLine.Parse(new[] { "/quiet", "/desktop", "/NoTray", "/lang:en", "/log", @"C:\temp\a b.log", "--allowcfa" });
        Check(o.Quiet && o.Desktop && o.NoTray && o.AllowCfa && !o.NoStartMenu, "options /quiet /desktop /notray --allowcfa");
        Check(o.Language == "en", "langue /lang:en");
        Check(o.LogPath == @"C:\temp\a b.log", "chemin du journal avec espace");
        var u = CommandLine.Parse(new[] { "-uninstall", "-purge" });
        Check(u.Uninstall && u.Purge && !u.Quiet, "options -uninstall -purge");
        Check(CommandLine.Quote(new[] { "/log", @"C:\a b.log", "/quiet" }) == "/log \"C:\\a b.log\" /quiet", "arguments relayés en administrateur");
        Check(!CommandLine.Parse(Array.Empty<string>()).Quiet, "sans argument : fenêtre");
    }

    // ------------------------------------------------------------------ État installé
    private static void States()
    {
        var v = SemVer.TryParse("0.2.0-preview")!;
        Check(InstalledProduct.Fake(null).Compare(v) == InstallState.NotInstalled, "rien d'installé");
        Check(InstalledProduct.Fake("0.1.0").Compare(v) == InstallState.Older, "0.1.0 installée → mise à jour");
        Check(InstalledProduct.Fake("0.2.0-preview").Compare(v) == InstallState.Same, "même version → réparer ou désinstaller");
        Check(InstalledProduct.Fake("0.2.0").Compare(v) == InstallState.Newer, "0.2.0 finale installée → plus récente");
        Check(InstalledProduct.Fake("0.3.0").Compare(v) == InstallState.Newer, "0.3.0 installée → plus récente");
    }

    // ------------------------------------------------------------------ Service resté verrouillé (Rempart abîmé)
    private static void LockedService()
    {
        const string binary = "\"C:\\Program Files\\Rempart\\Rempart.Service.exe\"";
        ServiceSettings Make(string path = binary, uint start = Native.ServiceAutoStart, string account = "LocalSystem", uint type = Native.ServiceWin32OwnProcess) =>
            new() { Binary = path, Start = start, Account = account, Type = type };
        Check(Make().Fits(binary), "mêmes réglages : service gardé tel quel");
        Check(Make(path: binary.ToUpperInvariant()).Fits(binary), "majuscules du chemin ignorées");
        Check(!Make(path: "\"C:\\Temp\\autre.exe\"").Fits(binary), "autre programme : refusé");
        Check(!Make(path: binary + " --option").Fits(binary), "option ajoutée : refusée");
        Check(!Make(start: 4).Fits(binary), "service désactivé : refusé");
        Check(!Make(account: "NT AUTHORITY\\LocalService").Fits(binary), "autre compte : refusé");
        Check(!Make(type: 0x20).Fits(binary), "service partagé : refusé");

        // Lecture des réglages d'un service que tout Windows possède, sans droits particuliers.
        var events = ServiceOps.ReadSettings("EventLog");
        Check(events is not null && events.Binary.IndexOf("svchost.exe", StringComparison.OrdinalIgnoreCase) >= 0 && events.Start == Native.ServiceAutoStart && events.Account.Length > 0,
            "réglages d'un service Windows lisibles");
        Check(ServiceOps.ReadSettings("Rempart-service-qui-n-existe-pas") is null, "service absent : aucun réglage");
    }

    // ------------------------------------------------------------------ Paquet embarqué (installateur complet)
    private static void Embedded()
    {
        var payload = Payload.OpenEmbedded();
        if (payload is null)
        {
            Report.AppendLine("  aucun (programme de désinstallation)");
            return;
        }

        Check(payload.Verify(null, CancellationToken.None), "empreinte du paquet embarqué");
        Check(payload.HasServiceProgram, "Rempart.Service.exe dans le paquet embarqué");
        Check(payload.HasUninstaller, "Rempart.Setup.exe dans le paquet embarqué");
        string version = Program.CurrentVersion().ToString();
        Check(payload.Root.IndexOf("-" + version + "-", StringComparison.OrdinalIgnoreCase) >= 0,
            $"version du paquet (« {payload.Root} ») et de l'installateur ({version}) identiques");
    }

    private static string Sha256(string path)
    {
        using var sha = SHA256.Create();
        using var stream = File.OpenRead(path);
        return string.Concat(sha.ComputeHash(stream).Select(b => b.ToString("x2")));
    }
}
