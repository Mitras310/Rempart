using Microsoft.Win32;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.Core.Util;

namespace Rempart.Service.Shields;

/// <summary>
/// Emplacements discrets, lus toutes les 10 s avec la partie profonde :
/// • la vérification des signatures elle-même (T1553.003) : en remplaçant la bibliothèque que Windows interroge, un virus fait passer
///   n'importe quel fichier pour un programme signé Microsoft, y compris aux yeux de l'antivirus ;
/// • les modules qui reçoivent le mot de passe à l'ouverture de session (réseau, écran de connexion) ;
/// • les modules d'analyse des scripts (AMSI), chargés dans chaque PowerShell ;
/// • la mesure de compatibilité de Windows, détournée pour lancer un programme avec tous les droits.
/// </summary>
public sealed partial class PersistenceShield
{
    private const string Oid = @"SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0\";
    private const string TrustSteps = @"SOFTWARE\Microsoft\Cryptography\Providers\Trust\";
    private const string SignatureLabel = "Vérification des signatures de Windows";

    /// <summary>Formats dont dépend la confiance : (identifiant, bibliothèque, fonction qui vérifie, fonction qui lit la signature).</summary>
    private static readonly (string Id, string Library, string Verify, string Read)[] SignatureReaders =
    {
        ("{C689AAB8-8E78-11D0-8C47-00C04FC295EE}", "WINTRUST.DLL", "CryptSIPVerifyIndirectData", "CryptSIPGetSignedDataMsg"), // programmes
        ("{C689AABA-8E78-11D0-8C47-00C04FC295EE}", "WINTRUST.DLL", "CryptSIPVerifyIndirectData", "CryptSIPGetSignedDataMsg"), // archives CAB
        ("{DE351A42-8E59-11D0-8C47-00C04FC295EE}", "WINTRUST.DLL", "CryptSIPVerifyIndirectData", "CryptSIPGetSignedDataMsg"), // fichiers simples
        ("{DE351A43-8E59-11D0-8C47-00C04FC295EE}", "WINTRUST.DLL", "CryptSIPVerifyIndirectData", "CryptSIPGetSignedDataMsg"), // catalogues
        ("{000C10F1-0000-0000-C000-000000000046}", "MSISIP.DLL", "MsiSIPVerifyIndirectData", "MsiSIPGetSignedDataMsg"),       // installateurs
        ("{603BCC1F-4B59-4E08-B724-D2C6297EF351}", "pwrshsip.dll", "PsVerifyHash", "PsGetSignature")                          // PowerShell
    };

    /// <summary>Étapes de la décision « cette signature est-elle digne de confiance ? » pour les programmes.</summary>
    private static readonly (string Step, string Function)[] TrustDecision =
    {
        ("Initialization", "SoftpubInitialize"), ("Message", "SoftpubLoadMessage"), ("Signature", "SoftpubLoadSignature"),
        ("Certificate", "WintrustCertificateTrust"), ("CertCheck", "SoftpubCheckCert"), ("FinalPolicy", "SoftpubAuthenticode")
    };

    private static readonly RegLocation Autodial = new(Scope.Machine, @"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters", PersistenceKind.SensitiveValue,
        "Bibliothèque chargée par tout programme qui se connecte à Internet", 85, new[] { "AutodialDLL" }, @"%SystemRoot%\System32\rasadhlp.dll");

    private static readonly RegLocation SafeModeShell = new(Scope.Machine, @"SYSTEM\CurrentControlSet\Control\SafeBoot", PersistenceKind.SensitiveValue,
        "Programme lancé par le mode sans échec", 85, new[] { "AlternateShell" }, "cmd.exe");

    private static readonly RegLocation Telemetry = new(Scope.Machine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController",
        PersistenceKind.CommandList, "Mesure de compatibilité de Windows (tous les droits)", 45, new[] { "Command" });

    private HashSet<string> _hiddenKeys = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Première lecture de ces emplacements : aucune référence pour comparer. Ce qui est franchement anormal n'est pas adopté, donc jugé
    /// au passage suivant ; le reste devient la référence, sans bruit.
    /// </summary>
    private Dictionary<string, Entry> AdoptHidden(Dictionary<string, Entry> hidden)
    {
        _hiddenKeys = hidden.Keys.ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (HasReference("hidden"))
        {
            return AdoptReference(hidden, "hidden");
        }

        var options = Engine.CurrentScanOptions();
        return hidden.Where(p => ToChange(p.Value, null) is not { } change || PersistenceAnalyzer.Evaluate(change, Engine.Scanner, options).Score < Engine.Settings.Thresholds.Malicious)
            .ToDictionary(p => p.Key, p => p.Value, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>La vérification des signatures vient d'être détournée : ce que Rempart a cru signé entre-temps est oublié et sera revérifié.</summary>
    private void DoubtSignatures(Entry entry)
    {
        if (entry.Location?.Label == SignatureLabel)
        {
            Engine.Trust.ForgetAll();
            Engine.Scanner.ClearCache();
        }
    }

    private static Dictionary<string, Entry> CaptureHidden(Action<string>? log)
    {
        var map = new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);
        Try(() => CaptureHidden(map), log, "emplacements discrets");
        return map;
    }

    private static void CaptureHidden(Dictionary<string, Entry> map)
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        foreach (string branch in new[] { "", @"WOW6432Node\" })
        {
            string Root(string key) => branch.Length == 0 ? key : key.Replace(@"SOFTWARE\", @"SOFTWARE\" + branch, StringComparison.Ordinal);
            foreach (var (id, library, verify, read) in SignatureReaders)
            {
                CaptureSignature(map, hklm, Root(Oid + @"CryptSIPDllVerifyIndirectData\" + id), "Dll", "FuncName", library, verify);
                CaptureSignature(map, hklm, Root(Oid + @"CryptSIPDllGetSignedDataMsg\" + id), "Dll", "FuncName", library, read);
            }

            foreach (var (step, function) in TrustDecision)
            {
                CaptureSignature(map, hklm, Root(TrustSteps + step + @"\{00AAC56B-CD44-11D0-8CC2-00C04FC295EE}"), "$DLL", "$Function", "WINTRUST.DLL", function);
            }
        }

        foreach (var location in new[] { Autodial, SafeModeShell })
        {
            using var key = hklm.OpenSubKey(location.SubKey);
            if (key is not null)
            {
                string value = location.Values![0];
                AddValue(map, "HKLM", key, location with { Certain = OutsideWindows(key.GetValue(value) as string) }, location.SubKey, value);
            }
        }

        using (var controller = hklm.OpenSubKey(Telemetry.SubKey))
        {
            foreach (string name in controller?.GetSubKeyNames() ?? Array.Empty<string>())
            {
                // Les étapes de Windows n'ont que le nom d'une fonction : seul un vrai programme est jugé.
                using var step = controller!.OpenSubKey(name);
                if (step?.GetValue("Command") is string command && (command.Contains('\\') || command.Contains(".exe", StringComparison.OrdinalIgnoreCase)))
                {
                    AddValue(map, "HKLM", step, Telemetry, $"{Telemetry.SubKey}\\{name}", "Command");
                }
            }
        }

        using (var order = hklm.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\NetworkProvider\Order"))
        {
            foreach (string name in (order?.GetValue("ProviderOrder") as string ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                string sub = $"{ServicesKey}\\{name}\\NetworkProvider";
                using var provider = name.Contains('\\') ? null : hklm.OpenSubKey(sub);
                if (provider is not null)
                {
                    AddDeep(map, provider, sub, "ProviderPath", name, new DeepInfo(PersistenceKind.LibraryEntry,
                        "Module réseau à qui Windows confie le mot de passe à l'ouverture de session", $"HKLM\\{sub}", "", 75));
                }
            }
        }

        CaptureModules(map, hklm, @"SOFTWARE\Microsoft\AMSI\Providers", "Module d'analyse des scripts (AMSI)");
        CaptureModules(map, hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers", "Module de l'écran de connexion (voit les mots de passe)");
        CaptureModules(map, hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters", "Filtre de l'écran de connexion (voit les mots de passe)");
    }

    /// <summary>Liste d'identifiants d'objets Windows : ce qui compte est la bibliothèque que chacun fait charger.</summary>
    private static void CaptureModules(Dictionary<string, Entry> map, RegistryKey hklm, string list, string label)
    {
        using var modules = hklm.OpenSubKey(list);
        foreach (string id in modules?.GetSubKeyNames() ?? Array.Empty<string>())
        {
            string sub = $@"SOFTWARE\Classes\CLSID\{id}\InprocServer32";
            using var server = id.StartsWith('{') ? hklm.OpenSubKey(sub) : null;
            if (server is not null)
            {
                AddDeep(map, server, sub, "", id, new DeepInfo(PersistenceKind.LibraryEntry, label, $"HKLM\\{sub}", "", 75));
            }
        }
    }

    private static void CaptureSignature(Dictionary<string, Entry> map, RegistryKey hklm, string subKey, string libraryValue, string functionValue, string library, string function)
    {
        using var key = hklm.OpenSubKey(subKey);
        if (key is null)
        {
            return;
        }

        // Remis d'office seulement si la bibliothèque inscrite n'est sûrement pas celle de Windows, et si la vraie est bien là pour la remplacer.
        string? genuine = WindowsModule(library, subKey.Contains("WOW6432Node", StringComparison.OrdinalIgnoreCase));
        bool certain = genuine is not null && key.GetValue(libraryValue) is string loaded && ForeignModule(loaded, library);
        foreach (var (name, expected) in new[] { (libraryValue, library), (functionValue, function) })
        {
            if (key.GetValue(name) is string data)
            {
                string normal = SameModule(data, expected) ? data : name == libraryValue ? genuine ?? expected : expected;
                AddValue(map, "HKLM", key, new RegLocation(Scope.Machine, subKey, PersistenceKind.SensitiveValue, SignatureLabel, 95, new[] { name }, normal, Certain: certain), subKey, name);
            }
        }
    }

    /// <summary>Même lecture sur une clé d'essai : ce que Rempart en pense, et s'il se permettrait d'y toucher.</summary>
    internal static List<(PersistenceChange Change, bool Certain)> SignatureEntries(RegistryKey root, string subKey)
    {
        var map = new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);
        CaptureSignature(map, root, subKey, "Dll", "FuncName", "pwrshsip.dll", "PsVerifyHash");
        return map.Values.Select(e => (ToChangeStatic(e, null)!, e.Location!.Certain)).ToList();
    }

    /// <summary>Dossiers où Windows range ces bibliothèques : celle de PowerShell est à part dans Windows 10.</summary>
    private static readonly string[] ModuleFolders = { "", @"WindowsPowerShell\v1.0" };

    /// <summary>Chemin de la bibliothèque de Windows sur ce PC (null : introuvable).</summary>
    internal static string? WindowsModule(string library, bool wow)
    {
        string system = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), wow ? "SysWOW64" : "System32");
        return ModuleFolders.Select(folder => Path.Combine(system, folder, library)).FirstOrDefault(File.Exists);
    }

    /// <summary>Sûrement pas la bibliothèque de Windows : un autre nom, ou un dossier hors de Windows (ou ouvert à tous).</summary>
    internal static bool ForeignModule(string data, string expected)
    {
        string path = Environment.ExpandEnvironmentVariables(data).Trim().Trim('"');
        return !Path.GetFileName(path).Equals(expected, StringComparison.OrdinalIgnoreCase) || OutsideWindows(path);
    }

    private static bool OutsideWindows(string? data)
    {
        string path = Environment.ExpandEnvironmentVariables(data ?? "").Trim().Trim('"');
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
        return path.Contains('\\') && (!path.StartsWith(windows, StringComparison.OrdinalIgnoreCase) || path.Contains("..", StringComparison.Ordinal) || PersistenceAnalyzer.IsRiskyLocation(path));
    }

    /// <summary>
    /// Réglage profond de Windows inconnu dès la première lecture (labo du 24/12 : Windows 10 range une bibliothèque ailleurs que Windows 11, et
    /// Rempart avait « réparé » un réglage sain). Sans l'avoir vu changer, il pose la question et ne touche à rien.
    /// </summary>
    private void AskUnknownSetting(Entry entry)
    {
        const string title = "Réglage de Windows inhabituel";
        string detail = $"{entry.Location!.Label} : « {entry.ValueName} » = {Truncate(entry.Data, 200)}. Ce réglage était déjà là à l'arrivée de Rempart : il peut venir de votre version " +
                        "de Windows, ou d'un virus déjà installé. Rempart n'a rien changé. Lancez une analyse complète pour vérifier.";
        string where = $@"{entry.Root}\{entry.SubKey}";
        Engine.Alerts.Raise(new PendingAlert
        {
            Kind = AlertKind.SuspiciousActivity, Severity = Severity.High, Title = title, Detail = detail, Path = where, ThreatName = UnknownSettingThreat, Score = 75, ShieldId = Id
        });
        PublishSetting(ActivityKind.Detection, Severity.High, title, detail, where, null, ActionTaken.Logged, UnknownSettingThreat, 75);
    }

    private const string UnknownSettingThreat = "Rempart:Evasion/UnknownWindowsSetting";

    /// <summary>« WINTRUST.DLL » ou « C:\Windows\System32\WINTRUST.DLL » : la même pièce de Windows. Rangée ailleurs, ce n'est plus elle.</summary>
    internal static bool SameModule(string data, string expected)
    {
        string path = Environment.ExpandEnvironmentVariables(data).Trim().Trim('"');
        if (path.Equals(expected, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        return new[] { "System32", "SysWOW64" }.Any(system => ModuleFolders.Any(folder => path.Equals(Path.Combine(windows, system, folder, expected), StringComparison.OrdinalIgnoreCase)));
    }
}
