using Microsoft.Win32;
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
                AddValue(map, "HKLM", key, location, location.SubKey, location.Values![0]);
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

        foreach (var (name, expected) in new[] { (libraryValue, library), (functionValue, function) })
        {
            if (key.GetValue(name) is string data)
            {
                AddValue(map, "HKLM", key, new RegLocation(Scope.Machine, subKey, PersistenceKind.SensitiveValue, SignatureLabel, 95, new[] { name },
                    SameModule(data, expected) ? data : expected), subKey, name);
            }
        }
    }

    /// <summary>« WINTRUST.DLL » ou « C:\Windows\System32\WINTRUST.DLL » : la même pièce de Windows. Rangée ailleurs, ce n'est plus elle.</summary>
    internal static bool SameModule(string data, string expected)
    {
        string path = Environment.ExpandEnvironmentVariables(data).Trim().Trim('"');
        if (path.Equals(expected, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        return new[] { "System32", "SysWOW64" }.Any(folder => path.Equals(Path.Combine(windows, folder, expected), StringComparison.OrdinalIgnoreCase));
    }
}
