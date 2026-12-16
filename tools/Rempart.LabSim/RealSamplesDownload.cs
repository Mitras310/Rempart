using System.Net.Http;
using System.Text;
using System.Text.Json;

namespace Rempart.LabSim;

/// <summary>
/// Labo « vrais virus », étape de préparation — dans la VM, réseau ENCORE branché, AVANT l'instantané et l'isolement.
///
///   vv-telecharger &lt;dossier&gt; [--nombre 60] [--par-famille 3] [--sans-famille 20] [--exclure deja-testes.txt]
///       Demande à MalwareBazaar (API, clé personnelle de l'utilisateur, collée dans la VM la première fois puis gardée
///       chiffrée par Windows dans la VM seulement, %LOCALAPPDATA%\RempartLab\abusech-key.bin) les
///       échantillons Windows les plus récents, choisis par une règle fixée AVANT le test : les plus récents d'abord, au plus
///       3 par famille, au plus 20 sans famille connue, 50 Mo au plus. Chaque échantillon arrive dans un ZIP chiffré
///       (mot de passe « infected ») et il est rangé MASQUÉ (XOR) : rien ne peut s'exécuter ni être reconnu avant le test.
///       Écrit lot.tsv (famille de chaque échantillon) et resume-lot.txt. Rien n'est ouvert ni lancé ici.
///       --exclure : empreintes SHA-256 des échantillons DÉJÀ testés (sur lesquels Rempart a été corrigé) : jamais repris, pour
///       que chaque nouveau lot mesure Rempart sur des virus qu'il n'a jamais vus.
/// </summary>
internal static partial class RealSamples
{
    internal const string MaskedZipExtension = ".zip.masque";
    private const string DefaultApi = "https://mb-api.abuse.ch/api/v1/";
    private const long MaxSampleBytes = 50L * 1024 * 1024;

    // Ce qu'un utilisateur de Windows peut recevoir et lancer : programmes, bibliothèques, installateurs, scripts, raccourcis.
    private static readonly string[] WindowsFileTypes = { "exe", "dll", "msi", "ps1", "vbs", "js", "bat", "hta", "lnk" };

    private sealed record Candidate(string Sha256, string FileType, string FileName, long Size, string Family, string FirstSeen, string Tags);

    public static int Download(string folder, int count, int perFamily, int unknownMax, string? api, string? excludeFile = null)
    {
        api ??= DefaultApi;
        var alreadyTested = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (excludeFile is not null && File.Exists(excludeFile))
        {
            foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(File.ReadAllText(excludeFile), "\\b[0-9a-fA-F]{64}\\b"))
            {
                alreadyTested.Add(m.Value);
            }
        }
        Console.WriteLine("REMPART - TÉLÉCHARGEMENT D'ÉCHANTILLONS WINDOWS RÉCENTS (MalwareBazaar)");
        Console.WriteLine();
        Console.WriteLine($"Règle fixée à l'avance : les {count} plus récents (types {string.Join(", ", WindowsFileTypes)}),");
        Console.WriteLine($"au plus {perFamily} par famille, au plus {unknownMax} sans famille connue, {MaxSampleBytes / 1048576} Mo au plus chacun.");
        Console.WriteLine("Chaque fichier est rangé MASQUÉ : rien n'est ouvert ni lancé ici.");
        if (alreadyTested.Count > 0)
        {
            Console.WriteLine($"Les {alreadyTested.Count} échantillons des lots précédents (déjà testés) sont écartés : ce lot sera entièrement neuf.");
        }

        Console.WriteLine();
        string? saved = LoadSavedKey();
        bool fromSaved = saved is { Length: >= 16 };
        string key;
        if (fromSaved)
        {
            Console.WriteLine("Clé Auth-Key : celle déjà enregistrée dans cette VM (chiffrée par Windows).");
            Console.WriteLine($"(Pour qu'elle soit oubliée : supprime {SavedKeyFile})");
            key = saved!;
        }
        else
        {
            Console.WriteLine("Ta clé « Auth-Key » est sur https://auth.abuse.ch/ (connecté avec GitHub). Copie-la, puis colle-la ici");
            Console.WriteLine("(clic droit, ou Ctrl+V). Elle ne s'affiche pas. Une fois acceptée, elle est gardée chiffrée dans cette VM");
            Console.WriteLine("seulement : plus besoin de la recoller les fois suivantes.");
            key = ReadSecret("Clé Auth-Key : ");
            if (key.Length < 16)
            {
                Console.WriteLine("Clé trop courte : copie toute la clé depuis https://auth.abuse.ch/ et relance.");
                return 6;
            }
        }

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(180) };
        http.DefaultRequestHeaders.Add("Auth-Key", key);
        http.DefaultRequestHeaders.UserAgent.ParseAdd("Rempart-Lab/1.0");

        // 1. Les candidats : les plus récents de chaque type.
        Console.WriteLine();
        Console.WriteLine("Liste des échantillons récents…");
        var candidates = new Dictionary<string, Candidate>(StringComparer.OrdinalIgnoreCase);
        foreach (string type in WindowsFileTypes)
        {
            byte[] body;
            int status;
            try
            {
                (status, body) = Post(http, api, ("query", "get_file_type"), ("file_type", type), ("limit", "100"));
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  {type,-4} : MalwareBazaar ne répond pas ({ex.Message}). Le réseau est-il branché ?");
                return 7;
            }

            string queryStatus = JsonStatus(body);
            if (status is 401 or 403 || queryStatus is "no_api_key" or "unknown_auth_key" or "user_blacklisted" or "invalid_auth_key")
            {
                if (fromSaved)
                {
                    ForgetSavedKey();
                    Console.WriteLine($"La clé enregistrée est refusée par MalwareBazaar (réponse {status} {queryStatus}) : elle est oubliée.");
                    Console.WriteLine("Relance, puis colle ta clé actuelle depuis https://auth.abuse.ch/.");
                }
                else
                {
                    Console.WriteLine($"Clé refusée par MalwareBazaar (réponse {status} {queryStatus}). Recopie-la depuis https://auth.abuse.ch/ et relance.");
                }

                return 6;
            }

            if (queryStatus != "ok")
            {
                Console.WriteLine($"  {type,-4} : aucun ({(queryStatus.Length > 0 ? queryStatus : "réponse " + status)})");
                continue;
            }

            int added = 0;
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in data.EnumerateArray())
                {
                    string sha = Str(item, "sha256_hash");
                    if (sha.Length != 64 || candidates.ContainsKey(sha))
                    {
                        continue;
                    }

                    string tags = item.TryGetProperty("tags", out var t) && t.ValueKind == JsonValueKind.Array
                        ? string.Join(",", t.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()))
                        : "";
                    long size = item.TryGetProperty("file_size", out var fsz) && fsz.TryGetInt64(out long v) ? v : 0;
                    candidates[sha] = new Candidate(sha.ToLowerInvariant(), Str(item, "file_type"), Str(item, "file_name"), size,
                        Str(item, "signature").Trim(), Str(item, "first_seen"), tags);
                    added++;
                }
            }

            Console.WriteLine($"  {type,-4} : {added}");
        }

        if (!fromSaved)
        {
            SaveKey(key); // acceptée par MalwareBazaar : gardée pour les prochaines fois
        }

        if (candidates.Count == 0)
        {
            Console.WriteLine("Aucun échantillon proposé par MalwareBazaar.");
            return 5;
        }

        // 2. Choix (règle fixée à l'avance) puis téléchargement, du plus récent au plus ancien.
        Directory.CreateDirectory(folder);
        foreach (string old in Directory.GetFiles(folder, "*" + MaskedZipExtension).Concat(new[] { "lot.tsv", "resume-lot.txt" }.Select(f => Path.Combine(folder, f))))
        {
            File.Delete(old);
        }

        var lot = new StringBuilder("n\tsha256\ttype\tfamille\tpremiere_vue\ttaille\tnom\ttags\r\n");
        var perFamilyCount = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var byType = new SortedDictionary<string, int>(StringComparer.Ordinal);
        int picked = 0, unknown = 0, tooBig = 0, capped = 0, excluded = 0;
        var failures = new List<string>();
        Console.WriteLine();
        Console.WriteLine("Téléchargement…");
        foreach (var c in candidates.Values.OrderByDescending(c => c.FirstSeen, StringComparer.Ordinal).ThenBy(c => c.Sha256, StringComparer.Ordinal))
        {
            if (picked >= count)
            {
                break;
            }

            if (alreadyTested.Contains(c.Sha256))
            {
                excluded++;
                continue;
            }

            if (c.Size > MaxSampleBytes)
            {
                tooBig++;
                continue;
            }

            bool named = c.Family.Length > 0;
            if (named ? perFamilyCount.GetValueOrDefault(c.Family) >= perFamily : unknown >= unknownMax)
            {
                capped++;
                continue;
            }

            byte[] zip;
            int status;
            try
            {
                (status, zip) = Post(http, api, ("query", "get_file"), ("sha256_hash", c.Sha256));
            }
            catch (Exception ex)
            {
                failures.Add($"{c.Sha256[..16]}… : {ex.Message}");
                if (failures.Count >= 10 && picked == 0)
                {
                    break;
                }

                continue;
            }

            if (zip.Length < 4 || zip[0] != (byte)'P' || zip[1] != (byte)'K')
            {
                string why = JsonStatus(zip);
                failures.Add($"{c.Sha256[..16]}… : {(why.Length > 0 ? why : "réponse " + status)}");
                continue;
            }

            picked++;
            Unmask(zip);
            File.WriteAllBytes(Path.Combine(folder, $"{picked:000}{MaskedZipExtension}"), zip);
            if (named)
            {
                perFamilyCount[c.Family] = perFamilyCount.GetValueOrDefault(c.Family) + 1;
            }
            else
            {
                unknown++;
            }

            byType[c.FileType] = byType.GetValueOrDefault(c.FileType) + 1;
            lot.Append($"{picked}\t{c.Sha256}\t{c.FileType}\t{Clean(c.Family)}\t{c.FirstSeen}\t{c.Size}\t{Clean(c.FileName)}\t{Clean(c.Tags)}\r\n");
            Console.Write($"\r  {picked}/{count} téléchargés…");
            Thread.Sleep(300);
        }

        Console.WriteLine();
        File.WriteAllText(Path.Combine(folder, "lot.tsv"), lot.ToString(), new UTF8Encoding(false));
        var summary = new StringBuilder();
        summary.AppendLine($"Source : MalwareBazaar (API), échantillons téléchargés le {DateTime.UtcNow:dd/MM/yyyy à HH:mm} UTC");
        summary.AppendLine($"Règle fixée avant le test : les {count} plus récents de types {string.Join(", ", WindowsFileTypes)}, " +
                           $"au plus {perFamily} par famille, au plus {unknownMax} sans famille connue, {MaxSampleBytes / 1048576} Mo au plus");
        summary.AppendLine($"Téléchargés : {picked} ; écartés : {capped} (limite par famille), {tooBig} (trop gros), {failures.Count} (échec)" +
                           (alreadyTested.Count > 0 ? $", {excluded} (déjà testés dans un lot précédent)" : ""));
        summary.AppendLine("Par type : " + string.Join(", ", byType.Select(kv => $"{kv.Key} {kv.Value}")));
        summary.AppendLine($"Familles : {perFamilyCount.Count} connues" + (unknown > 0 ? $" + {unknown} échantillon(s) sans famille connue" : ""));
        summary.AppendLine("  " + string.Join(", ", perFamilyCount.OrderByDescending(kv => kv.Value).ThenBy(kv => kv.Key).Select(kv => $"{kv.Key} {kv.Value}")));
        foreach (string failure in failures.Take(10))
        {
            summary.AppendLine("  échec : " + failure);
        }

        File.WriteAllText(Path.Combine(folder, "resume-lot.txt"), summary.ToString(), new UTF8Encoding(false));
        Console.WriteLine();
        Console.Write(summary);
        return picked > 0 ? 0 : 5;
    }

    private static (int Status, byte[] Body) Post(HttpClient http, string api, params (string Key, string Value)[] form)
    {
        using var content = new FormUrlEncodedContent(form.Select(f => new KeyValuePair<string, string>(f.Key, f.Value)));
        using var response = http.PostAsync(api, content).GetAwaiter().GetResult();
        return ((int)response.StatusCode, response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult());
    }

    private static string JsonStatus(byte[] body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            return doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("query_status", out var s)
                ? s.GetString() ?? ""
                : "";
        }
        catch (JsonException)
        {
            return "";
        }
    }

    private static string Str(JsonElement item, string name) =>
        item.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";

    private static string Clean(string text) => text.Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ');

    /// <summary>Saisie cachée (la clé ne s'affiche pas) ; lue d'une traite si l'entrée est redirigée.</summary>
    /// <summary>
    /// Clé Auth-Key gardée DANS LA VM seulement, chiffrée par Windows (DPAPI) ; hors de C:\RempartLab, que chaque
    /// réinstallation du labo remplace. Jamais copiée vers le PC hôte ni dans les résultats.
    /// </summary>
    private static string SavedKeyFile => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "RempartLab", "abusech-key.bin");

    private static string? LoadSavedKey()
    {
        try
        {
            return File.Exists(SavedKeyFile)
                ? Encoding.UTF8.GetString(Rempart.Core.Native.Dpapi.Unprotect(File.ReadAllBytes(SavedKeyFile))).Trim()
                : null;
        }
        catch (Exception)
        {
            return null; // illisible (autre machine, fichier abîmé) : on redemande la clé
        }
    }

    private static void SaveKey(string key)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(SavedKeyFile)!);
            File.WriteAllBytes(SavedKeyFile, Rempart.Core.Native.Dpapi.Protect(Encoding.UTF8.GetBytes(key)));
            Console.WriteLine("Clé acceptée : gardée chiffrée dans cette VM, plus besoin de la recoller.");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Clé acceptée, mais impossible de la garder ({ex.Message}) : il faudra la recoller la prochaine fois.");
        }
    }

    private static void ForgetSavedKey()
    {
        try
        {
            File.Delete(SavedKeyFile);
        }
        catch (Exception)
        {
            // déjà absente ou verrouillée : rien de plus à faire
        }
    }

    private static string ReadSecret(string prompt)
    {
        Console.Write(prompt);
        if (Console.IsInputRedirected)
        {
            return (Console.ReadLine() ?? "").Trim();
        }

        var sb = new StringBuilder();
        while (true)
        {
            var k = Console.ReadKey(intercept: true);
            if (k.Key == ConsoleKey.Enter)
            {
                break;
            }

            if (k.Key == ConsoleKey.Backspace)
            {
                if (sb.Length > 0)
                {
                    sb.Length--;
                    Console.Write("\b \b");
                }

                continue;
            }

            if (!char.IsControl(k.KeyChar))
            {
                sb.Append(k.KeyChar);
                Console.Write('*');
            }
        }

        Console.WriteLine();
        return sb.ToString().Trim();
    }
}
