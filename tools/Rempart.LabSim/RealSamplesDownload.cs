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
///
///   vv-telecharger &lt;dossier&gt; --meme-lot meme-lot.tsv
///       Retélécharge EXACTEMENT le lot d'un test précédent (son lot.tsv : mêmes empreintes, mêmes numéros), pour les
///       comparaisons (Defender seul, Rempart sans cerveaux) en repartant du même instantané propre que le test avec Rempart,
///       sans garder un instantané par lot. Le résumé du lot commence par « MÊME LOT ».
///       Avec une liste nommée lot-cible.tsv (prepare-lab.ps1 -Cible) : quelques virus DÉJÀ connus, choisis pour vérifier des
///       corrections ; le résumé commence par « LOT CIBLÉ » et le rapport dit que ce n'est pas une mesure.
/// </summary>
internal static partial class RealSamples
{
    internal const string MaskedZipExtension = ".zip.masque";
    private const string DefaultApi = "https://mb-api.abuse.ch/api/v1/";
    private const long MaxSampleBytes = 50L * 1024 * 1024;

    // Ce qu'un utilisateur de Windows peut recevoir et lancer : programmes, bibliothèques, installateurs, scripts, raccourcis.
    private static readonly string[] WindowsFileTypes = { "exe", "dll", "msi", "ps1", "vbs", "js", "bat", "hta", "lnk" };

    private sealed record Candidate(string Sha256, string FileType, string FileName, long Size, string Family, string FirstSeen, string Tags);

    public static int Download(string folder, int count, int perFamily, int unknownMax, string? api, string? excludeFile = null, string? archiveRoot = null)
    {
        ConsoleWindow.IgnoreClicks();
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
        string? key = ObtainKey(out bool fromSaved);
        if (key is null)
        {
            return 6;
        }

        using var http = NewClient(key);

        // 1. Les candidats : les plus récents de chaque type.
        Console.WriteLine();
        Console.WriteLine("Liste des échantillons récents…");
        var candidates = new Dictionary<string, Candidate>(StringComparer.OrdinalIgnoreCase);
        foreach (string type in WindowsFileTypes)
        {
            byte[] body = [];
            int status = 0;
            string queryStatus = "";
            for (int pass = 0; pass < 3; pass++)
            {
                try
                {
                    (status, body) = Post(http, api, ("query", "get_file_type"), ("file_type", type), ("limit", "100"));
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"  {type,-4} : MalwareBazaar ne répond pas ({ex.Message}). Le réseau est-il branché ?");
                    return 7;
                }

                queryStatus = JsonStatus(body);
                if (queryStatus is "ok" or "no_results" or "file_type_not_found" || IsKeyRefused(status, queryStatus) || pass == 2)
                {
                    break;
                }

                Console.WriteLine($"  {type,-4} : le site répond « {(queryStatus.Length > 0 ? queryStatus : status)} », nouvel essai dans {ListWaits[pass]} secondes…");
                Thread.Sleep(ListWaits[pass] * 1000);
            }

            if (IsKeyRefused(status, queryStatus))
            {
                ReportRefusedKey(fromSaved, status, queryStatus);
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
        int picked = 0, unknown = 0, tooBig = 0, capped = 0, excluded = 0, patience = 0, refusals = 0, rescued = 0;
        using var archives = new SampleArchives(archiveRoot);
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

            byte[] zip = [];
            string why = "";
            while (true)
            {
                try
                {
                    (int status, zip) = Post(http, api, ("query", "get_file"), ("sha256_hash", c.Sha256));
                    why = IsZip(zip) ? "" : JsonStatus(zip) is { Length: > 0 } said ? said : "réponse " + status;
                }
                catch (Exception ex)
                {
                    why = ex.Message;
                }

                // L'API répond parfois « error » à tout pendant des heures : le même fichier est aussi dans les lots du Datalake, l'autre
                // voie officielle de MalwareBazaar.
                if (!IsZip(zip) && Rescue(archives, c.Sha256, c.FirstSeen) is { } spare)
                {
                    zip = spare;
                    rescued++;
                }

                refusals = IsZip(zip) || !IsPassing(why) ? 0 : refusals + 1;
                if (refusals == 0 || patience == RetryWaits.Length)
                {
                    break;
                }

                // Ni l'une ni l'autre ne répond : on attend.
                Console.WriteLine();
                Console.WriteLine($"  Le site refuse ({why}). Nouvel essai dans {RetryWaits[patience]} secondes, ne ferme pas cette fenêtre…");
                Thread.Sleep(RetryWaits[patience++] * 1000);
            }

            if (!IsZip(zip))
            {
                failures.Add($"{c.Sha256[..16]}… : {why}");
                if (refusals >= 4 || (failures.Count >= 40 && picked == 0))
                {
                    break; // tout est refusé, même après avoir attendu : inutile de fatiguer le site
                }

                Thread.Sleep(300);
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
        AddRescued(summary, rescued);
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

    /// <summary>Le lot d'un test précédent, retéléchargé à l'identique (mêmes empreintes, mêmes numéros de fichier).</summary>
    public static int DownloadSameLot(string folder, string lotFile, string? api, string? archiveRoot = null)
    {
        api ??= DefaultApi;
        bool targeted = Path.GetFileNameWithoutExtension(lotFile).Equals("lot-cible", StringComparison.OrdinalIgnoreCase);
        Console.WriteLine(targeted ? "REMPART - TÉLÉCHARGEMENT D'UN LOT CIBLÉ (MalwareBazaar)" : "REMPART - RETÉLÉCHARGEMENT DU MÊME LOT (MalwareBazaar)");
        Console.WriteLine();
        if (!File.Exists(lotFile))
        {
            Console.WriteLine($"Liste du lot introuvable : {lotFile}");
            Console.WriteLine("Réinstalle le labo (R:\\SANS-PILOTE\\1-installer-labo-sans-pilote.cmd) avec le paquet préparé par Claude.");
            return 2;
        }

        string[] lines = File.ReadAllLines(lotFile, Encoding.UTF8).Where(l => l.Trim().Length > 0).ToArray();
        string[] header = lines.Length > 0 ? lines[0].Split('\t') : Array.Empty<string>();
        int colN = Array.IndexOf(header, "n"), colSha = Array.IndexOf(header, "sha256"), colSeen = Array.IndexOf(header, "premiere_vue");
        var rows = new List<(int N, string Sha256, string Line, string Seen)>();
        foreach (string line in lines.Skip(1))
        {
            string[] cells = line.Split('\t');
            if (colN < 0 || colSha < 0 || cells.Length <= Math.Max(colN, colSha) || !int.TryParse(cells[colN], out int n) ||
                !System.Text.RegularExpressions.Regex.IsMatch(cells[colSha], "^[0-9a-fA-F]{64}$"))
            {
                continue;
            }

            rows.Add((n, cells[colSha].ToLowerInvariant(), line, colSeen >= 0 && colSeen < cells.Length ? cells[colSeen] : ""));
        }

        if (rows.Count == 0)
        {
            Console.WriteLine($"Aucun échantillon lisible dans {lotFile}.");
            return 2;
        }

        if (targeted)
        {
            Console.WriteLine($"{rows.Count} virus déjà rencontrés, choisis pour vérifier les dernières corrections de Rempart.");
        }
        else
        {
            Console.WriteLine($"Les {rows.Count} échantillons du test précédent, à l'identique (mêmes empreintes, mêmes numéros) :");
            Console.WriteLine("la comparaison (Defender seul, Rempart sans cerveaux) portera exactement sur les mêmes virus.");
        }

        Console.WriteLine("Chaque fichier est rangé MASQUÉ : rien n'est ouvert ni lancé ici.");
        Console.WriteLine();
        string? key = ObtainKey(out bool fromSaved);
        if (key is null)
        {
            return 6;
        }

        using var http = NewClient(key);
        var done = new SortedDictionary<int, string>();
        var failures = new SortedDictionary<int, string>();
        using var archives = new SampleArchives(archiveRoot);
        int refusals = 0, rescued = 0;
        Console.WriteLine("Téléchargement…");
        for (int pass = 0; pass <= RetryWaits.Length; pass++)
        {
            // Le site répond parfois « error » pendant un moment, à tout : on insiste avant de renoncer.
            bool retry = false;
            foreach (var (n, sha, line, seen) in rows.Where(r => !done.ContainsKey(r.N)).OrderBy(r => r.N))
            {
                byte[] zip = [];
                int status = 0;
                bool cut = false;
                if (refusals < 2)
                {
                    try
                    {
                        (status, zip) = Post(http, api, ("query", "get_file"), ("sha256_hash", sha));
                    }
                    catch (Exception ex)
                    {
                        failures[n] = $"n° {n} ({sha[..16]}…) : {ex.Message}";
                        cut = true;
                    }

                    refusals = IsZip(zip) ? 0 : refusals + 1;
                }

                if (!IsZip(zip) && !IsKeyRefused(status, JsonStatus(zip)) && Rescue(archives, sha, seen) is { } spare)
                {
                    zip = spare;
                    rescued++;
                }

                if (cut && !IsZip(zip))
                {
                    retry = true;
                    if (done.Count == 0 && failures.Count >= 3)
                    {
                        break; // réseau coupé : inutile d'essayer les autres maintenant
                    }

                    continue;
                }

                if (!IsZip(zip))
                {
                    string why = JsonStatus(zip);
                    if (IsKeyRefused(status, why))
                    {
                        Console.WriteLine();
                        ReportRefusedKey(fromSaved, status, why);
                        return 6;
                    }

                    failures[n] = $"n° {n} ({sha[..16]}…) : réponse {status} {Excerpt(zip, key)}";
                    retry |= IsPassing(why);
                    Thread.Sleep(300);
                    continue;
                }

                if (done.Count == 0)
                {
                    // Le lot précédent n'est effacé qu'ici : une panne du site ne fait rien perdre.
                    Directory.CreateDirectory(folder);
                    foreach (string old in Directory.GetFiles(folder, "*" + MaskedZipExtension).Concat(new[] { "lot.tsv", "resume-lot.txt" }.Select(f => Path.Combine(folder, f))))
                    {
                        File.Delete(old);
                    }

                    if (!fromSaved && refusals == 0)
                    {
                        SaveKey(key); // acceptée par MalwareBazaar : gardée pour les prochaines fois
                    }
                }

                failures.Remove(n);
                done[n] = line;
                Unmask(zip);
                File.WriteAllBytes(Path.Combine(folder, $"{n:000}{MaskedZipExtension}"), zip);
                Console.Write($"\r  {done.Count}/{rows.Count} téléchargés…");
                Thread.Sleep(300);
            }

            if (!retry || pass == RetryWaits.Length)
            {
                break;
            }

            Console.WriteLine();
            Console.WriteLine($"  {rows.Count - done.Count} fichier(s) refusé(s) par le site ({failures.First().Value}).");
            Console.WriteLine($"  Nouvel essai dans {RetryWaits[pass]} secondes, ne ferme pas cette fenêtre…");
            Thread.Sleep(RetryWaits[pass] * 1000);
            refusals = 0;
        }

        Console.WriteLine();
        int picked = done.Count;
        if (picked == 0)
        {
            Console.WriteLine("RIEN n'a été téléchargé, même en insistant :");
            foreach (string failure in failures.Values.Take(10))
            {
                Console.WriteLine("  " + failure);
            }

            Console.WriteLine();
            Console.WriteLine("Ne lance pas le test. Attends une demi-heure et relance ce fichier. Si ça recommence, envoie une photo à Claude.");
            return 7;
        }

        File.WriteAllText(Path.Combine(folder, "lot.tsv"), lines[0] + "\r\n" + string.Concat(done.Values.Select(l => l + "\r\n")), new UTF8Encoding(false));
        var summary = new StringBuilder();
        summary.AppendLine(targeted
            ? $"LOT CIBLÉ, téléchargé le {DateTime.UtcNow:dd/MM/yyyy à HH:mm} UTC : {picked}/{rows.Count} virus déjà connus de Rempart"
            : $"MÊME LOT que le test précédent, retéléchargé le {DateTime.UtcNow:dd/MM/yyyy à HH:mm} UTC : {picked}/{rows.Count} échantillons " +
              "(mêmes empreintes, mêmes numéros)");
        AddRescued(summary, rescued);
        string origin = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(lotFile))!, Path.GetFileNameWithoutExtension(lotFile) + "-resume.txt");
        if (File.Exists(origin))
        {
            foreach (string l in File.ReadAllLines(origin, Encoding.UTF8).Where(l => l.Trim().Length > 0))
            {
                summary.AppendLine(l);
            }
        }

        foreach (string failure in failures.Values.Take(10))
        {
            summary.AppendLine("  échec : " + failure);
        }

        File.WriteAllText(Path.Combine(folder, "resume-lot.txt"), summary.ToString(), new UTF8Encoding(false));
        Console.WriteLine();
        Console.Write(summary);
        if (picked < rows.Count)
        {
            Console.WriteLine();
            Console.WriteLine($"ATTENTION : {rows.Count - picked} échantillon(s) n'ont pas pu être retéléchargés : le test portera sur les {picked} autres.");
        }

        return 0;
    }

    /// <summary>Attentes entre deux essais, en secondes.</summary>
    private static readonly int[] RetryWaits = { 15, 45, 90, 150 };

    private static readonly int[] ListWaits = { 10, 30 };

    private static bool IsZip(byte[] body) => body.Length >= 4 && body[0] == (byte)'P' && body[1] == (byte)'K';

    /// <summary>Le même échantillon dans les lots du Datalake, quand l'API ne le donne pas.</summary>
    private static byte[]? Rescue(SampleArchives archives, string sha256, string firstSeen)
    {
        try
        {
            return archives.Fetch(sha256, firstSeen, MaxSampleBytes);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException)
        {
            return null;
        }
    }

    private static void AddRescued(StringBuilder summary, int rescued)
    {
        if (rescued > 0)
        {
            summary.AppendLine($"  ({rescued} pris dans les lots du Datalake de MalwareBazaar, l'API ne les donnant pas)");
        }
    }

    /// <summary>Refus passager du site (« error », panne) : à réessayer. Un fichier absent ou une empreinte fausse le resteront.</summary>
    private static bool IsPassing(string why) => why is not ("file_not_found" or "illegal_sha256_hash" or "no_sha256_hash");

    /// <summary>Début de la réponse du site, sur une ligne, sans la clé.</summary>
    private static string Excerpt(byte[] body, string key)
    {
        string text = new(Encoding.UTF8.GetString(body, 0, Math.Min(body.Length, 400)).Replace(key, "(clé)", StringComparison.OrdinalIgnoreCase)
            .Select(c => char.IsControl(c) ? ' ' : c).ToArray());
        text = System.Text.RegularExpressions.Regex.Replace(text, "\\s+", " ").Trim();
        return text.Length > 140 ? text[..140] + "…" : text;
    }

    /// <summary>Clé Auth-Key : celle gardée dans cette VM, sinon demandée (null si trop courte).</summary>
    private static string? ObtainKey(out bool fromSaved)
    {
        string? saved = LoadSavedKey();
        fromSaved = saved is { Length: >= 16 };
        if (fromSaved)
        {
            Console.WriteLine("Clé Auth-Key : celle déjà enregistrée dans cette VM (chiffrée par Windows).");
            Console.WriteLine($"(Pour qu'elle soit oubliée : supprime {SavedKeyFile})");
            return saved!;
        }

        Console.WriteLine("Ta clé « Auth-Key » est sur https://auth.abuse.ch/ (connecté avec GitHub). Copie-la, puis colle-la ici");
        Console.WriteLine("(clic droit, ou Ctrl+V). Elle ne s'affiche pas. Une fois acceptée, elle est gardée chiffrée dans cette VM");
        Console.WriteLine("seulement : plus besoin de la recoller les fois suivantes.");
        string key = ReadSecret("Clé Auth-Key : ");
        if (key.Length < 16)
        {
            Console.WriteLine("Clé trop courte : copie toute la clé depuis https://auth.abuse.ch/ et relance.");
            return null;
        }

        return key;
    }

    private static HttpClient NewClient(string key)
    {
        var http = new HttpClient { Timeout = TimeSpan.FromSeconds(180) };
        http.DefaultRequestHeaders.Add("Auth-Key", key);
        http.DefaultRequestHeaders.UserAgent.ParseAdd("Rempart-Lab/1.0");
        return http;
    }

    private static bool IsKeyRefused(int status, string queryStatus) =>
        status is 401 or 403 || queryStatus is "no_api_key" or "unknown_auth_key" or "user_blacklisted" or "invalid_auth_key";

    private static void ReportRefusedKey(bool fromSaved, int status, string queryStatus)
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
