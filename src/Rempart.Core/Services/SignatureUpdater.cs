using System.IO.Compression;
using System.Net;
using System.Text;
using Rempart.Core.Engine.Investigation;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Yara;
using Rempart.Core.Util;

namespace Rempart.Core.Services;

public sealed class SignatureUpdateResult
{
    public int YaraFiles { get; set; }
    public int YaraRules { get; set; }
    public int YaraSkipped { get; set; }
    public int IpAddresses { get; set; }
    public int Hashes { get; set; }

    /// <summary>Serveurs de virus connus d'abuse.ch, pour le gardien du réseau (0 sans clé).</summary>
    public int Servers { get; set; }

    /// <summary>Certificats de signature retirés par leurs autorités.</summary>
    public int Certificates { get; set; }
    public List<string> Messages { get; set; } = new();

    public override string ToString() =>
        $"{YaraRules} règles YARA actives ({YaraSkipped} ignorées, {YaraFiles} fichiers), {IpAddresses} adresses IP malveillantes, {Hashes} empreintes";
}

/// <summary>
/// Mise à jour des signatures, UNIQUEMENT sur demande explicite de l'utilisateur. Aucune donnée n'est envoyée :
/// téléchargement de sources publiques puis traitement local.
///   • règles YARA « signature-base » (Florian Roth / Nextron Systems, licence DRL 1.1) — stockées chiffrées ;
///   • liste noire IP Feodo Tracker (abuse.ch) — serveurs de commande de chevaux de Troie bancaires ;
///   • listes officielles de certificats de signature retirés, publiées par les autorités elles-mêmes (vérifiées avec leur certificat) ;
///   • avec une clé gratuite d'abuse.ch : empreintes MalwareBazaar, et serveurs de virus ThreatFox et URLhaus (gardien du réseau).
/// </summary>
public static class SignatureUpdater
{
    public const string SignatureBaseUrl = "https://codeload.github.com/Neo23x0/signature-base/zip/refs/heads/master";
    public const string FeodoUrl = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt";

    /// <summary>Serveurs de fichiers d'abuse.ch (les anciennes adresses sans clé ont fermé le 21 octobre 2026).</summary>
    public const string MalwareBazaarHost = "mb-api.abuse.ch", ThreatFoxHost = "threatfox-api.abuse.ch", UrlHausHost = "urlhaus-api.abuse.ch";

    private const long MostBytes = 200L * 1024 * 1024;
    private const int MostHashes = 1_000_000;

    public const string YaraForgeUrl = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip";

    public const string YaraBundleName = "signature-base.rybin";
    public const string YaraForgeBundleName = "yara-forge.rybin";
    public const string IpListName = "ip-blocklist.txt";
    public const string HashListName = "malwarebazaar-sha256.txt";

    /// <summary>Pilotes vulnérables ou malveillants connus (projet LOLDrivers, licence Apache-2.0).</summary>
    public const string LolDriversUrl = "https://www.loldrivers.io/api/drivers.csv";
    public const string DriverListName = "loldrivers.tsv";

    /// <summary>Préfixes des noms donnés aux pilotes de cette liste (voir ScanEngine).</summary>
    public const string VulnerableDriverFamily = "VulnerableDriver.";
    public const string MaliciousDriverFamily = "MaliciousDriver.";

    /// <param name="outDir">Dossier où déposer les listes.</param>
    /// <param name="abuseChKey">Clé gratuite d'abuse.ch, facultative.</param>
    /// <param name="log">Messages d'avancement.</param>
    /// <param name="ct">Annulation.</param>
    /// <param name="previousDir">Dossier des listes en service : les empreintes déjà reçues y sont reprises.</param>
    public static async Task<SignatureUpdateResult> UpdateAsync(string outDir, string? abuseChKey, Action<string>? log, CancellationToken ct, string? previousDir = null)
    {
        Directory.CreateDirectory(outDir);
        var result = new SignatureUpdateResult();
        using var http = new HttpClient(new HttpClientHandler { AutomaticDecompression = DecompressionMethods.All })
        {
            Timeout = TimeSpan.FromMinutes(10)
        };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("Rempart-Updater/0.1");

        void Say(string message)
        {
            result.Messages.Add(message);
            log?.Invoke(message);
        }

        // ---------------------------------------------------------- Règles YARA signature-base
        try
        {
            Say("Téléchargement des règles YARA signature-base…");
            byte[] zip = await http.GetByteArrayAsync(SignatureBaseUrl, ct).ConfigureAwait(false);
            var files = new List<(string Name, string Text)>();
            string? license = null;
            using (var archive = new ZipArchive(new MemoryStream(zip), ZipArchiveMode.Read))
            {
                foreach (var entry in archive.Entries)
                {
                    string full = entry.FullName.Replace('\\', '/');
                    bool yara = full.Contains("/yara/", StringComparison.OrdinalIgnoreCase) &&
                                (full.EndsWith(".yar", StringComparison.OrdinalIgnoreCase) || full.EndsWith(".yara", StringComparison.OrdinalIgnoreCase));
                    if (yara && entry.Length < 8 * 1024 * 1024)
                    {
                        using var reader = new StreamReader(entry.Open(), Encoding.UTF8);
                        files.Add((entry.Name, await reader.ReadToEndAsync(ct).ConfigureAwait(false)));
                    }
                    else if (entry.Name.Equals("LICENSE", StringComparison.OrdinalIgnoreCase) && full.Count(c => c == '/') == 1)
                    {
                        using var reader = new StreamReader(entry.Open(), Encoding.UTF8);
                        license = await reader.ReadToEndAsync(ct).ConfigureAwait(false);
                    }
                }
            }

            if (files.Count == 0)
            {
                throw new InvalidDataException("aucune règle trouvée dans l'archive");
            }

            var engine = YaraEngine.Load(files);
            result.YaraFiles = files.Count;
            result.YaraRules = engine.RuleCount;
            result.YaraSkipped = engine.SkippedCount;
            YaraBundle.Write(Path.Combine(outDir, YaraBundleName), files);
            File.WriteAllText(Path.Combine(outDir, "signature-base-LICENCE.txt"),
                "Règles YARA « signature-base » — Florian Roth / Nextron Systems — https://github.com/Neo23x0/signature-base\r\n" +
                "Utilisées conformément à la Detection Rule License (DRL) 1.1 ci-dessous.\r\n\r\n" + (license ?? ""), Encoding.UTF8);
            Say($"YARA : {engine.RuleCount} règles actives, {engine.SkippedCount} ignorées (fonctionnalités non prises en charge).");
            foreach (var (reason, count) in engine.SkipReasons.OrderByDescending(r => r.Value).Take(8))
            {
                Say($"    ignorées : {count} × {reason}");
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Say("Règles YARA : échec — " + ex.Message);
        }

        // ---------------------------------------------------------- Règles YARA Forge (paquet « core »)
        // Compilation de plus de 45 dépôts de chercheurs (ESET, ReversingLabs, Elastic, signature-base…), triée par qualité :
        // c'est elle qui couvre les familles courantes (chevaux de Troie, voleurs de mots de passe) que signature-base vise peu.
        try
        {
            Say("Téléchargement des règles YARA Forge (paquet core)…");
            byte[] zip = await http.GetByteArrayAsync(YaraForgeUrl, ct).ConfigureAwait(false);
            var files = new List<(string Name, string Text)>();
            using (var archive = new ZipArchive(new MemoryStream(zip), ZipArchiveMode.Read))
            {
                foreach (var entry in archive.Entries)
                {
                    if ((entry.Name.EndsWith(".yar", StringComparison.OrdinalIgnoreCase) || entry.Name.EndsWith(".yara", StringComparison.OrdinalIgnoreCase)) &&
                        entry.Length < 64 * 1024 * 1024)
                    {
                        using var reader = new StreamReader(entry.Open(), Encoding.UTF8);
                        files.Add(("yara-forge-" + entry.Name, await reader.ReadToEndAsync(ct).ConfigureAwait(false)));
                    }
                }
            }

            if (files.Count == 0)
            {
                throw new InvalidDataException("aucune règle trouvée dans l'archive");
            }

            var engine = YaraEngine.Load(files);
            result.YaraFiles += files.Count;
            result.YaraRules += engine.RuleCount;
            result.YaraSkipped += engine.SkippedCount;
            YaraBundle.Write(Path.Combine(outDir, YaraForgeBundleName), files);
            File.WriteAllText(Path.Combine(outDir, "yara-forge-LICENCE.txt"),
                "Règles YARA Forge — YARA HQ — https://github.com/YARAHQ/yara-forge (GPL-3.0).\r\n" +
                "Chaque règle garde la licence et l'auteur de son dépôt d'origine, indiqués dans ses métadonnées (meta: author, license, source_url).\r\n",
                Encoding.UTF8);
            Say($"YARA Forge : {engine.RuleCount} règles actives, {engine.SkippedCount} ignorées (fonctionnalités non prises en charge).");
            foreach (var (reason, count) in engine.SkipReasons.OrderByDescending(r => r.Value).Take(8))
            {
                Say($"    ignorées : {count} × {reason}");
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Say("Règles YARA Forge : échec — " + ex.Message);
        }

        // ---------------------------------------------------------- Pilotes vulnérables et malveillants (LOLDrivers)
        try
        {
            Say("Téléchargement de la liste des pilotes vulnérables (LOLDrivers)…");
            string csv = await http.GetStringAsync(LolDriversUrl, ct).ConfigureAwait(false);
            var (text, vulnerable, malicious) = BuildDriverList(csv);
            if (vulnerable + malicious == 0)
            {
                throw new InvalidDataException("aucune empreinte reconnue (format modifié ?)");
            }

            File.WriteAllText(Path.Combine(outDir, DriverListName), text);
            File.WriteAllText(Path.Combine(outDir, "loldrivers-LICENCE.txt"),
                "Liste des pilotes vulnérables et malveillants : projet LOLDrivers (https://www.loldrivers.io), " +
                "Magic Sword et contributeurs, licence Apache-2.0 (https://www.apache.org/licenses/LICENSE-2.0).\r\n" +
                "Seules les empreintes SHA-256, la catégorie et le nom de fichier sont repris.\r\n");
            result.Hashes += vulnerable + malicious;
            Say($"Pilotes : {vulnerable} empreintes de pilotes vulnérables, {malicious} de pilotes malveillants.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Say("Liste des pilotes vulnérables : échec — " + ex.Message);
        }

        // ---------------------------------------------------------- Certificats retirés par leurs autorités
        try
        {
            Say("Téléchargement des listes officielles de certificats retirés…");
            string? kept = previousDir is null ? null : Path.Combine(previousDir, CertificateBook.FileName);
            byte[]? previous = kept is not null && File.Exists(kept) ? await File.ReadAllBytesAsync(kept, ct).ConfigureAwait(false) : null;
            var (data, lists, wanted) = await FetchRevocationsAsync(http, previous, ct).ConfigureAwait(false);
            if (lists == 0)
            {
                throw new InvalidDataException("aucune autorité n'a répondu");
            }

            await File.WriteAllBytesAsync(Path.Combine(outDir, CertificateBook.FileName), data, ct).ConfigureAwait(false);
            result.Certificates = CertificateBook.Load([outDir]).RevokedCount;
            Say($"Certificats retirés : {result.Certificates} ({lists} listes officielles sur {wanted}).");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Say("Certificats retirés : échec — " + ex.Message);
        }

        // ---------------------------------------------------------- Liste noire IP Feodo Tracker
        try
        {
            Say("Téléchargement de la liste noire IP Feodo Tracker…");
            string text = await http.GetStringAsync(FeodoUrl, ct).ConfigureAwait(false);
            var ips = new List<string>();
            foreach (string line in text.Split('\n'))
            {
                string t = line.Trim();
                if (t.Length > 0 && !t.StartsWith('#') && IPAddress.TryParse(t, out _))
                {
                    ips.Add(t);
                }
            }

            File.WriteAllText(Path.Combine(outDir, IpListName),
                $"# Feodo Tracker (abuse.ch) — liste recommandée — mise à jour {DateTime.Now:yyyy-MM-dd HH:mm}\r\n" + string.Join("\r\n", ips) + "\r\n");
            result.IpAddresses = ips.Count;
            Say($"Liste noire IP : {ips.Count} adresses.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Say("Liste noire IP : échec — " + ex.Message);
        }

        // ---------------------------------------------------------- Listes d'abuse.ch (clé requise)
        if (string.IsNullOrWhiteSpace(abuseChKey))
        {
            Say("Empreintes MalwareBazaar : ignorées (aucune clé abuse.ch fournie).");
            return result;
        }

        string key = abuseChKey.Trim();
        try
        {
            Say("Téléchargement des empreintes MalwareBazaar…");
            await using var csv = await OpenAbuseChAsync(http, MalwareBazaarHost, key, "recent.csv", ct).ConfigureAwait(false);
            using var reader = new StreamReader(csv, Encoding.UTF8);
            // La liste ne couvre que les deux derniers jours : elle s'ajoute aux empreintes déjà reçues.
            string? kept = previousDir is null ? null : Path.Combine(previousDir, HashListName);
            var (text, count, added) = MergeHashes(kept is not null && File.Exists(kept) ? File.ReadLines(kept) : [], ReadHashes(reader));
            if (added == 0 && count == 0)
            {
                throw new InvalidDataException("aucune empreinte reconnue (format modifié ?)");
            }

            File.WriteAllText(Path.Combine(outDir, HashListName), text);
            result.Hashes += count;
            Say($"Empreintes MalwareBazaar : {count}.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Say("Empreintes MalwareBazaar : échec — " + ex.Message);
        }

        // Serveurs de virus, pour le gardien du réseau. Une liste en échec laisse servir l'ancien fichier.
        try
        {
            Say("Téléchargement des serveurs de virus connus (ThreatFox et URLhaus, abuse.ch)…");
            var now = DateTime.UtcNow;
            var servers = new HashSet<string>(StringComparer.Ordinal);
            await using (var zip = await OpenAbuseChAsync(http, ThreatFoxHost, key, "full.csv.zip", ct).ConfigureAwait(false))
            {
                using var archive = new ZipArchive(zip, ZipArchiveMode.Read);
                var entry = archive.Entries.FirstOrDefault(e => e.Length > 0) ?? throw new InvalidDataException("archive vide");
                using var reader = new StreamReader(entry.Open(), Encoding.UTF8);
                servers.UnionWith(ServerList.ReadThreatFox(reader, now));
            }

            await using (var csv = await OpenAbuseChAsync(http, UrlHausHost, key, "recent.csv", ct).ConfigureAwait(false))
            {
                using var reader = new StreamReader(csv, Encoding.UTF8);
                servers.UnionWith(ServerList.ReadUrlHaus(reader, now));
            }

            if (servers.Count == 0)
            {
                throw new InvalidDataException("aucun serveur reconnu (format modifié ?)");
            }

            File.WriteAllLines(Path.Combine(outDir, Path.GetFileName(RempartPaths.ServerListFile)),
                servers.Order(StringComparer.Ordinal).Prepend($"# ThreatFox et URLhaus (abuse.ch), serveurs de virus connus, mise à jour {DateTime.Now:yyyy-MM-dd HH:mm}"));
            result.Servers = servers.Count;
            Say($"Serveurs de virus connus : {servers.Count}.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Say("Serveurs de virus connus : échec — " + ex.Message);
        }

        return result;
    }

    /// <summary>
    /// Listes officielles de certificats retirés (CRL) des autorités qui signent des programmes. Les mêmes fichiers pour tout le monde :
    /// demander une liste entière ne dit à personne quels programmes sont sur ce PC (contrairement à une question par certificat).
    /// </summary>
    public static async Task<(byte[] Data, int Lists, int Wanted)> FetchRevocationsAsync(HttpClient http, byte[]? previous, CancellationToken ct)
    {
        const int most = 16 * 1024 * 1024;
        var authorities = CertificateBook.Authorities();
        var received = new System.Collections.Concurrent.ConcurrentBag<CertificateBook.Section>();
        await Parallel.ForEachAsync(authorities, new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = ct }, async (one, token) =>
        {
            try
            {
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
                limit.CancelAfter(TimeSpan.FromSeconds(30));
                using var answer = await http.GetAsync(new Uri(one.Url), HttpCompletionOption.ResponseHeadersRead, limit.Token).ConfigureAwait(false);
                answer.EnsureSuccessStatusCode();
                if (answer.Content.Headers.ContentLength > most)
                {
                    return;
                }

                await using var stream = await answer.Content.ReadAsStreamAsync(limit.Token).ConfigureAwait(false);
                using var memory = new MemoryStream();
                byte[] buffer = new byte[1 << 16];
                int read;
                while ((read = await stream.ReadAsync(buffer, limit.Token).ConfigureAwait(false)) > 0 && memory.Length <= most)
                {
                    memory.Write(buffer, 0, read);
                }

                if (memory.Length <= most)
                {
                    received.Add(CertificateBook.ReadList(one.Url, memory.ToArray(), one.Authority));
                }
            }
            catch (Exception ex) when (!token.IsCancellationRequested && ex is HttpRequestException or IOException or InvalidDataException or OperationCanceledException)
            {
                // Autorité injoignable ou liste refusée : sa liste précédente reste en service.
            }
        }).ConfigureAwait(false);
        return (CertificateBook.Merge(previous, received), received.Count, authorities.Count);
    }

    /// <summary>
    /// Transforme l'export CSV de LOLDrivers en liste « empreinte;famille » lisible par <c>SignatureDatabase</c> :
    /// « VulnerableDriver.RTCore64 » (pilote signé mais détournable) ou « MaliciousDriver.nom » (pilote malveillant).
    /// </summary>
    public static (string Text, int Vulnerable, int Malicious) BuildDriverList(string csv)
    {
        var rows = ParseCsv(csv);
        if (rows.Count < 2)
        {
            return ("", 0, 0);
        }

        var header = rows[0];
        int cat = header.FindIndex(h => h.Equals("Category", StringComparison.OrdinalIgnoreCase));
        int tags = header.FindIndex(h => h.Equals("Tags", StringComparison.OrdinalIgnoreCase));
        int sha = header.FindIndex(h => h.Equals("KnownVulnerableSamples_SHA256", StringComparison.OrdinalIgnoreCase));
        // Empreinte que la signature protège : elle reste la même quand un pirate retouche le fichier sans casser la signature.
        int signed = header.FindIndex(h => h.Equals("KnownVulnerableSamples_Authentihash_SHA256", StringComparison.OrdinalIgnoreCase));
        if (cat < 0 || sha < 0)
        {
            return ("", 0, 0);
        }

        var sb = new StringBuilder($"# LOLDrivers (loldrivers.io, Apache-2.0) — pilotes vulnérables et malveillants — mise à jour {DateTime.Now:yyyy-MM-dd HH:mm}\r\n");
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int vulnerable = 0, malicious = 0;
        foreach (var row in rows.Skip(1))
        {
            if (row.Count <= Math.Max(cat, sha))
            {
                continue;
            }

            bool bad = row[cat].Contains("malicious", StringComparison.OrdinalIgnoreCase);
            string tag = tags >= 0 && tags < row.Count ? row[tags].Split(',', ';')[0].Trim() : "";
            string name = new string(Path.GetFileNameWithoutExtension(tag).Where(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-').Take(40).ToArray());
            string family = (bad ? MaliciousDriverFamily : VulnerableDriverFamily) + (name.Length > 0 ? name : "Inconnu");
            string all = signed >= 0 && signed < row.Count ? row[sha] + "," + row[signed] : row[sha];
            foreach (string token in all.Split(new[] { ',', ';', ' ', '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string h = token.Trim().ToLowerInvariant();
                if (h.Length == 64 && h.All(char.IsAsciiHexDigit) && seen.Add(h))
                {
                    sb.Append(h).Append(';').Append(family).Append("\r\n");
                    if (bad)
                    {
                        malicious++;
                    }
                    else
                    {
                        vulnerable++;
                    }
                }
            }
        }

        return (sb.ToString(), vulnerable, malicious);
    }

    /// <summary>Lecture CSV (RFC 4180) : champs entre guillemets, virgules et retours à la ligne dans les champs.</summary>
    private static List<List<string>> ParseCsv(string text)
    {
        var rows = new List<List<string>>();
        var row = new List<string>();
        var field = new StringBuilder();
        bool quoted = false;
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (quoted)
            {
                if (c == '"' && i + 1 < text.Length && text[i + 1] == '"')
                {
                    field.Append('"');
                    i++;
                }
                else if (c == '"')
                {
                    quoted = false;
                }
                else
                {
                    field.Append(c);
                }
            }
            else if (c == '"')
            {
                quoted = true;
            }
            else if (c == ',')
            {
                row.Add(field.ToString());
                field.Clear();
            }
            else if (c == '\n')
            {
                row.Add(field.ToString());
                field.Clear();
                rows.Add(row);
                row = new List<string>();
            }
            else if (c != '\r')
            {
                field.Append(c);
            }
        }

        if (field.Length > 0 || row.Count > 0)
        {
            row.Add(field.ToString());
            rows.Add(row);
        }

        return rows;
    }

    /// <summary>
    /// Fichier d'abuse.ch. Depuis le 21 octobre 2026, la clé personnelle fait partie de l'adresse : l'adresse n'est donc jamais écrite dans
    /// un message ni dans le journal.
    /// </summary>
    private static async Task<Stream> OpenAbuseChAsync(HttpClient http, string host, string key, string file, CancellationToken ct)
    {
        if (!IsPlausibleKey(key))
        {
            throw new InvalidDataException("la clé abuse.ch ne contient que des lettres et des chiffres : vérifiez-la dans les paramètres");
        }

        HttpResponseMessage response;
        try
        {
            response = await http.GetAsync($"https://{host}/v2/files/exports/{key}/{file}", ct).ConfigureAwait(false);
        }
        catch (HttpRequestException)
        {
            throw new InvalidDataException($"{host} ne répond pas");
        }

        using (response)
        {
            if (!response.IsSuccessStatusCode)
            {
                throw new InvalidDataException((int)response.StatusCode is 401 or 403
                    ? "abuse.ch refuse la clé : vérifiez-la dans les paramètres"
                    : $"{host} répond {(int)response.StatusCode}");
            }

            if (response.Content.Headers.ContentLength > MostBytes)
            {
                throw new InvalidDataException("liste trop volumineuse");
            }

            return new MemoryStream(await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false), writable: false);
        }
    }

    internal static bool IsPlausibleKey(string key) => key.Length is >= 16 and <= 128 && key.All(char.IsAsciiLetterOrDigit);

    /// <summary>Empreintes SHA-256 d'une liste (la seule suite de 64 caractères hexadécimaux de chaque ligne).</summary>
    public static IEnumerable<string> ReadHashes(TextReader csv)
    {
        while (csv.ReadLine() is { } line)
        {
            if (line.Length > 0 && line[0] != '#' && ServerList.Split(line).Find(f => f.Length == 64 && f.All(char.IsAsciiHexDigit)) is { } hash)
            {
                yield return hash.ToLowerInvariant();
            }
        }
    }

    /// <summary>Ajoute les nouvelles empreintes à celles déjà reçues ; les plus anciennes partent si la liste devient trop longue.</summary>
    public static (string Text, int Count, int Added) MergeHashes(IEnumerable<string> previous, IEnumerable<string> recent)
    {
        var all = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string line in previous)
        {
            string hash = line.Split(';')[0].Trim().ToLowerInvariant();
            if (hash.Length == 64 && hash.All(char.IsAsciiHexDigit) && seen.Add(hash))
            {
                all.Add(hash);
            }
        }

        int before = all.Count;
        all.AddRange(recent.Where(seen.Add));
        int added = all.Count - before;
        var kept = all.Skip(Math.Max(0, all.Count - MostHashes)).ToList();
        var text = new StringBuilder("# MalwareBazaar (abuse.ch) — empreintes SHA-256 de logiciels malveillants\r\n");
        foreach (string hash in kept)
        {
            text.Append(hash).Append(";MalwareBazaar\r\n");
        }

        return (text.ToString(), kept.Count, added);
    }
}
