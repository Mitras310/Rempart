using System.IO.Compression;
using System.Net;
using System.Text;
using Rempart.Core.Engine.Yara;

namespace Rempart.Core.Services;

public sealed class SignatureUpdateResult
{
    public int YaraFiles { get; set; }
    public int YaraRules { get; set; }
    public int YaraSkipped { get; set; }
    public int IpAddresses { get; set; }
    public int Hashes { get; set; }
    public List<string> Messages { get; set; } = new();

    public override string ToString() =>
        $"{YaraRules} règles YARA actives ({YaraSkipped} ignorées, {YaraFiles} fichiers), {IpAddresses} adresses IP malveillantes, {Hashes} empreintes";
}

/// <summary>
/// Mise à jour des signatures, UNIQUEMENT sur demande explicite de l'utilisateur. Aucune donnée n'est envoyée :
/// téléchargement de sources publiques puis traitement local.
///   • règles YARA « signature-base » (Florian Roth / Nextron Systems, licence DRL 1.1) — stockées chiffrées ;
///   • liste noire IP Feodo Tracker (abuse.ch) — serveurs de commande de chevaux de Troie bancaires ;
///   • empreintes MalwareBazaar (abuse.ch) — nécessite une clé d'authentification gratuite.
/// </summary>
public static class SignatureUpdater
{
    public const string SignatureBaseUrl = "https://codeload.github.com/Neo23x0/signature-base/zip/refs/heads/master";
    public const string FeodoUrl = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt";
    public const string MalwareBazaarUrl = "https://bazaar.abuse.ch/export/txt/sha256/full/";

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

    public static async Task<SignatureUpdateResult> UpdateAsync(string outDir, string? abuseChKey, Action<string>? log, CancellationToken ct)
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

        // ---------------------------------------------------------- Empreintes MalwareBazaar (clé requise)
        if (!string.IsNullOrWhiteSpace(abuseChKey))
        {
            try
            {
                Say("Téléchargement des empreintes MalwareBazaar…");
                using var request = new HttpRequestMessage(HttpMethod.Get, MalwareBazaarUrl);
                request.Headers.Add("Auth-Key", abuseChKey.Trim());
                using var response = await http.SendAsync(request, ct).ConfigureAwait(false);
                if (!response.IsSuccessStatusCode)
                {
                    throw new HttpRequestException($"réponse {(int)response.StatusCode} (clé invalide ou service modifié)");
                }

                byte[] payload = await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
                string text = payload.Length > 4 && payload[0] == 'P' && payload[1] == 'K'
                    ? ReadFirstZipEntry(payload)
                    : Encoding.UTF8.GetString(payload);
                var sb = new StringBuilder("# MalwareBazaar (abuse.ch) — empreintes SHA-256 de logiciels malveillants\r\n");
                int count = 0;
                foreach (string line in text.Split('\n'))
                {
                    string t = line.Trim();
                    if (t.Length == 64 && t.All(char.IsAsciiHexDigit))
                    {
                        sb.Append(t).Append(";MalwareBazaar\r\n");
                        count++;
                    }
                }

                File.WriteAllText(Path.Combine(outDir, HashListName), sb.ToString());
                result.Hashes += count;
                Say($"Empreintes MalwareBazaar : {count}.");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Say("Empreintes MalwareBazaar : échec — " + ex.Message);
            }
        }
        else
        {
            Say("Empreintes MalwareBazaar : ignorées (aucune clé abuse.ch fournie).");
        }

        return result;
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
            foreach (string token in row[sha].Split(new[] { ',', ';', ' ', '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries))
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

    private static string ReadFirstZipEntry(byte[] zip)
    {
        using var archive = new ZipArchive(new MemoryStream(zip), ZipArchiveMode.Read);
        var entry = archive.Entries.FirstOrDefault(e => e.Length > 0) ?? throw new InvalidDataException("archive vide");
        using var reader = new StreamReader(entry.Open());
        return reader.ReadToEnd();
    }
}
