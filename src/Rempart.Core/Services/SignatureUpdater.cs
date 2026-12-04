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

    public const string YaraBundleName = "signature-base.rybin";
    public const string IpListName = "ip-blocklist.txt";
    public const string HashListName = "malwarebazaar-sha256.txt";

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
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Say("Règles YARA : échec — " + ex.Message);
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
                result.Hashes = count;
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

    private static string ReadFirstZipEntry(byte[] zip)
    {
        using var archive = new ZipArchive(new MemoryStream(zip), ZipArchiveMode.Read);
        var entry = archive.Entries.FirstOrDefault(e => e.Length > 0) ?? throw new InvalidDataException("archive vide");
        using var reader = new StreamReader(entry.Open());
        return reader.ReadToEnd();
    }
}
