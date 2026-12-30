using System.Globalization;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;

namespace Rempart.LabSim;

/// <summary>
/// Le « Datalake » de MalwareBazaar (VM seulement) : la voie que le site recommande pour les gros téléchargements, sans clé
/// (https://bazaar.abuse.ch/faq/). Les échantillons y sont rangés dans un gros ZIP par heure et par jour : seule la table des matières
/// est lue, puis uniquement les morceaux voulus. Un fichier reste chiffré (mot de passe « infected »), il est remis tel quel dans un
/// petit ZIP : rien n'est déchiffré ici.
///
/// Deux usages : la collecte pour l'entraînement (RealSamplesCollect.cs), et le secours du téléchargeur de lots quand l'API répond
/// « error » pendant des heures (vu le 23/12).
/// </summary>
internal sealed class SampleArchives : IDisposable
{
    internal const string DefaultRoot = "https://datalake.abuse.ch/malware-bazaar/";
    private const int TailBytes = 66_000;

    private sealed record Item(byte[] Record, long Offset, long Compressed);

    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(180) };
    private readonly string _root;
    private readonly Dictionary<string, Dictionary<string, Item>> _tables = new(StringComparer.Ordinal);

    internal string Root => _root;

    public SampleArchives(string? root)
    {
        _root = (root ?? DefaultRoot).TrimEnd('/') + "/";
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("Rempart-Lab/1.0");
    }

    public void Dispose() => _http.Dispose();

    /// <summary>L'échantillon, encore chiffré, seul dans un ZIP ; null s'il n'est dans aucun lot public.</summary>
    public byte[]? Fetch(string sha256, string firstSeen, long maxBytes)
    {
        if (!DateTime.TryParse(firstSeen, CultureInfo.InvariantCulture, DateTimeStyles.None, out var seen))
        {
            return null;
        }

        var places = new[] { 0, 1, -1 }.Select(h => "hourly/" + seen.AddHours(h).ToString("yyyy-MM-dd-HH", CultureInfo.InvariantCulture))
            .Append("daily/" + seen.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
        foreach (string place in places)
        {
            string url = $"{_root}{place}.zip";
            if (Table(url).TryGetValue(sha256, out var item) && item.Compressed <= maxBytes)
            {
                return Repack(url, item);
            }
        }

        return null;
    }

    private Dictionary<string, Item> Table(string url)
    {
        if (_tables.TryGetValue(url, out var known))
        {
            return known;
        }

        var table = new Dictionary<string, Item>(StringComparer.OrdinalIgnoreCase);
        try
        {
            byte[] tail = Range(url, null, TailBytes);
            int end = tail.AsSpan().LastIndexOf("PK\x05\x06"u8);
            if (end >= 0 && end + 22 <= tail.Length)
            {
                long size = BitConverter.ToUInt32(tail, end + 12), offset = BitConverter.ToUInt32(tail, end + 16);
                if (size is > 0 and < 64 << 20 && offset != uint.MaxValue)
                {
                    Read(Range(url, offset, size), table);
                }
            }
        }
        catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound)
        {
            // Lot absent (heure pas encore publiée, trop ancienne) : le lot suivant sera essayé.
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            return table; // panne passagère : ce lot sera redemandé la prochaine fois
        }

        return _tables[url] = table;
    }

    private static void Read(byte[] cd, Dictionary<string, Item> table)
    {
        for (int p = 0; p + 46 <= cd.Length && BitConverter.ToUInt32(cd, p) == 0x02014b50;)
        {
            int name = BitConverter.ToUInt16(cd, p + 28), length = 46 + name + BitConverter.ToUInt16(cd, p + 30) + BitConverter.ToUInt16(cd, p + 32);
            if (p + length > cd.Length)
            {
                return;
            }

            uint compressed = BitConverter.ToUInt32(cd, p + 20), offset = BitConverter.ToUInt32(cd, p + 42);
            string file = Encoding.UTF8.GetString(cd, p + 46, name);
            if (file.Length >= 64 && compressed != uint.MaxValue && offset != uint.MaxValue)
            {
                table[file[..64]] = new Item(cd.AsSpan(p, length).ToArray(), offset, compressed);
            }

            p += length;
        }
    }

    private byte[]? Repack(string url, Item item) => Repack(url, item.Record, item.Offset, item.Compressed);

    /// <summary>Un morceau du gros ZIP, encore chiffré, seul dans un petit ZIP. « tableRecord » : sa fiche dans la table des matières.</summary>
    internal byte[]? Repack(string url, byte[] tableRecord, long offset, long compressed)
    {
        // L'en-tête local peut porter un complément plus long que celui de la table : une petite marge évite une demande de plus.
        const int margin = 2048;
        byte[] raw = Range(url, offset, 30 + margin + compressed);
        if (raw.Length < 30 || BitConverter.ToUInt32(raw, 0) != 0x04034b50)
        {
            return null;
        }

        long local = 30 + BitConverter.ToUInt16(raw, 26) + BitConverter.ToUInt16(raw, 28) + compressed;
        if (local > raw.Length)
        {
            return null;
        }

        byte[] record = (byte[])tableRecord.Clone();
        BitConverter.GetBytes(0u).CopyTo(record, 42);
        using var zip = new MemoryStream();
        zip.Write(raw, 0, (int)local);
        zip.Write(record);
        zip.Write("PK\x05\x06\0\0\0\0\x01\0\x01\0"u8);
        zip.Write(BitConverter.GetBytes((uint)record.Length));
        zip.Write(BitConverter.GetBytes((uint)local));
        zip.Write(new byte[2]);
        return zip.ToArray();
    }

    /// <summary>Morceau d'un fichier : « length » octets à partir de « start », ou les derniers si « start » est null.</summary>
    internal byte[] Range(string url, long? start, long length)
    {
        // Une connexion qui se fige au milieu d'un morceau ne se signale pas toute seule : chaque morceau a son temps limité.
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(120 + length / 50_000));
        try
        {
            return Range(url, start, length, limit.Token);
        }
        catch (OperationCanceledException)
        {
            throw new IOException("le site ne répond plus");
        }
    }

    private byte[] Range(string url, long? start, long length, CancellationToken limit)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Range = start is { } s ? new RangeHeaderValue(s, s + length - 1) : new RangeHeaderValue(null, length);
        using var response = _http.Send(request, HttpCompletionOption.ResponseHeadersRead, limit);
        response.EnsureSuccessStatusCode();
        if (response.StatusCode != System.Net.HttpStatusCode.PartialContent && response.Content.Headers.ContentLength is not <= 64L << 20)
        {
            throw new IOException("le site n'envoie pas de morceaux"); // jamais 2 Go d'un coup
        }

        byte[] body = response.Content.ReadAsByteArrayAsync(limit).GetAwaiter().GetResult();
        if (response.StatusCode == System.Net.HttpStatusCode.PartialContent)
        {
            return body;
        }

        long from = Math.Clamp(start ?? body.Length - length, 0, body.Length);
        return body.AsSpan((int)from, (int)Math.Min(length, body.Length - from)).ToArray();
    }
}
