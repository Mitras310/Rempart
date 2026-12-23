using System.Globalization;
using System.Net;
using System.Text;

namespace Rempart.Core.Engine.Investigation;

/// <summary>Ce qu'une liste publique dit d'un serveur.</summary>
public enum ServerKind
{
    Unknown = 0,

    /// <summary>Distribue des virus. Parfois un site honnête piraté : l'indice pèse moins.</summary>
    Delivery = 1,

    /// <summary>Commande des virus : aucun logiciel honnête n'a de raison de l'appeler.</summary>
    Control = 2
}

/// <summary>
/// Serveurs de virus connus, d'après les listes d'abuse.ch (ThreatFox et URLhaus) téléchargées à la demande avec la clé gratuite de
/// l'utilisateur. Elles servent à reconnaître un serveur, jamais à entraîner un modèle. Une empreinte de huit octets par serveur est gardée
/// en mémoire : cent mille serveurs tiennent en moins d'un mégaoctet.
/// </summary>
public sealed class ServerList
{
    public static readonly ServerList Empty = new([], []);

    /// <summary>Une adresse change vite de locataire : au-delà, elle n'accuse plus personne.</summary>
    public static readonly TimeSpan AddressLife = TimeSpan.FromDays(60);

    /// <summary>Confiance minimale donnée par ThreatFox à un signalement.</summary>
    public const int MinimumConfidence = 75;

    private const int MostServers = 600_000;

    private readonly ulong[] _control, _delivery;

    private ServerList(ulong[] control, ulong[] delivery) => (_control, _delivery) = (control, delivery);

    public int Count => _control.Length + _delivery.Length;

    private static ulong Key(string server) => NetworkReasoning.Print("serveur|" + server);

    private ServerKind Look(string server)
    {
        ulong key = Key(server);
        return Array.BinarySearch(_control, key) >= 0 ? ServerKind.Control
            : Array.BinarySearch(_delivery, key) >= 0 ? ServerKind.Delivery : ServerKind.Unknown;
    }

    /// <summary>Site demandé : lui-même, ou un sous-domaine d'un site de la liste.</summary>
    public ServerKind Find(string site)
    {
        if (Count == 0)
        {
            return ServerKind.Unknown;
        }

        string rest = site.Trim().TrimEnd('.').ToLowerInvariant();
        while (rest.Contains('.'))
        {
            if (Look(rest) is not ServerKind.Unknown and var kind)
            {
                return kind;
            }

            rest = rest[(rest.IndexOf('.') + 1)..];
        }

        return ServerKind.Unknown;
    }

    /// <summary>Adresse contactée. Un serveur de commande n'est reconnu qu'à la porte signalée : la même adresse peut héberger autre chose.</summary>
    public ServerKind Find(IPAddress address, int port)
    {
        if (Count == 0 || !NetworkReasoning.IsPublic(address))
        {
            return ServerKind.Unknown;
        }

        string plain = NetworkReasoning.Plain(address).ToString();
        return Look($"{plain}|{port}") is not ServerKind.Unknown and var kind ? kind : Look(plain);
    }

    // ------------------------------------------------------------------ Fichier local

    public static ServerList Load(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return Empty;
            }

            var (control, delivery) = (new HashSet<ulong>(), new HashSet<ulong>());
            foreach (string line in File.ReadLines(path))
            {
                if (line.Length > 2 && line[1] == ';' && line[0] is 'c' or 'd' && control.Count + delivery.Count < MostServers)
                {
                    (line[0] == 'c' ? control : delivery).Add(Key(line[2..].Trim()));
                }
            }

            return control.Count + delivery.Count == 0 ? Empty : new ServerList(Sorted(control), Sorted(delivery));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Empty;
        }

        static ulong[] Sorted(HashSet<ulong> keys)
        {
            var sorted = keys.ToArray();
            Array.Sort(sorted);
            return sorted;
        }
    }

    // ------------------------------------------------------------------ Lecture des listes téléchargées

    /// <summary>
    /// ThreatFox : serveurs de commande et de distribution, avec un niveau de confiance. Rend les lignes du fichier local (« c;site »,
    /// « c;adresse|porte »…).
    /// </summary>
    public static IEnumerable<string> ReadThreatFox(TextReader csv, DateTime utc)
    {
        // Colonnes documentées ; reprises de l'en-tête du fichier s'il les donne.
        var at = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["first_seen_utc"] = 0, ["ioc_value"] = 2, ["ioc_type"] = 3, ["threat_type"] = 4, ["last_seen_utc"] = 8, ["confidence_level"] = 9
        };
        foreach (var row in Rows(csv, "ioc_value", at))
        {
            string value = Field(row, at, "ioc_value"), type = Field(row, at, "ioc_type").ToLowerInvariant();
            if (value.Length == 0 || int.TryParse(Field(row, at, "confidence_level"), out int confidence) && confidence < MinimumConfidence)
            {
                continue;
            }

            char kind = Field(row, at, "threat_type").Contains("botnet", StringComparison.OrdinalIgnoreCase) ? 'c' : 'd';
            if (type == "ip:port" && IPEndPoint.TryParse(value, out var end) && end.Port > 0)
            {
                if (IsServer(end.Address) && IsRecent(Field(row, at, "last_seen_utc"), Field(row, at, "first_seen_utc"), utc))
                {
                    yield return $"{kind};{NetworkReasoning.Plain(end.Address)}|{end.Port}";
                }
            }
            else if (type == "domain" && IsOwnSite(value))
            {
                yield return $"{kind};{value.TrimEnd('.').ToLowerInvariant()}";
            }
            else if (type == "url" && Uri.TryCreate(value, UriKind.Absolute, out var url) && IPAddress.TryParse(url.Host.Trim('[', ']'), out var host) && IsServer(host) &&
                     IsRecent(Field(row, at, "last_seen_utc"), Field(row, at, "first_seen_utc"), utc))
            {
                yield return $"{kind};{NetworkReasoning.Plain(host)}|{url.Port}";
            }
        }
    }

    /// <summary>
    /// URLhaus : adresses qui distribuent un virus en ce moment, ou signalées depuis moins de deux jours (c'est ce que conseille
    /// abuse.ch pour éviter les fausses alertes). Les sites de partage que tout le monde utilise sont écartés.
    /// </summary>
    public static IEnumerable<string> ReadUrlHaus(TextReader csv, DateTime utc)
    {
        var at = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase) { ["dateadded"] = 1, ["url"] = 2, ["url_status"] = 3 };
        foreach (var row in Rows(csv, "url_status", at))
        {
            if (!Uri.TryCreate(Field(row, at, "url"), UriKind.Absolute, out var url) ||
                !Field(row, at, "url_status").Equals("online", StringComparison.OrdinalIgnoreCase) &&
                (Date(Field(row, at, "dateadded")) is not { } added || utc - added > TimeSpan.FromDays(2)))
            {
                continue;
            }

            string host = url.Host.Trim('[', ']').ToLowerInvariant();
            if (IPAddress.TryParse(host, out var address))
            {
                if (IsServer(address))
                {
                    yield return $"d;{NetworkReasoning.Plain(address)}|{url.Port}";
                }
            }
            else if (IsOwnSite(host))
            {
                yield return "d;" + host;
            }
        }
    }

    /// <summary>
    /// Lignes de données. Les commentaires commencent par « # » ; l'en-tête aussi, chez abuse.ch : reconnu à une colonne qui n'existe que
    /// là, il corrige la place des autres.
    /// </summary>
    private static IEnumerable<List<string>> Rows(TextReader csv, string landmark, Dictionary<string, int> at)
    {
        while (csv.ReadLine() is { } line)
        {
            if (line.Length is 0 or > 20_000)
            {
                continue;
            }

            if (line[0] == '#' || at.Count > 0 && line.Contains(landmark, StringComparison.OrdinalIgnoreCase) && !line.Contains("://", StringComparison.Ordinal))
            {
                var names = Split(line.TrimStart('#', ' '));
                if (names.Contains(landmark, StringComparer.OrdinalIgnoreCase))
                {
                    foreach (string column in at.Keys.ToList())
                    {
                        at[column] = names.FindIndex(n => n.Equals(column, StringComparison.OrdinalIgnoreCase));
                    }
                }

                continue;
            }

            yield return Split(line);
        }
    }

    /// <summary>Une ligne CSV : champs entre guillemets ou non, avec ou sans espace après la virgule.</summary>
    internal static List<string> Split(string line)
    {
        var fields = new List<string>(16);
        var field = new StringBuilder();
        bool quoted = false;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '"')
            {
                if (quoted && i + 1 < line.Length && line[i + 1] == '"')
                {
                    field.Append(line[i++]);
                }
                else
                {
                    quoted = !quoted;
                }
            }
            else if (c == ',' && !quoted)
            {
                fields.Add(field.ToString().Trim());
                field.Clear();
            }
            else
            {
                field.Append(c);
            }
        }

        fields.Add(field.ToString().Trim());
        return fields;
    }

    private static string Field(List<string> row, Dictionary<string, int> at, string column) => at[column] is >= 0 and var i && i < row.Count ? row[i] : "";

    private static DateTime? Date(string text) =>
        DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date) ? date : null;

    /// <summary>Date de dernière activité, sinon de découverte. Sans date lisible, l'adresse n'est pas retenue.</summary>
    private static bool IsRecent(string last, string first, DateTime utc) => (Date(last) ?? Date(first)) is { } seen && utc - seen <= AddressLife;

    private static bool IsServer(IPAddress address) => NetworkReasoning.IsPublic(address) && !NetworkReasoning.IsResolver(address);

    private static string U(string masked) => masked.Replace("{~}", "", StringComparison.Ordinal);

    /// <summary>
    /// Sites partagés par des millions de gens : un virus y dépose parfois un fichier, le site entier n'est pas le sien. Les adresses des
    /// clients de ces services (« nom.exemple.net ») restent retenues quand la liste les nomme en entier.
    /// </summary>
    private static readonly HashSet<string> Shared = new(new[]
    {
        "github.com", "raw.git{~}hubusercontent.com", "objects.git{~}hubusercontent.com", "codeload.github.com", "gist.github.com", "gitlab.com", "bitbucket.org",
        "google.com", "drive.google.com", "docs.google.com", "drive.usercontent.google.com", "storage.googleapis.com", "sites.google.com", "googleapis.com",
        "microsoft.com", "live.com", "onedrive.live.com", "sharepoint.com", "office.com", "windows.net", "azurewebsites.net", "azureedge.net", "windows.com",
        "dropbox.com", "dropboxusercontent.com", "dl.dropboxusercontent.com", "mediafire.com", "mega.nz", "wetransfer.com", "box.com", "archive.org",
        "disc{~}ord.com", "cdn.disc{~}ordapp.com", "media.disc{~}ordapp.net", "tele{~}gram.org", "t.me", "steamcommunity.com", "steampowered.com",
        "amazonaws.com", "s3.amazonaws.com", "cloudfront.net", "cloudflare.com", "workers.dev", "pages.dev", "r2.dev", "vercel.app", "netlify.app",
        "herokuapp.com", "firebaseapp.com", "web.app", "blogspot.com", "wordpress.com", "weebly.com", "wixsite.com", "github.io", "gitlab.io",
        "sourceforge.net", "npmjs.org", "registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "nuget.org", "facebook.com", "instagram.com", "x.com",
        "twitter.com", "youtube.com", "reddit.com", "wikipedia.org", "apple.com", "icloud.com", "mozilla.org", "yandex.ru", "disk.yandex.ru", "vk.com",
        "bit.ly", "tinyurl.com", "t.co", "adobe.com", "nvidia.com", "bing.com", "yahoo.com", "linkedin.com", "notion.so", "canva.com", "zoom.us", "slack.com"
    }.Select(U), StringComparer.OrdinalIgnoreCase);

    private static bool IsOwnSite(string host)
    {
        host = host.Trim().TrimEnd('.');
        return host.Length is > 3 and <= 253 && host.Contains('.') && Uri.CheckHostName(host) == UriHostNameType.Dns && !Shared.Contains(host) &&
               !(host.StartsWith("www.", StringComparison.OrdinalIgnoreCase) && Shared.Contains(host[4..])) && !NetworkReasoning.IsServiceItself(host);
    }
}
