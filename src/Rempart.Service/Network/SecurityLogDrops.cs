using System.Diagnostics.Eventing.Reader;
using System.Text.RegularExpressions;
using Rempart.Core.Util;

namespace Rempart.Service.Network;

/// <summary>Connexion refusée telle que l'audit de Windows l'écrit dans le journal de sécurité (événements 5157 et 5152).</summary>
internal sealed record LoggedDrop(DateTime Utc, ulong FilterId, string App, bool Outgoing, string Remote, int RemotePort, int Protocol);

/// <summary>
/// Deuxième source du journal des refus : quand l'audit « Plateforme de filtrage » est actif, Windows note chaque refus dans le
/// journal de sécurité, avec l'identifiant du filtre responsable. Sert de secours si les événements du moteur n'arrivent pas.
/// </summary>
internal static partial class SecurityLogDrops
{
    private const string Outbound = "%%14593";

    [GeneratedRegex(@"<Data Name='(?<k>\w+)'>(?<v>[^<]*)</Data>")]
    private static partial Regex DataField();

    public static List<LoggedDrop> Read(DateTime sinceUtc, int max = 2000)
    {
        var found = new List<LoggedDrop>();
        try
        {
            long ms = Math.Max(1000, (long)(DateTime.UtcNow - sinceUtc).TotalMilliseconds + 1000);
            var query = new EventLogQuery("Security", PathType.LogName,
                $"*[System[(EventID=5157 or EventID=5152) and TimeCreated[timediff(@SystemTime) <= {ms}]]]") { ReverseDirection = true };
            using var reader = new EventLogReader(query);
            for (int i = 0; i < max; i++)
            {
                using var record = reader.ReadEvent();
                if (record is null)
                {
                    break;
                }

                var fields = DataField().Matches(record.ToXml()).ToDictionary(m => m.Groups["k"].Value, m => m.Groups["v"].Value);
                if (!fields.TryGetValue("FilterRTID", out string? rtid) || !ulong.TryParse(rtid, out ulong filterId))
                {
                    continue;
                }

                bool outgoing = fields.GetValueOrDefault("Direction") == Outbound;
                string remote = outgoing ? fields.GetValueOrDefault("DestAddress", "") : fields.GetValueOrDefault("SourceAddress", "");
                int.TryParse(outgoing ? fields.GetValueOrDefault("DestPort") : fields.GetValueOrDefault("SourcePort"), out int port);
                int.TryParse(fields.GetValueOrDefault("Protocol"), out int protocol);
                found.Add(new LoggedDrop((record.TimeCreated ?? DateTime.Now).ToUniversalTime(), filterId,
                    NtPathConverter.ToDosPath(fields.GetValueOrDefault("Application", "")), outgoing, remote, port, protocol));
            }
        }
        catch (Exception)
        {
            // journal illisible (droits, audit éteint) : simplement aucune entrée
        }

        return found;
    }
}
