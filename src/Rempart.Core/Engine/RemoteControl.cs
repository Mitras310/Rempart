using System.Net;
using System.Text.RegularExpressions;

namespace Rempart.Core.Engine;

/// <summary>
/// Liaison permanente d'un logiciel de prise de contrôle à distance, et ce qu'il faut en dire. <paramref name="Named"/> : reliée à
/// un nom de site (cas ordinaire d'une entreprise, mais aussi d'un escroc), et non à une simple adresse IP.
/// </summary>
public sealed record RemoteRelay(string Host, string Text, bool Named = false);

/// <summary>
/// Logiciels de prise de contrôle à distance détournés. ScreenConnect (ConnectWise) est un outil honnête et signé, mais
/// aussi l'un des plus utilisés par les escrocs : ils envoient un installateur tout prêt, réglé pour un accès permanent sans
/// demander (« e=Access ») et relié à leur propre serveur. Une simple adresse IP demande toujours une décision de l'utilisateur ;
/// un nom de site seulement si le fichier vient d'arriver d'Internet (labo du 18/12 : deux installateurs signés, reliés à un
/// compte d'essai de l'éditeur lui-même, que rien d'autre ne distingue de ceux d'un vrai service de dépannage).
/// </summary>
public static class RemoteControl
{
    private static readonly Regex Parameters = new(@"[?&](?:amp;)?e=Access\b[^\s""'<>]{0,200}?[?&](?:amp;)?h=(?<h>[A-Za-z0-9.\-]{4,253})|[?&](?:amp;)?h=(?<h>[A-Za-z0-9.\-]{4,253})[^\s""'<>]{0,200}?[?&](?:amp;)?e=Access\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(500));

    /// <summary>
    /// Accès permanent relié à une adresse publique (ligne de commande du service ou fichier de réglages), ou null. Une adresse IP
    /// l'emporte sur un nom de site ; un nom du réseau local (« assistance », « srv.local ») ne compte pas.
    /// </summary>
    public static RemoteRelay? Unattended(string text)
    {
        if (!text.Contains("h=", StringComparison.OrdinalIgnoreCase) || !text.Contains("e=Access", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        RemoteRelay? named = null;
        try
        {
            foreach (Match m in Parameters.Matches(text.Length > 400_000 ? text[..400_000] : text))
            {
                string host = m.Groups["h"].Value;
                if (IPAddress.TryParse(host, out var address) && host.Count(c => c == '.') == 3 && !IsLocal(address))
                {
                    return new RemoteRelay(host,
                        $"logiciel de prise de contrôle à distance, réglé pour un accès permanent sans votre accord et relié à une simple adresse IP ({host})");
                }

                if (named is null && address is null && IsPublicName(host))
                {
                    named = new RemoteRelay(host,
                        $"logiciel de prise de contrôle à distance, réglé pour un accès permanent sans votre accord (relié à {host}) : celui qui " +
                        "l'envoie pourra voir et utiliser ce PC à tout moment ; à n'accepter que si vous l'avez demandé vous-même", true);
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
            // texte trop tortueux
        }

        return named;
    }

    private static bool IsPublicName(string host)
    {
        int dot = host.LastIndexOf('.');
        string last = dot > 0 ? host[(dot + 1)..] : "";
        return last.Length >= 2 && last.All(char.IsAsciiLetter) &&
               last.ToLowerInvariant() is not ("local" or "localdomain" or "lan" or "home" or "internal" or "corp" or "intranet");
    }

    private static bool IsLocal(IPAddress address)
    {
        byte[] b = address.GetAddressBytes();
        return b.Length != 4 || b[0] is 0 or 10 or 127 || (b[0] == 192 && b[1] == 168) || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 169 && b[1] == 254);
    }
}
