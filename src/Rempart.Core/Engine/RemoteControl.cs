using System.Net;
using System.Text.RegularExpressions;

namespace Rempart.Core.Engine;

/// <summary>Liaison permanente d'un logiciel de prise de contrôle à distance, et ce qu'il faut en dire.</summary>
public sealed record RemoteRelay(string Host, string Text);

/// <summary>
/// Logiciels de prise de contrôle à distance détournés. ScreenConnect (ConnectWise) est un outil honnête et signé, mais
/// aussi l'un des plus utilisés par les escrocs : ils envoient un installateur tout prêt, réglé pour un accès permanent sans
/// demander (« e=Access ») et relié à leur propre serveur. Une entreprise passe par un nom de site ; une simple adresse IP,
/// dans un installateur reçu d'Internet, demande une décision de l'utilisateur.
/// </summary>
public static class RemoteControl
{
    private static readonly Regex Parameters = new(@"[?&](?:amp;)?e=Access\b[^\s""'<>]{0,200}?[?&](?:amp;)?h=(?<h>[A-Za-z0-9.\-]{4,253})|[?&](?:amp;)?h=(?<h>[A-Za-z0-9.\-]{4,253})[^\s""'<>]{0,200}?[?&](?:amp;)?e=Access\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(500));

    /// <summary>Accès permanent relié à une adresse IP publique (ligne de commande du service ou fichier de réglages), ou null.</summary>
    public static RemoteRelay? Unattended(string text)
    {
        if (!text.Contains("h=", StringComparison.OrdinalIgnoreCase) || !text.Contains("e=Access", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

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
            }
        }
        catch (RegexMatchTimeoutException)
        {
            // texte trop tortueux
        }

        return null;
    }

    private static bool IsLocal(IPAddress address)
    {
        byte[] b = address.GetAddressBytes();
        return b.Length != 4 || b[0] is 0 or 10 or 127 || (b[0] == 192 && b[1] == 168) || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 169 && b[1] == 254);
    }
}
