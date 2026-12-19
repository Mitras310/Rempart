namespace Rempart.Core.Util;

/// <summary>
/// Chemins lus dans un fichier analysé (cible d'un raccourci, commande d'un installateur) ou dans une inscription au démarrage :
/// ils peuvent désigner l'ordinateur d'un pirate. Demander seulement si un tel fichier existe suffit pour que Windows s'y
/// connecte, et lui donne l'adresse et l'identité de ce PC. Rempart juge le chemin, mais ne va jamais y voir.
/// </summary>
public static class LocalFile
{
    /// <summary>Chemin qui mène à un autre ordinateur : « \\serveur\… », « //serveur/… », « \\?\UNC\serveur\… ».</summary>
    public static bool IsRemote(string? path)
    {
        string p = (path ?? "").Trim('"', ' ').Replace('/', '\\');
        if (!p.StartsWith(@"\\", StringComparison.Ordinal) && !p.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            return false;
        }

        // « \\?\ », « \\.\ » et « \??\ » : adresse interne de Windows, qui mène à un disque d'ici… ou au réseau.
        bool internalPath = p.Length >= 4 && p[2] is '?' or '.' && p[3] == '\\';
        return !internalPath || p.AsSpan(4).StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase) ||
               p.Contains(@"\Mup\", StringComparison.OrdinalIgnoreCase) || p.Contains(@"\UNC\", StringComparison.OrdinalIgnoreCase) ||
               p.Contains("Redirector", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Serveur d'Internet que désigne ce chemin (adresse brute, ou site web déguisé en dossier : « \\serveur@SSL\DavWWWRoot\… »),
    /// ou null : fichier de ce PC, ou serveur d'un réseau privé (NAS de la maison, partage d'une entreprise).
    /// </summary>
    public static string? InternetServer(string? path)
    {
        if (!IsRemote(path))
        {
            return null;
        }

        string p = path!.Trim('"', ' ').Replace('/', '\\');
        int unc = p.IndexOf(@"\UNC\", StringComparison.OrdinalIgnoreCase);
        string host = (unc >= 0 && unc < 8 ? p[(unc + 5)..] : p[2..]).Split('\\', 2)[0], name = host.Split('@')[0];
        if (name.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        bool web = host.Contains('@') || p.Contains("DavWWWRoot", StringComparison.OrdinalIgnoreCase);
        bool numbers = System.Net.IPAddress.TryParse(name, out var address) && address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork;
        return numbers ? (IsPrivate(address!) ? null : name) : web ? name : null;
    }

    private static bool IsPrivate(System.Net.IPAddress address)
    {
        byte[] b = address.GetAddressBytes();
        return b[0] is 10 or 127 || (b[0] == 192 && b[1] == 168) || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 169 && b[1] == 254);
    }

    /// <summary>Le fichier existe sur ce PC. Un chemin vers un autre ordinateur répond toujours non, sans le contacter.</summary>
    public static bool Exists([System.Diagnostics.CodeAnalysis.NotNullWhen(true)] string? path) => !string.IsNullOrEmpty(path) && !IsRemote(path) && File.Exists(path);
}
