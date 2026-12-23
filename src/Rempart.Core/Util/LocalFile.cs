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

    /// <summary>
    /// Adresse exacte d'un fichier dont Windows « corrige » le nom : « virus.exe. » ou « virus.exe  » (point ou espace final) se lancent,
    /// mais une ouverture ordinaire cherche « virus.exe » et ne trouve rien. L'adresse « \\?\ » est prise au mot.
    /// </summary>
    public static string Exact(string path)
    {
        if (path.Length < 4 || path[1] != ':' || path[2] != '\\')
        {
            return path;
        }

        try
        {
            // Seulement quand la correction change le nom sans que le chemin contienne de « . » ou de « .. » à résoudre.
            return path[^1] is '.' or ' ' || path.Contains(@".\", StringComparison.Ordinal) || path.Contains(@" \", StringComparison.Ordinal) || IsDeviceName(path)
                ? path.Contains(@"\..\", StringComparison.Ordinal) || path.Contains(@"\.\", StringComparison.Ordinal) || path.EndsWith(@"\..", StringComparison.Ordinal) || path.EndsWith(@"\.", StringComparison.Ordinal) ||
                  Path.GetFullPath(path).Equals(path, StringComparison.Ordinal) ? path : @"\\?\" + path
                : path;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException)
        {
            return path;
        }
    }

    /// <summary>Nom réservé par Windows (« aux.exe », « con.dll ») : lui aussi change de sens dans une ouverture ordinaire.</summary>
    private static bool IsDeviceName(string path)
    {
        string name = Path.GetFileName(path);
        int dot = name.IndexOf('.');
        string stem = (dot >= 0 ? name[..dot] : name).TrimEnd(' ').ToUpperInvariant();
        return stem is "CON" or "PRN" or "AUX" or "NUL" || stem.Length == 4 && char.IsAsciiDigit(stem[3]) && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal));
    }

    /// <summary>Le fichier existe sur ce PC. Un chemin vers un autre ordinateur répond toujours non, sans le contacter.</summary>
    public static bool Exists([System.Diagnostics.CodeAnalysis.NotNullWhen(true)] string? path) => !string.IsNullOrEmpty(path) && !IsRemote(path) && File.Exists(path);
}
