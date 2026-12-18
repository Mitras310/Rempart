using System.Text.RegularExpressions;

namespace Rempart.Core.Engine.Scripts;

/// <summary>Procédé précis reconnu dans le texte d'un script : sa gravité et son explication.</summary>
public sealed record ScriptTell(int Score, string Name, string Text, Models.ThreatCategory Category);

/// <summary>
/// Procédés précis, vus au labo, que les règles générales laissaient passer parce que rien n'y est camouflé au sens habituel :
/// contenu encodé coupé en dizaines de morceaux mélangés, jeton d'un serveur en nuage recopié dans un dossier web, redirection
/// glissée devant une bibliothèque connue, serveur web détourné pour exécuter ce qu'on lui envoie. Et l'inverse : la ligne
/// d'installation officielle d'un outil connu, qui télécharge et exécute, mais à l'adresse de son éditeur.
/// </summary>
public static class ScriptTells
{
    private static readonly TimeSpan Budget = TimeSpan.FromSeconds(1);

    private const RegexOptions Opt = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

    private static string U(string masked) => masked.Replace("{~}", "", StringComparison.Ordinal);

    private static string Head(string text, int max) => text.Length > max ? text[..max] : text;

    private static T Guarded<T>(Func<T> look, T otherwise)
    {
        try
        {
            return look();
        }
        catch (RegexMatchTimeoutException)
        {
            return otherwise; // texte trop tortueux : les autres analyses s'en chargent
        }
    }

    // ------------------------------------------------------------------ Contenu encodé en morceaux

    private static readonly Regex EncodedPiece = new(@"['""](?<b>[A-Za-z0-9+/]{32,}={0,2})['""]\s*(?=[,)\r\n]|$)", RegexOptions.CultureInvariant, Budget);

    /// <summary>Nombre de morceaux et longueur totale au-delà desquels une liste de textes encodés est un programme transporté.</summary>
    private const int ManyPieces = 20;
    private const int PiecesTotal = 2000;

    /// <summary>
    /// Liste d'au moins vingt textes Base64 (majuscules et minuscules mêlées : une liste d'empreintes n'en est pas une) : le
    /// nombre de morceaux, ou 0. Découpé ainsi, aucun morceau n'est assez long pour ressembler à un contenu transporté.
    /// </summary>
    public static int EncodedPieces(string text) => Guarded(() =>
    {
        int count = 0;
        long total = 0;
        foreach (Match m in EncodedPiece.Matches(Head(text, 4_000_000)))
        {
            string piece = m.Groups["b"].Value;
            if (piece.Any(char.IsAsciiLetterUpper) && piece.Any(char.IsAsciiLetterLower) && piece.Any(char.IsAsciiDigit))
            {
                count++;
                total += piece.Length;
            }
        }

        return count >= ManyPieces && total >= PiecesTotal ? count : 0;
    }, 0);

    private static readonly Regex RawAddress = new(@"https?://\d{1,3}(?:\.\d{1,3}){3}(?:[:/]|\b)", Opt, Budget);

    public static bool HasRawAddress(string text) => Guarded(() => RawAddress.IsMatch(Head(text, 2_000_000)), false);

    // ------------------------------------------------------------------ Jetons d'un serveur en nuage

    /// <summary>Adresse interne qui donne à un serveur en nuage (Azure, AWS, Google) son propre jeton d'accès.</summary>
    private static readonly Regex CloudToken = new(
        U(@"169\.254\.169\.254/{~}(?:metadata/identity|latest/(?:meta-data/iam|api/token|dynamic/instance-identity)|computeMetadata/v1/instance/service-accounts)|metadata\.google\.internal/computeMetadata/v1/instance/service-accounts"),
        Opt, Budget);

    private static readonly Regex CloudDescription = new(@"169\.254\.169\.254/(?:metadata/instance|latest/meta-data|computeMetadata)", Opt, Budget);

    private static readonly Regex WebFolder = new(@"\\inetpub\\wwwroot\b|\\(?:xampp|wamp(?:64)?)\\(?:htdocs|www)\b|/var/www/", Opt, Budget);

    private static readonly Regex SendsAway = new(
        U(@"\.Upload{~}(?:File|Data|String|Values)|-Method\s+[""']?(?:Post|Put)\b|\bcurl(?:\.exe)?\b[^\r\n]{0,200}\s-(?:d|F|T|-data|-upload-file)\b|Net\.Sockets\.{~}TcpClient"), Opt, Budget);

    /// <summary>
    /// Script qui demande au serveur en nuage où il tourne son jeton d'accès (ou sa description), puis le dépose dans un dossier
    /// que le serveur web montre à tout Internet, ou l'envoie ailleurs. Lire le jeton pour s'en servir sur place est normal.
    /// </summary>
    public static ScriptTell? CloudSecrets(string text) => Guarded(() =>
    {
        if (!text.Contains("169.254.169.254", StringComparison.Ordinal) && !text.Contains("metadata.google.internal", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string t = Head(text, 1_000_000);
        bool token = CloudToken.IsMatch(t);
        if (!token && !CloudDescription.IsMatch(t))
        {
            return null;
        }

        if (WebFolder.IsMatch(t))
        {
            return new ScriptTell(token ? 85 : 70, "Rempart:Script/CloudCredentials",
                token ? "recopie le jeton d'accès du serveur dans un dossier visible depuis Internet" : "recopie la description du serveur dans un dossier visible depuis Internet",
                Models.ThreatCategory.Infostealer);
        }

        return token && SendsAway.IsMatch(t)
            ? new ScriptTell(60, "Rempart:Script/CloudCredentials", "lit le jeton d'accès du serveur et envoie des données ailleurs", Models.ThreatCategory.Infostealer)
            : null;
    }, null);

    // ------------------------------------------------------------------ Bibliothèque web piégée

    private static readonly Regex Redirect = new(
        @"\blocation\s*(?:\.\s*(?:replace|assign)\s*\(|(?:\.\s*href)?\s*=(?!=))\s*[""'`](?<u>https?://[^""'`\s]{4,300})[""'`]", Opt, Budget);

    private static readonly Regex LibraryBanner = new(
        @"/\*!?[\s*]{0,8}(?:jquery|bootstrap|lodash|underscore|moment|popper|modernizr|swiper|slick|owl carousel|font awesome|vue|react|angular|axios|d3|chart)\b", Opt, Budget);

    private static readonly Regex PhoneTest = new(@"pointer\s*:\s*coarse|Android\s*\|\s*(?:webOS\s*\|\s*)?iPhone|iPhone\s*\|\s*iPad", Opt, Budget);

    /// <summary>
    /// Redirection vers un autre site écrite AVANT le titre d'une bibliothèque connue (« /*! jQuery v3.7.1 … ») : personne ne
    /// distribue jQuery ainsi. C'est la marque d'un site piraté, souvent réglée pour ne se montrer que sur les téléphones.
    /// </summary>
    public static ScriptTell? PlantedRedirect(string text) => Guarded(() =>
    {
        if (text.Length < 4_000)
        {
            return null;
        }

        string head = Head(text, 12_000);
        var jump = Redirect.Match(head);
        if (!jump.Success)
        {
            return null;
        }

        var banner = LibraryBanner.Match(head);
        if (!banner.Success || banner.Index < jump.Index)
        {
            return null;
        }

        bool phones = PhoneTest.IsMatch(head[..banner.Index]);
        return new ScriptTell(phones ? 80 : 70, "Rempart:Script/PlantedRedirect",
            "bibliothèque web connue, modifiée pour envoyer ses visiteurs vers un autre site" + (phones ? " (seulement sur téléphone)" : ""),
            Models.ThreatCategory.Trojan);
    }, null);

    // ------------------------------------------------------------------ Serveur web détourné

    private static readonly Regex ServerHook = new(@"\bServer\s*(?:\.\s*prototype|\[\s*[""']prototype[""']\s*\])\s*(?:\.\s*emit|\[\s*[""']emit[""']\s*\])\s*=(?!=)", Opt, Budget);

    private static readonly Regex RunsText = new(U(@"\bFunc{~}tion\s*\(|\bev{~}al\s*\(|\brunIn(?:This|New)?Context\s*\(|\._comp{~}ile\s*\("), RegexOptions.CultureInvariant, Budget);

    /// <summary>
    /// Script Node qui remplace le cœur du serveur web (« Server.prototype.emit ») et exécute ce qu'il y reçoit par une demande
    /// POST : porte dérobée en mémoire. Les outils de mesure qui observent un serveur n'exécutent jamais le contenu des demandes.
    /// </summary>
    public static ScriptTell? HijackedServer(string text) => Guarded(() =>
    {
        if (!text.Contains("emit", StringComparison.Ordinal) || !text.Contains("POST", StringComparison.Ordinal))
        {
            return null;
        }

        foreach (Match m in ServerHook.Matches(Head(text, 4_000_000)))
        {
            string near = text.Substring(m.Index, Math.Min(text.Length - m.Index, 5_000));
            if (near.Contains("POST", StringComparison.Ordinal) && RunsText.IsMatch(near))
            {
                return new ScriptTell(85, "Rempart:Script/ServerBackdoor", "détourne le serveur web pour exécuter le code qu'on lui envoie", Models.ThreatCategory.Backdoor);
            }
        }

        return null;
    }, null);

    // ------------------------------------------------------------------ Installations officielles

    /// <summary>Scripts d'installation publiés par leur éditeur, à leur adresse officielle (chiffrée : « https » seulement).</summary>
    private static readonly HashSet<string> OfficialScripts = new(StringComparer.OrdinalIgnoreCase)
    {
        "https://chocolatey.org/install.ps1", "https://community.chocolatey.org/install.ps1", "https://get.scoop.sh",
        "https://get.pnpm.io/install.ps1", "https://bun.sh/install.ps1", "https://astral.sh/uv/install.ps1", "https://deno.land/install.ps1",
        "https://aka.ms/install-powershell.ps1", "https://dot.net/v1/dotnet-install.ps1", "https://win.rustup.rs"
    };

    private static readonly Regex DownloadCall = new(
        U(@"\.Down{~}load(?:String|File|Data)(?:Async|TaskAsync)?\s*\(|\.OpenRead\s*\(|(?<![\w-])(?:i{~}rm|i{~}wr|wget|curl(?:\.exe)?|invoke-{~}restmethod|invoke-{~}webrequest|start-{~}bitstransfer|bits{~}admin|cert{~}util)(?![\w-])"),
        Opt, Budget);

    private static readonly Regex FirstAddress = new(@"\G[^\r\n;|]{0,60}?(?<u>https?://[^\s'""`)\\;|]+)", Opt, Budget);

    private static readonly Regex Encoded = new(U(@"from{~}base64|\s-e(?:nc(?:odedcommand)?|c)?\s+[A-Za-z0-9+/=]{20,}|-bx{~}or\b"), Opt, Budget);

    /// <summary>
    /// Tout ce que ce texte télécharge est-il le script d'installation officiel d'un outil connu (Chocolatey, Scoop…) ? « Télécharger
    /// puis exécuter » est alors la façon d'installer que l'éditeur documente (l'installation de Node.js livre un tel fichier). Un
    /// seul téléchargement d'ailleurs, ou d'une adresse tenue dans une variable, et l'excuse tombe.
    /// </summary>
    public static bool OnlyOfficialInstall(string text) => Guarded(() =>
    {
        string t = Head(text, 400_000);
        if (!t.Contains("https://", StringComparison.OrdinalIgnoreCase) || Encoded.IsMatch(t))
        {
            return false;
        }

        int seen = 0;
        foreach (Match call in DownloadCall.Matches(t))
        {
            var address = FirstAddress.Match(t, call.Index + call.Length);
            if (!address.Success || !OfficialScripts.Contains(address.Groups["u"].Value.TrimEnd('/', '\'', '"')))
            {
                return false;
            }

            seen++;
        }

        return seen > 0;
    }, false);

    // ------------------------------------------------------------------ Scripts à exécuter d'abord

    private static readonly Regex Mangled = new(@"\b_0x[0-9a-f]{4,8}\b", Opt, Budget);

    private static readonly Regex DecodesText = new(U(@"\bat{~}ob\s*\(|fromChar{~}Code|[""'](?:base{~}64|hex)[""']"), RegexOptions.CultureInvariant, Budget);

    /// <summary>
    /// Dans une boîte qui contient des milliers de scripts ordinaires (Node livre tout npm), lesquels valent une exécution au bac
    /// à sable ? Ceux qui sont camouflés ou qui exécutent du texte décodé.
    /// </summary>
    public static bool WorthRunning(string text) => Guarded(() =>
    {
        string t = Head(text, 2_000_000);
        if (Mangled.Count(t) >= 30 || HijackedServer(t) is not null)
        {
            return true;
        }

        // « Function("return this")() » est une tournure banale des bibliothèques : elle n'exécute rien de décodé.
        string code = t.Replace("Function(\"return this\")", "", StringComparison.Ordinal).Replace("Function('return this')", "", StringComparison.Ordinal);
        return RunsText.IsMatch(code) && DecodesText.IsMatch(code);
    }, true);
}
