using System.Text.RegularExpressions;

namespace Rempart.Core.Engine.Scripts;

/// <summary>Procédé précis reconnu dans le texte d'un script : sa gravité et son explication.</summary>
public sealed record ScriptTell(int Score, string Name, string Text, Models.ThreatCategory Category);

/// <summary>
/// Procédés précis, vus au labo, que les règles générales laissaient passer parce que rien n'y est camouflé au sens habituel :
/// contenu encodé coupé en dizaines de morceaux mélangés, jeton d'un serveur en nuage recopié dans un dossier web, redirection
/// glissée devant une bibliothèque connue, serveur web détourné pour exécuter ce qu'on lui envoie, programme pris à une
/// adresse en chiffres puis lancé en cachette. Et l'inverse : la ligne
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

    // ------------------------------------------------------------------ Programme pris à une adresse en chiffres

    private static readonly Regex Assignment = new(@"\$(?<v>[a-z_]\w{0,40})\s*=(?!=)\s*(?<t>[^\r\n;]{1,300})", Opt, Budget);

    private static readonly Regex Fetch = new(
        U(@"\b(?:Invoke-{~}WebRequest|Invoke-{~}RestMethod|i{~}wr|i{~}rm|wget|curl(?:\.exe)?|Start-{~}BitsTransfer)\b(?<i>[^\r\n;|]{0,900})|\.Down{~}loadFile(?:Async|TaskAsync)?\s*\((?<i>[^\r\n;]{0,900})"), Opt, Budget);

    private static readonly Regex NumberAddress = new(@"(?:https?|ftp)://(?<ip>\d{1,3}(?:\.\d{1,3}){3})(?![\w.])", Opt, Budget);

    private static readonly Regex SavedAs = new(@"(?:\s-(?:OutF(?:i(?:l(?:e)?)?)?|Out|o|-output|Dest(?:ination)?)\s|,)(?<d>.{1,400})$", Opt | RegexOptions.Singleline, Budget);

    private static readonly Regex ProgramName = new(@"(?<n>[\w.\-]{1,80}\.(?:exe|scr|com|pif|dll|msi|bat|cmd|ps1|vbs|vbe|js|jse|hta|wsf))(?![\w.])", Opt, Budget);

    private static readonly Regex DocumentName = new(@"(?<n>[\w.\-]{1,80}\.(?:pdf|docx?|xlsx?|pptx?|rtf|txt|jpe?g|png|csv))(?![\w.])", Opt, Budget);

    private static readonly Regex Launch = new(
        U(@"(?:\b(?:Start-{~}Process|saps|start|Invoke-{~}Item|ii|msiexec|rundll32|regsvr32|wscript|cscript|mshta|powershell|pwsh|cmd)(?:\.exe)?\b|(?<![&\w])&(?!&)|\]::Start\s*\()[^\r\n;|]{0,400}"), Opt, Budget);

    private static readonly Regex NoWindow = new(
        @"\s-w(?:i(?:n(?:d(?:o(?:w(?:s(?:t(?:y(?:le?)?)?)?)?)?)?)?)?)?\s+[""']?(?:hidden|1)\b|WindowStyle\]::Hidden|\.WindowStyle\s*=\s*[""']?Hidden|\.CreateNoWindow\s*=\s*\$true", Opt, Budget);

    /// <summary>Adresse Internet (ni le PC lui-même, ni le réseau de la maison ou de l'entreprise).</summary>
    internal static bool IsInternetAddress(string ip) =>
        System.Net.IPAddress.TryParse(ip, out var address) && address.GetAddressBytes() is { Length: 4 } b &&
        !(b[0] is 0 or 10 or 127 or >= 224 || b[0] == 172 && b[1] is >= 16 and <= 31 || b[0] == 192 && b[1] == 168 ||
          b[0] == 169 && b[1] == 254 || b[0] == 100 && b[1] is >= 64 and <= 127);

    private static readonly Regex ListAssignment = new(@"\$(?<v>[a-z_]\w{0,40})\s*=\s*@\((?<t>[^()]{1,4000})\)", Opt, Budget);

    /// <summary>« foreach ($u in $liste) », « $liste | ForEach-Object { … $_ … } ».</summary>
    private static readonly Regex Loop = new(
        @"\bforeach\s*\(\s*\$(?<i>[a-z_]\w{0,40})\s+in\s+(?:\$(?<c>[a-z_]\w{0,40})|@?\(?(?<t>\s*['""][^()]{1,4000}))\s*\)|\$(?<c>[a-z_]\w{0,40})\s*\|\s*(?:foreach(?:-object)?|%)\s*\{", Opt, Budget);

    private static readonly Regex Quoted = new(@"(?:'[^'\r\n]{1,600}'|""[^""\r\n]{1,600}"")", RegexOptions.CultureInvariant, Budget);

    private static readonly Regex Breaks = new(@"\s*[\r\n]+\s*", RegexOptions.CultureInvariant, Budget);

    /// <summary>Un seul élément d'une liste : celui qui désigne un serveur par des chiffres, sinon le premier.</summary>
    private static string? OneOf(string list)
    {
        var items = Quoted.Matches(list).Take(60).Select(m => m.Value).ToList();
        return items.Find(i => NumberAddress.Match(i) is { Success: true } a && IsInternetAddress(a.Groups["ip"].Value)) ?? items.FirstOrDefault();
    }

    /// <summary>Remplace les variables simples par ce qu'elles contiennent (« $w/a.exe » devient « 'http://…'/a.exe »).</summary>
    private static string Resolve(string text)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        // Liste écrite sur plusieurs lignes, et variable d'une boucle qui la parcourt (labo du 27/12, n° 24 : une seule adresse dans la liste).
        var lists = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match m in ListAssignment.Matches(text).Take(40))
        {
            string list = m.Groups["t"].Value;
            lists.TryAdd(m.Groups["v"].Value, list);
            if (list.Contains('\n', StringComparison.Ordinal))
            {
                values.TryAdd(m.Groups["v"].Value, Head(Breaks.Replace(list, " ").Trim(), 900));
            }
        }

        foreach (Match m in Loop.Matches(text).Take(40))
        {
            string? list = m.Groups["t"].Success ? m.Groups["t"].Value : lists.GetValueOrDefault(m.Groups["c"].Value);
            if (list is not null && OneOf(list) is { } item)
            {
                values.TryAdd(m.Groups["i"].Success ? m.Groups["i"].Value : "_", item);
            }
        }

        foreach (Match m in Assignment.Matches(text).Take(80))
        {
            values.TryAdd(m.Groups["v"].Value, m.Groups["t"].Value.Trim());
        }

        for (int pass = 0; pass < 3 && values.Count > 0 && text.Length < 400_000; pass++)
        {
            string before = text;
            text = Variable.Replace(text, m => values.TryGetValue(m.Groups["v"].Value, out string? v) ? v : m.Value);
            if (text == before)
            {
                break;
            }
        }

        return text;
    }

    /// <summary>
    /// Très gros script : seulement ce qui entoure les adresses en chiffres, puis les endroits où reviennent le programme ou la
    /// variable qui en dépendent. Le reste (remplissage, bibliothèques recopiées) ne compte pas pour ce procédé.
    /// </summary>
    private static string AroundAddresses(string text)
    {
        var spans = new List<(int From, int To)>();
        foreach (Match m in NumberAddress.Matches(Head(text, 16_000_000)))
        {
            if (IsInternetAddress(m.Groups["ip"].Value) && spans.Count < 40)
            {
                spans.Add((m.Index - 1_500, m.Index + 3_000));
            }
        }

        if (spans.Count == 0)
        {
            return "";
        }

        string near = Cut(text, spans);
        var words = ProgramName.Matches(near).Select(m => m.Groups["n"].Value)
            .Concat(Assignment.Matches(near).Where(m => NumberAddress.IsMatch(m.Groups["t"].Value)).Select(m => "$" + m.Groups["v"].Value))
            .Distinct(StringComparer.OrdinalIgnoreCase).Take(20).ToList();
        foreach (string word in words)
        {
            int at = -1;
            for (int n = 0; n < 12 && (at = text.IndexOf(word, at + 1, StringComparison.OrdinalIgnoreCase)) >= 0; n++)
            {
                spans.Add((at - 600, at + 600));
            }
        }

        return Cut(text, spans);
    }

    private static string RestOfLine(string text, int at)
    {
        int end = text.AsSpan(at).IndexOfAny('\r', '\n');
        return text.Substring(at, Math.Min(end < 0 ? text.Length - at : end, 1_500));
    }

    private static string Cut(string text, List<(int From, int To)> spans)
    {
        var sb = new System.Text.StringBuilder();
        int done = 0;
        foreach (var (from, to) in spans.OrderBy(s => s.From))
        {
            int start = Math.Max(done, Math.Max(0, from)), end = Math.Min(text.Length, to);
            if (end > start && sb.Length < 400_000)
            {
                sb.Append(start > done ? "\n" : "").Append(text, start, end - start);
                done = end;
            }
        }

        return sb.ToString();
    }

    private static readonly Regex ArchiveName = new(@"(?<n>[\w.\-]{1,80}\.(?:zip|7z|rar|cab|tar|gz|tgz))(?![\w.])", Opt, Budget);

    private static readonly Regex Unpack = new(U(@"\bExpand-{~}Archive\b|\]::Extract{~}ToDirectory\s*\(|\btar(?:\.exe)?\s+-?x|\bexpand(?:\.exe)?\s[^\r\n;]{0,200}-F:|\.Copy{~}Here\s*\(|\b(?:7z[ar]?|unrar|winrar)(?:\.exe)?['""]?\s+[ex]\s"), Opt, Budget);

    /// <summary>Lance quelque chose qui sort d'un dossier : un installateur, un programme, le premier fichier trouvé.</summary>
    private static readonly Regex Unpacked = new(U(@"msi{~}exec|\.(?:exe|msi|scr|com|bat|cmd|ps1|vbs|js|hta)\b|\.Full{~}Name|\$\w"), Opt, Budget);

    private static readonly Regex Unpacker = new(@"\b(?:7z[ar]?|unrar|winrar|tar|expand)(?:\.exe)?['""]?\s", Opt, Budget);

    /// <summary>Installation muette : l'installateur ne montre et ne demande rien.</summary>
    private static readonly Regex NoQuestion = new(U(@"(?<![\w/])[/-](?:q[nb]|qui{~}et|pass{~}ive|sil{~}ent|very{~}silent)\b"), Opt, Budget);

    /// <summary>Le script renonce à vérifier à qui il parle : n'importe quel certificat est accepté.</summary>
    private static readonly Regex AnyCertificate = new(U(@"Server{~}Certificate{~}ValidationCallback\s*(?:\+?=|\()\s*\{?\s*(?:param\s*\([^)]*\)\s*)?(?:return\s+)?\$true|\s-Skip{~}CertificateCheck\b"), Opt, Budget);

    private static readonly Regex Variable = new(@"\$(?:\((?=\$\w+\))\$)?\{?(?<v>[a-z_]\w{0,40})\}?\)?(?!\s*=(?!=)|[\w:])", Opt, Budget);

    /// <summary>
    /// Script qui prend un programme sur un serveur désigné par de simples chiffres (aucun nom de site), l'enregistre puis le
    /// lance. Un éditeur a un nom ; un script d'entreprise vise une adresse du réseau local. Lancé sans fenêtre, ou accompagné
    /// d'un document ouvert en même temps pour détourner l'attention, il n'a pas d'usage honnête.
    /// </summary>
    public static ScriptTell? RawDelivery(string text) => Guarded(() =>
    {
        if (text.Length > 200_000)
        {
            text = AroundAddresses(text);
        }

        if (text.Length < 30 || !NumberAddress.Matches(text).Any(m => IsInternetAddress(m.Groups["ip"].Value)))
        {
            return null;
        }

        string t = Resolve(text.Replace("`", "", StringComparison.Ordinal));
        var launches = Launch.Matches(t).Take(200).Select(m => m.Value).ToList();
        string? program = null, archive = null;
        bool hidden = false, decoy = false;
        foreach (Match m in Fetch.Matches(t).Take(60))
        {
            string instruction = m.Groups["i"].Value;
            var from = NumberAddress.Match(instruction);
            if (!from.Success || !IsInternetAddress(from.Groups["ip"].Value))
            {
                continue;
            }

            var saved = SavedAs.Match(instruction);
            if (!saved.Success)
            {
                continue;
            }

            string target = saved.Groups["d"].Value;
            if (ProgramName.Match(target) is { Success: true } p)
            {
                var starts = launches.Where(l => l.Contains(p.Groups["n"].Value, StringComparison.OrdinalIgnoreCase)).ToList();
                if (starts.Count > 0)
                {
                    program ??= p.Groups["n"].Value;
                    hidden |= starts.Any(l => NoWindow.IsMatch(l)) || t.Contains("]::Start", StringComparison.OrdinalIgnoreCase) && NoWindow.IsMatch(t);
                }
            }
            else if (DocumentName.Match(target) is { Success: true } d)
            {
                decoy |= launches.Any(l => l.Contains(d.Groups["n"].Value, StringComparison.OrdinalIgnoreCase));
            }
            else if (ArchiveName.Match(target) is { Success: true } a)
            {
                archive ??= a.Groups["n"].Value;
            }
        }

        // Le programme est dans une archive : son nom n'est écrit nulle part, le script lance ce qu'il y trouve (labo du 27/12, n° 24).
        if (program is null && archive is not null && Unpack.Match(t) is { Success: true } opened)
        {
            var starts = Launch.Matches(t).Where(m => m.Index > opened.Index + opened.Length && Unpacked.IsMatch(m.Value) && !Unpacker.IsMatch(m.Value)).Take(200).ToList();
            if (starts.Count > 0)
            {
                program = archive;
                // Les options sont cherchées sur toute la ligne : une variable remplacée par ce qu'elle contient peut y avoir glissé un « | ».
                hidden = AnyCertificate.IsMatch(t) || starts.Any(m => NoWindow.IsMatch(m.Value) || NoQuestion.IsMatch(RestOfLine(t, m.Index)));
            }
        }

        if (program is null)
        {
            return null;
        }

        string how = (hidden, decoy) switch
        {
            (true, true) => " sans fenêtre, pendant qu'un document s'ouvre pour détourner l'attention",
            (true, false) => " sans fenêtre",
            (false, true) => " pendant qu'un document s'ouvre pour détourner l'attention",
            _ => ""
        };
        return new ScriptTell(hidden || decoy ? 85 : 70, "Rempart:Script/RawDelivery",
            $"prend un programme ({program}) sur un serveur désigné par de simples chiffres, puis le lance{how}", Models.ThreatCategory.Downloader);
    }, null);

    // ------------------------------------------------------------------ Script qui se libère de ses limites, ou cache qu'il déchiffre

    private static readonly Regex ReadsItself = new(
        U(@"(?:Get-Con{~}tent|\bgc\b|\bcat\b|\btype\b|ReadAll{~}Text)[^;|\r\n]{0,80}\$(?:MyInvo{~}cation\.MyCommand\.(?:Path|Definition|Source)|PSCommand{~}Path)"), Opt, Budget);

    private static readonly string Limits = U("Language{~}Mode"), NoLimits = U("Full{~}Language"), NewEngine = U("Create{~}Runspace"), LoadsText = U("Add{~}Script");

    /// <summary>
    /// Script PowerShell qui regarde si Windows l'a bridé et, si oui, relit son propre texte pour le relancer dans un autre moteur, sans
    /// limites. Beaucoup de scripts honnêtes regardent ce réglage : ils s'arrêtent ou s'adaptent, aucun ne se relance ainsi. Ou script qui
    /// recompose à la main l'opération servant à déchiffrer, pour qu'on ne la voie pas (<see cref="DisguisedXor"/>). Labo du 29/12, n° 36.
    /// </summary>
    public static ScriptTell? BreaksFree(string text) => Guarded(() =>
    {
        string t = Head(text, 2_000_000);
        bool Has(string word) => t.Contains(word, StringComparison.OrdinalIgnoreCase);
        bool escapes = Has(Limits) && Has(NoLimits) && Has(NewEngine) && Has(LoadsText) && ReadsItself.IsMatch(t);
        bool disguises = DisguisedXor.In(t);
        return (escapes, disguises) switch
        {
            (true, true) => new ScriptTell(90, "Rempart:Script/LimitsEscape", "se relance lui-même hors des limites posées par Windows, et cache qu'il déchiffre son contenu", Models.ThreatCategory.Evasion),
            (true, false) => new ScriptTell(70, "Rempart:Script/LimitsEscape", "se relance lui-même hors des limites posées par Windows", Models.ThreatCategory.Evasion),
            (false, true) => new ScriptTell(65, "Rempart:Script/Obfuscated.DisguisedXor", "déchiffre son contenu par un calcul déguisé, pour que cela ne se voie pas", Models.ThreatCategory.Script),
            _ => null
        };
    }, null);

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

    /// <summary>Le script à partir de sa première ligne utile : des commentaires ajoutés devant ne repoussent rien hors de vue.</summary>
    private static string AfterLeadingComments(string text)
    {
        int at = 0;
        while (at < text.Length)
        {
            if (char.IsWhiteSpace(text[at]) || text[at] == '\uFEFF')
            {
                at++;
                continue;
            }

            bool line = string.CompareOrdinal(text, at, "//", 0, 2) == 0, block = !line && string.CompareOrdinal(text, at, "/*", 0, 2) == 0;
            if (!line && !block || block && LibraryBanner.Match(text, at, Math.Min(200, text.Length - at)) is { Success: true } banner && banner.Index == at)
            {
                break;
            }

            int end = line ? text.IndexOf('\n', at) : text.IndexOf("*/", at + 2, StringComparison.Ordinal);
            if (end < 0)
            {
                break;
            }

            at = end + (line ? 1 : 2);
        }

        return at == 0 ? text : text[at..];
    }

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

        string head = Head(AfterLeadingComments(text), 12_000);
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

    // ------------------------------------------------------------------ Fichier de commandes qui vérifie sa propre taille

    /// <summary>« if %~z0 lss 1647989 exit /b » : le fichier s'arrête si sa propre taille n'est pas celle prévue.</summary>
    private static readonly Regex OwnSize = new(
        @"\bif\s+(?:/i\s+)?(?:not\s+)?[""']?%~z0[""']?\s*(?:lss|leq|gtr|geq|equ|neq|==)\s*[""']?(?<n>\d{3,12})[""']?", Opt, Budget);

    /// <summary>« if !x51c500f! equ 4 call :_2sa8fm » : marche à suivre coupée en étapes numérotées, appelées par des noms sans sens.</summary>
    private static readonly Regex NumberedStep = new(@"^[ \t]*@?if\s+[!%](?<v>\w{2,40})[!%]\s*(?:equ|==)\s*\d{1,5}\s+(?:call\s+|goto\s+)?:(?<l>\w{3,60})", Opt | RegexOptions.Multiline, Budget);

    /// <summary>
    /// Fichier .bat ou .cmd qui se méfie qu'on l'ait modifié : il compare sa taille à un nombre écrit d'avance et s'arrête si elle a
    /// changé (copie raccourcie par une analyse, texte remis en clair). Un fichier de commandes honnête se laisse modifier.
    /// </summary>
    public static ScriptTell? GuardedBatch(string text) => Guarded(() =>
    {
        string t = Head(text, 4_000_000);
        // Un grand menu (« if %choix%==12 goto :imprimer ») n'est pas un camouflage : seules comptent les étapes aux noms sans sens.
        int steps = NumberedStep.Matches(t).Where(m => IsScrambled(m.Groups["l"].Value)).GroupBy(m => m.Groups["v"].Value, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.Count()).DefaultIfEmpty(0).Max();
        if (t.Contains("%~z0", StringComparison.OrdinalIgnoreCase) && OwnSize.IsMatch(t))
        {
            return new ScriptTell(steps >= 8 ? 80 : 60, "Rempart:Script/SelfGuarded",
                "refuse de travailler si sa propre taille a changé" + (steps >= 8 ? $", et cache sa marche à suivre derrière {steps} étapes mélangées" : ""), Models.ThreatCategory.Dropper);
        }

        return steps >= 20 ? new ScriptTell(55, "Rempart:Script/Obfuscated.Steps", $"cache sa marche à suivre derrière {steps} étapes mélangées", Models.ThreatCategory.Script) : null;
    }, null);

    /// <summary>Nom où lettres et chiffres s'entremêlent (« _2sa8fm ») ; « menu12 » ou « etape_3b » n'en sont pas.</summary>
    private static bool IsScrambled(string name)
    {
        int turns = 0;
        for (int i = 0; i + 1 < name.Length; i++)
        {
            turns += char.IsAsciiLetter(name[i]) && char.IsAsciiDigit(name[i + 1]) || char.IsAsciiDigit(name[i]) && char.IsAsciiLetter(name[i + 1]) ? 1 : 0;
        }

        return turns >= 3;
    }

    // ------------------------------------------------------------------ Page HTA faite pour ne pas se voir

    private static readonly Regex HtaTag = new(@"<hta:application\b(?<a>[^>]{0,2000})>", Opt, Budget);
    private static readonly Regex NoTaskbar = new(@"\bshowintaskbar\s*=\s*[""']?\s*(?:no|false|0)\b", Opt, Budget);
    private static readonly Regex Minimized = new(@"\bwindowstate\s*=\s*[""']?\s*minimi[sz]ed?\b", Opt, Budget);
    private static readonly Regex MovedAway = new(U(@"\bmove{~}To\s*\(\s*-\s*\d{3,}|\bresize{~}To\s*\(\s*[01]\s*,\s*[01]\s*\)"), Opt, Budget);

    /// <summary>
    /// Application HTA réduite d'office et absente de la barre des tâches (ou rejetée hors de l'écran) : une application est faite
    /// pour qu'on la voie, celle-ci pour travailler en cachette. S'y ajoute parfois un script noyé dans des milliers de blancs.
    /// </summary>
    public static ScriptTell? InvisibleHta(string text) => Guarded(() =>
    {
        string t = Head(text, 1_000_000);
        var tag = HtaTag.Match(t);
        if (!tag.Success || !NoTaskbar.IsMatch(tag.Groups["a"].Value) || !(Minimized.IsMatch(tag.Groups["a"].Value) || MovedAway.IsMatch(t)))
        {
            return null;
        }

        int blank = LongestBlank(t);
        return new ScriptTell(blank >= 1_000 ? 70 : 55, "Rempart:Script/Hta.Invisible",
            "page HTA réglée pour rester invisible (fenêtre réduite, absente de la barre des tâches)" +
            (blank >= 1_000 ? $", qui contient {blank} caractères invisibles à la suite" : ""), Models.ThreatCategory.Trojan);
    }, null);

    /// <summary>Plus longue suite de caractères qui ne se voient pas (espaces, tabulations, caractères de commande ou de largeur nulle).</summary>
    public static int LongestBlank(string text)
    {
        int best = 0, run = 0;
        foreach (char c in text)
        {
            run = IsInvisible(c) && c is not ('\r' or '\n') ? run + 1 : 0;
            best = Math.Max(best, run);
        }

        return best;
    }

    /// <summary>Caractère qui ne se voit pas à l'écran.</summary>
    public static bool IsInvisible(char c) =>
        char.IsWhiteSpace(c) || char.IsControl(c) || c is >= '\u200B' and <= '\u200F' or >= '\u202A' and <= '\u202E' or >= '\u2060' and <= '\u2064' or
            '\uFEFF' or '\u3164' or '\uFFA0' or '\u115F' or '\u1160' or '\u00AD' or >= '\uFE00' and <= '\uFE0F';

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
        // Une excuse ne vaut que pour un texte lu en entier : au-delà, un téléchargement caché plus loin en profiterait.
        string t = text;
        if (t.Length > 400_000 || !t.Contains("https://", StringComparison.OrdinalIgnoreCase) || Encoded.IsMatch(t))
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

    /// <summary>
    /// Adresses où Microsoft sert les composants que d'autres logiciels installent : WebView2, Visual C++ et .NET. Pas tout Microsoft : ses
    /// liens courts mènent aussi à des outils de tunnel ou de contrôle à distance que les pirates détournent.
    /// </summary>
    private static readonly Regex MicrosoftAddress = new(
        @"^https://(?:go\.microsoft\.com/fwlink/(?:p/)?\?linkid=(?:2124701|2124703|2099616|2099617)(?!\d)|aka\.ms/vs/\d{2}/release/vc_redist\.|" +
        @"aka\.ms/dotnet/|builds\.dotnet\.microsoft\.com/dotnet/|dotnetcli\.azureedge\.net/dotnet/)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, Budget);

    private static readonly Regex AnyAddress = new(@"(?:https?|ftp|file)://[^\s'""`)\\;|]+|\\\\[\w.-]+\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, Budget);

    /// <summary>
    /// Cette commande ne télécharge-t-elle que des fichiers servis par Microsoft lui-même ? Les installateurs des applications faites avec
    /// Tauri installent ainsi le composant WebView2 qui leur manque. Une autre adresse, un téléchargement dont l'adresse n'est pas écrite en
    /// clair, du texte encodé, et l'excuse tombe.
    /// </summary>
    public static bool OnlyFromMicrosoft(string text) => Guarded(() =>
    {
        if (text.Length > 8_000 || Encoded.IsMatch(text))
        {
            return false;
        }

        var addresses = AnyAddress.Matches(text);
        if (addresses.Count == 0 || !addresses.All(a => MicrosoftAddress.IsMatch(a.Value)))
        {
            return false;
        }

        int calls = 0;
        foreach (Match call in DownloadCall.Matches(text))
        {
            var address = FirstAddress.Match(text, call.Index + call.Length);
            if (!address.Success || !MicrosoftAddress.IsMatch(address.Groups["u"].Value))
            {
                return false;
            }

            calls++;
        }

        return calls > 0;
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
