using System.Text.RegularExpressions;
using Rempart.Core.Models;

namespace Rempart.Core.Engine.Scripts;

/// <summary>Ce qu'un script cherche à faire, une fois déplié.</summary>
[Flags]
public enum ScriptCapability
{
    None = 0,
    Launch = 1,
    Download = 2,
    WriteFile = 4,
    DynamicCode = 8,
    Hide = 16,
    Persist = 32,
    SelfCopy = 64,
    InMemory = 128,
    Unpack = 256,
    Decode = 512
}

/// <summary>Avis du cerveau des scripts sur un fichier (constat éventuel, dépliage, capacités).</summary>
public sealed class ScriptOpinion
{
    public required UnfoldResult Unfold { get; init; }

    public ScriptCapability Capabilities { get; init; }

    /// <summary>Capacités qui n'apparaissent qu'une fois le script déplié (cachées dans le fichier).</summary>
    public ScriptCapability Hidden { get; init; }

    public ThreatFinding? Finding { get; init; }

    /// <summary>Ce que le script a fait dans le bac à sable (null : pas exécuté).</summary>
    public EmulationEvidence? Emulation { get; init; }
}

/// <summary>
/// Cerveau « scripts » : déplie un script Windows (voir <see cref="ScriptUnfolder"/>), relève ce qu'il cherche à faire
/// (lancer des commandes, télécharger, écrire des fichiers, exécuter du code fabriqué, se cacher, s'inscrire au démarrage...)
/// et juge l'ensemble : un script Windows qui CACHE ses commandes, ou qui transporte un programme encodé, n'a pas d'usage
/// légitime ordinaire. Pas d'apprentissage automatique ici (aucune base publique de scripts adaptée) : des règles
/// expliquées, réglées sur les scripts sains de PC réels. Les motifs sont coupés par « {~} ».
/// </summary>
public static class ScriptBrain
{
    public const string RuleId = "SCRIPT.BRAIN";

    private static string U(string masked) => masked.Replace("{~}", "", StringComparison.Ordinal);

    private sealed record Ability(ScriptCapability Capability, string[][] Alternatives, Regex? Pattern = null);

    private static string[] A(params string[] all) => all.Select(U).ToArray();

    private static readonly Ability[] Abilities =
    {
        new(ScriptCapability.Launch, new[]
        {
            A("wscript{~}.shell", ".r{~}un"), A("wscript{~}.shell", ".e{~}xec"), A("shell{~}.application", "shell{~}execute"),
            A("win32{~}_process", "create"), A("start-{~}process"), A("diagnostics.{~}process]::start"), A("invoke-{~}item"),
            A("cmd.exe /{~}c"), A("cmd /{~}c"), A("cmd /{~}k"), A("power{~}shell -"), A("power{~}shell.exe -"), A("power{~}shell \""),
            A("mshta{~} "), A("mshta{~}.exe"), A("rundll{~}32"), A("regsvr{~}32")
        }, new Regex(@"(?:^|[&|(]\s*)@?start\s+(?:/[a-z]+\s+)*(?:""[^""\r\n]*""\s+)?[^\s/&|=(]",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline, TimeSpan.FromSeconds(1))),
        new(ScriptCapability.Download, new[]
        {
            A("xml{~}http", ".open"), A("winhttp{~}request"), A("net.{~}webclient"), A("download{~}string"), A("download{~}file"),
            A("download{~}data"), A("invoke-{~}webrequest"), A("invoke-{~}restmethod"), A("start-{~}bitstransfer"), A("bits{~}admin", "/transfer"),
            A("cert{~}util", "urlcache"), A("curl{~} ", "http"), A("curl{~}.exe", "http"), A("urldownload{~}tofile"), A("net.http.{~}httpclient"),
            A("iwr{~} http")
        }),
        new(ScriptCapability.WriteFile, new[]
        {
            A("adodb{~}.stream", "savetofile"), A("filesystem{~}object", "createtextfile"), A("filesystem{~}object", "copyfile"),
            A("filesystem{~}object", "opentextfile"), A("[io.file]::{~}write"), A("writeall{~}bytes"), A("set-{~}content"), A("out-{~}file"),
            A("copy-{~}item"), A("add-{~}content")
        }),
        new(ScriptCapability.DynamicCode, new[]
        {
            A("new func{~}tion("), A("execute{~}global"), A("invoke-{~}expression"), A("[script{~}block]::create"), A(".invoke{~}script(")
        }, new Regex(@"(?<![\w$.])eval\s*\(|(?<![\w.])execute\s*[(\x22]|(?<![\w\-$.])iex(?![\w\-])",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1))),
        new(ScriptCapability.Hide, new[]
        {
            A("-windowstyle{~} hidden"), A("-w{~} hidden"), A("-win{~} hidden"), A("createno{~}window"), A("-window{~} hidden")
        }, new Regex(@"\.run\s*\(?[^\r\n,]{1,4000},\s*0\s*(?:[,)]|$)|\.run\s*\(?\s*""[^""\r\n]{0,4000}""\s*,\s*0\s*(?:[,)]|$)|(?:^|[&|(]\s*)@?start\s+(?:/[a-z]+\s+)*/min\b|\s-w(?:i(?:n(?:d(?:o(?:w(?:s(?:t(?:y(?:le?)?)?)?)?)?)?)?)?)?\s+(?:h|1)\b",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline, TimeSpan.FromSeconds(1))),
        new(ScriptCapability.Persist, new[]
        {
            A("currentversion\\{~}run"), A("schtasks", "/{~}create"), A("register-{~}scheduledtask"), A("new-{~}scheduledtask"),
            A("\\start menu\\programs\\{~}startup"), A("specialfolders(\"{~}startup"), A("specialfolders(\"allusers{~}startup"),
            A("__event{~}filter")
        }),
        new(ScriptCapability.SelfCopy, new[]
        {
            A("scriptfull{~}name"), A("$myinvocation.{~}mycommand"), A("$pscommand{~}path"), A("%~f{~}0"), A("%~dpnx{~}0")
        }),
        new(ScriptCapability.InMemory, new[]
        {
            A("reflection.{~}assembly]::load"), A("assembly]::{~}load("), A("getdelegatefor{~}functionpointer"), A("virtual{~}alloc"),
            A(".entrypoint.{~}invoke"), A("[appdomain]::currentdomain.{~}load(")
        }),
        new(ScriptCapability.Unpack, new[]
        {
            A("tar{~} -x"), A("tar{~} -zx"), A("tar{~}.exe -x"), A("tar{~} x"), A("tar{~}.exe x"), A("expand-{~}archive"),
            A("extractto{~}directory"), A("extrac{~}32"), A("copy{~}here"), A("unzip{~} ")
        }, new Regex(@"\b7z[ar]?(?:\.exe)?\s+[ex]\s|\bexpand(?:\.exe)?\s+[^\r\n]{0,200}\s-f:",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1))),
        new(ScriptCapability.Decode, new[]
        {
            A("bin.{~}base64"), A("frombase64{~}string"), A("cert{~}util", "-decode"), A("atob{~}("), A("base64{~}decode"),
            A("base64{~}_decode"), A("decode{~}base64")
        }),
    };

    private static readonly (ScriptCapability Capability, string French)[] Labels =
    {
        (ScriptCapability.Launch, "lance des commandes ou des programmes"),
        (ScriptCapability.Download, "télécharge depuis Internet"),
        (ScriptCapability.WriteFile, "écrit des fichiers"),
        (ScriptCapability.DynamicCode, "exécute du code fabriqué à la volée"),
        (ScriptCapability.InMemory, "charge un programme directement en mémoire"),
        (ScriptCapability.Hide, "travaille sans fenêtre"),
        (ScriptCapability.Persist, "s'inscrit au démarrage de Windows"),
        (ScriptCapability.SelfCopy, "se recopie"),
        (ScriptCapability.Unpack, "décompresse une archive"),
        (ScriptCapability.Decode, "décode un contenu encodé")
    };

    /// <summary>Dossiers de l'utilisateur où un script dépose ce qu'il apporte (là où un programme s'installe sans droits).</summary>
    private static readonly string[] UserFolders =
    {
        "%appdata%", "%localappdata%", "%temp%", "%tmp%", "%public%", "%programdata%", "%userprofile%", "shell folders", "$env:appdata",
        "$env:localappdata", "$env:temp", "$env:tmp", "$env:public", "$env:programdata", "$env:userprofile", "gettemppath", "getfolderpath",
        "expandenvironmentstrings", "specialfolders", "\\appdata\\", "\\users\\public\\", "\\programdata\\"
    };

    /// <summary>Le script vise-t-il un dossier de l'utilisateur (AppData, Temp, Public…) ?</summary>
    internal static bool TargetsUserFolder(string lowerText) => UserFolders.Any(f => lowerText.Contains(f, StringComparison.Ordinal));

    /// <summary>Plus longue suite de caractères Base64 du texte (gros contenu encodé transporté par le script).</summary>
    internal static int LongestBase64Run(string text)
    {
        int best = 0;
        int run = 0;
        foreach (char c in text)
        {
            if (c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '+' or '/' or '=')
            {
                run++;
            }
            else
            {
                best = Math.Max(best, run);
                run = 0;
            }
        }

        return Math.Max(best, run);
    }

    private static readonly HashSet<string> WeakTechniques = new(StringComparer.Ordinal)
    {
        ScriptUnfolder.TEscapes, ScriptUnfolder.TVariables, ScriptUnfolder.TPadding
    };

    public static ScriptCapability CapabilitiesOf(string lowerText)
    {
        var found = ScriptCapability.None;
        foreach (var ability in Abilities)
        {
            if (ability.Alternatives.Any(all => all.All(p => lowerText.Contains(p, StringComparison.Ordinal))) ||
                (ability.Pattern is not null && Matches(ability.Pattern, lowerText)))
            {
                found |= ability.Capability;
            }
        }

        return found;
    }

    private static bool Matches(Regex regex, string text)
    {
        try
        {
            return regex.IsMatch(text.Length > 8_000_000 ? text[..8_000_000] : text);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    public static string LanguageName(ScriptLanguage language) => language switch
    {
        ScriptLanguage.JScript => "JScript",
        ScriptLanguage.VBScript => "VBScript",
        ScriptLanguage.PowerShell => "PowerShell",
        ScriptLanguage.Batch => "Batch",
        _ => "script"
    };

    public static string Describe(ScriptCapability capabilities) =>
        string.Join(", ", Labels.Where(l => capabilities.HasFlag(l.Capability)).Select(l => l.French));

    /// <summary>
    /// Déplie et juge un script. <paramref name="extension"/> : extension du fichier (« .js », « .vbs »...).
    /// <paramref name="emulation"/> : ce que le script a fait dans le bac à sable (voir <see cref="ScriptEmulator"/>), qui
    /// compte comme ce qu'il cache : un camouflage peut tromper le dépliage, pas l'exécution.
    /// </summary>
    public static ScriptOpinion Examine(string text, string extension, EmulationEvidence? emulation = null)
    {
        var unfold = ScriptUnfolder.Unfold(text, extension);
        // Un script qui ressemble à une bibliothèque web mais qui, exécuté, se sert de Windows, est un script Windows.
        bool ran = emulation is { UsedWindows: true };
        if (unfold.Language == ScriptLanguage.WebScript && !ran)
        {
            // Script pour Node ou pour un navigateur : Windows Script Host ne l'exécute pas, seuls ses gestes sont jugés.
            return new ScriptOpinion { Unfold = unfold, Emulation = emulation, Finding = JudgeWeb(text, emulation) };
        }

        var language = unfold.Language == ScriptLanguage.WebScript ? ScriptLanguage.JScript : unfold.Language;
        // En clair, un chemin s'écrit avec des barres doublées (« CurrentVersion\\Run ») : il ne doit pas passer pour caché.
        string raw = text.ToLowerInvariant().Replace("\\\\", "\\", StringComparison.Ordinal);
        var revealed = new System.Text.StringBuilder(unfold.Normalized.ToLowerInvariant());
        foreach (var layer in unfold.Layers)
        {
            revealed.Append('\n').Append(layer.Text.ToLowerInvariant());
        }

        foreach (string command in unfold.Commands)
        {
            revealed.Append('\n').Append(command.ToLowerInvariant());
        }

        if (emulation is not null)
        {
            revealed.Append('\n').Append(emulation.PseudoCode);
            foreach (string code in emulation.Code)
            {
                revealed.Append('\n').Append(code.ToLowerInvariant());
            }

            // Commandes PowerShell lancées par le script : leur code, souvent camouflé à son tour, est déplié.
            foreach (string inline in emulation.Commands.Take(8).SelectMany(ScriptUnfolder.InlinePowerShell).Take(4))
            {
                revealed.Append('\n').Append(ScriptUnfolder.Unfold(inline, ".ps1").Normalized.ToLowerInvariant());
            }
        }

        string revealedText = revealed.ToString();
        var clear = CapabilitiesOf(raw);
        var all = clear | CapabilitiesOf(revealedText);
        if (language == ScriptLanguage.PowerShell && PlainTaskAction(raw, revealedText, all, unfold))
        {
            clear &= ~ScriptCapability.DynamicCode;
            all &= ~ScriptCapability.DynamicCode;
        }

        var hidden = all & ~clear;
        // Un JScript qui n'utilise aucun objet de Windows Script Host, même une fois déplié, ne peut rien faire sur Windows
        // (bibliothèque web minifiée sans marque reconnaissable) : seuls ses programmes cachés sont jugés.
        bool host = language != ScriptLanguage.JScript || ran || ScriptUnfolder.HasWshObjects(text) || ScriptUnfolder.HasWshObjects(revealedText);
        var context = new Context(Math.Max(LongestBase64Run(text), unfold.Steps > 0 ? LongestBase64Run(unfold.Normalized) : 0),
            TargetsUserFolder(raw) || TargetsUserFolder(revealedText),
            extension.Equals(".hta", StringComparison.OrdinalIgnoreCase), text.Length,
            extension.Equals(".hta", StringComparison.OrdinalIgnoreCase) && ScriptUnfolder.HtaLoadsRemoteScript(text))
        {
            Disguise = DisguisedProgram(raw + "\n" + revealedText), HiddenHosts = HiddenHosts(raw, unfold), Junk = UselessSteps(text) >= ManyUselessSteps,
            EncodedPieces = ScriptTells.EncodedPieces(text), Xor = raw.Contains("-bxor", StringComparison.Ordinal) || raw.Contains(" xor ", StringComparison.Ordinal),
            RawAddress = ScriptTells.HasRawAddress(raw), Cloud = ScriptTells.CloudSecrets(text), DisguisedNumbers = DisguisedNumbers(text) >= ManyDisguisedNumbers,
            Free = language != ScriptLanguage.PowerShell ? null : ScriptTells.BreaksFree(text) ?? (unfold.Steps > 0 ? ScriptTells.BreaksFree(unfold.Normalized) : null),
            Precise = (language == ScriptLanguage.Batch ? ScriptTells.GuardedBatch(text) : extension.Equals(".hta", StringComparison.OrdinalIgnoreCase) ? ScriptTells.InvisibleHta(text) : null) ??
                      (language is ScriptLanguage.PowerShell or ScriptLanguage.Batch ? ScriptTells.RawDelivery(text) ?? (unfold.Steps > 0 ? ScriptTells.RawDelivery(unfold.Normalized) : null) : null)
        };
        return new ScriptOpinion
        {
            Unfold = unfold,
            Capabilities = all,
            Hidden = hidden,
            Emulation = emulation,
            Finding = Judge(unfold, language, all, hidden, host, emulation, context)
        };
    }

    /// <summary>« -Execute "programme" » : paramètre d'une tâche planifiée de PowerShell, à ne pas confondre avec l'instruction Execute de VBScript.</summary>
    private static readonly Regex TaskProgram = new(@"(?<=\s)-execute(?=\s*[(\x22])",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>
    /// Le seul « code fabriqué » du script est-il le programme d'une tâche planifiée, écrit en toutes lettres ? (fausse alerte du 29/12 :
    /// tout script qui planifiait une tâche était mis en quarantaine.) Un seul autre signe - fenêtre cachée, téléchargement, chargement en
    /// mémoire, contenu encodé, texte camouflé, programme rangé dans Temp ou AppData - et rien ne change : il reste jugé comme avant.
    /// </summary>
    private static bool PlainTaskAction(string raw, string revealed, ScriptCapability all, UnfoldResult unfold)
    {
        const ScriptCapability Doubtful = ScriptCapability.Hide | ScriptCapability.Download | ScriptCapability.InMemory | ScriptCapability.Decode;
        if (!all.HasFlag(ScriptCapability.DynamicCode) || (all & Doubtful) != 0 || unfold.Programs.Count > 0 || unfold.Layers.Count > 0 ||
            unfold.Techniques.Any(t => !WeakTechniques.Contains(t)) ||
            (all.HasFlag(ScriptCapability.SelfCopy) && (TargetsUserFolder(raw) || TargetsUserFolder(revealed))))
        {
            return false;
        }

        try
        {
            string text = raw + "\n" + revealed;
            // Une tâche qui lance ce qui se trouve dans Temp, Public ou AppData reste jugée comme avant.
            return TaskProgram.IsMatch(text) && !TaskProgram.Matches(text).Any(m => TargetsUserFolder(TaskLine(text, m.Index))) &&
                   !CapabilitiesOf(TaskProgram.Replace(text, "-programme")).HasFlag(ScriptCapability.DynamicCode);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    private static string TaskLine(string text, int from)
    {
        int end = text.IndexOf('\n', from);
        return text[from..Math.Min(end < 0 ? text.Length : end, from + 1000)];
    }

    /// <summary>Repères du faux PC du bac à sable : les retrouver dans ce que le script envoie, c'est le voir décrire le PC.</summary>
    private static readonly string[] FakePcMarks = { "desktop-7q2m4kd", "7q2m4kd", "1784342095", "optiplex", "windows 11 pro", "3c:7c:3f:12:9a:4e" };

    /// <summary>Repères du texte entier : plus gros contenu Base64 transporté, dossier de l'utilisateur visé.</summary>
    private readonly record struct Context(int Base64Run, bool UserFolder, bool Hta, int Length, bool RemoteScript)
    {
        /// <summary>Image ou document recopié sous un nom de programme (et lancé ensuite, ou non).</summary>
        public (string Name, bool Started)? Disguise { get; init; }

        /// <summary>Nombre de sites dont l'adresse n'apparaît que dans un texte encodé.</summary>
        public int HiddenHosts { get; init; }

        /// <summary>Script noyé sous des calculs et des commandes qui ne servent à rien.</summary>
        public bool Junk { get; init; }

        /// <summary>Nombre de textes encodés d'une même longue liste (contenu coupé en morceaux), ou 0.</summary>
        public int EncodedPieces { get; init; }

        public bool Xor { get; init; }

        /// <summary>Adresse Internet écrite sous forme de simples chiffres.</summary>
        public bool RawAddress { get; init; }

        public ScriptTell? Cloud { get; init; }

        /// <summary>Procédé propre à un type de fichier (.bat qui vérifie sa taille, page HTA invisible).</summary>
        public ScriptTell? Precise { get; init; }
        public ScriptTell? Free { get; init; }

        /// <summary>Nombres écrits en masse sous forme de petits calculs (« (100+67) » au lieu de 167).</summary>
        public bool DisguisedNumbers { get; init; }
    }

    private const string PictureOrDocument = @"\.(?:jpe?g|png|gif|bmp|webp|ico|svg|pdf|docx?|xlsx?|pptx?|mp[34]|avi|mov|wav)";
    private const string ProgramName = @"\.(?:exe|dll|scr|com|cpl|pif|bat|cmd|ps1|vbs|js|hta)";

    /// <summary>« cp photo.jpg $env:temp\RuntimeBroker.exe », « CopyFile "a.png", "b.dll" » : un programme voyageait sous l'apparence d'une image.</summary>
    private static readonly Regex[] PictureToProgram =
    {
        new(@"(?:^|[;&|{(])\s*@?(?:copy(?:-item)?|cpi?|move(?:-item)?|mv|mi|ren|rename(?:-item)?|rni)\s[^;&|\r\n]{0,400}?" + PictureOrDocument +
            @"[""']?\s+(?:-(?:dest(?:ination)?|newname)\s+)?[""']?(?<dst>[^;&|\r\n""']{1,260}?" + ProgramName + @")(?![\w.])",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline, TimeSpan.FromSeconds(1)),
        new(@"\.(?:copyfile|movefile)\s*\(?\s*""[^""\r\n]{0,260}" + PictureOrDocument + @"""\s*,\s*""(?<dst>[^""\r\n]{1,260}?" + ProgramName + @")""",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1))
    };

    /// <summary>Programme tiré d'une image ou d'un document par simple recopie, et son lancement par le même script ; null sinon.</summary>
    internal static (string Name, bool Started)? DisguisedProgram(string lowerText)
    {
        try
        {
            string text = lowerText.Length > 4_000_000 ? lowerText[..4_000_000] : lowerText;
            foreach (var regex in PictureToProgram)
            {
                foreach (Match m in regex.Matches(text))
                {
                    string target = m.Groups["dst"].Value;
                    string name = target[(target.LastIndexOfAny(new[] { '\\', '/' }) + 1)..].Trim();
                    if (name.Length < 5)
                    {
                        continue;
                    }

                    int after = text.IndexOf(name, m.Index + m.Length, StringComparison.OrdinalIgnoreCase);
                    return (name, after >= 0);
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
            // texte trop tortueux
        }

        return null;
    }

    private static readonly Regex WebHost = new(@"https?:\\?/\\?/(?<h>[a-z0-9][a-z0-9.-]{2,252}\.[a-z0-9]{2,24})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>Adresses qui ne sont pas des sites visités mais des noms d'espaces XML (images et documents encodés).</summary>
    private static readonly string[] Namespaces = { "w3.org", "schemas.", "purl.org", "adobe.com", "openxmlformats.org", "microsoft.com", "xmlsoap.org" };

    /// <summary>Mot principal d'une adresse : « publicnode » dans ethereum-rpc.publicnode.com.</summary>
    private static string MainWord(string host) => host.Split('.').SkipLast(1).MaxBy(p => p.Length) ?? host;

    /// <summary>Nombre de sites que le script ne nomme que dans un contenu encodé (Base64, hexadécimal) ou reconstitué.</summary>
    private static int HiddenHosts(string lowerText, UnfoldResult unfold)
    {
        var hosts = new HashSet<string>(StringComparer.Ordinal);
        try
        {
            var decoded = unfold.Layers.Where(l => l.How.Contains(ScriptUnfolder.TBase64, StringComparison.Ordinal) || l.How.Contains(ScriptUnfolder.THex, StringComparison.Ordinal))
                .Select(l => l.Text);
            foreach (string text in unfold.Steps > 0 ? decoded.Prepend(unfold.Normalized) : decoded)
            {
                foreach (Match m in WebHost.Matches(text.Length > 1_000_000 ? text[..1_000_000] : text))
                {
                    string host = m.Groups["h"].Value.ToLowerInvariant();
                    if (!Namespaces.Any(n => host.Contains(n, StringComparison.Ordinal)) && !lowerText.Contains(MainWord(host), StringComparison.Ordinal))
                    {
                        hosts.Add(host);
                    }
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
            // compté jusque-là
        }

        return hosts.Count;
    }

    /// <summary>« + 1415L - 1415L » : calcul qui s'annule, ajouté en masse par les camoufleurs pour noyer les vrais nombres.</summary>
    private static readonly Regex Cancelled = new(@"\+\s*(?<n>\d{1,9})L?[\s)]*-\s*\k<n>L?\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>« [void](0) », « 1..3 | Out-Null », « [Math]::Max(586, 16) » : commande sans aucun effet.</summary>
    private static readonly Regex NoEffect = new(@"\[void\]\s*\(+\s*\d+\s*\)|(?<![\w$.""'])\d+(?:\s*\.\.\s*\d+)?\s*\|\s*out-null|\[math\]::[a-z]{3,5}\(\s*-?\d+\s*(?:,\s*-?\d+\s*)?\)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>Au-delà, ce n'est plus une maladresse : le code utile est noyé exprès.</summary>
    private const int ManyUselessSteps = 40;

    /// <summary>« (100+67) », « (0x8D-12) » : un nombre écrit sous forme de calcul, pour qu'aucune liste d'octets ne se lise.</summary>
    private static readonly Regex ConstantSum = new(@"(?<=[,(]\s*)\(\s*(?:0x[0-9a-f]{1,4}|\d{1,5})\s*[+\-*]\s*(?:0x[0-9a-f]{1,4}|\d{1,5})\s*\)(?=\s*[,)])",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    private const int ManyDisguisedNumbers = 150;

    internal static int DisguisedNumbers(string text)
    {
        try
        {
            return ConstantSum.Count(text.Length > 2_000_000 ? text[..2_000_000] : text);
        }
        catch (RegexMatchTimeoutException)
        {
            return 0;
        }
    }

    /// <summary>Nombre de calculs qui s'annulent et de commandes sans effet écrits dans le script.</summary>
    internal static int UselessSteps(string text)
    {
        string t = text.Length > 2_000_000 ? text[..2_000_000] : text;
        try
        {
            return Cancelled.Count(t) + NoEffect.Count(t);
        }
        catch (RegexMatchTimeoutException)
        {
            return 0;
        }
    }

    /// <summary>Question posée à un nœud public de chaîne de blocs (Ethereum, BNB, Solana…).</summary>
    private static readonly Regex ChainCall = new(@"""method""\s*:\s*""(?:eth_\w+|getTransaction|getSignaturesForAddress|getAccountInfo)""", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>
    /// Le script s'est-il connecté à un site dont il n'écrit le nom nulle part ? Ni l'adresse, ni même le mot principal du nom
    /// (« publicnode » dans ethereum-rpc.publicnode.com) : l'adresse était chiffrée dans le fichier.
    /// </summary>
    internal static bool HidesItsAddresses(string text, IEnumerable<string> urls)
    {
        foreach (string url in urls.Take(40))
        {
            if (url.Contains(ScriptEmulator.ReceivedMark, StringComparison.Ordinal) || !Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
                uri.Host.Length < 4 || uri.IsLoopback || !uri.Host.Contains('.'))
            {
                continue;
            }

            string main = uri.HostNameType == UriHostNameType.Dns ? MainWord(uri.Host) : uri.Host;
            if (main.Length >= 4 && !text.Contains(main, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Taille sous laquelle une page HTA n'a rien d'une application : quelques lignes, juste un geste.</summary>
    private const int TinyHtaChars = 4096;

    /// <summary>Noms fabriqués par les camoufleurs de JavaScript (« _0x3fa2b1 ») : au-delà de ce nombre, le script est camouflé.</summary>
    private const int ManyMangledNames = 30;

    private static readonly Regex MangledName = new(@"\b_0x[0-9a-f]{4,8}\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>Commande qu'une page web n'a aucune raison de placer dans le presse-papiers (fausse vérification « Windows + R »).</summary>
    private static readonly Regex PastedCommand = new(
        U(@"\b(?:power{~}shell|pwsh|ms{~}hta|cmd(?:\.exe)?\s+/|curl(?:\.exe)?\s|cert{~}util|bits{~}admin|rundll{~}32|regsvr{~}32|msi{~}exec|wscript|cscript|finger(?:\.exe)?\s|conhost)"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>
    /// Script pour Node ou pour un navigateur, jugé sur ses seuls gestes dans le bac à sable. Un programme ou un outil honnête
    /// peut télécharger, écrire et lancer : il faut un enchaînement sans usage ordinaire (code reçu d'Internet exécuté,
    /// mots de passe ou portefeuilles lus, description du PC envoyée puis commandes, commande placée dans le presse-papiers).
    /// </summary>
    private static ThreatFinding? JudgeWeb(string text, EmulationEvidence? ran)
    {
        // Procédés lisibles dans le texte même : ils se jugent aussi quand le script n'a pas pu être exécuté.
        var tell = ScriptTells.HijackedServer(text) ?? ScriptTells.PlantedRedirect(text);
        if (ran is not { } ev)
        {
            return tell is null ? null : new ThreatFinding(RuleId, tell.Name, tell.Category, tell.Score, "Script web : " + tell.Text);
        }

        int score = 0;
        string name = "";
        string title = "";
        var category = ThreatCategory.Script;

        void Consider(int s, string n, string t, ThreatCategory c)
        {
            if (s > score)
            {
                (score, name, title, category) = (s, n, t, c);
            }
        }

        if (tell is not null)
        {
            Consider(tell.Score, tell.Name, tell.Text, tell.Category);
        }

        bool obfuscated;
        try
        {
            obfuscated = MangledName.Count(text.Length > 2_000_000 ? text[..2_000_000] : text) >= ManyMangledNames;
        }
        catch (RegexMatchTimeoutException)
        {
            obfuscated = false;
        }

        // Adresses absentes du texte du script : camouflage, quelle que soit la façon dont les noms sont brouillés.
        obfuscated |= HidesItsAddresses(text, ev.Urls);
        bool describesPc = ev.Report.Events.Any(e => e.Kind is "send" or "fetch" &&
            FakePcMarks.Any(m => (e.Detail + " " + e.Text).Contains(m, StringComparison.OrdinalIgnoreCase)));
        bool online = ev.Urls.Count > 0;
        if (obfuscated && ev.Report.Events.Any(e => e.Kind == "send" && e.Text is { } asked && ChainCall.IsMatch(asked)))
        {
            Consider(85, "Rempart:Script/EtherHiding", "va chercher son code dans une chaîne de blocs (cryptomonnaie), par des adresses cachées", ThreatCategory.Downloader);
        }

        var saved = ev.Files.Select(f => Path.GetFileName(f.Path)).Where(n => n.Length > 2).ToList();

        if (ev.Clipboard.Any(c => PastedCommand.IsMatch(c)))
        {
            Consider(85, "Rempart:Script/PastedCommand", "place une commande dans le presse-papiers (fausse vérification à coller dans Windows)", ThreatCategory.Trojan);
        }

        if (ev.RunsRemoteCode)
        {
            // Une page web charge couramment du code d'ailleurs (bibliothèques) : seul un programme Node, ou une page camouflée, est jugé dessus.
            bool page = ev.Report.World == "browser";
            Consider(!page ? 85 : obfuscated ? 70 : 0, "Rempart:Script/RemoteCode", "exécute du code reçu d'une adresse Internet", ThreatCategory.Backdoor);
        }

        if (ev.Secrets.Count > 0 && online)
        {
            Consider(85, "Rempart:Script/Stealer", "lit des mots de passe ou des portefeuilles puis se connecte à Internet", ThreatCategory.Infostealer);
        }

        if (describesPc && (ev.Commands.Count > 0 || ev.Code.Count > 0 || ev.Persistence.Count > 0))
        {
            Consider(obfuscated ? 85 : 70, "Rempart:Script/Backdoor", "envoie la description du PC à une adresse Internet et lance des commandes", ThreatCategory.Backdoor);
        }

        if (online && saved.Count > 0 && ev.Commands.Any(c => saved.Any(n => c.Contains(n, StringComparison.OrdinalIgnoreCase))))
        {
            // L'installation d'un outil Node fait pareil dans son propre dossier ; dans Temp ou AppData, c'est le geste d'un virus.
            bool tucked = obfuscated || ev.Files.Any(f => f.Path.Contains("\\AppData\\", StringComparison.OrdinalIgnoreCase) ||
                                                          f.Path.Contains("\\Users\\Public\\", StringComparison.OrdinalIgnoreCase));
            Consider(tucked ? 70 : 50, "Rempart:Script/Downloader", "télécharge un fichier, l'enregistre puis le lance", ThreatCategory.Downloader);
        }

        if (obfuscated && (online || ev.Commands.Count > 0 || ev.Secrets.Count > 0))
        {
            Consider(65, "Rempart:Script/Obfuscated.Launcher", "script camouflé qui se connecte à Internet ou lance des commandes", ThreatCategory.Script);
        }

        if (describesPc)
        {
            Consider(50, "Rempart:Script/Profiler", "envoie la description du PC à une adresse Internet", ThreatCategory.Infostealer);
        }

        if (score == 0)
        {
            return null;
        }

        var parts = new List<string> { $"Script ({(ev.Report.World == "browser" ? "page web" : "Node.js")}) : {title}" };
        if (ev.Summary() is { Length: > 0 } seen)
        {
            parts.Add("exécuté dans le bac à sable : " + seen);
        }

        return new ThreatFinding(RuleId, name, category, score, string.Join(" · ", parts));
    }

    /// <summary>Noms que seuls des scripts qui téléchargent, lancent ou chargent du code ont besoin de citer.</summary>
    private static readonly Regex SensitiveName = new(
        U(@"reflec{~}tion|assem{~}bly|virtual{~}alloc|marsh{~}al|web{~}client|httpcl{~}ient|webreq{~}uest|download{~}string|diagnostics\.{~}process|script{~}block|am{~}si|microsoft\.win32\.{~}registry|currentversion\\{~}run|scheduledtas{~}k|cryptography|https?://|\.exe\b|invoke-{~}|get{~}procaddress"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>Contenu encodé assez gros pour être un programme ou un script complet (et non une icône ou une clé).</summary>
    private const int CarriedPayloadChars = 4000;

    private static ThreatFinding? Judge(UnfoldResult unfold, ScriptLanguage lang, ScriptCapability all, ScriptCapability hidden, bool host,
        EmulationEvidence? emulation, Context context)
    {
        bool wsh = lang == ScriptLanguage.VBScript || (lang == ScriptLanguage.JScript && host);
        bool ps = lang is ScriptLanguage.PowerShell or ScriptLanguage.Unknown;
        bool batch = lang == ScriptLanguage.Batch;
        const ScriptCapability Acting = ScriptCapability.Launch | ScriptCapability.DynamicCode | ScriptCapability.InMemory;
        const ScriptCapability Serious = Acting | ScriptCapability.Download | ScriptCapability.Persist;
        bool acts = (all & Acting) != 0;
        bool hiddenSerious = (hidden & Serious) != 0;
        int techniques = unfold.Techniques.Count;
        // Échappements, variables et rembourrage existent aussi dans du code ordinaire : un vrai camouflage en demande un autre.
        int strong = unfold.Techniques.Count(t => !WeakTechniques.Contains(t));
        bool obfuscated = strong > 0;

        int score = 0;
        string name = "";
        string title = "";
        ThreatCategory category = ThreatCategory.Script;

        void Consider(int s, string n, string t, ThreatCategory c)
        {
            if (s > score)
            {
                score = s;
                name = n;
                title = t;
                category = c;
            }
        }

        if (unfold.Programs.Count > 0)
        {
            Consider(wsh || batch || (ps && acts) ? 85 : ps ? 60 : 45, "Rempart:Script/Dropper",
                unfold.Programs.Count > 1 ? "programmes Windows cachés à l'intérieur" : "programme Windows caché à l'intérieur", ThreatCategory.Dropper);
        }

        string? seen = null;
        if (emulation is { } ev && wsh)
        {
            // Ce que le script a fait, exécuté dans le bac à sable : des gestes, plus des intentions.
            seen = ev.Summary();
            if (ev.Programs.Any())
            {
                Consider(85, "Rempart:Script/Dropper", "dépose un programme Windows sur le disque", ThreatCategory.Dropper);
            }

            if (ev.Report.Events.Any(e => e.Kind == "remote"))
            {
                Consider(80, "Rempart:Script/RemoteScriptlet", "charge et exécute un script hébergé sur Internet", ThreatCategory.Downloader);
            }

            if (ev.CopiesSelf && ev.Persistence.Count > 0)
            {
                Consider(80, "Rempart:Script/SelfInstall", "se recopie et s'inscrit au démarrage de Windows", ThreatCategory.Trojan);
            }

            bool describesPc = ev.Report.Events.Any(e => e.Kind is "send" or "fetch" &&
                FakePcMarks.Any(m => (e.Detail + " " + e.Text).Contains(m, StringComparison.OrdinalIgnoreCase)));
            if (describesPc)
            {
                bool settles = ev.Persistence.Count > 0 || ev.CopiesSelf || ev.Code.Count > 0 || ev.Commands.Count > 0;
                Consider(settles ? 85 : 70, "Rempart:Script/Backdoor",
                    settles ? "envoie la description du PC à une adresse Internet et attend ses ordres" : "envoie la description du PC à une adresse Internet",
                    ThreatCategory.Backdoor);
            }

            var saved = ev.Files.Select(f => Path.GetFileName(f.Path)).Where(n => n.Length > 2).ToList();
            if (ev.Urls.Count > 0 && saved.Count > 0 &&
                ev.Commands.Any(c => saved.Any(n => c.Contains(n, StringComparison.OrdinalIgnoreCase))))
            {
                Consider(70, "Rempart:Script/Downloader", "télécharge un fichier, l'enregistre puis le lance", ThreatCategory.Downloader);
            }
        }

        if (wsh && hiddenSerious && acts)
        {
            Consider(85, "Rempart:Script/HiddenLoader", "commandes cachées", ThreatCategory.Downloader);
        }

        if ((ps || batch) && hiddenSerious && acts && (hidden & (ScriptCapability.Download | ScriptCapability.InMemory | ScriptCapability.DynamicCode | ScriptCapability.Launch)) != 0)
        {
            Consider(80, "Rempart:Script/HiddenLoader", "commandes cachées", ThreatCategory.Downloader);
        }

        if (wsh && obfuscated && all.HasFlag(ScriptCapability.Launch) &&
            (all & (ScriptCapability.Download | ScriptCapability.WriteFile | ScriptCapability.DynamicCode | ScriptCapability.Hide | ScriptCapability.Persist)) != 0)
        {
            Consider(70, "Rempart:Script/Obfuscated.Launcher", "script camouflé qui lance des commandes", ThreatCategory.Script);
        }

        // PowerShell qui télécharge puis charge un programme directement en mémoire (sans fichier sur le disque), même en clair.
        if (ps && all.HasFlag(ScriptCapability.Download) && all.HasFlag(ScriptCapability.InMemory))
        {
            Consider(70, "Rempart:Script/FilelessLoader", "télécharge un programme et le charge directement en mémoire", ThreatCategory.Downloader);
        }

        if (ps && techniques >= 2 && strong >= 1 && (all & (ScriptCapability.DynamicCode | ScriptCapability.InMemory)) != 0 &&
            (all & (ScriptCapability.Download | ScriptCapability.WriteFile | ScriptCapability.Launch)) != 0)
        {
            Consider(65, "Rempart:Script/Obfuscated.Loader", "script camouflé qui exécute du code fabriqué", ThreatCategory.Script);
        }

        if (wsh && all.HasFlag(ScriptCapability.Launch | ScriptCapability.Persist | ScriptCapability.SelfCopy))
        {
            Consider(60, "Rempart:Script/SelfInstall", "se recopie et s'inscrit au démarrage", ThreatCategory.Trojan);
        }

        if (wsh && all.HasFlag(ScriptCapability.Launch | ScriptCapability.Download) &&
            (all & (ScriptCapability.WriteFile | ScriptCapability.Hide | ScriptCapability.Persist | ScriptCapability.SelfCopy)) != 0)
        {
            Consider(50, "Rempart:Script/Downloader", "télécharge puis lance", ThreatCategory.Downloader);
        }

        if (wsh && unfold.Padding && acts)
        {
            Consider(45, "Rempart:Script/Padded", "script gonflé de code inutile", ThreatCategory.Script);
        }

        // Gonflé de code inutile, sans fenêtre, et qui se recopie ailleurs : ce qu'il lance est trop bien caché pour se lire, mais un
        // script honnête n'a aucune raison de réunir ces trois précautions (labo du 18/12 : deux scripts de 300 et 700 Ko, muets).
        if ((wsh || batch) && unfold.Padding && all.HasFlag(ScriptCapability.Hide | ScriptCapability.SelfCopy))
        {
            Consider(70, "Rempart:Script/Padded.SelfCopy", "script gonflé de code inutile, qui travaille sans fenêtre et se recopie", ThreatCategory.Dropper);
        }

        // Mots écrits en piochant leurs lettres une à une dans un texte mélangé : rien d'honnête ne s'écrit ainsi.
        if (unfold.Picked >= 3)
        {
            Consider(hiddenSerious || unfold.Picked >= 8 ? 85 : 75, "Rempart:Script/Obfuscated.Picked",
                $"cache {unfold.Picked} de ses mots en piochant leurs lettres une à une dans un texte mélangé", ThreatCategory.Script);
        }

        if (context.Precise is { } precise)
        {
            Consider(precise.Score, precise.Name, precise.Text, precise.Category);
        }

        if (context.Free is { } free)
        {
            Consider(free.Score, free.Name, free.Text, free.Category);
        }

        // Script qui transporte un gros contenu encodé, le décode, l'enregistre ou le charge, puis l'exécute : le contenu
        // peut être chiffré (illisible pour l'analyse), le geste, lui, est celui d'un déposeur.
        if ((wsh || ps || batch) && context.Base64Run >= CarriedPayloadChars && all.HasFlag(ScriptCapability.Decode) &&
            (all & (ScriptCapability.WriteFile | ScriptCapability.InMemory)) != 0 &&
            (all & (ScriptCapability.Launch | ScriptCapability.InMemory | ScriptCapability.DynamicCode)) != 0)
        {
            Consider(75, "Rempart:Script/Dropper", "transporte un gros contenu encodé, le décode puis l'enregistre ou l'exécute", ThreatCategory.Dropper);
        }

        // Télécharge une archive, la décompresse puis lance ce qu'elle contient, dans un dossier de l'utilisateur ou sans
        // fenêtre : déposeur en clair (procédé des fausses vérifications et des faux correctifs). PowerShell seulement s'il
        // se cache ou s'inscrit au démarrage (les scripts d'installation ordinaires téléchargent et décompressent aussi).
        bool covert = (all & (ScriptCapability.Hide | ScriptCapability.Persist | ScriptCapability.SelfCopy)) != 0;
        if (all.HasFlag(ScriptCapability.Download | ScriptCapability.Unpack | ScriptCapability.Launch) &&
            ((wsh || batch) && (covert || context.UserFolder) || ps && covert))
        {
            Consider(70, "Rempart:Script/Downloader", "télécharge une archive, la décompresse puis lance son contenu", ThreatCategory.Downloader);
        }

        // Page HTA (ouverte par mshta, sans aucune des protections d'un navigateur) : télécharger puis écrire ou lancer n'y a pas
        // d'usage ordinaire, et une page de quelques lignes qui ne fait qu'écrire un fichier est un déposeur.
        if (context.Hta)
        {
            if (context.RemoteScript)
            {
                Consider(70, "Rempart:Script/Hta.RemoteScript", "page HTA qui va chercher son script sur Internet", ThreatCategory.Downloader);
            }

            if (all.HasFlag(ScriptCapability.Download) &&
                (all & (ScriptCapability.WriteFile | ScriptCapability.Launch | ScriptCapability.DynamicCode)) != 0)
            {
                Consider(70, "Rempart:Script/Hta.Downloader", "page HTA qui télécharge puis enregistre ou lance", ThreatCategory.Downloader);
            }

            if (context.Length <= TinyHtaChars && (all & (ScriptCapability.WriteFile | ScriptCapability.Launch)) != 0)
            {
                Consider(40, "Rempart:Script/Hta.Dropper", "page HTA de quelques lignes qui écrit des fichiers ou lance des commandes", ThreatCategory.Script);
            }
        }

        // Contenu encodé coupé en dizaines de morceaux (souvent mélangés, puis remis dans l'ordre) : aucun morceau n'est assez long
        // pour se remarquer, mais le script les recolle, les décode et les exécute.
        if (context.EncodedPieces > 0 && all.HasFlag(ScriptCapability.Decode) && (all & (ScriptCapability.DynamicCode | ScriptCapability.InMemory)) != 0)
        {
            Consider(context.Xor || context.RawAddress ? 85 : 80, "Rempart:Script/ShuffledPayload",
                $"transporte un contenu encodé coupé en {context.EncodedPieces} morceaux, les recolle puis exécute le résultat", ThreatCategory.Dropper);
        }

        // Textes chiffrés octet par octet : un logiciel honnête n'a aucune raison de cacher le nom des fonctions qu'il appelle.
        if (unfold.Deciphered.Count >= 3)
        {
            int sensitive = unfold.Deciphered.Count(s => SensitiveName.IsMatch(s));
            Consider(sensitive >= 2 || (unfold.Deciphered.Count >= 10 && hiddenSerious) ? 80 : 65, "Rempart:Script/Obfuscated.Xor",
                $"cache {unfold.Deciphered.Count} de ses textes en les chiffrant octet par octet", ThreatCategory.Script);
        }
        else if (context.DisguisedNumbers && (wsh || ps || batch))
        {
            Consider(70, "Rempart:Script/Obfuscated.Numbers", "écrit des centaines de nombres sous forme de calculs, pour cacher ce qu'ils contiennent", ThreatCategory.Script);
        }

        // Code PowerShell bâti morceau par morceau par un script d'un autre langage.
        if (wsh && unfold.Pieces >= 8 && unfold.Layers.Any(l => l.Language == ScriptLanguage.PowerShell && l.Text.Length >= 200))
        {
            Consider(strong > 0 ? 85 : 60, "Rempart:Script/HiddenPowerShell", "cache un script PowerShell, écrit morceau par morceau", ThreatCategory.Downloader);
        }

        if (context.Cloud is { } cloud)
        {
            Consider(cloud.Score, cloud.Name, cloud.Text, cloud.Category);
        }

        if (context.Disguise is { } disguise)
        {
            Consider(disguise.Started ? 85 : 60, "Rempart:Script/DisguisedProgram",
                disguise.Started ? "transforme une image ou un document en programme, puis le lance" : "transforme une image ou un document en programme", ThreatCategory.Dropper);
        }

        if (context.HiddenHosts > 0 && all.HasFlag(ScriptCapability.Download) && acts)
        {
            Consider(context.HiddenHosts >= 2 ? 75 : 60, "Rempart:Script/HiddenAddresses", "cache les adresses des sites d'où il télécharge ce qu'il lance", ThreatCategory.Downloader);
        }

        if (context.Junk && (wsh || ps || batch))
        {
            Consider(70, "Rempart:Script/Obfuscated.Junk", "code noyé sous des calculs et des commandes qui ne servent à rien", ThreatCategory.Script);
        }

        if (batch && all.HasFlag(ScriptCapability.Launch | ScriptCapability.Download) && (covert || context.UserFolder))
        {
            Consider(50, "Rempart:Script/Downloader", "télécharge puis lance", ThreatCategory.Downloader);
        }

        if (score == 0)
        {
            return null;
        }

        // Explication : « Script Windows (JScript) : commandes cachées · procédés : … · une fois déplié : … · … »
        var parts = new List<string>
        {
            lang == ScriptLanguage.Unknown ? "Script : " + title : $"Script {(wsh ? "Windows " : "")}({LanguageName(lang)}) : {title}"
        };
        if (techniques > 0)
        {
            parts.Add("procédés : " + string.Join(", ", unfold.Techniques));
        }

        string what = Describe(all);
        if (what.Length > 0)
        {
            parts.Add((hidden != ScriptCapability.None ? "une fois déplié : " : "ce qu'il fait : ") + what);
        }

        if (hiddenSerious)
        {
            parts.Add("rien de cela n'apparaît en clair dans le fichier");
        }

        if (seen is { Length: > 0 })
        {
            parts.Add("exécuté dans le bac à sable : " + seen);
        }

        if (unfold.Partial)
        {
            parts.Add("dépliage partiel (fichier très long)");
        }

        return new ThreatFinding(RuleId, name, category, score, string.Join(" · ", parts));
    }
}
