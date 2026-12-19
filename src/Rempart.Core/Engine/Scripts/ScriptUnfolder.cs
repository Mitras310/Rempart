using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace Rempart.Core.Engine.Scripts;

public enum ScriptLanguage
{
    Unknown,
    JScript,
    VBScript,
    PowerShell,
    Batch,

    /// <summary>JavaScript de navigateur ou de Node.js (bibliothèques, applications) : pas un script Windows Script Host.</summary>
    WebScript
}

/// <summary>Texte caché retrouvé dans un script (contenu décodé, chaîne reconstituée).</summary>
public sealed record UnfoldedLayer(string Text, ScriptLanguage Language, string How, int Depth);

public sealed class UnfoldResult
{
    public ScriptLanguage Language { get; set; }

    /// <summary>Code sans commentaires, chaînes reconstituées remises en place (minuscules non imposées).</summary>
    public string Normalized { get; set; } = "";

    public List<UnfoldedLayer> Layers { get; } = new();

    /// <summary>Programmes Windows (MZ/PE) trouvés encodés dans le script.</summary>
    public List<byte[]> Programs { get; } = new();

    /// <summary>Lignes de commande qui n'apparaissent pas telles quelles dans le fichier (reconstituées ou décodées).</summary>
    public List<string> Commands { get; } = new();

    /// <summary>Procédés de camouflage reconnus (au-delà d'un usage ordinaire).</summary>
    public SortedSet<string> Techniques { get; } = new(StringComparer.Ordinal);

    /// <summary>Textes écrits chiffrés, octet par octet (« 0x8D,(100+67),… » et une opération XOR), remis en clair.</summary>
    public List<string> Deciphered { get; } = new();

    /// <summary>Nombre de mots écrits en piochant leurs lettres, une à une, dans un texte mélangé.</summary>
    public int Picked { get; set; }

    /// <summary>Plus grand nombre de morceaux recollés dans une même variable.</summary>
    public int Pieces { get; set; }

    public bool Padding { get; set; }

    /// <summary>Dépliage arrêté avant la fin (taille ou temps) : le résultat est partiel.</summary>
    public bool Partial { get; set; }

    public int Steps { get; set; }
}

/// <summary>
/// « Déplieur » du cerveau des scripts : défait, sans rien exécuter, les camouflages courants des scripts Windows
/// (JScript, VBScript, PowerShell, Batch) — morceaux de texte recollés, codes de caractères, Base64, texte inversé,
/// caractères parasites, variables accumulées, fragments de variables Batch — pour que les règles voient, dès l'arrivée du
/// fichier, ce que Windows (AMSI) ne montrerait qu'au lancement. Les motifs sensibles sont coupés par « {~} ».
/// </summary>
public static partial class ScriptUnfolder
{
    public const int MaxDepth = 3;
    private const long MaxLiteralChars = 24L * 1024 * 1024;

    /// <summary>Taille maximale du code déplié rendu au reste de l'analyse.</summary>
    private const int MaxExpandedChars = 32 * 1024 * 1024;

    /// <summary>Longueur écrite pour une longue chaîne déjà écrite une fois en entier.</summary>
    private const int RepeatedChars = 256;
    private const int MaxLayers = 16;
    private const int MaxPrograms = 4;
    private const int MaxCommands = 24;
    private static readonly TimeSpan RegexBudget = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan TotalBudget = TimeSpan.FromSeconds(4);

    public const string TConcat = "texte découpé en morceaux";
    public const string TCharCodes = "codes de caractères";
    public const string TBase64 = "Base64";
    public const string THex = "hexadécimal";
    public const string TReverse = "texte inversé";
    public const string TMarkers = "caractères parasites retirés";
    public const string TVariables = "texte réparti dans des variables";
    public const string TEscapes = "séquences d'échappement";
    public const string TCompressed = "contenu compressé";
    public const string TBatch = "commandes reconstituées par fragments de variables";
    public const string TCarets = "caractères d'échappement insérés dans les commandes";
    public const string TPadding = "rembourrage (code inutile en masse)";
    public const string TFormat = "texte réordonné";
    public const string TStride = "texte gardé un caractère sur plusieurs";
    public const string TXor = "texte chiffré octet par octet";
    public const string TPicked = "lettres piochées une à une dans un texte mélangé";

    private static string U(string masked) => masked.Replace("{~}", "", StringComparison.Ordinal);

    // ------------------------------------------------------------------ Langage

    public static ScriptLanguage Detect(string text, string extension)
    {
        var language = extension.ToLowerInvariant() switch
        {
            ".ps1" or ".psm1" or ".psd1" => ScriptLanguage.PowerShell,
            ".vbs" or ".vbe" => ScriptLanguage.VBScript,
            ".bat" or ".cmd" => ScriptLanguage.Batch,
            ".mjs" or ".cjs" => ScriptLanguage.WebScript,
            ".js" or ".jse" => LooksLikeWebScript(text) ? ScriptLanguage.WebScript : ScriptLanguage.JScript,
            ".hta" or ".wsf" or ".wsh" or ".sct" => ScriptLanguage.JScript,
            ".html" or ".htm" or ".svg" => ScriptLanguage.WebScript,
            _ => Guess(text, ScriptLanguage.Unknown)
        };

        // Le contenu l'emporte sur le nom quand il est sans équivoque : un fichier de commandes Batch nommé « .ps1 » (mauvais
        // type annoncé, fichier à renommer) reste un fichier de commandes Batch, et c'est comme tel qu'il faut le lire.
        return language is ScriptLanguage.PowerShell or ScriptLanguage.Unknown && LooksLikeBatch(text) ? ScriptLanguage.Batch : language;
    }

    /// <summary>Extension sous laquelle lire un script : celle de son vrai langage quand le contenu contredit le nom.</summary>
    public static string EffectiveExtension(string text, string extension)
    {
        string ext = extension.ToLowerInvariant();
        return ext is ".ps1" or ".psm1" or ".psd1" or "" or ".txt" && LooksLikeBatch(text) ? ".bat" : ext;
    }

    private static readonly string[] BatchMarkers =
    {
        "exit /b", "goto :", "if errorlevel", "%~dp0", "%~f0", "%~nx0", "%~n0", "setlocal", "cd /d ", "if not exist ", "if exist ",
        "@echo", "enabledelayedexpansion", " nul", "^|", "\r\nset ", "\nset ", "\r\n:", "\n:", "%errorlevel%"
    };

    [GeneratedRegex(@"%%[a-z]\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BatchLoopVariable();

    /// <summary>
    /// Fichier de commandes Batch reconnaissable : « @echo off » sur sa première ligne utile, ou au moins trois tournures propres
    /// à Batch (« exit /b », « %%a », « if errorlevel »…) dans un texte où PowerShell n'a presque pas de variables.
    /// </summary>
    public static bool LooksLikeBatch(string text)
    {
        string head = text.Length > 64_000 ? text[..64_000] : text;
        string first = "";
        foreach (string line in head.Split('\n', 64))
        {
            string t = line.Trim().TrimStart('﻿');
            if (t.Length > 0)
            {
                first = t.ToLowerInvariant();
                break;
            }
        }

        if (first.StartsWith("@echo off", StringComparison.Ordinal) || first.StartsWith("@echo on", StringComparison.Ordinal) ||
            first is "echo off" or "@setlocal" || first.StartsWith("@setlocal ", StringComparison.Ordinal))
        {
            return true;
        }

        string lower = head.ToLowerInvariant();
        int markers = BatchMarkers.Count(m => lower.Contains(m, StringComparison.Ordinal)) + (BatchLoopVariable().IsMatch(head) ? 2 : 0);
        return markers >= 3 && Count(lower, "$") < 4;
    }

    /// <summary>
    /// Objets de Windows Script Host, en mot entier (« pwsh.exe » n'est pas « WSH. ») ; GetObject et CreateObject seulement avec
    /// un nom d'objet entre guillemets (« getObject(key) » est une fonction ordinaire de JavaScript).
    /// </summary>
    private static readonly Regex WshMarker = new(
        @"(?<![\w$])(?:wscript\s*[.\[]|activexobject\s*\()|(?<![\w$.])(?:wsh\s*\.|(?:getobject|createobject)\s*\(\s*[\x22'])",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexBudget);

    private static readonly string[] WebMarkers =
    {
        "require(", "module.exports", "exports.", "__webpack", "define(", "document.", "window.", "process.env", "globalthis",
        "navigator.", "addeventlistener(", "import(", "export default", "export function", "export const", "use strict",
        "export{", "import{", "export *", "import.meta", "process.getbuiltinmodule", "process.mainmodule"
    };

    /// <summary>Marques propres à Node et aux bundles web (absentes des scripts Windows Script Host, où elles n'existent pas).</summary>
    private static readonly string[] NodeMarkers = { "__webpack", "module.exports", "exports.", "require(", "process.env", "__dirname" };

    /// <summary>
    /// JavaScript de navigateur ou de Node (bundle, bibliothèque) plutôt que script Windows Script Host. Un gros bundle peut
    /// citer un objet Windows Script Host dans une chaîne (outil qui fabrique un petit script) : il reste un bundle quand les
    /// marques de Node l'emportent très largement.
    /// </summary>
    public static bool LooksLikeWebScript(string text) => Classify(text) == JsFamily.Web;

    /// <summary>Le texte (déplié ou non) utilise-t-il un objet de Windows Script Host ? Sans eux, un JScript ne peut rien lancer.</summary>
    public static bool HasWshObjects(string text)
    {
        try
        {
            return WshMarker.IsMatch(text);
        }
        catch (RegexMatchTimeoutException)
        {
            return true;
        }
    }

    /// <summary>
    /// Script Windows Script Host reconnaissable en clair (objet WScript, ActiveXObject…). Un script dont ces objets sont
    /// eux-mêmes camouflés n'en a pas : c'est le dépliage qui les fait apparaître.
    /// </summary>
    public static bool LooksLikeWshScript(string text) => Classify(text) == JsFamily.Wsh;

    private enum JsFamily { Unknown, Web, Wsh }

    private static JsFamily Classify(string text)
    {
        int wsh = 0;
        try
        {
            for (var m = WshMarker.Match(text); m.Success && wsh < 100; m = m.NextMatch())
            {
                wsh++;
            }
        }
        catch (RegexMatchTimeoutException)
        {
            wsh = Math.Max(wsh, 1);
        }

        if (wsh == 0)
        {
            foreach (string m in WebMarkers)
            {
                if (text.Contains(m, StringComparison.OrdinalIgnoreCase))
                {
                    return JsFamily.Web;
                }
            }

            return JsFamily.Unknown;
        }

        int node = 0;
        foreach (string m in NodeMarkers)
        {
            for (int i = text.IndexOf(m, StringComparison.OrdinalIgnoreCase); i >= 0 && node < 2_000; i = text.IndexOf(m, i + m.Length, StringComparison.OrdinalIgnoreCase))
            {
                node++;
            }
        }

        return node >= 50 && node >= 20 * wsh ? JsFamily.Web : JsFamily.Wsh;
    }

    private static ScriptLanguage Guess(string text, ScriptLanguage fallback)
    {
        string head = text.Length > 200_000 ? text[..200_000] : text;
        string lower = head.ToLowerInvariant();
        int ps = Count(lower, "$") > 3 ? 2 : 0;
        ps += lower.Contains("-join") || lower.Contains("new-object") || lower.Contains("$env:") || lower.Contains("[system.") ||
              lower.Contains("invoke-") || lower.Contains("-replace") || lower.Contains("::") ? 2 : 0;
        // Commandes et comparaisons propres à PowerShell : le mot « function » ne suffit plus à y voir du JavaScript.
        ps += ps > 0 && PowerShellOnly().IsMatch(lower) ? 2 : 0;
        int vbs = lower.Contains("createobject(") || lower.Contains("dim ") || lower.Contains("end sub") || lower.Contains("end function") ||
                  lower.Contains(" then") ? 3 : 0;
        int js = lower.Contains("var ") || lower.Contains("function") || lower.Contains("activexobject") || lower.Contains("=>") ? 3 : 0;
        int bat = lower.Contains("@echo off") || lower.Contains("\nset ") || lower.StartsWith("set ", StringComparison.Ordinal) ||
                  lower.Contains("%~") || lower.Contains("goto ") ? 3 : 0;
        int best = Math.Max(Math.Max(ps, vbs), Math.Max(js, bat));
        if (best == 0)
        {
            return fallback;
        }

        return best == js ? ScriptLanguage.JScript : best == vbs ? ScriptLanguage.VBScript : best == ps ? ScriptLanguage.PowerShell : ScriptLanguage.Batch;
    }

    [GeneratedRegex(@"\$\w+\s+-(?:lt|le|gt|ge|eq|ne|band|bxor)\s|\[(?:string|int|byte|char|long)(?:\[\])?\]\s*\$|\b(?:add-type|write-host|write-output|start-process|start-sleep|get-itemproperty|get-content|set-content|out-null)\b",
        RegexOptions.CultureInvariant)]
    private static partial Regex PowerShellOnly();

    private static int Count(string s, string what)
    {
        int n = 0;
        for (int i = s.IndexOf(what, StringComparison.Ordinal); i >= 0 && n < 1000; i = s.IndexOf(what, i + what.Length, StringComparison.Ordinal))
        {
            n++;
        }

        return n;
    }

    // ------------------------------------------------------------------ Point d'entrée

    public static UnfoldResult Unfold(string text, string extension)
    {
        try
        {
            return UnfoldAll(text, extension);
        }
        catch (Exception ex) when (ex is ArgumentException or OutOfMemoryException or RegexMatchTimeoutException or InvalidOperationException or OverflowException or FormatException)
        {
            // Script fabriqué pour épuiser l'analyse : jugé sur son texte brut, jamais laissé sans examen.
            return new UnfoldResult { Language = Detect(text, extension), Normalized = text, Partial = true };
        }
    }

    private static UnfoldResult UnfoldAll(string text, string extension)
    {
        var language = Detect(text, extension);
        var result = new UnfoldResult { Language = language };
        if (language == ScriptLanguage.WebScript)
        {
            result.Normalized = text;
            return result;
        }

        var run = new Run(result);
        string ext = extension.ToLowerInvariant();
        if (ext is ".hta" or ".wsf" or ".wsh" or ".sct")
        {
            // Conteneurs Windows Script Host : chaque bloc <script> dans son langage.
            var sb = new StringBuilder();
            bool any = false;
            foreach (var (attributes, body) in ScriptBlocks(text))
            {
                any = true;
                var lang = attributes.Contains("vbs", StringComparison.OrdinalIgnoreCase) ? ScriptLanguage.VBScript : ScriptLanguage.JScript;
                sb.Append(UnfoldCore(run, body, lang, 0, isTop: true)).Append('\n');
            }

            result.Normalized = any ? sb.ToString() : UnfoldCore(run, text, ScriptLanguage.JScript, 0, isTop: true);
        }
        else
        {
            result.Normalized = UnfoldCore(run, text, language == ScriptLanguage.Unknown ? ScriptLanguage.PowerShell : language, 0, isTop: true);
        }

        run.Finish();
        return result;
    }

    /// <summary>Blocs JavaScript d'une page HTA (mshta les exécute) ; vide si la page n'en a pas (VBScript seulement).</summary>
    internal static string HtaJavaScript(string text)
    {
        var sb = new StringBuilder();
        foreach (var (attributes, body) in ScriptBlocks(text.Length > 4_000_000 ? text[..4_000_000] : text))
        {
            if (!attributes.Contains("vbs", StringComparison.OrdinalIgnoreCase) && body.Trim().Length > 0)
            {
                sb.Append(body).Append("\n;\n");
            }
        }

        return sb.ToString();
    }

    /// <summary>La page HTA va-t-elle chercher son script à une adresse Internet ?</summary>
    internal static bool HtaLoadsRemoteScript(string text)
    {
        // Balise par balise, en avançant toujours : des milliers de « <script » jamais refermés prenaient des minutes à un seul motif.
        for (int at = text.IndexOf("<script", StringComparison.OrdinalIgnoreCase); at >= 0;)
        {
            int end = text.IndexOf('>', at);
            end = end < 0 ? text.Length : end;
            if (RemoteSource().IsMatch(text.AsSpan(at, end - at)))
            {
                return true;
            }

            at = end < text.Length ? text.IndexOf("<script", end, StringComparison.OrdinalIgnoreCase) : -1;
        }

        return false;
    }

    [GeneratedRegex(@"\bsrc\s*=\s*(?:[""']\s*)?(?:https?:)?//", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RemoteSource();

    /// <summary>
    /// Blocs « &lt;script …&gt; … &lt;/script&gt; » d'une page, dans l'ordre. Lus en avançant toujours : une balise jamais refermée,
    /// répétée des milliers de fois, faisait relire toute la page à chaque fois.
    /// </summary>
    internal static IEnumerable<(string Attributes, string Body)> ScriptBlocks(string text)
    {
        const string Open = "<script";
        for (int at = text.IndexOf(Open, StringComparison.OrdinalIgnoreCase); at >= 0;)
        {
            int after = at + Open.Length;
            if (after < text.Length && (char.IsLetterOrDigit(text[after]) || text[after] == '_'))
            {
                at = text.IndexOf(Open, after, StringComparison.OrdinalIgnoreCase); // « <scripting » n'est pas une balise de script
                continue;
            }

            int start = text.IndexOf('>', after);
            if (start < 0 || ScriptEnd().Match(text, start + 1) is not { Success: true } end)
            {
                yield break; // plus aucune balise complète ensuite
            }

            yield return (text[after..start], text[(start + 1)..end.Index]);
            at = text.IndexOf(Open, end.Index + end.Length, StringComparison.OrdinalIgnoreCase);
        }
    }

    [GeneratedRegex(@"</script\s*>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ScriptEnd();

    /// <summary>Compteurs partagés par tout le dépliage d'un fichier (couches comprises).</summary>
    private sealed class Run
    {
        public Run(UnfoldResult result) => Result = result;

        public UnfoldResult Result { get; }

        public Stopwatch Clock { get; } = Stopwatch.StartNew();

        public long LiteralChars;
        public int ConcatMerges;
        public long ConcatPieceChars;
        public int CharCodes;
        public int Escapes;
        public int MarkerEdits;
        public int Reversals;
        public int Formats;
        public int Accumulations;
        public int FragmentVariables;
        public int BatchExpansions;
        public int Carets;
        public int Strides;
        public int Picked;
        public readonly HashSet<string> Seen = new(StringComparer.Ordinal);

        public bool OutOfTime => Clock.Elapsed > TotalBudget;

        public void Finish()
        {
            var t = Result.Techniques;
            if (ConcatMerges >= 40 && ConcatPieceChars / Math.Max(1, ConcatMerges) <= 8)
            {
                t.Add(TConcat);
            }

            if (CharCodes >= 12)
            {
                t.Add(TCharCodes);
            }

            if (Escapes >= 24)
            {
                t.Add(TEscapes);
            }

            if (MarkerEdits > 0)
            {
                t.Add(TMarkers);
            }

            if (Reversals > 0)
            {
                t.Add(TReverse);
            }

            if (Formats > 0)
            {
                t.Add(TFormat);
            }

            if (Accumulations >= 8 || FragmentVariables >= 20)
            {
                t.Add(TVariables);
            }

            if (BatchExpansions >= 12)
            {
                t.Add(TBatch);
            }

            if (Carets >= 12)
            {
                t.Add(TCarets);
            }

            if (Strides > 0)
            {
                t.Add(TStride);
            }

            if (Result.Deciphered.Count >= 3)
            {
                t.Add(TXor);
            }

            if (Picked >= 2)
            {
                t.Add(TPicked);
            }

            Result.Picked = Picked;
            Result.Pieces = Accumulations;

            if (Result.Padding)
            {
                t.Add(TPadding);
            }
        }
    }

    /// <summary>Contexte d'un texte en cours de dépliage : ses chaînes, remplacées dans le code par des repères.</summary>
    private sealed class Ctx
    {
        public Ctx(Run run) => Run = run;

        public Run Run { get; }

        public List<string> Lits { get; } = new();

        public int Original { get; set; }

        public bool Exhausted { get; set; }

        public static string Ph(int i) => "\u0001" + i.ToString(CultureInfo.InvariantCulture) + "\u0002";

        public int Index(Match m, string group) => int.Parse(m.Groups[group].ValueSpan, CultureInfo.InvariantCulture);

        public string Get(Match m, string group) => Lits[Index(m, group)];

        public string? New(string value)
        {
            if (Run.LiteralChars + value.Length > MaxLiteralChars)
            {
                Exhausted = true;
                return null;
            }

            Run.LiteralChars += value.Length;
            Lits.Add(value);
            return Ph(Lits.Count - 1);
        }

        /// <summary>
        /// Code où chaque repère redevient sa chaîne. Une longue chaîne n'est écrite en entier qu'une fois (ensuite, son début) et
        /// le tout est plafonné : un texte de 600 Ko construit morceau par morceau et cité 20 000 fois demandait 12 Go de mémoire.
        /// </summary>
        public string Expand(string code)
        {
            var sb = new StringBuilder((int)Math.Min(code.Length * 2L, MaxExpandedChars));
            var written = new HashSet<int>();
            int at = 0;
            foreach (Match m in LiteralRef().Matches(code))
            {
                if (sb.Length >= MaxExpandedChars)
                {
                    Run.Result.Partial = true;
                    return sb.ToString();
                }

                sb.Append(code, at, m.Index - at).Append('"');
                at = m.Index + m.Length;
                int i = int.Parse(m.Groups[1].ValueSpan, CultureInfo.InvariantCulture);
                string value = Lits[i];
                sb.Append(value, 0, value.Length <= RepeatedChars || written.Add(i) ? Math.Min(value.Length, MaxExpandedChars) : RepeatedChars).Append('"');
            }

            return sb.Append(code, at, code.Length - at).ToString();
        }
    }

    [GeneratedRegex(@"\x01(\d+)\x02", RegexOptions.CultureInvariant)]
    private static partial Regex LiteralRef();

    private static string UnfoldCore(Run run, string text, ScriptLanguage language, int depth, bool isTop)
    {
        if (language == ScriptLanguage.Batch)
        {
            return UnfoldBatch(run, text, depth, isTop);
        }

        var ctx = new Ctx(run);
        int comments = 0;
        string code = language switch
        {
            ScriptLanguage.VBScript => LexVbs(text, ctx, ref comments),
            ScriptLanguage.PowerShell => LexPs(text, ctx, ref comments),
            _ => LexJs(text, ctx, ref comments)
        };
        ctx.Original = ctx.Lits.Count;

        if (isTop && text.Length >= 64 * 1024)
        {
            run.Result.Padding |= LooksPadded(text, code, comments);
        }

        var transforms = language switch
        {
            ScriptLanguage.VBScript => VbsTransforms.Value,
            ScriptLanguage.PowerShell => PsTransforms.Value,
            _ => JsTransforms.Value
        };

        // Fonctions maison qui ne gardent qu'un caractère sur N de leur argument : leurs appels sont décodés à chaque tour.
        var strides = language == ScriptLanguage.PowerShell ? FindStrideDecoders(code) : null;
        // Fonctions maison qui déchiffrent une liste d'octets (XOR) : leurs appels sont remplacés par le texte en clair.
        if (language == ScriptLanguage.PowerShell)
        {
            code = Deciphered(code, ctx);
        }

        string Step(string c)
        {
            c = Apply(Strided(c, ctx, strides), ctx, transforms);
            string again = Strided(c, ctx, strides);
            return ReferenceEquals(again, c) ? c : Apply(again, ctx, transforms);
        }

        try
        {
            code = Step(code);
            for (int round = 0; round < 3 && !ctx.Exhausted && !run.OutOfTime; round++)
            {
                string next = Propagate(code, ctx, language);
                if (ReferenceEquals(next, code))
                {
                    break;
                }

                code = Step(next);
            }
        }
        catch (RegexMatchTimeoutException)
        {
            run.Result.Partial = true;
        }

        if (ctx.Exhausted || run.OutOfTime)
        {
            run.Result.Partial = true;
        }

        // Chaînes présentes dans le code final : à décoder (Base64, hexadécimal), à lire comme commande ou comme code caché.
        var present = new HashSet<int>();
        foreach (Match m in LiteralRef().Matches(code))
        {
            present.Add(int.Parse(m.Groups[1].ValueSpan, CultureInfo.InvariantCulture));
        }

        foreach (int i in present.OrderBy(i => i))
        {
            if (run.OutOfTime)
            {
                run.Result.Partial = true;
                break;
            }

            string value = ctx.Lits[i];
            bool derived = i >= ctx.Original;
            if (value.Length >= 48 && TryDecode(run, value, depth, language, code))
            {
                continue;
            }

            // Code PowerShell bâti par un autre script, une lettre remplacée partout par un mot parasite (« functiCapsn » pour
            // « function ») : le mot parasite se lit dans les mots connus, le code est remis en clair puis déplié.
            if (derived && language != ScriptLanguage.PowerShell && Unmarked(value) is { } clean)
            {
                run.MarkerEdits++;
                CollectCommands(run, clean);
                AddLayer(run, clean, ScriptLanguage.PowerShell, "texte reconstitué", depth);
                continue;
            }

            if (derived || depth > 0)
            {
                CollectCommands(run, value);
                // « powershell "…" » reconstitué : le script écrit dans la commande est déplié à son tour.
                bool inner = false;
                if (language != ScriptLanguage.PowerShell && value.Length >= 60 && value.Contains(U("power{~}shell"), StringComparison.OrdinalIgnoreCase))
                {
                    foreach (string inline in InlinePowerShell(value).Take(2))
                    {
                        AddLayer(run, inline, ScriptLanguage.PowerShell, "PowerShell écrit dans une commande", depth);
                        inner = true;
                    }
                }

                if (!inner && derived && value.Length >= 60 && LooksLikeCode(value))
                {
                    AddLayer(run, value, Guess(value, language), "texte reconstitué", depth);
                }
            }
        }

        string normalized = ctx.Expand(code);
        run.Result.Steps += ctx.Lits.Count - ctx.Original;
        return normalized;
    }

    // ------------------------------------------------------------------ Lecture des chaînes (lexeurs)

    private static void Literal(StringBuilder sb, Ctx ctx, string value)
    {
        ctx.Run.LiteralChars += value.Length;
        ctx.Lits.Add(value);
        sb.Append(Ctx.Ph(ctx.Lits.Count - 1));
    }

    private static string LexJs(string s, Ctx ctx, ref int comments)
    {
        var sb = new StringBuilder(s.Length);
        char prev = '\0';
        int i = 0;
        while (i < s.Length)
        {
            char c = s[i];
            if (c == '/' && i + 1 < s.Length)
            {
                char n = s[i + 1];
                if (n == '/')
                {
                    int e = s.IndexOf('\n', i);
                    e = e < 0 ? s.Length : e;
                    comments += e - i;
                    i = e;
                    continue;
                }

                if (n == '*')
                {
                    int e = s.IndexOf("*/", i + 2, StringComparison.Ordinal);
                    e = e < 0 ? s.Length : e + 2;
                    comments += e - i;
                    sb.Append(' ');
                    i = e;
                    continue;
                }

                if (prev == '\0' || "(,=:[!&|?{};+-*%<>~^".Contains(prev))
                {
                    int e = RegexLiteralEnd(s, i);
                    if (e > i)
                    {
                        sb.Append(s, i, e - i);
                        prev = '/';
                        i = e;
                        continue;
                    }
                }
            }

            if (c is '"' or '\'' or '`')
            {
                var value = new StringBuilder();
                int j = i + 1;
                while (j < s.Length)
                {
                    char ch = s[j];
                    if (ch == c)
                    {
                        j++;
                        break;
                    }

                    if (ch == '\n' && c != '`')
                    {
                        break;
                    }

                    if (ch == '\\' && j + 1 < s.Length)
                    {
                        j = JsEscape(s, j, value, ref ctx.Run.Escapes);
                        continue;
                    }

                    value.Append(ch);
                    j++;
                }

                Literal(sb, ctx, value.ToString());
                prev = '"';
                i = j;
                continue;
            }

            sb.Append(c);
            if (!char.IsWhiteSpace(c))
            {
                prev = c;
            }

            i++;
        }

        return sb.ToString();
    }

    private static int RegexLiteralEnd(string s, int start)
    {
        bool inClass = false;
        for (int j = start + 1; j < s.Length && j - start < 4096; j++)
        {
            char ch = s[j];
            if (ch == '\n')
            {
                return start;
            }

            if (ch == '\\')
            {
                j++;
                continue;
            }

            if (ch == '[')
            {
                inClass = true;
            }
            else if (ch == ']')
            {
                inClass = false;
            }
            else if (ch == '/' && !inClass)
            {
                j++;
                while (j < s.Length && char.IsAsciiLetterLower(s[j]))
                {
                    j++;
                }

                return j;
            }
        }

        return start;
    }

    private static int JsEscape(string s, int j, StringBuilder value, ref int escapes)
    {
        char e = s[j + 1];
        switch (e)
        {
            case 'x' when j + 3 < s.Length && IsHex(s, j + 2, 2):
                value.Append((char)int.Parse(s.AsSpan(j + 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                escapes++;
                return j + 4;
            case 'u' when j + 2 < s.Length && s[j + 2] == '{':
            {
                int close = s.IndexOf('}', j + 3);
                if (close > j + 3 && close - j <= 10 &&
                    int.TryParse(s.AsSpan(j + 3, close - j - 3), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int cp) &&
                    cp is >= 0 and <= 0x10FFFF and not (>= 0xD800 and <= 0xDFFF))
                {
                    value.Append(char.ConvertFromUtf32(cp));
                    escapes++;
                    return close + 1;
                }

                value.Append('u');
                return j + 2;
            }
            case 'u' when j + 5 < s.Length && IsHex(s, j + 2, 4):
                value.Append((char)int.Parse(s.AsSpan(j + 2, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                escapes++;
                return j + 6;
            case 'n':
                value.Append('\n');
                return j + 2;
            case 'r':
                value.Append('\r');
                return j + 2;
            case 't':
                value.Append('\t');
                return j + 2;
            case 'b' or 'f' or 'v' or '0':
                return j + 2;
            case '\r':
                return j + 2 < s.Length && s[j + 2] == '\n' ? j + 3 : j + 2;
            case '\n':
                return j + 2;
            default:
                value.Append(e);
                return j + 2;
        }
    }

    private static bool IsHex(string s, int at, int count)
    {
        if (at + count > s.Length)
        {
            return false;
        }

        for (int k = 0; k < count; k++)
        {
            if (!char.IsAsciiHexDigit(s[at + k]))
            {
                return false;
            }
        }

        return true;
    }

    private static string LexVbs(string s, Ctx ctx, ref int comments)
    {
        var sb = new StringBuilder(s.Length);
        bool statementStart = true;
        int i = 0;
        while (i < s.Length)
        {
            char c = s[i];
            if (c == '"')
            {
                var value = new StringBuilder();
                int j = i + 1;
                while (j < s.Length)
                {
                    char ch = s[j];
                    if (ch == '"')
                    {
                        if (j + 1 < s.Length && s[j + 1] == '"')
                        {
                            value.Append('"');
                            j += 2;
                            continue;
                        }

                        j++;
                        break;
                    }

                    if (ch == '\n')
                    {
                        break;
                    }

                    value.Append(ch);
                    j++;
                }

                Literal(sb, ctx, value.ToString());
                statementStart = false;
                i = j;
                continue;
            }

            if (c == '\'' || (statementStart && s.AsSpan(i).StartsWith("rem", StringComparison.OrdinalIgnoreCase) &&
                              (i + 3 == s.Length || char.IsWhiteSpace(s[i + 3]))))
            {
                int e = s.IndexOf('\n', i);
                e = e < 0 ? s.Length : e;
                comments += e - i;
                i = e;
                continue;
            }

            if (c == '_' && (i == 0 || char.IsWhiteSpace(s[i - 1])))
            {
                int j = i + 1;
                while (j < s.Length && s[j] is ' ' or '\t' or '\r')
                {
                    j++;
                }

                if (j < s.Length && s[j] == '\n')
                {
                    sb.Append(' ');
                    i = j + 1;
                    continue;
                }
            }

            sb.Append(c);
            if (c is '\n' or ':')
            {
                statementStart = true;
            }
            else if (!char.IsWhiteSpace(c))
            {
                statementStart = false;
            }

            i++;
        }

        return sb.ToString();
    }

    private static string LexPs(string s, Ctx ctx, ref int comments)
    {
        var sb = new StringBuilder(s.Length);
        int i = 0;
        while (i < s.Length)
        {
            char c = s[i];
            char n = i + 1 < s.Length ? s[i + 1] : '\0';
            if (c == '<' && n == '#')
            {
                int e = s.IndexOf("#>", i + 2, StringComparison.Ordinal);
                e = e < 0 ? s.Length : e + 2;
                comments += e - i;
                sb.Append(' ');
                i = e;
                continue;
            }

            if (c == '#' && (i == 0 || char.IsWhiteSpace(s[i - 1]) || s[i - 1] is ';' or '{' or '(' or '}'))
            {
                int e = s.IndexOf('\n', i);
                e = e < 0 ? s.Length : e;
                comments += e - i;
                i = e;
                continue;
            }

            if (c == '@' && n is '\'' or '"' && i + 2 < s.Length && s[i + 2] is '\r' or '\n')
            {
                string end = "\n" + n + "@";
                int e = s.IndexOf(end, i + 2, StringComparison.Ordinal);
                int stop = e < 0 ? s.Length : e;
                int bodyStart = s[i + 2] == '\r' && i + 3 < s.Length && s[i + 3] == '\n' ? i + 4 : i + 3;
                string body = bodyStart <= stop ? s[bodyStart..stop].TrimEnd('\r') : "";
                Literal(sb, ctx, body);
                i = e < 0 ? s.Length : e + end.Length;
                continue;
            }

            if (c == '\'')
            {
                var value = new StringBuilder();
                int j = i + 1;
                while (j < s.Length)
                {
                    char ch = s[j];
                    if (ch == '\'')
                    {
                        if (j + 1 < s.Length && s[j + 1] == '\'')
                        {
                            value.Append('\'');
                            j += 2;
                            continue;
                        }

                        j++;
                        break;
                    }

                    value.Append(ch);
                    j++;
                }

                Literal(sb, ctx, value.ToString());
                i = j;
                continue;
            }

            if (c == '"')
            {
                var value = new StringBuilder();
                int j = i + 1;
                while (j < s.Length)
                {
                    char ch = s[j];
                    if (ch == '`' && j + 1 < s.Length)
                    {
                        char e = s[j + 1];
                        value.Append(e switch { 'n' => '\n', 'r' => '\r', 't' => '\t', '0' => '\0', 'a' or 'b' or 'f' or 'v' or 'e' => ' ', _ => e });
                        j += 2;
                        continue;
                    }

                    if (ch == '"')
                    {
                        if (j + 1 < s.Length && s[j + 1] == '"')
                        {
                            value.Append('"');
                            j += 2;
                            continue;
                        }

                        j++;
                        break;
                    }

                    value.Append(ch);
                    j++;
                }

                Literal(sb, ctx, value.ToString());
                i = j;
                continue;
            }

            if (c == '`')
            {
                if (n is '\r' or '\n')
                {
                    sb.Append(' ');
                    i += n == '\r' && i + 2 < s.Length && s[i + 2] == '\n' ? 3 : 2;
                    continue;
                }

                // Accent grave inséré dans un mot-clé (I`E`X) : sans effet pour PowerShell, retiré ici.
                if (n != '\0')
                {
                    sb.Append(n);
                    ctx.Run.Carets++;
                    i += 2;
                    continue;
                }
            }

            sb.Append(c);
            i++;
        }

        return sb.ToString();
    }

    private static bool LooksPadded(string text, string code, int comments)
    {
        if (comments > text.Length / 2)
        {
            return true;
        }

        // Mêmes lignes répétées en masse, ou milliers de variables jamais relues.
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        int lines = 0;
        foreach (var line in code.Split('\n'))
        {
            string t = line.Trim();
            if (t.Length < 8)
            {
                continue;
            }

            lines++;
            counts[t] = counts.GetValueOrDefault(t) + 1;
            if (lines > 400_000)
            {
                break;
            }
        }

        if (lines >= 300 && counts.Values.Where(v => v > 1).Sum() > lines / 2)
        {
            return true;
        }

        var ids = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (Match m in Identifier().Matches(code))
        {
            ids[m.Value] = ids.GetValueOrDefault(m.Value) + 1;
            if (ids.Count > 500_000)
            {
                break;
            }
        }

        int unused = 0;
        foreach (Match m in LiteralAssignment().Matches(code))
        {
            if (ids.GetValueOrDefault(m.Groups["n"].Value) == 1)
            {
                unused++;
            }
        }

        return lines > 0 && unused >= 200 && unused > lines * 3 / 10;
    }

    [GeneratedRegex(@"[A-Za-z_$][\w$]{2,}", RegexOptions.CultureInvariant)]
    private static partial Regex Identifier();

    [GeneratedRegex(@"(?<![\w$.])(?<n>[A-Za-z_$][\w$]{2,})\s*=\s*\x01\d+\x02", RegexOptions.CultureInvariant)]
    private static partial Regex LiteralAssignment();

    // ------------------------------------------------------------------ Transformations

    private sealed record Transform(Regex Regex, Func<Ctx, Match, string?> Eval);

    private static Regex R(string pattern) => new(
        PlaceholderToken().Replace(U(pattern), m => @"\x01(?<" + m.Groups[1].Value + @">\d+)\x02"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexBudget);

    [GeneratedRegex(@"@P\((\w+)\)", RegexOptions.CultureInvariant)]
    private static partial Regex PlaceholderToken();

    private const string Chain = @"(?<chain>(?:\s*\+\s*\x01\d+\x02)+)";

    private static string Apply(string code, Ctx ctx, IReadOnlyList<Transform> transforms)
    {
        for (int round = 0; round < 24 && !ctx.Exhausted; round++)
        {
            bool changed = false;
            foreach (var t in transforms)
            {
                if (ctx.Run.OutOfTime)
                {
                    ctx.Exhausted = true;
                    return code;
                }

                code = t.Regex.Replace(code, m =>
                {
                    string? r = ctx.Exhausted || ctx.Run.OutOfTime ? null : t.Eval(ctx, m);
                    if (r is null || r == m.Value)
                    {
                        return m.Value;
                    }

                    changed = true;
                    return r;
                });
            }

            if (!changed)
            {
                break;
            }
        }

        return code;
    }

    private static string? Same(Ctx ctx, Match m) => Ctx.Ph(ctx.Index(m, "a"));

    private static string? ConcatChain(Ctx ctx, Match m)
    {
        var sb = new StringBuilder(ctx.Get(m, "a"));
        int pieces = 1;
        long chars = sb.Length;
        foreach (Match r in LiteralRef().Matches(m.Groups["chain"].Value))
        {
            string piece = ctx.Lits[int.Parse(r.Groups[1].ValueSpan, CultureInfo.InvariantCulture)];
            sb.Append(piece);
            pieces++;
            chars += piece.Length;
        }

        ctx.Run.ConcatMerges += pieces - 1;
        ctx.Run.ConcatPieceChars += chars;
        return ctx.New(sb.ToString());
    }

    private static string? MemberName(Ctx ctx, Match m)
    {
        string name = ctx.Get(m, "a");
        return name.Length is > 0 and < 64 && IsIdentifier(name) ? "." + name : null;
    }

    private static bool IsIdentifier(string s)
    {
        if (s.Length == 0 || !(char.IsLetter(s[0]) || s[0] is '_' or '$'))
        {
            return false;
        }

        foreach (char c in s)
        {
            if (!(char.IsLetterOrDigit(c) || c is '_' or '$'))
            {
                return false;
            }
        }

        return true;
    }

    private static string? CharList(Ctx ctx, string list, string separator = "")
    {
        var sb = new StringBuilder();
        int n = 0;
        foreach (string item in list.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            if (Evaluate(item) is not { } code || code is < 0 or > 0xFFFF)
            {
                return null;
            }

            if (n++ > 0)
            {
                sb.Append(separator);
            }

            sb.Append((char)code);
        }

        if (n == 0)
        {
            return null;
        }

        ctx.Run.CharCodes += n;
        return ctx.New(sb.ToString());
    }

    /// <summary>Petite expression entière (« 72 », « 0x48 », « &amp;H48 », « 100-28 », « (9*8) ») ; null sinon.</summary>
    private static long? Evaluate(string expr)
    {
        int pos = 0;
        string s = expr.Replace(" ", "", StringComparison.Ordinal).Replace("\t", "", StringComparison.Ordinal);
        long? value = Sum(s, ref pos);
        return pos == s.Length ? value : null;

        static long? Sum(string s, ref int pos)
        {
            long? left = Product(s, ref pos);
            while (left is not null && pos < s.Length && s[pos] is '+' or '-')
            {
                char op = s[pos++];
                long? right = Product(s, ref pos);
                left = right is null ? null : op == '+' ? left + right : left - right;
            }

            return left;
        }

        static long? Product(string s, ref int pos)
        {
            long? left = Atom(s, ref pos);
            while (left is not null && pos < s.Length && s[pos] is '*' or '/' or '\\')
            {
                char op = s[pos++];
                long? right = Atom(s, ref pos);
                left = right is null || (op != '*' && right == 0) ? null : op == '*' ? left * right : left / right;
            }

            return left is > int.MaxValue or < int.MinValue ? null : left;
        }

        static long? Atom(string s, ref int pos)
        {
            if (pos >= s.Length)
            {
                return null;
            }

            if (s[pos] == '(')
            {
                pos++;
                long? inner = Sum(s, ref pos);
                if (pos >= s.Length || s[pos] != ')')
                {
                    return null;
                }

                pos++;
                return inner;
            }

            if (s[pos] == '-')
            {
                pos++;
                return -Atom(s, ref pos);
            }

            int start = pos;
            NumberStyles style = NumberStyles.None;
            if (s.AsSpan(pos).StartsWith("0x", StringComparison.OrdinalIgnoreCase) || s.AsSpan(pos).StartsWith("&h", StringComparison.OrdinalIgnoreCase))
            {
                pos += 2;
                start = pos;
                style = NumberStyles.AllowHexSpecifier;
                while (pos < s.Length && char.IsAsciiHexDigit(s[pos]))
                {
                    pos++;
                }
            }
            else
            {
                while (pos < s.Length && char.IsAsciiDigit(s[pos]))
                {
                    pos++;
                }
            }

            return pos > start && pos - start <= 9 && long.TryParse(s.AsSpan(start, pos - start), style, CultureInfo.InvariantCulture, out long v)
                ? v : null;
        }
    }

    private static string? Marked(Ctx ctx, string before, string after, Func<Ctx, string, string?> make)
    {
        if (after != before && before.Length >= 16)
        {
            ctx.Run.MarkerEdits++;
        }

        return make(ctx, after);
    }

    /// <summary>Mot recomposé à partir des numéros de ses lettres dans un texte mélangé (null si un numéro en sort).</summary>
    private static string? Picked(Ctx ctx, Match m)
    {
        string alphabet = ctx.Get(m, "a");
        if (m.Groups["b"].Success && ctx.Get(m, "b").Length > 0)
        {
            return null; // collé avec un séparateur : ce n'est pas un mot
        }

        var word = new StringBuilder();
        foreach (string item in m.Groups["n"].Value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            if (Evaluate(item) is not { } index || index < 0 || index >= alphabet.Length)
            {
                return null;
            }

            word.Append(alphabet[(int)index]);
        }

        if (word.Length < 2)
        {
            return null;
        }

        ctx.Run.Picked++;
        return ctx.New(word.ToString()) is { } p ? " " + p : null;
    }

    private static string? Reversed(Ctx ctx, string value)
    {
        ctx.Run.Reversals++;
        var chars = value.ToCharArray();
        Array.Reverse(chars);
        return ctx.New(new string(chars));
    }

    private static string? ReplaceRegex(Ctx ctx, string input, string pattern, bool ignoreCase, bool all, string replacement)
    {
        try
        {
            var re = new Regex(pattern, (ignoreCase ? RegexOptions.IgnoreCase : RegexOptions.None) | RegexOptions.CultureInvariant, RegexBudget);
            string output = re.Replace(input, _ => replacement, all ? -1 : 1);
            return Marked(ctx, input, output, (c, v) => c.New(v));
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static string PercentDecode(string s)
    {
        var sb = new StringBuilder(s.Length);
        var bytes = new List<byte>();
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] == '%' && i + 5 < s.Length && (s[i + 1] is 'u' or 'U') && IsHex(s, i + 2, 4))
            {
                sb.Append((char)int.Parse(s.AsSpan(i + 2, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                i += 5;
            }
            else if (s[i] == '%' && IsHex(s, i + 1, 2))
            {
                sb.Append((char)int.Parse(s.AsSpan(i + 1, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                i += 2;
            }
            else
            {
                sb.Append(s[i]);
            }
        }

        return sb.ToString();
    }

    private static string? Slice(Ctx ctx, string value, string function, Match m)
    {
        if (!int.TryParse(m.Groups["s"].ValueSpan, CultureInfo.InvariantCulture, out int start))
        {
            return null;
        }

        int? length = m.Groups["l"].Success && int.TryParse(m.Groups["l"].ValueSpan, CultureInfo.InvariantCulture, out int l) ? l : null;
        start = Math.Clamp(start, 0, value.Length);
        int end = function.ToLowerInvariant() switch
        {
            "substr" => length is { } n ? Math.Min(value.Length, start + Math.Max(0, n)) : value.Length,
            _ => length is { } e ? Math.Clamp(e, start, value.Length) : value.Length
        };
        ctx.Run.ConcatMerges++;
        return ctx.New(value[start..end]);
    }

    private static readonly Lazy<Transform[]> JsTransforms = new(() => new Transform[]
    {
        new(R(@"(?<![\w$\]\)]\s*)\(\s*@P(a)\s*\)"), Same),
        new(R(@"@P(a)" + Chain), ConcatChain),
        new(R(@"(?<=[\w$\)\]])\s*\[\s*@P(a)\s*\]"), MemberName),
        new(R(@"\bString\s*\.\s*from{~}CharCode\s*\(\s*(?<n>[0-9a-fx\s,+\-*()]+)\s*\)"), (c, m) => CharList(c, m.Groups["n"].Value)),
        new(R(@"@P(a)\s*\.\s*split\s*\(\s*@P(b)\s*\)\s*\.\s*reverse\s*\(\s*\)\s*\.\s*join\s*\(\s*@P(c)\s*\)"), (c, m) =>
        {
            string sep = c.Get(m, "b");
            var parts = sep.Length == 0 ? c.Get(m, "a").Select(ch => ch.ToString()).ToArray() : c.Get(m, "a").Split(sep);
            Array.Reverse(parts);
            c.Run.Reversals++;
            return c.New(string.Join(c.Get(m, "c"), parts));
        }),
        new(R(@"@P(a)\s*\.\s*split\s*\(\s*@P(b)\s*\)\s*\.\s*join\s*\(\s*@P(c)\s*\)"), (c, m) =>
        {
            string a = c.Get(m, "a"), sep = c.Get(m, "b");
            string joined = sep.Length == 0 ? string.Join(c.Get(m, "c"), a.Select(ch => ch.ToString())) : a.Replace(sep, c.Get(m, "c"), StringComparison.Ordinal);
            return Marked(c, a, joined, (x, v) => x.New(v));
        }),
        new(R(@"@P(a)\s*\.\s*replace(?<all>All)?\s*\(\s*/(?<re>(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+)/(?<fl>[a-z]*)\s*,\s*@P(c)\s*\)"), (c, m) =>
            ReplaceRegex(c, c.Get(m, "a"), m.Groups["re"].Value, m.Groups["fl"].Value.Contains('i'),
                m.Groups["all"].Success || m.Groups["fl"].Value.Contains('g'), c.Get(m, "c").Replace("$$", "$", StringComparison.Ordinal))),
        new(R(@"@P(a)\s*\.\s*replace(?<all>All)?\s*\(\s*@P(b)\s*,\s*@P(c)\s*\)"), (c, m) =>
        {
            string a = c.Get(m, "a"), b = c.Get(m, "b");
            if (b.Length == 0)
            {
                return null;
            }

            string output;
            if (m.Groups["all"].Success)
            {
                output = a.Replace(b, c.Get(m, "c"), StringComparison.Ordinal);
            }
            else
            {
                int at = a.IndexOf(b, StringComparison.Ordinal);
                output = at < 0 ? a : string.Concat(a.AsSpan(0, at), c.Get(m, "c"), a.AsSpan(at + b.Length));
            }

            return Marked(c, a, output, (x, v) => x.New(v));
        }),
        new(R(@"\b(?:unescape|decodeURIComponent|decodeURI)\s*\(\s*@P(a)\s*\)"), (c, m) =>
        {
            string a = c.Get(m, "a");
            string decoded = PercentDecode(a);
            c.Run.Escapes += (a.Length - decoded.Length) / 2;
            return c.New(decoded);
        }),
        new(R(@"\batob\s*\(\s*@P(a)\s*\)"), (c, m) => FromBase64Loose(c.Get(m, "a"), 4) is { } bytes ? c.New(Encoding.Latin1.GetString(bytes)) : null),
        new(R(@"@P(a)\s*\.\s*to(?<u>Lower|Upper)Case\s*\(\s*\)"), (c, m) =>
            c.New(m.Groups["u"].Value.Equals("upper", StringComparison.OrdinalIgnoreCase) ? c.Get(m, "a").ToUpperInvariant() : c.Get(m, "a").ToLowerInvariant())),
        new(R(@"@P(a)\s*\.\s*(?<f>substring|substr|slice)\s*\(\s*(?<s>\d+)\s*(?:,\s*(?<l>\d+)\s*)?\)"), (c, m) => Slice(c, c.Get(m, "a"), m.Groups["f"].Value, m)),
        new(R(@"@P(a)\s*\.\s*charAt\s*\(\s*(?<s>\d+)\s*\)"), (c, m) =>
            int.TryParse(m.Groups["s"].ValueSpan, CultureInfo.InvariantCulture, out int at) && at < c.Get(m, "a").Length ? c.New(c.Get(m, "a")[at].ToString()) : null),
    });

    private static readonly Lazy<Transform[]> VbsTransforms = new(() => new Transform[]
    {
        new(R(@"(?<![\w\]\)]\s*)\(\s*@P(a)\s*\)"), Same),
        new(R(@"@P(a)(?<chain>(?:\s*[&+]\s*\x01\d+\x02)+)"), ConcatChain),
        new(R(@"\bChr[WB]?\s*\(\s*(?<n>[0-9a-fhox &+\-*/\\()]{1,40})\s*\)"), (c, m) => CharList(c, m.Groups["n"].Value.Replace("&h", "0x", StringComparison.OrdinalIgnoreCase))),
        new(R(@"\bStr{~}Reverse\s*\(\s*@P(a)\s*\)"), (c, m) => Reversed(c, c.Get(m, "a"))),
        new(R(@"\bReplace\s*\(\s*@P(a)\s*,\s*@P(b)\s*,\s*@P(c)\s*(?:,[^()\r\n]{0,40})?\)"), (c, m) =>
        {
            string a = c.Get(m, "a"), b = c.Get(m, "b");
            return b.Length == 0 ? null : Marked(c, a, a.Replace(b, c.Get(m, "c"), StringComparison.Ordinal), (x, v) => x.New(v));
        }),
        new(R(@"\bJoin\s*\(\s*Split\s*\(\s*@P(a)\s*,\s*@P(b)\s*\)\s*,\s*@P(c)\s*\)"), (c, m) =>
        {
            string a = c.Get(m, "a"), b = c.Get(m, "b");
            return b.Length == 0 ? null : Marked(c, a, a.Replace(b, c.Get(m, "c"), StringComparison.Ordinal), (x, v) => x.New(v));
        }),
        new(R(@"\b(?<f>LCase|UCase|Trim|LTrim|RTrim)\s*\(\s*@P(a)\s*\)"), (c, m) => c.New(m.Groups["f"].Value.ToLowerInvariant() switch
        {
            "lcase" => c.Get(m, "a").ToLowerInvariant(),
            "ucase" => c.Get(m, "a").ToUpperInvariant(),
            "ltrim" => c.Get(m, "a").TrimStart(' '),
            "rtrim" => c.Get(m, "a").TrimEnd(' '),
            _ => c.Get(m, "a").Trim(' ')
        })),
        new(R(@"\bMid\s*\(\s*@P(a)\s*,\s*(?<s>\d+)\s*(?:,\s*(?<l>\d+)\s*)?\)"), (c, m) =>
        {
            string a = c.Get(m, "a");
            int start = Math.Max(0, int.Parse(m.Groups["s"].ValueSpan, CultureInfo.InvariantCulture) - 1);
            if (start > a.Length)
            {
                return c.New("");
            }

            int length = m.Groups["l"].Success ? int.Parse(m.Groups["l"].ValueSpan, CultureInfo.InvariantCulture) : a.Length;
            c.Run.ConcatMerges++;
            return c.New(a.Substring(start, Math.Min(length, a.Length - start)));
        }),
        new(R(@"\b(?<f>Left|Right)\s*\(\s*@P(a)\s*,\s*(?<l>\d+)\s*\)"), (c, m) =>
        {
            string a = c.Get(m, "a");
            int n = Math.Min(a.Length, int.Parse(m.Groups["l"].ValueSpan, CultureInfo.InvariantCulture));
            c.Run.ConcatMerges++;
            return c.New(m.Groups["f"].Value.Equals("left", StringComparison.OrdinalIgnoreCase) ? a[..n] : a[^n..]);
        }),
    });

    private static readonly Lazy<Transform[]> PsTransforms = new(() => new Transform[]
    {
        new(R(@"(?<![\w$\]\)]\s*)\(\s*@P(a)\s*\)"), Same),
        new(R(@"@P(a)" + Chain), ConcatChain),
        new(R(@"\[char\]\s*(?:\(\s*)?(?<n>0x[0-9a-f]+|\d{1,5})(?:\s*\))?"), (c, m) => CharList(c, m.Groups["n"].Value)),
        new(R(@"\[char\[\]\]\s*\(\s*(?<n>[0-9a-fx\s,]+?)\s*\)\s*-join\s*@P(b)"), (c, m) => CharList(c, m.Groups["n"].Value, c.Get(m, "b"))),
        new(R(@"-join\s*\[char\[\]\]\s*\(\s*(?<n>[0-9a-fx\s,]+?)\s*\)"), (c, m) => CharList(c, m.Groups["n"].Value) is { } p ? " " + p : null),
        new(R(@"-join\s*\(\s*(?<o>\()?\s*(?<n>[0-9a-fx\s,]+?)\s*(?(o)\))\s*\|\s*(?:%|foreach-object|foreach)\s*\{\s*\[char\]\s*(?:\[int\]\s*)?\$_\s*\}\s*\)"), (c, m) =>
            CharList(c, m.Groups["n"].Value) is { } p ? " " + p : null),
        // « -join(@(0,2,18,25)|%{$x[$_]}) », « -join $x[0,2,18,25] », « $x[0,2,18,25] -join '' » : lettres piochées dans un texte mélangé.
        new(R(@"-join\s*\(\s*(?:@?\(\s*)?(?<n>[0-9a-fx\s,]+?)\s*\)?\s*\|\s*(?:%|foreach-object|foreach)\s*\{\s*@P(a)\s*\[\s*\$_\s*\]\s*\}\s*\)"), Picked),
        new(R(@"\(?\s*@?\(?\s*(?<n>\d{1,5}(?:\s*,\s*\d{1,5}){2,})\s*\)?\s*\|\s*(?:%|foreach-object|foreach)\s*\{\s*@P(a)\s*\[\s*\$_\s*\]\s*\}\s*\)?\s*-join\s*@P(b)"), Picked),
        new(R(@"-join\s*\(?\s*@P(a)\s*\[\s*@?\(?\s*(?<n>\d{1,5}(?:\s*,\s*\d{1,5})+)\s*\)?\s*\]\s*\)?"), Picked),
        new(R(@"\(?\s*@P(a)\s*\[\s*@?\(?\s*(?<n>\d{1,5}(?:\s*,\s*\d{1,5})+)\s*\)?\s*\]\s*\)?\s*-join\s*@P(b)"), Picked),
        new(R(@"@P(a)\s*\.\s*replace\s*\(\s*@P(b)\s*,\s*@P(c)\s*\)"), (c, m) =>
        {
            string a = c.Get(m, "a"), b = c.Get(m, "b");
            return b.Length == 0 ? null : Marked(c, a, a.Replace(b, c.Get(m, "c"), StringComparison.Ordinal), (x, v) => x.New(v));
        }),
        new(R(@"@P(a)\s*-(?<op>[ci]?replace)\s*@P(b)\s*,\s*@P(c)"), (c, m) =>
            ReplaceRegex(c, c.Get(m, "a"), c.Get(m, "b"), !m.Groups["op"].Value.StartsWith('c'), true, c.Get(m, "c"))),
        new(R(@"@P(a)\s*-(?<op>[ci]?replace)\s*@P(b)(?!\s*,)"), (c, m) =>
            ReplaceRegex(c, c.Get(m, "a"), c.Get(m, "b"), !m.Groups["op"].Value.StartsWith('c'), true, "")),
        new(R(@"@P(a)\s*-f\s*(?<args>\x01\d+\x02(?:\s*,\s*\x01\d+\x02)*)"), (c, m) =>
        {
            var args = LiteralRef().Matches(m.Groups["args"].Value).Select(r => (object)c.Lits[int.Parse(r.Groups[1].ValueSpan, CultureInfo.InvariantCulture)]).ToArray();
            try
            {
                string formatted = string.Format(CultureInfo.InvariantCulture, c.Get(m, "a"), args);
                if (args.Length >= 3)
                {
                    c.Run.Formats++;
                }

                return c.New(formatted);
            }
            catch (FormatException)
            {
                return null;
            }
        }),
        new(R(@"-join\s*\(?\s*@P(a)\s*\)?\s*\[\s*-1\s*\.\.\s*-\s*\(?[^\]\r\n]{1,60}\]"), (c, m) => Reversed(c, c.Get(m, "a")) is { } p ? " " + p : null),
        new(R(@"\[regex\]::matches\s*\(\s*@P(a)\s*,\s*@P(b)\s*,\s*@P(c)\s*\)\s*\|\s*(?:%|foreach(?:-object)?)\s*\{\s*\$_\.value\s*\}\s*\)\s*-join\s*@P(d)"), (c, m) =>
            c.Get(m, "c").Contains("righttoleft", StringComparison.OrdinalIgnoreCase) && c.Get(m, "b") == "." ? Reversed(c, c.Get(m, "a")) : null),
        new(R(@"\[(?:system\.)?text\.encoding\]::(?<enc>utf8|unicode|ascii|default|utf32|bigendianunicode)\s*\.\s*getstring\s*\(\s*\[(?:system\.)?convert\]::from{~}base64string\s*\(\s*@P(a)\s*\)\s*\)"), (c, m) =>
        {
            if (FromBase64Loose(c.Get(m, "a"), 4) is not { } bytes)
            {
                return null;
            }

            var encoding = m.Groups["enc"].Value.ToLowerInvariant() switch
            {
                "unicode" => Encoding.Unicode,
                "bigendianunicode" => Encoding.BigEndianUnicode,
                "utf32" => Encoding.UTF32,
                _ => Encoding.UTF8
            };
            c.Run.Result.Techniques.Add(TBase64);
            return c.New(encoding.GetString(bytes));
        }),
        new(R(@"@P(a)\s*\.\s*to(?<u>lower|upper)(?:invariant)?\s*\(\s*\)"), (c, m) =>
            c.New(m.Groups["u"].Value.Equals("upper", StringComparison.OrdinalIgnoreCase) ? c.Get(m, "a").ToUpperInvariant() : c.Get(m, "a").ToLowerInvariant())),
        new(R(@"@P(a)\s*\.\s*substring\s*\(\s*(?<s>\d+)\s*(?:,\s*(?<l>\d+)\s*)?\)"), (c, m) => Slice(c, c.Get(m, "a"), "substr", m)),
        new(R(@"(?<=^|[\s;|({=])[&.]\s*@P(a)"), (c, m) =>
        {
            // & "iex" / ."Invoke-Expression" : commande appelée par son nom écrit dans une chaîne.
            string name = c.Get(m, "a");
            return name.Length is > 1 and < 64 && name.All(ch => char.IsLetterOrDigit(ch) || ch is '-' or '_' or '.') ? " " + name : null;
        }),
        new(R(@"\.\s*@P(a)(?=\s*\()"), MemberName),
    });

    // ------------------------------------------------------------------ Variables

    private static string Propagate(string code, Ctx ctx, ScriptLanguage language)
    {
        var comparer = language == ScriptLanguage.JScript ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase;
        var values = new Dictionary<string, StringBuilder>(comparer);
        var literalAssigns = new Dictionary<string, int>(comparer);
        var appends = new Dictionary<string, int>(comparer);
        var assignRegex = language switch
        {
            ScriptLanguage.VBScript => VbsAssign.Value,
            ScriptLanguage.PowerShell => PsAssign.Value,
            _ => JsAssign.Value
        };

        var own = new HashSet<int>();
        var literalAt = new HashSet<int>();
        // Valeur de chaque variable après chaque affectation (position de fin, texte, longueur atteinte).
        var history = new Dictionary<string, List<(int End, StringBuilder Text, int Length, int Pieces)>>(comparer);
        foreach (Match m in assignRegex.Matches(code))
        {
            string name = m.Groups["n"].Value;
            string value = ctx.Get(m, "v");
            literalAt.Add(m.Groups["n"].Index);
            bool append = m.Groups["op"].Value == "+=" || m.Groups["self"].Success;
            if (m.Groups["self"].Success)
            {
                // « A = A + "x" » : le A de droite est la valeur d'avant, pas la valeur finale.
                own.Add(m.Groups["self"].Index);
            }

            literalAssigns[name] = literalAssigns.GetValueOrDefault(name) + 1;
            if (append && values.TryGetValue(name, out var sb))
            {
                if (sb.Length + value.Length > 8 * 1024 * 1024)
                {
                    ctx.Exhausted = true;
                    break;
                }

                sb.Append(value);
                appends[name] = appends.GetValueOrDefault(name) + 1;
            }
            else
            {
                values[name] = new StringBuilder(value);
            }

            if (language != ScriptLanguage.JScript)
            {
                if (!history.TryGetValue(name, out var past))
                {
                    history[name] = past = [];
                }

                past.Add((m.Index + m.Length, values[name], values[name].Length, append ? (past.Count == 0 ? 0 : past[^1].Pieces) + 1 : 0));
            }
        }

        if (values.Count == 0)
        {
            return code;
        }

        // Variable aussi affectée autrement qu'avec un texte : sa valeur n'est pas connue, elle reste telle quelle.
        var anyAssign = language switch
        {
            ScriptLanguage.VBScript => VbsAnyAssign.Value,
            ScriptLanguage.PowerShell => PsAnyAssign.Value,
            _ => JsAnyAssign.Value
        };
        var total = new Dictionary<string, int>(comparer);
        var firstOther = new Dictionary<string, int>(comparer);
        foreach (Match m in anyAssign.Matches(code))
        {
            string name = m.Groups["n"].Value;
            if (values.ContainsKey(name))
            {
                total[name] = total.GetValueOrDefault(name) + 1;
                if (!literalAt.Contains(m.Groups["n"].Index))
                {
                    firstOther.TryAdd(name, m.Groups["n"].Index);
                }
            }
        }

        var known = new Dictionary<string, string>(comparer);
        foreach (var (name, sb) in values)
        {
            if (total.GetValueOrDefault(name) <= literalAssigns.GetValueOrDefault(name))
            {
                known[name] = sb.ToString();
            }
        }

        // Variable bâtie morceau par morceau, puis retravaillée (« A = Replace(A, "Caps", "o") ») : sa valeur est connue jusqu'à
        // la fin de cette première transformation, qui peut alors être calculée. Après, elle redevient inconnue.
        var partial = new Dictionary<string, (string Value, int From, int To)>(comparer);
        int partialPieces = 0;
        foreach (var (name, at) in firstOther)
        {
            if (known.ContainsKey(name) || !history.TryGetValue(name, out var past))
            {
                continue;
            }

            int last = past.FindLastIndex(p => p.End <= at);
            if (last < 0 || past[last].Length == 0)
            {
                continue;
            }

            int end = code.AsSpan(at).IndexOfAny('\n', language == ScriptLanguage.VBScript ? ':' : ';');
            partial[name] = (past[last].Text.ToString(0, past[last].Length), past[last].End, end < 0 ? code.Length : at + end);
            partialPieces = Math.Max(partialPieces, past[last].Pieces);
        }

        if (known.Count == 0 && partial.Count == 0)
        {
            return code;
        }

        int accumulated = Math.Max(partialPieces, appends.Where(a => known.ContainsKey(a.Key)).Select(a => a.Value).DefaultIfEmpty(0).Max());
        ctx.Run.Accumulations = Math.Max(ctx.Run.Accumulations, accumulated);

        var placeholders = new Dictionary<string, string>(comparer);
        int substituted = 0;
        var useRegex = language switch
        {
            ScriptLanguage.VBScript => VbsUse.Value,
            ScriptLanguage.PowerShell => PsUse.Value,
            _ => JsUse.Value
        };
        string next = useRegex.Replace(code, m =>
        {
            string name = m.Groups["n"].Value;
            if (ctx.Exhausted || own.Contains(m.Groups["n"].Index))
            {
                return m.Value;
            }

            if (!known.TryGetValue(name, out string? value))
            {
                int index = m.Groups["n"].Index;
                if (!partial.TryGetValue(name, out var span) || index < span.From || index > span.To)
                {
                    return m.Value;
                }

                value = span.Value;
            }

            if (!placeholders.TryGetValue(name, out string? ph))
            {
                ph = ctx.New(value);
                if (ph is null)
                {
                    return m.Value;
                }

                placeholders[name] = ph;
            }

            substituted++;
            return ph;
        });

        if (substituted == 0)
        {
            return code;
        }

        ctx.Run.FragmentVariables = Math.Max(ctx.Run.FragmentVariables, known.Count(k => k.Value.Length is > 0 and <= 6 && placeholders.ContainsKey(k.Key)));
        return next;
    }

    private static Regex Rx(string pattern) => new(pattern.Replace("@V", @"\x01(?<v>\d+)\x02", StringComparison.Ordinal),
        RegexOptions.CultureInvariant | RegexOptions.Multiline, RegexBudget);

    private static Regex RxI(string pattern) => new(pattern.Replace("@V", @"\x01(?<v>\d+)\x02", StringComparison.Ordinal),
        RegexOptions.CultureInvariant | RegexOptions.Multiline | RegexOptions.IgnoreCase, RegexBudget);

    private static readonly Lazy<Regex> JsAssign = new(() => Rx(
        @"(?<![\w$.])(?:(?:var|let|const)\s+)?(?<n>[A-Za-z_$][\w$]*)\s*(?:(?<op>\+=)|=(?![=>])(?:\s*(?<self>\k<n>)\s*\+)?)\s*@V\s*(?=[;,\r\n)}]|$)"));

    private static readonly Lazy<Regex> JsAnyAssign = new(() => Rx(@"(?<![\w$.])(?<n>[A-Za-z_$][\w$]*)\s*(?:\+=|-=|\*=|=(?![=>]))"));

    private static readonly Lazy<Regex> JsUse = new(() => Rx(
        @"(?<![\w$.\x01])(?<n>[A-Za-z_$][\w$]*)(?![\w$\x02])(?!\s*(?:\+=|-=|\*=|=(?![=>])|:))"));

    private static readonly Lazy<Regex> VbsAssign = new(() => RxI(
        @"^[ \t]*(?:(?:dim|const|set|private|public)\s+)?(?<n>[A-Za-z_]\w*)\s*=\s*(?:(?<self>\k<n>)\s*[&+]\s*)?@V\s*(?=[\r\n:']|$)"));

    private static readonly Lazy<Regex> VbsAnyAssign = new(() => RxI(@"^[ \t]*(?:(?:dim|const|set|private|public)\s+)?(?<n>[A-Za-z_]\w*)\s*=(?!=)"));

    private static readonly Lazy<Regex> VbsUse = new(() => RxI(
        @"(?<![\w.\x01])(?<n>[A-Za-z_]\w*)(?![\w\x02])(?!\s*=(?!=))"));

    private static readonly Lazy<Regex> PsAssign = new(() => RxI(
        @"(?<n>\$[\w:]+)\s*(?:(?<op>\+=)|=(?!=)(?:\s*(?<self>\k<n>)\s*\+)?)\s*@V"));

    private static readonly Lazy<Regex> PsAnyAssign = new(() => RxI(@"(?<n>\$[\w:]+)\s*(?:\+=|-=|=(?!=))"));

    private static readonly Lazy<Regex> PsUse = new(() => RxI(@"(?<n>\$[\w:]+)(?![\w:])(?!\s*(?:\+=|-=|=(?!=)))"));

    // ------------------------------------------------------------------ Décodage

    private static byte[]? FromBase64Loose(string value, int minLength = 48)
    {
        var sb = new StringBuilder(value.Length);
        foreach (char c in value)
        {
            if (char.IsWhiteSpace(c))
            {
                continue;
            }

            if (char.IsAsciiLetterOrDigit(c) || c is '+' or '/')
            {
                sb.Append(c);
            }
            else if (c == '-')
            {
                sb.Append('+');
            }
            else if (c == '_')
            {
                sb.Append('/');
            }
            else if (c != '=')
            {
                return null;
            }
        }

        if (sb.Length < minLength || sb.Length % 4 == 1)
        {
            return null;
        }

        sb.Append('=', (4 - sb.Length % 4) % 4);
        try
        {
            return Convert.FromBase64String(sb.ToString());
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static bool TryDecode(Run run, string value, int depth, ScriptLanguage parent, string code)
    {
        string compact = value.Trim();
        if (compact.Length >= 64 && compact.Length % 2 == 0 && compact.All(char.IsAsciiHexDigit) && !compact.All(char.IsAsciiDigit))
        {
            var bytes = Convert.FromHexString(compact);
            if (Classify(run, bytes, depth, parent, THex, code))
            {
                run.Result.Techniques.Add(THex);
                return true;
            }
        }

        if (FromBase64Loose(compact) is { } decoded && Classify(run, decoded, depth, parent, TBase64, code))
        {
            run.Result.Techniques.Add(TBase64);
            return true;
        }

        // Base64 écrit à l'envers.
        if (compact.Length >= 64 && compact.StartsWith('=') && FromBase64Loose(new string(compact.Reverse().ToArray())) is { } back &&
            Classify(run, back, depth, parent, TBase64, code))
        {
            run.Result.Techniques.Add(TBase64);
            run.Result.Techniques.Add(TReverse);
            return true;
        }

        return false;
    }

    /// <summary>Range un contenu décodé : programme Windows, texte (couche à déplier à son tour) ou archive compressée.</summary>
    private static bool Classify(Run run, byte[] bytes, int depth, ScriptLanguage parent, string how, string code)
    {
        if (bytes.Length < 32)
        {
            return false;
        }

        if (IsProgram(bytes))
        {
            if (run.Result.Programs.Count < MaxPrograms)
            {
                run.Result.Programs.Add(bytes);
            }

            return true;
        }

        if (bytes[0] == 0x1F && bytes[1] == 0x8B && Inflate(new GZipStream(new MemoryStream(bytes), CompressionMode.Decompress)) is { } gz)
        {
            run.Result.Techniques.Add(TCompressed);
            return Classify(run, gz, depth, parent, how + " compressé", code);
        }

        if (code.Contains(U("deflate{~}stream"), StringComparison.OrdinalIgnoreCase) &&
            Inflate(new DeflateStream(new MemoryStream(bytes), CompressionMode.Decompress)) is { } raw && raw.Length > 0)
        {
            run.Result.Techniques.Add(TCompressed);
            return Classify(run, raw, depth, parent, how + " compressé", code);
        }

        if (AsText(bytes) is { } text)
        {
            AddLayer(run, text, Guess(text, parent), how, depth);
            return true;
        }

        return false;
    }

    public static bool IsProgram(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 0x40 || bytes[0] != (byte)'M' || bytes[1] != (byte)'Z')
        {
            return false;
        }

        int pe = BitConverter.ToInt32(bytes[0x3C..]);
        return pe > 0 && pe <= bytes.Length - 4 && bytes[pe] == (byte)'P' && bytes[pe + 1] == (byte)'E' && bytes[pe + 2] == 0 && bytes[pe + 3] == 0;
    }

    private static byte[]? Inflate(Stream stream)
    {
        try
        {
            using (stream)
            using (var output = new MemoryStream())
            {
                var buffer = new byte[81920];
                int read;
                while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    output.Write(buffer, 0, read);
                    if (output.Length > 64L * 1024 * 1024)
                    {
                        return null;
                    }
                }

                return output.ToArray();
            }
        }
        catch (InvalidDataException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    private static string? AsText(byte[] bytes)
    {
        string text;
        int sample = Math.Min(bytes.Length, 4096);
        int oddZeros = 0;
        for (int i = 1; i < sample; i += 2)
        {
            if (bytes[i] == 0)
            {
                oddZeros++;
            }
        }

        if (oddZeros > sample / 2 * 8 / 10)
        {
            text = Encoding.Unicode.GetString(bytes, 0, bytes.Length & ~1);
        }
        else
        {
            int start = bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF ? 3 : 0;
            text = Encoding.UTF8.GetString(bytes, start, bytes.Length - start);
        }

        int printable = 0;
        foreach (char c in text)
        {
            if (!char.IsControl(c) || c is '\r' or '\n' or '\t')
            {
                printable += c == '�' ? 0 : 1;
            }
        }

        return text.Length > 0 && printable >= text.Length * 92 / 100 && text.Any(char.IsLetter) ? text : null;
    }

    private static bool LooksLikeCode(string value)
    {
        int signs = 0;
        foreach (char c in value)
        {
            if (c is '(' or ')' or ';' or '=' or '$' or '.' or '"' or '\'')
            {
                signs++;
            }
        }

        return signs >= 4 && value.Count(c => c == ' ') >= 2;
    }

    private static void AddLayer(Run run, string text, ScriptLanguage language, string how, int depth)
    {
        if (run.Result.Layers.Count >= MaxLayers || run.OutOfTime)
        {
            run.Result.Partial = true;
            return;
        }

        string key = text.Length > 4096 ? text[..2048] + text.Length.ToString(CultureInfo.InvariantCulture) + text[^2048..] : text;
        if (!run.Seen.Add(key))
        {
            return;
        }

        CollectCommands(run, text);
        if (depth + 1 > MaxDepth)
        {
            run.Result.Layers.Add(new UnfoldedLayer(text, language, how, depth + 1));
            return;
        }

        // La couche est dépliée à son tour ; on garde sa forme dépliée (les chaînes reconstituées y sont en clair).
        int index = run.Result.Layers.Count;
        run.Result.Layers.Add(new UnfoldedLayer(text, language, how, depth + 1));
        string normalized = UnfoldCore(run, text, language == ScriptLanguage.Unknown ? ScriptLanguage.PowerShell : language, depth + 1, isTop: false);
        if (!ReferenceEquals(normalized, text) && normalized != text)
        {
            run.Result.Layers[index] = new UnfoldedLayer(text + "\n" + normalized, language, how, depth + 1);
        }
    }

    [GeneratedRegex(@"(?:^|[""'\s(&|;])(?<cmd>(?:[a-z]:\\[^""'\r\n]{0,200}?\\)?(?:powershell|pwsh|cmd|mshta|rundll32|regsvr32|wscript|cscript|msiexec|curl|bitsadmin|certutil|schtasks|reg|wmic|forfiles|conhost|installutil|msbuild|regasm|regsvcs|odbcconf|hh)(?:\.exe)?[""']?\s+[^\r\n]{3,4000})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline, 2000)]
    private static partial Regex CommandLike();

    /// <summary>La même recherche sans le chemin du programme : sert quand un texte rempli de faux chemins épuise la première.</summary>
    [GeneratedRegex(@"(?:^|[""'\s(&|;\\])(?<cmd>(?:powershell|pwsh|cmd|mshta|rundll32|regsvr32|wscript|cscript|msiexec|curl|bitsadmin|certutil|schtasks|reg|wmic|forfiles|conhost|installutil|msbuild|regasm|regsvcs|odbcconf|hh)(?:\.exe)?[""']?\s+[^\r\n]{3,4000})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline, 2000)]
    private static partial Regex BareCommand();

    private static void CollectCommands(Run run, string text)
    {
        if (run.Result.Commands.Count >= MaxCommands || text.Length < 8)
        {
            return;
        }

        string scope = text.Length > 2_000_000 ? text[..2_000_000] : text;
        try
        {
            CollectCommands(run, CommandLike(), scope);
        }
        catch (RegexMatchTimeoutException)
        {
            run.Result.Partial = true;
            try
            {
                CollectCommands(run, BareCommand(), scope);
            }
            catch (RegexMatchTimeoutException)
            {
                // ce qui a été trouvé reste
            }
        }
    }

    private static void CollectCommands(Run run, Regex pattern, string scope)
    {
        foreach (Match m in pattern.Matches(scope))
        {
            string cmd = m.Groups["cmd"].Value.Trim().TrimEnd('"', '\'', ')', ';');
            if (cmd.Length >= 8 && !run.Result.Commands.Contains(cmd))
            {
                run.Result.Commands.Add(cmd);
                if (run.Result.Commands.Count >= MaxCommands)
                {
                    return;
                }
            }
        }
    }

    // ------------------------------------------------------------------ Décodeurs « un caractère sur N »

    /// <summary>Fonction PowerShell maison qui garde un caractère sur <see cref="Step"/> de son argument, à partir de <see cref="Start"/>.</summary>
    internal readonly record struct StrideDecoder(string Name, int Start, int Step);

    [GeneratedRegex(@"\bfunction\s+(?<name>[\w-]{1,64})\s*(?:\((?<params>[^()]{0,300})\))?\s*\{", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 1000)]
    private static partial Regex PsFunctionHead();

    [GeneratedRegex(@"\$(?<p>[\w:]{1,64})", RegexOptions.CultureInvariant)]
    private static partial Regex PsVariableName();

    [GeneratedRegex(@"\bparam\s*\(\s*(?:\[[^\]]{1,60}\]\s*)*\$(?<p>\w{1,64})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 1000)]
    private static partial Regex PsParamBlock();

    private const int MaxStrideDecoders = 8;

    /// <summary>
    /// Fonctions PowerShell qui reconstituent un texte en ne gardant qu'un caractère sur N de leur argument (« $r += $s[$i] ;
    /// $i += 5 », « $s.Substring($i, 1) ») : procédé des chargeurs GuLoader et Remcos, où chaque mot utile est noyé dans des
    /// lettres parasites. Le départ et le pas sont lus dans la fonction (nombres, ou variable qui en reçoit un).
    /// </summary>
    internal static List<StrideDecoder> FindStrideDecoders(string code)
    {
        var found = new List<StrideDecoder>();
        try
        {
            foreach (Match head in PsFunctionHead().Matches(code.Length > 4_000_000 ? code[..4_000_000] : code))
            {
                if (found.Count >= MaxStrideDecoders)
                {
                    break;
                }

                string? body = Braced(code, head.Index + head.Length - 1, 6000);
                if (body is null)
                {
                    continue;
                }

                var parameter = PsVariableName().Match(head.Groups["params"].Value);
                string? name = parameter.Success ? parameter.Groups["p"].Value : PsParamBlock().Match(body) is { Success: true } block ? block.Groups["p"].Value : null;
                if (name is not null && StrideOf(body, name) is { } stride)
                {
                    found.Add(new StrideDecoder(head.Groups["name"].Value, stride.Start, stride.Step));
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
            // texte trop tortueux : pas de décodeur reconnu
        }

        return found;
    }

    /// <summary>Contenu entre l'accolade ouvrante à <paramref name="open"/> et sa fermante (au plus <paramref name="max"/> caractères).</summary>
    private static string? Braced(string code, int open, int max)
    {
        if (open < 0 || open >= code.Length || code[open] != '{')
        {
            return null;
        }

        int depth = 0;
        for (int i = open; i < code.Length && i - open <= max; i++)
        {
            if (code[i] == '{')
            {
                depth++;
            }
            else if (code[i] == '}' && --depth == 0)
            {
                return code[(open + 1)..i];
            }
        }

        return null;
    }

    private static (int Start, int Step)? StrideOf(string body, string parameter)
    {
        string p = Regex.Escape(parameter);
        // Le caractère lu à la position de l'index, ajouté au résultat.
        // La fonction appelée peut être écrite dans une chaîne ou une variable (« $s.'Substring'($i, 1) », « $s.$m.Invoke($i, 1) »).
        var read = Regex.Match(body, @"(?:\+=|\+)\s*(?:\[char\]\s*)?\$" + p + @"\s*(?:\[\s*\$(?<i>\w{1,64})\s*\]|\.\s*(?:substring|chars|get_chars)\s*\(\s*\$(?<i>\w{1,64})\s*(?:,\s*1\s*)?\)|" +
            @"\.\s*\(?\s*(?:\$\w{1,64}|\x01\d+\x02|'[^'\r\n]{1,60}'|""[^""\r\n]{1,60}"")\s*\)?\s*(?:\.\s*invoke\s*)?\(\s*\$(?<i>\w{1,64})\s*,\s*1\s*\))",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexBudget);
        if (!read.Success)
        {
            return null;
        }

        string i = Regex.Escape(read.Groups["i"].Value);
        // « 5 », « (4+1) », « $pas », « ($pas + 1) » : les variables sont remplacées par le nombre qu'elles reçoivent.
        int? Number(string expression) => Arithmetic(Regex.Replace(expression, @"\$(?<v>\w{1,64})", m =>
        {
            var assigned = Regex.Match(body, @"\$" + Regex.Escape(m.Groups["v"].Value) + @"\s*=\s*(?<n>\d{1,4})\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexBudget);
            return assigned.Success ? assigned.Groups["n"].Value : "?";
        }, RegexOptions.CultureInvariant, RegexBudget));

        var step = Regex.Match(body, @"\$" + i + @"\s*(?:\+=|=\s*\$" + i + @"\s*\+)\s*(?<e>[\d($][\w \t$+*()-]{0,60})",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexBudget);
        var start = Regex.Match(body, @"\$" + i + @"\s*=\s*(?<e>(?!\$" + i + @"\b)[\d($][\w \t$+*()-]{0,60})",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexBudget);
        int? by = step.Success ? Number(step.Groups["e"].Value) : null;
        int? from = start.Success ? Number(start.Groups["e"].Value) : null;
        return by is >= 2 and <= 64 && from is >= 0 and <= 4096 ? (from.Value, by.Value) : null;
    }

    /// <summary>Résultat de l'opération en chiffres qui commence le texte (« 5 », « (4+1) », « 2*3-1 ») ; null si ce n'en est pas une.</summary>
    public static int? Arithmetic(string text)
    {
        int at = 0;
        char Next()
        {
            while (at < text.Length && text[at] is ' ' or '\t')
            {
                at++;
            }

            return at < text.Length ? text[at] : '\0';
        }

        long? Value()
        {
            if (Next() == '(')
            {
                at++;
                long? inner = Sum();
                if (inner is null || Next() != ')')
                {
                    return null;
                }

                at++;
                return inner;
            }

            int first = at;
            while (at < text.Length && at - first < 6 && char.IsAsciiDigit(text[at]))
            {
                at++;
            }

            return at > first ? long.Parse(text.AsSpan(first, at - first), CultureInfo.InvariantCulture) : null;
        }

        long? Product()
        {
            long? v = Value();
            while (v is not null && Next() == '*')
            {
                at++;
                v = Value() is { } r && Math.Abs(v.Value) < 1_000_000 ? v * r : null;
            }

            return v;
        }

        long? Sum()
        {
            long? v = Product();
            while (v is not null && Next() is '+' or '-')
            {
                bool minus = text[at++] == '-';
                v = Product() is { } r ? minus ? v - r : v + r : null;
            }

            return v;
        }

        return Sum() is { } total and >= 0 and <= 1_000_000 ? (int)total : null;
    }

    /// <summary>Texte gardé : un caractère sur <paramref name="step"/> à partir de <paramref name="start"/>.</summary>
    internal static string StrideDecode(string value, int start, int step)
    {
        var sb = new StringBuilder(value.Length / Math.Max(1, step) + 1);
        for (int i = start; i < value.Length; i += step)
        {
            sb.Append(value[i]);
        }

        return sb.ToString();
    }

    /// <summary>Appels des décodeurs sur une chaîne (« Nom 'xx' », « Nom('xx') », « Nom -Param 'xx' ») remplacés par le texte décodé.</summary>
    private static string Strided(string code, Ctx ctx, List<StrideDecoder>? decoders)
    {
        if (decoders is not { Count: > 0 })
        {
            return code;
        }

        foreach (var d in decoders)
        {
            if (ctx.Exhausted || ctx.Run.OutOfTime)
            {
                break;
            }

            var call = new Regex(@"(?<![\w$\-])" + Regex.Escape(d.Name) + @"(?:\s+(?:-\w{1,64}\s+)?\x01(?<a>\d+)\x02|\s*\(\s*\x01(?<a>\d+)\x02\s*\))",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexBudget);
            code = call.Replace(code, m =>
            {
                string value = ctx.Get(m, "a");
                string decoded = StrideDecode(value, d.Start, d.Step);
                if (decoded.Length == 0 || decoded.Count(c => c >= ' ' && c < 0x7F || c is '\t' or '\r' or '\n') < decoded.Length * 0.9)
                {
                    return m.Value;
                }

                ctx.Run.Strides++;
                return ctx.New(decoded) ?? m.Value;
            });
        }

        return code;
    }

    /// <summary>
    /// Définitions des décodeurs « un caractère sur N » d'un bloc de code PowerShell, en clair : un bloc suivant du même
    /// programme (journal des blocs de script) appelle souvent la fonction sans la redéfinir.
    /// </summary>
    public static string? StrideDecoderSource(string text)
    {
        if (text.Length < 40 || !text.Contains("function", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var sb = new StringBuilder();
        try
        {
            foreach (Match head in PsFunctionHead().Matches(text.Length > 4_000_000 ? text[..4_000_000] : text))
            {
                string? body = Braced(text, head.Index + head.Length - 1, 6000);
                if (body is null)
                {
                    continue;
                }

                var parameter = PsVariableName().Match(head.Groups["params"].Value);
                string? name = parameter.Success ? parameter.Groups["p"].Value : PsParamBlock().Match(body) is { Success: true } block ? block.Groups["p"].Value : null;
                if (name is not null && StrideOf(body, name) is not null && sb.Length < 16_000)
                {
                    sb.Append(text, head.Index, head.Length).Append(body).Append("}\n");
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
            return null;
        }

        return sb.Length == 0 ? null : sb.ToString();
    }

    // ------------------------------------------------------------------ Décodeurs XOR, octet par octet

    private const string KeyExpression = @"\(?\s*(?:\[[\w.]{1,30}\]\s*)?(?<k>0x[0-9a-f]{1,2}|\d{1,3}|\$[\w:]{1,64})\s*(?<index>\[)?";

    private static readonly Regex XorKey = new(@"-bx{~}or\s*".Replace("{~}", "", StringComparison.Ordinal) + KeyExpression,
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexBudget);

    /// <summary>Opération écrite dans l'autre sens : « 222 -bxor $b[$i] », « $cle[$i % $cle.Length] -bxor $b[$i] ».</summary>
    private static readonly Regex XorKeyFirst = new(@"(?<![\w$])(?<k>0x[0-9a-f]{1,2}|\d{1,3})\s*-bx{~}or\s*\$".Replace("{~}", "", StringComparison.Ordinal),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexBudget);

    private readonly record struct XorDecoder(string Name, byte[] Key, bool Base64, bool Wide);

    private const int MaxDeciphered = 4_000;

    /// <summary>
    /// Fonctions PowerShell qui déchiffrent par XOR une liste d'octets ou un texte Base64, avec une clé écrite dans le script
    /// (CountLoader, labo du 18/12 : « Nom @(0x8D,(100+67),0xAD…) ») : chaque appel est remplacé par son texte en clair.
    /// </summary>
    private static string Deciphered(string code, Ctx ctx)
    {
        if (code.IndexOf("-bxor", StringComparison.OrdinalIgnoreCase) < 0)
        {
            return code;
        }

        try
        {
            foreach (var decoder in FindXorDecoders(code, ctx))
            {
                if (ctx.Exhausted || ctx.Run.OutOfTime)
                {
                    break;
                }

                code = Decipher(code, ctx, decoder);
            }
        }
        catch (RegexMatchTimeoutException)
        {
            ctx.Run.Result.Partial = true;
        }

        return code;
    }

    private static List<XorDecoder> FindXorDecoders(string code, Ctx ctx)
    {
        var found = new List<XorDecoder>();
        foreach (Match head in PsFunctionHead().Matches(code.Length > 4_000_000 ? code[..4_000_000] : code))
        {
            if (found.Count >= MaxStrideDecoders)
            {
                break;
            }

            string? body = Braced(code, head.Index + head.Length - 1, 6000);
            if (body is null || body.IndexOf("-bxor", StringComparison.OrdinalIgnoreCase) < 0)
            {
                continue;
            }

            byte[]? key = null;
            foreach (Match m in XorKey.Matches(body).Concat(XorKeyFirst.Matches(body)))
            {
                string k = m.Groups["k"].Value;
                // « $b[$i] -bxor $cle[...] » : la clé est une liste ou un texte ; « -bxor $cle » : un nombre.
                key = k[0] != '$' ? OneByte(k) : KeyOf(code, head.Groups["params"].Value + "\n" + body, ctx, k);
                if (key is { Length: > 0 })
                {
                    break;
                }
            }

            if (key is { Length: > 0 } && key.Any(b => b != 0))
            {
                found.Add(new XorDecoder(head.Groups["name"].Value, key, body.Contains("base64", StringComparison.OrdinalIgnoreCase),
                    body.Contains("unicode.getstring", StringComparison.OrdinalIgnoreCase)));
            }
        }

        return found;
    }

    private static byte[]? OneByte(string number) => Evaluate(number) is { } v and >= 0 and <= 255 ? [(byte)v] : null;

    /// <summary>Clé tenue dans une variable : nombre, liste d'octets ou texte, donné dans la fonction ou ailleurs dans le script.</summary>
    private static byte[]? KeyOf(string code, string body, Ctx ctx, string variable)
    {
        string name = Regex.Escape(variable);
        var number = new Regex(name + @"\s*=\s*(?:\[[\w.]{1,30}\]\s*)?(?<n>0x[0-9a-f]{1,2}|\d{1,3})(?![\w.])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexBudget);
        var text = new Regex(name + @"\s*=\s*[^;\r\n\x01]{0,120}\x01(?<s>\d+)\x02", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexBudget);
        var list = new Regex(name + @"\s*=\s*(?:\[[\w.\[\]]{1,30}\]\s*)?@?\(", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexBudget);
        foreach (string place in new[] { body, code })
        {
            if (number.Match(place) is { Success: true } n)
            {
                return OneByte(n.Groups["n"].Value);
            }

            if (list.Match(place) is { Success: true } l && ByteList(place, l.Index + l.Length - 1, out _) is { } bytes)
            {
                return bytes;
            }

            if (text.Match(place) is { Success: true } t && ctx.Get(t, "s") is { Length: > 0 and <= 512 } s)
            {
                return Encoding.UTF8.GetBytes(s);
            }
        }

        return null;
    }

    /// <summary>Liste d'octets « (0x8D,(100+67),157…) » à partir de sa parenthèse ouvrante ; null si un élément n'est pas un nombre.</summary>
    private static byte[]? ByteList(string code, int open, out int after)
    {
        after = open;
        if (open >= code.Length || code[open] != '(')
        {
            return null;
        }

        var bytes = new List<byte>();
        int depth = 0, start = open + 1;
        for (int i = open; i < code.Length && i - open < 2_000_000; i++)
        {
            char c = code[i];
            if (c == '(')
            {
                depth++;
            }
            else if ((c == ',' && depth == 1) || (c == ')' && depth == 1))
            {
                string item = code[start..i].Trim();
                if (item.Length is 0 or > 80 || Evaluate(item) is not { } v || v is < 0 or > 255)
                {
                    return null;
                }

                bytes.Add((byte)v);
                start = i + 1;
                if (c == ')')
                {
                    after = i + 1;
                    return bytes.ToArray();
                }
            }
            else if (c == ')')
            {
                depth--;
            }
            else if (!(char.IsAsciiHexDigit(c) || c is 'x' or 'X' or '+' or '-' or '*' or '/' or ' ' or '\t' or '\r' or '\n'))
            {
                return null;
            }
        }

        return null;
    }

    private static string Decipher(string code, Ctx ctx, XorDecoder decoder)
    {
        var call = new Regex(@"(?<![\w$\-])" + Regex.Escape(decoder.Name) + @"(?![\w\-])\s*(?:-\w{1,64}\s+)?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexBudget);
        var sb = new StringBuilder(code.Length);
        int at = 0;
        foreach (Match m in call.Matches(code))
        {
            if (m.Index < at || ctx.Exhausted || ctx.Run.OutOfTime || ctx.Run.Result.Deciphered.Count >= MaxDeciphered)
            {
                continue;
            }

            int i = m.Index + m.Length;
            byte[]? data = null;
            int end = i;
            // « Nom @(…) », « Nom (…) », « Nom (@(…)) », « Nom ([byte[]](…)) », « Nom 'base64' ».
            int open = i, outer = 0;
            while (open < code.Length && open - i < 60 && outer < 3)
            {
                char c = code[open];
                if (c is ' ' or '@' or '\t')
                {
                    open++;
                }
                else if (c == '[')
                {
                    int close = code.IndexOf(']', open);
                    if (close < 0 || close - open > 24)
                    {
                        break;
                    }

                    open = close + 1;
                }
                else if (c == ']')
                {
                    open++;
                }
                else if (c == '(')
                {
                    data = ByteList(code, open, out end);
                    if (data is not null)
                    {
                        break;
                    }

                    outer++;
                    open++;
                }
                else if (c == '\x01' && decoder.Base64)
                {
                    int close = code.IndexOf('\x02', open);
                    if (close > 0 && int.TryParse(code.AsSpan(open + 1, close - open - 1), CultureInfo.InvariantCulture, out int literal) && literal < ctx.Lits.Count)
                    {
                        data = FromBase64Loose(ctx.Lits[literal], 4);
                        end = close + 1;
                    }

                    break;
                }
                else
                {
                    break;
                }
            }

            if (data is null || data.Length == 0)
            {
                continue;
            }

            byte[] clear = new byte[data.Length];
            for (int k = 0; k < data.Length; k++)
            {
                clear[k] = (byte)(data[k] ^ decoder.Key[k % decoder.Key.Length]);
            }

            if (IsProgram(clear))
            {
                if (ctx.Run.Result.Programs.Count < MaxPrograms)
                {
                    ctx.Run.Result.Programs.Add(clear);
                }

                continue;
            }

            string text = decoder.Wide ? Encoding.Unicode.GetString(clear) : Encoding.UTF8.GetString(clear);
            if (text.Count(c => c is >= ' ' and < '\x7F' or '\t' or '\r' or '\n') < text.Length * 0.9)
            {
                continue; // pas la bonne clé, ou des données
            }

            while (outer-- > 0 && end < code.Length)
            {
                int next = end;
                while (next < code.Length && code[next] == ' ')
                {
                    next++;
                }

                if (next < code.Length && code[next] == ')')
                {
                    end = next + 1;
                }
            }

            string? ph = ctx.New(text);
            if (ph is null)
            {
                break;
            }

            ctx.Run.Result.Deciphered.Add(text);
            sb.Append(code, at, m.Index - at).Append(' ').Append(ph);
            at = end;
        }

        return at == 0 ? code : sb.Append(code, at, code.Length - at).ToString();
    }

    // ------------------------------------------------------------------ Mots parasites

    /// <summary>Mots de PowerShell dont une lettre a été remplacée par un mot parasite (« functi#n », « r#turn », « str#ng »…).</summary>
    [GeneratedRegex(@"\bfuncti(?<o>[A-Za-z0-9~^_]{2,14})n\b|\bretur(?!n)(?<n>[A-Za-z0-9~^_]{2,14})\b|\br(?<e>[A-Za-z0-9~^_]{2,14})turn\b|\[str(?<i>[A-Za-z0-9~^_]{2,14})ng\]|\bs(?<u>[A-Za-z0-9~^_]{2,14})bstring\b|\bfunc(?<t>[A-Za-z0-9~^_]{2,14})ion\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 1000)]
    private static partial Regex BrokenKeyword();

    /// <summary>
    /// Code PowerShell dont une lettre est partout remplacée par un mot parasite : le code remis en clair, ou null. Il faut que le
    /// même parasite casse au moins deux mots connus, et que le texte ressemble à du PowerShell (des « $ »).
    /// </summary>
    internal static string? Unmarked(string value)
    {
        if (value.Length < 200 || Count(value, "$") < 3)
        {
            return null;
        }

        try
        {
            var votes = new Dictionary<(string Word, char Letter), int>();
            foreach (Match m in BrokenKeyword().Matches(value.Length > 400_000 ? value[..400_000] : value))
            {
                foreach (char letter in "oneiut")
                {
                    if (m.Groups[letter.ToString()] is { Success: true } g)
                    {
                        votes[(g.Value, letter)] = votes.GetValueOrDefault((g.Value, letter)) + 1;
                    }
                }
            }

            foreach (var ((word, letter), _) in votes.Where(v => v.Value >= 2).OrderByDescending(v => v.Value))
            {
                if (Count(value, word) >= 6)
                {
                    string clean = value.Replace(word, letter.ToString(), StringComparison.Ordinal);
                    if (clean.Contains("function", StringComparison.OrdinalIgnoreCase) || clean.Contains("return", StringComparison.OrdinalIgnoreCase))
                    {
                        return clean;
                    }
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
            // texte trop tortueux
        }

        return null;
    }

    // ------------------------------------------------------------------ Batch

    private static readonly HashSet<string> EnvironmentNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "appdata", "localappdata", "temp", "tmp", "userprofile", "windir", "systemroot", "systemdrive", "comspec", "programdata",
        "programfiles", "programfiles(x86)", "public", "username", "computername", "userdomain", "homedrive", "homepath", "path",
        "pathext", "random", "date", "time", "cd", "errorlevel", "processor_architecture", "allusersprofile", "os", "commonprogramfiles",
        "number_of_processors", "cmdcmdline", "psmodulepath", "onedrive", "logonserver", "sessionname"
    };

    /// <summary>
    /// Variable d'un fichier batch. Comme dans l'interpréteur de Windows : « %% » est un signe %, « %1 », « %* » et « %~dp0 » sont
    /// des arguments, et tout le reste, jusqu'au % suivant, est un nom (espaces, accents et émojis compris : les camoufleurs en
    /// glissent des milliers, jamais définis, entre les lettres des commandes).
    /// </summary>
    [GeneratedRegex(@"%%|%(?![\d~*])(?<n>[^%:=""\r\n]{1,400})(?::(?:~(?<s>-?\d+)(?:,(?<l>-?\d+))?|(?<from>[^=%]*)=(?<to>[^%]*)))?%", RegexOptions.CultureInvariant)]
    private static partial Regex BatchVariable();

    /// <summary>Valeurs identiques sur tous les PC : des lettres en sont tirées pour écrire une commande (« %public:~4,1% » = s).</summary>
    private static readonly Dictionary<string, string> KnownEnvironment = new(StringComparer.OrdinalIgnoreCase)
    {
        ["public"] = @"C:\Users\Public", ["programdata"] = @"C:\ProgramData", ["allusersprofile"] = @"C:\ProgramData", ["systemdrive"] = "C:",
        ["systemroot"] = @"C:\WINDOWS", ["windir"] = @"C:\WINDOWS", ["comspec"] = @"C:\WINDOWS\system32\cmd.exe", ["os"] = "Windows_NT",
        ["programfiles"] = @"C:\Program Files", ["programfiles(x86)"] = @"C:\Program Files (x86)", ["commonprogramfiles"] = @"C:\Program Files\Common Files",
        ["homedrive"] = "C:", ["pathext"] = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC"
    };

    /// <summary>« set "nom=valeur" » au milieu d'une ligne (après &amp;, une parenthèse, do ou else).</summary>
    [GeneratedRegex(@"\bset\s+""(?<n>[^=""]{1,400})=(?<v>[^""]*)""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BatchInnerSet();

    /// <summary>Une commande peut-elle commencer ici ? Lu à reculons : chercher « ( ( ( ( set » vers l'avant prenait un temps fou.</summary>
    private static bool StartsCommand(string line, int at)
    {
        int i = at - 1;
        for (; i >= 0 && (char.IsWhiteSpace(line[i]) || line[i] is '@' or '('); i--)
        {
            if (line[i] == '(')
            {
                return true;
            }
        }

        return i >= 0 && (line[i] is '&' or '|' or ';' || EndsWith("do") || EndsWith("else"));

        bool EndsWith(string word) => i + 1 >= word.Length && line.AsSpan(i + 1 - word.Length, word.Length).Equals(word, StringComparison.OrdinalIgnoreCase) &&
                                      (i + 1 == word.Length || !char.IsLetterOrDigit(line[i - word.Length]) && line[i - word.Length] != '_');
    }

    [GeneratedRegex(@"^\s*@?set\s+(?!/p)(?<arith>/a\s+)?(?:""(?<n>[^=""]+)=(?<v>[^""]*)""|(?<n>[^=\s""]+)=(?<v>[^\r\n]*))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BatchSet();

    [GeneratedRegex(@"[A-Za-z0-9+/]{64,}={0,2}", RegexOptions.CultureInvariant)]
    private static partial Regex Base64Run();

    private static string UnfoldBatch(Run run, string text, int depth, bool isTop)
    {
        var vars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var expanded = new StringBuilder(text.Length);
        var changedLines = new List<string>();
        bool delayed = text.Contains("enabledelayedexpansion", StringComparison.OrdinalIgnoreCase);
        int lines = 0;
        foreach (string raw in text.Split('\n'))
        {
            if (++lines > 300_000 || run.OutOfTime)
            {
                run.Result.Partial = true;
                break;
            }

            string line = raw.TrimEnd('\r');
            string trimmed = line.TrimStart();
            if (trimmed.StartsWith("::", StringComparison.Ordinal) || trimmed.StartsWith("rem ", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string value = ExpandBatch(line, vars, '%', run);
            if (delayed)
            {
                value = ExpandBatch(value, vars, '!', run);
            }

            value = RemoveCarets(value, run);
            var set = BatchSet().Match(value);
            if (set.Success && !set.Groups["arith"].Success)
            {
                vars[set.Groups["n"].Value] = set.Groups["v"].Value;
            }
            else if (!value.Equals(line, StringComparison.Ordinal) && changedLines.Count < 2000)
            {
                changedLines.Add(value);
            }

            // Définitions plus loin dans la ligne : elles servent aux lignes suivantes (Windows développe une ligne entière d'un coup).
            foreach (Match inner in BatchInnerSet().Matches(value.Length > 100_000 ? value[..100_000] : value).Where(m => StartsCommand(value, m.Index)))
            {
                vars[inner.Groups["n"].Value] = inner.Groups["v"].Value;
            }

            expanded.Append(value).Append('\n');
        }

        string result = expanded.ToString();
        if (changedLines.Count > 0 && (run.BatchExpansions >= 12 || run.Carets >= 12))
        {
            string revealed = string.Join("\n", changedLines);
            CollectCommands(run, revealed);
            if (run.Result.Layers.Count < MaxLayers)
            {
                run.Result.Layers.Add(new UnfoldedLayer(revealed, ScriptLanguage.Batch, "commandes reconstituées", depth + 1));
            }
        }

        // PowerShell écrit dans le fichier (« powershell -w hidden "…" ») : c'est là que les chargeurs Batch cachent leur vrai
        // travail. Il est lu comme du PowerShell, comme l'est tout le fichier quand PowerShell relit le batch lui-même (%~f0).
        if (depth < MaxDepth && text.Contains(U("shell"), StringComparison.OrdinalIgnoreCase))
        {
            foreach (string inline in InlinePowerShell(result).Take(4))
            {
                AddLayer(run, inline, ScriptLanguage.PowerShell, "PowerShell écrit dans le fichier", depth);
            }

            if (SelfReadByPowerShell(text))
            {
                AddLayer(run, text, ScriptLanguage.PowerShell, "fichier relu par PowerShell", depth);
            }
        }

        // Charge utile en Base64 dans le fichier (certutil -decode, PowerShell -enc écrit à la main...).
        string flat = text.Replace("\r", "", StringComparison.Ordinal).Replace("\n", "", StringComparison.Ordinal);
        int found = 0;
        foreach (Match m in Base64Run().Matches(flat.Length > 16_000_000 ? flat[..16_000_000] : flat))
        {
            if (m.Length >= 200 && found++ < 8 && FromBase64Loose(m.Value) is { } bytes && Classify(run, bytes, depth, ScriptLanguage.PowerShell, TBase64, text))
            {
                run.Result.Techniques.Add(TBase64);
            }
        }

        return result;
    }

    private static readonly Regex PowerShellCallRegex = new(U(@"(?:^|[\s&|(""'\\/@,;=^])(?:power{~}shell|pwsh)(?:\.exe)?(?=[\s""'])(?<rest>[^\r\n]{12,})"),
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline, RegexBudget);

    private static Regex PowerShellCall() => PowerShellCallRegex;

    /// <summary>Options de PowerShell suivies d'une valeur (la valeur n'est pas la commande).</summary>
    private static readonly string[] ValuedOptions =
    {
        "-w", "-wi", "-win", "-wind", "-windo", "-window", "-windows", "-windowst", "-windowsty", "-windowstyl", "-windowstyle",
        "-ep", "-ex", "-exe", "-exec", "-execu", "-execut", "-executi", "-executio", "-execution", "-executionp", "-executionpo",
        "-executionpol", "-executionpoli", "-executionpolic", "-executionpolicy", "-v", "-ve", "-version", "-inputformat", "-if",
        "-outputformat", "-of", "-o", "-configurationname", "-psconsolefile", "-workingdirectory", "-wd"
    };

    /// <summary>
    /// Scripts PowerShell écrits sur la ligne de commande de « powershell » dans un fichier batch : options sautées, script
    /// entre guillemets rétabli (« \" » et « "" » redeviennent des guillemets). Commande encodée et fichier à lancer exclus.
    /// </summary>
    internal static IEnumerable<string> InlinePowerShell(string batch)
    {
        foreach (Match m in PowerShellCall().Matches(batch.Length > 2_000_000 ? batch[..2_000_000] : batch))
        {
            string rest = m.Groups["rest"].Value.Trim();
            if (rest.Length > 1 && rest[0] is '"' or '\'' && char.IsWhiteSpace(rest[1]))
            {
                rest = rest[1..].TrimStart(); // fin des guillemets qui entourent le chemin complet du programme
            }

            bool skip = false;
            while (rest.Length > 1 && rest[0] is '-' or '/')
            {
                int space = rest.IndexOfAny(new[] { ' ', '\t' });
                string option = (space < 0 ? rest : rest[..space]).ToLowerInvariant().Replace('/', '-');
                rest = space < 0 ? "" : rest[(space + 1)..].TrimStart();
                if (option.Length >= 2 && "-command".StartsWith(option, StringComparison.Ordinal) && option != "-")
                {
                    break; // la suite est le script
                }

                if ((option.Length >= 2 && "-encodedcommand".StartsWith(option, StringComparison.Ordinal) && option.StartsWith("-e", StringComparison.Ordinal) &&
                     !option.StartsWith("-ex", StringComparison.Ordinal)) || option is "-f" or "-fi" or "-fil" or "-file")
                {
                    skip = true; // commande encodée (lue ailleurs) ou script dans un fichier
                    break;
                }

                if (ValuedOptions.Contains(option))
                {
                    int next = rest.IndexOfAny(new[] { ' ', '\t' });
                    rest = next < 0 ? "" : rest[(next + 1)..].TrimStart();
                }
            }

            if (skip || rest.Length < 30)
            {
                continue;
            }

            if (rest[0] == '"')
            {
                int end = rest.LastIndexOf('"');
                rest = end > 0 ? rest[1..end] : rest[1..];
            }

            // Dans un fichier batch, « %% » s'écrit pour « % » (reste d'une division en PowerShell).
            string script = rest.Replace("\\\"", "\"", StringComparison.Ordinal).Replace("\"\"", "\"", StringComparison.Ordinal)
                .Replace("%%", "%", StringComparison.Ordinal).Trim();
            if (script.Length >= 30)
            {
                yield return script;
            }
        }
    }

    /// <summary>Batch dont PowerShell relit le propre fichier (« gc '%~f0' », ReadAllText de %~dpnx0…) pour en exécuter des lignes.</summary>
    private static bool SelfReadByPowerShell(string text)
    {
        foreach (Match m in PowerShellCall().Matches(text.Length > 2_000_000 ? text[..2_000_000] : text))
        {
            string rest = m.Groups["rest"].Value;
            if (rest.Contains("%~f0", StringComparison.OrdinalIgnoreCase) || rest.Contains("%~dpnx0", StringComparison.OrdinalIgnoreCase) ||
                rest.Contains("%~dpf0", StringComparison.OrdinalIgnoreCase) || rest.Contains("%0", StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static string ExpandBatch(string line, Dictionary<string, string> vars, char marker, Run run)
    {
        if (line.IndexOf(marker) < 0)
        {
            return line;
        }

        var regex = marker == '%' ? BatchVariable() : DelayedVariable();
        return regex.Replace(line, m =>
        {
            string name = m.Groups["n"].Value;
            if (name.Length == 0 || char.IsAsciiDigit(name[0]) || name[0] == '~' || name[0] == '*')
            {
                return m.Value;
            }

            // Variable collée à des lettres des deux côtés (« po%x%wer ») : fragment ou bruit inséré dans un mot.
            bool inWord = m.Index > 0 && char.IsLetter(line[m.Index - 1]) && m.Index + m.Length < line.Length &&
                          char.IsLetter(line[m.Index + m.Length]);
            if (!vars.TryGetValue(name, out string? value))
            {
                if (EnvironmentNames.Contains(name))
                {
                    if (!m.Groups["s"].Success || !KnownEnvironment.TryGetValue(name, out value))
                    {
                        return m.Value;
                    }
                }
                else
                {
                    // Variable jamais définie : Batch la remplace par un texte vide.
                    run.BatchExpansions += inWord ? 1 : 0;
                    return "";
                }
            }

            run.BatchExpansions += m.Groups["s"].Success || (m.Groups["from"].Success && m.Groups["from"].Value.Length > 0) ||
                                   (inWord && value.Length <= 3) ? 1 : 0;
            if (m.Groups["s"].Success)
            {
                int s = int.Parse(m.Groups["s"].ValueSpan, CultureInfo.InvariantCulture);
                int start = s < 0 ? Math.Max(0, value.Length + s) : Math.Min(s, value.Length);
                int end = value.Length;
                if (m.Groups["l"].Success)
                {
                    int l = int.Parse(m.Groups["l"].ValueSpan, CultureInfo.InvariantCulture);
                    end = l < 0 ? Math.Max(start, value.Length + l) : Math.Min(value.Length, start + l);
                }

                return value[start..end];
            }

            if (m.Groups["from"].Success && m.Groups["from"].Value.Length > 0)
            {
                return value.Replace(m.Groups["from"].Value.TrimStart('*'), m.Groups["to"].Value, StringComparison.OrdinalIgnoreCase);
            }

            return value;
        });
    }

    [GeneratedRegex(@"!(?<n>[^!\s:=""]{1,64})(?::(?:~(?<s>-?\d+)(?:,(?<l>-?\d+))?|(?<from>[^=!]*)=(?<to>[^!]*)))?!", RegexOptions.CultureInvariant)]
    private static partial Regex DelayedVariable();

    private static string RemoveCarets(string line, Run run)
    {
        if (line.IndexOf('^') < 0)
        {
            return line;
        }

        var sb = new StringBuilder(line.Length);
        bool quoted = false;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '"')
            {
                quoted = !quoted;
            }

            if (c == '^' && !quoted && i + 1 < line.Length)
            {
                run.Carets += char.IsLetterOrDigit(line[i + 1]) ? 1 : 0;
                sb.Append(line[++i]);
                continue;
            }

            sb.Append(c);
        }

        return sb.ToString();
    }
}
