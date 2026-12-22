using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Documents;
using System.Windows.Media;
using Microsoft.Win32;
using Rempart.UI.Services;

namespace Rempart.UI.Infrastructure;

/// <summary>
/// Langue de l'interface (français, anglais). Le texte français sert de clé (à la manière de gettext) : une traduction
/// absente laisse simplement le français, jamais une clé technique à l'écran.
/// <list type="bullet">
/// <item>Textes écrits dans le XAML : traduits au chargement de chaque élément (aucune modification des vues).</item>
/// <item>Textes calculés en C# : <see cref="T"/> et <see cref="F"/>.</item>
/// <item>Textes du service (noms des boucliers…) : traduits à l'affichage quand ils figurent dans le dictionnaire.</item>
/// </list>
/// Le changement est immédiat : les fenêtres ouvertes sont retraduites et les vues-modèles notifient leurs textes.
/// Choix mémorisé par utilisateur (interface.json) ; à défaut, celui de l'installateur (HKLM\SOFTWARE\Rempart\Language).
/// </summary>
public static class Loc
{
    public const string PrefKey = "Language";
    private const string MachineKey = @"SOFTWARE\Rempart";

    private static readonly CultureInfo En = new("en-US");
    private static readonly ConditionalWeakTable<DependencyObject, Dictionary<DependencyProperty, Entry>> Originals = new();
    private static Dictionary<string, string>? _en;
    private static HashSet<string>? _values;
    private static bool _hooked;
    private static bool _everEnglish;

    private sealed class Entry
    {
        public string Source = "";
        public string Applied = "";
    }

    public static string Language { get; private set; } = "fr";
    public static bool IsEnglish => Language == "en";

    /// <summary>Culture des dates et des nombres affichés.</summary>
    public static CultureInfo Culture => IsEnglish ? En : Res.Fr;

    public static event Action? LanguageChanged;

    /// <summary>Signe pour cent : « 12 % » en français, « 12% » en anglais.</summary>
    public static string Pct => IsEnglish ? "%" : " %";

    /// <summary>Captures (--snapshot) : textes français rencontrés sans traduction anglaise, pour mesurer la couverture.</summary>
    public static HashSet<string>? MissingLog { get; set; }

    /// <summary>Langue mémorisée (utilisateur, sinon installateur), appliquée avant l'ouverture de la première fenêtre.</summary>
    public static void Initialize(string? forced = null)
    {
        string? chosen = forced ?? InterfacePrefs.Get(PrefKey) ?? MachineDefault();
        Language = Normalize(chosen);
        _everEnglish |= IsEnglish;
        ApplyCulture();
    }

    /// <summary>Les textes composés par le code ($"{x:0.#} %") suivent la langue : « 3,1 » en français, « 3.1 » en anglais.</summary>
    private static void ApplyCulture()
    {
        CultureInfo.CurrentCulture = Culture;
        CultureInfo.DefaultThreadCurrentCulture = Culture;
    }

    public static void SetLanguage(string language, bool save = true)
    {
        string value = Normalize(language);
        if (save)
        {
            InterfacePrefs.Set(PrefKey, value);
        }

        if (value == Language)
        {
            return;
        }

        Language = value;
        _everEnglish |= IsEnglish;
        ApplyCulture();
        foreach (Window w in Application.Current.Windows)
        {
            Apply(w);
        }

        LanguageChanged?.Invoke();
    }

    private static string Normalize(string? language) =>
        string.Equals(language, "en", StringComparison.OrdinalIgnoreCase) ? "en" : "fr";

    private static string? MachineDefault()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(MachineKey);
            return key?.GetValue(PrefKey) as string;
        }
        catch
        {
            return null;
        }
    }

    // ------------------------------------------------------------------ Traduction

    /// <summary>Traduit un texte français (inchangé en français, ou si la traduction manque).</summary>
    public static string T(string? french) => Translate(french, data: false);

    /// <param name="data">Texte lié venu du code ou du service : il peut aussi s'agir d'une donnée (nom, chemin), notée
    /// comme traduction manquante seulement si elle a l'allure d'une phrase française.</param>
    private static string Translate(string? french, bool data)
    {
        if (string.IsNullOrEmpty(french) || !IsEnglish)
        {
            return french ?? "";
        }

        if (Find(french, depth: 0) is { } english)
        {
            return english;
        }

        if (!data || LooksFrench.IsMatch(french))
        {
            Miss(french);
        }

        MissWord(french);

        return french;
    }

    /// <summary>Fin d'une phrase puis début de la suivante, ou retour à la ligne.</summary>
    private static readonly System.Text.RegularExpressions.Regex SentenceBreak = new(
        @"((?<=[.!?…]|[.!?]\s?»)[ ](?=[\p{L}«•✓(])|(?<=\))[ ](?=\p{Lu})|\n)", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>
    /// Traduction d'un texte composé par le service, ou null si rien n'y est connu. D'abord ce qui est connu en entier :
    /// le texte même, puis ses phrases ou ses morceaux (« · », « — », « ; ») si tous le sont, un modèle à trous, une
    /// énumération, « titre : suite ». À défaut, les morceaux connus seulement : le reste (noms, chemins) ne change pas.
    /// </summary>
    private static string? Find(string text, int depth)
    {
        if (Lookup(text) is { } known)
        {
            return known;
        }

        string core = text.Trim(' ');
        if (core.Length < 3 || depth > 6)
        {
            return null;
        }

        if (core.Length < text.Length)
        {
            return Find(core, depth + 1) is { } inside
                ? text[..(text.Length - text.TrimStart(' ').Length)] + inside + text[text.TrimEnd(' ').Length..]
                : null;
        }

        if (text.IndexOfAny(WordBreaks) < 0)
        {
            return null;
        }

        lock (ComposedLock)
        {
            if (FindCache.TryGetValue(text, out var cached))
            {
                return cached;
            }

            string? result = Compose(text, depth);
            if (FindCache.Count > 8192)
            {
                FindCache.Clear();
            }

            return FindCache[text] = result;
        }
    }

    private static readonly Dictionary<string, string?> FindCache = new(StringComparer.Ordinal);

    private static string? Compose(string text, int depth)
    {
        string? partly = null;
        foreach (var (mark, written) in Marks)
        {
            if (text.Contains(mark, StringComparison.Ordinal))
            {
                var (joined, all) = Pieces(text.Split(mark), written, depth);
                if (all)
                {
                    return joined;
                }

                partly ??= joined;
            }
        }

        var sentences = SentenceBreak.Split(text);
        if (sentences.Length > 1)
        {
            var (joined, all) = Pieces(sentences, null, depth);
            if (all)
            {
                return joined;
            }

            partly ??= joined;
        }

        if (TranslateList(text, whole: true) is { } list)
        {
            return list;
        }

        if ((MatchPattern(text) ?? (text[^1] == '.' ? MatchPattern(text[..^1]) + "." : MatchPattern(text + ".")?.TrimEnd('.'))) is { Length: > 1 } composed)
        {
            return composed;
        }

        // Titres du service « Fichier suspect : setup.exe » : le début est traduit, le nom reste tel quel. Suite en
        // énumération « a, b, c » (procédés d'un script camouflé…) : chaque élément connu est traduit.
        int colon = text.IndexOf(" : ", StringComparison.Ordinal);
        if (colon > 0 && Dictionary.TryGetValue(text[..colon] + " : {0}", out var pattern))
        {
            string rest = text[(colon + 3)..];
            return string.Format(Culture, pattern, Find(rest, depth + 1) ?? TranslateList(rest) ?? Quotes(rest));
        }

        if (partly is not null)
        {
            return partly;
        }

        // Morceau collé derrière un nom ou un chemin : « outil.exe (non signé) », « C:\Outils, lancé par x.exe ».
        if ((MatchTail(text) ?? (text[^1] == '.' ? MatchTail(text[..^1]) + "." : null)) is { Length: > 1 } tail)
        {
            return tail;
        }

        // « cmd.exe : description » (indices du fil d'attaque) : le nom reste, la description est traduite.
        int open = text.IndexOf(" (", StringComparison.Ordinal);
        string? titled = colon > 0 ? Pieces(new[] { text[..colon], text[(colon + 3)..] }, ": ", depth).Joined : null;
        if (titled is not null && (open < 0 || colon < open))
        {
            return titled;
        }

        // « setup.exe (programme non signé, lancé depuis un emplacement à risque) » : l'intérieur de la parenthèse.
        string end = text.EndsWith(").", StringComparison.Ordinal) ? ")." : text[^1] == ')' ? ")" : "";
        if (open > 0 && end.Length > 0 && open + 2 < text.Length - end.Length && Balanced(text[(open + 2)..^end.Length]))
        {
            string head = text[..open], inside = text[(open + 2)..^end.Length];
            string? headFound = Find(head, depth + 1), insideFound = Find(inside, depth + 1) ?? TranslateList(inside);
            if (headFound is not null || insideFound is not null)
            {
                return (headFound ?? Quotes(head)) + " (" + (insideFound ?? Quotes(inside)) + end;
            }
        }

        return titled ?? MatchPattern(text, loose: true);
    }

    private static bool Balanced(string text)
    {
        int level = 0;
        foreach (char c in text)
        {
            level += c == '(' ? 1 : c == ')' ? -1 : 0;
            if (level < 0)
            {
                return false;
            }
        }

        return level == 0;
    }

    private static readonly (string French, string English)[] Marks = { (" · ", " · "), (" — ", " — "), (" ; ", "; ") };

    /// <summary>Morceaux traduits un à un puis recollés (null : aucun n'est connu). Sans repère, les séparateurs sont dans la liste.</summary>
    private static (string? Joined, bool All) Pieces(string[] parts, string? mark, int depth)
    {
        bool any = false, all = true;
        for (int i = 0; i < parts.Length; i++)
        {
            if ((mark is null && i % 2 == 1) || parts[i].Length == 0)
            {
                continue;
            }

            string? found = Find(parts[i], depth + 1) ?? TranslateList(parts[i]);
            any |= found is not null;
            all &= found is not null;
            parts[i] = found ?? Quotes(parts[i]);
        }

        return any ? (string.Join(mark ?? "", parts), all) : (null, false);
    }

    /// <summary>
    /// Texte présent au dictionnaire, tel quel ou à un détail près : morceau que le service colle après un autre (espace en
    /// tête), phrase citée sans son point final, ou dont la première lettre a changé de casse.
    /// </summary>
    private static string? Lookup(string text)
    {
        if (Dictionary.TryGetValue(text, out var exact))
        {
            return exact;
        }

        if (FrenchPercent.IsMatch(text))
        {
            return text[..^2].Replace(',', '.') + "%"; // « 85 % »
        }

        if (text.Length < 4 || text.IndexOf(' ') < 0)
        {
            return null; // mot seul : peut-être le nom d'un programme, seul le mot exact compte
        }

        if (Dictionary.TryGetValue(" " + text, out var tail))
        {
            return tail.TrimStart(' ');
        }

        bool dot = text[^1] == '.';
        string body = dot ? text[..^1] : text;
        char first = text[0];
        char other = char.IsUpper(first) ? char.ToLowerInvariant(first) : char.ToUpperInvariant(first);
        foreach (string form in other == first ? new[] { body } : new[] { body, other + body[1..] })
        {
            if (!Dictionary.TryGetValue(form, out var found) && !Dictionary.TryGetValue(form + ".", out found))
            {
                continue;
            }

            found = found.TrimEnd('.');
            return (form[0] == first ? found : Cased(found, char.IsUpper(first))) + (dot ? "." : "");
        }

        // Texte raccourci par le service (« a démarré du code situé dans une zone mé… ») : la phrase entière le remplace.
        if (text[^1] == '…' && text.Length >= 24)
        {
            foreach (var (french, english) in Dictionary)
            {
                if (french.Length >= text.Length && french.StartsWith(body[..^1], StringComparison.Ordinal) && !french.Contains('{'))
                {
                    return english;
                }
            }
        }

        return null;
    }

    /// <summary>Majuscule ou minuscule en tête, sans toucher aux sigles (« DNS… », « YARA… »).</summary>
    private static string Cased(string english, bool upper) =>
        english.Length < 2 ? english
        : upper ? char.ToUpperInvariant(english[0]) + english[1..]
        : char.IsUpper(english[1]) ? english
        : char.ToLowerInvariant(english[0]) + english[1..];

    /// <summary>Valeur laissée telle quelle (nom, chemin…) : seuls changent les guillemets, les dates en toutes lettres et les nombres (« 99,6 » → « 99.6 »).</summary>
    private static string Quotes(string value) => FrenchNumber.IsMatch(value)
        ? value.Replace("\u00A0", ",").Replace("\u202F", ",").Replace(" ", ",") is var n && value.LastIndexOf(',') is var c && c > 0 ? n[..c] + "." + n[(c + 1)..] : n
        : FrenchDate.Replace(value.Replace("« ", "“").Replace(" »", "”"), m =>
        En.DateTimeFormat.GetMonthName(Array.IndexOf(Months, m.Groups[2].Value) + 1) + " " + m.Groups[1].Value + (m.Groups[3].Success ? ", " + m.Groups[3].Value : ""));

    private static readonly System.Text.RegularExpressions.Regex FrenchPercent = new(
        @"^\d{1,3}(?:,\d{1,2})?[ \u00A0\u202F]%$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static readonly System.Text.RegularExpressions.Regex FrenchNumber = new(
        @"^\d{1,3}(?:[ \u00A0\u202F]\d{3})*(?:,\d{1,2})?$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static readonly string[] Months =
        { "janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre" };

    private static readonly System.Text.RegularExpressions.Regex FrenchDate = new(
        @"\b(\d{1,2})(?:er)? (" + string.Join("|", Months) + @")(?: (\d{4}))?\b", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static readonly System.Text.RegularExpressions.Regex LooksFrench = new(
        @"[éèêàçùœ]|\b(le|la|les|des|du|une?|et|ou|pour|dans|sur|avec|sans|est|sont|pas|aucune?|votre|vos|cette?|qui|que|au|aux|par|plus|fichiers?|programmes?|menaces?)\b",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    // ------------------------------------------------------------------ Phrases composées

    /// <summary>
    /// Phrase déjà composée par le code ou le service (« 12 éléments supprimés. », « Actif — 3 lecteur(s) surveillé(s) ») :
    /// reconnue grâce aux modèles du dictionnaire (« {0} éléments supprimés. »), puis recomposée en anglais avec les mêmes
    /// valeurs (elles-mêmes traduites si elles figurent au dictionnaire). Seuls les modèles assez longs servent (4 lettres
    /// fixes au moins), la phrase doit leur correspondre en entier, et chaque modèle est rangé sous son plus long mot fixe :
    /// la plupart des textes (noms, nombres, chemins) sont écartés sans calcul.
    /// </summary>
    private sealed record Composed(System.Text.RegularExpressions.Regex Strict, System.Text.RegularExpressions.Regex Loose, string English, int Groups, int Weight, string[] Fixed, char First);

    private static readonly char[] WordBreaks = { ' ', '\n' };
    private static Dictionary<string, List<Composed>>? _byWord;
    private static readonly object ComposedLock = new();

    private static List<Composed> _tails = new();

    private static string? MatchTail(string text)
    {
        lock (ComposedLock)
        {
            _byWord ??= BuildPatterns();
            return TryAll(_tails.Where(c => Fits(c.Fixed, text)).ToList(), text, loose: false);
        }
    }

    /// <param name="loose">Faux : chaque valeur a ses parenthèses équilibrées. Vrai : dernier recours, sans cette exigence.</param>
    private static string? MatchPattern(string text, bool loose = false)
    {
        if (text.Length < 4 || text.IndexOfAny(WordBreaks) < 0)
        {
            return null;
        }

        lock (ComposedLock)
        {
            _byWord ??= BuildPatterns();
            string? result = null;
            // Le modèle le plus précis de toute la phrase d'abord, quel que soit le mot qui y mène.
            var candidates = text.Split(WordBreaks, StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.OrdinalIgnoreCase)
                .Where(_byWord.ContainsKey).SelectMany(word => _byWord[word]).Where(c => Fits(c.Fixed, text)).ToList();
            if (candidates.Count > 0)
            {
                candidates.Sort((x, y) => y.Weight.CompareTo(x.Weight));
                result = TryAll(candidates, text, loose);
            }

            return result;
        }
    }

    /// <summary>Tous les morceaux fixes du modèle sont dans le texte, dans l'ordre : évite presque tous les calculs inutiles.</summary>
    private static bool Fits(string[] pieces, string text)
    {
        int at = 0;
        foreach (string piece in pieces)
        {
            int found = text.IndexOf(piece, at, StringComparison.Ordinal);
            if (found < 0)
            {
                return false;
            }

            at = found + piece.Length;
        }

        return true;
    }

    private static string? TryAll(List<Composed> candidates, string text, bool loose)
    {
        foreach (var c in candidates)
        {
            var m = (loose ? c.Loose : c.Strict).Match(text);
            if (!m.Success)
            {
                continue;
            }

            var values = new object?[c.Groups];
            for (int i = 0; i < c.Groups; i++)
            {
                string value = m.Groups["p" + i].Value;
                // Valeur elle-même française (« 6 leurres », nom d'un mode) : traduite à son tour, plus courte, donc sans boucle.
                values[i] = (value.Length < text.Length ? Find(value, depth: 1) : null) ?? TranslateList(value) ?? Quotes(value);
            }

            try
            {
                string english = string.Format(Culture, c.English, values);
                return c.First == '\0' || c.First == text[0] ? english : Cased(english, char.IsUpper(text[0]));
            }
            catch (FormatException)
            {
                return null;
            }
        }

        return null;
    }

    /// <summary>Virgule d'une énumération, sauf à l'intérieur d'une parenthèse (« type de programme (fenêtre, console…) »).</summary>
    private static readonly System.Text.RegularExpressions.Regex ListBreak = new(
        @", (?![^()]*\))", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>Énumération « a, b, c » (raisons du modèle de détection…) : chaque élément connu est traduit, les autres restent.</summary>
    /// <param name="whole">Vrai : seulement si chaque élément est connu (un mot seul, « HTTP », compte comme un nom).</param>
    private static string? TranslateList(string value, bool whole = false)
    {
        if (!value.Contains(", ", StringComparison.Ordinal))
        {
            return null;
        }

        bool changed = false;
        var parts = ListBreak.Split(value);
        for (int i = 0; i < parts.Length; i++)
        {
            string? english = Lookup(parts[i]) ?? MatchPattern(parts[i]);
            if (english is not null)
            {
                parts[i] = english;
                changed = true;
            }
            else if (whole && parts[i].Contains(' '))
            {
                return null;
            }
        }

        return changed ? string.Join(", ", parts) : null;
    }

    /// <summary>
    /// Modèles tirés d'une entrée du dictionnaire : sans les espaces du bord, et, pour un morceau que le service colle
    /// derrière une autre phrase (« (non signé) », «, lancé par {0} »), avec un trou à la place de ce qui le précède. Deux
    /// trous qui se touchent n'en font qu'un : rien ne dirait où couper entre leurs valeurs.
    /// </summary>
    private static IEnumerable<KeyValuePair<string, string>> Forms(KeyValuePair<string, string> entry)
    {
        string french = entry.Key.Trim(' '), english = entry.Value.Trim(' ');
        for (int i = 0; i < 9; i++)
        {
            string pair = "{" + i + "}{" + (i + 1) + "}";
            if (french.Contains(pair, StringComparison.Ordinal) && english.Contains(pair, StringComparison.Ordinal))
            {
                french = french.Replace("}{" + (i + 1) + "}", "}");
                english = english.Replace("}{" + (i + 1) + "}", "}");
            }
        }

        yield return new(french, english);
        if (entry.Key.StartsWith(" (", StringComparison.Ordinal) || entry.Key.StartsWith(", ", StringComparison.Ordinal))
        {
            yield return new("{9}" + entry.Key, "{9}" + entry.Value);
        }
    }

    private static Dictionary<string, List<Composed>> BuildPatterns()
    {
        var tails = new List<Composed>();
        var byWord = new Dictionary<string, List<Composed>>(StringComparer.OrdinalIgnoreCase); // la casse du premier mot peut changer
        var hole = new System.Text.RegularExpressions.Regex(@"\{(\d+)(?::[^}]*)?\}");
        foreach (var (key, translation) in Dictionary.SelectMany(Forms))
        {
            string french = key, english = translation;
            var holes = hole.Matches(french);
            if (holes.Count == 0 || hole.Replace(french, "").Count(char.IsLetter) < 4)
            {
                continue;
            }

            // Mot repère : le plus long mot fixe entier (séparé par des espaces, jamais collé à un trou).
            string? anchor = null;
            foreach (string word in french.Split(WordBreaks, StringSplitOptions.RemoveEmptyEntries))
            {
                if (!word.Contains('{') && !word.Contains('}') && word.Count(char.IsLetter) >= 3 && (anchor is null || word.Length > anchor.Length))
                {
                    anchor = word;
                }
            }

            if (anchor is null)
            {
                continue;
            }

            // Modèle → expression : texte fixe échappé, trous capturés (un trou répété doit reprendre la même valeur).
            // Deux versions : la stricte exige des parenthèses équilibrées dans chaque valeur, pour que « {0} ({1}, score…) »
            // ne coupe pas « … (confiance 99,6 %) · … » à la première parenthèse ; la souple sert si la stricte échoue.
            System.Text.RegularExpressions.Regex Build(bool balanced)
            {
                var sb = new System.Text.StringBuilder("^");
                var seen = new HashSet<int>();
                int at = 0;
                foreach (System.Text.RegularExpressions.Match h in holes)
                {
                    sb.Append(System.Text.RegularExpressions.Regex.Escape(french[at..h.Index]));
                    int n = int.Parse(h.Groups[1].Value, CultureInfo.InvariantCulture);
                    sb.Append(!seen.Add(n) ? $"\\k<p{n}>"
                        : balanced ? $"(?<p{n}>(?:[^()]|\\((?<d{n}>)|\\)(?<-d{n}>))+?)(?(d{n})(?!))"
                        : $"(?<p{n}>.+?)");
                    at = h.Index + h.Length;
                }

                sb.Append(System.Text.RegularExpressions.Regex.Escape(french[at..])).Append('$');
                if (char.IsLetter(french[0]))
                {
                    sb.Remove(1, 1).Insert(1, "[" + char.ToUpperInvariant(french[0]) + char.ToLowerInvariant(french[0]) + "]");
                }

                return new System.Text.RegularExpressions.Regex(sb.ToString(),
                    System.Text.RegularExpressions.RegexOptions.CultureInvariant | System.Text.RegularExpressions.RegexOptions.Singleline);
            }

            int max = holes.Max(h => int.Parse(h.Groups[1].Value, CultureInfo.InvariantCulture));
            if (!byWord.TryGetValue(anchor, out var list))
            {
                byWord[anchor] = list = new List<Composed>();
            }

            (french.StartsWith("{9}", StringComparison.Ordinal) ? tails : list).Add(new Composed(Build(balanced: true), Build(balanced: false), english, max + 1, hole.Replace(french, "").Length,
                hole.Replace(char.IsLetter(french[0]) ? french[1..] : french, "\u0001").Split('\u0001', StringSplitOptions.RemoveEmptyEntries),
                char.IsLetter(french[0]) ? french[0] : '\0'));
        }

        tails.Sort((x, y) => y.Weight.CompareTo(x.Weight));
        _tails = tails;
        return byWord;
    }

    private static void Miss(string french)
    {
        if (MissingLog is not null && !EnglishValues.Contains(french) && (french.Contains(' ') || french.Any(c => c is >= 'À' and <= 'ÿ')) && french.Any(char.IsLetter))
        {
            MissingLog.Add(french);
        }
    }

    /// <summary>Mot seul sans accent (« Emplacement », « Corbeille ») : noté à part, car ce peut être un nom de programme.</summary>
    private static void MissWord(string text)
    {
        if (MissingLog is not null && text.Length >= 3 && text.All(char.IsLetter) && text.Any(char.IsLower) && !EnglishValues.Contains(text))
        {
            MissingLog.Add("(mot) " + text);
        }
    }

    /// <summary>Texte à trous : <c>Loc.F("{0} menaces bloquées", n)</c>. Le modèle français est la clé.</summary>
    public static string F(string frenchFormat, params object?[] args) => string.Format(Culture, T(frenchFormat), args);

    /// <summary>Accord en nombre : <c>Loc.Plural(n, "{0} menace", "{0} menaces")</c> (1 et 0 au singulier en français).</summary>
    public static string Plural(long count, string one, string many)
    {
        bool single = IsEnglish ? count == 1 : count <= 1;
        return F(single ? one : many, count);
    }

    public static bool Has(string french) => Dictionary.ContainsKey(french);

    private static Dictionary<string, string> Dictionary => _en ??= LoadEnglish();

    private static HashSet<string> EnglishValues => _values ??= new HashSet<string>(Dictionary.Values);

    private static Dictionary<string, string> LoadEnglish()
    {
        try
        {
            using var stream = typeof(Loc).Assembly.GetManifestResourceStream("Rempart.UI.Lang.en.json");
            if (stream is not null)
            {
                return JsonSerializer.Deserialize<Dictionary<string, string>>(stream, new JsonSerializerOptions { ReadCommentHandling = JsonCommentHandling.Skip })
                       ?? new Dictionary<string, string>();
            }
        }
        catch
        {
            // dictionnaire illisible : l'interface reste en français
        }

        return new Dictionary<string, string>();
    }

    // ------------------------------------------------------------------ Textes du XAML

    /// <summary>
    /// Traduit chaque élément à sa première mise en page (pages, modèles de listes, menus, fenêtres). WPF ne diffuse
    /// « Loaded » qu'aux éléments qui ont leur propre gestionnaire ; « SizeChanged », lui, est levé pour tout élément
    /// affiché, y compris ceux créés plus tard (cartes dépliées, listes déroulantes).
    /// </summary>
    public static void Hook()
    {
        if (_hooked)
        {
            return;
        }

        _hooked = true;
        EventManager.RegisterClassHandler(typeof(FrameworkElement), FrameworkElement.SizeChangedEvent, new SizeChangedEventHandler((s, e) =>
        {
            // Tant que l'anglais n'a jamais servi, rien à faire : le XAML est déjà en français.
            if (s is DependencyObject d && _everEnglish)
            {
                ApplyElement(d);
            }
        }), handledEventsToo: true);
    }

    /// <summary>Retraduit tout un arbre visuel (changement de langue à chaud).</summary>
    public static void Apply(DependencyObject root)
    {
        ApplyElement(root);
        int count = root is Visual or System.Windows.Media.Media3D.Visual3D ? VisualTreeHelper.GetChildrenCount(root) : 0;
        for (int i = 0; i < count; i++)
        {
            Apply(VisualTreeHelper.GetChild(root, i));
        }
    }

    private static void ApplyElement(DependencyObject d)
    {
        switch (d)
        {
            case TextBlock tb:
                ApplyTextBlock(tb);
                break;
            case HeaderedContentControl hc:
                Translate(hc, HeaderedContentControl.HeaderProperty);
                Translate(hc, ContentControl.ContentProperty);
                break;
            case HeaderedItemsControl hi:
                Translate(hi, HeaderedItemsControl.HeaderProperty);
                break;
            case ContentControl cc and not Window:
                Translate(cc, ContentControl.ContentProperty);
                break;
            case TextBox box:
                Translate(box, FrameworkElement.TagProperty); // texte d'invite des champs
                break;
            case Window w:
                Translate(w, Window.TitleProperty);
                break;
        }

        if (d is FrameworkElement fe)
        {
            Translate(fe, FrameworkElement.ToolTipProperty);
        }
    }

    /// <summary>
    /// Un texte d'un seul morceau est traduit en entier ; un texte composé (« Journal ( » + nombre lié + « ) ») est
    /// traduit morceau par morceau, sans jamais toucher aux morceaux liés : remplacer le texte entier détruirait les liaisons.
    /// </summary>
    private static void ApplyTextBlock(TextBlock tb)
    {
        if (Presenter(tb) is { } presenter)
        {
            // Bouton, onglet, case : l'affichage suit le contenu lui-même, pas le texte déjà traduit.
            Watch(tb, ContentWatchProperty, ContentPresenter.ContentProperty, presenter);
            return;
        }

        if (IsBound(tb, TextBlock.TextProperty))
        {
            Watch(tb, TextWatchProperty, TextBlock.TextProperty); // texte venant du code : traduit à chaque changement
            return;
        }

        var inlines = tb.Inlines;
        bool single = inlines.Count == 0 || (inlines.Count == 1 && inlines.FirstInline is Run only && !IsBound(only, Run.TextProperty));
        if (!single || !Translate(tb, TextBlock.TextProperty))
        {
            ApplyInlines(inlines);
        }
    }

    // ------------------------------------------------------------------ Textes liés (calculés par le code)

    /// <summary>
    /// Un texte lié (liste, cellule, libellé calculé) est traduit à l'affichage, à chaque fois que sa valeur change :
    /// une propriété jointe, liée au texte de l'élément lui-même, prévient de chaque changement (sans fuite mémoire,
    /// l'élément ne référence que lui-même). La traduction passe par <c>SetCurrentValue</c>, qui garde la liaison :
    /// la prochaine valeur venue du code est traduite à son tour. Seul un texte présent tel quel dans le dictionnaire
    /// change ; les noms de fichiers, nombres et autres données restent intacts.
    /// </summary>
    private static readonly DependencyProperty TextWatchProperty = DependencyProperty.RegisterAttached(
        "TextWatch", typeof(string), typeof(Loc), new PropertyMetadata(null, (d, _) => TranslateBound(d, TextBlock.TextProperty)));

    private static readonly DependencyProperty RunWatchProperty = DependencyProperty.RegisterAttached(
        "RunWatch", typeof(string), typeof(Loc), new PropertyMetadata(null, (d, _) => TranslateBound(d, Run.TextProperty)));

    /// <summary>Traduction posée ici sur un texte lié (à défaire au retour au français, et à ne pas retraduire).</summary>
    private static readonly DependencyProperty TranslatedProperty = DependencyProperty.RegisterAttached(
        "Translated", typeof(string), typeof(Loc), new PropertyMetadata(null));

    private static void Watch(DependencyObject d, DependencyProperty watch, DependencyProperty text, ContentPresenter? presenter = null)
    {
        if (BindingOperations.GetBindingExpressionBase(d, watch) is null)
        {
            // La pose de la liaison appelle aussitôt le rappel : le texte actuel est traduit tout de suite.
            BindingOperations.SetBinding(d, watch, new Binding { Path = new PropertyPath(text), Source = presenter ?? d, Mode = BindingMode.OneWay });
        }
        else if (presenter is not null)
        {
            TranslatePresented(d);
        }
        else
        {
            TranslateBound(d, text);
        }
    }

    /// <summary>
    /// Texte fabriqué par WPF pour le contenu d'un bouton, d'un onglet ou d'une case (« Content="{Binding …}" »). Une
    /// traduction écrite dans ce texte y resterait pour toujours : le bouton garderait son premier libellé (« Uninstall
    /// all 0 », « Delete »). La valeur est donc relue à la source, le contenu, à chaque changement.
    /// </summary>
    private static readonly DependencyProperty ContentWatchProperty = DependencyProperty.RegisterAttached(
        "ContentWatch", typeof(object), typeof(Loc), new PropertyMetadata(null, (d, _) => TranslatePresented(d)));

    /// <summary>Le contenu affiché par ce texte, s'il a été fabriqué par WPF (aucun modèle écrit dans le XAML).</summary>
    private static ContentPresenter? Presenter(TextBlock tb) =>
        tb.TemplatedParent is ContentPresenter { Content: string, ContentTemplate: null, ContentTemplateSelector: null } presenter &&
        ReferenceEquals(VisualTreeHelper.GetParent(tb), presenter) && !BindingOperations.IsDataBound(tb, TextBlock.TextProperty) ? presenter : null;

    private static void TranslatePresented(DependencyObject d)
    {
        if (d is TextBlock { TemplatedParent: ContentPresenter { Content: string content } } tb)
        {
            string wanted = Translate(content, data: true); // inchangé en français
            if (tb.Text != wanted)
            {
                tb.SetCurrentValue(TextBlock.TextProperty, wanted);
            }
        }
    }

    private static void TranslateBound(DependencyObject d, DependencyProperty text)
    {
        string? applied = (string?)d.GetValue(TranslatedProperty);
        if (!IsEnglish)
        {
            if (applied is not null)
            {
                // Retour au français : la valeur liée (française) reprend sa place.
                d.SetValue(TranslatedProperty, null);
                d.InvalidateProperty(text);
            }

            return;
        }

        if (d.GetValue(text) is not string current || current.Length == 0 || current == applied)
        {
            return;
        }

        string wanted = Translate(current, data: true);
        if (wanted != current)
        {
            d.SetValue(TranslatedProperty, wanted);
            d.SetCurrentValue(text, wanted);
        }
    }

    private static bool IsBound(DependencyObject d, DependencyProperty p) =>
        BindingOperations.IsDataBound(d, p) || DependencyPropertyHelper.GetValueSource(d, p).IsExpression;

    private static void ApplyInlines(IEnumerable inlines)
    {
        // Copie : modifier le texte d'un Run invalide l'énumération du conteneur de texte.
        foreach (var inline in inlines.Cast<object>().ToList())
        {
            switch (inline)
            {
                case Run run when IsBound(run, Run.TextProperty):
                    Watch(run, RunWatchProperty, Run.TextProperty);
                    break;
                case Run run:
                    Translate(run, Run.TextProperty);
                    break;
                case Span span:
                    ApplyInlines(span.Inlines);
                    break;
            }
        }
    }

    /// <summary>
    /// Traduit une propriété texte écrite en dur (valeur locale ou issue d'un modèle) ; jamais une liaison ni un style
    /// (les déclencheurs de style resteraient bloqués). Retient le français d'origine pour revenir en arrière.
    /// </summary>
    private static bool Translate(DependencyObject d, DependencyProperty p)
    {
        var source = DependencyPropertyHelper.GetValueSource(d, p);
        if (source.IsExpression || (source.BaseValueSource != BaseValueSource.Local && source.BaseValueSource != BaseValueSource.ParentTemplate))
        {
            return false;
        }

        if (d.GetValue(p) is not string current || current.Length == 0 || BindingOperations.IsDataBound(d, p))
        {
            return false;
        }

        var map = Originals.GetOrCreateValue(d);
        if (!map.TryGetValue(p, out var entry) || entry.Applied != current)
        {
            // Premier passage, ou texte remplacé par le code depuis : le texte actuel (français) devient la référence.
            entry = new Entry { Source = current, Applied = current };
            map[p] = entry;
        }

        string wanted = T(entry.Source); // le français lui-même en français, ou si la traduction manque
        if (wanted != current)
        {
            d.SetValue(p, wanted);
            entry.Applied = wanted;
        }

        return true;
    }
}
