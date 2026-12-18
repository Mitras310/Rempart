using System.Text;
using System.Text.RegularExpressions;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>
/// Mesures d'obfuscation pour scripts (PowerShell, VBScript, JScript, Batch, HTA) : gros blocs Base64,
/// concaténations de caractères, inversions de chaînes, XOR, densité de symboles, entropie...
/// </summary>
public static partial class ScriptAnalyzer
{
    private const int MaxAnalyzedChars = 4 * 1024 * 1024;

    [GeneratedRegex(@"[A-Za-z0-9+/]{400,}={0,2}", RegexOptions.CultureInvariant)]
    private static partial Regex LongBase64();

    [GeneratedRegex(@"\[char\]\s*\d{1,3}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CharCast();

    [GeneratedRegex(@"chrw?\(\s*\d{1,5}\s*\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex VbsChr();

    [GeneratedRegex(@"['""]\s*\+\s*['""]", RegexOptions.CultureInvariant)]
    private static partial Regex Concat();

    [GeneratedRegex(@"[a-z]`[a-z]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Backtick();

    [GeneratedRegex(@"%[a-z0-9_]{1,12}:~-?\d+,\d+%", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BatchSubstring();

    [GeneratedRegex(@"%[a-z0-9_]{1,8}%%[a-z0-9_]{1,8}%%[a-z0-9_]{1,8}%", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BatchVarConcat();

    [GeneratedRegex(@"string\.fromcharcode\s*\(", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex JsFromCharCode();

    public static bool IsScriptExtension(string extension) => extension switch
    {
        ".ps1" or ".psm1" or ".psd1" or ".vbs" or ".vbe" or ".js" or ".jse" or ".mjs" or ".cjs" or ".wsf" or ".wsh" or ".hta" or ".bat" or ".cmd"
            or ".sct" or ".html" or ".htm" or ".svg" or ".reg" or ".inf" or ".url" => true,
        _ => false
    };

    /// <summary>Décode un contenu texte (UTF-8, UTF-16 avec ou sans BOM).</summary>
    public static string DecodeText(ReadOnlySpan<byte> data)
    {
        if (data.Length >= 2 && data[0] == 0xFF && data[1] == 0xFE)
        {
            return Encoding.Unicode.GetString(data[2..]);
        }

        if (data.Length >= 2 && data[0] == 0xFE && data[1] == 0xFF)
        {
            return Encoding.BigEndianUnicode.GetString(data[2..]);
        }

        if (data.Length >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF)
        {
            return Encoding.UTF8.GetString(data[3..]);
        }

        // Heuristique UTF-16LE sans BOM : beaucoup d'octets nuls aux positions impaires.
        int sample = Math.Min(data.Length, 4096);
        int zeros = 0;
        for (int i = 1; i < sample; i += 2)
        {
            if (data[i] == 0)
            {
                zeros++;
            }
        }

        if (sample > 16 && zeros > sample / 4)
        {
            return Encoding.Unicode.GetString(data[..(data.Length & ~1)]);
        }

        return Encoding.UTF8.GetString(data);
    }

    public static List<ThreatFinding> Analyze(string text, string extension)
    {
        var findings = new List<ThreatFinding>();
        if (string.IsNullOrEmpty(text))
        {
            return findings;
        }

        if (text.Length > MaxAnalyzedChars)
        {
            text = text[..MaxAnalyzedChars];
        }

        void Add(string id, string name, int score, string description)
            => findings.Add(new ThreatFinding("SCRIPT." + id, "Rempart:Heur/Script." + name, ThreatCategory.Script, score, description));

        string ext = extension.ToLowerInvariant();

        // Les gros bundles JavaScript web (webpack, minifiés) ne sont pas des scripts Windows Script Host :
        // leurs caractéristiques (lignes géantes, entropie, concaténations) sont normales. Un gros script Windows Script Host
        // reconnaissable (souvent gonflé exprès pour échapper aux limites de taille des antivirus), lui, est analysé ; un gros
        // script aux objets camouflés est jugé par le dépliage des scripts.
        if (ext is ".js" or ".mjs" or ".cjs" && text.Length > 1_000_000 && !Scripts.ScriptUnfolder.LooksLikeWshScript(text))
        {
            return findings;
        }

        string lower = text.ToLowerInvariant();
        double per10k = 10_000.0 / Math.Max(1, text.Length);
        bool Dense(int count, double minPer10k) => count * per10k >= minPer10k;

        var base64 = LongBase64().Matches(text);
        if (base64.Count > 0)
        {
            int longest = base64.Max(m => m.Length);
            if (longest >= 4000)
            {
                Add("BASE64.HUGE", "Base64Payload", 25, $"Bloc encodé Base64 très volumineux ({longest} caractères).");
            }
            else
            {
                Add("BASE64", "Base64Blob", 15, $"Bloc encodé Base64 ({longest} caractères).");
            }
        }

        int charCasts = CharCast().Count(text);
        if (charCasts >= 15 && Dense(charCasts, 3))
        {
            Add("CHARCAST", "CharObfuscation", 20, $"Construction de chaînes caractère par caractère ([char] x{charCasts}).");
        }

        int vbsChr = VbsChr().Count(text);
        if (vbsChr >= 30 && Dense(vbsChr, 3))
        {
            Add("CHR", "ChrObfuscation", 20, $"Construction de chaînes avec Chr() x{vbsChr}.");
        }

        int concat = Concat().Count(text);
        if (concat >= 40 && Dense(concat, 5))
        {
            Add("CONCAT", "StringSplitting", 15, $"Chaînes découpées puis recollées ({concat} concaténations).");
        }

        if (ext is ".ps1" or ".psm1" or "" )
        {
            int ticks = Backtick().Count(text);
            if (ticks >= 20)
            {
                Add("BACKTICK", "TickObfuscation", 15, $"Accents graves insérés dans les mots-clés ({ticks}).");
            }
        }

        if (lower.Contains("-join") && (lower.Contains("[array]::reverse") || lower.Contains("[-1..-") || lower.Contains("::reverse(")))
        {
            Add("REVERSE", "StringReversal", 20, "Chaînes inversées puis recomposées.");
        }

        if (lower.Contains("-bxor"))
        {
            Add("XOR", "XorDecoding", 15, "Décodage XOR de données.");
        }

        if (ext is ".vbs" or ".vbe" or ".hta" or ".wsf" or ".wsh" or ".sct" &&
            (lower.Contains("executeglobal") || Regex.IsMatch(lower, @"\bexecute\s*\(")))
        {
            Add("VBS.EXECUTE", "DynamicExecute", 15, "Exécution dynamique de code VBScript.");
        }

        int fromCharCode = JsFromCharCode().Count(text);
        if (ext is ".js" or ".jse" or ".hta" or ".html" or ".htm" or ".wsf" or ".sct" or ".svg" &&
            fromCharCode >= 5 && Dense(fromCharCode, 1) && lower.Contains("eval("))
        {
            Add("JS.CHARCODE", "JsCharCode", 20, "Décodage de code JavaScript par codes de caractères puis eval().");
        }

        if (ext is ".bat" or ".cmd")
        {
            int substr = BatchSubstring().Count(text);
            int varConcat = BatchVarConcat().Count(text);
            if (substr >= 20 || varConcat >= 15)
            {
                Add("BATCH", "BatchObfuscation", 20, "Commandes Batch reconstruites par fragments de variables.");
            }
        }

        if (text.Length > 1024)
        {
            int symbols = 0;
            int printable = 0;
            foreach (char c in text)
            {
                if (char.IsWhiteSpace(c))
                {
                    continue;
                }

                printable++;
                if (!char.IsLetterOrDigit(c))
                {
                    symbols++;
                }
            }

            if (printable > 0 && symbols / (double)printable > 0.40)
            {
                Add("SYMBOLS", "SymbolDensity", 10, "Densité anormale de symboles (code illisible volontairement).");
            }

            int longestLine = 0;
            int current = 0;
            foreach (char c in text)
            {
                if (c == '\n')
                {
                    longestLine = Math.Max(longestLine, current);
                    current = 0;
                }
                else
                {
                    current++;
                }
            }

            longestLine = Math.Max(longestLine, current);
            if (longestLine > 5000 && ext is not (".html" or ".htm" or ".svg"))
            {
                Add("LONGLINE", "LongLine", 10, $"Ligne extrêmement longue ({longestLine} caractères).");
            }

            double entropy = Entropy.ComputeText(text);
            if (entropy > 5.85)
            {
                Add("ENTROPY", "HighEntropy", 10, $"Entropie élevée du texte ({entropy:F2}).");
            }
        }

        int total = findings.Sum(f => f.Score);
        if (total > 50)
        {
            double factor = 50.0 / total;
            foreach (var f in findings)
            {
                f.Score = Math.Max(1, (int)Math.Round(f.Score * factor));
            }
        }

        return findings;
    }
}
