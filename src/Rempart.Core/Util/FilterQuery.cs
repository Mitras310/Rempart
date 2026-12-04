using System.Globalization;

namespace Rempart.Core.Util;

/// <summary>
/// Recherche intelligente des tableaux : « chrome », « cpu>20 », « mem>1go », « nom:discord -signé:oui », « cpu>5 ou res>100ko ».
/// Les mots s'ajoutent (ET) ; « ou » / « | » séparent des alternatives ; « - » devant un mot l'exclut.
/// </summary>
public sealed class FilterQuery
{
    private enum Op { Contains, Equal, Greater, GreaterEqual, Less, LessEqual }

    private sealed record Term(string Field, Op Op, string Text, double Number, bool IsNumber, bool Negated, bool HasUnit);

    /// <summary>Grandeur dont l'unité sous-entendue est connue : « mem>500 » veut dire 500 Mo.</summary>
    public readonly record struct Quantity(double Value, double Unit);

    private readonly List<List<Term>> _alternatives = new();

    /// <summary>Champs inconnus rencontrés (pour prévenir l'utilisateur).</summary>
    public List<string> UnknownFields { get; } = new();

    public bool IsEmpty => _alternatives.Count == 0;

    public static FilterQuery Parse(string? text, Func<string, bool>? knownField = null)
    {
        var query = new FilterQuery();
        var current = new List<Term>();
        foreach (string token in Split(text ?? ""))
        {
            if (token is "|" or "||" || token.Equals("ou", StringComparison.OrdinalIgnoreCase) || token.Equals("or", StringComparison.OrdinalIgnoreCase))
            {
                if (current.Count > 0)
                {
                    query._alternatives.Add(current);
                    current = new List<Term>();
                }

                continue;
            }

            if (token.Equals("et", StringComparison.OrdinalIgnoreCase) || token is "&" or "&&")
            {
                continue;
            }

            if (ParseTerm(token, knownField, query.UnknownFields) is { } term)
            {
                current.Add(term);
            }
        }

        if (current.Count > 0)
        {
            query._alternatives.Add(current);
        }

        return query;
    }

    private static Term? ParseTerm(string token, Func<string, bool>? knownField, List<string> unknown)
    {
        bool negated = token.Length > 1 && token[0] is '-' or '!';
        string body = negated ? token[1..] : token;
        int at = body.IndexOfAny(new[] { ':', '>', '<', '=' });
        if (at > 0)
        {
            string field = Fold(body[..at]);
            if (knownField is null || knownField(field))
            {
                char c = body[at];
                bool orEqual = at + 1 < body.Length && body[at + 1] == '=' && c is '>' or '<';
                string value = body[(at + (orEqual ? 2 : 1))..].Trim('"');
                if (value.Length == 0)
                {
                    return null; // saisie en cours : « cpu> »
                }

                var op = c switch { '>' => orEqual ? Op.GreaterEqual : Op.Greater, '<' => orEqual ? Op.LessEqual : Op.Less, '=' => Op.Equal, _ => Op.Contains };
                bool isNumber = TryNumber(value, out double number, out bool hasUnit);
                return op is Op.Greater or Op.GreaterEqual or Op.Less or Op.LessEqual && !isNumber ? null : new Term(field, op, Fold(value), number, isNumber, negated, hasUnit);
            }

            // « C:\… » ou « 10:30 » : du texte ordinaire, pas un champ.
            if (body.All(ch => char.IsLetterOrDigit(ch) || ch is ':' or '>' or '<' or '=' or '.' or ',') && field.Length > 1 && !field.All(char.IsDigit))
            {
                unknown.Add(field);
            }
        }

        body = body.Trim('"');
        return body.Length == 0 ? null : new Term("", Op.Contains, Fold(body), 0, false, negated, false);
    }

    /// <summary>« 1,5go », « 200ko », « 30 », « 5% » → nombre (les tailles sont en octets).</summary>
    public static bool TryNumber(string text, out double value, out bool hasUnit)
    {
        hasUnit = false;
        string t = Fold(text).Replace(',', '.').Replace("/s", "").TrimEnd('%').Trim();
        double factor = 1;
        foreach (var (suffix, f) in new[]
                 {
                     ("ko", 1024d), ("kb", 1024d), ("mo", 1024d * 1024), ("mb", 1024d * 1024), ("go", 1024d * 1024 * 1024), ("gb", 1024d * 1024 * 1024),
                     ("ms", 1d), ("min", 60_000d), ("s", 1000d), ("k", 1000d), ("o", 1d)
                 })
        {
            if (t.EndsWith(suffix, StringComparison.Ordinal) && t.Length > suffix.Length && char.IsDigit(t[^(suffix.Length + 1)]))
            {
                factor = f;
                hasUnit = true;
                t = t[..^suffix.Length].Trim();
                break;
            }
        }

        bool ok = double.TryParse(t, NumberStyles.AllowDecimalPoint | NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out value);
        value *= factor;
        return ok;
    }

    private static IEnumerable<string> Split(string text)
    {
        var sb = new System.Text.StringBuilder();
        bool quoted = false;
        foreach (char c in text)
        {
            if (c == '"')
            {
                quoted = !quoted;
            }
            else if (char.IsWhiteSpace(c) && !quoted)
            {
                if (sb.Length > 0)
                {
                    yield return sb.ToString();
                    sb.Clear();
                }

                continue;
            }

            sb.Append(c);
        }

        if (sb.Length > 0)
        {
            yield return sb.ToString();
        }
    }

    /// <summary>Minuscules sans accents : « Éditeur » = « editeur ».</summary>
    public static string Fold(string text)
    {
        string decomposed = text.Normalize(System.Text.NormalizationForm.FormD);
        var sb = new System.Text.StringBuilder(decomposed.Length);
        foreach (char c in decomposed)
        {
            if (CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.NonSpacingMark)
            {
                sb.Append(char.ToLowerInvariant(c));
            }
        }

        return sb.ToString();
    }

    /// <param name="field">Valeur d'un champ : nombre (<see cref="double"/>), <see cref="bool"/> ou texte ; null = absent.</param>
    /// <param name="everything">Tout le texte de la ligne (recherche libre).</param>
    public bool Matches(Func<string, object?> field, Func<string> everything)
    {
        if (_alternatives.Count == 0)
        {
            return true;
        }

        string? all = null;
        foreach (var terms in _alternatives)
        {
            if (terms.All(t => Matches(t, field, () => all ??= Fold(everything())) != t.Negated))
            {
                return true;
            }
        }

        return false;
    }

    private static bool Compare(Op op, double value, double wanted, double tolerance) => op switch
    {
        Op.Greater => value > wanted,
        Op.GreaterEqual => value >= wanted,
        Op.Less => value < wanted,
        Op.LessEqual => value <= wanted,
        _ => Math.Abs(value - wanted) < tolerance
    };

    private static bool Matches(Term t, Func<string, object?> field, Func<string> all)
    {
        if (t.Field.Length == 0)
        {
            return all().Contains(t.Text, StringComparison.Ordinal);
        }

        object? value = field(t.Field);
        switch (value)
        {
            case null:
                return false;
            case bool b:
                return b == t.Text is "oui" or "vrai" or "1" or "yes" or "true";
            case Quantity q:
                return t.IsNumber && Compare(t.Op, q.Value, t.HasUnit ? t.Number : t.Number * q.Unit, q.Unit / 2);
            case double n when t.IsNumber:
                return Compare(t.Op, n, t.Number, 0.5);
            default:
                string text = Fold(value.ToString() ?? "");
                return t.Op == Op.Equal ? text == t.Text : t.Text is "oui" && text.Length > 0 || t.Text is "non" && text.Length == 0 || text.Contains(t.Text, StringComparison.Ordinal);
        }
    }
}
