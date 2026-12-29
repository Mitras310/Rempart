namespace Rempart.Core.Engine.Scripts;

/// <summary>
/// « Ou exclusif » écrit d'une façon détournée. PowerShell a un mot pour cette opération, celle qui déchiffre la plupart des virus ; un
/// script qui la recompose avec des « non », des « et » et des additions ne cherche qu'à cacher qu'il déchiffre quelque chose (labo du
/// 29/12 : un voleur de 4 Ko resté muet). Aucune formule n'est apprise par cœur : chaque petit calcul à deux variables est refait ici sur
/// des nombres choisis, et son résultat comparé au vrai « ou exclusif ». Toutes les écritures sont donc reconnues.
/// </summary>
public static class DisguisedXor
{
    private const int MostChars = 2_000_000, MostTokens = 90, MostRuns = 400, FewestOperations = 3;

    private enum Kind { Open, Close, Not, And, Or, Plus, Minus, Times, Number, Variable }

    private readonly record struct Token(Kind Kind, long Value);

    /// <summary>Couples de nombres d'essai : deux calculs différents ne peuvent pas tomber d'accord sur tous.</summary>
    private static readonly (long A, long B)[] Trials =
        { (0, 0), (255, 0), (0, 255), (255, 255), (0x5A, 0x3C), (0x3C, 0x5A), (1, 3), (200, 77), (129, 126), (17, 240), (99, 98), (254, 1) };

    public static bool In(string text)
    {
        if (text.Length > MostChars)
        {
            text = text[..MostChars];
        }

        if (!text.Contains("-band", StringComparison.OrdinalIgnoreCase) && !text.Contains("-bor", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var run = new List<Token>();
        var names = new List<string>();
        int runs = 0;
        for (int i = 0; i <= text.Length;)
        {
            int next = i < text.Length ? Read(text, i, run, names) : -1;
            if (next > 0)
            {
                i = next;
                continue;
            }

            if (run.Count >= 7 && names.Count >= 2 && run.Exists(t => t.Kind is Kind.And or Kind.Or) && (++runs > MostRuns || Hides(run)))
            {
                return runs <= MostRuns;
            }

            run.Clear();
            names.Clear();
            i++;
        }

        return false;
    }

    /// <summary>Lit un élément de calcul et rend la position suivante ; -1 si ce qui est écrit là n'en est pas un.</summary>
    private static int Read(string text, int at, List<Token> run, List<string> names)
    {
        char c = text[at];
        if (char.IsWhiteSpace(c) || c == '`')
        {
            return at + 1;
        }

        Kind? simple = c switch { '(' => Kind.Open, ')' => Kind.Close, '+' => Kind.Plus, '*' => Kind.Times, _ => null };
        if (simple is { } kind)
        {
            run.Add(new Token(kind, 0));
            return at + 1;
        }

        if (c == '-')
        {
            foreach (var (word, meaning) in new[] { ("-bnot", Kind.Not), ("-band", Kind.And), ("-bor", Kind.Or) })
            {
                if (string.Compare(text, at, word, 0, word.Length, StringComparison.OrdinalIgnoreCase) == 0 &&
                    (at + word.Length >= text.Length || !char.IsAsciiLetterOrDigit(text[at + word.Length])))
                {
                    run.Add(new Token(meaning, 0));
                    return at + word.Length;
                }
            }

            if (at + 1 < text.Length && char.IsAsciiLetter(text[at + 1]))
            {
                return -1; // une autre opération, ou l'option d'une commande
            }

            run.Add(new Token(Kind.Minus, 0));
            return at + 1;
        }

        if (c == '[')
        {
            // « [int] », « [byte] » : le type du résultat ne change rien au calcul.
            int end = text.IndexOf(']', at, Math.Min(16, text.Length - at));
            return end > at + 1 && text.AsSpan(at + 1, end - at - 1).IndexOfAnyExceptInRange('0', 'z') < 0 && char.IsAsciiLetter(text[at + 1]) ? end + 1 : -1;
        }

        int stop = at;
        if (char.IsAsciiDigit(c))
        {
            bool hex = c == '0' && at + 1 < text.Length && text[at + 1] is 'x' or 'X';
            stop += hex ? 2 : 0;
            while (stop < text.Length && stop - at < 12 && (hex ? char.IsAsciiHexDigit(text[stop]) : char.IsAsciiDigit(text[stop])))
            {
                stop++;
            }

            var digits = text.AsSpan(hex ? at + 2 : at, stop - at - (hex ? 2 : 0));
            if (!long.TryParse(digits, hex ? System.Globalization.NumberStyles.HexNumber : System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out long value))
            {
                return -1;
            }

            run.Add(new Token(Kind.Number, value));
            return stop;
        }

        if (c != '$')
        {
            return -1;
        }

        stop++;
        while (stop < text.Length && (char.IsLetterOrDigit(text[stop]) || text[stop] is '_' or ':'))
        {
            stop++;
        }

        if (stop == at + 1)
        {
            return -1;
        }

        // « $donnees[$i] », « $cle[$i % 8] » : une case d'un tableau compte pour une variable.
        if (stop < text.Length && text[stop] == '[')
        {
            int depth = 0, most = Math.Min(text.Length, stop + 80);
            for (int j = stop; j < most; j++)
            {
                depth += text[j] == '[' ? 1 : text[j] == ']' ? -1 : 0;
                if (depth == 0)
                {
                    stop = j + 1;
                    break;
                }
            }
        }

        string name = text[at..stop].Replace(" ", "", StringComparison.Ordinal).ToLowerInvariant();
        int index = names.IndexOf(name);
        if (index < 0)
        {
            index = names.Count;
            names.Add(name);
        }

        run.Add(new Token(Kind.Variable, index));
        return stop;
    }

    /// <summary>Un des calculs de cette suite d'éléments donne-t-il toujours un « ou exclusif » de ses deux variables ?</summary>
    private static bool Hides(List<Token> run)
    {
        for (int from = 0; from + 7 <= run.Count; from++)
        {
            if (run[from].Kind is not (Kind.Open or Kind.Not or Kind.Variable or Kind.Number))
            {
                continue;
            }

            var reader = new Reader(run, from);
            reader.Value();
            if (reader.Operations < FewestOperations || reader.Variables.Count != 2 || reader.At - from > MostTokens)
            {
                continue;
            }

            int first = reader.Variables.Min(), second = reader.Variables.Max();
            if (Trials.All(t => new Reader(run, from) { First = first, A = t.A, B = t.B }.Value() is { } result && (result & 0xFF) == (t.A ^ t.B)))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Calcule une expression, avec l'ordre des opérations de PowerShell.</summary>
    private sealed class Reader(List<Token> tokens, int at)
    {
        private int _depth;

        public int At { get; private set; } = at;
        public int Operations { get; private set; }
        public HashSet<int> Variables { get; } = new();
        public int First { get; init; }
        public long A { get; init; }
        public long B { get; init; }

        private Kind? Next => At < tokens.Count ? tokens[At].Kind : null;

        /// <summary>« -band » et « -bor » passent en dernier, de gauche à droite.</summary>
        public long? Value()
        {
            long? left = Sum();
            while (left is not null && Next is Kind.And or Kind.Or)
            {
                int mark = At;
                var kind = tokens[At++].Kind;
                if (Sum() is not { } right)
                {
                    At = mark; // la suite n'est pas un calcul : on garde ce qui précède
                    break;
                }

                Operations++;
                left = kind == Kind.And ? left & right : left | right;
            }

            return left;
        }

        private long? Sum()
        {
            long? left = Product();
            while (left is not null && Next is Kind.Plus or Kind.Minus)
            {
                int mark = At;
                var kind = tokens[At++].Kind;
                if (Product() is not { } right)
                {
                    At = mark;
                    break;
                }

                Operations++;
                left = kind == Kind.Plus ? left + right : left - right;
            }

            return left;
        }

        private long? Product()
        {
            long? left = Single();
            while (left is not null && Next == Kind.Times)
            {
                int mark = At++;
                if (Single() is not { } right)
                {
                    At = mark;
                    break;
                }

                left = unchecked(left * right);
            }

            return left;
        }

        private long? Single()
        {
            if (_depth > 60 || Next is not { } kind)
            {
                return null;
            }

            var token = tokens[At++];
            switch (kind)
            {
                case Kind.Number:
                    return token.Value;
                case Kind.Variable:
                    Variables.Add((int)token.Value);
                    return token.Value == First ? A : B;
                case Kind.Not:
                case Kind.Minus:
                    _depth++;
                    long? inside = Single();
                    _depth--;
                    Operations += kind == Kind.Not ? 1 : 0;
                    return kind == Kind.Not ? ~inside : -inside;
                case Kind.Open:
                    _depth++;
                    long? value = Value();
                    _depth--;
                    if (Next != Kind.Close)
                    {
                        return null;
                    }

                    At++;
                    return value;
                default:
                    At--;
                    return null;
            }
        }
    }
}
