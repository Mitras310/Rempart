using System.Text.RegularExpressions;

namespace Rempart.Core.Engine.Sigma;

/// <summary>
/// Téléchargement « curl » tout simple : une seule adresse, des options sans surprise. Le 27/12/2026, curl a été mis en pause et privé
/// d'Internet parce que l'adresse d'une image finissait la commande : une règle publique y voit un fichier déposé sous un faux nom.
/// Tout ce qui sort de cette courte liste (option inconnue, adresse en chiffres, paramètres…) n'est pas « tout simple ».
/// </summary>
internal sealed partial record PlainDownload(string Url, string? Output, bool RemoteName)
{
    private const string Switches = "sSfLvIOg#";
    private const string WithValue = "owm";

    private static readonly HashSet<string> LongSwitches = new(StringComparer.Ordinal)
    {
        "--silent", "--show-error", "--fail", "--fail-with-body", "--location", "--verbose", "--head", "--remote-name", "--compressed",
        "--progress-bar", "--no-progress-meter", "--globoff", "--http1.1", "--http2"
    };

    private static readonly HashSet<string> LongWithValue = new(StringComparer.Ordinal)
    {
        "--output", "--write-out", "--max-time", "--connect-timeout", "--retry", "--retry-delay"
    };

    private static readonly string[] Pictures = { ".png", ".jpg", ".jpeg", ".gif" };

    /// <summary>Rien n'est gardé : la réponse est jetée. Aucun fichier, donc rien à lancer ensuite.</summary>
    public bool Discarded => Output is not null && (Output.Equals("nul", StringComparison.OrdinalIgnoreCase) || Output == "/dev/null");

    /// <summary>Une image, prise à une adresse protégée et rangée comme une image.</summary>
    public bool Picture => Url.StartsWith("https://", StringComparison.OrdinalIgnoreCase) && IsPicture(Url) && (RemoteName || Output is not null && IsPicture(Output));

    /// <summary>Dossier où le fichier est rangé, écrit à la façon de Windows (vide : le dossier du moment).</summary>
    public string Folder => Output is null ? "" : Output.Replace('/', '\\') is var path && path.LastIndexOf('\\') is >= 0 and var end ? path[..(end + 1)] : "";

    private static bool IsPicture(string name) => Array.Exists(Pictures, e => name.EndsWith(e, StringComparison.OrdinalIgnoreCase));

    [GeneratedRegex(@"^https?://(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}(?:/[a-z0-9._~\-]+)+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OrdinaryAddress();

    /// <summary>Lit la commande ; null dès que quelque chose n'est pas ordinaire.</summary>
    public static PlainDownload? Read(string commandLine)
    {
        string? url = null, output = null;
        bool remoteName = false;
        var words = ToolAbuse.Split(commandLine);
        for (int i = 1; i < words.Count; i++)
        {
            string word = words[i];
            if (word.StartsWith("--", StringComparison.Ordinal))
            {
                if (LongSwitches.Contains(word))
                {
                    remoteName |= word == "--remote-name";
                    continue;
                }

                if (!LongWithValue.Contains(word) || ++i >= words.Count || !Take(word == "--output" ? 'o' : word == "--write-out" ? 'w' : 'm', words[i]))
                {
                    return null;
                }

                continue;
            }

            if (word.Length > 1 && word[0] == '-')
            {
                // Options courtes accolées (« -sSLo nul ») : la première qui attend une valeur prend le reste du mot, ou le mot suivant.
                for (int c = 1; c < word.Length; c++)
                {
                    if (Switches.Contains(word[c]))
                    {
                        remoteName |= word[c] == 'O';
                        continue;
                    }

                    if (!WithValue.Contains(word[c]))
                    {
                        return null;
                    }

                    string value = word[(c + 1)..];
                    if (value.Length == 0 && ++i < words.Count)
                    {
                        value = words[i];
                    }

                    if (!Take(word[c], value))
                    {
                        return null;
                    }

                    break;
                }

                continue;
            }

            if (url is not null || !OrdinaryAddress().IsMatch(word))
            {
                return null;
            }

            url = word;
        }

        return url is null || output is null && !remoteName || output is not null && remoteName ? null : new PlainDownload(url, output, remoteName);

        bool Take(char option, string value)
        {
            switch (option)
            {
                case 'o' when output is null && value.Length > 0:
                    output = value;
                    return true;
                case 'w':
                    // « %output{fichier} » écrit un second fichier ; « @fichier » lit ses consignes ailleurs.
                    return value.Length > 0 && value[0] != '@' && !value.Contains("%output", StringComparison.OrdinalIgnoreCase);
                case 'm':
                    return value.Length is > 0 and < 8 && value.All(ch => char.IsAsciiDigit(ch) || ch == '.');
                default:
                    return false;
            }
        }
    }
}
