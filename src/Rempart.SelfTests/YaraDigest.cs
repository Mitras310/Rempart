#if DEBUG // outils de développement : absents de la version livrée
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Yara;
using Rempart.Core.Models;

namespace Rempart.Service.Cli;

/// <summary>
/// --yara-digest &lt;sortie&gt; : prouve qu'un changement du moteur n'a pas changé la détection. Pour chaque règle, un contenu fait de ses
/// propres textes est fabriqué EN MÉMOIRE (rien n'est écrit sur le disque), puis analysé. La sortie contient seulement les règles
/// reconnues : le même fichier doit être obtenu avant et après le changement.
/// </summary>
internal static class YaraDigest
{
    private static readonly Regex Header = new(@"^\s*(?:private\s+|global\s+)*rule\s+(\w+)", RegexOptions.Multiline);
    private static readonly Regex Definition = new("""^\s*\$\w*\s*=\s*(?:"((?:[^"\\]|\\.)*)"|\{([^}]*)\}|/((?:[^/\\\n]|\\.)+)/)([^\n]*)$""", RegexOptions.Multiline);

    public static int Run(string output)
    {
        Console.OutputEncoding = Encoding.UTF8;
        var watch = Stopwatch.StartNew();
        var engine = CliTools.CreateEngine(quiet: true);
        var texts = CliTools.SignatureDirectories().Where(Directory.Exists).SelectMany(d => Directory.EnumerateFiles(d, "*.rybin")).DistinctBy(Path.GetFileName)
            .Order(StringComparer.OrdinalIgnoreCase).SelectMany(YaraBundle.Read).Select(f => f.Text).ToList();
        var rules = new List<(string Name, string Body)>();
        foreach (string text in texts)
        {
            var heads = Header.Matches(text);
            for (int i = 0; i < heads.Count; i++)
            {
                rules.Add((heads[i].Groups[1].Value, text[heads[i].Index..(i + 1 < heads.Count ? heads[i + 1].Index : text.Length)]));
            }
        }

        byte[] program = File.ReadAllBytes(typeof(YaraDigest).Assembly.Location).AsSpan(0, 4096).ToArray();
        // Même nombre d'octets et mêmes en-têtes d'une version à l'autre.
        program.AsSpan(1024).Clear();
        program.AsSpan(0x40, 960).Clear();
        var lines = new string[rules.Count];
        Parallel.For(0, rules.Count, new ParallelOptions { MaxDegreeOfParallelism = 6 }, i =>
        {
            var found = new List<string>();
            foreach (var (kind, head) in new[] { (FileKind.PE, program), (FileKind.Script, Array.Empty<byte>()) })
            {
                byte[] data = Build(rules[i].Body, head, new Random(i));
                found.AddRange(engine.Yara.Scan(data, data.Length, data.Length, null, kind, @"C:\essai\contenu.bin").Select(f => $"{kind}/{f.RuleId}/{f.Score}"));
            }

            lines[i] = $"{rules[i].Name}\t{string.Join(",", found)}";
        });
        File.WriteAllLines(output, lines);
        Console.WriteLine($"{rules.Count} règles essayées, {lines.Count(l => !l.EndsWith('\t'))} contenus reconnus, {lines.Sum(l => l.Count(c => c == '/')) / 2} avis en {watch.Elapsed.TotalSeconds:0.0} s ; empreinte " +
                          Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(output)))[..16]);
        return 0;
    }

    private static byte[] Build(string body, byte[] head, Random random)
    {
        var data = new MemoryStream();
        data.Write(head);
        foreach (Match m in Definition.Matches(body))
        {
            bool wide = m.Groups[4].Value.Contains("wide") && !m.Groups[4].Value.Contains("ascii");
            byte[] bytes = m.Groups[1].Success ? Encoding.Latin1.GetBytes(Unescape(m.Groups[1].Value))
                : m.Groups[2].Success ? Hex(m.Groups[2].Value, random)
                : Encoding.Latin1.GetBytes(Example(m.Groups[3].Value));
            // Plusieurs exemplaires, entourés de ponctuation (« fullword ») et de quelques octets au hasard.
            for (int copy = 0; copy < 3; copy++)
            {
                data.Write("\r\n \0"u8);
                data.Write(wide ? bytes.SelectMany(b => new byte[] { b, 0 }).ToArray() : bytes);
                data.Write("\0\0 \r\n"u8);
                for (int k = random.Next(12); k > 0; k--)
                {
                    data.WriteByte((byte)random.Next(256));
                }
            }
        }

        return data.ToArray();
    }

    private static string Unescape(string text) => Regex.Replace(text, @"\\(x[0-9a-fA-F]{2}|.)", m => m.Value[1] switch
    {
        'x' when m.Length == 4 => ((char)Convert.ToInt32(m.Value[2..], 16)).ToString(),
        'n' => "\n",
        't' => "\t",
        'r' => "\r",
        _ => m.Value[1..]
    });

    private static byte[] Hex(string text, Random random)
    {
        text = Regex.Replace(text, @"//[^\n]*|/\*.*?\*/", "", RegexOptions.Singleline);
        while (Regex.IsMatch(text, @"\([^()]*\)"))
        {
            text = Regex.Replace(text, @"\(([^()|]*)[^()]*\)", "$1"); // première possibilité
        }

        text = Regex.Replace(text, @"\[\s*(\d*)[^\]]*\]", m => string.Concat(Enumerable.Repeat("??", int.TryParse(m.Groups[1].Value, out int n) ? Math.Min(n, 4096) : 1)));
        text = Regex.Replace(text, @"~?[^0-9a-fA-F?]", "");
        var bytes = new byte[text.Length / 2];
        for (int i = 0; i < bytes.Length; i++)
        {
            bytes[i] = (byte)((text[i * 2] == '?' ? random.Next(16) : Convert.ToInt32(text[i * 2].ToString(), 16)) << 4 | (text[i * 2 + 1] == '?' ? random.Next(16) : Convert.ToInt32(text[i * 2 + 1].ToString(), 16)));
        }

        return bytes;
    }

    /// <summary>Un texte qui a des chances de convenir à l'expression : classes et répétitions remplacées par un exemple.</summary>
    private static string Example(string pattern)
    {
        pattern = Regex.Replace(pattern, @"\[(\^?)((?:[^\]\\]|\\.)+)\]", m => m.Groups[1].Length > 0 ? "~" : m.Groups[2].Value.StartsWith('\\') ? m.Groups[2].Value[..2] : m.Groups[2].Value[..1]);
        pattern = Regex.Replace(pattern, @"\\([wdsbWDSB])", m => m.Groups[1].Value switch { "w" => "a", "d" => "7", "s" => " ", "b" => "", "B" => "", _ => "." });
        while (Regex.IsMatch(pattern, @"(?<!\\)\((?:\\.|[^()\\])*\)"))
        {
            pattern = Regex.Replace(pattern, @"(?<!\\)\((?:\?:)?((?:\\.|[^()|\\])*)(?:\\.|[^()\\])*\)", m => Repeatable(m.Groups[1].Value));
        }

        pattern = Regex.Replace(pattern, @"(\\x[0-9a-fA-F]{2}|\\.|[^\\])\{(\d*)[^}]*\}", m => string.Concat(Enumerable.Repeat(m.Groups[1].Value, int.TryParse(m.Groups[2].Value, out int n) ? Math.Clamp(n, 1, 300) : 1)));
        pattern = Regex.Replace(pattern, @"(?<!\\)[*+?^$]", "");
        return Unescape(pattern.Split('|')[0]);
    }

    private static string Repeatable(string inner) => inner.Length == 0 ? "" : inner;
}
#endif
