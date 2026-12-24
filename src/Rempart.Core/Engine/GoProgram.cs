using System.Text;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>
/// Programmes écrits en Go : le compilateur y range une fiche de fabrication (« quel projet, quelles briques, quelles versions »),
/// que l'attaquant laisse presque toujours. Beaucoup d'outils d'intrusion publics sont écrits en Go ; renommés et recompilés, ils
/// changent d'empreinte et de taille à chaque fois, mais pas de fiche. Lu dans le fichier, sans jamais le lancer.
/// </summary>
public static class GoProgram
{
    // Bornes écrites par le compilateur Go autour de la fiche (cmd/go, « modload/build.go »).
    private static readonly byte[] Opening = { 0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18, 0xe6 };
    private static readonly byte[] Closing = { 0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8, 0xf2 };

    private const int MaxCard = 256 * 1024;

    /// <summary>Fiche de fabrication : le programme lui-même, puis les briques qu'il embarque.</summary>
    public sealed record Card(string Program, string Module, IReadOnlyList<string> Parts);

    private enum Use
    {
        /// <summary>Programme espion piloté à distance.</summary>
        Implant,

        /// <summary>Outil d'attaque : vol de mots de passe, balayage du réseau, prise de contrôle.</summary>
        Attack,

        /// <summary>Tunnel conçu pour les intrusions : fait entrer quelqu'un dans le réseau.</summary>
        Pivot,

        /// <summary>Tunnel que des particuliers utilisent aussi : simple indice.</summary>
        Tunnel,

        /// <summary>Brique qui sert à échapper aux antivirus.</summary>
        Evasion,
    }

    private static readonly (string Project, string Name, Use Use)[] Projects = new (string, string, Use)[]
    {
        ("bishop{~}fox/sli{~}ver", "Sli{~}ver", Use.Implant), ("ne0{~}nd0g/mer{~}lin", "Mer{~}lin", Use.Implant), ("ne0{~}nd0g/mer{~}lin-agent", "Mer{~}lin", Use.Implant),
        ("tiago{~}rlampert/cha{~}os", "CHA{~}OS", Use.Implant), ("redcode{~}-labs/cold{~}fire", "Cold{~}fire", Use.Implant),

        ("nha{~}s/reverse{~}_ssh", "reverse{~}_ssh", Use.Attack), ("fah{~}rj/reverse{~}-ssh", "reverse{~}-ssh", Use.Attack), ("shadow{~}1ng/fsc{~}an", "fsc{~}an", Use.Attack),
        ("rop{~}nop/kerb{~}rute", "Kerb{~}rute", Use.Attack), ("moon{~}d4rk/hack{~}browserdata", "Hack{~}BrowserData", Use.Attack), ("dli{~}v3/ven{~}om", "Ven{~}om", Use.Attack),

        ("nico{~}cha30/ligo{~}lo-ng", "Ligo{~}lo", Use.Pivot), ("tnpit{~}security/ligo{~}lo-ng", "Ligo{~}lo", Use.Pivot), ("sys{~}dream/ligo{~}lo", "Ligo{~}lo", Use.Pivot),
        ("ph4{~}ntonn/stow{~}away", "Stow{~}away", Use.Pivot), ("esr{~}rhs/ping{~}tunnel", "ping{~}tunnel", Use.Pivot),

        ("jpil{~}lora/chi{~}sel", "chi{~}sel", Use.Tunnel), ("fated{~}ier/frp", "frp", Use.Tunnel), ("go-go{~}st/gost", "gost", Use.Tunnel), ("ginu{~}erzh/gost", "gost", Use.Tunnel),
        ("ehang{~}-io/nps", "nps", Use.Tunnel), ("cn{~}lh/nps", "nps", Use.Tunnel),

        ("c-s{~}to/banana{~}phone", "Banana{~}Phone", Use.Evasion), ("f1z{~}m0/ache{~}ron", "ache{~}ron", Use.Evasion), ("ne0{~}nd0g/go-shell{~}code", "go-shell{~}code", Use.Evasion),
    }.Select(p => (Clear(p.Item1), Clear(p.Item2), p.Item3)).ToArray();

    private static readonly Dictionary<string, (string Name, Use Use)> Index =
        Projects.ToDictionary(p => "github.com/" + p.Project, p => (p.Name, p.Use), StringComparer.OrdinalIgnoreCase);

    private static string Clear(string masked) => masked.Replace("{~}", "", StringComparison.Ordinal);

    /// <summary>Fiche de fabrication d'un programme Go, ou null (autre langage, fiche retirée).</summary>
    public static Card? Read(ReadOnlySpan<byte> file)
    {
        int from = 0;
        for (int tries = 0; tries < 8; tries++)
        {
            int at = file[from..].IndexOf(Opening);
            if (at < 0)
            {
                return null;
            }

            var rest = file[(from + at + Opening.Length)..];
            int end = rest[..Math.Min(rest.Length, MaxCard)].IndexOf(Closing);
            if (end > 0 && Parse(Encoding.UTF8.GetString(rest[..end])) is { } card)
            {
                return card;
            }

            from += at + Opening.Length;
        }

        return null;
    }

    private static Card? Parse(string text)
    {
        string program = "", module = "";
        var parts = new List<string>();
        foreach (string line in text.Split('\n'))
        {
            string[] cells = line.Split('\t');
            if (cells.Length < 2)
            {
                continue;
            }

            switch (cells[0])
            {
                case "path":
                    program = cells[1].Trim();
                    break;
                case "mod":
                    module = cells[1].Trim();
                    break;
                case "dep" or "=>" when parts.Count < 4000:
                    parts.Add(cells[1].Trim());
                    break;
            }
        }

        return program.Length + module.Length > 0 ? new Card(program, module, parts) : null;
    }

    /// <summary>Ce que la fiche révèle : outil d'attaque connu, ou brique qui sert à se cacher. Null pour un programme ordinaire.</summary>
    public static ThreatFinding? Judge(Card? card)
    {
        if (card is null)
        {
            return null;
        }

        if ((Known(card.Module) ?? Known(card.Program)) is { } itself)
        {
            return Finding(itself.Name, itself.Use, part: false);
        }

        var inside = card.Parts.Select(Known).Where(k => k is not null).Select(k => k!.Value).OrderBy(k => k.Use).ToList();
        return inside.Count > 0 ? Finding(inside[0].Name, inside[0].Use, part: true) : null;
    }

    public static ThreatFinding? Examine(ReadOnlySpan<byte> file) => Judge(Read(file));

    /// <summary>« github.com/équipe/projet », avec ou sans version (« /v2 ») et sous-dossier (« /cmd/agent »).</summary>
    private static (string Name, Use Use)? Known(string project)
    {
        string[] steps = project.Split('/');
        return steps.Length >= 3 && Index.TryGetValue(string.Join('/', steps.Take(3)), out var known) ? known : null;
    }

    private static ThreatFinding Finding(string name, Use use, bool part)
    {
        string shown = char.ToUpperInvariant(name[0]) + name[1..].Replace("_", "", StringComparison.Ordinal).Replace("-", "", StringComparison.Ordinal);
        return use switch
        {
            Use.Implant => new ThreatFinding("GO.IMPLANT", "Rempart:Backdoor/" + shown, ThreatCategory.Backdoor, part ? 70 : 85,
                $"Sa fiche de fabrication le trahit : c'est {name}, un programme de contrôle à distance utilisé dans les intrusions."),
            Use.Attack => new ThreatFinding("GO.ATTACK", "Rempart:HackTool/" + shown, ThreatCategory.HackTool, part ? 50 : 65,
                $"Sa fiche de fabrication le trahit : c'est {name}, un outil d'attaque connu."),
            Use.Pivot => new ThreatFinding("GO.PIVOT", "Rempart:HackTool/" + shown, ThreatCategory.HackTool, part ? 40 : PivotScore, PivotText(name)),
            Use.Tunnel => new ThreatFinding("GO.TUNNEL", "Rempart:Tool/" + shown, ThreatCategory.HackTool, part ? 10 : 25,
                $"Programme de tunnel ({name}) : il peut rendre cet ordinateur joignable depuis Internet."),
            _ => new ThreatFinding("GO.EVASION", "Rempart:Evasion/" + shown, ThreatCategory.Evasion, 55,
                $"Contient {name}, une brique conçue pour échapper aux antivirus."),
        };
    }

    public const int PivotScore = 55;
    public static readonly string PivotTool = Clear("Ligo{~}lo");
    public static readonly string PivotName = "Rempart:HackTool/" + PivotTool;

    public static string PivotText(string name) =>
        $"Outil d'intrusion {name} : il ouvre une porte cachée qui laisse un inconnu entrer dans le réseau de la maison ou du bureau.";
}
