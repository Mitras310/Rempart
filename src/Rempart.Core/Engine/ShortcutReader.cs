using System.Buffers.Binary;
using System.Text;

namespace Rempart.Core.Engine;

/// <summary>Ce qu'un raccourci Windows (.lnk) lance réellement.</summary>
public sealed record ShortcutInfo(string? Target, string Arguments, string? WorkingDirectory, string? IconLocation, string? Name, int ShowCommand)
{
    /// <summary>Ligne de commande que Windows exécute au double-clic.</summary>
    public string CommandLine =>
        Target is null ? Arguments : (Target.Contains(' ') ? "\"" + Target + "\"" : Target) + (Arguments.Length > 0 ? " " + Arguments : "");

    /// <summary>
    /// Autres programmes écrits dans le même raccourci. Un raccourci peut en désigner plusieurs (bloc d'emplacement, variables,
    /// liste du Shell) : l'Explorateur en affiche un, Windows en lance un autre. Un raccourci piégé en profite.
    /// </summary>
    public IReadOnlyList<string> OtherTargets { get; init; } = [];

    /// <summary>Fenêtre réduite (7) ou cachée : le raccourci ne veut pas qu'on voie ce qu'il lance.</summary>
    public bool Minimized => ShowCommand == 7;
}

/// <summary>
/// Lecteur de raccourcis Windows (format MS-SHLLINK) : cible (chemin local, bloc de variables d'environnement ou liste
/// d'éléments du Shell), arguments, dossier de travail, icône. L'Explorateur n'affiche que 260 caractères d'arguments :
/// un raccourci piégé cache sa commande plus loin, derrière des espaces, et prend l'icône d'un document.
/// </summary>
public static class ShortcutReader
{
    private static readonly byte[] LinkClsid = { 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 };

    private const uint HasLinkTargetIdList = 0x1, HasLinkInfo = 0x2, HasName = 0x4, HasRelativePath = 0x8, HasWorkingDir = 0x10,
        HasArguments = 0x20, HasIconLocation = 0x40, IsUnicode = 0x80;

    public static ShortcutInfo? Read(ReadOnlySpan<byte> d)
    {
        try
        {
            return ReadCore(d);
        }
        catch (ArgumentOutOfRangeException)
        {
            return null; // raccourci tronqué ou abîmé
        }
    }

    private static ShortcutInfo? ReadCore(ReadOnlySpan<byte> d)
    {
        if (d.Length < 0x4C || BinaryPrimitives.ReadUInt32LittleEndian(d) != 0x4C || !d.Slice(4, 16).SequenceEqual(LinkClsid))
        {
            return null;
        }

        uint flags = BinaryPrimitives.ReadUInt32LittleEndian(d[0x14..]);
        int show = (int)BinaryPrimitives.ReadUInt32LittleEndian(d[0x3C..]);
        int pos = 0x4C;
        string? fromIds = null, fromInfo = null, fromEnv = null;

        // Un bloc abîmé ou coupé n'efface pas ce qui a déjà été lu : le raccourci reste jugé sur le reste.
        if ((flags & HasLinkTargetIdList) != 0)
        {
            int size = Math.Min(BinaryPrimitives.ReadUInt16LittleEndian(d[pos..]), d.Length - pos - 2);
            pos += 2;
            fromIds = IdListPath(d.Slice(pos, size));
            pos += size;
        }

        if ((flags & HasLinkInfo) != 0 && pos + 4 <= d.Length)
        {
            int size = (int)BinaryPrimitives.ReadUInt32LittleEndian(d[pos..]);
            if (size < 0x1C || size > d.Length - pos)
            {
                return Clean(fromIds) is { } only ? new ShortcutInfo(only, "", null, null, null, show) : null;
            }

            fromInfo = InfoPath(d.Slice(pos, size));
            pos += size;
        }

        bool unicode = (flags & IsUnicode) != 0;
        string? name = (flags & HasName) != 0 ? ReadCounted(d, ref pos, unicode) : null;
        string? relative = (flags & HasRelativePath) != 0 ? ReadCounted(d, ref pos, unicode) : null;
        string? work = (flags & HasWorkingDir) != 0 ? ReadCounted(d, ref pos, unicode) : null;
        string? args = (flags & HasArguments) != 0 ? ReadCounted(d, ref pos, unicode) : null;
        string? icon = (flags & HasIconLocation) != 0 ? ReadCounted(d, ref pos, unicode) : null;

        // Blocs de données supplémentaires : la cible écrite avec des variables (« %windir%\system32\cmd.exe »).
        while (pos + 8 <= d.Length)
        {
            int size = (int)BinaryPrimitives.ReadUInt32LittleEndian(d[pos..]);
            if (size < 8 || size > d.Length - pos)
            {
                break;
            }

            uint signature = BinaryPrimitives.ReadUInt32LittleEndian(d[(pos + 4)..]);
            if (signature == 0xA0000001 && size >= 0x314)
            {
                fromEnv = Utf16Z(d.Slice(pos + 8 + 260, 520)) is { Length: > 0 } wide ? wide : AnsiZ(d.Slice(pos + 8, 260));
            }

            pos += size;
        }

        // « %comspec% » désigne l'invite de commandes : les raccourcis de Visual Studio l'écrivent ainsi.
        fromEnv = fromEnv?.Replace("%comspec%", @"%windir%\system32\cmd.exe", StringComparison.OrdinalIgnoreCase);
        string? target = Clean(fromInfo) ?? Clean(fromEnv) ?? Clean(fromIds) ?? Clean(relative);
        return new ShortcutInfo(target, args ?? "", work, icon, name, show)
        {
            OtherTargets = new[] { Clean(fromEnv), Clean(fromIds), Clean(relative) }.OfType<string>()
                .Where(t => ProgramName(t) is { Length: > 0 } n && !n.StartsWith('%') && !n.Equals(ProgramName(target!), StringComparison.OrdinalIgnoreCase)).DistinctBy(ProgramName, StringComparer.OrdinalIgnoreCase).ToList()
        };
    }

    private static string? Clean(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

    private static string ProgramName(string path) => path[(path.LastIndexOfAny(['\\', '/']) + 1)..];

    private static string? ReadCounted(ReadOnlySpan<byte> d, ref int pos, bool unicode)
    {
        if (pos + 2 > d.Length)
        {
            pos = d.Length;
            return null;
        }

        int count = BinaryPrimitives.ReadUInt16LittleEndian(d[pos..]);
        pos += 2;
        int bytes = Math.Min(unicode ? count * 2 : count, d.Length - pos); // texte coupé : sa première partie suffit souvent à juger
        var slice = d.Slice(pos, bytes);
        pos += bytes;
        return unicode ? Encoding.Unicode.GetString(slice) : Encoding.Latin1.GetString(slice);
    }

    /// <summary>Cible écrite dans le bloc d'emplacement ; abîmé, ce bloc est ignoré et le reste du raccourci (arguments…) est lu quand même.</summary>
    private static string? InfoPath(ReadOnlySpan<byte> info)
    {
        try
        {
            return LocalBasePath(info);
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    private static string? IdListPath(ReadOnlySpan<byte> list)
    {
        try
        {
            return TargetFromIdList(list);
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    private static string? LocalBasePath(ReadOnlySpan<byte> info)
    {
        int header = (int)BinaryPrimitives.ReadUInt32LittleEndian(info[4..]);
        uint infoFlags = BinaryPrimitives.ReadUInt32LittleEndian(info[8..]);
        if ((infoFlags & 1) == 0)
        {
            return (infoFlags & 2) != 0 ? NetworkPath(info, header) : null;
        }

        string? basePath = null, suffix = null;
        if (header >= 0x24)
        {
            int wideBase = (int)BinaryPrimitives.ReadUInt32LittleEndian(info[0x1C..]);
            int wideSuffix = (int)BinaryPrimitives.ReadUInt32LittleEndian(info[0x20..]);
            basePath = wideBase > 0 && wideBase < info.Length ? Utf16Z(info[wideBase..]) : null;
            suffix = wideSuffix > 0 && wideSuffix < info.Length ? Utf16Z(info[wideSuffix..]) : null;
        }

        if (string.IsNullOrEmpty(basePath))
        {
            int ansiBase = (int)BinaryPrimitives.ReadUInt32LittleEndian(info[0x10..]);
            int ansiSuffix = (int)BinaryPrimitives.ReadUInt32LittleEndian(info[0x18..]);
            basePath = ansiBase > 0 && ansiBase < info.Length ? AnsiZ(info[ansiBase..]) : null;
            suffix = ansiSuffix > 0 && ansiSuffix < info.Length ? AnsiZ(info[ansiSuffix..]) : null;
        }

        if (string.IsNullOrEmpty(basePath))
        {
            return null;
        }

        return string.IsNullOrEmpty(suffix) ? basePath : basePath.TrimEnd('\\') + "\\" + suffix;
    }

    /// <summary>Cible rangée sur un autre ordinateur : « \\serveur\partage » et la fin du chemin.</summary>
    private static string? NetworkPath(ReadOnlySpan<byte> info, int header)
    {
        int network = (int)BinaryPrimitives.ReadUInt32LittleEndian(info[0x14..]);
        if (network <= 0 || network > info.Length - 0x14)
        {
            return null;
        }

        var link = info[network..];
        int name = (int)BinaryPrimitives.ReadUInt32LittleEndian(link[8..]);
        string? share = name > 0x14 && link.Length >= 0x1C
            ? (int)BinaryPrimitives.ReadUInt32LittleEndian(link[0x14..]) is var wide and > 0 && wide < link.Length ? Utf16Z(link[wide..]) : null
            : null;
        if (string.IsNullOrEmpty(share))
        {
            share = name > 0 && name < link.Length ? AnsiZ(link[name..]) : null;
        }

        if (string.IsNullOrEmpty(share))
        {
            return null;
        }

        int wideSuffix = header >= 0x24 ? (int)BinaryPrimitives.ReadUInt32LittleEndian(info[0x20..]) : 0;
        string? suffix = wideSuffix > 0 && wideSuffix < info.Length ? Utf16Z(info[wideSuffix..]) : null;
        if (string.IsNullOrEmpty(suffix))
        {
            int ansi = (int)BinaryPrimitives.ReadUInt32LittleEndian(info[0x18..]);
            suffix = ansi > 0 && ansi < info.Length ? AnsiZ(info[ansi..]) : null;
        }

        return string.IsNullOrEmpty(suffix) ? share : share.TrimEnd('\\') + "\\" + suffix;
    }

    /// <summary>
    /// Liste d'éléments du Shell : lecteur (« C:\ »), puis un élément par dossier et par fichier, avec son nom long (Unicode)
    /// ou court (8.3). Assez pour retrouver « …\powershell.exe » quand le raccourci n'a pas d'autre cible.
    /// </summary>
    private static string? TargetFromIdList(ReadOnlySpan<byte> list)
    {
        var parts = new List<string>();
        int pos = 0;
        while (pos + 2 <= list.Length && parts.Count < 64)
        {
            int size = BinaryPrimitives.ReadUInt16LittleEndian(list[pos..]);
            if (size < 3 || size > list.Length - pos)
            {
                break;
            }

            var item = list.Slice(pos + 2, size - 2);
            byte type = item[0];
            if (type == 0x2F && item.Length >= 4)
            {
                parts.Clear();
                parts.Add(AnsiZ(item[1..]).TrimEnd('\\'));
            }
            else if ((type & 0x70) == 0x40 && item.Length >= 6)
            {
                // Élément réseau : « \\serveur\partage » écrit en clair dans l'élément (5 octets d'en-tête).
                string share = AnsiZ(item[3..]);
                if (share.StartsWith(@"\\", StringComparison.Ordinal))
                {
                    parts.Clear();
                    parts.Add(share.TrimEnd('\\'));
                }
            }
            else if ((type & 0x70) == 0x30 && item.Length > 14)
            {
                string shortName = AnsiZ(item[12..]);
                string? longName = LongName(item, 12 + shortName.Length);
                string part = longName ?? shortName;
                if (part.Length > 0)
                {
                    parts.Add(part);
                }
            }

            pos += size;
        }

        return parts.Count == 0 ? null : string.Join("\\", parts);
    }

    /// <summary>
    /// Nom Unicode rangé après le nom court (bloc d'extension 0xBEEF0004). Sa place dépend de la version du bloc ; ailleurs, les
    /// dates du fichier ressemblent à un nom de quelques lettres chinoises. Version inconnue : premier nom plausible.
    /// </summary>
    private static string? LongName(ReadOnlySpan<byte> item, int from)
    {
        int sig = item.IndexOf(new byte[] { 0x04, 0x00, 0xEF, 0xBE });
        if (sig >= 4)
        {
            int at = sig - 4 + (BinaryPrimitives.ReadUInt16LittleEndian(item[(sig - 2)..]) switch
            {
                >= 9 => 46,
                8 => 42,
                7 => 38,
                >= 3 => 20,
                _ => 18
            });
            if (at + 2 <= item.Length && Utf16Z(item[at..]) is { Length: > 0 } exact && exact.All(IsNameChar))
            {
                return exact;
            }
        }

        int start = sig >= 0 ? sig + 4 : from;
        for (int i = start + (start & 1); i + 4 <= item.Length; i += 2)
        {
            char c = (char)BinaryPrimitives.ReadUInt16LittleEndian(item[i..]);
            if (c >= 0x20 && c != 0xFFFF && !char.IsControl(c) && IsNameChar(c))
            {
                string s = Utf16Z(item[i..]);
                if (s.Length >= 1 && s.All(IsNameChar))
                {
                    return s;
                }
            }
        }

        return null;
    }

    private static bool IsNameChar(char c) => c >= 0x20 && c is not ('\\' or '/' or ':' or '*' or '?' or '"' or '<' or '>' or '|') && !char.IsControl(c) &&
                                              !char.IsSurrogate(c) && c < 0xFFF0;

    private static string AnsiZ(ReadOnlySpan<byte> s)
    {
        int end = s.IndexOf((byte)0);
        return Encoding.Latin1.GetString(end < 0 ? s : s[..end]);
    }

    private static string Utf16Z(ReadOnlySpan<byte> s)
    {
        int i = 0;
        while (i + 1 < s.Length && (s[i] != 0 || s[i + 1] != 0))
        {
            i += 2;
        }

        return Encoding.Unicode.GetString(s[..i]);
    }
}
