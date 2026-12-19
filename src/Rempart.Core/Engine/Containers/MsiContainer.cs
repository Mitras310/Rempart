using System.Buffers.Binary;
using System.Text;

namespace Rempart.Core.Engine.Containers;

/// <summary>
/// Installateur Windows (.msi, .msp) : fichier composé dont les flux sont les tables de la base, les cabinets intégrés
/// (programmes à installer, sous leur nom de la table File) et la table Binary (DLL ou scripts lancés pendant
/// l'installation par les « actions personnalisées »). Les scripts écrits directement dans la table CustomAction sont
/// rendus comme des fichiers .js / .vbs à part, pour être jugés comme tels.
/// </summary>
internal sealed class MsiContainer(CompoundFile cfb) : IContainer, ICommandContainer
{
    private readonly List<ContainerCommand> _commands = [];

    /// <summary>Commandes des actions personnalisées « programme » (connues une fois les fichiers parcourus).</summary>
    public IReadOnlyList<ContainerCommand> Commands => _commands;

    private readonly List<ContainerCommand> _autoStarts = [];

    /// <summary>Clés Run et raccourcis du dossier Démarrage que l'installateur crée (tables Registry et Shortcut).</summary>
    public IReadOnlyList<ContainerCommand> AutoStarts => _autoStarts;

    private static readonly Guid InstallerClass = new("000C1084-0000-0000-C000-000000000046");
    private static readonly Guid PatchClass = new("000C1086-0000-0000-C000-000000000046");

    public string Format => "msi";

    public static bool IsInstaller(CompoundFile cfb) =>
        cfb.Root is { } root && (root.Class == InstallerClass || root.Class == PatchClass ||
                                 cfb.Entries.Any(e => e.Type == 2 && DecodeName(e.Name) == "!_StringPool"));

    public IEnumerable<ContainerEntry> Entries
    {
        get
        {
            var streams = new Dictionary<string, CompoundFile.Entry>(StringComparer.Ordinal);
            foreach (var e in cfb.Entries.Where(e => e.Type == 2))
            {
                streams.TryAdd(DecodeName(e.Name), e);
            }

            Tables? tables = null;
            try
            {
                tables = Tables.Load(cfb, streams);
            }
            catch (Exception ex) when (ex is InvalidDataException or IndexOutOfRangeException or ArgumentException)
            {
                // tables illisibles : les flux restent analysés, sous leur nom brut
            }

            var fileNames = tables?.FileNames() ?? new Dictionary<string, string>(StringComparer.Ordinal);
            var scripts = tables?.CustomActions() ?? [];
            var propertyScripts = new List<Script>();
            _commands.Clear();
            _autoStarts.Clear();
            if (tables is not null)
            {
                _commands.AddRange(tables.Commands(fileNames));
                _autoStarts.AddRange(tables.AutoStarts(fileNames));
                // Valeurs données aux propriétés (actions « fixer une propriété », table Property) : lignes de commande que des
                // lanceurs génériques exécuteront (WiX QuietExec…) et scripts PowerShell écrits dans l'installateur (Advanced
                // Installer), lus comme le reste.
                foreach (var (action, text) in tables.PropertyTexts(fileNames))
                {
                    if (LooksLikeCommand(text) && _commands.Count < 400)
                    {
                        _commands.Add(new ContainerCommand(action, ImageOf(text), text));
                    }
                    else if (LooksLikePowerShell(text) && propertyScripts.Count < 32)
                    {
                        propertyScripts.Add(new Script(action, ".ps1", false, "", text));
                    }
                }
            }

            var scriptBinaries = scripts.Where(s => s.FromBinary).ToDictionary(s => s.Source, s => s.Extension, StringComparer.Ordinal);

            foreach (var (name, entry) in streams)
            {
                if (name.StartsWith('!') || name.Length == 0 || name[0] < 0x20 || entry.Size == 0)
                {
                    continue; // tables de la base, informations de résumé, signature numérique
                }

                // Flux trop gros ou abîmé : ignoré, sans arrêter la lecture des autres.
                if (entry.Size > ContainerReader.MaxBlobBytes || TryRead(entry) is not { } head)
                {
                    continue;
                }

                if (CabContainer.HasSignature(head))
                {
                    using var cab = CabContainer.Open(new MemoryStream(head, writable: false), "");
                    if (cab is null)
                    {
                        continue;
                    }

                    foreach (var file in cab.Entries)
                    {
                        string shown = fileNames.TryGetValue(file.FullName, out string? real) ? real : file.FullName;
                        yield return new ContainerEntry(name + "/" + shown, file.Length, file.Read);
                    }

                    continue;
                }

                string display = name;
                if (name.StartsWith("Binary.", StringComparison.Ordinal) && scriptBinaries.TryGetValue(name[7..], out string? ext))
                {
                    display = name + ext;
                }

                byte[] data = head;
                yield return new ContainerEntry(display, data.Length, () => data);
            }

            foreach (var script in scripts.Where(s => !s.FromBinary && s.Text.Length > 0).Concat(propertyScripts))
            {
                byte[] text = Encoding.UTF8.GetBytes(script.Text);
                yield return new ContainerEntry("CustomAction/" + script.Action + script.Extension, text.Length, () => text);
            }
        }
    }

    private byte[]? TryRead(CompoundFile.Entry entry)
    {
        try
        {
            return cfb.Read(entry, ContainerReader.MaxBlobBytes);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or ArgumentException)
        {
            return null;
        }
    }

    public void Dispose()
    {
    }

    /// <summary>Nom de flux d'un .msi : les caractères 0x3800-0x4840 regroupent un ou deux caractères d'un alphabet de 64.</summary>
    internal static string DecodeName(string name)
    {
        var sb = new StringBuilder(name.Length * 2);
        foreach (char c in name)
        {
            if (c >= 0x3800 && c < 0x4800)
            {
                int x = c - 0x3800;
                sb.Append(Mime(x & 0x3F)).Append(Mime((x >> 6) & 0x3F));
            }
            else if (c >= 0x4800 && c < 0x4840)
            {
                sb.Append(Mime(c - 0x4800));
            }
            else if (c == 0x4840)
            {
                sb.Append('!');
            }
            else
            {
                sb.Append(c);
            }
        }

        return sb.ToString();
    }

    private static char Mime(int x) =>
        x < 10 ? (char)('0' + x) : x < 36 ? (char)('A' + x - 10) : x < 62 ? (char)('a' + x - 36) : x == 62 ? '.' : '_';

    private static readonly HashSet<string> Launchers = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "cmd", "power" + "shell.exe", "power" + "shell", "pwsh.exe", "pwsh", "mshta.exe", "mshta", "wscript.exe", "cscript.exe",
        "rundll32.exe", "rundll32", "regsvr32.exe", "regsvr32", "certutil.exe", "bitsadmin.exe", "curl.exe", "curl", "msiexec.exe", "schtasks.exe",
        "reg.exe", "conhost.exe", "forfiles.exe", "wmic.exe", "explorer.exe", "msbuild.exe", "installutil.exe"
    };

    /// <summary>Ligne de commande : un programme (chemin en « .exe » ou lanceur connu) suivi de ses arguments.</summary>
    internal static bool LooksLikeCommand(string text)
    {
        if (text.Length < 8 || text.Length > 32768 || text.Contains('\n'))
        {
            return false;
        }

        string image = Path.GetFileName(ImageOf(text.Trim()).Trim('"'));
        return Launchers.Contains(image) || image.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && text.Trim().Length > image.Length + 2;
    }

    /// <summary>Script PowerShell (plusieurs instructions avec des variables ou des commandes « Verbe-Nom »).</summary>
    internal static bool LooksLikePowerShell(string text)
    {
        if (text.Length < 40)
        {
            return false;
        }

        int dollars = text.Count(c => c == '$');
        int verbs = System.Text.RegularExpressions.Regex.Matches(text,
            @"\b(?:Get|Set|New|Remove|Add|Invoke|Start|Stop|Out|Write|Copy|Move|Test|Import|Expand|Register|Join|Split|ConvertTo|ConvertFrom)-[A-Z][a-z]+",
            System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)).Count;
        return dollars >= 3 || verbs >= 2 || dollars >= 1 && verbs >= 1;
    }

    /// <summary>Programme lancé : premier élément de la ligne (entre guillemets ou jusqu'à l'espace).</summary>
    internal static string ImageOf(string line)
    {
        if (line.StartsWith('"'))
        {
            int end = line.IndexOf('"', 1);
            return end > 1 ? line[1..end] : line.Trim('"');
        }

        int space = line.IndexOf(' ');
        return space > 0 ? line[..space] : line;
    }

    /// <summary>Action personnalisée qui exécute un script : texte écrit dans la table, ou flux de la table Binary.</summary>
    internal sealed record Script(string Action, string Extension, bool FromBinary, string Source, string Text);

    /// <summary>Lecture des tables de la base : réserve de chaînes, description des colonnes, puis colonnes une à une.</summary>
    private sealed class Tables
    {
        private readonly CompoundFile _cfb;
        private readonly Dictionary<string, CompoundFile.Entry> _streams;
        private readonly string[] _strings;
        private readonly int _refSize;
        private readonly Dictionary<string, List<(int Number, string Name, int Type)>> _columns = new(StringComparer.Ordinal);

        private Tables(CompoundFile cfb, Dictionary<string, CompoundFile.Entry> streams, string[] strings, int refSize)
        {
            _cfb = cfb;
            _streams = streams;
            _strings = strings;
            _refSize = refSize;
        }

        public static Tables? Load(CompoundFile cfb, Dictionary<string, CompoundFile.Entry> streams)
        {
            if (!streams.TryGetValue("!_StringPool", out var poolEntry) || !streams.TryGetValue("!_StringData", out var dataEntry) ||
                !streams.TryGetValue("!_Columns", out var columnsEntry))
            {
                return null;
            }

            byte[] pool = cfb.Read(poolEntry, 64L * 1024 * 1024);
            byte[] data = cfb.Read(dataEntry, 128L * 1024 * 1024);
            if (pool.Length < 4)
            {
                return null;
            }

            uint header = BinaryPrimitives.ReadUInt32LittleEndian(pool);
            int refSize = (header & 0x80000000) != 0 ? 3 : 2;
            Encoding encoding = (header & 0x7FFFFFFF) == 65001 ? Encoding.UTF8 : Encoding.Latin1;
            int count = pool.Length / 4;
            var strings = new string[count];
            strings[0] = "";
            int offset = 0;
            int id = 1;
            for (int i = 1; i < count; id++)
            {
                int length = BinaryPrimitives.ReadUInt16LittleEndian(pool.AsSpan(i * 4));
                int refs = BinaryPrimitives.ReadUInt16LittleEndian(pool.AsSpan(i * 4 + 2));
                if (length == 0 && refs == 0)
                {
                    strings[id] = "";
                    i++;
                    continue;
                }

                if (length == 0 && i + 1 < count)
                {
                    // Chaîne de plus de 64 Ko : la longueur est répartie sur deux entrées.
                    length = (refs << 16) | BinaryPrimitives.ReadUInt16LittleEndian(pool.AsSpan((i + 1) * 4));
                    i += 2;
                }
                else
                {
                    i++;
                }

                if (length < 0 || length > data.Length - offset)
                {
                    break;
                }

                strings[id] = encoding.GetString(data, offset, length);
                offset += length;
            }

            var tables = new Tables(cfb, streams, strings[..Math.Min(id, count)], refSize);
            // _Columns : Table (chaîne), Number (i2), Name (chaîne), Type (i2), rangés colonne par colonne.
            byte[] columns = cfb.Read(columnsEntry, 16L * 1024 * 1024);
            int rowSize = refSize * 2 + 4;
            int rows = columns.Length / rowSize;
            for (int r = 0; r < rows; r++)
            {
                string table = tables.String(columns, 0, rows, r, refSize);
                int number = tables.Int(columns, refSize * rows, r, 2);
                string name = tables.String(columns, (refSize + 2) * rows, rows, r, refSize);
                int type = tables.Int(columns, (refSize * 2 + 2) * rows, r, 2);
                if (!tables._columns.TryGetValue(table, out var list))
                {
                    tables._columns[table] = list = [];
                }

                list.Add((number, name, type));
            }

            return tables;
        }

        private string String(byte[] data, int columnOffset, int rows, int row, int size)
        {
            int at = columnOffset + row * size;
            int id = data[at] | (data[at + 1] << 8) | (size == 3 ? data[at + 2] << 16 : 0);
            return id < _strings.Length ? _strings[id] ?? "" : "";
        }

        private int Int(byte[] data, int columnOffset, int row, int size)
        {
            int at = columnOffset + row * size;
            if (size == 2)
            {
                int raw = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(at));
                return raw == 0 ? 0 : raw - 0x8000;
            }

            uint raw4 = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(at));
            return raw4 == 0 ? 0 : (int)(raw4 - 0x80000000);
        }

        private int ColumnSize(int type) =>
            (type & ~0x1000) == 0x0900 ? 2 : (type & 0x0800) != 0 ? _refSize : (type & 0xFF) <= 2 ? 2 : 4;

        /// <summary>Lignes d'une table : chaînes pour les colonnes texte, nombres (en texte) pour les autres.</summary>
        private List<Dictionary<string, string>> Rows(string table)
        {
            var result = new List<Dictionary<string, string>>();
            if (!_columns.TryGetValue(table, out var columns) || !_streams.TryGetValue("!" + table, out var entry))
            {
                return result;
            }

            var ordered = columns.OrderBy(c => c.Number).ToList();
            int rowSize = ordered.Sum(c => ColumnSize(c.Type));
            byte[] data = _cfb.Read(entry, 64L * 1024 * 1024);
            int rows = rowSize == 0 ? 0 : data.Length / rowSize;
            for (int r = 0; r < rows; r++)
            {
                var row = new Dictionary<string, string>(StringComparer.Ordinal);
                int offset = 0;
                foreach (var (_, name, type) in ordered)
                {
                    int size = ColumnSize(type);
                    bool text = (type & 0x0800) != 0 && (type & ~0x1000) != 0x0900;
                    row[name] = text ? String(data, offset, rows, r, size) : Int(data, offset, r, size).ToString(System.Globalization.CultureInfo.InvariantCulture);
                    offset += size * rows;
                }

                result.Add(row);
            }

            return result;
        }

        /// <summary>Clé de la table File → nom réel du fichier installé (« COURT~1.EXE|Nom long.exe »).</summary>
        public Dictionary<string, string> FileNames()
        {
            var names = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var row in Rows("File"))
            {
                if (row.TryGetValue("File", out string? key) && row.TryGetValue("FileName", out string? name) && key.Length > 0)
                {
                    int bar = name.IndexOf('|');
                    names[key] = (bar >= 0 ? name[(bar + 1)..] : name).Replace('\\', '_').Replace('/', '_');
                }
            }

            return names;
        }

        /// <summary>
        /// Actions personnalisées qui lancent un programme (type de base 2) avec une ligne de commande : programme de la table
        /// Binary (2), fichier installé (18), commande complète (34) ou programme désigné par une propriété (50). Les variables
        /// de l'installateur sont remplacées par des chemins réalistes, pour que l'analyse juge ce qui sera vraiment lancé.
        /// </summary>
        public List<ContainerCommand> Commands(Dictionary<string, string> fileNames)
        {
            var properties = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var row in Rows("Property"))
            {
                if (row.TryGetValue("Property", out string? key) && row.TryGetValue("Value", out string? value))
                {
                    properties[key] = value;
                }
            }

            var commands = new List<ContainerCommand>();
            foreach (var row in Rows("CustomAction"))
            {
                if (!row.TryGetValue("Type", out string? typeText) || !int.TryParse(typeText, out int type) || (type & 0x07) != 2)
                {
                    continue;
                }

                string action = row.GetValueOrDefault("Action") ?? "";
                string source = row.GetValueOrDefault("Source") ?? "";
                string target = Expand(row.GetValueOrDefault("Target") ?? "", properties, fileNames);
                string line;
                switch (type & 0x30)
                {
                    case 0x00:
                        line = Quote(@"C:\Windows\Installer\MSI" + action + ".tmp") + " " + target;
                        break;
                    case 0x10:
                        line = Quote(InstallDir + (fileNames.GetValueOrDefault(source) ?? source)) + " " + target;
                        break;
                    case 0x20:
                        line = target;
                        break;
                    default:
                        string program = Expand(properties.GetValueOrDefault(source) ?? "", properties, fileNames);
                        line = (program.Length > 0 ? Quote(program) + " " : "") + target;
                        break;
                }

                line = line.Trim();
                if (line.Length > 0 && line.Length <= 32768)
                {
                    commands.Add(new ContainerCommand(action, ImageOf(line), line));
                }
            }

            return commands;
        }

        /// <summary>Ce que l'installateur inscrit au démarrage : valeurs des clés Run (table Registry) et raccourcis du dossier Démarrage (table Shortcut).</summary>
        public List<ContainerCommand> AutoStarts(Dictionary<string, string> fileNames)
        {
            var properties = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var row in Rows("Property"))
            {
                if (row.TryGetValue("Property", out string? key) && row.TryGetValue("Value", out string? value))
                {
                    properties[key] = value;
                }
            }

            var found = new List<ContainerCommand>();
            void Add(string origin, string line)
            {
                line = Unescape(Expand(line, properties, fileNames)).Trim();
                if (line.Length is > 3 and <= 32768 && found.Count < 64)
                {
                    found.Add(new ContainerCommand(origin, ImageOf(line), line));
                }
            }

            foreach (var row in Rows("Registry"))
            {
                string key = Unescape(Expand(row.GetValueOrDefault("Key") ?? "", properties, fileNames)).TrimEnd('\\');
                if ((key.EndsWith(@"\CurrentVersion\Run", StringComparison.OrdinalIgnoreCase) || key.EndsWith(@"\CurrentVersion\RunOnce", StringComparison.OrdinalIgnoreCase)) &&
                    row.GetValueOrDefault("Value") is { Length: > 3 } data)
                {
                    Add("clé Run", data);
                }
            }

            // Dossiers de l'installateur rangés, directement ou non, dans le dossier Démarrage.
            var parents = Rows("Directory").Where(r => r.ContainsKey("Directory"))
                .GroupBy(r => r["Directory"], StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First().GetValueOrDefault("Directory_Parent") ?? "", StringComparer.Ordinal);
            bool InStartup(string folder)
            {
                for (int i = 0; i < 16 && folder.Length > 0; i++)
                {
                    if (folder == "StartupFolder")
                    {
                        return true;
                    }

                    folder = parents.GetValueOrDefault(folder) ?? "";
                }

                return false;
            }

            foreach (var row in Rows("Shortcut"))
            {
                if (InStartup(row.GetValueOrDefault("Directory_") ?? "") && row.GetValueOrDefault("Target") is { Length: > 0 } target)
                {
                    string program = Expand(target, properties, fileNames);
                    Add("dossier Démarrage", (program.Contains(' ') && !program.StartsWith('"') ? Quote(program) : program) + " " + (row.GetValueOrDefault("Arguments") ?? ""));
                }
            }

            return found;
        }

        private const string InstallDir = @"C:\Program Files\Application\";

        private static readonly Dictionary<string, string> Folders = new(StringComparer.Ordinal)
        {
            ["SystemFolder"] = @"C:\Windows\System32\", ["System64Folder"] = @"C:\Windows\System32\",
            ["System16Folder"] = @"C:\Windows\System\", ["WindowsFolder"] = @"C:\Windows\", ["WindowsVolume"] = @"C:\",
            ["TempFolder"] = @"C:\Users\User\AppData\Local\Temp\", ["AppDataFolder"] = @"C:\Users\User\AppData\Roaming\",
            ["LocalAppDataFolder"] = @"C:\Users\User\AppData\Local\", ["CommonAppDataFolder"] = @"C:\ProgramData\",
            ["ProgramFilesFolder"] = @"C:\Program Files (x86)\", ["ProgramFiles64Folder"] = @"C:\Program Files\",
            ["CommonFilesFolder"] = @"C:\Program Files (x86)\Common Files\", ["CommonFiles64Folder"] = @"C:\Program Files\Common Files\",
            ["StartupFolder"] = @"C:\Users\User\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\",
            ["SourceDir"] = @"C:\Users\User\Downloads\", ["SOURCEDIR"] = @"C:\Users\User\Downloads\",
            ["PersonalFolder"] = @"C:\Users\User\Documents\", ["DesktopFolder"] = @"C:\Users\User\Desktop\",
        };

        private static readonly System.Text.RegularExpressions.Regex Variable = new(@"\[([#!$%]?)([^\[\]]{1,72})\]",
            System.Text.RegularExpressions.RegexOptions.CultureInvariant);

        /// <summary>Remplace les variables « [Propriété] », « [#Fichier] », « [%VARIABLE] » (deux passes au plus).</summary>
        private static string Expand(string text, Dictionary<string, string> properties, Dictionary<string, string> fileNames)
        {
            for (int pass = 0; pass < 2 && text.Contains('['); pass++)
            {
                text = Variable.Replace(text, m =>
                {
                    string kind = m.Groups[1].Value;
                    string name = m.Groups[2].Value;
                    return kind switch
                    {
                        "#" or "!" => InstallDir + (fileNames.GetValueOrDefault(name) ?? name),
                        "$" => InstallDir,
                        "%" => "%" + name + "%",
                        _ => Folders.TryGetValue(name, out string? folder) ? folder
                            : properties.TryGetValue(name, out string? value) ? value
                            : name.EndsWith("DIR", StringComparison.Ordinal) || name.EndsWith("FOLDER", StringComparison.Ordinal) ? InstallDir
                            : "",
                    };
                });
            }

            return text.Length > 32768 ? text[..32768] : text;
        }

        private static string Quote(string path) => "\"" + path + "\"";


        /// <summary>
        /// Textes donnés aux propriétés : cible des actions « fixer une propriété » (type 51) et valeurs de la table Property,
        /// variables remplacées et crochets échappés rétablis. Seuls les textes assez longs pour être une commande ou un script.
        /// </summary>
        public List<(string Action, string Text)> PropertyTexts(Dictionary<string, string> fileNames)
        {
            var properties = new Dictionary<string, string>(StringComparer.Ordinal);
            var texts = new List<(string, string)>();
            foreach (var row in Rows("Property"))
            {
                if (row.TryGetValue("Property", out string? key) && row.TryGetValue("Value", out string? value))
                {
                    properties[key] = value;
                    if (value.Length >= 24 && texts.Count < 256)
                    {
                        texts.Add((key, value));
                    }
                }
            }

            foreach (var row in Rows("CustomAction"))
            {
                if (row.TryGetValue("Type", out string? typeText) && int.TryParse(typeText, out int type) && (type & 0x3F) == 51 &&
                    row.GetValueOrDefault("Target") is { Length: >= 24 } target && texts.Count < 512)
                {
                    texts.Add((row.GetValueOrDefault("Action") ?? row.GetValueOrDefault("Source") ?? "", target));
                }
            }

            return texts.Select(t => (t.Item1, Unescape(Expand(t.Item2, properties, fileNames)))).Where(t => t.Item2.Length >= 24).ToList();
        }

        /// <summary>Crochets échappés d'un texte d'installateur (« [\[] », « [\]] ») et séparateur de liste « [~] ».</summary>
        private static string Unescape(string text) =>
            text.Replace("[\\[]", "[", StringComparison.Ordinal).Replace("[\\]]", "]", StringComparison.Ordinal).Replace("[~]", " ", StringComparison.Ordinal);

        /// <summary>Actions personnalisées qui lancent un script JScript (type de base 5) ou VBScript (6).</summary>
        public List<Script> CustomActions()
        {
            var scripts = new List<Script>();
            foreach (var row in Rows("CustomAction"))
            {
                if (!row.TryGetValue("Type", out string? typeText) || !int.TryParse(typeText, out int type))
                {
                    continue;
                }

                int kind = type & 0x07;
                int source = type & 0x30;
                if (kind is not (5 or 6))
                {
                    continue;
                }

                string extension = kind == 5 ? ".js" : ".vbs";
                string action = row.GetValueOrDefault("Action") ?? "";
                string from = row.GetValueOrDefault("Source") ?? "";
                if (source == 0x00 && from.Length > 0)
                {
                    scripts.Add(new Script(action, extension, true, from, ""));
                }
                else if (source == 0x20)
                {
                    scripts.Add(new Script(action, extension, false, "", row.GetValueOrDefault("Target") ?? ""));
                }
            }

            return scripts;
        }
    }
}
