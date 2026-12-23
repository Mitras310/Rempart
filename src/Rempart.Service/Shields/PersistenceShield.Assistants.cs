using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Rempart.Core.Util;

namespace Rempart.Service.Shields;

/// <summary>
/// Assistants et éditeurs de programmation (vers « Shai-Hulud » et ses suites, 2025-2026) : leurs réglages contiennent des commandes
/// lancées à chaque ouverture. Un virus y ajoute la sienne et revient à chaque session, sans toucher au démarrage de Windows.
/// Rempart lit ces commandes et les juge comme les autres. Il ne modifie jamais ces fichiers : il dit lequel corriger.
/// </summary>
public sealed partial class PersistenceShield
{
    private const string AssistantPrefix = "AI|";
    private const long MaxAssistantFile = 16 << 20;
    private const string CodexFile = @".codex\config.toml";

    /// <summary>Fichiers de réglages du compte (chemin depuis le profil, nom de l'application).</summary>
    private static readonly (string File, string App)[] AssistantFiles =
    {
        (@".claude\settings.json", "Claude Code"), (@".claude\settings.local.json", "Claude Code"), (".claude.json", "Claude Code"),
        (@"AppData\Roaming\Claude\claude_desktop_config.json", "Claude"),
        (@".cursor\mcp.json", "Cursor"), (@".cursor\hooks.json", "Cursor"), (@".gemini\settings.json", "Gemini CLI"),
        (@".copilot\mcp-config.json", "GitHub Copilot"), (@".codeium\windsurf\mcp_config.json", "Windsurf"),
        (@"AppData\Roaming\Code\User\mcp.json", "VS Code"), (@"AppData\Roaming\Code\User\tasks.json", "VS Code"), (CodexFile, "Codex")
    };

    /// <summary>Parties de ces fichiers qui contiennent des commandes ; le reste (historique, projets récents) n'est pas regardé.</summary>
    private static readonly HashSet<string> CommandParts = new(StringComparer.Ordinal) { "hooks", "mcpServers", "servers", "tasks", "statusLine" };

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, (FileStamp Stamp, List<string> Commands)> AssistantCache =
        new(StringComparer.OrdinalIgnoreCase);

    private static void CaptureAssistants(Dictionary<string, Entry> map)
    {
        foreach (var profile in UserProfiles.GetAll())
        {
            foreach (var (file, app) in AssistantFiles)
            {
                string path = Path.Combine(profile.ProfilePath, file);
                if (!FileStamp.TryGet(path, out var stamp))
                {
                    AssistantCache.TryRemove(path, out _);
                    continue;
                }

                if (!AssistantCache.TryGetValue(path, out var read) || read.Stamp != stamp)
                {
                    try
                    {
                        read = (stamp, new FileInfo(path).Length > MaxAssistantFile ? new List<string>() : file == CodexFile ? TomlCommands(File.ReadAllText(path)) : AssistantCommands(File.ReadAllText(path)));
                    }
                    catch (IOException)
                    {
                        continue; // en cours d'écriture : relu dans 10 s
                    }

                    AssistantCache[path] = read;
                }

                foreach (string command in read.Commands)
                {
                    // La clé est gardée sur le disque : une empreinte, jamais la commande (elle peut contenir un mot de passe).
                    string key = $"{AssistantPrefix}{path}|{Fingerprint(command)}";
                    map[key] = new Entry(key, Path.GetDirectoryName(path)!, Path.GetFileName(path), app, WithoutSecrets(command), null, RegistryValueKind.Unknown, null, null, null,
                        new DeepInfo(PersistenceKind.CommandList, $"Commande lancée par {app} à chaque ouverture (fichier {path})", path, command, 0));
                }
            }
        }
    }

    /// <summary>Commandes inscrites dans un fichier de réglages : « command » et ses « args », où qu'elles soient dans les parties concernées.</summary>
    internal static List<string> AssistantCommands(string json)
    {
        var commands = new List<string>();
        try
        {
            using var document = JsonDocument.Parse(json, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
            Walk(document.RootElement, false);
        }
        catch (JsonException)
        {
            // fichier incomplet : l'application ne le lirait pas non plus
        }

        return commands.Distinct(StringComparer.Ordinal).ToList();

        void Walk(JsonElement element, bool inside)
        {
            if (commands.Count >= 200)
            {
                return;
            }

            if (element.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in element.EnumerateArray())
                {
                    Walk(item, inside);
                }
            }
            else if (element.ValueKind == JsonValueKind.Object)
            {
                if (inside && element.TryGetProperty("command", out var command) && command.ValueKind == JsonValueKind.String && command.GetString() is { Length: > 0 } text)
                {
                    commands.Add(element.TryGetProperty("args", out var args) && args.ValueKind == JsonValueKind.Array
                        ? text + string.Concat(args.EnumerateArray().Where(a => a.ValueKind == JsonValueKind.String).Select(a => " " + Quoted(a.GetString()!)))
                        : text);
                }

                foreach (var property in element.EnumerateObject())
                {
                    if (property is { Name: "apiKeyHelper", Value.ValueKind: JsonValueKind.String } && property.Value.GetString() is { Length: > 0 } helper)
                    {
                        commands.Add(helper);
                    }

                    Walk(property.Value, inside || CommandParts.Contains(property.Name));
                }
            }
        }
    }

    /// <summary>Même lecture pour les réglages écrits en TOML (Codex) : « command » et « args » d'une même partie, et « notify ».</summary>
    internal static List<string> TomlCommands(string toml)
    {
        var commands = new List<string>();
        string command = "", args = "";
        foreach (Match line in TomlLines().Matches(toml))
        {
            if (line.Groups["part"].Success)
            {
                Close();
                continue;
            }

            string words = string.Join(' ', TomlTexts().Matches(line.Groups["value"].Value).Select(t => Quoted(Plain(t.Value))));
            switch (line.Groups["key"].Value)
            {
                case "command":
                    command = words;
                    break;
                case "args":
                    args = " " + words;
                    break;
                default:
                    commands.Add(words);
                    break;
            }
        }

        Close();
        return commands.Where(c => c.Length > 0).Distinct(StringComparer.Ordinal).Take(200).ToList();

        void Close()
        {
            if (command.Length > 0)
            {
                commands.Add((command + args).TrimEnd());
            }

            (command, args) = ("", "");
        }

        static string Plain(string text) => text[0] == '\'' ? text[1..^1] : text[1..^1].Replace("\\\"", "\"").Replace(@"\\", @"\");
    }

    private static string Quoted(string argument) => argument.Contains(' ') && !argument.Contains('"') ? $"\"{argument}\"" : argument;

    /// <summary>Clés d'accès et mots de passe retirés avant d'afficher ou de noter une commande.</summary>
    internal static string WithoutSecrets(string command) => KnownSecrets().Replace(NamedSecrets().Replace(command, "$1…"), "…");

    [GeneratedRegex(@"((?:key|token|secret|passw(?:or)?d|bearer|auth\w*)[""']?(?:\s*[=:]\s*|\s+)[""']?(?:(?:bearer|basic)\s+)?)[^\s""']{6,}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NamedSecrets();

    [GeneratedRegex(@"^[ \t]*(?:(?<part>\[[^\r\n]+\])|(?<key>command|args|notify)[ \t]*=[ \t]*(?<value>\[(?:""(?:\\.|[^""\\])*""|'[^']*'|[^\]""'])*\]|""(?:\\.|[^""\\])*""|'[^']*'))",
        RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex TomlLines();

    [GeneratedRegex(@"""(?:\\.|[^""\\])*""|'[^']*'", RegexOptions.CultureInvariant)]
    private static partial Regex TomlTexts();

    [GeneratedRegex(@"\b(?:sk-|gh[opsu]_|github_pat_|glpat-|xox[abpr]-|AKIA)[\w-]{6,}", RegexOptions.CultureInvariant)]
    private static partial Regex KnownSecrets();
}
