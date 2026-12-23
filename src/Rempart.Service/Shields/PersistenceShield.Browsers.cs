using System.Text.Json;
using Microsoft.Win32;
using Rempart.Core.Models;
using Rempart.Core.Util;

namespace Rempart.Service.Shields;

/// <summary>
/// Extension imposée au navigateur par la règle « ExtensionSettings » (T1176) : l'autre façon d'écrire ce que surveille déjà
/// <see cref="PollForcedExtensions"/>, avec un texte JSON ou une clé par extension. Cette règle en contient souvent beaucoup d'autres,
/// voulues par l'entreprise : Rempart prévient, il ne l'efface pas.
/// </summary>
public sealed partial class PersistenceShield
{
    /// <summary>Navigateur et dossier de ses règles.</summary>
    private static readonly (string Name, string Policies)[] Browsers =
    {
        ("Chrome", @"Software\Policies\Google\Chrome"), ("Edge", @"Software\Policies\Microsoft\Edge"), ("Brave", @"Software\Policies\BraveSoftware\Brave"),
        ("Chromium", @"Software\Policies\Chromium"), ("Vivaldi", @"Software\Policies\Vivaldi"), ("Opera", @"Software\Policies\Opera Software\Opera"),
        ("Firefox", @"Software\Policies\Mozilla\Firefox")
    };

    private readonly HashSet<string> _extensions = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Ruches déjà lues : celle d'un compte n'apparaît qu'à l'ouverture de sa session, bien après le démarrage de Rempart.</summary>
    private readonly HashSet<string> _extensionHives = new(StringComparer.OrdinalIgnoreCase);

    /// <param name="Source">Adresse d'où vient l'extension (« » : non précisée, donc le magasin du navigateur).</param>
    /// <param name="Key">Clé et valeur qui l'imposent.</param>
    internal sealed record ForcedExtension(string Browser, string Id, string Source, string Key, string Value);

    private void PollExtensions()
    {
        var hives = new List<(string Root, List<ForcedExtension> Found)>();
        using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
        {
            hives.Add(("HKLM", ForcedExtensions(machine)));
        }

        using (var users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64))
        {
            foreach (string sid in users.GetSubKeyNames().Where(s => UserProfiles.IsPerson(s) && !s.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase)))
            {
                using var hive = users.OpenSubKey(sid);
                if (hive is not null)
                {
                    hives.Add(($@"HKU\{sid}", ForcedExtensions(hive)));
                }
            }
        }

        var now = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (root, found) in hives)
        {
            bool first = _extensionHives.Add(root);
            foreach (var extension in found)
            {
                string id = $"{root}|{extension.Browser}|{extension.Id}|{extension.Source}";
                now.Add(id);
                if (first || _extensions.Contains(id))
                {
                    continue; // déjà imposée avant Rempart
                }

                int pid = FindWriter(extension.Key, extension.Value);
                var writer = pid > 0 ? Engine.Processes.Get(pid) : null;
                bool known = writer is not null && Engine.Processes.IsProven(writer), store = FromStore(extension.Source);
                string who = writer is null ? "" : $" Ajoutée par {writer.Name}.";
                string title = $"Extension imposée à {extension.Browser} : {Truncate(extension.Id, 60)}";
                string detail = "Vous ne pouvez pas la retirer vous-même, et elle peut lire tout ce que le navigateur affiche, mots de passe compris." + who +
                                (store ? "" : $" Elle ne vient pas d'un magasin officiel, mais de « {Truncate(extension.Source, 100)} ».") +
                                " Un antivirus ou une entreprise le font aussi. Si cela ne vous dit rien, lancez une analyse complète.";
                CountEvent();
                Notify(title, detail, $@"{root}\{extension.Key}", writer, known && store, ExtensionThreat, store ? 70 : 85);
            }
        }

        _extensions.Clear();
        _extensions.UnionWith(now);
    }

    /// <summary>Extensions qu'une règle du registre impose dans cette ruche (machine ou compte).</summary>
    private static List<ForcedExtension> ForcedExtensions(RegistryKey hive)
    {
        var found = new List<ForcedExtension>();
        foreach (var (browser, policies) in Browsers)
        {
            using var rules = hive.OpenSubKey(policies);
            if (rules is null)
            {
                continue;
            }

            string? json = rules.GetValue("ExtensionSettings") switch { string text => text, string[] lines => string.Concat(lines), _ => null };
            found.AddRange(ForcedSettings(json).Select(e => new ForcedExtension(browser, e.Id, e.Source, policies, "ExtensionSettings")));
            using var settings = rules.OpenSubKey("ExtensionSettings");
            foreach (string id in settings?.GetSubKeyNames() ?? Array.Empty<string>())
            {
                using var one = settings!.OpenSubKey(id);
                if (Imposed(one?.GetValue("installation_mode") as string))
                {
                    found.Add(new ForcedExtension(browser, id, (one!.GetValue("update_url") ?? one.GetValue("install_url")) as string ?? "", $@"{policies}\ExtensionSettings\{id}", "installation_mode"));
                }
            }
        }

        return found;
    }

    internal static List<(string Id, string Source)> ForcedSettings(string? json)
    {
        var found = new List<(string, string)>();
        if (string.IsNullOrWhiteSpace(json))
        {
            return found;
        }

        try
        {
            using var document = JsonDocument.Parse(json, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
            if (document.RootElement.ValueKind == JsonValueKind.Object)
            {
                foreach (var extension in document.RootElement.EnumerateObject().Where(e => e.Value.ValueKind == JsonValueKind.Object && Imposed(Text(e.Value, "installation_mode"))))
                {
                    found.Add((extension.Name, Text(extension.Value, "update_url") ?? Text(extension.Value, "install_url") ?? ""));
                }
            }
        }
        catch (JsonException)
        {
            // règle abîmée : le navigateur ne la suit pas non plus
        }

        return found;

        static string? Text(JsonElement element, string name) => element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }

    private static bool Imposed(string? mode) => mode is "force_installed" or "normal_installed";

    internal static bool FromStore(string source) =>
        source.Length == 0 || OfficialStores.Any(s => source.StartsWith(s, StringComparison.OrdinalIgnoreCase));
}
