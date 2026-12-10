using System;
using System.IO;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Rempart.UI.Services;

/// <summary>
/// Préférences de l'interface propres à l'utilisateur (%LOCALAPPDATA%\Rempart\interface.json) : thème, langue,
/// dernière visite des pages « Menaces bloquées » et « Quarantaine ». Chaque écriture fusionne avec le fichier
/// existant, pour qu'un réglage n'efface jamais les autres.
/// </summary>
public static class InterfacePrefs
{
    private static readonly object Gate = new();

    /// <summary>Captures d'écran (--snapshot) : lecture seule, les préférences de l'utilisateur restent intactes.</summary>
    public static bool ReadOnly { get; set; }

    private static string FilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Rempart", "interface.json");

    public static string? Get(string key)
    {
        lock (Gate)
        {
            try
            {
                return Load()[key] is JsonValue v && v.TryGetValue(out string? s) ? s : null;
            }
            catch
            {
                return null;
            }
        }
    }

    public static DateTime? GetUtc(string key) =>
        DateTime.TryParse(Get(key), null, System.Globalization.DateTimeStyles.RoundtripKind, out var d) ? d.ToUniversalTime() : null;

    public static void Set(string key, string? value) => Update(o => o[key] = value);

    public static void SetUtc(string key, DateTime utc) => Set(key, utc.ToUniversalTime().ToString("O"));

    public static void Update(Action<JsonObject> change)
    {
        if (ReadOnly)
        {
            return;
        }

        lock (Gate)
        {
            try
            {
                var obj = Load();
                change(obj);
                Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
                File.WriteAllText(FilePath, obj.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
            }
            catch
            {
                // préférence non mémorisée : sans gravité
            }
        }
    }

    private static JsonObject Load()
    {
        try
        {
            if (File.Exists(FilePath) && JsonNode.Parse(File.ReadAllText(FilePath)) is JsonObject o)
            {
                return o;
            }
        }
        catch
        {
            // fichier illisible : repart de zéro
        }

        return new JsonObject();
    }
}
