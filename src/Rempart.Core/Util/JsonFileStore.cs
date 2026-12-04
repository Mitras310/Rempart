using System.Text.Json;
using Rempart.Core.Ipc;

namespace Rempart.Core.Util;

/// <summary>Lecture / écriture atomique de fichiers JSON (écriture dans un temporaire puis remplacement).</summary>
public static class JsonFileStore
{
    public static T Load<T>(string path) where T : new()
    {
        try
        {
            if (File.Exists(path))
            {
                var value = JsonSerializer.Deserialize<T>(File.ReadAllText(path), IpcProtocol.Json);
                if (value is not null)
                {
                    return value;
                }
            }
        }
        catch
        {
            // Fichier corrompu : on repart des valeurs par défaut (une copie est conservée).
            try
            {
                File.Copy(path, path + ".corrupt", overwrite: true);
            }
            catch
            {
                // ignoré
            }
        }

        return new T();
    }

    public static void Save<T>(string path, T value)
    {
        string? dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string temp = path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(value, IpcProtocol.JsonIndented));
        File.Move(temp, path, overwrite: true);
    }
}
