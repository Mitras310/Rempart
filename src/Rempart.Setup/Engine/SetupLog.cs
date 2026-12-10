using System;
using System.Globalization;
using System.IO;
using System.Text;

namespace Rempart.Setup.Engine;

/// <summary>
/// Journal de l'installation : un fichier dans %TEMP% pendant le travail, recopié à la fin dans
/// C:\ProgramData\Rempart\Logs (là où se trouvent les autres journaux de Rempart).
/// </summary>
internal sealed class SetupLog
{
    private readonly object _lock = new();
    private readonly StringBuilder _buffer = new();

    public SetupLog(string? path = null)
    {
        Path = path ?? System.IO.Path.Combine(System.IO.Path.GetTempPath(),
            $"Rempart-Setup-{DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)}.log");
    }

    public string Path { get; }

    public string Text
    {
        get
        {
            lock (_lock)
            {
                return _buffer.ToString();
            }
        }
    }

    public void Info(string message) => Write("INFO", message);

    public void Warn(string message) => Write("WARN", message);

    public void Error(string message, Exception? ex = null) =>
        Write("ERR ", ex is null ? message : $"{message} : {ex.GetType().Name} : {ex.Message}");

    private void Write(string level, string message)
    {
        string line = $"{DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture)} [{level}] {message}";
        lock (_lock)
        {
            _buffer.AppendLine(line);
            try
            {
                File.AppendAllText(Path, line + Environment.NewLine, new UTF8Encoding(false));
            }
            catch
            {
                // Le journal ne doit jamais faire échouer l'installation.
            }
        }
    }

    /// <summary>Recopie le journal à côté de ceux de Rempart. Renvoie le chemin de la copie, ou celui du fichier temporaire.</summary>
    public string Publish()
    {
        try
        {
            string dir = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Rempart", "Logs");
            Directory.CreateDirectory(dir);
            string target = System.IO.Path.Combine(dir, "setup-" + System.IO.Path.GetFileName(Path).Replace("Rempart-Setup-", ""));
            File.Copy(Path, target, overwrite: true);
            return target;
        }
        catch
        {
            return Path;
        }
    }
}
