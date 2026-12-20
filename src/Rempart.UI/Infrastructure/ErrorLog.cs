using System;
using System.Collections.Generic;
using System.IO;

namespace Rempart.UI.Infrastructure;

/// <summary>
/// Journal des erreurs de la fenêtre. Une erreur de dessin peut revenir à chaque image, des milliers de fois par seconde :
/// elle est notée quelques fois puis seulement comptée, et le fichier a une taille maximale. Le disque ne peut pas se remplir.
/// </summary>
public static class ErrorLog
{
    public const string FileName = "ui-errors.log";
    public const string PreviousFileName = "ui-errors.old.log";

    private const long MaxBytes = 1024 * 1024;
    private const int FullEntries = 3;
    private const int MaxKinds = 200;

    private static readonly object Gate = new();
    private static readonly Dictionary<string, long> Seen = new(StringComparer.Ordinal);

    public static string DefaultDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Rempart");

    /// <summary>Note l'erreur. Rend vrai la première fois qu'elle survient (l'utilisateur n'est prévenu qu'une fois).</summary>
    public static bool Write(Exception error, string directory)
    {
        lock (Gate)
        {
            string kind = Kind(error);
            if (!Seen.TryGetValue(kind, out long count) && Seen.Count >= MaxKinds)
            {
                return false;
            }

            Seen[kind] = ++count;
            string? line = count <= FullEntries
                ? $"{DateTime.Now:O} {error}{Environment.NewLine}"
                : IsPowerOfTen(count) ? $"{DateTime.Now:O} Erreur déjà notée, {count} fois : {kind}{Environment.NewLine}" : null;
            if (line is not null)
            {
                Append(directory, line);
            }

            return count == 1;
        }
    }

    private static void Append(string directory, string text)
    {
        try
        {
            Directory.CreateDirectory(directory);
            string path = Path.Combine(directory, FileName);
            var file = new FileInfo(path);
            if (file.Exists && file.Length > MaxBytes)
            {
                // Un journal devenu énorme (ancienne version) ne répète qu'une même erreur : inutile de le garder.
                if (file.Length > 8 * MaxBytes)
                {
                    file.Delete();
                }
                else
                {
                    file.MoveTo(Path.Combine(directory, PreviousFileName), overwrite: true);
                }
            }

            File.AppendAllText(path, text);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // Disque plein ou dossier protégé : la fenêtre continue sans journal.
        }
    }

    private static string Kind(Exception error)
    {
        string stack = error.StackTrace ?? "";
        int end = stack.IndexOf('\n');
        string kind = $"{error.GetType().FullName}: {error.Message} {(end < 0 ? stack : stack[..end]).Trim()}".ReplaceLineEndings(" ");
        return kind.Length <= 400 ? kind : kind[..400];
    }

    private static bool IsPowerOfTen(long n)
    {
        while (n >= 10 && n % 10 == 0)
        {
            n /= 10;
        }

        return n == 1;
    }
}
