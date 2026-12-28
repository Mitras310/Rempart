using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.Win32;
using Rempart.UI.Infrastructure;

namespace Rempart.UI.Services;

/// <summary>
/// Pourquoi le service ne répond plus. Le 24/12/2026, un autre antivirus a retiré Rempart.Service.dll : le service a tenu jusqu'à
/// l'extinction du PC, puis n'a plus démarré, sans que rien ne le dise. Une protection absente doit se voir.
/// </summary>
internal static class ServiceHealth
{
    public const string DownloadPage = "https://github.com/Mitras310/Rempart/releases";

    /// <summary>Temps laissé au service pour répondre : Windows lui accorde déjà deux minutes au démarrage du PC.</summary>
    public static readonly TimeSpan Patience = TimeSpan.FromMinutes(3);

    private static readonly string[] Essential = { "Rempart.Service.exe", "Rempart.Service.dll", "Rempart.Core.dll" };

    /// <summary>Un fichier indispensable manque dans le dossier du service installé (faux aussi quand on ne peut pas le savoir).</summary>
    public static bool FilesRemoved() => InstalledFolder() is { } folder && MissingFrom(folder);

    internal static bool MissingFrom(string folder) => Directory.Exists(folder) && Essential.Any(f => !File.Exists(Path.Combine(folder, f)));

    /// <summary>
    /// Redémarrer d'abord : un antivirus termine souvent sa suppression au démarrage suivant, et efface alors le fichier tout juste
    /// réparé (27/12/2026).
    /// </summary>
    public static DesktopNotice Notice(bool filesRemoved) => filesRemoved
        ? new DesktopNotice(NoticeKind.Suspect, "Rempart ne protège plus ce PC", "Un de ses fichiers a disparu", null,
            "Redémarrez le PC, puis relancez l'installateur de Rempart et choisissez Réparer.",
            "Un autre antivirus a pu le prendre pour un virus. Vos réglages et la quarantaine sont gardés.") { Choices = Repair() }
        : new DesktopNotice(NoticeKind.Suspect, "Rempart ne protège plus ce PC", "Son service est arrêté", null,
            "Ouvrez Rempart, puis cliquez sur « Démarrer le service ».");

    /// <summary>
    /// Le fichier vient de disparaître, mais le service, déjà en mémoire, protège encore : c'est le moment de le dire. Le 27/12/2026,
    /// il a tenu vingt minutes ainsi, jusqu'à l'extinction du PC, sans que l'utilisateur le sache.
    /// </summary>
    public static DesktopNotice StillRunningNotice() => new(NoticeKind.Suspect, "Un fichier de Rempart a disparu", "La protection s'arrêtera à l'extinction du PC", null,
        "Redémarrez le PC, puis relancez l'installateur de Rempart et choisissez Réparer.",
        "Un autre antivirus a pu le prendre pour un virus. Vos réglages et la quarantaine sont gardés.") { Choices = Repair() };

    private static NoticeChoice[] Repair() => new[]
    {
        new NoticeChoice(Loc.T("Télécharger"), () =>
        {
            Process.Start(new ProcessStartInfo(DownloadPage) { UseShellExecute = true });
            return Task.CompletedTask;
        }),
        new NoticeChoice(Loc.T("Fermer"), () => Task.CompletedTask)
    };

    private static string? InstalledFolder()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Rempart");
            string? image = key?.GetValue("ImagePath") as string;
            if (string.IsNullOrWhiteSpace(image))
            {
                return null;
            }

            image = image.Trim();
            string exe = image[0] == '"' ? image[1..].Split('"')[0] : image;
            return Path.GetDirectoryName(Environment.ExpandEnvironmentVariables(exe));
        }
        catch
        {
            return null;
        }
    }
}
