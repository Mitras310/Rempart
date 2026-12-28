using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using Rempart.UI.Infrastructure;

namespace Rempart.UI.Services;

/// <summary>
/// La fenêtre de Rempart a besoin du moteur (Rempart.Core.dll), comme le service. Le 27/12/2026, Microsoft Defender l'a retiré par
/// erreur : au démarrage suivant, le service ne partait plus ET la fenêtre s'arrêtait sans un mot. Ce message n'a besoin que de
/// Windows. Aucun type de Rempart.Core ici, même en paramètre : le simple fait de le nommer arrêterait le programme.
/// </summary>
internal static class BrokenInstall
{
    private const string Engine = "Rempart.Core.dll";
    private const string MutexName = @"Local\Rempart.UI.Broken";

    /// <summary>Le moteur manque à côté de ce programme : le dire, puis s'arrêter. Sinon, ne fait rien.</summary>
    public static void StopIfEngineMissing()
    {
        if (File.Exists(Path.Combine(AppContext.BaseDirectory, Engine)))
        {
            return;
        }

        // Fenêtres ouvertes par l'installateur ou par une autre fenêtre de Rempart (« --maintenance », « --approve ») et captures :
        // elles attendent un code, pas un message.
        string[] args = Environment.GetCommandLineArgs().Skip(1).ToArray();
        if (args.All(a => a.Equals("--tray", StringComparison.OrdinalIgnoreCase)))
        {
            Tell();
        }

        Environment.Exit(4);
    }

    private static void Tell()
    {
        using var single = new Mutex(true, MutexName, out bool first);
        if (!first)
        {
            return; // déjà à l'écran
        }

        Loc.Initialize();
        string text = string.Join("\n\n",
            Loc.T("Rempart ne protège plus ce PC"),
            Loc.F("Un de ses fichiers a disparu : {0}.", Engine) + " " + Loc.T("Un autre antivirus a pu le prendre pour un virus. Vos réglages et la quarantaine sont gardés."),
            Loc.T("Redémarrez le PC, puis relancez l'installateur de Rempart et choisissez Réparer."),
            Loc.T("Ouvrir la page de téléchargement ?"));

        // Oui / Non, triangle d'avertissement, au premier plan ; « Non » par défaut : une touche tapée ailleurs n'ouvre rien.
        if (MessageBoxW(IntPtr.Zero, text, "Rempart", 0x4 | 0x30 | 0x100 | 0x10000 | 0x40000) == 6)
        {
            try
            {
                Process.Start(new ProcessStartInfo(ServiceHealth.DownloadPage) { UseShellExecute = true });
            }
            catch
            {
                // aucun navigateur : le message a déjà dit quoi faire
            }
        }
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(IntPtr owner, string text, string caption, uint type);
}
