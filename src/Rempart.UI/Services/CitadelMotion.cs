using System;
using System.Windows;

namespace Rempart.UI.Services;

/// <summary>Les animations de la citadelle : toujours, jamais, ou selon le réglage « Effets d'animation » de Windows.</summary>
public enum CitadelMotionMode
{
    Animated,
    Still,
    Windows
}

/// <summary>
/// Réglage propre à la citadelle (Paramètres > Apparence). Beaucoup de PC ont les effets de Windows coupés pour aller plus vite :
/// la citadelle bouge quand même, sauf choix contraire. Sans mouvement, un clic sur un bastion change de vue d'un coup.
/// </summary>
public static class CitadelMotion
{
    private const string Key = "CitadelMotion";
    private static CitadelMotionMode? _mode;

    public static event Action? Changed;

    public static CitadelMotionMode Mode
    {
        get => _mode ??= Enum.TryParse(InterfacePrefs.Get(Key), out CitadelMotionMode saved) && Enum.IsDefined(saved) ? saved : CitadelMotionMode.Animated;
        set
        {
            if (value == Mode)
            {
                return;
            }

            _mode = value;
            InterfacePrefs.Set(Key, value.ToString());
            Changed?.Invoke();
        }
    }

    private static bool _paused;

    /// <summary>Pour l'outil de mesure : tout figer un moment, sans toucher au réglage.</summary>
    internal static void Pause(bool paused)
    {
        _paused = paused;
        Changed?.Invoke();
    }

    /// <summary>Faut-il animer, là, maintenant ? Jamais dans une capture d'écran.</summary>
    public static bool Enabled => !MainWindow.DisableAnimations && !_paused && Mode switch
    {
        CitadelMotionMode.Still => false,
        CitadelMotionMode.Windows => SystemParameters.ClientAreaAnimation,
        _ => true
    };
}
