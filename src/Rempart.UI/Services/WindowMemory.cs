using System;
using System.Runtime;
using System.Threading.Tasks;
using System.Windows.Threading;

namespace Rempart.UI.Services;

/// <summary>
/// Rend à Windows ce que la fenêtre n'utilise plus : images de la citadelle déjà remplacées, film d'un vol terminé. Au calme, .NET ne
/// ferait ce ménage que bien plus tard, car une fenêtre immobile ne lui demande plus rien.
/// </summary>
public static class WindowMemory
{
    private static readonly TimeSpan Calm = TimeSpan.FromSeconds(3);
    private static DispatcherTimer? _timer;

    /// <summary>Temps qu'a duré l'arrêt de l'affichage au dernier ménage (outil de mesure).</summary>
    internal static TimeSpan LastPause { get; private set; }

    /// <summary>Quelque chose de gros vient d'être lâché : ménage dans trois secondes, une seule fois si plusieurs demandes se suivent.</summary>
    public static void Settle()
    {
        if (MainWindow.DisableAnimations)
        {
            return; // captures d'écran : sans intérêt
        }

        if (_timer is null)
        {
            _timer = new DispatcherTimer(DispatcherPriority.ApplicationIdle) { Interval = Calm };
            _timer.Tick += (_, _) =>
            {
                _timer.Stop();
                Task.Run(Release);
            };
        }

        _timer.Stop();
        _timer.Start();
    }

    private static void Release()
    {
        var before = GC.GetTotalPauseDuration();
        // Les images de WPF vivent hors de .NET : un premier passage les libère, un second range ce qui reste.
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: false);
        GC.WaitForFullGCComplete(2000);
        GC.WaitForPendingFinalizers();
        GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        LastPause = GC.GetTotalPauseDuration() - before;
    }
}
