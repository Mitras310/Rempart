using System.Windows;
using System.Windows.Controls;

namespace Rempart.UI.Views;

/// <summary>
/// « Menaces bloquées » : dès que l'on parcourt le journal, les décisions en attente se replient sur une ligne
/// (« En attente de votre décision · N », bouton « Afficher ») et le bilan chiffré s'efface, pour laisser la place au
/// journal. Revenir tout en haut du journal, ou « Afficher », les rouvre.
/// </summary>
public partial class ThreatsView : UserControl
{
    private bool _folded;
    private ScrollViewer? _journalScroller;

    public ThreatsView()
    {
        InitializeComponent();

        // Plus aucune décision en attente : plus de ligne repliée, le bilan revient.
        PendingCard.IsVisibleChanged += (_, e) =>
        {
            if (e.NewValue is false && _folded)
            {
                Fold(false);
            }
        };
    }

    /// <summary>Le journal est replié (lecture du journal en cours).</summary>
    internal bool IsFolded => _folded;

    private void OnJournalScroll(object sender, ScrollChangedEventArgs e)
    {
        // Seul le défilement du journal lui-même compte (pas celui d'un détail déplié dans une ligne).
        if (e.OriginalSource is not ScrollViewer scroller || !ReferenceEquals(scroller.TemplatedParent, JournalList))
        {
            return;
        }

        _journalScroller = scroller;

        // Changement de taille (repli, nouvelle ligne) : pas un geste de l'utilisateur, sinon la page clignoterait.
        if (e.ViewportHeightChange != 0 || e.ExtentHeightChange != 0)
        {
            return;
        }

        if (!_folded && e.VerticalChange > 0 && e.VerticalOffset > 0 && PendingCard.IsVisible)
        {
            Fold(true);
        }
        else if (_folded && e.VerticalChange < 0 && e.VerticalOffset <= 0)
        {
            Fold(false);
        }
    }

    private void OnShowTop(object sender, RoutedEventArgs e)
    {
        Fold(false);
        _journalScroller?.ScrollToVerticalOffset(0);
    }

    private void Fold(bool fold)
    {
        _folded = fold;
        var shown = fold ? Visibility.Collapsed : Visibility.Visible;
        PendingIntro.Visibility = shown;
        PendingItems.Visibility = shown;
        StatsCard.Visibility = shown;
        PendingShow.Visibility = fold ? Visibility.Visible : Visibility.Collapsed;
    }
}
