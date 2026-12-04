using System.Windows;
using System.Windows.Controls;
using Rempart.UI.ViewModels;

namespace Rempart.UI.Views;

public partial class CleanerView : UserControl
{
    public CleanerView()
    {
        InitializeComponent();
    }

    private void OnDragOver(object sender, DragEventArgs e)
    {
        e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Link : DragDropEffects.None;
        e.Handled = true;
    }

    /// <summary>Un fichier ou dossier déposé n'importe où sur la page est examiné (onglet « Fichiers bloqués »).</summary>
    private async void OnDrop(object sender, DragEventArgs e)
    {
        if (DataContext is not CleanerViewModel vm || e.Data.GetData(DataFormats.FileDrop) is not string[] paths || paths.Length == 0)
        {
            return;
        }

        try
        {
            await vm.InspectAsync(paths[0]);
        }
        catch (System.Exception ex)
        {
            (Application.Current.MainWindow?.DataContext as MainViewModel)?.ShowToast("Examen impossible", ex.Message, Rempart.Core.Models.Severity.High);
        }
    }
}
