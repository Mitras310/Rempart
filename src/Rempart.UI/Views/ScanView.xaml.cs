using System.Linq;
using System.Windows;
using System.Windows.Controls;
using Rempart.UI.ViewModels;

namespace Rempart.UI.Views;

public partial class ScanView : UserControl
{
    public ScanView()
    {
        InitializeComponent();
    }

    private void OnDragOver(object sender, DragEventArgs e)
    {
        e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private async void OnDrop(object sender, DragEventArgs e)
    {
        if (DataContext is not ScanViewModel vm || e.Data.GetData(DataFormats.FileDrop) is not string[] paths || paths.Length == 0)
        {
            return;
        }

        try
        {
            await vm.ScanPathsAsync(paths.ToList());
        }
        catch (System.Exception ex)
        {
            (Application.Current.MainWindow?.DataContext as MainViewModel)?.ShowToast("Analyse impossible", ex.Message, Rempart.Core.Models.Severity.High);
        }
    }
}
