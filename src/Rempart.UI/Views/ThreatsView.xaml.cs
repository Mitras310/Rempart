using System;
using System.ComponentModel;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Rempart.UI.Services;
using Rempart.UI.ViewModels;

namespace Rempart.UI.Views;

/// <summary>
/// « Menaces bloquées » : la liste à gauche (les décisions en attente défilent avec elle, elles ne prennent donc jamais la place
/// du journal), le dossier de la ligne choisie à droite, sous la citadelle et le chemin de la menace.
/// </summary>
public partial class ThreatsView : UserControl
{
    private const double PictureWidth = 1400, DossierTop = 392, ComfortableHeight = 880, MaxLift = 130;
    private ThreatsViewModel? _model;
    private string _shown = "";

    public ThreatsView()
    {
        InitializeComponent();
        DataContextChanged += (_, _) => Attach();
        Loaded += (_, _) =>
        {
            Attach();
            ShowPicture();
        };
        Unloaded += (_, _) => Detach();
        SizeChanged += (_, _) => Place();
    }

    private void Attach()
    {
        Detach();
        _model = DataContext as ThreatsViewModel;
        if (_model is not null)
        {
            _model.PropertyChanged += OnModelChanged;
        }
    }

    private void Detach()
    {
        if (_model is not null)
        {
            _model.PropertyChanged -= OnModelChanged;
            _model = null;
        }
    }

    private void OnModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(ThreatsViewModel.Selected) or nameof(ThreatsViewModel.Tab))
        {
            Reader.ScrollToTop(); // un nouveau dossier se lit depuis son titre
        }
    }

    /// <summary>Pendant l'explication, un clic sur la ligne déjà choisie y ramène aussi.</summary>
    private void OnListClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (_model is { Tab: "guide", Selected: not null } && e.OriginalSource is Visual hit && ItemsControl.ContainerFromElement(JournalList, hit) is ListBoxItem)
        {
            _model.Tab = "journal";
        }
    }

    /// <summary>Fenêtre basse : la citadelle remonte un peu, pour laisser sa place au dossier.</summary>
    private void Place()
    {
        double lift = Math.Round(Math.Clamp(ComfortableHeight - ActualHeight, 0, MaxLift));
        Wall.Margin = new Thickness(0, -lift, 0, 0);
        Page.Margin = new Thickness(Page.Margin.Left, DossierTop - lift, Page.Margin.Right, Page.Margin.Bottom);
    }

    /// <summary>La vue de la citadelle, de jour ou de nuit, à la définition de l'écran.</summary>
    private async void ShowPicture()
    {
        int width = Math.Min((int)PictureWidth * 2, CitadelQuality.HomeWidth((int)(PictureWidth * VisualTreeHelper.GetDpi(this).DpiScaleX)));
        string name = ThemeManager.IsDay ? "jour" : "nuit", key = $"{name} {width}";
        if (key == _shown)
        {
            return;
        }

        _shown = key;
        try
        {
            var stream = Application.GetResourceStream(new Uri($"/Rempart;component/Assets/Citadelle/{name}-mur.jpg", UriKind.Relative)).Stream;
            BitmapImage Decode()
            {
                using (stream)
                {
                    var image = new BitmapImage();
                    image.BeginInit();
                    image.CacheOption = BitmapCacheOption.OnLoad;
                    image.DecodePixelWidth = width;
                    image.StreamSource = stream;
                    image.EndInit();
                    image.Freeze();
                    return image;
                }
            }

            WallPicture.Source = MainWindow.DisableAnimations ? Decode() : await Task.Run(Decode);
        }
        catch (Exception)
        {
            _shown = ""; // image illisible : la page reste utilisable, sans la citadelle
        }
    }

    private void OnGuide(object sender, RoutedEventArgs e)
    {
        if (_model is not null && sender is ToggleButton button)
        {
            _model.Tab = _model.Tab == "guide" ? "journal" : "guide";
            button.SetCurrentValue(ToggleButton.IsCheckedProperty, _model.Tab == "guide");
        }
    }

    private void OnSelectMode(object sender, RoutedEventArgs e)
    {
        FilterButton.IsChecked = false;
        if (_model is not null)
        {
            _model.SelectMode = true;
        }
    }
}
