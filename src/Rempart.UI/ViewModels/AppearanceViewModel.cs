using System;
using System.Collections.ObjectModel;
using System.Linq;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Rempart.UI.Infrastructure;
using Rempart.UI.Services;

namespace Rempart.UI.ViewModels;

/// <summary>Un thème prédéfini proposé dans « Apparence ».</summary>
public sealed class ThemeOption : ObservableObject
{
    private bool _isSelected;

    public ThemeOption(ThemeManager.ThemePreset preset)
    {
        Preset = preset;
        Preview = ThemeManager.PreviewOf(preset);
    }

    public ThemeManager.ThemePreset Preset { get; }
    public string Name => Preset.Name;
    public string Tagline => Preset.Tagline;
    public Brush Preview { get; }

    public bool IsSelected
    {
        get => _isSelected;
        set => Set(ref _isSelected, value);
    }
}

/// <summary>
/// Apparence : thèmes prédéfinis et couleur libre (teinte + intensité, ou code hexadécimal). Aperçu instantané sur toute
/// l'interface ; le choix est mémorisé pour l'utilisateur.
/// </summary>
public sealed class AppearanceViewModel : ObservableObject
{
    private const double Lightness = 0.62; // couleurs toujours lumineuses : le texte sombre posé dessus reste lisible

    private readonly DispatcherTimer _saveTimer;
    private double _hue;
    private double _saturation;
    private string _customHex = "";
    private bool _customSelected;
    private bool _syncing;

    public AppearanceViewModel()
    {
        foreach (var preset in ThemeManager.Presets)
        {
            Themes.Add(new ThemeOption(preset));
        }

        var (h, s, _) = ThemeManager.ToHsl(ThemeManager.CustomColor);
        _hue = h;
        _saturation = Math.Clamp(s, 0.35, 1);
        _customHex = ThemeManager.ToHex(ThemeManager.CustomColor);
        _customSelected = ThemeManager.CurrentId == ThemeManager.CustomId;
        foreach (var t in Themes)
        {
            t.IsSelected = t.Preset.Id == ThemeManager.CurrentId;
        }

        _saveTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(450) };
        _saveTimer.Tick += (_, _) =>
        {
            _saveTimer.Stop();
            ThemeManager.ApplyCustom(CurrentCustomColor, save: true);
        };

        SelectThemeCommand = new RelayCommand(p =>
        {
            if (p is ThemeOption option)
            {
                ThemeManager.ApplyPreset(option.Preset);
                foreach (var t in Themes)
                {
                    t.IsSelected = ReferenceEquals(t, option);
                }

                CustomSelected = false;
            }
        });
        ApplyCustomCommand = new RelayCommand(() => ApplyCustom(saveNow: true));
        ApplyHexCommand = new RelayCommand(() =>
        {
            if (ThemeManager.TryParse(CustomHex, out var c))
            {
                var (hh, ss, _) = ThemeManager.ToHsl(c);
                _syncing = true;
                Hue = hh;
                Saturation = Math.Clamp(ss, 0.35, 1);
                _syncing = false;
                ApplyCustom(saveNow: true, exact: c);
            }
        });
    }

    public ObservableCollection<ThemeOption> Themes { get; } = new();
    public ICommand SelectThemeCommand { get; }
    public ICommand ApplyCustomCommand { get; }
    public ICommand ApplyHexCommand { get; }

    public double Hue
    {
        get => _hue;
        set
        {
            if (Set(ref _hue, Math.Clamp(value, 0, 359.9)))
            {
                RaiseCustom();
                if (!_syncing)
                {
                    ApplyCustom(saveNow: false);
                }
            }
        }
    }

    public double Saturation
    {
        get => _saturation;
        set
        {
            if (Set(ref _saturation, Math.Clamp(value, 0.35, 1)))
            {
                RaiseCustom();
                if (!_syncing)
                {
                    ApplyCustom(saveNow: false);
                }
            }
        }
    }

    public string CustomHex
    {
        get => _customHex;
        set => Set(ref _customHex, value);
    }

    public bool CustomSelected
    {
        get => _customSelected;
        private set => Set(ref _customSelected, value);
    }

    private Color CurrentCustomColor => ThemeManager.FromHsl(Hue, Saturation, Lightness);

    public Brush CustomPreview
    {
        get
        {
            var c = CurrentCustomColor;
            var (h, s, l) = ThemeManager.ToHsl(c);
            var brush = ThemeManager.Gradient(c, ThemeManager.FromHsl((h + 38) % 360, s, Math.Min(1, l + 0.02)));
            brush.Freeze();
            return brush;
        }
    }

    /// <summary>Piste du curseur d'intensité : du gris à la teinte choisie.</summary>
    public Brush SaturationTrack
    {
        get
        {
            var brush = ThemeManager.Gradient(ThemeManager.FromHsl(Hue, 0.35, Lightness), ThemeManager.FromHsl(Hue, 1, Lightness));
            brush.StartPoint = new System.Windows.Point(0, 0.5);
            brush.EndPoint = new System.Windows.Point(1, 0.5);
            brush.Freeze();
            return brush;
        }
    }

    private void RaiseCustom()
    {
        OnPropertyChanged(nameof(CustomPreview));
        OnPropertyChanged(nameof(SaturationTrack));
        CustomHex = ThemeManager.ToHex(CurrentCustomColor);
    }

    private void ApplyCustom(bool saveNow, Color? exact = null)
    {
        var color = exact ?? CurrentCustomColor;
        ThemeManager.ApplyCustom(color, save: saveNow);
        foreach (var t in Themes)
        {
            t.IsSelected = false;
        }

        CustomSelected = true;
        if (!saveNow)
        {
            _saveTimer.Stop();
            _saveTimer.Start();
        }
    }
}
