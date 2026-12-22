using System;
using System.Collections.ObjectModel;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Rempart.Core.Engine.Adapting;
using Rempart.UI.Infrastructure;
using Rempart.UI.Services;

namespace Rempart.UI.ViewModels;

/// <summary>Une couleur d'accent proposée dans « Apparence ».</summary>
public sealed class AccentOption : ObservableObject
{
    private bool _isSelected;

    public AccentOption(ThemeManager.ThemePreset preset) => Preset = preset;

    public ThemeManager.ThemePreset Preset { get; }
    public string Name => Loc.T(Preset.Name);

    /// <summary>Telle qu'elle sera affichée sur la palette en cours (plus foncée de jour).</summary>
    public Brush Preview => new SolidColorBrush(ThemeManager.AccentOf(Preset.Id, ThemeManager.IsDay));

    public bool IsSelected
    {
        get => _isSelected;
        set => Set(ref _isSelected, value);
    }

    public void Repaint() => OnPropertyChanged(nameof(Preview));
}

/// <summary>
/// Apparence : Jour, Nuit ou Automatique (selon l'heure de la journée), et couleur d'accent, proposée ou choisie librement
/// (teinte et intensité, ou code hexadécimal). Aperçu immédiat sur toute l'interface ; le choix est mémorisé pour l'utilisateur.
/// </summary>
public sealed class AppearanceViewModel : ObservableObject
{
    private const double Lightness = 0.68;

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
            Accents.Add(new AccentOption(preset) { IsSelected = preset.Id == ThemeManager.CurrentId });
        }

        var (h, s, _) = ThemeManager.ToHsl(ThemeManager.CustomColor);
        _hue = h;
        _saturation = Math.Clamp(s, 0.2, 1);
        _customHex = ThemeManager.ToHex(ThemeManager.CustomColor);
        _customSelected = ThemeManager.CurrentId == ThemeManager.CustomId;

        _saveTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(450) };
        _saveTimer.Tick += (_, _) =>
        {
            _saveTimer.Stop();
            ThemeManager.ApplyCustom(ThemeManager.CustomColor, save: true);
        };

        SelectAccentCommand = new RelayCommand(p =>
        {
            if (p is AccentOption option)
            {
                _saveTimer.Stop();
                ThemeManager.ApplyPreset(option.Preset);
                Select(option);
            }
        });
        ApplyCustomCommand = new RelayCommand(() => ApplyCustom(saveNow: true, ThemeManager.CustomColor));
        ApplyHexCommand = new RelayCommand(() =>
        {
            if (ThemeManager.TryParse(CustomHex, out var c))
            {
                var (hh, ss, _) = ThemeManager.ToHsl(c);
                _syncing = true;
                Hue = hh;
                Saturation = Math.Clamp(ss, 0.2, 1);
                _syncing = false;
                ApplyCustom(saveNow: true, c);
                CustomHex = ThemeManager.ToHex(c);
            }
        });
        ThemeManager.ThemeChanged += Repaint;
        CitadelQuality.Changed += () =>
        {
            OnPropertyChanged(nameof(Quality));
            OnPropertyChanged(nameof(QualityText));
            OnPropertyChanged(nameof(MotionText));
        };
    }

    // ------------------------------------------------------------------ Jour, nuit ou automatique

    public ThemeMode Mode
    {
        get => ThemeManager.Mode;
        set
        {
            if (value != ThemeManager.Mode)
            {
                ThemeManager.SetMode(value);
                OnPropertyChanged();
                OnPropertyChanged(nameof(ModeText));
            }
        }
    }

    /// <summary>Finesse de la citadelle : choisie par Rempart selon le PC, ou par l'utilisateur.</summary>
    public CitadelQualityMode Quality
    {
        get => CitadelQuality.Mode;
        set => CitadelQuality.Mode = value;
    }

    public string QualityText => Quality switch
    {
        CitadelQualityMode.High => Loc.T("Les images les plus fines, le vol de la caméra et toute la garnison."),
        CitadelQualityMode.Balanced => Loc.T("Des images un peu plus légères, un vol et une garnison plus économes."),
        CitadelQualityMode.Light => Loc.T("La citadelle reste immobile et un fondu remplace le vol. Pour les PC modestes."),
        _ => Loc.F("Choix de Rempart pour ce PC : {0}. {1}",
            Loc.T(CitadelQuality.Choice.Level switch { DisplayLevel.High => "haute", DisplayLevel.Balanced => "équilibrée", _ => "légère" }),
            Loc.T(CitadelQuality.Choice switch
            {
                (_, DisplayReason.Lag) => "Le vol de la caméra saccadait : la qualité a baissé d'un cran.",
                (_, DisplayReason.NoGraphics) => "Windows n'y utilise pas de carte graphique : la citadelle reste immobile.",
                (_, DisplayReason.RemoteDesktop) => "À distance, la citadelle reste immobile pour ne pas ralentir l'écran.",
                (DisplayLevel.High, _) => "Il est assez puissant pour tous les détails.",
                (DisplayLevel.Balanced, _) => "Les images et les mouvements sont un peu plus légers.",
                _ => "La citadelle reste immobile, pour laisser la place à vos programmes."
            }))
    };

    /// <summary>Animations de la citadelle : toujours, jamais, ou comme dans le reste de Windows.</summary>
    public CitadelMotionMode Motion
    {
        get => CitadelMotion.Mode;
        set
        {
            CitadelMotion.Mode = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(MotionText));
        }
    }

    public string MotionText => Loc.T(Motion switch
    {
        CitadelMotionMode.Still => "La citadelle ne bouge pas. Un clic sur un bastion change de vue d'un coup.",
        CitadelMotionMode.Windows when System.Windows.SystemParameters.ClientAreaAnimation => "Comme dans Windows : les animations y sont activées.",
        CitadelMotionMode.Windows => "Comme dans Windows : les animations y sont coupées, la citadelle ne bouge donc pas.",
        _ when CitadelQuality.Level == DisplayLevel.Light => "En qualité légère, la garnison reste à son poste et un fondu remplace le vol de la caméra.",
        _ => "La caméra vole jusqu'aux bastions et la garnison fait sa ronde. Tout s'arrête quand la fenêtre n'est pas au premier plan."
    });

    public string ModeText
    {
        get
        {
            var (sunrise, sunset) = Daylight.HoursOf(DateTime.Now, TimeZoneInfo.Local);
            return Mode switch
            {
                ThemeMode.Day => Loc.T("Toujours la citadelle de jour."),
                ThemeMode.Night => Loc.T("Toujours la citadelle de nuit, lumières allumées."),
                _ => Loc.F("Suit la journée : clair de {0} à {1} aujourd'hui, sombre ensuite. Les heures changent avec les saisons.", Clock(sunrise), Clock(sunset))
            };
        }
    }

    private static string Clock(TimeSpan time) => DateTime.Today.Add(time).ToString(Loc.IsEnglish ? "h:mm tt" : "H 'h' mm", Loc.Culture);

    // ------------------------------------------------------------------ Couleur d'accent

    public ObservableCollection<AccentOption> Accents { get; } = new();
    public ICommand SelectAccentCommand { get; }
    public ICommand ApplyCustomCommand { get; }
    public ICommand ApplyHexCommand { get; }

    /// <summary>Nom de la couleur choisie, à côté des pastilles.</summary>
    public string AccentName
    {
        get
        {
            foreach (var a in Accents)
            {
                if (a.IsSelected)
                {
                    return a.Name;
                }
            }

            return Loc.T("Ma couleur");
        }
    }

    public double Hue
    {
        get => _hue;
        set
        {
            if (Set(ref _hue, Math.Clamp(value, 0, 359.9)))
            {
                OnSlider();
            }
        }
    }

    public double Saturation
    {
        get => _saturation;
        set
        {
            if (Set(ref _saturation, Math.Clamp(value, 0.2, 1)))
            {
                OnSlider();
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

    public Brush CustomPreview => new SolidColorBrush(ThemeManager.AccentOf(ThemeManager.CustomId, ThemeManager.IsDay));

    /// <summary>Piste du curseur d'intensité : du gris à la teinte choisie.</summary>
    public Brush SaturationTrack
    {
        get
        {
            var brush = new LinearGradientBrush(ThemeManager.FromHsl(Hue, 0.2, Lightness), ThemeManager.FromHsl(Hue, 1, Lightness), 0);
            brush.Freeze();
            return brush;
        }
    }

    private void OnSlider()
    {
        OnPropertyChanged(nameof(SaturationTrack));
        if (_syncing)
        {
            return;
        }

        var color = ThemeManager.FromHsl(Hue, Saturation, Lightness);
        CustomHex = ThemeManager.ToHex(color);
        ApplyCustom(saveNow: false, color);
    }

    private void ApplyCustom(bool saveNow, Color color)
    {
        ThemeManager.ApplyCustom(color, save: saveNow);
        Select(null);
        _saveTimer.Stop();
        if (!saveNow)
        {
            _saveTimer.Start();
        }
    }

    private void Select(AccentOption? option)
    {
        foreach (var a in Accents)
        {
            a.IsSelected = ReferenceEquals(a, option);
        }

        CustomSelected = option is null;
        OnPropertyChanged(nameof(AccentName));
    }

    private void Repaint()
    {
        foreach (var a in Accents)
        {
            a.Repaint();
        }

        OnPropertyChanged(nameof(CustomPreview));
        OnPropertyChanged(nameof(ModeText));
    }
}
