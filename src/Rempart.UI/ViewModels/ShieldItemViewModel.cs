using Rempart.Core.Models;
using Rempart.UI.Infrastructure;

namespace Rempart.UI.ViewModels;

/// <summary>Bouclier affiché dans l'interface : l'interrupteur envoie immédiatement la commande au service.</summary>
public sealed class ShieldItemViewModel : ObservableObject
{
    private readonly MainViewModel _shell;
    private bool _updating;
    private bool _enabled;
    private ShieldStatus _status;
    private string _statusText = "";
    private long _events;
    private long _threats;

    public ShieldItemViewModel(MainViewModel shell, ShieldInfo info)
    {
        _shell = shell;
        Id = info.Id;
        _name = info.Name;
        _description = info.Description;
        Update(info);
    }

    public string Id { get; }
    private readonly string _name;
    private readonly string _description;

    // Noms et descriptions envoyés par le service (en français) : traduits à l'affichage.
    public string Name => Loc.T(_name);
    public string Description => Loc.T(_description);

    public string Glyph => Id switch
    {
        ShieldIds.Persistence => "", // bouton d'alimentation : « au démarrage »
        ShieldIds.FileSystem => "",
        ShieldIds.Process => "",
        ShieldIds.Ransomware => "",
        ShieldIds.Spyware => "",
        ShieldIds.Script => "",
        ShieldIds.Network => "",
        _ => ""
    };

    public bool Enabled
    {
        get => _enabled;
        set
        {
            if (Set(ref _enabled, value) && !_updating)
            {
                _ = _shell.SetShieldAsync(Id, value);
            }
        }
    }

    public ShieldStatus Status
    {
        get => _status;
        private set => Set(ref _status, value);
    }

    public string StatusText
    {
        get => _statusText;
        private set => Set(ref _statusText, value);
    }

    public long EventsProcessed
    {
        get => _events;
        private set => Set(ref _events, value);
    }

    public long ThreatsBlocked
    {
        get => _threats;
        private set => Set(ref _threats, value);
    }

    /// <summary>Chiffres propres au bouclier (voir <see cref="ShieldFacts"/>) ; vide si le service n'en donne pas.</summary>
    public System.Collections.Generic.IReadOnlyDictionary<string, long> Facts { get; private set; } = new System.Collections.Generic.Dictionary<string, long>();

    public void Update(ShieldInfo info)
    {
        _updating = true;
        try
        {
            Facts = info.Facts ?? Facts;
            Enabled = info.Enabled;
            Status = info.Status;
            StatusText = info.StatusText;
            EventsProcessed = info.EventsProcessed;
            ThreatsBlocked = info.ThreatsBlocked;
        }
        finally
        {
            _updating = false;
        }
    }
}
