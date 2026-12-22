using Microsoft.Extensions.Logging;
using Rempart.Core.Models;

namespace Rempart.Service.Shields;

/// <summary>Bouclier de protection activable en un clic, avec état, compteurs et démarrage/arrêt à chaud.</summary>
public abstract class ShieldBase : IDisposable
{
    private readonly object _stateLock = new();
    private bool _running;
    private long _events;
    private long _threats;

    protected ShieldBase(ProtectionEngine engine)
    {
        Engine = engine;
        Log = engine.LoggerFactory.CreateLogger(GetType().Name);
    }

    protected ProtectionEngine Engine { get; }
    protected ILogger Log { get; }

    public abstract string Id { get; }
    public abstract string Name { get; }
    public abstract string Description { get; }

    public ShieldStatus Status { get; private set; } = ShieldStatus.Disabled;
    public string StatusText { get; private set; } = "Désactivé";
    public bool IsRunning => _running;

    public long EventsProcessed => Interlocked.Read(ref _events);
    public long ThreatsBlocked => Interlocked.Read(ref _threats);

    protected void CountEvent() => Interlocked.Increment(ref _events);

    public void CountThreat() => Interlocked.Increment(ref _threats);

    /// <summary>Démarre ou arrête le bouclier selon la configuration.</summary>
    public void Apply()
    {
        lock (_stateLock)
        {
            bool enabled = Engine.Settings.IsShieldEnabled(Id);
            if (enabled && !_running)
            {
                try
                {
                    SetStatus(ShieldStatus.Starting, "Démarrage…");
                    OnStart();
                    _running = true;
                    if (Status == ShieldStatus.Starting)
                    {
                        SetStatus(ShieldStatus.Active, "Actif");
                    }
                }
                catch (Exception ex)
                {
                    Log.LogError(ex, "Échec du démarrage du bouclier {Shield}", Id);
                    SetStatus(ShieldStatus.Error, "Erreur : " + ex.Message);
                    SafeStop();
                }
            }
            else if (!enabled && _running)
            {
                SafeStop();
                _running = false;
                SetStatus(ShieldStatus.Disabled, "Désactivé");
            }
            else if (!enabled)
            {
                SetStatus(ShieldStatus.Disabled, "Désactivé");
            }
            else
            {
                OnSettingsChanged();
            }
        }
    }

    public void Shutdown()
    {
        lock (_stateLock)
        {
            if (_running)
            {
                SafeStop();
                _running = false;
            }
        }
    }

    private void SafeStop()
    {
        try
        {
            OnStop();
        }
        catch (Exception ex)
        {
            Log.LogWarning(ex, "Erreur à l'arrêt du bouclier {Shield}", Id);
        }
    }

    protected abstract void OnStart();

    protected abstract void OnStop();

    protected virtual void OnSettingsChanged()
    {
    }

    protected void SetStatus(ShieldStatus status, string text)
    {
        Status = status;
        StatusText = text;
        Engine.NotifyStatusChanged();
    }

    public ShieldInfo GetInfo()
    {
        var info = new ShieldInfo
        {
            Id = Id,
            Name = Name,
            Description = Description,
            Enabled = Engine.Settings.IsShieldEnabled(Id),
            Status = Status,
            StatusText = StatusText,
            EventsProcessed = EventsProcessed,
            ThreatsBlocked = ThreatsBlocked
        };
        if (_running)
        {
            try
            {
                AddFacts(info.Facts);
            }
            catch (Exception ex)
            {
                Log.LogDebug(ex, "Chiffres du bouclier {Shield} indisponibles", Id); // jamais au prix de l'état lui-même
            }
        }

        return info;
    }

    /// <summary>Ce que le bouclier garde en ce moment (leurres, lecteurs, inscriptions…), pour l'interface.</summary>
    protected virtual void AddFacts(Dictionary<string, long> facts)
    {
    }

    public void Dispose() => Shutdown();
}
