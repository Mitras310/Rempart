using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Rempart.Service.SelfDefense;

/// <summary>
/// Service Windows qui REFUSE l'ordre d'arrêt (« net stop », « sc stop », Services.msc). Il ne s'arrête que de lui-même :
/// extinction de Windows ou maintenance autorisée. En mode sans échec, il redevient ordinaire (sortie de secours).
/// </summary>
internal sealed class FortressLifetime : WindowsServiceLifetime
{
    public FortressLifetime(IHostEnvironment environment, IHostApplicationLifetime application, ILoggerFactory loggerFactory,
        IOptions<HostOptions> options, IOptions<WindowsServiceLifetimeOptions> serviceOptions)
        : base(environment, application, loggerFactory, options, serviceOptions)
    {
        if (!CitadelNative.SafeMode)
        {
            CanStop = false;
            CanPauseAndContinue = false;
        }
    }
}
