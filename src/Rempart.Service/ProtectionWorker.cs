using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Rempart.Service.Ipc;

namespace Rempart.Service;

/// <summary>Cycle de vie du service Windows : démarre le moteur et le canal de contrôle, les arrête proprement.</summary>
public sealed class ProtectionWorker : BackgroundService
{
    private readonly ProtectionEngine _engine;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<ProtectionWorker> _log;
    private PipeServer? _pipe;

    public ProtectionWorker(ProtectionEngine engine, ILoggerFactory loggerFactory, ILogger<ProtectionWorker> log, IHostApplicationLifetime application)
    {
        engine.Citadel.StopService = application.StopApplication;
        _engine = engine;
        _loggerFactory = loggerFactory;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            _engine.Start();
            _pipe = new PipeServer(_engine, _loggerFactory.CreateLogger<PipeServer>());
            _pipe.Start();
            await Task.Delay(Timeout.Infinite, stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // arrêt normal
        }
        catch (Exception ex)
        {
            _log.LogCritical(ex, "Erreur fatale du service de protection");
            throw;
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        _pipe?.Dispose();
        _engine.Stop();
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
    }
}
