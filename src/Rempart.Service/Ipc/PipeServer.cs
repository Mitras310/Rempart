using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Extensions.Logging;
using Rempart.Core.Ipc;
using Rempart.Core.Util;
using Rempart.Service.Native;

namespace Rempart.Service.Ipc;

/// <summary>
/// Canal de contrôle local (\\.\pipe\Rempart.Control.v1). Seule l'interface Rempart installée à côté du service
/// est acceptée (vérification du processus client), afin qu'un logiciel malveillant ne puisse pas désactiver la protection.
/// </summary>
public sealed class PipeServer : IDisposable
{
    private sealed class Client
    {
        public required NamedPipeServerStream Pipe { get; init; }
        public required int Pid { get; init; }
        public SemaphoreSlim WriteLock { get; } = new(1, 1);

        /// <summary>Code de protection donné dans cette interface : actions sensibles permises jusque-là.</summary>
        public DateTime UnlockedUntilUtc { get; set; }
    }

    private readonly ProtectionEngine _engine;
    private readonly ILogger _log;
    private readonly bool _devMode;
    private readonly ConcurrentDictionary<Client, byte> _clients = new();
    private readonly CancellationTokenSource _cts = new();
    private Task? _acceptLoop;

    public PipeServer(ProtectionEngine engine, ILogger<PipeServer> log)
    {
        _engine = engine;
        _log = log;
        _devMode = !engine.RunningAsService;
        _engine.Broadcast += OnBroadcast;
    }

    public void Start()
    {
        _acceptLoop = Task.Run(AcceptLoop);
        _log.LogInformation("Canal de contrôle prêt ({Pipe}){Dev}", IpcProtocol.PipeName,
            _devMode ? " — mode développement : vérification du client assouplie" : "");
    }

    private static NamedPipeServerStream CreatePipe()
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize, AccessControlType.Allow));
        // Interdit tout accès réseau au canal.
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl, AccessControlType.Deny));
        using (var identity = WindowsIdentity.GetCurrent())
        {
            if (identity.User is not null)
            {
                security.AddAccessRule(new PipeAccessRule(identity.User, PipeAccessRights.FullControl, AccessControlType.Allow));
            }
        }

        return NamedPipeServerStreamAcl.Create(IpcProtocol.PipeName, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 1 << 16, 1 << 16, security);
    }

    private async Task AcceptLoop()
    {
        while (!_cts.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                pipe = CreatePipe();
                await pipe.WaitForConnectionAsync(_cts.Token).ConfigureAwait(false);
                if (!ProcessNative.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out int pid) || !IsTrustedClient(pid))
                {
                    _log.LogWarning("Connexion refusée au canal de contrôle (PID {Pid})", pid);
                    pipe.Dispose();
                    continue;
                }

                var client = new Client { Pipe = pipe, Pid = pid };
                _clients[client] = 0;
                _engine.Driver?.SetProtected(pid, add: true);
                _ = Task.Run(() => ClientLoop(client));
            }
            catch (OperationCanceledException)
            {
                pipe?.Dispose();
                break;
            }
            catch (Exception ex)
            {
                pipe?.Dispose();
                _log.LogWarning(ex, "Erreur du canal de contrôle");
                await Task.Delay(500).ConfigureAwait(false);
            }
        }
    }

    private bool IsTrustedClient(int pid)
    {
        if (_devMode)
        {
            return true;
        }

        string? image = ProcessNative.GetImagePath(pid);
        if (image is null)
        {
            return false;
        }

        string? dir = Path.GetDirectoryName(image);
        return dir is not null && dir.Equals(RempartPaths.InstallDirectory, StringComparison.OrdinalIgnoreCase) &&
               Path.GetFileName(image).Equals("Rempart.exe", StringComparison.OrdinalIgnoreCase);
    }

    private async Task ClientLoop(Client client)
    {
        try
        {
            while (client.Pipe.IsConnected && !_cts.IsCancellationRequested)
            {
                var message = await IpcProtocol.ReadAsync(client.Pipe, _cts.Token).ConfigureAwait(false);
                if (message is null)
                {
                    break;
                }

                if (message.T != "req")
                {
                    continue;
                }

                _ = Task.Run(async () =>
                {
                    var response = new IpcMessage { T = "res", Id = message.Id, Cmd = message.Cmd };
                    try
                    {
                        object? result = Execute(client, message);
                        response.Data = IpcProtocol.ToElement(result);
                    }
                    catch (Exception ex)
                    {
                        response.Ok = false;
                        response.Err = ex.Message;
                    }

                    await SendAsync(client, response).ConfigureAwait(false);
                });
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException)
        {
            // Client déconnecté
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Session de contrôle interrompue");
        }
        finally
        {
            _clients.TryRemove(client, out _);
            client.Pipe.Dispose();
            if (_clients.Keys.All(c => c.Pid != client.Pid))
            {
                _engine.Driver?.SetProtected(client.Pid, add: false);
            }
        }
    }

    /// <summary>Exécute une demande ; celles qui affaiblissent la protection exigent le code, si l'utilisateur en a choisi un.</summary>
    private object? Execute(Client client, IpcMessage message)
    {
        switch (message.Cmd)
        {
            case IpcCommands.CitadelUnlock:
                if (!_engine.Citadel.VerifyCode(IpcProtocol.FromElement<CitadelUnlockRequest>(message.Data)?.Code))
                {
                    throw new InvalidOperationException("Code de protection incorrect.");
                }

                client.UnlockedUntilUtc = DateTime.UtcNow.AddMinutes(10);
                return true;

            case IpcCommands.CitadelMaintenance:
                return _engine.Citadel.Maintenance(
                    IpcProtocol.FromElement<CitadelMaintenanceRequest>(message.Data) ?? throw new ArgumentException("Paramètres manquants."), client.Pid);
        }

        if (DateTime.UtcNow > client.UnlockedUntilUtc && _engine.Citadel.RequiresCode(message.Cmd, message.Data))
        {
            throw new InvalidOperationException(IpcCommands.CodeRequired);
        }

        // Le service a tous les droits : ces actions restent réservées aux comptes administrateurs du PC.
        if (message.Cmd is IpcCommands.MonitorAction or IpcCommands.MonitorServiceAction or IpcCommands.MonitorStartupToggle &&
            !SystemInfoNative.IsAdministratorAccount(client.Pid))
        {
            throw new InvalidOperationException("Cette action demande un compte administrateur de ce PC.");
        }

        return _engine.HandleCommand(message.Cmd, message.Data);
    }

    private async Task SendAsync(Client client, IpcMessage message)
    {
        if (!client.Pipe.IsConnected)
        {
            return;
        }

        await client.WriteLock.WaitAsync().ConfigureAwait(false);
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await IpcProtocol.WriteAsync(client.Pipe, message, timeout.Token).ConfigureAwait(false);
        }
        catch
        {
            _clients.TryRemove(client, out _);
            try
            {
                client.Pipe.Dispose();
            }
            catch
            {
                // ignoré
            }
        }
        finally
        {
            client.WriteLock.Release();
        }
    }

    private void OnBroadcast(string name, object payload)
    {
        if (_clients.IsEmpty)
        {
            return;
        }

        var message = new IpcMessage { T = "evt", Cmd = name, Data = IpcProtocol.ToElement(payload) };
        foreach (var client in _clients.Keys)
        {
            _ = SendAsync(client, message);
        }
    }

    public void Dispose()
    {
        _engine.Broadcast -= OnBroadcast;
        _cts.Cancel();
        foreach (var client in _clients.Keys)
        {
            client.Pipe.Dispose();
        }

        try
        {
            _acceptLoop?.Wait(TimeSpan.FromSeconds(2));
        }
        catch
        {
            // ignoré
        }
    }
}
