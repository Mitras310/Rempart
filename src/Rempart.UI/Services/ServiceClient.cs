using System;
using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Rempart.Core.Ipc;

namespace Rempart.UI.Services;

/// <summary>Client du canal de contrôle local du service Rempart (reconnexion automatique, requêtes/réponses, événements poussés).</summary>
public sealed class ServiceClient : IDisposable
{
    private readonly ConcurrentDictionary<int, TaskCompletionSource<IpcMessage>> _pending = new();
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly CancellationTokenSource _cts = new();
    private NamedPipeClientStream? _pipe;
    private int _nextId;

    public event Action<bool>? ConnectionChanged;
    public event Action<string, JsonElement?>? EventReceived;

    public bool IsConnected { get; private set; }

    public void Start() => Task.Run(ConnectLoop);

    private async Task ConnectLoop()
    {
        while (!_cts.IsCancellationRequested)
        {
            NamedPipeClientStream? pipe = null;
            try
            {
                pipe = new NamedPipeClientStream(".", IpcProtocol.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
                await pipe.ConnectAsync(1500, _cts.Token).ConfigureAwait(false);
                if (!IsRealService(pipe))
                {
                    throw new InvalidOperationException("Le canal de Rempart est tenu par un autre programme.");
                }

                _pipe = pipe;
                SetConnected(true);
                await ReadLoop(pipe).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                // Service absent ou redémarrage : nouvelle tentative.
            }
            finally
            {
                _pipe = null;
                pipe?.Dispose();
                SetConnected(false);
                foreach (var (id, tcs) in _pending)
                {
                    if (_pending.TryRemove(id, out _))
                    {
                        tcs.TrySetException(new InvalidOperationException("Connexion au service perdue."));
                    }
                }
            }

            try
            {
                await Task.Delay(2000, _cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    /// <summary>
    /// Le programme qui répond est-il le service installé à côté de cette fenêtre ? Un imposteur pourrait sinon afficher « tout va bien ».
    /// (Compilation de développement : le service n'est pas dans le même dossier, rien à comparer.)
    /// </summary>
    private static bool IsRealService(NamedPipeClientStream pipe)
    {
        string service = System.IO.Path.Combine(AppContext.BaseDirectory, "Rempart.Service.exe");
        return !System.IO.File.Exists(service) ||
               string.Equals(Core.Native.InterfaceGuard.PipeServerImage(pipe.SafePipeHandle, out _), service, StringComparison.OrdinalIgnoreCase);
    }

    private async Task ReadLoop(NamedPipeClientStream pipe)
    {
        while (pipe.IsConnected && !_cts.IsCancellationRequested)
        {
            var message = await IpcProtocol.ReadAsync(pipe, _cts.Token).ConfigureAwait(false);
            if (message is null)
            {
                return;
            }

            if (message.T == "res" && _pending.TryRemove(message.Id, out var tcs))
            {
                tcs.TrySetResult(message);
            }
            else if (message.T == "evt")
            {
                try
                {
                    EventReceived?.Invoke(message.Cmd, message.Data);
                }
                catch
                {
                    // Un gestionnaire défaillant ne coupe pas la connexion.
                }
            }
        }
    }

    private void SetConnected(bool connected)
    {
        if (IsConnected == connected)
        {
            return;
        }

        IsConnected = connected;
        ConnectionChanged?.Invoke(connected);
    }

    /// <summary>Demande le code de protection à l'utilisateur (null = il a renoncé).</summary>
    public Func<Task<string?>>? CodePrompt { get; set; }

    /// <summary>Demande l'accord de Windows (faux = l'utilisateur a refusé).</summary>
    public Func<Task<bool>>? ConsentPrompt { get; set; }

    /// <summary>Envoie une demande ; si le service exige le code de protection, le demande puis recommence.</summary>
    public async Task<T?> RequestAsync<T>(string command, object? data = null, int timeoutMs = 20000)
    {
        try
        {
            return await SendAsync<T>(command, data, timeoutMs).ConfigureAwait(false);
        }
        catch (InvalidOperationException ex) when (ex.Message == IpcCommands.CodeRequired && CodePrompt is not null)
        {
            string? code = await CodePrompt().ConfigureAwait(false);
            if (string.IsNullOrEmpty(code))
            {
                throw new InvalidOperationException("Action annulée : elle demande le code de protection.");
            }

            await SendAsync<bool>(IpcCommands.CitadelUnlock, new CitadelUnlockRequest(code), timeoutMs).ConfigureAwait(false);
            return await SendAsync<T>(command, data, timeoutMs).ConfigureAwait(false);
        }
        catch (InvalidOperationException ex) when (ex.Message == IpcCommands.ConsentRequired && ConsentPrompt is not null)
        {
            if (!await ConsentPrompt().ConfigureAwait(false))
            {
                throw new InvalidOperationException("Action annulée : elle baisse la protection et demande l'accord de Windows.");
            }

            return await SendAsync<T>(command, data, timeoutMs).ConfigureAwait(false);
        }
    }

    private async Task<T?> SendAsync<T>(string command, object? data, int timeoutMs)
    {
        var pipe = _pipe;
        if (pipe is null || !IsConnected)
        {
            throw new InvalidOperationException("Le service de protection n'est pas connecté.");
        }

        int id = Interlocked.Increment(ref _nextId);
        var tcs = new TaskCompletionSource<IpcMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[id] = tcs;
        var message = new IpcMessage
        {
            T = "req",
            Id = id,
            Cmd = command,
            Data = data is null ? null : IpcProtocol.ToElement(data)
        };

        await _writeLock.WaitAsync().ConfigureAwait(false);
        try
        {
            await IpcProtocol.WriteAsync(pipe, message, _cts.Token).ConfigureAwait(false);
        }
        catch
        {
            _pending.TryRemove(id, out _);
            throw;
        }
        finally
        {
            _writeLock.Release();
        }

        using var timeout = new CancellationTokenSource(timeoutMs);
        using var registration = timeout.Token.Register(() => tcs.TrySetException(new TimeoutException("Le service ne répond pas.")));
        IpcMessage response;
        try
        {
            response = await tcs.Task.ConfigureAwait(false);
        }
        finally
        {
            _pending.TryRemove(id, out _);
        }

        if (!response.Ok)
        {
            throw new InvalidOperationException(response.Err ?? "Erreur du service.");
        }

        return IpcProtocol.FromElement<T>(response.Data);
    }

    public void Dispose()
    {
        _cts.Cancel();
        _pipe?.Dispose();
    }
}
