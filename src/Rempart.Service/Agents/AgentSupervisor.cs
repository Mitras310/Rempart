using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Rempart.Core.Ipc;
using Rempart.Core.Models;

namespace Rempart.Service.Agents;

/// <summary>Ce qu'un travail d'agent rapporte en cours de route (vers la sortie standard, ou directement au service).</summary>
internal interface IAgentReporter
{
    void Progress(double fraction, string text);
    void Item(object item);
    void Log(string text);

    /// <summary>Contenu de fichier joint au travail (voir <see cref="AgentPayload"/>), ou null.</summary>
    byte[]? Payload => null;
}

/// <summary>
/// Contenu de fichier confié à un agent. Il voyage par petits morceaux : l'envoyer d'un bloc dans le message coûtait au service
/// dix fois sa taille en mémoire, dont une bonne part gardée en réserve (19/12 : 5 Go pendant une série de quarantaines).
/// </summary>
internal static class AgentPayload
{
    /// <summary>Un morceau de 24 Ko tient, une fois écrit en texte, hors de la zone des gros objets de .NET.</summary>
    public const int Chunk = 24 * 1024;

    /// <summary>Au-delà, le reste du fichier n'est pas transmis.</summary>
    public const int Limit = (int)Rempart.Core.Engine.Immune.ImmuneLearner.LearnLimit;

    public static byte[]? ReadAll(Func<Stream?>? open)
    {
        using var source = open?.Invoke();
        if (source is null)
        {
            return null;
        }

        using var all = new MemoryStream();
        byte[] buffer = new byte[Chunk];
        int read;
        while (all.Length < Limit && (read = source.Read(buffer, 0, (int)Math.Min(buffer.Length, Limit - all.Length))) > 0)
        {
            all.Write(buffer, 0, read);
        }

        return all.ToArray();
    }
}

/// <summary>Les travaux que savent faire les agents (une fonction par agent, utilisable aussi dans le service).</summary>
internal static class AgentWork
{
    public delegate object? Job(JsonElement input, IAgentReporter report, CancellationToken ct);

    public static readonly Dictionary<string, Job> Jobs = new(StringComparer.OrdinalIgnoreCase);

    public static void Register(string id, Job job) => Jobs[id] = job;
}

/// <summary>
/// Le chef d'orchestre des agents : lance chaque travail dans le programme de l'agent (icône et nom à lui), suit sa
/// progression, et retombe sur une exécution dans le service si le programme n'a pas pu être forgé ou lancé.
/// </summary>
internal sealed class AgentSupervisor : IDisposable
{
    private static readonly ConcurrentDictionary<int, string> LivePids = new();

    private readonly ILogger _log;
    private readonly ConcurrentDictionary<string, AgentInfo> _infos = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _gates = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, AgentProcess> _running = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, CancellationTokenSource> _cancels = new(StringComparer.OrdinalIgnoreCase);
    private volatile bool _disposed;

    public AgentSupervisor(ILogger log)
    {
        _log = log;
        foreach (var p in AgentCatalog.Profiles)
        {
            _infos[p.Id] = AgentInfo.From(p);
        }
    }

    /// <summary>Processus appartenant à un agent de Rempart (les boucliers ne le jugent pas : c'est Rempart qui travaille).</summary>
    public static bool IsAgent(int pid) => LivePids.ContainsKey(pid);

    public static string? AgentOf(int pid) => LivePids.TryGetValue(pid, out string? id) ? id : null;

    public event Action<AgentInfo>? Changed;

    public AgentInfo Info(string id)
    {
        var info = _infos[id];
        if (_running.TryGetValue(id, out var proc))
        {
            info.MemoryMB = proc.MemoryMB;
        }

        return info;
    }

    public List<AgentInfo> Infos(AgentFamily family) =>
        AgentCatalog.Of(family).Select(p => Clone(Info(p.Id))).ToList();

    private static AgentInfo Clone(AgentInfo a) => new()
    {
        Id = a.Id, Name = a.Name, Family = a.Family, Role = a.Role, Inspiration = a.Inspiration, Description = a.Description, Glyph = a.Glyph,
        Working = a.Working, State = a.State, Activity = a.Activity, Progress = a.Progress, Pid = a.Pid, StartedUtc = a.StartedUtc,
        LastRunUtc = a.LastRunUtc, Runs = a.Runs, LastResult = a.LastResult, MemoryMB = a.MemoryMB, OwnProcess = a.OwnProcess
    };

    public void Say(string id, string state, string? activity = null, double progress = -1)
    {
        var info = _infos[id];
        info.State = state;
        info.Activity = activity;
        info.Progress = progress;
        Changed?.Invoke(info);
    }

    public void Finish(string id, string result)
    {
        var info = _infos[id];
        info.LastResult = result;
        Changed?.Invoke(info);
    }

    public void Cancel(string id)
    {
        if (_cancels.TryGetValue(id, out var cts))
        {
            cts.Cancel();
        }
    }

    public bool IsWorking(string id) => _infos[id].Working;

    /// <summary>
    /// Confie un travail à un agent (un seul à la fois par agent). <paramref name="onItem"/> reçoit les trouvailles au fil de l'eau.
    /// Retourne le résultat, ou null si le travail a échoué ou a été annulé. <paramref name="payload"/> : ouvre le contenu de
    /// fichier à joindre (rouvert si le travail doit finalement être fait dans le service).
    /// </summary>
    public async Task<JsonElement?> RunAsync(string id, object input, string activity, Action<JsonElement>? onItem = null,
        CancellationToken ct = default, bool idle = false, long memoryLimitMB = 2048, Func<Stream?>? payload = null)
    {
        var profile = AgentCatalog.Find(id) ?? throw new ArgumentException("Agent inconnu : " + id);
        var gate = _gates.GetOrAdd(id, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(ct).ConfigureAwait(false);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _cancels[id] = cts;
        var info = _infos[id];
        info.Working = true;
        info.State = "Au travail";
        info.Activity = activity;
        info.Progress = -1;
        info.StartedUtc = DateTime.UtcNow;
        Changed?.Invoke(info);
        try
        {
            var element = IpcProtocol.ToElement(input);
            string? exe = AgentForge.Ensure(profile);
            if (exe is not null && !_disposed)
            {
                try
                {
                    var r = await RunInProcessOfItsOwn(profile, exe, element, onItem, cts.Token, idle, memoryLimitMB, payload).ConfigureAwait(false);
                    info.OwnProcess = true;
                    return r;
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    _log.LogWarning("Agent {Agent} : programme indisponible ({Error}), travail effectué dans le service", profile.Name, ex.Message);
                }
            }

            info.OwnProcess = false;
            return RunInService(profile, element, onItem, cts.Token, payload);
        }
        catch (OperationCanceledException)
        {
            info.LastResult = "Interrompu";
            return null;
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Agent {Agent} : travail échoué", profile.Name);
            info.LastResult = "Échec : " + ex.Message;
            return null;
        }
        finally
        {
            _cancels.TryRemove(id, out _);
            info.Working = false;
            info.State = "Au repos";
            info.Activity = null;
            info.Progress = -1;
            info.Pid = null;
            info.MemoryMB = 0;
            info.LastRunUtc = DateTime.UtcNow;
            info.Runs++;
            Changed?.Invoke(info);
            gate.Release();
        }
    }

    private async Task<JsonElement?> RunInProcessOfItsOwn(AgentProfile profile, string exe, JsonElement input, Action<JsonElement>? onItem,
        CancellationToken ct, bool idle, long memoryLimitMB, Func<Stream?>? payload)
    {
        var info = _infos[profile.Id];
        JsonElement? result = null;
        string? error = null;
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var proc = AgentProcess.Start(exe, new[] { "--agent", profile.Id, "--parent", Environment.ProcessId.ToString() }, msg =>
        {
            string t = msg.TryGetProperty("t", out var tp) ? tp.GetString() ?? "" : "";
            switch (t)
            {
                case "progress":
                    info.Progress = msg.TryGetProperty("p", out var p) && p.ValueKind == JsonValueKind.Number ? p.GetDouble() : -1;
                    if (msg.TryGetProperty("text", out var tx))
                    {
                        info.Activity = tx.GetString();
                    }

                    Changed?.Invoke(info);
                    break;
                case "item":
                    if (msg.TryGetProperty("data", out var item))
                    {
                        onItem?.Invoke(item);
                    }

                    break;
                case "log":
                    _log.LogInformation("{Agent} : {Text}", profile.Name, msg.TryGetProperty("text", out var l) ? l.GetString() : "");
                    break;
                case "result":
                    result = msg.TryGetProperty("data", out var d) ? d : null;
                    done.TrySetResult();
                    break;
                case "error":
                    error = msg.TryGetProperty("text", out var e) ? e.GetString() : "erreur inconnue";
                    done.TrySetResult();
                    break;
            }
        }, err => _log.LogDebug("{Agent} (stderr) : {Line}", profile.Name, err), idle, memoryLimitMB);

        LivePids[proc.Pid] = profile.Id;
        info.Pid = proc.Pid;
        Changed?.Invoke(info);
        _running[profile.Id] = proc;
        try
        {
            if (!proc.SendJob(input, payload, ct))
            {
                throw new IOException("L'agent n'a pas reçu son travail");
            }

            using var reg = ct.Register(() =>
            {
                proc.Send(new { t = "cancel" });
                _ = Task.Delay(3000).ContinueWith(_ => proc.Kill());
            });
            var finished = await Task.WhenAny(done.Task, proc.Exited).ConfigureAwait(false);
            if (finished == proc.Exited)
            {
                // Laisser le temps à la dernière ligne d'arriver.
                await Task.WhenAny(done.Task, Task.Delay(1500)).ConfigureAwait(false);
            }

            ct.ThrowIfCancellationRequested();
            if (error is not null)
            {
                throw new AgentFailedException(error);
            }

            if (result is null)
            {
                throw new IOException($"L'agent s'est arrêté sans résultat (code {(proc.HasExited ? proc.Exited.Result : -1)})");
            }

            return result;
        }
        finally
        {
            _running.TryRemove(profile.Id, out _);
            LivePids.TryRemove(proc.Pid, out _);
            try
            {
                await Task.WhenAny(proc.Exited, Task.Delay(2000)).ConfigureAwait(false);
            }
            catch
            {
                // ignoré
            }
        }
    }

    private JsonElement? RunInService(AgentProfile profile, JsonElement input, Action<JsonElement>? onItem, CancellationToken ct, Func<Stream?>? payload)
    {
        if (!AgentWork.Jobs.TryGetValue(profile.Id, out var job))
        {
            throw new InvalidOperationException("Travail inconnu pour l'agent " + profile.Name);
        }

        var info = _infos[profile.Id];
        var reporter = new DirectReporter(this, info, onItem, _log, profile.Name) { Payload = AgentPayload.ReadAll(payload) };
        object? r = job(input, reporter, ct);
        return r is null ? null : IpcProtocol.ToElement(r);
    }

    /// <summary>Démarre un agent résident (les sentinelles) : il vit tant que le service vit.</summary>
    public AgentProcess? StartResident(string id, Action<JsonElement> onMessage, Action<int> onExit)
    {
        var profile = AgentCatalog.Find(id)!;
        string? exe = AgentForge.Ensure(profile);
        if (exe is null || _disposed)
        {
            return null;
        }

        var proc = AgentProcess.Start(exe, new[] { "--agent", id, "--parent", Environment.ProcessId.ToString() }, onMessage,
            err => _log.LogDebug("{Agent} (stderr) : {Line}", profile.Name, err), idle: false, memoryLimitMB: 0);
        LivePids[proc.Pid] = id;
        var info = _infos[id];
        info.Pid = proc.Pid;
        info.OwnProcess = true;
        info.StartedUtc = DateTime.UtcNow;
        _running[id] = proc;
        _ = proc.Exited.ContinueWith(t =>
        {
            LivePids.TryRemove(proc.Pid, out _);
            _running.TryRemove(id, out _);
            info.Pid = null;
            onExit(t.Result);
        }, TaskScheduler.Default);
        return proc;
    }

    public void Dispose()
    {
        _disposed = true;
        foreach (var cts in _cancels.Values)
        {
            try
            {
                cts.Cancel();
            }
            catch
            {
                // ignoré
            }
        }

        foreach (var p in _running.Values)
        {
            p.Dispose();
        }
    }

    private sealed class DirectReporter : IAgentReporter
    {
        private readonly AgentSupervisor _owner;
        private readonly AgentInfo _info;
        private readonly Action<JsonElement>? _onItem;
        private readonly ILogger _log;
        private readonly string _name;

        public byte[]? Payload { get; init; }

        public DirectReporter(AgentSupervisor owner, AgentInfo info, Action<JsonElement>? onItem, ILogger log, string name)
        {
            _owner = owner;
            _info = info;
            _onItem = onItem;
            _log = log;
            _name = name;
        }

        public void Progress(double fraction, string text)
        {
            _info.Progress = fraction;
            _info.Activity = text;
            _owner.Changed?.Invoke(_info);
        }

        public void Item(object item) => _onItem?.Invoke(IpcProtocol.ToElement(item));

        public void Log(string text) => _log.LogInformation("{Agent} : {Text}", _name, text);
    }
}

internal sealed class AgentFailedException : Exception
{
    public AgentFailedException(string message) : base(message)
    {
    }
}
