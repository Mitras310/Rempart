using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Rempart.Core.Ipc;
using Rempart.Core.Models;

namespace Rempart.Service.Agents;

/// <summary>
/// Côté agent : le programme forgé (RempartDendra.exe…) démarre ici avec « --agent &lt;id&gt; ». Il reçoit son travail sur
/// l'entrée standard, écrit ses progrès sur la sortie standard, et s'arrête de lui-même si le service disparaît.
/// </summary>
internal static class AgentRuntime
{
    private static readonly object WriteLock = new();
    private static readonly CancellationTokenSource Cancel = new();

    public static int Run(string id, int parentPid)
    {
        Console.OutputEncoding = new UTF8Encoding(false);
        Console.InputEncoding = new UTF8Encoding(false);
        WatchParent(parentPid);
        try
        {
            Process.GetCurrentProcess().PriorityBoostEnabled = false;
        }
        catch
        {
            // sans importance
        }

        bool resident = id.Equals("sentinelles", StringComparison.OrdinalIgnoreCase);
        Rempart.Core.Util.MemoryTrim.Watch(resident ? text => Emit(new { t = "log", text }) : null);
        if (resident)
        {
            return Sentinels.SentinelAgent.Run(Emit, ReadCommands(), Cancel.Token);
        }

        if (!AgentWork.Jobs.TryGetValue(id, out var job))
        {
            Emit(new { t = "error", text = "Agent inconnu : " + id });
            return 2;
        }

        var commands = ReadCommands().GetEnumerator();
        if (!commands.MoveNext() || commands.Current.GetProperty("t").GetString() != "job")
        {
            Emit(new { t = "error", text = "Aucun travail reçu" });
            return 2;
        }

        var input = commands.Current.GetProperty("data").Clone();
        byte[]? payload = commands.Current.TryGetProperty("payload", out var attached) && attached.ValueKind == JsonValueKind.True ? ReadPayload(commands) : null;
        // Ordre d'annulation éventuel, lu en parallèle du travail.
        _ = Task.Run(() =>
        {
            try
            {
                while (commands.MoveNext())
                {
                    if (commands.Current.TryGetProperty("t", out var t) && t.GetString() == "cancel")
                    {
                        Cancel.Cancel();
                    }
                }
            }
            catch
            {
                // entrée fermée
            }

            // Entrée fermée : le service n'écoute plus.
            Cancel.Cancel();
        });

        try
        {
            object? result = job(input, new StdoutReporter { Payload = payload }, Cancel.Token);
            Emit(new { t = "result", data = result });
            return 0;
        }
        catch (OperationCanceledException)
        {
            Emit(new { t = "error", text = "Interrompu" });
            return 1;
        }
        catch (Exception ex)
        {
            Emit(new { t = "error", text = ex.Message });
            return 1;
        }
    }

    public static void Emit(object message)
    {
        string json = JsonSerializer.Serialize(message, IpcProtocol.Json);
        lock (WriteLock)
        {
            Console.Out.WriteLine(json);
            Console.Out.Flush();
        }
    }

    /// <summary>Contenu joint au travail : des morceaux, puis « end ».</summary>
    private static byte[] ReadPayload(IEnumerator<JsonElement> commands)
    {
        using var all = new MemoryStream();
        while (commands.MoveNext())
        {
            string? t = commands.Current.TryGetProperty("t", out var kind) ? kind.GetString() : null;
            if (t == "end")
            {
                break;
            }

            if (t == "cancel")
            {
                Cancel.Cancel();
                break;
            }

            if (t == "chunk" && all.Length < AgentPayload.Limit)
            {
                all.Write(commands.Current.GetProperty("d").GetBytesFromBase64());
            }
        }

        return all.ToArray();
    }

    private static IEnumerable<JsonElement> ReadCommands()
    {
        string? line;
        while ((line = Console.In.ReadLine()) is not null)
        {
            // Certains émetteurs placent un marqueur d'encodage (BOM) devant la première ligne.
            line = line.TrimStart('﻿', ' ', '\t');
            if (line.Length == 0 || line[0] != '{')
            {
                continue;
            }

            JsonElement element;
            try
            {
                using var doc = JsonDocument.Parse(line);
                element = doc.RootElement.Clone();
            }
            catch (JsonException)
            {
                continue;
            }

            yield return element;
        }
    }

    /// <summary>Filet de sécurité en plus du job Windows : si le service meurt, l'agent s'arrête.</summary>
    private static void WatchParent(int pid)
    {
        if (pid <= 0)
        {
            return;
        }

        var t = new Thread(() =>
        {
            try
            {
                using var parent = Process.GetProcessById(pid);
                parent.WaitForExit();
            }
            catch
            {
                // parent déjà parti
            }

            Environment.Exit(3);
        }) { IsBackground = true, Name = "Surveillance du service" };
        t.Start();
    }

    private sealed class StdoutReporter : IAgentReporter
    {
        private DateTime _last = DateTime.MinValue;

        public byte[]? Payload { get; init; }

        public void Progress(double fraction, string text)
        {
            // Au plus 4 messages de progression par seconde.
            var now = DateTime.UtcNow;
            if ((now - _last).TotalMilliseconds < 250 && fraction < 1)
            {
                return;
            }

            _last = now;
            Emit(new { t = "progress", p = Math.Round(fraction, 4), text });
        }

        public void Item(object item) => Emit(new { t = "item", data = item });

        public void Log(string text) => Emit(new { t = "log", text });
    }

    /// <summary>Nom de famille lisible (journal).</summary>
    public static string Describe(string id) => AgentCatalog.Find(id) is { } p ? AgentCatalog.TaskManagerName(p) : id;
}
