using System.Text.Json;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.Core.Util;

namespace Rempart.Service.Core;

/// <summary>
/// Journal d'activité : anneau mémoire (moniteur en direct) + journal disque quotidien (JSON Lines) des événements notables.
/// Les événements informatifs sont limités en débit pour ne jamais saturer l'interface.
/// </summary>
public sealed class ActivityBus
{
    private const int Capacity = 3000;
    private const int MaxInfoPerSecond = 40;

    private readonly ActivityEvent?[] _ring = new ActivityEvent?[Capacity];
    private readonly object _lock = new();
    private readonly object _fileLock = new();
    private long _seq;
    private int _infoThisSecond;
    private long _currentSecond;
    private long _droppedInfo;

    public event Action<ActivityEvent>? Published;

    public long DroppedInfoEvents => Interlocked.Read(ref _droppedInfo);

    public ActivityBus()
    {
        try
        {
            foreach (var file in Directory.EnumerateFiles(RempartPaths.Logs, "activity-*.jsonl"))
            {
                if (File.GetLastWriteTimeUtc(file) < DateTime.UtcNow.AddDays(-30))
                {
                    File.Delete(file);
                }
            }
        }
        catch
        {
            // ignoré
        }
    }

    public void Publish(ActivityEvent e)
    {
        if (e.Severity == Severity.Info)
        {
            long second = Environment.TickCount64 / 1000;
            if (Interlocked.Exchange(ref _currentSecond, second) != second)
            {
                Interlocked.Exchange(ref _infoThisSecond, 0);
            }

            if (Interlocked.Increment(ref _infoThisSecond) > MaxInfoPerSecond)
            {
                Interlocked.Increment(ref _droppedInfo);
                return;
            }
        }

        e.Seq = Interlocked.Increment(ref _seq);
        lock (_lock)
        {
            _ring[e.Seq % Capacity] = e;
        }

        if (e.Severity >= Severity.Low || e.Kind is ActivityKind.Detection or ActivityKind.Quarantine or ActivityKind.Scan)
        {
            WriteToDisk(e);
        }

        try
        {
            Published?.Invoke(e);
        }
        catch
        {
            // Un abonné défaillant ne doit jamais casser la chaîne de protection.
        }
    }

    public void Info(ActivityKind kind, string title, string? detail = null, string? shieldId = null) =>
        Publish(new ActivityEvent { Kind = kind, Severity = Severity.Info, Title = title, Detail = detail, ShieldId = shieldId });

    public List<ActivityEvent> Recent(int count)
    {
        count = Math.Clamp(count, 1, Capacity);
        var list = new List<ActivityEvent>(count);
        lock (_lock)
        {
            long last = _seq;
            for (long s = last; s > 0 && s > last - Capacity && list.Count < count; s--)
            {
                var e = _ring[s % Capacity];
                if (e is not null && e.Seq == s)
                {
                    list.Add(e);
                }
            }
        }

        return list;
    }

    private void WriteToDisk(ActivityEvent e)
    {
        try
        {
            string file = Path.Combine(RempartPaths.Logs, $"activity-{DateTime.UtcNow:yyyyMMdd}.jsonl");
            string line = JsonSerializer.Serialize(e, IpcProtocol.Json) + Environment.NewLine;
            lock (_fileLock)
            {
                File.AppendAllText(file, line);
            }
        }
        catch
        {
            // Journal disque non critique.
        }
    }
}
