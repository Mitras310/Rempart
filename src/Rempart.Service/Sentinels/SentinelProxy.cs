using System.Text.Json;
using Microsoft.Extensions.Logging;
using Rempart.Core.Engine;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Agents;

namespace Rempart.Service.Sentinels;

/// <summary>
/// La colonie vue du service. Elle vit dans RempartSentinelles.exe (son icône dans le Gestionnaire des tâches) ; si ce
/// programme manque ou tombe trop souvent, la colonie revient travailler dans le service, sans interruption de la patrouille.
/// </summary>
internal sealed class SentinelProxy : IDisposable
{
    private readonly ProtectionEngine _engine;
    private readonly AgentSupervisor _agents;
    private readonly ILogger _log;
    private readonly object _sync = new();
    private readonly List<DateTime> _crashes = new();
    private AgentProcess? _agent;
    private SentinelColony? _local;
    private SentinelStatus? _status;
    private SentinelSettings _settings = new();
    private Timer? _contextTimer;
    private volatile bool _disposed;
    private long _signatureStamp;

    public SentinelProxy(ProtectionEngine engine, AgentSupervisor agents, ILogger log)
    {
        _engine = engine;
        _agents = agents;
        _log = log;
    }

    /// <summary>Vrai : la colonie patrouille depuis son propre programme.</summary>
    public bool OwnProcess => _agent is not null && !_agent.HasExited;

    public int? Pid => OwnProcess ? _agent!.Pid : null;

    public void Start()
    {
        _settings = JsonFileStore.Load<SentinelSettings>(Path.Combine(RempartPaths.DataRoot, "sentinels.json"));
        _engine.Exclusions.Changed += () => Send(new { t = "exclusions" });
        if (!TryStartAgent())
        {
            StartLocal("programme RempartSentinelles.exe indisponible");
        }

        _contextTimer = new Timer(_ => PushContext(), null, 500, 2000);
    }

    private bool TryStartAgent()
    {
        if (_disposed)
        {
            return false;
        }

        try
        {
            var agent = _agents.StartResident("sentinelles", OnMessage, OnExit);
            if (agent is null)
            {
                return false;
            }

            lock (_sync)
            {
                _agent = agent;
            }

            PushContext();
            RefreshAntibodies();
            _log.LogInformation("Sentinelles : colonie démarrée dans RempartSentinelles.exe (PID {Pid})", agent.Pid);
            return true;
        }
        catch (Exception ex)
        {
            _log.LogWarning("Sentinelles : programme dédié non démarré ({Error})", ex.Message);
            return false;
        }
    }

    private void StartLocal(string reason)
    {
        lock (_sync)
        {
            if (_local is not null || _disposed)
            {
                return;
            }

            _log.LogWarning("Sentinelles : la colonie travaille dans le service ({Reason})", reason);
            _local = new SentinelColony(new EngineSentinelHost(_engine));
            _local.Start();
        }
    }

    private void OnExit(int code)
    {
        if (_disposed)
        {
            return;
        }

        lock (_sync)
        {
            _agent = null;
            _crashes.Add(DateTime.UtcNow);
            _crashes.RemoveAll(c => DateTime.UtcNow - c > TimeSpan.FromMinutes(10));
        }

        _log.LogWarning("Sentinelles : RempartSentinelles.exe s'est arrêté (code {Code})", code);
        if (_crashes.Count >= 3)
        {
            StartLocal("trop d'arrêts en 10 minutes");
            return;
        }

        int delay = _crashes.Count == 1 ? 3000 : 30000;
        _ = Task.Delay(delay).ContinueWith(_ =>
        {
            if (!_disposed && _local is null && !TryStartAgent())
            {
                StartLocal("redémarrage impossible");
            }
        }, TaskScheduler.Default);
    }

    private void OnMessage(JsonElement msg)
    {
        string t = msg.TryGetProperty("t", out var tp) ? tp.GetString() ?? "" : "";
        switch (t)
        {
            case "status":
                _status = msg.GetProperty("data").Deserialize<SentinelStatus>(IpcProtocol.Json);
                break;
            case "examined":
                long n = msg.GetProperty("n").GetInt64();
                for (long i = 0; i < Math.Min(n, 100_000); i++)
                {
                    _engine.IncrementFilesScanned();
                }

                break;
            case "threat":
            {
                var threat = msg.GetProperty("data").Deserialize<SentinelThreatMessage>(IpcProtocol.Json);
                if (threat is not null)
                {
                    _ = Task.Run(() => Confirm(threat));
                }

                break;
            }
            case "announce":
                _engine.Activity.Publish(new ActivityEvent
                {
                    Kind = ActivityKind.Detection,
                    Severity = msg.TryGetProperty("severity", out var sv) && Enum.TryParse<Severity>(sv.GetString(), true, out var s) ? s : Severity.Medium,
                    Title = msg.GetProperty("title").GetString() ?? "",
                    Detail = msg.TryGetProperty("detail", out var d) ? d.GetString() : null
                });
                break;
            case "log":
                _log.LogInformation("RempartSentinelles : {Text}", msg.TryGetProperty("text", out var l) ? l.GetString() : "");
                break;
        }
    }

    /// <summary>Le service revérifie chaque menace signalée par le programme des sentinelles avant d'agir.</summary>
    private void Confirm(SentinelThreatMessage threat)
    {
        try
        {
            var result = _engine.Scanner.ScanFile(threat.Path, _engine.CurrentScanOptions(useCache: false));
            if (result.Verdict == Verdict.Clean && threat.Sha256 is not null && result.Sha256 == threat.Sha256)
            {
                // Anticorps de la colonie : copie exacte d'une menace déjà isolée avec certitude.
                var twin = _engine.Quarantine.List().FirstOrDefault(q => q.Score >= 90 && q.Sha256 == threat.Sha256);
                if (twin is not null)
                {
                    result.Verdict = Verdict.Malicious;
                    result.Score = Math.Max(threat.Score, twin.Score);
                    result.ThreatName = twin.ThreatName;
                    result.Category = twin.Category;
                    result.Findings = new List<ThreatFinding>
                    {
                        new("SENTINEL.ANTIBODY", twin.ThreatName, twin.Category, 100, "Copie exacte d'une menace déjà mise en quarantaine.")
                    };
                }
            }

            if (result.Verdict != Verdict.Clean)
            {
                _engine.Response.HandleFileThreat(result, null, threat.Source);
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Sentinelles : menace non confirmée ({Path})", threat.Path);
        }
    }

    private void PushContext()
    {
        if (!OwnProcess)
        {
            return;
        }

        var o = _engine.CurrentScanOptions();
        Send(new
        {
            t = "context",
            data = new SentinelContext
            {
                Busy = _engine.Scans.Current is not null, Removable = _engine.Settings.ScanRemovableDrives, Malicious = o.MaliciousThreshold,
                Suspicious = o.SuspiciousThreshold, Archives = o.ScanArchives, MaxBytes = o.MaxFileSizeBytes, Brain = o.UseBrain,
                SignatureStamp = _engine.Stats.LastSignatureUpdateUtc?.Ticks ?? 0, Plan = _engine.Adaptation.Plan
            }
        });
        long stamp = _engine.Stats.LastSignatureUpdateUtc?.Ticks ?? 0;
        if (stamp != Interlocked.Exchange(ref _signatureStamp, stamp) && _signatureStamp != 0)
        {
            Send(new { t = "signatures" });
        }
    }

    /// <summary>Règles en observation ou décision de l'utilisateur : les sentinelles relisent le contrôle local des règles.</summary>
    public void PushHolds() => Send(new { t = "holds" });

    private void Send(object message)
    {
        var agent = _agent;
        if (agent is not null && !agent.HasExited)
        {
            agent.Send(message);
        }
    }

    // ------------------------------------------------------------------ API utilisée par le service

    public void Apply(SentinelSettings settings)
    {
        _settings = settings;
        if (_local is not null)
        {
            _local.Apply(settings);
            return;
        }

        // Enregistré tout de suite (au cas où le programme redémarre), puis transmis.
        JsonFileStore.Save(Path.Combine(RempartPaths.DataRoot, "sentinels.json"), settings);
        Send(new { t = "apply", data = settings });
        if (_status is not null)
        {
            _status.Settings = settings;
        }
    }

    public SentinelStatus GetStatus()
    {
        if (_local is not null)
        {
            return _local.GetStatus();
        }

        return _status ?? new SentinelStatus
        {
            Settings = _settings,
            Cores = Environment.ProcessorCount,
            StateText = "La colonie se réveille dans son programme…",
            Resting = true
        };
    }

    public void Forget(string path)
    {
        if (_local is not null)
        {
            _local.Forget(path);
        }
        else
        {
            Send(new { t = "forget", path });
        }
    }

    public void SmellDanger(string path)
    {
        if (_local is not null)
        {
            _local.SmellDanger(path);
        }
        else
        {
            Send(new { t = "smell", path });
        }
    }

    public void RefreshAntibodies()
    {
        if (_local is not null)
        {
            _local.RefreshAntibodies();
            return;
        }

        try
        {
            var list = _engine.Quarantine.List().Where(q => q.Score >= 90 && q.Size > 0 && !string.IsNullOrEmpty(q.Sha256))
                .Select(q => new SentinelAntibody { Sha256 = q.Sha256!, Size = q.Size, Name = q.ThreatName }).ToList();
            Send(new { t = "antibodies", data = list });
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Sentinelles : anticorps non transmis");
        }
    }

    /// <summary>La mémoire immunitaire a changé : les sentinelles rechargent ses anticorps.</summary>
    public void ImmuneChanged()
    {
        Send(new { t = "immune" });
    }

    public void Dispose()
    {
        _disposed = true;
        _contextTimer?.Dispose();
        Send(new { t = "stop" });
        _local?.Dispose();
    }
}
