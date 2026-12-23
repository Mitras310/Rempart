using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Adapting;
using Rempart.Core.Engine.Immune;
using Rempart.Core.Engine.Rules;
using Rempart.Core.Engine.Yara;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.Core.Services;
using Rempart.Core.Util;

namespace Rempart.Service.Sentinels;

/// <summary>Contexte que le service transmet à la colonie (deux fois par seconde au plus).</summary>
internal sealed class SentinelContext
{
    public bool Busy { get; set; }
    public bool Removable { get; set; }
    public int Malicious { get; set; } = 80;
    public int Suspicious { get; set; } = 50;
    public bool Archives { get; set; } = true;
    public long MaxBytes { get; set; } = 200L * 1024 * 1024;
    public long SignatureStamp { get; set; }

    /// <summary>Avis du modèle de détection (réglage « Détection par apprentissage automatique »).</summary>
    public bool Brain { get; set; } = true;

    /// <summary>Consignes du cerveau « Adaptation » (null : éteint).</summary>
    public AdaptationPlan? Plan { get; set; }
}

internal sealed class SentinelAntibody
{
    public string Sha256 { get; set; } = "";
    public long Size { get; set; }
    public string Name { get; set; } = "";
}

internal sealed class SentinelThreatMessage
{
    public string Path { get; set; } = "";
    public string Source { get; set; } = "";
    public string? Sha256 { get; set; }
    public string? ThreatName { get; set; }
    public int Score { get; set; }
    public ThreatCategory Category { get; set; }
}

/// <summary>
/// RempartSentinelles.exe : la colonie de sentinelles dans son propre programme (bouclier bleu dans le Gestionnaire des
/// tâches). Elle a son propre moteur d'analyse (signatures, règles, YARA, mémoire immunitaire) et rend compte au service,
/// qui revérifie chaque menace avant d'agir.
/// </summary>
internal static class SentinelAgent
{
    public static int Run(Action<object> emit, IEnumerable<JsonElement> commands, CancellationToken ct)
    {
        var host = new AgentHost(emit);
        SentinelColony? colony = null;
        using var statusTimer = new Timer(_ =>
        {
            try
            {
                if (colony is not null)
                {
                    emit(new { t = "status", data = colony.GetStatus() });
                }

                host.FlushExamined();
            }
            catch
            {
                // sortie fermée
            }
        }, null, 1500, 2000);

        try
        {
            colony = new SentinelColony(host);
            colony.Start();
            emit(new { t = "log", text = "Colonie démarrée dans son propre programme" });
            foreach (var cmd in commands)
            {
                if (ct.IsCancellationRequested)
                {
                    break;
                }

                string t = cmd.TryGetProperty("t", out var tp) ? tp.GetString() ?? "" : "";
                try
                {
                    switch (t)
                    {
                        case "apply":
                            colony.Apply(cmd.GetProperty("data").Deserialize<SentinelSettings>(IpcProtocol.Json) ?? new SentinelSettings());
                            emit(new { t = "status", data = colony.GetStatus() });
                            break;
                        case "forget":
                            colony.Forget(cmd.GetProperty("path").GetString() ?? "");
                            break;
                        case "smell":
                            colony.SmellDanger(cmd.GetProperty("path").GetString() ?? "");
                            break;
                        case "antibodies":
                            host.SetAntibodies(cmd.GetProperty("data").Deserialize<List<SentinelAntibody>>(IpcProtocol.Json) ?? new());
                            colony.RefreshAntibodies();
                            break;
                        case "context":
                            host.SetContext(cmd.GetProperty("data").Deserialize<SentinelContext>(IpcProtocol.Json) ?? new());
                            break;
                        case "exclusions":
                            host.Exclusions.Reload();
                            break;
                        case "immune":
                            host.ReloadImmune();
                            break;
                        case "signatures":
                            host.ReloadSignatures();
                            break;
                        case "holds":
                            host.ReloadHolds();
                            break;
                        case "stop":
                            return 0;
                    }
                }
                catch (Exception ex)
                {
                    emit(new { t = "log", text = $"Commande « {t} » non traitée : {ex.Message}" });
                }
            }

            return 0;
        }
        finally
        {
            colony?.Dispose();
        }
    }

    /// <summary>L'hôte de la colonie dans le programme de l'agent.</summary>
    private sealed class AgentHost : ISentinelHost
    {
        private readonly Action<object> _emit;
        private readonly SignatureDatabase _signatures = new();
        private volatile SentinelContext _context = new();
        private volatile List<SentinelAntibody> _antibodies = new();
        private volatile bool _yaraReady;
        private long _examined;

        public AgentHost(Action<object> emit)
        {
            _emit = emit;
            Log = new EmitLogger(emit);
            Exclusions = new ExclusionManager(RempartPaths.ExclusionsFile);
            foreach (string dir in RempartPaths.SignatureDirectories())
            {
                _signatures.LoadDirectory(dir);
            }

            var rules = RuleEngine.LoadDefault(RempartPaths.Rules);
            Scanner = new ScanEngine(_signatures, rules, new TrustVerifier(), Exclusions);
            ReloadHolds();
            ReloadImmune();
            _ = Task.Run(LoadYara);
        }

        public ScanEngine Scanner { get; }
        public ExclusionManager Exclusions { get; }
        public ILogger Log { get; }
        public string DataFolder => RempartPaths.DataRoot;
        public bool Busy => _context.Busy;
        public bool RemovableAllowed => _context.Removable;
        public AdaptationPlan? Plan => _context.Plan;

        public ScanOptions Options
        {
            get
            {
                var c = _context;
                return new ScanOptions
                {
                    MaliciousThreshold = c.Malicious, SuspiciousThreshold = c.Suspicious, ScanArchives = c.Archives, MaxFileSizeBytes = c.MaxBytes,
                    UseBrain = c.Brain
                };
            }
        }

        public ulong? Knowledge
        {
            get
            {
                if (!_yaraReady)
                {
                    return null;
                }

                var c = _context;
                string text = $"{typeof(ScanEngine).Module.ModuleVersionId}|{Scanner.Rules.Rules.Count + Scanner.Yara.RuleCount}|{_signatures.Count}|" +
                              $"{c.SignatureStamp}|{c.Malicious}|{c.Suspicious}|{c.Archives}|{c.MaxBytes}|{Scanner.Immune.AntibodyCount}|" +
                              $"{(c.Brain && Scanner.Brain.IsLoaded ? Scanner.Brain.Version + "+" + Scanner.SignedBrain.Version : "-")}|{Scanner.Hold.Stamp}|" +
                              $"{Scanner.Trust.Certificates.RevokedCount}";
                ulong hash = BitConverter.ToUInt64(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
                return hash == 0 ? 1 : hash;
            }
        }

        private void LoadYara()
        {
            try
            {
                // Les règles en observation s'appliquent avant que les nouvelles règles n'entrent en service.
                ReloadHolds();
                Scanner.Yara = YaraEngine.LoadFromDirectories(RempartPaths.SignatureDirectories());
                if (!Scanner.Brain.IsLoaded)
                {
                    Scanner.Brain = Rempart.Core.Engine.Ml.ProgramBrain.LoadEmbedded();
                    Scanner.SignedBrain = Rempart.Core.Engine.Ml.ProgramBrain.LoadSigned();
                }

                Scanner.Trust.Certificates = CertificateBook.Load(RempartPaths.SignatureDirectories());
                Scanner.ClearCache();
                MemoryTrim.AfterLoading();
            }
            catch (Exception ex)
            {
                _emit(new { t = "log", text = "Règles YARA indisponibles pour les sentinelles : " + ex.Message });
            }

            _yaraReady = true;
        }

        public void ReloadSignatures()
        {
            foreach (string dir in RempartPaths.SignatureDirectories())
            {
                _signatures.LoadDirectory(dir);
            }

            _yaraReady = false;
            _ = Task.Run(LoadYara);
        }

        /// <summary>Contrôle local des règles téléchargées : mêmes règles en observation et mêmes confiances que le service.</summary>
        public void ReloadHolds()
        {
            try
            {
                Scanner.Hold = RuleHold.Load(RempartPaths.RuleHoldFile);
            }
            catch (Exception ex)
            {
                _emit(new { t = "log", text = "Contrôle local des règles illisible pour les sentinelles : " + ex.Message });
            }
        }

        /// <summary>Les sentinelles portent aussi les anticorps de la mémoire immunitaire.</summary>
        public void ReloadImmune()
        {
            try
            {
                string dir = Path.Combine(RempartPaths.DataRoot, "Lymphe");
                var settings = JsonFileStore.Load<ImmuneSettings>(Path.Combine(dir, "reglages.json"));
                settings.Normalize();
                var souvenirs = JsonFileStore.Load<List<ImmuneSouvenir>>(Path.Combine(dir, "memoire.json"));
                var tolerances = JsonFileStore.Load<List<ImmuneTolerance>>(Path.Combine(dir, "tolerance.json"));
                Scanner.Immune = ImmuneMatcher.Compile(souvenirs, tolerances, settings);
            }
            catch (Exception ex)
            {
                _emit(new { t = "log", text = "Mémoire immunitaire illisible pour les sentinelles : " + ex.Message });
            }
        }

        private DateTime _officialsUtc;

        public void SetContext(SentinelContext c)
        {
            _context = c;
            MemoryTrim.ReserveMB = c.Plan?.ReserveMB ?? MemoryTrim.DefaultReserveMB;
            if (DateTime.UtcNow - _officialsUtc > TimeSpan.FromMinutes(1))
            {
                _officialsUtc = DateTime.UtcNow;
                Rempart.Core.Engine.Ml.KnownPrograms.Refresh(RempartPaths.OfficialsFile);
            }
        }

        public void SetAntibodies(List<SentinelAntibody> list) => _antibodies = list;

        public IEnumerable<(string Sha256, long Size, string Name)> Antibodies() => _antibodies.Select(a => (a.Sha256, a.Size, a.Name));

        public void FileExamined() => Interlocked.Increment(ref _examined);

        public void FlushExamined()
        {
            long n = Interlocked.Exchange(ref _examined, 0);
            if (n > 0)
            {
                _emit(new { t = "examined", n });
            }
        }

        public void Threat(ScanResult result, string source) => _emit(new
        {
            t = "threat",
            data = new SentinelThreatMessage
            {
                Path = result.Path, Source = source, Sha256 = result.Sha256, ThreatName = result.ThreatName, Score = result.Score, Category = result.Category
            }
        });

        public void Announce(Severity severity, string title, string detail) => _emit(new { t = "announce", severity, title, detail });
    }

    private sealed class EmitLogger : ILogger
    {
        private readonly Action<object> _emit;

        public EmitLogger(Action<object> emit) => _emit = emit;

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Information;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel))
            {
                return;
            }

            try
            {
                _emit(new { t = "log", level = logLevel.ToString(), text = formatter(state, exception) + (exception is null ? "" : " — " + exception.Message) });
            }
            catch
            {
                // sortie fermée
            }
        }
    }
}
