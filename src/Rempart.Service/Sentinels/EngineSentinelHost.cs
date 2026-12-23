using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Adapting;
using Rempart.Core.Models;
using Rempart.Core.Services;
using Rempart.Core.Util;

namespace Rempart.Service.Sentinels;

/// <summary>Relie la colonie de sentinelles au service de protection.</summary>
internal sealed class EngineSentinelHost : ISentinelHost
{
    private readonly ProtectionEngine _engine;

    public EngineSentinelHost(ProtectionEngine engine)
    {
        _engine = engine;
        Log = engine.LoggerFactory.CreateLogger<SentinelColony>();
    }

    public ScanEngine Scanner => _engine.Scanner;
    public ExclusionManager Exclusions => _engine.Exclusions;
    public ScanOptions Options => _engine.CurrentScanOptions();
    public ILogger Log { get; }
    public string DataFolder => RempartPaths.DataRoot;
    public bool Busy => _engine.Scans.Current is not null;
    public AdaptationPlan? Plan => _engine.Adaptation.Plan;
    public bool RemovableAllowed => _engine.Settings.ScanRemovableDrives;

    public ulong? Knowledge
    {
        get
        {
            if (!_engine.YaraReady)
            {
                return null;
            }

            var o = Options;
            // Version exacte du moteur, règles, signatures, sensibilité : si l'un change, tout mérite d'être ré-examiné.
            string text = $"{typeof(ScanEngine).Module.ModuleVersionId}|{_engine.TotalRuleCount}|{_engine.Signatures.Count}|" +
                          $"{_engine.Stats.LastSignatureUpdateUtc:O}|{o.MaliciousThreshold}|{o.SuspiciousThreshold}|{o.ScanArchives}|{o.MaxFileSizeBytes}|" +
                          $"{(o.UseBrain && _engine.Scanner.Brain.IsLoaded ? _engine.Scanner.Brain.Version + "+" + _engine.Scanner.SignedBrain.Version : "-")}|{_engine.Trust.Certificates.RevokedCount}";
            ulong hash = BitConverter.ToUInt64(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
            return hash == 0 ? 1 : hash;
        }
    }

    public IEnumerable<(string Sha256, long Size, string Name)> Antibodies() =>
        _engine.Quarantine.List().Where(q => q.Score >= 90 && q.Size > 0 && !string.IsNullOrEmpty(q.Sha256))
            .Select(q => (q.Sha256!, q.Size, q.ThreatName));

    public void FileExamined() => _engine.IncrementFilesScanned();

    public void Threat(ScanResult result, string source) => _engine.Response.HandleFileThreat(result, null, source);

    public void Announce(Severity severity, string title, string detail) =>
        _engine.Activity.Publish(new ActivityEvent { Kind = ActivityKind.Detection, Severity = severity, Title = title, Detail = detail });
}
