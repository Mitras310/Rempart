﻿using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Rempart.Core.Util;
using Rempart.Service;
using Rempart.Service.Cli;
using Rempart.Service.Core;

// ------------------------------------------------------------------ Bac à sable des scripts (programme isolé, voir ScriptSandbox)
if (args.Length > 0 && args[0].Equals("--script-emulate", StringComparison.OrdinalIgnoreCase))
{
    return Rempart.Core.Engine.Scripts.ScriptEmulator.RunChild();
}

// ------------------------------------------------------------------ Outils en ligne de commande
string? ArgValue(string name)
{
    int i = Array.FindIndex(args, a => a.Equals(name, StringComparison.OrdinalIgnoreCase));
    return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
}

// ------------------------------------------------------------------ Agents (programmes forgés : RempartDendra.exe…)
Rempart.Service.Immune.ImmuneAgents.Register();
Rempart.Service.Cleaner.CleanerAgents.Register();
if (ArgValue("--agent") is { } agentId)
{
    return Rempart.Service.Agents.AgentRuntime.Run(agentId, int.TryParse(ArgValue("--parent"), out int parentPid) ? parentPid : 0);
}

// Paquet de version : agents forgés à côté du lanceur avant la signature (scripts\package-release.ps1).
if (args.Any(a => a.Equals("--forge-agents", StringComparison.OrdinalIgnoreCase)))
{
    return Rempart.Service.Agents.AgentForge.ForgeRelease(ArgValue("--dir") ?? AppContext.BaseDirectory, Console.WriteLine);
}

// Les scripts JavaScript sont exécutés au bac à sable dans un programme à part (service comme outils).
Rempart.Service.Core.ScriptSandbox.Install();

CliTools.ExtraSignatureDirectory = ArgValue("--sigdir");
CliTools.DisableYara = args.Any(a => a.Equals("--no-yara", StringComparison.OrdinalIgnoreCase));
CliTools.DisableBrain = args.Any(a => a.Equals("--no-brain", StringComparison.OrdinalIgnoreCase));
CliTools.BrainModel = ArgValue("--brain-model");
CliTools.FileLimit = int.TryParse(ArgValue("--limit"), out int limit) ? limit : 0;
CliTools.ScoresOut = ArgValue("--scores-out");
CliTools.Shard = ArgValue("--shard");
CliTools.Sensitivity = ArgValue("--sensitivity")?.ToLowerInvariant() switch
{
    "high" or "elevee" or "élevée" => Rempart.Core.Models.Sensitivity.High,
    "maximum" or "max" or "maximale" => Rempart.Core.Models.Sensitivity.Maximum,
    _ => Rempart.Core.Models.Sensitivity.Standard
};

if (args.Any(a => a.Equals("--update-certificates", StringComparison.OrdinalIgnoreCase)))
{
    return CliTools.UpdateCertificates(ArgValue("--out"));
}

if (args.Any(a => a.Equals("--update-signatures", StringComparison.OrdinalIgnoreCase)))
{
    return CliTools.UpdateSignatures(ArgValue("--out"), ArgValue("--abusech-key"));
}

if (args.Any(a => a.Equals("--script-explain", StringComparison.OrdinalIgnoreCase)))
{
    return CliTools.ScriptExplain(ArgValue("--script-explain"));
}

if (args.Any(a => a.Equals("--web-check", StringComparison.OrdinalIgnoreCase)))
{
    return CliTools.WebCheck(ArgValue("--web-check"));
}

if (args.Any(a => a.Equals("--inspect", StringComparison.OrdinalIgnoreCase)))
{
    return CliTools.Inspect(ArgValue("--inspect"));
}

if (args.Any(a => a.Equals("--rule-gate-files", StringComparison.OrdinalIgnoreCase)))
{
    return CliTools.RuleGateFiles();
}

if (args.Any(a => a.Equals("--persistence-audit", StringComparison.OrdinalIgnoreCase)))
{
    return CliTools.PersistenceAudit();
}

if (args.Any(a => a.Equals("--command-audit", StringComparison.OrdinalIgnoreCase)))
{
    return CliTools.CommandAudit();
}

if (ArgValue("--judge") is { } judgeFile)
{
    return CliTools.JudgeCommands(judgeFile);
}

if (args.Any(a => a.Equals("--memsig-check", StringComparison.OrdinalIgnoreCase)))
{
    return CliTools.MemorySignatureCheck();
}

if (args.Any(a => a.Equals("--behavior-audit", StringComparison.OrdinalIgnoreCase)))
{
    return CliTools.BehaviorAudit();
}

if (args.Any(a => a.Equals("--monitor-check", StringComparison.OrdinalIgnoreCase)))
{
    return MonitorTests.Check();
}

if (args.Any(a => a.Equals("--cleaner-audit", StringComparison.OrdinalIgnoreCase)))
{
    return CleanerImmuneTests.Audit(ArgValue("--app"), args.Any(a => a.Equals("--junk", StringComparison.OrdinalIgnoreCase)));
}

if (args.Any(a => a.Equals("--story-check", StringComparison.OrdinalIgnoreCase)))
{
    return Rempart.Service.Cli.StoryTests.Check(ArgValue("--replay"));
}

if (args.Any(a => a.Equals("--brain-check", StringComparison.OrdinalIgnoreCase)))
{
    return Rempart.Service.Cli.BrainTests.Check();
}

if (args.Any(a => a.Equals("--integrity-check", StringComparison.OrdinalIgnoreCase)))
{
    return Rempart.Service.Cli.IntegrityTests.Check();
}

if (args.Length == 2 && args[0].Equals("--trust-audit", StringComparison.OrdinalIgnoreCase))
{
    return Rempart.Service.Cli.IntegrityTests.TrustAudit(args[1]);
}

if (args.Any(a => a.Equals("--launch-check", StringComparison.OrdinalIgnoreCase)))
{
    return LaunchTests.Check();
}

if (args.Length == 2 && args[0].Equals("--site-names", StringComparison.OrdinalIgnoreCase))
{
    return Rempart.Service.Cli.GuardianTests.SiteNames(args[1]);
}

if (args.Length == 2 && args[0].Equals("--rhythms", StringComparison.OrdinalIgnoreCase))
{
    return Rempart.Service.Cli.GuardianTests.Rhythms(args[1]);
}

if (args.Any(a => a.Equals("--tools-check", StringComparison.OrdinalIgnoreCase)))
{
    return Rempart.Service.Cli.ToolTests.Check();
}

if (args.Any(a => a.Equals("--installer-check", StringComparison.OrdinalIgnoreCase)))
{
    return Rempart.Service.Cli.InstallerTests.Check();
}

if (args.Any(a => a.Equals("--companions-check", StringComparison.OrdinalIgnoreCase)))
{
    return Rempart.Service.Cli.CompanionTests.Check();
}

if (args.Length is 2 or 3 && args[0].Equals("--companions-audit", StringComparison.OrdinalIgnoreCase))
{
    return Rempart.Service.Cli.CompanionTests.Audit(args[1], args.Length == 3 && int.TryParse(args[2], out int floor) ? floor : Rempart.Core.Engine.Investigation.Companions.Minimum);
}

if (args.Any(a => a.Equals("--guardian-check", StringComparison.OrdinalIgnoreCase)))
{
    return GuardianTests.Check();
}

if (args.Any(a => a.Equals("--family-check", StringComparison.OrdinalIgnoreCase)))
{
    return FamilyPauseTests.Check();
}

if (args.Any(a => a.Equals("--firewall-check", StringComparison.OrdinalIgnoreCase)))
{
    return FirewallTests.Check();
}

if (args.Any(a => a.Equals("--sentinel-bench", StringComparison.OrdinalIgnoreCase)))
{
    return CliTools.SentinelBench(
        Enum.TryParse(ArgValue("--mode"), ignoreCase: true, out Rempart.Core.Models.SentinelMode mode) ? mode : Rempart.Core.Models.SentinelMode.Homeostasie,
        int.TryParse(ArgValue("--seconds"), out int seconds) ? seconds : 60,
        ArgValue("--folder"),
        args.Any(a => a.Equals("--ignore-load", StringComparison.OrdinalIgnoreCase)), ArgValue("--plan"));
}

if (args.Any(a => a.Equals("--yara-stats", StringComparison.OrdinalIgnoreCase)))
{
    return CliTools.YaraStats(ArgValue("--profile"));
}

if (ArgValue("--ml-score") is { } mlInput && ArgValue("--model") is { } mlModel)
{
    return CliTools.MlScore(mlInput, mlModel, ArgValue("--out") ?? "ml-scores.txt", args.Contains("--explain"));
}

if (ArgValue("--box") is { } boxPath)
{
    return CliTools.Box(boxPath, ArgValue("--raw"));
}

if (ArgValue("--inno") is { } innoFolder)
{
    string[] slice = (ArgValue("--shard") ?? "0/1").Split('/');
    return CliTools.InnoCards(innoFolder, ArgValue("--out"), int.Parse(slice[0]), int.Parse(slice[1]));
}

if (ArgValue("--ml-box-features") is { } mlFolder)
{
    string[] slice = (ArgValue("--shard") ?? "0/1").Split('/');
    return CliTools.MlBoxFeatures(mlFolder, ArgValue("--out") ?? "ml-features.bin", int.Parse(slice[0]), int.Parse(slice[1]));
}

if (ArgValue("--ml-features") is { } mlList)
{
    return CliTools.MlFeatures(mlList, ArgValue("--out") ?? "ml-features.bin");
}

int scanIndex = Array.FindIndex(args, a => a.Equals("--scan", StringComparison.OrdinalIgnoreCase));
if (scanIndex >= 0)
{
    if (scanIndex + 1 >= args.Length)
    {
        Console.Error.WriteLine("Usage : Rempart.Service.exe --scan <fichier|dossier> [--all]");
        return 2;
    }

    return CliTools.Scan(args[scanIndex + 1], args.Any(a => a.Equals("--all", StringComparison.OrdinalIgnoreCase)));
}

#if DEBUG
if (ArgValue("--endurance") is { } enduranceFiles)
{
    return EnduranceTools.Files(enduranceFiles, int.TryParse(ArgValue("--seconds"), out int duration) ? duration : 60, int.TryParse(ArgValue("--seed"), out int seed) ? seed : 1,
        int.TryParse(ArgValue("--only"), out int only) ? only : null);
}

if (ArgValue("--yara-digest") is { } digest)
{
    return YaraDigest.Run(digest);
}

if (args.Contains("--regex-weight"))
{
    return MemoryTools.RegexWeight(int.TryParse(ArgValue("--limit"), out int expressions) ? expressions : 300);
}

if (ArgValue("--memory-profile") is { } profiled)
{
    return MemoryTools.Profile(profiled, int.TryParse(ArgValue("--seconds"), out int profiling) ? profiling : 20, int.TryParse(ArgValue("--limit"), out int lanes) ? lanes : 10);
}

if (ArgValue("--endurance-memory") is { } weighed)
{
    return EnduranceTools.Memory(weighed, int.TryParse(ArgValue("--seconds"), out int weighing) ? weighing : 40);
}

if (ArgValue("--endurance-padding") is { } paddedScripts)
{
    return EnduranceTools.Padding(paddedScripts, ArgValue("--shard"), args.Contains("--plain"));
}

if (args.Any(a => a.Equals("--endurance-text", StringComparison.OrdinalIgnoreCase)))
{
    return EnduranceTools.Texts(ArgValue("--shard"));
}
#endif

if (ArgValue("--command-events") is { } events)
{
    return ToolTests.Events(events.Split(';'), ArgValue("--out"));
}

if (ArgValue("--command-coverage") is { } commands)
{
    return ToolTests.Coverage(commands, args.Contains("--detail"));
}

if (ArgValue("--heartbeats") is { } heartbeats)
{
    return GuardianTests.HeartbeatsReplay(heartbeats);
}

if (args.Any(a => a.Equals("--signature-check", StringComparison.OrdinalIgnoreCase)))
{
    return SignatureTests.Check();
}

if (args.Any(a => a.Equals("--selftest", StringComparison.OrdinalIgnoreCase)))
{
    return CliTools.SelfTest();
}

// ------------------------------------------------------------------ Service de protection
// Option mal écrite ou absente de cette version : on s'arrête là. Démarrer une seconde protection à côté de celle du PC par erreur
// lui ferait redéposer ses leurres et surveiller tout le PC (arrivé le 23/12).
if (!Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService() &&
    args.FirstOrDefault(a => a.StartsWith("--", StringComparison.Ordinal) && !a.Equals("--safe-dev", StringComparison.OrdinalIgnoreCase)) is { } unknown)
{
    Console.Error.WriteLine($"Option inconnue ou incomplète : {unknown}. Rien n'a été lancé.");
    return 2;
}

RempartPaths.EnsureCreated();
ProtectionEngine.DisableCanaries = args.Any(a => a.Equals("--safe-dev", StringComparison.OrdinalIgnoreCase));

var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory
});

builder.Services.AddWindowsService(options => options.ServiceName = "Rempart");
if (Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService())
{
    // Le service refuse l'ordre d'arrêt : il ne s'arrête que par une maintenance autorisée ou à l'extinction de Windows.
    builder.Services.AddSingleton<IHostLifetime, Rempart.Service.SelfDefense.FortressLifetime>();
}

builder.Logging.ClearProviders();
builder.Logging.AddProvider(new FileLoggerProvider(RempartPaths.Logs));
if (!Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService())
{
    builder.Logging.AddSimpleConsole(o =>
    {
        o.SingleLine = true;
        o.TimestampFormat = "HH:mm:ss ";
    });
}

builder.Logging.SetMinimumLevel(LogLevel.Information);
builder.Services.AddSingleton<ProtectionEngine>();
builder.Services.AddHostedService<ProtectionWorker>();
builder.Services.Configure<HostOptions>(o => o.ShutdownTimeout = TimeSpan.FromSeconds(15));

await builder.Build().RunAsync();
return 0;
