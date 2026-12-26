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

// Auto-test et mesures de mise au point : dans un fichier à part, absent de la version livrée. Jamais chargé par le service.
string devTools = Path.Combine(AppContext.BaseDirectory, "Rempart.SelfTests.dll");
if (args.Any(a => a.StartsWith("--", StringComparison.Ordinal)) && !Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService() && File.Exists(devTools))
{
    var run = System.Reflection.Assembly.LoadFrom(devTools).GetType("Rempart.Service.Cli.DevCommands", throwOnError: true)!
        .GetMethod("Run")!.CreateDelegate<Func<string[], int?>>();
    if (run(args) is { } done)
    {
        return done;
    }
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
