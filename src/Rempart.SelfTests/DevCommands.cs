namespace Rempart.Service.Cli;

/// <summary>Options de mise au point (--selftest, --…-check, --…-audit, mesures) appelées par Program.cs quand Rempart.SelfTests.dll est présent.</summary>
public static class DevCommands
{
    /// <summary>Code de sortie de l'outil demandé, ou null si aucune option d'ici n'est demandée.</summary>
    public static int? Run(string[] args)
    {
        string? ArgValue(string name)
        {
            int i = Array.FindIndex(args, a => a.Equals(name, StringComparison.OrdinalIgnoreCase));
            return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
        }

        if (args.Any(a => a.Equals("--rule-gate-files", StringComparison.OrdinalIgnoreCase)))
        {
            return DevTools.RuleGateFiles();
        }

        if (args.Any(a => a.Equals("--persistence-audit", StringComparison.OrdinalIgnoreCase)))
        {
            return DevTools.PersistenceAudit();
        }

        if (args.Any(a => a.Equals("--command-audit", StringComparison.OrdinalIgnoreCase)))
        {
            return DevTools.CommandAudit();
        }

        if (ArgValue("--judge") is { } judgeFile)
        {
            return DevTools.JudgeCommands(judgeFile);
        }

        if (args.Any(a => a.Equals("--memsig-check", StringComparison.OrdinalIgnoreCase)))
        {
            return DevTools.MemorySignatureCheck();
        }

        if (args.Any(a => a.Equals("--behavior-audit", StringComparison.OrdinalIgnoreCase)))
        {
            return DevTools.BehaviorAudit();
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
            return StoryTests.Check(ArgValue("--replay"));
        }

        if (args.Any(a => a.Equals("--brain-check", StringComparison.OrdinalIgnoreCase)))
        {
            return BrainTests.Check();
        }

        if (args.Any(a => a.Equals("--integrity-check", StringComparison.OrdinalIgnoreCase)))
        {
            return IntegrityTests.Check();
        }

        if (args.Length == 2 && args[0].Equals("--trust-audit", StringComparison.OrdinalIgnoreCase))
        {
            return IntegrityTests.TrustAudit(args[1]);
        }

        if (args.Any(a => a.Equals("--launch-check", StringComparison.OrdinalIgnoreCase)))
        {
            return LaunchTests.Check();
        }

        if (args.Length == 2 && args[0].Equals("--site-names", StringComparison.OrdinalIgnoreCase))
        {
            return GuardianTests.SiteNames(args[1]);
        }

        if (args.Length == 2 && args[0].Equals("--rhythms", StringComparison.OrdinalIgnoreCase))
        {
            return GuardianTests.Rhythms(args[1]);
        }

        if (args.Any(a => a.Equals("--tools-check", StringComparison.OrdinalIgnoreCase)))
        {
            return ToolTests.Check();
        }

        if (args.Any(a => a.Equals("--installer-check", StringComparison.OrdinalIgnoreCase)))
        {
            return InstallerTests.Check();
        }

        if (args.Any(a => a.Equals("--companions-check", StringComparison.OrdinalIgnoreCase)))
        {
            return CompanionTests.Check();
        }

        if (args.Length is 2 or 3 && args[0].Equals("--companions-audit", StringComparison.OrdinalIgnoreCase))
        {
            return CompanionTests.Audit(args[1], args.Length == 3 && int.TryParse(args[2], out int floor) ? floor : Rempart.Core.Engine.Investigation.Companions.Minimum);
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
            return DevTools.SentinelBench(
                Enum.TryParse(ArgValue("--mode"), ignoreCase: true, out Rempart.Core.Models.SentinelMode mode) ? mode : Rempart.Core.Models.SentinelMode.Homeostasie,
                int.TryParse(ArgValue("--seconds"), out int seconds) ? seconds : 60,
                ArgValue("--folder"),
                args.Any(a => a.Equals("--ignore-load", StringComparison.OrdinalIgnoreCase)), ArgValue("--plan"));
        }

        if (args.Any(a => a.Equals("--yara-stats", StringComparison.OrdinalIgnoreCase)))
        {
            return DevTools.YaraStats(ArgValue("--profile"));
        }

        if (ArgValue("--ml-score") is { } mlInput && ArgValue("--model") is { } mlModel)
        {
            return DevTools.MlScore(mlInput, mlModel, ArgValue("--out") ?? "ml-scores.txt", args.Contains("--explain"));
        }

        if (ArgValue("--box") is { } boxPath)
        {
            return DevTools.Box(boxPath, ArgValue("--raw"));
        }

        if (ArgValue("--inno") is { } innoFolder)
        {
            string[] slice = (ArgValue("--shard") ?? "0/1").Split('/');
            return DevTools.InnoCards(innoFolder, ArgValue("--out"), int.Parse(slice[0]), int.Parse(slice[1]));
        }

        if (ArgValue("--ml-box-features") is { } mlFolder)
        {
            string[] slice = (ArgValue("--shard") ?? "0/1").Split('/');
            return DevTools.MlBoxFeatures(mlFolder, ArgValue("--out") ?? "ml-features.bin", int.Parse(slice[0]), int.Parse(slice[1]));
        }

        if (ArgValue("--ml-features") is { } mlList)
        {
            return DevTools.MlFeatures(mlList, ArgValue("--out") ?? "ml-features.bin");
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
            return DevTools.SelfTest();
        }

        return null;
    }
}
