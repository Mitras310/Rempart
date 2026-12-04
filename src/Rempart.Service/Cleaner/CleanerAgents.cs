using System.Text.Json;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.Service.Agents;

namespace Rempart.Service.Cleaner;

/// <summary>Un ordre pour un agent nettoyeur : l'opération et ses données.</summary>
internal sealed class CleanerOrder
{
    public string Op { get; set; } = "";
    public JsonElement Data { get; set; }

    public static CleanerOrder Of(string op, object data) => new() { Op = op, Data = IpcProtocol.ToElement(data) };
}

internal sealed class PhantomsJob
{
    public List<InstalledApp> Apps { get; set; } = new();
}

internal sealed class InspectJob
{
    public string Path { get; set; } = "";
}

internal sealed class VaultJob
{
    public string? Id { get; set; }
    public bool ExpiredOnly { get; set; }
}

internal sealed class VaultPurgeResult
{
    public int Entries { get; set; }
    public long Bytes { get; set; }
}

/// <summary>Les travaux des quatre agents nettoyeurs (Limier, Spectre, Balayeur, Faucheuse).</summary>
internal static class CleanerAgents
{
    public static void Register()
    {
        AgentWork.Register("limier", (input, report, ct) =>
        {
            var o = Read<CleanerOrder>(input);
            return o.Op switch
            {
                "hunt" => Limier.Hunt(Read<LimierJob>(o.Data), report, ct),
                _ => throw new InvalidOperationException("Ordre inconnu pour Limier : " + o.Op)
            };
        });

        AgentWork.Register("spectre", (input, report, ct) =>
        {
            var o = Read<CleanerOrder>(input);
            return o.Op switch
            {
                "inspect" => Spectre.Inspect(Read<InspectJob>(o.Data).Path),
                "phantoms" => Spectre.Phantoms(Read<PhantomsJob>(o.Data).Apps, report, ct),
                _ => throw new InvalidOperationException("Ordre inconnu pour Spectre : " + o.Op)
            };
        });

        AgentWork.Register("balayeur", (input, report, ct) =>
        {
            var o = Read<CleanerOrder>(input);
            return o.Op switch
            {
                "scan" => Balayeur.Scan(Read<JunkScanJob>(o.Data), report, ct),
                "clean" => Balayeur.Clean(Read<JunkCleanJob>(o.Data), report, ct),
                _ => throw new InvalidOperationException("Ordre inconnu pour Balayeur : " + o.Op)
            };
        });

        AgentWork.Register("faucheuse", (input, report, ct) =>
        {
            var o = Read<CleanerOrder>(input);
            switch (o.Op)
            {
                case "remove":
                    return Faucheuse.Remove(Read<FaucheuseJob>(o.Data), report, ct);
                case "force":
                    return Faucheuse.Force(Read<ForceJob>(o.Data), report, ct);
                case "uninstall":
                    return Faucheuse.Uninstall(Read<UninstallJob>(o.Data), report, ct);
                case "vault-restore":
                    return Vault.Restore(Read<VaultJob>(o.Data).Id ?? "", report);
                case "vault-purge":
                {
                    var j = Read<VaultJob>(o.Data);
                    var (entries, bytes) = Vault.Purge(j.Id, j.ExpiredOnly);
                    return new VaultPurgeResult { Entries = entries, Bytes = bytes };
                }

                default:
                    throw new InvalidOperationException("Ordre inconnu pour la Faucheuse : " + o.Op);
            }
        });
    }

    private static T Read<T>(JsonElement e) where T : new() =>
        e.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null ? new T() : e.Deserialize<T>(IpcProtocol.Json) ?? new T();
}
