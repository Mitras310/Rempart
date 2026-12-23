namespace Rempart.Core.Engine;

/// <summary>
/// Éditeurs de logiciels indésirables : signés, installés de plein gré, mais connus pour ajouter des publicités ou d'autres logiciels.
/// Rempart le dit une fois et laisse choisir ; il ne les retire jamais de lui-même.
/// </summary>
public static class UnwantedPublishers
{
    public const string RuleId = "PUA.PUBLISHER";

    /// <summary>Tout juste assez pour une alerte en sensibilité normale.</summary>
    public const int Score = 50;

    private static readonly Dictionary<string, string> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Global Microtrading PTE. LTD"] = "MediaGet"
    };

    /// <summary>Nom du logiciel, ou null si l'éditeur n'est pas dans la liste.</summary>
    public static string? Find(string? signer) => signer is not null && Known.TryGetValue(signer.Trim(), out string? product) ? product : null;
}
