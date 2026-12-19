using System.Collections.Frozen;

namespace Rempart.Core.Engine.Ml;

/// <summary>
/// Programmes officiels que le modèle de détection prend pour des virus parce qu'ils n'ont pas de signature et une allure
/// inhabituelle (tout petits outils, programmes Python emballés). Chaque empreinte est celle que l'éditeur ou un catalogue public
/// publie pour le fichier d'origine : elle ne vaut que pour ce fichier exact, un seul octet changé et le modèle juge de nouveau.
/// Seul l'avis du modèle est laissé de côté : signatures de virus, règles et surveillance du comportement s'appliquent toujours.
/// </summary>
public static class KnownPrograms
{
    private static readonly FrozenSet<string> Official = new[]
    {
        "2e67d5e7d96aec62a9dda4c0259167a44908af863c2b3af2a019723205abba9e", // winget-pkgs, InstallerSha256
        "75e06ac5b7c1adb01ab994633466685e3dcef31d635eba1734fe16c7893ffe12", // Scoop, dépôt Extras
        "44c35d3c90744584a6cccfd62bbc3bb07bc921007b71dc0df936ebaa729309cd", // version publiée sur GitHub, empreinte donnée par GitHub
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>Ce fichier est-il, à l'octet près, un programme officiel connu ?</summary>
    public static bool IsOfficial(string? sha256) => sha256 is { Length: 64 } && Official.Contains(sha256);
}
