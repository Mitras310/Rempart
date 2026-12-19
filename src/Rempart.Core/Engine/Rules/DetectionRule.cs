using Rempart.Core.Models;

namespace Rempart.Core.Engine.Rules;

/// <summary>
/// Règle de détection par motifs (format inspiré de YARA, simplifié et sans dépendance).
/// Une règle se déclenche si CHAQUE groupe a au moins un motif trouvé (ET de OU).
/// Pour une règle à un seul groupe, <see cref="MinMatches"/> motifs distincts sont requis.
/// Motifs : texte (insensible à la casse, recherché en ASCII/UTF-8 ET en UTF-16LE) ou « hex:4D5A90 » (octets exacts).
/// Le marqueur « {~} » est retiré au chargement : il casse les chaînes sensibles dans nos propres binaires
/// afin que d'autres antivirus ne prennent pas Rempart lui-même pour une menace.
/// </summary>
public sealed class DetectionRule
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public ThreatCategory Category { get; set; }
    public int Score { get; set; }
    public FileKind Targets { get; set; } = FileKind.Unknown;
    public string Description { get; set; } = "";
    public string[][] Groups { get; set; } = Array.Empty<string[]>();
    public int MinMatches { get; set; } = 1;
    public bool AppliesToCommandLine { get; set; }

    /// <summary>Règle « définitive » (fichier test, outil offensif connu) : non atténuée par une signature valide non-Microsoft.</summary>
    public bool Definitive { get; set; }

    /// <summary>Extensions auxquelles la règle est limitée (ex. « .js ») ; vide = toutes. Ignoré pour les lignes de commande.</summary>
    public string[] Extensions { get; set; } = Array.Empty<string>();

    /// <summary>Extensions exclues (ex. code JavaScript pour une règle propre aux scripts PowerShell).</summary>
    public string[] ExcludedExtensions { get; set; } = Array.Empty<string>();

    /// <summary>
    /// Mots ordinaires qui contiennent par hasard un motif de la règle : ces apparitions-là ne comptent pas, une seule autre suffit.
    /// Aucun de ces mots ne doit en contenir un autre (une apparition serait retranchée deux fois).
    /// </summary>
    public string[] OrdinaryWords { get; set; } = Array.Empty<string>();

    public const string Marker = "{~}";

    public static string Clean(string pattern) => pattern.Replace(Marker, string.Empty, StringComparison.Ordinal);

    public bool AppliesTo(FileKind kind)
    {
        if (Targets == FileKind.Unknown)
        {
            return true;
        }

        return (Targets & kind) != 0;
    }

    /// <summary>Filtre par extension ; un contenu sans extension (AMSI, mémoire) n'est jamais exclu.</summary>
    public bool AppliesToExtension(string? extension)
    {
        if (string.IsNullOrEmpty(extension))
        {
            return Extensions.Length == 0;
        }

        foreach (string e in ExcludedExtensions)
        {
            if (e.Equals(extension, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        if (Extensions.Length == 0)
        {
            return true;
        }

        foreach (string e in Extensions)
        {
            if (e.Equals(extension, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
