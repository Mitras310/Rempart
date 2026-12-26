using Rempart.Core.Engine.Ml;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>
/// Centre de décision : ce qu'un ensemble d'indices permet de faire, avant les réductions de confiance (signature,
/// emplacement protégé).
/// <para>
/// Règle du témoin unique : un indice marqué <see cref="ThreatFinding.NeedsWitness"/> (avis du modèle de détection sous son
/// palier « quasi certain », ou contenu d'une boîte jugé ainsi) peut porter un fichier jusqu'à « suspect » — alerte, et
/// lancement mis en pause en attendant votre décision — mais pas jusqu'à « malveillant » (quarantaine automatique) sans un
/// second indice indépendant d'au moins <see cref="WitnessMinimum"/> points. Le contexte (emplacement à risque, marque du Web)
/// n'en est pas un : un logiciel honnête téléchargé l'a aussi.
/// </para>
/// <para>
/// Pourquoi : le palier « malveillant » du modèle est réglé à 0,01 % de fausses alertes, mais le programme sain le mieux noté
/// d'un PC de réglage arrive juste en dessous. Zéro fausse alerte aujourd'hui, presque aucune marge : une quarantaine sur ce
/// seul avis serait un pari. Le palier « quasi certain » est réglé, lui, avec une marge mesurée au-dessus de ce programme.
/// </para>
/// </summary>
public static class DecisionCenter
{
    /// <summary>Points d'indices indépendants qui suffisent à confirmer un témoin unique.</summary>
    public const int WitnessMinimum = 25;

    public static bool IsContext(ThreatFinding f) => f.RuleId.StartsWith("CTX.", StringComparison.Ordinal);

    /// <summary>Points des indices indépendants des témoins uniques (contexte exclu).</summary>
    public static int Corroboration(IEnumerable<ThreatFinding> findings) =>
        findings.Where(f => !f.NeedsWitness && !IsContext(f)).Sum(f => f.Score);

    /// <summary>Vrai si le verdict ne reposerait que sur des témoins uniques (aucun second indice suffisant).</summary>
    public static bool IsLoneWitness(IReadOnlyCollection<ThreatFinding> findings) =>
        findings.Any(f => f.NeedsWitness && f.Score > 0) && Corroboration(findings) < WitnessMinimum;

    /// <summary>
    /// Désaccord entre le modèle et sa version d'avant : l'avis le plus sévère revient dès qu'un second indice indépendant suffisant
    /// l'appuie (signature cassée, règle, contenu suspect ; pas les données ajoutées à la fin du fichier, que tous les installateurs ont).
    /// Il vaut alors « suspect » : assez pour alerter et poser la question. Rend vrai si l'avis sévère est retenu.
    /// </summary>
    public static bool Settle(List<ThreatFinding> findings, ProgramBrain brain, BrainVerdict dissent)
    {
        if (Corroboration(findings.Where(f => f.RuleId is not (ProgramBrain.RuleId or "PE.OVERLAY"))) < WitnessMinimum || brain.ToFinding(dissent) is not { } severe)
        {
            return false;
        }

        findings.RemoveAll(f => f.RuleId == ProgramBrain.RuleId);
        findings.Add(new ThreatFinding(severe.RuleId, severe.Name, severe.Category, brain.Settings.Suspicious.Score, severe.Description) { NeedsWitness = true });
        return true;
    }

    /// <summary>
    /// Témoin unique : l'avis « malveillant » du modèle compte comme un avis « suspect » (<paramref name="suspectScore"/>
    /// points), avec une phrase qui le dit. Rend vrai si un avis a été ramené.
    /// </summary>
    public static bool HoldBrain(List<ThreatFinding> findings, int suspectScore)
    {
        bool held = false;
        for (int i = 0; i < findings.Count && suspectScore > 0; i++)
        {
            var f = findings[i];
            if (f.NeedsWitness && f.RuleId is ProgramBrain.RuleId or ProgramBrain.SignedRuleId && f.Score > suspectScore)
            {
                findings[i] = new ThreatFinding(f.RuleId, f.Name, f.Category, suspectScore, f.Description) { NeedsWitness = true };
                held = true;
            }
        }

        return held;
    }

    /// <summary>Points heuristiques gardés pour que le total reste sous le seuil de quarantaine.</summary>
    public static int CapBelowQuarantine(int definitive, int heuristic, int maliciousThreshold) =>
        definitive + heuristic < maliciousThreshold ? heuristic : Math.Max(0, maliciousThreshold - 1 - definitive);

    /// <summary>Ajoute, une seule fois, la phrase qui explique la retenue au témoin unique le plus fort.</summary>
    public static void Explain(List<ThreatFinding> findings)
    {
        int index = -1;
        for (int i = 0; i < findings.Count; i++)
        {
            if (findings[i].NeedsWitness && (index < 0 || findings[i].Score > findings[index].Score))
            {
                index = i;
            }
        }

        if (index >= 0 && !findings[index].Description.Contains(ProgramBrain.WitnessNote, StringComparison.Ordinal))
        {
            var f = findings[index];
            findings[index] = new ThreatFinding(f.RuleId, f.Name, f.Category, f.Score, f.Description + " · " + ProgramBrain.WitnessNote)
            {
                NeedsWitness = true
            };
        }
    }
}
