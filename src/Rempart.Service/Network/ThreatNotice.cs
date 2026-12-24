using Rempart.Core.Models;

namespace Rempart.Service.Network;

/// <summary>
/// Ce que le pare-feu annonce à l'écran. Un refus ordinaire (une règle à vous, un mode, une porte fermée) reste dans le journal ;
/// une menace, elle, se dit : adresse connue pour servir à des virus, programme privé d'Internet par Rempart, canal de virus.
/// </summary>
internal static class ThreatNotice
{
    /// <summary>Filtre posé contre une adresse connue pour servir à des virus (listes de Rempart, mémoire immunitaire).</summary>
    public const string DangerousAddress = "menace:adresse";

    /// <summary>Filtre posé contre un programme que Rempart a privé d'Internet.</summary>
    public const string CutProgram = "menace:coupure";

    private const string Nothing = " Rien n'est passé.";

    /// <summary>Vrai si ce refus vient d'une menace, et pas d'un choix de réglage.</summary>
    public static bool IsThreat(PlannedFilter filter) => filter.Source == FilterSource.Threat || IsThreatChannel(filter);

    private static bool IsThreatChannel(PlannedFilter filter) =>
        filter.Source == FilterSource.Protection && filter.Outgoing && FirewallCatalog.IsThreatChannel(filter.RuleId);

    /// <summary>
    /// Filtre posé hors de la page « Pare-feu » (adresses dangereuses, programmes coupés, blocages demandés par l'utilisateur),
    /// décrit comme les autres : sans cela, ces refus-là n'apparaissaient nulle part.
    /// </summary>
    public static PlannedFilter Describe(bool program, bool outgoing, bool yours) => new()
    {
        Outgoing = outgoing,
        V6 = false,
        Action = NetAction.Block,
        Source = !yours ? FilterSource.Threat : program ? FilterSource.App : FilterSource.Rule,
        RuleId = yours ? "" : program ? CutProgram : DangerousAddress,
        Reason = (yours, program) switch
        {
            (true, true) => "Programme bloqué par vous",
            (true, false) => "Adresse bloquée par vous",
            (false, true) => "Programme privé d'Internet par Rempart",
            _ => "Adresse connue pour servir à des virus"
        }
    };

    /// <summary>Message à montrer, ou null si ce refus n'a pas à déranger.</summary>
    public static FirewallNotice? For(PlannedFilter filter, bool incoming, string path, string remote, int port, TrustLevel trust)
    {
        if (!IsThreat(filter))
        {
            return null;
        }

        string where = port > 0 ? $"{remote}:{port}" : remote;
        if (filter.RuleId == CutProgram)
        {
            // Ce qui voulait entrer chez un programme déjà coupé n'apprend rien de plus : le journal suffit.
            return incoming ? null : Notice("Programme privé d'Internet", path,
                $"Il a voulu joindre {where}." + Nothing,
                "Rempart lui a coupé le réseau parce qu'il l'a trouvé dangereux ou suspect.");
        }

        if (filter.RuleId == DangerousAddress)
        {
            return incoming
                ? Notice("Connexion dangereuse bloquée", path, $"{remote} a voulu entrer sur ce PC." + Nothing, "Cette adresse est connue pour servir à des virus.")
                : Notice("Connexion dangereuse bloquée", path, $"Il a voulu joindre {where}, une adresse connue pour servir à des virus." + Nothing,
                    trust is TrustLevel.Signed or TrustLevel.Microsoft
                        ? "Ce programme est signé : un site, une publicité ou une extension a pu demander cette connexion."
                        : "Ce programme n'est pas signé : si vous ne le connaissez pas, analysez-le avec Rempart.");
        }

        return Notice("Connexion suspecte bloquée", path, filter.RuleId switch
        {
            "c2-ports" => $"Il a voulu joindre {where}, par un port habituel des outils de prise de contrôle.",
            "mining" => $"Il a voulu joindre {where}, comme un programme qui fabrique de la cryptomonnaie.",
            "smtp" => $"Il a voulu envoyer des courriels lui-même ({where}), comme un virus qui diffuse du spam.",
            "tor" => $"Il a voulu passer par le réseau Tor ({where}), souvent utilisé par les virus pour se cacher.",
            _ => $"Il a voulu joindre {where}, par un canal souvent utilisé par les virus."
        } + Nothing, filter.Reason + ".");
    }

    /// <summary>Temps de silence après une notification, pour un même programme et une même raison.</summary>
    public static TimeSpan Quiet(TrustLevel trust) => trust is TrustLevel.Signed or TrustLevel.Microsoft ? TimeSpan.FromHours(24) : TimeSpan.FromHours(1);

    /// <summary>Balayage de ports : l'adresse qui frappe à toutes les portes vient d'être bloquée.</summary>
    public static FirewallNotice Scan(string address, int ports) =>
        Notice("Balayage de ports bloqué", "", $"Cette adresse a frappé à {ports} portes de ce PC en moins d'une minute. Elle est bloquée pendant une heure.",
            "C'est souvent le début d'une tentative d'intrusion.", target: address);

    /// <summary>Le pare-feu n'a rien pu bloquer : le dire clairement, sans laisser croire que c'est réglé.</summary>
    public static FirewallNotice Passing(string path, string remote) =>
        Notice("Connexion dangereuse en cours", path, $"Il communique avec {remote}, une adresse connue pour servir à des virus.",
            "Le pare-feu de Rempart n'est pas disponible : cette connexion n'a pas été bloquée.", blocked: false);

    /// <summary>Avis du gardien du réseau pendant qu'il observe : rien n'est arrêté, mais l'utilisateur est prévenu.</summary>
    public static FirewallNotice Observed(string path) =>
        Notice("Programme suspect sur le réseau", path, "Rempart n'a rien arrêté : vérifiez si vous connaissez ce programme.",
            "Le gardien du réseau est encore en observation. Le détail est dans l'activité.", blocked: false);

    private static FirewallNotice Notice(string title, string path, string text, string detail, bool blocked = true, string target = "") => new()
    {
        Title = title, Path = path, Target = target.Length > 0 ? target : path.Length > 0 ? Path.GetFileName(path) : "Windows", Text = text, Detail = detail,
        Threat = true, Blocked = blocked
    };
}
