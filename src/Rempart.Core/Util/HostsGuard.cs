namespace Rempart.Core.Util;

/// <summary>
/// Fichier « hosts » : l'annuaire que Windows consulte avant Internet. Un virus y écrit une ligne pour couper les antivirus de leurs mises
/// à jour, ou pour qu'un site connu mène à sa copie.
/// </summary>
public static class HostsGuard
{
    public static string DefaultPath => Path.Combine(Environment.SystemDirectory, "drivers", "etc", "hosts");

    /// <summary>Sites dont personne n'a de raison honnête de couper l'accès (les serveurs de mesure de Microsoft, souvent bloqués exprès, n'y sont pas).</summary>
    public static readonly string[] SecuritySites =
    {
        "abuse.ch", "virustotal.com", "windowsupdate.com", "update.microsoft.com", "wdcp.microsoft.com", "malwarebytes.com", "kaspersky.com", "eset.com", "avast.com", "avg.com",
        "bitdefender.com", "sophos.com", "trendmicro.com", "norton.com", "mcafee.com", "avira.com", "f-secure.com", "drweb.com", "emsisoft.com", "crowdstrike.com", "sentinelone.net",
        "hybrid-analysis.com", "any.run", "nomoreransom.org", "malwaretips.com", "bleepingcomputer.com"
    };

    /// <summary>Sites souvent imités : aucun ne se trouve à une adresse écrite à la main.</summary>
    private static readonly string[] KnownSites =
    {
        "google.com", "google.fr", "gmail.com", "youtube.com", "microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com", "apple.com", "icloud.com", "amazon.com",
        "amazon.fr", "paypal.com", "facebook.com", "instagram.com", "whatsapp.com", "steampowered.com", "steamcommunity.com", "discord.com", "binance.com", "coinbase.com",
        "impots.gouv.fr", "ameli.fr", "laposte.fr", "orange.fr", "free.fr", "sfr.fr", "credit-agricole.fr", "labanquepostale.fr", "mabanque.bnpparibas", "societegenerale.fr",
        "caisse-epargne.fr", "boursobank.com", "boursorama.com", "creditmutuel.fr", "cic.fr", "lcl.fr", "revolut.com"
    };

    /// <summary>Lignes gênantes : site de sécurité coupé ou détourné, ou site connu envoyé à une adresse d'Internet.</summary>
    public static List<(string Site, string Address, bool Security)> Hijacks(string text)
    {
        var found = new List<(string, string, bool)>();
        foreach (string raw in text.Split('\n').Take(200_000))
        {
            string[] parts = raw.Split('#')[0].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            foreach (string site in parts.Skip(1))
            {
                bool security = SecuritySites.Any(s => Belongs(site, s));
                if (security || Engine.CommandLineAnalyzer.IsPublicAddress(parts[0]) && KnownSites.Any(s => Belongs(site, s)))
                {
                    found.Add((site.ToLowerInvariant(), parts[0], security));
                }
            }
        }

        return found;
    }

    private static bool Belongs(string site, string domain) =>
        site.Equals(domain, StringComparison.OrdinalIgnoreCase) || site.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase);
}
