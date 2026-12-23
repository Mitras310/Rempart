namespace Rempart.Core.Engine;

/// <summary>
/// Avant de chiffrer un ordinateur, les rançongiciels arrêtent tous les antivirus qu'ils connaissent, pas seulement celui de Windows
/// (rapports ESET et Red Canary 2026 sur les « EDR killers »). Un logiciel honnête ne touche qu'à lui-même.
/// </summary>
public static partial class ToolAbuse
{
    /// <summary>Services et programmes des principaux antivirus, par éditeur.</summary>
    private static readonly (string Vendor, string[] Names)[] OtherAntivirus = new (string, string)[]
    {
        ("Kaspersky", "avp{~}|avpui{~}|klna{~}gent|kavfs{~}|kavfswp{~}"),
        ("Bitdefender", "bdag{~}ent|vsse{~}rv|bdservice{~}host|bdred{~}line|epsecurity{~}service|epprotected{~}service"),
        ("ESET", "ekr{~}n|egu{~}i|eguipr{~}oxy|eset {~}service"),
        ("Avast / AVG", "avast{~}svc|avast{~}ui|avast! {~}antivirus|avgs{~}vc|avgu{~}i|avgids{~}agent|avg {~}antivirus"),
        ("Avira", "avgu{~}ard|avgn{~}t|avira.service{~}host|avira {~}service host"),
        ("McAfee", "mcshi{~}eld|mfem{~}ms|mfevt{~}ps|mas{~}vc|macmn{~}svc|mfee{~}sp|mfew{~}c"),
        ("Norton / Symantec", "ccsvc{~}hst|nortonsec{~}urity|sepmaster{~}service|smc{~}gui|rtvs{~}can|ccevt{~}mgr"),
        ("Sophos", "savserv{~}ice|hmpale{~}rt|sophosfile{~}scanner|sophosheal{~}th|sntpserv{~}ice|sophos endpoint {~}defense service|sophosnt{~}pservice"),
        ("Trend Micro", "ntrts{~}can|tmlis{~}ten|pccnt{~}mon|tmcc{~}sf|coreservice{~}shell"),
        ("Malwarebytes", "mbamser{~}vice|mbamt{~}ray|mbendpoint{~}agent"),
        ("F-Secure", "fshos{~}ter32|fsho{~}ster|fsav{~}32"),
        ("Panda", "psanh{~}ost|pavfn{~}svr|psuaser{~}vice"),
        ("Comodo", "cmdag{~}ent|cav{~}wp"),
        ("Emsisoft", "a2ser{~}vice|a2gu{~}ard"),
        ("Dr.Web", "dwser{~}vice|dwen{~}gine|drweb{~}avservice"),
        ("Webroot", "wrs{~}a|wrs{~}vc"),
        ("CrowdStrike", "csfalcon{~}service|csag{~}ent|csfalcon{~}container"),
        ("SentinelOne", "sentinel{~}agent|sentinel{~}servicehost|sentinel{~}staticengine"),
        ("Carbon Black", "cbdef{~}ense|repm{~}gr|carbon{~}black"),
        ("Cylance", "cylance{~}svc|cylance{~}ui"),
        ("Elastic", "elastic-{~}endpoint|elastic {~}endpoint"),
        ("Huorong", "hipsdae{~}mon|hipst{~}ray|usysd{~}iag|wsct{~}rl"),
        ("Qihoo 360", "zhudong{~}fangyu|360t{~}ray|360s{~}d|360r{~}p"),
        ("Tencent", "qqpc{~}rtp|qqpct{~}ray")
    }.Select(v => (v.Item1, U(v.Item2).Split('|'))).ToArray();

    /// <summary>Antivirus d'autres éditeurs désignés dans cette commande.</summary>
    private static List<string> OthersNamed(Ctx c)
    {
        var words = c.Args.SelectMany(a => a.Split(',', '=')).Select(a => a.Trim('"', '\'', '*', ' ').ToLowerInvariant())
            .Select(a => a.EndsWith(".exe", StringComparison.Ordinal) ? a[..^4] : a).Where(a => a.Length > 2).ToHashSet();
        return OtherAntivirus.Where(v => v.Names.Any(words.Contains)).Select(v => v.Vendor).ToList();
    }

    /// <summary>
    /// Arrêt de l'antivirus d'un autre éditeur : question (son programme de désinstallation peut le faire). Plusieurs éditeurs dans la même
    /// commande : aucune raison honnête.
    /// </summary>
    private static ToolHit? OtherAntivirusStop(Ctx c) => OthersNamed(c) switch
    {
        { Count: 0 } => null,
        { Count: 1 } one => Ask("Security.Other{~}Antivirus", 65, $"une commande arrête l'antivirus {one[0]} : c'est ce que fait un rançongiciel avant de chiffrer. Acceptez seulement si vous êtes en train de le désinstaller"),
        var many => Bad("Security.Many{~}Antivirus", $"une seule commande arrête plusieurs antivirus ({string.Join(", ", many.Take(4))}) : préparation d'un rançongiciel", 92)
    };

    /// <summary>Outils faits pour aveugler ou éteindre un antivirus : aucun usage honnête sur un ordinateur personnel.</summary>
    private static readonly HashSet<string> Blinders = new(U("edrsil{~}encer|edrkill{~}shifter|edrsand{~}blast|auk{~}ill|backst{~}ab|killdef{~}ender|killdef{~}enderbof|edrki{~}ller|avki{~}ller|edr-fre{~}eze|edrfre{~}eze|edrpr{~}ison|defend{~}not|defendnot-lo{~}ader|nodefen{~}der|terminato{~}r_edr|spybo{~}y|realblindin{~}gedr|edrstart{~}uphinder").Split('|'),
        StringComparer.OrdinalIgnoreCase);

    /// <summary>Anti-rootkits d'experts, honnêtes mais capables d'arrêter n'importe quoi : les pirates s'en servent tels quels.</summary>
    private static readonly HashSet<string> Surgeons = new(U("gme{~}r|pchun{~}ter|pchunt{~}er64|pchunt{~}er32|hrsw{~}ord|powert{~}ool|powertoo{~}l64|xuet{~}r|iobitunloc{~}ker|yda{~}rk|openar{~}k|openark{~}64").Split('|'),
        StringComparer.OrdinalIgnoreCase);

    private static ToolHit? SecurityKiller(string name, Ctx c)
    {
        if (Blinders.Contains(name))
        {
            return Bad("Security.Edr{~}Killer", $"« {name} » est un outil fait pour éteindre ou aveugler les antivirus", 90);
        }

        if (!Surgeons.Contains(name))
        {
            return null;
        }

        // Ouvert à la main depuis l'Explorateur : un expert répare un PC. Lancé par une commande ou un script : quelqu'un d'autre agit.
        bool byScript = Shells.Contains(ToolName(c.Parent)) || c.Parent.ToLowerInvariant() is "wscript.exe" or "cscript.exe" or "mshta.exe" or "psexesvc.exe" or "wmiprvse.exe";
        string text = $"« {name} » peut arrêter n'importe quel programme, antivirus compris";
        return byScript ? Ask("Security.Kernel{~}Tool", 65, text + ", et il est lancé par une commande : méthode courante des rançongiciels") : Note("Security.Kernel{~}Tool", 40, text);
    }
}
