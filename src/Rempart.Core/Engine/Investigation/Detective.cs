using System.Globalization;

namespace Rempart.Core.Engine.Investigation;

/// <summary>
/// Les angles d'une enquête. Chacun est une piste indépendante des autres : deux indices du même angle se recoupent
/// (deux règles qui lisent le même fichier) et ne valent pas deux témoins.
/// </summary>
public enum Lens
{
    /// <summary>Ce que contient le fichier en cause : règles, modèle de détection, script déplié.</summary>
    Content,

    /// <summary>D'où il vient : Internet, dossier à risque, absence de signature, arrivée récente, lignée.</summary>
    Origin,

    /// <summary>Comment il est lancé : outil de Windows détourné, fenêtre cachée, chaîne de scripts.</summary>
    Execution,

    /// <summary>Ce qu'il fait une fois lancé : injection, persistance, frappe au clavier, accès aux identifiants.</summary>
    Behaviour,

    /// <summary>Ce qu'il fait d'Internet et du réseau local : voir <see cref="NetworkReasoning"/>.</summary>
    Network,
}

/// <summary>Un indice : son angle, son poids (points) et une phrase en clair.</summary>
public sealed record Clue(Lens Lens, int Weight, string Text);

/// <summary>Force d'un alibi.</summary>
public enum AlibiStrength
{
    /// <summary>Affaiblit la seule provenance (fichier présent sur le PC depuis longtemps : ce n'est pas une livraison du jour).</summary>
    Weak = 1,

    /// <summary>Éditeur reconnu ou dossier d'installation : la provenance ne compte plus et la décision s'arrête à l'alerte.</summary>
    Strong = 2,

    /// <summary>Signé par Microsoft, approuvé par l'utilisateur : rien n'est retenu contre lui.</summary>
    Absolute = 3,
}

/// <summary>Une explication honnête qui disculpe (en tout ou partie) le fichier en cause.</summary>
public sealed record Alibi(AlibiStrength Strength, string Text);

/// <summary>Réponse proportionnée, de la plus légère à la plus ferme.</summary>
public enum Ruling
{
    None,
    Watch,
    Alert,

    /// <summary>Mis en pause : réversible, la décision revient à l'utilisateur.</summary>
    Pause,

    /// <summary>Arrêt et quarantaine (réversible depuis la quarantaine).</summary>
    Stop,
}

/// <summary>
/// Dossier d'une enquête : le fichier en cause (programme, bibliothèque chargée par rundll32, script lancé…), ses indices
/// rangés par angle et ses alibis. Immuable une fois jugé : <see cref="With"/> rouvre le dossier avec un fait nouveau.
/// </summary>
public sealed class CaseFile
{
    private readonly List<Clue> _clues = new();
    private readonly List<Alibi> _alibis = new();

    public CaseFile(string subject, string? subjectPath = null, bool running = false)
    {
        Subject = subject;
        SubjectPath = subjectPath;
        Running = running;
    }

    /// <summary>Copie d'un dossier.</summary>
    internal CaseFile(CaseFile other, bool running) : this(other.Subject, other.SubjectPath, running)
    {
        ThreatName = other.ThreatName;
        Doubt = other.Doubt;
        Flawed = other.Flawed;
        _clues.AddRange(other._clues);
        _alibis.AddRange(other._alibis);
    }

    /// <summary>Nom du fichier en cause, tel qu'il est montré.</summary>
    public string Subject { get; }

    /// <summary>Chemin complet du fichier en cause (mis en quarantaine si l'enquête conclut à l'arrêt).</summary>
    public string? SubjectPath { get; }

    /// <summary>Le fichier en cause est en train de s'exécuter : un indice dormant devient un fait.</summary>
    public bool Running { get; }

    /// <summary>Nom de menace à retenir si l'enquête agit (celui de l'indice le plus fort, sinon un nom générique).</summary>
    public string? ThreatName { get; set; }

    /// <summary>
    /// Doute du modèle de détection d'avant, que le nouveau n'a pas confirmé : seul, il ne dit rien ; à côté d'une piste solide (lancement,
    /// comportement, réseau), il redevient un indice sur le contenu.
    /// </summary>
    public string? Doubt { get; set; }

    /// <summary>
    /// Le fichier porte à lui seul un indice d'au moins <see cref="Detective.LineMinimum"/> points (certificat fabriqué la veille, signature
    /// cassée…), et non une somme de petites bizarreries. Examen du 26/12 : 1 programme sain sur 998 est dans ce cas sans être déjà signalé,
    /// contre 114 si la somme suffisait.
    /// </summary>
    public bool Flawed { get; set; }

    public IReadOnlyList<Clue> Clues => _clues;

    public IReadOnlyList<Alibi> Alibis => _alibis;

    public CaseFile Add(Lens lens, int weight, string? text)
    {
        if (weight > 0 && !string.IsNullOrWhiteSpace(text))
        {
            _clues.Add(new Clue(lens, Math.Min(100, weight), Detective.Clean(text)));
        }

        return this;
    }

    public CaseFile Excuse(AlibiStrength strength, string text)
    {
        _alibis.Add(new Alibi(strength, Detective.Clean(text)));
        return this;
    }

    /// <summary>Copie du dossier augmentée d'un fait nouveau (comportement observé après le lancement).</summary>
    public CaseFile With(Lens lens, int weight, string text)
    {
        var copy = new CaseFile(Subject, SubjectPath, running: true) { ThreatName = ThreatName, Doubt = Doubt, Flawed = Flawed };
        copy._clues.AddRange(_clues);
        copy._alibis.AddRange(_alibis);
        return copy.Add(lens, weight, text);
    }
}

/// <summary>Conclusion d'une enquête : la réponse, le poids des pistes retenues et le rapport en clair.</summary>
public sealed record Conclusion(Ruling Ruling, int Weight, int Lines, string Report)
{
    public static Conclusion Nothing { get; } = new(Ruling.None, 0, 0, "");
}

/// <summary>
/// Le détective de Rempart : il relie des indices venus de boucliers différents et raisonne comme un enquêteur.
/// <list type="number">
/// <item>Les indices sont rangés par angle (<see cref="Lens"/>) ; seul le plus fort de chaque angle compte, car deux indices
/// du même angle se recoupent. Contenu, lancement et comportement sont des pistes « dures » à partir de
/// <see cref="LineMinimum"/> points, comme le réseau ; la provenance n'est qu'un contexte (un logiciel honnête téléchargé l'a aussi) :
/// elle aggrave, elle ne condamne jamais seule.</item>
/// <item>Les alibis sont vérifiés avant de conclure : éditeur reconnu ou dossier d'installation (fort : la décision s'arrête à
/// l'alerte), signature Microsoft ou accord de l'utilisateur (absolu), fichier présent depuis longtemps (faible : la
/// provenance ne compte plus).</item>
/// <item>Le réseau est un témoin prudent : un logiciel honnête peut avoir les mêmes habitudes. Il ne conduit à un arrêt qu'avec
/// une autre piste solide (<see cref="NetworkPartner"/> points) ; sinon, au plus une pause.</item>
/// <item>La réponse est proportionnée : deux pistes dures indépendantes assez lourdes → arrêt et quarantaine ; une piste dure
/// confirmée par une provenance Internet pendant que le fichier s'exécute → pause et question (réversible) ; sinon, rien de
/// plus que ce que les boucliers décident déjà.</item>
/// <item>Le rapport dit les pistes, les alibis et la conclusion en phrases courtes séparées par « · » (traduites une à une).</item>
/// </list>
/// Même principe que la règle du témoin unique (<see cref="DecisionCenter"/>) : un seul témoin ne condamne pas, un second
/// témoin indépendant d'au moins <see cref="LineMinimum"/> points le confirme.
/// </summary>
public static class Detective
{
    /// <summary>Poids minimal d'une piste dure (contenu, lancement, comportement) : celui d'un second témoin.</summary>
    public const int LineMinimum = DecisionCenter.WitnessMinimum;

    /// <summary>Poids minimal de la provenance pour compter, et son plafond (un contexte ne pèse jamais plus lourd).</summary>
    public const int OriginMinimum = 10;
    public const int OriginCap = 25;

    /// <summary>Poids d'un indice de provenance décisif (venu d'Internet) : lui seul permet de confirmer une piste unique.</summary>
    public const int DecisiveOrigin = 15;

    /// <summary>Marge au-dessus du seuil d'alerte pour mettre en pause : une alerte de justesse ne suffit pas.</summary>
    public const int PauseMargin = 15;

    /// <summary>Renfort d'une piste par ses autres indices : poids minimal d'un indice qui renforce, et renfort maximal.</summary>
    public const int ReinforcementMinimum = 15;
    public const int ReinforcementCap = 20;

    /// <summary>Force d'une piste autre que le réseau pour que les deux ensemble conduisent à un arrêt.</summary>
    public const int NetworkPartner = 40;

    /// <summary>Âge à partir duquel un fichier n'est plus une « livraison du jour » (alibi faible).</summary>
    public static readonly TimeSpan SettledAge = TimeSpan.FromDays(30);

    private static readonly Lens[] HardLenses = { Lens.Content, Lens.Execution, Lens.Behaviour, Lens.Network };

    public static Conclusion Judge(CaseFile file, int maliciousThreshold, int suspiciousThreshold)
    {
        var plain = Weigh(file, maliciousThreshold, suspiciousThreshold, Ruling.Stop);
        if (plain.Ruling >= Ruling.Pause || file.Doubt is not { } doubt ||
            !file.Clues.Any(c => c.Lens is not (Lens.Content or Lens.Origin) && c.Weight >= LineMinimum) ||
            file.Clues.Any(c => c.Lens == Lens.Content && c.Weight >= LineMinimum))
        {
            return plain;
        }

        // Un doute que le modèle n'a pas confirmé peut faire poser la question, jamais retirer un fichier.
        return Weigh(new CaseFile(file, file.Running).Add(Lens.Content, LineMinimum, doubt), maliciousThreshold, suspiciousThreshold,
            file.Running ? Ruling.Pause : Ruling.Alert);
    }

    /// <summary>
    /// Code caché en mémoire (qui n'appartient à aucun fichier) trouvé dans un programme en marche. Des logiciels honnêtes en ont aussi
    /// (incrustations, protections de jeux) : seul, il est noté sans plus. Mais dans un programme venu d'Internet, sans alibi, dont le fichier
    /// porte déjà un vrai défaut, c'est un second témoin : la question est posée, jamais plus. Labo du 26/12 : un voleur de données signé d'un
    /// certificat de trois jours gardait 200 Ko de code caché ; les deux faits étaient vus, chacun de son côté.
    /// </summary>
    public static Conclusion JudgeWithMemory(CaseFile file, string text, int maliciousThreshold, int suspiciousThreshold) =>
        file is { Running: true, Flawed: true, Alibis.Count: 0 } && file.Clues.Any(c => c.Lens == Lens.Origin && c.Weight >= DecisiveOrigin)
            ? Weigh(new CaseFile(file, running: true).Add(Lens.Behaviour, LineMinimum, text), maliciousThreshold, suspiciousThreshold, Ruling.Pause)
            : Conclusion.Nothing;

    private static Conclusion Weigh(CaseFile file, int maliciousThreshold, int suspiciousThreshold, Ruling limit)
    {
        AlibiStrength? alibi = file.Alibis.Count == 0 ? null : file.Alibis.Max(a => a.Strength);
        if (alibi == AlibiStrength.Absolute)
        {
            return Conclusion.Nothing;
        }

        var strongest = new Dictionary<Lens, Clue>();
        foreach (var clue in file.Clues)
        {
            if (!strongest.TryGetValue(clue.Lens, out var known) || clue.Weight > known.Weight)
            {
                strongest[clue.Lens] = clue;
            }
        }

        // Force d'une piste : son indice le plus fort, renforcé un peu par les autres indices distincts du même angle
        // (+10 chacun à partir de 15 points, +20 au plus) : ils se recoupent, ils ne valent jamais un second témoin.
        int Strength(Lens lens)
        {
            if (!strongest.TryGetValue(lens, out var top))
            {
                return 0;
            }

            int others = file.Clues.Count(c => c.Lens == lens && !ReferenceEquals(c, top) && c.Weight >= ReinforcementMinimum && c.Text != top.Text);
            return Math.Min(100, top.Weight + Math.Min(ReinforcementCap, 10 * others));
        }

        var hard = HardLenses.Where(l => strongest.ContainsKey(l) && strongest[l].Weight >= LineMinimum).ToList();
        var origins = file.Clues.Where(c => c.Lens == Lens.Origin).ToList();
        int origin = alibi is null ? Math.Min(OriginCap, origins.Sum(c => c.Weight)) : 0;
        bool hasOrigin = origin >= OriginMinimum;
        // Provenance qui confirme à elle seule une piste unique : venu d'Internet (marque du Web, ou lancé par un fichier
        // venu d'Internet). Un fichier récent, non signé, du dossier temporaire, c'est aussi ce que déposent les installateurs.
        bool decisiveOrigin = hasOrigin && origins.Any(c => c.Weight >= DecisiveOrigin);
        int weight = hard.Sum(Strength) + (hasOrigin ? origin : 0);
        int lines = hard.Count + (hasOrigin ? 1 : 0);

        // Réseau : il ne fait arrêter qu'aux côtés d'une piste solide (deux autres pistes, ou une d'au moins NetworkPartner points).
        bool solid = !hard.Contains(Lens.Network) || hard.Count >= 3 || hard.Any(l => l != Lens.Network && Strength(l) >= NetworkPartner);

        Ruling ruling;
        if (alibi == AlibiStrength.Strong)
        {
            ruling = weight >= suspiciousThreshold ? Ruling.Alert : hard.Count > 0 ? Ruling.Watch : Ruling.None;
        }
        else if (hard.Count >= 2 && weight >= maliciousThreshold && solid)
        {
            ruling = Ruling.Stop;
        }
        else if (file.Running && hard.Count >= 1 && (decisiveOrigin || hard.Count >= 2) && weight >= suspiciousThreshold + PauseMargin)
        {
            ruling = Ruling.Pause;
        }
        else if (weight >= suspiciousThreshold)
        {
            ruling = Ruling.Alert;
        }
        else
        {
            ruling = hard.Count > 0 || hasOrigin ? Ruling.Watch : Ruling.None;
        }

        ruling = ruling > limit ? limit : ruling;
        if (ruling < Ruling.Alert)
        {
            return new Conclusion(ruling, weight, lines, "");
        }

        return new Conclusion(ruling, weight, lines, Report(file, strongest, hard, hasOrigin ? origins : new List<Clue>(), alibi, ruling, lines));
    }

    private static string Report(CaseFile file, Dictionary<Lens, Clue> strongest, List<Lens> hard, List<Clue> origins,
        AlibiStrength? alibi, Ruling ruling, int lines)
    {
        var parts = new List<string> { $"Enquête sur « {file.Subject} »" };
        foreach (Lens lens in HardLenses)
        {
            if (hard.Contains(lens))
            {
                // L'indice le plus fort, puis les autres du même angle (deux au plus), chacun en un morceau (traduit à part).
                foreach (string text in file.Clues.Where(c => c.Lens == lens).OrderByDescending(c => c.Weight).Select(c => c.Text).Distinct().Take(3))
                {
                    parts.Add($"{Title(lens)} : {text}");
                }
            }
        }

        if (origins.Count > 0)
        {
            parts.Add($"{Title(Lens.Origin)} : {string.Join(", ", origins.OrderByDescending(c => c.Weight).Select(c => c.Text).Distinct())}");
        }

        var excuse = file.Alibis.OrderByDescending(a => a.Strength).FirstOrDefault();
        parts.Add(excuse is null ? NoAlibi : $"Alibi : {excuse.Text}");
        parts.Add(ruling switch
        {
            Ruling.Stop => string.Format(CultureInfo.InvariantCulture, "Conclusion : {0} pistes indépendantes concordent, arrêt et quarantaine", lines),
            Ruling.Pause => "Conclusion : les pistes concordent sans preuve décisive, mis en pause en attendant votre décision",
            _ when alibi == AlibiStrength.Strong => "Conclusion : l'alibi l'emporte, alerte seulement",
            _ => "Conclusion : indices insuffisants pour agir seul, alerte seulement",
        });
        return string.Join(" · ", parts);
    }

    public const string NoAlibi = "Aucun alibi : ni éditeur reconnu, ni dossier d'installation, ni accord de votre part";

    private static string Title(Lens lens) => lens switch
    {
        Lens.Content => "Contenu",
        Lens.Origin => "Provenance",
        Lens.Execution => "Lancement",
        Lens.Network => "Réseau",
        _ => "Comportement",
    };

    /// <summary>
    /// Phrase d'indice : sa première partie seulement (les raisons détaillées restent dans l'alerte d'origine), telle quelle
    /// pour que sa traduction existante s'applique.
    /// </summary>
    internal static string Clean(string text)
    {
        string first = text.Split(" · ")[0].Trim();
        return first.Length > 220 ? first[..217].TrimEnd() + "…" : first;
    }
}
