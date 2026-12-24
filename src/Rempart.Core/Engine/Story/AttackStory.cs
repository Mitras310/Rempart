using Rempart.Core.Models;

namespace Rempart.Core.Engine.Story;

/// <summary>Étapes d'une attaque (inspirées des tactiques MITRE ATT&amp;CK, regroupées pour rester lisibles).</summary>
public enum AttackStage
{
    /// <summary>Le programme lui-même paraît suspect (analyse du fichier, modèle de détection).</summary>
    Origin,
    /// <summary>Point d'entrée : document ou navigateur qui lance un interpréteur, archive, commande collée.</summary>
    Entry,
    Execution,
    Discovery,
    Delivery,
    Persistence,
    Evasion,
    Injection,
    Credentials,
    Lateral,
    Control,
    Exfiltration,
    Impact
}

/// <summary>Un indice rattaché à un processus : étape, poids (0-100), clé (un même indice répété ne compte qu'une fois).</summary>
public sealed record StoryFact(DateTime Utc, int Pid, string Process, AttackStage Stage, int Weight, string Key, string Text)
{
    /// <summary>Indice déjà rangé dans le dossier d'enquête de ce programme (son lancement, un geste signalé par un bouclier).</summary>
    public bool Filed { get; init; }
}

/// <summary>Verdict sur une famille de processus (un programme, ses enfants, leurs enfants…).</summary>
/// <param name="Score">Score de l'enchaînement (0-100).</param>
/// <param name="CanQuarantine">
/// Faux tant que l'enchaînement n'a qu'un ou deux maillons banals : il peut alerter, pas arrêter (règle du témoin unique
/// appliquée au comportement). Vrai avec une étape décisive (vol d'identifiants, injection, destruction, contournement des
/// défenses, propagation) ou au moins quatre étapes différentes.
/// </param>
/// <param name="Strongest">Poids du plus fort indice isolé : l'enchaînement n'apporte du nouveau que s'il le dépasse.</param>
public sealed record StoryVerdict(Story Story, int Score, bool CanQuarantine, int Strongest, IReadOnlyList<(AttackStage Stage, int Strength)> Stages,
    string Narrative);

/// <summary>Une famille de processus et ses indices.</summary>
public sealed class Story
{
    internal Story(StoryBook.Node root, bool interactive)
    {
        RootPid = root.Pid;
        RootName = Path.GetFileName(root.Image);
        RootImage = root.Image;
        RootStartUtc = root.StartUtc;
        Interactive = interactive;
    }

    public int RootPid { get; }
    public string RootName { get; }
    public string RootImage { get; }
    public DateTime RootStartUtc { get; }

    /// <summary>Terminal ouvert par l'utilisateur : ses commandes de reconnaissance sont celles de l'utilisateur.</summary>
    public bool Interactive { get; }

    /// <summary>Vrai si l'histoire comprend tout ce que son premier acteur a lancé (acteur en cause).</summary>
    public bool Pooled { get; internal set; }

    internal readonly List<StoryFact> Facts = new();
    internal readonly HashSet<int> Members = new();

    /// <summary>Niveau d'action déjà appliqué (0 rien, 1 alerte, 2 arrêt) : une même famille n'est pas signalée deux fois au même niveau.</summary>
    public int ActedLevel { get; set; }

    public IReadOnlyCollection<int> MemberPids => Members;
}

/// <summary>
/// FIL D'ATTAQUE : chaque indice de comportement est rattaché au processus qui l'a produit, puis relié aux indices de sa
/// parenté quand ils racontent la même attaque. Une famille commence au premier processus lancé par un programme de
/// confiance (Explorateur, service Windows, application signée).
/// Dans une famille, chaque FICHIER exécuté est un acteur : un programme, ou un script, une bibliothèque, un paquet confié à
/// un outil de Windows. Les commandes qu'un acteur fait exécuter à Windows (questions au PC, téléchargements) sont les
/// siennes. Les indices de deux acteurs ne s'additionnent que si celui qui les a lancés est lui-même en cause : programme
/// inconnu, indices révélateurs à lui, ou script qui télécharge puis lance un programme inconnu. Ainsi un chargeur et tout
/// ce qu'il lance forment une seule histoire, mais les programmes indépendants lancés par un même script honnête
/// (installation, banc d'essai) restent des histoires séparées, et ce script n'est jamais arrêté à cause d'eux.
/// </summary>
public sealed class StoryBook
{
    public sealed class Node
    {
        public int Pid { get; init; }
        public int ParentPid { get; init; }
        public string Image { get; init; } = "";
        public string CommandLine { get; init; } = "";
        public DateTime StartUtc { get; init; }
        public bool InteractiveShell { get; init; }

        /// <summary>Ligne de commande lue. Faux entre la création du processus et son analyse (quelques millisecondes ou plus).</summary>
        public bool CommandKnown { get; init; }
        public bool? Boundary { get; set; }
        public DateTime? EndUtc { get; set; }
        internal NodeKind? Kind { get; set; }
        internal bool? RunsFile { get; set; }
    }

    /// <summary>Hôte : exécute le fichier qu'on lui donne (script, bibliothèque, paquet). Outil : outil de Windows. Programme : le reste.</summary>
    internal enum NodeKind { Host, Tool, Program }

    /// <summary>Un indice et l'acteur (fichier exécuté) auquel il appartient.</summary>
    private readonly record struct Held(StoryFact Fact, int ActorPid, long ActorStart);

    private const int MaxNodes = 20_000;
    private const int MaxFactsPerActor = 64;
    private const int MaxFactsPerFamily = 512;

    private static readonly string WindowsDir =
        (Environment.GetFolderPath(Environment.SpecialFolder.Windows) is { Length: > 0 } w ? w : @"C:\Windows").TrimEnd('\\') + "\\";

    /// <summary>Programmes qui exécutent un fichier donné en argument.</summary>
    private static readonly HashSet<string> HostNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
        "regsvr32.exe", "msiexec.exe", "python.exe", "pythonw.exe", "py.exe", "node.exe", "java.exe", "javaw.exe"
    };

    private static readonly HashSet<string> LaunchableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".bat", ".cmd", ".ps1", ".psm1", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".hta", ".lnk", ".url", ".exe", ".com", ".scr",
        ".pif", ".msi", ".msp", ".dll", ".cpl", ".ocx", ".jar", ".py", ".pyw"
    };

    private readonly object _lock = new();
    private readonly Dictionary<int, Node> _nodes = new();
    private readonly Dictionary<(int, long), List<Held>> _families = new();
    private readonly Dictionary<(int, long), Story> _stories = new();
    private readonly Func<Node, bool> _isBoundary;
    private readonly Func<Node, bool> _isWindowsTool;
    private readonly Func<DateTime> _clock;

    /// <param name="isBoundary">Programme de confiance : il n'appartient à aucune histoire et ses enfants en commencent une.</param>
    /// <param name="clock">Horloge (simulée par l'auto-test).</param>
    /// <param name="isWindowsTool">
    /// Outil de Windows (signé Microsoft ; par défaut : situé dans le dossier de Windows). Ce qu'il fait sans fichier à
    /// exécuter — une commande — appartient à celui qui l'a lancé.
    /// </param>
    public StoryBook(Func<Node, bool> isBoundary, Func<DateTime>? clock = null, Func<Node, bool>? isWindowsTool = null)
    {
        _isBoundary = isBoundary;
        _clock = clock ?? (() => DateTime.UtcNow);
        _isWindowsTool = isWindowsTool ?? (n => n.Image.StartsWith(WindowsDir, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Durée de vie d'un indice : une attaque lente au-delà n'est plus reliée.</summary>
    public TimeSpan Window { get; set; } = TimeSpan.FromMinutes(30);

    public int StoryCount
    {
        get
        {
            lock (_lock)
            {
                return _stories.Count;
            }
        }
    }

    /// <summary>
    /// Processus lancé, puis (second appel) sa ligne de commande lue. Un programme peut agir avant cette lecture : ses indices
    /// restent alors les siens, et ne rejoignent l'acteur qui l'a lancé que si sa commande se révèle être l'œuvre de celui-ci
    /// (le verdict de l'histoire rejointe est rendu). Sans cela, le geste d'un virus serait reproché au script qui l'a lancé.
    /// </summary>
    public StoryVerdict? Launch(int pid, int parentPid, string image, DateTime startUtc, string? commandLine)
    {
        var node = new Node
        {
            Pid = pid, ParentPid = parentPid, Image = image ?? "", CommandLine = commandLine ?? "", StartUtc = startUtc,
            InteractiveShell = ReconCommands.IsInteractiveShell(image ?? "", commandLine), CommandKnown = !string.IsNullOrEmpty(commandLine)
        };
        lock (_lock)
        {
            bool late = false;
            if (_nodes.TryGetValue(pid, out var old) && old.StartUtc == startUtc)
            {
                node.EndUtc = old.EndUtc;
                if (old.CommandKnown && (!node.CommandKnown || old.CommandLine == node.CommandLine))
                {
                    return null; // déjà connu, avec sa ligne de commande
                }

                late = !old.CommandKnown && node.CommandKnown;
            }

            _nodes[pid] = node;
            if (_nodes.Count > MaxNodes)
            {
                Prune(force: true);
            }

            return late ? Rehome(node) : null;
        }
    }

    /// <summary>Commande enfin lue : les indices notés entre-temps rejoignent leur véritable acteur, s'il n'est pas ce processus.</summary>
    private StoryVerdict? Rehome(Node node)
    {
        var actor = ActorOf(node);
        var root = RootOf(node);
        if (Same(actor, node) || !_families.TryGetValue((root.Pid, root.StartUtc.Ticks), out var held))
        {
            return null;
        }

        var early = held.Where(h => IsActor(h, node)).ToList();
        if (early.Count == 0)
        {
            return null;
        }

        held.RemoveAll(h => IsActor(h, node));
        foreach (var h in early)
        {
            int same = held.FindIndex(o => IsActor(o, actor) && o.Fact.Key == h.Fact.Key && o.Fact.Stage == h.Fact.Stage);
            if (same >= 0 && held[same].Fact.Weight >= h.Fact.Weight)
            {
                continue;
            }

            if (same >= 0)
            {
                held.RemoveAt(same);
            }

            held.Add(new Held(h.Fact, actor.Pid, actor.StartUtc.Ticks));
        }

        return JudgeFor(actor, root, held);
    }

    public void Exit(int pid)
    {
        lock (_lock)
        {
            if (_nodes.TryGetValue(pid, out var n))
            {
                n.EndUtc = _clock();
            }
        }
    }

    /// <summary>Ajoute un indice à son acteur et rend le verdict de l'histoire à laquelle il appartient.</summary>
    public StoryVerdict? Add(StoryFact fact)
    {
        if (fact.Weight <= 0)
        {
            return null;
        }

        lock (_lock)
        {
            if (!_nodes.TryGetValue(fact.Pid, out var node))
            {
                node = new Node { Pid = fact.Pid, Image = fact.Process, StartUtc = _clock() };
                _nodes[fact.Pid] = node;
            }

            var root = RootOf(node);
            var familyKey = (root.Pid, root.StartUtc.Ticks);
            if (!_families.TryGetValue(familyKey, out var held))
            {
                held = new List<Held>();
                _families[familyKey] = held;
                if (_families.Count > 2000)
                {
                    Prune(force: false);
                }
            }

            var now = _clock();
            held.RemoveAll(h => now - h.Fact.Utc > Window);
            var actor = ActorOf(node);
            int same = held.FindIndex(h => IsActor(h, actor) && h.Fact.Key == fact.Key && h.Fact.Stage == fact.Stage);
            if (same >= 0 && held[same].Fact.Weight >= fact.Weight)
            {
                return JudgeFor(actor, root, held);
            }

            if (same >= 0)
            {
                held.RemoveAt(same);
            }

            var mine = held.Where(h => IsActor(h, actor)).ToList();
            if (mine.Count >= MaxFactsPerActor)
            {
                held.Remove(mine.MinBy(h => h.Fact.Weight));
            }

            if (held.Count >= MaxFactsPerFamily)
            {
                held.Remove(held.MinBy(h => h.Fact.Weight));
            }

            held.Add(new Held(fact, actor.Pid, actor.StartUtc.Ticks));
            return JudgeFor(actor, root, held);
        }
    }

    /// <summary>Histoire en cours d'un processus (null si elle n'a aucun indice).</summary>
    public StoryVerdict? Current(int pid)
    {
        lock (_lock)
        {
            if (!_nodes.TryGetValue(pid, out var node))
            {
                return null;
            }

            var root = RootOf(node);
            if (!_families.TryGetValue((root.Pid, root.StartUtc.Ticks), out var held) || held.Count == 0)
            {
                return null;
            }

            var verdict = JudgeFor(ActorOf(node), root, held);
            return verdict.Story.Facts.Count > 0 ? verdict : null;
        }
    }

    /// <summary>Processus de l'histoire encore en cours (son premier acteur compris), pour agir sur toute l'histoire.</summary>
    public IReadOnlyList<int> Family(Story story)
    {
        lock (_lock)
        {
            if (!_nodes.TryGetValue(story.RootPid, out var anchor) || anchor.StartUtc != story.RootStartUtc)
            {
                return story.Members.Where(pid => _nodes.TryGetValue(pid, out var n) && n.EndUtc is null).ToList();
            }

            var result = new List<int>();
            foreach (var n in _nodes.Values)
            {
                if (n.EndUtc is null && (story.Pooled ? IsWithin(n, anchor) : Same(ActorOf(n), anchor)))
                {
                    result.Add(n.Pid);
                }
            }

            return result;
        }
    }

    // ------------------------------------------------------------------ Acteurs et histoires

    private StoryVerdict JudgeFor(Node actor, Node root, List<Held> held)
    {
        // On remonte d'acteur en acteur tant que celui qui a lancé le précédent est lui-même en cause.
        var anchor = actor;
        for (int depth = 0; depth < 32 && !Same(anchor, root); depth++)
        {
            if (ParentActor(anchor) is not { } up || !Implicated(up, held, anchor))
            {
                break;
            }

            anchor = up;
        }

        var key = (anchor.Pid, anchor.StartUtc.Ticks);
        if (!_stories.TryGetValue(key, out var story))
        {
            bool interactive = Same(anchor, root) && root.InteractiveShell &&
                               (!_nodes.TryGetValue(root.ParentPid, out var p) || IsBoundary(p));
            story = new Story(anchor, interactive);
            _stories[key] = story;
            if (_stories.Count > 2000)
            {
                Prune(force: false);
            }
        }

        // Acteur en cause : tout ce qu'il a lancé fait partie de son histoire. Sinon : ses seuls indices à lui.
        // (Remonter jusqu'à lui suffit à le mettre en cause ; une histoire déjà élargie le reste.)
        story.Pooled |= !Same(anchor, actor) || Implicated(anchor, held, null);
        story.Facts.Clear();
        story.Members.Clear();
        foreach (var h in held)
        {
            if (story.Pooled ? IsWithin(h.ActorPid, h.ActorStart, anchor) : IsActor(h, anchor))
            {
                story.Facts.Add(h.Fact);
                story.Members.Add(h.Fact.Pid);
            }
        }

        return StoryJudge.Judge(story);
    }

    /// <summary>
    /// Acteur en cause : un programme inconnu (ce qu'il lance est son œuvre) ; un acteur dont les propres indices révèlent
    /// déjà une attaque ; ou un script qui a téléchargé quelque chose et lance maintenant un programme inconnu (sa charge).
    /// </summary>
    private bool Implicated(Node actor, List<Held> held, Node? child)
    {
        if (Kind(actor) == NodeKind.Program)
        {
            return true;
        }

        var own = held.Where(h => IsActor(h, actor)).Select(h => h.Fact).ToList();
        if (own.Count == 0)
        {
            return false;
        }

        bool interactive = actor.InteractiveShell && ParentInFamily(actor) is null;
        if (StoryJudge.Telling(StoryJudge.StagesOf(own, interactive)))
        {
            return true;
        }

        return child is not null && Kind(child) == NodeKind.Program && own.Any(f => f.Stage == AttackStage.Delivery && f.Weight >= 30);
    }

    private static bool IsActor(Held h, Node actor) => h.ActorPid == actor.Pid && h.ActorStart == actor.StartUtc.Ticks;

    private static bool Same(Node a, Node b) => a.Pid == b.Pid && a.StartUtc == b.StartUtc;

    /// <summary>Acteur d'un processus : lui-même s'il exécute un fichier (ou s'il commence la famille), sinon celui qui l'a lancé.</summary>
    private Node ActorOf(Node n)
    {
        for (int depth = 0; depth < 32; depth++)
        {
            if (ParentInFamily(n) is not { } parent || Kind(n) == NodeKind.Program || (Kind(n) == NodeKind.Host && RunsFile(n)))
            {
                return n;
            }

            n = parent;
        }

        return n;
    }

    private Node? ParentActor(Node actor) => ParentInFamily(actor) is { } parent ? ActorOf(parent) : null;

    private bool IsWithin(int pid, long start, Node anchor) =>
        _nodes.TryGetValue(pid, out var n) && n.StartUtc.Ticks == start && IsWithin(n, anchor);

    private bool IsWithin(Node n, Node anchor)
    {
        Node? cur = n;
        for (int depth = 0; depth < 33 && cur is not null; depth++)
        {
            if (Same(cur, anchor))
            {
                return true;
            }

            cur = ParentInFamily(cur);
        }

        return false;
    }

    private Node RootOf(Node n)
    {
        for (int depth = 0; depth < 32 && ParentInFamily(n) is { } parent; depth++)
        {
            n = parent;
        }

        return n;
    }

    /// <summary>Parent dans la même famille : null si le processus est de confiance, si son parent l'est, est inconnu ou a un PID réutilisé.</summary>
    private Node? ParentInFamily(Node n)
    {
        if (IsBoundary(n) || !_nodes.TryGetValue(n.ParentPid, out var parent) || parent.Pid == n.Pid ||
            parent.StartUtc > n.StartUtc.AddSeconds(1) || IsBoundary(parent))
        {
            return null;
        }

        return parent;
    }

    private bool IsBoundary(Node n) => n.Boundary ??= _isBoundary(n);

    private NodeKind Kind(Node n) => n.Kind ??= HostNames.Contains(Path.GetFileName(n.Image)) ? NodeKind.Host
        : IsWindowsTool(n) ? NodeKind.Tool
        : NodeKind.Program;

    private bool IsWindowsTool(Node n)
    {
        try
        {
            return _isWindowsTool(n);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Commande pas encore lue : on suppose un fichier (le processus répond de ses propres gestes), sans le retenir.</summary>
    private static bool RunsFile(Node n) => !n.CommandKnown || (n.RunsFile ??= RunsFileOf(n.Image, n.CommandLine));

    /// <summary>Un hôte exécute-t-il un fichier (script, bibliothèque, paquet), plutôt qu'une commande écrite par son parent ?</summary>
    internal static bool RunsFileOf(string image, string? commandLine)
    {
        string name = Path.GetFileName(image).ToLowerInvariant();
        var args = ReconCommands.Args(commandLine);
        if (args.Count > 0)
        {
            string first = Path.GetFileName(args[0]);
            if (first.Equals(name, StringComparison.OrdinalIgnoreCase) ||
                first.Equals(Path.GetFileNameWithoutExtension(name), StringComparison.OrdinalIgnoreCase))
            {
                args.RemoveAt(0);
            }
        }

        bool Is(string a, params string[] options) => options.Any(o => a.Equals(o, StringComparison.OrdinalIgnoreCase));
        switch (name)
        {
            case "rundll32.exe":
            case "regsvr32.exe":
            case "mshta.exe":
                return args.Count > 0; // toujours du code venu d'ailleurs
            case "cmd.exe":
            {
                int i = args.FindIndex(a => Is(a, "/c", "/k", "/r"));
                if (i < 0)
                {
                    return false;
                }

                var rest = args.Skip(i + 1).ToList();
                if (rest.Count > 0 && Is(rest[0], "start"))
                {
                    return rest.Skip(1).Where(a => !a.StartsWith('/')).Take(2).Any(IsFileArgument);
                }

                return rest.Count > 0 && IsFileArgument(rest[0]);
            }

            case "powershell.exe":
            case "pwsh.exe":
            case "powershell_ise.exe":
            {
                int f = args.FindIndex(a => Is(a, "-file", "-f", "/file", "-fi", "-fil"));
                if (f >= 0)
                {
                    return f + 1 < args.Count;
                }

                return !args.Any(a => Is(a, "-c", "-command", "/c", "/command", "-e", "-ec", "-enc", "-encodedcommand")) &&
                       args.Any(a => a.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase));
            }

            case "wscript.exe":
            case "cscript.exe":
                return args.Any(a => !a.StartsWith('/') && IsFileArgument(a));
            case "msiexec.exe":
            {
                int i = args.FindIndex(a => Is(a, "/i", "/package", "/a", "/j", "-i", "-package", "/p", "/update"));
                return i >= 0 && i + 1 < args.Count && IsFileArgument(args[i + 1]);
            }

            default:
                return args.Any(a => !a.StartsWith('-') && IsFileArgument(a)); // interpréteurs : python, node, java…
        }
    }

    /// <summary>Un fichier à exécuter (pas une adresse Internet, pas un outil de Windows désigné par son chemin).</summary>
    private static bool IsFileArgument(string argument)
    {
        string a = argument.Trim('"', '\'', ' ');
        int comma = a.IndexOf(',');
        if (comma > 0)
        {
            a = a[..comma].Trim('"', '\''); // rundll32 "fichier.dll",point d'entrée
        }

        if (a.Length == 0 || a.Contains("://", StringComparison.Ordinal) || !LaunchableExtensions.Contains(Path.GetExtension(a)))
        {
            return false;
        }

        return !a.StartsWith(WindowsDir + "System32\\", StringComparison.OrdinalIgnoreCase) &&
               !a.StartsWith(WindowsDir + "SysWOW64\\", StringComparison.OrdinalIgnoreCase);
    }

    private void Prune(bool force)
    {
        var now = _clock();
        foreach (var key in _families.Where(kv => kv.Value.Count == 0 || kv.Value.Max(h => h.Fact.Utc) < now - Window).Select(kv => kv.Key).ToList())
        {
            _families.Remove(key);
        }

        foreach (var key in _stories.Where(kv => kv.Value.Facts.Count == 0 || kv.Value.Facts.Max(f => f.Utc) < now - Window).Select(kv => kv.Key).ToList())
        {
            _stories.Remove(key);
        }

        if (force)
        {
            foreach (int pid in _nodes.Values.Where(n => n.EndUtc is { } end && now - end > Window).Select(n => n.Pid).ToList())
            {
                _nodes.Remove(pid);
            }
        }
    }
}

/// <summary>Le jugement d'une histoire : une fonction pure, vérifiée par l'auto-test.</summary>
public static class StoryJudge
{
    /// <summary>Force de la reconnaissance selon le nombre de questions différentes posées au PC (plafonnée : seule, elle n'alerte pas).</summary>
    private static readonly int[] DiscoveryStrength = { 0, 10, 20, 30, 40, 45 };

    private static readonly HashSet<AttackStage> Decisive = new()
        { AttackStage.Credentials, AttackStage.Injection, AttackStage.Impact, AttackStage.Evasion, AttackStage.Lateral };

    /// <summary>
    /// Étapes banales : un logiciel honnête télécharge, s'installe au démarrage, lance des commandes. Mises bout à bout, elles
    /// n'alertent pas ; il faut au moins une étape révélatrice, ou un programme que l'analyse juge déjà suspect.
    /// </summary>
    private static readonly HashSet<AttackStage> Mundane = new()
        { AttackStage.Origin, AttackStage.Delivery, AttackStage.Persistence, AttackStage.Execution };

    /// <summary>Au moins une étape qui ne s'explique pas par un usage ordinaire.</summary>
    public static bool Telling(IReadOnlyList<(AttackStage Stage, int Strength)> stages) =>
        stages.Any(s => s.Stage == AttackStage.Discovery ? s.Strength >= 30
            : s.Stage == AttackStage.Origin ? s.Strength >= 50
            : !Mundane.Contains(s.Stage) && s.Strength >= 20);

    /// <summary>Force de chaque étape d'un ensemble d'indices, de la plus forte à la plus faible.</summary>
    public static List<(AttackStage Stage, int Strength)> StagesOf(IEnumerable<StoryFact> facts, bool interactive)
    {
        var stages = new List<(AttackStage Stage, int Strength)>();
        foreach (var group in facts.GroupBy(f => f.Stage))
        {
            int strength = group.Key == AttackStage.Discovery
                ? DiscoveryStrength[Math.Min(DiscoveryStrength.Length - 1, group.Select(f => f.Key).Distinct().Count())]
                : group.Max(f => f.Weight);
            if (interactive)
            {
                // Terminal de l'utilisateur : ses questions au PC sont les siennes, ses commandes aussi (à moitié).
                strength = group.Key switch { AttackStage.Discovery => 0, AttackStage.Execution => strength / 2, _ => strength };
            }

            if (strength > 0)
            {
                stages.Add((group.Key, Math.Min(100, strength)));
            }
        }

        stages.Sort((a, b) => b.Strength.CompareTo(a.Strength));
        return stages;
    }

    /// <summary>L'étape la plus forte, plus la moitié de chacune des autres.</summary>
    private static int Total(List<(AttackStage Stage, int Strength)> stages) =>
        stages.Count == 0 ? 0 : Math.Min(100, stages[0].Strength + stages.Skip(1).Sum(s => (s.Strength + 1) / 2));

    /// <summary>
    /// Ce que l'histoire apprend de plus sur un programme que son propre dossier : les indices de sa famille, et ceux de lui que
    /// l'enquête n'a pas encore. Sans ce tri, un même indice comptait deux fois : au lancement, puis dans le récit.
    /// </summary>
    public static int Beyond(Story story, int pid) => Total(StagesOf(story.Facts.Where(f => !(f.Filed && f.Pid == pid)), story.Interactive));

    public static StoryVerdict Judge(Story story)
    {
        var stages = StagesOf(story.Facts, story.Interactive);
        int score = Total(stages);
        bool decisive = stages.Any(s => Decisive.Contains(s.Stage) && s.Strength >= 30);
        bool canQuarantine = stages.Count >= 2 && (decisive || stages.Count >= 4);
        int strongest = story.Facts.Count == 0 ? 0 : story.Facts.Where(f => f.Stage != AttackStage.Discovery).Select(f => f.Weight).DefaultIfEmpty(0).Max();
        return new StoryVerdict(story, score, canQuarantine, strongest, stages, Narrate(story, stages));
    }

    /// <summary>
    /// Décision : 0 rien, 1 alerte (pause et décision de l'utilisateur), 2 arrêt de toute la famille. Une histoire d'une seule
    /// étape n'ajoute jamais rien (son bouclier l'a déjà jugée), ni une histoire qui ne dépasse pas son plus fort indice, ni
    /// une histoire faite seulement d'étapes banales.
    /// </summary>
    public static (int Level, int Score) Decide(StoryVerdict verdict, int malicious, int suspicious)
    {
        int score = verdict.CanQuarantine ? verdict.Score : Math.Min(verdict.Score, malicious - 1);
        int level = score >= malicious ? 2 : score >= suspicious ? 1 : 0;
        return verdict.Stages.Count < 2 || score <= verdict.Strongest || !Telling(verdict.Stages) ? (0, score) : (level, score);
    }

    /// <summary>Le récit, dans l'ordre où les étapes sont apparues : « Fil d'attaque : … · Reconnaissance : … · Persistance : … ».</summary>
    private static string Narrate(Story story, List<(AttackStage Stage, int Strength)> stages)
    {
        var parts = new List<string> { $"Fil d'attaque : {stages.Count} étapes reliées depuis {story.RootName} (PID {story.RootPid})" };
        foreach (var stage in stages.Select(s => s.Stage).OrderBy(s => story.Facts.Where(f => f.Stage == s).Min(f => f.Utc)))
        {
            var facts = story.Facts.Where(f => f.Stage == stage).ToList();
            string text = stage == AttackStage.Discovery
                ? "questions posées au PC (" + string.Join(", ", facts.Select(f => f.Text).Distinct().Take(8)) + ")"
                : facts.MaxBy(f => f.Weight)!.Text;
            parts.Add($"{StoryStages.Label(stage)} : {Clip(text, 160)}");
        }

        return string.Join(" · ", parts);
    }

    private static string Clip(string text, int max)
    {
        text = text.Replace(" · ", ", ", StringComparison.Ordinal).Trim();
        return text.Length <= max ? text : text[..max].TrimEnd() + "…";
    }
}

/// <summary>Rattache un indice existant de Rempart (règle, nom de menace, catégorie) à une étape d'attaque.</summary>
public static class StoryStages
{
    private static string U(string masked) => masked.Replace("{~}", "", StringComparison.Ordinal);

    public static string Label(AttackStage stage) => stage switch
    {
        AttackStage.Origin => "Programme suspect",
        AttackStage.Entry => "Point d'entrée",
        AttackStage.Execution => "Exécution",
        AttackStage.Discovery => "Reconnaissance",
        AttackStage.Delivery => "Téléchargement",
        AttackStage.Persistence => "Persistance",
        AttackStage.Evasion => "Contournement des défenses",
        AttackStage.Injection => "Injection",
        AttackStage.Credentials => "Vol d'identifiants",
        AttackStage.Lateral => "Propagation",
        AttackStage.Control => "Contrôle à distance",
        AttackStage.Exfiltration => "Envoi de données",
        AttackStage.Impact => "Destruction",
        _ => stage.ToString()
    };

    private static readonly (string Word, AttackStage Stage)[] ByName =
    {
        ("Ransom", AttackStage.Impact), ("Crypt.", AttackStage.Impact), ("Shadow", AttackStage.Impact), ("CanaryTamper", AttackStage.Impact),
        ("Lsass", AttackStage.Credentials), ("Credential", AttackStage.Credentials), ("Infostealer", AttackStage.Credentials),
        ("Stealer", AttackStage.Credentials), (U("Hive{~}Dump"), AttackStage.Credentials), ("Keylog", AttackStage.Credentials),
        ("Lateral", AttackStage.Lateral), ("Share.", AttackStage.Lateral), (U("Psex{~}ec"), AttackStage.Lateral),
        ("CodeInjection", AttackStage.Injection), ("HiddenCode", AttackStage.Injection),
        ("Persistence", AttackStage.Persistence), ("ForcedExtension", AttackStage.Persistence),
        ("Upload", AttackStage.Exfiltration), ("Rclone", AttackStage.Exfiltration), ("Scp.", AttackStage.Exfiltration),
        ("Sftp.", AttackStage.Exfiltration), ("Pscp.", AttackStage.Exfiltration), ("Psftp.", AttackStage.Exfiltration),
        ("Ftp.", AttackStage.Exfiltration), ("Tftp.", AttackStage.Exfiltration),
        ("Encoded", AttackStage.Execution), ("Inventory", AttackStage.Discovery),
        // Outil de Windows qui exécute une bibliothèque ou du code désigné : c'est l'exécution, pas une livraison.
        ("UserDll", AttackStage.Execution), ("LoadDll", AttackStage.Execution), ("LoadCode", AttackStage.Execution),
        ("ProcessCreate", AttackStage.Execution), ("WriteAndRun", AttackStage.Execution), ("Wmic.Xsl", AttackStage.Execution),
        ("Cmstp.", AttackStage.Execution), ("Certoc.", AttackStage.Execution),
        (".Download", AttackStage.Delivery), ("Bitsadmin", AttackStage.Delivery),
        // Gardien du réseau : propagation, envoi (« Upload » plus haut), sinon conversation avec un serveur.
        ("Network/Sweep", AttackStage.Lateral), ("Network/", AttackStage.Control),
        ("RemoteControlPort", AttackStage.Control), ("Netcat", AttackStage.Control), ("Beacon", AttackStage.Control),
        (U("Command{~}Stager"), AttackStage.Control), ("Finger.", AttackStage.Control),
        ("Security.", AttackStage.Evasion), ("Boot.", AttackStage.Evasion), ("Evasion", AttackStage.Evasion), ("Masquerade", AttackStage.Evasion),
        ("Renamed", AttackStage.Evasion), ("Tamper", AttackStage.Evasion), ("Obfuscation", AttackStage.Evasion),
        ("AlternateDataStream", AttackStage.Evasion), ("MockTrusted", AttackStage.Evasion), ("FakeAntivirus", AttackStage.Evasion),
        ("Disguised", AttackStage.Evasion), ("Proxy", AttackStage.Evasion), ("TYPOSQUAT", AttackStage.Evasion), ("MASQUERADE", AttackStage.Evasion),
        ("MOCKDIR", AttackStage.Evasion), ("ADS.", AttackStage.Evasion), ("FAKE.", AttackStage.Evasion), ("WSC.", AttackStage.Evasion),
        ("OfficeSpawnsShell", AttackStage.Entry), ("BrowserSpawnsInterpreter", AttackStage.Entry), ("PasteAndRun", AttackStage.Entry),
        ("RunFromArchive", AttackStage.Entry), ("OFFICE.CHILD", AttackStage.Entry), ("BROWSER.CHILD", AttackStage.Entry),
        ("PASTE.LURE", AttackStage.Entry), ("ARCHIVE.EXEC", AttackStage.Entry),
        ("Rempart:AI/", AttackStage.Origin), ("Rempart:Heur/", AttackStage.Origin), ("ML.PE", AttackStage.Origin), ("UnknownProgram", AttackStage.Origin)
    };

    /// <summary>Techniques du catalogue MITRE ATT&amp;CK, rangées selon l'étape de l'attaque où elles servent.</summary>
    private static readonly Dictionary<int, AttackStage> ByTechnique = Techniques(
        (AttackStage.Entry, new[] { 1189, 1190, 1195, 1199, 1200, 1566, 1078 }),
        (AttackStage.Execution, new[] { 1047, 1059, 1072, 1106, 1129, 1203, 1204, 1559, 1569, 1610 }),
        (AttackStage.Discovery, new[] { 1007, 1010, 1012, 1016, 1018, 1033, 1046, 1049, 1057, 1069, 1082, 1083, 1087, 1120, 1124, 1135, 1201, 1217, 1482, 1518, 1526, 1580, 1614, 1615 }),
        (AttackStage.Delivery, new[] { 1105, 1608, 1588 }),
        (AttackStage.Persistence, new[] { 1037, 1053, 1098, 1133, 1136, 1137, 1176, 1197, 1505, 1542, 1543, 1546, 1547, 1554, 1574 }),
        (AttackStage.Evasion, new[] { 1006, 1014, 1027, 1036, 1068, 1070, 1112, 1127, 1134, 1140, 1202, 1207, 1211, 1216, 1218, 1220, 1221, 1222, 1480, 1484, 1497, 1548, 1553, 1562, 1564, 1620, 1622, 1647 }),
        (AttackStage.Injection, new[] { 1055 }),
        (AttackStage.Credentials, new[] { 1003, 1040, 1056, 1110, 1113, 1115, 1123, 1125, 1187, 1212, 1528, 1539, 1552, 1555, 1556, 1557, 1558, 1606, 1649 }),
        (AttackStage.Lateral, new[] { 1021, 1080, 1091, 1210, 1534, 1550, 1563, 1570 }),
        (AttackStage.Control, new[] { 1001, 1008, 1071, 1090, 1095, 1102, 1104, 1132, 1205, 1219, 1568, 1571, 1572, 1573 }),
        (AttackStage.Exfiltration, new[] { 1005, 1011, 1020, 1029, 1030, 1041, 1048, 1052, 1074, 1114, 1119, 1213, 1537, 1560, 1567 }),
        (AttackStage.Impact, new[] { 1485, 1486, 1489, 1490, 1491, 1495, 1496, 1498, 1499, 1529, 1531, 1561, 1565 }));

    private static Dictionary<int, AttackStage> Techniques(params (AttackStage Stage, int[] Numbers)[] rows)
    {
        var map = new Dictionary<int, AttackStage>();
        foreach (var (stage, numbers) in rows)
        {
            foreach (int number in numbers)
            {
                map[number] = stage;
            }
        }

        return map;
    }

    private const string TechniqueMark = "Technique/T";

    /// <summary>Étape d'un indice d'après son identifiant (règle « CMD.… », nom « Rempart:… ») puis sa catégorie.</summary>
    public static AttackStage Of(string id, ThreatCategory category)
    {
        int mark = id.IndexOf(TechniqueMark, StringComparison.Ordinal);
        if (mark >= 0 && id.Length >= mark + TechniqueMark.Length + 4 && int.TryParse(id.AsSpan(mark + TechniqueMark.Length, 4), out int technique) &&
            ByTechnique.TryGetValue(technique, out var known))
        {
            return known;
        }

        foreach (var (word, stage) in ByName)
        {
            if (id.Contains(word, StringComparison.Ordinal))
            {
                return stage;
            }
        }

        return category switch
        {
            ThreatCategory.Ransomware => AttackStage.Impact,
            ThreatCategory.Infostealer or ThreatCategory.Keylogger or ThreatCategory.Spyware => AttackStage.Credentials,
            ThreatCategory.Worm => AttackStage.Lateral,
            ThreatCategory.Injector => AttackStage.Injection,
            ThreatCategory.Persistence => AttackStage.Persistence,
            ThreatCategory.Evasion or ThreatCategory.Rootkit => AttackStage.Evasion,
            ThreatCategory.Downloader => AttackStage.Delivery,
            ThreatCategory.Backdoor => AttackStage.Control,
            ThreatCategory.Miner => AttackStage.Impact,
            ThreatCategory.Trojan or ThreatCategory.Dropper or ThreatCategory.Exploit or ThreatCategory.Script or ThreatCategory.HackTool =>
                AttackStage.Execution,
            _ => AttackStage.Origin
        };
    }

    /// <summary>
    /// Indices d'un lancement : la ligne de commande (chaque règle), la question posée au PC s'il s'agit d'une commande de
    /// reconnaissance, et le programme lui-même s'il est inconnu et que son analyse trouve quelque chose.
    /// </summary>
    public static List<StoryFact> FromLaunch(DateTime utc, int pid, string image, string? commandLine, CommandLineAnalysis? cmd, ScanResult? scan)
    {
        string name = Path.GetFileName(image);
        var facts = new List<StoryFact>();
        if (cmd is not null)
        {
            foreach (var f in cmd.Findings.Where(f => f.Score >= 10))
            {
                var stage = Of(f.RuleId + " " + f.Name, f.Category);
                facts.Add(new StoryFact(utc, pid, name, stage, f.Score, f.RuleId, $"{name} : {f.Description}") { Filed = true });
            }
        }

        var recon = ReconCommands.Classify(image, commandLine);
        if (recon is not null)
        {
            facts.RemoveAll(f => f.Stage == AttackStage.Discovery); // une commande = une question, même si une règle la note aussi
            facts.Add(new StoryFact(utc, pid, name, recon.Stage, recon.Weight, recon.Kind, recon.Stage == AttackStage.Discovery ? recon.Kind : $"{name} : {recon.Kind}"));
        }

        if (scan is { Skipped: false } && (scan.Kind & FileKind.PE) != 0 &&
            scan.Trust is TrustLevel.Unknown or TrustLevel.Unsigned or TrustLevel.UntrustedSignature)
        {
            int content = Math.Min(scan.Score, scan.Findings.Where(f => !DecisionCenter.IsContext(f)).Sum(f => f.Score));
            var top = scan.Findings.Where(f => !DecisionCenter.IsContext(f) && f.Score > 0).MaxBy(f => f.Score);
            if (content >= 10 && top is not null)
            {
                // Première phrase seulement (l'avis du modèle, sans sa liste de raisons) : le récit reste court.
                string why = top.Description.Split(" · ")[0];
                facts.Add(new StoryFact(utc, pid, name, AttackStage.Origin, content, "ORIGIN", $"{name} : {why}") { Filed = true });
            }
        }

        return facts;
    }
}

/// <summary>
/// Commandes de RECONNAISSANCE : celles qu'un attaquant lance juste après être entré, pour savoir qui il est, où il est et
/// ce qui le protège. Chacune est banale ; c'est leur nombre, dans une même famille de processus, qui compte.
/// </summary>
public static class ReconCommands
{
    private static string U(string masked) => masked.Replace("{~}", "", StringComparison.Ordinal);

    public sealed record Recon(string Kind, AttackStage Stage, int Weight);

    private static readonly string[] Shells = { "cmd.exe", "powershell.exe", "pwsh.exe" };

    /// <summary>Terminal ouvert pour taper des commandes (et non pour exécuter un script ou une commande donnée).</summary>
    public static bool IsInteractiveShell(string image, string? commandLine)
    {
        string name = Path.GetFileName(image).ToLowerInvariant();
        if (!Shells.Contains(name))
        {
            return false;
        }

        var args = Args(commandLine);
        if (name == "cmd.exe")
        {
            return !args.Any(a => a.Equals("/c", StringComparison.OrdinalIgnoreCase) || a.Equals("/r", StringComparison.OrdinalIgnoreCase));
        }

        string[] run = { "-c", "-command", "-f", "-file", "-e", "-ec", "-enc", "-encodedcommand", "/c", "/command", "/f", "/file" };
        return !args.Any(a => run.Contains(a.ToLowerInvariant()) || a.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase));
    }

    public static Recon? Classify(string image, string? commandLine)
    {
        string exe = Path.GetFileNameWithoutExtension(image).ToLowerInvariant();
        var args = Args(commandLine).Select(a => a.ToLowerInvariant()).ToList();
        string all = " " + string.Join(" ", args) + " ";
        bool Has(params string[] words) => words.Any(w => args.Contains(w));
        Recon D(string kind) => new(kind, AttackStage.Discovery, 10);

        switch (exe)
        {
            case var e when e == U("who{~}ami"):
                return D("identité");
            case "hostname" or "systeminfo":
                return D("système");
            case "ipconfig" or "arp" or "netstat" or "nbtstat" or "getmac" or "nslookup" or "route" when exe != "route" || Has("print"):
                return D("réseau");
            case "net" or "net1":
                string verb = args.FirstOrDefault(a => !a.StartsWith('/') && !a.StartsWith('-')) ?? "";
                bool domain = all.Contains(" /domain", StringComparison.Ordinal) || all.Contains(U("domain a{~}dmins"), StringComparison.Ordinal);
                if (verb is "user" or "localgroup" && Has("/add"))
                {
                    // Création d'un compte, ou ajout d'un compte à un groupe : une porte d'entrée qui survit au redémarrage.
                    return new Recon(verb == "user" ? U("compte Windows cr{~}éé") : U("compte ajouté à un gr{~}oupe local"), AttackStage.Persistence, 40);
                }

                return verb switch
                {
                    "user" or "users" or "localgroup" or "group" or "accounts" => D(domain ? "domaine" : "comptes"),
                    "view" or "share" or "session" or "use" when args.Count <= 2 => D("partages réseau"),
                    "start" when args.Count == 1 => D("services"),
                    "config" => D("système"),
                    _ => null
                };
            case "tasklist" or "qprocess":
                return D("processus");
            case "quser" or "qwinsta":
                return D("sessions");
            case "query" when Has("user", "session"):
                return D("sessions");
            case "sc" when Has("query", "queryex"):
                return D("services");
            case "schtasks" when Has("/query"):
                return D("tâches planifiées");
            case "driverquery":
                return D("pilotes");
            case var e when e == U("nlt{~}est") || e == U("dsq{~}uery") || e == "setspn" || e == U("adf{~}ind"):
                return D("domaine");
            case "fltmc" when args.Count == 0 || Has("filters", "instances"):
                return D("défenses");
            case "cmdkey" when Has("/list", "/l"):
                return D("identifiants enregistrés");
            case "netsh":
                if (all.Contains(" wlan ", StringComparison.Ordinal) && all.Contains(U("key={~}clear"), StringComparison.Ordinal))
                {
                    return new Recon(U("mots de passe Wi-Fi affich{~}és en clair"), AttackStage.Credentials, 45);
                }

                if (all.Contains(" wlan show ", StringComparison.Ordinal))
                {
                    return D("réseaux Wi-Fi");
                }

                return all.Contains(" firewall show ", StringComparison.Ordinal) || all.Contains(" advfirewall show ", StringComparison.Ordinal)
                    ? D("défenses")
                    : null;
            case "wmic":
                if (all.Contains(U("securitycen{~}ter"), StringComparison.Ordinal))
                {
                    return D("défenses");
                }

                if (!Has("get", "list", "brief", "full"))
                {
                    return null;
                }

                return args.FirstOrDefault(a => !a.StartsWith('/') && !a.StartsWith('-')) switch
                {
                    "process" => D("processus"),
                    "useraccount" or "group" or "sysaccount" => D("comptes"),
                    "nicconfig" or "nic" or "netuse" or "share" => D("réseau"),
                    "service" or "startup" => D("services"),
                    "product" or "qfe" => D("logiciels installés"),
                    "os" or "computersystem" or "bios" or "csproduct" or "logicaldisk" or "cpu" => D("système"),
                    _ => null
                };
            default:
                return null;
        }
    }

    /// <summary>Arguments d'une ligne de commande (le programme lui-même exclu), guillemets retirés.</summary>
    public static List<string> Args(string? commandLine)
    {
        var result = new List<string>();
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return result;
        }

        var current = new System.Text.StringBuilder();
        bool quoted = false;
        foreach (char c in commandLine)
        {
            if (c == '"')
            {
                quoted = !quoted;
            }
            else if (char.IsWhiteSpace(c) && !quoted)
            {
                if (current.Length > 0)
                {
                    result.Add(current.ToString());
                    current.Clear();
                }
            }
            else
            {
                current.Append(c);
            }
        }

        if (current.Length > 0)
        {
            result.Add(current.ToString());
        }

        if (result.Count > 0)
        {
            result.RemoveAt(0); // le programme
        }

        return result;
    }
}
