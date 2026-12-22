using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows.Input;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;

namespace Rempart.UI.ViewModels;

/// <summary>
/// Un bastion vu de près : ce que fait son bouclier, trois choses qu'il garde (montrées sur l'image et dans la fiche), et ce qu'il
/// a vu aujourd'hui. Tous les chiffres viennent du service ; quand il n'en donne pas, la fiche dit seulement ce qui est surveillé.
/// </summary>
public sealed class CloseUpViewModel : ObservableObject
{
    private const int ShownLines = 3;

    /// <summary>Ordre des flèches « précédent » et « suivant » : le donjon, puis le tour des remparts.</summary>
    private static readonly int[] Round = { 6, 2, 3, 4, 5, 0, 1 };

    private readonly DashboardViewModel _home;
    private int _index = -1;
    private int _focus = -1;
    private IReadOnlyList<CloseUpItem> _items = Array.Empty<CloseUpItem>();

    public CloseUpViewModel(DashboardViewModel home)
    {
        _home = home;
        FocusCommand = new RelayCommand(p =>
        {
            if (p is CloseUpItem item)
            {
                Focus = item.Index;
            }
        });
        OverviewCommand = new RelayCommand(() => Focus = -1);
        OpenPageCommand = new RelayCommand(p =>
        {
            if (p is string { Length: > 0 } page)
            {
                Shell.Navigate(page);
            }
        });
    }

    /// <summary>On demande à revoir toute la citadelle (« Tableau de bord » dans le menu) : la vue y revient en volant.</summary>
    public event Action? LeaveRequested;

    public void RequestLeave() => LeaveRequested?.Invoke();

    private MainViewModel Shell => _home.Shell;

    public ICommand FocusCommand { get; }
    public ICommand OverviewCommand { get; }
    public ICommand OpenPageCommand { get; }

    /// <summary>Le bastion vu de près, -1 sur l'accueil.</summary>
    public int Index => _index;
    public bool IsOpen => _index >= 0;
    public int PreviousIndex => Round[(Array.IndexOf(Round, _index) + Round.Length - 1) % Round.Length];
    public int NextIndex => Round[(Array.IndexOf(Round, _index) + 1) % Round.Length];
    public string PreviousName => IsOpen ? _home.Bastions[PreviousIndex].Name : "";
    public string NextName => IsOpen ? _home.Bastions[NextIndex].Name : "";

    /// <summary>La chose regardée de tout près (0 à 2), -1 pour le bastion entier.</summary>
    public int Focus
    {
        get => _focus;
        set
        {
            if (Set(ref _focus, value))
            {
                OnPropertyChanged(nameof(Focused));
                OnPropertyChanged(nameof(IsOverview));
            }
        }
    }

    public CloseUpItem? Focused => _focus >= 0 && _focus < _items.Count ? _items[_focus] : null;
    public bool IsOverview => _focus < 0;

    public BastionViewModel? Bastion => IsOpen ? _home.Bastions[_index] : null;
    public string Title => Bastion is { } b ? b.Shield?.Name ?? b.Name : "";
    public string Place => IsOpen ? Loc.T(Scenes[_index].Place) : "";
    public bool IsOn => Bastion?.Shield is { Enabled: true };
    public string Text => !IsOpen ? "" : IsOn ? Bastion!.Shield!.Description
        : Loc.T(Shell.IsOnline ? "Ce bouclier est éteint. Ce qu'il gardait n'est plus surveillé." : "Le service de Rempart est arrêté : rien n'est surveillé.");

    /// <summary>Seulement quand tout ne va pas bien (mode dégradé, panne) : ce que dit le bouclier.</summary>
    public string Trouble => Bastion?.Shield is { Enabled: true, Status: ShieldStatus.Degraded or ShieldStatus.Error } s ? Loc.T(s.StatusText) : "";

    public IReadOnlyList<CloseUpItem> Items => _items;
    public IReadOnlyList<RecentLine> Log { get; private set; } = Array.Empty<RecentLine>();
    public bool LogEmpty => Log.Count == 0;

    public void Open(int bastion)
    {
        _index = bastion;
        _focus = -1;
        _items = Array.Empty<CloseUpItem>();
        Refresh();
        OnPropertyChanged(string.Empty);
    }

    public void Close()
    {
        if (!IsOpen)
        {
            return;
        }

        _index = _focus = -1;
        _items = Array.Empty<CloseUpItem>();
        Log = Array.Empty<RecentLine>();
        OnPropertyChanged(string.Empty);
    }

    /// <summary>Relit tout ce que la fiche montre (appelé à chaque nouvel état, et chaque seconde tant qu'elle est ouverte).</summary>
    public void Refresh()
    {
        if (Bastion is not { } bastion)
        {
            return;
        }

        var scene = Scenes[_index];
        if (_items.Count == 0)
        {
            _items = scene.Items.Select((s, k) => new CloseUpItem(k, s)).ToList();
            OnPropertyChanged(nameof(Items));
        }

        var alert = Shell.Alerts.FirstOrDefault(a => DashboardViewModel.ShieldOf(a) == bastion.ShieldId);
        int waiting = alert is null ? 0 : Shell.Alerts.Count(a => DashboardViewModel.ShieldOf(a) == bastion.ShieldId);
        for (int k = 0; k < _items.Count; k++)
        {
            bool decides = waiting > 0 && k == scene.DecisionItem;
            _items[k].Apply(decides ? new CloseUpValue(Loc.F("{0} à décider", waiting), Number(waiting), Loc.Plural(waiting, "décision vous attend", "décisions vous attendent"))
                : !IsOn ? new CloseUpValue(Loc.T("éteint"), Loc.T("Éteint"), "")
                : scene.Items[k].Read(Shell, bastion.Shield!), decides ? alert : null, decides ? "ask" : IsOn ? "" : "off", Shell);
        }

        var lines = TodayOf(bastion.ShieldId);
        if (!lines.SequenceEqual(Log))
        {
            Log = lines;
            OnPropertyChanged(nameof(Log));
            OnPropertyChanged(nameof(LogEmpty));
        }

        foreach (string name in new[] { nameof(Title), nameof(IsOn), nameof(Text), nameof(Trouble) })
        {
            OnPropertyChanged(name);
        }
    }

    private static string Number(long value) => value.ToString("N0", Loc.Culture);

    // ------------------------------------------------------------------ Aujourd'hui

    private List<RecentLine> TodayOf(string shieldId)
    {
        var lines = new List<RecentLine>();
        string last = "";
        foreach (var e in Shell.Activity) // du plus récent au plus ancien
        {
            if (e.TimestampUtc.ToLocalTime().Date != DateTime.Today)
            {
                break;
            }

            if (ShieldOf(e) != shieldId)
            {
                continue;
            }

            string title = Loc.T(e.Title), what = ActionToTextConverter.Short(e.Action);
            string line = DecisionItem.NameOf(e.ProcessName, e.Path) is { } name && what.Length > 0 ? name : title;
            if (line == last)
            {
                continue; // dix connexions du même programme : une ligne suffit
            }

            last = line;
            lines.Add(new RecentLine(TimeAgoConverter.Short(e.TimestampUtc), line, what, title + (string.IsNullOrEmpty(e.Detail) ? "" : "\n" + Loc.T(e.Detail)), lines.Count == 0));
            if (lines.Count == ShownLines)
            {
                break;
            }
        }

        return lines;
    }

    private static string ShieldOf(ActivityEvent e) => e.ShieldId is { Length: > 0 } id ? id : e.Kind switch
    {
        ActivityKind.FileScan => ShieldIds.FileSystem,
        ActivityKind.ProcessStart => ShieldIds.Process,
        ActivityKind.Network => ShieldIds.Network,
        ActivityKind.Ransomware => ShieldIds.Ransomware,
        ActivityKind.Script => ShieldIds.Script,
        ActivityKind.Spyware => ShieldIds.Spyware,
        ActivityKind.Detection => e.Action is ActionTaken.Terminated or ActionTaken.Suspended ? ShieldIds.Process : ShieldIds.FileSystem,
        _ => ""
    };

    // ------------------------------------------------------------------ Les sept lieux

    /// <param name="DecisionItem">La chose où se range un programme ou un fichier qui attend une décision.</param>
    private sealed record Scene(string Place, int DecisionItem, CloseUpSpot[] Items);

    private static long? Fact(ShieldItemViewModel shield, string name) => shield.Facts.TryGetValue(name, out long value) ? value : null;

    private static CloseUpValue Count(long value, string one, string many, string unit) => new(Loc.Plural(value, one, many), Number(value), Loc.T(unit));

    /// <summary>Un nombre quand il y en a un, sinon un mot (« aucune », « vide »).</summary>
    private static CloseUpValue CountOr(long value, string none, string one, string many, string unit) =>
        new(value == 0 ? Loc.T(none) : Loc.Plural(value, one, many), Number(value), Loc.T(unit));

    private static CloseUpValue Word(string value, string big, string unit) => new(Loc.T(value), Loc.T(big), Loc.T(unit));

    private static CloseUpValue FactOr(long? fact, string one, string many, string unit, string unknown, string big) =>
        fact is { } n ? Count(n, one, many, unit) : Word(unknown, big, "");

    private static readonly Scene[] Scenes =
    {
        new("La cour d'essai", 1, new CloseUpSpot[]
        {
            new("Zone d'essai", (0.004, -0.012, 0.090), (-215, -30),
                "Un script arrivé par une page web ou une pièce jointe peut être essayé ici, entre quatre murs. Rempart regarde ce qu'il veut faire, sans toucher à votre PC.",
                (_, _) => Word("isolée du PC", "Isolée", "rien n'en sort")),
            new("Lecture des scripts", (0, 0.030, 0.112), (130, -150),
                "PowerShell, VBScript, macros et pages web piégées : le contenu est décodé avant d'être jugé.",
                (shell, _) => Count(shell.Status.Stats.ScriptsAnalyzed, "{0:N0} lu", "{0:N0} lus", "scripts lus en tout")),
            new("Alerte de Windows", (0.066, -0.052, 0.112), (-95, -90),
                "Windows montre à Rempart le contenu d'un script au moment de l'exécuter, même s'il était caché.",
                (_, shield) => shield.Status == ShieldStatus.Active ? Word("active", "Active", "liaison avec Windows") : Word("indisponible", "Indisponible", "liaison avec Windows"))
        }),
        new("La tour de guet", 0, new CloseUpSpot[]
        {
            new("Mots de passe", (0, 0, 0.172), (-20, -100),
                "Un programme qui ouvre le coffre de mots de passe d'un navigateur est vu tout de suite. S'il n'a rien à y faire, il est signalé ou arrêté.",
                (_, shield) => new CloseUpValue(Loc.T("surveillés"), Number(shield.EventsProcessed), Loc.T("accès contrôlés depuis le démarrage de Rempart"))),
            new("Cookies et portefeuilles", (0.066, -0.002, 0.108), (-190, -60),
                "Les cookies ouvrent vos comptes sans mot de passe. Rempart les garde comme des mots de passe, avec les portefeuilles de cryptomonnaie.",
                (_, shield) => CountOr(shield.ThreatsBlocked, "surveillés", "{0:N0} vol arrêté", "{0:N0} vols arrêtés", "vols arrêtés depuis le démarrage de Rempart")),
            new("Mémoire de Windows", (-0.066, -0.002, 0.108), (130, -85),
                "Windows garde vos identifiants en mémoire. Rempart repère le programme qui essaie de les copier.",
                (_, _) => Word("surveillée", "Surveillée", "là où Windows garde vos identifiants"))
        }),
        new("Les trois entrepôts", 0, new CloseUpSpot[]
        {
            new("Contrôle à l'arrivée", (0.040, -0.044, 0.110), (-150, -70),
                "Téléchargements, clés USB, pièces jointes : chaque nouveau fichier est analysé dès son arrivée.",
                (_, shield) => Count(shield.EventsProcessed, "{0:N0} vérifié", "{0:N0} vérifiés", "fichiers vérifiés depuis le démarrage de Rempart")),
            new("Quarantaine", (0, 0, 0.140), (10, -120),
                "Un fichier dangereux est chiffré et mis sous clé. Il ne peut plus s'ouvrir, mais vous pouvez encore le récupérer.",
                (shell, _) => CountOr(shell.Status.QuarantineCount, "vide", "{0:N0} enfermé", "{0:N0} enfermés", "fichiers enfermés") with { Lines = Locked(shell) },
                "Ouvrir la quarantaine", "quarantine"),
            new("Lecteurs", (-0.050, 0, 0.110), (150, -85),
                "Disques internes, clés USB et disques externes, dès qu'ils sont branchés.",
                (_, shield) => FactOr(Fact(shield, ShieldFacts.Drives), "{0:N0} surveillé", "{0:N0} surveillés", "lecteurs surveillés", "surveillés", "Surveillés"))
        }),
        new("La forge", 1, new CloseUpSpot[]
        {
            new("Programmes contrôlés", (-0.030, 0.006, 0.152), (-120, -95),
                "La forge fume tant que ce bouclier travaille. Chaque programme qui démarre passe par ici.",
                (shell, _) => new CloseUpValue(Number(shell.Status.Stats.ProcessesMonitored), Number(shell.Status.Stats.ProcessesMonitored), Loc.T("lancements contrôlés en tout")),
                "Voir l'activité", "activity"),
            new("En pause", (0, -0.020, 0.104), (-215, 10),
                "Un programme inconnu est figé le temps de l'analyser. S'il est sain, il repart tout seul. Sinon, il attend votre décision ici.",
                (_, _) => new CloseUpValue(Loc.T("aucun"), "0", Loc.T("programme en attente"))),
            new("Injections", (0.052, -0.030, 0.108), (150, -110),
                "Certains virus glissent leur code dans un autre programme pour se cacher. Rempart repère celui qui essaie.",
                (shell, _) => CountOr(Injections(shell), "aucune", "{0:N0} repérée", "{0:N0} repérées", "dans le journal des menaces"),
                "Voir les menaces", "threats")
        }),
        new("La poudrière", 1, new CloseUpSpot[]
        {
            new("Fichiers leurres", (-0.078, -0.030, 0.100), (-120, -130),
                "De faux documents, placés à côté des vrais. Le programme qui y touche se dénonce tout seul.",
                (_, shield) => Fact(shield, ShieldFacts.Decoys) is { } n ? CountOr(n, "aucun", "{0:N0} en place", "{0:N0} en place", "leurres en place") : Word("en place", "En place", "")),
            new("Chiffrement en cours", (0, 0, 0.124), (20, -185),
                "Si un programme se met à chiffrer vos fichiers, Rempart le repère au bout de quelques-uns.",
                (_, shield) => CountOr(shield.ThreatsBlocked, "aucun", "{0:N0} arrêté", "{0:N0} arrêtés", "chiffrements arrêtés depuis le démarrage de Rempart")),
            new("Copies de Windows", (0.054, 0, 0.127), (170, -110),
                "Les rançongiciels effacent d'abord les copies de sauvegarde de Windows. Rempart repère celui qui essaie.",
                (_, _) => Word("surveillées", "Surveillées", "copies de sauvegarde"))
        }),
        new("Le corps de garde", 0, new CloseUpSpot[]
        {
            new("Connexions", (0, 0.012, 0.158), (-30, -170),
                "La tourelle voit passer chaque connexion, dans les deux sens.",
                (shell, _) => Count(shell.Status.Stats.ConnectionsMonitored, "{0:N0} inspectée", "{0:N0} inspectées", "connexions inspectées en tout"),
                "Ouvrir le pare-feu", "firewall"),
            new("Adresses bloquées", (0.045, -0.012, 0.114), (165, -120),
                "Des serveurs connus pour distribuer ou piloter des virus, et ceux que vous avez bloqués.",
                (_, shield) => Fact(shield, ShieldFacts.BlockedAddresses) is { } n ? CountOr(n, "aucune", "{0:N0}", "{0:N0}", "adresses bloquées") : Word("surveillées", "Surveillées", ""),
                "Ouvrir le pare-feu", "firewall"),
            new("Applications coupées", (-0.050, -0.020, 0.114), (-160, -80),
                "Un programme qui essaie d'envoyer vos fichiers ailleurs perd son accès au réseau.",
                (_, shield) => Fact(shield, ShieldFacts.BlockedApps) is { } n ? CountOr(n, "aucune", "{0:N0}", "{0:N0}", "applications sans réseau") : Word("surveillées", "Surveillées", ""),
                "Ouvrir le pare-feu", "firewall")
        }),
        new("Le donjon", 0, new CloseUpSpot[]
        {
            new("Lancés avec Windows", (0, 0, 0.170), (-10, -90),
                "Au cœur de la place : ce qui s'installe ici revient à chaque allumage du PC.",
                (_, shield) => FactOr(Fact(shield, ShieldFacts.StartupEntries), "{0:N0} inscription", "{0:N0} inscriptions", "inscriptions au démarrage, toutes surveillées", "surveillés", "Surveillés")),
            new("Tâches et services", (-0.058, -0.034, 0.118), (-165, -105),
                "Les virus aiment se cacher dans une tâche planifiée ou un service.",
                (_, shield) => FactOr(Fact(shield, ShieldFacts.TasksAndServices), "{0:N0} surveillé", "{0:N0} surveillés", "tâches planifiées et services surveillés", "surveillés", "Surveillés")),
            new("Registre", (0.058, -0.034, 0.118), (180, -130),
                "Les clés Run, Winlogon et les autres emplacements de démarrage : tout changement est examiné.",
                (_, shield) => CountOr(shield.EventsProcessed, "rien de nouveau", "{0:N0} changement vu", "{0:N0} changements vus", "changements examinés depuis le démarrage de Rempart"))
        })
    };

    private static long Injections(MainViewModel shell)
    {
        string family = ThreatExplainer.Explain("Rempart:Behavior/CodeInjection").Family;
        return shell.Threats.Items.Where(i => i.Family == family).Sum(i => (long)Math.Max(1, i.Record.Occurrences));
    }

    private static IReadOnlyList<RecentLine> Locked(MainViewModel shell) => shell.Quarantine.Rows.OrderByDescending(r => r.Item.QuarantinedUtc).Take(ShownLines)
        .Select((r, i) => new RecentLine(TimeAgoConverter.Short(r.Item.QuarantinedUtc), System.IO.Path.GetFileName(r.Item.OriginalPath), "", r.Item.OriginalPath, i == 0)).ToList();
}

/// <summary>Une chose gardée par un bastion : sa place sur l'image (<paramref name="At"/>, voir Relief.Spot) et celle de son étiquette.</summary>
public sealed record CloseUpSpot(string Title, (double Along, double Outward, double Height) At, (double X, double Y) Label, string Text,
    Func<MainViewModel, ShieldItemViewModel, CloseUpValue> Read, string Link = "", string Page = "");

/// <summary>En deux mots (étiquette et liste), puis en grand avec son unité (vue de tout près).</summary>
public sealed record CloseUpValue(string Short, string Big, string Unit)
{
    public IReadOnlyList<RecentLine> Lines { get; init; } = Array.Empty<RecentLine>();
}

/// <summary>Une chose gardée, telle qu'affichée.</summary>
public sealed class CloseUpItem : ObservableObject
{
    private CloseUpValue _value = new("", "", "");
    private string _tone = "";
    private DecisionItem? _decision;

    public CloseUpItem(int index, CloseUpSpot spot)
    {
        Index = index;
        Spot = spot;
    }

    public int Index { get; }
    public CloseUpSpot Spot { get; }
    public string Title => Loc.T(Spot.Title);
    public string Text => Loc.T(Spot.Text);
    public string Link => Loc.T(Spot.Link);
    public string Page => Spot.Page;
    public bool HasLink => Spot.Page.Length > 0;
    public string Value => _value.Short;
    public string Big => _value.Big;
    public string Unit => _value.Unit;
    public IReadOnlyList<RecentLine> Lines => _value.Lines;
    public bool HasLines => _value.Lines.Count > 0 && _decision is null;

    /// <summary>« ask » (à décider), « off » (éteint), vide sinon.</summary>
    public string Tone { get => _tone; private set => Set(ref _tone, value); }
    public DecisionItem? Decision => _decision;
    public bool HasDecision => _decision is not null;
    public string FullName => Title + ", " + Value;

    internal void Apply(CloseUpValue value, PendingAlert? alert, string tone, MainViewModel shell)
    {
        Tone = tone;
        bool sameAlert = _decision?.Alert == alert;
        if (sameAlert && value.Short == _value.Short && value.Big == _value.Big && value.Unit == _value.Unit && value.Lines.SequenceEqual(_value.Lines))
        {
            return;
        }

        _value = value;
        if (!sameAlert)
        {
            _decision = alert is null ? null : new DecisionItem(alert, shell);
        }

        OnPropertyChanged(string.Empty);
    }
}
