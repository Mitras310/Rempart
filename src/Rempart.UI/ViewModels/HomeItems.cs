using System.Text.RegularExpressions;
using System.Windows.Input;
using System.Windows.Media;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;

namespace Rempart.UI.ViewModels;

/// <summary>
/// Un bastion de la citadelle (accueil) : un bouclier, son état en deux mots, et la lumière qui va avec.
/// Le septième, « Démarrage », est le donjon au centre.
/// </summary>
public sealed class BastionViewModel : ObservableObject
{
    private readonly string _name;
    private ShieldItemViewModel? _shield;
    private string _state = "";
    private string _tone = "";
    private char _letter = CitadelPicture.Off;
    private double _left, _top;
    private Geometry? _lead;
    private System.Windows.HorizontalAlignment _align;
    private bool _hover;

    public BastionViewModel(int index, string shieldId, string name)
    {
        Index = index;
        ShieldId = shieldId;
        _name = name;
    }

    /// <summary>Place autour de la citadelle (60° chacun, 0 à droite, sens inverse des aiguilles d'une montre) ; 6 : le donjon.</summary>
    public int Index { get; }
    public string ShieldId { get; }
    public string Name => Loc.T(_name);
    public string FullName => Name + ", " + State;

    public ShieldItemViewModel? Shield { get => _shield; set => Set(ref _shield, value); }

    public string State
    {
        get => _state;
        private set
        {
            if (Set(ref _state, value))
            {
                OnPropertyChanged(nameof(FullName));
            }
        }
    }

    /// <summary>« ask » (à décider), « danger » (attaque, panne), « off » (éteint), vide sinon.</summary>
    public string Tone { get => _tone; private set => Set(ref _tone, value); }
    public char Letter => _letter;

    /// <summary>La souris est sur le bastion ou sur son étiquette : les deux répondent ensemble.</summary>
    public bool Hover { get => _hover; set => Set(ref _hover, value); }

    /// <summary>Place de l'étiquette et de son trait de rappel, posées par la vue.</summary>
    public double Left { get => _left; set => Set(ref _left, value); }
    public double Top { get => _top; set => Set(ref _top, value); }
    public System.Windows.HorizontalAlignment Align { get => _align; set => Set(ref _align, value); }
    public Geometry? Lead { get => _lead; set => Set(ref _lead, value); }

    /// <returns>Vrai si la lumière du bastion change.</returns>
    public bool Update(bool online, int pending, int recent, bool underAttack)
    {
        (char letter, string tone, string state) = Shield switch
        {
            _ when !online => (CitadelPicture.Off, "off", Loc.T("arrêté")),
            null => (CitadelPicture.Off, "off", Loc.T("absent")),
            { Enabled: false } => (CitadelPicture.Off, "off", Loc.T("éteint")),
            { Status: ShieldStatus.Error } => (CitadelPicture.Attack, "danger", Loc.T("en panne")),
            _ when pending > 0 => (CitadelPicture.Ask, "ask", Loc.F("{0} à décider", pending)),
            _ when underAttack && recent > 0 => (CitadelPicture.Attack, "danger", Loc.Plural(recent, "{0} arrêtée à l'instant", "{0} arrêtées à l'instant")),
            { Status: ShieldStatus.Starting } => (CitadelPicture.Off, "", Loc.T("démarre")),
            { Status: ShieldStatus.Degraded } => (CitadelPicture.On, "", Loc.T("actif en partie")),
            { ThreatsBlocked: > 0 } s => (CitadelPicture.On, "", Loc.Plural(s.ThreatsBlocked, "{0:N0} bloqué", "{0:N0} bloqués")),
            _ => (CitadelPicture.On, "", Loc.T("rien à signaler"))
        };
        State = state;
        Tone = tone;
        bool changed = letter != _letter;
        _letter = letter;
        return changed;
    }
}

/// <summary>Une décision attendue : le programme, la raison en une ou deux lignes, et les deux réponses possibles.</summary>
public sealed class DecisionItem : ObservableObject
{
    private static readonly Regex Technical = new(@"^\s*Rempart:\S+\s*\(score \d+/100\)\.?\s*|\s*\(Rempart:[^)]*\)", RegexOptions.Compiled);

    public DecisionItem(PendingAlert alert, MainViewModel shell)
    {
        Alert = alert;
        bool file = alert.Kind == AlertKind.SuspiciousFile;
        Primary = file ? shell.QuarantineAlertCommand : shell.TerminateAlertCommand;
        Secondary = alert.Kind switch
        {
            AlertKind.SuspendedProcess => shell.AllowAlertCommand,
            AlertKind.SuspiciousFile => shell.ExcludeAlertCommand,
            _ => shell.IgnoreAlertCommand
        };
        Ignore = shell.IgnoreAlertCommand;
    }

    public PendingAlert Alert { get; }
    public ICommand Primary { get; }
    public ICommand Secondary { get; }
    public ICommand Ignore { get; }
    public bool IsFile => Alert.Kind == AlertKind.SuspiciousFile;
    public string PrimaryText => Loc.T(IsFile ? "Isoler" : "Arrêter");
    public string SecondaryText => Loc.T(Alert.Kind switch { AlertKind.SuspendedProcess => "Autoriser", AlertKind.SuspiciousFile => "Faire confiance", _ => "Ignorer" });
    public string PrimaryTip => Loc.T(IsFile
        ? "Chiffre le fichier et le retire de son emplacement (restaurable). Peut empêcher un logiciel installé de fonctionner."
        : "Ferme le programme tout de suite.");
    public string SecondaryTip => Loc.T(Alert.Kind switch
    {
        AlertKind.SuspendedProcess => "Le programme reprend là où il s'était arrêté.",
        AlertKind.SuspiciousFile => "Le fichier ne sera plus jamais signalé (tant qu'il n'est pas modifié).",
        _ => "Range cette alerte sans rien changer."
    });

    /// <summary>Le nom du programme ou du fichier ; à défaut, le titre de l'alerte.</summary>
    public string Name => NameOf(Alert.ProcessName, Alert.Path) ?? Loc.T(Alert.Title);

    /// <summary>La raison, sans le nom technique de la règle (il reste visible dans « Menaces bloquées »).</summary>
    public string Reason => string.IsNullOrEmpty(Alert.Detail) ? Loc.T(Alert.Title) : Technical.Replace(Alert.Detail, "").Trim();

    internal static string? NameOf(string? process, string? path)
    {
        if (!string.IsNullOrEmpty(process))
        {
            return process;
        }

        int cut = path?.LastIndexOfAny(new[] { '\\', '/' }) ?? -1;
        return string.IsNullOrEmpty(path) ? null : cut >= 0 && cut < path.Length - 1 ? path[(cut + 1)..] : path;
    }
}

/// <summary>Une ligne de « Aujourd'hui » : il y a combien de temps, quel programme, ce qui a été fait.</summary>
public sealed record RecentLine(string When, string Name, string What, string Tip, bool First);
