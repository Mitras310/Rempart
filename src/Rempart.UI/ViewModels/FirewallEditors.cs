using System;
using System.Collections.Generic;
using System.Linq;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;

namespace Rempart.UI.ViewModels;

/// <summary>Libellés du pare-feu.</summary>
public static class NetText
{
    public static string Policy(AppNetPolicy p) => p switch
    {
        AppNetPolicy.Allow => "Autorisé",
        AppNetPolicy.Block => "Bloqué",
        AppNetPolicy.LanOnly => "Réseau local seulement",
        AppNetPolicy.InternetOnly => "Internet seulement",
        AppNetPolicy.OutOnly => "Sortant seulement",
        AppNetPolicy.InOnly => "Entrant seulement",
        _ => "Selon le mode"
    };

    public static string Direction(NetDirection d) => d switch { NetDirection.In => "Entrant", NetDirection.Out => "Sortant", _ => "Entrant et sortant" };

    public static string Protocol(NetProtocol p) => p switch { NetProtocol.Tcp => "TCP", NetProtocol.Udp => "UDP", NetProtocol.Icmp => "Ping (ICMP)", _ => "Tous" };

    public static string Mode(FirewallMode m) => m switch
    {
        FirewallMode.Ask => "Demander",
        FirewallMode.Strict => "Strict",
        FirewallMode.LanOnly => "Réseau local seulement",
        FirewallMode.Offline => "Hors ligne",
        _ => "Normal"
    };

    public static string Schedule(NetSchedule? s)
    {
        if (s is null)
        {
            return "";
        }

        string[] names = Loc.IsEnglish ? new[] { "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun" } : new[] { "lun", "mar", "mer", "jeu", "ven", "sam", "dim" };
        string days = (s.Days & 0x7F) switch
        {
            0x7F => "tous les jours",
            0x1F => "en semaine",
            0x60 => "le week-end",
            _ => string.Join(" ", names.Where((_, i) => (s.Days & (1 << i)) != 0))
        };
        return $"{days}, {s.From} → {s.To}";
    }

    public static string Until(DateTime? utc) => utc is not { } u ? "" : u.ToLocalTime() is var l && l.Date == DateTime.Today ? $"jusqu'à {l:HH:mm}" : $"jusqu'au {u.ToLocalTime():dd/MM HH:mm}";
}

public sealed record Choice<T>(string Text, T Value)
{
    public override string ToString() => Text;
}

public sealed class DayToggle : ObservableObject
{
    private bool _on = true;

    public required string Name { get; init; }
    public bool On { get => _on; set => Set(ref _on, value); }
}

/// <summary>Plage horaire modifiable.</summary>
public sealed class ScheduleEditor : ObservableObject
{
    private bool _enabled;
    private string _from = "08:00", _to = "20:00";

    public List<DayToggle> Days { get; } = (Loc.IsEnglish ? new[] { "M", "T", "W", "T", "F", "S", "S" } : new[] { "L", "M", "M", "J", "V", "S", "D" })
        .Select(n => new DayToggle { Name = n }).ToList();
    public bool Enabled { get => _enabled; set => Set(ref _enabled, value); }
    public string From { get => _from; set => Set(ref _from, value); }
    public string To { get => _to; set => Set(ref _to, value); }

    public void Load(NetSchedule? s)
    {
        Enabled = s is not null;
        From = s?.From ?? "08:00";
        To = s?.To ?? "20:00";
        for (int i = 0; i < 7; i++)
        {
            Days[i].On = s is null || (s.Days & (1 << i)) != 0;
        }
    }

    public NetSchedule? ToModel()
    {
        if (!Enabled)
        {
            return null;
        }

        int days = 0;
        for (int i = 0; i < 7; i++)
        {
            days |= Days[i].On ? 1 << i : 0;
        }

        if (days == 0)
        {
            throw new ArgumentException("Choisissez au moins un jour.");
        }

        if (NetSchedule.Minutes(From, -1) < 0 || NetSchedule.Minutes(To, -1) < 0)
        {
            throw new ArgumentException("Écrivez les heures comme 08:30.");
        }

        return new NetSchedule { Days = days, From = From, To = To };
    }
}

/// <summary>Règle en cours de création ou de modification.</summary>
public sealed class RuleEditor : ObservableObject
{
    private string _name = "", _program = "", _localPorts = "", _remotePorts = "", _remote = "", _note = "", _title = "";
    private NetAction _action;
    private NetDirection _direction = NetDirection.Out;
    private NetProtocol _protocol;
    private bool _log = true, _enabled = true;
    private int _minutes;
    private NetRule _source = new();

    public static IReadOnlyList<Choice<NetAction>> Actions { get; } = new Choice<NetAction>[] { new("Bloquer", NetAction.Block), new("Autoriser", NetAction.Allow) };
    public static IReadOnlyList<Choice<NetDirection>> Directions { get; } = new Choice<NetDirection>[] { new("Sortant (vers le réseau)", NetDirection.Out), new("Entrant (vers ce PC)", NetDirection.In), new("Les deux", NetDirection.Both) };
    public static IReadOnlyList<Choice<NetProtocol>> Protocols { get; } = new Choice<NetProtocol>[] { new("Tous", NetProtocol.Any), new("TCP", NetProtocol.Tcp), new("UDP", NetProtocol.Udp), new("Ping (ICMP)", NetProtocol.Icmp) };
    public static IReadOnlyList<Choice<int>> Durations { get; } = new Choice<int>[]
    {
        new("Pour toujours", 0), new("15 minutes", 15), new("1 heure", 60), new("4 heures", 240), new("1 jour", 1440), new("1 semaine", 10080)
    };

    public ScheduleEditor Schedule { get; } = new();
    public string Title { get => _title; private set => Set(ref _title, value); }
    public string Name { get => _name; set => Set(ref _name, value); }
    public string Program { get => _program; set => Set(ref _program, value); }
    public string LocalPorts { get => _localPorts; set => Set(ref _localPorts, value); }
    public string RemotePorts { get => _remotePorts; set => Set(ref _remotePorts, value); }
    public string Remote { get => _remote; set => Set(ref _remote, value); }
    public string Note { get => _note; set => Set(ref _note, value); }
    public NetAction Action { get => _action; set => Set(ref _action, value); }
    public NetDirection Direction { get => _direction; set => Set(ref _direction, value); }
    public NetProtocol Protocol { get => _protocol; set => Set(ref _protocol, value); }
    public bool Log { get => _log; set => Set(ref _log, value); }
    public bool Enabled { get => _enabled; set => Set(ref _enabled, value); }
    public int Minutes { get => _minutes; set => Set(ref _minutes, value); }
    public string ExpiryText => _source.ExpiresUtc is { } u ? "Actuellement " + NetText.Until(u) : "";
    public string Id => _source.Id;

    public void Load(NetRule rule, bool isNew)
    {
        _source = rule;
        Title = isNew ? "Nouvelle règle" : "Modifier la règle";
        Name = rule.Name;
        Program = rule.Program;
        LocalPorts = rule.LocalPorts;
        RemotePorts = rule.RemotePorts;
        Remote = rule.Remote;
        Note = rule.Note;
        Action = rule.Action;
        Direction = rule.Direction;
        Protocol = rule.Protocol;
        Log = rule.Log;
        Enabled = rule.Enabled;
        Minutes = 0;
        Schedule.Load(rule.Schedule);
        OnPropertyChanged(nameof(ExpiryText));
    }

    public NetRule ToRule() => new()
    {
        Id = _source.Id,
        CreatedUtc = _source.CreatedUtc,
        Name = Name.Trim().Length > 0 ? Name.Trim() : Summary(),
        Program = Program.Trim(),
        LocalPorts = LocalPorts.Trim(),
        RemotePorts = RemotePorts.Trim(),
        Remote = Remote.Trim(),
        Note = Note.Trim(),
        Action = Action,
        Direction = Direction,
        Protocol = Protocol,
        Log = Log,
        Enabled = Enabled,
        Schedule = Schedule.ToModel(),
        ExpiresUtc = Minutes > 0 ? DateTime.UtcNow.AddMinutes(Minutes) : null
    };

    private string Summary() => $"{(Action == NetAction.Block ? "Bloquer" : "Autoriser")} {(Program.Length > 0 ? Program.Contains('*') ? Program.Trim('"') : System.IO.Path.GetFileName(Program.Trim('"')) : RemotePorts.Length > 0 ? "port " + RemotePorts : Remote.Length > 0 ? Remote : "tout")}";
}

/// <summary>Règle affichée dans la liste ordonnée.</summary>
public sealed class RuleLine : ObservableObject
{
    private bool _enabled;
    private long _hits;

    public required NetRule Rule { get; init; }
    public required Action<RuleLine, bool> Toggled { get; init; }
    public int Position { get; init; }
    public long Hits
    {
        get => _hits;
        set
        {
            if (Set(ref _hits, value))
            {
                OnPropertyChanged(nameof(HitsText));
            }
        }
    }

    public bool Enabled
    {
        get => _enabled;
        set
        {
            if (Set(ref _enabled, value))
            {
                Toggled(this, value);
            }
        }
    }

    public void Init(bool enabled) => _enabled = enabled;

    public bool IsBlock => Rule.Action == NetAction.Block;
    public string ActionText => IsBlock ? "Bloquer" : "Autoriser";

    public string Summary
    {
        get
        {
            var parts = new List<string> { NetText.Direction(Rule.Direction) };
            if (Rule.Protocol != NetProtocol.Any)
            {
                parts.Add(NetText.Protocol(Rule.Protocol));
            }

            parts.Add(Rule.Program.Length == 0 ? "tous les programmes" : FirewallConfig.IsPublisher(Rule.Program, out string publisher) ? $"programmes signés {publisher}" : Rule.Program.IndexOfAny(new[] { '*', '?' }) >= 0 ? Rule.Program : System.IO.Path.GetFileName(Rule.Program));
            if (Rule.RemotePorts.Length > 0)
            {
                parts.Add($"vers port {Rule.RemotePorts}");
            }

            if (Rule.LocalPorts.Length > 0)
            {
                parts.Add($"port local {Rule.LocalPorts}");
            }

            if (Rule.Remote.Length > 0)
            {
                parts.Add(Rule.Remote.Length > 60 ? Rule.Remote[..59] + "…" : Rule.Remote);
            }

            if (Rule.Schedule is not null)
            {
                parts.Add(NetText.Schedule(Rule.Schedule));
            }

            if (Rule.ExpiresUtc is not null)
            {
                parts.Add(NetText.Until(Rule.ExpiresUtc));
            }

            return string.Join(" · ", parts.Select(Loc.T));
        }
    }

    public string HitsText => Hits > 0 ? Loc.F("{0:N0} fois", Hits) : "";
}

/// <summary>Protection prête à l'emploi.</summary>
public sealed class ProtectionLine : ObservableObject
{
    private bool _on;
    private long _hits;

    public required NetProtection Protection { get; init; }
    public required Action<ProtectionLine, bool> Toggled { get; init; }

    public bool On
    {
        get => _on;
        set
        {
            if (Set(ref _on, value))
            {
                Toggled(this, value);
            }
        }
    }

    public void Sync(bool on, long hits)
    {
        if (_on != on)
        {
            _on = on;
            OnPropertyChanged(nameof(On));
        }

        if (_hits != hits)
        {
            _hits = hits;
            OnPropertyChanged(nameof(HitsText));
        }
    }

    public string Name => Protection.Title;
    public string Text => Protection.Description;
    public string HitsText => _hits > 0 ? $"{_hits:N0} blocage{(_hits > 1 ? "s" : "")}" : "";
}

public sealed record ProtectionGroup(string Name, IReadOnlyList<ProtectionLine> Items);

/// <summary>Mode du pare-feu (carte à cliquer).</summary>
public sealed class ModeCard : ObservableObject
{
    private bool _active;

    public required FirewallMode Mode { get; init; }
    public required string Glyph { get; init; }
    public required string Text { get; init; }
    public string Name => NetText.Mode(Mode);
    public bool Active { get => _active; set => Set(ref _active, value); }
}

/// <summary>Programme : trafic mesuré et droits choisis.</summary>
public sealed class AppLine
{
    public required string Path { get; init; }
    public AppTraffic Traffic { get; set; } = new();
    public AppNetRule? Rule { get; set; }
    public string Name => Traffic.Name.Length > 0 ? Traffic.Name : System.IO.Path.GetFileName(Path);
    public AppNetPolicy Policy => Rule?.Policy ?? AppNetPolicy.Default;
}

/// <summary>Programme en cours de réglage (panneau de droite).</summary>
public sealed class AppEditor : ObservableObject
{
    private AppNetPolicy _policy;
    private int _minutes;
    private string _quota = "", _note = "", _path = "", _name = "", _detail = "", _traffic = "";
    private System.Windows.Media.ImageSource? _icon;

    public static IReadOnlyList<Choice<AppNetPolicy>> Policies { get; } = Enum.GetValues<AppNetPolicy>().Select(p => new Choice<AppNetPolicy>(NetText.Policy(p), p)).ToList();
    public static IReadOnlyList<Choice<int>> Durations => RuleEditor.Durations;

    public ScheduleEditor Schedule { get; } = new();
    public string Path { get => _path; private set => Set(ref _path, value); }
    public string Name { get => _name; private set => Set(ref _name, value); }
    public string Detail { get => _detail; private set => Set(ref _detail, value); }
    public string Traffic { get => _traffic; set => Set(ref _traffic, value); }
    public System.Windows.Media.ImageSource? Icon { get => _icon; private set => Set(ref _icon, value); }
    public AppNetPolicy Policy { get => _policy; set => Set(ref _policy, value); }
    public int Minutes { get => _minutes; set => Set(ref _minutes, value); }
    public string Quota { get => _quota; set => Set(ref _quota, value); }
    public string Note { get => _note; set => Set(ref _note, value); }

    public void Load(AppLine line)
    {
        Path = line.Path;
        Name = line.Name;
        Icon = Services.IconCache.Get(line.Path);
        Detail = string.Join(" · ", new[] { MonitorTables.Trust(line.Traffic.Trust), line.Traffic.Signer ?? "", line.Rule?.ExpiresUtc is { } u ? NetText.Until(u) : "", line.Rule?.Source == "question" ? "réponse à une question" : "" }.Where(s => s.Length > 1).Select(Loc.T));
        Policy = line.Policy;
        Minutes = 0;
        Quota = line.Rule?.DailyQuotaMB is > 0 and var q ? q.ToString() : "";
        Note = line.Rule?.Note ?? "";
        Schedule.Load(line.Rule?.Schedule);
    }

    public AppNetRule ToRule()
    {
        int quota = 0;
        if (Quota.Trim().Length > 0 && (!int.TryParse(Quota.Trim(), out quota) || quota < 0))
        {
            throw new ArgumentException("Le quota est un nombre de Mo par jour (vide = illimité).");
        }

        return new AppNetRule
        {
            Path = Path,
            Policy = Policy,
            DailyQuotaMB = quota,
            Note = Note.Trim(),
            Schedule = Schedule.ToModel(),
            ExpiresUtc = Minutes > 0 ? DateTime.UtcNow.AddMinutes(Minutes) : null
        };
    }
}

/// <summary>Demande en attente : un programme veut communiquer.</summary>
public sealed class PromptLine
{
    public PromptLine(NetPrompt prompt, Func<string, string, System.Threading.Tasks.Task> answer)
    {
        Prompt = prompt;
        AnswerCommand = new AsyncCommand(p => answer(prompt.Id, p as string ?? "later"));
    }

    public NetPrompt Prompt { get; }
    public System.Windows.Input.ICommand AnswerCommand { get; }
    public System.Windows.Media.ImageSource? Icon => Services.IconCache.Get(Prompt.Path);
    public string Question => Prompt.Direction == NetDirection.In
        ? $"veut recevoir une connexion de {Prompt.Remote}"
        : $"veut se connecter à {Prompt.Remote}{(Prompt.Port > 0 ? ":" + Prompt.Port : "")}";
    public string Detail => string.Join(" · ", new[] { MonitorTables.Trust(Prompt.Trust), Prompt.Signer ?? "", Prompt.Protocol, Prompt.Path }.Where(t => t.Length > 1).Select(Loc.T));
}

/// <summary>Liste d'adresses affichée.</summary>
public sealed class IpListLine : ObservableObject
{
    private bool _enabled;

    public required NetIpList List { get; init; }
    public required Action<IpListLine, bool> Toggled { get; init; }

    public bool Enabled
    {
        get => _enabled;
        set
        {
            if (Set(ref _enabled, value))
            {
                Toggled(this, value);
            }
        }
    }

    public void Init(bool enabled) => _enabled = enabled;
    public string Name => List.Name;
    public string Summary => Loc.Plural(List.Entries.Count, "{0:N0} adresse ou plage", "{0:N0} adresses ou plages") + " · " + Loc.T(NetText.Direction(List.Direction)).ToLowerInvariant();
}

public sealed record UsageLine(string Path, string Name, long Sent, long Received, int Days)
{
    public long Total => Sent + Received;
}
