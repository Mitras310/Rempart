using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows.Media;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.UI.Infrastructure;
using Rempart.UI.Services;

namespace Rempart.UI.ViewModels;

/// <summary>Processus affiché (mesures, identité, fenêtre, historique), ou regroupement de plusieurs processus du même programme.</summary>
public sealed class ProcRow
{
    public const int HistoryLength = 60;

    public required string Key { get; init; }
    public ProcUsage Usage { get; set; } = new();
    public ProcDetails Details { get; set; } = new();
    public string Window { get; set; } = "";
    public bool Hung { get; set; }
    public DateTime SeenUtc { get; init; } = DateTime.UtcNow;

    /// <summary>Présent dès l'ouverture de la page (il n'est pas « nouveau »).</summary>
    public bool Initial { get; init; }

    /// <summary>Vient de se terminer.</summary>
    public DateTime? EndedUtc { get; set; }

    /// <summary>Regroupement : les processus du même programme.</summary>
    public List<ProcRow>? Members { get; init; }

    /// <summary>Titre d'un groupe (Applications, Arrière-plan…).</summary>
    public string? Title { get; init; }

    public List<double> Cpu { get; } = new();
    public List<double> Memory { get; } = new();
    public List<double> Disk { get; } = new();
    public List<double> Network { get; } = new();

    public bool IsGroup => Members is not null;
    public int Pid => Usage.Pid;
    public DateTime? StartUtc => Usage.Start > 0 ? new DateTime(Usage.Start, DateTimeKind.Utc) : null;
    public double DiskRate => Usage.ReadRate + Usage.WriteRate;
    public double NetRate => Usage.NetSent + Usage.NetReceived;
    public IEnumerable<ProcRow> All => Members ?? (IEnumerable<ProcRow>)new[] { this };
    public string Path => Details.Path;

    /// <summary>Remarque la plus grave.</summary>
    public ProcNote? Worst => All.SelectMany(m => m.Details.Notes).OrderByDescending(n => n.Severity).FirstOrDefault();

    public string FriendlyName
    {
        get
        {
            if (Title is not null)
            {
                return Title;
            }

            string name = Details.Name.Length > 0 ? Details.Name : $"PID {Usage.Pid}";
            if (Details.Services.Count > 0 && name.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase))
            {
                return "Hôte de service : " + string.Join(", ", Details.Services.Take(3)) + (Details.Services.Count > 3 ? "…" : "");
            }

            string friendly = Details.Description.Trim();
            return friendly.Length is > 1 and < 60 ? friendly : name;
        }
    }

    public bool IsFresh => !Initial && EndedUtc is null && DateTime.UtcNow - SeenUtc < TimeSpan.FromSeconds(4);

    public string StatusText => EndedUtc is not null ? "Terminé" : Hung ? "Ne répond pas" : All.All(m => m.Usage.Suspended) ? "En pause" : "";

    public void Record()
    {
        Add(Cpu, Usage.Cpu);
        Add(Memory, Usage.Memory);
        Add(Disk, DiskRate);
        Add(Network, NetRate);

        static void Add(List<double> list, double value)
        {
            list.Add(value);
            if (list.Count > HistoryLength)
            {
                list.RemoveAt(0);
            }
        }
    }

    /// <summary>Regroupement : sommes des mesures, identité du membre principal.</summary>
    public static ProcRow Group(string key, List<ProcRow> members, string? title = null)
    {
        var main = members.FirstOrDefault(m => m.Window.Length > 0) ?? members.OrderBy(m => m.Usage.Start).First();
        var sum = new ProcUsage { Start = main.Usage.Start, Session = main.Usage.Session, Priority = main.Usage.Priority, Suspended = members.All(m => m.Usage.Suspended) };
        foreach (var m in members)
        {
            var u = m.Usage;
            sum.Cpu += u.Cpu;
            sum.CpuTimeMs += u.CpuTimeMs;
            sum.Memory += u.Memory;
            sum.WorkingSet += u.WorkingSet;
            sum.Committed += u.Committed;
            sum.PeakMemory += u.PeakMemory;
            sum.ReadRate += u.ReadRate;
            sum.WriteRate += u.WriteRate;
            sum.ReadTotal += u.ReadTotal;
            sum.WriteTotal += u.WriteTotal;
            sum.NetSent += u.NetSent;
            sum.NetReceived += u.NetReceived;
            sum.NetSentTotal += u.NetSentTotal;
            sum.NetReceivedTotal += u.NetReceivedTotal;
            sum.Gpu += u.Gpu;
            sum.GpuMemory += u.GpuMemory;
            sum.Threads += u.Threads;
            sum.Handles += u.Handles;
        }

        return new ProcRow
        {
            Key = key,
            Usage = sum,
            Details = title is null ? main.Details : new ProcDetails { Complete = true },
            Window = main.Window,
            Hung = members.Any(m => m.Hung),
            Members = members,
            Title = title,
            Initial = true,
            EndedUtc = members.All(m => m.EndedUtc is not null) ? members[0].EndedUtc : null
        };
    }
}

/// <summary>Tableau des processus : groupes, arbre ou liste.</summary>
public sealed class ProcessTable : TableModel
{
    private const double Mb = 1024 * 1024;

    private static readonly TrustToTextConverter TrustText = new();
    private static readonly TrustToBrushConverter TrustBrush = new();

    private readonly Dictionary<string, ProcRow> _all = new(StringComparer.Ordinal);
    private readonly HashSet<string> _open = new(StringComparer.Ordinal);
    private readonly HashSet<string> _closed = new(StringComparer.Ordinal);
    private readonly HashSet<string> _pinned;
    private string _mode;
    private bool _first = true;

    /// <summary>Mémoire totale de l'ordinateur (échelle des fonds).</summary>
    public static long MemoryTotal { get; set; } = 16L << 30;

    public ProcessTable() : base("processus", BuildColumns(), o => ((ProcRow)o).Key, "mem", true)
    {
        _mode = LayoutStore.Option("processus.mode", "groups");
        _pinned = new HashSet<string>(LayoutStore.Option("processus.suivis", "").Split('|', StringSplitOptions.RemoveEmptyEntries), StringComparer.OrdinalIgnoreCase);
        SearchTip = "Chercher un programme, un dossier, une commande… ou « cpu>5 », « editeur:google », « signe:non »";
        Decorate = DecorateRow;
        AddBuiltIn(
            ("Gros consommateurs", "cpu>10 ou mem>700mo ou disque>5mo ou gpu>20"),
            ("Sur le réseau", "res>0,1ko"),
            ("Écrit sur le disque", "ecriture>50ko"),
            ("Non signés", "signe:non"),
            ("À surveiller", "remarque:oui"),
            ("Administrateur", "admin:oui"),
            ("Lancés récemment", "recent:oui"),
            ("En pause ou bloqués", "etat:pause ou etat:repond"),
            ("Cachés", "cache:oui"));
    }

    /// <summary>groups, tree ou list.</summary>
    public string Mode
    {
        get => _mode;
        set
        {
            if (Set(ref _mode, value))
            {
                LayoutStore.SetOption("processus.mode", value);
                Refresh();
            }
        }
    }

    public int RunningCount => _all.Values.Count(p => p.EndedUtc is null);

    public ProcRow? Find(int pid) => _all.Values.FirstOrDefault(p => p.Pid == pid && p.EndedUtc is null);

    public bool IsPinned(ProcRow row) => row.Path.Length > 0 ? _pinned.Contains(row.Path) : _pinned.Contains(row.Details.Name);

    public void Pin(IEnumerable<ProcRow> rows, bool pin)
    {
        foreach (var row in rows)
        {
            string id = row.Path.Length > 0 ? row.Path : row.Details.Name;
            if (pin)
            {
                _pinned.Add(id);
            }
            else
            {
                _pinned.Remove(id);
            }
        }

        LayoutStore.SetOption("processus.suivis", string.Join("|", _pinned));
        Refresh();
    }

    // ------------------------------------------------------------------ Mise à jour

    /// <summary>Intègre une mesure du service.</summary>
    public void Update(MonitorSnapshot snapshot, Dictionary<int, WindowScanner.Info> windows)
    {
        var now = DateTime.UtcNow;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var u in snapshot.Usage)
        {
            string key = $"{u.Pid}-{u.Start}";
            seen.Add(key);
            if (!_all.TryGetValue(key, out var row))
            {
                row = new ProcRow { Key = key, Initial = _first };
                _all[key] = row;
            }

            row.Usage = u;
            row.EndedUtc = null;
            windows.TryGetValue(u.Pid, out var window);
            row.Window = window?.Title ?? "";
            row.Hung = window?.Hung ?? false;
            row.Record();
        }

        foreach (var d in snapshot.Details)
        {
            if (_all.TryGetValue($"{d.Pid}-{d.Start}", out var row))
            {
                row.Details = d;
            }
        }

        foreach (var row in _all.Values.ToList())
        {
            if (seen.Contains(row.Key))
            {
                continue;
            }

            row.EndedUtc ??= now;
            row.Usage.Cpu = row.Usage.ReadRate = row.Usage.WriteRate = row.Usage.NetSent = row.Usage.NetReceived = row.Usage.Gpu = 0;
            if (now - row.EndedUtc > TimeSpan.FromSeconds(3))
            {
                _all.Remove(row.Key);
            }
        }

        _first = false;
        SetItems(_all.Values);
    }

    /// <summary>Reconnexion au service : tout est relu.</summary>
    public void Reset()
    {
        _all.Clear();
        _first = true;
    }

    private void DecorateRow(TableRow row, object item)
    {
        var p = (ProcRow)item;
        if (p.Title is not null)
        {
            return;
        }

        row.Icon = IconCache.Get(p.Path);
        row.Fresh = p.IsFresh;
        row.Gone = p.EndedUtc is not null;
        row.Subtitle = p.Window.Length > 0 && Mode != "list" && !p.Window.Equals(p.FriendlyName, StringComparison.OrdinalIgnoreCase) ? p.Window : "";
        var worst = p.Worst;
        if (worst is { Severity: >= Severity.Low })
        {
            row.Badge = worst.Severity >= Severity.High ? "Danger" : worst.Severity == Severity.Medium ? "À vérifier" : worst.Id == "unsigned" ? "Non signé" : "Note";
            row.BadgeBrush = Res.Brush(worst.Severity >= Severity.High ? "DangerBrush" : worst.Severity == Severity.Medium ? "WarningBrush" : "TextMutedBrush");
            row.BadgeTip = string.Join("\n", p.All.SelectMany(m => m.Details.Notes).Where(n => n.Severity >= Severity.Low).Select(n => n.Text).Distinct());
        }
        else
        {
            row.Badge = "";
        }
    }

    // ------------------------------------------------------------------ Disposition

    public override void Toggle(TableRow row)
    {
        // Les titres et l'arbre sont ouverts par défaut, les regroupements fermés.
        var set = row.Header || Mode == "tree" ? _closed : _open;
        if (!set.Remove(row.Key))
        {
            set.Add(row.Key);
        }

        Refresh();
    }

    public void ExpandAll(bool expand)
    {
        _open.Clear();
        _closed.Clear();
        if (expand)
        {
            foreach (string path in _all.Values.Select(p => p.Path).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                _open.Add("app:" + path);
            }
        }
        else
        {
            foreach (var p in _all.Values)
            {
                _closed.Add(p.Key);
            }
        }

        Refresh();
    }

    protected override List<TablePlace> Arrange(List<object> items) => Mode switch
    {
        "tree" => ArrangeTree(items.Cast<ProcRow>().ToList()),
        "list" => SortItems(items).Cast<ProcRow>().Select(p => new TablePlace(p.Key, p, Pinned: IsPinned(p))).ToList(),
        _ => ArrangeGroups(items.Cast<ProcRow>().ToList())
    };

    private List<TablePlace> ArrangeGroups(List<ProcRow> items)
    {
        // Un programme = une ligne, même s'il a vingt processus.
        var programs = items.GroupBy(p => Alone(p) ? p.Key : "app:" + p.Path.ToLowerInvariant()).Select(g => g.ToList()).ToList();
        var sections = new (string Key, string Title)[]
        {
            ("hidden", "Cachés de Windows"), ("pinned", "Suivis"), ("app", "Applications"), ("back", "Processus en arrière-plan"), ("windows", "Processus Windows")
        };
        var bySection = programs.GroupBy(Section).ToDictionary(g => g.Key, g => g.ToList());
        var places = new List<TablePlace>();
        foreach (var (key, title) in sections)
        {
            if (!bySection.TryGetValue(key, out var group))
            {
                continue;
            }

            string headerKey = "titre:" + key;
            var header = ProcRow.Group(headerKey, group.SelectMany(g => g).ToList(), $"{title} ({group.Count})");
            bool open = !_closed.Contains(headerKey);
            places.Add(new TablePlace(headerKey, header, 0, Header: true, Expandable: true, Expanded: open));
            if (!open)
            {
                continue;
            }

            var rows = group.Select(g => g.Count == 1 ? g[0] : ProcRow.Group("app:" + g[0].Path.ToLowerInvariant(), g)).Cast<object>();
            foreach (ProcRow row in SortItems(rows))
            {
                bool expanded = row.IsGroup && _open.Contains(row.Key);
                places.Add(new TablePlace(row.Key, row, 0, Expandable: row.IsGroup, Expanded: expanded, Pinned: key == "pinned"));
                if (expanded)
                {
                    places.AddRange(SortItems(row.Members!).Cast<ProcRow>().Select(m => new TablePlace(m.Key, m, 1)));
                }
            }
        }

        return places;
    }

    /// <summary>Processus affichés un par un (hôtes de services, processus sans fichier).</summary>
    private static bool Alone(ProcRow p) => p.Path.Length == 0 || p.Details.Hidden || p.Details.Services.Count > 0 || p.Details.Name.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase);

    private string Section(List<ProcRow> program) =>
        program.Any(p => p.Details.Hidden) ? "hidden"
        : program.Any(IsPinned) ? "pinned"
        : program.Any(p => p.Window.Length > 0) ? "app"
        : program.All(p => p.Details.Windows) ? "windows" : "back";

    private List<TablePlace> ArrangeTree(List<ProcRow> items)
    {
        var byPid = new Dictionary<int, ProcRow>();
        foreach (var p in items)
        {
            byPid[p.Pid] = p;
        }

        var children = new Dictionary<string, List<ProcRow>>(StringComparer.Ordinal);
        var roots = new List<ProcRow>();
        foreach (var p in items)
        {
            // Le numéro du parent a pu être réutilisé : il doit être né avant.
            if (p.Usage.ParentPid != p.Pid && byPid.TryGetValue(p.Usage.ParentPid, out var parent) && parent.Usage.Start <= p.Usage.Start && parent != p && p.Pid != 0)
            {
                if (!children.TryGetValue(parent.Key, out var list))
                {
                    children[parent.Key] = list = new List<ProcRow>();
                }

                list.Add(p);
            }
            else
            {
                roots.Add(p);
            }
        }

        var places = new List<TablePlace>();
        var visited = new HashSet<string>(StringComparer.Ordinal);

        void Place(ProcRow p, int level)
        {
            if (!visited.Add(p.Key))
            {
                return;
            }

            bool parent = children.TryGetValue(p.Key, out var list);
            bool open = parent && !_closed.Contains(p.Key);
            places.Add(new TablePlace(p.Key, p, level, Expandable: parent, Expanded: open, Pinned: IsPinned(p)));
            if (open)
            {
                foreach (ProcRow child in SortItems(list!))
                {
                    Place(child, level + 1);
                }
            }
        }

        foreach (ProcRow root in SortItems(roots))
        {
            Place(root, 0);
        }

        return places;
    }

    // ------------------------------------------------------------------ Recherche

    private static readonly HashSet<string> Extra = new(StringComparer.Ordinal)
    {
        "signe", "admin", "cache", "suivi", "remarque", "recent", "app", "windows", "pause", "microsoft", "service", "rempart"
    };

    protected override bool HasExtraField(string field) => Extra.Contains(field);

    protected override object? ExtraField(object item, string field)
    {
        var p = (ProcRow)item;
        return field switch
        {
            "signe" => p.Details.Trust is TrustLevel.Signed or TrustLevel.Microsoft ? true : p.Details.Complete && p.Details.Trust != TrustLevel.Unknown ? false : null,
            "admin" => p.Details.Elevated,
            "cache" => p.Details.Hidden,
            "suivi" => IsPinned(p),
            "remarque" => p.Worst is { Severity: >= Severity.Low },
            "recent" => p.StartUtc is { } s && DateTime.UtcNow - s < TimeSpan.FromMinutes(10),
            "app" => p.Window.Length > 0,
            "windows" => p.Details.Windows,
            "pause" => p.Usage.Suspended,
            "microsoft" => p.Details.Trust == TrustLevel.Microsoft,
            "service" => p.Details.Services.Count > 0,
            "rempart" => p.Details.Rempart,
            _ => null
        };
    }

    protected override string Everything(object item)
    {
        var p = (ProcRow)item;
        var d = p.Details;
        return string.Join('\n', p.FriendlyName, d.Name, d.Description, d.Path, d.CommandLine, d.Company, d.Signer, d.User, p.Window, d.Package, p.Pid, string.Join(' ', d.Services),
            string.Join(' ', d.Notes.Select(n => n.Text)));
    }

    // ------------------------------------------------------------------ Colonnes

    private static string Percent(double v) => v < 0.05 ? "0" + Loc.Pct : v.ToString(v < 10 ? "0.0" : "0", Loc.Culture) + Loc.Pct;

    private static string Rate(double v) => v < 1 ? "0" : BytesConverter.Format((long)v) + "/s";

    private static string Size(long v) => v <= 0 ? "" : BytesConverter.Format(v);

    private static Brush? Muted(bool muted) => muted ? Res.Brush("TextMutedBrush") : Res.Brush("TextBrush");

    private static string PriorityText(int p) => p switch { >= 24 => "Temps réel", >= 13 => "Haute", >= 10 => "Supérieure", >= 8 => "Normale", >= 6 => "Inférieure", > 0 => "Basse", _ => "" };

    private static string Cpu(long ms) => TimeSpan.FromMilliseconds(ms) is var t && t.TotalHours >= 1 ? $"{(int)t.TotalHours}:{t:mm\\:ss}" : t.ToString("m\\:ss");

    private static IEnumerable<TableColumn> BuildColumns()
    {
        static TableColumn C(string id, string header, double width, Func<ProcRow, string> text, Func<ProcRow, object?>? value = null, bool visible = false, bool right = false, bool mono = false,
            double unit = 0, Func<ProcRow, double>? heat = null, Func<ProcRow, Brush?>? color = null, string tip = "", params string[] aliases) => new()
        {
            Id = id,
            Header = header,
            Width = width,
            Text = o => text((ProcRow)o),
            Value = value is null ? null : o => value((ProcRow)o),
            Visible = visible,
            Right = right,
            Mono = mono,
            Descending = right,
            PlainUnit = unit,
            Heat = heat is null ? null : o => ((ProcRow)o).Title is null ? heat((ProcRow)o) : 0,
            Color = color is null ? null : o => color((ProcRow)o),
            Tip = tip,
            Aliases = aliases
        };

        return new[]
        {
            C("nom", "Nom", 320, p => p.IsGroup && p.Title is null ? $"{p.FriendlyName} ({p.Members!.Count})" : p.FriendlyName, visible: true, aliases: new[] { "nom", "name" }),
            C("pid", "PID", 62, p => p.IsGroup ? "" : p.Pid.ToString(), p => (double)p.Pid, visible: true, right: true, tip: "Numéro du processus"),
            C("etat", "État", 98, p => p.StatusText, visible: true, color: p => p.Hung ? Res.Brush("DangerBrush") : Res.Brush("WarningBrush"), aliases: new[] { "etat", "statut" }),
            C("cpu", "Processeur", 88, p => Percent(p.Usage.Cpu), p => p.Usage.Cpu, true, true, heat: p => Math.Sqrt(p.Usage.Cpu / 100), color: p => Muted(p.Usage.Cpu < 0.05), aliases: new[] { "cpu", "processeur" }),
            C("mem", "Mémoire", 88, p => Size(p.Usage.Memory), p => (double)p.Usage.Memory, true, true, unit: Mb, heat: p => Math.Sqrt(p.Usage.Memory / (double)Math.Max(1, MemoryTotal) * 4),
                color: p => Muted(false), tip: "Mémoire propre au programme (comme dans le gestionnaire des tâches)", aliases: new[] { "mem", "memoire", "ram" }),
            C("disque", "Disque", 88, p => Rate(p.DiskRate), p => p.DiskRate, true, true, unit: 1024, heat: p => Math.Sqrt(p.DiskRate / (100 * Mb)), color: p => Muted(p.DiskRate < 1),
                tip: "Lectures et écritures (fichiers, réseau et périphériques)", aliases: new[] { "disque", "disk" }),
            C("res", "Réseau", 88, p => Rate(p.NetRate), p => p.NetRate, true, true, unit: 1024, heat: p => Math.Sqrt(p.NetRate / (12 * Mb)), color: p => Muted(p.NetRate < 1), aliases: new[] { "res", "reseau", "net" }),
            C("gpu", "Carte graphique", 122, p => Percent(p.Usage.Gpu), p => p.Usage.Gpu, true, true, heat: p => Math.Sqrt(p.Usage.Gpu / 100), color: p => Muted(p.Usage.Gpu < 0.05), aliases: new[] { "gpu" }),
            C("signature", "Signature", 110, p => p.Title is null && p.Details.Complete ? TrustText.Convert(p.Details.Trust, typeof(string), "", Loc.Culture) as string ?? "" : "", visible: true,
                color: p => TrustBrush.Convert(p.Details.Trust, typeof(Brush), "", Loc.Culture) as Brush, aliases: new[] { "signature" }),
            C("editeur", "Éditeur", 170, p => p.Details.Signer ?? p.Details.Company, visible: true, aliases: new[] { "editeur", "societe" }),
            C("exe", "Fichier", 130, p => p.Details.Name, aliases: new[] { "fichier", "exe" }),
            C("chemin", "Emplacement", 320, p => p.Details.Path, mono: true, aliases: new[] { "chemin", "dossier", "emplacement" }),
            C("cmd", "Ligne de commande", 420, p => p.IsGroup ? "" : p.Details.CommandLine, mono: true, aliases: new[] { "cmd", "commande" }),
            C("desc", "Description", 200, p => p.Details.Description, aliases: new[] { "description" }),
            C("version", "Version", 100, p => p.Details.Version),
            C("user", "Utilisateur", 120, p => p.Details.User, aliases: new[] { "utilisateur", "user" }),
            C("droits", "Droits", 130, p => p.Details.Integrity, tip: "Niveau de droits du programme", aliases: new[] { "droits", "integrite" }),
            C("protection", "Protection", 130, p => p.Details.Protection, tip: "Protection appliquée par Windows à ce processus"),
            C("services", "Services", 220, p => string.Join(", ", p.Details.Services), aliases: new[] { "services" }),
            C("package", "Application du Store", 200, p => p.Details.Package),
            C("remarques", "Remarques", 260, p => p.Title is null ? string.Join(" ; ", p.Details.Notes.Select(n => n.Text)) : "", p => (double)(int)(p.Worst?.Severity ?? 0), aliases: new[] { "remarques", "note" }),
            C("parent", "Parent", 70, p => p.IsGroup ? "" : p.Usage.ParentPid.ToString(), p => (double)p.Usage.ParentPid, right: true, tip: "Numéro du processus qui l'a lancé"),
            C("debut", "Lancé", 120, p => p.StartUtc is { } s ? s.ToLocalTime() is var l && l.Date == DateTime.Today ? l.ToString("HH:mm:ss") : l.ToString("dd/MM HH:mm") : "", p => (double)p.Usage.Start, right: true,
                aliases: new[] { "lance", "debut" }),
            C("cputime", "Temps processeur", 110, p => Cpu(p.Usage.CpuTimeMs), p => (double)p.Usage.CpuTimeMs, right: true, aliases: new[] { "tempscpu" }),
            C("threads", "Fils", 62, p => p.Usage.Threads.ToString(), p => (double)p.Usage.Threads, right: true, aliases: new[] { "fils", "threads" }),
            C("handles", "Objets ouverts", 100, p => p.Usage.Handles.ToString("N0", Loc.Culture), p => (double)p.Usage.Handles, right: true, aliases: new[] { "objets", "handles" }),
            C("prio", "Priorité", 90, p => p.Title is null ? PriorityText(p.Usage.Priority) : "", p => (double)p.Usage.Priority, aliases: new[] { "priorite" }),
            C("arch", "Plateforme", 84, p => p.Details.Architecture, aliases: new[] { "plateforme", "arch" }),
            C("session", "Session", 70, p => p.Title is null ? p.Usage.Session.ToString() : "", p => (double)p.Usage.Session, right: true),
            C("ws", "Mémoire utilisée (partagée comprise)", 120, p => Size(p.Usage.WorkingSet), p => (double)p.Usage.WorkingSet, right: true, unit: Mb),
            C("commit", "Mémoire réservée", 110, p => Size(p.Usage.Committed), p => (double)p.Usage.Committed, right: true, unit: Mb),
            C("peak", "Pic de mémoire", 110, p => Size(p.Usage.PeakMemory), p => (double)p.Usage.PeakMemory, right: true, unit: Mb),
            C("lecture", "Lecture/s", 90, p => Rate(p.Usage.ReadRate), p => p.Usage.ReadRate, right: true, unit: 1024, color: p => Muted(p.Usage.ReadRate < 1), aliases: new[] { "lecture" }),
            C("ecriture", "Écriture/s", 90, p => Rate(p.Usage.WriteRate), p => p.Usage.WriteRate, right: true, unit: 1024, color: p => Muted(p.Usage.WriteRate < 1), aliases: new[] { "ecriture" }),
            C("lu", "Total lu", 90, p => Size(p.Usage.ReadTotal), p => (double)p.Usage.ReadTotal, right: true, unit: Mb),
            C("ecrit", "Total écrit", 90, p => Size(p.Usage.WriteTotal), p => (double)p.Usage.WriteTotal, right: true, unit: Mb),
            C("envoi", "Envoi/s", 90, p => Rate(p.Usage.NetSent), p => p.Usage.NetSent, right: true, unit: 1024, color: p => Muted(p.Usage.NetSent < 1), aliases: new[] { "envoi" }),
            C("reception", "Réception/s", 90, p => Rate(p.Usage.NetReceived), p => p.Usage.NetReceived, right: true, unit: 1024, color: p => Muted(p.Usage.NetReceived < 1), aliases: new[] { "reception" }),
            C("envoye", "Total envoyé", 90, p => Size(p.Usage.NetSentTotal), p => (double)p.Usage.NetSentTotal, right: true, unit: Mb),
            C("recu", "Total reçu", 90, p => Size(p.Usage.NetReceivedTotal), p => (double)p.Usage.NetReceivedTotal, right: true, unit: Mb),
            C("gpumem", "Mémoire graphique", 110, p => Size(p.Usage.GpuMemory), p => (double)p.Usage.GpuMemory, right: true, unit: Mb)
        };
    }
}
