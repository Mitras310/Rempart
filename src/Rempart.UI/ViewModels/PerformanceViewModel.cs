using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using Rempart.Core.Models;
using Rempart.UI.Infrastructure;

namespace Rempart.UI.ViewModels;

/// <summary>Suite de mesures datées, relue sur la durée voulue (la cadence d'actualisation peut changer en route).</summary>
public sealed class Series
{
    private readonly List<(DateTime Utc, double Value)> _points = new();

    public void Add(DateTime utc, double value)
    {
        _points.Add((utc, value));
        if (_points.Count > 4000 || _points[0].Utc < utc.AddMinutes(-16))
        {
            _points.RemoveAt(0);
        }
    }

    public double Last => _points.Count > 0 ? _points[^1].Value : 0;

    /// <summary>Moyennes par tranche, de la plus ancienne à la plus récente (tranches vides avant la première mesure : absentes).</summary>
    public double[] Window(DateTime now, double seconds, int slots)
    {
        if (_points.Count == 0)
        {
            return Array.Empty<double>();
        }

        double step = seconds / slots;
        var sums = new double[slots];
        var counts = new int[slots];
        double before = double.NaN;
        foreach (var (utc, value) in _points)
        {
            int slot = slots - 1 - (int)Math.Floor((now - utc).TotalSeconds / step);
            if (slot < 0)
            {
                before = value;
            }
            else if (slot < slots)
            {
                sums[slot] += value;
                counts[slot]++;
            }
        }

        var result = new List<double>(slots);
        double last = before;
        for (int i = 0; i < slots; i++)
        {
            if (counts[i] > 0)
            {
                last = sums[i] / counts[i];
            }

            if (!double.IsNaN(last))
            {
                result.Add(last);
            }
        }

        return result.ToArray();
    }
}

public sealed record Fact(string Label, string Value);

public sealed class CoreChart : ObservableObject
{
    private IReadOnlyList<double> _values = Array.Empty<double>();
    private string _text = "";

    public required string Name { get; init; }
    public Series Series { get; } = new();
    public IReadOnlyList<double> Values { get => _values; set => Set(ref _values, value); }
    public string Text { get => _text; set => Set(ref _text, value); }
}

public sealed class EngineBar : ObservableObject
{
    private double _value;
    private string _text = "";

    public required string Name { get; init; }
    public double Value { get => _value; set => Set(ref _value, value); }
    public string Text { get => _text; set => Set(ref _text, value); }
}

/// <summary>Un composant de l'ordinateur : vignette à gauche, grande courbe et chiffres à droite.</summary>
public sealed class PerfTile : ObservableObject
{
    private string _value = "", _detail = "", _subtitle = "";
    private IReadOnlyList<double> _small = Array.Empty<double>(), _valuesA = Array.Empty<double>(), _valuesB = Array.Empty<double>(), _extra = Array.Empty<double>();
    private IReadOnlyList<Fact> _facts = Array.Empty<Fact>();
    private double _maximum;

    public required string Id { get; init; }
    public required string Kind { get; init; }
    public required string Glyph { get; init; }
    public required string Unit { get; init; }
    public required string ChartTitle { get; init; }
    public string NameA { get; init; } = "";
    public string NameB { get; init; } = "";

    /// <summary>Deuxième courbe, dans sa propre unité (« Temps d'activité » d'un disque, par exemple).</summary>
    public string ExtraTitle { get; init; } = "";
    public string ExtraUnit { get; init; } = "%";
    public double ExtraMaximum { get; init; } = 100;

    private string _title = "";
    public string Title { get => _title; set => Set(ref _title, value); }

    public Series A { get; } = new();
    public Series B { get; } = new();
    public Series Extra { get; } = new();

    public bool HasB => NameB.Length > 0;
    public bool HasExtra => ExtraTitle.Length > 0;

    public string Value { get => _value; set => Set(ref _value, value); }
    public string Detail { get => _detail; set => Set(ref _detail, value); }
    public string Subtitle { get => _subtitle; set => Set(ref _subtitle, value); }
    public double Maximum { get => _maximum; set => Set(ref _maximum, value); }
    public IReadOnlyList<double> Small { get => _small; set => Set(ref _small, value); }
    public IReadOnlyList<double> ValuesA { get => _valuesA; set => Set(ref _valuesA, value); }
    public IReadOnlyList<double> ValuesB { get => _valuesB; set => Set(ref _valuesB, value); }
    public IReadOnlyList<double> ValuesExtra { get => _extra; set => Set(ref _extra, value); }
    public IReadOnlyList<Fact> Facts { get => _facts; set => Set(ref _facts, value); }
    public ObservableCollection<CoreChart> Cores { get; } = new();
    public ObservableCollection<EngineBar> Engines { get; } = new();
    public ObservableCollection<EngineBar> Volumes { get; } = new();
}

/// <summary>Onglet « Performances ».</summary>
public sealed class PerformanceViewModel : ObservableObject
{
    private PerfTile? _selected;
    private string _span = "60";
    private bool _perCore;
    private DateTime _last;

    public ObservableCollection<PerfTile> Tiles { get; } = new();

    public PerfTile? Selected
    {
        get => _selected;
        set
        {
            if (value is not null && Set(ref _selected, value))
            {
                Redraw();
                OnPropertyChanged(nameof(ShowCores));
                OnPropertyChanged(nameof(ShowMain));
                OnPropertyChanged(nameof(IsCpu));
            }
        }
    }

    /// <summary>Durée affichée, en secondes.</summary>
    public string Span
    {
        get => _span;
        set
        {
            if (Set(ref _span, value))
            {
                OnPropertyChanged(nameof(Slots));
                OnPropertyChanged(nameof(SlotSeconds));
                Redraw();
            }
        }
    }

    public int Slots => Span switch { "300" => 100, "900" => 180, _ => 60 };
    public double SlotSeconds => double.Parse(Span) / Slots;

    public bool PerCore
    {
        get => _perCore;
        set
        {
            if (Set(ref _perCore, value))
            {
                OnPropertyChanged(nameof(ShowCores));
                OnPropertyChanged(nameof(ShowMain));
                Redraw();
            }
        }
    }

    public bool IsCpu => Selected?.Kind == "cpu";
    public bool ShowCores => IsCpu && PerCore;
    public bool ShowMain => !ShowCores;

    private static string Rate(double v) => BytesConverter.Format((long)v) + "/s";

    private static string Percent(double v) => v.ToString(v < 10 ? "0.0" : "0", Loc.Culture) + Loc.Pct;

    private static string Gb(long v) => (v / 1024d / 1024 / 1024).ToString("0.0", Loc.Culture) + (Loc.IsEnglish ? " GB" : " Go");

    public void Update(PerfSnapshot p, DateTime utc)
    {
        _last = utc;
        var cpu = Tile("cpu", () => new PerfTile { Id = "cpu", Kind = "cpu", Glyph = "", Unit = "%", ChartTitle = "Utilisation du processeur", NameA = "Total", NameB = "Noyau de Windows", Maximum = 100, Title = "Processeur" });
        cpu.A.Add(utc, p.Cpu);
        cpu.B.Add(utc, p.CpuKernel);
        cpu.Value = Percent(p.Cpu);
        cpu.Detail = p.CpuMhz > 0 ? $"{(p.CpuMhz / 1000d).ToString("0.00", Loc.Culture)} GHz" : "";
        cpu.Subtitle = p.CpuName;
        cpu.Facts = new[]
        {
            new Fact("Utilisation", Percent(p.Cpu)), new Fact("Vitesse", cpu.Detail), new Fact("Processus", p.Processes.ToString("N0", Loc.Culture)), new Fact("Fils d'exécution", p.Threads.ToString("N0", Loc.Culture)),
            new Fact("Objets ouverts", p.Handles.ToString("N0", Loc.Culture)), new Fact("Cœurs physiques", p.PhysicalCores.ToString()), new Fact("Cœurs logiques", p.LogicalCores.ToString()),
            new Fact("Vitesse de base", p.CpuMaxMhz > 0 ? $"{(p.CpuMaxMhz / 1000d).ToString("0.00", Loc.Culture)} GHz" : "—"), new Fact("Allumé depuis", Uptime(p.UptimeSeconds))
        };
        for (int i = 0; i < p.Cores.Count; i++)
        {
            if (cpu.Cores.Count <= i)
            {
                cpu.Cores.Add(new CoreChart { Name = Loc.F("Cœur {0}", i) });
            }

            cpu.Cores[i].Series.Add(utc, p.Cores[i]);
            cpu.Cores[i].Text = Percent(p.Cores[i]);
        }

        long used = p.MemoryTotal - p.MemoryAvailable;
        double memory = p.MemoryTotal > 0 ? used * 100d / p.MemoryTotal : 0;
        var mem = Tile("mem", () => new PerfTile { Id = "mem", Kind = "mem", Glyph = "", Unit = "o", ChartTitle = "Mémoire utilisée", NameA = "Utilisée", Title = "Mémoire" });
        mem.Maximum = p.MemoryTotal;
        mem.A.Add(utc, used);
        mem.Value = Percent(memory);
        mem.Detail = $"{Gb(used)} / {Gb(p.MemoryTotal)}";
        mem.Subtitle = Gb(p.MemoryTotal) + " installés";
        mem.Facts = new[]
        {
            new Fact("Utilisée", $"{Gb(used)} ({Percent(memory)})"), new Fact("Disponible", Gb(p.MemoryAvailable)), new Fact("Compressée", BytesConverter.Format(p.Compressed)), new Fact("En cache", Gb(p.Cached)),
            new Fact("Réservée", $"{Gb(p.CommitTotal)} / {Gb(p.CommitLimit)}"), new Fact("Noyau paginé", BytesConverter.Format(p.PagedPool)), new Fact("Noyau non paginé", BytesConverter.Format(p.NonPagedPool))
        };

        foreach (var d in p.Disks)
        {
            var tile = Tile("disk:" + d.Name, () => new PerfTile
            {
                Id = "disk:" + d.Name, Kind = "disk", Glyph = "", Unit = "o/s", ChartTitle = "Débit du disque", NameA = "Lecture", NameB = "Écriture", ExtraTitle = "Temps d'activité",
                Title = d.Volumes.Count > 0 ? $"Disque {string.Join(" ", d.Volumes.Select(v => v.Name))}" : d.Name
            });
            tile.A.Add(utc, d.ReadRate);
            tile.B.Add(utc, d.WriteRate);
            tile.Extra.Add(utc, d.Active);
            tile.Value = Percent(d.Active);
            tile.Detail = Rate(d.ReadRate + d.WriteRate);
            tile.Subtitle = string.Join(" · ", d.Volumes.Select(v => v.Label.Length > 0 ? $"{v.Name} {v.Label}" : v.Name));
            tile.Facts = new[] { new Fact("Temps d'activité", Percent(d.Active)), new Fact("Temps de réponse", $"{d.LatencyMs.ToString("0.0", Loc.Culture)} ms"), new Fact("Lecture", Rate(d.ReadRate)), new Fact("Écriture", Rate(d.WriteRate)) };
            Bars(tile.Volumes, d.Volumes.Where(v => v.Total > 0).Select(v => (v.Label.Length > 0 ? $"{v.Name} {v.Label}" : v.Name, (v.Total - v.Free) * 100d / v.Total, $"{Gb(v.Free)} libres sur {Gb(v.Total)}")));
        }

        foreach (var a in p.Adapters)
        {
            var tile = Tile("net:" + a.Name, () => new PerfTile { Id = "net:" + a.Name, Kind = "net", Glyph = a.Kind.StartsWith("Wi", StringComparison.OrdinalIgnoreCase) ? "" : "", Unit = "o/s", ChartTitle = "Débit réseau", NameA = "Reçu", NameB = "Envoyé", Title = a.Name });
            tile.A.Add(utc, a.Received);
            tile.B.Add(utc, a.Sent);
            tile.Value = Rate(a.Received + a.Sent);
            tile.Detail = $"↓ {Rate(a.Received)}  ↑ {Rate(a.Sent)}";
            tile.Subtitle = a.Description;
            tile.Facts = new[]
            {
                new Fact("Reçu", Rate(a.Received)), new Fact("Envoyé", Rate(a.Sent)), new Fact("Type", a.Kind), new Fact("Vitesse du lien", a.LinkSpeed > 0 ? $"{a.LinkSpeed / 1_000_000:N0} Mbit/s" : "—"),
                new Fact("Total reçu", BytesConverter.Format(a.ReceivedTotal)), new Fact("Total envoyé", BytesConverter.Format(a.SentTotal)), new Fact("Adresses", a.Addresses)
            };
        }

        foreach (var g in p.Gpus)
        {
            var tile = Tile("gpu:" + g.Name, () => new PerfTile { Id = "gpu:" + g.Name, Kind = "gpu", Glyph = "", Unit = "%", ChartTitle = "Utilisation de la carte graphique", NameA = "Utilisation", Maximum = 100, Title = "Carte graphique", ExtraTitle = "Mémoire dédiée", ExtraUnit = "o", ExtraMaximum = 0 });
            tile.A.Add(utc, g.Usage);
            tile.Extra.Add(utc, g.Dedicated);
            tile.Value = Percent(g.Usage);
            tile.Detail = BytesConverter.Format(g.Dedicated);
            tile.Subtitle = g.Name;
            tile.Facts = new[] { new Fact("Utilisation", Percent(g.Usage)), new Fact("Mémoire dédiée", BytesConverter.Format(g.Dedicated)), new Fact("Mémoire partagée", BytesConverter.Format(g.Shared)) };
            Bars(tile.Engines, g.Engines.OrderBy(e => e.Key).Select(e => (e.Key, e.Value, Percent(e.Value))));
        }

        // Carte débranchée, disque retiré : la vignette disparaît.
        var alive = new HashSet<string> { "cpu", "mem" };
        alive.UnionWith(p.Disks.Select(d => "disk:" + d.Name));
        alive.UnionWith(p.Adapters.Select(a => "net:" + a.Name));
        alive.UnionWith(p.Gpus.Select(g => "gpu:" + g.Name));
        foreach (var gone in Tiles.Where(t => !alive.Contains(t.Id)).ToList())
        {
            Tiles.Remove(gone);
            if (Selected == gone)
            {
                Selected = cpu;
            }
        }

        foreach (var tile in Tiles)
        {
            tile.Small = tile.Kind is "disk" ? tile.Extra.Window(utc, 60, 60) : tile.HasB && tile.Kind == "net" ? Sum(tile.A.Window(utc, 60, 60), tile.B.Window(utc, 60, 60)) : tile.A.Window(utc, 60, 60);
        }

        Selected ??= cpu;
        Redraw();
    }

    private static double[] Sum(double[] a, double[] b) => a.Select((v, i) => v + (i < b.Length ? b[i] : 0)).ToArray();

    private static void Bars(ObservableCollection<EngineBar> bars, IEnumerable<(string Name, double Value, string Text)> items)
    {
        var list = items.ToList();
        if (!bars.Select(b => b.Name).SequenceEqual(list.Select(i => i.Name)))
        {
            bars.Clear();
            foreach (var i in list)
            {
                bars.Add(new EngineBar { Name = i.Name });
            }
        }

        for (int i = 0; i < list.Count; i++)
        {
            bars[i].Value = list[i].Value;
            bars[i].Text = list[i].Text;
        }
    }

    private static string Uptime(long seconds)
    {
        var t = TimeSpan.FromSeconds(seconds);
        return t.TotalDays >= 1 ? $"{(int)t.TotalDays} j {t.Hours} h {t.Minutes:00}" : $"{t.Hours} h {t.Minutes:00}";
    }

    private PerfTile Tile(string id, Func<PerfTile> create)
    {
        var tile = Tiles.FirstOrDefault(t => t.Id == id);
        if (tile is null)
        {
            tile = create();
            Tiles.Add(tile);
        }

        return tile;
    }

    private void Redraw()
    {
        if (Selected is not { } t || _last == default)
        {
            return;
        }

        double span = double.Parse(Span);
        if (ShowCores)
        {
            foreach (var core in t.Cores)
            {
                core.Values = core.Series.Window(_last, span, Slots);
            }

            return;
        }

        t.ValuesA = t.A.Window(_last, span, Slots);
        t.ValuesB = t.HasB ? t.B.Window(_last, span, Slots) : Array.Empty<double>();
        t.ValuesExtra = t.HasExtra ? t.Extra.Window(_last, span, Slots) : Array.Empty<double>();
    }
}
