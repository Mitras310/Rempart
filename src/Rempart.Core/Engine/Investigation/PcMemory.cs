using System.Text.Json;

namespace Rempart.Core.Engine.Investigation;

/// <summary>
/// Cerveau 6, « Mémoire du PC » : ce qui est habituel sur CE PC. Il retient les programmes lancés sans le moindre indice
/// (par leur empreinte : un fichier modifié est un autre fichier) et quel programme en lance quel autre. Le détective s'en
/// sert dans les deux sens :
/// <list type="bullet">
/// <item>un programme lancé régulièrement depuis des jours n'est pas une « livraison du jour » : alibi faible (la provenance ne
/// compte plus ; contenu, lancement et comportement restent jugés comme avant) ;</item>
/// <item>une fois la mémoire assez ancienne, ce qui n'a JAMAIS été vu ici (programme, ou couple « parent lance enfant ») pèse un
/// peu dans l'enquête — jamais assez pour agir seul.</item>
/// </list>
/// Rien ne quitte le PC. Un programme signalé comme menace est oublié aussitôt : la mémoire ne sert jamais d'alibi à une
/// menace connue, et elle n'apprend que des lancements sans indice (on n'apprend pas l'habitude d'un intrus).
/// </summary>
public sealed class PcMemory
{
    /// <summary>Un programme devient habituel après ce nombre de lancements, répartis sur ce nombre de jours différents.</summary>
    public const int FamiliarLaunches = 5;
    public const int FamiliarDays = 5;

    /// <summary>Âge de la mémoire à partir duquel « jamais vu ici » veut dire quelque chose.</summary>
    public static readonly TimeSpan MatureAge = TimeSpan.FromDays(7);

    public const int MaxPrograms = 20_000;
    public const int MaxPairs = 10_000;

    private readonly object _sync = new();
    private readonly Dictionary<string, ProgramTrace> _programs = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, PairTrace> _pairs = new(StringComparer.OrdinalIgnoreCase);
    private DateTime _startedUtc;
    private bool _dirty;

    public PcMemory(DateTime? startedUtc = null) => _startedUtc = startedUtc ?? DateTime.UtcNow;

    /// <summary>Début de l'apprentissage sur ce PC.</summary>
    public DateTime StartedUtc
    {
        get
        {
            lock (_sync)
            {
                return _startedUtc;
            }
        }
    }

    public int ProgramCount
    {
        get
        {
            lock (_sync)
            {
                return _programs.Count;
            }
        }
    }

    public bool IsDirty
    {
        get
        {
            lock (_sync)
            {
                return _dirty;
            }
        }
    }

    /// <summary>Vrai quand la mémoire couvre assez de jours pour que « jamais vu ici » soit un indice.</summary>
    public bool IsMature(DateTime nowUtc) => nowUtc - StartedUtc >= MatureAge;

    /// <summary>Retient un lancement sans indice : le programme (par son empreinte) et le couple parent → enfant.</summary>
    public void Learn(string? sha256, string imagePath, string? parentImagePath, DateTime utc)
    {
        string child = Name(imagePath);
        if (child.Length == 0)
        {
            return;
        }

        lock (_sync)
        {
            if (sha256 is { Length: 64 })
            {
                var day = DateOnly.FromDateTime(utc);
                if (!_programs.TryGetValue(sha256, out var p))
                {
                    _programs[sha256] = p = new ProgramTrace { Name = child, FirstUtc = utc, LastDay = day, Days = 1 };
                }
                else if (day != p.LastDay)
                {
                    p.Days++;
                    p.LastDay = day;
                }

                p.Launches++;
                p.LastUtc = utc;
            }

            string parent = Name(parentImagePath);
            if (parent.Length > 0)
            {
                string key = parent + ">" + child;
                if (!_pairs.TryGetValue(key, out var pair))
                {
                    _pairs[key] = pair = new PairTrace { FirstUtc = utc };
                }

                pair.Count++;
                pair.LastUtc = utc;
            }

            _dirty = true;
            Prune();
        }
    }

    /// <summary>Habitudes connues de ce programme (null s'il n'a jamais été lancé ici sans indice).</summary>
    public Familiarity? Recall(string? sha256)
    {
        if (sha256 is not { Length: 64 })
        {
            return null;
        }

        lock (_sync)
        {
            return _programs.TryGetValue(sha256, out var p) ? new Familiarity(p.Launches, p.Days, p.FirstUtc, p.LastUtc) : null;
        }
    }

    /// <summary>Vrai si ce parent a déjà lancé ce programme sur ce PC (par noms de fichiers).</summary>
    public bool KnowsPair(string? parentImagePath, string imagePath)
    {
        string parent = Name(parentImagePath), child = Name(imagePath);
        lock (_sync)
        {
            return parent.Length > 0 && _pairs.ContainsKey(parent + ">" + child);
        }
    }

    /// <summary>Oublie un programme signalé comme menace : il ne sera jamais « habituel ».</summary>
    public void Forget(string? sha256)
    {
        if (sha256 is not { Length: > 0 })
        {
            return;
        }

        lock (_sync)
        {
            _dirty |= _programs.Remove(sha256);
        }
    }

    /// <summary>Efface tout et recommence l'apprentissage.</summary>
    public void Clear(DateTime nowUtc)
    {
        lock (_sync)
        {
            _programs.Clear();
            _pairs.Clear();
            _startedUtc = nowUtc;
            _dirty = true;
        }
    }

    private static string Name(string? path) => string.IsNullOrWhiteSpace(path) ? "" : Path.GetFileName(path.Trim()).ToLowerInvariant();

    /// <summary>Au-delà des plafonds, les souvenirs les plus anciens (dernier lancement) s'effacent d'abord.</summary>
    private void Prune()
    {
        if (_programs.Count > MaxPrograms)
        {
            foreach (string key in _programs.OrderBy(kv => kv.Value.LastUtc).Take(_programs.Count - MaxPrograms * 9 / 10).Select(kv => kv.Key).ToList())
            {
                _programs.Remove(key);
            }
        }

        if (_pairs.Count > MaxPairs)
        {
            foreach (string key in _pairs.OrderBy(kv => kv.Value.LastUtc).Take(_pairs.Count - MaxPairs * 9 / 10).Select(kv => kv.Key).ToList())
            {
                _pairs.Remove(key);
            }
        }
    }

    // ------------------------------------------------------------------ Enregistrement

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = false };

    public static PcMemory Load(string path, DateTime nowUtc)
    {
        try
        {
            if (File.Exists(path) && JsonSerializer.Deserialize<PcMemoryState>(File.ReadAllText(path), JsonOptions) is { } state)
            {
                var memory = new PcMemory(state.StartedUtc == default ? nowUtc : state.StartedUtc);
                foreach (var p in state.Programs.Where(p => p.Sha256.Length == 64))
                {
                    memory._programs[p.Sha256] = new ProgramTrace
                    {
                        Name = p.Name, FirstUtc = p.FirstUtc, LastUtc = p.LastUtc, Launches = p.Launches, Days = p.Days,
                        LastDay = DateOnly.FromDateTime(p.LastUtc)
                    };
                }

                foreach (var p in state.Pairs.Where(p => p.Key.Contains('>')))
                {
                    memory._pairs[p.Key] = new PairTrace { FirstUtc = p.FirstUtc, LastUtc = p.LastUtc, Count = p.Count };
                }

                return memory;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or NotSupportedException)
        {
            // mémoire illisible : on recommence l'apprentissage
        }

        return new PcMemory(nowUtc);
    }

    public void Save(string path)
    {
        PcMemoryState state;
        lock (_sync)
        {
            state = new PcMemoryState
            {
                StartedUtc = _startedUtc,
                Programs = _programs.Select(kv => new PcMemoryState.ProgramEntry
                {
                    Sha256 = kv.Key, Name = kv.Value.Name, FirstUtc = kv.Value.FirstUtc, LastUtc = kv.Value.LastUtc,
                    Launches = kv.Value.Launches, Days = kv.Value.Days
                }).ToList(),
                Pairs = _pairs.Select(kv => new PcMemoryState.PairEntry { Key = kv.Key, FirstUtc = kv.Value.FirstUtc, LastUtc = kv.Value.LastUtc, Count = kv.Value.Count })
                    .ToList()
            };
            _dirty = false;
        }

        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string temp = path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(state, JsonOptions));
        File.Move(temp, path, overwrite: true);
    }

    private sealed class ProgramTrace
    {
        public string Name = "";
        public DateTime FirstUtc;
        public DateTime LastUtc;
        public DateOnly LastDay;
        public int Launches;
        public int Days;
    }

    private sealed class PairTrace
    {
        public DateTime FirstUtc;
        public DateTime LastUtc;
        public int Count;
    }
}

/// <summary>Ce que la mémoire sait d'un programme : lancements sans indice, jours différents, premier et dernier lancement.</summary>
public sealed record Familiarity(int Launches, int Days, DateTime FirstUtc, DateTime LastUtc)
{
    public bool IsHabitual => Launches >= PcMemory.FamiliarLaunches && Days >= PcMemory.FamiliarDays;
}

/// <summary>Forme enregistrée de la mémoire du PC (dossier de données de Rempart).</summary>
public sealed class PcMemoryState
{
    public int Version { get; set; } = 1;
    public DateTime StartedUtc { get; set; }
    public List<ProgramEntry> Programs { get; set; } = new();
    public List<PairEntry> Pairs { get; set; } = new();

    public sealed class ProgramEntry
    {
        public string Sha256 { get; set; } = "";
        public string Name { get; set; } = "";
        public DateTime FirstUtc { get; set; }
        public DateTime LastUtc { get; set; }
        public int Launches { get; set; }
        public int Days { get; set; }
    }

    public sealed class PairEntry
    {
        public string Key { get; set; } = "";
        public DateTime FirstUtc { get; set; }
        public DateTime LastUtc { get; set; }
        public int Count { get; set; }
    }
}
