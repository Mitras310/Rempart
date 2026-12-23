using System.Net;
using System.Text.Json;

namespace Rempart.Core.Engine.Investigation;

/// <summary>
/// Mémoire du gardien du réseau, sur ce PC seulement :
/// <list type="bullet">
/// <item>les habitudes : à qui chaque programme inconnu parle d'ordinaire. Retenues sous forme d'empreintes (ni nom de programme
/// ni nom de site), et seulement pour un programme sans aucun indice : on n'apprend pas l'habitude d'un intrus ;</item>
/// <item>les serveurs directs des programmes arrêtés pour menace, gardés trente jours : un autre programme qui les contacte
/// travaille sans doute pour les mêmes personnes.</item>
/// </list>
/// </summary>
public sealed class NetworkMemory
{
    /// <summary>Une destination devient habituelle après ce nombre de jours différents.</summary>
    public const int HabitDays = 3;

    public const int MaxHabits = 8_000;
    public const int MaxServers = 500;
    public static readonly TimeSpan HabitLife = TimeSpan.FromDays(60);
    public static readonly TimeSpan ServerLife = TimeSpan.FromDays(30);

    private readonly object _sync = new();
    private readonly Dictionary<ulong, (int Days, int LastDay)> _habits = new();
    private readonly Dictionary<IPAddress, DateTime> _servers = new();
    private volatile bool _dirty;

    /// <summary>Début de l'observation sur ce PC.</summary>
    public DateTime StartedUtc { get; private set; } = DateTime.UtcNow;

    /// <summary>Nombre de programmes que le gardien aurait mis en pause ou arrêtés s'il avait eu le droit d'agir.</summary>
    public int WouldHaveActed { get; private set; }

    /// <summary>Nombre de programmes mis en pause ou arrêtés grâce au réseau.</summary>
    public int Acted { get; private set; }

    public bool IsDirty => _dirty;

    private static int DayOf(DateTime utc) => (int)(utc - DateTime.UnixEpoch).TotalDays;

    private static ulong Key(string program, string place) => NetworkReasoning.Print(program + "|" + place);

    public bool IsHabitual(string program, string place)
    {
        lock (_sync)
        {
            return _habits.TryGetValue(Key(program, place), out var h) && h.Days >= HabitDays;
        }
    }

    /// <summary>Destinations d'un programme resté sans aucun indice.</summary>
    public void Learn(string program, IEnumerable<string> places, DateTime utc)
    {
        int day = DayOf(utc);
        lock (_sync)
        {
            foreach (string place in places)
            {
                ulong key = Key(program, place);
                if (_habits.TryGetValue(key, out var h))
                {
                    if (h.LastDay != day)
                    {
                        _habits[key] = (Math.Min(1000, h.Days + 1), day);
                        _dirty = true;
                    }
                }
                else if (_habits.Count < MaxHabits)
                {
                    _habits[key] = (1, day);
                    _dirty = true;
                }
            }
        }
    }

    /// <summary>« Effacer la mémoire » : les habitudes sont oubliées, pas les serveurs des virus arrêtés.</summary>
    public void Forget(DateTime utc)
    {
        lock (_sync)
        {
            _habits.Clear();
            StartedUtc = utc;
            _dirty = true;
        }
    }

    public bool IsKnownServer(IPAddress address)
    {
        lock (_sync)
        {
            return _servers.Count > 0 && _servers.ContainsKey(NetworkReasoning.Plain(address));
        }
    }

    /// <summary>Serveurs contactés directement par un programme arrêté pour menace.</summary>
    public void Remember(IEnumerable<IPAddress> servers, DateTime utc)
    {
        lock (_sync)
        {
            foreach (var server in servers.Select(NetworkReasoning.Plain).Where(NetworkReasoning.IsPublic).Take(16))
            {
                if (_servers.Count >= MaxServers && !_servers.ContainsKey(server))
                {
                    _servers.Remove(_servers.MinBy(s => s.Value).Key);
                }

                _servers[server] = utc;
                _dirty = true;
            }
        }
    }

    /// <summary>Programme finalement autorisé par l'utilisateur : ses serveurs ne sont plus ceux d'un virus.</summary>
    public void Release(IEnumerable<IPAddress> servers)
    {
        lock (_sync)
        {
            foreach (var server in servers)
            {
                _dirty |= _servers.Remove(NetworkReasoning.Plain(server));
            }
        }
    }

    public void CountDecision(bool acted)
    {
        lock (_sync)
        {
            (Acted, WouldHaveActed) = acted ? (Acted + 1, WouldHaveActed) : (Acted, WouldHaveActed + 1);
            _dirty = true;
        }
    }

    // ------------------------------------------------------------------ Enregistrement

    private sealed class State
    {
        public int Version { get; set; } = 1;
        public DateTime StartedUtc { get; set; }
        public int WouldHaveActed { get; set; }
        public int Acted { get; set; }
        public List<ulong[]> Habits { get; set; } = new();
        public Dictionary<string, DateTime> Servers { get; set; } = new();
    }

    public static NetworkMemory Load(string path, DateTime utc)
    {
        var memory = new NetworkMemory { StartedUtc = utc };
        try
        {
            if (File.Exists(path) && JsonSerializer.Deserialize<State>(File.ReadAllText(path)) is { } state)
            {
                int oldest = DayOf(utc - HabitLife);
                memory.StartedUtc = state.StartedUtc > utc || state.StartedUtc == default ? utc : state.StartedUtc;
                memory.WouldHaveActed = Math.Max(0, state.WouldHaveActed);
                memory.Acted = Math.Max(0, state.Acted);
                foreach (var h in state.Habits.Where(h => h.Length == 3 && (int)h[2] >= oldest).Take(MaxHabits))
                {
                    memory._habits[h[0]] = ((int)Math.Min(1000, h[1]), (int)h[2]);
                }

                foreach (var (text, seen) in state.Servers.Where(s => utc - s.Value <= ServerLife).Take(MaxServers))
                {
                    if (IPAddress.TryParse(text, out var address))
                    {
                        memory._servers[address] = seen;
                    }
                }
            }
            else
            {
                memory._dirty = true; // la date de début compte dès le premier jour
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or NotSupportedException)
        {
            // fichier illisible : on repart de zéro
        }

        return memory;
    }

    public void Save(string path)
    {
        string json;
        lock (_sync)
        {
            _dirty = false;
            json = JsonSerializer.Serialize(new State
            {
                StartedUtc = StartedUtc, WouldHaveActed = WouldHaveActed, Acted = Acted,
                Habits = _habits.Select(h => new[] { h.Key, (ulong)h.Value.Days, (ulong)h.Value.LastDay }).ToList(),
                Servers = _servers.ToDictionary(s => s.Key.ToString(), s => s.Value)
            });
        }

        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path + ".tmp", json);
        File.Move(path + ".tmp", path, overwrite: true);
    }
}
