using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Rempart.Core.Engine.Adapting;
using Rempart.Core.Models;
using Rempart.Service.Core;

namespace Rempart.Service.Sentinels;

/// <summary>Règles simples, sans état, qui gouvernent la colonie (vérifiées par l'auto-test).</summary>
internal static class SentinelInstincts
{
    /// <summary>
    /// HOMÉOSTASIE : part de son rythme qu'une sentinelle garde selon ce que le reste du PC consomme. Comme le corps, la
    /// colonie s'efface quand l'organisme a besoin de ses forces ; la fièvre lève presque toutes les limites.
    /// </summary>
    public static double Homeostasis(double otherCpuPercent, bool onBattery, bool fever)
    {
        if (fever)
        {
            return otherCpuPercent switch { > 95 => 0, > 85 => 0.4, _ => 1 };
        }

        double factor = otherCpuPercent switch { > 85 => 0, > 60 => 0.3, > 35 => 0.6, _ => 1 };
        return onBattery ? factor * 0.5 : factor;
    }

    /// <summary>
    /// ADAPTATION : effectif d'un mode prédéfini selon les consignes du moment. Les modes « Personnalisé » et « Fièvre » sont des
    /// choix explicites de l'utilisateur : leur effectif n'est jamais réduit. À un moment à risque, une sentinelle de plus.
    /// </summary>
    public static int Squad(int count, SentinelMode mode, AdaptationPlan? plan, int max)
    {
        if (plan is null)
        {
            return count;
        }

        if (mode is not (SentinelMode.Personnalise or SentinelMode.Fievre))
        {
            count = Math.Min(count, plan.Rhythm == Rhythm.Vigilant ? Math.Max(1, plan.MaxSentinels - 1) : plan.MaxSentinels);
        }

        return Math.Clamp(plan.Rhythm == Rhythm.Vigilant && plan.MaxSentinels > 1 ? count + 1 : count, 1, max);
    }

    /// <summary>Repos (ms) après un travail : c'est lui qui borne la consommation, quelle que soit la taille du fichier.</summary>
    public static int RestAfter(double workMs, double duty)
    {
        duty = Math.Clamp(duty, 0.02, 0.9);
        return (int)Math.Clamp(workMs * (1 - duty) / duty, 1, 60_000);
    }

    /// <summary>
    /// DOUBLE SIGNAL : un fichier qui dort n'est pas un fichier qui attaque. Il n'est isolé d'office que sur preuve forte
    /// (signature connue, anticorps, contenu à 90 ou plus), ou si un second signal s'ajoute au premier : il vient d'arriver,
    /// ou une menace avérée se trouve tout près. Son emplacement ne compte jamais comme une preuve. Sinon, il attend l'avis de
    /// l'utilisateur ; s'il s'exécute entre-temps, les boucliers le jugeront sur ses actes.
    /// </summary>
    public static Verdict Weigh(ScanResult result, int maliciousThreshold, bool fresh, bool nearDanger)
    {
        if (result.Verdict != Verdict.Malicious)
        {
            return result.Verdict;
        }

        if (result.Findings.Any(f => f.RuleId is "HASH.KNOWN" or "SENTINEL.ANTIBODY"))
        {
            return Verdict.Malicious;
        }

        int content = Math.Min(result.Score, result.Findings.Where(f => !f.RuleId.StartsWith("CTX.", StringComparison.Ordinal)).Sum(f => f.Score));
        return content >= 90 || (content >= maliciousThreshold && (fresh || nearDanger)) ? Verdict.Malicious : Verdict.Suspicious;
    }

    /// <summary>
    /// STIGMERGIE (fourmis) : attrait d'un territoire. Une piste ancienne attire, une zone chaude ou qui change souvent attire
    /// davantage, un territoire tout juste visité n'attire plus.
    /// </summary>
    public static double Attraction(bool hot, double minutesSinceVisit, double churn) =>
        (hot ? 3 : 1) * Math.Log2(1 + Math.Max(0, minutesSinceVisit)) * (1 + Math.Clamp(churn, 0, 1));
}

/// <summary>
/// CHIMIOTAXIE : une menace libère un « signal » dans son dossier, qui se dissipe avec le temps (demi-vie de 10 minutes) et
/// attire les sentinelles. QUORUM : plusieurs menaces au même endroit forment un foyer.
/// </summary>
internal sealed class DangerField
{
    private const double HalfLifeMinutes = 10;
    private sealed record Emission(string Folder, double Strength, DateTime Utc);

    private readonly List<Emission> _emissions = new();
    private readonly Dictionary<string, DateTime> _visited = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();

    public void Emit(string folder, double strength, DateTime now)
    {
        lock (_lock)
        {
            _emissions.RemoveAll(e => (now - e.Utc).TotalMinutes > 90);
            _emissions.Add(new Emission(folder.TrimEnd('\\'), strength, now));
        }
    }

    /// <summary>Intensité ressentie dans un dossier (pleine dans le dossier touché, moitié dans ses sous-dossiers).</summary>
    public double StrengthAt(string folder, DateTime now)
    {
        string f = folder.TrimEnd('\\');
        lock (_lock)
        {
            double total = 0;
            foreach (var e in _emissions)
            {
                double weight = string.Equals(f, e.Folder, StringComparison.OrdinalIgnoreCase) ? 1
                    : f.StartsWith(e.Folder + "\\", StringComparison.OrdinalIgnoreCase) ? 0.5 : 0;
                total += weight * e.Strength * Math.Pow(0.5, (now - e.Utc).TotalMinutes / HalfLifeMinutes);
            }

            return total;
        }
    }

    /// <summary>Foyer à rejoindre : le signal le plus fort émis depuis la dernière visite du dossier.</summary>
    public string? NextToVisit(DateTime now)
    {
        lock (_lock)
        {
            string? best = _emissions
                .Where(e => (now - e.Utc).TotalMinutes < 40 && (!_visited.TryGetValue(e.Folder, out var v) || v < e.Utc))
                .GroupBy(e => e.Folder, StringComparer.OrdinalIgnoreCase)
                .OrderByDescending(g => g.Sum(e => e.Strength * Math.Pow(0.5, (now - e.Utc).TotalMinutes / HalfLifeMinutes)))
                .Select(g => g.Key).FirstOrDefault();
            if (best is not null)
            {
                _visited[best] = now; // une seule sentinelle part : les autres continuent leur ronde
                _visited.ForgetOld(TimeSpan.FromMinutes(40));
            }

            return best;
        }
    }

    public int CountRecent(string folder, DateTime now)
    {
        string f = folder.TrimEnd('\\');
        lock (_lock)
        {
            return _emissions.Count(e => (now - e.Utc).TotalMinutes <= 10 && string.Equals(e.Folder, f, StringComparison.OrdinalIgnoreCase));
        }
    }

    public List<string> Active(DateTime now)
    {
        lock (_lock)
        {
            return _emissions.Where(e => (now - e.Utc).TotalMinutes < 30).Select(e => e.Folder)
                .Distinct(StringComparer.OrdinalIgnoreCase).Take(10).ToList();
        }
    }
}

/// <summary>
/// MÉMOIRE IMMUNITAIRE : un fichier déjà jugé sain n'est pas ré-examiné tant qu'il n'a pas changé. L'oubli est volontaire
/// (14 jours), et une mise à jour des règles ou des signatures agit comme un vaccin : tout est ré-examiné.
/// </summary>
internal sealed class SentinelMemory
{
    private const int Magic = 0x52534D31;
    private const int MaxEntries = 400_000;
    private const int LifetimeDays = 14;

    private readonly Dictionary<ulong, (ulong Stamp, int Day)> _known = new();
    private readonly object _lock = new();
    private byte[] _salt = RandomNumberGenerator.GetBytes(16);
    private ulong _generation;

    /// <summary>Connaissances de Rempart au moment où cette mémoire a été commencée.</summary>
    public ulong Generation
    {
        get
        {
            lock (_lock)
            {
                return _generation;
            }
        }
    }

    public int Count
    {
        get
        {
            lock (_lock)
            {
                return _known.Count;
            }
        }
    }

    private static int Today => (int)(DateTime.UtcNow - DateTime.UnixEpoch).TotalDays;

    /// <summary>Clé salée (propre à ce PC) : un nom de fichier choisi exprès ne peut pas se faire passer pour un autre.</summary>
    private ulong Key(string path)
    {
        Span<byte> hash = stackalloc byte[32];
        byte[] text = Encoding.UTF8.GetBytes(path.ToUpperInvariant());
        byte[] input = new byte[_salt.Length + text.Length];
        _salt.CopyTo(input, 0);
        text.CopyTo(input, _salt.Length);
        SHA256.HashData(input, hash);
        return BitConverter.ToUInt64(hash);
    }

    public static ulong Stamp(long length, DateTime lastWriteUtc) => unchecked((ulong)lastWriteUtc.Ticks * 1099511628211UL ^ (ulong)length);

    /// <summary>Vaccin : si les connaissances de Rempart ont changé, la mémoire est effacée. Retourne true si c'est le cas.</summary>
    public bool Vaccinate(ulong generation)
    {
        lock (_lock)
        {
            if (_generation == generation)
            {
                return false;
            }

            bool had = _known.Count > 0;
            _generation = generation;
            _known.Clear();
            return had;
        }
    }

    public bool Knows(string path, ulong stamp)
    {
        ulong key = Key(path);
        lock (_lock)
        {
            return _known.TryGetValue(key, out var e) && e.Stamp == stamp && Today - e.Day <= LifetimeDays;
        }
    }

    public void Remember(string path, ulong stamp)
    {
        ulong key = Key(path);
        lock (_lock)
        {
            if (_known.Count >= MaxEntries && !_known.ContainsKey(key))
            {
                int oldest = _known.Values.Min(v => v.Day);
                foreach (ulong k in _known.Where(kv => kv.Value.Day == oldest).Select(kv => kv.Key).Take(MaxEntries / 10).ToList())
                {
                    _known.Remove(k);
                }
            }

            _known[key] = (stamp, Today);
        }
    }

    public void Load(string file)
    {
        try
        {
            if (!File.Exists(file))
            {
                return;
            }

            using var reader = new BinaryReader(File.OpenRead(file));
            if (reader.ReadInt32() != Magic)
            {
                return;
            }

            byte[] salt = reader.ReadBytes(16);
            ulong generation = reader.ReadUInt64();
            int count = reader.ReadInt32();
            lock (_lock)
            {
                _known.Clear();
                for (int i = 0; i < count && i < MaxEntries; i++)
                {
                    _known[reader.ReadUInt64()] = (reader.ReadUInt64(), reader.ReadInt32());
                }

                _salt = salt;
                _generation = generation;
            }
        }
        catch
        {
            lock (_lock)
            {
                _known.Clear(); // mémoire illisible : on réapprend, sans conséquence
                _generation = 0;
            }
        }
    }

    public void Save(string file)
    {
        lock (_lock)
        {
            string temp = file + ".tmp";
            using (var writer = new BinaryWriter(File.Create(temp)))
            {
                writer.Write(Magic);
                writer.Write(_salt);
                writer.Write(_generation);
                writer.Write(_known.Count);
                foreach (var (key, value) in _known)
                {
                    writer.Write(key);
                    writer.Write(value.Stamp);
                    writer.Write(value.Day);
                }
            }

            File.Move(temp, file, overwrite: true);
        }
    }
}

/// <summary>Un territoire et sa file de dossiers à visiter (une « ronde »).</summary>
internal sealed class Territory
{
    private readonly Stack<string> _pending = new(); // en profondeur : la file reste courte même sur un disque entier
    private readonly Func<IEnumerable<string>> _roots;
    private readonly object _lock = new();
    private long _seen;
    private long _changed;
    private int _visitors;

    public Territory(string id, string name, bool hot, Func<IEnumerable<string>> roots)
    {
        (Id, Name, Hot, _roots) = (id, name, hot, roots);
    }

    public string Id { get; }
    public string Name { get; }
    public bool Hot { get; }
    public int Rounds { get; private set; }
    public DateTime? LastRoundUtc { get; private set; }
    public DateTime LastVisitUtc { get; private set; } = DateTime.MinValue;
    public DateTime LastScoutUtc { get; set; } = DateTime.MinValue;
    public double Churn { get; private set; }
    public long FilesExamined;

    public int Waiting
    {
        get
        {
            lock (_lock)
            {
                return _pending.Count;
            }
        }
    }

    public IEnumerable<string> Roots() => _roots().Where(r => !string.IsNullOrEmpty(r) && Directory.Exists(r)).Distinct(StringComparer.OrdinalIgnoreCase);

    /// <summary>Repos entre deux rondes : court en zone chaude, long ailleurs.</summary>
    public TimeSpan RoundRest => Hot ? TimeSpan.FromMinutes(5) : TimeSpan.FromMinutes(60);

    public bool HasWork(DateTime now)
    {
        lock (_lock)
        {
            return _pending.Count > 0 || LastRoundUtc is null || now - LastRoundUtc >= RoundRest;
        }
    }

    public bool TryNext(DateTime now, out string folder)
    {
        lock (_lock)
        {
            folder = "";
            if (_pending.Count == 0)
            {
                if (_visitors > 0 || (LastRoundUtc is not null && now - LastRoundUtc < RoundRest))
                {
                    return false;
                }

                foreach (string root in Roots())
                {
                    _pending.Push(root);
                }

                (_seen, _changed) = (0, 0);
                if (_pending.Count == 0)
                {
                    LastRoundUtc = now; // territoire absent (pas de clé USB branchée…)
                    return false;
                }
            }

            folder = _pending.Pop();
            LastVisitUtc = now;
            _visitors++;
            return true;
        }
    }

    public void Add(IEnumerable<string> folders)
    {
        lock (_lock)
        {
            foreach (string f in folders)
            {
                _pending.Push(f);
            }
        }
    }

    public void Note(long seen, long changed)
    {
        lock (_lock)
        {
            _seen += seen;
            _changed += changed;
        }
    }

    /// <summary>Appelé après chaque dossier : fin de ronde quand il n'y a plus rien à visiter et plus personne sur place.</summary>
    public void Complete(DateTime now)
    {
        lock (_lock)
        {
            _visitors--;
            if (_pending.Count == 0 && _visitors == 0)
            {
                Rounds++;
                LastRoundUtc = now;
                Churn = _seen == 0 ? 0 : Math.Min(1, (double)_changed / _seen * 5);
            }
        }
    }
}

internal static class SentinelNative
{

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetSystemTimes(out long idle, out long kernel, out long user);

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_POWER_STATUS
    {
        public byte ACLineStatus;
        public byte BatteryFlag;
        public byte BatteryLifePercent;
        public byte SystemStatusFlag;
        public int BatteryLifeTime;
        public int BatteryFullLifeTime;
    }

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetSystemPowerStatus(out SYSTEM_POWER_STATUS status);


    public static bool OnBattery() => Power().Battery;

    /// <summary>Sur batterie ? Économiseur de batterie de Windows en marche ?</summary>
    public static (bool Battery, bool Saver) Power() => GetSystemPowerStatus(out var s) ? (s.ACLineStatus == 0, s.SystemStatusFlag == 1) : (false, false);

    /// <summary>Indicateur 128 : « pas de batterie » ; 255 : inconnu.</summary>
    public static bool HasBattery() => GetSystemPowerStatus(out var s) && s.BatteryFlag != 255 && (s.BatteryFlag & 128) == 0;

    public static (long Idle, long Total) CpuTimes() => GetSystemTimes(out long idle, out long kernel, out long user) ? (idle, kernel + user) : (0, 0);
}
