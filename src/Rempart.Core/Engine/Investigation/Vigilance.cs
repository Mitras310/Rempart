using System.Collections.Concurrent;
using System.Text.Json;

namespace Rempart.Core.Engine.Investigation;

/// <summary>Moment à risque : ce qui fait arriver sur le PC de nouveaux fichiers venus d'Internet.</summary>
public enum RiskKind
{
    /// <summary>Extraction d'une archive (ZIP, RAR, 7z, ISO…) venue d'Internet.</summary>
    Archive,

    /// <summary>Installation d'un paquet MSI venu d'Internet, sans signature d'un éditeur reconnu.</summary>
    Installer,

    /// <summary>Programme venu d'Internet, sans signature d'un éditeur reconnu (installateur, « lanceur »…).</summary>
    Program,

    /// <summary>Script venu d'Internet exécuté par un interpréteur de Windows.</summary>
    Script,

    /// <summary>Fichier enregistré par un navigateur ou un gestionnaire de téléchargement : c'est lui qui vient d'Internet.</summary>
    Download,
}

/// <summary>Généalogie d'un fichier : le moment à risque qui l'a fait naître (sa source, et quand).</summary>
public sealed record Lineage(RiskKind Kind, string Source, DateTime Utc)
{
    /// <summary>Indice de provenance en clair (sans virgule : les indices de provenance sont énumérés avec des virgules).</summary>
    public string Clue => Kind switch
    {
        RiskKind.Archive => $"sorti de l'archive « {Source} » venue d'Internet",
        RiskKind.Installer => $"déposé par l'installateur « {Source} » venu d'Internet",
        RiskKind.Script => $"déposé par le script « {Source} » venu d'Internet",
        RiskKind.Download => "téléchargé d'Internet",
        _ => $"déposé par le programme « {Source} » venu d'Internet",
    };

    /// <summary>Même indice, en phrase (raison d'une analyse de fichier).</summary>
    public string Sentence => char.ToUpperInvariant(Clue[0]) + Clue[1..] + ".";
}

/// <summary>
/// Cerveau 7, « Vigilance » : Rempart redouble d'attention aux moments où un virus a le plus de chances d'arriver — une
/// archive venue d'Internet qu'on extrait, un installateur ou un programme téléchargé qu'on lance, un script reçu qu'on
/// ouvre. Pendant ces moments (et pour tout ce qu'ils lancent), chaque nouveau fichier est retenu avec sa généalogie :
/// <list type="bullet">
/// <item>il est analysé aussitôt, même là où Rempart ne regarde pas d'habitude (fichier sans extension, script Python…) ;</item>
/// <item>il garde sa provenance même quand la marque du Web s'est perdue en route (extraction, fichier déposé par un
/// programme) : l'analyse, le bac à sable des scripts et l'enquête le traitent comme un fichier venu d'Internet ;</item>
/// <item>lancé ensuite, même des jours plus tard par une tâche planifiée, son dossier d'enquête reste ouvert : un comportement
/// suspect s'ajoute à sa provenance.</item>
/// </list>
/// La provenance reste un contexte : elle aggrave, elle ne condamne jamais seule (voir <see cref="Detective"/>). Seuls les
/// fichiers et les programmes sont observés — jamais ce que l'utilisateur tape, lit ou visite — et rien ne quitte le PC.
/// </summary>
public sealed class Vigilance
{
    /// <summary>Durée d'un moment à risque : les fichiers créés pendant cette fenêtre (par le processus et ses enfants) sont suivis.</summary>
    public static readonly TimeSpan MomentWindow = TimeSpan.FromMinutes(30);

    /// <summary>Durée pendant laquelle un fichier garde sa généalogie.</summary>
    public static readonly TimeSpan LineageMemory = TimeSpan.FromDays(7);

    /// <summary>Âge en deçà duquel la généalogie pèse comme une marque du Web (indice décisif) ; au-delà, simple contexte.</summary>
    public static readonly TimeSpan FreshLineage = TimeSpan.FromDays(1);

    public const int MaxFiles = 20_000;
    public const int MaxFilesPerMoment = 5_000;
    public const int MaxMoments = 512;

    /// <summary>Scripts d'interpréteurs portables souvent livrés avec leur interpréteur (Python, AutoIt, Lua…).</summary>
    public static readonly HashSet<string> PortableScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".py", ".pyw", ".pyc", ".pyz", ".a3x", ".au3", ".lua"
    };

    /// <summary>Charges souvent déguisées (bibliothèque lancée par rundll32 sous un faux nom).</summary>
    private static readonly HashSet<string> PayloadExtensions = new(StringComparer.OrdinalIgnoreCase) { ".dat", ".bin", ".tmp" };

    public static readonly HashSet<string> ArchiveExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".zip", ".zipx", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz", ".zst", ".cab", ".arj", ".lzh", ".lha", ".ace",
        ".z", ".001", ".r00", ".iso", ".img", ".wim", ".uue"
    };

    /// <summary>Nom provisoire d'un téléchargement en cours : Chrome, Edge et leurs cousins, Opera, Firefox et JDownloader, torrents.</summary>
    private static readonly HashSet<string> PartialExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".crdownload", ".opdownload", ".part", ".partial", ".!ut", ".!qb"
    };

    private sealed class Moment
    {
        public RiskKind Kind;
        public string Source = "";
        public DateTime OpenedUtc;
        public DateTime UntilUtc;
        public int Files;
    }

    /// <summary>Un processus en moment à risque, et depuis quand : Windows redonne vite le numéro d'un programme fermé à un autre.</summary>
    private readonly record struct Member(Moment Moment, DateTime SinceUtc);

    private readonly ConcurrentDictionary<int, Member> _moments = new();
    private readonly ConcurrentDictionary<string, Lineage> _files = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _pruneLock = new();
    private volatile bool _dirty;

    /// <summary>Vrai si un moment à risque est peut-être en cours (lecture sans verrou, pour le fil des événements du noyau).</summary>
    public bool HasMoments => !_moments.IsEmpty;

    /// <summary>Nombre de fichiers dont la généalogie est retenue.</summary>
    public int FileCount => _files.Count;

    public bool IsDirty => _dirty;

    /// <summary>Dernier moment à risque : le cerveau « Adaptation » mobilise alors les sentinelles.</summary>
    public DateTime LastMomentUtc => new(Interlocked.Read(ref _lastMoment), DateTimeKind.Utc);

    private long _lastMoment = DateTime.MinValue.Ticks;

    /// <summary>Ouvre (ou remplace) un moment à risque pour ce processus.</summary>
    public void Open(int pid, RiskKind kind, string source, DateTime utc)
    {
        if (pid <= 4)
        {
            return;
        }

        Interlocked.Exchange(ref _lastMoment, utc.Ticks);
        _moments[pid] = new Member(new Moment { Kind = kind, Source = CleanSource(source), OpenedUtc = utc, UntilUtc = utc + MomentWindow }, utc);
        if (_moments.Count > MaxMoments)
        {
            PruneMoments(utc);
        }
    }

    /// <summary>
    /// Ce processus vient de démarrer : ce qui était retenu sous son numéro avant cette heure appartient à un programme déjà fermé. Sans
    /// cela, un programme ordinaire héritait pendant 30 minutes de la provenance d'un autre (vu le 29/12 : des scripts écrits sur le PC
    /// notés « venus d'Internet », puis mis en pause).
    /// </summary>
    public void Renew(int pid, DateTime startUtc)
    {
        if (_moments.TryGetValue(pid, out var old) && old.SinceUtc < startUtc)
        {
            _moments.TryRemove(new KeyValuePair<int, Member>(pid, old));
        }
    }

    /// <summary>L'enfant d'un processus en moment à risque en fait partie (même source, même fenêtre).</summary>
    public bool Join(int pid, int parentPid, DateTime utc)
    {
        if (pid <= 4 || _moments.IsEmpty || !_moments.TryGetValue(parentPid, out var parent) || utc > parent.Moment.UntilUtc)
        {
            return false;
        }

        _moments[pid] = new Member(parent.Moment, utc);
        return true;
    }

    /// <summary>
    /// Ce processus travaille pour le moment de <paramref name="ownerPid"/> sans en être l'enfant (le service Windows Installer
    /// installe pour msiexec.exe lancé par l'utilisateur).
    /// </summary>
    public bool Adopt(int pid, int ownerPid, DateTime utc)
    {
        if (pid <= 4 || pid == ownerPid || !_moments.TryGetValue(ownerPid, out var owner) || utc > owner.Moment.UntilUtc)
        {
            return false;
        }

        _moments[pid] = new Member(owner.Moment, utc);
        return true;
    }

    /// <summary>Le plus récent moment d'installation MSI en cours : un msiexec.exe lancé par Windows travaille pour lui.</summary>
    public bool JoinInstallation(int pid, DateTime utc)
    {
        Moment? latest = null;
        int owner = 0;
        foreach (var (key, (moment, _)) in _moments)
        {
            if (moment.Kind == RiskKind.Installer && utc <= moment.UntilUtc && (latest is null || moment.OpenedUtc > latest.OpenedUtc))
            {
                latest = moment;
                owner = key;
            }
        }

        return latest is not null && Adopt(pid, owner, utc);
    }

    /// <summary>Vrai si ce processus est en plein moment à risque.</summary>
    public bool IsWatched(int pid, DateTime utc) => !_moments.IsEmpty && _moments.TryGetValue(pid, out var member) && utc <= member.Moment.UntilUtc;

    /// <summary>Le moment à risque de ce processus (sa nature et sa source), ou null.</summary>
    public Lineage? MomentOf(int pid, DateTime utc) =>
        !_moments.IsEmpty && _moments.TryGetValue(pid, out var member) && utc <= member.Moment.UntilUtc
            ? new Lineage(member.Moment.Kind, member.Moment.Source, member.Moment.OpenedUtc) : null;

    /// <summary>
    /// Nouveau fichier créé par ce processus : retenu avec sa généalogie s'il naît pendant un moment à risque et s'il vaut d'être
    /// suivi (voir <see cref="IsWorthTracking"/>). Vrai s'il est retenu.
    /// </summary>
    public bool NoteNewFile(int pid, string path, DateTime utc)
    {
        if (_moments.IsEmpty || !_moments.TryGetValue(pid, out var member))
        {
            return false;
        }

        var moment = member.Moment;
        if (utc > moment.UntilUtc)
        {
            _moments.TryRemove(pid, out _);
            return false;
        }

        if (path.Length < 4 || !IsWorthTracking(path) || Interlocked.Increment(ref moment.Files) > MaxFilesPerMoment)
        {
            return false;
        }

        _files[path] = new Lineage(moment.Kind, moment.Source, utc);
        _dirty = true;
        if (_files.Count > MaxFiles)
        {
            Prune(utc);
        }

        return true;
    }

    /// <summary>Généalogie d'un fichier (null s'il n'est pas né pendant un moment à risque, ou s'il y a trop longtemps).</summary>
    public Lineage? Recall(string? path, DateTime utc)
    {
        if (string.IsNullOrEmpty(path) || _files.IsEmpty || !_files.TryGetValue(path, out var lineage))
        {
            return null;
        }

        return utc - lineage.Utc <= LineageMemory ? lineage : null;
    }

    /// <summary>
    /// Le fichier suivi change de nom (« a.txt » renommé « a.exe ») : sa généalogie le suit. Un téléchargement qui se termine
    /// (« a.exe.crdownload » renommé « a.exe ») commence la sienne : Windows peut être réglé pour ne plus poser la marque du Web, et
    /// certains logiciels ne la posent jamais.
    /// </summary>
    public void Rename(string from, string to, DateTime? utc = null)
    {
        if (!_files.IsEmpty && _files.TryRemove(from, out var lineage))
        {
            _files[to] = lineage;
            _dirty = true;
        }
        else if (IsFinishedDownload(from, to))
        {
            var now = utc ?? DateTime.UtcNow;
            _files[to] = new Lineage(RiskKind.Download, "téléchargement", now);
            _dirty = true;
            if (_files.Count > MaxFiles)
            {
                Prune(now);
            }
        }
    }

    /// <summary>Fin d'un téléchargement qui vaut d'être suivi : programme, script, archive ou document actif, pas une photo ni une vidéo.</summary>
    internal static bool IsFinishedDownload(string from, string to)
    {
        if (!PartialExtensions.Contains(Path.GetExtension(from)))
        {
            return false;
        }

        string ext = Path.GetExtension(to);
        return FileTypeDetector.InterestingExtensions.Contains(ext) || FileTypeDetector.ExecutableExtensions.Contains(ext) ||
               PortableScriptExtensions.Contains(ext) || IsArchiveName(to);
    }

    public static bool IsArchiveName(string path)
    {
        string ext = Path.GetExtension(path);
        return ArchiveExtensions.Contains(ext) ||
               ext.Length == 4 && ext[1] is 'r' or 'R' && char.IsDigit(ext[2]) && char.IsDigit(ext[3]); // .r01, .r02…
    }

    /// <summary>Efface toutes les généalogies et les moments en cours.</summary>
    public void Clear()
    {
        _files.Clear();
        _moments.Clear();
        _dirty = true;
    }

    /// <summary>
    /// Fichiers qui valent d'être suivis : ce qui s'exécute ou se charge (programmes, bibliothèques, scripts, raccourcis,
    /// installateurs, archives), les scripts d'interpréteurs portables, les charges souvent déguisées (.dat, .bin, .tmp) et
    /// les fichiers sans extension. Pas les images, les vidéos, les textes ni les données ordinaires d'un logiciel.
    /// </summary>
    public static bool IsWorthTracking(string path)
    {
        int slash = path.LastIndexOf('\\');
        string name = slash >= 0 ? path[(slash + 1)..] : path;
        if (name.Length == 0)
        {
            return false;
        }

        int dot = name.LastIndexOf('.');
        if (dot <= 0)
        {
            return dot < 0; // sans extension (un nom qui commence par un point est un fichier de réglages)
        }

        string ext = name[dot..];
        return FileTypeDetector.InterestingExtensions.Contains(ext) || FileTypeDetector.ExecutableExtensions.Contains(ext) ||
               PortableScriptExtensions.Contains(ext) || PayloadExtensions.Contains(ext);
    }

    /// <summary>
    /// Provenance lisible dans le chemin lui-même : pièce jointe d'un e-mail (indice décisif, comme Internet), ou fichier sur une
    /// clé USB ou un disque externe (simple contexte).
    /// </summary>
    public static (int Weight, string Text)? PathClue(string path)
    {
        if (string.IsNullOrEmpty(path) || path.Length < 4 || path[1] != ':')
        {
            return null;
        }

        string p = path.ToLowerInvariant();
        if (p.Contains(@"\content.outlook\") || p.Contains(@"\microsoft\olk\attachments\") || p.Contains(@"\microsoft.windowscommunicationsapps_"))
        {
            return (Detective.DecisiveOrigin, "pièce jointe d'un e-mail");
        }

        try
        {
            if (new DriveInfo(path[..3]).DriveType == DriveType.Removable)
            {
                return (10, "sur une clé USB ou un disque externe");
            }
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            // lecteur inconnu
        }

        return null;
    }

    /// <summary>Nom de la source tel qu'il est montré : sans virgule (énumération des indices) et pas trop long.</summary>
    private static string CleanSource(string source)
    {
        string name = Path.GetFileName(source.Trim().Trim('"')).Replace(", ", " ").Replace(',', ' ').Trim();
        if (name.Length == 0)
        {
            name = "?";
        }

        return name.Length > 80 ? name[..77] + "…" : name;
    }

    private void PruneMoments(DateTime utc)
    {
        foreach (var (pid, (moment, _)) in _moments)
        {
            if (utc > moment.UntilUtc)
            {
                _moments.TryRemove(pid, out _);
            }
        }
    }

    /// <summary>Au-delà du plafond : les généalogies expirées, puis les plus anciennes, s'effacent d'abord.</summary>
    private void Prune(DateTime utc)
    {
        lock (_pruneLock)
        {
            if (_files.Count <= MaxFiles)
            {
                return;
            }

            foreach (var key in _files.Where(kv => utc - kv.Value.Utc > LineageMemory).Select(kv => kv.Key).ToList())
            {
                _files.TryRemove(key, out _);
            }

            if (_files.Count > MaxFiles)
            {
                foreach (var key in _files.OrderBy(kv => kv.Value.Utc).Take(_files.Count - MaxFiles * 9 / 10).Select(kv => kv.Key).ToList())
                {
                    _files.TryRemove(key, out _);
                }
            }
        }
    }

    // ------------------------------------------------------------------ Enregistrement

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = false };

    public static Vigilance Load(string path, DateTime nowUtc)
    {
        var vigilance = new Vigilance();
        try
        {
            if (File.Exists(path) && JsonSerializer.Deserialize<VigilanceState>(File.ReadAllText(path), JsonOptions) is { } state)
            {
                foreach (var f in state.Files)
                {
                    if (f.Path.Length >= 4 && f.Source.Length > 0 && Enum.IsDefined(f.Kind) && nowUtc - f.Utc <= LineageMemory)
                    {
                        vigilance._files[f.Path] = new Lineage(f.Kind, f.Source, f.Utc);
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or NotSupportedException)
        {
            // généalogies illisibles : on repart de zéro
        }

        return vigilance;
    }

    public void Save(string path, DateTime nowUtc)
    {
        _dirty = false;
        var state = new VigilanceState
        {
            Files = _files.Where(kv => nowUtc - kv.Value.Utc <= LineageMemory)
                .Select(kv => new VigilanceState.FileEntry { Path = kv.Key, Kind = kv.Value.Kind, Source = kv.Value.Source, Utc = kv.Value.Utc })
                .ToList()
        };

        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string temp = path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(state, JsonOptions));
        File.Move(temp, path, overwrite: true);
    }
}

/// <summary>Forme enregistrée des généalogies de Vigilance (dossier de données de Rempart).</summary>
public sealed class VigilanceState
{
    public int Version { get; set; } = 1;
    public List<FileEntry> Files { get; set; } = new();

    public sealed class FileEntry
    {
        public string Path { get; set; } = "";
        public RiskKind Kind { get; set; }
        public string Source { get; set; } = "";
        public DateTime Utc { get; set; }
    }
}
