using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Rempart.Core.Engine.Containers;
using Rempart.Core.Engine.Immune;
using Rempart.Core.Engine.Ml;
using Rempart.Core.Engine.Rules;
using Rempart.Core.Models;
using Rempart.Core.Native;
using Rempart.Core.Services;
using Rempart.Core.Util;

namespace Rempart.Core.Engine;

public sealed class ScanOptions
{
    public int MaliciousThreshold { get; init; } = 80;
    public int SuspiciousThreshold { get; init; } = 50;
    public bool ScanArchives { get; init; } = true;
    public long MaxFileSizeBytes { get; init; } = 200L * 1024 * 1024;
    public bool UseCache { get; init; } = true;

    /// <summary>Lecture du disque en priorité basse (patrouilles des sentinelles) : le reste du PC passe toujours devant.</summary>
    public bool LowPriorityIo { get; init; }

    /// <summary>Avis du cerveau « programmes » (modèle de détection local) sur les fichiers PE.</summary>
    public bool UseBrain { get; init; } = true;

    /// <summary>Cerveau « scripts » : dépliage et jugement des scripts Windows camouflés.</summary>
    public bool UseScriptBrain { get; init; } = true;

    /// <summary>Labo : ouvrir aussi les installateurs signés de Windows et Program Files (mesure des faux positifs).</summary>
    public bool OpenInstalledPackages { get; init; }

    /// <summary>
    /// Script que Windows Script Host (wscript, cscript) vient de lancer : il passe au bac à sable où qu'il soit rangé, même
    /// s'il ressemble à une bibliothèque web — Windows est justement en train de l'exécuter.
    /// </summary>
    public bool LaunchedByScriptHost { get; init; }

    /// <summary>
    /// Programme que Windows vient de lancer : son contenu est déjà là, rien ne justifie de le sauter comme un fichier resté dans le nuage.
    /// </summary>
    public bool Launched { get; init; }

    /// <summary>
    /// Contenu d'une archive ou d'un installateur officiel (empreinte publiée) : l'avis du modèle est laissé de côté, et les
    /// programmes trouvés sont retenus pour être reconnus une fois extraits.
    /// </summary>
    public bool FromOfficial { get; init; }

    /// <summary>
    /// Contenu étudié dans les installateurs .exe (plusieurs secondes de calcul). Au-delà, seuls les petits fichiers (scripts, réglages) et les
    /// programmes que l'installateur lance lui-même le sont encore ; au lancement d'un programme, qui attend, la lecture s'arrête là.
    /// </summary>
    public long MaxInstallerBytes { get; init; } = 96L * 1024 * 1024;

    private const long MaxInstallerBytesAtLaunch = 8L * 1024 * 1024;

    /// <summary>Un programme attend pour démarrer : la lecture d'un installateur s'arrête à la limite.</summary>
    public bool StopAtInstallerLimit { get; init; }

    /// <summary>Mêmes réglages, pour le contenu d'un paquet officiel.</summary>
    public ScanOptions InsideOfficial() => new()
    {
        MaliciousThreshold = MaliciousThreshold,
        SuspiciousThreshold = SuspiciousThreshold,
        ScanArchives = ScanArchives,
        MaxFileSizeBytes = MaxFileSizeBytes,
        UseCache = UseCache,
        LowPriorityIo = LowPriorityIo,
        UseBrain = UseBrain,
        UseScriptBrain = UseScriptBrain,
        OpenInstalledPackages = OpenInstalledPackages,
        LaunchedByScriptHost = LaunchedByScriptHost,
        Launched = Launched,
        MaxInstallerBytes = MaxInstallerBytes,
        StopAtInstallerLimit = StopAtInstallerLimit,
        FromOfficial = true
    };

    /// <summary>Mêmes réglages, en laissant le disque au reste du PC (jeu en plein écran, mémoire presque pleine).</summary>
    public ScanOptions Quiet() => new()
    {
        MaliciousThreshold = MaliciousThreshold,
        SuspiciousThreshold = SuspiciousThreshold,
        ScanArchives = ScanArchives,
        MaxFileSizeBytes = MaxFileSizeBytes,
        UseCache = UseCache,
        LowPriorityIo = true,
        UseBrain = UseBrain,
        UseScriptBrain = UseScriptBrain,
        OpenInstalledPackages = OpenInstalledPackages,
        LaunchedByScriptHost = LaunchedByScriptHost,
        Launched = Launched,
        MaxInstallerBytes = MaxInstallerBytes,
        StopAtInstallerLimit = StopAtInstallerLimit,
        FromOfficial = FromOfficial
    };

    /// <summary>Mêmes réglages, pour un programme que Windows vient de lancer.</summary>
    public ScanOptions ForLaunch() => new()
    {
        MaliciousThreshold = MaliciousThreshold,
        SuspiciousThreshold = SuspiciousThreshold,
        ScanArchives = ScanArchives,
        MaxFileSizeBytes = MaxFileSizeBytes,
        UseCache = UseCache,
        LowPriorityIo = LowPriorityIo,
        UseBrain = UseBrain,
        UseScriptBrain = UseScriptBrain,
        OpenInstalledPackages = OpenInstalledPackages,
        LaunchedByScriptHost = LaunchedByScriptHost,
        Launched = true,
        MaxInstallerBytes = Math.Min(MaxInstallerBytes, MaxInstallerBytesAtLaunch),
        StopAtInstallerLimit = true,
        FromOfficial = FromOfficial
    };

    /// <summary>Programme lancé dont l'installateur, lu en partie, paraît suspect : il est lu en entier avant d'être accusé.</summary>
    public ScanOptions ForLaunchInFull() => new()
    {
        MaliciousThreshold = MaliciousThreshold,
        SuspiciousThreshold = SuspiciousThreshold,
        ScanArchives = ScanArchives,
        MaxFileSizeBytes = MaxFileSizeBytes,
        UseCache = UseCache,
        LowPriorityIo = LowPriorityIo,
        UseBrain = UseBrain,
        UseScriptBrain = UseScriptBrain,
        OpenInstalledPackages = OpenInstalledPackages,
        LaunchedByScriptHost = LaunchedByScriptHost,
        Launched = true,
        MaxInstallerBytes = MaxInstallerBytes,
        FromOfficial = FromOfficial
    };

    /// <summary>Mêmes réglages, pour un script que Windows Script Host vient de lancer (sans le cache d'une analyse antérieure).</summary>
    public ScanOptions ForScriptHostLaunch() => new()
    {
        MaliciousThreshold = MaliciousThreshold,
        SuspiciousThreshold = SuspiciousThreshold,
        ScanArchives = ScanArchives,
        MaxFileSizeBytes = MaxFileSizeBytes,
        UseCache = false,
        LowPriorityIo = LowPriorityIo,
        UseBrain = UseBrain,
        UseScriptBrain = UseScriptBrain,
        OpenInstalledPackages = OpenInstalledPackages,
        LaunchedByScriptHost = true,
        Launched = true,
        MaxInstallerBytes = Math.Min(MaxInstallerBytes, MaxInstallerBytesAtLaunch),
        StopAtInstallerLimit = true,
        FromOfficial = FromOfficial
    };

    public static ScanOptions FromSettings(AppSettings settings, bool useCache = true)
    {
        var (malicious, suspicious) = settings.Thresholds;
        return new ScanOptions
        {
            MaliciousThreshold = malicious,
            SuspiciousThreshold = suspicious,
            ScanArchives = settings.ScanArchives,
            MaxFileSizeBytes = settings.MaxFileSizeMB * 1024L * 1024L,
            UseCache = useCache,
            UseBrain = settings.ProgramBrain,
            UseScriptBrain = settings.ScriptBrain
        };
    }
}

/// <summary>
/// Moteur d'analyse multicouche :
/// exclusions → cache → empreinte (liste blanche / signatures) → règles (Aho-Corasick) → analyse PE → analyse de script
/// → boîtes (ZIP / Office, ISO / UDF, MSI, CAB) → heuristiques de nom → confiance Authenticode → contexte (Internet, emplacement) → verdict.
/// </summary>
public sealed class ScanEngine
{
    private const long PatternScanLimit = 48L * 1024 * 1024;
    private const long PatternScanLimitLarge = 16L * 1024 * 1024;
    private const int MaxArchiveEntries = 2000;
    private const long MaxArchiveEntryBytes = 64L * 1024 * 1024;
    private const int MaxArchiveDepth = 3;
    private static readonly string MsiexecPath = Path.Combine(Environment.SystemDirectory, "msiexec.exe");

    /// <summary>
    /// Budget partagé par toutes les boîtes d'un même fichier, boîtes imbriquées comprises (.iso → .msi → cabinet) :
    /// une « bombe » (archives dans des archives) ne peut pas multiplier le travail.
    /// </summary>
    private sealed class ContainerBudget
    {
        public const int MaxEntries = 5000;
        public const long MaxBytes = 512L * 1024 * 1024;
        public int Entries;
        public long Bytes;

        /// <summary>Contenu d'installateur .exe déjà étudié (limite : <see cref="ScanOptions.MaxInstallerBytes"/>), et taille d'un petit fichier.</summary>
        public long InstallerBytes;
        public const long SmallInstallerFile = 512 * 1024;

        // Bac à sable : un installateur peut livrer tout Node.js et ses milliers de scripts ordinaires. Les exécuter un par un
        // prenait dix minutes (labo, 18/12) : le verdict arrivait après l'infection. Quelques exécutions suffisent, données
        // d'abord aux scripts que la boîte lance elle-même et à ceux qui sont camouflés.
        private const int MaxSandboxRuns = 12, MaxOrdinaryRuns = 4;
        private const long MaxSandboxMs = 25_000, MaxOrdinaryMs = 8_000;
        private int _runs, _ordinaryRuns;
        private long _ms, _ordinaryMs;

        /// <summary>Noms des fichiers que la boîte fait lancer pendant l'installation ou au démarrage de Windows.</summary>
        public HashSet<string> Launched { get; } = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>Encore une exécution ? Les scripts que la boîte lance ont une réserve à eux : des leurres camouflés ne l'épuisent pas.</summary>
        public bool MayRun(bool first, bool launched) => launched
            ? _runs < MaxSandboxRuns + 6 && _ms < MaxSandboxMs + 15_000
            : _runs < MaxSandboxRuns && _ms < MaxSandboxMs && (first || (_ordinaryRuns < MaxOrdinaryRuns && _ordinaryMs < MaxOrdinaryMs));

        public void Ran(bool first, long ms)
        {
            if (ms < 5)
            {
                return; // résultat déjà connu : rien n'a été exécuté
            }

            _runs++;
            _ms += ms;
            if (!first)
            {
                _ordinaryRuns++;
                _ordinaryMs += ms;
            }
        }
    }

    /// <summary>Dans une image disque ou un installateur, les fichiers sans intérêt évident (médias, polices) ne sont pas lus.</summary>
    private static readonly HashSet<string> MediaExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".cur", ".ani", ".tif", ".tiff", ".webp", ".wav", ".mp3", ".mp4", ".avi",
        ".wmv", ".wma", ".ogg", ".flac", ".mkv", ".ttf", ".otf", ".woff", ".woff2", ".fon", ".pdb"
    };
    private const int MaxScriptBytes = 8 * 1024 * 1024;

    private static readonly HashSet<string> DocLikeExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".txt", ".mp3",
        ".mp4", ".avi", ".mkv", ".mov", ".zip", ".rar", ".7z", ".rtf", ".csv", ".html", ".htm", ".odt", ".wav", ".invoice"
    };

    private readonly ConcurrentDictionary<string, CacheEntry> _cache = new(StringComparer.OrdinalIgnoreCase);
    private long _filesScanned;

    private sealed record CacheEntry(FileStamp Stamp, ScanResult Result, DateTime CachedUtc);

    public ScanEngine(SignatureDatabase signatures, RuleEngine rules, TrustVerifier trust, ExclusionManager exclusions)
    {
        Signatures = signatures;
        Rules = rules;
        Trust = trust;
        Exclusions = exclusions;
        exclusions.Changed += ClearCache;
    }

    public SignatureDatabase Signatures { get; set; }
    public RuleEngine Rules { get; set; }

    /// <summary>Règles YARA (signature-base et règles personnalisées), appliquées aux 16 premiers Mo de chaque contenu.</summary>
    public Yara.YaraEngine Yara { get; set; } = Engine.Yara.YaraEngine.Empty;

    /// <summary>Cerveau « programmes » : avis d'un modèle de détection entraîné, traité comme une heuristique.</summary>
    public Ml.ProgramBrain Brain { get; set; } = Ml.ProgramBrain.Empty;

    /// <summary>Cerveau réservé aux programmes signés : une signature valable ne dispense plus d'être examiné.</summary>
    public Ml.ProgramBrain SignedBrain { get; set; } = Ml.ProgramBrain.Empty;

    /// <summary>Cerveau « scripts » disponible (coupé en ligne de commande par --no-brain, pour mesurer ce qu'il apporte).</summary>
    public bool ScriptBrainEnabled { get; set; } = true;

    private const int YaraMaxBytes = 16 * 1024 * 1024;

    private ImmuneMatcher _immune = ImmuneMatcher.Empty;

    /// <summary>Mémoire immunitaire : les anticorps des menaces déjà rencontrées (et vos vaccins).</summary>
    public ImmuneMatcher Immune
    {
        get => _immune;
        set
        {
            _immune = value;
            ClearCache();
        }
    }

    private RuleHold _hold = RuleHold.None;

    /// <summary>
    /// Contrôle local des règles téléchargées : règles en observation (alerte, jamais quarantaine à elles seules) et
    /// fichiers auxquels l'utilisateur a fait confiance pour une règle précise.
    /// </summary>
    public RuleHold Hold
    {
        get => _hold;
        set
        {
            _hold = value;
            ClearCache();
        }
    }

    public TrustVerifier Trust { get; }
    public ExclusionManager Exclusions { get; }
    public long FilesScanned => Interlocked.Read(ref _filesScanned);

    public void ClearCache() => _cache.Clear();

    public void Invalidate(string path) => _cache.TryRemove(path, out _);

    public bool TryGetCachedClean(string path)
    {
        try
        {
            return _cache.TryGetValue(path, out var entry) && entry.Result.Verdict == Verdict.Clean &&
                   FileStamp.TryGet(path, out var stamp) && entry.Stamp == stamp;
        }
        catch
        {
            return false;
        }
    }

    public ScanResult ScanFile(string path, ScanOptions options, CancellationToken ct = default) => ScanFile(path, options, mapped: false, ct);

    /// <summary>Constat : ce programme interdit sa lecture aux autres programmes.</summary>
    private const string LockedFile = "FILE.LOCKED";

    /// <param name="path">Le fichier.</param>
    /// <param name="options">Réglages de l'analyse.</param>
    /// <param name="mapped">Lu à travers la mémoire : un verrou posé sur son contenu (que le lancement ignore) n'y change rien.</param>
    /// <param name="ct">Arrêt demandé.</param>
    private ScanResult ScanFile(string path, ScanOptions options, bool mapped, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        string full;
        try
        {
            string exact = Util.LocalFile.Exact(path);
            full = Path.GetFullPath(exact);
        }
        catch (Exception ex)
        {
            return new ScanResult { Path = path, Error = "Chemin invalide : " + ex.Message };
        }

        if (Exclusions.IsBuiltInExcluded(full))
        {
            return ScanResult.SkippedResult(full, "Dossier Rempart");
        }

        if (Exclusions.IsPathExcluded(full))
        {
            return ScanResult.SkippedResult(full, "Exclu par l'utilisateur");
        }

        FileInfo fi;
        try
        {
            fi = new FileInfo(full);
            if (!fi.Exists && !GuardedFile.Present(full))
            {
                return new ScanResult { Path = full, Error = "Fichier introuvable" };
            }

            // Fichiers « à la demande » (OneDrive...) : ne jamais forcer leur téléchargement. L'attribut « hors ligne » seul ne compte pas :
            // n'importe quel programme peut le poser sur un virus (attrib +o), ces deux marques-ci non.
            const FileAttributes recallOnDataAccess = (FileAttributes)0x00400000;
            const FileAttributes recallOnOpen = (FileAttributes)0x00040000;
            if (!options.Launched && fi.Exists && (fi.Attributes & (recallOnDataAccess | recallOnOpen)) != 0)
            {
                return ScanResult.SkippedResult(full, "Fichier cloud non téléchargé");
            }
        }
        catch (Exception ex)
        {
            return new ScanResult { Path = full, Error = ex.Message };
        }

        // Empreinte d'identité prise AVANT la lecture : un fichier modifié pendant l'analyse sera réanalysé.
        bool stamped = FileStamp.TryGet(full, out var stamp);
        if (options.UseCache && stamped && _cache.TryGetValue(full, out var cached) && cached.Stamp == stamp &&
            (DateTime.UtcNow - cached.CachedUtc).TotalHours < 24 &&
            (cached.Result.Verdict == Verdict.Clean || !TrustVerifier.IsProvisional(full, cached.Result.Trust) || (DateTime.UtcNow - cached.CachedUtc).TotalMinutes < 2))
        {
            return cached.Result;
        }

        long length = 0;
        var result = new ScanResult { Path = full };
        var findings = new List<ThreatFinding>();
        string ext = Path.GetExtension(full).ToLowerInvariant();
        int missed = Scripts.ScriptEmulator.Missed;
        byte[]? yaraBuffer = null;
        try
        {
            using var file = GuardedFile.OpenRead(full, out bool denied, 1 << 16);
            result.Size = length = file.Length;
            if (options.LowPriorityIo)
            {
                FileIoPriority.SetLow(file.SafeFileHandle);
            }

            using var map = mapped ? System.IO.MemoryMappedFiles.MemoryMappedFile.CreateFromFile(file, null, 0, System.IO.MemoryMappedFiles.MemoryMappedFileAccess.Read, HandleInheritability.None, leaveOpen: true) : null;
            using Stream? view = map?.CreateViewStream(0, file.Length, System.IO.MemoryMappedFiles.MemoryMappedFileAccess.Read);
            Stream fs = view ?? file;

            byte[] head = new byte[(int)Math.Min(fs.Length, 0x8010)];
            fs.ReadExactly(head);
            var kind = FileTypeDetector.Detect(head, ext, out bool ooxml);
            result.Kind = kind;

            bool tooBig = length > options.MaxFileSizeBytes;
            var state = Rules.NewState();
            fs.Position = 0;
            byte[] buffer = ScanBuffers.Rent(1 << 20);
            var yara = Yara;
            var immune = _immune;
            var immuneSession = immune.Begin();
            int yaraCapacity = yara.RuleCount > 0 || immune.NeedsContent ? (int)Math.Min(length, YaraMaxBytes) : 0;
            yaraBuffer = yaraCapacity > 0 ? ScanBuffers.Rent(yaraCapacity) : null;
            int yaraFilled = 0;
            void KeepForYara(int count)
            {
                if (yaraBuffer is not null && yaraFilled < yaraCapacity)
                {
                    int n = Math.Min(count, yaraCapacity - yaraFilled);
                    Buffer.BlockCopy(buffer, 0, yaraBuffer, yaraFilled, n);
                    yaraFilled += n;
                }
            }

            try
            {
                if (!tooBig)
                {
                    using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    long fed = 0;
                    int read;
                    while ((read = fs.Read(buffer, 0, 1 << 20)) > 0)
                    {
                        ct.ThrowIfCancellationRequested();
                        hasher.AppendData(buffer, 0, read);
                        KeepForYara(read);
                        immune.Feed(immuneSession, buffer.AsSpan(0, read));
                        if (fed < PatternScanLimit)
                        {
                            int n = (int)Math.Min(read, PatternScanLimit - fed);
                            Rules.Feed(state, buffer.AsSpan(0, n));
                            fed += n;
                        }
                    }

                    result.Sha256 = Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
                }
                else
                {
                    long fed = 0;
                    int read;
                    while (fed < PatternScanLimitLarge && (read = fs.Read(buffer, 0, 1 << 20)) > 0)
                    {
                        ct.ThrowIfCancellationRequested();
                        KeepForYara(read);
                        immune.Feed(immuneSession, buffer.AsSpan(0, read));
                        Rules.Feed(state, buffer.AsSpan(0, read));
                        fed += read;
                    }
                }
            }
            finally
            {
                ScanBuffers.Return(buffer);
            }

            if (result.Sha256 is not null && Exclusions.IsHashExcluded(result.Sha256))
            {
                Trust.ClearDoubt(full);
                result.Verdict = Verdict.Clean;
                result.SkipReason = "Empreinte approuvée par l'utilisateur";
                result.DurationMs = sw.Elapsed.TotalMilliseconds;
                Interlocked.Increment(ref _filesScanned);
                return result;
            }

            if (result.Sha256 is not null && Signatures.TryLookup(result.Sha256, out string sigName))
            {
                findings.Add(KnownHashFinding(sigName));
            }

            findings.AddRange(Rules.Evaluate(state, kind, extension: ext));
            DropQuotedTestFile(findings, kind, length);
            if (IsMicrosoftPowerShellLibrary(full))
            {
                findings.RemoveAll(f => f.RuleId == "EVASION.AMSI.BYPASS");
            }

            if (mapped && (kind & (FileKind.PE | FileKind.Script)) != 0)
            {
                findings.Add(new ThreatFinding(LockedFile, "Rempart:Heur/LockedAgainstAntivirus", ThreatCategory.Heuristic, 35,
                    "Ce fichier interdit sa lecture aux autres programmes tout en restant lançable : une ruse contre les antivirus."));
            }

            PeInfo? pe = null;
            ulong[]? sections = null;
            long useful = length;
            string? scriptText = null;
            if ((kind & FileKind.PE) != 0)
            {
                pe = PeAnalyzer.Parse(fs);
                if (pe is not null)
                {
                    if (immune.NeedsSections && !tooBig)
                    {
                        sections = Fragments.SectionHashes(fs, pe);
                    }

                    findings.AddRange(PeAnalyzer.Analyze(pe, length, IsHighRiskLocation(full)));
                    LibraryIdentity.ExcuseUnixLayer(pe, findings);
                    useful = PaddedProgram.UsefulLength(fs);
                    if (PaddedProgram.IsBloated(length, useful))
                    {
                        findings.Add(new ThreatFinding("PE.BLOATED", "Rempart:Heur/Program.Bloated", ThreatCategory.Trojan, 40,
                            $"Programme gonflé avec du vide ({length >> 20} Mo, dont {Math.Max(1, useful >> 20)} utiles) : une ruse pour dépasser la taille que les antivirus étudient."));
                    }

                    if (LibraryIdentity.Examine(pe, full) is { } imposter)
                    {
                        findings.Add(imposter);
                    }

                    // Pilote connu mais retouché : son empreinte ordinaire a changé, pas celle que sa signature protège.
                    if ((pe.IsNativeDriver || ext == ".sys") && !findings.Any(f => f.RuleId is "HASH.KNOWN" or "HASH.VULNDRIVER") &&
                        SignedHash.Compute(fs) is { } authentic && Signatures.TryLookup(authentic, out string driverName))
                    {
                        findings.Add(KnownHashFinding(driverName));
                    }

                    if (pe.IsNativeDriver && !IsUnder(full, Environment.GetFolderPath(Environment.SpecialFolder.Windows)))
                    {
                        findings.Add(new ThreatFinding("PE.DRIVER.LOCATION", "Rempart:Heur/Driver.UserLocation", ThreatCategory.Rootkit, 25,
                            "Pilote noyau situé hors des dossiers système."));
                    }
                }
            }

            if ((kind & FileKind.Script) != 0 && length <= MaxScriptBytes)
            {
                fs.Position = 0;
                byte[] text = new byte[fs.Length];
                fs.ReadExactly(text);
                scriptText = ScriptAnalyzer.DecodeText(text);
                // Lu dans son vrai langage : un fichier de commandes Batch nommé « .ps1 » est mesuré comme du Batch.
                findings.AddRange(ScriptAnalyzer.Analyze(scriptText, Scripts.ScriptUnfolder.EffectiveExtension(scriptText, ext)));

                // Cerveau « scripts » : mêmes garde-fous que YARA (inutile là où une heuristique ne peut pas changer le verdict).
                if (options.UseScriptBrain && ScriptBrainEnabled && YaraCanChangeVerdict(null, GetLocationTrust(full), options))
                {
                    ct.ThrowIfCancellationRequested();
                    ExamineScript(scriptText, ext, full, options, ct, findings, 0, null);
                }

                ExcuseOfficialInstall(findings, scriptText);
            }

            // Script gonflé (commentaires, répétitions par mégaoctets) : ce qui reste une fois le remplissage retiré est jugé aussi.
            if ((kind & FileKind.Script) != 0 && options.UseScriptBrain && ScriptBrainEnabled && length >= Scripts.ScriptCondenser.From &&
                YaraCanChangeVerdict(null, GetLocationTrust(full), options))
            {
                ct.ThrowIfCancellationRequested();
                ExamineCondensed(scriptText is null ? Scripts.ScriptCondenser.FromStream(fs, ext) : Scripts.ScriptCondenser.Condense(scriptText, ext),
                    length, ext, full, options, ct, findings, 0, null);
            }

            // Raccourci : lu comme Windows le lirait (cible et arguments), puis jugé comme la ligne de commande qu'il lance.
            if ((kind & FileKind.Shortcut) != 0 && length <= MaxShortcutBytes && YaraCanChangeVerdict(null, GetLocationTrust(full), options))
            {
                fs.Position = 0;
                byte[] link = new byte[fs.Length];
                fs.ReadExactly(link);
                ExamineShortcut(link, findings);
            }

            if (LureFile.Handles(ext) && length <= LureFile.MaxBytes)
            {
                fs.Position = 0;
                byte[] lure = new byte[fs.Length];
                fs.ReadExactly(lure);
                ExamineLure(lure, ext, findings);
            }

            if (!immune.IsEmpty)
            {
                findings.AddRange(immune.Evaluate(immuneSession, result.Sha256, full, sections, immune.NeedsSketch ? scriptText : null,
                    yaraBuffer, yaraFilled, length, kind));
            }

            if (options.ScanArchives && !tooBig && (ContainerReader.MightBeContainer(head, kind) || pe is { OverlaySize: > 1024 } && !IsEstablishedProgram(pe, full)) &&
                !IsInstalledPackage(full, ext, options))
            {
                fs.Position = 0;
                ScanArchive(fs, full, KnownPrograms.IsOfficial(result.Sha256) ? options.InsideOfficial() : options, ct, 1, findings, result, ooxml, new ContainerBudget());
            }

            findings.AddRange(NameHeuristics(full));
            if (denied && (kind & (FileKind.PE | FileKind.Script | FileKind.Shortcut)) != 0 && GetLocationTrust(full) == LocationTrust.None)
            {
                findings.Add(new ThreatFinding("EVASION.DENIED", "Rempart:Evasion/Unreadable", ThreatCategory.Evasion, 35,
                    "Ce fichier interdit à Windows et à l'antivirus de le lire : une ruse pour ne pas être analysé."));
            }

            TrustInfo? trust = null;
            bool trustRelevant = (kind & FileKind.PE) != 0 || ext is ".msi" or ".ps1" or ".psm1" or ".vbs" or ".js" or ".cab" or ".cat" or ".appx" or ".msix";
            if (trustRelevant && (findings.Count > 0 || (kind & FileKind.PE) != 0))
            {
                trust = Trust.Verify(full);
            }

            if (trust is { Forged: true })
            {
                findings.Add(new ThreatFinding("TRUST.FORGED", "Rempart:Trojan/ForgedSignature", ThreatCategory.Trojan, 70,
                    $"Signature fabriquée : le certificat porte le nom « {trust.Signer} », mais aucune autorité reconnue ne l'a délivré."));
            }
            else if (trust is { FalseCertificate: true })
            {
                findings.Add(new ThreatFinding("TRUST.FALSE", "Rempart:Trojan/FalseCertificate", ThreatCategory.Trojan, 70,
                    $"Faux certificat au nom de « {trust.Signer} » : il prétend s'être signé lui-même, mais sa propre signature est fausse."));
            }
            else if (trust is { Stolen: true })
            {
                // Compté avant le contexte : venu d'Internet, il est signalé, et mis en pause s'il est lancé. Jamais retiré sur ce seul motif.
                findings.Add(new ThreatFinding(StolenSignature, "Rempart:Trojan/StolenSignature", ThreatCategory.Trojan, 45,
                    $"Signature volée ou cassée : elle appartient à « {trust.Signer} », mais cet éditeur n'a pas signé ce contenu."));
            }
            else if (trust is { Hidden: { } hidden })
            {
                findings.Add(new ThreatFinding("TRUST.HIDDEN", "Rempart:Trojan/HiddenInSignature", ThreatCategory.Trojan, 70, hidden.Kind == HiddenKind.Script
                    ? "Un script est caché dans la zone de signature : Windows ne vérifie pas cette zone, la signature reste « valable »."
                    : "Un programme est caché dans la zone de signature : Windows ne vérifie pas cette zone, la signature reste « valable »."));
            }
            else if (trust is not null && StandingFinding(trust) is { } withdrawn)
            {
                findings.Add(withdrawn);
            }
            else if (trust is { SelfMade: { } homemade } && IsFreshlyMade(homemade, Util.Arrival.Utc(full)) && (HasInternetZone(full) || InheritedOrigin(full) is not null))
            {
                findings.Add(new ThreatFinding("TRUST.SELFMADE", "Rempart:Heur/HomemadeSignature", ThreatCategory.Trojan, 25,
                    "Signé avec un certificat que son auteur s'est fabriqué lui-même quelques jours plus tôt : aucune autorité ne dit qui il est."));
            }

            if (pe is not null && trust is { Level: not (TrustLevel.Microsoft or TrustLevel.Signed) } && !IsUnder(full, WindowsDir.TrimEnd('\\')) &&
                WindowsDisguise.Examine(pe, full) is { } disguise)
            {
                findings.Add(disguise);
            }

            if (trust?.Level == TrustLevel.Signed && UnwantedPublishers.Find(trust.Signer) is { } unwanted)
            {
                findings.Add(new ThreatFinding(UnwantedPublishers.RuleId, "Rempart:PUA/" + unwanted, ThreatCategory.PUA, UnwantedPublishers.Score,
                    $"Logiciel indésirable connu : {unwanted}. Ce n'est pas un virus, mais il installe souvent des publicités ou d'autres logiciels."));
            }

            // Règles YARA : traitées comme des heuristiques, donc inutiles là où les heuristiques ne peuvent pas changer
            // le verdict (binaire Microsoft, application du Store, logiciel signé ou Program Files hors sensibilité élevée).
            var location = GetLocationTrust(full);
            bool readableText = kind == FileKind.Text && FileTypeDetector.IsReadableText(ext);

            // Arrivé depuis peu dans Program Files : l'endroit ne rassure que pour ce qui y est installé depuis longtemps.
            bool newcomer = location == LocationTrust.AdminProtected && stamped && !IsUnder(full, WindowsDir.TrimEnd('\\')) && stamp.Change > 0 &&
                            DateTime.UtcNow - DateTime.FromFileTimeUtc(stamp.Change) < Newcomer;

            // Avis d'un cerveau sur le fichier entier (déjà lu : étudié là où il est, sans copie). Trop gros : sur sa partie utile.
            Ml.BrainVerdict? AskBrain(Ml.ProgramBrain asked)
            {
                ct.ThrowIfCancellationRequested();
                if (yaraBuffer is not null && yaraFilled == fs.Length)
                {
                    return asked.Evaluate(yaraBuffer.AsMemory(0, yaraFilled));
                }

                fs.Position = 0;
                int length = checked((int)(fs.Length <= asked.MaxBytes ? fs.Length : Math.Min(useful, asked.MaxBytes)));
                byte[] extra = ScanBuffers.Rent(length);
                try
                {
                    fs.ReadExactly(extra, 0, length);
                    return asked.Evaluate(extra.AsMemory(0, length));
                }
                finally
                {
                    ScanBuffers.Return(extra);
                }
            }

            // Programme signé, hors des dossiers protégés : une signature s'achète ou se vole, elle ne dispense pas d'être examiné. Si son
            // contenu ressemble à celui d'un virus signé, la signature cesse de rassurer, ici et pour tous les autres cerveaux.
            // Un fichier déjà mis en doute est questionné de nouveau à chaque analyse : le doute d'hier n'est pas un constat d'aujourd'hui.
            bool questioned = trust is { ByCatalog: false } and ({ Level: TrustLevel.Signed } or { Doubted: true }) && (location == LocationTrust.None || newcomer) && !KnownPrograms.IsOfficial(result.Sha256);
            bool stillDoubted = false;
            if (questioned && (kind & FileKind.PE) != 0 && options.UseBrain && SignedBrain.IsLoaded &&
                AskBrain(SignedBrain) is { } signedOpinion)
            {
                if (Doubts(signedOpinion, trust!.Signer) && SignedBrain.ToFinding(signedOpinion) is { } doubt)
                {
                    findings.Add(doubt);
                    stillDoubted = true;
                    Trust.Doubt(full, SignatureInDoubt);
                }
                else if (trust.Doubted)
                {
                    Trust.ClearDoubt(full);
                }

                trust = Trust.Verify(full);
            }

            // Règles YARA sur un programme signé qui vient d'Internet : une reconnaissance nette fait douter de la signature, elle aussi.
            bool stranger = questioned && !stillDoubted && !EstablishedPublishers.Contains(trust!.Signer) &&
                            (HasInternetZone(full) || InheritedOrigin(full) is not null);
            if (yaraBuffer is not null && yaraFilled > 0 && !readableText && (stranger || YaraCanChangeVerdict(trust, location, options)))
            {
                var stream = fs;
                var yaraFindings = yara.Scan(yaraBuffer, yaraFilled, length, (offset, size) =>
                {
                    try
                    {
                        var bytes = new byte[size];
                        stream.Seek(offset, SeekOrigin.Begin);
                        return stream.Read(bytes, 0, size) == size ? bytes : null;
                    }
                    catch
                    {
                        return null;
                    }
                }, kind);
                findings.AddRange(yaraFindings);
                if (yaraFindings.Count > 0 && trust is null && trustRelevant)
                {
                    trust = Trust.Verify(full);
                }
                else if (stranger && yaraFindings.Any(f => f.Score >= PreciseRule))
                {
                    Trust.Doubt(full, SignatureInDoubt);
                    trust = Trust.Verify(full);
                }
            }

            // Cerveau « programmes » : mêmes garde-fous que YARA (inutile là où une heuristique ne peut pas changer le verdict).
            var brain = Brain;
            if ((kind & FileKind.PE) != 0 && options.UseBrain && brain.IsLoaded && !KnownPrograms.IsOfficial(result.Sha256) &&
                (YaraCanChangeVerdict(trust, location, options) || newcomer && trust?.Level is TrustLevel.Unsigned or TrustLevel.UntrustedSignature) && trust is not { Doubted: true } && AskBrain(brain) is { } opinion)
            {
                result.BrainProbability = opinion.Probability;
                bool wrapper = opinion.Level < Ml.BrainLevel.Certain && (opinion.Level > Ml.BrainLevel.Clean || opinion.Dissent is not null) && ContainerReader.IsKnownInstallerEngine(fs);
                if (!wrapper && brain.ToFinding(opinion) is { } finding)
                {
                    findings.Add(finding);
                }

                result.BrainDissent = wrapper ? null : opinion.Dissent;

                ForgetWrapperOpinion(findings, result);
            }

            // Programme Go : sa fiche de fabrication dit de quel projet il vient, même renommé et recompilé.
            if ((kind & FileKind.PE) != 0 && yaraBuffer is not null && yaraFilled > 0 && !KnownPrograms.IsOfficial(result.Sha256) && YaraCanChangeVerdict(trust, location, options) &&
                GoProgram.Examine(yaraBuffer.AsSpan(0, yaraFilled)) is { } made && findings.All(f => f.Name != made.Name))
            {
                findings.Add(made);
            }

            // Fiche d'un autre programme collée dedans, ou fonctions cherchées en cachette.
            if (pe is not null && yaraBuffer is not null && yaraFilled > 0 && !KnownPrograms.IsOfficial(result.Sha256) && YaraCanChangeVerdict(trust, location, options))
            {
                byte[]? Whole()
                {
                    var all = new byte[fs.Length];
                    fs.Position = 0;
                    fs.ReadExactly(all);
                    return all;
                }

                AddIfAny(findings, GoProgram.Borrowed(pe, yaraBuffer.AsSpan(0, yaraFilled), length, Whole));
                if (yaraFilled == length)
                {
                    AddIfAny(findings, HiddenImports.Examine(pe, yaraBuffer.AsSpan(0, yaraFilled)));
                    AddIfAny(findings, RansomPortal.Examine(pe, yaraBuffer.AsSpan(0, yaraFilled)));
                }
            }

            // Copie compilée par Windows d'un programme signé (dossier NativeImages) : elle n'est jamais signée, mais elle contient les
            // mêmes textes que l'original. Seul ce que l'original ne contient pas est retenu.
            if (findings.Count > 0 && trust?.Level == TrustLevel.Unsigned && NativeImage.SignedSource(full, Trust) is { } original)
            {
                var same = ScanFile(original, options, ct).Findings.Select(f => f.RuleId).ToHashSet(StringComparer.Ordinal);
                findings.RemoveAll(f => same.Contains(f.RuleId));
            }

            // Accès à distance permanent. Relié à un nom de site : question posée seulement pour un fichier qui arrive d'Internet.
            // Signé par l'éditeur de l'outil (c'est presque toujours le cas) : la signature dit qui a fait l'outil, pas qui l'envoie ;
            // le poids est réglé pour que la question reste posée malgré elle, sans jamais aller jusqu'à la quarantaine.
            if (findings.Find(f => f.RuleId is NamedRemoteControl or RemoteControlInside) is { } remote)
            {
                bool arrived = HasInternetZone(full) || InheritedOrigin(full) is not null;
                if (arrived || remote.RuleId == NamedRemoteControl)
                {
                    findings.Remove(remote);
                }

                if (arrived)
                {
                    findings.Add(new ThreatFinding(RemoteControlInside, remote.Name, remote.Category, trust?.Level == TrustLevel.Signed ? 72 : 55, remote.Description));
                }
            }

            int preliminary = findings.Sum(f => f.Score) + (IsBroken(trust) ? BrokenSignature : 0);
            if (preliminary >= 20 && trust?.Level is not (TrustLevel.Signed or TrustLevel.Microsoft))
            {
                if (IsHighRiskLocation(full))
                {
                    findings.Add(new ThreatFinding("CTX.LOCATION", "Rempart:Heur/RiskyLocation", ThreatCategory.Heuristic, 10,
                        "Emplacement à risque (Temp, Téléchargements, Public, Corbeille...)."));
                }

                if (HasInternetZone(full))
                {
                    findings.Add(new ThreatFinding("CTX.MOTW", "Rempart:Heur/DownloadedFromInternet", ThreatCategory.Heuristic, 10,
                        "Fichier téléchargé depuis Internet (marque du Web)."));
                }
                else if (InheritedOrigin(full) is { } lineage)
                {
                    // Vigilance : sorti d'une archive ou déposé par un programme venus d'Internet, sans la marque du Web.
                    findings.Add(new ThreatFinding("CTX.LINEAGE", "Rempart:Heur/DownloadedFromInternet", ThreatCategory.Heuristic, 10, lineage.Sentence));
                }
            }

            Finalize(result, findings, options, trust, location, newcomer);
            immune.Report(result);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (UnauthorizedAccessException)
        {
            result.Error = "Accès refusé";
        }
        catch (IOException ex) when (!mapped && (ex.HResult & 0xFFFF) == 33)
        {
            return ScanFile(path, options, mapped: true, ct);
        }
        catch (IOException ex)
        {
            result.Error = ex.Message;
        }
        catch (Exception ex)
        {
            result.Error = "Erreur d'analyse : " + ex.Message;
        }
        finally
        {
            if (yaraBuffer is not null)
            {
                ScanBuffers.Return(yaraBuffer);
            }
        }

        result.DurationMs = sw.Elapsed.TotalMilliseconds;
        Interlocked.Increment(ref _filesScanned);
        result.Incomplete = Scripts.ScriptEmulator.Missed != missed;
        if (result.Error is null && !result.Incomplete && !result.CutShort && options.UseCache && stamped)
        {
            _cache[full] = new CacheEntry(stamp, result, DateTime.UtcNow);
            if (_cache.Count > 200_000)
            {
                _cache.Clear();
            }
        }

        return result;
    }

    /// <summary>
    /// Cerveau « scripts » : avis sur le script déplié, puis règles, YARA et analyse des commandes sur ce qui était caché, et
    /// analyse complète des programmes trouvés encodés à l'intérieur. Une règle déjà relevée sur le fichier n'est pas recomptée.
    /// </summary>
    private void ExamineScript(string text, string ext, string path, ScanOptions options, CancellationToken ct, List<ThreatFinding> findings,
        int depth, ContainerBudget? budget, string? entryName = null, bool mayRun = true)
    {
        Scripts.ScriptOpinion opinion;
        try
        {
            // Bac à sable : le script JavaScript est exécuté à part, sur un faux Windows, pour voir ce qu'il fait vraiment.
            Scripts.EmulationEvidence? emulation = null;
            if (mayRun && Scripts.ScriptEmulator.ShouldEmulate(text, ext, () => options.LaunchedByScriptHost || IsExposedScript(path)))
            {
                ct.ThrowIfCancellationRequested();
                string name = Path.GetFileName(entryName ?? path);
                if (budget is null)
                {
                    emulation = Scripts.ScriptEmulator.TryEmulate(text, ext, name, ct);
                }
                else
                {
                    bool web = Scripts.ScriptUnfolder.LooksLikeWebScript(text);
                    bool launched = budget.Launched.Contains(name);
                    bool first = !web || launched || Scripts.ScriptTells.WorthRunning(text);
                    // Bibliothèque rangée dans « node_modules » : jamais exécutée pour elle-même, comme sur le disque.
                    bool library = web && !first && (entryName ?? "").Contains("node_modules", StringComparison.OrdinalIgnoreCase);
                    if (!library && budget.MayRun(first, launched))
                    {
                        long started = Stopwatch.GetTimestamp();
                        emulation = Scripts.ScriptEmulator.TryEmulate(text, ext, name, ct);
                        budget.Ran(first, (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds);
                    }
                }
            }

            opinion = Scripts.ScriptBrain.Examine(text, ext, emulation);
        }
        catch (Exception ex) when (ex is System.Text.RegularExpressions.RegexMatchTimeoutException or ArgumentException or InvalidOperationException
                                       or OutOfMemoryException or FormatException)
        {
            return;
        }

        var unfold = opinion.Unfold;
        var ran = opinion.Emulation;
        if (unfold.Language == Scripts.ScriptLanguage.WebScript && ran is not { UsedWindows: true } && opinion.Finding is null)
        {
            return;
        }

        var known = findings.Select(f => f.RuleId).ToHashSet(StringComparer.Ordinal);
        static ThreatFinding Prefixed(ThreatFinding f, string prefix) =>
            new(f.RuleId, f.Name, f.Category, f.Score, prefix + f.Description) { NeedsWitness = f.NeedsWitness };

        if (opinion.Finding is { } verdict && known.Add(verdict.RuleId))
        {
            findings.Add(verdict);
        }

        // Ce qui était caché : le code reconstitué et les contenus décodés, jugés par les règles et par YARA.
        var hidden = new StringBuilder();
        if (unfold.Steps > 0)
        {
            hidden.Append(unfold.Normalized);
        }

        foreach (var layer in unfold.Layers)
        {
            hidden.Append('\n').Append(layer.Text);
        }

        if (ran is not null)
        {
            // Code fabriqué à la volée et fichiers texte écrits pendant l'exécution.
            foreach (string code in ran.Code)
            {
                hidden.Append('\n').Append(code);
            }

            foreach (var file in ran.Files.Where(f => f.Text is { Length: > 0 }))
            {
                hidden.Append('\n').Append(file.Text);
            }
        }

        if (hidden.Length > 0)
        {
            ct.ThrowIfCancellationRequested();
            byte[] bytes = Encoding.UTF8.GetBytes(hidden.Length > 16_000_000 ? hidden.ToString(0, 16_000_000) : hidden.ToString());
            var state = Rules.NewState();
            Rules.Feed(state, bytes);
            foreach (var f in Rules.Evaluate(state, FileKind.Script, extension: ext))
            {
                if (known.Add(f.RuleId))
                {
                    findings.Add(Prefixed(f, "Code caché : "));
                }
            }

            if (Yara.RuleCount > 0)
            {
                int length = Math.Min(bytes.Length, YaraMaxBytes);
                foreach (var f in Yara.Scan(bytes, length, bytes.Length, null, FileKind.Script, path))
                {
                    if (known.Add(f.RuleId))
                    {
                        findings.Add(Prefixed(f, "Code caché : "));
                    }
                }
            }
        }

        foreach (string command in unfold.Commands.Take(12))
        {
            var analysis = CommandLineAnalyzer.Analyze(Rules, CommandImage(command), command, null);
            foreach (var f in analysis.Findings)
            {
                if (known.Add(f.RuleId))
                {
                    findings.Add(Prefixed(f, "Commande cachée : "));
                }
            }
        }

        foreach (string command in (ran?.Commands ?? new List<string>()).Take(12))
        {
            var analysis = CommandLineAnalyzer.Analyze(Rules, CommandImage(command), command, null);
            foreach (var f in analysis.Findings)
            {
                if (known.Add(f.RuleId))
                {
                    findings.Add(Prefixed(f, "Commande lancée par le script : "));
                }
            }
        }

        var programs = unfold.Programs.Concat(ran?.Programs ?? Enumerable.Empty<byte[]>())
            .DistinctBy(p => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(p))).Take(8).ToList();
        foreach (byte[] program in programs)
        {
            ct.ThrowIfCancellationRequested();
            var inner = ScanBufferCore(program, "programme-cache.exe", options, path, depth + 1, ct, false, budget ?? new ContainerBudget());
            if (inner.Verdict != Verdict.Clean)
            {
                var top = inner.Findings.FirstOrDefault();
                findings.Add(new ThreatFinding("SCRIPT.PAYLOAD", inner.ThreatName ?? "Rempart:Script/Payload", inner.Category, inner.Score,
                    "Programme caché dans le script : " + (top?.Description is { Length: > 0 } d ? d : inner.ThreatName ?? ""))
                {
                    NeedsWitness = inner.AwaitsWitness
                });
            }
        }
    }

    /// <summary>
    /// Juge un script débarrassé de son remplissage. Seuls des indices nouveaux, ou plus graves que ceux déjà relevés sur le
    /// texte complet, sont retenus : un script gonflé n'est jamais mieux noté que le même script sans remplissage.
    /// </summary>
    private void ExamineCondensed(string? core, long fullLength, string ext, string path, ScanOptions options, CancellationToken ct,
        List<ThreatFinding> findings, int depth, ContainerBudget? budget, string? entryName = null)
    {
        if (core is null || core.Length < 16)
        {
            return;
        }

        var own = new List<ThreatFinding>();
        if (fullLength > MaxScriptBytes)
        {
            own.AddRange(ScriptAnalyzer.Analyze(core, Scripts.ScriptUnfolder.EffectiveExtension(core, ext)));
        }

        // Déjà exécuté en entier au bac à sable, avec un avis ? Une fois suffit. Sinon le remplissage a pu épuiser son temps : on rejoue.
        bool convinced = findings.Any(f => f.RuleId == "SCRIPT.BRAIN" && f.Score >= 50);
        ExamineScript(core, ext, path, options, ct, own, depth, budget, entryName, mayRun: !convinced || fullLength > Scripts.ScriptEmulator.MaxScriptChars);
        foreach (var f in own)
        {
            int same = findings.FindIndex(x => x.RuleId == f.RuleId);
            if (same >= 0 && findings[same].Score >= f.Score)
            {
                continue;
            }

            var found = new ThreatFinding(f.RuleId, f.Name, f.Category, f.Score, "Sous un long remplissage : " + f.Description) { NeedsWitness = f.NeedsWitness };
            if (same >= 0)
            {
                findings[same] = found;
            }
            else
            {
                findings.Add(found);
            }
        }
    }

    /// <summary>
    /// « Télécharge puis exécute » à l'adresse officielle d'un outil connu (Node.js livre un fichier qui installe Chocolatey ainsi) :
    /// noté, plus compté comme un virus. Les autres indices du fichier gardent tout leur poids.
    /// </summary>
    private static void ExcuseOfficialInstall(List<ThreatFinding> findings, string text)
    {
        if (!findings.Any(f => f.RuleId == Cradle && f.Score > OfficialInstallScore) || !Scripts.ScriptTells.OnlyOfficialInstall(text))
        {
            return;
        }

        foreach (var f in findings.Where(f => f.RuleId == Cradle))
        {
            f.Score = Math.Min(f.Score, OfficialInstallScore);
            f.Description = "Installe un outil connu avec le script officiel de son éditeur (téléchargé puis exécuté).";
        }
    }

    internal const string Cradle = "DOWNLOADER.PS.CRADLE";
    internal const int OfficialInstallScore = 25;

    private const int MaxShortcutBytes = 1024 * 1024;

    /// <summary>Petit fichier de réglage piégé (raccourci Internet, bibliothèque distante, Sandbox…), et la commande qu'il ferait lancer.</summary>
    private void ExamineLure(byte[] data, string ext, List<ThreatFinding> findings)
    {
        findings.AddRange(LureFile.Examine(ScriptAnalyzer.DecodeText(data), ext, out string? command));
        if (command is null || ToolAbuse.Split(command) is not { Count: > 0 } words)
        {
            return;
        }

        string image = Path.HasExtension(words[0]) ? words[0] : words[0] + ".exe";
        foreach (var f in CommandLineAnalyzer.Analyze(Rules, image, command, null).Findings.Where(f => findings.All(k => k.RuleId != f.RuleId)).ToList())
        {
            findings.Add(new ThreatFinding(f.RuleId, f.Name, f.Category, f.Score, "Commande cachée dans ce fichier : " + f.Description) { NeedsWitness = f.NeedsWitness });
        }
    }

    /// <summary>
    /// Raccourci Windows : la commande qu'il lance (cible + arguments) passe par l'analyse des lignes de commande, comme au
    /// lancement d'un programme. Deux ruses propres aux raccourcis sont relevées en plus : la commande repoussée derrière des
    /// espaces (l'Explorateur n'en montre que le début) et l'icône d'un document sur un raccourci qui lance un interpréteur.
    /// </summary>
    private void ExamineShortcut(byte[] data, List<ThreatFinding> findings)
    {
        if (ShortcutReader.Read(data) is not { Target: { Length: > 0 } target } link)
        {
            return;
        }

        var known = findings.Select(f => f.RuleId).ToHashSet(StringComparer.Ordinal);
        if (RemoteShortcut(link) is { } remote && known.Add("LNK.REMOTE"))
        {
            findings.Add(new ThreatFinding("LNK.REMOTE", "Rempart:Trojan/Shortcut.Remote", ThreatCategory.Trojan, remote.Score, remote.Text));
        }

        // Plusieurs programmes dans un même raccourci : chacun est jugé, car celui qui s'affiche n'est pas toujours celui qui part.
        var links = link.OtherTargets.Select(t => link with { Target = t, OtherTargets = [] }).Prepend(link).ToList();
        foreach (var one in links)
        {
            foreach (var f in CommandLineAnalyzer.Analyze(Rules, one.Target!, one.CommandLine, null).Findings)
            {
                if (known.Add(f.RuleId))
                {
                    findings.Add(new ThreatFinding(f.RuleId, f.Name, f.Category, f.Score, "Raccourci : " + f.Description) { NeedsWitness = f.NeedsWitness });
                }
            }
        }

        if (links.FirstOrDefault(l => CommandLineAnalyzer.IsScriptHostOrLolBin(l.Target!)) is { } hidden)
        {
            if (links.Find(l => !CommandLineAnalyzer.IsScriptHostOrLolBin(l.Target!)) is { } shown && known.Add("LNK.TWOTARGETS"))
            {
                findings.Add(new ThreatFinding("LNK.TWOTARGETS", "Rempart:Trojan/Shortcut.Disguised", ThreatCategory.Trojan, 45,
                    $"Raccourci qui désigne deux programmes : {Path.GetFileName(shown.Target)} et {Path.GetFileName(hidden.Target)}. Windows peut en afficher un et lancer l'autre."));
            }

            (link, target) = (hidden, hidden.Target!);
        }

        if (!CommandLineAnalyzer.IsScriptHostOrLolBin(target) || link.Arguments.Length == 0)
        {
            return;
        }

        string program = Path.GetFileName(target);
        int padding = 0, run = 0;
        foreach (char c in link.Arguments)
        {
            run = char.IsWhiteSpace(c) ? run + 1 : 0;
            padding = Math.Max(padding, run);
        }

        if (padding >= 40 && known.Add("LNK.PADDING"))
        {
            findings.Add(new ThreatFinding("LNK.PADDING", "Rempart:Trojan/Shortcut.HiddenArguments", ThreatCategory.Trojan, 40,
                $"Raccourci qui lance {program} et repousse sa commande derrière {padding} espaces (invisible dans les propriétés)."));
        }

        string icon = (link.IconLocation ?? "").ToLowerInvariant();
        string[] documentIcons = { ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".jpg", ".png", "acrobat", "acrord", "winword",
            "excel.exe", "msedge.exe", "chrome.exe", "firefox.exe", "notepad.exe", "\\shell32.dll", "\\imageres.dll" };
        if (icon.Length > 0 && documentIcons.Any(i => icon.Contains(i, StringComparison.Ordinal)) &&
            !icon.Contains(program.ToLowerInvariant(), StringComparison.Ordinal) && known.Add("LNK.DISGUISE"))
        {
            findings.Add(new ThreatFinding("LNK.DISGUISE", "Rempart:Trojan/Shortcut.Disguised", ThreatCategory.Trojan, 25,
                $"Raccourci qui prend l'icône d'autre chose ({Path.GetFileName(link.IconLocation!.Split(',')[0])}) mais lance {program}."));
        }
    }

    /// <summary>
    /// Raccourci dont la cible se trouve sur un autre ordinateur : adresse Internet brute ou serveur web déguisé en dossier
    /// (WebDAV, « \\serveur@SSL\DavWWWRoot\… »). Rien n'est sur le PC : tout arrive au double-clic. Le partage d'un réseau
    /// d'entreprise (« \\serveur\partage ») est ordinaire.
    /// </summary>
    internal static (int Score, string Text)? RemoteShortcut(ShortcutInfo link)
    {
        string target = link.Target ?? "";
        if (Util.LocalFile.InternetServer(target) is not { } name)
        {
            return null; // ce PC, ou le réseau de la maison
        }

        bool runs = FileTypeDetector.ExecutableExtensions.Contains(Path.GetExtension(target));

        // Un document ou un dossier sur son propre serveur (NAS, SharePoint) est courant : noté seulement.
        return (runs ? 80 : 35, $"Raccourci qui {(runs ? "lance un programme" : "ouvre un fichier")} rangé sur un serveur Internet ({name}) : rien n'est sur ce PC avant le double-clic.");
    }

    /// <summary>
    /// Script JavaScript exposé : arrivé d'Internet (marque du Web) ou rangé là où arrivent les fichiers reçus (Téléchargements,
    /// Temp, Public, Bureau, pièces jointes), hors dossiers de développement. Lui seul est exécuté au bac à sable même s'il
    /// ressemble à une bibliothèque web (un camouflage peut l'imiter) ; ailleurs, seuls les scripts Windows reconnus le sont.
    /// </summary>
    private static bool IsExposedScript(string path)
    {
        string p = path.ToLowerInvariant();
        if (p.Contains(@"\node_modules\") || p.Contains(@"\.git\") || p.Contains(@"\site-packages\") || p.Contains(@"\bower_components\"))
        {
            return false;
        }

        return HasInternetZone(path) || InheritedOrigin(path) is not null || p.Contains(@"\downloads\") || p.Contains(@"\appdata\local\temp\") || p.Contains(@"\windows\temp\") ||
               p.Contains(@"\users\public\") || p.Contains(@"\desktop\") || p.Contains(@"\inetcache\") || p.Contains(@"\content.outlook\") ||
               p.Contains(@"\$recycle.bin\");
    }

    /// <summary>Programme lancé par une ligne de commande (« powershell -w hidden … » → powershell.exe).</summary>
    private static string CommandImage(string command)
    {
        string s = command.TrimStart();
        string first = s.StartsWith('"') ? s[1..].Split('"')[0] : s.Split(' ', '\t')[0];
        string name = Path.GetFileName(first);
        return name.Contains('.') ? name : name + ".exe";
    }

    private static void AddIfAny(List<ThreatFinding> findings, ThreatFinding? finding)
    {
        if (finding is not null)
        {
            findings.Add(finding);
        }
    }

    /// <summary>
    /// Le fichier de test EICAR est un petit fichier autonome (68 octets, 128 au plus). Un programme ou un gros document qui
    /// contient cette phrase (bibliothèque antivirus, PowerShell de Microsoft…) la cite : ce n'est pas le fichier de test.
    /// </summary>
    private static void DropQuotedTestFile(List<ThreatFinding> findings, FileKind kind, long length)
    {
        if ((kind & FileKind.PE) != 0 || length > 8192)
        {
            findings.RemoveAll(f => f.RuleId == "TEST.EICAR");
        }
    }

    /// <summary>
    /// Bibliothèque de PowerShell livrée par Microsoft dans une application du Store (« Obtenir de l'aide »). Elle ne porte pas de signature à
    /// elle, c'est l'application entière qui est signée. Les noms que cherche la règle de contournement d'AMSI sont ceux de son propre code :
    /// alerte « critique » à tort, vue dans la VM le 27/12. Windows interdit d'écrire dans ce dossier, et la fin de son nom
    /// (« 8wekyb3d8bbwe ») est calculée d'après le certificat de Microsoft. Toutes les autres règles continuent de juger ce fichier.
    /// </summary>
    public static bool IsMicrosoftPowerShellLibrary(string path) =>
        path.StartsWith(ProgramFilesDir + @"WindowsApps\", StringComparison.OrdinalIgnoreCase) &&
        Path.GetFileName(path).Equals("System.Management.Automation.dll", StringComparison.OrdinalIgnoreCase) &&
        path[(ProgramFilesDir.Length + 12)..].Split('\\')[0].EndsWith("__8wekyb3d8bbwe", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Analyse d'un contenu en mémoire (entrée d'archive, contenu AMSI, assemblage chargé en mémoire...).
    /// <paramref name="executed"/> : contenu en cours d'EXÉCUTION (AMSI, bloc PowerShell). La tolérance accordée aux textes
    /// « à lire » ne s'y applique jamais : un script peut très bien être lancé depuis un fichier nommé .txt.
    /// </summary>
    public ScanResult ScanBuffer(byte[] data, string virtualName, ScanOptions options, string? container = null, int depth = 0,
        CancellationToken ct = default, bool executed = false) =>
        ScanBufferCore(data, virtualName, options, container, depth, ct, executed, null);

    private ScanResult ScanBufferCore(byte[] data, string virtualName, ScanOptions options, string? container, int depth,
        CancellationToken ct, bool executed, ContainerBudget? budget)
    {
        var sw = Stopwatch.StartNew();
        var result = new ScanResult
        {
            Path = container ?? virtualName,
            InnerPath = container is null ? null : virtualName,
            Size = data.Length,
            Sha256 = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant()
        };

        if (Exclusions.IsHashExcluded(result.Sha256))
        {
            result.SkipReason = "Empreinte approuvée par l'utilisateur";
            return result;
        }

        var findings = new List<ThreatFinding>();
        string ext = Path.GetExtension(virtualName).ToLowerInvariant();
        var kind = FileTypeDetector.Detect(data.AsSpan(0, Math.Min(data.Length, 0x8010)), ext, out bool ooxml);
        result.Kind = kind;

        if (Signatures.TryLookup(result.Sha256, out string sigName))
        {
            findings.Add(KnownHashFinding(sigName));
        }

        TrustInfo? trust = null;
        var state = Rules.NewState();
        Rules.Feed(state, data.AsSpan(0, (int)Math.Min(data.Length, PatternScanLimit)));
        var effectiveKind = kind == FileKind.Unknown && depth == 0 ? FileKind.Script : kind;
        bool readableText = !executed && kind == FileKind.Text && FileTypeDetector.IsReadableText(ext);
        bool official = !executed && (options.FromOfficial || KnownPrograms.IsOfficial(result.Sha256));
        if (official && options.FromOfficial && (kind & FileKind.PE) != 0)
        {
            KnownPrograms.Learn(result.Sha256);
        }

        findings.AddRange(Rules.Evaluate(state, effectiveKind, extension: executed && FileTypeDetector.IsReadableText(ext) ? "" : ext));
        DropQuotedTestFile(findings, kind, data.Length);
        if (executed)
        {
            // Script en cours qui CITE un outil Windows détourné : l'outil sera jugé (et bloqué) lui-même à son lancement ;
            // inutile de mettre en pause le terminal entier.
            foreach (var f in findings.Where(f => f.RuleId == "DOWNLOADER.LOLBIN"))
            {
                f.Score = Math.Min(f.Score, 25);
            }
        }

        if (Yara.RuleCount > 0 && !readableText)
        {
            findings.AddRange(Yara.Scan(data, Math.Min(data.Length, YaraMaxBytes), data.Length, null, effectiveKind,
                container is null ? virtualName : Path.Combine(container, virtualName.Replace('/', '\\'))));
        }

        if ((kind & FileKind.PE) != 0)
        {
            using var ms = new MemoryStream(data, writable: false);
            var pe = PeAnalyzer.Parse(ms);
            if (pe is not null)
            {
                findings.AddRange(PeAnalyzer.Analyze(pe, data.Length, riskyLocation: false));
                if (!executed)
                {
                    LibraryIdentity.ExcuseUnixLayer(pe, findings);
                }

                if (!executed && LibraryIdentity.Examine(pe, virtualName) is { } imposter)
                {
                    findings.Add(imposter);
                }

                if (!executed && !official)
                {
                    AddIfAny(findings, GoProgram.Borrowed(pe, data, data.Length));
                    AddIfAny(findings, HiddenImports.Examine(pe, data));
                    AddIfAny(findings, RansomPortal.Examine(pe, data));
                }
            }

            if (!executed && !official && GoProgram.Examine(data) is { } made && findings.All(f => f.Name != made.Name))
            {
                findings.Add(made);
            }

            // Programme extrait d'une archive : avis du cerveau. (Pas pour un contenu en cours d'exécution vu par AMSI :
            // le modèle n'a pas été réglé sur les assemblages chargés en mémoire.)
            if (!executed && options.UseBrain && !official)
            {
                // Programme signé : c'est le cerveau des programmes signés qui le juge. Sa signature n'est vérifiée (sur une copie
                // temporaire) que si ce cerveau a un doute.
                if (pe is { HasSecurityDirectory: true } && SignedBrain.IsLoaded && SignedBrain.Evaluate(data) is { Level: not Ml.BrainLevel.Clean } signedOpinion)
                {
                    trust = VerifyBufferTrust(data, ext);
                    if (trust?.Level == TrustLevel.Signed && Doubts(signedOpinion, trust.Signer) && SignedBrain.ToFinding(signedOpinion) is { } doubt)
                    {
                        findings.Add(doubt);
                        trust = trust with { Level = TrustLevel.UntrustedSignature, Detail = SignatureInDoubt, Doubted = true };
                    }
                }

                if (trust is not { Doubted: true } && Brain.IsLoaded && Brain.Evaluate(data) is { } opinion)
                {
                    result.BrainProbability = opinion.Probability;
                    result.BrainDissent = opinion.Dissent;
                    if (Brain.ToFinding(opinion) is { } finding)
                    {
                        findings.Add(finding);
                    }
                }
            }
        }

        string? bufferText = null;
        if (((kind & (FileKind.Script | FileKind.Text)) != 0 && !readableText) || (kind == FileKind.Unknown && depth == 0))
        {
            if (data.Length <= MaxScriptBytes)
            {
                bufferText = ScriptAnalyzer.DecodeText(data);
                findings.AddRange(ScriptAnalyzer.Analyze(bufferText, Scripts.ScriptUnfolder.EffectiveExtension(bufferText, ext.Length == 0 ? ".ps1" : ext)));

                // Script sorti d'une archive (zip joint à un courriel...) : déplié et jugé comme un fichier. Pas pour un contenu
                // en cours d'exécution (AMSI le montre déjà déplié), sauf s'il contient une fonction qui recompose son vrai code
                // une lettre sur N : ce que montre AMSI est alors encore camouflé.
                bool veiled = executed && bufferText.Length >= 400 && Scripts.ScriptUnfolder.StrideDecoderSource(bufferText) is not null;
                if ((!executed && (kind & FileKind.Script) != 0 || veiled) && options.UseScriptBrain && ScriptBrainEnabled)
                {
                    ExamineScript(bufferText, ext.Length == 0 ? ".ps1" : ext, result.Path, options, ct, findings, depth, budget, virtualName);
                }

                ExcuseOfficialInstall(findings, bufferText);
            }

            if (!executed && (kind & FileKind.Script) != 0 && options.UseScriptBrain && ScriptBrainEnabled && data.Length >= Scripts.ScriptCondenser.From)
            {
                string written = ext.Length == 0 ? ".ps1" : ext;
                using var whole = new MemoryStream(data, writable: false);
                ExamineCondensed(bufferText is null ? Scripts.ScriptCondenser.FromStream(whole, written) : Scripts.ScriptCondenser.Condense(bufferText, written),
                    data.Length, written, result.Path, options, ct, findings, depth, budget, virtualName);
            }
        }

        if ((kind & FileKind.Shortcut) != 0 && data.Length <= MaxShortcutBytes)
        {
            ExamineShortcut(data, findings);
        }

        if (!executed && LureFile.Handles(ext) && data.Length <= LureFile.MaxBytes)
        {
            ExamineLure(data, ext, findings);
        }

        var immune = _immune;
        if (!immune.IsEmpty)
        {
            var session = immune.Begin();
            immune.Feed(session, data);
            ulong[]? sections = null;
            if ((kind & FileKind.PE) != 0 && immune.NeedsSections)
            {
                using var pms = new MemoryStream(data, writable: false);
                var ppe = PeAnalyzer.Parse(pms);
                sections = ppe is null ? null : Fragments.SectionHashes(pms, ppe);
            }

            findings.AddRange(immune.Evaluate(session, result.Sha256, result.Path, sections, immune.NeedsSketch ? bufferText : null,
                data, Math.Min(data.Length, YaraMaxBytes), data.Length, effectiveKind));
        }

        if (options.ScanArchives && depth < MaxArchiveDepth && !executed &&
            (ContainerReader.MightBeContainer(data.AsSpan(0, Math.Min(data.Length, 16)), kind) || (kind & FileKind.PE) != 0))
        {
            using var ms = new MemoryStream(data, writable: false);
            ScanArchive(ms, result.Path, official && !options.FromOfficial ? options.InsideOfficial() : options, ct, depth + 1, findings, result, ooxml, budget ?? new ContainerBudget());
            ForgetWrapperOpinion(findings, result);
        }

        findings.AddRange(NameHeuristics(virtualName));

        // Pour un exécutable extrait d'une archive et jugé suspect : vérifier sa signature sur une copie temporaire.
        if ((kind & FileKind.PE) != 0 && trust is null && findings.Sum(f => f.Score) >= options.SuspiciousThreshold)
        {
            trust = VerifyBufferTrust(data, ext);
        }

        if (trust is not null && StandingFinding(trust) is { } withdrawn)
        {
            findings.Add(withdrawn);
        }

        Finalize(result, findings, options, trust, LocationTrust.None);
        immune.Report(result);
        result.DurationMs = sw.Elapsed.TotalMilliseconds;
        return result;
    }

    public enum LocationTrust
    {
        None,

        /// <summary>Program Files, Windows : modifiables uniquement par un administrateur.</summary>
        AdminProtected,

        /// <summary>Applications du Microsoft Store (WindowsApps, SystemApps) : modifiables uniquement par Windows (TrustedInstaller).</summary>
        StorePackage
    }

    private static readonly string ProgramFilesDir = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\') + "\\";
    private static readonly string ProgramFilesX86Dir = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86).TrimEnd('\\') + "\\";
    private static readonly string WindowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";

    /// <summary>Sous-dossiers de Windows inscriptibles par les utilisateurs (souvent détournés) : jamais considérés protégés.</summary>
    private static readonly string[] WritableWindowsSubdirs =
    {
        @"\temp\", @"\tasks\", @"\tracing\", @"\spool\", @"\registration\crmlog", @"\microsoft\crypto\", @"\debug\", @"\com\dmp\"
    };

    public static bool IsStorePackagePath(string path) =>
        path.StartsWith(ProgramFilesDir + @"WindowsApps\", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith(WindowsDir + @"SystemApps\", StringComparison.OrdinalIgnoreCase);

    public static LocationTrust GetLocationTrust(string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return LocationTrust.None;
        }

        if (IsStorePackagePath(path))
        {
            return LocationTrust.StorePackage;
        }

        if (path.StartsWith(ProgramFilesDir, StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith(ProgramFilesX86Dir, StringComparison.OrdinalIgnoreCase))
        {
            return LocationTrust.AdminProtected;
        }

        if (path.StartsWith(WindowsDir, StringComparison.OrdinalIgnoreCase))
        {
            string lower = path.ToLowerInvariant();
            return WritableWindowsSubdirs.Any(lower.Contains) ? LocationTrust.None : LocationTrust.AdminProtected;
        }

        return LocationTrust.None;
    }

    private TrustInfo? VerifyBufferTrust(byte[] data, string ext)
    {
        // Dossier de Rempart (service, compte SYSTEM) ; sinon celui de l'utilisateur qui lance l'analyse (outil en ligne de
        // commande, interface) — sans quoi un programme signé trouvé dans une boîte serait jugé comme s'il ne l'était pas.
        foreach (string dir in new[] { Path.Combine(RempartPaths.DataRoot, "Temp"), Path.Combine(Path.GetTempPath(), "Rempart") })
        {
            string temp = Path.Combine(dir, Guid.NewGuid().ToString("N") + (ext.Length > 0 ? ext : ".bin"));
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllBytes(temp, data);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                continue;
            }

            try
            {
                return Trust.Verify(temp);
            }
            catch
            {
                return null;
            }
            finally
            {
                try
                {
                    File.Delete(temp);
                }
                catch
                {
                    // ignoré
                }
            }
        }

        return null;
    }

    private void ScanArchive(Stream stream, string container, ScanOptions options, CancellationToken ct, int depth,
        List<ThreatFinding> findings, ScanResult parent, bool ooxml, ContainerBudget budget)
    {
        IContainer? box;
        try
        {
            box = ContainerReader.Open(stream);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return; // boîte illisible : le fichier reste jugé pour lui-même
        }

        if (box is null)
        {
            return;
        }

        using (box)
        {
            bool zip = box.Format == "zip";
            int count = 0;
            ScanResult? worst = null;
            string worstName = "";
            var contents = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool macroFound = false;
            bool allSeen = true;
            using var entries = box.Entries.GetEnumerator();
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    if (!entries.MoveNext())
                    {
                        break;
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    break; // table des fichiers abîmée : ce qui a été vu reste jugé
                }

                var entry = entries.Current;
                if (++count > MaxArchiveEntries || ++budget.Entries > ContainerBudget.MaxEntries)
                {
                    allSeen = false;
                    break;
                }

                if (count == 1 && box is ICommandContainer launching)
                {
                    // Les commandes d'un installateur sont connues avant ses fichiers : ses propres scripts passent en premier.
                    budget.Launched.UnionWith(Containers.InstallerLaunch.ScriptsStarted(launching.Commands.Concat(launching.AutoStarts).Take(400)));
                }

                string entryExt = Path.GetExtension(entry.Name).ToLowerInvariant();
                contents.Add(entry.Name);
                bool isVba = zip && entry.Name.Equals("vbaProject.bin", StringComparison.OrdinalIgnoreCase);
                bool isMacroSource = box.Format == "ole";
                bool isRels = ooxml && entry.FullName.EndsWith(".rels", StringComparison.OrdinalIgnoreCase);
                // Archive .zip : choix par le nom. Image disque, installateur, cabinet : les noms internes ne disent souvent
                // rien (clés de la table File d'un .msi) — tout est lu, sauf les médias évidents ; le contenu décide.
                bool interesting = zip
                    ? isVba || isRels || FileTypeDetector.IsInteresting(entry.Name) ||
                      (entry.Length <= 4 * 1024 * 1024 && entryExt is "" or ".bin" or ".tmp" or ".dat" or ".txt")
                    : isMacroSource || !MediaExtensions.Contains(entryExt);
                if (ooxml && !isVba && !isRels && entryExt is ".xml" or ".png" or ".jpeg" or ".jpg" or ".emf" or ".wmf")
                {
                    continue;
                }

                if (interesting && entry.Length > MaxArchiveEntryBytes && entry.Packed > 0 && entry.Length / entry.Packed >= 40 &&
                    FileTypeDetector.ExecutableExtensions.Contains(entryExt) && findings.All(f => f.RuleId != "ARCHIVE.BLOATED"))
                {
                    findings.Add(new ThreatFinding("ARCHIVE.BLOATED", "Rempart:Heur/Archive.BloatedProgram", ThreatCategory.Trojan, 50,
                        $"L'archive contient « {entry.Name} », un programme de {entry.Length >> 20} Mo presque entièrement vide : une ruse pour dépasser la taille que les antivirus étudient."));
                }

                if (!interesting || entry.Length > MaxArchiveEntryBytes)
                {
                    allSeen &= entry.Length <= MaxArchiveEntryBytes;
                    continue;
                }

                if (budget.Bytes + entry.Length > ContainerBudget.MaxBytes)
                {
                    allSeen = false;
                    break;
                }

                byte[] data;
                try
                {
                    data = entry.Read();
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    allSeen = false;
                    if (zip && FileTypeDetector.ExecutableExtensions.Contains(entryExt))
                    {
                        findings.Add(new ThreatFinding("ARCHIVE.PROTECTED.EXEC", "Rempart:Heur/ProtectedArchive.Executable",
                            ThreatCategory.Dropper, 25,
                            $"Archive protégée par mot de passe contenant un exécutable ({entry.Name}) : technique d'évasion courante."));
                    }

                    continue;
                }

                budget.Bytes += data.Length;

                // Installateur Inno Setup : ses fichiers ont leur vrai nom. Données, traductions et images passent, comme dans un .zip, sauf si
                // leur contenu est celui d'un programme, d'une archive ou d'un script.
                if (box is InnoContainer && !FileTypeDetector.IsInteresting(entry.Name) && !(data.Length <= 4 * 1024 * 1024 && entryExt is "" or ".bin" or ".tmp" or ".dat" or ".txt") &&
                    FileTypeDetector.Detect(data.AsSpan(0, Math.Min(data.Length, 0x8010)), entryExt, out _) is FileKind.Unknown or FileKind.Text)
                {
                    continue;
                }

                if (box is InnoContainer setup)
                {
                    if (budget.InstallerBytes + data.Length > options.MaxInstallerBytes)
                    {
                        allSeen = false;
                        if (options.StopAtInstallerLimit)
                        {
                            parent.CutShort = true;
                            break;
                        }

                        // Le programme que l'installateur lance lui-même est toujours étudié, où qu'il soit rangé.
                        if (data.Length > ContainerBudget.SmallInstallerFile &&
                            !setup.Uses(entry.Name) && !Containers.InstallerLaunch.Starts(setup.Commands.Take(200), entry.Name))
                        {
                            continue;
                        }
                    }

                    budget.InstallerBytes += data.Length;
                }

                // Logiciel de prise de contrôle à distance réglé pour un accès permanent, relié à une simple adresse IP.
                if (data.Length <= 256 * 1024 && entryExt is ".config" or ".xml" or ".json" or ".ini" or ".txt" &&
                    RemoteControl.Unattended(Encoding.UTF8.GetString(data)) is { } relay && findings.All(f => f.RuleId is not (RemoteControlInside or NamedRemoteControl)))
                {
                    findings.Add(new ThreatFinding(relay.Named ? NamedRemoteControl : RemoteControlInside, "Rempart:RemoteAccess/Unattended", ThreatCategory.Backdoor,
                        relay.Named ? 0 : 55, $"L'installateur contient un {relay.Text}."));
                }

                if (isVba || isMacroSource)
                {
                    if (!macroFound)
                    {
                        macroFound = true;
                        findings.Add(new ThreatFinding("DOC.MACRO", "Rempart:Heur/Document.Macro", ThreatCategory.Trojan, 10,
                            "Document contenant des macros VBA."));
                    }

                    // Projet brut, puis code source décompressé (la compression VBA coupe les mots que cherchent les règles).
                    var vbaState = Rules.NewState();
                    Rules.Feed(vbaState, data);
                    if (isVba && ContainerReader.MacroSource(data) is { Length: > 0 } source)
                    {
                        Rules.Feed(vbaState, Encoding.Latin1.GetBytes(source));
                    }

                    // Une règle déjà vue sur le document entier ne compte pas deux fois.
                    foreach (var f in Rules.Evaluate(vbaState, FileKind.Document))
                    {
                        if (!findings.Any(x => x.RuleId == f.RuleId))
                        {
                            findings.Add(f);
                        }
                    }

                    continue;
                }

                if (isRels)
                {
                    string rels = Encoding.UTF8.GetString(data).ToLowerInvariant();
                    if (rels.Contains("attachedtemplate") && (rels.Contains("http://") || rels.Contains("https://") || rels.Contains("file://")))
                    {
                        findings.Add(new ThreatFinding("DOC.REMOTETEMPLATE", "Rempart:Exploit/RemoteTemplateInjection", ThreatCategory.Exploit, 55,
                            "Document chargeant un modèle distant (injection de modèle)."));
                    }

                    if (rels.Contains("targetmode=\"external\"") && (rels.Contains("mhtml:") || rels.Contains("!x-usc:") || rels.Contains("ms-msdt")))
                    {
                        findings.Add(new ThreatFinding("DOC.EXTERNALOLE", "Rempart:Exploit/ExternalOleObject", ThreatCategory.Exploit, 80,
                            "Objet OLE externe malveillant (MHTML / MSDT)."));
                    }

                    continue;
                }

                var inner = ScanBufferCore(data, entry.FullName, options, container, depth, ct, false, budget);
                if (inner.Score > 0 && (worst is null || inner.Score > worst.Score))
                {
                    worst = inner;
                    worstName = entry.Name;
                }
            }

            // Commandes que l'installateur fera lancer (actions personnalisées) : jugées comme un lancement par msiexec.
            if (box is ICommandContainer commands)
            {
                ThreatFinding? gravest = null;
                ContainerCommand? culprit = null;
                string? disguise = null;
                foreach (var command in commands.Commands.Take(200))
                {
                    var analysis = CommandLineAnalyzer.Analyze(Rules, command.Image, command.CommandLine, box.Format == "msi" ? MsiexecPath : container);
                    disguise ??= analysis.Findings.FirstOrDefault(f => f.RuleId is "CMD.TYPOSQUAT" or "CMD.FAKEHOST")?.Description;
                    var top = analysis.Findings.MaxBy(f => f.Score);
                    if (analysis.Score > 0 && top is not null && (gravest is null || analysis.Score > gravest.Score))
                    {
                        gravest = new ThreatFinding("ARCHIVE.COMMAND", top.Name, top.Category, analysis.Score, top.Description);
                        culprit = command;
                    }
                }

                if (gravest is not null && culprit is not null)
                {
                    gravest.Description = $"Commande lancée par l'installateur (action « {culprit.Origin} ») : {gravest.Description}";
                    findings.Add(gravest);
                }

                // Nom de programme ou adresse qui imite Windows ou Microsoft : la signature du paquet ne l'excuse pas (agent de prise de
                // contrôle à distance rebaptisé « islass.exe » et relié à « microsoftsigner.net », vu au labo le 18/12).
                if (disguise is not null)
                {
                    findings.Add(new ThreatFinding(DisguisedByInstaller, "Rempart:Trojan/InstallerMasquerade", ThreatCategory.Trojan, 20,
                        $"L'installateur lance un programme déguisé. {disguise}"));
                }

                // Programme honnête détourné : l'installateur le lance en lui donnant à lire un fichier de données au nom anodin,
                // rangé parmi les siens (le vrai virus est dans ce fichier, illisible pour l'analyse).
                var carried = commands.Commands.Take(200).Select(c => Containers.InstallerLaunch.DataCarrier(c.CommandLine, contents)).FirstOrDefault(c => c is not null);
                if (carried is { } carrier)
                {
                    findings.Add(new ThreatFinding("ARCHIVE.CARRIER", "Rempart:Dropper/InstallerCarrier", ThreatCategory.Dropper, 55,
                        $"L'installateur lance « {carrier.Program} » en lui donnant un fichier de données caché parmi les siens (« {carrier.Data} »)."));
                }

                // L'installateur livre son propre interpréteur (Node, Python, AutoIt…) et lui fait lancer un de ses scripts : le vrai
                // programme est ce script. Un nom tiré au hasard n'est pas celui d'un logiciel.
                var own = commands.Commands.Take(200).Select(c => Containers.InstallerLaunch.OwnInterpreter(c.CommandLine, contents)).Where(c => c is not null)
                    .OrderByDescending(c => NameShape.LooksRandom(Path.GetFileNameWithoutExtension(c!.Data))).FirstOrDefault();
                if (own is { } ownScript)
                {
                    bool random = NameShape.LooksRandom(Path.GetFileNameWithoutExtension(ownScript.Data));
                    findings.Add(new ThreatFinding("ARCHIVE.INTERPRETER", "Rempart:Dropper/InstallerScript", ThreatCategory.Dropper, random ? 55 : 20,
                        $"L'installateur apporte son propre interpréteur ({ownScript.Program}) et lui fait lancer un de ses scripts{(random ? ", au nom tiré au hasard" : "")} (« {ownScript.Data} »)."));
                }

                // Ce que l'installateur inscrit au démarrage de Windows : son programme, c'est banal ; un script, non.
                if (Containers.InstallerLaunch.ScriptAtStartup(commands.AutoStarts) is { } startup)
                {
                    findings.Add(new ThreatFinding("ARCHIVE.AUTOSTART", "Rempart:Persistence/InstallerScript", ThreatCategory.Persistence, 40,
                        $"L'installateur inscrit un script au démarrage de Windows ({startup.Origin}) : {(startup.CommandLine.Length > 160 ? startup.CommandLine[..160] + "…" : startup.CommandLine)}"));
                }

                // Le programme que le modèle juge malveillant est celui que l'installateur lance aussitôt : la signature du paquet dit
                // qui l'a emballé, pas que ce programme (lui-même sans signature) est sain.
                if (worst is { BrainProbability: >= 0.95 } && worst.Score >= options.SuspiciousThreshold &&
                    worst.Trust is not (TrustLevel.Microsoft or TrustLevel.Signed) &&
                    Containers.InstallerLaunch.Starts(commands.Commands.Take(200), worstName))
                {
                    findings.Add(new ThreatFinding(LaunchedByInstaller, "Rempart:Dropper/InstallerLaunch", ThreatCategory.Dropper, 20,
                        $"L'installateur lance lui-même ce programme non signé dès l'installation (« {worstName} »)."));
                }
            }

            if (box is InnoContainer { Genuine: true, Closed: true } && allSeen && (worst is null || worst.Score < options.SuspiciousThreshold) &&
                findings.All(f => !f.RuleId.StartsWith("ARCHIVE.", StringComparison.Ordinal) || f.Score < 20))
            {
                parent.ContentJudged = true;
            }

            if (worst is not null && worst.Score > 0)
            {
                // Boîte dans une boîte : chemin complet (« setup.msi/Data1.cab/outil.exe »).
                parent.InnerPath = parent.InnerPath is { } outer ? outer + "/" + worst.InnerPath : worst.InnerPath;
                var top = worst.Findings.OrderByDescending(f => f.Score).FirstOrDefault();
                string detail = top?.Description ?? "éléments suspects";
                // Boîte dans une boîte : le chemin complet suffit, la raison n'est donnée qu'une fois.
                const string Nested = "Contenu de l'archive « ";
                int cut = detail.IndexOf(" » : ", StringComparison.Ordinal);
                if (top?.RuleId == "ARCHIVE.CONTENT" && detail.StartsWith(Nested, StringComparison.Ordinal) && cut > 0)
                {
                    detail = detail[(cut + 5)..];
                }

                // Contenu jugé sur un témoin unique : la boîte hérite de la retenue (pas de quarantaine sans second indice).
                findings.Add(new ThreatFinding("ARCHIVE.CONTENT", worst.ThreatName ?? top?.Name ?? "Rempart:Heur/ArchiveContent",
                    worst.Category == ThreatCategory.None ? ThreatCategory.Heuristic : worst.Category, worst.Score,
                    $"Contenu de l'archive « {parent.InnerPath} » : {detail}") { NeedsWitness = worst.AwaitsWitness });
            }
        }
    }

    /// <summary>
    /// Emballage authentique, contenu lu en entier et jugé : l'avis du modèle sur l'emballage tombe, sauf s'il est certain. Il ne parlait que
    /// d'un programme identique pour tous les éditeurs (examen du 24/12 : 77 installateurs sains sur 172 signalés pour cette seule raison).
    /// </summary>
    private void ForgetWrapperOpinion(List<ThreatFinding> findings, ScanResult result)
    {
        // Quasi certain (pour l'une ou l'autre version du modèle) : le seul avis qui n'attend pas de second indice.
        if (result.ContentJudged && !findings.Any(f => f.RuleId == Ml.ProgramBrain.RuleId && !f.NeedsWitness))
        {
            findings.RemoveAll(f => f.RuleId == Ml.ProgramBrain.RuleId);
            result.BrainDissent = null;
        }
    }

    /// <summary>
    /// Installateur ou cabinet signé, rangé dans Windows ou Program Files (cache de Windows Installer, « Package Cache ») :
    /// son contenu est déjà installé et analysé là où il est, et une heuristique n'y changerait pas le verdict. L'ouvrir
    /// (parfois des centaines de Mo à décompresser) ne servirait à rien. Ceux qui arrivent d'ailleurs sont toujours ouverts.
    /// </summary>
    private bool IsInstalledPackage(string path, string ext, ScanOptions options)
    {
        if (options.OpenInstalledPackages || ext is not (".msi" or ".msp" or ".cab" or ".msu" or ".exe" or ".dll" or ".scr"))
        {
            return false;
        }

        var location = GetLocationTrust(path);
        if (location == LocationTrust.None)
        {
            return false;
        }

        var trust = Trust.Verify(path); // gardé en cache : pas de seconde vérification plus loin
        return trust.Level is TrustLevel.Microsoft or TrustLevel.Signed && !YaraCanChangeVerdict(trust, location, options);
    }

    /// <summary>
    /// Installateur .exe signé par Microsoft ou par un éditeur reconnu, sans rien qui fasse douter de la signature : le lire coûterait plusieurs
    /// secondes de calcul. Les autres installateurs signés sont ouverts (une signature s'achète ou se vole).
    /// </summary>
    private bool IsEstablishedProgram(PeInfo pe, string path) =>
        pe.HasSecurityDirectory && Trust.Verify(path) is { Doubted: false } trust &&
        (trust.Level == TrustLevel.Microsoft || trust.Level == TrustLevel.Signed && EstablishedPublishers.Contains(trust.Signer));

    /// <summary>
    /// Vrai si des résultats YARA (heuristiques) pourraient modifier le verdict, d'après les réductions appliquées par
    /// <see cref="Finalize"/> : Microsoft / Store → heuristiques ignorées ; signé ou Program Files → plafonnées à 45.
    /// </summary>
    private static bool YaraCanChangeVerdict(TrustInfo? trust, LocationTrust location, ScanOptions options)
    {
        if (trust?.Level == TrustLevel.InvalidSignature)
        {
            return true;
        }

        if (trust?.Level == TrustLevel.Microsoft || location == LocationTrust.StorePackage)
        {
            return false;
        }

        bool capped = trust?.Level == TrustLevel.Signed || location == LocationTrust.AdminProtected;
        // Plafonné à 45 : utile seulement si ce plafond suffit à atteindre le seuil « suspect » (sensibilité Élevée ou Maximale).
        return !capped || options.SuspiciousThreshold <= HeuristicCap;
    }

    private const int HeuristicCap = 45;

    /// <summary>
    /// Certificat fait maison, fabriqué juste avant que le programme n'arrive ici. Examen du 24/12 : 9 programmes sains sur 998 ont un
    /// certificat fait maison, tous d'au moins une semaine, la plupart de plusieurs mois.
    /// </summary>
    public static bool IsFreshlyMade(DateTime made, DateTime arrived) => arrived - made < TimeSpan.FromDays(5) && made - arrived < TimeSpan.FromDays(2);

    /// <summary>Programme modifié après avoir été signé (hors certificat volé, qui a son propre constat).</summary>
    private const int BrokenSignature = 30;

    private static bool IsBroken(TrustInfo? trust) => trust is { Level: TrustLevel.InvalidSignature, Stolen: false };

    /// <summary>Durée pendant laquelle un programme de Program Files est encore considéré comme un nouveau venu.</summary>
    private static readonly TimeSpan Newcomer = TimeSpan.FromDays(3);

    /// <summary>Part des indices gardée pour un fichier signé (plafonnée sous l'alerte, sauf programme suspect aussitôt lancé).</summary>
    public static int SignedScore(int heuristic, bool launchesSuspect) => launchesSuspect
        ? Math.Min(60, (int)Math.Round(heuristic * 0.75))
        : Math.Min(45, (int)Math.Round(heuristic * 0.3));

    /// <summary>Règle « programme suspect lancé par l'installateur qui le contient ».</summary>
    private const string LaunchedByInstaller = "ARCHIVE.LAUNCHED";

    /// <summary>Règle « prise de contrôle à distance permanente, reliée à une adresse IP brute » : la signature est celle de l'outil détourné.</summary>
    private const string RemoteControlInside = "ARCHIVE.REMOTECONTROL";

    /// <summary>Même constat, relié à un nom de site : retenu seulement si le fichier arrive d'Internet (sinon effacé).</summary>
    private const string NamedRemoteControl = "ARCHIVE.REMOTEACCESS";

    /// <summary>Ce que devient la signature d'un programme que le cerveau des programmes signés, ou une règle précise, met en doute.</summary>
    public const string SignatureInDoubt = "Signature valable, mais ce programme ressemble à un virus signé";

    /// <summary>Note à partir de laquelle une règle YARA désigne une menace précise (et pas seulement une technique).</summary>
    private const int PreciseRule = 75;

    /// <summary>Cet avis suffit-il à ne plus croire la signature ? Pour un grand éditeur, il faut être quasi certain.</summary>
    private static bool Doubts(Ml.BrainVerdict opinion, string? signer) =>
        opinion.Level >= (EstablishedPublishers.Contains(signer) ? Ml.BrainLevel.Certain : Ml.BrainLevel.Notice);

    /// <summary>Certificat retiré ou détourné : de quoi alerter si le fichier vient d'Internet, jamais de quoi le retirer à lui seul.</summary>
    private static ThreatFinding? StandingFinding(TrustInfo trust) => trust.Standing switch
    {
        CertificateStanding.Revoked => new ThreatFinding("TRUST.REVOKED", "Rempart:Trojan/RevokedSignature", ThreatCategory.Trojan, 50,
            $"Certificat retiré : l'autorité qui avait vérifié « {trust.Signer} » a annulé sa signature. C'est ce qu'elle fait quand un certificat a servi à signer des virus ou a été volé."),
        CertificateStanding.Abused => new ThreatFinding("TRUST.ABUSED", "Rempart:Trojan/AbusedSignature", ThreatCategory.Trojan, 45,
            $"Certificat détourné : celui de « {trust.Signer} » est connu pour avoir signé des virus."),
        _ => null
    };

    /// <summary>
    /// Programme signé mis en doute par un modèle : il alerte et peut être mis en pause, il n'est retiré que si autre chose le désigne
    /// (règle précise, mémoire immunitaire, certificat retiré, empreinte connue). Un éditeur honnête ne doit pas perdre un fichier sur un avis.
    /// </summary>
    private static bool IsNamedThreat(ThreatFinding f) =>
        f.RuleId.StartsWith("YARA.", StringComparison.Ordinal) && f.Score >= PreciseRule || ImmuneMatcher.IsImmuneRule(f.RuleId) ||
        f.RuleId is "TRUST.REVOKED" or "TRUST.ABUSED" or "ARCHIVE.CONTENT" or LibraryIdentity.RuleId;

    /// <summary>Règle « signature d'un grand éditeur sur un contenu qu'il n'a pas signé ».</summary>
    private const string StolenSignature = "TRUST.STOLEN";

    /// <summary>Règle « installateur qui lance un programme au nom, ou vers une adresse, imitant Windows ou Microsoft ».</summary>
    private const string DisguisedByInstaller = "ARCHIVE.DISGUISED";

    private void Finalize(ScanResult result, List<ThreatFinding> findings, ScanOptions options, TrustInfo? trust, LocationTrust location, bool newcomer = false)
    {
        result.Trust = trust?.Level ?? TrustLevel.Unknown;
        result.Signer = trust?.Signer;

        if (IsBroken(trust))
        {
            findings.Add(new ThreatFinding("TRUST.INVALID", "Rempart:Heur/InvalidSignature", ThreatCategory.Trojan, BrokenSignature,
                "Signature numérique invalide : " + (trust!.Detail ?? "fichier altéré")));
        }

        // Contrôle local des règles téléchargées : une règle à laquelle l'utilisateur a fait confiance pour CE fichier ne compte
        // pas pour lui (elle reste active pour tous les autres).
        var hold = Hold;
        if (!hold.IsEmpty && result.Sha256 is { Length: > 0 } sha)
        {
            findings.RemoveAll(f => RuleHold.IsYaraRule(f.RuleId) && hold.IsTrusted(sha, f.RuleId));
        }

        // Avis sévère du modèle d'avant, effacé par la correction : un second indice indépendant le rétablit.
        bool split = false;
        if (result.BrainDissent is { } dissent && DecisionCenter.Settle(findings, Brain, dissent))
        {
            result.BrainProbability = dissent.Probability;
            result.BrainDissent = null;
            split = true;
        }

        // Centre de décision : un témoin unique (avis du modèle de détection…) alerte, mais ne fait pas mettre en quarantaine
        // sans un second indice indépendant.
        bool lone = DecisionCenter.IsLoneWitness(findings);
        bool held = lone && DecisionCenter.HoldBrain(findings, Brain.Settings.Suspicious.Score);
        result.AwaitsWitness = lone;

        bool IsDefinitive(ThreatFinding f) => f.RuleId is "HASH.KNOWN" or "HASH.VULNDRIVER" or UnwantedPublishers.RuleId || Rules.IsDefinitive(f.RuleId) ||
                                              ImmuneMatcher.IsDefinitiveRule(f.RuleId) ||
                                              (f.RuleId == "ARCHIVE.CONTENT" && f.Score >= 100);

        // Les reconnaissances floues de la mémoire immunitaire sont traitées comme les règles YARA : la plus forte compte,
        // et elles restent soumises à la confiance (signature, emplacement protégé) comme toute heuristique.
        static bool IsYara(ThreatFinding f) => f.RuleId.StartsWith("YARA.", StringComparison.Ordinal) || ImmuneMatcher.IsImmuneRule(f.RuleId);

        int definitive = findings.Where(IsDefinitive).Select(f => f.Score).DefaultIfEmpty(0).Max();
        // Règles YARA : la plus forte compte entièrement, chaque règle supplémentaire n'ajoute que 10 points (20 au plus) —
        // plusieurs règles « avertissement » qui se recoupent ne doivent pas suffire, à elles seules, à mettre un fichier en quarantaine.
        int HeuristicOf(IEnumerable<ThreatFinding> source)
        {
            var list = source.Where(f => !IsDefinitive(f)).ToList();
            var yaraScores = list.Where(IsYara).Select(f => f.Score).OrderByDescending(s => s).ToList();
            int yara = yaraScores.Count == 0 ? 0 : yaraScores[0] + Math.Min(20, 10 * (yaraScores.Count - 1));
            return list.Where(f => !IsYara(f)).Sum(f => f.Score) + yara;
        }

        int heuristic = HeuristicOf(findings);
        if (lone)
        {
            int kept = DecisionCenter.CapBelowQuarantine(definitive, heuristic, options.MaliciousThreshold);
            if (held || kept < heuristic)
            {
                DecisionCenter.Explain(findings);
            }

            heuristic = kept;
        }

        // Les deux versions du modèle ne sont pas d'accord : si la quarantaine ne tient qu'à cet avis, la question est posée.
        if (split && definitive + heuristic >= options.MaliciousThreshold &&
            definitive + HeuristicOf(findings.Where(f => f.RuleId != Ml.ProgramBrain.RuleId)) < options.MaliciousThreshold)
        {
            heuristic = DecisionCenter.CapBelowQuarantine(definitive, heuristic, options.MaliciousThreshold);
            result.AwaitsWitness = true;
            int at = findings.FindIndex(f => f.RuleId == Ml.ProgramBrain.RuleId);
            findings[at] = new ThreatFinding(findings[at].RuleId, findings[at].Name, findings[at].Category, findings[at].Score,
                findings[at].Description + " · " + Ml.ProgramBrain.SplitNote) { NeedsWitness = true };
        }

        if (trust is { Doubted: true } && !findings.Any(IsNamedThreat))
        {
            heuristic = DecisionCenter.CapBelowQuarantine(definitive, heuristic, options.MaliciousThreshold);
        }

        // Règles en observation : elles peuvent porter un fichier jusqu'à l'alerte, pas jusqu'à la quarantaine. Si le verdict
        // « malveillant » ne tient qu'à elles, le total reste sous le seuil de quarantaine et la raison est dite.
        if (hold.HeldRuleCount > 0 && definitive + heuristic >= options.MaliciousThreshold &&
            findings.Any(f => RuleHold.IsYaraRule(f.RuleId) && hold.IsHeld(f.RuleId)) &&
            definitive + HeuristicOf(findings.Where(f => !(RuleHold.IsYaraRule(f.RuleId) && hold.IsHeld(f.RuleId)))) < options.MaliciousThreshold)
        {
            heuristic = DecisionCenter.CapBelowQuarantine(definitive, heuristic, options.MaliciousThreshold);
            result.RuleHeld = true;
            for (int i = 0; i < findings.Count; i++)
            {
                var f = findings[i];
                if (RuleHold.IsYaraRule(f.RuleId) && hold.IsHeld(f.RuleId) && !f.Description.Contains(RuleHold.Note, StringComparison.Ordinal))
                {
                    findings[i] = new ThreatFinding(f.RuleId, f.Name, f.Category, f.Score,
                        (f.Description.Length > 0 ? f.Description + " · " : "") + RuleHold.Note) { NeedsWitness = f.NeedsWitness };
                }
            }
        }

        result.RawScore = Math.Min(100, definitive + heuristic);

        switch (result.Trust)
        {
            case TrustLevel.Microsoft:
                heuristic = 0;
                // (Les pilotes vulnérables portent souvent la signature « Windows Hardware Compatibility » de Microsoft.)
                if (!findings.Any(f => f.RuleId is "HASH.KNOWN" or "HASH.VULNDRIVER"))
                {
                    definitive = 0;
                }

                break;
            case TrustLevel.Signed:
                // Paquet signé qui lance aussitôt un programme non signé, jugé malveillant par le modèle : alerte (jamais plus).
                heuristic = SignedScore(heuristic, findings.Any(f => f.RuleId is LaunchedByInstaller or DisguisedByInstaller or RemoteControlInside or LibraryIdentity.RuleId));
                break;
        }

        // Emplacements protégés : les heuristiques seules n'y déclenchent jamais d'alerte.
        if (result.Trust != TrustLevel.InvalidSignature)
        {
            if (location == LocationTrust.StorePackage)
            {
                heuristic = 0;
            }
            else if (location == LocationTrust.AdminProtected)
            {
                // Programme tout juste arrivé, que le modèle tient pour malveillant sans hésiter : question posée, jamais de retrait.
                bool damning = newcomer && findings.Any(f => f.RuleId == Ml.ProgramBrain.RuleId && !f.NeedsWitness || f.Name == Ml.ProgramBrain.SignedMalicious);
                heuristic = damning ? DecisionCenter.CapBelowQuarantine(definitive, heuristic, options.MaliciousThreshold) : Math.Min(45, (int)Math.Round(heuristic * 0.5));
            }
        }

        result.Score = Math.Min(100, definitive + heuristic);
        result.Findings = findings.OrderByDescending(f => f.Score).ToList();
        result.Verdict = result.Score >= options.MaliciousThreshold
            ? Verdict.Malicious
            : result.Score >= options.SuspiciousThreshold ? Verdict.Suspicious : Verdict.Clean;

        if (result.Verdict != Verdict.Clean)
        {
            var top = result.Findings.FirstOrDefault(IsDefinitive) ??
                      result.Findings.FirstOrDefault(f => !f.RuleId.StartsWith("CTX.", StringComparison.Ordinal)) ??
                      result.Findings.FirstOrDefault();
            result.ThreatName = top?.Name ?? "Rempart:Heur/Suspicious.Generic";
            result.Category = top?.Category ?? ThreatCategory.Heuristic;
            if (top is not null && top.Score < result.Score && top.RuleId.StartsWith("PE.", StringComparison.Ordinal))
            {
                result.ThreatName = "Rempart:Heur/Suspicious.Multi";
            }
        }
    }

    private static IEnumerable<ThreatFinding> NameHeuristics(string path)
    {
        string name = Path.GetFileName(path);
        if (name.Contains('‮'))
        {
            yield return new ThreatFinding("NAME.RTLO", "Rempart:Heur/RTLO.Spoofing", ThreatCategory.Trojan, 60,
                "Nom de fichier inversé par un caractère Unicode RTLO (extension falsifiée).");
        }

        string ext = Path.GetExtension(name);
        if (!FileTypeDetector.ExecutableExtensions.Contains(ext))
        {
            yield break;
        }

        string withoutExt = Path.GetFileNameWithoutExtension(name);
        string inner = Path.GetExtension(withoutExt.TrimEnd());
        bool isShortcut = ext.Equals(".lnk", StringComparison.OrdinalIgnoreCase);
        // Windows nomme lui-même ses raccourcis « fichier.zip.lnk » (dossier Récents, Bureau...) : pour un raccourci,
        // la double extension est normale dans « Récents » et seulement un indice faible ailleurs.
        bool windowsRecent = path.Contains(@"\Microsoft\Windows\Recent\", StringComparison.OrdinalIgnoreCase);
        if (DocLikeExtensions.Contains(inner) && !(isShortcut && windowsRecent))
        {
            yield return new ThreatFinding("NAME.DOUBLEEXT", "Rempart:Heur/DoubleExtension", ThreatCategory.Trojan, isShortcut ? 25 : 50,
                $"Double extension trompeuse ({inner}{ext}) : le fichier se fait passer pour un document.");
        }

        if (withoutExt.Length != withoutExt.TrimEnd().Length && withoutExt.Length - withoutExt.TrimEnd().Length >= 3)
        {
            yield return new ThreatFinding("NAME.PADDING", "Rempart:Heur/ExtensionPadding", ThreatCategory.Trojan, 30,
                "Espaces multiples avant l'extension pour la masquer.");
        }
    }

    public static bool IsHighRiskLocation(string path)
    {
        string p = path.ToLowerInvariant();
        return p.Contains(@"\appdata\local\temp\") || p.Contains(@"\downloads\") || p.Contains(@"\users\public\") ||
               p.Contains(@"\$recycle.bin\") || p.Contains(@"\windows\temp\") || p.Contains(@"\appdata\roaming\") ||
               p.Contains(@"\inetcache\") || p.Contains(@"\content.outlook\");
    }

    /// <summary>
    /// Généalogie d'un fichier selon le cerveau Vigilance (branchée par le service, null ailleurs) : sorti d'une archive, déposé
    /// par un installateur, un programme ou un script venus d'Internet. Il est alors traité comme un fichier venu d'Internet.
    /// </summary>
    public static Func<string, Investigation.Lineage?>? LineageOf { get; set; }

    public static Investigation.Lineage? InheritedOrigin(string path)
    {
        try
        {
            return LineageOf?.Invoke(path);
        }
        catch
        {
            return null;
        }
    }

    public static bool HasInternetZone(string path)
    {
        try
        {
            string ads = path + ":Zone.Identifier";
            if (!File.Exists(ads))
            {
                return false;
            }

            string content = File.ReadAllText(ads);
            return content.Contains("ZoneId=3", StringComparison.OrdinalIgnoreCase) ||
                   content.Contains("ZoneId=4", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static bool IsUnder(string path, string folder) =>
        !string.IsNullOrEmpty(folder) && path.StartsWith(folder.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);

    private static readonly string VulnerableDriverName = "Rempart:Hash/" + Services.SignatureUpdater.VulnerableDriverFamily;
    private static readonly string MaliciousDriverName = "Rempart:Hash/" + Services.SignatureUpdater.MaliciousDriverFamily;

    /// <summary>
    /// Empreinte reconnue. Pilote vulnérable (liste LOLDrivers) : signé et parfois installé par un vrai logiciel, mais détourné
    /// par les rançongiciels pour éteindre les antivirus depuis le noyau (« BYOVD ») → suspect, jamais mis en quarantaine d'office.
    /// </summary>
    private static ThreatFinding KnownHashFinding(string sigName)
    {
        if (sigName.StartsWith(VulnerableDriverName, StringComparison.Ordinal))
        {
            return new ThreatFinding("HASH.VULNDRIVER", "Rempart:VulnerableDriver/" + sigName[VulnerableDriverName.Length..], ThreatCategory.HackTool, 60,
                "Pilote signé mais vulnérable, connu pour être détourné afin d'éteindre les antivirus depuis le noyau (« BYOVD », liste publique LOLDrivers).");
        }

        bool driver = sigName.StartsWith(MaliciousDriverName, StringComparison.Ordinal);
        return new ThreatFinding("HASH.KNOWN", driver ? "Rempart:Rootkit/MaliciousDriver." + sigName[MaliciousDriverName.Length..] : sigName,
            driver ? ThreatCategory.Rootkit : CategoryFromName(sigName), 100,
            driver ? "Pilote malveillant connu (liste publique LOLDrivers)." : "Empreinte d'un logiciel malveillant connu (base de signatures locale).");
    }

    private static ThreatCategory CategoryFromName(string name)
    {
        string n = name.ToLowerInvariant();
        if (n.Contains("test/"))
        {
            return ThreatCategory.Test;
        }

        if (n.Contains("ransom"))
        {
            return ThreatCategory.Ransomware;
        }

        if (n.Contains("stealer") || n.Contains("redline") || n.Contains("lumma") || n.Contains("vidar"))
        {
            return ThreatCategory.Infostealer;
        }

        if (n.Contains("rat") || n.Contains("backdoor"))
        {
            return ThreatCategory.Backdoor;
        }

        return ThreatCategory.Trojan;
    }
}
