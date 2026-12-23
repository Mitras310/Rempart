using System.IO.Compression;
using Rempart.Core.Models;

namespace Rempart.Core.Engine.Investigation;

/// <summary>Voisin suspect d'un programme honnête : la bibliothèque (ou le réglage) qu'il va charger sans la vérifier.</summary>
public sealed record Companion(string Path, int Weight, string Text, IReadOnlyList<string> Reasons);

/// <summary>
/// Le voisinage d'un programme signé. La ruse la plus courante contre un antivirus : livrer un VRAI programme, signé par un éditeur
/// connu, avec à côté de lui une bibliothèque piégée qui porte le nom d'une de celles qu'il charge. Le programme lancé est
/// irréprochable ; le code malveillant, lui, n'est jamais « lancé ». On relève donc ce qui ne va pas autour du programme :
/// bibliothèque sans signature valable alors que ses voisines en ont une, nom connu des spécialistes (liste HijackLibs), fonctions
/// vides, fichier chiffré posé à côté, programme renommé ou sorti du dossier de Windows, réglage .NET détourné.
/// </summary>
public static class Companions
{
    public const string RuleId = "LIB.COMPANION";

    /// <summary>En dessous, rien à signaler : beaucoup de logiciels honnêtes livrent une bibliothèque sans signature.</summary>
    public const int Minimum = 45;

    /// <summary>Même programme, même dossier inchangé : la réponse est gardée (une application lance souvent dix fois le même fichier).</summary>
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, Companion?> Seen = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Comme <see cref="Examine"/>, sans recommencer tant que rien n'a bougé dans le dossier.</summary>
    public static Companion? Beside(string program, TrustLevel programTrust, string? signer, Func<string, (TrustLevel Level, string? Signer)> trustOf)
    {
        if (Path.GetDirectoryName(program) is not { Length: > 3 } folder)
        {
            return null;
        }

        if (Seen.Count > 2000)
        {
            Seen.Clear();
        }

        return Seen.GetOrAdd($"{program}|{programTrust}|{Directory.GetLastWriteTimeUtc(folder).Ticks}|{File.GetLastWriteTimeUtc(program).Ticks}", _ => Examine(program, programTrust, signer, trustOf));
    }

    private const int MostFiles = 400;
    private const string Resource = "Rempart.HijackedLibraries";

    /// <summary>Bibliothèque souvent détournée → programmes connus pour la charger sans la vérifier.</summary>
    private static readonly Lazy<Dictionary<string, HashSet<string>>> Hijacked = new(() =>
    {
        var map = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        using var raw = typeof(Companions).Assembly.GetManifestResourceStream(Resource);
        if (raw is null)
        {
            return map;
        }

        using var reader = new StreamReader(new GZipStream(raw, CompressionMode.Decompress));
        while (reader.ReadLine() is { } line)
        {
            string[] cells = line.Split('\t');
            if (cells.Length == 2 && line[0] != '#')
            {
                map[cells[0]] = cells[1].Split('|', StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.OrdinalIgnoreCase);
            }
        }

        return map;
    });

    public static int Known => Hijacked.Value.Count;

    /// <summary>
    /// Bibliothèques de Windows que des logiciels honnêtes livrent ou remplacent eux-mêmes : mods de jeux, traducteurs graphiques,
    /// composants redistribuables. Leur nom, seul, ne dit rien.
    /// </summary>
    private static readonly string[] OftenReplaced =
    {
        "version", "winmm", "winhttp", "dinput", "dinput8", "dsound", "xinput", "d3d", "dxgi", "ddraw", "opengl32", "vulkan", "dbghelp", "dbgcore", "msvc", "vcruntime",
        "ucrtbase", "api-ms-", "concrt", "vccorlib", "mfc", "atl", "gdiplus", "openal", "xaudio", "x3daudio", "winusb", "libusb", "sqlite", "directml", "onnxruntime"
    };

    /// <param name="program">Programme sur le point de charger ses bibliothèques.</param>
    /// <param name="programTrust">Sa confiance : seuls les programmes signés sont examinés (les autres sont jugés pour eux-mêmes).</param>
    /// <param name="signer">Son signataire.</param>
    /// <param name="trustOf">Confiance et signataire d'un voisin.</param>
    /// <param name="identity">Ce que le programme déclare être (lu dans le fichier par défaut).</param>
    public static Companion? Examine(string program, TrustLevel programTrust, string? signer, Func<string, (TrustLevel Level, string? Signer)> trustOf, FileIdentityReader? identity = null, int minimum = Minimum)
    {
        if (programTrust is not (TrustLevel.Signed or TrustLevel.Microsoft) || Path.GetDirectoryName(program) is not { Length: > 3 } folder)
        {
            return null;
        }

        try
        {
            if (Redirected(program) is { } setting)
            {
                return setting;
            }

            var files = Directory.EnumerateFiles(folder).Take(MostFiles + 1).ToList();
            var libraries = files.Where(f => f.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)).ToDictionary(f => Path.GetFileName(f), StringComparer.OrdinalIgnoreCase);
            if (libraries.Count == 0)
            {
                return null;
            }

            HashSet<string> wanted;
            using (var stream = Open(program))
            {
                wanted = PeAnalyzer.Libraries(stream);
            }

            string name = Path.GetFileName(program), original = Original(program, identity) is { Length: > 0 } declared ? declared : name;
            var suspects = new List<string>();
            int honest = 0;
            foreach (var (library, path) in libraries)
            {
                bool pair = Hijacked.Value.TryGetValue(library, out var hosts) && (hosts.Contains(name) || hosts.Contains(original));
                if (!pair && !wanted.Contains(library))
                {
                    continue;
                }

                var (level, by) = trustOf(path);
                if (level is TrustLevel.Unsigned or TrustLevel.InvalidSignature or TrustLevel.UntrustedSignature)
                {
                    suspects.Add(path);
                }
                else if (level is TrustLevel.Signed && string.Equals(by, signer, StringComparison.OrdinalIgnoreCase) || level == TrustLevel.Microsoft && programTrust == TrustLevel.Microsoft)
                {
                    honest++;
                }
            }

            // Un programme dont plusieurs bibliothèques demandées sont sans signature est simplement un éditeur qui ne les signe pas.
            if (suspects.Count is 0 or > 3)
            {
                return null;
            }

            bool systemProgram = programTrust == TrustLevel.Microsoft && !program.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase) &&
                                 File.Exists(Path.Combine(Environment.SystemDirectory, original));
            bool renamed = Path.GetExtension(original).Equals(".exe", StringComparison.OrdinalIgnoreCase) && !Similar(original, name);
            string? sealedFile = files.Count <= 14 ? Encrypted(files) : null;
            return suspects.Select(s => Weigh(s, name, original, honest, systemProgram, renamed, sealedFile)).Where(c => c.Weight >= minimum).MaxBy(c => c.Weight);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or OverflowException)
        {
            return null; // dossier ou fichier illisible : les autres boucliers jugeront
        }
    }

    private static Companion Weigh(string library, string program, string original, int honest, bool systemProgram, bool renamed, string? sealedFile)
    {
        string name = Path.GetFileName(library);
        int weight = 20;
        var reasons = new List<string> { "sans signature valable" };
        void Note(int points, string why)
        {
            weight += points;
            reasons.Add(why);
        }

        if (honest > 0)
        {
            Note(5, "alors que ses voisines sont signées");
        }

        bool common = OftenReplaced.Any(o => name.StartsWith(o, StringComparison.OrdinalIgnoreCase));
        if (Hijacked.Value.TryGetValue(name, out var hosts) && (hosts.Contains(program) || hosts.Contains(original)))
        {
            Note(common ? 15 : 25, "couple connu des spécialistes (liste HijackLibs)");
        }

        if (!common && File.Exists(Path.Combine(Environment.SystemDirectory, name)))
        {
            Note(20, "porte le nom d'une bibliothèque de Windows");
        }

        if (systemProgram)
        {
            Note(25, "à côté d'un programme de Windows sorti de son dossier");
        }

        if (renamed)
        {
            Note(15, $"programme renommé (il s'appelle « {original} »)");
        }

        using (var stream = Open(library))
        {
            var (total, hollow, forwarded) = PeAnalyzer.Exports(stream);
            if (total >= 3 && hollow * 10 >= total * 7)
            {
                Note(30, $"{hollow} de ses {total} fonctions sont vides");
            }
            else if (total >= 3 && forwarded * 10 >= total * 8 && !common)
            {
                Note(15, "elle ne fait que renvoyer vers une autre");
            }
        }

        if (sealedFile is not null)
        {
            Note(20, $"fichier chiffré posé à côté (« {Path.GetFileName(sealedFile)} »)");
        }

        weight = Math.Min(75, weight);
        return new Companion(library, weight,
            $"« {program} » est un vrai programme signé, mais il va charger « {name} » : {string.Join(", ", reasons)}. C'est ainsi qu'un virus se cache derrière une signature valable.", reasons);
    }

    // ------------------------------------------------------------------ Réglage .NET détourné

    private static readonly string[] Redirections = { "appdomainmanagertype", "appdomainmanagerassembly" };

    /// <summary>« programme.exe.config » qui fait charger une autre bibliothèque avant la première ligne du programme.</summary>
    private static Companion? Redirected(string program)
    {
        string config = program + ".config";
        if (new FileInfo(config) is not { Exists: true, Length: > 20 and < 2_000_000 })
        {
            return null;
        }

        string text = File.ReadAllText(config).ToLowerInvariant();
        if (!Redirections.All(r => text.Contains(r, StringComparison.Ordinal)))
        {
            return null;
        }

        return new Companion(config, 70,
            $"Le réglage de « {Path.GetFileName(program)} », vrai programme signé, a été détourné : il fait charger une autre bibliothèque avant même qu'il démarre. C'est ainsi qu'un virus se cache derrière une signature valable.",
            new[] { "réglage .NET détourné" });
    }

    // ------------------------------------------------------------------ Outils

    /// <summary>Lecture de ce qu'un programme déclare être (remplacée dans les essais).</summary>
    public delegate string? FileIdentityReader(string path);

    private static string? Original(string program, FileIdentityReader? identity) =>
        identity is not null ? identity(program) : Sigma.FileIdentity.Of(program)?.OriginalName;

    private static FileStream Open(string path) => new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 16384);

    /// <summary>« Setup.exe » et « setup_x64.exe » : même nom, à peu près.</summary>
    private static bool Similar(string a, string b)
    {
        static string Key(string s) => new(Path.GetFileNameWithoutExtension(s).ToLowerInvariant().Where(char.IsLetter).ToArray());
        string x = Key(a), y = Key(b);
        return x.Length < 3 || y.Length < 3 || x.Contains(y, StringComparison.Ordinal) || y.Contains(x, StringComparison.Ordinal) || x[..3] == y[..3];
    }

    private static readonly HashSet<string> KnownContent = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".zip", ".7z", ".rar", ".cab", ".msi", ".gz", ".xz", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".mp3", ".mp4", ".ogg", ".wav", ".avi", ".mkv", ".pdf",
        ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".nupkg", ".ttf", ".woff", ".woff2", ".pak", ".br", ".p7x", ".cat", ".sys", ".vsix", ".iso", ".asar", ".onnx", ".node", ".sig"
    };

    /// <summary>Fichier au contenu brouillé (hasard presque pur) sous une extension qui n'explique pas pourquoi.</summary>
    private static string? Encrypted(IEnumerable<string> files)
    {
        byte[] buffer = new byte[64 * 1024];
        foreach (string file in files)
        {
            if (KnownContent.Contains(Path.GetExtension(file)) || new FileInfo(file).Length is < 8 * 1024 or > 200L * 1024 * 1024)
            {
                continue;
            }

            using var stream = Open(file);
            stream.Seek(Math.Min(4096, stream.Length / 4), SeekOrigin.Begin);
            int read = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            if (read >= 4096 && Entropy.Compute(buffer.AsSpan(0, read)) >= (read >= 32768 ? 7.95 : 7.85))
            {
                stream.Position = 0;
                _ = stream.Read(buffer, 0, 16);
                if (FileTypeDetector.Detect(buffer.AsSpan(0, 16), "", out _) == FileKind.Unknown)
                {
                    return file;
                }
            }
        }

        return null;
    }
}
