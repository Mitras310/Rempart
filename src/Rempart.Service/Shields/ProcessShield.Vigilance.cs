using Rempart.Core.Engine;
using Rempart.Core.Engine.Investigation;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Core;

namespace Rempart.Service.Shields;

/// <summary>
/// Cerveau « Vigilance » (voir <see cref="Vigilance"/>) côté processus : il repère les moments à risque au lancement
/// (extraction d'une archive venue d'Internet, installation d'un paquet MSI, programme ou script téléchargé), y rattache tout
/// ce que ces programmes lancent, et retient chaque fichier qu'ils créent (événements « nouveau fichier » du noyau).
/// </summary>
public sealed partial class ProcessShield
{
    /// <summary>Programmes d'extraction d'archives (ligne de commande ou fenêtre).</summary>
    private static readonly string[] Archivers =
    {
        "7z.exe", "7za.exe", "7zr.exe", "7zg.exe", "7zfm.exe", "nanazip.exe", "nanazipg.exe", "nanazipc.exe", "winrar.exe", "rar.exe",
        "unrar.exe", "bandizip.exe", "bz.exe", "peazip.exe", "pea.exe", "winzip32.exe", "winzip64.exe", "wzunzip.exe", "tar.exe", "izarc.exe"
    };

    private static readonly string[] ArchiveExtensions =
    {
        ".zip", ".zipx", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz", ".zst", ".cab", ".arj", ".lzh", ".lha", ".ace",
        ".z", ".001", ".r00", ".iso", ".img", ".wim", ".uue"
    };

    /// <summary>Fil des événements du noyau, au démarrage d'un processus : l'enfant d'un moment à risque en fait partie.</summary>
    private void VigilanceOnStart(int pid, int ppid, string image)
    {
        var now = DateTime.UtcNow;
        if (!Engine.Vigilance.Join(pid, ppid, now) && Path.GetFileName(image).Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase))
        {
            // Le service Windows Installer (lancé par Windows, pas par l'installateur) travaille pour l'installation en cours.
            Engine.Vigilance.JoinInstallation(pid, now);
        }
    }

    /// <summary>Analyse d'un lancement (hors du fil du noyau) : ce lancement ouvre-t-il un moment à risque ?</summary>
    private void VigilanceOnAnalyzed(ProcessRecord rec, ScanResult? image)
    {
        var now = DateTime.UtcNow;
        string name = Path.GetFileName(rec.ImagePath).ToLowerInvariant();
        if (Archivers.Contains(name))
        {
            if (ArchiveArgument(rec.CommandLine) is { } archive)
            {
                Engine.Vigilance.Open(rec.Pid, RiskKind.Archive, archive, now);
            }

            return;
        }

        if (name == "msiexec.exe")
        {
            // Paquet signé compris (sauf Microsoft) : un certificat s'achète ou se vole, et le programme déposé, lui, n'est souvent
            // pas signé. Sa généalogie ne pèse que sur les fichiers sans signature ; un éditeur reconnu garde son alibi.
            if (PackageArgument(rec.CommandLine) is { } package && FromInternet(package, now) &&
                Engine.Trust.Verify(package).Level != TrustLevel.Microsoft)
            {
                Engine.Vigilance.Open(rec.Pid, RiskKind.Installer, package, now);
                foreach (var other in Engine.Processes.All.ToList())
                {
                    if (other.EndUtc is null && Path.GetFileName(other.ImagePath).Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase))
                    {
                        Engine.Vigilance.Adopt(other.Pid, rec.Pid, now); // service Windows Installer déjà en marche
                    }
                }
            }

            return;
        }

        if (ScriptHosts.Contains(name))
        {
            if (ScriptPathArgument(rec.CommandLine) is { } script && FromInternet(script, now))
            {
                Engine.Vigilance.Open(rec.Pid, RiskKind.Script, script, now);
            }

            return;
        }

        if (Engine.Vigilance.IsWatched(rec.Pid, now))
        {
            return; // déjà rattaché au moment de son parent (sa source est celle qui vient d'Internet)
        }

        if (image is { Skipped: false } && (image.Kind & FileKind.PE) != 0 &&
            image.Trust is TrustLevel.Unknown or TrustLevel.Unsigned or TrustLevel.UntrustedSignature &&
            IsUserLocation(rec.ImagePath) && FromInternet(rec.ImagePath, now))
        {
            Engine.Vigilance.Open(rec.Pid, RiskKind.Program, rec.ImagePath, now);
        }
    }

    /// <summary>
    /// Fil des événements du noyau : nouveau fichier créé par un processus en moment à risque. Retenu avec sa généalogie, puis
    /// remis à l'analyse s'il ne l'aurait pas été d'habitude (fichier sans extension, script Python, charge .dat…).
    /// </summary>
    private void VigilanceNoteFile(int pid, string ntPath)
    {
        var now = DateTime.UtcNow;
        if (!Engine.Vigilance.IsWatched(pid, now) || !Vigilance.IsWorthTracking(ntPath))
        {
            return;
        }

        string path = NtPathConverter.ToDosPath(ntPath);
        if (path.Length < 4 || path[1] != ':')
        {
            return;
        }

        path = LongPath(path);
        if (Engine.Vigilance.NoteNewFile(pid, path, now) && !FileTypeDetector.IsInteresting(path))
        {
            Engine.FileShield.Enqueue(path);
        }
    }

    /// <summary>
    /// Programmes venus d'Internet lancés depuis peu, signés ou non (sauf Microsoft). Le bouclier du démarrage y retrouve qui vient de
    /// livrer ce qui s'inscrit. Ce n'est pas un moment à risque : leurs fichiers ne sont pas traités comme venus d'Internet.
    /// </summary>
    private readonly System.Collections.Concurrent.ConcurrentQueue<InternetLaunch> _internetLaunches = new();

    internal IEnumerable<InternetLaunch> InternetLaunches => _internetLaunches;

    private void NoteInternetLaunch(ProcessRecord rec, ScanResult? image)
    {
        if (image is null || image.Trust == TrustLevel.Microsoft || !IsUserLocation(rec.ImagePath) || !FromInternet(rec.ImagePath, DateTime.UtcNow))
        {
            return;
        }

        _internetLaunches.Enqueue(new InternetLaunch(rec.ImagePath, rec.StartUtc));
        while (_internetLaunches.Count > 200 && _internetLaunches.TryDequeue(out _))
        {
        }
    }

    /// <summary>Venu d'Internet : marque du Web, téléchargé par un script, pièce jointe, ou né d'un moment à risque.</summary>
    internal bool FromInternet(string path, DateTime now) =>
        ScanEngine.HasInternetZone(path) || IsRecentDownload(path, out _) || Engine.Vigilance.Recall(path, now) is not null ||
        Vigilance.PathClue(path) is { Weight: >= Detective.DecisiveOrigin };

    /// <summary>Généalogie d'un fichier selon Vigilance (null si le cerveau est éteint).</summary>
    private Lineage? LineageOf(string? path) =>
        Engine.Settings.VigilanceBrain && !string.IsNullOrEmpty(path) ? Engine.Vigilance.Recall(path, DateTime.UtcNow) : null;

    /// <summary>
    /// Archive venue d'Internet qu'un programme d'extraction ouvre : désignée sur sa ligne de commande, ou, quand 7-Zip la reçoit
    /// du menu de l'Explorateur sans la nommer, la plus récente archive venue d'Internet du dossier où il extrait.
    /// </summary>
    private string? ArchiveArgument(string? commandLine)
    {
        if (string.IsNullOrEmpty(commandLine))
        {
            return null;
        }

        var now = DateTime.UtcNow;
        string? output = null;
        foreach (string raw in ToolAbuse.Split(commandLine).Skip(1).Take(60))
        {
            string arg = raw.Trim('"', '\'', ' ');
            if (arg.Length > 3 && arg[0] is '-' or '/' && arg[1] is 'o' or 'O' && output is null)
            {
                output = arg[2..].Trim('"', ' ');
                continue;
            }

            if (arg.Length >= 6 && arg[1] == ':' && arg[2] == '\\' && IsArchiveName(arg))
            {
                return File.Exists(arg) && FromInternet(arg, now) ? arg : null;
            }
        }

        if (output is not { Length: >= 4 } || output[1] != ':' || output[2] != '\\')
        {
            return null;
        }

        // « Extraire vers dossier\ » : l'archive porte le nom du dossier, à côté de lui ; « Extraire ici » : dans ce dossier.
        try
        {
            string folder = output.TrimEnd('\\');
            var candidates = new List<string>();
            foreach (string dir in new[] { folder, Path.GetDirectoryName(folder) }.OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (Directory.Exists(dir))
                {
                    candidates.AddRange(Directory.EnumerateFiles(dir).Take(500).Where(IsArchiveName));
                }
            }

            return candidates
                .Select(c => new FileInfo(c))
                .Where(f => now - f.LastWriteTimeUtc < TimeSpan.FromDays(1) || now - f.CreationTimeUtc < TimeSpan.FromDays(1))
                .OrderByDescending(f => Path.GetFileNameWithoutExtension(f.Name).Equals(Path.GetFileName(folder), StringComparison.OrdinalIgnoreCase))
                .ThenByDescending(f => f.LastWriteTimeUtc)
                .Select(f => f.FullName)
                .FirstOrDefault(c => FromInternet(c, now));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    internal static bool IsArchiveName(string path)
    {
        string ext = Path.GetExtension(path);
        return ArchiveExtensions.Contains(ext, StringComparer.OrdinalIgnoreCase) ||
               ext.Length == 4 && ext[1] is 'r' or 'R' && char.IsDigit(ext[2]) && char.IsDigit(ext[3]); // .r01, .r02…
    }

    /// <summary>Paquet MSI désigné sur la ligne de commande de msiexec (« /i paquet.msi », ou tout .msi en chemin complet).</summary>
    internal static string? PackageArgument(string? commandLine)
    {
        if (string.IsNullOrEmpty(commandLine))
        {
            return null;
        }

        foreach (string raw in ToolAbuse.Split(commandLine).Skip(1).Take(40))
        {
            string arg = raw.Trim('"', '\'', ' ');
            if (arg.Length >= 2 && arg[0] is '/' or '-' && arg.Length > 3 && arg[1] is 'i' or 'I' or 'p' or 'P' && arg.Contains(':'))
            {
                arg = arg[2..].Trim('"', ' '); // « /iC:\…\paquet.msi », forme rare mais acceptée par msiexec
            }

            if (arg.Length >= 7 && arg[1] == ':' && arg[2] == '\\' && arg.EndsWith(".msi", StringComparison.OrdinalIgnoreCase) && File.Exists(arg))
            {
                return arg;
            }
        }

        return null;
    }
}
