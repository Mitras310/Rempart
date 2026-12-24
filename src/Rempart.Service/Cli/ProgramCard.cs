using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using Rempart.Core.Engine;

namespace Rempart.Service.Cli;

/// <summary>
/// Fiche détaillée d'un programme pour « --inspect » : de quoi comprendre, sans avoir le fichier sous la main, pourquoi un virus du labo
/// est passé. Du texte seulement : les adresses sont désamorcées, rien ne permet de reconstituer le programme.
/// </summary>
internal static partial class ProgramCard
{
    private const int MaxTexts = 60;

    public static void Print(string path, byte[] data)
    {
        try
        {
            using var stream = new MemoryStream(data, writable: false);
            if (PeAnalyzer.Parse(stream) is not { } pe)
            {
                return;
            }

            Console.WriteLine($"Programme : {(pe.Is64 ? "64" : "32")} bits, {(pe.IsDll ? "bibliothèque" : pe.IsGui ? "fenêtre" : "console")}, écrit avec {Language(data, pe)}, " +
                              $"date déclarée {DateTimeOffset.FromUnixTimeSeconds(pe.TimeDateStamp):yyyy-MM-dd}{(pe.ParseWarning is null ? "" : " · " + pe.ParseWarning)}");
            var version = FileVersionInfo.GetVersionInfo(path);
            Console.WriteLine($"  Se présente comme : {Shown(version.ProductName)} · {Shown(version.FileDescription)} · {Shown(version.CompanyName)} · nom d'origine {Shown(version.OriginalFilename)} · version {Shown(version.FileVersion)}");
            foreach (var s in pe.Sections.Take(16))
            {
                Console.WriteLine($"  Partie {Shown(s.Name),-10} {s.RawSize,12:N0} octets, désordre {s.Entropy:F1}{(s.IsExecutable ? ", exécutable" : "")}{(s.IsWritable ? ", modifiable" : "")}");
            }

            if (pe.OverlaySize > 0 && pe.OverlayOffset > 0 && pe.OverlayOffset < data.Length)
            {
                var start = data.AsSpan((int)pe.OverlayOffset, (int)Math.Min(24, data.Length - pe.OverlayOffset));
                Console.WriteLine($"  Collé après la fin : {pe.OverlaySize:N0} octets, désordre {pe.OverlayEntropy:F1}, commence par {Convert.ToHexString(start)} « {Shown(Encoding.Latin1.GetString(start))} »");
            }

            Console.WriteLine($"  Demande {pe.ImportCount} fonctions à Windows : " + string.Join(" ; ", pe.ImportsByDll.Take(24).Select(d => $"{Shown(d.Key)} ({d.Value.Count})")));
            var telling = pe.AllImports.Where(i => Telling().IsMatch(i)).Order().Take(50).ToList();
            if (telling.Count > 0)
            {
                Console.WriteLine("  Fonctions parlantes : " + string.Join(", ", telling.Select(t => Broken(Shown(t)))));
            }

            if (GoProgram.Read(data) is { } go)
            {
                Console.WriteLine($"  Fiche Go : {Defused(go.Program)} · {Defused(go.Module)} · briques : {Defused(string.Join(", ", go.Parts.Take(40)))}");
            }

            Certificate(path);
            foreach (string text in Texts(data).Take(MaxTexts))
            {
                Console.WriteLine("  Texte : " + Broken(Defused(text)));
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Console.WriteLine("Fiche du programme incomplète : " + ex.Message);
        }
    }

    private static void Certificate(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057 // seule façon de lire le certificat d'un programme signé
            using var certificate = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            Console.WriteLine($"  Certificat : {Shown(certificate.Subject, 200)} · délivré par {Shown(certificate.Issuer, 160)} · du {certificate.NotBefore:yyyy-MM-dd} au {certificate.NotAfter:yyyy-MM-dd} · " +
                              $"numéro {certificate.SerialNumber} · empreinte {certificate.GetCertHashString(HashAlgorithmName.SHA256)}");
        }
        catch (CryptographicException)
        {
            // programme non signé
        }
    }

    internal static string Language(byte[] data, PeInfo pe)
    {
        bool Has(string text) => data.AsSpan().IndexOf(Encoding.ASCII.GetBytes(text)) >= 0;
        return pe.IsDotNet ? ".NET"
            : GoProgram.Read(data) is not null || Has("Go build ID: ") || Has("runtime.goexit") ? "Go"
            : Has("/rustc/") || Has("cargo\\registry") ? "Rust"
            : Has("_MEIPASS") || Has("PyInstaller") ? "Python (PyInstaller)"
            : Has("NUITKA") || Has("nuitka") ? "Python (Nuitka)"
            : Has("electron.asar") || Has("node.dll") ? "Electron ou Node"
            : Has("Nullsoft") ? "NSIS (installateur)"
            : Has("Inno Setup") ? "Inno Setup (installateur)"
            : Has("FlutterDesktop") ? "Flutter"
            : Has("AutoIt") ? "AutoIt"
            : Has("Embarcadero") || Has("Borland") ? "Delphi"
            : Has("MSVCP") || Has("VCRUNTIME") || Has("Microsoft Visual C++") ? "C++ (Microsoft)"
            : Has("mingw") || Has("GCC: (") ? "C ou C++ (GCC)"
            : "un langage non reconnu";
    }

    /// <summary>Textes qui disent ce que fait le programme : adresses, chemins, commandes, messages. Les plus parlants d'abord.</summary>
    internal static IEnumerable<string> Texts(byte[] data)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var found = new List<(int Rank, string Text)>();
        foreach (var (encoding, step) in new[] { (Encoding.Latin1, 1), (Encoding.Unicode, 2) })
        {
            string all = encoding.GetString(data, 0, Math.Min(data.Length, 32 * 1024 * 1024) / step * step);
            foreach (Match m in Readable().Matches(all))
            {
                // Certains langages (Go) collent tous leurs textes bout à bout : seule la partie parlante est montrée, avec ce qui l'entoure.
                var (rank, hit) = Address().Match(m.Value) is { Success: true } a ? (0, a) : Debug().Match(m.Value) is { Success: true } d ? (1, d)
                    : Command().Match(m.Value) is { Success: true } c ? (2, c) : (-1, Match.Empty);
                int from = Math.Max(0, hit.Index - 40);
                string text = m.Value.Length <= 160 ? m.Value : m.Value.Substring(from, Math.Min(160, m.Value.Length - from));
                if (rank >= 0 && !Ordinary().IsMatch(text) && seen.Add(text) && found.Count(f => f.Rank == rank) < MaxTexts / 3)
                {
                    found.Add((rank, text));
                }
            }
        }

        return found.OrderBy(f => f.Rank).Select(f => f.Text);
    }

    private static string Shown(string? text, int max = 80)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return "(rien)";
        }

        string flat = new(text.Select(c => char.IsControl(c) ? ' ' : c).ToArray());
        return flat.Length <= max ? flat.Trim() : flat[..max].Trim() + "…";
    }

    private static string Defused(string text) =>
        Shown(text, 1200).Replace("http", "hxxp", StringComparison.OrdinalIgnoreCase).Replace("://", "[:]//", StringComparison.Ordinal).Replace(".", "[.]", StringComparison.Ordinal);

    /// <summary>Mots séparés par un point médian : le rapport ne contient aucun nom d'attaque entier, sinon un antivirus le retirerait.</summary>
    private static string Broken(string text) => LongWord().Replace(text, m => m.Value[..4] + "·" + m.Value[4..]);

    [GeneratedRegex(@"[A-Za-z]{9,}", RegexOptions.CultureInvariant)]
    private static partial Regex LongWord();

    [GeneratedRegex(@"[\x20-\x7e]{8,400}", RegexOptions.CultureInvariant)]
    private static partial Regex Readable();

    [GeneratedRegex(@"\b(?:https?|wss?|ftp|tcp|udp)://[^\s]{4,}|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{2,5})\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Address();

    [GeneratedRegex(@"\.pdb\b|\\Users\\|/home/|/root/|\.go\b.*main|main\.[A-Za-z]{3,}", RegexOptions.CultureInvariant)]
    private static partial Regex Debug();

    [GeneratedRegex(@"\.(?:exe|dll|bat|cmd|ps1|vbs|js|dat|bin|tmp)\b|\\(?:AppData|Temp|ProgramData|Software|CurrentVersion)\\|%[A-Z]{4,}%|User-Agent|--[a-z][a-z-]{5,}|[Pp]assword|[Cc]ookie", RegexOptions.CultureInvariant)]
    private static partial Regex Command();

    [GeneratedRegex(@"^runtime\.|/go/pkg/mod/|/usr/local/go/|/hostedtoolcache/|schemas\.(?:microsoft|xmlsoap)|www\.w3\.org|digicert|sectigo|globalsign|verisign|usertrust|microsoft\.com/pki|crl\.|ocsp\.|aka\.ms|go\.microsoft\.com", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Ordinary();

    [GeneratedRegex(@"^(?:Nt|Zw|Rtl|Virtual|Write|Read|Create|Open|Set|Get|Suspend|Resume|Queue|Load|Map|Crypt|BCrypt|Internet|Http|WinHttp|Url|WSA|Reg|Shell|Win|Adjust|Lookup|Enum|Process|Thread|Mini|Is|Check|Bit|Screen|Clip)\w*(?:Process|Thread|Memory|Protect|Alloc|Library|Section|View|Hook|State|Token|Privilege|Debugger|Snapshot|Clipboard|Blt|Service|Crypt|Request|Url|File|Execute|Exec|Value|Context|Shutdown)\w*$", RegexOptions.CultureInvariant)]
    private static partial Regex Telling();
}
