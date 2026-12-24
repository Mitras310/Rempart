using System.IO.Compression;
using Rempart.Core.Models;

namespace Rempart.Core.Engine.Containers;

/// <summary>Un fichier rangé dans une « boîte » : archive, image disque, installateur.</summary>
public sealed class ContainerEntry(string fullName, long length, Func<byte[]> read)
{
    /// <summary>Chemin dans la boîte (séparateur « / »).</summary>
    public string FullName { get; } = fullName;

    public string Name => FullName[(FullName.LastIndexOf('/') + 1)..];

    public long Length { get; } = length;

    /// <summary>Place occupée dans la boîte (0 : inconnue). Un gros fichier presque sans place n'est que du vide.</summary>
    public long Packed { get; init; }

    /// <summary>Contenu complet. Peut lever une exception (données abîmées, mot de passe, méthode inconnue).</summary>
    public byte[] Read() => read();
}

/// <summary>Boîte ouverte : ses fichiers, lus à la demande.</summary>
public interface IContainer : IDisposable
{
    /// <summary>« zip », « iso », « udf », « msi », « cab ».</summary>
    string Format { get; }

    IEnumerable<ContainerEntry> Entries { get; }
}

/// <summary>Commande qu'une boîte fait lancer (action personnalisée d'un installateur), à juger comme un lancement.</summary>
public sealed record ContainerCommand(string Origin, string Image, string CommandLine);

/// <summary>Boîte qui fait lancer des commandes en plus de contenir des fichiers.</summary>
public interface ICommandContainer
{
    IReadOnlyList<ContainerCommand> Commands { get; }

    /// <summary>Ce que la boîte inscrit au démarrage de Windows (clé Run, dossier Démarrage).</summary>
    IReadOnlyList<ContainerCommand> AutoStarts => [];
}

/// <summary>Reconnaît et ouvre les boîtes que Windows ouvre d'un double-clic (ou que msiexec installe).</summary>
public static class ContainerReader
{
    /// <summary>Plus gros contenu décompressé gardé en mémoire d'un coup (dossier de cabinet, flux d'installateur).</summary>
    internal const int MaxBlobBytes = 160 * 1024 * 1024;

    /// <summary>Vrai si ce début de fichier peut être une boîte que Rempart sait ouvrir.</summary>
    public static bool MightBeContainer(ReadOnlySpan<byte> head, FileKind kind) =>
        (kind & FileKind.Archive) != 0 || kind == FileKind.DiskImage || CompoundFile.HasSignature(head) || CabContainer.HasSignature(head);

    /// <summary>Ouvre la boîte (le flux doit permettre de se déplacer), ou null si le format n'est pas reconnu.</summary>
    public static IContainer? Open(Stream stream)
    {
        Span<byte> head = stackalloc byte[8];
        stream.Position = 0;
        int read = stream.ReadAtLeast(head, head.Length, throwOnEndOfStream: false);
        head = head[..read];
        stream.Position = 0;

        if (head.Length >= 4 && head[0] == 'P' && head[1] == 'K' && head[2] == 3 && head[3] == 4)
        {
            return new ZipContainer(new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true));
        }

        if (CabContainer.HasSignature(head))
        {
            return CabContainer.Open(stream, "");
        }

        if (head.Length >= 2 && head[0] == 'M' && head[1] == 'Z')
        {
            return InnoContainer.Open(stream);
        }

        if (CompoundFile.HasSignature(head))
        {
            var cfb = CompoundFile.Open(stream);
            if (cfb is null)
            {
                return null;
            }

            if (MsiContainer.IsInstaller(cfb))
            {
                return new MsiContainer(cfb);
            }

            // Ancien document Office (.doc, .xls, .ppt) : le code source de ses macros, en un seul texte.
            string macros = MacroText(Vba.Extract(cfb));
            return macros.Length > 0 ? new MacroContainer(macros) : null;
        }

        return DiscImage.Open(stream);
    }

    /// <summary>
    /// Code source des macros d'un projet VBA (flux vbaProject.bin d'un document Office récent, ou fichier composé),
    /// tous modules réunis — une règle peut avoir besoin de deux modules (ouverture automatique ici, commande là).
    /// </summary>
    public static string MacroSource(byte[] project)
    {
        try
        {
            using var ms = new MemoryStream(project, writable: false);
            return CompoundFile.Open(ms) is { } cfb ? MacroText(Vba.Extract(cfb)) : "";
        }
        catch (Exception)
        {
            // projet abîmé ou piégé : le document reste jugé sur ses octets bruts
            return "";
        }
    }

    private static string MacroText(List<(string Module, string Source)> modules) =>
        string.Concat(modules.Select(m => "' --- " + m.Module + "\n" + m.Source + "\n"));

    /// <summary>
    /// Contrôle des décodeurs sur des exemples publiés (spécification [MS-OVBA] 3.2) : (libellé, réussi, détail).
    /// </summary>
    public static IEnumerable<(string Label, bool Ok, string Detail)> SelfTest()
    {
        var vectors = new (string Label, string Hex, string Text)[]
        {
            ("Macros VBA : morceau non compressé", "01 19 B0 00 61 62 63 64 65 66 67 68 00 69 6A 6B 6C 6D 6E 6F 70 00 71 72 73 74 75 76 2E",
                "abcdefghijklmnopqrstuv."),
            ("Macros VBA : compression normale",
                "01 2F B0 00 23 61 61 61 62 63 64 65 82 66 00 70 61 67 68 69 6A 01 38 08 61 6B 6C 00 30 6D 6E 6F 70 06 71 02 70 04 10 72 73 74 75 76 10 77 78 79 7A 00 3C",
                "#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa"),
            // Un littéral puis un seul renvoi de 72 octets (jeton 0x0045 : longueur 69 + 3, distance 1).
            ("Macros VBA : compression maximale", "01 03 B0 02 61 45 00", new string('a', 73)),
        };
        foreach (var (label, hex, text) in vectors)
        {
            string got;
            try
            {
                got = System.Text.Encoding.Latin1.GetString(Vba.Decompress(Convert.FromHexString(hex.Replace(" ", ""))));
            }
            catch (InvalidDataException ex)
            {
                got = "erreur : " + ex.Message;
            }

            yield return (label, got == text, got);
        }
    }

    /// <summary>Moteur d'une version connue d'Inno Setup, à l'octet près (images et textes de l'éditeur mis à part).</summary>
    public static bool IsKnownInstallerEngine(Stream stream) => InnoContainer.IsKnownEngine(stream);

    /// <summary>Outil du labo : tout ce qui est lu dans un installateur Inno Setup, sauf le contenu des fichiers. Null : ce n'en est pas un.</summary>
    public static (string Version, string Loader, string Engine, bool Genuine, bool Complete, bool Closed, int Files, List<string> Failures, IReadOnlyList<ContainerCommand> Commands,
        IReadOnlyList<ContainerCommand> AutoStarts, IReadOnlyList<string> Code, List<string> Names)? InnoCard(Stream stream)
    {
        if (Open(stream) is not InnoContainer box)
        {
            return null;
        }

        var failures = new List<string>();
        var names = new List<string>();
        foreach (var entry in box.Entries)
        {
            names.Add(entry.FullName);
            try
            {
                entry.Read();
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                failures.Add($"{entry.FullName} : {ex.Message}");
            }
        }

        return (box.Version, box.LoaderCode, box.EngineCode, box.Genuine, box.Complete, box.Closed, box.FileCount, failures, box.Commands, box.AutoStarts, box.CodeTexts, names);
    }

    /// <summary>Essais automatiques : décompresse un échantillon LZMA ou LZMA2, propriétés en tête comme dans un installateur.</summary>
    public static byte[] LzmaSample(byte[] sample, bool two, int length)
    {
        using var stream = new MemoryStream(sample, writable: false);
        var reader = two ? Lzma.Two(buffer => stream.Read(buffer), length) : Lzma.One(buffer => stream.Read(buffer), length);
        byte[] output = new byte[length];
        for (int done = 0; done < length;)
        {
            int read = reader.Read(output.AsSpan(done));
            if (read <= 0)
            {
                throw new EndOfStreamException();
            }

            done += read;
        }

        return output;
    }

    /// <summary>Outil du labo : flux bruts d'un fichier composé (.msi), noms décodés, pour comparer avec les outils de Windows.</summary>
    public static IEnumerable<(string Name, byte[] Data)> RawStreams(Stream stream)
    {
        var cfb = CompoundFile.Open(stream) ?? throw new InvalidDataException("pas un fichier composé");
        foreach (var e in cfb.Entries.Where(e => e.Type == 2 && e.Size <= MaxBlobBytes))
        {
            yield return (MsiContainer.DecodeName(e.Name), cfb.Read(e, MaxBlobBytes));
        }
    }

    /// <summary>Lit exactement <paramref name="count"/> octets à <paramref name="offset"/> (tableau plus court en fin de fichier).</summary>
    internal static byte[] ReadAt(Stream stream, long offset, int count)
    {
        if (offset < 0 || count < 0 || offset >= stream.Length)
        {
            return [];
        }

        count = (int)Math.Min(count, stream.Length - offset);
        var data = new byte[count];
        stream.Position = offset;
        stream.ReadExactly(data);
        return data;
    }
}

/// <summary>Macros d'un ancien document Office : une seule entrée, le code source de tous les modules.</summary>
internal sealed class MacroContainer(string source) : IContainer
{
    public const string EntryName = "VBA/macros.bas";

    public string Format => "ole";

    public IEnumerable<ContainerEntry> Entries
    {
        get
        {
            byte[] data = System.Text.Encoding.Latin1.GetBytes(source);
            yield return new ContainerEntry(EntryName, data.Length, () => data);
        }
    }

    public void Dispose()
    {
    }
}

/// <summary>Archive .zip (et documents Office, qui en sont).</summary>
internal sealed class ZipContainer(ZipArchive zip) : IContainer
{
    public string Format => "zip";

    public IEnumerable<ContainerEntry> Entries
    {
        get
        {
            foreach (var entry in zip.Entries)
            {
                if (string.IsNullOrEmpty(entry.Name) || entry.Length == 0)
                {
                    continue;
                }

                yield return new ContainerEntry(entry.FullName.Replace('\\', '/'), entry.Length, () =>
                {
                    using var es = entry.Open();
                    using var ms = new MemoryStream((int)Math.Min(entry.Length, int.MaxValue));
                    es.CopyTo(ms);
                    // Tampon de taille exacte : pas de seconde copie (jusqu'à 64 Mo par entrée).
                    return ms.Length == ms.Capacity ? ms.GetBuffer() : ms.ToArray();
                }) { Packed = entry.CompressedLength };
            }
        }
    }

    public void Dispose() => zip.Dispose();
}
