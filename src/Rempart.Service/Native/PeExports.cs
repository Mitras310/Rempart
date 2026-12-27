using System.Text;

namespace Rempart.Service.Native;

/// <summary>
/// Lecture des noms exportés par un programme Windows (PE), directement dans le fichier : seuls l'en-tête, la table des
/// sections et la table d'exportation sont lus (quelques Ko), même pour un .exe de 80 Mo.
/// </summary>
internal static class PeExports
{
    private const int MaxNames = 8192;

    /// <summary>Nombre de noms de <paramref name="wanted"/> exportés par le fichier (0 si illisible ou sans exportation).</summary>
    public static int CountMatches(string path, IReadOnlyCollection<string> wanted)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var br = new BinaryReader(fs);
            var names = ReadNames(fs, br);
            return wanted.Count(names.ContainsKey);
        }
        catch
        {
            return 0;
        }
    }

    /// <summary>Place d'une fonction exportée, comptée depuis le début du fichier en mémoire (null si illisible ou absente).</summary>
    public static uint? AddressOf(string path, string name)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var br = new BinaryReader(fs);
            return ReadNames(fs, br).TryGetValue(name, out uint rva) && rva != 0 ? rva : null;
        }
        catch
        {
            return null;
        }
    }

    private static Dictionary<string, uint> ReadNames(FileStream fs, BinaryReader br)
    {
        var result = new Dictionary<string, uint>(StringComparer.Ordinal);
        if (fs.Length < 0x40)
        {
            return result;
        }

        fs.Position = 0;
        if (br.ReadUInt16() != 0x5A4D) // « MZ »
        {
            return result;
        }

        fs.Position = 0x3C;
        long pe = br.ReadInt32();
        if (pe <= 0 || pe + 24 > fs.Length)
        {
            return result;
        }

        fs.Position = pe;
        if (br.ReadUInt32() != 0x00004550) // « PE\0\0 »
        {
            return result;
        }

        fs.Position = pe + 6;
        int sections = br.ReadUInt16();
        fs.Position = pe + 20;
        int optionalSize = br.ReadUInt16();
        long optional = pe + 24;
        fs.Position = optional;
        ushort magic = br.ReadUInt16();
        long directories = magic switch { 0x20B => optional + 112, 0x10B => optional + 96, _ => -1 };
        if (directories < 0 || directories + 8 > fs.Length)
        {
            return result;
        }

        fs.Position = directories;
        uint exportRva = br.ReadUInt32();
        uint exportSize = br.ReadUInt32();
        if (exportRva == 0 || exportSize == 0)
        {
            return result;
        }

        long sectionTable = optional + optionalSize;
        var map = new List<(uint Va, uint Size, uint Raw)>(sections);
        for (int i = 0; i < sections && i < 96; i++)
        {
            fs.Position = sectionTable + i * 40 + 8;
            uint virtualSize = br.ReadUInt32();
            uint va = br.ReadUInt32();
            uint rawSize = br.ReadUInt32();
            uint raw = br.ReadUInt32();
            map.Add((va, Math.Max(virtualSize, rawSize), raw));
        }

        long ToOffset(uint rva)
        {
            foreach (var (va, size, raw) in map)
            {
                if (rva >= va && rva < va + size)
                {
                    return raw + (rva - va);
                }
            }

            return -1;
        }

        long dir = ToOffset(exportRva);
        if (dir < 0 || dir + 40 > fs.Length)
        {
            return result;
        }

        fs.Position = dir + 24;
        int count = (int)Math.Min(br.ReadUInt32(), MaxNames);
        fs.Position = dir + 28;
        long functions = ToOffset(br.ReadUInt32());
        long namesTable = ToOffset(br.ReadUInt32());
        long ordinals = ToOffset(br.ReadUInt32());
        if (namesTable < 0)
        {
            return result;
        }

        var bytes = new List<byte>(64);
        for (int i = 0; i < count; i++)
        {
            fs.Position = namesTable + i * 4L;
            long name = ToOffset(br.ReadUInt32());
            if (name < 0 || name >= fs.Length)
            {
                continue;
            }

            fs.Position = name;
            bytes.Clear();
            for (int b; bytes.Count < 256 && (b = fs.ReadByte()) > 0;)
            {
                bytes.Add((byte)b);
            }

            uint rva = 0;
            if (functions >= 0 && ordinals >= 0 && ordinals + i * 2L + 2 <= fs.Length)
            {
                fs.Position = ordinals + i * 2L;
                long function = functions + br.ReadUInt16() * 4L;
                if (function + 4 <= fs.Length)
                {
                    fs.Position = function;
                    rva = br.ReadUInt32();
                }
            }

            result[Encoding.ASCII.GetString(bytes.ToArray())] = rva;
        }

        return result;
    }
}
