using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>Identification du type réel d'un contenu (signature binaire d'abord, extension ensuite).</summary>
public static class FileTypeDetector
{
    /// <summary>Extensions surveillées par la protection temps réel et les analyses.</summary>
    public static readonly HashSet<string> InterestingExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".msi", ".msp", ".msc", ".drv", ".efi",
        ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".mjs", ".cjs", ".wsf", ".wsh", ".hta", ".bat", ".cmd", ".sct",
        ".lnk", ".url", ".reg", ".inf", ".jar", ".zip", ".iso", ".img", ".vhd", ".vhdx", ".appx", ".msix", ".appxbundle",
        ".msixbundle", ".doc", ".docm", ".docx", ".dot", ".dotm", ".xls", ".xlsm", ".xlsx", ".xlsb", ".xlam", ".xla",
        ".ppt", ".pptm", ".pptx", ".ppam", ".rtf", ".pdf", ".one", ".html", ".htm", ".svg", ".chm", ".xll", ".wll",
        ".application", ".gadget", ".settingcontent-ms", ".library-ms", ".searchconnector-ms",
        ".rdp", ".wsb", ".appinstaller", ".iqy", ".slk", ".scf", ".theme"
    };

    public static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
        ".js", ".jse", ".wsf", ".hta", ".lnk", ".jar", ".msc", ".xll", ".application", ".appx", ".msix"
    };

    public static readonly HashSet<string> OfficeOpenXmlExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xltx", ".xltm", ".xlsb", ".xlam", ".pptx", ".pptm", ".potm", ".ppam", ".ppsm"
    };

    public static bool IsInteresting(string path) => InterestingExtensions.Contains(Path.GetExtension(path));

    public static FileKind Detect(ReadOnlySpan<byte> head, string extension, out bool isOfficeOpenXml)
    {
        isOfficeOpenXml = false;
        string ext = extension.ToLowerInvariant();

        if (head.Length >= 2 && head[0] == 'M' && head[1] == 'Z')
        {
            return FileKind.PE;
        }

        if (head.Length >= 4 && head[0] == 'P' && head[1] == 'K' && head[2] == 3 && head[3] == 4)
        {
            if (OfficeOpenXmlExtensions.Contains(ext))
            {
                isOfficeOpenXml = true;
                return FileKind.Document | FileKind.Archive;
            }

            return FileKind.Archive;
        }

        // Cabinet Microsoft (.cab, .msu…)
        if (head.Length >= 8 && head[0] == 'M' && head[1] == 'S' && head[2] == 'C' && head[3] == 'F' && head[4] == 0 && head[5] == 0 &&
            head[6] == 0 && head[7] == 0)
        {
            return FileKind.Archive;
        }

        if (head.Length >= 8 && head[0] == 0xD0 && head[1] == 0xCF && head[2] == 0x11 && head[3] == 0xE0 &&
            head[4] == 0xA1 && head[5] == 0xB1 && head[6] == 0x1A && head[7] == 0xE1)
        {
            return FileKind.Document;
        }

        if (head.Length >= 4 && head[0] == '%' && head[1] == 'P' && head[2] == 'D' && head[3] == 'F')
        {
            return FileKind.Document;
        }

        if (head.Length >= 5 && head[0] == '{' && head[1] == '\\' && head[2] == 'r' && head[3] == 't' && head[4] == 'f')
        {
            return FileKind.Document;
        }

        if (head.Length >= 8 && head[0] == 0x4C && head[1] == 0 && head[2] == 0 && head[3] == 0 && head[4] == 0x01 &&
            head[5] == 0x14 && head[6] == 0x02 && head[7] == 0)
        {
            return FileKind.Shortcut;
        }

        if (head.Length >= 0x8006 && head[0x8001] == 'C' && head[0x8002] == 'D' && head[0x8003] == '0' && head[0x8004] == '0' &&
            head[0x8005] == '1')
        {
            return FileKind.DiskImage;
        }

        // Image UDF seule (sans arborescence ISO 9660) : Windows la monte aussi.
        if (head.Length >= 0x8006 && head[0x8001] == 'B' && head[0x8002] == 'E' && head[0x8003] == 'A' && head[0x8004] == '0' &&
            head[0x8005] == '1')
        {
            return FileKind.DiskImage;
        }

        if (ext is ".iso" or ".img" or ".vhd" or ".vhdx")
        {
            return FileKind.DiskImage;
        }

        if (ext == ".one")
        {
            return FileKind.Document;
        }

        if (ext is ".html" or ".htm" or ".svg" or ".xhtml" or ".mht" or ".mhtml")
        {
            return FileKind.Script | FileKind.Html;
        }

        if (ScriptAnalyzer.IsScriptExtension(ext))
        {
            return FileKind.Script;
        }

        if (ext is ".txt" or ".log" or ".csv" or ".xml" or ".json" or ".ini" or ".cfg")
        {
            return FileKind.Text;
        }

        return LooksLikeText(head) ? FileKind.Text : FileKind.Unknown;
    }

    /// <summary>
    /// Texte destiné à être LU (notes, rapports, journaux, tableaux) : jamais exécuté par Windows. Les règles de script et
    /// YARA n'y ont pas de sens (un rapport d'incident ou le journal de Rempart citent des commandes d'attaque).
    /// </summary>
    public static bool IsReadableText(string? extension) =>
        extension?.ToLowerInvariant() is ".txt" or ".log" or ".jsonl" or ".csv" or ".md";

    private static bool LooksLikeText(ReadOnlySpan<byte> head)
    {
        if (head.IsEmpty)
        {
            return false;
        }

        int sample = Math.Min(head.Length, 2048);
        int control = 0;
        for (int i = 0; i < sample; i++)
        {
            byte b = head[i];
            if (b < 0x09 || (b > 0x0D && b < 0x20))
            {
                control++;
            }
        }

        return control < sample / 50;
    }
}
