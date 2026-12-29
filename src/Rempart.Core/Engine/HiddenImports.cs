using System.Text;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>
/// Programme qui cache ce qu'il demande à Windows : il n'annonce qu'une poignée de fonctions banales, sans aucune de celles qui servent à en
/// charger d'autres, mais il nomme dans ses textes des bibliothèques de Windows qu'il n'annonce pas (Internet, chiffrement…). Il va donc les
/// chercher lui-même en mémoire, comme un code injecté (labo du 29/12 : un mineur de 40 Ko, quatre fonctions annoncées).
/// <para>
/// Mesuré le 29/12 : aucun des 1 100 programmes sains récents ni des 2 800 programmes installés sur un PC de tous les jours n'est fait ainsi ;
/// trois seulement annoncent aussi peu de fonctions sans pouvoir en charger d'autres, et aucun de ces trois ne nomme d'autre bibliothèque.
/// </para>
/// </summary>
public static class HiddenImports
{
    public const string RuleId = "PE.IMPORTS.HIDDEN";

    private const int Score = 35, MostFunctions = 12, FewestNames = 2, MostBytes = 8 * 1024 * 1024;

    private static readonly string[] Loaders = { "LoadLibrary", "GetProcAddress", "GetModuleHandle", "LdrLoadDll", "LdrGetProcedureAddress", "LdrGetDllHandle" };

    /// <summary>Bibliothèques toujours présentes : les seules annoncées par un programme de ce genre.</summary>
    private static readonly string[] Basics = { "kernel32.dll", "ntdll.dll", "kernelbase.dll" };

    private static readonly string[] Libraries =
    {
        "ntdll.dll", "kernelbase.dll", "winhttp.dll", "wininet.dll", "ws2_32.dll", "bcrypt.dll", "crypt32.dll", "advapi32.dll", "user32.dll",
        "msvcrt.dll", "shell32.dll", "ole32.dll", "iphlpapi.dll", "dnsapi.dll", "psapi.dll", "urlmon.dll", "wtsapi32.dll", "ncrypt.dll", "secur32.dll"
    };

    public static ThreatFinding? Examine(PeInfo pe, ReadOnlySpan<byte> file)
    {
        if (pe.IsDll || pe.IsDotNet || pe.IsNativeDriver || pe.ImportCount is 0 or > MostFunctions || file.Length > MostBytes ||
            pe.ImportsByDll.Keys.Any(d => !Basics.Contains(d, StringComparer.OrdinalIgnoreCase)) ||
            pe.AllImports.Any(f => Loaders.Any(l => f.StartsWith(l, StringComparison.OrdinalIgnoreCase))))
        {
            return null;
        }

        // Une seule lecture en minuscules, puis chaque nom, écrit sur un ou deux octets par lettre.
        byte[] lower = file.ToArray();
        foreach (ref byte b in lower.AsSpan())
        {
            b = b is >= (byte)'A' and <= (byte)'Z' ? (byte)(b | 0x20) : b;
        }

        var named = Libraries.Where(l => !pe.ImportsByDll.ContainsKey(l) &&
            (lower.AsSpan().IndexOf(Encoding.ASCII.GetBytes(l)) >= 0 || lower.AsSpan().IndexOf(Encoding.Unicode.GetBytes(l)) >= 0)).ToList();
        return named.Count < FewestNames ? null : new ThreatFinding(RuleId, "Rempart:Heur/HiddenImports", ThreatCategory.Trojan, Score,
            "Ce programme n'annonce presque aucune fonction, mais va en chercher d'autres en cachette dans Windows : une ruse pour échapper à l'analyse.");
    }
}
