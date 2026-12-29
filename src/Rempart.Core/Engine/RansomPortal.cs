using System.Text;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>
/// Programme qui porte l'adresse d'un site caché du réseau Tor (56 lettres suivies de « .onion ») et qui sait aussi agir sur les
/// sauvegardes automatiques de Windows, ou qui parle de fichiers chiffrés et de données publiées juste à côté de cette adresse. C'est la
/// marque d'un rançongiciel : le site où la victime doit payer, et les sauvegardes à effacer pour qu'elle n'ait pas d'autre choix (labo
/// du 29/12, n° 23 : seulement surveillé, son chiffrement attendait un ordre).
/// </summary>
public static class RansomPortal
{
    public const string RuleId = "PE.RANSOM.PORTAL";

    /// <summary>L'adresse et les sauvegardes, ou l'adresse et assez de mots de chantage autour d'elle.</summary>
    private const int Score = 65, MostBytes = 32 * 1024 * 1024, AddressLetters = 56, Around = 3000, FewestWords = 3, MostAddresses = 200;

    private static string U(string masked) => masked.Replace("{~}", "", StringComparison.Ordinal);

    private static readonly byte[] Narrow = Encoding.ASCII.GetBytes(U(".oni{~}on")), Wide = Encoding.Unicode.GetBytes(U(".oni{~}on"));

    private static readonly string Backups = U("VSS{~}API.DLL");

    /// <summary>Mots d'une demande de rançon. Un logiciel de protection de la vie privée peut en contenir un, pas trois ensemble.</summary>
    private static readonly string[] Words =
        new[] { "encry{~}pted", "decry{~}ptor", "ran{~}som", "sto{~}len", "your fi{~}les", "your da{~}ta", "your net{~}work", "nego{~}tiat", "bit{~}coin" }.Select(U).ToArray();

    public static ThreatFinding? Examine(PeInfo pe, ReadOnlySpan<byte> file)
    {
        if (pe.IsNativeDriver || file.Length > MostBytes)
        {
            return null;
        }

        bool backups = pe.ImportsByDll.Keys.Any(d => d.Equals(Backups, StringComparison.OrdinalIgnoreCase));
        foreach (bool wide in new[] { false, true })
        {
            byte[] mark = wide ? Wide : Narrow;
            int at = 0;
            for (int n = 0; n < MostAddresses; n++)
            {
                int next = file[at..].IndexOf(mark);
                if (next < 0)
                {
                    break;
                }

                at += next;
                if (IsAddress(file, at, wide ? 2 : 1) && (backups || Blackmail(file, at)))
                {
                    return new ThreatFinding(RuleId, "Rempart:Ransom/PaymentSite", ThreatCategory.Ransomware, Score, backups
                        ? "Ce programme porte l'adresse d'un site caché du réseau Tor et sait agir sur les sauvegardes de Windows : la marque d'un rançongiciel."
                        : "Ce programme porte l'adresse d'un site caché du réseau Tor, au milieu d'un texte de demande de rançon.");
                }

                at += mark.Length;
            }
        }

        return null;
    }

    /// <summary>Exactement 56 lettres minuscules et chiffres de 2 à 7 avant la marque, dont plusieurs chiffres : une vraie adresse, pas un exemple.</summary>
    private static bool IsAddress(ReadOnlySpan<byte> file, int mark, int step)
    {
        int digits = 0, length = 0;
        for (int i = mark - step; i >= 0 && length <= AddressLetters; i -= step, length++)
        {
            byte b = file[i];
            if (step == 2 && file[i + 1] != 0 || b is not (>= (byte)'a' and <= (byte)'z' or >= (byte)'2' and <= (byte)'7'))
            {
                break;
            }

            digits += b < (byte)'a' ? 1 : 0;
        }

        return length == AddressLetters && digits >= 3;
    }

    private static bool Blackmail(ReadOnlySpan<byte> file, int at)
    {
        int from = Math.Max(0, at - Around);
        string text = Encoding.Latin1.GetString(file[from..Math.Min(file.Length, at + Around)]).Replace("\0", "", StringComparison.Ordinal);
        return Words.Count(w => text.Contains(w, StringComparison.OrdinalIgnoreCase)) >= FewestWords;
    }
}
