using System.Text;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Ml;
using Rempart.Core.Models;

namespace Rempart.Service.Cli;

/// <summary>
/// Fausses alertes corrigées, avec à chaque fois la contre-épreuve : la vraie menace voisine reste vue.
/// </summary>
internal static class FalseAlertTests
{
    private static string S(params string[] parts) => string.Concat(parts);

    public static void Run(ScanEngine engine, Action<string, bool, string> truth)
    {
        string dump = S("MiniDump", "WriteDump"), target = S("ls", "ass");

        // Moteur de jeu Unreal : « No Levels Associated » contient, par hasard, le nom du programme qui garde les mots de passe.
        bool Seen(string text, FileKind kind, Encoding encoding, int block = int.MaxValue)
        {
            var state = engine.Rules.NewState();
            byte[] data = encoding.GetBytes(text);
            for (int i = 0; i < data.Length; i += Math.Min(block, data.Length))
            {
                engine.Rules.Feed(state, data.AsSpan(i, Math.Min(block, data.Length - i)));
            }

            return engine.Rules.Evaluate(state, kind).Any(f => f.RuleId is "CRED.LSASS.API" or "CRED.LSASS.TOOL");
        }

        string game = dump + "\0LevelStreamingVolume\0NoLevelsAssociated\0EditorToolsAssets\0NoLevelsAssociated\0";
        var encodings = new[] { Encoding.UTF8, Encoding.Unicode };
        truth("Fausse alerte : jeu fait avec Unreal (« levels associated »)",
            encodings.All(e => !Seen(game, FileKind.PE, e) && !Seen(game, FileKind.PE, e, 7)),
            "mots anglais ordinaires, en un ou deux octets par lettre, même coupés entre deux lectures");
        truth("Contre-épreuve : le vrai nom, seul ou caché au milieu de ces mots",
            encodings.All(e => Seen(game + target + ".exe\0", FileKind.PE, e) && Seen(dump + "\0" + target + "\0", FileKind.PE, e, 5) &&
                               Seen(target + "Handle\0" + game, FileKind.PE, e) && Seen(dump + "\0find" + target + "\0", FileKind.PE, e)),
            "une seule vraie mention suffit, comme avant");
        truth("Contre-épreuve : script de vidage", Seen(S("proc", "dump") + " -ma " + target + ".exe out.dmp", FileKind.Script, Encoding.UTF8) &&
                                                  !Seen(S("proc", "dump") + " \"tools assets\" toolsassets levelsassociated", FileKind.Script, Encoding.UTF8),
            "la commande est vue, les mots ordinaires non");

        // Programmes officiels reconnus à leur empreinte exacte.
        const string official = "75e06ac5b7c1adb01ab994633466685e3dcef31d635eba1734fe16c7893ffe12";
        truth("Programme officiel : empreinte exacte seulement", KnownPrograms.IsOfficial(official) && KnownPrograms.IsOfficial(official.ToUpperInvariant()) &&
              !KnownPrograms.IsOfficial("8" + official[1..]) && !KnownPrograms.IsOfficial(null) && !KnownPrograms.IsOfficial(""),
            "un caractère changé : le modèle juge de nouveau");
    }
}
