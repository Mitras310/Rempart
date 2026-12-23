using Rempart.Core.Engine;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Native;

namespace Rempart.Service.Ipc;

/// <summary>
/// La fenêtre de Rempart est-elle restée elle-même ? Un virus du même utilisateur peut tenter d'y faire charger sa bibliothèque (greffon
/// de mesure de .NET, crochet) pour donner des ordres au service. Tout ce qui y est chargé doit venir de Rempart, de Windows, d'un
/// logiciel installé, ou porter une signature reconnue.
/// </summary>
internal static class ClientIntegrity
{
    /// <summary>Première bibliothèque étrangère chargée dans ce processus, ou null.</summary>
    public static string? Foreign(int pid, TrustVerifier trust)
    {
        foreach (string native in MemoryInspector.ImageFiles(pid))
        {
            string path = NtPathConverter.ToDosPath(native);
            if (path.Length > 3 && path[1] == ':' && IsForeign(path, trust))
            {
                return path;
            }
        }

        return null;
    }

    internal static bool IsForeign(string path, TrustVerifier trust) =>
        !path.StartsWith(RempartPaths.InstallDirectory + "\\", StringComparison.OrdinalIgnoreCase) &&
        ScanEngine.GetLocationTrust(path) == ScanEngine.LocationTrust.None &&
        trust.Verify(path).Level is not (TrustLevel.Microsoft or TrustLevel.Signed);
}
