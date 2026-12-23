using System.Diagnostics;

namespace Rempart.Core.Util;

/// <summary>
/// Heure qui n'avance qu'à la vitesse du temps réel. L'heure de Windows peut être corrigée pendant qu'on mesure (mise à l'heure,
/// machine virtuelle restaurée) : huit secondes y deviennent cinq, et un rythme régulier ne l'est plus. À utiliser pour les durées
/// et les rythmes, jamais pour dater un événement du journal.
/// </summary>
public static class SteadyClock
{
    private static readonly DateTime Origin = DateTime.UtcNow;
    private static readonly long Start = Stopwatch.GetTimestamp();

    public static DateTime UtcNow => Origin + Stopwatch.GetElapsedTime(Start);
}
