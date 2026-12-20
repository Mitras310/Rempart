using System;

namespace Rempart.UI.Services;

/// <summary>
/// Heures de jour du mode Automatique, calculées d'après la date seule : le soleil se couche tôt en hiver et tard en été.
/// La position de l'ordinateur n'est ni demandée ni lue ; le calcul vaut pour une latitude moyenne (45° nord, ou 35° sud
/// quand le fuseau de Windows est à l'heure d'été en janvier). Une demi-heure d'écart n'a pas d'importance ici.
/// </summary>
public static class Daylight
{
    /// <summary>Lever et coucher approximatifs, en heure locale, arrondis à cinq minutes.</summary>
    public static (TimeSpan Sunrise, TimeSpan Sunset) HoursOf(DateTime localDate, TimeZoneInfo zone)
    {
        bool summerTime = zone.IsDaylightSavingTime(new DateTime(localDate.Year, localDate.Month, localDate.Day, 12, 0, 0, DateTimeKind.Unspecified));
        bool south = zone.SupportsDaylightSavingTime &&
                     zone.IsDaylightSavingTime(new DateTime(localDate.Year, 1, 15, 12, 0, 0, DateTimeKind.Unspecified));
        double latitude = (south ? -35 : 45) * Math.PI / 180;
        double declination = -23.44 * Math.PI / 180 * Math.Cos(2 * Math.PI / 365.0 * (localDate.DayOfYear + 10));
        double half = Math.Acos(Math.Clamp(-Math.Tan(latitude) * Math.Tan(declination), -1, 1)) * 12 / Math.PI; // en heures
        double noon = 12.6 + (summerTime ? 1 : 0);
        return (Round(noon - half), Round(noon + half));
    }

    public static bool IsDay(DateTime local, TimeZoneInfo zone)
    {
        var (sunrise, sunset) = HoursOf(local, zone);
        return local.TimeOfDay >= sunrise && local.TimeOfDay < sunset;
    }

    /// <summary>Temps restant avant le prochain lever ou coucher.</summary>
    public static TimeSpan UntilChange(DateTime local, TimeZoneInfo zone)
    {
        var (sunrise, sunset) = HoursOf(local, zone);
        var now = local.TimeOfDay;
        return now < sunrise ? sunrise - now : now < sunset ? sunset - now : TimeSpan.FromDays(1) - now + HoursOf(local.AddDays(1), zone).Sunrise;
    }

    private static TimeSpan Round(double hours) => TimeSpan.FromMinutes(Math.Round(hours * 12) * 5);
}
