using System;

namespace Rempart.UI.Infrastructure;

/// <summary>
/// Intitulé du jour d'un événement, pour regrouper les listes chronologiques (« Aujourd'hui », « Hier »,
/// « Lundi 8 décembre », et l'année quand elle n'est pas l'année en cours).
/// </summary>
internal static class DayLabel
{
    public static string Of(DateTime utc)
    {
        var day = utc.ToLocalTime().Date;
        if (day == DateTime.Today)
        {
            return Loc.T("Aujourd'hui");
        }

        if (day == DateTime.Today.AddDays(-1))
        {
            return Loc.T("Hier");
        }

        bool thisYear = day.Year == DateTime.Today.Year;
        string format = Loc.IsEnglish ? (thisYear ? "dddd, MMMM d" : "dddd, MMMM d, yyyy") : (thisYear ? "dddd d MMMM" : "dddd d MMMM yyyy");
        string text = day.ToString(format, Loc.Culture);
        return char.ToUpper(text[0]) + text[1..];
    }
}
