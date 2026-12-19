namespace Rempart.Service.Core;

/// <summary>
/// Mémoire à durée limitée. Le service tourne des semaines : une liste « déjà vu à telle heure » ne doit garder que ce qui sert
/// encore, sinon elle grossit sans fin.
/// </summary>
public static class Forgetting
{
    /// <summary>Retire ce qui est plus vieux que <paramref name="age"/>, seulement quand la liste dépasse <paramref name="above"/> éléments.</summary>
    /// <returns>Nombre d'éléments oubliés.</returns>
    public static int ForgetOld<TKey>(this ICollection<KeyValuePair<TKey, DateTime>> seen, TimeSpan age, int above = 1_000) where TKey : notnull
    {
        if (seen.Count <= above)
        {
            return 0;
        }

        // L'élément n'est retiré que s'il n'a pas changé entre-temps : une date rafraîchie par un autre fil est gardée.
        DateTime limit = DateTime.UtcNow - age;
        int forgotten = 0;
        foreach (var old in seen.Where(s => s.Value < limit).ToList())
        {
            forgotten += seen.Remove(old) ? 1 : 0;
        }

        return forgotten;
    }
}
