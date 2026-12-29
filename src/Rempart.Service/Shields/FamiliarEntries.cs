using System.Collections.Concurrent;

namespace Rempart.Service.Shields;

/// <summary>
/// Inscriptions au démarrage déjà vues, même absentes en ce moment. Les réglages d'un compte ne sont lisibles que session ouverte :
/// à chaque démarrage du PC, ses logiciels habituels disparaissaient puis revenaient, et le journal les annonçait tous comme nouveaux
/// (27/12/2026). Chacune est toujours jugée à son retour ; seule l'annonce répétée disparaît.
/// </summary>
internal sealed class FamiliarEntries
{
    private const int Limit = 5000;

    private readonly ConcurrentDictionary<string, string> _seen = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Ce qui a déjà été dit : le jugement annoncé d'une inscription, ou la question à laquelle l'utilisateur a répondu.</summary>
    private readonly ConcurrentDictionary<string, string> _told = new(StringComparer.OrdinalIgnoreCase);

    public int Count => _seen.Count;

    public void Recall(IEnumerable<KeyValuePair<string, string>>? told)
    {
        foreach (var (key, what) in told ?? Array.Empty<KeyValuePair<string, string>>())
        {
            _told[key] = what;
        }
    }

    public void Tell(string key, string what) => _told[key] = what;

    /// <summary>Exactement la même chose a déjà été dite : le moindre changement se redit.</summary>
    public bool Told(string key, string what) => _told.TryGetValue(key, out string? known) && known == what;

    public bool Forget(string key) => _told.TryRemove(key, out _);

    public ICollection<string> ToldKeys => _told.Keys;

    /// <summary>À conserver d'un allumage du PC à l'autre. Trop nombreux, ils sont oubliés : mieux vaut redire que se taire.</summary>
    public Dictionary<string, string> AllTold()
    {
        if (_told.Count > Limit)
        {
            _told.Clear();
        }

        return _told.ToDictionary(p => p.Key, p => p.Value);
    }

    public void Learn(IEnumerable<KeyValuePair<string, string>>? entries)
    {
        foreach (var (key, fingerprint) in entries ?? Array.Empty<KeyValuePair<string, string>>())
        {
            _seen[key] = fingerprint;
        }
    }

    /// <summary>Cette inscription était déjà là, avec exactement le même contenu.</summary>
    public bool Knows(string key, string fingerprint) => _seen.TryGetValue(key, out string? known) && known == fingerprint;

    /// <summary>Celles qui ne sont pas là en ce moment : le reste est déjà dans la référence. Trop nombreuses, elles sont oubliées.</summary>
    public Dictionary<string, string> Absent(ISet<string> present)
    {
        var absent = _seen.Where(p => !present.Contains(p.Key)).ToDictionary(p => p.Key, p => p.Value);
        if (absent.Count <= Limit)
        {
            return absent;
        }

        foreach (string key in absent.Keys)
        {
            _seen.TryRemove(key, out _);
        }

        return new Dictionary<string, string>();
    }
}
