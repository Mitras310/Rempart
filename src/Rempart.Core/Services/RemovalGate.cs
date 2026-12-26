using System.Collections.Concurrent;
using Rempart.Core.Native;

namespace Rempart.Core.Services;

/// <summary>
/// Un même fichier jugé par deux boucliers au même instant (écriture et marque du Web, écriture et lancement) n'est retiré, et annoncé,
/// qu'une fois : le second attend le premier, puis constate que le fichier n'est plus là. Sans cela, l'utilisateur lisait
/// « menace neutralisée » suivi de « quarantaine impossible » pour le même virus (lot du 26/12).
/// </summary>
public sealed class RemovalGate
{
    private static readonly TimeSpan Memory = TimeSpan.FromMinutes(5);
    private readonly ConcurrentDictionary<string, DateTime> _removed = new(StringComparer.OrdinalIgnoreCase);
    private readonly object[] _locks = Enumerable.Range(0, 16).Select(_ => new object()).ToArray();

    /// <summary>Exécute le retrait, sauf si ce fichier vient d'être retiré et n'est plus à sa place (rend alors faux).</summary>
    public bool Once(string path, Action remove)
    {
        lock (_locks[(uint)StringComparer.OrdinalIgnoreCase.GetHashCode(path) % (uint)_locks.Length])
        {
            var now = DateTime.UtcNow;
            foreach (var old in _removed.Where(r => now - r.Value > Memory).ToList())
            {
                _removed.TryRemove(old.Key, out _);
            }

            if (_removed.ContainsKey(path) && !GuardedFile.Present(path))
            {
                return false;
            }

            remove();
            _removed[path] = DateTime.UtcNow;
            return true;
        }
    }
}
