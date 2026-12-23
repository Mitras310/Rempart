namespace Rempart.Service.Shields;

/// <summary>Recolle les longs scripts PowerShell, que Windows livre en plusieurs morceaux.</summary>
internal sealed class ScriptPieces
{
    private const int LongestScript = 4_000_000;
    private readonly Dictionary<string, (string?[] Parts, DateTime Started)> _pieces = new();

    /// <summary>Range un morceau de script ; rend le texte entier quand le dernier morceau est arrivé.</summary>
    public string? Rejoin(string key, int number, int total, string text, DateTime now)
    {
        if (number < 1 || number > total || total > 400)
        {
            return null;
        }

        lock (_pieces)
        {
            if (_pieces.Count >= 64)
            {
                foreach (string old in _pieces.OrderBy(p => p.Value.Started).Take(16).Select(p => p.Key).ToList())
                {
                    _pieces.Remove(old);
                }
            }

            if (!_pieces.TryGetValue(key, out var held) || held.Parts.Length != total)
            {
                held = (new string?[total], now);
                _pieces[key] = held;
            }

            held.Parts[number - 1] = text;
            if (held.Parts.Any(p => p is null))
            {
                return null;
            }

            _pieces.Remove(key);
            return held.Parts.Sum(p => (long)p!.Length) <= LongestScript ? string.Concat(held.Parts) : null;
        }
    }
}
