namespace Rempart.Core.Engine.Investigation;

/// <summary>
/// Échanges d'une connexion gardée ouverte, séparés par un silence. Un virus piloté à distance n'appelle souvent son serveur qu'une fois :
/// il garde la connexion pendant des heures et y envoie un signe de vie de quelques octets, toujours au même rythme. Vu de l'extérieur, une
/// seule connexion ; vu d'ici, un battement. Seuls l'heure et le nombre d'octets sont retenus, jamais le contenu.
/// <para>Rempli par le fil des événements de Windows (aucune attente, presque rien à faire par événement), lu par le gardien du réseau.</para>
/// </summary>
public sealed class HeldConnection
{
    /// <summary>Silence qui sépare deux échanges (en millisecondes).</summary>
    public const double Silence = 2000;

    /// <summary>Échanges gardés : assez pour juger un rythme.</summary>
    public const int Kept = 12;

    private readonly Lock _lock = new();
    private double[]? _at;
    private long[]? _bytes;
    private double _firstAt;
    private long _firstBytes;
    private double _last = double.NegativeInfinity;
    private int _count;

    /// <summary>Nombre d'échanges depuis l'ouverture.</summary>
    public int Count => Volatile.Read(ref _count);

    /// <summary>Des octets passent, dans un sens ou dans l'autre, à cet instant (millisecondes, horloge régulière).</summary>
    public void Add(double at, long bytes)
    {
        lock (_lock)
        {
            bool fresh = at - _last >= Silence;
            _last = Math.Max(_last, at);
            if (fresh)
            {
                _count++;
                if (_count == 1)
                {
                    _firstAt = at; // la plupart des connexions n'ont qu'un échange : rien n'est réservé pour elles
                }
                else
                {
                    if (_at is null || _bytes is null)
                    {
                        _at = new double[Kept];
                        _bytes = new long[Kept];
                        _at[0] = _firstAt;
                        _bytes[0] = _firstBytes;
                    }

                    _at[(_count - 1) % Kept] = at;
                    _bytes[(_count - 1) % Kept] = 0;
                }
            }

            if (_at is null || _bytes is null)
            {
                _firstBytes += bytes;
            }
            else if (_count > 0)
            {
                _bytes[(_count - 1) % Kept] += bytes;
            }
        }
    }

    /// <summary>Derniers échanges, du plus ancien au plus récent.</summary>
    public (double At, long Bytes)[] Recent()
    {
        lock (_lock)
        {
            if (_at is null || _bytes is null)
            {
                return _count == 0 ? [] : [(_firstAt, _firstBytes)];
            }

            int kept = Math.Min(_count, Kept);
            var list = new (double, long)[kept];
            for (int i = 0; i < kept; i++)
            {
                int at = (_count - kept + i) % Kept;
                list[i] = (_at[at], _bytes[at]);
            }

            return list;
        }
    }
}
