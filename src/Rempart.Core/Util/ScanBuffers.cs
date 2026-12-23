using System.Buffers;

namespace Rempart.Core.Util;

/// <summary>
/// Tampons où les fichiers sont lus pour être analysés (jusqu'à 16 Mo). La réserve de .NET en garde un jeu complet PAR FIL, sans
/// limite de temps quand le programme est calme : 300 à 580 Mo dormaient dans le service (mesuré le 23/12). Ici, une seule réserve
/// pour tout le programme, plafonnée, et vidée dès que les analyses s'arrêtent.
/// </summary>
public static class ScanBuffers
{
    /// <summary>Tailles gérées : de 128 Ko à 16 Mo, par puissances de deux. En dessous, la réserve de .NET suffit.</summary>
    private const int SmallestBits = 17, LargestBits = 24;

    /// <summary>Ce qui reste prêt à resservir ; au-delà, un tampon rendu est abandonné.</summary>
    public const long MaxKept = 32L << 20;

    private static readonly object Gate = new();
    private static readonly Stack<byte[]>[] Free = Enumerable.Range(0, LargestBits - SmallestBits + 1).Select(_ => new Stack<byte[]>()).ToArray();
    private static long _kept, _lastUse;

    /// <summary>Mémoire gardée prête, en octets.</summary>
    public static long Kept => Interlocked.Read(ref _kept);

    /// <summary>Temps écoulé depuis la dernière analyse d'un fichier.</summary>
    public static TimeSpan Quiet => TimeSpan.FromMilliseconds(Environment.TickCount64 - Interlocked.Read(ref _lastUse));

    /// <summary>Un tampon d'au moins <paramref name="size"/> octets, au contenu quelconque. À rendre avec <see cref="Return"/>.</summary>
    public static byte[] Rent(int size)
    {
        int bits = Bits(size);
        if (bits < SmallestBits)
        {
            return ArrayPool<byte>.Shared.Rent(size);
        }

        Interlocked.Exchange(ref _lastUse, Environment.TickCount64);
        if (bits > LargestBits)
        {
            return GC.AllocateUninitializedArray<byte>(size);
        }

        lock (Gate)
        {
            if (Free[bits - SmallestBits].TryPop(out var ready))
            {
                _kept -= ready.Length;
                return ready;
            }
        }

        return GC.AllocateUninitializedArray<byte>(1 << bits);
    }

    public static void Return(byte[] buffer)
    {
        int bits = Bits(buffer.Length);
        if (bits < SmallestBits)
        {
            ArrayPool<byte>.Shared.Return(buffer);
            return;
        }

        if (bits > LargestBits || buffer.Length != 1 << bits)
        {
            return;
        }

        Interlocked.Exchange(ref _lastUse, Environment.TickCount64);
        lock (Gate)
        {
            if (_kept + buffer.Length <= MaxKept)
            {
                Free[bits - SmallestBits].Push(buffer);
                _kept += buffer.Length;
            }
        }
    }

    /// <summary>Plus aucune analyse depuis <paramref name="quiet"/> : la réserve est abandonnée. Retourne ce qui a été lâché.</summary>
    public static long ReleaseIdle(TimeSpan quiet)
    {
        if (Kept == 0 || Environment.TickCount64 - Interlocked.Read(ref _lastUse) < quiet.TotalMilliseconds)
        {
            return 0;
        }

        lock (Gate)
        {
            long released = _kept;
            foreach (var stack in Free)
            {
                stack.Clear();
            }

            _kept = 0;
            return released;
        }
    }

    private static int Bits(int size) => size <= 1 ? 0 : 32 - int.LeadingZeroCount(size - 1);
}
