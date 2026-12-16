namespace Rempart.Core.Engine.Containers;

/// <summary>
/// Décompresseur DEFLATE (RFC 1951) qui écrit à la suite d'un tampon existant : une référence arrière peut viser ce qui a
/// déjà été écrit, blocs précédents compris. C'est ce qu'exige MSZIP (cabinets .cab, installateurs .msi) : chaque bloc de
/// 32 Ko est un flux DEFLATE complet qui reprend l'historique du bloc d'avant — ce que DeflateStream ne sait pas faire.
/// Écrit d'après « puff » (zlib) : simple, sans table, et chaque entrée est bornée.
/// </summary>
internal static class Inflate
{
    private static readonly short[] LengthBase =
        [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];

    private static readonly byte[] LengthExtra = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];

    private static readonly int[] DistanceBase =
    [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
        8193, 12289, 16385, 24577
    ];

    private static readonly byte[] DistanceExtra =
        [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

    private static readonly byte[] CodeLengthOrder = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

    private static readonly Huffman FixedLengths;
    private static readonly Huffman FixedDistances;

    static Inflate()
    {
        var lengths = new byte[288];
        for (int i = 0; i < 288; i++)
        {
            lengths[i] = (byte)(i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8);
        }

        FixedLengths = new Huffman(288);
        FixedLengths.Build(lengths);
        var distances = new byte[30];
        Array.Fill(distances, (byte)5);
        FixedDistances = new Huffman(30);
        FixedDistances.Build(distances);
    }

    /// <summary>
    /// Décompresse un flux DEFLATE complet (jusqu'au bloc final) dans <paramref name="output"/> à partir de
    /// <paramref name="position"/>, sans dépasser <paramref name="limit"/>. Retourne la position atteinte.
    /// </summary>
    public static int Decode(ReadOnlySpan<byte> input, byte[] output, int position, int limit)
    {
        var bits = new Bits(input);
        var lengths = new Huffman(288);
        var distances = new Huffman(30);
        bool last;
        do
        {
            last = bits.Get(1) == 1;
            switch (bits.Get(2))
            {
                case 0:
                    position = Stored(ref bits, output, position, limit);
                    break;
                case 1:
                    position = Codes(ref bits, FixedLengths, FixedDistances, output, position, limit);
                    break;
                case 2:
                    ReadDynamic(ref bits, lengths, distances);
                    position = Codes(ref bits, lengths, distances, output, position, limit);
                    break;
                default:
                    throw new InvalidDataException("DEFLATE : type de bloc invalide");
            }
        }
        while (!last);

        return position;
    }

    private static int Stored(ref Bits bits, byte[] output, int position, int limit)
    {
        bits.AlignToByte();
        int length = bits.Get(16);
        int check = bits.Get(16);
        if ((length ^ 0xFFFF) != check)
        {
            throw new InvalidDataException("DEFLATE : bloc stocké incohérent");
        }

        if (position + length > limit)
        {
            throw new InvalidDataException("DEFLATE : dépasse la taille annoncée");
        }

        for (int i = 0; i < length; i++)
        {
            output[position++] = (byte)bits.Get(8);
        }

        return position;
    }

    private static void ReadDynamic(ref Bits bits, Huffman lengthCodes, Huffman distanceCodes)
    {
        int literalCount = bits.Get(5) + 257;
        int distanceCount = bits.Get(5) + 1;
        int codeCount = bits.Get(4) + 4;
        if (literalCount > 286 || distanceCount > 30)
        {
            throw new InvalidDataException("DEFLATE : trop de codes");
        }

        Span<byte> lengths = stackalloc byte[320];
        lengths.Clear();
        for (int i = 0; i < codeCount; i++)
        {
            lengths[CodeLengthOrder[i]] = (byte)bits.Get(3);
        }

        var codeLengths = new Huffman(19);
        if (codeLengths.Build(lengths[..19]) != 0)
        {
            throw new InvalidDataException("DEFLATE : codes de longueurs incomplets");
        }

        int index = 0;
        int total = literalCount + distanceCount;
        while (index < total)
        {
            int symbol = Decode(ref bits, codeLengths);
            if (symbol < 16)
            {
                lengths[index++] = (byte)symbol;
                continue;
            }

            int repeat;
            byte value = 0;
            if (symbol == 16)
            {
                if (index == 0)
                {
                    throw new InvalidDataException("DEFLATE : répétition sans longueur précédente");
                }

                value = lengths[index - 1];
                repeat = 3 + bits.Get(2);
            }
            else if (symbol == 17)
            {
                repeat = 3 + bits.Get(3);
            }
            else
            {
                repeat = 11 + bits.Get(7);
            }

            if (index + repeat > total)
            {
                throw new InvalidDataException("DEFLATE : trop de longueurs");
            }

            while (repeat-- > 0)
            {
                lengths[index++] = value;
            }
        }

        if (lengths[256] == 0)
        {
            throw new InvalidDataException("DEFLATE : pas de code de fin");
        }

        // Codes incomplets tolérés seulement pour un code unique (comme zlib).
        int left = lengthCodes.Build(lengths[..literalCount]);
        if (left < 0 || (left > 0 && literalCount - lengthCodes.Count[0] != 1))
        {
            throw new InvalidDataException("DEFLATE : codes littéraux invalides");
        }

        left = distanceCodes.Build(lengths.Slice(literalCount, distanceCount));
        if (left < 0 || (left > 0 && distanceCount - distanceCodes.Count[0] != 1))
        {
            throw new InvalidDataException("DEFLATE : codes de distance invalides");
        }
    }

    private static int Codes(ref Bits bits, Huffman lengthCodes, Huffman distanceCodes, byte[] output, int position, int limit)
    {
        while (true)
        {
            int symbol = Decode(ref bits, lengthCodes);
            if (symbol < 256)
            {
                if (position >= limit)
                {
                    throw new InvalidDataException("DEFLATE : dépasse la taille annoncée");
                }

                output[position++] = (byte)symbol;
                continue;
            }

            if (symbol == 256)
            {
                return position;
            }

            symbol -= 257;
            if (symbol >= 29)
            {
                throw new InvalidDataException("DEFLATE : longueur invalide");
            }

            int length = LengthBase[symbol] + bits.Get(LengthExtra[symbol]);
            int distanceSymbol = Decode(ref bits, distanceCodes);
            if (distanceSymbol >= 30)
            {
                throw new InvalidDataException("DEFLATE : distance invalide");
            }

            int distance = DistanceBase[distanceSymbol] + bits.Get(DistanceExtra[distanceSymbol]);
            if (distance > position)
            {
                throw new InvalidDataException("DEFLATE : distance avant le début");
            }

            if (position + length > limit)
            {
                throw new InvalidDataException("DEFLATE : dépasse la taille annoncée");
            }

            int from = position - distance;
            for (int i = 0; i < length; i++)
            {
                output[position++] = output[from + i];
            }
        }
    }

    private static int Decode(ref Bits bits, Huffman h)
    {
        int code = 0;
        int first = 0;
        int index = 0;
        for (int len = 1; len < Huffman.MaxBits + 1; len++)
        {
            code |= bits.Get(1);
            int count = h.Count[len];
            if (code - count < first)
            {
                return h.Symbol[index + (code - first)];
            }

            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }

        throw new InvalidDataException("DEFLATE : code inconnu");
    }

    /// <summary>Code de Huffman canonique : nombre de codes par longueur et symboles rangés par code.</summary>
    private sealed class Huffman(int symbols)
    {
        public const int MaxBits = 15;
        public readonly short[] Count = new short[MaxBits + 1];
        public readonly short[] Symbol = new short[symbols];

        /// <summary>0 : code complet ; &gt; 0 : incomplet ; &lt; 0 : sur-souscrit (invalide).</summary>
        public int Build(ReadOnlySpan<byte> lengths)
        {
            Array.Clear(Count);
            foreach (byte l in lengths)
            {
                Count[l]++;
            }

            if (Count[0] == lengths.Length)
            {
                return 0;
            }

            int left = 1;
            for (int len = 1; len <= MaxBits; len++)
            {
                left <<= 1;
                left -= Count[len];
                if (left < 0)
                {
                    return left;
                }
            }

            Span<short> offsets = stackalloc short[MaxBits + 1];
            offsets[1] = 0;
            for (int len = 1; len < MaxBits; len++)
            {
                offsets[len + 1] = (short)(offsets[len] + Count[len]);
            }

            for (int symbol = 0; symbol < lengths.Length; symbol++)
            {
                if (lengths[symbol] != 0)
                {
                    Symbol[offsets[lengths[symbol]]++] = (short)symbol;
                }
            }

            return left;
        }
    }

    /// <summary>Lecture des bits, poids faible d'abord (ordre de DEFLATE).</summary>
    private ref struct Bits(ReadOnlySpan<byte> input)
    {
        private readonly ReadOnlySpan<byte> _input = input;
        private int _position;
        private ulong _buffer;
        private int _count;

        public int Get(int n)
        {
            while (_count < n)
            {
                if (_position >= _input.Length)
                {
                    throw new InvalidDataException("DEFLATE : flux tronqué");
                }

                _buffer |= (ulong)_input[_position++] << _count;
                _count += 8;
            }

            int value = (int)(_buffer & ((1UL << n) - 1));
            _buffer >>= n;
            _count -= n;
            return value;
        }

        public void AlignToByte()
        {
            int drop = _count & 7;
            _buffer >>= drop;
            _count -= drop;
        }
    }
}
