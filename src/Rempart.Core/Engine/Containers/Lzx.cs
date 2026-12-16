namespace Rempart.Core.Engine.Containers;

/// <summary>
/// Décompresseur LZX des cabinets (.cab, et donc des installateurs .msi : WiX compresse en LZX par défaut). Suit la
/// spécification Microsoft [MS-PATCH] et le décodeur de libmspack : trames de 32 Ko, blocs « verbatim », « aligned » et
/// « non compressé », trois dernières distances, conversion des appels x86 (E8). Le dossier entier est décodé dans un seul
/// tampon : la fenêtre glissante est ce tampon lui-même. Toute incohérence lève <see cref="InvalidDataException"/>.
/// </summary>
internal static class Lzx
{
    private const int FrameSize = 32768;
    private const int NumChars = 256;
    private const int PrimaryLengths = 7;
    private const int SecondaryLengths = 249;
    private const int MinMatch = 2;
    private const int PretreeSymbols = 20;
    private const int AlignedSymbols = 8;

    private static readonly int[] PositionSlots = [30, 32, 34, 36, 38, 42, 50];
    private static readonly byte[] ExtraBits = new byte[51];
    private static readonly int[] PositionBase = new int[51];

    static Lzx()
    {
        for (int i = 0, j = 0; i < 51; i += 2)
        {
            ExtraBits[i] = (byte)j;
            if (i + 1 < 51)
            {
                ExtraBits[i + 1] = (byte)j;
            }

            if (i != 0 && j < 17)
            {
                j++;
            }
        }

        for (int i = 0, j = 0; i < 51; i++)
        {
            PositionBase[i] = j;
            j += 1 << ExtraBits[i];
        }
    }

    /// <summary>
    /// Décode un dossier LZX complet. <paramref name="input"/> : les blocs compressés du dossier mis bout à bout ;
    /// <paramref name="outputLength"/> : taille décompressée totale (somme des blocs).
    /// </summary>
    public static byte[] Decode(ReadOnlySpan<byte> input, int outputLength, int windowBits)
    {
        if (windowBits is < 15 or > 21)
        {
            throw new InvalidDataException("LZX : fenêtre non prise en charge");
        }

        int windowSize = 1 << windowBits;
        int offsets = PositionSlots[windowBits - 15] << 3;
        var output = new byte[outputLength];
        var bits = new Bits(input);

        var mainLengths = new byte[NumChars + offsets];
        var lengthLengths = new byte[SecondaryLengths];
        var alignedLengths = new byte[AlignedSymbols];
        var main = new Huffman(NumChars + offsets);
        var length = new Huffman(SecondaryLengths);
        var aligned = new Huffman(AlignedSymbols);
        bool lengthEmpty = true;

        int r0 = 1, r1 = 1, r2 = 1;
        int blockType = 0;
        int blockLength = 0;
        int blockRemaining = 0;
        bool intelStarted = false;
        int firstIntelFrame = -1;

        // En-tête du flux : conversion des appels x86 et taille de référence.
        int intelFileSize = 0;
        if (bits.Read(1) == 1)
        {
            int high = bits.Read(16);
            int low = bits.Read(16);
            intelFileSize = (high << 16) | low;
        }

        int position = 0;
        int frame = 0;
        while (position < outputLength)
        {
            int frameSize = Math.Min(FrameSize, outputLength - position);
            int frameEnd = position + frameSize;
            int todo = frameSize;
            while (todo > 0)
            {
                if (blockRemaining == 0)
                {
                    if (blockType == 3 && (blockLength & 1) != 0)
                    {
                        bits.SkipRawByte();
                    }

                    blockType = bits.Read(3);
                    int hi = bits.Read(16);
                    int lo = bits.Read(8);
                    blockRemaining = blockLength = (hi << 8) | lo;
                    switch (blockType)
                    {
                        case 2:
                            for (int i = 0; i < AlignedSymbols; i++)
                            {
                                alignedLengths[i] = (byte)bits.Read(3);
                            }

                            aligned.Build(alignedLengths, allowEmpty: false);
                            goto case 1;
                        case 1:
                            ReadLengths(ref bits, mainLengths, 0, NumChars);
                            ReadLengths(ref bits, mainLengths, NumChars, NumChars + offsets);
                            main.Build(mainLengths, allowEmpty: false);
                            if (mainLengths[0xE8] != 0)
                            {
                                intelStarted = true;
                            }

                            ReadLengths(ref bits, lengthLengths, 0, SecondaryLengths);
                            lengthEmpty = !length.Build(lengthLengths, allowEmpty: true);
                            break;
                        case 3:
                            intelStarted = true;
                            bits.AlignForRaw();
                            r0 = bits.RawInt32();
                            r1 = bits.RawInt32();
                            r2 = bits.RawInt32();
                            break;
                        default:
                            throw new InvalidDataException("LZX : type de bloc invalide");
                    }
                }

                int run = Math.Min(blockRemaining, todo);
                todo -= run;
                blockRemaining -= run;

                if (blockType == 3)
                {
                    bits.RawCopy(output.AsSpan(position, run));
                    position += run;
                    run = 0;
                }
                else
                {
                    while (run > 0)
                    {
                        int element = main.Decode(ref bits);
                        if (element < NumChars)
                        {
                            output[position++] = (byte)element;
                            run--;
                            continue;
                        }

                        element -= NumChars;
                        int matchLength = element & PrimaryLengths;
                        if (matchLength == PrimaryLengths)
                        {
                            if (lengthEmpty)
                            {
                                throw new InvalidDataException("LZX : arbre des longueurs vide");
                            }

                            matchLength += length.Decode(ref bits);
                        }

                        matchLength += MinMatch;
                        int slot = element >> 3;
                        int matchOffset;
                        switch (slot)
                        {
                            case 0:
                                matchOffset = r0;
                                break;
                            case 1:
                                matchOffset = r1;
                                r1 = r0;
                                r0 = matchOffset;
                                break;
                            case 2:
                                matchOffset = r2;
                                r2 = r0;
                                r0 = matchOffset;
                                break;
                            default:
                                int extra = slot >= 36 ? 17 : ExtraBits[slot];
                                matchOffset = PositionBase[slot] - 2;
                                if (blockType == 2)
                                {
                                    if (extra > 3)
                                    {
                                        matchOffset += bits.Read(extra - 3) << 3;
                                        matchOffset += aligned.Decode(ref bits);
                                    }
                                    else if (extra == 3)
                                    {
                                        matchOffset += aligned.Decode(ref bits);
                                    }
                                    else if (extra > 0)
                                    {
                                        matchOffset += bits.Read(extra);
                                    }
                                    else
                                    {
                                        matchOffset = 1;
                                    }
                                }
                                else
                                {
                                    matchOffset += bits.Read(extra);
                                }

                                r2 = r1;
                                r1 = r0;
                                r0 = matchOffset;
                                break;
                        }

                        if (matchOffset <= 0 || matchOffset > position || matchOffset > windowSize)
                        {
                            throw new InvalidDataException("LZX : distance hors de la fenêtre");
                        }

                        if (position + matchLength > frameEnd)
                        {
                            throw new InvalidDataException("LZX : copie au-delà de la trame");
                        }

                        int from = position - matchOffset;
                        for (int i = 0; i < matchLength; i++)
                        {
                            output[position++] = output[from + i];
                        }

                        run -= matchLength;
                    }
                }

                // Dernière copie plus longue que prévu : prise sur la suite du bloc (comme libmspack).
                if (run < 0)
                {
                    if (-run > blockRemaining)
                    {
                        throw new InvalidDataException("LZX : copie au-delà du bloc");
                    }

                    blockRemaining += run;
                    todo += run;
                }
            }

            if (position != frameEnd)
            {
                throw new InvalidDataException("LZX : trame incohérente");
            }

            bits.AlignFrame();
            if (intelStarted && firstIntelFrame < 0)
            {
                firstIntelFrame = frame;
            }

            frame++;
        }

        if (intelFileSize != 0 && firstIntelFrame >= 0)
        {
            UndoCallTranslation(output, intelFileSize, firstIntelFrame);
        }

        return output;
    }

    /// <summary>
    /// Annule la conversion des appels x86 (E8 + adresse absolue → relative) appliquée par le compresseur, trame par trame,
    /// une fois tout le dossier décodé (les copies se font sur les données non converties).
    /// </summary>
    private static void UndoCallTranslation(byte[] data, int fileSize, int firstFrame)
    {
        for (int frame = firstFrame; frame < 32768; frame++)
        {
            int start = frame * FrameSize;
            if (start >= data.Length)
            {
                break;
            }

            int size = Math.Min(FrameSize, data.Length - start);
            if (size <= 10)
            {
                continue;
            }

            int end = start + size - 10;
            int i = start;
            while (i < end)
            {
                if (data[i] != 0xE8)
                {
                    i++;
                    continue;
                }

                int current = i;
                int absolute = BitConverter.ToInt32(data, i + 1);
                if (absolute >= -current && absolute < fileSize)
                {
                    int relative = absolute >= 0 ? absolute - current : absolute + fileSize;
                    BitConverter.TryWriteBytes(data.AsSpan(i + 1, 4), relative);
                }

                i += 5;
            }
        }
    }

    /// <summary>Longueurs de codes, transmises en écart par rapport au bloc précédent à l'aide d'un « pré-arbre ».</summary>
    private static void ReadLengths(ref Bits bits, byte[] lengths, int first, int last)
    {
        var pretreeLengths = new byte[PretreeSymbols];
        for (int i = 0; i < PretreeSymbols; i++)
        {
            pretreeLengths[i] = (byte)bits.Read(4);
        }

        var pretree = new Huffman(PretreeSymbols);
        pretree.Build(pretreeLengths, allowEmpty: false);
        int x = first;
        while (x < last)
        {
            int z = pretree.Decode(ref bits);
            if (z == 17)
            {
                int run = bits.Read(4) + 4;
                Fill(lengths, ref x, last, run, 0);
            }
            else if (z == 18)
            {
                int run = bits.Read(5) + 20;
                Fill(lengths, ref x, last, run, 0);
            }
            else if (z == 19)
            {
                int run = bits.Read(1) + 4;
                int delta = pretree.Decode(ref bits);
                if (delta > 16)
                {
                    throw new InvalidDataException("LZX : longueur invalide");
                }

                int value = lengths[x] - delta;
                if (value < 0)
                {
                    value += 17;
                }

                Fill(lengths, ref x, last, run, (byte)value);
            }
            else
            {
                int value = lengths[x] - z;
                if (value < 0)
                {
                    value += 17;
                }

                lengths[x++] = (byte)value;
            }
        }
    }

    private static void Fill(byte[] lengths, ref int x, int last, int run, byte value)
    {
        if (x + run > last)
        {
            throw new InvalidDataException("LZX : trop de longueurs");
        }

        while (run-- > 0)
        {
            lengths[x++] = value;
        }
    }

    /// <summary>Code de Huffman canonique, bits de poids fort d'abord.</summary>
    private sealed class Huffman(int symbols)
    {
        private const int MaxBits = 16;
        private readonly int[] _count = new int[MaxBits + 1];
        private readonly int[] _symbol = new int[symbols];

        /// <summary>Faux si l'arbre est vide (permis seulement pour l'arbre des longueurs).</summary>
        public bool Build(byte[] lengths, bool allowEmpty)
        {
            Array.Clear(_count);
            foreach (byte l in lengths)
            {
                if (l > MaxBits)
                {
                    throw new InvalidDataException("LZX : longueur de code invalide");
                }

                _count[l]++;
            }

            if (_count[0] == lengths.Length)
            {
                if (!allowEmpty)
                {
                    throw new InvalidDataException("LZX : arbre vide");
                }

                return false;
            }

            int left = 1;
            for (int len = 1; len <= MaxBits; len++)
            {
                left = (left << 1) - _count[len];
                if (left < 0)
                {
                    throw new InvalidDataException("LZX : arbre sur-souscrit");
                }
            }

            Span<int> offsets = stackalloc int[MaxBits + 2];
            for (int len = 1; len <= MaxBits; len++)
            {
                offsets[len + 1] = offsets[len] + _count[len];
            }

            for (int symbol = 0; symbol < lengths.Length; symbol++)
            {
                if (lengths[symbol] != 0)
                {
                    _symbol[offsets[lengths[symbol]]++] = symbol;
                }
            }

            return true;
        }

        public int Decode(ref Bits bits)
        {
            bits.Ensure(MaxBits);
            uint peek = bits.Peek16();
            int first = 0;
            int index = 0;
            for (int len = 1; len <= MaxBits; len++)
            {
                int code = (int)(peek >> (MaxBits - len));
                int count = _count[len];
                if ((uint)(code - first) < (uint)count)
                {
                    bits.Remove(len);
                    return _symbol[index + code - first];
                }

                index += count;
                first = (first + count) << 1;
            }

            throw new InvalidDataException("LZX : code inconnu");
        }
    }

    /// <summary>
    /// Bits de poids fort d'abord, par mots de 16 bits petit-boutistes. Un seul mot est ajouté à la fois et seulement s'il
    /// manque des bits : les octets non lus commencent toujours à <c>_position</c> (indispensable pour les blocs non compressés).
    /// </summary>
    private ref struct Bits(ReadOnlySpan<byte> input)
    {
        private readonly ReadOnlySpan<byte> _input = input;
        private int _position;
        private ulong _buffer;
        private int _left;

        public void Ensure(int n)
        {
            while (_left < n)
            {
                // Au-delà de la fin : des zéros, comme libmspack, mais pas indéfiniment.
                if (_position > _input.Length + 16)
                {
                    throw new InvalidDataException("LZX : flux tronqué");
                }

                int b0 = _position < _input.Length ? _input[_position] : 0;
                int b1 = _position + 1 < _input.Length ? _input[_position + 1] : 0;
                _position += 2;
                _buffer |= (ulong)((b1 << 8) | b0) << (48 - _left);
                _left += 16;
            }
        }

        public readonly uint Peek16() => (uint)(_buffer >> 48);

        public void Remove(int n)
        {
            _buffer <<= n;
            _left -= n;
        }

        public int Read(int n)
        {
            if (n == 0)
            {
                return 0;
            }

            Ensure(n);
            int value = (int)(_buffer >> (64 - n));
            Remove(n);
            return value;
        }

        /// <summary>Fin de trame : réaligne sur 16 bits.</summary>
        public void AlignFrame()
        {
            if (_left > 0)
            {
                Ensure(16);
            }

            int drop = _left & 15;
            if (drop != 0)
            {
                Remove(drop);
            }
        }

        /// <summary>Bloc non compressé : saute de 1 à 16 bits pour retomber sur un octet (le mot courant est abandonné).</summary>
        public void AlignForRaw()
        {
            if (_left == 0)
            {
                Ensure(16);
            }

            _left = 0;
            _buffer = 0;
        }

        public int RawInt32()
        {
            if (_position + 4 > _input.Length)
            {
                throw new InvalidDataException("LZX : bloc non compressé tronqué");
            }

            int value = System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(_input.Slice(_position, 4));
            _position += 4;
            return value;
        }

        public void RawCopy(scoped Span<byte> destination)
        {
            if (_position + destination.Length > _input.Length)
            {
                throw new InvalidDataException("LZX : bloc non compressé tronqué");
            }

            _input.Slice(_position, destination.Length).CopyTo(destination);
            _position += destination.Length;
        }

        public void SkipRawByte() => _position++;
    }
}
