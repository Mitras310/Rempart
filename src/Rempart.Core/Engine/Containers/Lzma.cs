namespace Rempart.Core.Engine.Containers;

/// <summary>
/// Décompression LZMA et LZMA2 au fil de la lecture (format décrit par la spécification publique d'Igor Pavlov, domaine public). Sert à lire
/// l'intérieur des installateurs Inno Setup. La mémoire est bornée : la fenêtre du dictionnaire, jamais le contenu entier.
/// </summary>
internal sealed class Lzma
{
    /// <summary>Plus grand dictionnaire accepté. Au-delà (réglage très rare), le contenu est déclaré illisible.</summary>
    private const uint MaxDictionary = 256 * 1024 * 1024;

    private const int TotalBits = 11, MoveBits = 5, States = 12, PosStates = 16, LenToPos = 4, EndPos = 14, FullDistances = 128, AlignBits = 4, MinMatch = 2;
    private const uint Top = 1u << 24;
    private const ushort Half = 1 << (TotalBits - 1);

    private readonly Func<byte[], int> _fill;
    private readonly byte[] _in = new byte[64 * 1024];
    private int _inPos, _inEnd, _beyond;

    private readonly byte[] _window;
    private int _winPos;
    private long _written;
    private readonly bool _two;

    // LZMA2 : morceau en cours.
    private bool _ended, _raw, _needDictionary = true, _needProps = true;
    private int _chunkLeft;

    private uint _range, _code;
    private int _lc, _lpMask, _pbMask, _state;
    private uint _rep0, _rep1, _rep2, _rep3;
    private int _matchLeft;

    private ushort[] _literal = [];
    private readonly ushort[] _isMatch = new ushort[States * PosStates], _isRep = new ushort[States], _isRepG0 = new ushort[States], _isRepG1 = new ushort[States],
        _isRepG2 = new ushort[States], _isRep0Long = new ushort[States * PosStates], _posSlot = new ushort[LenToPos * 64], _posSpecial = new ushort[1 + FullDistances - EndPos],
        _align = new ushort[1 << AlignBits];
    private readonly LengthCoder _len = new(), _repLen = new();

    private sealed class LengthCoder
    {
        public readonly ushort[] Choice = new ushort[2], Low = new ushort[PosStates * 8], Mid = new ushort[PosStates * 8], High = new ushort[256];

        public void Reset()
        {
            Choice.AsSpan().Fill(Half);
            Low.AsSpan().Fill(Half);
            Mid.AsSpan().Fill(Half);
            High.AsSpan().Fill(Half);
        }
    }

    private Lzma(Func<byte[], int> fill, bool two, uint dictionary, long most)
    {
        if (dictionary > MaxDictionary && most > MaxDictionary)
        {
            throw new InvalidDataException("dictionnaire LZMA trop grand");
        }

        _fill = fill;
        _two = two;
        // Une fenêtre plus grande que tout ce qui sera lu ne servirait à rien.
        _window = new byte[Math.Max(4096, Math.Min(dictionary, Math.Max(4096, Math.Min(most, MaxDictionary))))];
    }

    /// <summary>LZMA : 5 octets de réglages, puis les données. <paramref name="most"/> : octets qu'on lira au plus.</summary>
    public static Lzma One(Func<byte[], int> fill, long most)
    {
        Span<byte> props = stackalloc byte[5];
        var probe = new Lzma(fill, false, 4096, 4096);
        for (int i = 0; i < 5; i++)
        {
            props[i] = probe.Next();
        }

        var z = new Lzma(fill, false, BitConverter.ToUInt32(props[1..]), most);
        probe._in.CopyTo(z._in, 0);
        (z._inPos, z._inEnd) = (probe._inPos, probe._inEnd);
        z.SetProps(props[0]);
        z.ResetState();
        z.StartRange();
        return z;
    }

    /// <summary>LZMA2 : 1 octet (taille du dictionnaire), puis les morceaux.</summary>
    public static Lzma Two(Func<byte[], int> fill, long most)
    {
        var probe = new Lzma(fill, true, 4096, 4096);
        int p = probe.Next();
        if (p > 40)
        {
            throw new InvalidDataException("réglage LZMA2 inconnu");
        }

        var z = new Lzma(fill, true, p == 40 ? uint.MaxValue : (uint)(2 | (p & 1)) << (p / 2 + 11), most);
        probe._in.CopyTo(z._in, 0);
        (z._inPos, z._inEnd) = (probe._inPos, probe._inEnd);
        return z;
    }

    /// <summary>Remplit <paramref name="target"/> autant que possible. Moins d'octets que demandé : fin des données.</summary>
    public int Read(Span<byte> target)
    {
        int done = 0;
        while (done < target.Length)
        {
            int before = _winPos;
            int limit = Math.Min(target.Length - done, _window.Length - _winPos);
            int made = _two ? DecodeTwo(limit) : Decode(limit);
            if (made == 0)
            {
                break;
            }

            _window.AsSpan(before, made).CopyTo(target[done..]);
            done += made;
            if (_winPos == _window.Length)
            {
                _winPos = 0;
            }
        }

        return done;
    }

    private int DecodeTwo(int limit)
    {
        while (_chunkLeft == 0)
        {
            if (_ended)
            {
                return 0;
            }

            int control = Next();
            if (control == 0)
            {
                _ended = true;
                return 0;
            }

            if (control >= 0x80)
            {
                _chunkLeft = ((control & 0x1F) << 16) + (Next() << 8) + Next() + 1;
                Next();
                Next(); // taille compressée : inutile, le décodeur sait où il s'arrête
                int reset = (control >> 5) & 3;
                if (reset == 3)
                {
                    ForgetDictionary();
                }
                else if (_needDictionary)
                {
                    throw new InvalidDataException("LZMA2 : dictionnaire absent");
                }

                if (reset >= 2)
                {
                    SetProps(Next());
                    _needProps = false;
                }
                else if (_needProps)
                {
                    throw new InvalidDataException("LZMA2 : réglages absents");
                }

                if (reset >= 1)
                {
                    ResetState();
                }

                _raw = false;
                StartRange();
            }
            else if (control <= 2)
            {
                if (control == 1)
                {
                    ForgetDictionary();
                }
                else if (_needDictionary)
                {
                    throw new InvalidDataException("LZMA2 : dictionnaire absent");
                }

                _chunkLeft = (Next() << 8) + Next() + 1;
                _raw = true;
            }
            else
            {
                throw new InvalidDataException("LZMA2 : morceau inconnu");
            }
        }

        int wanted = Math.Min(limit, _chunkLeft);
        int made;
        if (_raw)
        {
            for (made = 0; made < wanted; made++)
            {
                _window[_winPos++] = Next();
            }

            _written += made;
        }
        else
        {
            made = Decode(wanted);
            if (made < wanted)
            {
                throw new InvalidDataException("LZMA2 : morceau tronqué");
            }
        }

        _chunkLeft -= made;
        return made;
    }

    private void ForgetDictionary()
    {
        _written = 0;
        _needDictionary = false;
    }

    private byte Next()
    {
        if (_inPos == _inEnd)
        {
            _inEnd = _fill(_in);
            _inPos = 0;
            if (_inEnd <= 0)
            {
                // Ce décodeur prend un octet d'avance sur celui de la spécification : les tout derniers n'existent pas toujours.
                _inEnd = 0;
                if (++_beyond <= 4)
                {
                    return 0;
                }

                throw new EndOfStreamException("données LZMA tronquées");
            }
        }

        return _in[_inPos++];
    }

    private void SetProps(byte value)
    {
        if (value >= 9 * 5 * 5)
        {
            throw new InvalidDataException("réglages LZMA inconnus");
        }

        _lc = value % 9;
        int rest = value / 9;
        _lpMask = (1 << (rest % 5)) - 1;
        _pbMask = (1 << (rest / 5)) - 1;
        int size = 0x300 << (_lc + rest % 5);
        if (_literal.Length != size)
        {
            _literal = new ushort[size];
        }
    }

    private void ResetState()
    {
        foreach (var table in new[] { _literal, _isMatch, _isRep, _isRepG0, _isRepG1, _isRepG2, _isRep0Long, _posSlot, _posSpecial, _align })
        {
            table.AsSpan().Fill(Half);
        }

        _len.Reset();
        _repLen.Reset();
        _state = 0;
        _rep0 = _rep1 = _rep2 = _rep3 = 0;
        _matchLeft = 0;
    }

    private void StartRange()
    {
        if (Next() != 0)
        {
            throw new InvalidDataException("données LZMA abîmées");
        }

        _range = uint.MaxValue;
        _code = 0;
        for (int i = 0; i < 4; i++)
        {
            _code = (_code << 8) | Next();
        }
    }

    private int Bit(ref ushort probability)
    {
        uint bound = (_range >> TotalBits) * probability;
        int bit;
        if (_code < bound)
        {
            _range = bound;
            probability += (ushort)(((1 << TotalBits) - probability) >> MoveBits);
            bit = 0;
        }
        else
        {
            _range -= bound;
            _code -= bound;
            probability -= (ushort)(probability >> MoveBits);
            bit = 1;
        }

        if (_range < Top)
        {
            _range <<= 8;
            _code = (_code << 8) | Next();
        }

        return bit;
    }

    private uint Direct(int bits)
    {
        uint result = 0;
        while (bits-- > 0)
        {
            _range >>= 1;
            _code -= _range;
            uint t = 0 - (_code >> 31);
            _code += _range & t;
            if (_range < Top)
            {
                _range <<= 8;
                _code = (_code << 8) | Next();
            }

            result = (result << 1) + t + 1;
        }

        return result;
    }

    private int Tree(ushort[] table, int start, int bits)
    {
        int m = 1;
        for (int i = 0; i < bits; i++)
        {
            m = (m << 1) + Bit(ref table[start + m]);
        }

        return m - (1 << bits);
    }

    private uint Reverse(ushort[] table, int start, int bits)
    {
        int m = 1;
        uint value = 0;
        for (int i = 0; i < bits; i++)
        {
            int bit = Bit(ref table[start + m]);
            m = (m << 1) + bit;
            value |= (uint)bit << i;
        }

        return value;
    }

    private int Length(LengthCoder coder, int posState) =>
        Bit(ref coder.Choice[0]) == 0 ? Tree(coder.Low, posState << 3, 3)
        : Bit(ref coder.Choice[1]) == 0 ? 8 + Tree(coder.Mid, posState << 3, 3)
        : 16 + Tree(coder.High, 0, 8);

    private uint Distance(int length)
    {
        int slot = Tree(_posSlot, Math.Min(length, LenToPos - 1) << 6, 6);
        if (slot < 4)
        {
            return (uint)slot;
        }

        int direct = (slot >> 1) - 1;
        uint distance = (uint)(2 | (slot & 1)) << direct;
        return slot < EndPos
            ? distance + Reverse(_posSpecial, (int)distance - slot, direct)
            : distance + (Direct(direct - AlignBits) << AlignBits) + Reverse(_align, 0, AlignBits);
    }

    private byte Back(uint distance)
    {
        long at = _winPos - 1L - distance;
        return _window[at >= 0 ? at : at + _window.Length];
    }

    /// <summary>Écrit au plus <paramref name="limit"/> octets à la suite dans la fenêtre (l'appelant garantit la place).</summary>
    private int Decode(int limit)
    {
        int start = _winPos, end = start + limit;
        while (_winPos < end)
        {
            if (_matchLeft > 0)
            {
                CopyMatch(end);
                continue;
            }

            if (_ended)
            {
                break;
            }

            int posState = (int)_written & _pbMask;
            if (Bit(ref _isMatch[(_state << 4) + posState]) == 0)
            {
                Literal();
                continue;
            }

            int length;
            if (Bit(ref _isRep[_state]) != 0)
            {
                if (_written == 0)
                {
                    throw new InvalidDataException("données LZMA abîmées");
                }

                if (Bit(ref _isRepG0[_state]) == 0)
                {
                    if (Bit(ref _isRep0Long[(_state << 4) + posState]) == 0)
                    {
                        _state = _state < 7 ? 9 : 11;
                        Check();
                        _matchLeft = 1;
                        continue;
                    }
                }
                else
                {
                    uint distance;
                    if (Bit(ref _isRepG1[_state]) == 0)
                    {
                        distance = _rep1;
                    }
                    else
                    {
                        if (Bit(ref _isRepG2[_state]) == 0)
                        {
                            distance = _rep2;
                        }
                        else
                        {
                            distance = _rep3;
                            _rep3 = _rep2;
                        }

                        _rep2 = _rep1;
                    }

                    _rep1 = _rep0;
                    _rep0 = distance;
                }

                length = Length(_repLen, posState);
                _state = _state < 7 ? 8 : 11;
            }
            else
            {
                _rep3 = _rep2;
                _rep2 = _rep1;
                _rep1 = _rep0;
                length = Length(_len, posState);
                _state = _state < 7 ? 7 : 10;
                _rep0 = Distance(length);
                if (_rep0 == uint.MaxValue)
                {
                    _ended = true; // marque de fin
                    break;
                }
            }

            Check();
            _matchLeft = length + MinMatch;
        }

        return _winPos - start;
    }

    private void Check()
    {
        if (_rep0 >= _written || _rep0 >= _window.Length)
        {
            throw new InvalidDataException("données LZMA abîmées");
        }
    }

    private void CopyMatch(int end)
    {
        int count = Math.Min(_matchLeft, end - _winPos);
        long from = _winPos - 1L - _rep0;
        if (from < 0)
        {
            from += _window.Length;
        }

        int source = (int)from;
        for (int i = 0; i < count; i++)
        {
            _window[_winPos++] = _window[source++];
            if (source == _window.Length)
            {
                source = 0;
            }
        }

        _matchLeft -= count;
        _written += count;
    }

    private void Literal()
    {
        int previous = _written > 0 ? Back(0) : 0;
        int start = 0x300 * ((((int)_written & _lpMask) << _lc) + (previous >> (8 - _lc)));
        int symbol = 1;
        if (_state >= 7)
        {
            Check();
            int match = Back(_rep0);
            do
            {
                int matchBit = (match >> 7) & 1;
                match <<= 1;
                int bit = Bit(ref _literal[start + ((1 + matchBit) << 8) + symbol]);
                symbol = (symbol << 1) | bit;
                if (matchBit != bit)
                {
                    break;
                }
            }
            while (symbol < 0x100);
        }

        while (symbol < 0x100)
        {
            symbol = (symbol << 1) | Bit(ref _literal[start + symbol]);
        }

        _window[_winPos++] = (byte)symbol;
        _written++;
        _state = _state < 4 ? 0 : _state < 10 ? _state - 3 : _state - 6;
    }
}
