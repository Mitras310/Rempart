using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Rempart.Core.Engine;

/// <summary>
/// Empreinte « Authenticode » d'un programme : celle que sa signature protège. La somme de contrôle et la zone de signature n'y comptent
/// pas : on peut les changer sans abîmer la signature, donc changer l'empreinte ordinaire d'un pilote dangereux et passer à travers une
/// liste. Celle-ci ne bouge pas.
/// </summary>
public static class SignedHash
{
    private const long Largest = 64L << 20;

    /// <summary>Empreinte SHA-256 en minuscules, ou null si ce n'est pas un programme lisible.</summary>
    public static string? Compute(Stream file)
    {
        if (file.Length is < 256 or > Largest)
        {
            return null;
        }

        byte[] data = new byte[file.Length];
        file.Position = 0;
        file.ReadExactly(data);
        return Compute(data);
    }

    public static string? Compute(ReadOnlySpan<byte> data)
    {
        if (data.Length < 256 || data[0] != 'M' || data[1] != 'Z')
        {
            return null;
        }

        int pe = BinaryPrimitives.ReadInt32LittleEndian(data[0x3C..]);
        if (pe < 0x40 || pe > data.Length - 0x100 || BinaryPrimitives.ReadUInt32LittleEndian(data[pe..]) != 0x4550)
        {
            return null;
        }

        int optional = pe + 0x18, checksum = optional + 64;
        bool wide = BinaryPrimitives.ReadUInt16LittleEndian(data[optional..]) == 0x20B;
        int count = BinaryPrimitives.ReadInt32LittleEndian(data[(optional + (wide ? 108 : 92))..]), entry = optional + (wide ? 112 : 96) + 32;
        int end = data.Length;
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        sha.AppendData(data[..checksum]);
        if (count > 4)
        {
            uint start = BinaryPrimitives.ReadUInt32LittleEndian(data[entry..]), size = BinaryPrimitives.ReadUInt32LittleEndian(data[(entry + 4)..]);
            if (size > 0 && start >= entry + 8 && start < data.Length)
            {
                end = (int)start;
            }

            sha.AppendData(data[(checksum + 4)..entry]);
            sha.AppendData(data[(entry + 8)..end]);
            if (size > 0 && (long)start + size < data.Length)
            {
                sha.AppendData(data[(int)(start + size)..]); // données ajoutées après la signature
            }
        }
        else
        {
            sha.AppendData(data[(checksum + 4)..]);
        }

        if (end == data.Length && end % 8 != 0)
        {
            sha.AppendData(new byte[8 - end % 8]);
        }

        return Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();
    }
}
