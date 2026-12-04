namespace Rempart.Core.Engine;

/// <summary>Entropie de Shannon (0 = uniforme, 8 = aléatoire / chiffré / compressé).</summary>
public static class Entropy
{
    public static double Compute(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return 0;
        }

        Span<int> counts = stackalloc int[256];
        foreach (byte b in data)
        {
            counts[b]++;
        }

        double entropy = 0;
        double length = data.Length;
        for (int i = 0; i < 256; i++)
        {
            if (counts[i] == 0)
            {
                continue;
            }

            double p = counts[i] / length;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }

    public static double ComputeText(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return 0;
        }

        var counts = new Dictionary<char, int>();
        foreach (char c in text)
        {
            counts[c] = counts.TryGetValue(c, out int n) ? n + 1 : 1;
        }

        double entropy = 0;
        double length = text.Length;
        foreach (int count in counts.Values)
        {
            double p = count / length;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }
}
