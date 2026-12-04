using System.IO.Compression;
using System.Numerics;
using Rempart.Core.Models;

namespace Rempart.Service.Agents;

/// <summary>
/// Icônes des familles d'agents, dessinées par calcul (champs de distance signée, anticrénelés à toute taille) : aucune
/// image à livrer, et chaque famille se reconnaît d'un coup d'œil dans le Gestionnaire des tâches.
///   • Sentinelles : bouclier à l'œil, bleu ;
///   • Immunité : anticorps en Y, violet ;
///   • Nettoyeurs : balai, ambre.
/// </summary>
internal static class AgentIcons
{
    private static readonly int[] Sizes = { 16, 20, 24, 32, 40, 48, 64, 256 };

    public sealed record Image(int Size, byte[] Data);

    public static List<Image> Images(AgentFamily family)
    {
        var list = new List<Image>();
        foreach (int size in Sizes)
        {
            var rgba = Render(family, size);
            list.Add(new Image(size, size >= 256 ? Png(rgba, size) : Dib(rgba, size)));
        }

        return list;
    }

    /// <summary>Fichier .ico complet (pour l'aperçu et les tests).</summary>
    public static byte[] Ico(AgentFamily family)
    {
        var images = Images(family);
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms);
        w.Write((ushort)0);
        w.Write((ushort)1);
        w.Write((ushort)images.Count);
        int offset = 6 + 16 * images.Count;
        foreach (var img in images)
        {
            w.Write((byte)(img.Size >= 256 ? 0 : img.Size));
            w.Write((byte)(img.Size >= 256 ? 0 : img.Size));
            w.Write((byte)0);
            w.Write((byte)0);
            w.Write((ushort)1);
            w.Write((ushort)32);
            w.Write(img.Data.Length);
            w.Write(offset);
            offset += img.Data.Length;
        }

        foreach (var img in images)
        {
            w.Write(img.Data);
        }

        w.Flush();
        return ms.ToArray();
    }

    /// <summary>Répertoire d'icônes (RT_GROUP_ICON) qui référence les images RT_ICON numérotées à partir de <paramref name="firstId"/>.</summary>
    public static byte[] GroupResource(List<Image> images, ushort firstId)
    {
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms);
        w.Write((ushort)0);
        w.Write((ushort)1);
        w.Write((ushort)images.Count);
        for (int i = 0; i < images.Count; i++)
        {
            var img = images[i];
            w.Write((byte)(img.Size >= 256 ? 0 : img.Size));
            w.Write((byte)(img.Size >= 256 ? 0 : img.Size));
            w.Write((byte)0);
            w.Write((byte)0);
            w.Write((ushort)1);
            w.Write((ushort)32);
            w.Write(img.Data.Length);
            w.Write((ushort)(firstId + i));
        }

        w.Flush();
        return ms.ToArray();
    }

    // ------------------------------------------------------------------ Dessin

    private static (Vector3 Top, Vector3 Bottom) Palette(AgentFamily f) => f switch
    {
        AgentFamily.Sentinelle => (Rgb(0x5B9BFF), Rgb(0x1D4ED8)),
        AgentFamily.Immunite => (Rgb(0xB794FF), Rgb(0x6D28D9)),
        _ => (Rgb(0xFCC64A), Rgb(0xD97706))
    };

    private static Vector3 Rgb(int hex) => new(((hex >> 16) & 255) / 255f, ((hex >> 8) & 255) / 255f, (hex & 255) / 255f);

    /// <summary>Pixels RGBA (non prémultipliés), ligne du haut en premier.</summary>
    public static byte[] Render(AgentFamily family, int size)
    {
        var (top, bottom) = Palette(family);
        var px = new byte[size * size * 4];
        float pixel = 1f / size;
        float inset = size <= 20 ? 0.0f : 0.04f;
        for (int y = 0; y < size; y++)
        {
            for (int x = 0; x < size; x++)
            {
                var p = new Vector2((x + 0.5f) / size, (y + 0.5f) / size);
                float dBg = RoundedBox(p, new Vector2(0.5f, 0.5f), new Vector2(0.5f - inset, 0.5f - inset), 0.22f);
                float aBg = Coverage(dBg, pixel);
                if (aBg <= 0)
                {
                    continue;
                }

                float t = Math.Clamp((p.Y - inset) / (1 - 2 * inset), 0, 1);
                var color = Vector3.Lerp(top, bottom, t);
                // reflet doux en haut
                color = Vector3.Lerp(color, Vector3.One, 0.10f * MathF.Max(0, 1 - p.Y * 2.2f));

                float dGlyph = Glyph(family, p);
                if (size >= 40)
                {
                    float shadow = Coverage(Glyph(family, p - new Vector2(0, 0.025f)) - 0.01f, pixel * 4) * 0.28f;
                    color = Vector3.Lerp(color, Vector3.Zero, shadow);
                }

                float g = Coverage(dGlyph, pixel);
                color = Vector3.Lerp(color, Vector3.One, g);

                // liseré clair sur le bord du fond (relief)
                float rim = Coverage(MathF.Abs(dBg + pixel * 0.9f) - pixel * 0.5f, pixel) * (size >= 32 ? 0.18f : 0f);
                color = Vector3.Lerp(color, Vector3.One, rim * (1 - g));

                int i = (y * size + x) * 4;
                px[i] = (byte)Math.Round(Math.Clamp(color.X, 0, 1) * 255);
                px[i + 1] = (byte)Math.Round(Math.Clamp(color.Y, 0, 1) * 255);
                px[i + 2] = (byte)Math.Round(Math.Clamp(color.Z, 0, 1) * 255);
                px[i + 3] = (byte)Math.Round(aBg * 255);
            }
        }

        return px;
    }

    private static float Coverage(float d, float pixel) => Math.Clamp(0.5f - d / pixel, 0, 1);

    private static float Glyph(AgentFamily family, Vector2 p) => family switch
    {
        AgentFamily.Sentinelle => Shield(p),
        AgentFamily.Immunite => AntibodyShape(p),
        _ => Broom(p)
    };

    private static readonly Vector2[] ShieldOutline = BuildShield();

    private static Vector2[] BuildShield()
    {
        var pts = new List<Vector2> { new(0.5f, 0.15f), new(0.77f, 0.25f), new(0.77f, 0.47f) };
        // flanc droit arrondi jusqu'à la pointe
        for (int i = 1; i <= 10; i++)
        {
            float t = i / 10f;
            pts.Add(QuadBezier(new Vector2(0.77f, 0.47f), new Vector2(0.75f, 0.72f), new Vector2(0.5f, 0.86f), t));
        }

        for (int i = 1; i < 10; i++)
        {
            float t = i / 10f;
            pts.Add(QuadBezier(new Vector2(0.5f, 0.86f), new Vector2(0.25f, 0.72f), new Vector2(0.23f, 0.47f), t));
        }

        pts.Add(new Vector2(0.23f, 0.47f));
        pts.Add(new Vector2(0.23f, 0.25f));
        return pts.ToArray();
    }

    private static Vector2 QuadBezier(Vector2 a, Vector2 b, Vector2 c, float t) =>
        (1 - t) * (1 - t) * a + 2 * (1 - t) * t * b + t * t * c;

    /// <summary>Bouclier évidé d'un œil (amande + pupille).</summary>
    private static float Shield(Vector2 p)
    {
        float shield = Polygon(ShieldOutline, p);
        var c = new Vector2(0.5f, 0.47f);
        const float r = 0.2206f, o = 0.1406f;
        float lens = MathF.Max(Circle(p, c + new Vector2(0, o), r), Circle(p, c - new Vector2(0, o), r));
        float pupil = Circle(p, c, 0.048f);
        float eye = MathF.Max(lens, -pupil);
        return MathF.Max(shield, -eye);
    }

    /// <summary>Anticorps : un Y aux bras terminés par les sites de reconnaissance.</summary>
    private static float AntibodyShape(Vector2 p)
    {
        const float w = 0.062f;
        var fork = new Vector2(0.5f, 0.53f);
        float d = Capsule(p, new Vector2(0.5f, 0.82f), fork, w);
        d = MathF.Min(d, Capsule(p, fork, new Vector2(0.31f, 0.32f), w));
        d = MathF.Min(d, Capsule(p, fork, new Vector2(0.69f, 0.32f), w));
        d = MathF.Min(d, Circle(p, new Vector2(0.28f, 0.28f), 0.095f));
        d = MathF.Min(d, Circle(p, new Vector2(0.72f, 0.28f), 0.095f));
        // creux des sites de reconnaissance (l'antigène s'y loge)
        d = MathF.Max(d, -Circle(p, new Vector2(0.24f, 0.22f), 0.045f));
        d = MathF.Max(d, -Circle(p, new Vector2(0.76f, 0.22f), 0.045f));
        return d;
    }

    private static readonly Vector2[] Bristles =
    {
        new(0.37f, 0.50f), new(0.59f, 0.63f), new(0.46f, 0.87f), new(0.17f, 0.72f)
    };

    /// <summary>Balai et deux étincelles de propreté.</summary>
    private static float Broom(Vector2 p)
    {
        float handle = Capsule(p, new Vector2(0.74f, 0.16f), new Vector2(0.49f, 0.55f), 0.048f);
        float head = Polygon(Bristles, p) - 0.012f;
        float band = Capsule(p, new Vector2(0.36f, 0.49f), new Vector2(0.60f, 0.62f), 0.04f);
        float d = MathF.Min(handle, MathF.Min(head, band));
        // fentes entre les brins
        for (int i = 1; i <= 2; i++)
        {
            float t = i / 3f;
            var a = Vector2.Lerp(new Vector2(0.37f, 0.50f), new Vector2(0.59f, 0.63f), t) + new Vector2(-0.03f, 0.07f);
            var b = Vector2.Lerp(new Vector2(0.17f, 0.72f), new Vector2(0.46f, 0.87f), t);
            d = MathF.Max(d, -Capsule(p, a, b, 0.012f));
        }

        d = MathF.Min(d, Sparkle(p, new Vector2(0.27f, 0.28f), 0.10f));
        d = MathF.Min(d, Sparkle(p, new Vector2(0.80f, 0.68f), 0.065f));
        return d;
    }

    /// <summary>Étoile à quatre branches (deux losanges très effilés).</summary>
    private static float Sparkle(Vector2 p, Vector2 c, float r)
    {
        var q = Vector2.Abs(p - c);
        float d1 = (q.X / r + q.Y / (r * 0.28f)) - 1;
        float d2 = (q.X / (r * 0.28f) + q.Y / r) - 1;
        return MathF.Min(d1, d2) * r * 0.28f;
    }

    private static float Circle(Vector2 p, Vector2 c, float r) => Vector2.Distance(p, c) - r;

    private static float Capsule(Vector2 p, Vector2 a, Vector2 b, float r)
    {
        var pa = p - a;
        var ba = b - a;
        float h = Math.Clamp(Vector2.Dot(pa, ba) / Vector2.Dot(ba, ba), 0, 1);
        return (pa - ba * h).Length() - r;
    }

    private static float RoundedBox(Vector2 p, Vector2 center, Vector2 half, float radius)
    {
        var q = Vector2.Abs(p - center) - (half - new Vector2(radius));
        return Vector2.Max(q, Vector2.Zero).Length() + MathF.Min(MathF.Max(q.X, q.Y), 0) - radius;
    }

    private static float Polygon(Vector2[] v, Vector2 p)
    {
        float d = Vector2.DistanceSquared(p, v[0]);
        float s = 1;
        for (int i = 0, j = v.Length - 1; i < v.Length; j = i, i++)
        {
            var e = v[j] - v[i];
            var w = p - v[i];
            var b = w - e * Math.Clamp(Vector2.Dot(w, e) / Vector2.Dot(e, e), 0, 1);
            d = MathF.Min(d, Vector2.Dot(b, b));
            bool c1 = p.Y >= v[i].Y, c2 = p.Y < v[j].Y, c3 = e.X * w.Y > e.Y * w.X;
            if (c1 && c2 && c3 || !c1 && !c2 && !c3)
            {
                s = -s;
            }
        }

        return s * MathF.Sqrt(d);
    }

    // ------------------------------------------------------------------ Encodage

    /// <summary>Image d'icône « classique » : BITMAPINFOHEADER + pixels BGRA de bas en haut + masque vide.</summary>
    private static byte[] Dib(byte[] rgba, int size)
    {
        int maskRow = (size + 31) / 32 * 4;
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms);
        w.Write(40);
        w.Write(size);
        w.Write(size * 2);
        w.Write((ushort)1);
        w.Write((ushort)32);
        w.Write(0);
        w.Write(size * size * 4 + maskRow * size);
        w.Write(0);
        w.Write(0);
        w.Write(0);
        w.Write(0);
        for (int y = size - 1; y >= 0; y--)
        {
            for (int x = 0; x < size; x++)
            {
                int i = (y * size + x) * 4;
                w.Write(rgba[i + 2]);
                w.Write(rgba[i + 1]);
                w.Write(rgba[i]);
                w.Write(rgba[i + 3]);
            }
        }

        w.Write(new byte[maskRow * size]);
        w.Flush();
        return ms.ToArray();
    }

    private static byte[] Png(byte[] rgba, int size)
    {
        using var ms = new MemoryStream();
        ms.Write(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A });
        var ihdr = new byte[13];
        WriteBe(ihdr, 0, size);
        WriteBe(ihdr, 4, size);
        ihdr[8] = 8;
        ihdr[9] = 6;
        Chunk(ms, "IHDR", ihdr);
        using (var raw = new MemoryStream())
        {
            using (var z = new ZLibStream(raw, CompressionLevel.Optimal, leaveOpen: true))
            {
                for (int y = 0; y < size; y++)
                {
                    z.WriteByte(0);
                    z.Write(rgba, y * size * 4, size * 4);
                }
            }

            Chunk(ms, "IDAT", raw.ToArray());
        }

        Chunk(ms, "IEND", Array.Empty<byte>());
        return ms.ToArray();
    }

    private static void Chunk(Stream s, string type, byte[] data)
    {
        var len = new byte[4];
        WriteBe(len, 0, data.Length);
        s.Write(len);
        var typeBytes = System.Text.Encoding.ASCII.GetBytes(type);
        s.Write(typeBytes);
        s.Write(data);
        uint crc = Crc32(typeBytes, 0xFFFFFFFF);
        crc = Crc32(data, crc) ^ 0xFFFFFFFF;
        var c = new byte[4];
        WriteBe(c, 0, (int)crc);
        s.Write(c);
    }

    private static void WriteBe(byte[] b, int o, int v)
    {
        b[o] = (byte)(v >> 24);
        b[o + 1] = (byte)(v >> 16);
        b[o + 2] = (byte)(v >> 8);
        b[o + 3] = (byte)v;
    }

    private static uint[]? _crcTable;

    private static uint Crc32(byte[] data, uint crc)
    {
        var table = _crcTable ??= Enumerable.Range(0, 256).Select(n =>
        {
            uint c = (uint)n;
            for (int k = 0; k < 8; k++)
            {
                c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1;
            }

            return c;
        }).ToArray();
        foreach (byte b in data)
        {
            crc = table[(crc ^ b) & 0xFF] ^ (crc >> 8);
        }

        return crc;
    }
}
