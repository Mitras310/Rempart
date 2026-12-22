using System;
using System.IO;
using System.Threading.Tasks;
using System.Windows.Media.Imaging;

namespace Rempart.UI.Infrastructure;

/// <summary>
/// Le vol de la caméra entre l'accueil et un bastion : trente images calculées d'avance, dans un fichier posé à côté de Rempart
/// (dossier Citadelle). Elles sont décodées au fur et à mesure, quelques-unes d'avance, et rendues dès qu'elles sont passées :
/// les garder toutes prendrait plus de 80 Mo.
/// </summary>
public sealed class CitadelFilm
{
    /// <summary>Durée du vol, en millisecondes.</summary>
    public const double Duration = 1150;

    private const int Ahead = 7;
    private readonly byte[] _file;
    private readonly (int Start, int Length)[] _parts;
    private readonly Task<BitmapSource?>?[] _frames;

    private CitadelFilm(byte[] file)
    {
        _file = file;
        if (file.Length < 8 || file[0] != 'R' || file[1] != 'V' || file[2] != 'O' || file[3] != 'L')
        {
            throw new InvalidDataException("Vol illisible.");
        }

        int count = BitConverter.ToInt32(file, 4), at = 8 + 4 * count;
        if (count is < 2 or > 240)
        {
            throw new InvalidDataException("Vol illisible.");
        }

        _parts = new (int, int)[count];
        for (int i = 0; i < count; i++)
        {
            int length = BitConverter.ToInt32(file, 8 + 4 * i);
            if (length <= 0 || length > file.Length - at)
            {
                throw new InvalidDataException("Vol incomplet.");
            }

            _parts[i] = (at, length);
            at += length;
        }

        _frames = new Task<BitmapSource?>?[count];
    }

    public static string Folder => Path.Combine(AppContext.BaseDirectory, "Citadelle");

    private static string Mode(bool day) => day ? "jour" : "nuit";

    /// <returns>Le vol, ou rien si le fichier manque : la vue change alors sans mouvement.</returns>
    public static Task<CitadelFilm?> LoadAsync(bool day, int bastion) => Task.Run(() =>
    {
        try
        {
            return new CitadelFilm(ReadFile($"{Mode(day)}-{bastion}.vol"));
        }
        catch (Exception)
        {
            return null;
        }
    });

    /// <summary>Un bastion vu de près, dans un de ses quatre états (voir <see cref="CitadelPicture"/>).</summary>
    /// <param name="width">Largeur à décoder ; 0 : toute la finesse de l'image.</param>
    public static BitmapSource? Still(bool day, int bastion, char state, int width)
    {
        try
        {
            return Decode(new MemoryStream(ReadFile($"{Mode(day)}-{bastion}-{state}.jpg")), width);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static byte[] ReadFile(string name)
    {
        using var stream = new FileStream(Path.Combine(Folder, name), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var bytes = new byte[stream.Length];
        stream.ReadExactly(bytes);
        return bytes;
    }

    private static BitmapSource Decode(Stream stream, int width = 0)
    {
        using (stream)
        {
            var image = new BitmapImage();
            image.BeginInit();
            image.CacheOption = BitmapCacheOption.OnLoad;
            image.CreateOptions = BitmapCreateOptions.IgnoreColorProfile;
            image.DecodePixelWidth = width;
            image.StreamSource = stream;
            image.EndInit();
            image.Freeze();
            return image;
        }
    }

    public int Count => _parts.Length;

    /// <summary>Prépare les images à venir dans le sens du vol, et rend celles qui sont passées.</summary>
    public void Follow(int at, bool back)
    {
        for (int i = 0; i < Count; i++)
        {
            int lead = back ? at - i : i - at;
            if (lead is >= -1 and <= Ahead)
            {
                int index = i;
                _frames[i] ??= Task.Run(() =>
                {
                    try
                    {
                        return (BitmapSource?)Decode(new MemoryStream(_file, _parts[index].Start, _parts[index].Length, writable: false));
                    }
                    catch (Exception)
                    {
                        return null;
                    }
                });
            }
            else
            {
                _frames[i] = null;
            }
        }
    }

    /// <summary>L'image demandée si elle est prête.</summary>
    public BitmapSource? Frame(int index) =>
        index >= 0 && index < Count && _frames[index] is { IsCompletedSuccessfully: true } ready ? ready.Result : null;

    /// <summary>L'image prête la plus proche de celle-ci : sur un PC occupé, mieux vaut une image un peu en retard qu'un vol figé.</summary>
    public int Nearest(int index)
    {
        for (int away = 0; away <= Ahead; away++)
        {
            if (Frame(index - away) is not null)
            {
                return index - away;
            }

            if (Frame(index + away) is not null)
            {
                return index + away;
            }
        }

        return -1;
    }

    /// <summary>Attend les premières images du vol (une seconde et demie au plus).</summary>
    public Task ReadyAsync(bool back)
    {
        int first = back ? Count - 1 : 0, way = back ? -1 : 1;
        Follow(first, back);
        return Task.WhenAny(Task.WhenAll(_frames[first]!, _frames[first + way]!, _frames[first + 2 * way]!), Task.Delay(1500));
    }

    public void Release() => Array.Clear(_frames);
}
