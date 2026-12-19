using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Media;
using System.Runtime.InteropServices;
using System.Threading.Tasks;

namespace Rempart.UI.Services;

public enum AlertSound
{
    /// <summary>Une menace vient d'être bloquée : deux notes fermes, qui retombent (« c'est réglé »).</summary>
    Blocked,

    /// <summary>Plusieurs menaces coup sur coup : une alarme brève, deux salves, puis une note grave qui conclut.</summary>
    Attack,

    /// <summary>Rempart demande votre avis (programme en pause, pare-feu) : deux notes qui montent, comme une question.</summary>
    Decision,

    /// <summary>Analyse terminée sans menace : un arpège doux.</summary>
    ScanDone
}

/// <summary>
/// Signaux sonores de Rempart. Les sons sont originaux et composés ici même (aucun fichier à livrer) : timbres de cloche
/// de verre et de marimba, légère réverbération, volume réglable. Règles d'un logiciel sérieux :
/// <list type="bullet">
/// <item>jamais de rafale : chaque son a son délai minimal, et l'alarme d'attaque fait taire les petits signaux un moment ;</item>
/// <item>silence pendant un jeu, une vidéo ou une présentation en plein écran, sauf l'alarme d'attaque ;</item>
/// <item>désactivables d'un clic (Paramètres &gt; Interface), mémorisés pour l'utilisateur.</item>
/// </list>
/// </summary>
public static class AlertSounds
{
    private const int Rate = 44100;

    private static readonly object Gate = new();
    private static readonly Dictionary<(AlertSound, string), byte[]> Cache = new();
    private static readonly Dictionary<AlertSound, DateTime> LastPlayed = new();
    private static DateTime _lastAnyUtc;

    private static readonly Dictionary<AlertSound, TimeSpan> MinGap = new()
    {
        [AlertSound.Blocked] = TimeSpan.FromSeconds(5),
        [AlertSound.Attack] = TimeSpan.FromSeconds(60),
        [AlertSound.Decision] = TimeSpan.FromSeconds(4),
        [AlertSound.ScanDone] = TimeSpan.Zero
    };

    /// <summary>Captures d'écran (--snapshot) : aucun son.</summary>
    public static bool Muted { get; set; }

    public static bool Enabled
    {
        get => InterfacePrefs.Get("sounds") != "off";
        set => InterfacePrefs.Set("sounds", value ? "on" : "off");
    }

    /// <summary>« low », « normal » ou « high ».</summary>
    public static string Volume
    {
        get => InterfacePrefs.Get("soundVolume") is "low" or "high" ? InterfacePrefs.Get("soundVolume")! : "normal";
        set => InterfacePrefs.Set("soundVolume", value is "low" or "high" ? value : "normal");
    }

    /// <summary>Joue un signal, sauf s'il est désactivé, trop rapproché du précédent ou malvenu (plein écran).</summary>
    public static void Play(AlertSound sound)
    {
        if (Muted || !Enabled)
        {
            return;
        }

        if (sound != AlertSound.Attack && UserIsBusy())
        {
            return;
        }

        var now = DateTime.UtcNow;
        lock (Gate)
        {
            if (LastPlayed.TryGetValue(sound, out var last) && now - last < MinGap[sound])
            {
                return;
            }

            if (sound != AlertSound.Attack)
            {
                // Juste après l'alarme, les petits signaux se taisent : l'alarme a déjà tout dit.
                if (LastPlayed.TryGetValue(AlertSound.Attack, out var alarm) && now - alarm < TimeSpan.FromSeconds(45))
                {
                    return;
                }

                if (now - _lastAnyUtc < TimeSpan.FromSeconds(1.5))
                {
                    return;
                }
            }

            LastPlayed[sound] = now;
            _lastAnyUtc = now;
        }

        Start(sound, Volume);
    }

    /// <summary>Écoute depuis les Paramètres : toujours jouée (même si les signaux sont coupés).</summary>
    public static void Preview(AlertSound sound)
    {
        if (!Muted)
        {
            Start(sound, Volume);
        }
    }

    /// <summary>Écrit les quatre sons en WAV (outil de développement : --snapshot).</summary>
    public static void Export(string directory)
    {
        Directory.CreateDirectory(directory);
        foreach (var sound in Enum.GetValues<AlertSound>())
        {
            File.WriteAllBytes(Path.Combine(directory, FileName(sound)), Get(sound, "normal"));
        }
    }

    private static string FileName(AlertSound sound) => sound switch
    {
        AlertSound.Blocked => "menace-bloquee.wav",
        AlertSound.Attack => "attaque-en-cours.wav",
        AlertSound.Decision => "decision-demandee.wav",
        _ => "analyse-terminee.wav"
    };

    private static void Start(AlertSound sound, string volume)
    {
        // Lecture synchrone sur un fil à part : le tampon reste en place pendant toute la lecture.
        Task.Run(() =>
        {
            try
            {
                using var stream = new MemoryStream(Get(sound, volume), writable: false);
                using var player = new SoundPlayer(stream);
                player.PlaySync();
            }
            catch
            {
                // pas de sortie audio : sans gravité
            }
        });
    }

    private static byte[] Get(AlertSound sound, string volume)
    {
        lock (Cache)
        {
            if (!Cache.TryGetValue((sound, volume), out var wav))
            {
                wav = Render(sound, volume);
                Cache[(sound, volume)] = wav;
            }

            return wav;
        }
    }

    // ------------------------------------------------------------------ Plein écran

    [DllImport("shell32.dll")]
    private static extern int SHQueryUserNotificationState(out int state);

    /// <summary>Jeu ou application en plein écran, présentation en cours : Windows lui-même retient ses notifications.</summary>
    internal static bool UserIsBusy()
    {
        try
        {
            // 2 : plein écran · 3 : jeu Direct3D plein écran · 4 : mode présentation · 7 : application du Store en plein écran
            return SHQueryUserNotificationState(out int state) == 0 && state is 2 or 3 or 4 or 7;
        }
        catch
        {
            return false;
        }
    }

    // ------------------------------------------------------------------ Composition

    private enum Timbre
    {
        Glass,
        Mallet,
        Body
    }

    private readonly record struct Note(double At, double Hz, double Amp, double Decay, Timbre Timbre);

    // Fréquences (la4 = 440 Hz)
    private const double A3 = 220.00, D4 = 293.66, A4 = 440.00, C5 = 523.25, D5 = 587.33, E5 = 659.25, G5 = 783.99;
    private const double B5 = 987.77, C6 = 1046.50, Cs6 = 1108.73, E6 = 1318.51;

    // Durées : constante de décroissance de chaque note (−40 dB au bout de 4,6 fois cette durée) ; un signal dure 1,5 à 2,5 s.
    private static Note[] Score(AlertSound sound) => sound switch
    {
        AlertSound.Blocked => new[]
        {
            new Note(0.00, G5, 0.80, 0.22, Timbre.Glass),
            new Note(0.12, D5, 1.00, 0.32, Timbre.Glass),
            new Note(0.12, D4, 0.32, 0.26, Timbre.Body)
        },
        AlertSound.Attack => new[]
        {
            new Note(0.00, E6, 0.85, 0.08, Timbre.Mallet),
            new Note(0.11, Cs6, 0.80, 0.08, Timbre.Mallet),
            new Note(0.22, E6, 0.85, 0.08, Timbre.Mallet),
            new Note(0.33, Cs6, 0.80, 0.10, Timbre.Mallet),
            new Note(0.00, A3, 0.38, 0.14, Timbre.Body),
            new Note(0.58, E6, 0.85, 0.08, Timbre.Mallet),
            new Note(0.69, Cs6, 0.80, 0.08, Timbre.Mallet),
            new Note(0.80, E6, 0.85, 0.08, Timbre.Mallet),
            new Note(0.91, Cs6, 0.80, 0.10, Timbre.Mallet),
            new Note(0.58, A3, 0.38, 0.14, Timbre.Body),
            new Note(1.10, A4, 0.70, 0.28, Timbre.Glass),
            new Note(1.10, A3, 0.30, 0.24, Timbre.Body)
        },
        AlertSound.Decision => new[]
        {
            new Note(0.00, E5, 0.75, 0.18, Timbre.Glass),
            new Note(0.13, B5, 0.90, 0.30, Timbre.Glass)
        },
        _ => new[]
        {
            new Note(0.00, C5, 0.60, 0.20, Timbre.Glass),
            new Note(0.07, E5, 0.62, 0.20, Timbre.Glass),
            new Note(0.14, G5, 0.66, 0.22, Timbre.Glass),
            new Note(0.21, C6, 0.80, 0.36, Timbre.Glass)
        }
    };

    /// <summary>Partiels de chaque timbre : rapport de fréquence, amplitude, durée relative (les aigus s'éteignent plus vite).</summary>
    private static (double Ratio, double Amp, double Decay)[] Partials(Timbre timbre) => timbre switch
    {
        Timbre.Glass => new[] { (1.0, 1.0, 1.0), (2.0, 0.28, 0.55), (3.0, 0.10, 0.35), (4.2, 0.05, 0.22) },
        Timbre.Mallet => new[] { (1.0, 1.0, 1.0), (3.93, 0.20, 0.22), (9.1, 0.05, 0.10) },
        _ => new[] { (1.0, 1.0, 1.0), (2.0, 0.12, 0.60) }
    };

    /// <summary>Niveau relatif de chaque son : l'alarme passe devant, l'arpège de fin d'analyse reste discret.</summary>
    private static double Loudness(AlertSound sound) => sound switch
    {
        AlertSound.Attack => 1.0,
        AlertSound.Blocked => 0.92,
        AlertSound.Decision => 0.8,
        _ => 0.68
    };

    private static byte[] Render(AlertSound sound, string volume)
    {
        var notes = Score(sound);
        double end = notes.Max(n => n.At + n.Decay * 5.5);
        int length = (int)((end + 0.5) * Rate);
        var dry = new float[length];

        foreach (var note in notes)
        {
            var partials = Partials(note.Timbre);
            int start = (int)(note.At * Rate);
            int count = Math.Min(length - start, (int)(note.Decay * 5.5 * Rate));
            double attack = note.Timbre == Timbre.Mallet ? 0.002 : 0.005;
            for (int i = 0; i < count; i++)
            {
                double t = i / (double)Rate;
                double s = 0;
                foreach (var (ratio, amp, decay) in partials)
                {
                    s += amp * Math.Exp(-t / (note.Decay * decay)) * Math.Sin(2 * Math.PI * note.Hz * ratio * t);
                }

                if (note.Timbre == Timbre.Glass)
                {
                    // Seconde voix à peine désaccordée : un son plus ample, qui « chante ».
                    s += 0.25 * Math.Exp(-t / note.Decay) * Math.Sin(2 * Math.PI * note.Hz * 1.0035 * t);
                }

                dry[start + i] += (float)(note.Amp * Math.Min(1, t / attack) * s);
            }
        }

        var wet = Reverb(dry);
        var mix = new float[length];
        for (int i = 0; i < length; i++)
        {
            mix[i] = dry[i] + 0.22f * wet[i];
        }

        // Coupe la traîne inaudible (sous −48 dB), puis fondu de 60 ms : aucune fin abrupte.
        float peak = mix.Max(MathF.Abs);
        int last = Array.FindLastIndex(mix, v => MathF.Abs(v) > peak * 0.004f);
        int trimmed = Math.Min(length, Math.Max(last, 0) + Rate / 50);
        int fade = Math.Min(trimmed, Rate * 6 / 100);
        for (int i = 0; i < fade; i++)
        {
            mix[trimmed - 1 - i] *= i / (float)fade;
        }

        double level = volume switch { "low" => 0.22, "high" => 0.72, _ => 0.42 } * Loudness(sound);
        return ToWav(mix.AsSpan(0, trimmed), level / Math.Max(peak, 1e-6));
    }

    /// <summary>Réverbération de petite pièce (Schroeder : quatre filtres en peigne amortis, deux passe-tout).</summary>
    private static float[] Reverb(float[] input)
    {
        int[] combs = { 1116, 1188, 1277, 1356 };
        int[] allpasses = { 556, 441 };
        var output = new float[input.Length];
        foreach (int delay in combs)
        {
            var buffer = new float[delay];
            int index = 0;
            float store = 0;
            for (int i = 0; i < input.Length; i++)
            {
                float y = buffer[index];
                store = y * 0.8f + store * 0.2f;
                buffer[index] = input[i] + store * 0.72f;
                output[i] += y * 0.25f;
                if (++index == delay)
                {
                    index = 0;
                }
            }
        }

        foreach (int delay in allpasses)
        {
            var buffer = new float[delay];
            int index = 0;
            for (int i = 0; i < output.Length; i++)
            {
                float b = buffer[index];
                float y = -output[i] + b;
                buffer[index] = output[i] + b * 0.5f;
                output[i] = y;
                if (++index == delay)
                {
                    index = 0;
                }
            }
        }

        return output;
    }

    private static byte[] ToWav(ReadOnlySpan<float> samples, double scale)
    {
        int dataBytes = samples.Length * 2;
        using var ms = new MemoryStream(44 + dataBytes);
        using var w = new BinaryWriter(ms);
        w.Write("RIFF"u8);
        w.Write(36 + dataBytes);
        w.Write("WAVE"u8);
        w.Write("fmt "u8);
        w.Write(16);
        w.Write((short)1);
        w.Write((short)1);
        w.Write(Rate);
        w.Write(Rate * 2);
        w.Write((short)2);
        w.Write((short)16);
        w.Write("data"u8);
        w.Write(dataBytes);
        foreach (float s in samples)
        {
            w.Write((short)Math.Clamp(Math.Round(s * scale * 32767), -32768, 32767));
        }

        w.Flush();
        return ms.ToArray();
    }
}
