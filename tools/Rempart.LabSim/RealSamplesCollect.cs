using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Rempart.Core.Engine.Ml;

namespace Rempart.LabSim;

/// <summary>
/// Collecte pour l'entraînement du cerveau « programmes » — UNIQUEMENT dans la VM, pilotée par collecte-vm.ps1.
///
///   vv-collecter telecharger &lt;tranche.tsv&gt; &lt;dossier&gt; [--racine url]
///       Réseau branché. Prend dans le Datalake de MalwareBazaar les morceaux choisis par plan-collecte.py. Chacun reste chiffré,
///       comme sur le site, et il est en plus rangé MASQUÉ. Rien n'est déchiffré ici. Relancé, il reprend où il en était.
///
///   vv-collecter lire &lt;tranche.tsv&gt; &lt;dossier&gt; &lt;sortie&gt;
///       VM isolée (il refuse si un réseau ou un dossier partagé répond). Chaque programme est déchiffré EN MÉMOIRE, contrôlé
///       (empreinte), décrit par les 2 568 nombres que lit le cerveau, puis oublié : jamais lancé, jamais écrit déchiffré sur le disque.
///       Écrit traits.bin (des nombres), fiches.tsv et resume.txt. C'est tout ce qui sort de la VM.
///       Si un fichier piégé fait tomber le programme, il suffit de le relancer : ce fichier-là est sauté et noté.
///       --un-seul : un programme à la fois (après une chute : ceux qui étaient en cours sont relus seuls, et le coupable est connu) ; --panne n : répétition, tombe exprès au n-ième.
///
///   vv-collecter site
///       Le vrai Datalake répond-il à cette VM ? Lit les 100 derniers octets d'un lot, sa table des matières : aucun échantillon.
///
///   vv-collecter secours &lt;tranche.tsv&gt; --racine url
///       Essai, avec le faux Datalake : le secours du téléchargeur de lots retrouve-t-il un fichier par son empreinte et son jour ?
///       Tout reste en mémoire.
/// </summary>
internal static partial class RealSamples
{
    private const int Hands = 3; // téléchargements en même temps : doucement avec le site
    private static readonly int[] PieceWaits = { 5, 15, 45, 120, 240 };
    private static readonly TimeSpan ReadLimit = TimeSpan.FromSeconds(90);

    private sealed record Piece(int N, string Sha256, string Day, long Offset, long Compressed, long Size, byte[] Record)
    {
        public string FileIn(string folder) => Path.Combine(folder, $"{N:0000}{MaskedZipExtension}");
    }

    public static int Collect(string[] args)
    {
        ConsoleWindow.IgnoreClicks();
        string task = args.ElementAtOrDefault(1) ?? "", slice = args.ElementAtOrDefault(2) ?? "", folder = args.ElementAtOrDefault(3) ?? "";
        if (task == "site")
        {
            using var lake = new SampleArchives(null);
            int size = lake.Range(lake.Root + "daily/2025-01-01.zip", null, 100).Length;
            Console.WriteLine($"{lake.Root} répond ({size} octets lus)");
            return size == 100 ? 0 : 7;
        }

        if (task == "secours" && File.Exists(slice) && Program.Option(args, "--racine") is { } fake)
        {
            using var lake = new SampleArchives(fake);
            var asked = ReadSlice(slice).Take(6).ToList();
            int found = asked.Count(p => Rescue(lake, p.Sha256, p.Day + " 10:30:00") is { } zip && Open(zip, "infected"u8.ToArray()) is { } content &&
                Convert.ToHexString(SHA256.HashData(content)).Equals(p.Sha256, StringComparison.OrdinalIgnoreCase));
            bool lost = Rescue(lake, new string('f', 64), "2025-01-01 10:30:00") is null;
            Console.WriteLine($"secours : {found}/{asked.Count} retrouvés, fichier inconnu {(lost ? "bien signalé" : "INVENTÉ")}");
            return found == asked.Count && lost ? 0 : 1;
        }

        if (task is not ("telecharger" or "lire") || !File.Exists(slice) || folder.Length == 0)
        {
            Console.WriteLine("Utilisation : vv-collecter telecharger|lire <tranche.tsv> <dossier> [<sortie>]");
            return 2;
        }

        var pieces = ReadSlice(slice);
        if (pieces.Count == 0)
        {
            Console.WriteLine("Aucun programme lisible dans " + slice);
            return 2;
        }

        return task == "telecharger"
            ? FetchPieces(pieces, folder, Program.Option(args, "--racine"))
            : ReadPieces(pieces, folder, args[4], args.Contains("--force-host"), args.Contains("--un-seul"),
                int.TryParse(Program.Option(args, "--panne"), out int fall) ? fall : 0);
    }

    private static List<Piece> ReadSlice(string file)
    {
        var list = new List<Piece>();
        foreach (string line in File.ReadAllLines(file).Skip(1))
        {
            string[] c = line.Split('\t');
            if (c.Length >= 7 && int.TryParse(c[0], out int n) && c[1].Length == 64 && c[1].All(char.IsAsciiHexDigit) &&
                DateTime.TryParseExact(c[2], "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _) &&
                long.TryParse(c[3], out long offset) && long.TryParse(c[4], out long packed) && long.TryParse(c[5], out long size))
            {
                list.Add(new Piece(n, c[1].ToLowerInvariant(), c[2], offset, packed, size, Convert.FromBase64String(c[6])));
            }
        }

        return list;
    }

    // ================================================================== telecharger

    private static int FetchPieces(List<Piece> pieces, string folder, string? root)
    {
        Directory.CreateDirectory(folder);
        long need = pieces.Sum(p => p.Compressed), free = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(folder))!).AvailableFreeSpace;
        if (free < need + (2L << 30))
        {
            Console.WriteLine($"Pas assez de place : il faut {need >> 20} Mo, il en reste {free >> 20}.");
            return 8;
        }

        using var lake = new SampleArchives(root);
        Console.WriteLine($"{pieces.Count} programmes, {need >> 20} Mo, depuis {lake.Root}");
        int done = 0, inRow = 0;
        var lost = new SortedDictionary<int, string>();
        Parallel.ForEach(pieces.Where(p => !File.Exists(p.FileIn(folder))), new ParallelOptions { MaxDegreeOfParallelism = Hands }, (piece, loop) =>
        {
            string why = "";
            for (int i = 0; i <= PieceWaits.Length && !loop.IsStopped; i++)
            {
                try
                {
                    if (lake.Repack($"{lake.Root}daily/{piece.Day}.zip", piece.Record, piece.Offset, piece.Compressed) is { } zip)
                    {
                        // D'abord sous un autre nom : un arrêt au milieu ne laisse jamais un morceau tronqué qui passerait pour bon.
                        Unmask(zip);
                        string file = piece.FileIn(folder);
                        File.WriteAllBytes(file + ".encours", zip);
                        File.Move(file + ".encours", file, true);
                        Interlocked.Increment(ref done);
                        Interlocked.Exchange(ref inRow, 0);
                        return;
                    }

                    why = "morceau introuvable à cet endroit du lot";
                    break;
                }
                catch (HttpRequestException ex) when (ex.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.RequestedRangeNotSatisfiable)
                {
                    why = "absent du site";
                    break;
                }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException)
                {
                    why = ex.Message;
                }

                if (i < PieceWaits.Length)
                {
                    Thread.Sleep(PieceWaits[i] * 1000);
                }
            }

            lock (lost)
            {
                lost[piece.N] = why;
            }

            if (Interlocked.Increment(ref inRow) >= 12)
            {
                loop.Stop(); // plus rien ne répond : inutile d'insister sur tout le reste
            }
        });

        int here = pieces.Count(p => File.Exists(p.FileIn(folder)));
        Console.WriteLine($"{here}/{pieces.Count} morceaux là ({done} pris maintenant).");
        foreach (var (n, why) in lost.Take(8))
        {
            Console.WriteLine($"  n° {n} : {why}");
        }

        return here == pieces.Count ? 0 : here >= pieces.Count * 0.9 ? 1 : 7;
    }

    // ================================================================== lire

    private static int ReadPieces(List<Piece> pieces, string folder, string output, bool onHost, bool single, int fall)
    {
        if (!onHost && WhatIsOpen() is { Length: > 0 } open)
        {
            Console.WriteLine($"Rien n'est lu : la VM n'est pas isolée ({open}).");
            return 4;
        }

        string work = Path.Combine(output, "travail");
        Directory.CreateDirectory(work);
        byte[] pass = Encoding.UTF8.GetBytes("infected");
        int read = 0;
        var todo = pieces.Where(p => !File.Exists(Path.Combine(work, $"{p.N:0000}.tsv"))).ToList();
        Parallel.ForEach(todo, new ParallelOptions { MaxDegreeOfParallelism = single ? 1 : Math.Clamp(Environment.ProcessorCount, 1, 4) }, piece =>
        {
            string card = Path.Combine(work, $"{piece.N:0000}.tsv"), mark = card + (single ? ".seul" : ".encours"), numbers = Path.Combine(work, $"{piece.N:0000}.f32");
            string state, about = "\t\t\t";
            float[]? vector = null;
            if (!File.Exists(piece.FileIn(folder)))
            {
                state = "absent";
            }
            else if (File.Exists(mark))
            {
                state = "plantage"; // lu seul, il a fait tomber le programme la fois d'avant : c'est bien lui
            }
            else
            {
                File.WriteAllBytes(mark, []);
                if (piece.N == fall)
                {
                    Environment.Exit(99);
                }

                var job = Task.Factory.StartNew(() => Describe(piece, folder, pass), TaskCreationOptions.LongRunning);
                (state, about, vector) = job.Wait(ReadLimit) ? job.Result : ("trop long", about, null);
            }

            if (vector is not null)
            {
                File.WriteAllBytes(numbers, MemoryMarshal.AsBytes(vector.AsSpan()).ToArray());
            }

            // La fiche en dernier : tant qu'elle n'est pas là, le programme n'est pas compté comme lu.
            File.WriteAllText(card, $"{piece.N}\t{piece.Sha256}\t{piece.Day}\t{piece.Size}\t{state}\t{about}");
            File.Delete(mark);
            int n = Interlocked.Increment(ref read);
            if (n % 100 == 0)
            {
                Console.WriteLine($"  {n}/{todo.Count} lus");
            }
        });

        var cards = new StringBuilder("n\tsha256\tjour\ttaille\tetat\toutil\tcode\tsignature\tdll\tligne\n");
        var states = new SortedDictionary<string, int>(StringComparer.Ordinal);
        int lines = 0;
        string all = Path.Combine(output, "traits.bin");
        using (var stream = File.Create(all))
        {
            foreach (var piece in pieces)
            {
                string card = File.ReadAllText(Path.Combine(work, $"{piece.N:0000}.tsv")), numbers = Path.Combine(work, $"{piece.N:0000}.f32");
                string state = card.Split('\t')[4];
                states[state] = states.GetValueOrDefault(state) + 1;
                bool good = state == "lu";
                if (good)
                {
                    stream.Write(File.ReadAllBytes(numbers));
                }

                cards.Append(card).Append('\t').Append(good ? lines++ : -1).Append('\n');
            }
        }

        string sum = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(all)));
        File.WriteAllText(Path.Combine(output, "fiches.tsv"), cards.ToString(), new UTF8Encoding(false));
        File.WriteAllText(Path.Combine(output, "resume.txt"),
            $"programmes\t{pieces.Count}\nlignes\t{lines}\nnombres\t{EmberFeatures.Dim}\nempreinte\t{sum}\n" +
            string.Concat(states.Select(s => $"etat {s.Key}\t{s.Value}\n")), new UTF8Encoding(false));
        Directory.Delete(work, true);
        Console.WriteLine($"{lines}/{pieces.Count} programmes lus : " + string.Join(", ", states.Select(s => $"{s.Key} {s.Value}")));
        Console.Out.Flush();
        Environment.Exit(0); // une lecture « trop longue » peut encore tourner derrière : on n'attend pas après elle
        return 0;
    }

    private static (string State, string About, float[]? Vector) Describe(Piece piece, string folder, byte[] pass)
    {
        byte[] content = [];
        try
        {
            byte[] zip = File.ReadAllBytes(piece.FileIn(folder));
            Unmask(zip);
            if (Open(zip, pass) is not { } plain)
            {
                return ("illisible", "\t\t\t", null);
            }

            content = plain;
            if (!Convert.ToHexString(SHA256.HashData(content)).Equals(piece.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                return ("autre empreinte", "\t\t\t", null);
            }

            float[] vector = EmberFeatures.Extract(content);
            return vector[2] == 1 ? ("lu", About(content), vector) : ("pas un programme", "\t\t\t", null); // [2] : en-tête lisible
        }
        catch (Exception ex)
        {
            return ("illisible : " + ex.GetType().Name, "\t\t\t", null);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(content); // lu, donc effacé tout de suite de la mémoire
        }
    }

    /// <summary>Le seul fichier d'un petit ZIP chiffré, ouvert en mémoire.</summary>
    private static byte[]? Open(byte[] zip, byte[] pass)
    {
        using var stream = new MemoryStream(zip, writable: false);
        var entries = ReadCentralDirectory(stream);
        return entries.Count == 1 ? ReadEntry(stream, entries[0], pass) : null;
    }

    /// <summary>Outil de fabrication, empreinte du code (deux copies au même code ne comptent qu'une fois), signature, bibliothèque.</summary>
    internal static string About(byte[] b)
    {
        string tool = "autre", code = "";
        bool signed = false, dll = false, net = false;
        try
        {
            int pe = BitConverter.ToInt32(b, 60), opt = pe + 24, sections = BitConverter.ToUInt16(b, pe + 6);
            dll = (BitConverter.ToUInt16(b, pe + 22) & 0x2000) != 0;
            int table = opt + (BitConverter.ToUInt16(b, opt) == 0x20B ? 112 : 96);
            signed = BitConverter.ToUInt32(b, table + 4 * 8 + 4) != 0;
            net = BitConverter.ToUInt32(b, table + 14 * 8 + 4) != 0;
            int first = opt + BitConverter.ToUInt16(b, pe + 20);
            for (int s = 0; s < sections; s++)
            {
                int at = first + s * 40;
                if ((BitConverter.ToUInt32(b, at + 36) & 0x20000000) == 0)
                {
                    continue;
                }

                long size = BitConverter.ToUInt32(b, at + 16), start = BitConverter.ToUInt32(b, at + 20);
                if (size > 0 && start < b.Length)
                {
                    code = Convert.ToHexString(SHA256.HashData(b.AsSpan((int)start, (int)Math.Min(size, b.Length - start))))[..16].ToLowerInvariant();
                    break;
                }
            }
        }
        catch (ArgumentException)
        {
            // En-tête abîmé : ces quelques renseignements manqueront, les nombres du cerveau sont calculés à part.
        }

        ReadOnlySpan<byte> all = b;
        if (net) tool = ".NET";
        else if (all.IndexOf("MEI\x0c\x0b\x0a\x0b\x0e"u8) >= 0) tool = "PyInstaller";
        else if (all.IndexOf("Inno Setup"u8) >= 0) tool = "Inno";
        else if (all.IndexOf("NullsoftInst"u8) >= 0) tool = "NSIS";
        else if (all.IndexOf("Go build ID"u8) >= 0 || all.IndexOf(" Go buildinf:"u8) >= 0) tool = "Go";
        else if (all.IndexOf("/rustc/"u8) >= 0) tool = "Rust";
        else if (all.IndexOf("AU3!EA0"u8) >= 0) tool = "AutoIt";
        else if (all.IndexOf("UPX!"u8) is >= 0 and < 4096) tool = "UPX";
        else if (all.IndexOf("Embarcadero"u8) >= 0 || all.IndexOf("Borland"u8) >= 0) tool = "Delphi";
        return $"{tool}\t{code}\t{(signed ? 1 : 0)}\t{(dll ? 1 : 0)}";
    }

    /// <summary>Ce qui relie encore la VM au dehors (vide : elle est isolée).</summary>
    private static string WhatIsOpen()
    {
        var open = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.NetworkInterfaceType != NetworkInterfaceType.Loopback && n.OperationalStatus == OperationalStatus.Up &&
                        n.GetIPProperties().GatewayAddresses.Count > 0)
            .Select(n => "réseau " + n.Name)
            .Concat(DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Network && d.IsReady).Select(d => "dossier partagé " + d.Name));
        return string.Join(", ", open);
    }
}
