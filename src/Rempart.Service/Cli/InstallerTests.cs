using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Containers;
using Rempart.Core.Engine.Rules;
using Rempart.Core.Models;
using Rempart.Core.Services;
using Rempart.Core.Util;

namespace Rempart.Service.Cli;

/// <summary>
/// Lecture des installateurs Inno Setup : un installateur factice, fabriqué en mémoire (rien n'est posé sur le disque ni lancé), avec des
/// fichiers rangés comme le fait le vrai outil.
/// </summary>
internal static class InstallerTests
{
    private static string S(params string[] parts) => string.Concat(parts);

    private const string SampleHash = "aadecb93a0b1c8c2043ac216c36720d19e956c4cc575619aad43df322b9ffe83";
    private const string SampleOne = "XQAAAQAAKRlJpzNmCvWn6JnoYLoWJn/MWI5xFDUhzSml3DnIp4iMYnLSMY+P7HDO+mnD1kO9C4y79wtp0qo24QoKuIcxTyBn+OBYDK7CIb7pbkvuqyPO8a23S2jrnLd0gwEU/5ZGZJYLXADsP///62egAA==";
    private const string SampleTwo = "COAGUwBoXQApGUmnM2YK9afomehguhYmf8xYjnEUNSHNKaXcOciniIxictIxj4/scM76acPWQ70LjLv3C2nSqjbhCgq4hzFPIGf44FgMrsIhvuluS+6rI87xrbdLaOuct3SDART/lkZklgtb1MsgAAA=";

    /// <summary>« --installer-check » : seulement ces essais, en quelques secondes.</summary>
    public static int Check()
    {
        Console.OutputEncoding = Encoding.UTF8;
        int done = 0, failures = 0;
        Run(new ScanEngine(new SignatureDatabase(), RuleEngine.LoadDefault(RempartPaths.Rules), new TrustVerifier(), new ExclusionManager(null)), new ScanOptions(), (name, ok, expected) =>
        {
            done++;
            failures += ok ? 0 : 1;
            Console.WriteLine($"  {(ok ? "OK   " : "ÉCHEC")}  {name} — {expected}");
        });
        Console.WriteLine($"{done - failures}/{done} vérifications réussies.");
        return failures == 0 ? 0 : 1;
    }

    public static void Run(ScanEngine engine, ScanOptions options, Action<string, bool, string> truth)
    {
        foreach (var (name, sample, two) in new[] { ("LZMA", SampleOne, false), ("LZMA2", SampleTwo, true) })
        {
            byte[] data = Convert.FromBase64String(sample);
            truth($"Décompression {name}", Hash(ContainerReader.LzmaSample(data, two, 1620)) == SampleHash, "texte retrouvé à l'octet près");
            data[data.Length / 2] ^= 0x10;
            string? broken;
            try
            {
                broken = Hash(ContainerReader.LzmaSample(data, two, 1620));
            }
            catch (Exception ex) when (ex is InvalidDataException or EndOfStreamException)
            {
                broken = null;
            }

            truth($"Décompression {name} de données abîmées", broken != SampleHash, "refusée ou différente, sans panne");
        }

        byte[] program = new byte[70_000];
        new Random(5).NextBytes(program);
        for (int i = 100; i < program.Length - 8; i += 97)
        {
            (program[i], program[i + 4]) = (0xE8, i % 2 == 0 ? (byte)0 : (byte)0xFF);
        }

        byte[] notice = Encoding.UTF8.GetBytes("Merci d'utiliser cet outil.");
        (string, byte[])[] files = [(@"{app}\outil.bin", program), (@"{app}\doc\notice.txt", notice), (@"{app}\vide.txt", [])];
        string[] run = [@"{app}\outil.exe", "/discret /premier-lancement"];
        var card = Card(Build(files, run, "EXEC", "{app}"));
        truth("Installateur Inno Setup lu en entier", card is { Complete: true, Files: 3, Failures.Count: 0, Closed: true, Version: "6.7.0" }, "chaque fichier a la bonne empreinte");
        truth("Installateur Inno Setup : noms des fichiers", card is { } c1 && c1.Names.SequenceEqual(["outil.bin", "doc/notice.txt", "vide.txt"], StringComparer.Ordinal), "ceux qu'ils auront une fois installés");
        truth("Installateur Inno Setup : programmes lancés", card is { } c2 && c2.Commands.Any(c => c.CommandLine.Contains(@"outil.exe"" /discret", StringComparison.Ordinal)), "avec leurs options");
        truth("Installateur Inno Setup : code inconnu", card is { Genuine: false }, "seules les versions connues, à l'octet près, sont dites authentiques");

        byte[] altered = Build(files, run, "EXEC", "{app}");
        altered[^5000] ^= 1;
        truth("Installateur Inno Setup modifié", Card(altered) is { Complete: false, Failures.Count: > 0 }, "l'empreinte du fichier le trahit");
        truth("Installateur Inno Setup protégé par un mot de passe", Card(Build(files, run, "EXEC", "{app}", locked: true)) is { Complete: false }, "dit illisible");
        truth("Installateur Inno Setup qui télécharge", Card(Build(files, run, "EXEC", S("DOWN", "LOAD", "TEMP", "ORARYFILE"))) is { Closed: false } &&
            Card(Build(files, run, S("power", "shell").ToUpperInvariant(), "{app}")) is { Closed: false } && Card(Build(files, run, "TONDOWNLOADPROGRESS", "{app}")) is { Closed: true }, "tout n'est pas dans le paquet");
        truth("Programme ordinaire", Card(File.ReadAllBytes(Path.Combine(Environment.SystemDirectory, "notepad.exe"))) is null, "ce n'est pas un installateur");

        // Le contenu est jugé : un script piégé au milieu de fichiers ordinaires désigne l'installateur.
        string script = ToolTests.TrappedScript(ToolTests.RawAddress);
        byte[] trap = Encoding.UTF8.GetBytes(script);
        var clean = engine.ScanBuffer(Build(files, run, "EXEC", "{app}"), "installer.exe", options);
        var caught = engine.ScanBuffer(Build([.. files, (@"{tmp}\prepare.ps1", trap)], run, "EXEC", "{app}"), "installer.exe", options);
        truth($"Script piégé dans un installateur Inno Setup ({caught.Score})", caught.Findings.Any(f => f.RuleId == "ARCHIVE.CONTENT" && f.Score >= 50) &&
            clean.Findings.All(f => f.RuleId != "ARCHIVE.CONTENT"), "trouvé ; le même sans lui passe");

        // Très gros installateur : la limite atteinte, les petits fichiers et ce que l'installateur lance sont encore étudiés ; au lancement, non.
        ScanOptions limited = new() { MaxInstallerBytes = 40_000 }, waiting = new() { MaxInstallerBytes = 40_000, StopAtInstallerLimit = true };
        bool Seen(byte[] content, string[] start, ScanOptions how, out bool cut)
        {
            var seen = engine.ScanBuffer(Build([.. files, (@"{tmp}\prepare.ps1", content)], start, "EXEC", "{app}"), "installer.exe", how);
            cut = seen.CutShort;
            return seen.Findings.Any(f => f.RuleId == "ARCHIVE.CONTENT" && f.Score >= 50);
        }

        byte[] large = Encoding.UTF8.GetBytes(script + "\r\n" + string.Concat(Enumerable.Range(0, 24_000).Select(i => $"# ligne ordinaire {i}\r\n")));
        truth("Très gros installateur : petits fichiers", Seen(trap, run, limited, out bool cutSmall) && !cutSmall, "étudiés même après la limite");
        truth("Très gros installateur : fichier que l'installateur lance", large.Length > 512 * 1024 && Seen(large, [@"{tmp}\prepare.ps1", ""], limited, out _),
            $"étudié quelle que soit sa taille ({large.Length} octets ; seul : {engine.ScanBuffer(large, "prepare.ps1", options).Score})");
        truth("Très gros installateur : programme qui attend pour démarrer", !Seen(trap, run, waiting, out bool cutLaunch) && cutLaunch, "lecture arrêtée, et ce résultat n'est pas gardé");
        string shell = S("power", "shell");
        var launched = engine.ScanBuffer(Build(files, [@"{sys}\cmd.exe", $"/c {shell} -Command {script}"], "EXEC", "{app}"), "installer.exe", options);
        truth("Commande piégée dans un installateur Inno Setup", launched.Findings.Any(f => f.RuleId == "ARCHIVE.COMMAND" && f.Score >= 50), "jugée comme un lancement");
        var plain = engine.ScanBuffer(Build(files, [@"{sys}\cmd.exe", $"/c {shell} -Command Get-Date"], "EXEC", "{app}"), "installer.exe", options);
        truth("Commande banale dans un installateur Inno Setup", plain.Findings.All(f => f.RuleId != "ARCHIVE.COMMAND" || f.Score < 20), "laissée tranquille");
        truth("Emballage inconnu : l'avis du modèle est gardé", !clean.ContentJudged && !caught.ContentJudged, "l'excuse ne vaut que pour une version connue d'Inno Setup, lue en entier");
    }

    private static string Hash(byte[] data) => Convert.ToHexStringLower(SHA256.HashData(data));

    private static (string Version, string Loader, string Engine, bool Genuine, bool Complete, bool Closed, int Files, List<string> Failures, IReadOnlyList<ContainerCommand> Commands,
        IReadOnlyList<ContainerCommand> AutoStarts, IReadOnlyList<string> Code, List<string> Names)? Card(byte[] installer)
    {
        using var stream = new MemoryStream(installer, writable: false);
        return ContainerReader.InnoCard(stream);
    }

    // ------------------------------------------------------------------ Fabrication

    private static byte[] Build((string Destination, byte[] Data)[] files, string[] run, string function, string text, bool locked = false)
    {
        using var output = new MemoryStream();
        output.Write(new byte[0x800]);
        long setupAt = output.Position;
        byte[] id = new byte[64];
        Encoding.ASCII.GetBytes("Inno Setup Setup Data (6.7.0)").CopyTo(id, 0);
        output.Write(id);

        // Description : la liste des fichiers, ce qui est lancé, puis le programme d'installation.
        using var setup = new MemoryStream();
        void Text(string value)
        {
            byte[] bytes = Encoding.Unicode.GetBytes(value);
            setup.Write(BitConverter.GetBytes(bytes.Length));
            setup.Write(bytes);
        }

        setup.Write([0xFF, 0xFF, 0xFF, 0xFF]);
        for (int i = 0; i < files.Length; i++)
        {
            Text("");
            Text(files[i].Destination);
            for (int k = 0; k < 8; k++)
            {
                Text("");
            }

            if (i == 0)
            {
                setup.Write(new byte[6 * 4]); // depuis la 6.5 : plus de textes, une empreinte et son genre
                setup.Write(new byte[33]);
            }

            setup.Write(i == 1 ? [0, 0, 0, 0, 0, 0x28, 0, 10, 0, 0] : [0, 0, 0, 0, 0, 0, 1, 6, 0, 1]); // Windows 10 (numéro exact) ou Windows 7
            setup.Write(new byte[10]);
            setup.Write(BitConverter.GetBytes(i));
            setup.Write([0xFF, 0xFF, 0xFF, 0xFF]);
        }

        foreach (string value in run)
        {
            Text(value);
        }

        setup.Write([0xFF, 0xFF, 0xFF, 0xFF]);
        byte[] code = [.. "IFPS"u8, 23, 0, 0, 0, .. Encoding.ASCII.GetBytes(function), 0, 1, .. Encoding.Unicode.GetBytes(text), 0, 0, 7];
        setup.Write(BitConverter.GetBytes(code.Length));
        setup.Write(code);
        Block(output, setup.ToArray());

        // Emplacements : tous les fichiers dans un seul morceau.
        using var solid = new MemoryStream();
        using var table = new MemoryStream();
        foreach (var (_, data) in files)
        {
            byte[] record = new byte[89];
            BinaryPrimitives.WriteInt64LittleEndian(record.AsSpan(16), solid.Position);
            BinaryPrimitives.WriteInt64LittleEndian(record.AsSpan(24), data.Length);
            SHA256.HashData(data).CopyTo(record, 40);
            record[88] = (byte)(1 << 4 | 1 << 2 | (locked ? 1 << 3 : 0));
            table.Write(record);
            solid.Write(TransformCalls(data));
        }

        byte[] content = solid.ToArray();
        using var chunk = new MemoryStream();
        chunk.Write([0x7A, 0x6C, 0x62, 0x1A, 0x10]);
        for (int at = 0; at < content.Length; at += 0x8000)
        {
            int count = Math.Min(0x8000, content.Length - at);
            chunk.Write([(byte)(at == 0 ? 1 : 2), (byte)((count - 1) >> 8), (byte)(count - 1)]);
            chunk.Write(content, at, count);
        }

        chunk.WriteByte(0);
        byte[] records = table.ToArray();
        for (int i = 0; i < files.Length; i++)
        {
            BinaryPrimitives.WriteInt64LittleEndian(records.AsSpan(i * 89 + 32), chunk.Length - 4);
        }

        Block(output, records);
        long dataAt = output.Position;
        output.Write(chunk.ToArray());
        output.Write(new byte[512]);

        byte[] file = output.ToArray();
        Head(file, setupAt, dataAt);
        return file;
    }

    /// <summary>En-tête d'un programme à la manière de Delphi, et la table des emplacements dans ses ressources.</summary>
    private static void Head(byte[] file, long setupAt, long dataAt)
    {
        (file[0], file[1], file[0x3C]) = ((byte)'M', (byte)'Z', 0x80);
        "PE\0\0"u8.CopyTo(file.AsSpan(0x80));
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(0x84), 0x14C);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(0x86), 4);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(0x94), 0xE0);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(0x96), 0x102);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(0x98), 0x10B);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(0x98 + 16), 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(0x98 + 28), 0x400000);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(0x98 + 32), 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(0x98 + 36), 0x200);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(0x98 + 56), 0x5000);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(0x98 + 60), 0x400);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(0x98 + 68), 2);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(0x98 + 92), 16);
        (string Name, uint At, uint Raw, uint Size, uint Rights)[] sections =
            [(".text", 0x1000, 0x400, 0x200, 0x60000020), (".bss", 0x2000, 0, 0, 0xC0000080), (".tls", 0x3000, 0, 0, 0xC0000040), (".rsrc", 0x4000, 0x600, 0x200, 0x40000040)];
        for (int i = 0; i < sections.Length; i++)
        {
            var s = file.AsSpan(0x178 + 40 * i, 40);
            Encoding.ASCII.GetBytes(sections[i].Name).CopyTo(s);
            BinaryPrimitives.WriteUInt32LittleEndian(s[8..], 0x200);
            BinaryPrimitives.WriteUInt32LittleEndian(s[12..], sections[i].At);
            BinaryPrimitives.WriteUInt32LittleEndian(s[16..], sections[i].Size);
            BinaryPrimitives.WriteUInt32LittleEndian(s[20..], sections[i].Raw);
            BinaryPrimitives.WriteUInt32LittleEndian(s[36..], sections[i].Rights);
        }

        file.AsSpan(0x400, 0x200).Fill(0xC3);
        var table = file.AsSpan(0x640, 64);
        new byte[] { 0x72, 0x44, 0x6C, 0x50, 0x74, 0x53, 0xCD, 0xE6, 0xD7, 0x7B, 0x0B, 0x2A }.CopyTo(table);
        BinaryPrimitives.WriteUInt32LittleEndian(table[12..], 2);
        BinaryPrimitives.WriteInt64LittleEndian(table[16..], file.Length);
        BinaryPrimitives.WriteInt64LittleEndian(table[40..], setupAt);
        BinaryPrimitives.WriteInt64LittleEndian(table[48..], dataAt);
        BinaryPrimitives.WriteUInt32LittleEndian(table[60..], Crc(table[..60]));
    }

    private static void Block(Stream output, byte[] data)
    {
        int chunks = (data.Length + 4095) / 4096;
        byte[] head = new byte[13];
        BinaryPrimitives.WriteInt64LittleEndian(head.AsSpan(4), data.Length + 4L * chunks);
        BinaryPrimitives.WriteUInt32LittleEndian(head, Crc(head.AsSpan(4)));
        output.Write(head);
        for (int at = 0; at < data.Length; at += 4096)
        {
            var piece = data.AsSpan(at, Math.Min(4096, data.Length - at));
            output.Write(BitConverter.GetBytes(Crc(piece)));
            output.Write(piece);
        }
    }

    /// <summary>Ce que fait Inno Setup avant de compresser : l'adresse relative d'un appel devient absolue.</summary>
    private static byte[] TransformCalls(byte[] original)
    {
        byte[] data = [.. original];
        for (int slice = 0; slice < data.Length; slice += 0x10000)
        {
            int size = Math.Min(0x10000, data.Length - slice);
            for (int i = 0; i < size - 4;)
            {
                if (data[slice + i++] is not (0xE8 or 0xE9))
                {
                    continue;
                }

                int at = slice + i;
                if (data[at + 3] is 0 or 0xFF)
                {
                    uint relative = (uint)(data[at] | data[at + 1] << 8 | data[at + 2] << 16);
                    if ((relative & 0x800000) != 0)
                    {
                        data[at + 3] = (byte)~data[at + 3];
                    }

                    relative += (uint)(slice + i + 4) & 0xFFFFFF;
                    (data[at], data[at + 1], data[at + 2]) = ((byte)relative, (byte)(relative >> 8), (byte)(relative >> 16));
                }

                i += 4;
            }
        }

        return data;
    }

    private static uint Crc(ReadOnlySpan<byte> data)
    {
        uint crc = uint.MaxValue;
        foreach (byte b in data)
        {
            crc ^= b;
            for (int k = 0; k < 8; k++)
            {
                crc = (crc & 1) != 0 ? 0xEDB88320 ^ (crc >> 1) : crc >> 1;
            }
        }

        return ~crc;
    }
}
