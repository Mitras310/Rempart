using System.Buffers.Binary;
using System.Text;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Investigation;
using Rempart.Core.Models;

namespace Rempart.Service.Cli;

/// <summary>Voisinage des programmes signés : bibliothèques piégées, réglages détournés. Aucun faux programme n'est écrit sur le disque.</summary>
internal static class CompanionTests
{
    /// <summary>--companions-check : ces essais seuls.</summary>
    public static int Check()
    {
        Console.OutputEncoding = Encoding.UTF8;
        int failures = 0;
        Run((name, ok, detail) =>
        {
            failures += ok ? 0 : 1;
            Console.WriteLine($"{(ok ? "OK    " : "ÉCHEC ")} {name} — {detail}");
        });
        Console.WriteLine(failures == 0 ? "Tout est conforme." : $"{failures} échec(s).");
        return failures == 0 ? 0 : 1;
    }

    /// <summary>--companions-audit liste.txt : les vrais programmes d'un PC, pour compter les fausses alertes. Lecture seule.</summary>
    public static int Audit(string list, int minimum = Companions.Minimum)
    {
        Console.OutputEncoding = Encoding.UTF8;
        var trust = new TrustVerifier();
        var clock = System.Diagnostics.Stopwatch.StartNew();
        int programs = 0, signed = 0, lonely = 0;
        var found = new System.Collections.Concurrent.ConcurrentBag<(int Weight, bool Exposed, string Program, string Text)>();
        Parallel.ForEach(File.ReadLines(list).Where(l => l.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)).Distinct(StringComparer.OrdinalIgnoreCase), new ParallelOptions { MaxDegreeOfParallelism = 4 }, program =>
        {
            if (!File.Exists(program))
            {
                return;
            }

            Interlocked.Increment(ref programs);
            if (!File.Exists(program + ".config") && !Directory.EnumerateFiles(Path.GetDirectoryName(program)!, "*.dll").Any())
            {
                Interlocked.Increment(ref lonely);
                return;
            }

            var own = trust.Verify(program);
            if (own.Level is not (TrustLevel.Signed or TrustLevel.Microsoft))
            {
                return;
            }

            Interlocked.Increment(ref signed);
            if (Companions.Examine(program, own.Level, own.Signer, p => trust.Verify(p) is var t ? (t.Level, t.Signer) : default, minimum: minimum) is { } companion)
            {
                found.Add((companion.Weight, ScanEngine.GetLocationTrust(program) == ScanEngine.LocationTrust.None, program, $"{Path.GetFileName(companion.Path)} : {string.Join(", ", companion.Reasons)}"));
            }
        });
        foreach (var f in found.OrderByDescending(f => f.Weight))
        {
            Console.WriteLine($"[{f.Weight}] {(f.Exposed ? "jugé   " : "protégé")} {f.Program} → {f.Text}");
        }

        Console.WriteLine($"{programs} programme(s), {lonely} sans bibliothèque voisine, {signed} signé(s) examinés, {found.Count} signalé(s) dont {found.Count(f => f.Exposed)} hors des dossiers protégés ; {clock.ElapsedMilliseconds} ms");
        return 0;
    }

    public static void Run(Action<string, bool, string> truth)
    {
        // Lecture des bibliothèques, en mémoire seulement
        using (var hollow = new MemoryStream(Library(12, code: [0x33, 0xC0, 0xC3])))
        using (var busy = new MemoryStream(Library(12, code: [0x55, 0x48, 0x8B, 0xEC, 0x48, 0x83, 0xEC, 0x20])))
        {
            var (total, empty, _) = PeAnalyzer.Exports(hollow);
            var (realTotal, realEmpty, _) = PeAnalyzer.Exports(busy);
            truth("Bibliothèque aux fonctions vides", total == 12 && empty == 12 && realTotal == 12 && realEmpty == 0, $"{empty}/{total} vides ; une vraie : {realEmpty}/{realTotal}");
        }

        string windows = Environment.SystemDirectory, charmap = Path.Combine(windows, "charmap.exe"), other = Path.Combine(windows, "version.dll");
        truth("Liste des bibliothèques souvent détournées", Companions.Known > 500, $"{Companions.Known} bibliothèques (HijackLibs)");
        if (!File.Exists(charmap) || !File.Exists(other))
        {
            return;
        }

        string folder = Path.Combine(Path.GetTempPath(), "rempart-voisins-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            // Copies de fichiers de Windows, signés : inoffensifs. Seule la réponse « signé ou non » est jouée.
            string program = Path.Combine(folder, "charmap.exe"), library = Path.Combine(folder, "GetUName.dll"), extra = Path.Combine(folder, "notice.dll");
            File.Copy(charmap, program);
            File.Copy(other, library);
            File.Copy(other, extra);
            static (TrustLevel, string?) Answer(TrustLevel level) => (level, level == TrustLevel.Signed ? "Éditeur" : null);
            var trapped = Companions.Examine(program, TrustLevel.Microsoft, "Microsoft Windows", p => Answer(p == library ? TrustLevel.Unsigned : TrustLevel.Microsoft));
            truth("Programme de Windows recopié, bibliothèque sans signature à côté", trapped is { Weight: >= 60 } && trapped.Path == library, trapped?.Text ?? "rien");
            truth("Mêmes fichiers, tous signés", Companions.Examine(program, TrustLevel.Microsoft, "Microsoft Windows", _ => Answer(TrustLevel.Microsoft)) is null, "aucune remarque");
            truth("Bibliothèque que le programme ne demande pas", Companions.Examine(program, TrustLevel.Microsoft, "Microsoft Windows", p => Answer(p == extra ? TrustLevel.Unsigned : TrustLevel.Microsoft)) is null, "aucune remarque");
            truth("Programme sans signature", Companions.Examine(program, TrustLevel.Unsigned, null, _ => Answer(TrustLevel.Unsigned)) is null, "jugé pour lui-même, pas pour ses voisins");
            var plain = Companions.Examine(program, TrustLevel.Signed, "Éditeur", p => Answer(p == library ? TrustLevel.Unsigned : TrustLevel.Signed), _ => "charmap.exe");
            byte[] noise = new byte[64 * 1024];
            new Random(7).NextBytes(noise);
            noise[0] = 1;
            File.WriteAllBytes(Path.Combine(folder, "donnees.dat"), noise);
            var sealedOne = Companions.Examine(program, TrustLevel.Signed, "Éditeur", p => Answer(p == library ? TrustLevel.Unsigned : TrustLevel.Signed), _ => "charmap.exe");
            truth("Fichier chiffré posé à côté", sealedOne is not null && sealedOne.Weight > (plain?.Weight ?? 0), $"{plain?.Weight ?? 0} point(s) sans lui, {sealedOne?.Weight ?? 0} avec");
            var renamed = Companions.Examine(program, TrustLevel.Signed, "Éditeur", p => Answer(p == library ? TrustLevel.Unsigned : TrustLevel.Signed), _ => "WindowsUpdater.exe");
            truth("Programme signé renommé", renamed is not null && renamed.Weight >= sealedOne?.Weight && renamed.Reasons.Any(r => r.Contains("renomm", StringComparison.Ordinal)), $"{renamed?.Weight ?? 0} point(s)");

            File.WriteAllText(program + ".config", "<configuration><runtime><gcServer enabled=\"true\"/></runtime></configuration>");
            var calm = Companions.Examine(program, TrustLevel.Signed, "Éditeur", _ => Answer(TrustLevel.Signed), _ => "charmap.exe");
            File.WriteAllText(program + ".config", string.Concat("<configuration><runtime><appDomain", "ManagerAssembly value=\"x\"/><appDomain", "ManagerType value=\"y\"/></runtime></configuration>"));
            var turned = Companions.Examine(program, TrustLevel.Signed, "Éditeur", _ => Answer(TrustLevel.Signed), _ => "charmap.exe");
            truth("Réglage .NET détourné", calm is null && turned is { Weight: >= 65 }, "un réglage ordinaire ne dit rien");
        }
        finally
        {
            try
            {
                Directory.Delete(folder, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // laissé au nettoyage de Windows
            }
        }
    }

    /// <summary>Bibliothèque 64 bits minuscule, faite en mémoire : N fonctions au même code, à des adresses différentes.</summary>
    private static byte[] Library(int functions, byte[] code)
    {
        byte[] file = new byte[0x1400];
        void U16(int at, int value) => BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(at), (ushort)value);
        void U32(int at, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(at), value);
        file[0] = (byte)'M';
        file[1] = (byte)'Z';
        U32(0x3C, 0x80);
        U32(0x80, 0x4550);
        U16(0x84, 0x8664);
        U16(0x86, 1);
        U16(0x94, 240);
        U16(0x96, 0x2022);
        U16(0x98, 0x20B);
        U32(0x98 + 108, 16);
        U32(0x98 + 112, 0x1000);
        U32(0x98 + 116, 0x400);
        int section = 0x98 + 240;
        Encoding.ASCII.GetBytes(".text").CopyTo(file, section);
        U32(section + 8, 0x1000);
        U32(section + 12, 0x1000);
        U32(section + 16, 0x1000);
        U32(section + 20, 0x400);
        U32(section + 36, 0x60000020);
        const int raw = 0x400;
        U32(raw + 12, 0x1300);
        Encoding.ASCII.GetBytes("essai.dll\0").CopyTo(file, raw + 0x300);
        U32(raw + 20, (uint)functions);
        U32(raw + 24, (uint)functions);
        U32(raw + 28, 0x1040);
        for (int i = 0; i < functions; i++)
        {
            U32(raw + 0x40 + i * 4, (uint)(0x1800 + i * 16));
            code.CopyTo(file, raw + 0x800 + i * 16);
        }

        return file;
    }
}
