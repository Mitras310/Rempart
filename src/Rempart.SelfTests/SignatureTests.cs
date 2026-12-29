using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Rempart.Core.Engine;
using Rempart.Core.Engine.Ml;
using Rempart.Core.Engine.Rules;
using Rempart.Core.Models;
using Rempart.Core.Services;
using Rempart.Core.Util;

namespace Rempart.Service.Cli;

/// <summary>
/// Auto-test des signatures qui ne rassurent plus : certificats retirés par leur autorité, certificats détournés, et programmes signés dont
/// le contenu fait douter. Tout est fabriqué ici ; aucun virus, aucune question posée à Internet.
/// </summary>
internal static class SignatureTests
{
    /// <summary>Mini-modèle : tout programme de plus de 1 000 octets reçoit la même note ({0}).</summary>
    private const string TinyModel = """
        tree
        version=v4
        num_class=1
        num_tree_per_iteration=1
        label_index=0
        max_feature_idx=2479
        objective=binary sigmoid:1

        Tree=0
        num_leaves=2
        num_cat=0
        split_feature=0
        threshold=1000
        decision_type=2
        left_child=-1
        right_child=-2
        leaf_value=-6 {0}
        internal_value=0

        end of trees
        """;

    private const string TinySettings = """
        { "version": "essai", "maxBytes": 104857600,
          "notice": { "probability": 0.5, "score": 25 },
          "suspicious": { "probability": 0.9, "score": 50 },
          "malicious": { "probability": 0.99, "score": 65 },
          "certain": { "probability": 0.999, "score": 80 } }
        """;

    /// <summary>Ces essais seuls (--signature-check).</summary>
    public static int Check()
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        int failures = 0;
        Run((name, ok, detail) =>
        {
            failures += ok ? 0 : 1;
            Console.WriteLine($"{(ok ? "OK    " : "ÉCHEC ")} {name} — {detail}");
        });
        Console.WriteLine(failures == 0 ? "Tout est conforme." : $"{failures} échec(s).");
        return failures == 0 ? 0 : 1;
    }

    public static void Run(Action<string, bool, string> truth)
    {
        Book(truth);
        Lists(truth);
        FalseCertificates(truth);
        string folder = Path.Combine(Path.GetTempPath(), "rempart-signatures-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            Doubts(folder, truth);
        }
        finally
        {
            try
            {
                Directory.Delete(folder, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // dossier temporaire encore ouvert : laissé au nettoyage de Windows
            }
        }
    }

    private static void Book(Action<string, bool, string> truth)
    {
        byte[] issuer = [1, 2, 3], serial = [0, 9, 8], other = [9, 7], certificate = [5, 5, 5], stolen = [6, 6, 6];
        var withdrawn = new DateTime(2026, 6, 1, 0, 0, 0, DateTimeKind.Utc);
        var book = CertificateBook.Of([(CertificateBook.KeyOf(issuer, serial), (uint)new DateTimeOffset(withdrawn).ToUnixTimeSeconds())], [CertificateBook.MarkOf(stolen)]);
        truth("Certificat retiré par son autorité", book.Check(issuer, serial, certificate, withdrawn.AddDays(1)) == CertificateStanding.Revoked &&
            book.Check(issuer, serial.AsSpan(1), certificate, withdrawn) == CertificateStanding.Revoked, "le zéro de tête du numéro de série ne compte pas");
        truth("Programme signé avant le retrait", book.Check(issuer, serial, certificate, withdrawn.AddDays(-1)) == CertificateStanding.Good &&
            book.Check(issuer, other, certificate, withdrawn.AddDays(1)) == CertificateStanding.Good, "toujours valable, comme pour Windows ; un autre numéro n'est pas concerné");
        truth("Certificat connu pour avoir signé des virus", book.Check(issuer, other, stolen, withdrawn) == CertificateStanding.Abused, "reconnu quel que soit le programme");
        var shipped = CertificateBook.Load([]);
        truth("Certificats détournés livrés avec Rempart", shipped.AbusedCount > 1500 && shipped.RevokedCount == 0 && CertificateBook.Authorities().Count > 40,
            $"{shipped.AbusedCount} certificats, {CertificateBook.Authorities().Count} autorités suivies");
        truth("Grands éditeurs", EstablishedPublishers.Contains("NVIDIA Corporation") && EstablishedPublishers.Contains("VALVE CORP") && !EstablishedPublishers.Contains("NVIDIA LIMITED") &&
            !EstablishedPublishers.Contains("AMD-SOFT") && !EstablishedPublishers.Contains(null), "nom exact, pas un nom qui y ressemble");
        truth("Pilote d'un tiers signé par Microsoft", TrustVerifier.Classify("Microsoft Windows Hardware Compatibility Publisher", true) == TrustLevel.Signed &&
            TrustVerifier.Classify("Microsoft Windows", true) == TrustLevel.Microsoft && TrustVerifier.Classify("Microsoft Corporation", false) == TrustLevel.Signed,
            "Microsoft y atteste l'éditeur, pas le contenu");
    }

    /// <summary>Un certificat fait maison honnête, puis le même dont la signature est abîmée ou faite par une autre clé.</summary>
    private static void FalseCertificates(Action<string, bool, string> truth)
    {
        using var key = RSA.Create(2048);
        using var stranger = RSA.Create(2048);
        var name = new X500DistinguishedName("CN=Société d'essai, O=Société d'essai, C=FR");
        var (from, to) = (DateTimeOffset.UtcNow.AddDays(-3), DateTimeOffset.UtcNow.AddDays(300));
        using var honest = new CertificateRequest(name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSelfSigned(from, to);
        using var curve = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var modern = new CertificateRequest(name, curve, HashAlgorithmName.SHA256).CreateSelfSigned(from, to);
        truth("Certificat fait maison, honnête", !TrustVerifier.ContradictsItself(honest.RawData) && !TrustVerifier.ContradictsItself(modern.RawData), "RSA et courbe elliptique : rien à dire");

        byte[] damaged = honest.RawData.ToArray(), bent = modern.RawData.ToArray();
        damaged[^5] ^= 0x55;
        bent[^3] ^= 0x01;
        // Même nom des deux côtés, mais signé par une autre clé que celle qu'il montre.
        using var other = new CertificateRequest(name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .Create(name, X509SignatureGenerator.CreateForRSA(stranger, RSASignaturePadding.Pkcs1), from, to, new byte[] { 1, 2, 3 });
        truth("Certificat qui se contredit", TrustVerifier.ContradictsItself(damaged) && TrustVerifier.ContradictsItself(bent) && TrustVerifier.ContradictsItself(other.RawData),
            "signature abîmée, ou faite par une autre clé");
        using var issued = new CertificateRequest(new X500DistinguishedName("CN=Client d'essai"), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .Create(name, X509SignatureGenerator.CreateForRSA(stranger, RSASignaturePadding.Pkcs1), from, to, new byte[] { 4, 5, 6 });
        truth("Certificat délivré par quelqu'un d'autre", !TrustVerifier.ContradictsItself(issued.RawData) && !TrustVerifier.ContradictsItself(new byte[] { 48, 1, 0 }),
            "sa signature est celle de l'autorité : pas concerné, un certificat illisible non plus");
    }

    /// <summary>Vraie liste officielle, fabriquée par une autorité d'essai : lue, refusée si elle est modifiée, fusionnée avec la précédente.</summary>
    private static void Lists(Action<string, bool, string> truth)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Autorité d'essai", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.KeyCertSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        using var authority = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddDays(10));
        byte[] serial = [0x12, 0x34, 0x56];
        var since = DateTimeOffset.UtcNow.AddDays(-3);
        var builder = new CertificateRevocationListBuilder();
        builder.AddEntry(serial, since, X509RevocationReason.KeyCompromise);
        builder.AddEntry([0x77], since, X509RevocationReason.CessationOfOperation);
        byte[] list = builder.Build(authority, new BigInteger(7), DateTimeOffset.UtcNow.AddDays(5), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        byte[] owner = authority.RawData;

        var section = CertificateBook.ReadList("http://essai/liste.crl", list, owner);
        truth("Liste officielle lue", section.Entries.Count == 2 && section.Entries[0].Key == CertificateBook.KeyOf(authority.SubjectName.RawData, serial) &&
            Math.Abs(section.Entries[0].Since - since.ToUnixTimeSeconds()) <= 1, $"{section.Entries.Count} certificats retirés");

        static bool Refused(Action read)
        {
            try
            {
                read();
                return false;
            }
            catch (InvalidDataException)
            {
                return true;
            }
        }

        byte[] forged = (byte[])list.Clone();
        forged[^300] ^= 1;
        using var stranger = RSA.Create(2048);
        using var impostor = new CertificateRequest("CN=Autorité d'essai", stranger, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        truth("Fausse liste refusée", Refused(() => CertificateBook.ReadList("http://essai/liste.crl", forged, owner)) &&
            Refused(() => CertificateBook.ReadList("http://essai/liste.crl", list, impostor.RawData)) && Refused(() => CertificateBook.ReadList("http://essai/liste.crl", "<html>"u8.ToArray(), owner)),
            "modifiée en route, signée par quelqu'un d'autre, ou page web à la place");

        string folder = Path.Combine(Path.GetTempPath(), "rempart-listes-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        string path = Path.Combine(folder, CertificateBook.FileName);
        try
        {
            byte[] first = CertificateBook.Merge(null, [section, new CertificateBook.Section(1, 5, [(11, 100)])]);
            File.WriteAllBytes(path, CertificateBook.Merge(first, [new CertificateBook.Section(1, 6, [(12, 100), (13, 100)])]));
            int merged = CertificateBook.Load([folder]).RevokedCount;
            File.WriteAllBytes(path, first.AsSpan(0, first.Length - 5).ToArray());
            truth("Autorité injoignable aujourd'hui", merged == 4 && CertificateBook.Load([folder, folder + "-absent"]).RevokedCount == 0,
                "sa liste précédente est gardée ; un fichier abîmé est ignoré sans panne");
        }
        finally
        {
            File.Delete(path);
            Directory.Delete(folder);
        }
    }

    /// <summary>Programme signé par un tiers, pris parmi ceux de ce PC (aucun sur une machine neuve : essai sauté).</summary>
    private static string? SignedProgram(TrustVerifier trust)
    {
        int seen = 0;
        try
        {
            foreach (string folder in Directory.EnumerateDirectories(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)))
            {
                if (Path.GetFileName(folder).StartsWith("Windows", StringComparison.OrdinalIgnoreCase) || Path.GetFileName(folder).Equals("Rempart", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                foreach (string file in Directory.EnumerateFiles(folder, "*.exe", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 1, IgnoreInaccessible = true }).Take(4))
                {
                    if (++seen > 60)
                    {
                        return null;
                    }

                    if (new FileInfo(file).Length < 20_000_000 && trust.Verify(file) is { Level: TrustLevel.Signed } info && !EstablishedPublishers.Contains(info.Signer))
                    {
                        return file;
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // dossier illisible : essai sauté
        }

        return null;
    }

    private static void Doubts(string folder, Action<string, bool, string> truth)
    {
        ProgramBrain Brain(string note)
        {
            string path = Path.Combine(folder, "mini" + note + ".txt");
            File.WriteAllText(path, TinyModel.Replace("{0}", note));
            File.WriteAllText(Path.ChangeExtension(path, ".json"), TinySettings);
            return ProgramBrain.LoadFile(path, signed: true);
        }

        var trust = new TrustVerifier();
        if (SignedProgram(trust) is not { } original)
        {
            return;
        }

        var engine = new ScanEngine(new SignatureDatabase(), RuleEngine.LoadDefault(RempartPaths.Rules), trust, new ExclusionManager(storePath: null)) { SignedBrain = Brain("5") };
        var options = new ScanOptions { UseCache = false };
        string copy = Path.Combine(folder, "outil.exe");
        File.Copy(original, copy);
        bool believed = trust.Verify(copy).Level == TrustLevel.Signed;
        var scan = engine.ScanFile(copy, options);
        var finding = scan.Findings.FirstOrDefault(f => f.RuleId == ProgramBrain.SignedRuleId);
        truth("Programme signé qui ressemble à un virus", believed && finding is { Name: "Rempart:AI/Signed.Malicious" } && scan.Trust == TrustLevel.UntrustedSignature &&
            trust.Verify(copy) is { Doubted: true, Level: TrustLevel.UntrustedSignature }, $"{Path.GetFileName(original)} : {scan.Verdict} ({scan.Score}), la signature ne rassure plus aucun cerveau");
        truth("Programme signé, avis du modèle seul", scan.Verdict == Verdict.Suspicious && scan.Score < options.MaliciousThreshold, "alerte ; jamais retiré sur ce seul avis");

        engine.SignedBrain = Brain("9");
        var sure = engine.ScanFile(copy, options);
        truth("Programme signé, modèle quasi certain", sure.Verdict == Verdict.Suspicious && sure.Score < options.MaliciousThreshold, $"{sure.Verdict} ({sure.Score}) : il faut un autre indice pour retirer");

        File.SetLastWriteTimeUtc(copy, DateTime.UtcNow.AddMinutes(-7));
        truth("Fichier remplacé : le doute ne le suit pas", trust.Verify(copy).Level == TrustLevel.Signed, "un doute porte sur un contenu, pas sur un emplacement");

        engine.SignedBrain = Brain("-5");
        var calm = engine.ScanFile(copy, options);
        truth("Programme signé ordinaire", calm.Trust == TrustLevel.Signed && calm.Findings.All(f => f.RuleId != ProgramBrain.SignedRuleId), $"{calm.Verdict} ({calm.Score})");

        engine.SignedBrain = Brain("9");
        var installed = engine.ScanFile(original, options);
        truth("Programme signé installé dans Program Files", installed.Trust == TrustLevel.Signed && installed.Findings.All(f => f.RuleId != ProgramBrain.SignedRuleId),
            "dossier que seul un administrateur modifie : rien ne change");

        byte[] bytes = File.ReadAllBytes(copy);
        var inside = engine.ScanBuffer(bytes, "outil.exe", options);
        truth("Programme signé dans une archive", inside.Findings.Any(f => f.RuleId == ProgramBrain.SignedRuleId) && inside.Verdict == Verdict.Suspicious, $"{inside.Verdict} ({inside.Score})");
        engine.SignedBrain = ProgramBrain.Empty;
        trust.Certificates = CertificateBook.Load([]);
        truth("Sans le cerveau des programmes signés", engine.ScanFile(copy, options).Trust == TrustLevel.Signed, "comme avant");
    }
}
