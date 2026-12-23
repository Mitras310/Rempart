using System.Buffers.Binary;

using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Rempart.Core.Engine;

using Rempart.Core.Models;
using Rempart.Core.Util;

namespace Rempart.Service.Shields;

/// <summary>
/// Portes laissées ouvertes (toutes les 10 s) :
/// • l'écran de connexion (T1546.008) : ses outils d'accessibilité se lancent avec tous les droits, avant tout mot de passe. Remplacer l'un
///   d'eux par une invite de commandes ouvre le PC à qui s'assoit devant, ou au Bureau à distance ;
/// • l'accès à Internet (T1090, T1557) : un « proxy » imposé fait passer tout ce que l'utilisateur lit par l'ordinateur d'un autre ;
/// • les autorités de confiance (T1553.004) : une autorité ajoutée permet de lire les pages chiffrées et de signer des virus.
/// Un logiciel honnête peut toucher aux deux dernières : Rempart prévient, il n'annule rien.
/// </summary>
public sealed partial class PersistenceShield
{
    private const string LoginDoorThreat = "Rempart:Backdoor/LoginScreen";
    private const string ProxyThreat = "Rempart:Network/ProxyHijack";
    private const string AuthorityThreat = "Rempart:Trojan/FakeAuthority";
    private const string InternetSettings = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private static readonly string RootAuthorities = Unmask(@"Software\Microsoft\System{~}Certificates\Root\Certificates");

    /// <summary>Outils que l'écran de connexion lance avant tout mot de passe.</summary>
    internal static readonly string[] LoginTools =
        Unmask("seth{~}c util{~}man os{~}k narr{~}ator magn{~}ify display{~}switch atbr{~}oker").Split(' ').Select(n => n + ".exe").ToArray();

    /// <summary>Vrais noms (écrits dans le fichier par Microsoft) des programmes qui donnent la main sur le PC.</summary>
    private static readonly HashSet<string> Shells = new(
        Unmask("c{~}md power{~}shell pw{~}sh expl{~}orer task{~}mgr reg{~}edit m{~}mc wscr{~}ipt cscr{~}ipt msh{~}ta rundl{~}l32 con{~}host windows{~}terminal").Split(' '),
        StringComparer.OrdinalIgnoreCase);

    private readonly Dictionary<string, FileStamp> _doors = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _authorities = new(StringComparer.OrdinalIgnoreCase);
    private bool _authoritiesReady;

    private void PollDoors()
    {
        try
        {
            PollLoginTools();
            PollAuthorities();
        }
        catch (Exception ex)
        {
            Log.LogDebug(ex, "Surveillance de l'écran de connexion et des autorités interrompue");
        }
    }

    private void PollLoginTools()
    {
        foreach (string tool in LoginTools)
        {
            string path = Path.Combine(Environment.SystemDirectory, tool);
            if (!FileStamp.TryGet(path, out var stamp) || _doors.TryGetValue(path, out var known) && known == stamp)
            {
                continue;
            }

            _doors[path] = stamp;
            string name = Path.GetFileName(path);
            if (LoginDoor(TrueName(path), Engine.Trust.Verify(path).Level) is not { } problem)
            {
                continue;
            }

            CountEvent();
            string title = $"Porte dérobée sur l'écran de connexion : {name}";
            string detail = $"{problem} Cet outil se lance avant le mot de passe : n'importe qui peut entrer dans ce PC. Si ce n'est pas vous qui l'avez fait pour retrouver un " +
                            "mot de passe perdu, lancez une analyse complète. Pour réparer : tapez « sfc /scannow » dans un terminal ouvert en administrateur.";
            Engine.Alerts.Raise(new PendingAlert
            {
                Kind = AlertKind.SuspiciousActivity, Severity = Severity.Critical, Title = title, Detail = detail, Path = path,
                ThreatName = LoginDoorThreat, Score = 90, ShieldId = Id
            });
            PublishSetting(ActivityKind.Detection, Severity.Critical, title, detail, path, null, ActionTaken.Logged, LoginDoorThreat, 90);
            Engine.BroadcastDetection(LoginDoorThreat, name, "Détecté");
        }
    }

    /// <summary>Ce qui cloche dans un outil de l'écran de connexion (null : rien). Le nom du fichier ment, pas celui écrit dedans par Microsoft.</summary>
    internal static string? LoginDoor(string? trueName, TrustLevel trust) =>
        trueName is not null && Shells.Contains(trueName) ? $"Il a été remplacé par « {trueName} », qui donne la main sur le PC."
        : trust is TrustLevel.Unsigned or TrustLevel.UntrustedSignature or TrustLevel.Signed ? "Il a été remplacé par un programme qui n'est pas de Microsoft."
        : null;

    /// <summary>« Cmd.Exe.MUI » → « cmd » (null : le fichier ne le dit pas).</summary>
    internal static string? TrueName(string path)
    {
        try
        {
            string name = System.Diagnostics.FileVersionInfo.GetVersionInfo(path).OriginalFilename?.Trim() ?? "";
            foreach (string end in new[] { ".mui", ".exe", ".dll" })
            {
                name = name.EndsWith(end, StringComparison.OrdinalIgnoreCase) ? name[..^end.Length] : name;
            }

            return name.Length == 0 ? null : name.ToLowerInvariant();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private void PollAuthorities()
    {
        using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
        {
            PollAuthorities(machine, "HKLM");
        }

        using var users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64);
        foreach (string sid in users.GetSubKeyNames().Where(s => UserProfiles.IsPerson(s) && !s.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase)))
        {
            using var hive = users.OpenSubKey(sid);
            if (hive is not null)
            {
                PollAuthorities(hive, $@"HKU\{sid}");
            }
        }

        _authoritiesReady = true;
    }

    private void PollAuthorities(RegistryKey hive, string root)
    {
        using var list = hive.OpenSubKey(RootAuthorities);
        foreach (string thumbprint in list?.GetSubKeyNames() ?? Array.Empty<string>())
        {
            if (!_authorities.Add($@"{root}\{thumbprint}") || !_authoritiesReady)
            {
                continue; // déjà là au démarrage de Rempart : elle ne rassure de toute façon personne (autorité ajoutée sur ce PC)
            }

            using var key = list!.OpenSubKey(thumbprint);
            if (key?.GetValue("Blob") is not byte[] blob || Certificate(blob) is not { } raw || !SystemRoots.IsAddedHere(raw))
            {
                continue; // Windows ajoute lui-même les autorités connues, au fur et à mesure des besoins
            }

            string name = AuthorityName(raw);
            int pid = FindWriter($@"{RootAuthorities}\{thumbprint}", "Blob");
            var writer = pid > 0 ? Engine.Processes.Get(pid) : null;
            bool known = writer is not null && Engine.Processes.IsProven(writer);
            string who = writer is null ? "" : $" Ajoutée par {writer.Name}.";
            string title = $"Nouvelle autorité de confiance sur ce PC : {name}";
            string detail = $"Windows croira tout ce qu'elle signe : programmes et sites Internet.{who} Un outil de développement ou un logiciel de l'entreprise peut en avoir besoin ; " +
                            "si cela ne vous dit rien, retirez-la (certmgr.msc) et lancez une analyse. Rempart, lui, ne fait pas confiance à ses signatures.";
            CountEvent();
            Notify(title, detail, $@"{root}\{RootAuthorities}\{thumbprint}", writer, known, AuthorityThreat, 65);
        }
    }

    /// <summary>Certificat rangé dans la liste de Windows : une suite d'éléments (numéro, 1, longueur, contenu), dont le n° 32 est le certificat.</summary>
    internal static byte[]? Certificate(byte[] blob)
    {
        for (int at = 0; at + 12 <= blob.Length;)
        {
            int id = BinaryPrimitives.ReadInt32LittleEndian(blob.AsSpan(at)), length = BinaryPrimitives.ReadInt32LittleEndian(blob.AsSpan(at + 8));
            if (length < 0 || length > blob.Length - at - 12)
            {
                return null;
            }

            if (id == 32)
            {
                return blob.AsSpan(at + 12, length).ToArray();
            }

            at += 12 + length;
        }

        return null;
    }

    private static string AuthorityName(byte[] raw)
    {
        try
        {
            using var certificate = X509CertificateLoader.LoadCertificate(raw);
            return Truncate(certificate.GetNameInfo(X509NameType.SimpleName, false), 80);
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return "sans nom";
        }
    }

    /// <summary>Internet détourné : tout le trafic du compte passe désormais par une adresse choisie par un programme.</summary>
    private void PollProxy(RegistryKey hive, string root, bool baseline, HashSet<string> seen)
    {
        string id = $@"{root}\{InternetSettings}|proxy";
        string now = Proxy(ReadSetting(hive, InternetSettings, "ProxyEnable")?.Norm, ReadSetting(hive, InternetSettings, "ProxyServer")?.Norm,
            ReadSetting(hive, InternetSettings, "AutoConfigURL")?.Norm);
        seen.Add(id);
        string before = _settings.TryGetValue(id, out var state) ? state.Norm : "";
        _settings[id] = new SettingState(now, null, RegistryValueKind.None);
        if (baseline || now.Length == 0 || now.Equals(before, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        int pid = new[] { "ProxyServer", "AutoConfigURL", "ProxyEnable" }.Select(v => FindWriter(InternetSettings, v)).FirstOrDefault(p => p > 0);
        var writer = pid > 0 ? Engine.Processes.Get(pid) : null;
        bool known = writer is not null && Engine.Processes.IsProven(writer);
        CountEvent();
        string who = writer is null ? "" : $" Réglé par {writer.Name}.";
        string title = $"Accès à Internet détourné par « {Truncate(now, 100)} »";
        string detail = $"Les navigateurs de ce compte passent maintenant par cette adresse, qui peut voir ou modifier les pages.{who} Un VPN, un bloqueur de publicités ou un outil de " +
                        "développement le font aussi. Si cela ne vous dit rien : Paramètres > Réseau et Internet > Proxy, puis lancez une analyse.";
        Notify(title, detail, $@"{root}\{InternetSettings}", writer, known, ProxyThreat, 60);
    }

    /// <summary>Adresse par laquelle passe Internet (« » : connexion directe).</summary>
    internal static string Proxy(string? enabled, string? server, string? script) =>
        !string.IsNullOrWhiteSpace(script) ? script.Trim() : enabled == "1" && !string.IsNullOrWhiteSpace(server) ? server.Trim() : "";

    /// <summary>Fait par un logiciel connu : noté. Par un inconnu, ou sans auteur retrouvé : la question est posée.</summary>
    private void Notify(string title, string detail, string where, Rempart.Service.Core.ProcessRecord? writer, bool known, string threat, int score)
    {
        if (!known)
        {
            Engine.Alerts.Raise(new PendingAlert
            {
                Kind = AlertKind.SuspiciousActivity, Severity = Severity.High, Title = title, Detail = detail, Path = where, ThreatName = threat, Score = score, ShieldId = Id
            });
        }

        PublishSetting(known ? ActivityKind.System : ActivityKind.Detection, known ? Severity.Low : Severity.High, title, detail, where, writer, ActionTaken.Logged,
            known ? null : threat, known ? 10 : score);
    }
}
