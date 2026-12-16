using System.Collections.Concurrent;
using System.Diagnostics;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>
/// Outils de prise de contrôle à distance (RMM) : légitimes et signés, ils sont devenus l'arme préférée des escrocs au faux
/// support technique et des intrusions « sans logiciel malveillant » (Huntress 2026 : un quart des incidents ; Red Canary 2026 :
/// « la charge de prédilection » après un ClickFix). Rempart ne les bloque pas : il signale un lancement qui ressemble à une
/// arnaque ou à une installation cachée — depuis Téléchargements ou un dossier temporaire, sous un faux nom, ou par un script.
/// Liste inspirée du projet LOLRMM (lolrmm.io, Apache-2.0) et des rapports Huntress, Red Canary et CISA (AA23-025A).
/// </summary>
public static class RemoteAdminTools
{
    /// <summary>Outil → mots qui le reconnaissent dans son nom de produit, son éditeur, son nom d'origine ou sa signature.</summary>
    private static readonly (string Name, string[] Tokens)[] Known =
    {
        ("ScreenConnect", new[] { "screenconnect", "connectwise control" }),
        ("AnyDesk", new[] { "anydesk", "philandro" }),
        ("TeamViewer", new[] { "teamviewer" }),
        ("NetSupport Manager", new[] { "netsupport" }),
        ("Atera", new[] { "atera networks", "ateraagent", "atera agent" }),
        ("Splashtop", new[] { "splashtop" }),
        ("SimpleHelp", new[] { "simplehelp", "simple-help" }),
        ("Action1", new[] { "action1" }),
        ("LogMeIn / GoTo", new[] { "logmein", "goto resolve", "gotoassist", "goto opener" }),
        ("RustDesk", new[] { "rustdesk" }),
        ("MeshCentral", new[] { "meshagent", "meshcentral" }),
        ("Syncro", new[] { "syncro msp", "syncromsp", "syncro.app", "kabuto" }),
        ("Tactical RMM", new[] { "tacticalrmm", "tactical rmm" }),
        ("N-able Take Control", new[] { "n-able", "solarwinds take control", "basupsrvc" }),
        ("BeyondTrust Remote Support", new[] { "beyondtrust remote", "bomgar" }),
        ("Zoho Assist", new[] { "zoho assist", "zohomeeting", "zohoassist" }),
        ("Remote Utilities", new[] { "remote utilities", "rutserv", "rfusclient" }),
        ("UltraVNC", new[] { "ultravnc" }),
        ("TightVNC", new[] { "tightvnc" }),
        ("RealVNC", new[] { "realvnc" }),
        ("DWService", new[] { "dwservice", "dwagent" }),
        ("Supremo", new[] { "supremo", "nanosystems" }),
        ("ISL Light", new[] { "isl light", "islonline", "isl online" }),
        ("Ammyy Admin", new[] { "ammyy" }),
        ("Radmin", new[] { "radmin", "famatech" }),
        ("HopToDesk", new[] { "hoptodesk" }),
        ("Getscreen", new[] { "getscreen" }),
        ("FleetDeck", new[] { "fleetdeck" }),
        ("PDQ Connect", new[] { "pdq connect" }),
        ("Level", new[] { "level.io", "level rmm" }),
        ("Pulseway", new[] { "pulseway" }),
        ("Kaseya VSA", new[] { "kaseya" }),
        ("ManageEngine", new[] { "desktop central", "endpoint central", "manageengine remote" }),
        ("Chrome Remote Desktop", new[] { "chrome remote desktop", "remoting_host" }),
    };

    private static readonly ConcurrentDictionary<string, string> Cache = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Nom de l'outil de prise de contrôle à distance que ce programme est réellement (d'après son contenu), ou null.</summary>
    public static string? Identify(string imagePath, string? signer)
    {
        try
        {
            var fi = new FileInfo(imagePath);
            if (!fi.Exists)
            {
                return null;
            }

            string key = $"{imagePath}|{fi.Length}|{fi.LastWriteTimeUtc.Ticks}|{signer}";
            string found = Cache.GetOrAdd(key, _ =>
            {
                var info = FileVersionInfo.GetVersionInfo(imagePath);
                return Match($"{info.ProductName} {info.CompanyName} {info.OriginalFilename} {info.FileDescription} {info.InternalName} {signer}") ?? "";
            });
            if (Cache.Count > 4096)
            {
                Cache.Clear();
            }

            return found.Length > 0 ? found : null;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>Lancement à juger : programme hors de Program Files et de Windows, reconnu comme un outil de prise de contrôle.</summary>
    public static ThreatFinding? Check(string imagePath, string? signer, string? parentImage)
    {
        string p = imagePath.ToLowerInvariant();
        if (p.Length < 4 || p[1] != ':' || IsInstalled(p))
        {
            return null;
        }

        return Identify(imagePath, signer) is { } product ? Judge(product, imagePath, parentImage) : null;
    }

    private static bool IsInstalled(string lowerPath) =>
        lowerPath.Contains(@"\program files", StringComparison.Ordinal) || lowerPath.Contains(@"\windowsapps\", StringComparison.Ordinal) ||
        lowerPath.Contains(@"\windows\system32\", StringComparison.Ordinal) || lowerPath.Contains(@"\windows\syswow64\", StringComparison.Ordinal) ||
        lowerPath.Contains(@"\windows\winsxs\", StringComparison.Ordinal);

    /// <summary>Reconnaît un outil dans un texte (métadonnées, signataire). Publique pour l'auto-test.</summary>
    public static string? Match(string text)
    {
        string t = text.ToLowerInvariant();
        foreach (var (name, tokens) in Known)
        {
            if (tokens.Any(k => t.Contains(k, StringComparison.Ordinal)))
            {
                return name;
            }
        }

        return null;
    }

    private static readonly HashSet<string> Scripts = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "conhost.exe"
    };

    /// <summary>
    /// Juge le lancement d'un outil reconnu. Rien depuis Program Files (installé par l'utilisateur ou son entreprise) ;
    /// depuis Téléchargements, le Bureau ou un dossier temporaire : alerte (avec le rappel des arnaques au faux support) ;
    /// sous un faux nom ou lancé par un script : alerte forte. NetSupport hors de Program Files = cheval de Troie connu.
    /// </summary>
    public static ThreatFinding? Judge(string product, string imagePath, string? parentImage)
    {
        string p = imagePath.ToLowerInvariant();
        if (IsInstalled(p))
        {
            return null;
        }

        bool userFolder = p.Contains(@"\downloads\", StringComparison.Ordinal) || p.Contains(@"\desktop\", StringComparison.Ordinal) ||
                          p.Contains(@"\temp\", StringComparison.Ordinal) || p.Contains(@"\users\public\", StringComparison.Ordinal) ||
                          p.Contains(@"\documents\", StringComparison.Ordinal) || p.Contains(@"\inetcache\", StringComparison.Ordinal);
        bool hidden = p.Contains(@"\appdata\", StringComparison.Ordinal) || p.Contains(@"\programdata\", StringComparison.Ordinal);
        string file = Path.GetFileNameWithoutExtension(imagePath).ToLowerInvariant();
        bool ownName = Known.First(k => k.Name == product).Tokens.Any(k => file.Contains(k.Replace(" ", ""), StringComparison.Ordinal)) ||
                       file.Contains(product.Split(' ')[0].ToLowerInvariant(), StringComparison.Ordinal) ||
                       product == "NetSupport Manager" && file is "client32" or "client" ||
                       product == "Remote Utilities" && file is "rutserv" or "rfusclient" ||
                       product == "MeshCentral" && file.StartsWith("mesh", StringComparison.Ordinal) ||
                       product == "DWService" && file.StartsWith("dwagent", StringComparison.Ordinal);
        bool byScript = parentImage is not null && Scripts.Contains(Path.GetFileName(parentImage));
        const string scam = " Si quelqu'un vous a demandé de l'installer (appel, message, page « votre PC est infecté »), c'est très probablement une arnaque : " +
                            "ne le laissez pas se connecter.";

        if (product == "NetSupport Manager" && (hidden || userFolder))
        {
            return new ThreatFinding("CMD.RMM.NETSUPPORT", "Rempart:RemoteAccess/NetSupport.Hidden", ThreatCategory.Backdoor, 85,
                $"NetSupport Manager s'exécute depuis « {Path.GetDirectoryName(imagePath)} », hors de Program Files : c'est la forme cheval de Troie (NetSupport RAT) diffusée par les fausses mises à jour et les fausses vérifications.");
        }

        if (!userFolder && !hidden)
        {
            return null;
        }

        if (!ownName)
        {
            return new ThreatFinding("CMD.RMM.DISGUISED", $"Rempart:RemoteAccess/{product.Split(' ')[0]}.Disguised", ThreatCategory.Backdoor, 75,
                $"« {Path.GetFileName(imagePath)} » est en réalité l'outil de prise de contrôle à distance {product}, sous un faux nom." + scam);
        }

        if (byScript)
        {
            return new ThreatFinding("CMD.RMM.SCRIPTED", $"Rempart:RemoteAccess/{product.Split(' ')[0]}.Scripted", ThreatCategory.Backdoor, 70,
                $"L'outil de prise de contrôle à distance {product} est lancé par {Path.GetFileName(parentImage)} depuis un dossier ordinaire (installation cachée par un script)." + scam);
        }

        return new ThreatFinding("CMD.RMM.USER", $"Rempart:RemoteAccess/{product.Split(' ')[0]}", ThreatCategory.Heuristic, 50,
            $"L'outil de prise de contrôle à distance {product} est lancé depuis « {Path.GetDirectoryName(imagePath)} »." + scam);
    }
}
