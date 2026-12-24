using System.Text;
using Rempart.Core.Models;

namespace Rempart.Core.Engine;

/// <summary>
/// Grands éditeurs dont les programmes sont sur des millions de PC. Le cerveau des programmes signés ne doute de leur signature que s'il est
/// quasi certain de lui : une erreur sur l'un d'eux gênerait tout le monde, et leurs vrais certificats signent très rarement un virus.
/// Ce n'est pas une liste blanche : règles, empreintes, certificats retirés et comportement s'appliquent à eux comme aux autres.
/// </summary>
public static class EstablishedPublishers
{
    private static readonly HashSet<string> Names = new(new[]
    {
        "1Password", "2K Games, Inc.", "7-Zip", "Activision Publishing Inc", "Adobe Inc.", "Adobe Systems Incorporated", "Advanced Micro Devices Inc.", "Advanced Micro Devices, Inc.",
        "AgileBits Inc.", "Alexey Nicolaychuk", "Amazon.com Services LLC", "Amazon Web Services, Inc.", "Amazon Services LLC", "Anthropic, PBC", "Anysphere, Inc.", "Apple Inc.",
        "ASUSTeK COMPUTER INC.", "Atlassian Pty Ltd", "Autodesk, Inc.", "Avast Software s.r.o.", "AVG Technologies USA, LLC", "A-Volute", "A-Volute SAS", "Avira Operations GmbH",
        "Battlestate Games Limited", "BattlEye Innovations e.K.", "Bethesda Softworks LLC", "Bitdefender SRL", "Bitwarden Inc.", "Blizzard Entertainment, Inc.", "Brave Software, Inc.",
        "Bruce Dawson", "Canon Inc.", "Canva Pty Ltd", "Canonical Group Limited", "CD PROJEKT S.A.", "Check Point Software Technologies Ltd.", "Cisco Systems, Inc.", "Citrix Systems, Inc.",
        "Cloudflare, Inc.", "Corsair Memory, Inc.", "CPUID", "CrowdStrike, Inc.", "CyberLink Corp.", "DTS, Inc.", "Dashlane USA, Inc.", "Dell Inc", "Dell Inc.", "Dell Technologies Inc.",
        "Discord Inc.", "Docker Inc", "Dropbox, Inc", "Dropbox, Inc.", "EasyAntiCheat Oy", "Electronic Arts, Inc.", "Elasticsearch, Inc.", "Epic Games Inc.", "ESET, spol. s r.o.",
        "Evernote Corporation", "Figma, Inc.", "Flexera Software LLC", "Foxit Software Inc.", "FUTUREMARK OY", "GIGA-BYTE TECHNOLOGY CO., LTD.", "GitHub, Inc.", "GitLab Inc.",
        "GOG sp. z o.o.", "Google Inc", "Google LLC", "Guillemot Recherche et Développement, Inc", "Harman International Industries, Incorporated", "HP Inc.", "Hewlett-Packard Company",
        "Huawei Technologies Co., Ltd.", "IObit Information Technology", "Indigo Rose Software Design Corporation", "Intel Corporation", "Intel(R) Software Development Products",
        "Intel(R) Software Products", "International Business Machines Corporation", "Intuit, Inc.", "JetBrains s.r.o.", "Johannes Schindelin", "Kaspersky Lab", "Kaspersky Lab JSC",
        "KeePassXC Team", "Keeper Security Inc.", "Lenovo", "Lenovo (Beijing) Limited", "LG Electronics Inc.", "Logitech", "Logitech Inc", "LunarG, Inc.", "Malwarebytes Inc", "Malwarebytes Inc.",
        "McAfee, LLC", "Meta Platforms, Inc.", "MICRO-STAR INTERNATIONAL CO., LTD.", "Mojang AB", "Mozilla Corporation", "MOZILLA CORPORATION", "Mullvad VPN AB", "NCSOFT Corporation",
        "Nefarius Software Solutions e.U.", "Nexon Korea Corporation", "Nmap Software LLC", "Node.js Foundation", "Notepad++", "Notion Labs, Inc.", "NVIDIA Corporation",
        "NVIDIA Corporation-PE-Prod-Sha1", "OBS Project, LLC", "OpenAI, L.L.C.", "OpenJS Foundation", "Opera Norway AS", "Opera Software AS", "Oracle America, Inc.", "OWNCLOUD GMBH",
        "Palo Alto Networks", "Parallels International GmbH", "Pocket Soft, Inc.", "Proton AG", "Python Software Foundation", "Qualcomm Incorporated", "Raspberry Pi Limited",
        "Razer USA Ltd.", "Realtek Semiconductor Corp.", "Red Hat, Inc.", "Riot Games, Inc.", "Roblox Corporation", "Rockstar Games, Inc.", "Samsung Electronics CO., LTD.",
        "Seagate Technology LLC", "SEIKO EPSON CORPORATION", "SentinelOne Inc.", "SignPath Foundation", "Simon Tatham", "Slack Technologies, Inc.", "Slack Technologies, LLC",
        "Sony Interactive Entertainment LLC", "Sony Interactive Entertainment Inc.", "Sophos Ltd", "Spotify AB", "Square Enix Co., Ltd.", "SteelSeries ApS", "Symantec Corporation",
        "Tailscale Inc.", "Take-Two Interactive Software, Inc.", "Telegram FZ-LLC", "The Document Foundation", "The Git Development Community", "The Qt Company Oy",
        "The Wireshark Foundation", "Tor Project, Inc.", "The Tor Project, Inc.", "Trend Micro, Inc.", "Ubisoft Entertainment", "UBISOFT ENTERTAINMENT INC.", "Unity Technologies ApS",
        "Unity Technologies SF", "Valve", "Valve Corp.", "Valve Corporation", "Verisign, Inc.", "VideoLAN", "VMware, Inc.", "voidtools", "voidtools PTY LTD", "Wacom Co., Ltd.",
        "WARGAMING.NET LIMITED", "Western Digital Technologies, Inc.", "WhatsApp LLC", "win.rar GmbH", "WireGuard LLC", "Wizards of the Coast LLC", "XSplit", "Yubico AB",
        "Zoom Communications, Inc.", "Zoom Video Communications, Inc.", ".NET Foundation",
        "Vivaldi Technologies AS", "YANDEX LLC", "Duck Duck Go, Inc.", "Signal Messenger, LLC", "Overwolf Ltd", "Postman, Inc.", "Grammarly, Inc.", "Dynalist Inc.",
        "Plex, Inc.", "Acronis International GmbH", "Mullvad VPN AB", "Exodus Movement, Inc.", "Ledger SAS", "TeamSpeak Systems GmbH", "TIDAL Music AS", "Binance Holdings Limited"
    }.Select(Key), StringComparer.Ordinal);

    /// <summary>
    /// Signature qui ne prouve pas grand-chose : éditeur que presque personne ne connaît, programme rangé dans un dossier de l'utilisateur et
    /// pas encore habituel sur ce PC. Un certificat se vole, ou s'achète au nom d'une société écran : un tel programme n'est pas suspect pour
    /// autant, mais ce qu'il fait est surveillé comme pour un programme sans signature.
    /// </summary>
    public static bool IsUnproven(TrustLevel level, string? signer, string path, bool habitual) =>
        level == TrustLevel.Signed && !habitual && !Contains(signer) && ScanEngine.GetLocationTrust(path) == ScanEngine.LocationTrust.None;

    public static bool Contains(string? signer) =>
        signer is { Length: > 0 } && (Names.Contains(Key(signer)) || signer.EndsWith("(.NET Foundation)", StringComparison.Ordinal));

    /// <summary>Nom sans majuscules ni ponctuation : « Valve Corp. » et « VALVE CORP » sont le même éditeur.</summary>
    private static string Key(string name)
    {
        var text = new StringBuilder(name.Length);
        foreach (char c in name)
        {
            if (char.IsLetterOrDigit(c) || c is '(' or ')')
            {
                text.Append(char.ToLowerInvariant(c));
            }
        }

        return text.ToString();
    }
}
