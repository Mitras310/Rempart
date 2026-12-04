using System.Runtime.InteropServices;
using Rempart.Core.Models;
using Rempart.Core.Util;

namespace Rempart.Service.Cleaner;

/// <summary>
/// CERBÈRE : le gardien à trois têtes qui vérifie chaque suppression, dans chaque agent, juste avant qu'elle ait lieu.
///   1. Windows : le dossier Windows, les fichiers protégés par Windows (SFC), les fichiers de démarrage ;
///   2. La structure du PC : racines des disques, Program Files, profils et dossiers personnels, ProgramData…;
///   3. Le partage : ce qui appartient aussi à une autre application installée, et Rempart lui-même.
/// Un refus de Cerbère ne se contourne pas depuis l'interface.
/// </summary>
internal static class Cerbere
{
    private static readonly string Windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\');
    private static readonly string SystemDrive = Path.GetPathRoot(Windows) ?? "C:\\";

    /// <summary>Sous-dossiers de Windows où le ménage est permis (fichiers seulement, jamais le dossier lui-même).</summary>
    private static readonly string[] WindowsJunkZones =
    {
        @"\Temp\", @"\SoftwareDistribution\Download\", @"\Minidump\", @"\Logs\", @"\LiveKernelReports\",
        @"\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache\",
        @"\System32\config\systemprofile\AppData\Local\Temp\"
    };

    private static readonly HashSet<string> BootFiles = new(StringComparer.OrdinalIgnoreCase)
    {
        "bootmgr", "BOOTNXT", "pagefile.sys", "hiberfil.sys", "swapfile.sys", "DumpStack.log", "DumpStack.log.tmp", "BOOTSECT.BAK"
    };

    /// <summary>Dossiers de premier niveau qu'on ne supprime jamais en entier (seulement des choses dedans).</summary>
    private static readonly string[] RootNames =
    {
        "Program Files", "Program Files (x86)", "ProgramData", "Users", "Windows", "System Volume Information", "$Recycle.Bin", "Recovery",
        "Boot", "EFI", "PerfLogs", "$WinREAgent", "Config.Msi", "Documents and Settings", "OneDriveTemp", "Intel", "AMD", "NVIDIA"
    };

    /// <summary>Sous-dossiers partagés de Program Files / ProgramData / AppData (jamais supprimés en entier).</summary>
    private static readonly string[] SharedNames =
    {
        "Common Files", "Microsoft", "Microsoft Shared", "Windows Defender", "Windows Defender Advanced Threat Protection", "Windows NT",
        "Windows Mail", "Windows Media Player", "Windows Photo Viewer", "Windows Portable Devices", "Windows Sidebar", "WindowsApps",
        "WindowsPowerShell", "Internet Explorer", "Microsoft.NET", "dotnet", "Reference Assemblies", "ModifiableWindowsApps", "Packages",
        "Package Cache", "Microsoft Update Health Tools", "Windows Security", "MSBuild", "IIS", "IIS Express", "Uninstall Information",
        "Programs", "Temp", "Desktop", "Start Menu", "Templates", "Application Data", "Ssh", "regid.1991-06.com.microsoft", "USOShared",
        "USOPrivate", "SoftwareDistribution", "Comms", "ConnectedDevicesPlatform", "D3DSCache", "CrashDumps", "Publishers", "Google",
        "Mozilla", "Adobe", "Apple", "Apple Computer", "Intel", "NVIDIA", "NVIDIA Corporation", "AMD", "ATI", "Realtek", "Dell", "HP", "Lenovo"
    };

    private static readonly string[] ProfileFolders =
    {
        "Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos", "AppData", "AppData\\Local", "AppData\\Roaming", "AppData\\LocalLow",
        "Favorites", "Links", "Contacts", "Searches", "Saved Games", "OneDrive", "3D Objects", "AppData\\Local\\Temp", "AppData\\Local\\Programs",
        "AppData\\Local\\Microsoft", "AppData\\Roaming\\Microsoft", "AppData\\Local\\Packages"
    };

    /// <summary>Clés de registre que la Faucheuse ne supprime jamais (ni leurs ancêtres).</summary>
    private static readonly string[] ProtectedKeys =
    {
        @"HKLM\SOFTWARE", @"HKLM\SOFTWARE\Microsoft", @"HKLM\SOFTWARE\WOW6432Node", @"HKLM\SOFTWARE\WOW6432Node\Microsoft", @"HKLM\SOFTWARE\Classes",
        @"HKLM\SOFTWARE\Policies", @"HKLM\SOFTWARE\Microsoft\Windows", @"HKLM\SOFTWARE\Microsoft\Windows NT", @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion",
        @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", @"HKLM\SYSTEM", @"HKLM\SYSTEM\CurrentControlSet", @"HKLM\SYSTEM\CurrentControlSet\Services",
        @"HKLM\SAM", @"HKLM\SECURITY", @"HKLM\HARDWARE", @"HKLM\BCD00000000", @"HKU", @"HKU\.DEFAULT", @"HKCR", @"HKLM\SOFTWARE\Clients",
        @"HKLM\SOFTWARE\RegisteredApplications", @"HKLM\SOFTWARE\Microsoft\Cryptography", @"HKLM\SOFTWARE\Microsoft\Windows Defender",
        @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer", @"HKLM\SOFTWARE\Classes\Installer",
        @"HKCU\SOFTWARE", @"HKCU\SOFTWARE\Microsoft", @"HKCU\SOFTWARE\Classes", @"HKCU\SOFTWARE\Policies", @"HKCU\SOFTWARE\WOW6432Node",
        @"HKCU\SOFTWARE\Microsoft\Windows", @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion", @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", @"HKCU\Environment", @"HKCU\Control Panel", @"HKCU\AppEvents", @"HKCU\Console",
        @"HKCR\CLSID", @"HKCR\Interface", @"HKCR\TypeLib", @"HKCR\AppID", @"HKCR\Installer", @"HKCR\*", @"HKCR\Directory", @"HKCR\Folder"
    };

    /// <summary>Services que Cerbère ne laisse jamais supprimer, même si leur programme semble absent.</summary>
    private static readonly HashSet<string> ProtectedServicePrefixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Win", "Wd", "Mp", "Sense", "Sec", "Ms", "Wlan", "Wu", "Bits", "Crypt", "Dcom", "Rpc", "Lsa", "Sam", "Event", "Dhcp", "Dns", "Nla", "Netman",
        "Tcpip", "Afd", "Rempart", "Trusted", "Appx", "Clip", "Sppsvc", "Schedule", "Power", "Plugplay", "Audio", "Themes", "Profsvc", "Usermanager"
    };

    // ------------------------------------------------------------------ Fichiers et dossiers

    /// <summary>Raison du refus, ou null si la suppression est permise.</summary>
    public static string? CheckPath(string path, bool junk = false)
    {
        string full;
        try
        {
            full = System.IO.Path.GetFullPath(path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path[4..] : path).TrimEnd('\\');
        }
        catch
        {
            return "Chemin invalide.";
        }

        if (full.Length <= 3 || full.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return "Racine d'un disque ou dossier réseau : jamais.";
        }

        string name = System.IO.Path.GetFileName(full);
        string? parent = System.IO.Path.GetDirectoryName(full);
        bool atRoot = parent is not null && parent.Length <= 3;

        if (atRoot && (BootFiles.Contains(name) || RootNames.Contains(name, StringComparer.OrdinalIgnoreCase)))
        {
            return $"« {name} » fait partie de la structure de Windows.";
        }

        if (Under(full, RempartPaths.InstallDirectory) || Under(full, RempartPaths.DataRoot) && !junk)
        {
            return "Fichier de Rempart (protégé).";
        }

        if (Equal(full, Windows) || Under(full, Windows))
        {
            string rel = full[Windows.Length..] + "\\";
            bool zone = WindowsJunkZones.Any(z => rel.StartsWith(z, StringComparison.OrdinalIgnoreCase) && rel.Length > z.Length);
            if (!zone)
            {
                return "Dossier Windows : vital pour le système.";
            }
        }

        // Dossiers de structure : Program Files, ProgramData, profils, dossiers personnels.
        foreach (string root in StructureRoots())
        {
            if (Equal(full, root))
            {
                return $"« {System.IO.Path.GetFileName(root)} » est un dossier de structure du PC.";
            }
        }

        if (parent is not null && SharedNames.Contains(name, StringComparer.OrdinalIgnoreCase) && StructureRoots().Any(r => Equal(parent, r)))
        {
            return $"« {name} » est un dossier partagé par plusieurs programmes.";
        }

        if (!System.IO.Directory.Exists(full) && System.IO.File.Exists(full) && IsSystemProtectedFile(full))
        {
            return "Fichier protégé par Windows (protection des ressources système).";
        }

        return null;
    }

    private static List<string>? _roots;

    private static IEnumerable<string> StructureRoots()
    {
        if (_roots is not null)
        {
            return _roots;
        }

        var list = new List<string>
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), Path.Combine(SystemDrive, "Users"),
            Path.Combine(SystemDrive, "Users", "Public"), Path.Combine(SystemDrive, "Users", "Default"),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu), Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Windows"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Windows", "Start Menu", "Programs")
        };
        foreach (var p in UserProfiles.GetAll())
        {
            list.Add(p.ProfilePath);
            list.AddRange(ProfileFolders.Select(f => Path.Combine(p.ProfilePath, f)));
            list.Add(Path.Combine(p.RoamingAppData, "Microsoft", "Windows", "Start Menu", "Programs"));
            list.Add(Path.Combine(p.RoamingAppData, "Microsoft", "Windows", "Start Menu"));
            list.Add(p.Startup);
        }

        _roots = list.Where(s => !string.IsNullOrEmpty(s)).Select(s => s.TrimEnd('\\')).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return _roots;
    }

    public static bool Under(string path, string root) =>
        !string.IsNullOrEmpty(root) && path.StartsWith(root.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);

    private static bool Equal(string a, string b) => string.Equals(a.TrimEnd('\\'), b.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);

    /// <summary>Ce dossier contient-il (ou est-il) le dossier d'une AUTRE application installée ?</summary>
    public static string? SharedWith(string path, IEnumerable<InstalledApp> apps, string? ownerId)
    {
        string full = path.TrimEnd('\\');
        foreach (var a in apps)
        {
            if (a.Id == ownerId || string.IsNullOrWhiteSpace(a.InstallLocation))
            {
                continue;
            }

            string other = a.InstallLocation.Trim().Trim('"').TrimEnd('\\');
            if (other.Length <= 3)
            {
                continue;
            }

            if (Equal(full, other) || Under(other, full))
            {
                return $"Contient aussi « {a.Name} », toujours installée.";
            }
        }

        return null;
    }

    // ------------------------------------------------------------------ Registre

    public static string? CheckRegistry(string keyPath)
    {
        string k = Normalize(keyPath).TrimEnd('\\');

        // HKU\<SID>\… se juge exactement comme HKCU\… (et HKU\<SID>_Classes\… comme HKCR\…) : mêmes clés vitales.
        var parts = k.Split('\\');
        if (parts[0].Equals("HKU", StringComparison.OrdinalIgnoreCase) && parts.Length >= 2 && !parts[1].Equals(".DEFAULT", StringComparison.OrdinalIgnoreCase))
        {
            if (parts.Length == 2)
            {
                return "Ruche d'un utilisateur : jamais.";
            }

            k = (parts[1].EndsWith("_Classes", StringComparison.OrdinalIgnoreCase) ? "HKCR" : "HKCU") + "\\" + string.Join('\\', parts[2..]);
        }

        if (ProtectedKeys.Any(p => p.Equals(k, StringComparison.OrdinalIgnoreCase)))
        {
            return "Clé essentielle de Windows.";
        }

        int depth = k.Split('\\').Length;
        if (depth <= 2)
        {
            return "Clé trop générale.";
        }

        string upper = k.ToUpperInvariant();
        if (upper.StartsWith(@"HKLM\SYSTEM\") && !upper.StartsWith(@"HKLM\SYSTEM\CURRENTCONTROLSET\SERVICES\"))
        {
            return "Configuration du système : jamais.";
        }

        if (upper.StartsWith(@"HKLM\SYSTEM\CURRENTCONTROLSET\SERVICES\") && depth != 5)
        {
            return "Sous-clé de service : jamais.";
        }

        if (upper.Contains(@"\MICROSOFT\WINDOWS\") && !upper.Contains(@"\CURRENTVERSION\UNINSTALL\") && !upper.Contains(@"\CURRENTVERSION\RUN"))
        {
            return "Réglage de Windows.";
        }

        if ((upper.StartsWith(@"HKLM\SOFTWARE\MICROSOFT\") || upper.StartsWith(@"HKCU\SOFTWARE\MICROSOFT\") || upper.StartsWith(@"HKLM\SOFTWARE\WOW6432NODE\MICROSOFT\")) && depth <= 4 ||
            (upper.StartsWith(@"HKLM\SOFTWARE\CLASSES\") || upper.StartsWith(@"HKCU\SOFTWARE\CLASSES\")) && depth <= 4 && !upper.Contains("APPLICATIONS"))
        {
            return "Composant de Windows.";
        }

        if (upper.Contains(@"\SOFTWARE\MICROSOFT\WINDOWS NT\") || upper.Contains(@"\SOFTWARE\POLICIES\") || upper.Contains("REMPART"))
        {
            return "Clé protégée.";
        }

        return null;
    }

    /// <summary>Suppression d'une VALEUR (démarrage automatique…) : jugée sur la valeur, pas sur la clé qui la contient.</summary>
    public static string? CheckValue(string keyPath, string? valueName)
    {
        if (string.IsNullOrEmpty(valueName))
        {
            return "Valeur par défaut d'une clé : jamais.";
        }

        return CheckRegistry(keyPath.TrimEnd('\\') + "\\valeur");
    }

    public static string Normalize(string keyPath)
    {
        string k = keyPath.Replace("HKEY_LOCAL_MACHINE", "HKLM", StringComparison.OrdinalIgnoreCase)
            .Replace("HKEY_USERS", "HKU", StringComparison.OrdinalIgnoreCase)
            .Replace("HKEY_CURRENT_USER", "HKCU", StringComparison.OrdinalIgnoreCase)
            .Replace("HKEY_CLASSES_ROOT", "HKCR", StringComparison.OrdinalIgnoreCase);
        return k;
    }

    public static string? CheckService(string name, string? imagePath)
    {
        if (ProtectedServicePrefixes.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
        {
            return "Service de Windows ou de sécurité.";
        }

        if (imagePath is not null)
        {
            string exe = ExtractExe(imagePath);
            if (exe.Length > 0 && (Under(exe, Windows) || exe.Contains("svchost", StringComparison.OrdinalIgnoreCase)))
            {
                return "Service hébergé par Windows.";
            }
        }

        return null;
    }

    /// <summary>Chemin de l'exécutable dans une ligne de commande (avec ou sans guillemets).</summary>
    public static string ExtractExe(string commandLine)
    {
        string c = Environment.ExpandEnvironmentVariables(commandLine.Trim());
        if (c.StartsWith('"'))
        {
            int end = c.IndexOf('"', 1);
            return end > 1 ? c[1..end] : c.Trim('"');
        }

        int exe = c.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exe > 0)
        {
            return c[..(exe + 4)];
        }

        int space = c.IndexOf(' ');
        return space > 0 ? c[..space] : c;
    }

    // ------------------------------------------------------------------ Natif

    [DllImport("sfc.dll", CharSet = CharSet.Unicode)]
    private static extern bool SfcIsFileProtected(IntPtr rpcHandle, string fileName);

    public static bool IsSystemProtectedFile(string path)
    {
        try
        {
            return SfcIsFileProtected(IntPtr.Zero, path);
        }
        catch
        {
            return false;
        }
    }
}
