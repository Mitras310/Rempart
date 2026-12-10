using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using Microsoft.Win32;

namespace Rempart.Setup.Engine;

/// <summary>Vérifications avant l'installation : Windows, place libre, antivirus présents, Accès contrôlé aux dossiers.</summary>
internal sealed class SystemInfo
{
    /// <summary>Windows 10 version 1607 : le minimum de .NET pour Rempart.</summary>
    public const int MinimumBuild = 14393;

    public string WindowsName { get; private set; } = "Windows";
    public int Build { get; private set; }
    public string DisplayVersion { get; private set; } = "";
    public bool Is64Bit { get; private set; }
    public long FreeBytes { get; private set; } = -1;
    public List<string> Antivirus { get; } = new();

    /// <summary>null : état inconnu (Defender absent ou illisible).</summary>
    public bool? CfaEnabled { get; private set; }
    public bool CfaAllowsRempart { get; private set; }

    public bool WindowsSupported => Is64Bit && Build >= MinimumBuild;

    public static SystemInfo Detect()
    {
        var info = new SystemInfo { Is64Bit = Environment.Is64BitOperatingSystem };
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            int.TryParse(key?.GetValue("CurrentBuildNumber") as string, out int build);
            info.Build = build;
            info.DisplayVersion = key?.GetValue("DisplayVersion") as string ?? key?.GetValue("ReleaseId") as string ?? "";
            string edition = key?.GetValue("EditionID") as string ?? "";
            info.WindowsName = (build >= 22000 ? "Windows 11" : "Windows 10") + EditionSuffix(edition);
        }
        catch
        {
            // ignoré
        }

        try
        {
            string drive = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)) ?? "C:\\";
            if (Native.GetDiskFreeSpaceEx(drive, out ulong free, out _, out _))
            {
                info.FreeBytes = (long)free;
            }
        }
        catch
        {
            // ignoré
        }

        info.Antivirus.AddRange(ActiveAntivirus());
        ReadCfa(info);
        return info;
    }

    private static string EditionSuffix(string edition) => edition switch
    {
        "Core" or "CoreSingleLanguage" or "CoreCountrySpecific" => Ui.Loc.Get("os.home"),
        "Professional" or "ProfessionalWorkstation" => " Pro",
        "Enterprise" or "EnterpriseS" => Ui.Loc.Get("os.enterprise"),
        "Education" => Ui.Loc.Get("os.education"),
        _ => ""
    };

    /// <summary>Antivirus déclarés actifs auprès du Centre de sécurité Windows.</summary>
    private static IEnumerable<string> ActiveAntivirus()
    {
        var names = new List<string>();
        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\SecurityCenter2", "SELECT displayName, productState FROM AntiVirusProduct");
            foreach (ManagementObject product in searcher.Get())
            {
                using (product)
                {
                    string name = product["displayName"] as string ?? "";
                    uint state = Convert.ToUInt32(product["productState"] ?? 0u);
                    // Octet du milieu : 0x10 (ou 0x11) = activé.
                    bool enabled = ((state >> 12) & 0xF) == 1;
                    if (enabled && name.Length > 0 && !names.Contains(name))
                    {
                        names.Add(name);
                    }
                }
            }
        }
        catch
        {
            // Centre de sécurité indisponible (Windows Server, service arrêté)
        }

        return names;
    }

    private static void ReadCfa(SystemInfo info)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\Microsoft\Windows\Defender",
                "SELECT EnableControlledFolderAccess, ControlledFolderAccessAllowedApplications FROM MSFT_MpPreference");
            foreach (ManagementObject pref in searcher.Get())
            {
                using (pref)
                {
                    // 1 = activé, 2 = audit seulement (rien n'est bloqué), 0 = désactivé.
                    info.CfaEnabled = Convert.ToInt32(pref["EnableControlledFolderAccess"] ?? 0) == 1;
                    if (pref["ControlledFolderAccessAllowedApplications"] is string[] allowed)
                    {
                        info.CfaAllowsRempart = allowed.Any(a => string.Equals(a?.Trim(), InstalledProduct.ServiceExe, StringComparison.OrdinalIgnoreCase));
                    }
                }
            }
        }
        catch
        {
            info.CfaEnabled = null;
        }
    }

    /// <summary>
    /// Ajoute ou retire Rempart.Service.exe des programmes autorisés par l'Accès contrôlé aux dossiers.
    /// Appelé seulement quand l'utilisateur l'a choisi dans l'installateur (ou par /allowcfa en ligne de commande).
    /// </summary>
    public static void SetCfaAllowed(string exe, bool allowed)
    {
        using var preference = new ManagementClass(@"root\Microsoft\Windows\Defender", "MSFT_MpPreference", null);
        string method = allowed ? "Add" : "Remove";
        using var input = preference.GetMethodParameters(method);
        input["ControlledFolderAccessAllowedApplications"] = new[] { exe };
        using var _ = preference.InvokeMethod(method, input, null);
    }

    public static SystemInfo Fake(bool cfa, params string[] antivirus)
    {
        var info = new SystemInfo
        {
            WindowsName = "Windows 11" + Ui.Loc.Get("os.home"),
            Build = 26200,
            DisplayVersion = "25H2",
            Is64Bit = true,
            FreeBytes = 182L * 1024 * 1024 * 1024,
            CfaEnabled = cfa
        };
        info.Antivirus.AddRange(antivirus);
        return info;
    }
}
