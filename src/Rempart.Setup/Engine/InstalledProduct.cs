using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.ServiceProcess;
using Microsoft.Win32;

namespace Rempart.Setup.Engine;

internal enum InstallState
{
    /// <summary>Rempart n'est pas installé.</summary>
    NotInstalled,

    /// <summary>Une version plus ancienne est installée : mise à jour.</summary>
    Older,

    /// <summary>La même version est installée : réparer ou désinstaller.</summary>
    Same,

    /// <summary>Une version plus récente est installée : revenir en arrière seulement sur demande explicite.</summary>
    Newer,

    /// <summary>Des restes d'installation (service sans programme, ou programme sans service) : à réparer.</summary>
    Broken
}

/// <summary>Ce que l'installateur trouve de Rempart sur ce PC.</summary>
internal sealed class InstalledProduct
{
    public const string ServiceName = "Rempart";
    public const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Rempart";
    public const string RunKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";

    /// <summary>Réglages de Rempart pour toute la machine (langue choisie à l'installation).</summary>
    public const string ProductKey = @"SOFTWARE\Rempart";

    public static string InstallDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Rempart");

    public static string DataDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Rempart");

    public static string StartMenuShortcut =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "Rempart.lnk");

    public static string DesktopShortcut =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), "Rempart.lnk");

    public static string ServiceExe => Path.Combine(InstallDir, "Rempart.Service.exe");
    public static string UiExe => Path.Combine(InstallDir, "Rempart.exe");

    /// <summary>
    /// Le logo, dans un fichier à lui. Windows garde en mémoire l'icône d'un programme sous son chemin : « Rempart.exe » déjà épinglé
    /// à la barre des tâches gardait l'ancien logo après une mise à jour. Le prochain changement de logo changera donc ce nom.
    /// </summary>
    public const string LogoFile = "Rempart-citadelle.ico";

    public bool FilesPresent { get; private set; }
    public bool ServicePresent { get; private set; }
    public bool ServiceRunning { get; private set; }

    /// <summary>Le service refuse l'ordre d'arrêt (forteresse) : il faudra l'accord de l'utilisateur dans la fenêtre de Rempart.</summary>
    public bool ServiceLocked { get; private set; }

    public SemVer? Version { get; private set; }
    public string VersionText { get; private set; } = "";

    public bool HasStartMenuShortcut { get; private set; }
    public bool HasDesktopShortcut { get; private set; }
    public bool HasTrayAtLogon { get; private set; }
    public bool HasData { get; private set; }

    public bool IsInstalled => FilesPresent || ServicePresent;

    public InstallState Compare(SemVer setupVersion)
    {
        if (!IsInstalled)
        {
            return InstallState.NotInstalled;
        }

        if (!FilesPresent || !ServicePresent || Version is null)
        {
            return InstallState.Broken;
        }

        int c = Version.CompareTo(setupVersion);
        return c < 0 ? InstallState.Older : c > 0 ? InstallState.Newer : InstallState.Same;
    }

    public static InstalledProduct Detect()
    {
        var product = new InstalledProduct();
        try
        {
            product.FilesPresent = File.Exists(ServiceExe);
            if (product.FilesPresent)
            {
                string? text = FileVersionInfo.GetVersionInfo(ServiceExe).ProductVersion;
                product.Version = SemVer.TryParse(text);
                product.VersionText = product.Version?.ToString() ?? text ?? "";
            }
        }
        catch
        {
            // fichiers illisibles : traités comme absents
        }

        try
        {
            using var service = ServiceController.GetServices().FirstOrDefault(s =>
                string.Equals(s.ServiceName, ServiceName, StringComparison.OrdinalIgnoreCase));
            if (service is not null)
            {
                product.ServicePresent = true;
                product.ServiceRunning = service.Status != ServiceControllerStatus.Stopped;
                product.ServiceLocked = product.ServiceRunning && !service.CanStop;
            }
        }
        catch
        {
            // gestionnaire de services injoignable
        }

        if (string.IsNullOrEmpty(product.VersionText))
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(UninstallKey);
                string? text = key?.GetValue("DisplayVersion") as string;
                product.Version ??= SemVer.TryParse(text);
                product.VersionText = text ?? "";
            }
            catch
            {
                // ignoré
            }
        }

        product.HasStartMenuShortcut = File.Exists(StartMenuShortcut);
        product.HasDesktopShortcut = File.Exists(DesktopShortcut);
        try
        {
            using var run = Registry.LocalMachine.OpenSubKey(RunKey);
            product.HasTrayAtLogon = run?.GetValue("Rempart") is string;
        }
        catch
        {
            // ignoré
        }

        product.HasData = Directory.Exists(DataDir);
        return product;
    }

    /// <summary>Pour les captures et l'auto-test.</summary>
    public static InstalledProduct Fake(string? version, bool locked = true)
    {
        var product = new InstalledProduct();
        if (version is not null)
        {
            product.FilesPresent = product.ServicePresent = product.ServiceRunning = true;
            product.ServiceLocked = locked;
            product.Version = SemVer.TryParse(version);
            product.VersionText = version;
            product.HasStartMenuShortcut = product.HasTrayAtLogon = product.HasData = true;
        }

        return product;
    }
}
