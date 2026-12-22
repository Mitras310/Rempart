using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Rempart.Setup.Engine;

/// <summary>Ce que l'installation ajoute à Windows en dehors du dossier de Rempart, et son nettoyage.</summary>
internal static class WindowsIntegration
{
    public const string UninstallerName = "Rempart.Setup.exe";
    public const string RepositoryUrl = "https://github.com/Mitras310/Rempart";

    // ---------------------------------------------------------------- Raccourcis
    public static void SetShortcut(string path, bool present, string target, string description)
    {
        if (!present)
        {
            DeleteFile(path);
            return;
        }

        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var link = (Native.IShellLinkW)new Native.ShellLink();
        try
        {
            link.SetPath(target);
            link.SetWorkingDirectory(Path.GetDirectoryName(target)!);
            link.SetDescription(description);
            link.SetIconLocation(LogoOf(target), 0);
            ((IPersistFile)link).Save(path, true);
        }
        finally
        {
            Marshal.FinalReleaseComObject(link);
        }
    }

    /// <summary>Le fichier du logo posé à côté du programme ; à défaut, le programme lui-même.</summary>
    public static string LogoOf(string target) =>
        Path.Combine(Path.GetDirectoryName(target)!, InstalledProduct.LogoFile) is var logo && File.Exists(logo) ? logo : target;

    /// <summary>Raccourcis que l'utilisateur a épinglés à sa barre des tâches.</summary>
    public static string PinnedFolder => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        @"Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar");

    /// <summary>
    /// Donne le logo actuel aux raccourcis de Rempart déjà épinglés (copies faites par Windows le jour où on les a épinglés).
    /// Les raccourcis des autres programmes sont lus, jamais modifiés.
    /// </summary>
    /// <returns>Les raccourcis mis à jour.</returns>
    public static List<string> RefreshPinned(string folder, string target)
    {
        var updated = new List<string>();
        if (!Directory.Exists(folder))
        {
            return updated;
        }

        string logo = LogoOf(target);
        foreach (string path in Directory.GetFiles(folder, "*.lnk"))
        {
            var link = (Native.IShellLinkW)new Native.ShellLink();
            try
            {
                const int stgmReadWrite = 2;
                ((IPersistFile)link).Load(path, stgmReadWrite);
                var text = new StringBuilder(1024);
                link.GetPath(text, text.Capacity, IntPtr.Zero, 0);
                if (!string.Equals(text.ToString(), target, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                text.Clear();
                link.GetIconLocation(text, text.Capacity, out _);
                if (!string.Equals(text.ToString(), logo, StringComparison.OrdinalIgnoreCase))
                {
                    link.SetIconLocation(logo, 0);
                    ((IPersistFile)link).Save(path, true);
                }

                updated.Add(path);
            }
            catch (Exception ex) when (ex is COMException or IOException or UnauthorizedAccessException)
            {
                // raccourci illisible ou protégé : il garde son ancienne image
            }
            finally
            {
                Marshal.FinalReleaseComObject(link);
            }
        }

        return updated;
    }

    /// <summary>Dit à Windows que ces fichiers ont changé d'image, puis que les icônes en général sont à relire.</summary>
    public static void AnnounceLogo(IEnumerable<string> paths)
    {
        const int updateItem = 0x2000, associationsChanged = 0x08000000;
        const uint asPath = 0x0005, flush = 0x1000;
        foreach (string path in paths.Where(File.Exists))
        {
            Native.SHChangeNotify(updateItem, asPath | flush, path, IntPtr.Zero);
        }

        Native.SHChangeNotify(associationsChanged, flush, IntPtr.Zero, IntPtr.Zero);
    }

    // ---------------------------------------------------------------- Icône de notification à l'ouverture de session
    public static void SetTrayAtLogon(bool enabled, string uiExe)
    {
        using var run = Registry.LocalMachine.CreateSubKey(InstalledProduct.RunKey);
        if (enabled)
        {
            run.SetValue("Rempart", $"\"{uiExe}\" --tray", RegistryValueKind.String);
        }
        else
        {
            run.DeleteValue("Rempart", throwOnMissingValue: false);
        }
    }

    // ---------------------------------------------------------------- Langue
    /// <summary>
    /// Langue choisie dans l'installateur : langue de Rempart par défaut pour tous les utilisateurs du PC
    /// (chacun peut ensuite la changer dans Paramètres, ce choix personnel l'emporte).
    /// </summary>
    public static void SetDefaultLanguage(string language)
    {
        using var key = Registry.LocalMachine.CreateSubKey(InstalledProduct.ProductKey);
        key.SetValue("Language", language == "en" ? "en" : "fr", RegistryValueKind.String);
    }

    // ---------------------------------------------------------------- Paramètres > Applications
    /// <summary>
    /// Entrée « Rempart » de Paramètres > Applications (et du Panneau de configuration) : icône, version, éditeur, taille,
    /// et le bouton Désinstaller, qui lance Rempart.Setup.exe depuis le dossier de Rempart.
    /// </summary>
    public static void WriteUninstallEntry(string installDir, string version, long sizeBytes)
    {
        string uninstaller = Path.Combine(installDir, UninstallerName);
        string script = Path.Combine(installDir, "uninstall.ps1");
        // Paquet sans programme de désinstallation (ancienne version) : le script de désinstallation prend le relais.
        string command = File.Exists(uninstaller) || !File.Exists(script)
            ? $"\"{uninstaller}\" /uninstall"
            : $"powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"{script}\"";
        using var key = Registry.LocalMachine.CreateSubKey(InstalledProduct.UninstallKey);
        key.SetValue("DisplayName", "Rempart");
        key.SetValue("DisplayVersion", version);
        key.SetValue("Publisher", "Rempart");
        key.SetValue("DisplayIcon", LogoOf(Path.Combine(installDir, "Rempart.exe")) + ",0");
        key.SetValue("InstallLocation", installDir);
        key.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd", CultureInfo.InvariantCulture));
        key.SetValue("UninstallString", command);
        if (File.Exists(uninstaller))
        {
            key.SetValue("QuietUninstallString", $"\"{uninstaller}\" /uninstall /quiet");
        }
        else
        {
            key.DeleteValue("QuietUninstallString", throwOnMissingValue: false);
        }
        key.SetValue("Comments", Ui.Loc.Get("entry.comments"));
        key.SetValue("URLInfoAbout", RepositoryUrl);
        key.SetValue("URLUpdateInfo", RepositoryUrl + "/releases");
        key.SetValue("HelpLink", RepositoryUrl + "/issues");
        key.SetValue("EstimatedSize", (int)Math.Min(int.MaxValue, sizeBytes / 1024), RegistryValueKind.DWord);
        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
        var parsed = SemVer.TryParse(version);
        if (parsed is not null)
        {
            key.SetValue("VersionMajor", parsed.Major, RegistryValueKind.DWord);
            key.SetValue("VersionMinor", parsed.Minor, RegistryValueKind.DWord);
        }
    }

    public static string? ReadUninstallVersion()
    {
        using var key = Registry.LocalMachine.OpenSubKey(InstalledProduct.UninstallKey);
        return key?.GetValue("DisplayVersion") as string;
    }

    public static void RemoveUninstallEntry() =>
        Registry.LocalMachine.DeleteSubKeyTree(InstalledProduct.UninstallKey, throwOnMissingSubKey: false);

    // ---------------------------------------------------------------- Nettoyage à la désinstallation
    /// <summary>Retire tout ce que Rempart a posé dans Windows. Chaque élément est indépendant : un échec n'arrête pas les autres.</summary>
    public static void CleanSystem(SetupLog log, bool cfaWasAllowed)
    {
        Try(log, "démarrage automatique de l'interface", () =>
        {
            using (var run = Registry.LocalMachine.OpenSubKey(InstalledProduct.RunKey, writable: true))
            {
                run?.DeleteValue("Rempart", throwOnMissingValue: false);
            }

            using var userRun = Registry.CurrentUser.OpenSubKey(InstalledProduct.RunKey, writable: true);
            userRun?.DeleteValue("Rempart", throwOnMissingValue: false);
        });
        Try(log, "réglages de Rempart (registre)", () =>
            Registry.LocalMachine.DeleteSubKeyTree(InstalledProduct.ProductKey, throwOnMissingSubKey: false));
        Try(log, "raccourci du menu Démarrer", () => DeleteFile(InstalledProduct.StartMenuShortcut));
        Try(log, "raccourci du Bureau", () => DeleteFile(InstalledProduct.DesktopShortcut));
        Try(log, "démarrage en mode sans échec", () =>
            Registry.LocalMachine.DeleteSubKeyTree(@"SYSTEM\CurrentControlSet\Control\SafeBoot\Network\Rempart", throwOnMissingSubKey: false));
        if (cfaWasAllowed)
        {
            Try(log, "autorisation de l'Accès contrôlé aux dossiers", () => SystemInfo.SetCfaAllowed(InstalledProduct.ServiceExe, false));
        }

        Try(log, "sites bloqués (fichier hosts)", () =>
        {
            if (CleanHostsFile())
            {
                Native.DnsFlushResolverCache();
                log.Info("Section de Rempart retirée du fichier hosts.");
            }
        });
        Try(log, "stratégie de journalisation PowerShell", () =>
        {
            const string policy = @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging";
            using var key = Registry.LocalMachine.OpenSubKey(policy, writable: true);
            // Retirée seulement si c'est Rempart qui l'avait activée.
            if (key?.GetValue("RempartManaged") is int managed && managed == 1)
            {
                key.DeleteValue("EnableScriptBlockLogging", throwOnMissingValue: false);
                key.DeleteValue("RempartManaged", throwOnMissingValue: false);
            }
        });
        Try(log, "entrée de Paramètres > Applications", RemoveUninstallEntry);
    }

    private static readonly Regex HostsSection = new(@"(?ms)^# >>> Rempart.*?^# <<< Rempart[^\r\n]*(\r?\n)?", RegexOptions.Compiled);

    /// <summary>Retire du fichier hosts la seule section balisée par Rempart (sites bloqués par le pare-feu).</summary>
    public static bool CleanHostsFile(string? path = null)
    {
        path ??= Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");
        if (!File.Exists(path))
        {
            return false;
        }

        var encoding = new UTF8Encoding(false);
        string text = File.ReadAllText(path, encoding);
        string clean = RemoveHostsSection(text);
        if (clean == text)
        {
            return false;
        }

        File.WriteAllText(path, clean, encoding);
        return true;
    }

    internal static string RemoveHostsSection(string text) => HostsSection.Replace(text, "");

    // ---------------------------------------------------------------- Fichiers
    public static void DeleteFile(string path)
    {
        if (File.Exists(path))
        {
            File.SetAttributes(path, FileAttributes.Normal);
            File.Delete(path);
        }
    }

    /// <summary>
    /// Supprime un dossier. Les fichiers encore ouverts (le programme de désinstallation lui-même) sont effacés au prochain
    /// redémarrage. Renvoie le nombre de fichiers laissés pour le redémarrage.
    /// </summary>
    public static int DeleteDirectory(string directory, SetupLog log)
    {
        if (!Directory.Exists(directory))
        {
            return 0;
        }

        int pending = 0;
        foreach (string file in Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories).ToList())
        {
            try
            {
                File.SetAttributes(file, FileAttributes.Normal);
                File.Delete(file);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (Native.MoveFileEx(file, null, Native.MoveFileDelayUntilReboot))
                {
                    pending++;
                }
                else
                {
                    log.Warn($"Fichier non supprimé : {file} ({ex.Message})");
                }
            }
        }

        foreach (string dir in Directory.EnumerateDirectories(directory, "*", SearchOption.AllDirectories)
                     .OrderByDescending(d => d.Length).Concat(new[] { directory }).ToList())
        {
            try
            {
                Directory.Delete(dir, recursive: false);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Un dossier vide peut aussi être effacé au redémarrage, une fois les fichiers partis.
                Native.MoveFileEx(dir, null, Native.MoveFileDelayUntilReboot);
            }
        }

        return pending;
    }

    public static long DirectorySize(string directory)
    {
        try
        {
            return Directory.Exists(directory)
                ? Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories).Sum(f => new FileInfo(f).Length)
                : 0;
        }
        catch
        {
            return 0;
        }
    }

    private static void Try(SetupLog log, string what, Action action)
    {
        try
        {
            action();
        }
        catch (Exception ex)
        {
            log.Warn($"Nettoyage incomplet ({what}) : {ex.Message}");
        }
    }
}
