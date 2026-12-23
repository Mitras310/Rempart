using System.Security.AccessControl;
using System.Security.Principal;

namespace Rempart.Core.Util;

/// <summary>Emplacements des données Rempart (tout reste local : C:\ProgramData\Rempart).</summary>
public static class RempartPaths
{
    public static string DataRoot { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Rempart");

    public static string Quarantine => Path.Combine(DataRoot, "Quarantine");
    public static string Logs => Path.Combine(DataRoot, "Logs");
    public static string Signatures => Path.Combine(DataRoot, "Signatures");
    public static string Rules => Path.Combine(DataRoot, "Rules");
    public static string SettingsFile => Path.Combine(DataRoot, "settings.json");
    public static string ExclusionsFile => Path.Combine(DataRoot, "exclusions.json");
    public static string StatsFile => Path.Combine(DataRoot, "stats.json");
    public static string CanaryFile => Path.Combine(DataRoot, "canaries.json");
    public static string ServerListFile => Path.Combine(Signatures, "abusech-servers.list");
    public static string IpBlocklistFile => Path.Combine(Signatures, "ip-blocklist.txt");
    public static string AbuseChKeyFile => Path.Combine(DataRoot, "abusech.key");

    /// <summary>Contrôle local des règles téléchargées : règles en observation et décisions de l'utilisateur.</summary>
    public static string RuleHoldFile => Path.Combine(DataRoot, "rule-hold.json");

    /// <summary>Mémoire du PC : programmes habituels et qui les lance (cerveau 6, sur ce PC seulement).</summary>
    public static string PcMemoryFile => Path.Combine(DataRoot, "pc-memory.json");
    public static string VigilanceFile => Path.Combine(DataRoot, "vigilance.json");

    /// <summary>Gardien du réseau : habitudes (empreintes seulement) et serveurs des programmes arrêtés.</summary>
    public static string NetworkMemoryFile => Path.Combine(DataRoot, "network-memory.json");

    /// <summary>Programmes trouvés dans des archives officielles (empreintes seulement).</summary>
    public static string OfficialsFile => Path.Combine(DataRoot, "programmes-officiels.bin");

    /// <summary>Paquet téléchargé en attente du contrôle local, avant de remplacer les signatures en service.</summary>
    public static string SignatureStaging => Path.Combine(DataRoot, "Signatures.nouveau");

    public static string InstallDirectory { get; } = AppContext.BaseDirectory.TrimEnd('\\');

    /// <summary>Signatures livrées avec Rempart (à côté des binaires).</summary>
    public static string BundledSignatures => Path.Combine(InstallDirectory, "Signatures");

    /// <summary>Cache de signatures de l'utilisateur (outils de développement, sans droits admin).</summary>
    public static string UserSignatureCache => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Rempart", "signatures");

    /// <summary>Dossiers de signatures, du plus prioritaire (mis à jour par l'utilisateur) au moins prioritaire (livré).</summary>
    public static IReadOnlyList<string> SignatureDirectories(bool includeUserCache = false)
    {
        var list = new List<string> { Signatures, Rules, BundledSignatures };
        if (includeUserCache)
        {
            list.Add(UserSignatureCache);
        }

        return list;
    }

    public static void EnsureCreated()
    {
        foreach (string dir in new[] { DataRoot, Quarantine, Logs, Signatures, Rules })
        {
            Directory.CreateDirectory(dir);
        }
    }

    /// <summary>
    /// Verrouille C:\ProgramData\Rempart : SYSTEM et Administrateurs en contrôle total, utilisateurs en lecture seule.
    /// Empêche un programme malveillant non-admin de modifier la configuration ou la quarantaine.
    /// </summary>
    public static void HardenDataDirectory()
    {
        Reclaim();
        EnsureCreated();
        try
        {
            var dir = new DirectoryInfo(DataRoot);
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
            dir.SetAccessControl(security);

            // La quarantaine n'est lisible que par SYSTEM / Administrateurs.
            var q = new DirectoryInfo(Quarantine);
            var qs = new DirectorySecurity();
            qs.SetAccessRuleProtection(true, false);
            qs.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            qs.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            q.SetAccessControl(qs);
        }
        catch
        {
            // Non bloquant (ex. : mode console non élevé).
        }
    }

    /// <summary>
    /// Le propriétaire d'un dossier peut toujours s'en redonner les droits : tout ce qui n'appartient pas au système ou aux
    /// administrateurs est repris. Un réglage déposé d'avance par un programme ordinaire n'est pas lu : il est mis de côté.
    /// </summary>
    private static void Reclaim()
    {
        Native.GuardedFile.EnablePrivilege("SeTakeOwnershipPrivilege");
        Native.GuardedFile.EnablePrivilege("SeRestorePrivilege");
        foreach (string dir in new[] { DataRoot, Quarantine, Logs, Signatures, Rules })
        {
            try
            {
                if (Directory.Exists(dir) && File.GetAttributes(dir).HasFlag(FileAttributes.ReparsePoint))
                {
                    Directory.Delete(dir); // la redirection seulement, jamais ce qu'elle désigne
                }
            }
            catch
            {
                // signalé par les écritures qui suivront
            }
        }

        if (!Directory.Exists(DataRoot))
        {
            return;
        }

        TakeOver(new DirectoryInfo(DataRoot));
        var all = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (var entry in new DirectoryInfo(DataRoot).EnumerateFileSystemInfos("*", all))
        {
            if (TakeOver(entry) && entry is FileInfo { Extension: ".json" } file && file.DirectoryName!.Equals(DataRoot, StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    File.Move(file.FullName, file.FullName + ".suspect", overwrite: true);
                }
                catch
                {
                    // verrouillé : repris au prochain démarrage
                }
            }
        }
    }

    /// <summary>Reprend un fichier ou un dossier s'il appartient à un compte ordinaire. Vrai s'il a fallu le faire.</summary>
    private static bool TakeOver(FileSystemInfo entry)
    {
        try
        {
            FileSystemSecurity current = entry is DirectoryInfo d ? d.GetAccessControl(AccessControlSections.Owner) : ((FileInfo)entry).GetAccessControl(AccessControlSections.Owner);
            if (current.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner && IsTrustedOwner(owner))
            {
                return false;
            }
        }
        catch
        {
            // propriétaire illisible : repris aussi
        }

        try
        {
            // Le propriétaire d'abord : les droits en place peuvent refuser tout le reste.
            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            FileSystemSecurity owned = entry is DirectoryInfo ? new DirectorySecurity() : new FileSecurity();
            owned.SetOwner(admins);
            Persist(entry, owned);
            FileSystemSecurity rights = entry is DirectoryInfo ? new DirectorySecurity() : new FileSecurity();
            rights.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
            Persist(entry, rights);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void Persist(FileSystemInfo entry, FileSystemSecurity security)
    {
        if (entry is DirectoryInfo dir)
        {
            dir.SetAccessControl((DirectorySecurity)security);
        }
        else
        {
            ((FileInfo)entry).SetAccessControl((FileSecurity)security);
        }
    }

    public static bool IsTrustedOwner(SecurityIdentifier owner) =>
        owner.IsWellKnown(WellKnownSidType.LocalSystemSid) || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
        owner.Value.StartsWith("S-1-5-80-", StringComparison.Ordinal);

    public static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) || identity.IsSystem;
    }

    public static bool IsSystemAccount()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.IsSystem;
    }
}
