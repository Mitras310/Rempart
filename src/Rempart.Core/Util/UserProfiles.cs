using Microsoft.Win32;

namespace Rempart.Core.Util;

public sealed record UserProfile(string Sid, string ProfilePath)
{
    public string Desktop { get; init; } = Path.Combine(ProfilePath, "Desktop");
    public string Documents { get; init; } = Path.Combine(ProfilePath, "Documents");
    public string Downloads { get; init; } = Path.Combine(ProfilePath, "Downloads");
    public string Pictures { get; init; } = Path.Combine(ProfilePath, "Pictures");
    public string Videos { get; init; } = Path.Combine(ProfilePath, "Videos");
    public string Music { get; init; } = Path.Combine(ProfilePath, "Music");
    public string Temp => Path.Combine(ProfilePath, "AppData", "Local", "Temp");
    public string RoamingAppData => Path.Combine(ProfilePath, "AppData", "Roaming");
    public string LocalAppData => Path.Combine(ProfilePath, "AppData", "Local");
    public string Startup => Path.Combine(RoamingAppData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup");

    /// <summary>Dossiers contenant les documents personnels (cibles des rançongiciels).</summary>
    public IEnumerable<string> PersonalFolders()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { Desktop, Documents, Pictures, Videos, Music, Downloads };
        try
        {
            foreach (string dir in Directory.EnumerateDirectories(ProfilePath, "OneDrive*"))
            {
                set.Add(dir);
            }
        }
        catch
        {
            // Profil inaccessible
        }

        return set.Where(Directory.Exists);
    }
}

/// <summary>Énumère les profils utilisateurs locaux (le service tourne en SYSTEM et protège tous les comptes).</summary>
public static class UserProfiles
{
    /// <summary>
    /// Compte d'une vraie personne : compte de ce PC, d'un domaine ou compte Microsoft (S-1-5-21-…), ou compte professionnel ou scolaire
    /// relié au nuage de Microsoft (S-1-12-1-…). Les autres sont ceux de Windows lui-même.
    /// </summary>
    public static bool IsPerson(string sid) =>
        sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) || sid.StartsWith("S-1-12-1-", StringComparison.Ordinal);

    private const string ProfileListKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    private const string ShellFoldersKey = @"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";

    public static List<UserProfile> GetAll()
    {
        var profiles = new List<UserProfile>();
        try
        {
            using var list = Registry.LocalMachine.OpenSubKey(ProfileListKey);
            if (list is null)
            {
                return Fallback();
            }

            foreach (string sid in list.GetSubKeyNames())
            {
                if (!IsPerson(sid) || sid.EndsWith(".bak", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                using var key = list.OpenSubKey(sid);
                string? path = key?.GetValue("ProfileImagePath") as string;
                if (string.IsNullOrWhiteSpace(path))
                {
                    continue;
                }

                path = Environment.ExpandEnvironmentVariables(path);
                if (!Directory.Exists(path))
                {
                    continue;
                }

                profiles.Add(ApplyShellFolders(new UserProfile(sid, path)));
            }
        }
        catch
        {
            return Fallback();
        }

        return profiles.Count > 0 ? profiles : Fallback();
    }

    private static List<UserProfile> Fallback()
    {
        string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return string.IsNullOrEmpty(profile) ? new List<UserProfile>() : new List<UserProfile> { new("current", profile) };
    }

    /// <summary>Prend en compte la redirection des dossiers (OneDrive, autre disque) si la ruche de l'utilisateur est chargée.</summary>
    private static UserProfile ApplyShellFolders(UserProfile profile)
    {
        try
        {
            using var key = Registry.Users.OpenSubKey(profile.Sid + "\\" + ShellFoldersKey);
            if (key is null)
            {
                return profile;
            }

            string? Resolve(string name)
            {
                if (key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not string raw || raw.Length == 0)
                {
                    return null;
                }

                string expanded = raw.Replace("%USERPROFILE%", profile.ProfilePath, StringComparison.OrdinalIgnoreCase);
                expanded = Environment.ExpandEnvironmentVariables(expanded);
                return Directory.Exists(expanded) ? expanded : null;
            }

            return profile with
            {
                Desktop = Resolve("Desktop") ?? profile.Desktop,
                Documents = Resolve("Personal") ?? profile.Documents,
                Downloads = Resolve("{374DE290-123F-4565-9164-39C4925E467B}") ?? profile.Downloads,
                Pictures = Resolve("My Pictures") ?? profile.Pictures,
                Videos = Resolve("My Video") ?? profile.Videos,
                Music = Resolve("My Music") ?? profile.Music
            };
        }
        catch
        {
            return profile;
        }
    }
}
