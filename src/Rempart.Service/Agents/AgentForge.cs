using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Rempart.Core.Engine;
using Rempart.Core.Models;
using Rempart.Core.Util;

namespace Rempart.Service.Agents;

/// <summary>
/// Forge des agents : chaque agent est une copie du lanceur de Rempart (160 Ko, le code reste dans Rempart.Service.dll),
/// à laquelle on donne son icône de famille et sa description. Le Gestionnaire des tâches affiche donc
/// « Rempart · Immunité · Dendra (cellule dendritique) » avec l'anticorps violet, au lieu d'un énième « Rempart.Service ».
/// </summary>
internal static class AgentForge
{
    /// <summary>Change quand le dessin des icônes ou les ressources changent : force une nouvelle forge.</summary>
    private const int ForgeVersion = 5;

    /// <summary>Nom de produit commun à tous les programmes de Rempart (identique au &lt;Product&gt; de Directory.Build.props).</summary>
    private const string ProductName = "Rempart Antivirus";

    private static readonly object Sync = new();
    private static readonly Dictionary<string, string> Errors = new(StringComparer.OrdinalIgnoreCase);
    private static readonly TrustVerifier Trust = new();

    public static string Directory => AppContext.BaseDirectory;

    private static string LauncherPath => Path.Combine(Directory, "Rempart.Service.exe");

    private static string StampFile => Path.Combine(RempartPaths.DataRoot, "agents-forge.json");

    public static string? LastError(string id)
    {
        lock (Sync)
        {
            return Errors.GetValueOrDefault(id);
        }
    }

    /// <summary>Forge (ou vérifie) tous les agents. Appelé au démarrage, avant que la forteresse ne prenne l'empreinte des fichiers.</summary>
    public static int EnsureAll(Action<string>? log = null)
    {
        int ok = 0;
        foreach (var p in AgentCatalog.Profiles)
        {
            if (Ensure(p, log) is not null)
            {
                ok++;
            }
        }

        // Anciens noms (avant le 04/12/2026) : ces programmes ne servent plus.
        foreach (string old in AgentCatalog.LegacyExes)
        {
            string path = Path.Combine(Directory, old);
            try
            {
                if (File.Exists(path))
                {
                    File.Delete(path);
                    log?.Invoke($"Ancien agent retiré : {old}");
                }
            }
            catch (Exception ex)
            {
                log?.Invoke($"Ancien agent {old} non retiré ({ex.Message}) : il ne sera plus lancé.");
            }
        }

        return ok;
    }

    /// <summary>Chemin du programme de l'agent, ou null s'il ne peut pas être forgé (l'agent travaillera alors dans le service).</summary>
    public static string? Ensure(AgentProfile p, Action<string>? log = null)
    {
        lock (Sync)
        {
            string target = Path.Combine(Directory, p.Exe);
            try
            {
                if (!File.Exists(LauncherPath))
                {
                    throw new FileNotFoundException("Lanceur introuvable", LauncherPath);
                }

                // Agent livré signé avec la version (forgé au moment du paquet, puis signé) : le retoucher effacerait sa signature.
                if (File.Exists(target) && IsSigned(target))
                {
                    Errors.Remove(p.Id);
                    return target;
                }

                var src = new FileInfo(LauncherPath);
                string stamp =$"{ForgeVersion}|{src.Length}|{src.LastWriteTimeUtc.Ticks}|{p.Id}|{p.Family}|{AgentCatalog.TaskManagerName(p)}";
                var stamps = JsonFileStore.Load<Dictionary<string, string>>(StampFile) ?? new();
                if (File.Exists(target) && stamps.TryGetValue(p.Id, out string? known) && known == stamp)
                {
                    Errors.Remove(p.Id);
                    return target;
                }

                string temp = target + ".forge";
                File.Copy(LauncherPath, temp, overwrite: true);
                try
                {
                    Stamp(temp, p);
                    File.Move(temp, target, overwrite: true);
                }
                finally
                {
                    if (File.Exists(temp))
                    {
                        File.Delete(temp);
                    }
                }

                stamps[p.Id] = stamp;
                JsonFileStore.Save(StampFile, stamps);
                Errors.Remove(p.Id);
                log?.Invoke($"Agent forgé : {p.Exe} ({AgentCatalog.FamilyName(p.Family)})");
                return target;
            }
            catch (Exception ex)
            {
                Errors[p.Id] = ex.Message;
                log?.Invoke($"Agent {p.Name} non forgé ({ex.Message}) : il travaillera dans le service.");
                // Une ancienne forge encore présente reste utilisable.
                return File.Exists(target) ? target : null;
            }
        }
    }

    /// <summary>
    /// Forge au moment du paquet (<c>Rempart.Service.exe --forge-agents --dir &lt;dossier&gt;</c>, appelé par
    /// scripts\package-release.ps1) : les agents sont créés à côté du lanceur AVANT la signature de la version, pour être
    /// signés avec le reste. Rien n'est écrit dans les données de Rempart. Code de sortie : 0 si tous les agents sont forgés.
    /// </summary>
    public static int ForgeRelease(string directory, Action<string> log)
    {
        string launcher = Path.Combine(directory, "Rempart.Service.exe");
        if (!File.Exists(launcher))
        {
            log($"Lanceur introuvable : {launcher}");
            return 2;
        }

        int failures = 0;
        foreach (var p in AgentCatalog.Profiles)
        {
            string target = Path.Combine(directory, p.Exe);
            string temp = target + ".forge";
            try
            {
                File.Copy(launcher, temp, overwrite: true);
                Stamp(temp, p);
                File.Move(temp, target, overwrite: true);
                string? description = ReadDescription(target);
                if (description != AgentCatalog.TaskManagerName(p))
                {
                    throw new IOException($"nom lu dans le programme : {description ?? "aucun"}");
                }

                log($"Agent forgé : {p.Exe} ({AgentCatalog.FamilyName(p.Family)})");
            }
            catch (Exception ex)
            {
                failures++;
                log($"Agent {p.Exe} non forgé : {ex.Message}");
            }
            finally
            {
                if (File.Exists(temp))
                {
                    File.Delete(temp);
                }
            }
        }

        return failures == 0 ? 0 : 1;
    }

    /// <summary>Signature Authenticode valide (version signée) : un tel programme n'est jamais modifié.</summary>
    internal static bool IsSigned(string path) => Trust.Verify(path).Level >= TrustLevel.Signed;

    // ------------------------------------------------------------------ Ressources

    private static readonly IntPtr RT_ICON = 3;
    private static readonly IntPtr RT_GROUP_ICON = 14;
    private static readonly IntPtr RT_VERSION = 16;

    /// <summary>Remplace l'icône et la fiche de version du programme.</summary>
    internal static void Stamp(string exe, AgentProfile p)
    {
        // Langues de la fiche de version existante (il faut les supprimer une à une).
        var versionLangs = new List<ushort>();
        var groupIcons = new List<(IntPtr Name, ushort Lang)>();
        IntPtr module = LoadLibraryExW(exe, IntPtr.Zero, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        if (module != IntPtr.Zero)
        {
            try
            {
                EnumResourceLanguagesW(module, RT_VERSION, 1, (_, _, _, lang, _) =>
                {
                    versionLangs.Add(lang);
                    return true;
                }, IntPtr.Zero);
            }
            finally
            {
                FreeLibrary(module);
            }
        }

        var images = AgentIcons.Images(p.Family);
        IntPtr h = BeginUpdateResourceW(exe, false);
        if (h == IntPtr.Zero)
        {
            throw new IOException($"Ressources inaccessibles (erreur {Marshal.GetLastWin32Error()})");
        }

        bool ok = false;
        try
        {
            foreach (ushort lang in versionLangs)
            {
                Check(UpdateResourceW(h, RT_VERSION, 1, lang, null, 0), "suppression de l'ancienne version");
            }

            const ushort firstIcon = 101;
            for (int i = 0; i < images.Count; i++)
            {
                Check(UpdateResourceW(h, RT_ICON, (IntPtr)(firstIcon + i), 0, images[i].Data, (uint)images[i].Data.Length), "icône");
            }

            byte[] group = AgentIcons.GroupResource(images, firstIcon);
            Check(UpdateResourceW(h, RT_GROUP_ICON, 1, 0, group, (uint)group.Length), "groupe d'icônes");

            byte[] version = VersionResource(p);
            Check(UpdateResourceW(h, RT_VERSION, 1, 0x0409, version, (uint)version.Length), "fiche de version");
            ok = true;
        }
        finally
        {
            if (!EndUpdateResourceW(h, !ok) && ok)
            {
                throw new IOException($"Écriture des ressources impossible (erreur {Marshal.GetLastWin32Error()})");
            }
        }
    }

    private static void Check(bool ok, string what)
    {
        if (!ok)
        {
            throw new IOException($"Ressource « {what} » refusée (erreur {Marshal.GetLastWin32Error()})");
        }
    }

    /// <summary>VS_VERSIONINFO : c'est sa « FileDescription » que le Gestionnaire des tâches affiche comme nom.</summary>
    internal static byte[] VersionResource(AgentProfile p)
    {
        var v = typeof(AgentForge).Assembly.GetName().Version ?? new Version(1, 0, 0, 0);
        string ver = $"{v.Major}.{v.Minor}.{Math.Max(0, v.Build)}.{Math.Max(0, v.Revision)}";
        // Même version de produit que les autres programmes (ex. « 0.1.0-preview »), sans le suffixe de compilation « +… ».
        string productVersion = typeof(AgentForge).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            .Split('+')[0] is { Length: > 0 } informational ? informational : ver;
        var strings = new (string, string)[]
        {
            ("CompanyName", "Rempart"),
            ("FileDescription", AgentCatalog.TaskManagerName(p)),
            ("FileVersion", ver),
            ("InternalName", Path.GetFileNameWithoutExtension(p.Exe)),
            ("LegalCopyright", "Rempart — agent " + AgentCatalog.FamilyName(p.Family).ToLowerInvariant()),
            ("OriginalFilename", p.Exe),
            ("ProductName", ProductName),
            ("ProductVersion", productVersion),
            ("Comments", p.Description)
        };

        var w = new VersionWriter();
        int root = w.Begin("VS_VERSION_INFO", 0, 52);
        // VS_FIXEDFILEINFO
        w.U32(0xFEEF04BD);
        w.U32(0x00010000);
        w.U32((uint)(v.Major << 16 | (v.Minor & 0xFFFF)));
        w.U32((uint)(Math.Max(0, v.Build) << 16 | (Math.Max(0, v.Revision) & 0xFFFF)));
        w.U32((uint)(v.Major << 16 | (v.Minor & 0xFFFF)));
        w.U32((uint)(Math.Max(0, v.Build) << 16 | (Math.Max(0, v.Revision) & 0xFFFF)));
        w.U32(0x3F);
        w.U32(0);
        w.U32(0x00040004); // VOS_NT_WINDOWS32
        w.U32(1); // VFT_APP
        w.U32(0);
        w.U32(0);
        w.U32(0);
        w.Align();

        int sfi = w.Begin("StringFileInfo", 1, 0);
        int table = w.Begin("040904B0", 1, 0);
        foreach (var (key, value) in strings)
        {
            int s = w.Begin(key, 1, value.Length + 1);
            w.Text(value);
            w.End(s);
        }

        w.End(table);
        w.End(sfi);

        int vfi = w.Begin("VarFileInfo", 1, 0);
        int tr = w.Begin("Translation", 0, 4);
        w.U16(0x0409);
        w.U16(0x04B0);
        w.End(tr);
        w.End(vfi);
        w.End(root);
        return w.ToArray();
    }

    private sealed class VersionWriter
    {
        private readonly MemoryStream _ms = new();

        public void Align()
        {
            while (_ms.Length % 4 != 0)
            {
                _ms.WriteByte(0);
            }
        }

        /// <summary>En-tête d'un nœud : longueur (corrigée à la fin), longueur de la valeur, type, clé.</summary>
        public int Begin(string key, ushort type, int valueLength)
        {
            Align();
            int start = (int)_ms.Length;
            U16(0);
            U16((ushort)valueLength);
            U16(type);
            Text(key);
            Align();
            return start;
        }

        public void End(int start)
        {
            int length = (int)_ms.Length - start;
            long pos = _ms.Position;
            _ms.Position = start;
            _ms.Write(BitConverter.GetBytes((ushort)length));
            _ms.Position = pos;
        }

        public void Text(string s)
        {
            _ms.Write(Encoding.Unicode.GetBytes(s));
            U16(0);
        }

        public void U16(ushort v) => _ms.Write(BitConverter.GetBytes(v));

        public void U32(uint v) => _ms.Write(BitConverter.GetBytes(v));

        public byte[] ToArray() => _ms.ToArray();
    }

    /// <summary>Description lue dans un programme forgé (auto-test).</summary>
    public static string? ReadDescription(string exe)
    {
        try
        {
            return FileVersionInfo.GetVersionInfo(exe).FileDescription;
        }
        catch
        {
            return null;
        }
    }

    // ------------------------------------------------------------------ Natif

    private const uint LOAD_LIBRARY_AS_DATAFILE = 0x2;
    private const uint LOAD_LIBRARY_AS_IMAGE_RESOURCE = 0x20;

    private delegate bool EnumResLangProc(IntPtr module, IntPtr type, IntPtr name, ushort lang, IntPtr param);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr LoadLibraryExW(string path, IntPtr file, uint flags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FreeLibrary(IntPtr module);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool EnumResourceLanguagesW(IntPtr module, IntPtr type, IntPtr name, EnumResLangProc proc, IntPtr param);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr BeginUpdateResourceW(string file, bool deleteExisting);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool UpdateResourceW(IntPtr update, IntPtr type, IntPtr name, ushort lang, byte[]? data, uint size);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool EndUpdateResourceW(IntPtr update, bool discard);

    /// <summary>Empreinte courte d'un programme forgé (diagnostic).</summary>
    public static string? Hash(string path)
    {
        try
        {
            using var s = File.OpenRead(path);
            return Convert.ToHexString(SHA256.HashData(s))[..12];
        }
        catch
        {
            return null;
        }
    }
}
