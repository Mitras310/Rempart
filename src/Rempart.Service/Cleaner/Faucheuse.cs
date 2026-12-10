using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using Microsoft.Win32;
using Rempart.Core.Ipc;
using Rempart.Core.Models;
using Rempart.Core.Util;
using Rempart.Service.Agents;
using Rempart.Service.Native;

namespace Rempart.Service.Cleaner;

internal sealed class FaucheuseJob
{
    public string Label { get; set; } = "";
    public List<LeftoverItem> Items { get; set; } = new();
    public bool Backup { get; set; } = true;
    public int VaultDays { get; set; } = 7;
    public List<InstalledApp> Others { get; set; } = new();
    public string? OwnerAppId { get; set; }
}

internal sealed class ForceJob
{
    public string Path { get; set; } = "";
    public bool CloseLockers { get; set; }
    public bool Backup { get; set; } = true;
    public int VaultDays { get; set; } = 7;
}

internal sealed class UninstallJob
{
    public InstalledApp App { get; set; } = new();

    /// <summary>Créer un point de restauration avant de retirer ; s'il échoue, rien n'est retiré.</summary>
    public bool RestorePoint { get; set; }

    /// <summary>Seulement le point de restauration (la désinstallation se fera ensuite dans la fenêtre du programme).</summary>
    public bool PrepareOnly { get; set; }
}

internal sealed class UninstallResult
{
    public bool Ok { get; set; }
    public int ExitCode { get; set; }
    public string Message { get; set; } = "";
    public bool RestorePointFailed { get; set; }
    public string? RestorePointText { get; set; }
}

/// <summary>
/// FAUCHEUSE : supprime ce que Windows refuse. Chaque suppression repasse devant Cerbère, puis, dans l'ordre :
/// Coffre (déplacement annulable) → attributs retirés → chemins étendus (\\?\) → prise de possession → programme
/// bloquant fermé (si autorisé) → suppression programmée au redémarrage, avant le démarrage de tout programme.
/// </summary>
internal static class Faucheuse
{
    // ------------------------------------------------------------------ Restes d'une application

    public static CleanerRemoveResult Remove(FaucheuseJob job, IAgentReporter report, CancellationToken ct)
    {
        var result = new CleanerRemoveResult();
        var vault = job.Backup ? Vault.Create(job.Label, job.VaultDays) : null;
        // Les fichiers d'abord, puis le registre (les services et tâches pointent vers les fichiers).
        var ordered = job.Items.OrderBy(i => i.Kind switch
        {
            LeftoverKind.Service => 0,
            LeftoverKind.Tache => 1,
            LeftoverKind.Demarrage or LeftoverKind.Valeur => 2,
            LeftoverKind.Raccourci => 3,
            LeftoverKind.Dossier or LeftoverKind.Fichier or LeftoverKind.Temporaire => 4,
            _ => 5
        }).ToList();
        int n = 0;
        foreach (var item in ordered)
        {
            ct.ThrowIfCancellationRequested();
            report.Progress((double)n++ / Math.Max(1, ordered.Count), $"Fauche « {item.Display} »");
            RemovalOutcome outcome;
            try
            {
                outcome = RemoveOne(item, vault, job.Others, job.OwnerAppId);
            }
            catch (Exception ex)
            {
                outcome = new RemovalOutcome { Outcome = ItemOutcome.Echec, Detail = ex.Message };
            }

            outcome.Id = item.Id;
            outcome.Display = item.Display;
            outcome.Path = item.ValueName is null ? item.Path : item.Path + " » " + item.ValueName;
            result.Items.Add(outcome);
        }

        vault?.Save();
        result.Removed = result.Items.Count(i => i.Outcome == ItemOutcome.Supprime);
        result.AtReboot = result.Items.Count(i => i.Outcome == ItemOutcome.AuRedemarrage);
        result.Refused = result.Items.Count(i => i.Outcome == ItemOutcome.Refuse);
        result.Failed = result.Items.Count(i => i.Outcome == ItemOutcome.Echec);
        result.Bytes = result.Items.Where(i => i.Outcome is ItemOutcome.Supprime or ItemOutcome.AuRedemarrage).Sum(i => i.Bytes);
        result.VaultId = vault is { IsEmpty: false } ? vault.Id : null;
        if (vault is { IsEmpty: true })
        {
            vault.Discard();
        }

        result.Summary = Summary(result);
        report.Progress(1, result.Summary);
        return result;
    }

    public static string Summary(CleanerRemoveResult r)
    {
        var parts = new List<string>();
        if (r.Removed > 0)
        {
            parts.Add($"{r.Removed} supprimé(s)");
        }

        if (r.AtReboot > 0)
        {
            parts.Add($"{r.AtReboot} au prochain redémarrage");
        }

        if (r.Refused > 0)
        {
            parts.Add($"{r.Refused} protégé(s) par {AgentCatalog.GuardName}");
        }

        if (r.Failed > 0)
        {
            parts.Add($"{r.Failed} échec(s)");
        }

        string text = parts.Count == 0 ? "Rien à supprimer" : string.Join(", ", parts);
        return r.Bytes > 0 ? $"{text} — {Limier.Format(r.Bytes)} libérés" : text;
    }

    private static RemovalOutcome RemoveOne(LeftoverItem item, Vault? vault, List<InstalledApp> others, string? ownerId)
    {
        switch (item.Kind)
        {
            case LeftoverKind.Dossier or LeftoverKind.Fichier or LeftoverKind.Temporaire or LeftoverKind.Raccourci:
            {
                string? guard = Cerbere.CheckPath(item.Path) ?? Cerbere.SharedWith(item.Path, others, ownerId);
                if (guard is not null)
                {
                    return Refused(guard);
                }

                return RemovePath(item.Path, vault, closeLockers: false);
            }

            case LeftoverKind.Registre or LeftoverKind.Desinstallation:
            {
                string? guard = Cerbere.CheckRegistry(item.Path);
                if (guard is not null)
                {
                    return Refused(guard);
                }

                using (var probe = OpenKey(item.Path, false))
                {
                    if (probe is null)
                    {
                        return new RemovalOutcome { Outcome = ItemOutcome.Absent, Detail = "Déjà parti." };
                    }

                    vault?.AddKey(item.Kind, item.Path, ExportKey(probe));
                }

                DeleteKey(item.Path);
                return new RemovalOutcome { Outcome = ItemOutcome.Supprime, Detail = vault is null ? "Clé supprimée." : "Clé supprimée (sauvegardée)." };
            }

            case LeftoverKind.Demarrage or LeftoverKind.Valeur:
            {
                string? guard = Cerbere.CheckValue(item.Path, item.ValueName);
                if (guard is not null || item.ValueName is null)
                {
                    return Refused(guard ?? "Valeur inconnue.");
                }

                using var key = OpenKey(item.Path, true);
                if (key?.GetValue(item.ValueName) is not { } value)
                {
                    return new RemovalOutcome { Outcome = ItemOutcome.Absent, Detail = "Déjà parti." };
                }

                vault?.AddValue(item.Kind, item.Path, item.ValueName, RegValue.From(item.ValueName, value, key.GetValueKind(item.ValueName)));
                key.DeleteValue(item.ValueName, false);
                return new RemovalOutcome { Outcome = ItemOutcome.Supprime, Detail = "Démarrage automatique retiré." };
            }

            case LeftoverKind.Service:
            {
                string keyPath = @"HKLM\SYSTEM\CurrentControlSet\Services\" + item.Path;
                using var svcKey = OpenKey(keyPath, false);
                if (svcKey is null)
                {
                    return new RemovalOutcome { Outcome = ItemOutcome.Absent, Detail = "Déjà parti." };
                }

                string? guard = Cerbere.CheckService(item.Path, svcKey.GetValue("ImagePath")?.ToString());
                if (guard is not null)
                {
                    return Refused(guard);
                }

                vault?.AddKey(LeftoverKind.Service, keyPath, ExportKey(svcKey));
                try
                {
                    using var sc = new ServiceController(item.Path);
                    if (sc.Status != ServiceControllerStatus.Stopped)
                    {
                        sc.Stop();
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(20));
                    }
                }
                catch
                {
                    // service déjà arrêté ou impossible à arrêter : la suppression prendra effet au redémarrage
                }

                int code = Run(Path.Combine(Environment.SystemDirectory, "sc.exe"), "delete", item.Path);
                return code is 0 or 1072
                    ? new RemovalOutcome { Outcome = code == 1072 ? ItemOutcome.AuRedemarrage : ItemOutcome.Supprime, Detail = code == 1072 ? "Service marqué pour suppression (effectif au redémarrage)." : "Service supprimé." }
                    : new RemovalOutcome { Outcome = ItemOutcome.Echec, Detail = $"Windows a refusé (code {code})." };
            }

            case LeftoverKind.Tache:
            {
                string file = Path.Combine(Environment.SystemDirectory, "Tasks") + item.Path;
                if (!File.Exists(file))
                {
                    return new RemovalOutcome { Outcome = ItemOutcome.Absent, Detail = "Déjà partie." };
                }

                vault?.AddTask(item.Path, file);
                int code = Run(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), "/Delete", "/TN", item.Path, "/F");
                return code == 0
                    ? new RemovalOutcome { Outcome = ItemOutcome.Supprime, Detail = "Tâche planifiée supprimée." }
                    : new RemovalOutcome { Outcome = ItemOutcome.Echec, Detail = $"Le planificateur a refusé (code {code})." };
            }
        }

        return new RemovalOutcome { Outcome = ItemOutcome.Echec, Detail = "Type inconnu." };
    }

    private static RemovalOutcome Refused(string reason) => new() { Outcome = ItemOutcome.Refuse, Detail = $"{AgentCatalog.GuardName} : {reason}" };

    // ------------------------------------------------------------------ Fichiers et dossiers

    /// <summary>Supprime un fichier ou un dossier par tous les moyens (après le passage devant Cerbère).</summary>
    public static RemovalOutcome RemovePath(string path, Vault? vault, bool closeLockers, bool cleanParents = true)
    {
        void Parents()
        {
            // Restes d'application : le dossier de l'éditeur devenu vide part aussi. Jamais pour une suppression forcée choisie
            // à la main (vider D:\Photos de son dernier fichier ne doit pas faire disparaître D:\Photos).
            if (cleanParents)
            {
                CleanEmptyParents(path);
            }
        }

        string lp = Spectre.Long(path);
        bool isDir = Directory.Exists(lp);
        if (!isDir && !File.Exists(lp))
        {
            return new RemovalOutcome { Outcome = ItemOutcome.Absent, Detail = "Déjà parti." };
        }

        var (bytes, _) = Spectre.Measure(path);
        if (closeLockers)
        {
            var files = isDir ? Spectre.SafeFiles(path).Take(500).ToList() : new List<string> { path };
            var closed = Spectre.CloseLockers(files);
            if (closed.Count > 0)
            {
                Thread.Sleep(500);
            }
        }

        // 1. Le Coffre : un simple déplacement sur le même disque, instantané et annulable.
        if (vault is not null)
        {
            ClearAttributes(lp, isDir);
            if (vault.TryMove(path, isDir, bytes))
            {
                Parents();
                return new RemovalOutcome { Outcome = ItemOutcome.Supprime, Bytes = bytes, Detail = "Mis de côté dans les sauvegardes (annulable)." };
            }
        }

        // 2. Suppression forcée.
        bool scheduled = ForceDelete(lp, isDir);
        bool stillThere = Directory.Exists(lp) || File.Exists(lp);
        if (!stillThere)
        {
            Parents();
            return new RemovalOutcome
            {
                Outcome = ItemOutcome.Supprime, Bytes = bytes,
                Detail = vault is null ? "Supprimé." : "Supprimé définitivement (autre disque que les sauvegardes, ou fichier verrouillé)."
            };
        }

        return scheduled
            ? new RemovalOutcome { Outcome = ItemOutcome.AuRedemarrage, Bytes = bytes, Detail = "Verrouillé : supprimé au prochain démarrage de Windows, avant tout programme." }
            : new RemovalOutcome { Outcome = ItemOutcome.Echec, Detail = "Windows a refusé, même au redémarrage." };
    }

    private static void ClearAttributes(string lp, bool isDir)
    {
        try
        {
            var attr = File.GetAttributes(lp);
            if ((attr & (FileAttributes.ReadOnly | FileAttributes.System | FileAttributes.Hidden)) != 0)
            {
                File.SetAttributes(lp, attr & ~(FileAttributes.ReadOnly | FileAttributes.System | FileAttributes.Hidden));
            }

            if (!isDir || (attr & FileAttributes.ReparsePoint) != 0)
            {
                return;
            }

            foreach (string e in Walk(lp))
            {
                try
                {
                    var a = File.GetAttributes(e);
                    if ((a & (FileAttributes.ReadOnly | FileAttributes.System)) != 0)
                    {
                        File.SetAttributes(e, a & ~(FileAttributes.ReadOnly | FileAttributes.System));
                    }
                }
                catch
                {
                    // ignoré
                }
            }
        }
        catch
        {
            // ignoré
        }
    }

    /// <summary>Tous les éléments d'un dossier, sans jamais entrer dans un lien (on retire le lien, pas sa cible).</summary>
    private static IEnumerable<string> Walk(string dir)
    {
        var stack = new Stack<string>();
        stack.Push(dir);
        while (stack.Count > 0)
        {
            string d = stack.Pop();
            string[] entries;
            try
            {
                entries = Directory.GetFileSystemEntries(d);
            }
            catch
            {
                continue;
            }

            foreach (string e in entries)
            {
                yield return e;
                try
                {
                    var a = File.GetAttributes(e);
                    if ((a & FileAttributes.Directory) != 0 && (a & FileAttributes.ReparsePoint) == 0)
                    {
                        stack.Push(e);
                    }
                }
                catch
                {
                    // ignoré
                }
            }
        }
    }

    /// <summary>Retourne vrai si une partie a été programmée pour le redémarrage.</summary>
    private static bool ForceDelete(string lp, bool isDir)
    {
        bool scheduled = false;
        if (!isDir)
        {
            return DeleteFile(lp, ref scheduled) || scheduled;
        }

        try
        {
            var attr = File.GetAttributes(lp);
            if ((attr & FileAttributes.ReparsePoint) != 0)
            {
                Directory.Delete(lp, false);
                return false;
            }
        }
        catch
        {
            // on continue
        }

        try
        {
            Directory.Delete(lp, true);
            return false;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            // élément par élément
        }

        var entries = Walk(lp).ToList();
        foreach (string f in entries.Where(e => !IsDirectory(e)))
        {
            DeleteFile(f, ref scheduled);
        }

        foreach (string d in entries.Where(IsDirectory).OrderByDescending(e => e.Length))
        {
            DeleteDirectory(d, ref scheduled);
        }

        DeleteDirectory(lp, ref scheduled);
        return scheduled;
    }

    private static bool IsDirectory(string p)
    {
        try
        {
            return (File.GetAttributes(p) & FileAttributes.Directory) != 0;
        }
        catch
        {
            return false;
        }
    }

    private static bool DeleteFile(string lp, ref bool scheduled)
    {
        for (int attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                File.SetAttributes(lp, FileAttributes.Normal);
                File.Delete(lp);
                return true;
            }
            catch (UnauthorizedAccessException) when (attempt == 0)
            {
                TakeOwnership(lp, false);
            }
            catch (IOException)
            {
                break;
            }
            catch
            {
                break;
            }
        }

        if (!File.Exists(lp))
        {
            return true;
        }

        if (MoveFileExW(lp, null, MOVEFILE_DELAY_UNTIL_REBOOT))
        {
            scheduled = true;
        }

        return false;
    }

    private static void DeleteDirectory(string lp, ref bool scheduled)
    {
        for (int attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                Directory.Delete(lp, false);
                return;
            }
            catch (UnauthorizedAccessException) when (attempt == 0)
            {
                TakeOwnership(lp, true);
            }
            catch
            {
                break;
            }
        }

        if (Directory.Exists(lp) && MoveFileExW(lp, null, MOVEFILE_DELAY_UNTIL_REBOOT))
        {
            scheduled = true;
        }
    }

    /// <summary>Remonte et supprime les dossiers parents devenus vides (jamais un dossier de structure).</summary>
    private static void CleanEmptyParents(string path)
    {
        string? dir = Path.GetDirectoryName(path.TrimEnd('\\'));
        for (int i = 0; i < 3 && dir is not null; i++)
        {
            if (Cerbere.CheckPath(dir) is not null)
            {
                return;
            }

            try
            {
                if (Directory.EnumerateFileSystemEntries(Spectre.Long(dir)).Any())
                {
                    return;
                }

                Directory.Delete(Spectre.Long(dir), false);
            }
            catch
            {
                return;
            }

            dir = Path.GetDirectoryName(dir);
        }
    }

    private static readonly SecurityIdentifier Admins = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);

    /// <summary>Prise de possession par les administrateurs, puis contrôle total.</summary>
    public static void TakeOwnership(string lp, bool isDir)
    {
        try
        {
            PrivilegeNative.Enable("SeTakeOwnershipPrivilege");
            PrivilegeNative.Enable("SeRestorePrivilege");
            PrivilegeNative.Enable("SeBackupPrivilege");
            if (isDir)
            {
                var info = new DirectoryInfo(lp);
                var owner = new DirectorySecurity();
                owner.SetOwner(Admins);
                info.SetAccessControl(owner);
                var acl = info.GetAccessControl();
                acl.AddAccessRule(new FileSystemAccessRule(Admins, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
                acl.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
                info.SetAccessControl(acl);
            }
            else
            {
                var info = new FileInfo(lp);
                var owner = new FileSecurity();
                owner.SetOwner(Admins);
                info.SetAccessControl(owner);
                var acl = info.GetAccessControl();
                acl.AddAccessRule(new FileSystemAccessRule(Admins, FileSystemRights.FullControl, AccessControlType.Allow));
                acl.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, AccessControlType.Allow));
                info.SetAccessControl(acl);
            }
        }
        catch
        {
            // pas les droits (mode non élevé) : la suppression au redémarrage prendra le relais
        }
    }

    // ------------------------------------------------------------------ Suppression forcée (outil « fichiers indestructibles »)

    public static CleanerRemoveResult Force(ForceJob job, IAgentReporter report, CancellationToken ct)
    {
        var r = new CleanerRemoveResult();
        string? guard = Cerbere.CheckPath(job.Path);
        var outcome = guard is not null ? Refused(guard) : null;
        if (outcome is null)
        {
            report.Progress(0.3, "Suppression de « " + Path.GetFileName(job.Path.TrimEnd('\\')) + " »");
            var vault = job.Backup ? Vault.Create("Suppression forcée : " + Path.GetFileName(job.Path.TrimEnd('\\')), job.VaultDays) : null;
            outcome = RemovePath(job.Path, vault, job.CloseLockers, cleanParents: false);
            vault?.Save();
            r.VaultId = vault is { IsEmpty: false } ? vault.Id : null;
            if (vault is { IsEmpty: true })
            {
                vault.Discard();
            }
        }

        outcome.Display = Path.GetFileName(job.Path.TrimEnd('\\'));
        outcome.Path = job.Path;
        r.Items.Add(outcome);
        r.Removed = outcome.Outcome == ItemOutcome.Supprime ? 1 : 0;
        r.AtReboot = outcome.Outcome == ItemOutcome.AuRedemarrage ? 1 : 0;
        r.Refused = outcome.Outcome == ItemOutcome.Refuse ? 1 : 0;
        r.Failed = outcome.Outcome == ItemOutcome.Echec ? 1 : 0;
        r.Bytes = outcome.Bytes;
        r.Summary = outcome.Outcome switch
        {
            ItemOutcome.Supprime => $"Supprimé — {Limier.Format(outcome.Bytes)} libérés",
            ItemOutcome.AuRedemarrage => "Sera supprimé au prochain redémarrage",
            ItemOutcome.Absent => "Il avait déjà disparu",
            ItemOutcome.Refuse => outcome.Detail,
            _ => "Échec : " + outcome.Detail
        };
        report.Progress(1, r.Summary);
        return r;
    }

    // ------------------------------------------------------------------ Désinstallation silencieuse (sans fenêtre)

    public static UninstallResult Uninstall(UninstallJob job, IAgentReporter report, CancellationToken ct)
    {
        var app = job.App;
        if (app.Protected)
        {
            return new UninstallResult { Message = $"{AgentCatalog.GuardName} : {app.ProtectedReason}" };
        }

        if (app.Special == "edge" && !AppInventory.OtherBrowserInstalled())
        {
            return new UninstallResult { Message = $"{AgentCatalog.GuardName} : aucun autre navigateur n'est installé, Microsoft Edge est conservé." };
        }

        string? restoreText = null;
        long sequence = -1;
        if (job.RestorePoint)
        {
            report.Progress(-1, "Création d'un point de restauration");
            var (created, seq, text) = RestorePoints.Begin($"Rempart : avant la désinstallation de {app.Name}");
            if (!created)
            {
                return new UninstallResult { RestorePointFailed = true, RestorePointText = text, Message = text + " Rien n'a été retiré." };
            }

            sequence = seq;
            restoreText = text;
        }

        bool changed = false;
        try
        {
            if (job.PrepareOnly)
            {
                changed = true;
                return new UninstallResult { Ok = true, Message = restoreText ?? "Prêt.", RestorePointText = restoreText };
            }

            var result = app.Special == "edge" ? UninstallEdge(app, report, ct) : RunUninstaller(app, report, ct);
            result.RestorePointText = restoreText;
            changed = result.Ok;
            return result;
        }
        finally
        {
            if (sequence >= 0)
            {
                RestorePoints.End(sequence, cancel: !changed);
            }
        }
    }

    // ------------------------------------------------------------------ Microsoft Edge

    /// <summary>Clé officielle d'Edge Update : « Install{id d'Edge} = 0 » interdit sa réinstallation. WebView2 a un autre identifiant et n'est pas touché.</summary>
    private const string EdgeUpdatePolicy = @"SOFTWARE\Policies\Microsoft\EdgeUpdate";
    private const string EdgeInstallValue = "Install{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}";

    /// <summary>
    /// Retrait d'Edge par son propre programme d'installation (setup.exe --uninstall --force-uninstall), la méthode documentée par Microsoft.
    /// WebView2 et Edge Update restent en place. Hors de l'Espace économique européen, Edge refuse : on le constate et on le dit.
    /// </summary>
    private static UninstallResult UninstallEdge(InstalledApp app, IAgentReporter report, CancellationToken ct)
    {
        string command = Environment.ExpandEnvironmentVariables(app.UninstallString?.Trim() ?? "");
        string exe = Cerbere.ExtractExe(command);
        if (exe.Length < 4 || !File.Exists(exe) || !exe.EndsWith("setup.exe", StringComparison.OrdinalIgnoreCase))
        {
            return new UninstallResult { Message = "Le programme de désinstallation d'Edge est introuvable : Edge est conservé." };
        }

        int at = command.IndexOf(exe, StringComparison.OrdinalIgnoreCase);
        string args = at >= 0 ? command[(at + exe.Length)..].TrimStart('"').Trim() : "--uninstall --msedge --channel=stable";
        if (!args.Contains("--uninstall", StringComparison.OrdinalIgnoreCase))
        {
            args = "--uninstall --msedge --channel=stable " + args;
        }

        if (!args.Contains("--force-uninstall", StringComparison.OrdinalIgnoreCase))
        {
            args += " --force-uninstall";
        }

        if (!args.Contains("--system-level", StringComparison.OrdinalIgnoreCase) && app.RegistryKey.StartsWith("HKLM", StringComparison.OrdinalIgnoreCase))
        {
            args += " --system-level";
        }

        // …\Edge\Application\<version>\Installer\setup.exe → …\Edge\Application
        string? application = Path.GetDirectoryName(Path.GetDirectoryName(Path.GetDirectoryName(exe)));
        string browser = application is null ? "" : Path.Combine(application, "msedge.exe");

        // Edge ouvert (ou « démarrage rapide » en arrière-plan) : on le ferme. WebView2 (msedgewebview2.exe) n'est pas concerné.
        foreach (var p in Process.GetProcessesByName("msedge"))
        {
            try
            {
                string? path = p.MainModule?.FileName;
                if (application is not null && path is not null && Cerbere.Under(path, application))
                {
                    p.Kill(true);
                }
            }
            catch
            {
                // déjà fermé
            }
            finally
            {
                p.Dispose();
            }
        }

        report.Progress(-1, "Retrait de Microsoft Edge (WebView2 est conservé)");
        int code = RunWatched(exe, args, TimeSpan.FromMinutes(10), ct);
        bool gone = browser.Length > 0 && !File.Exists(browser) || OpenKey(app.RegistryKey, false) is null;
        if (!gone)
        {
            return new UninstallResult
            {
                ExitCode = code,
                Message = $"Edge a refusé de se désinstaller (code {code}) et reste en place. Microsoft ne l'autorise que dans l'Espace économique européen ; " +
                          "ailleurs, Rempart ne force pas ce refus."
            };
        }

        string policy = "Edge Update ne le réinstallera pas.";
        try
        {
            using var k = Registry.LocalMachine.CreateSubKey(EdgeUpdatePolicy, true);
            k.SetValue(EdgeInstallValue, 0, RegistryValueKind.DWord);
        }
        catch
        {
            policy = "Le réglage qui empêche sa réinstallation n'a pas pu être posé.";
        }

        return new UninstallResult { Ok = true, ExitCode = code, Message = $"Microsoft Edge est désinstallé. WebView2 est conservé ; {policy}" };
    }

    /// <summary>Lance un programme, attend toute sa famille de processus (job object), renvoie son code (-1 s'il n'a pas démarré ou a dépassé le délai).</summary>
    private static int RunWatched(string exe, string args, TimeSpan max, CancellationToken ct)
    {
        using var p = Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true });
        if (p is null)
        {
            return -1;
        }

        IntPtr watch = CreateJobObjectW(IntPtr.Zero, null);
        if (watch != IntPtr.Zero)
        {
            AssignProcessToJobObject(watch, p.Handle);
        }

        try
        {
            var deadline = DateTime.UtcNow + max;
            while (!p.HasExited && DateTime.UtcNow < deadline)
            {
                ct.ThrowIfCancellationRequested();
                Thread.Sleep(500);
            }

            while (watch != IntPtr.Zero && ActiveProcesses(watch) > 0 && DateTime.UtcNow < deadline)
            {
                ct.ThrowIfCancellationRequested();
                Thread.Sleep(500);
            }

            return p.HasExited ? p.ExitCode : -1;
        }
        finally
        {
            if (watch != IntPtr.Zero)
            {
                CloseHandle(watch);
            }
        }
    }

    private static UninstallResult RunUninstaller(InstalledApp app, IAgentReporter report, CancellationToken ct)
    {
        string exe;
        string args;
        if (app.Source == AppSource.Store)
        {
            string name = app.RegistryKey.Split('_')[0];
            exe = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            args = $"-NoProfile -NonInteractive -Command \"Get-AppxPackage -AllUsers -Name '{name.Replace("'", "")}' | Remove-AppxPackage -AllUsers -ErrorAction SilentlyContinue\"";
        }
        else if (app.ProductCode is not null)
        {
            exe = Path.Combine(Environment.SystemDirectory, "msiexec.exe");
            args = $"/x {app.ProductCode} /qn /norestart";
        }
        else if (!string.IsNullOrWhiteSpace(app.QuietUninstallString))
        {
            exe = Cerbere.ExtractExe(app.QuietUninstallString);
            string q = Environment.ExpandEnvironmentVariables(app.QuietUninstallString.Trim());
            int at = q.IndexOf(exe, StringComparison.OrdinalIgnoreCase);
            args = at >= 0 ? q[(at + exe.Length)..].TrimStart('"').Trim() : "";
        }
        else
        {
            return new UninstallResult { Message = "Pas de désinstallation silencieuse pour cette application." };
        }

        report.Progress(-1, $"Désinstallation silencieuse de « {app.Name} »");
        var psi = new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true };
        using var p = Process.Start(psi);
        if (p is null)
        {
            return new UninstallResult { Message = "Le désinstalleur n'a pas démarré." };
        }

        IntPtr watch = CreateJobObjectW(IntPtr.Zero, null);
        if (watch != IntPtr.Zero)
        {
            AssignProcessToJobObject(watch, p.Handle);
        }

        try
        {
            var deadline = DateTime.UtcNow.AddMinutes(20);
            while (!p.HasExited && DateTime.UtcNow < deadline)
            {
                ct.ThrowIfCancellationRequested();
                Thread.Sleep(500);
            }

            // Les désinstalleurs se relancent souvent depuis un dossier temporaire : on attend toute la famille.
            while (watch != IntPtr.Zero && ActiveProcesses(watch) > 0 && DateTime.UtcNow < deadline)
            {
                ct.ThrowIfCancellationRequested();
                Thread.Sleep(500);
            }

            int code = p.HasExited ? p.ExitCode : -1;
            bool ok = code is 0 or 3010 or 1641 or 1605 || app.Source == AppSource.Store && code == 0;
            return new UninstallResult
            {
                Ok = ok,
                ExitCode = code,
                Message = ok ? (code is 3010 or 1641 ? "Désinstallé — un redémarrage terminera le travail." : "Désinstallé.") : $"Le désinstalleur a renvoyé le code {code}."
            };
        }
        finally
        {
            if (watch != IntPtr.Zero)
            {
                CloseHandle(watch);
            }
        }
    }

    // ------------------------------------------------------------------ Registre

    public static (RegistryKey? Root, string Sub) Split(string path)
    {
        string p = Cerbere.Normalize(path).TrimEnd('\\');
        int slash = p.IndexOf('\\');
        string hive = slash < 0 ? p : p[..slash];
        string sub = slash < 0 ? "" : p[(slash + 1)..];
        RegistryKey? root = hive.ToUpperInvariant() switch
        {
            "HKLM" => Registry.LocalMachine,
            "HKU" => Registry.Users,
            "HKCU" => Registry.CurrentUser,
            "HKCR" => Registry.ClassesRoot,
            _ => null
        };
        return (root, sub);
    }

    public static RegistryKey? OpenKey(string path, bool writable)
    {
        var (root, sub) = Split(path);
        return root is null || sub.Length == 0 ? null : root.OpenSubKey(sub, writable);
    }

    private static void DeleteKey(string path)
    {
        var (root, sub) = Split(path);
        if (root is null || sub.Length == 0)
        {
            throw new InvalidOperationException("Clé invalide.");
        }

        try
        {
            root.DeleteSubKeyTree(sub, false);
        }
        catch (UnauthorizedAccessException)
        {
            TakeKeyOwnership(root, sub);
            root.DeleteSubKeyTree(sub, false);
        }
    }

    private static void TakeKeyOwnership(RegistryKey root, string sub)
    {
        PrivilegeNative.Enable("SeTakeOwnershipPrivilege");
        PrivilegeNative.Enable("SeRestorePrivilege");
        try
        {
            using (var k = root.OpenSubKey(sub, RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryRights.TakeOwnership))
            {
                if (k is null)
                {
                    return;
                }

                var owner = new RegistrySecurity();
                owner.SetOwner(Admins);
                k.SetAccessControl(owner);
            }

            using (var k = root.OpenSubKey(sub, RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryRights.ChangePermissions | RegistryRights.ReadPermissions | RegistryRights.ReadKey))
            {
                if (k is null)
                {
                    return;
                }

                var acl = k.GetAccessControl();
                acl.AddAccessRule(new RegistryAccessRule(Admins, RegistryRights.FullControl, InheritanceFlags.ContainerInherit, PropagationFlags.None, AccessControlType.Allow));
                k.SetAccessControl(acl);
                foreach (string child in k.GetSubKeyNames())
                {
                    TakeKeyOwnership(root, sub + "\\" + child);
                }
            }
        }
        catch
        {
            // pas les droits
        }
    }

    public static RegNode ExportKey(RegistryKey key, int depth = 0)
    {
        var node = new RegNode { Name = key.Name };
        try
        {
            foreach (string v in key.GetValueNames())
            {
                try
                {
                    var data = key.GetValue(v, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    if (data is not null)
                    {
                        node.Values.Add(RegValue.From(v, data, key.GetValueKind(v)));
                    }
                }
                catch
                {
                    // valeur illisible
                }
            }

            if (depth < 16)
            {
                foreach (string c in key.GetSubKeyNames())
                {
                    try
                    {
                        using var child = key.OpenSubKey(c);
                        if (child is not null)
                        {
                            var cn = ExportKey(child, depth + 1);
                            cn.Name = c;
                            node.Children.Add(cn);
                        }
                    }
                    catch
                    {
                        // sous-clé illisible
                    }
                }
            }
        }
        catch
        {
            // clé illisible
        }

        return node;
    }

    public static void ImportKey(RegistryKey parent, RegNode node, string name)
    {
        using var key = parent.CreateSubKey(name, true);
        foreach (var v in node.Values)
        {
            v.Apply(key);
        }

        foreach (var c in node.Children)
        {
            ImportKey(key, c, c.Name);
        }
    }

    // ------------------------------------------------------------------ Outils

    public static int Run(string exe, params string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (string a in args)
            {
                psi.ArgumentList.Add(a);
            }

            using var p = Process.Start(psi);
            if (p is null)
            {
                return -1;
            }

            p.StandardOutput.ReadToEnd();
            p.WaitForExit(30000);
            return p.HasExited ? p.ExitCode : -1;
        }
        catch
        {
            return -1;
        }
    }

    private const uint MOVEFILE_DELAY_UNTIL_REBOOT = 0x4;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool MoveFileExW(string existing, string? target, uint flags);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateJobObjectW(IntPtr attributes, string? name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool QueryInformationJobObject(IntPtr job, int infoClass, out JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info, int length, IntPtr returned);

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
    {
        public long TotalUserTime, TotalKernelTime, ThisPeriodTotalUserTime, ThisPeriodTotalKernelTime;
        public uint TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses;
    }

    private static uint ActiveProcesses(IntPtr job) =>
        QueryInformationJobObject(job, 1, out var info, Marshal.SizeOf<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>(), IntPtr.Zero) ? info.ActiveProcesses : 0;
}

// ------------------------------------------------------------------ Registre exporté (Coffre)

internal sealed class RegNode
{
    public string Name { get; set; } = "";
    public List<RegValue> Values { get; set; } = new();
    public List<RegNode> Children { get; set; } = new();
}

internal sealed class RegValue
{
    public string Name { get; set; } = "";
    public RegistryValueKind Kind { get; set; }
    public string? Text { get; set; }
    public long Number { get; set; }
    public string[]? Multi { get; set; }
    public string? Binary { get; set; }

    public static RegValue From(string name, object data, RegistryValueKind kind)
    {
        var v = new RegValue { Name = name, Kind = kind };
        switch (data)
        {
            case string s:
                v.Text = s;
                break;
            case int i:
                v.Number = (uint)i;
                break;
            case long l:
                v.Number = l;
                break;
            case string[] m:
                v.Multi = m;
                break;
            case byte[] b:
                v.Binary = Convert.ToBase64String(b);
                break;
            default:
                v.Text = data.ToString();
                break;
        }

        return v;
    }

    public void Apply(RegistryKey key)
    {
        object data = Kind switch
        {
            RegistryValueKind.DWord => unchecked((int)(uint)Number),
            RegistryValueKind.QWord => Number,
            RegistryValueKind.MultiString => Multi ?? Array.Empty<string>(),
            RegistryValueKind.Binary or RegistryValueKind.None or RegistryValueKind.Unknown => Convert.FromBase64String(Binary ?? ""),
            _ => Text ?? ""
        };
        key.SetValue(Name, data, Kind is RegistryValueKind.Unknown or RegistryValueKind.None ? RegistryValueKind.Binary : Kind);
    }
}

// ------------------------------------------------------------------ Le Coffre

internal sealed class VaultItem
{
    public LeftoverKind Kind { get; set; }
    public string OriginalPath { get; set; } = "";
    public string? ValueName { get; set; }
    public string? Stored { get; set; }
    public bool IsDirectory { get; set; }
    public RegNode? Key { get; set; }
    public RegValue? Value { get; set; }
    public long Bytes { get; set; }
    public bool Restored { get; set; }
}

internal sealed class VaultManifest
{
    public VaultEntry Entry { get; set; } = new();
    public List<VaultItem> Items { get; set; } = new();
}

/// <summary>
/// LE COFFRE : tout ce que la Faucheuse supprime y est d'abord déplacé (fichiers) ou exporté (registre, tâches), puis
/// conservé quelques jours. Une erreur ? Restaurer remet tout en place.
/// </summary>
internal sealed class Vault
{
    private readonly VaultManifest _manifest;
    private readonly string _dir;

    private Vault(string dir, VaultManifest manifest)
    {
        _dir = dir;
        _manifest = manifest;
    }

    /// <summary>Auto-test : Coffre temporaire (le vrai est dans ProgramData, réservé au service).</summary>
    internal static string? RootOverride { get; set; }

    public static string Root => RootOverride ?? Path.Combine(RempartPaths.DataRoot, "Coffre");

    public string Id => _manifest.Entry.Id;

    public bool IsEmpty => _manifest.Items.Count == 0;

    public static Vault Create(string label, int days)
    {
        string id = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..6];
        string dir = Path.Combine(Root, id);
        Directory.CreateDirectory(Path.Combine(dir, "fichiers"));
        return new Vault(dir, new VaultManifest
        {
            Entry = new VaultEntry { Id = id, Label = label, CreatedUtc = DateTime.UtcNow, ExpiresUtc = DateTime.UtcNow.AddDays(days) }
        });
    }

    /// <summary>Déplace dans le Coffre (même disque uniquement : instantané). Faux si impossible.</summary>
    public bool TryMove(string path, bool isDir, long bytes)
    {
        string root = Path.GetPathRoot(Path.GetFullPath(path)) ?? "";
        string vaultRoot = Path.GetPathRoot(_dir) ?? "";
        if (!root.Equals(vaultRoot, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string stored = Path.Combine("fichiers", (_manifest.Items.Count + 1).ToString("D4"));
        string target = Spectre.Long(Path.Combine(_dir, stored));
        try
        {
            if (isDir)
            {
                Directory.Move(Spectre.Long(path), target);
            }
            else
            {
                File.Move(Spectre.Long(path), target);
            }
        }
        catch
        {
            return false;
        }

        _manifest.Items.Add(new VaultItem { Kind = isDir ? LeftoverKind.Dossier : LeftoverKind.Fichier, OriginalPath = path, Stored = stored, IsDirectory = isDir, Bytes = bytes });
        return true;
    }

    public void AddKey(LeftoverKind kind, string path, RegNode node) =>
        _manifest.Items.Add(new VaultItem { Kind = kind, OriginalPath = path, Key = node });

    public void AddValue(LeftoverKind kind, string path, string name, RegValue value) =>
        _manifest.Items.Add(new VaultItem { Kind = kind, OriginalPath = path, ValueName = name, Value = value });

    public void AddTask(string name, string file)
    {
        string stored = Path.Combine("fichiers", (_manifest.Items.Count + 1).ToString("D4") + ".xml");
        try
        {
            File.Copy(file, Path.Combine(_dir, stored), true);
            _manifest.Items.Add(new VaultItem { Kind = LeftoverKind.Tache, OriginalPath = name, Stored = stored });
        }
        catch
        {
            // la tâche sera supprimée sans sauvegarde
        }
    }

    public void Save()
    {
        if (IsEmpty)
        {
            return;
        }

        var e = _manifest.Entry;
        e.Items = _manifest.Items.Count;
        e.SizeBytes = _manifest.Items.Sum(i => i.Bytes);
        e.Preview = _manifest.Items.Take(6).Select(i => i.ValueName is null ? i.OriginalPath : i.OriginalPath + " » " + i.ValueName).ToList();
        JsonFileStore.Save(Path.Combine(_dir, "manifeste.json"), _manifest);
    }

    public void Discard()
    {
        try
        {
            Directory.Delete(_dir, true);
        }
        catch
        {
            // ignoré
        }
    }

    public static List<VaultEntry> List()
    {
        var list = new List<VaultEntry>();
        if (!Directory.Exists(Root))
        {
            return list;
        }

        foreach (string dir in Directory.GetDirectories(Root))
        {
            string file = Path.Combine(dir, "manifeste.json");
            if (File.Exists(file))
            {
                var m = JsonFileStore.Load<VaultManifest>(file);
                if (!string.IsNullOrEmpty(m.Entry.Id))
                {
                    list.Add(m.Entry);
                }
            }
        }

        return list.OrderByDescending(e => e.CreatedUtc).ToList();
    }

    public static CleanerRemoveResult Restore(string id, IAgentReporter report)
    {
        var r = new CleanerRemoveResult();
        string dir = Path.Combine(Root, Path.GetFileName(id));
        string file = Path.Combine(dir, "manifeste.json");
        if (!File.Exists(file))
        {
            r.Summary = "Sauvegarde introuvable.";
            return r;
        }

        var m = JsonFileStore.Load<VaultManifest>(file);
        foreach (var item in m.Items.Where(i => !i.Restored).Reverse())
        {
            var o = new RemovalOutcome { Display = Path.GetFileName(item.OriginalPath), Path = item.OriginalPath };
            try
            {
                switch (item.Kind)
                {
                    case LeftoverKind.Dossier or LeftoverKind.Fichier when item.Stored is not null:
                    {
                        string target = item.OriginalPath;
                        if (Directory.Exists(target) || File.Exists(target))
                        {
                            target += " (restauré)";
                        }

                        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                        string src = Spectre.Long(Path.Combine(dir, item.Stored));
                        if (item.IsDirectory)
                        {
                            Directory.Move(src, Spectre.Long(target));
                        }
                        else
                        {
                            File.Move(src, Spectre.Long(target));
                        }

                        break;
                    }

                    case LeftoverKind.Registre or LeftoverKind.Desinstallation or LeftoverKind.Service when item.Key is not null:
                    {
                        var (root, sub) = Faucheuse.Split(item.OriginalPath);
                        if (root is null)
                        {
                            throw new InvalidOperationException("Ruche inconnue.");
                        }

                        int slash = sub.LastIndexOf('\\');
                        using var parent = slash < 0 ? root : root.CreateSubKey(sub[..slash], true);
                        Faucheuse.ImportKey(parent, item.Key, slash < 0 ? sub : sub[(slash + 1)..]);
                        break;
                    }

                    case LeftoverKind.Demarrage or LeftoverKind.Valeur when item.Value is not null:
                    {
                        var (root, sub) = Faucheuse.Split(item.OriginalPath);
                        using var key = root?.CreateSubKey(sub, true) ?? throw new InvalidOperationException("Ruche inconnue.");
                        item.Value.Apply(key);
                        break;
                    }

                    case LeftoverKind.Tache when item.Stored is not null:
                    {
                        int code = Faucheuse.Run(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), "/Create", "/TN", item.OriginalPath, "/XML",
                            Path.Combine(dir, item.Stored), "/F");
                        if (code != 0)
                        {
                            throw new InvalidOperationException($"Planificateur : code {code}.");
                        }

                        break;
                    }
                }

                item.Restored = true;
                o.Outcome = ItemOutcome.Supprime;
                o.Detail = "Restauré.";
                r.Removed++;
            }
            catch (Exception ex)
            {
                o.Outcome = ItemOutcome.Echec;
                o.Detail = ex.Message;
                r.Failed++;
            }

            r.Items.Add(o);
        }

        m.Entry.Restored = m.Items.All(i => i.Restored);
        JsonFileStore.Save(file, m);
        r.Summary = r.Failed == 0 ? $"{r.Removed} élément(s) remis en place." : $"{r.Removed} remis en place, {r.Failed} échec(s).";
        report.Progress(1, r.Summary);
        return r;
    }

    /// <summary>Vide le Coffre (une sauvegarde, ou toutes celles qui ont expiré).</summary>
    public static (int Entries, long Bytes) Purge(string? id, bool expiredOnly)
    {
        int count = 0;
        long bytes = 0;
        foreach (var e in List())
        {
            if (id is not null && e.Id != id || expiredOnly && e.ExpiresUtc > DateTime.UtcNow)
            {
                continue;
            }

            string dir = Path.Combine(Root, e.Id);
            bool scheduled = false;
            try
            {
                Directory.Delete(Spectre.Long(dir), true);
            }
            catch
            {
                Faucheuse.TakeOwnership(Spectre.Long(dir), true);
                try
                {
                    Directory.Delete(Spectre.Long(dir), true);
                }
                catch
                {
                    scheduled = true;
                }
            }

            if (!scheduled)
            {
                count++;
                bytes += e.SizeBytes;
            }
        }

        return (count, bytes);
    }
}
