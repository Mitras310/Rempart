using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Rempart.Core.Engine.Scripts;

namespace Rempart.Service.Core;

/// <summary>
/// Programme isolé du bac à sable des scripts (« Rempart.Service.exe --script-emulate ») : le script n'est jamais exécuté
/// dans le service. Le programme isolé reçoit le texte sur son entrée, renvoie ce qu'il a vu sur sa sortie, et vit dans
/// un « job » Windows qui l'empêche de lancer le moindre programme, limite sa mémoire, et le tue s'il dépasse son temps ou
/// si Rempart s'arrête. L'interpréteur (Jint) est du code .NET sans aucun objet du système exposé : pas de fichier, pas de
/// réseau, pas de registre — seulement les imitations de <see cref="ScriptEmulator"/>.
/// </summary>
internal static class ScriptSandbox
{
    private const int MemoryLimitMB = 768;

    /// <summary>
    /// Temps donné au programme isolé. Il se compte en travail réellement fait : sur un PC surchargé (démarrage, gros téléchargement),
    /// un programme peut attendre son tour plusieurs secondes sans avoir rien exécuté. <see cref="Patience"/> borne l'attente.
    /// </summary>
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(12), Work = TimeSpan.FromSeconds(8), Patience = TimeSpan.FromSeconds(30);
    private static readonly SemaphoreSlim Slots = new(2, 2);

    /// <summary>Branche le bac à sable sur le moteur d'analyse (service et outils en ligne de commande).</summary>
    public static void Install()
    {
        string? exe = Environment.ProcessPath;
        if (exe is null || !File.Exists(exe) || !OperatingSystem.IsWindows())
        {
            return;
        }

        ScriptEmulator.IsolatedRunner = (request, ct) => Run(exe, request, ct);
    }

    private static EmulationReport? Run(string exe, EmulationRequest request, CancellationToken ct)
    {
        // Moteur retiré par un autre antivirus : le programme isolé planterait à chaque essai (toutes les 20 s le 27/12/2026, avec une alerte à chaque fois).
        if (!CanStart(exe) || !Slots.Wait(TimeSpan.FromSeconds(20), ct))
        {
            return null;
        }

        IntPtr job = IntPtr.Zero;
        Process? process = null;
        try
        {
            var psi = new ProcessStartInfo(exe, "--script-emulate")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = new UTF8Encoding(false),
                StandardInputEncoding = new UTF8Encoding(false),
                WorkingDirectory = Path.GetTempPath()
            };
            psi.Environment["DOTNET_gcServer"] = "0";
            psi.Environment["DOTNET_TieredPGO"] = "0";
            process = Process.Start(psi);
            if (process is null)
            {
                return null;
            }

            job = CreateSandboxJob();
            if (job != IntPtr.Zero && !AssignProcessToJobObject(job, process.Handle))
            {
                // Sans job, pas d'exécution : le programme isolé n'a encore rien lu.
                TryKill(process);
                return null;
            }

            try
            {
                process.PriorityClass = ProcessPriorityClass.BelowNormal;
            }
            catch (InvalidOperationException)
            {
                // déjà terminé
            }

            long started = System.Diagnostics.Stopwatch.GetTimestamp();
            var output = process.StandardOutput.ReadToEndAsync(ct);
            _ = process.StandardError.ReadToEndAsync(ct);
            process.StandardInput.Write(JsonSerializer.Serialize(request));
            process.StandardInput.Close();
            TimeSpan Worked()
            {
                try
                {
                    return process.TotalProcessorTime;
                }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException)
                {
                    return TimeSpan.MaxValue; // illisible : compté comme du travail, pour ne jamais attendre sans raison
                }
            }

            for (var wait = Deadline; !output.Wait((int)wait.TotalMilliseconds, ct); wait = TimeSpan.FromSeconds(1))
            {
                bool starved = Worked() < Work;
                if (starved && System.Diagnostics.Stopwatch.GetElapsedTime(started) < Patience)
                {
                    continue;
                }

                TryKill(process);
                return new EmulationReport { TimedOut = true, Hurried = starved, Error = "bac à sable arrêté (délai dépassé)" };
            }

            process.WaitForExit(2_000);
            var lasted = System.Diagnostics.Stopwatch.GetElapsedTime(started);
            string json = output.Result;
            if (string.IsNullOrWhiteSpace(json))
            {
                return new EmulationReport { Crashed = true, Error = "bac à sable arrêté brutalement" };
            }

            var report = JsonSerializer.Deserialize<EmulationReport>(json) ?? new EmulationReport { Crashed = true };
            report.Hurried = report.TimedOut && Worked() < lasted / 2; // arrêté par sa limite de temps sans avoir eu le processeur
            return report;
        }
        catch (OperationCanceledException)
        {
            if (process is not null)
            {
                TryKill(process);
            }

            throw;
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or JsonException or System.ComponentModel.Win32Exception
                                       or AggregateException)
        {
            if (process is not null)
            {
                TryKill(process);
            }

            return null;
        }
        finally
        {
            process?.Dispose();
            if (job != IntPtr.Zero)
            {
                CloseHandle(job); // tue le programme isolé s'il vit encore (KILL_ON_JOB_CLOSE)
            }

            Slots.Release();
        }
    }

    /// <summary>Le programme isolé a besoin du moteur, à côté de lui (vrai si ce programme n'est pas rangé de cette façon : à lui d'essayer).</summary>
    internal static bool CanStart(string exe)
    {
        string service = Path.ChangeExtension(exe, ".dll");
        return !File.Exists(service) || File.Exists(Path.Combine(Path.GetDirectoryName(exe)!, "Rempart.Core.dll"));
    }

    private static void TryKill(Process process)
    {
        try
        {
            process.Kill(entireProcessTree: true);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException)
        {
            // déjà terminé
        }
    }

    // ------------------------------------------------------------------ Job : un seul processus, mémoire bornée, tué à la fermeture

    private static IntPtr CreateSandboxJob()
    {
        IntPtr job = CreateJobObjectW(IntPtr.Zero, null);
        if (job == IntPtr.Zero)
        {
            return IntPtr.Zero;
        }

        var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION |
                                                JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.BasicLimitInformation.ActiveProcessLimit = 1;
        info.ProcessMemoryLimit = (UIntPtr)(ulong)(MemoryLimitMB * 1024L * 1024L);

        int size = Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        IntPtr ptr = Marshal.AllocHGlobal(size);
        try
        {
            Marshal.StructureToPtr(info, ptr, false);
            if (!SetInformationJobObject(job, 9 /* JobObjectExtendedLimitInformation */, ptr, (uint)size))
            {
                CloseHandle(job);
                return IntPtr.Zero;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }

        var ui = new JOBOBJECT_BASIC_UI_RESTRICTIONS { UIRestrictionsClass = JOB_OBJECT_UILIMIT_ALL };
        int uiSize = Marshal.SizeOf<JOBOBJECT_BASIC_UI_RESTRICTIONS>();
        IntPtr uiPtr = Marshal.AllocHGlobal(uiSize);
        try
        {
            Marshal.StructureToPtr(ui, uiPtr, false);
            SetInformationJobObject(job, 4 /* JobObjectBasicUIRestrictions */, uiPtr, (uint)uiSize);
        }
        finally
        {
            Marshal.FreeHGlobal(uiPtr);
        }

        return job;
    }

    private const uint JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x8;
    private const uint JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x100;
    private const uint JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x400;
    private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000;
    private const uint JOB_OBJECT_UILIMIT_ALL = 0xFF;

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_UI_RESTRICTIONS
    {
        public uint UIRestrictionsClass;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateJobObjectW(IntPtr attributes, string? name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(IntPtr job, int infoClass, IntPtr info, uint length);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
}
