using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Rempart.Core.Util;

namespace Rempart.Service.Agents;

/// <summary>
/// Un agent qui tourne dans son propre processus : prioritÃ© basse, mode Ã©co de Windows (EcoQoS), et rattachÃ© Ã  un Â« job Â»
/// qui le tue si le service disparaÃ®t (jamais d'agent orphelin). Ã‰changes : une ligne JSON par message, dans les deux sens.
/// </summary>
internal sealed class AgentProcess : IDisposable
{
    private readonly Process _process;
    private readonly IntPtr _job;
    private readonly object _writeLock = new();
    private readonly TaskCompletionSource<int> _exited = new(TaskCreationOptions.RunContinuationsAsynchronously);

    private AgentProcess(Process process, IntPtr job)
    {
        _process = process;
        _job = job;
    }

    public int Pid => _process.Id;

    public Task<int> Exited => _exited.Task;

    public bool HasExited
    {
        get
        {
            try
            {
                return _process.HasExited;
            }
            catch
            {
                return true;
            }
        }
    }

    public double MemoryMB
    {
        get
        {
            try
            {
                _process.Refresh();
                return Math.Round(_process.PrivateMemorySize64 / 1048576.0, 1);
            }
            catch
            {
                return 0;
            }
        }
    }

    public static AgentProcess Start(string exe, IEnumerable<string> args, Action<JsonElement> onMessage, Action<string>? onError = null,
        bool idle = false, long memoryLimitMB = 0)
    {
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            StandardInputEncoding = new UTF8Encoding(false),
            WorkingDirectory = AppContext.BaseDirectory
        };
        foreach (string a in args)
        {
            psi.ArgumentList.Add(a);
        }

        // Un agent ne doit jamais hÃ©riter des rÃ©glages de dÃ©bogage du service.
        psi.Environment.Remove("DOTNET_STARTUP_HOOKS");
        psi.Environment["DOTNET_gcServer"] = "0";
        psi.Environment["DOTNET_GCHeapHardLimitPercent"] = "0";
        psi.Environment["DOTNET_TieredPGO"] = "0";

        var process = new Process { StartInfo = psi, EnableRaisingEvents = true };
        if (!process.Start())
        {
            throw new InvalidOperationException("DÃ©marrage refusÃ©");
        }

        IntPtr job = CreateKillJob(memoryLimitMB);
        if (job != IntPtr.Zero && !AssignProcessToJobObject(job, process.Handle))
        {
            CloseHandle(job);
            job = IntPtr.Zero;
        }

        try
        {
            process.PriorityClass = idle ? ProcessPriorityClass.Idle : ProcessPriorityClass.BelowNormal;
        }
        catch
        {
            // processus dÃ©jÃ  terminÃ©
        }

        EnableEcoQos(process.Handle);
        var agent = new AgentProcess(process, job);
        process.Exited += (_, _) =>
        {
            int code = -1;
            try
            {
                code = process.ExitCode;
            }
            catch
            {
                // ignorÃ©
            }

            agent._exited.TrySetResult(code);
        };
        if (process.HasExited)
        {
            agent._exited.TrySetResult(process.ExitCode);
        }

        _ = Task.Run(async () =>
        {
            try
            {
                string? line;
                while ((line = await process.StandardOutput.ReadLineAsync().ConfigureAwait(false)) is not null)
                {
                    if (line.Length == 0 || line[0] != '{')
                    {
                        continue;
                    }

                    try
                    {
                        using var doc = JsonDocument.Parse(line);
                        onMessage(doc.RootElement.Clone());
                    }
                    catch (JsonException)
                    {
                        // ligne illisible : ignorÃ©e
                    }
                    catch (Exception ex)
                    {
                        onError?.Invoke("Message d'agent non traitÃ© : " + ex.Message);
                    }
                }
            }
            catch (Exception ex)
            {
                onError?.Invoke("Lecture de l'agent interrompue : " + ex.Message);
            }
        });
        _ = Task.Run(async () =>
        {
            try
            {
                string? line;
                while ((line = await process.StandardError.ReadLineAsync().ConfigureAwait(false)) is not null)
                {
                    if (line.Length > 0)
                    {
                        onError?.Invoke(line);
                    }
                }
            }
            catch
            {
                // flux fermÃ©
            }
        });
        return agent;
    }

    public bool Send(object message)
    {
        try
        {
            string json = JsonSerializer.Serialize(message, Rempart.Core.Ipc.IpcProtocol.Json);
            lock (_writeLock)
            {
                _process.StandardInput.WriteLine(json.Replace('\n', ' ').Replace('\r', ' '));
                _process.StandardInput.Flush();
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Confie un travail, puis le contenu de fichier joint : des lignes courtes, une seule en mémoire à la fois.</summary>
    public bool SendJob(JsonElement input, Func<Stream?>? open, CancellationToken ct = default)
    {
        if (open is null)
        {
            return Send(new { t = "job", data = input });
        }

        using var source = open();
        if (source is null || !Send(new { t = "job", data = input, payload = true }))
        {
            return false;
        }

        byte[] bytes = new byte[AgentPayload.Chunk];
        char[] text = new char[AgentPayload.Chunk / 3 * 4 + 4];
        int sent = 0, read;
        while (sent < AgentPayload.Limit && !ct.IsCancellationRequested &&
               (read = source.ReadAtLeast(bytes.AsSpan(0, Math.Min(bytes.Length, AgentPayload.Limit - sent)), 1, throwOnEndOfStream: false)) > 0)
        {
            Convert.TryToBase64Chars(bytes.AsSpan(0, read), text, out int written);
            try
            {
                lock (_writeLock)
                {
                    var agent = _process.StandardInput;
                    agent.Write("{\"t\":\"chunk\",\"d\":\"");
                    agent.Write(text, 0, written);
                    agent.WriteLine("\"}");
                }
            }
            catch (Exception ex) when (ex is IOException or InvalidOperationException)
            {
                return false; // l'agent s'est arrêté
            }

            sent += read;
        }

        return Send(new { t = "end" });
    }

    public void Kill()
    {
        try
        {
            if (!_process.HasExited)
            {
                _process.Kill(entireProcessTree: true);
            }
        }
        catch
        {
            // dÃ©jÃ  terminÃ©
        }
    }

    public void Dispose()
    {
        Kill();
        if (_job != IntPtr.Zero)
        {
            CloseHandle(_job);
        }

        _process.Dispose();
    }

    // ------------------------------------------------------------------ Job et EcoQoS

    private static IntPtr CreateKillJob(long memoryLimitMB)
    {
        IntPtr job = CreateJobObjectW(IntPtr.Zero, null);
        if (job == IntPtr.Zero)
        {
            return IntPtr.Zero;
        }

        var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        if (memoryLimitMB > 0)
        {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            info.ProcessMemoryLimit = (UIntPtr)(ulong)(memoryLimitMB * 1024 * 1024);
        }

        int size = Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        IntPtr ptr = Marshal.AllocHGlobal(size);
        try
        {
            Marshal.StructureToPtr(info, ptr, false);
            SetInformationJobObject(job, 9 /* JobObjectExtendedLimitInformation */, ptr, (uint)size);
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }

        return job;
    }

    /// <summary>Mode Ã©co (Windows 11) : l'agent tourne sur les cÅ“urs Ã©conomes, Ã  frÃ©quence rÃ©duite. Le Gestionnaire des tÃ¢ches affiche la feuille verte.</summary>
    private static void EnableEcoQos(IntPtr process)
    {
        try
        {
            var state = new PROCESS_POWER_THROTTLING_STATE { Version = 1, ControlMask = 1, StateMask = 1 };
            SetProcessInformation(process, 4 /* ProcessPowerThrottling */, ref state, (uint)Marshal.SizeOf<PROCESS_POWER_THROTTLING_STATE>());
        }
        catch
        {
            // Windows trop ancien : sans importance
        }
    }

    private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000;
    private const uint JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x400;
    private const uint JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x100;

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
    private struct PROCESS_POWER_THROTTLING_STATE
    {
        public uint Version;
        public uint ControlMask;
        public uint StateMask;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateJobObjectW(IntPtr attributes, string? name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(IntPtr job, int infoClass, IntPtr info, uint length);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetProcessInformation(IntPtr process, int infoClass, ref PROCESS_POWER_THROTTLING_STATE info, uint size);
}

