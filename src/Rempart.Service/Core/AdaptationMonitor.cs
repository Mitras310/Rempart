using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;
using Rempart.Core.Engine.Adapting;
using Rempart.Service.Native;
using Rempart.Service.Sentinels;

namespace Rempart.Service.Core;

/// <summary>
/// Cerveau « Adaptation » côté service : mesure la configuration et la charge du PC, reçoit les moments à risque de
/// « Vigilance », et tient à jour les consignes du travail de fond (voir <see cref="Adaptation"/>). Il ne regarde que des
/// compteurs de Windows (processeur, mémoire, batterie) et un oui/non « une application est en plein écran ».
/// </summary>
internal sealed class AdaptationMonitor : IDisposable
{
    private readonly Func<bool> _enabled;
    private readonly Func<DateTime> _lastRiskUtc;
    private readonly Func<int?> _sentinelsPid;
    private readonly ILogger _log;
    private Timer? _timer;
    private PcProfile _profile;
    private DateTime _profileUtc = DateTime.UtcNow;
    private volatile AdaptationPlan _plan;
    private long _fullScreenUntil;
    private (long Idle, long Total) _cpu = SentinelNative.CpuTimes();
    private TimeSpan _own;
    private int? _ownPid;
    private long _measuredTick = Environment.TickCount64;
    private double _otherCpu = 50; // le PC vient de démarrer : pas encore au calme
    private DateTime _busyUtc = DateTime.UtcNow;
    private int _measuring;

    public AdaptationMonitor(Func<bool> enabled, Func<DateTime> lastRiskUtc, Func<int?> sentinelsPid, ILogger log)
    {
        (_enabled, _lastRiskUtc, _sentinelsPid, _log) = (enabled, lastRiskUtc, sentinelsPid, log);
        _profile = ReadProfile();
        _plan = Adaptation.Decide(_profile, new PcMoment(FreeMemoryMB()));
    }

    /// <summary>Consignes du moment ; null si l'utilisateur a éteint ce cerveau (rythme fixe, comme avant).</summary>
    public AdaptationPlan? Plan => _enabled() ? _plan : null;

    public AdaptationInfo? Info => Plan is { } plan
        ? new AdaptationInfo
        {
            Power = _profile.Power, Threads = _profile.Threads, MemoryMB = _profile.MemoryMB, Disk = _profile.Disk, Rhythm = plan.Rhythm, Reason = plan.Reason
        }
        : null;

    public void Start()
    {
        _log.LogInformation("Adaptation : {Power} ({Threads} processeurs logiques, {Memory} Mo de mémoire, disque {Disk})",
            _profile.Power, _profile.Threads, _profile.MemoryMB, _profile.Disk);
        _timer = new Timer(_ => Measure(), null, 2000, 2000);
    }

    /// <summary>
    /// L'interface signale une application en plein écran. Valable 40 secondes : si l'interface disparaît, le rythme normal revient.
    /// </summary>
    public void Presence(bool fullScreen) => Interlocked.Exchange(ref _fullScreenUntil, fullScreen ? Environment.TickCount64 + 40_000 : 0);

    private void Measure()
    {
        if (Interlocked.Exchange(ref _measuring, 1) != 0)
        {
            return;
        }

        try
        {
            MeasureCpu();
            var now = DateTime.UtcNow;
            if (_otherCpu >= Adaptation.CalmCpu)
            {
                _busyUtc = now;
            }

            if (now - _profileUtc > TimeSpan.FromHours(6))
            {
                (_profile, _profileUtc) = (ReadProfile(), now); // barrette ajoutée, disque remplacé : sans redémarrer Rempart
            }

            var (battery, saver) = SentinelNative.Power();
            var plan = Adaptation.Decide(_profile, new PcMoment(FreeMemoryMB(), _otherCpu, now - _busyUtc, battery, saver,
                Environment.TickCount64 < Interlocked.Read(ref _fullScreenUntil), now - _lastRiskUtc() < Adaptation.RiskWindow, _plan.Tight));
            if (plan.Rhythm != _plan.Rhythm && _enabled())
            {
                _log.LogInformation("Adaptation : {Reason} ({Detail})", plan.Reason, MemoryDetail());
            }

            _plan = plan;
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Adaptation : mesure impossible");
        }
        finally
        {
            Volatile.Write(ref _measuring, 0);
        }
    }

    /// <summary>Processeur pris par les autres programmes : total, moins le service et les sentinelles.</summary>
    private void MeasureCpu()
    {
        var cpu = SentinelNative.CpuTimes();
        long tick = Environment.TickCount64;
        int? pid = _sentinelsPid();
        var own = OwnTime(pid);
        double seconds = (tick - _measuredTick) / 1000.0;
        long total = cpu.Total - _cpu.Total;
        if (pid == _ownPid && total > 0 && seconds > 0.5)
        {
            double busy = 100.0 * (1 - (double)(cpu.Idle - _cpu.Idle) / total);
            double mine = 100.0 * (own - _own).TotalSeconds / (seconds * _profile.Threads);
            _otherCpu = _otherCpu * 0.6 + Math.Clamp(busy - mine, 0, 100) * 0.4; // lissé : un pic bref ne change pas le rythme
        }

        (_cpu, _own, _ownPid, _measuredTick) = (cpu, own, pid, tick);
    }

    private static TimeSpan OwnTime(int? sentinels)
    {
        using var self = Process.GetCurrentProcess();
        var time = self.TotalProcessorTime;
        if (sentinels is { } pid)
        {
            try
            {
                using var agent = Process.GetProcessById(pid);
                time += agent.TotalProcessorTime;
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                // arrêté entre-temps
            }
        }

        return time;
    }

    internal static PcProfile ReadProfile()
    {
        return new PcProfile(Environment.ProcessorCount, (int)(SystemInfoNative.Memory().TotalPhys >> 20), DiskOf(Environment.GetFolderPath(Environment.SpecialFolder.Windows)), SentinelNative.HasBattery());
    }

    private static int FreeMemoryMB() => (int)(SystemInfoNative.Memory().AvailPhys >> 20);

    /// <summary>Mémoire libre, part de Rempart et plus gros programme du moment : sans cela, le journal dit que le PC est plein, pas par qui.</summary>
    private static string MemoryDetail()
    {
        long own = 0, top = 0;
        string biggest = "";
        foreach (var process in System.Diagnostics.Process.GetProcesses())
        {
            using (process)
            {
                try
                {
                    long size = process.WorkingSet64;
                    if (process.ProcessName.StartsWith("Rempart", StringComparison.OrdinalIgnoreCase))
                    {
                        own += size;
                    }
                    else if (size > top)
                    {
                        (top, biggest) = (size, process.ProcessName);
                    }
                }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
                {
                    // terminé entre-temps
                }
            }
        }

        return $"{FreeMemoryMB()} Mo libres, Rempart {own >> 20} Mo, {biggest} {top >> 20} Mo";
    }

    // ------------------------------------------------------------------ Type de disque

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<char, DiskKind> Disks = new();

    /// <summary>Disque mécanique (une tête de lecture à déplacer) ou SSD ? Demandé à Windows, sans rien lire sur le disque.</summary>
    public static DiskKind DiskOf(string path) =>
        path.Length >= 2 && path[1] == ':' && char.IsAsciiLetter(path[0]) ? Disks.GetOrAdd(char.ToUpperInvariant(path[0]), ReadDisk) : DiskKind.Inconnu;

    private static DiskKind ReadDisk(char letter)
    {
        using var volume = CreateFileW($@"\\.\{letter}:", 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (volume.IsInvalid)
        {
            return DiskKind.Inconnu;
        }

        var query = new PropertyQuery { PropertyId = 7 }; // StorageDeviceSeekPenaltyProperty
        return DeviceIoControl(volume, 0x2D1400, ref query, Marshal.SizeOf<PropertyQuery>(), out var answer, Marshal.SizeOf<SeekPenalty>(), out int returned, IntPtr.Zero) &&
               returned >= 9
            ? answer.Incurs != 0 ? DiskKind.Mecanique : DiskKind.Ssd
            : DiskKind.Inconnu;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PropertyQuery
    {
        public int PropertyId;
        public int QueryType;
        public byte Additional;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SeekPenalty
    {
        public int Version;
        public int Size;
        public byte Incurs;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(SafeFileHandle device, uint code, ref PropertyQuery input, int inputSize, out SeekPenalty output, int outputSize,
        out int returned, IntPtr overlapped);

    public void Dispose() => _timer?.Dispose();
}
