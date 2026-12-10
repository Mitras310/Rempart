using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Rempart.Service.Cleaner;

/// <summary>
/// Points de restauration du système (API officielle SRSetRestorePointW), créés avant un retrait risqué (Edge, composant partagé…).
/// Windows ignore d'ordinaire une demande si un point a moins de 24 h : le réglage de fréquence est mis à zéro le temps de l'appel, puis remis.
/// </summary>
internal static class RestorePoints
{
    private const int BeginSystemChange = 100;
    private const int EndSystemChange = 101;
    private const int ApplicationUninstall = 1;
    private const int CancelledOperation = 13;
    private const string SettingsKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore";
    private const string Frequency = "SystemRestorePointCreationFrequency";

    public static (bool Ok, long Sequence, string Text) Begin(string description)
    {
        object? previous = null;
        bool changed = false;
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(SettingsKey, true);
            if (k is not null)
            {
                previous = k.GetValue(Frequency);
                k.SetValue(Frequency, 0, RegistryValueKind.DWord);
                changed = true;
            }
        }
        catch
        {
            // sans droit d'écriture : Windows décidera seul
        }

        try
        {
            var info = new RestorePointInfo
            {
                EventType = BeginSystemChange,
                RestorePointType = ApplicationUninstall,
                Description = description.Length > 255 ? description[..255] : description
            };
            bool ok = SRSetRestorePointW(ref info, out var status);
            if (ok && status.Status == 0)
            {
                return (true, status.SequenceNumber, $"Point de restauration créé le {DateTime.Now:d MMMM 'à' HH:mm}.");
            }

            int code = status.Status != 0 ? status.Status : Marshal.GetLastWin32Error();
            return (false, -1, code switch
            {
                1058 => "La Protection du système est désactivée sur ce PC : Windows ne peut pas créer de point de restauration.",
                112 => "Il n'y a pas assez de place sur le disque pour un point de restauration.",
                5 => "Windows a refusé de créer le point de restauration (droits insuffisants).",
                _ => $"Windows n'a pas pu créer de point de restauration (code {code})."
            });
        }
        catch (Exception ex)
        {
            return (false, -1, "Windows n'a pas pu créer de point de restauration : " + ex.Message);
        }
        finally
        {
            if (changed)
            {
                try
                {
                    using var k = Registry.LocalMachine.OpenSubKey(SettingsKey, true);
                    if (previous is null)
                    {
                        k?.DeleteValue(Frequency, false);
                    }
                    else
                    {
                        k?.SetValue(Frequency, previous, RegistryValueKind.DWord);
                    }
                }
                catch
                {
                    // réglage laissé à zéro : sans conséquence
                }
            }
        }
    }

    /// <summary>Clôt le point ouvert par Begin ; « cancel » le retire (rien n'a été modifié).</summary>
    public static void End(long sequence, bool cancel = false)
    {
        try
        {
            var info = new RestorePointInfo
            {
                EventType = EndSystemChange,
                RestorePointType = cancel ? CancelledOperation : ApplicationUninstall,
                SequenceNumber = sequence,
                Description = ""
            };
            SRSetRestorePointW(ref info, out _);
        }
        catch
        {
            // Windows clôt seul les points restés ouverts
        }
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1, CharSet = CharSet.Unicode)]
    private struct RestorePointInfo
    {
        public int EventType;
        public int RestorePointType;
        public long SequenceNumber;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string Description;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct StateManagerStatus
    {
        public int Status;
        public long SequenceNumber;
    }

    [DllImport("srclient.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SRSetRestorePointW(ref RestorePointInfo info, out StateManagerStatus status);
}
