using System.Net;
using System.Net.Sockets;
using Rempart.Core.Models;
using Rempart.Core.Util;

namespace Rempart.Service.Network;

/// <summary>
/// Programmes de sécurité dont le trafic ne doit jamais être coupé par un tiers. Des outils malveillants (famille
/// « EDR silencer ») posent des filtres Windows qui isolent l'antivirus d'Internet sans l'arrêter : plus de mises à jour,
/// plus d'alertes envoyées. Seuls les EMPLACEMENTS légitimes comptent : un faux « MsMpEng.exe » dans Téléchargements n'est
/// pas protégé (et Rempart peut très bien l'avoir lui-même coupé).
/// </summary>
internal static class SecurityTraffic
{
    private static readonly HashSet<string> Names = new(StringComparer.OrdinalIgnoreCase)
    {
        // Rempart
        "Rempart.exe", "Rempart.Service.exe", "RempartSentinelles.exe", "RempartLymphe.exe", "RempartNettoyeurs.exe",
        // Microsoft Defender et Defender for Endpoint
        "MsMpEng.exe", "NisSrv.exe", "MpCmdRun.exe", "MpDefenderCoreService.exe", "MsSense.exe", "SenseIR.exe", "SenseNdr.exe",
        "SenseCncProxy.exe", "SenseSampleUploader.exe", "SenseTVM.exe", "SecurityHealthService.exe", "smartscreen.exe",
        // Autres antivirus et EDR courants
        "CSFalconService.exe", "CSFalconContainer.exe", "SentinelAgent.exe", "SentinelServiceHost.exe", "SentinelUI.exe", "elastic-agent.exe",
        "elastic-endpoint.exe", "xagt.exe", "TaniumClient.exe", "CylanceSvc.exe", "cb.exe", "RepMgr.exe", "SophosHealth.exe", "SophosFileScanner.exe",
        "SEDService.exe", "ekrn.exe", "egui.exe", "avp.exe", "avpui.exe", "bdagent.exe", "vsserv.exe", "bdservicehost.exe", "AvastSvc.exe",
        "AVGSvc.exe", "mbamservice.exe", "MBAMService.exe", "NortonSecurity.exe", "ns.exe", "mcshield.exe", "McAfeeAgent.exe", "WRSA.exe",
        "PSANHost.exe", "ntrtscan.exe", "TmCCSF.exe", "fortitray.exe", "FortiEDR.exe", "EPSecurityService.exe", "QHActiveDefense.exe"
    };

    private static readonly string[] Roots =
    {
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Windows Defender"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Windows Defender Advanced Threat Protection"),
        Environment.GetFolderPath(Environment.SpecialFolder.Windows)
    };

    public static bool IsProtected(string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return false;
        }

        string name = Path.GetFileName(path);
        if (!Names.Contains(name))
        {
            // Les agents de Rempart (RempartDendra.exe, RempartFaucheuse.exe…) : seulement dans le dossier d'installation.
            return name.StartsWith("Rempart", StringComparison.OrdinalIgnoreCase) && name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
                   path.StartsWith(RempartPaths.InstallDirectory + "\\", StringComparison.OrdinalIgnoreCase);
        }

        return path.StartsWith(RempartPaths.InstallDirectory + "\\", StringComparison.OrdinalIgnoreCase) ||
               Roots.Any(r => r.Length > 3 && path.StartsWith(r + "\\", StringComparison.OrdinalIgnoreCase));
    }
}

/// <summary>
/// Repère les balayages de ports : une même adresse qui frappe à beaucoup de portes différentes en peu de temps.
/// C'est la première étape de presque toutes les intrusions par le réseau (recherche d'un service vulnérable).
/// </summary>
internal sealed class ScanDetector
{
    public const int Threshold = 20;
    private static readonly TimeSpan Window = TimeSpan.FromSeconds(60);

    private readonly object _lock = new();
    private readonly Dictionary<string, (Queue<(int Port, DateTime At)> Hits, bool Flagged)> _sources = new();
    private DateTime _pruned = DateTime.MinValue;

    /// <summary>Adresses jamais visées (box, serveurs de noms) : une erreur de jugement couperait tout le réseau.</summary>
    public Func<IPAddress, bool> Exempt { get; set; } = _ => false;

    /// <summary>Vrai la PREMIÈRE fois que cette adresse dépasse le seuil (une seule riposte par balayage).</summary>
    public bool Note(IPAddress remote, int localPort, DateTime now, out int distinct)
    {
        distinct = 0;
        if (IPAddress.IsLoopback(remote) || IsMulticastOrBroadcast(remote) || remote.Equals(IPAddress.Any) || remote.Equals(IPAddress.IPv6Any) || Exempt(remote))
        {
            return false;
        }

        lock (_lock)
        {
            if (now - _pruned > TimeSpan.FromMinutes(2) || _sources.Count > 4096)
            {
                _pruned = now;
                foreach (string key in _sources.Where(s => s.Value.Hits.Count == 0 || now - s.Value.Hits.Last().At > Window).Select(s => s.Key).ToList())
                {
                    _sources.Remove(key);
                }
            }

            string ip = remote.ToString();
            if (!_sources.TryGetValue(ip, out var entry))
            {
                entry = (new Queue<(int, DateTime)>(), false);
            }

            entry.Hits.Enqueue((localPort, now));
            while (entry.Hits.Count > 0 && now - entry.Hits.Peek().At > Window)
            {
                entry.Hits.Dequeue();
            }

            while (entry.Hits.Count > 400)
            {
                entry.Hits.Dequeue();
            }

            distinct = entry.Hits.Select(h => h.Port).Distinct().Count();
            bool fire = !entry.Flagged && distinct >= Threshold;
            _sources[ip] = (entry.Hits, entry.Flagged || fire);
            return fire;
        }
    }

    private static bool IsMulticastOrBroadcast(IPAddress ip)
    {
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return ip.IsIPv6Multicast;
        }

        byte[] b = ip.GetAddressBytes();
        return b[0] >= 224 || b[3] == 255;
    }
}
