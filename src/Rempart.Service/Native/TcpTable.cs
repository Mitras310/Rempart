using System.Net;
using System.Runtime.InteropServices;

namespace Rempart.Service.Native;

public readonly record struct TcpConnection(int Pid, IPAddress LocalAddress, int LocalPort, IPAddress RemoteAddress, int RemotePort, int State, bool IsV6)
{
    public string StateName => State switch
    {
        1 => "Fermé",
        2 => "Écoute",
        3 => "SYN envoyé",
        4 => "SYN reçu",
        5 => "Établie",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "Fermeture",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "?"
    };
}

/// <summary>Table TCP du système avec le processus propriétaire (IP Helper, ne nécessite pas de droits admin).</summary>
internal static class TcpTable
{
    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const int UDP_TABLE_OWNER_PID = 1;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(IntPtr pUdpTable, ref int pdwSize, [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf, int tableClass, uint reserved);

    [DllImport("iphlpapi.dll")]
    private static extern uint SetTcpEntry(uint[] row);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf, int tableClass, uint reserved);

    private const int SynSent = 3;

    public static List<TcpConnection> GetConnections()
    {
        var list = new List<TcpConnection>();
        Read(AF_INET, list);
        Read(AF_INET6, list);
        return list;
    }

    /// <summary>Connexions demandées et encore sans réponse : Windows ne les annonce nulle part ailleurs tant qu'elles n'aboutissent pas.</summary>
    public static List<TcpConnection> GetAttempts()
    {
        var list = new List<TcpConnection>();
        Read(AF_INET, list, SynSent);
        Read(AF_INET6, list, SynSent);
        return list;
    }

    private static void Read(int family, List<TcpConnection> list, int only = 0)
    {
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, TCP_TABLE_OWNER_PID_ALL, 0);
        if (size <= 0)
        {
            return;
        }

        for (int attempt = 0; attempt < 3; attempt++)
        {
            size += 4096;
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                uint result = GetExtendedTcpTable(buffer, ref size, false, family, TCP_TABLE_OWNER_PID_ALL, 0);
                if (result == 122)
                {
                    continue; // ERROR_INSUFFICIENT_BUFFER
                }

                if (result != 0)
                {
                    return;
                }

                int count = Marshal.ReadInt32(buffer);
                IntPtr row = buffer + 4;
                if (family == AF_INET)
                {
                    // MIB_TCPROW_OWNER_PID : state, localAddr, localPort, remoteAddr, remotePort, owningPid (6 x DWORD)
                    for (int i = 0; i < count; i++)
                    {
                        int state = Marshal.ReadInt32(row);
                        if (only != 0 && state != only)
                        {
                            row += 24;
                            continue;
                        }

                        uint localAddr = (uint)Marshal.ReadInt32(row, 4);
                        int localPort = PortFromNetwork(Marshal.ReadInt32(row, 8));
                        uint remoteAddr = (uint)Marshal.ReadInt32(row, 12);
                        int remotePort = PortFromNetwork(Marshal.ReadInt32(row, 16));
                        int pid = Marshal.ReadInt32(row, 20);
                        list.Add(new TcpConnection(pid, new IPAddress(localAddr), localPort, new IPAddress(remoteAddr), remotePort, state, false));
                        row += 24;
                    }
                }
                else
                {
                    // MIB_TCP6ROW_OWNER_PID : localAddr[16], localScopeId, localPort, remoteAddr[16], remoteScopeId, remotePort, state, owningPid
                    for (int i = 0; i < count; i++)
                    {
                        int state = Marshal.ReadInt32(row, 48);
                        if (only != 0 && state != only)
                        {
                            row += 56;
                            continue;
                        }

                        byte[] local = new byte[16];
                        Marshal.Copy(row, local, 0, 16);
                        int localPort = PortFromNetwork(Marshal.ReadInt32(row, 20));
                        byte[] remote = new byte[16];
                        Marshal.Copy(row + 24, remote, 0, 16);
                        int remotePort = PortFromNetwork(Marshal.ReadInt32(row, 44));
                        int pid = Marshal.ReadInt32(row, 52);
                        list.Add(new TcpConnection(pid, new IPAddress(local), localPort, new IPAddress(remote), remotePort, state, true));
                        row += 56;
                    }
                }

                return;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    /// <summary>Ports UDP ouverts (PID, adresse, port).</summary>
    public static List<TcpConnection> GetUdpEndpoints()
    {
        var list = new List<TcpConnection>();
        foreach (int family in new[] { AF_INET, AF_INET6 })
        {
            int size = 0;
            GetExtendedUdpTable(IntPtr.Zero, ref size, false, family, UDP_TABLE_OWNER_PID, 0);
            for (int attempt = 0; attempt < 3 && size > 0; attempt++)
            {
                size += 4096;
                IntPtr buffer = Marshal.AllocHGlobal(size);
                try
                {
                    uint result = GetExtendedUdpTable(buffer, ref size, false, family, UDP_TABLE_OWNER_PID, 0);
                    if (result == 122)
                    {
                        continue;
                    }

                    if (result != 0)
                    {
                        break;
                    }

                    int count = Marshal.ReadInt32(buffer);
                    IntPtr row = buffer + 4;
                    for (int i = 0; i < count; i++)
                    {
                        if (family == AF_INET)
                        {
                            // MIB_UDPROW_OWNER_PID : localAddr, localPort, owningPid
                            list.Add(new TcpConnection(Marshal.ReadInt32(row, 8), new IPAddress((uint)Marshal.ReadInt32(row)), PortFromNetwork(Marshal.ReadInt32(row, 4)), IPAddress.Any, 0, 0, false));
                            row += 12;
                        }
                        else
                        {
                            // MIB_UDP6ROW_OWNER_PID : localAddr[16], scopeId, localPort, owningPid
                            byte[] local = new byte[16];
                            Marshal.Copy(row, local, 0, 16);
                            list.Add(new TcpConnection(Marshal.ReadInt32(row, 24), new IPAddress(local), PortFromNetwork(Marshal.ReadInt32(row, 20)), IPAddress.IPv6Any, 0, 0, true));
                            row += 28;
                        }
                    }

                    break;
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
        }

        return list;
    }

    /// <summary>Coupe une connexion IPv4 établie (Windows n'offre pas l'équivalent en IPv6).</summary>
    public static bool Close(IPAddress local, int localPort, IPAddress remote, int remotePort)
    {
        if (local.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || remote.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            return false;
        }

        // MIB_TCPROW : state (12 = DELETE_TCB), localAddr, localPort, remoteAddr, remotePort (ordre réseau)
        var row = new uint[] { 12, BitConverter.ToUInt32(local.GetAddressBytes()), NetworkPort(localPort), BitConverter.ToUInt32(remote.GetAddressBytes()), NetworkPort(remotePort) };
        return SetTcpEntry(row) == 0;
    }

    private static uint NetworkPort(int port) => (uint)(((port & 0xFF) << 8) | ((port >> 8) & 0xFF));

    private static int PortFromNetwork(int value) => ((value & 0xFF) << 8) | ((value >> 8) & 0xFF);
}
