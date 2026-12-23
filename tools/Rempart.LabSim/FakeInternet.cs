using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Win32;

namespace Rempart.LabSim;

/// <summary>
/// Faux Internet, À L'INTÉRIEUR de la VM de test (dont la carte réseau est débranchée) : un programme qui demande un site reçoit
/// une adresse, une connexion est acceptée, un envoi est avalé. Rien ne peut sortir : la seule carte « branchée » est une carte
/// de bouclage de Windows (Microsoft KM-TEST), sans aucun fil au bout.
/// <list type="bullet">
/// <item>noms de sites : chaque nom obtient sa propre adresse (198.18.x.x, plage réservée aux bancs d'essai) ; ceux en
/// « .test » n'existent pas ;</item>
/// <item>adresses et portes inattendues : une tentative en attente (SYN) est repérée dans la table des connexions de Windows,
/// l'adresse et la porte sont alors ouvertes, et la tentative suivante aboutit ;</item>
/// <item>réponses : Web (http et https), courrier, FTP ; sur toute autre porte, il écoute sans répondre.</item>
/// </list>
/// Le journal note qui a contacté quoi et combien d'octets ont été envoyés, jamais leur contenu.
/// </summary>
internal sealed class FakeInternet : IDisposable
{
    public const string Banner = "X-Faux-Internet";
    private const string Component = "*msloop";
    private const string NetClass = @"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";
    private static readonly IPAddress Home = IPAddress.Parse("198.18.0.1");
    private static readonly IPAddress Gateway = IPAddress.Parse("198.18.0.2");

    /// <summary>Portes ouvertes d'avance : Web, courrier, FTP et celles que les prises de contrôle utilisent le plus.</summary>
    private static readonly int[] CommonPorts =
    {
        21, 25, 80, 81, 82, 443, 465, 587, 1177, 1337, 1604, 1883, 1912, 2222, 2404, 2525, 3000, 3333, 4000, 4040, 4343, 4444, 4449, 4782, 5000, 5050, 5505,
        5552, 5555, 5556, 5900, 6000, 6606, 6666, 6667, 7000, 7001, 7045, 7077, 7707, 7771, 7777, 8000, 8001, 8008, 8080, 8081, 8088, 8443, 8808, 8848,
        8880, 8888, 9000, 9001, 9090, 9999, 10134, 10343, 14433, 14444, 15647, 20256, 25565, 28105, 33890, 39001, 45700, 55615
    };

    /// <summary>Portes de propagation : jamais ouvertes (le service de partage de cette VM répondrait à la place d'un voisin).</summary>
    private static readonly HashSet<int> NeverOpened = new() { 135, 139, 445, 3389, 5985 };

    private readonly bool _local;
    private readonly uint _interface;
    private readonly StreamWriter? _log;
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentDictionary<int, TcpListener?> _doors = new();
    private readonly ConcurrentDictionary<string, IPAddress> _names = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<IPAddress, string> _sites = new();
    private readonly ConcurrentDictionary<IPAddress, bool> _open = new();
    private readonly ConcurrentDictionary<string, X509Certificate2> _certificates = new(StringComparer.OrdinalIgnoreCase);
    private readonly X509Certificate2 _root;
    private readonly RSA _siteKey = RSA.Create(2048);
    private readonly Socket _dns;
    private readonly Thread _watcher;
    private int _nextAddress;

    /// <param name="local">Essai de développement : tout sur 127.0.0.1, aucune carte, aucune adresse ajoutée.</param>
    public FakeInternet(string? logFile, bool local = false)
    {
        _local = local;
        _interface = local ? 0 : (uint)(AdapterIndex() ?? throw new InvalidOperationException("carte de bouclage absente"));
        if (logFile is not null)
        {
            _log = new StreamWriter(new FileStream(logFile, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete), new UTF8Encoding(false)) { AutoFlush = true };
            if (_log.BaseStream.Length == 0)
            {
                _log.WriteLine("heure\tquoi\tpid\tprogramme\tsite\tadresse\tporte\toctets_envoyes\tnote");
            }
        }

        _root = Root(create: true)!;
        _dns = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _dns.IOControl(unchecked((int)0x9800000C), new byte[4], null); // un client parti trop tôt n'arrête pas la réception
        _dns.Bind(new IPEndPoint(local ? IPAddress.Loopback : Home, local ? 0 : 53));
        DnsPort = ((IPEndPoint)_dns.LocalEndPoint!).Port;
        new Thread(ServeNames) { IsBackground = true, Name = "noms" }.Start();
        if (!local)
        {
            foreach (int port in CommonPorts)
            {
                Open(port);
            }
        }

        _watcher = new Thread(WatchAttempts) { IsBackground = true, Name = "tentatives", Priority = ThreadPriority.AboveNormal };
        _watcher.Start();
    }

    public int DnsPort { get; }

    public void Dispose()
    {
        _stop.Cancel();
        _dns.Dispose();
        foreach (var door in _doors.Values)
        {
            door?.Stop();
        }

        _watcher.Join(1000);
        _log?.Dispose();
    }

    /// <summary>Ouvre d'avance un serveur appelé par son numéro : le test du gardien ne dépend pas de l'ouverture au vol.</summary>
    public void Expect(string address, params int[] ports)
    {
        OpenAddress(IPAddress.Parse(address));
        foreach (int port in ports)
        {
            Open(port);
        }
    }

    /// <summary>
    /// Rempart, lui, reste sans réseau : il prendrait le faux Internet pour ses serveurs de mise à jour, et le test mesurerait
    /// un Rempart aux listes abîmées.
    /// </summary>
    private static readonly string OwnFolder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Rempart") + Path.DirectorySeparatorChar;

    private void Log(string what, int pid, string? site, IPAddress? address, int port, long sent, string note = "")
    {
        if (_log is null)
        {
            return;
        }

        string line = string.Join('\t', DateTime.Now.ToString("HH:mm:ss.fff"), what, pid, pid > 0 ? ProgramOf(pid) : "", site ?? "", address?.ToString() ?? "", port, sent, note);
        lock (_log)
        {
            try
            {
                _log.WriteLine(line.Replace('\r', ' ').Replace('\n', ' '));
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
                // journal fermé ou chiffré par un virus : le faux Internet continue
            }
        }
    }

    // ================================================================== Noms de sites

    private void ServeNames()
    {
        var buffer = new byte[2048];
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                int length = _dns.ReceiveFrom(buffer, ref from);
                if (Answer(buffer.AsSpan(0, length)) is { } reply)
                {
                    _dns.SendTo(reply, from);
                }
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
            {
                if (_stop.IsCancellationRequested)
                {
                    return;
                }
            }
        }
    }

    /// <summary>Réponse à une demande de nom (une seule question, comme les envoie Windows).</summary>
    internal byte[]? Answer(ReadOnlySpan<byte> query)
    {
        if (query.Length < 17 || (query[2] & 0x80) != 0)
        {
            return null;
        }

        int i = 12;
        var name = new StringBuilder();
        while (i < query.Length && query[i] is var size && size != 0)
        {
            if (size > 63 || i + 1 + size > query.Length)
            {
                return null;
            }

            name.Append(name.Length > 0 ? "." : "").Append(Encoding.ASCII.GetString(query.Slice(i + 1, size)));
            i += 1 + size;
        }

        if (i + 5 > query.Length)
        {
            return null;
        }

        int type = query[i + 1] << 8 | query[i + 2];
        int end = i + 5;
        string site = name.ToString().ToLowerInvariant();
        bool known = Exists(site);
        var address = known && type == 1 ? AddressOf(site) : null;

        var reply = new List<byte>(end + 16);
        reply.AddRange(query[..end].ToArray());
        (reply[2], reply[3]) = ((byte)(0x84 | query[2] & 1), (byte)(known ? 0x80 : 0x83)); // réponse ; 3 = ce nom n'existe pas
        (reply[4], reply[5], reply[6], reply[7]) = (0, 1, 0, (byte)(address is null ? 0 : 1));
        (reply[8], reply[9], reply[10], reply[11]) = (0, 0, 0, 0);
        if (address is not null)
        {
            reply.AddRange(new byte[] { 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4 });
            reply.AddRange(address.GetAddressBytes());
        }

        if (type == 1)
        {
            Log("NOM", 0, site, address, 0, 0, known ? "" : "ce nom n'existe pas");
        }

        return reply.ToArray();
    }

    private static bool Exists(string site) => site.Contains('.') && !site.EndsWith(".test") && !site.EndsWith(".local") && !site.EndsWith(".arpa") &&
                                               !site.StartsWith("absent-") && !site.StartsWith("wpad.") && !site.StartsWith("_");

    private IPAddress AddressOf(string site)
    {
        if (site == "dns.msftncsi.com")
        {
            return IPAddress.Parse("131.107.255.255"); // question par laquelle Windows vérifie qu'il est « connecté à Internet »
        }

        var address = _names.GetOrAdd(site, _ =>
        {
            int n = Interlocked.Increment(ref _nextAddress) - 1;
            return new IPAddress(new byte[] { 198, 18, (byte)(1 + n / 250 % 250), (byte)(1 + n % 250) });
        });
        _sites[address] = site;
        OpenAddress(address);
        return address;
    }

    // ================================================================== Adresses et portes

    /// <summary>Donne à cette VM l'adresse d'un « serveur » : la connexion vers lui aboutit alors ici.</summary>
    private void OpenAddress(IPAddress address)
    {
        if (_local || _open.Count > 4000 || !_open.TryAdd(address, true))
        {
            return;
        }

        var row = new byte[80]; // MIB_UNICASTIPADDRESS_ROW
        InitializeUnicastIpAddressEntry(row);
        BitConverter.GetBytes((ushort)2).CopyTo(row, 0);
        address.GetAddressBytes().CopyTo(row, 4);
        BitConverter.GetBytes(_interface).CopyTo(row, 40);
        row[60] = 32; // cette adresse seule
        row[61] = 1;  // jamais choisie comme adresse de départ
        BitConverter.GetBytes(4).CopyTo(row, 64); // utilisable tout de suite
        int code = CreateUnicastIpAddressEntry(row);
        if (code is not (0 or 5010))
        {
            _open.TryRemove(address, out _);
            Log("ERREUR", 0, null, address, 0, 0, $"adresse refusée par Windows (code {code})");
        }
    }

    private void Open(int port)
    {
        if (NeverOpened.Contains(port) || _doors.Count > 600 || !_doors.TryAdd(port, null))
        {
            return;
        }

        try
        {
            var listener = new TcpListener(_local ? IPAddress.Loopback : IPAddress.Any, port);
            listener.Start(200);
            _doors[port] = listener;
            _ = Task.Run(() => AcceptAsync(listener, port));
        }
        catch (SocketException)
        {
            // porte déjà prise par Windows : on la lui laisse
        }
    }

    /// <summary>
    /// Une tentative sans réponse reste une à vingt secondes « en attente » dans la table de Windows, et Windows la renvoie de
    /// lui-même : le temps d'ouvrir l'adresse et la porte demandées.
    /// </summary>
    private void WatchAttempts()
    {
        const int SynSent = 3;
        var seen = new HashSet<(int Pid, IPAddress Address, int Port, int From)>();
        while (!_stop.IsCancellationRequested)
        {
            foreach (var row in Connections())
            {
                // Essai de développement : seulement 127.0.0.1, jamais les vraies connexions du PC.
                if (row.State != SynSent || row.RemotePort == 0 || IPAddress.IsLoopback(row.Remote) != _local)
                {
                    continue;
                }

                if (seen.Count > 20_000)
                {
                    seen.Clear();
                }

                bool first = seen.Add((row.Pid, row.Remote, row.RemotePort, row.LocalPort));
                if (first)
                {
                    Log("TENTATIVE", row.Pid, _sites.GetValueOrDefault(row.Remote), row.Remote, row.RemotePort, 0,
                        NeverOpened.Contains(row.RemotePort) || IsPrivate(row.Remote) ? "laissée sans réponse" : "ouverte");
                }

                if (!NeverOpened.Contains(row.RemotePort) && !IsPrivate(row.Remote))
                {
                    Open(row.RemotePort);
                    OpenAddress(row.Remote);
                }
            }

            _stop.Token.WaitHandle.WaitOne(40);
        }
    }

    private bool IsPrivate(IPAddress ip)
    {
        byte[] b = ip.GetAddressBytes();
        return !_local && (b[0] is 0 or 10 or 127 or >= 224 || b[0] == 172 && b[1] is >= 16 and <= 31 || b[0] == 192 && b[1] == 168 || b[0] == 169 && b[1] == 254);
    }

    // ================================================================== Conversations

    private async Task AcceptAsync(TcpListener listener, int port)
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(_stop.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException or ObjectDisposedException)
            {
                if (_stop.IsCancellationRequested || ex is ObjectDisposedException)
                {
                    return;
                }

                continue;
            }

            _ = Task.Run(() => TalkAsync(client, port));
        }
    }

    private async Task TalkAsync(TcpClient client, int port)
    {
        IPAddress? address = null;
        int pid = 0;
        var count = new Counter();
        string note = "";
        try
        {
            var from = (IPEndPoint)client.Client.RemoteEndPoint!;
            address = ((IPEndPoint)client.Client.LocalEndPoint!).Address;
            pid = Connections().Where(r => r.LocalPort == from.Port && r.RemotePort == port).Select(r => r.Pid).FirstOrDefault(p => p != Environment.ProcessId || _local);
            if (ProgramOf(pid).StartsWith(OwnFolder, StringComparison.OrdinalIgnoreCase))
            {
                note = "Rempart : refusé";
                return;
            }

            Log("CONNEXION", pid, _sites.GetValueOrDefault(address), address, port, 0);
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
            limit.CancelAfter(TimeSpan.FromMinutes(3));
            await using var stream = new CountingStream(client.GetStream(), count);
            note = port switch
            {
                25 or 587 or 2525 => await MailAsync(stream, limit.Token).ConfigureAwait(false),
                465 => await SecureAsync(stream, "courrier.example", s => MailAsync(s, limit.Token, secured: true), limit.Token).ConfigureAwait(false),
                21 => await FtpAsync(stream, limit.Token).ConfigureAwait(false),
                _ => await WebOrSilenceAsync(stream, client.Client, limit.Token).ConfigureAwait(false)
            };
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException or AuthenticationException or InvalidOperationException)
        {
            note = ex is AuthenticationException ? "https refusé par le programme" : "coupée";
        }
        finally
        {
            client.Dispose();
            Log("FIN", pid, address is null ? null : _sites.GetValueOrDefault(address), address, port, count.Received, note);
        }
    }

    private async Task<string> WebOrSilenceAsync(Stream stream, Socket socket, CancellationToken cancel)
    {
        var first = new byte[1];
        while (socket.Available == 0)
        {
            if (socket.Poll(0, SelectMode.SelectRead) && socket.Available == 0)
            {
                return "ouverte puis fermée";
            }

            await Task.Delay(20, cancel).ConfigureAwait(false);
        }

        socket.Receive(first, SocketFlags.Peek);
        if (first[0] == 0x16)
        {
            return "https, " + await SecureAsync(stream, "faux-internet.example", s => WebAsync(s, cancel), cancel).ConfigureAwait(false);
        }

        if (first[0] is (byte)'G' or (byte)'P' or (byte)'H' or (byte)'O' or (byte)'D' or (byte)'C')
        {
            return "http, " + await WebAsync(stream, cancel).ConfigureAwait(false);
        }

        await SwallowAsync(stream, long.MaxValue, cancel).ConfigureAwait(false);
        return "autre langage, avalé sans réponse";
    }

    private async Task<string> SecureAsync(Stream stream, string name, Func<Stream, Task<string>> talk, CancellationToken cancel)
    {
        await using var secure = new SslStream(stream, leaveInnerStreamOpen: true);
        await secure.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
        {
            ServerCertificateSelectionCallback = (_, host) => CertificateFor(string.IsNullOrEmpty(host) ? name : host),
            EnabledSslProtocols = SslProtocols.None
        }, cancel).ConfigureAwait(false);
        return await talk(secure).ConfigureAwait(false);
    }

    private static async Task SwallowAsync(Stream stream, long count, CancellationToken cancel)
    {
        var buffer = new byte[64 * 1024];
        while (count > 0)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, count)), cancel).ConfigureAwait(false);
            if (read == 0)
            {
                return;
            }

            count -= read;
        }
    }

    private static async Task<string?> LineAsync(Stream stream, CancellationToken cancel)
    {
        var line = new StringBuilder();
        var one = new byte[1];
        while (line.Length < 8192)
        {
            if (await stream.ReadAsync(one, cancel).ConfigureAwait(false) == 0)
            {
                return line.Length == 0 ? null : line.ToString();
            }

            if (one[0] == '\n')
            {
                return line.ToString().TrimEnd('\r');
            }

            line.Append((char)one[0]);
        }

        return line.ToString();
    }

    private static async Task<string> WebAsync(Stream raw, CancellationToken cancel)
    {
        await using var stream = new BufferedStream(raw, 16 * 1024);
        int requests = 0;
        while (await LineAsync(stream, cancel).ConfigureAwait(false) is { Length: > 0 } request)
        {
            requests++;
            string host = "";
            long length = 0;
            bool chunked = false, expect = false, close = false;
            while (await LineAsync(stream, cancel).ConfigureAwait(false) is { Length: > 0 } header)
            {
                int colon = header.IndexOf(':');
                string key = colon < 0 ? "" : header[..colon].Trim().ToLowerInvariant(), value = colon < 0 ? "" : header[(colon + 1)..].Trim();
                switch (key)
                {
                    case "host": host = value.ToLowerInvariant(); break;
                    case "content-length": long.TryParse(value, out length); break;
                    case "transfer-encoding": chunked = value.Contains("chunked", StringComparison.OrdinalIgnoreCase); break;
                    case "expect": expect = true; break;
                    case "connection": close = value.Equals("close", StringComparison.OrdinalIgnoreCase); break;
                }
            }

            if (expect)
            {
                await stream.WriteAsync("HTTP/1.1 100 Continue\r\n\r\n"u8.ToArray(), cancel).ConfigureAwait(false);
                await stream.FlushAsync(cancel).ConfigureAwait(false);
            }

            if (chunked)
            {
                while (await LineAsync(stream, cancel).ConfigureAwait(false) is { } size &&
                       long.TryParse(size.Split(';')[0].Trim(), System.Globalization.NumberStyles.HexNumber, null, out long part))
                {
                    await SwallowAsync(stream, part, cancel).ConfigureAwait(false);
                    await LineAsync(stream, cancel).ConfigureAwait(false);
                    if (part == 0)
                    {
                        break;
                    }
                }
            }
            else
            {
                await SwallowAsync(stream, length, cancel).ConfigureAwait(false);
            }

            var parts = request.Split(' ');
            string path = parts.Length > 1 ? parts[1] : "/";
            long zeros = path.StartsWith("/gros?mo=", StringComparison.Ordinal) && int.TryParse(path[9..], out int mb) ? Math.Clamp(mb, 1, 100) * 1024L * 1024 : 0;
            byte[] body = zeros > 0 ? Array.Empty<byte>() : Encoding.UTF8.GetBytes(Page(host, path));
            string head = $"HTTP/1.1 200 OK\r\n{Banner}: 1\r\nContent-Type: {(body.Length > 0 && body[0] == '{' ? "application/json" : "text/plain")}\r\n" +
                          $"Content-Length: {(zeros > 0 ? zeros : body.Length)}\r\nConnection: {(close ? "close" : "keep-alive")}\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(head), cancel).ConfigureAwait(false);
            if (!request.StartsWith("HEAD", StringComparison.Ordinal))
            {
                await stream.WriteAsync(body, cancel).ConfigureAwait(false);
                var block = new byte[64 * 1024];
                for (long sent = 0; sent < zeros; sent += block.Length)
                {
                    await stream.WriteAsync(block.AsMemory(0, (int)Math.Min(block.Length, zeros - sent)), cancel).ConfigureAwait(false);
                }
            }

            await stream.FlushAsync(cancel).ConfigureAwait(false);
            if (close)
            {
                break;
            }
        }

        return $"{requests} demande(s)";
    }

    /// <summary>Contenu des réponses : les pages de contrôle de Windows, une adresse publique inventée, sinon « ok ».</summary>
    private static string Page(string host, string path) =>
        path.StartsWith("/connecttest.txt", StringComparison.OrdinalIgnoreCase) ? "Microsoft Connect Test"
        : path.StartsWith("/ncsi.txt", StringComparison.OrdinalIgnoreCase) ? "Microsoft NCSI"
        : host.Contains("ip", StringComparison.Ordinal) && (path.Contains("json", StringComparison.OrdinalIgnoreCase) || path == "/")
            ? path == "/" ? "203.0.113.99" : "{\"status\":\"success\",\"ip\":\"203.0.113.99\",\"query\":\"203.0.113.99\",\"country\":\"France\",\"countryCode\":\"FR\",\"city\":\"Paris\"}"
        : path.Contains("bot", StringComparison.OrdinalIgnoreCase) ? "{\"ok\":true,\"result\":[]}"
        : "ok";

    private static async Task SayAsync(Stream stream, string line, CancellationToken cancel) =>
        await stream.WriteAsync(Encoding.ASCII.GetBytes(line + "\r\n"), cancel).ConfigureAwait(false);

    private async Task<string> MailAsync(Stream stream, CancellationToken cancel, bool secured = false, bool greet = true)
    {
        if (greet)
        {
            await SayAsync(stream, "220 courrier.example ESMTP", cancel).ConfigureAwait(false);
        }

        int messages = 0;
        while (await LineAsync(stream, cancel).ConfigureAwait(false) is { } line)
        {
            string verb = line.Length >= 4 ? line[..4].ToUpperInvariant() : line.ToUpperInvariant();
            switch (verb)
            {
                case "EHLO":
                    await SayAsync(stream, "250-courrier.example\r\n" + (secured ? "" : "250-STARTTLS\r\n") + "250 AUTH LOGIN PLAIN", cancel).ConfigureAwait(false);
                    break;
                case "STAR" when !secured:
                    await SayAsync(stream, "220 ok", cancel).ConfigureAwait(false);
                    return await SecureAsync(stream, "courrier.example", s => MailAsync(s, cancel, secured: true, greet: false), cancel).ConfigureAwait(false);
                case "AUTH":
                    // Nom et mot de passe : lus et oubliés, jamais notés.
                    if (line.Contains("LOGIN", StringComparison.OrdinalIgnoreCase))
                    {
                        if (line.Trim().Length <= 10)
                        {
                            await SayAsync(stream, "334 VXNlcm5hbWU6", cancel).ConfigureAwait(false);
                            await LineAsync(stream, cancel).ConfigureAwait(false);
                        }

                        await SayAsync(stream, "334 UGFzc3dvcmQ6", cancel).ConfigureAwait(false);
                        await LineAsync(stream, cancel).ConfigureAwait(false);
                    }
                    else if (line.Trim().Length <= 10)
                    {
                        await SayAsync(stream, "334 ", cancel).ConfigureAwait(false);
                        await LineAsync(stream, cancel).ConfigureAwait(false);
                    }

                    await SayAsync(stream, "235 ok", cancel).ConfigureAwait(false);
                    break;
                case "DATA":
                    await SayAsync(stream, "354 envoyez", cancel).ConfigureAwait(false);
                    while (await LineAsync(stream, cancel).ConfigureAwait(false) is { } text && text != ".")
                    {
                        // avalé
                    }

                    messages++;
                    await SayAsync(stream, "250 ok", cancel).ConfigureAwait(false);
                    break;
                case "QUIT":
                    await SayAsync(stream, "221 au revoir", cancel).ConfigureAwait(false);
                    return $"courrier, {messages} message(s)";
                case "HELO" or "MAIL" or "RCPT" or "RSET" or "NOOP":
                    await SayAsync(stream, "250 ok", cancel).ConfigureAwait(false);
                    break;
                default:
                    await SayAsync(stream, "500 inconnu", cancel).ConfigureAwait(false);
                    break;
            }
        }

        return $"courrier, {messages} message(s)";
    }

    private async Task<string> FtpAsync(Stream stream, CancellationToken cancel)
    {
        await SayAsync(stream, "220 depot.example", cancel).ConfigureAwait(false);
        TcpListener? data = null;
        long stored = 0;
        try
        {
            while (await LineAsync(stream, cancel).ConfigureAwait(false) is { } line)
            {
                string verb = line.Split(' ')[0].ToUpperInvariant();
                switch (verb)
                {
                    case "USER": await SayAsync(stream, "331 mot de passe", cancel).ConfigureAwait(false); break;
                    case "PASS": await SayAsync(stream, "230 entrez", cancel).ConfigureAwait(false); break;
                    case "PWD": await SayAsync(stream, "257 \"/\"", cancel).ConfigureAwait(false); break;
                    case "SYST": await SayAsync(stream, "215 UNIX Type: L8", cancel).ConfigureAwait(false); break;
                    case "PASV" or "EPSV":
                        data?.Stop();
                        data = new TcpListener(_local ? IPAddress.Loopback : Home, 0);
                        data.Start();
                        int port = ((IPEndPoint)data.LocalEndpoint).Port;
                        string where = (_local ? IPAddress.Loopback : Home).ToString().Replace('.', ',');
                        await SayAsync(stream, verb == "PASV" ? $"227 ok ({where},{port / 256},{port % 256})" : $"229 ok (|||{port}|)", cancel).ConfigureAwait(false);
                        break;
                    case "STOR" or "APPE" when data is not null:
                        await SayAsync(stream, "150 envoyez", cancel).ConfigureAwait(false);
                        using (var sender = await data.AcceptTcpClientAsync(cancel).ConfigureAwait(false))
                        {
                            var count = new Counter();
                            await using var counted = new CountingStream(sender.GetStream(), count);
                            await SwallowAsync(counted, long.MaxValue, cancel).ConfigureAwait(false);
                            stored += count.Received;
                        }

                        await SayAsync(stream, "226 ok", cancel).ConfigureAwait(false);
                        break;
                    case "QUIT":
                        await SayAsync(stream, "221 au revoir", cancel).ConfigureAwait(false);
                        return $"ftp, {stored} octets déposés";
                    default: await SayAsync(stream, "200 ok", cancel).ConfigureAwait(false); break;
                }
            }
        }
        finally
        {
            data?.Stop();
        }

        return $"ftp, {stored} octets déposés";
    }

    // ================================================================== Certificats (https)

    private static string RootFile => Path.Combine(Path.GetTempPath(), "rempart-faux-internet.pfx");

    /// <summary>Autorité inventée, valable quelques jours : n'existe que dans la VM, effacée avec elle.</summary>
    private static X509Certificate2? Root(bool create)
    {
        try
        {
            if (File.Exists(RootFile))
            {
                return new X509Certificate2(File.ReadAllBytes(RootFile), "", X509KeyStorageFlags.Exportable);
            }
        }
        catch (CryptographicException)
        {
            // fichier abîmé : on en refait une
        }

        if (!create)
        {
            return null;
        }

        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Rempart Faux Internet (VM de test)", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        using var made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(30));
        byte[] pfx = made.Export(X509ContentType.Pfx, "");
        File.WriteAllBytes(RootFile, pfx);
        return new X509Certificate2(pfx, "", X509KeyStorageFlags.Exportable);
    }

    private X509Certificate2 CertificateFor(string host) => _certificates.GetOrAdd(host, h =>
    {
        lock (_siteKey)
        {
            var request = new CertificateRequest("CN=" + (h.Length > 60 ? "faux-internet.example" : h), _siteKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var names = new SubjectAlternativeNameBuilder();
            if (IPAddress.TryParse(h, out var ip))
            {
                names.AddIpAddress(ip);
            }
            else
            {
                names.AddDnsName(h);
            }

            request.CertificateExtensions.Add(names.Build());
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
            using var signed = request.Create(_root, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(20), RandomNumberGenerator.GetBytes(12));
            using var complete = signed.CopyWithPrivateKey(_siteKey);
            return new X509Certificate2(complete.Export(X509ContentType.Pfx, ""), "", X509KeyStorageFlags.Exportable);
        }
    });

    // ================================================================== Carte de bouclage (VM uniquement)

    /// <summary>
    /// Cartes connues de Windows (GUID) : de bouclage, ou cachées. Les cachées (« WAN Miniport », nommées « Connexion au réseau
    /// local* 6 ») sont des rouages de Windows, toujours allumés, même câble débranché.
    /// </summary>
    private static Dictionary<string, (bool Loopback, bool Hidden)> Adapters()
    {
        const int HiddenFlag = 0x8;
        var found = new Dictionary<string, (bool, bool)>(StringComparer.OrdinalIgnoreCase);
        using var root = Registry.LocalMachine.OpenSubKey(NetClass);
        foreach (string sub in root?.GetSubKeyNames() ?? Array.Empty<string>())
        {
            try
            {
                using var key = root!.OpenSubKey(sub);
                if (key?.GetValue("NetCfgInstanceId") is string id)
                {
                    found[id] = (string.Equals(key.GetValue("ComponentId") as string, Component, StringComparison.OrdinalIgnoreCase),
                        key.GetValue("Characteristics") is int flags && (flags & HiddenFlag) != 0);
                }
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException)
            {
                // sous-clé réservée au système
            }
        }

        return found;
    }

    private static NetworkInterface? Adapter()
    {
        var known = Adapters();
        return NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n => known.TryGetValue(n.Id, out var a) && a.Loopback);
    }

    private static int? AdapterIndex()
    {
        try
        {
            return Adapter()?.GetIPProperties().GetIPv4Properties()?.Index;
        }
        catch (NetworkInformationException)
        {
            return null; // carte toute neuve : Windows ne lui a pas encore donné la parole en IPv4
        }
    }

    /// <summary>
    /// Vraies cartes encore branchées (vide : la VM est bien coupée du monde). Une carte compte si Windows la montre à
    /// l'utilisateur, ou si elle a une adresse, quelle qu'elle soit : sans adresse, une carte cachée ne peut rien transporter.
    /// </summary>
    public static List<string> RealNetworks()
    {
        var known = Adapters();
        return NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType is not (NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel))
            .Where(n => known.TryGetValue(n.Id, out var a) ? !a.Loopback && (!a.Hidden || HasAddress(n)) : HasAddress(n))
            .Select(n => n.Name).ToList();
    }

    private static bool HasAddress(NetworkInterface card)
    {
        try
        {
            return card.GetIPProperties().UnicastAddresses.Count > 0;
        }
        catch (NetworkInformationException)
        {
            return true; // illisible : dans le doute, elle compte
        }
    }

    /// <summary>Crée la carte de bouclage si besoin, lui donne ses adresses et fait accepter les certificats du faux Internet.</summary>
    public static void Install()
    {
        if (RealNetworks() is { Count: > 0 } real)
        {
            throw new InvalidOperationException("un vrai réseau est encore branché (" + string.Join(", ", real) + ")");
        }

        if (Adapter() is null)
        {
            CreateAdapter();
            for (int i = 0; i < 60 && AdapterIndex() is null; i++)
            {
                Thread.Sleep(500);
            }
        }

        string index = (AdapterIndex() ?? throw new InvalidOperationException("la carte de bouclage n'apparaît pas")).ToString();
        Netsh($"interface ipv4 set interface {index} dadtransmits=0 metric=1");
        Netsh($"interface ipv4 set address name={index} source=static address={Home} mask=255.255.255.252 gateway={Gateway} gwmetric=1");
        Netsh($"interface ipv4 delete neighbors {index}");
        Netsh($"interface ipv4 add neighbors {index} {Gateway} 02-00-00-00-00-02"); // une passerelle qui n'existe pas : tout s'y perd
        Netsh($"interface ipv4 set dnsservers name={index} source=static address={Home} register=none validate=no");
        for (int i = 0; i < 40 && Adapter()?.GetIPProperties().UnicastAddresses.Any(a => a.Address.Equals(Home)) != true; i++)
        {
            Thread.Sleep(250);
        }

        using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        using var root = Root(create: true)!;
        store.Add(new X509Certificate2(root.Export(X509ContentType.Cert)));
    }

    private static void Netsh(string arguments)
    {
        using var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netsh.exe"), arguments)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
        })!;
        var output = p.StandardOutput.ReadToEndAsync();
        if (!p.WaitForExit(30_000))
        {
            p.Kill();
            throw new InvalidOperationException("netsh ne répond pas : " + arguments);
        }

        if (p.ExitCode != 0 && !arguments.Contains("delete neighbors"))
        {
            Console.WriteLine($"  (netsh {arguments} : code {p.ExitCode} {output.Result.Trim()})");
        }
    }

    /// <summary>Même suite d'appels que « Ajouter un matériel d'ancienne génération » dans le Gestionnaire de périphériques.</summary>
    private static void CreateAdapter()
    {
        string inf = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF", "netloop.inf");
        var id = new Guid("4d36e972-e325-11ce-bfc1-08002be10318");
        IntPtr list = SetupDiCreateDeviceInfoList(ref id, IntPtr.Zero);
        if (list == new IntPtr(-1))
        {
            throw new InvalidOperationException("liste de périphériques refusée : " + Marshal.GetLastWin32Error());
        }

        try
        {
            var data = new DeviceInfo { Size = Marshal.SizeOf<DeviceInfo>() };
            byte[] hardware = Encoding.Unicode.GetBytes("*MSLOOP\0\0");
            if (!SetupDiCreateDeviceInfo(list, "Net", ref id, null, IntPtr.Zero, 1, ref data) ||
                !SetupDiSetDeviceRegistryProperty(list, ref data, 1, hardware, hardware.Length) || !SetupDiCallClassInstaller(0x19, list, ref data))
            {
                throw new InvalidOperationException("carte de bouclage refusée par Windows : erreur " + Marshal.GetLastWin32Error());
            }

            if (!UpdateDriverForPlugAndPlayDevices(IntPtr.Zero, "*MSLOOP", inf, 1, out _))
            {
                throw new InvalidOperationException("pilote de la carte de bouclage refusé : erreur " + Marshal.GetLastWin32Error());
            }
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(list);
        }
    }

    // ================================================================== Vérification

    /// <summary>Le faux Internet répond-il comme prévu, et est-il le seul ? 0 : tout va bien ; 5 : seulement une partie ; 1 : non.</summary>
    public static int Verify(Action<string, bool, string> say)
    {
        var real = RealNetworks();
        say("Aucun vrai réseau", real.Count == 0, real.Count == 0 ? "seule la carte de bouclage est branchée" : string.Join(", ", real));
        string site = $"verification-{Environment.TickCount64 % 100000}.example.com";
        IPAddress? address = null;
        try
        {
            address = Dns.GetHostAddresses(site).FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
        }
        catch (SocketException)
        {
            // pas de réponse
        }

        bool named = address?.ToString().StartsWith("198.18.", StringComparison.Ordinal) == true;
        say("Un nom de site inventé obtient une adresse", named, address?.ToString() ?? "aucune réponse");
        bool web = Fetch("http://" + site + "/"), secure = Fetch("https://" + site + "/");
        say("Le site inventé répond (http)", web, web ? "c'est bien le faux Internet" : "pas de réponse");
        say("Le site inventé répond (https)", secure, secure ? "certificat accepté" : "pas de réponse");
        bool strange = Reach(address ?? Home, 47_123), direct = Reach(IPAddress.Parse("203.0.113.77"), 4477);
        say("Une porte inattendue s'ouvre", strange, "porte 47123");
        say("Un serveur appelé par son numéro répond", direct, "203.0.113.77, porte 4477");
        return real.Count > 0 || !named || !web ? 1 : strange && direct && secure ? 0 : 5;
    }

    private static bool Fetch(string url)
    {
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
            using var answer = http.GetAsync(url).GetAwaiter().GetResult();
            return answer.Headers.Contains(Banner);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return false;
        }
    }

    /// <summary>Trois essais, comme un programme qui insiste.</summary>
    internal static bool Reach(IPAddress address, int port, int tries = 3)
    {
        for (int i = 0; i < tries; i++)
        {
            try
            {
                using var client = new TcpClient(AddressFamily.InterNetwork);
                using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(12));
                client.ConnectAsync(address, port, limit.Token).AsTask().GetAwaiter().GetResult();
                return true;
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException)
            {
                Thread.Sleep(300);
            }
        }

        return false;
    }

    // ================================================================== Essai de développement (127.0.0.1 seulement)

    /// <summary>fi-essai : tout ce qui peut être essayé sans carte de bouclage, sans droits et sans rien ouvrir vers l'extérieur.</summary>
    public static int LocalTrial()
    {
        int failures = 0;
        void Say(string name, bool ok, string detail)
        {
            failures += ok ? 0 : 1;
            Console.WriteLine($"  {(ok ? "RÉUSSI" : "ÉCHEC ")} {name} → {detail}");
        }

        // Ce PC a un vrai réseau et les cartes cachées de Windows : seul le premier doit être vu.
        var cards = RealNetworks();
        Say("Vrais réseaux reconnus", cards.Count > 0 && !cards.Any(c => c.Contains('*') || c.Contains("Filter") || c.Contains("Scheduler")), string.Join(", ", cards));

        string log = Path.Combine(Path.GetTempPath(), $"rempart-faux-internet-{Environment.ProcessId}.tsv");
        try
        {
            using var net = new FakeInternet(log, local: true);
            byte[]? Ask(string name, int type = 1)
            {
                using var udp = new UdpClient(AddressFamily.InterNetwork);
                udp.Client.ReceiveTimeout = 3000;
                var q = new List<byte> { 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
                foreach (string label in name.Split('.'))
                {
                    q.Add((byte)label.Length);
                    q.AddRange(Encoding.ASCII.GetBytes(label));
                }

                q.AddRange(new byte[] { 0, 0, (byte)type, 0, 1 });
                udp.Send(q.ToArray(), q.Count, new IPEndPoint(IPAddress.Loopback, net.DnsPort));
                IPEndPoint? from = null;
                return udp.Receive(ref from);
            }

            byte[] one = Ask("jeu.example.com")!, same = Ask("jeu.example.com")!, other = Ask("autre.example.com")!, none = Ask("xkqjvzwp.test")!, six = Ask("jeu.example.com", 28)!;
            Say("Noms : chaque site a son adresse", one[^4] == 198 && one[^3] == 18 && one[^1] == same[^1] && one[^1] != other[^1], $"{one[^4]}.{one[^3]}.{one[^2]}.{one[^1]} et {other[^4]}.{other[^3]}.{other[^2]}.{other[^1]}");
            Say("Noms : introuvable, ou sans adresse IPv6", (none[3] & 15) == 3 && none[7] == 0 && (six[3] & 15) == 0 && six[7] == 0, "réponses de Windows habituelles");

            int Free()
            {
                var l = new TcpListener(IPAddress.Loopback, 0);
                l.Start();
                int p = ((IPEndPoint)l.LocalEndpoint).Port;
                l.Stop();
                return p;
            }

            int port = Free();
            var clock = Stopwatch.StartNew();
            bool opened = Reach(IPAddress.Loopback, port);
            Say("Porte inattendue : ouverte pendant la tentative", opened, $"porte {port}, en {clock.Elapsed.TotalSeconds:0.0} s");

            using (var handler = new HttpClientHandler())
            {
                using var root = Root(create: false)!;
                handler.ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
                {
                    using var chain = new X509Chain();
                    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    chain.ChainPolicy.CustomTrustStore.Add(root);
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    return cert is not null && chain.Build(cert) && cert.MatchesHostname("localhost");
                };
                using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
                using var get = http.GetAsync($"http://127.0.0.1:{port}/").GetAwaiter().GetResult();
                Say("Web : http", get.Headers.Contains(Banner), $"{(int)get.StatusCode} {get.Content.ReadAsStringAsync().Result}");
                int secure = Free();
                Reach(IPAddress.Loopback, secure);
                using var post = http.PostAsync($"https://localhost:{secure}/botX/sendDocument", new ByteArrayContent(new byte[5 << 20])).GetAwaiter().GetResult();
                Say("Web : https et envoi de 5 Mo", post.Headers.Contains(Banner), post.Content.ReadAsStringAsync().Result);
                using var big = http.GetAsync($"http://127.0.0.1:{port}/gros?mo=7").GetAwaiter().GetResult();
                Say("Web : téléchargement", big.Content.ReadAsByteArrayAsync().Result.Length == 7 << 20, "7 Mo reçus");
            }

            string Talk(Func<Stream, CancellationToken, Task<string>> server, params string[] lines)
            {
                var l = new TcpListener(IPAddress.Loopback, 0);
                l.Start();
                using var client = new TcpClient();
                client.Connect((IPEndPoint)l.LocalEndpoint);
                using var accepted = l.AcceptTcpClient();
                l.Stop();
                using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                var task = server(accepted.GetStream(), limit.Token);
                client.GetStream().Write(Encoding.ASCII.GetBytes(string.Join("\r\n", lines) + "\r\n"));
                return task.GetAwaiter().GetResult();
            }

            string mail = Talk((s, c) => net.MailAsync(s, c), "EHLO pc", "AUTH LOGIN", "dQ==", "cA==", "MAIL FROM:<a@example.com>", "RCPT TO:<b@example.com>", "DATA", "bonjour", ".", "QUIT");
            Say("Courrier", mail == "courrier, 1 message(s)", mail);
            string ftp = Talk((s, c) => net.FtpAsync(s, c), "USER u", "PASS p", "PASV", "QUIT");
            Say("FTP", ftp.StartsWith("ftp, 0", StringComparison.Ordinal), ftp);

            // Le petit programme des imitations, face au même serveur (127.0.0.1 seulement).
            string simulator = Environment.GetEnvironmentVariable("REMPART_NETSIM") ?? "", done = log + ".gestes";
            if (File.Exists(simulator))
            {
                net.Open(2525);
                using var p = Process.Start(new ProcessStartInfo(simulator, $"essai \"{done}\" {port}") { UseShellExecute = false, CreateNoWindow = true })!;
                bool ended = p.WaitForExit(30_000);
                string[] gestures = File.Exists(done) ? File.ReadAllLines(done) : Array.Empty<string>();
                File.Delete(done);
                string copy = log + ".copie";
                File.WriteAllBytes(copy, GuardianLab.Dated(File.ReadAllBytes(simulator), DateTimeOffset.UtcNow.AddDays(-3)));
                int code = MapFileAndCheckSum(copy, out uint written, out uint right);
                File.Delete(copy);
                Say("Copie datée, somme de contrôle juste", code == 0 && written == right, $"{written:X} et {right:X}");
                Say("Programme d'imitation", ended && p.ExitCode == 0 && gestures.Length == 5 && !gestures.Any(g => g.Contains("ERREUR")), string.Join(" ; ", gestures.Select(g => g.Split('\t')[^1])));
            }

            Thread.Sleep(300);
            using var reader = new StreamReader(new FileStream(log, FileMode.Open, FileAccess.Read, FileShare.ReadWrite));
            string text = reader.ReadToEnd();
            long sent = text.Split('\n').Where(l => l.Contains("\tFIN\t")).Select(l => long.Parse(l.Split('\t')[7])).DefaultIfEmpty().Max();
            Say("Journal : programme et octets, sans contenu", text.Contains(Path.GetFileName(Environment.ProcessPath!), StringComparison.OrdinalIgnoreCase) && sent > 5 << 20 && !text.Contains("sendDocument"), $"{sent:N0} octets notés");
        }
        finally
        {
            File.Delete(log);
            File.Delete(RootFile);
        }

        Console.WriteLine(failures == 0 ? "\nFaux Internet : essais sur ce PC réussis." : $"\n{failures} essai(s) en échec.");
        return failures == 0 ? 0 : 1;
    }

    // ================================================================== Windows

    private readonly record struct Row(int State, int LocalPort, IPAddress Remote, int RemotePort, int Pid);

    private static List<Row> Connections()
    {
        var rows = new List<Row>();
        int size = 64 * 1024;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                int code = GetExtendedTcpTable(buffer, ref size, false, 2, 5, 0);
                if (code == 122)
                {
                    continue; // trop petit : la taille voulue est maintenant connue
                }

                if (code != 0)
                {
                    return rows;
                }

                int count = Marshal.ReadInt32(buffer);
                for (int i = 0; i < count; i++)
                {
                    int at = 4 + i * 24;
                    rows.Add(new Row(Marshal.ReadInt32(buffer, at), Port(at + 8), new IPAddress((uint)Marshal.ReadInt32(buffer, at + 12)), Port(at + 16), Marshal.ReadInt32(buffer, at + 20)));
                }

                return rows;

                int Port(int offset) => Marshal.ReadByte(buffer, offset) << 8 | Marshal.ReadByte(buffer, offset + 1);
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        return rows;
    }

    private static string ProgramOf(int pid)
    {
        IntPtr handle = OpenProcess(0x1000, false, pid);
        if (handle == IntPtr.Zero)
        {
            return "";
        }

        try
        {
            var path = new StringBuilder(1024);
            int length = path.Capacity;
            return QueryFullProcessImageName(handle, 0, path, ref length) ? path.ToString() : "";
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    private sealed class Counter
    {
        public long Received;
    }

    /// <summary>Compte ce que le programme envoie, sans rien en garder.</summary>
    private sealed class CountingStream(NetworkStream inner, Counter count) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => inner.Flush();
        public override Task FlushAsync(CancellationToken cancel) => inner.FlushAsync(cancel);

        public override int Read(byte[] buffer, int offset, int size)
        {
            int read = inner.Read(buffer, offset, size);
            count.Received += read;
            return read;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancel = default)
        {
            int read = await inner.ReadAsync(buffer, cancel).ConfigureAwait(false);
            count.Received += read;
            return read;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int size, CancellationToken cancel) => ReadAsync(buffer.AsMemory(offset, size), cancel).AsTask();
        public override void Write(byte[] buffer, int offset, int size) => inner.Write(buffer, offset, size);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancel = default) => inner.WriteAsync(buffer, cancel);
        public override Task WriteAsync(byte[] buffer, int offset, int size, CancellationToken cancel) => inner.WriteAsync(buffer, offset, size, cancel);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DeviceInfo
    {
        public int Size;
        public Guid Class;
        public int Instance;
        public IntPtr Reserved;
    }

    [DllImport("imagehlp.dll", CharSet = CharSet.Unicode, EntryPoint = "MapFileAndCheckSumW")]
    private static extern int MapFileAndCheckSum(string file, out uint written, out uint right);

    [DllImport("iphlpapi.dll")]
    private static extern int GetExtendedTcpTable(IntPtr table, ref int size, bool order, int family, int kind, int reserved);

    [DllImport("iphlpapi.dll")]
    private static extern void InitializeUnicastIpAddressEntry(byte[] row);

    [DllImport("iphlpapi.dll")]
    private static extern int CreateUnicastIpAddressEntry(byte[] row);

    [DllImport("kernel32.dll")]
    private static extern IntPtr OpenProcess(int access, bool inherit, int pid);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder path, ref int length);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern IntPtr SetupDiCreateDeviceInfoList(ref Guid classGuid, IntPtr parent);

    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "SetupDiCreateDeviceInfoW")]
    private static extern bool SetupDiCreateDeviceInfo(IntPtr list, string name, ref Guid classGuid, string? description, IntPtr parent, int flags, ref DeviceInfo data);

    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "SetupDiSetDeviceRegistryPropertyW")]
    private static extern bool SetupDiSetDeviceRegistryProperty(IntPtr list, ref DeviceInfo data, int property, byte[] value, int size);

    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiCallClassInstaller(int function, IntPtr list, ref DeviceInfo data);

    [DllImport("setupapi.dll")]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr list);

    [DllImport("newdev.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "UpdateDriverForPlugAndPlayDevicesW")]
    private static extern bool UpdateDriverForPlugAndPlayDevices(IntPtr parent, string hardwareId, string inf, int flags, out bool reboot);
}
