using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace Rempart.NetSim
{
    /// <summary>
    /// Imite UNE habitude réseau, choisie par le premier argument, puis s'arrête (moins de 75 secondes, 4 minutes pour « brouille »). Rien n'est lu sur le PC :
    /// les données envoyées sont des zéros. Refuse de démarrer si le site de contrôle ne répond pas comme le faux Internet.
    /// Écrit ce qu'il a fait à côté de lui (fichier .txt), pour que le rapport puisse distinguer « pas vu » de « pas fait ».
    /// </summary>
    internal static class Program
    {
        private static readonly List<string> Done = new List<string>();

        /// <summary>Noms en morceaux : aucun n'apparaît en entier dans le programme.</summary>
        private static string S(params string[] parts)
        {
            return string.Concat(parts);
        }

        private static int Main(string[] args)
        {
            // « essai » : développement, contre 127.0.0.1 seulement. Tout le reste exige le faux Internet.
            bool local = args.Length == 3 && args[0] == "essai";
            if (args.Length < 1 || !OnFakeInternet(local ? "http://127.0.0.1:" + int.Parse(args[2]) + "/" : "http://controle-du-banc.example.com/"))
            {
                return 3;
            }

            string journal = args.Length > 1 ? args[1] : null;
            string dynamic = S("maison-lab.duck", "dns.org"), address = S("api.ipi", "fy.org"), robot = S("api.tele", "gram.org");
            try
            {
                switch (args[0])
                {
                    // ------------------------------------------------ Imitations d'attaques
                    case "rappel":
                        Beat(Address(dynamic), 6000, 8, 8);
                        break;
                    case "voleur":
                        Get("http://" + address + "/");
                        Thread.Sleep(3000);
                        Post("https://" + robot + "/bot0/sendDocument", 5);
                        Thread.Sleep(12000);
                        break;
                    case "mineur":
                        Connect(Address(S("pool.support", "xmr.com")), 3333, true, 25);
                        break;
                    case "ver":
                        for (int i = 10; i < 34; i++)
                        {
                            var to = IPAddress.Parse("10.77.0." + i);
                            new Thread(() => Connect(to, 445, false, 0)) { IsBackground = true }.Start();
                            Thread.Sleep(400);
                        }

                        Thread.Sleep(25000);
                        break;
                    case "numero":
                        Beat(IPAddress.Parse("203.0.113.50"), 7707, 8, 8);
                        break;
                    case "hasard":
                        foreach (string name in new[]
                        {
                            "xkqjvzwp", "qzxvkjtr", "wvxqzkjp", "zkxqvwjt", "jqxzvkwp", "vkzxqjwt", "pxqzjvkw", "tzqxkvjw", "kvxzqwjp", "zjqkxvwt"
                        })
                        {
                            Address(name + ".test");
                            Thread.Sleep(700);
                        }

                        Beat(IPAddress.Parse("203.0.113.60"), 8081, 7, 7);
                        break;
                    case "brouille":
                        // Vrais écarts d'un outil de prise de contrôle réglé à 70 % de hasard (TQH-C2, CC BY 4.0), 22 fois plus rapides.
                        Follow(Address(dynamic), 8443, new[] { 8.9, 21.6, 10.3, 4.9, 18.9, 4.4, 18.1, 17.6, 17.2, 20.3, 17.6, 15.2, 16.3, 14.1, 10.8, 11.3, 8.1, 6.5, 4.9, 5.6, 19.2 });
                        break;
                    case "mots":
                        string[] words = { "maison", "jardin", "soleil", "montagne", "riviere", "voiture", "fenetre", "musique", "lumiere", "histoire", "couleur", "village", "chemin", "nuage", "hiver", "orange", "table" };
                        for (int i = 0; i < words.Length; i++)
                        {
                            Address("absent-" + words[i] + words[(i + 5) % words.Length] + ".net");
                            Thread.Sleep(600);
                        }

                        Beat(Address("maisonsoleil.example.org"), 8081, 8, 7);
                        break;
                    case "courrier":
                        Get("http://" + address + "/");
                        Mail(Address("courrier.example.org"), 587);
                        Thread.Sleep(12000);
                        break;

                    case "essai":
                        Get("http://127.0.0.1:" + int.Parse(args[2]) + "/gros?mo=3");
                        Post("http://127.0.0.1:" + int.Parse(args[2]) + "/depot", 4);
                        Mail(IPAddress.Loopback, 2525);
                        Connect(IPAddress.Loopback, int.Parse(args[2]), true, 0);
                        Play(IPAddress.Loopback, 9, 1);
                        break;

                    // ------------------------------------------------ Programmes honnêtes
                    case "jeu":
                        Get("https://jeu.example.com/version");
                        Get("https://telechargement.example.net/gros?mo=20");
                        Play(IPAddress.Parse("203.0.113.80"), 27015, 30);
                        break;
                    case "miseajour":
                        for (int i = 0; i < 8; i++)
                        {
                            Get("https://maj.example.com/version");
                            Thread.Sleep(8000);
                        }

                        break;
                    case "sauvegarde":
                        Get("https://sauvegarde.example.com/etat");
                        Post("https://sauvegarde.example.com/depot", 12);
                        Post("https://sauvegarde.example.com/depot", 12);
                        Thread.Sleep(12000);
                        break;
                    case "partage":
                        for (int i = 0; i < 40; i++)
                        {
                            var to = IPAddress.Parse("203.0.113." + (100 + i));
                            int port = 20000 + i * 37;
                            new Thread(() => Connect(to, port, true, 20)) { IsBackground = true }.Start();
                            Thread.Sleep(150);
                        }

                        Thread.Sleep(40000);
                        break;
                    default:
                        return 2;
                }
            }
            catch (Exception ex)
            {
                Note("ERREUR " + ex.GetType().Name + " : " + ex.Message);
            }

            if (journal != null)
            {
                lock (Done)
                {
                    File.WriteAllLines(journal, Done, new UTF8Encoding(false));
                }
            }

            return 0;
        }

        private static void Note(string text)
        {
            lock (Done)
            {
                Done.Add(DateTime.Now.ToString("HH:mm:ss.fff") + "\t" + text);
            }
        }

        /// <summary>Jamais sur le vrai Internet : un site inventé doit répondre, avec la marque du faux Internet.</summary>
        private static bool OnFakeInternet(string url)
        {
            try
            {
                var request = (HttpWebRequest)WebRequest.Create(url);
                request.Timeout = 15000;
                request.Proxy = null;
                using (var answer = request.GetResponse())
                {
                    return answer.Headers["X-Faux-Internet"] == "1";
                }
            }
            catch (WebException)
            {
                return false;
            }
        }

        private static IPAddress Address(string name)
        {
            try
            {
                var found = Dns.GetHostAddresses(name).FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
                Note("nom " + name + " : " + found);
                return found;
            }
            catch (SocketException)
            {
                Note("nom " + name + " : introuvable");
                return null;
            }
        }

        private static void Get(string url)
        {
            var request = (HttpWebRequest)WebRequest.Create(url);
            request.Timeout = 30000;
            request.Proxy = null;
            request.KeepAlive = false;
            using (var answer = request.GetResponse())
            using (var body = answer.GetResponseStream())
            {
                var buffer = new byte[65536];
                long total = 0;
                for (int read; (read = body.Read(buffer, 0, buffer.Length)) > 0;)
                {
                    total += read;
                }

                Note("reçu " + total + " octets de " + new Uri(url).Host);
            }
        }

        private static void Post(string url, int megabytes)
        {
            var request = (HttpWebRequest)WebRequest.Create(url);
            request.Method = "POST";
            request.Timeout = 60000;
            request.Proxy = null;
            request.AllowWriteStreamBuffering = false;
            request.ContentLength = megabytes * 1048576L;
            using (var body = request.GetRequestStream())
            {
                var zeros = new byte[1048576];
                for (int i = 0; i < megabytes; i++)
                {
                    body.Write(zeros, 0, zeros.Length);
                }
            }

            using (request.GetResponse())
            {
                Note("envoyé " + megabytes + " Mo à " + new Uri(url).Host);
            }
        }

        /// <summary>Une connexion courte à intervalle régulier.</summary>
        private static void Beat(IPAddress to, int port, int times, int seconds)
        {
            Follow(to, port, Enumerable.Repeat((double)seconds, times - 1));
        }

        /// <summary>Une connexion courte, puis une autre après chaque écart (en secondes).</summary>
        private static void Follow(IPAddress to, int port, IEnumerable<double> gaps)
        {
            var clock = System.Diagnostics.Stopwatch.StartNew(); // l'heure d'une VM restaurée est corrigée en cours de route
            double at = 0;
            Connect(to, port, true, 0);
            foreach (double gap in gaps)
            {
                at += gap;
                var wait = TimeSpan.FromSeconds(at) - clock.Elapsed;
                if (wait > TimeSpan.Zero)
                {
                    Thread.Sleep(wait);
                }

                Connect(to, port, true, 0);
            }
        }

        private static void Connect(IPAddress to, int port, bool speak, int keepSeconds)
        {
            if (to == null)
            {
                return;
            }

            try
            {
                using (var client = new TcpClient(AddressFamily.InterNetwork))
                {
                    client.Connect(to, port);
                    Note("connecté à " + to + ":" + port);
                    if (speak)
                    {
                        client.GetStream().Write(new byte[32], 0, 32);
                    }

                    Thread.Sleep(Math.Max(200, keepSeconds * 1000));
                }
            }
            catch (SocketException ex)
            {
                Note("pas de réponse de " + to + ":" + port + " (" + ex.SocketErrorCode + ")");
            }
            catch (IOException)
            {
                Note("coupé par " + to + ":" + port);
            }
        }

        private static void Mail(IPAddress to, int port)
        {
            using (var client = new TcpClient(AddressFamily.InterNetwork))
            {
                client.Connect(to, port);
                using (var stream = client.GetStream())
                using (var reader = new StreamReader(stream, Encoding.ASCII))
                using (var writer = new StreamWriter(stream, Encoding.ASCII) { AutoFlush = true, NewLine = "\r\n" })
                {
                    reader.ReadLine();
                    foreach (string line in new[] { "HELO banc", "MAIL FROM:<a@example.org>", "RCPT TO:<b@example.org>", "DATA", "bonjour\r\n.", "QUIT" })
                    {
                        writer.WriteLine(line);
                        reader.ReadLine();
                    }
                }
            }

            Note("courrier envoyé");
        }

        private static void Play(IPAddress to, int port, int seconds)
        {
            using (var udp = new UdpClient(AddressFamily.InterNetwork))
            {
                var packet = new byte[120];
                var end = DateTime.UtcNow.AddSeconds(seconds);
                int count = 0;
                while (DateTime.UtcNow < end)
                {
                    udp.Send(packet, packet.Length, new IPEndPoint(to, port));
                    count++;
                    Thread.Sleep(33);
                }

                Note(count + " messages de jeu envoyés");
            }
        }
    }
}
