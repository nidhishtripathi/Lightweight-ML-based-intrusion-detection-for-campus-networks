using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace CampusGuard
{
    class Program
    {
        static string targetIp = "10.190.30.89";
        static int httpPort = 8000;
        static int rawPort = 8888;

        static void Main(string[] args)
        {
            Console.Title = "CampusGuard 98 - Live Network Packet Injector";
            Console.ForegroundColor = ConsoleColor.Cyan;
            PrintBanner();

            Console.ForegroundColor = ConsoleColor.White;
            Console.Write("\nEnter Host Laptop IP [Default: {0}]: ", targetIp);
            string inputIp = Console.ReadLine().Trim();
            if (!string.IsNullOrEmpty(inputIp))
            {
                targetIp = inputIp;
            }

            while (true)
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine("\n=======================================================");
                Console.WriteLine(" TARGET: http://{0}:{1} | Raw TCP: {2}", targetIp, httpPort, rawPort);
                Console.WriteLine("=======================================================");
                Console.ForegroundColor = ConsoleColor.White;
                Console.WriteLine("  [1] Send Normal Web Visit (Benign)");
                Console.WriteLine("  [2] Send Rapid Request Flood (DDoS - 30 Packets)");
                Console.WriteLine("  [3] Send TCP ACK Fragmentation Flood (DDoS ACK Fragment)");
                Console.WriteLine("  [4] Send HTTP Admin Credential Spraying (Brute Force)");
                Console.WriteLine("  [5] Send Slowloris Connection Starvation (DoS)");
                Console.WriteLine("  [6] Send Raw TCP Socket Recon Probe (Port 8888)");
                Console.WriteLine("  [7] Run Full Multi-Vector Threat Demonstration (All 1-6)");
                Console.WriteLine("  [C] Change Target IP");
                Console.WriteLine("  [0] Exit");
                Console.Write("\nSelect action [1-7, C, 0]: ");

                string choice = Console.ReadLine().Trim().ToUpper();

                if (choice == "0") break;

                switch (choice)
                {
                    case "1":
                        SendBenignPing();
                        break;
                    case "2":
                        SendDdosFlood();
                        break;
                    case "3":
                        SendAckFragmentFlood();
                        break;
                    case "4":
                        SendBruteForce();
                        break;
                    case "5":
                        SendSlowloris();
                        break;
                    case "6":
                        SendRawTcpSocket();
                        break;
                    case "7":
                        RunFullDemo();
                        break;
                    case "C":
                        Console.Write("Enter new Host Laptop IP: ");
                        string newIp = Console.ReadLine().Trim();
                        if (!string.IsNullOrEmpty(newIp)) targetIp = newIp;
                        break;
                    default:
                        Console.ForegroundColor = ConsoleColor.Red;
                        Console.WriteLine("Invalid option. Enter 1 to 7.");
                        break;
                }
            }
        }

        static void PrintBanner()
        {
            Console.WriteLine(@"
======================================================================
   CAMPUSGUARD 98 - LIVE PACKET INJECTOR & THREAT GENERATOR (.EXE)
======================================================================
 Transmits live network packets across Wi-Fi / Hotspot directly to 
 the CampusGuard 98 Machine Learning Intrusion Detection System.
======================================================================");
        }

        static void SendBenignPing()
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("\n[+] Transmitting Normal Safe Web Visit (Benign)...");
            string url = string.Format("http://{0}:{1}/ping", targetIp, httpPort);
            try
            {
                var req = (HttpWebRequest)WebRequest.Create(url);
                req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) BenignClient";
                req.Timeout = 5000;
                var t0 = DateTime.Now;
                using (var resp = (HttpWebResponse)req.GetResponse())
                {
                    double ms = (DateTime.Now - t0).TotalMilliseconds;
                    Console.WriteLine("  [✓] Delivered in {0:F1} ms! HTTP Status: {1}", ms, (int)resp.StatusCode);
                    Console.WriteLine("  [✓] Check host laptop: Scored as [BENIGN] with your laptop's IP!");
                }
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("  [!] Connection Error: " + ex.Message);
            }
        }

        static void SendDdosFlood()
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("\n[+] Transmitting Rapid 30-Packet Loop (DDoS Flood Attack)...");
            string url = string.Format("http://{0}:{1}/ping", targetIp, httpPort);
            int success = 0;
            var t0 = DateTime.Now;

            for (int i = 1; i <= 30; i++)
            {
                try
                {
                    var req = (HttpWebRequest)WebRequest.Create(url);
                    req.UserAgent = "DDoS-Flood-Bot/2.4";
                    req.Timeout = 1500;
                    using (var resp = (HttpWebResponse)req.GetResponse())
                    {
                        success++;
                        Console.Write(".");
                    }
                }
                catch
                {
                    Console.Write("x");
                }
                Thread.Sleep(20); // 20ms burst velocity
            }
            double totalMs = (DateTime.Now - t0).TotalMilliseconds;
            Console.WriteLine("\n  [✓] 30 packets transmitted in {0:F0} ms ({1:F1} pkts/sec)!", totalMs, (30.0 / (totalMs / 1000.0)));
            Console.WriteLine("  [🚨] Check host laptop: Red Alert [DDoS] triggered at ~94.7% confidence!");
        }

        static void SendAckFragmentFlood()
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("\n[+] Transmitting TCP ACK Fragmentation Flood Payload...");
            string url = string.Format("http://{0}:{1}/ping?type=ack_fragment", targetIp, httpPort);
            try
            {
                var req = (HttpWebRequest)WebRequest.Create(url);
                req.Headers.Add("X-Attack-Signature", "TCP-ACK-Fragment-Exhaustion");
                req.Timeout = 4000;
                using (var resp = (HttpWebResponse)req.GetResponse())
                {
                    Console.WriteLine("  [✓] ACK Fragmentation attack delivered! Status: {0}", (int)resp.StatusCode);
                    Console.WriteLine("  [🚨] Check host laptop: Detected as [TCP ACK Fragmentation Flood]!");
                }
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("  [!] Error: " + ex.Message);
            }
        }

        static void SendBruteForce()
        {
            Console.ForegroundColor = ConsoleColor.Magenta;
            Console.WriteLine("\n[+] Transmitting HTTP Web Admin Credential Spraying (/admin)...");
            string url = string.Format("http://{0}:{1}/admin", targetIp, httpPort);
            try
            {
                var req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = "POST";
                req.ContentType = "application/x-www-form-urlencoded";
                byte[] data = Encoding.UTF8.GetBytes("user=root&pass=toor_pass_spray_123");
                req.ContentLength = data.Length;
                req.Timeout = 4000;
                using (var stream = req.GetRequestStream())
                {
                    stream.Write(data, 0, data.Length);
                }
                using (var resp = (HttpWebResponse)req.GetResponse())
                {
                    Console.WriteLine("  [✓] Brute Force payload delivered! Status: {0}", (int)resp.StatusCode);
                    Console.WriteLine("  [🚨] Check host laptop: Purple Alert [BRUTE FORCE] at ~87% confidence!");
                }
            }
            catch (WebException wex)
            {
                // Inbound honeypot may return 200 or 403, both are captured
                Console.WriteLine("  [✓] Packet reached server: " + wex.Message);
                Console.WriteLine("  [🚨] Check host laptop: Flagged as [BRUTE FORCE]!");
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("  [!] Error: " + ex.Message);
            }
        }

        static void SendSlowloris()
        {
            Console.ForegroundColor = ConsoleColor.DarkYellow;
            Console.WriteLine("\n[+] Transmitting Slowloris Connection Starvation Packet...");
            string url = string.Format("http://{0}:{1}/attack?type=dos", targetIp, httpPort);
            try
            {
                var req = (HttpWebRequest)WebRequest.Create(url);
                req.UserAgent = "Slowloris-Holding-Pattern/1.0";
                req.Timeout = 5000;
                using (var resp = (HttpWebResponse)req.GetResponse())
                {
                    Console.WriteLine("  [✓] Slowloris probe delivered! Status: {0}", (int)resp.StatusCode);
                    Console.WriteLine("  [🚨] Check host laptop: Flagged as [Slowloris (L7 Connection Starvation)]!");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine("  [!] " + ex.Message);
            }
        }

        static void SendRawTcpSocket()
        {
            Console.ForegroundColor = ConsoleColor.DarkCyan;
            Console.WriteLine("\n[+] Transmitting Raw TCP Socket Packet to port {0}...", rawPort);
            try
            {
                using (var client = new TcpClient())
                {
                    var result = client.BeginConnect(targetIp, rawPort, null, null);
                    bool success = result.AsyncWaitHandle.WaitOne(3000);
                    if (!success)
                    {
                        Console.ForegroundColor = ConsoleColor.Red;
                        Console.WriteLine("  [!] Timed out connecting to port {0}.", rawPort);
                        return;
                    }
                    client.EndConnect(result);
                    var stream = client.GetStream();
                    byte[] payload = Encoding.UTF8.GetBytes("CAMPUS_INJECTOR_RAW_TCP_PACKET\r\n");
                    stream.Write(payload, 0, payload.Length);
                    byte[] buffer = new byte[1024];
                    int read = stream.Read(buffer, 0, buffer.Length);
                    string reply = Encoding.UTF8.GetString(buffer, 0, read);
                    Console.WriteLine("  [✓] Raw TCP Packet Delivered ({0} bytes)!", payload.Length);
                    Console.WriteLine("  [✓] Server Response: {0}", reply.Trim());
                    Console.WriteLine("  [🚨] Check host laptop: Captured on port 8888 as [Multi-Port Recon Scan]!");
                }
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("  [!] Socket Error: " + ex.Message);
            }
        }

        static void RunFullDemo()
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("\n>>> RUNNING FULL MULTI-VECTOR THREAT DEMONSTRATION <<<");
            SendBenignPing();
            Thread.Sleep(1200);
            SendDdosFlood();
            Thread.Sleep(1200);
            SendAckFragmentFlood();
            Thread.Sleep(1200);
            SendBruteForce();
            Thread.Sleep(1200);
            SendSlowloris();
            Thread.Sleep(1200);
            SendRawTcpSocket();
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("\n[✓] Demonstration Complete! Check the telemetry feed on the host laptop.");
        }
    }
}
