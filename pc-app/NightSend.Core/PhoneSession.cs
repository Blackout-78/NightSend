using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace NightSend.Core;

public sealed class PhoneInfo
{
    public string Model;
    public long Free;
    public string Path;
    public bool StorageOk;
    public string Root;
}

public sealed class SessionExpiredException : Exception
{
    public SessionExpiredException(string m) : base(m) { }
}

/// <summary>
/// One phone, one session. The session key lives in memory only. After a dropped link (sleep, Wi-Fi loss)
/// it can be used once for a resume within the grace window; every resume rotates it.
/// A manual disconnect (BYE) wipes it at once.
/// </summary>
public sealed class PhoneSession : IDisposable
{
    public const int DefaultPort = 47800;
    /// <summary>Only tests change this.</summary>
    public int Port = DefaultPort;
    public static readonly TimeSpan Grace = TimeSpan.FromMinutes(2);

    readonly Func<DateTime> now;
    TcpClient tcp;
    byte[] resumeKey;
    DateTime? droppedAt;
    DateTime lastIo;

    public SecureStream Stream { get; private set; }
    public string Host { get; private set; }
    public PhoneInfo Info { get; private set; }
    public bool Connected { get { return tcp != null && Stream != null; } }
    public bool CanResume
    {
        get { return resumeKey != null && droppedAt != null && now() - droppedAt.Value <= Grace; }
    }

    public PhoneSession() : this(() => DateTime.UtcNow) { }
    public PhoneSession(Func<DateTime> clock) { now = clock; }

    TcpClient Open(string host)
    {
        TcpClient t = new TcpClient();
        t.SendBufferSize = 1 << 20;
        t.ReceiveTimeout = 30000;
        t.SendTimeout = 30000;
        IAsyncResult ar = t.BeginConnect(host, Port, null, null);
        if (!ar.AsyncWaitHandle.WaitOne(3000)) { t.Close(); throw new IOException("Phone did not answer at " + host); }
        t.EndConnect(ar);
        return t;
    }

    /// <summary>First connection of a session: needs the one-time secret from the QR code.</summary>
    public PhoneInfo Connect(string host, string pairSecret)
    {
        if (!NsCrypto.IsHex(pairSecret, 32)) throw new InvalidOperationException("Show the QR code and scan it with the phone first.");
        return Handshake(host, pairSecret, null);
    }

    /// <summary>After a dropped link: only inside the 2-minute window, with the rotated key.</summary>
    public PhoneInfo Resume()
    {
        if (!CanResume)
        {
            Wipe();
            throw new SessionExpiredException("The 2-minute resume window is over. Show a new QR code and scan it.");
        }
        return Handshake(Host, null, resumeKey);
    }

    PhoneInfo Handshake(string host, string code, byte[] key)
    {
        CloseSocket();
        TcpClient t = Open(host);
        try
        {
            NetworkStream ns = t.GetStream();
            HandshakeResult hr;
            try { hr = NsCrypto.ClientHandshake(ns, code, key); }
            catch (NsAuthException e)
            {
                if (e.Reply == "ERR auth") { Wipe(); throw new IOException("The phone does not know this session any more. Show a new QR code and scan it."); }
                if (e.Reply == "ERR code") throw new IOException("The phone did not accept the pairing. On the phone tap \"Scan the PC's QR code\" first, then connect.");
                throw new IOException("The phone has an older NightSend. Install the newest NightSend.apk from Releases.");
            }
            tcp = t;
            Stream = hr.Stream;
            Host = host;
            resumeKey = hr.NextKey;   // memory only, rotated on every resume
            droppedAt = null;
            Touch();
            NsCrypto.WriteLine(Stream, "HELLO");
            string r = NsCrypto.ReadLine(Stream);
            if (r == null || !r.StartsWith("NIGHTSEND|")) throw new IOException("Not a NightSend phone.");
            string[] p = r.Split('|');
            Info = new PhoneInfo
            {
                Model = p.Length > 1 ? p[1] : "phone",
                Free = p.Length > 2 && long.TryParse(p[2], out long f) ? f : -1,
                Path = p.Length > 3 ? p[3] : "",
                StorageOk = p.Length > 4 && p[4] == "1",
                Root = p.Length > 5 && p[5].Length > 0 ? p[5] : (p.Length > 3 ? p[3] : "")
            };
            return Info;
        }
        catch (Exception)
        {
            try { t.Close(); } catch (Exception) { }
            if (tcp == t) { tcp = null; Stream = null; }
            throw;
        }
    }

    /// <summary>Remember the last time bytes really moved. A sleeping PC notices a dead link late; the window counts from here.</summary>
    public void Touch() { lastIo = now(); }
    public void Send(string line) { NsCrypto.WriteLine(Stream, line); Touch(); }
    public string ReadLine() { string l = NsCrypto.ReadLine(Stream); Touch(); return l; }

    void CloseSocket()
    {
        try { tcp?.Close(); } catch (Exception) { }
        tcp = null; Stream = null;
    }

    /// <summary>The link broke without a goodbye: keep the key for the grace window only.</summary>
    public void MarkDropped()
    {
        CloseSocket();
        if (resumeKey != null && droppedAt == null) droppedAt = lastIo == default(DateTime) ? now() : lastIo;
    }

    /// <summary>Forget the key when the window is over. Safe to call any time.</summary>
    public void ExpireIfDue()
    {
        if (resumeKey != null && droppedAt != null && now() - droppedAt.Value > Grace) Wipe();
    }

    /// <summary>The user pressed Disconnect: tell the phone, then wipe everything at once.</summary>
    public void Disconnect()
    {
        try { if (Stream != null) NsCrypto.WriteLine(Stream, "BYE"); } catch (Exception) { }
        CloseSocket();
        Wipe();
    }

    public void Wipe()
    {
        if (resumeKey != null) Array.Clear(resumeKey, 0, resumeKey.Length);
        resumeKey = null; droppedAt = null; Info = null;
    }

    public void Dispose() { CloseSocket(); Wipe(); }

    /// <summary>Looks for the phone: USB-tethering gateways first, then the hotspot range, then every local /24.</summary>
    public static string FindPhone(Action<string> note = null)
    {
        List<string> cands = new List<string>();
        HashSet<string> locals = new HashSet<string>();
        try
        {
            foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                IPInterfaceProperties ip = ni.GetIPProperties();
                foreach (GatewayIPAddressInformation g in ip.GatewayAddresses)
                    if (g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any)) cands.Add(g.Address.ToString());
                foreach (UnicastIPAddressInformation u in ip.UnicastAddresses)
                {
                    if (u.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    string a = u.Address.ToString();
                    if (a.StartsWith("127.") || a.StartsWith("169.254.")) continue;
                    locals.Add(a);
                }
            }
        }
        catch (Exception) { }
        List<string> prefixes = locals.Select(a => string.Join(".", a.Split('.').Take(3))).Distinct()
            .OrderBy(p => p == "192.168.137" ? 0 : 1).ToList();
        foreach (string pre in prefixes)
            for (int i = 1; i <= 254; i++)
            {
                string a = pre + "." + i;
                if (!locals.Contains(a) && !cands.Contains(a)) cands.Add(a);
            }
        cands = cands.Distinct().ToList();
        note?.Invoke("Searching " + cands.Count + " addresses...");
        List<(string ip, TcpClient c, IAsyncResult ar)> tries = new List<(string, TcpClient, IAsyncResult)>();
        foreach (string a in cands)
        {
            TcpClient c = new TcpClient();
            try { tries.Add((a, c, c.BeginConnect(a, DefaultPort, null, null))); } catch (Exception) { c.Close(); }
        }
        string found = null;
        DateTime end = DateTime.UtcNow.AddMilliseconds(2500);
        while (found == null && DateTime.UtcNow < end)
        {
            foreach (var t in tries)
            {
                if (!t.ar.IsCompleted) continue;
                try { t.c.EndConnect(t.ar); if (t.c.Connected) { found = t.ip; break; } } catch (Exception) { }
            }
            Thread.Sleep(100);
        }
        foreach (var t in tries) { try { t.c.Close(); } catch (Exception) { } }
        return found;
    }
}
