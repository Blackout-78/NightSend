using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using NightSend.Core;

namespace NightSend.Core.Tests;

/// <summary>Plays the Android side of the protocol over loopback: pairing, key rotation, and the file commands.</summary>
public sealed class FakePhone : IDisposable
{
    public readonly string Code = "0123456789abcdef0123456789abcdef";
    public readonly string SaveDir;
    public int Port;
    readonly TcpListener listener;
    readonly Thread thread;
    readonly Dictionary<string, byte[]> keys = new Dictionary<string, byte[]>();   // key id -> key
    readonly object gate = new object();
    bool pairOpen = true;
    public int ByeCount;
    public string LastError;

    public FakePhone()
    {
        SaveDir = Path.Combine(Path.GetTempPath(), "nsfake-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(SaveDir);
        listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        thread = new Thread(Loop) { IsBackground = true };
        thread.Start();
    }

    void AddKey(byte[] k) { lock (gate) { keys[NsCrypto.KeyId(k)] = k; } }
    byte[] FindKey(string id) { lock (gate) { return keys.TryGetValue(id, out byte[] k) ? k : null; } }
    public void WipeKeys() { lock (gate) { keys.Clear(); } }

    void Loop()
    {
        try
        {
            while (true)
            {
                TcpClient c = listener.AcceptTcpClient();
                try { Round(c); }
                catch (Exception e) { LastError = e.Message; }
                finally { try { c.Close(); } catch (Exception) { } }
            }
        }
        catch (Exception) { }
    }

    void Round(TcpClient c)
    {
        NetworkStream raw = c.GetStream();
        string first = NsCrypto.ReadLine(raw);
        if (first == null) return;
        byte[] pc = NsCrypto.FromHex(first.Substring(4));
        using ECDiffieHellman k = NsCrypto.NewKey();
        byte[] ph = NsCrypto.PubRaw(k);
        byte[] zh = NsCrypto.Shared(k, pc);
        NsCrypto.WriteLine(raw, NsCrypto.Hex(ph));
        string[] w = NsCrypto.ReadLine(raw).Split(' ');
        byte[] t = NsCrypto.Cat(pc, ph);
        bool pairing = w[0] == "PAIR";
        byte[] key = pairing ? (pairOpen ? NsCrypto.Utf8(Code) : null) : FindKey(w[1]);
        string proof = pairing ? w[1] : w[2];
        if (key == null || !NsCrypto.Equal(NsCrypto.FromHex(proof), NsCrypto.Hmac(key, NsCrypto.Utf8("NS2-C"), t)))
        {
            NsCrypto.WriteLine(raw, pairing ? "ERR code" : "ERR auth");
            return;
        }
        NsCrypto.WriteLine(raw, "OK " + NsCrypto.Hex(NsCrypto.Hmac(key, NsCrypto.Utf8("NS2-S"), t)));
        if (pairing) { AddKey(NsCrypto.Hmac(zh, NsCrypto.Utf8("NS2-PAIRKEY"), t)); pairOpen = false; }
        else AddKey(NsCrypto.Hmac(key, NsCrypto.Utf8("NS2-ROT"), zh, t));
        byte[] master = NsCrypto.Hmac(key, NsCrypto.Utf8("NS2-MASTER"), zh, t);
        SecureStream s = new SecureStream(raw,
            NsCrypto.Hmac(master, NsCrypto.Utf8("s2c-enc")), NsCrypto.Hmac(master, NsCrypto.Utf8("s2c-mac")),
            NsCrypto.Hmac(master, NsCrypto.Utf8("c2s-enc")), NsCrypto.Hmac(master, NsCrypto.Utf8("c2s-mac")));
        string line;
        while ((line = NsCrypto.ReadLine(s)) != null)
        {
            if (line == "HELLO") NsCrypto.WriteLine(s, "NIGHTSEND|Fake Phone|1000000000|" + SaveDir + "|1|" + SaveDir);
            else if (line == "LIST")
            {
                foreach (string f in Directory.GetFiles(SaveDir, "*", SearchOption.AllDirectories))
                    NsCrypto.WriteLine(s, new FileInfo(f).Length + "|" + Path.GetRelativePath(SaveDir, f).Replace('\\', '/'));
                NsCrypto.WriteLine(s, "END");
            }
            else if (line.StartsWith("PUT "))
            {
                string[] p = line.Split(' ', 3);
                long size = long.Parse(p[1]);
                string target = Path.Combine(SaveDir, p[2]);
                Directory.CreateDirectory(Path.GetDirectoryName(target));
                using (FileStream fs = File.Create(target))
                {
                    byte[] buf = new byte[65536]; long left = size;
                    while (left > 0) { int n = s.Read(buf, 0, (int)Math.Min(buf.Length, left)); if (n <= 0) throw new IOException("eof"); fs.Write(buf, 0, n); left -= n; }
                }
                NsCrypto.WriteLine(s, "OK");
            }
            else if (line.StartsWith("HASH "))
            {
                string target = Path.Combine(SaveDir, line.Substring(5));
                NsCrypto.WriteLine(s, File.Exists(target) ? "OK|" + NsCrypto.Hex(SHA256.HashData(File.ReadAllBytes(target))) : "ERR no such file");
            }
            else if (line == "BYE") { ByeCount++; WipeKeys(); return; }
            else NsCrypto.WriteLine(s, "ERR unknown command");
        }
    }

    public void Dispose()
    {
        try { listener.Stop(); } catch (Exception) { }
        try { Directory.Delete(SaveDir, true); } catch (Exception) { }
    }
}
