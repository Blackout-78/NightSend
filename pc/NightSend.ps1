# NightSend PC (v1.1.0 - QR carries the PC address, no searching - encrypted + QR pairing + tray + keeps folders / auto-sort / pick the phone folder + no freezing + auto-reconnect)
# Sends a whole folder from this PC to the NightSend phone app.
# Both devices on the same Wi-Fi: the PC finds the phone by itself, you pair once by scanning a QR code with the phone. No internet, no cloud, no extra downloads.
# Skips files already on the phone, re-sends unfinished ones, phone checks every file's size.

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
# Any unexpected error is written to %APPDATA%\NightSend\crash.log instead of silently closing the app.
[System.Windows.Forms.Application]::SetUnhandledExceptionMode([System.Windows.Forms.UnhandledExceptionMode]::CatchException)
function Write-Crash([string]$m) {
    try {
        $d = Join-Path $env:APPDATA "NightSend"
        [void](New-Item -ItemType Directory -Force -Path $d)
        [IO.File]::AppendAllText((Join-Path $d "crash.log"), ((Get-Date -Format s) + "  " + $m + "`r`n"))
    } catch {}
}
[System.Windows.Forms.Application]::add_ThreadException({ param($s, $e) Write-Crash ("UI error: " + $e.Exception.ToString()) })

# Keeps Windows from sleeping while a transfer runs.
try {
    Add-Type -Namespace NS -Name Power -MemberDefinition '[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint f);'
} catch {}
function Keep-Awake([bool]$on) {
    try { if ($on) { [void][NS.Power]::SetThreadExecutionState([uint32]2147483649) } else { [void][NS.Power]::SetThreadExecutionState([uint32]2147483648) } } catch {}
}

# ---------- NightSend protocol v2: key exchange + encrypted frames (same as Secure.java on the phone) ----------
Add-Type -AssemblyName System.Security
$NsCryptoSource = @'
//CS-BEGIN
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

public class NsAuthException : Exception {
    public string Reply;
    public NsAuthException(string reply) : base(reply) { Reply = reply; }
}

public static class NsCrypto {
    public const int MaxPlain = 262144;
    public const int MaxFrame = 16 + 262144 + 16 + 32;

    public static byte[] Cat(params byte[][] parts) {
        int n = 0; foreach (byte[] p in parts) n += p.Length;
        byte[] r = new byte[n]; int o = 0;
        foreach (byte[] p in parts) { Buffer.BlockCopy(p, 0, r, o, p.Length); o += p.Length; }
        return r;
    }
    public static byte[] Utf8(string s) { return new UTF8Encoding(false).GetBytes(s); }
    public static byte[] Hmac(byte[] key, params byte[][] parts) {
        using (HMACSHA256 h = new HMACSHA256(key)) { return h.ComputeHash(Cat(parts)); }
    }
    public static byte[] Sha256(byte[] b) { using (SHA256 h = SHA256.Create()) { return h.ComputeHash(b); } }
    public static string Hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        foreach (byte x in b) sb.Append(x.ToString("x2"));
        return sb.ToString();
    }
    public static bool IsHex(string s, int len) {
        if (s == null || s.Length != len) return false;
        foreach (char c in s) { if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false; }
        return true;
    }
    public static byte[] FromHex(string s) {
        byte[] r = new byte[s.Length / 2];
        for (int i = 0; i < r.Length; i++) r[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
        return r;
    }
    public static bool Equal(byte[] a, byte[] b) {
        if (a.Length != b.Length) return false;
        int d = 0; for (int i = 0; i < a.Length; i++) d |= a[i] ^ b[i];
        return d == 0;
    }
    public static byte[] Seq(ulong n) {
        byte[] b = new byte[8];
        for (int i = 7; i >= 0; i--) { b[i] = (byte)(n & 0xFF); n >>= 8; }
        return b;
    }
    public static string KeyId(byte[] pairKey) {
        byte[] h = Sha256(pairKey); byte[] r = new byte[8]; Buffer.BlockCopy(h, 0, r, 0, 8); return Hex(r);
    }

    public static ECDiffieHellmanCng NewKey() {
        ECDiffieHellmanCng k = new ECDiffieHellmanCng(256);
        k.KeyDerivationFunction = ECDiffieHellmanKeyDerivationFunction.Hash;
        k.HashAlgorithm = CngAlgorithm.Sha256;
        return k;
    }
    // 64 raw bytes: X then Y (the Windows blob has an 8 byte header in front)
    public static byte[] PubRaw(ECDiffieHellmanCng k) {
        byte[] blob = k.Key.Export(CngKeyBlobFormat.EccPublicBlob);
        byte[] raw = new byte[64]; Buffer.BlockCopy(blob, 8, raw, 0, 64); return raw;
    }
    // SHA-256 of the shared secret, the same value the phone derives
    public static byte[] Shared(ECDiffieHellmanCng k, byte[] peerRaw) {
        if (peerRaw.Length != 64) throw new IOException("bad public key");
        byte[] blob = new byte[72];
        blob[0] = 0x45; blob[1] = 0x43; blob[2] = 0x4B; blob[3] = 0x31; blob[4] = 0x20;   // "ECK1", 32 byte coordinates
        Buffer.BlockCopy(peerRaw, 0, blob, 8, 64);
        using (CngKey pk = CngKey.Import(blob, CngKeyBlobFormat.EccPublicBlob)) { return k.DeriveKeyMaterial(pk); }
    }

    public static string ReadLine(Stream s) {
        StringBuilder sb = new StringBuilder();
        byte[] one = new byte[1];
        while (true) {
            int n = s.Read(one, 0, 1);
            if (n <= 0) { if (sb.Length == 0) return null; break; }
            if (one[0] == 10) break;
            if (one[0] != 13) sb.Append((char)one[0]);
            if (sb.Length > 1024) throw new IOException("line too long");
        }
        return sb.ToString();
    }
    public static void WriteLine(Stream s, string line) {
        byte[] b = Utf8(line + "\n"); s.Write(b, 0, b.Length); s.Flush();
    }

    // PC side. pairKey != null: use the saved key (AUTH). Otherwise use the one-time 128-bit pairing secret from the QR code (PAIR).
    public static SecureStream ClientHandshake(Stream raw, string code, byte[] pairKey, out byte[] newPairKey) {
        newPairKey = null;
        ECDiffieHellmanCng k = NewKey();
        byte[] pc = PubRaw(k);
        WriteLine(raw, "NS2 " + Hex(pc));
        string r = ReadLine(raw);
        if (r == null) throw new IOException("The phone closed the connection.");
        if (!IsHex(r, 128)) throw new NsAuthException("ERR version");
        byte[] ph = FromHex(r);
        byte[] t = Cat(pc, ph);
        byte[] zh = Shared(k, ph);
        byte[] key;
        if (pairKey != null) {
            key = pairKey;
            WriteLine(raw, "AUTH " + KeyId(pairKey) + " " + Hex(Hmac(key, Utf8("NS2-C"), t)));
        } else {
            key = Utf8(code);
            WriteLine(raw, "PAIR " + Hex(Hmac(key, Utf8("NS2-C"), t)));
        }
        string ok = ReadLine(raw);
        if (ok == null) throw new IOException("The phone closed the connection.");
        if (ok.StartsWith("ERR")) throw new NsAuthException(ok);
        if (!ok.StartsWith("OK ") || !IsHex(ok.Substring(3), 64)) throw new IOException("Unexpected answer from the phone.");
        if (!Equal(FromHex(ok.Substring(3)), Hmac(key, Utf8("NS2-S"), t))) throw new IOException("The phone could not prove who it is. Not trusted.");
        byte[] master = Hmac(key, Utf8("NS2-MASTER"), zh, t);
        newPairKey = pairKey != null ? pairKey : Hmac(zh, Utf8("NS2-PAIRKEY"), t);
        return new SecureStream(raw,
            Hmac(master, Utf8("c2s-enc")), Hmac(master, Utf8("c2s-mac")),
            Hmac(master, Utf8("s2c-enc")), Hmac(master, Utf8("s2c-mac")));
    }

    // ---- self test (used by the build, never by the app): plays the phone over loopback ----
    static void ServerRound(TcpClient c, string code, ref byte[] stored) {
        NetworkStream raw = c.GetStream();
        string first = ReadLine(raw);
        byte[] pc = FromHex(first.Substring(4));
        ECDiffieHellmanCng k = NewKey();
        byte[] ph = PubRaw(k); byte[] zh = Shared(k, pc);
        WriteLine(raw, Hex(ph));
        string[] w = ReadLine(raw).Split(' ');
        byte[] t = Cat(pc, ph);
        bool pairing = w[0] == "PAIR";
        byte[] key = pairing ? Utf8(code) : stored;
        string proof = pairing ? w[1] : w[2];
        if (key == null || !Equal(FromHex(proof), Hmac(key, Utf8("NS2-C"), t))) { WriteLine(raw, pairing ? "ERR code" : "ERR auth"); return; }
        WriteLine(raw, "OK " + Hex(Hmac(key, Utf8("NS2-S"), t)));
        if (pairing) stored = Hmac(zh, Utf8("NS2-PAIRKEY"), t);
        byte[] master = Hmac(key, Utf8("NS2-MASTER"), zh, t);
        SecureStream s = new SecureStream(raw,
            Hmac(master, Utf8("s2c-enc")), Hmac(master, Utf8("s2c-mac")),
            Hmac(master, Utf8("c2s-enc")), Hmac(master, Utf8("c2s-mac")));
        string cmd = ReadLine(s);
        byte[] buf = new byte[1000000]; int got = 0;
        while (got < buf.Length) { int n = s.Read(buf, got, buf.Length - got); if (n <= 0) throw new IOException("eof"); got += n; }
        WriteLine(s, "ECHO " + cmd + " " + Hex(Sha256(buf)));
    }

    public static string SelfTest() {
        if (NsQr.Check() != "ab58fb4308d7ab7a050645c269e34e918ef4a81b4a5477d5a9ac6e052257cd0a") return "FAIL: QR code picture is not what the reference makes";
        try { NsQr.Encode(new byte[42]); } catch (Exception e) { return "FAIL: v4 QR payload (42 bytes) does not fit: " + e.Message; }
        TcpListener l = new TcpListener(IPAddress.Loopback, 0); l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        string error = null; byte[] stored = null;
        Thread th = new Thread(delegate() {
            try { for (int i = 0; i < 3; i++) { using (TcpClient c = l.AcceptTcpClient()) { ServerRound(c, "0123456789abcdef0123456789abcdef", ref stored); } } }
            catch (Exception e) { error = "server: " + e.ToString(); }
        });
        th.Start();
        try {
            byte[] np;
            // 1: wrong code is refused
            using (TcpClient c = new TcpClient("127.0.0.1", port)) {
                try { ClientHandshake(c.GetStream(), "00000000000000000000000000000000", null, out np); return "FAIL: wrong code was accepted"; }
                catch (NsAuthException e) { if (e.Reply != "ERR code") return "FAIL: " + e.Reply; }
            }
            // 2: pair with the code, send 1 MB, check the phone saw the same bytes
            byte[] key = null; byte[] data = new byte[1000000]; new Random(7).NextBytes(data);
            using (TcpClient c = new TcpClient("127.0.0.1", port)) {
                SecureStream s = ClientHandshake(c.GetStream(), "0123456789abcdef0123456789abcdef", null, out key);
                WriteLine(s, "HELLO"); s.Write(data, 0, data.Length); s.Flush();
                if (ReadLine(s) != "ECHO HELLO " + Hex(Sha256(data))) return "FAIL: pair round data mismatch";
            }
            // 3: come back with the saved key only
            using (TcpClient c = new TcpClient("127.0.0.1", port)) {
                SecureStream s = ClientHandshake(c.GetStream(), "", key, out np);
                WriteLine(s, "AGAIN"); s.Write(data, 0, data.Length); s.Flush();
                if (ReadLine(s) != "ECHO AGAIN " + Hex(Sha256(data))) return "FAIL: key round data mismatch";
            }
        } catch (Exception e) { return "FAIL: " + e.ToString(); }
        th.Join(10000); l.Stop();
        return error == null ? "OK" : "FAIL: " + error;
    }
}

public class SecureStream : Stream {
    Stream inner; byte[] sEnc, sMac, rEnc, rMac;
    ulong sSeq = 0, rSeq = 0;
    byte[] rbuf = new byte[0]; int rpos = 0;
    object wlock = new object();
    static RandomNumberGenerator rng = RandomNumberGenerator.Create();

    public SecureStream(Stream inner, byte[] sEnc, byte[] sMac, byte[] rEnc, byte[] rMac) {
        this.inner = inner; this.sEnc = sEnc; this.sMac = sMac; this.rEnc = rEnc; this.rMac = rMac;
    }
    public bool DataAvailable {
        get {
            if (rpos < rbuf.Length) return true;
            NetworkStream ns = inner as NetworkStream;
            return ns != null && ns.DataAvailable;
        }
    }
    public override bool CanRead { get { return true; } }
    public override bool CanWrite { get { return true; } }
    public override bool CanSeek { get { return false; } }
    public override long Length { get { throw new NotSupportedException(); } }
    public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
    public override long Seek(long o, SeekOrigin so) { throw new NotSupportedException(); }
    public override void SetLength(long v) { throw new NotSupportedException(); }
    public override void Flush() { inner.Flush(); }

    public override void Write(byte[] buffer, int offset, int count) {
        lock (wlock) {
            while (count > 0) {
                int n = Math.Min(count, NsCrypto.MaxPlain);
                byte[] iv = new byte[16]; rng.GetBytes(iv);
                byte[] ct;
                using (Aes aes = Aes.Create()) {
                    aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7;
                    using (ICryptoTransform t = aes.CreateEncryptor(sEnc, iv)) { ct = t.TransformFinalBlock(buffer, offset, n); }
                }
                byte[] mac = NsCrypto.Hmac(sMac, NsCrypto.Seq(sSeq), iv, ct); sSeq++;
                int len = 16 + ct.Length + 32;
                byte[] f = new byte[4 + len];
                f[0] = (byte)(len >> 24); f[1] = (byte)(len >> 16); f[2] = (byte)(len >> 8); f[3] = (byte)len;
                Buffer.BlockCopy(iv, 0, f, 4, 16);
                Buffer.BlockCopy(ct, 0, f, 20, ct.Length);
                Buffer.BlockCopy(mac, 0, f, 20 + ct.Length, 32);
                inner.Write(f, 0, f.Length);
                offset += n; count -= n;
            }
        }
    }

    public override int Read(byte[] buffer, int offset, int count) {
        if (count == 0) return 0;
        if (rpos >= rbuf.Length) { if (!NextFrame()) return 0; }
        int n = Math.Min(count, rbuf.Length - rpos);
        Buffer.BlockCopy(rbuf, rpos, buffer, offset, n);
        rpos += n;
        return n;
    }

    byte[] ReadExact(int len, int have, byte[] f) {
        while (have < len) {
            int m = inner.Read(f, have, len - have);
            if (m <= 0) throw new IOException("connection closed");
            have += m;
        }
        return f;
    }

    bool NextFrame() {
        byte[] h = new byte[4];
        int g = inner.Read(h, 0, 4);
        if (g <= 0) return false;
        ReadExact(4, g, h);
        int len = (h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3];
        if (len < 64 || len > NsCrypto.MaxFrame) throw new IOException("bad frame size");
        byte[] f = ReadExact(len, 0, new byte[len]);
        byte[] iv = new byte[16]; Buffer.BlockCopy(f, 0, iv, 0, 16);
        byte[] ct = new byte[len - 48]; Buffer.BlockCopy(f, 16, ct, 0, ct.Length);
        byte[] mac = new byte[32]; Buffer.BlockCopy(f, len - 32, mac, 0, 32);
        if (!NsCrypto.Equal(mac, NsCrypto.Hmac(rMac, NsCrypto.Seq(rSeq), iv, ct))) throw new IOException("bad frame signature");
        using (Aes aes = Aes.Create()) {
            aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7;
            using (ICryptoTransform t = aes.CreateDecryptor(rEnc, iv)) { rbuf = t.TransformFinalBlock(ct, 0, ct.Length); }
        }
        rpos = 0; rSeq++;
        return true;
    }
}
// QR code for pairing: version 3, error correction M, byte mode, up to 42 bytes. Checked at build time.
public static class NsQr {
    const int N = 29, DATA = 44, EC = 26;
    static int[] EXP = new int[512];
    static int[] LOG = new int[256];
    static NsQr() {
        int x = 1;
        for (int i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x <<= 1; if ((x & 0x100) != 0) x ^= 0x11D; }
        for (int i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
    }
    static int GMul(int a, int b) { if (a == 0 || b == 0) return 0; return EXP[LOG[a] + LOG[b]]; }
    static int[] Generator(int deg) {
        int[] g = new int[] { 1 };
        for (int i = 0; i < deg; i++) {
            int[] ng = new int[g.Length + 1];
            for (int j = 0; j < g.Length; j++) { ng[j] ^= g[j]; ng[j + 1] ^= GMul(g[j], EXP[i]); }
            g = ng;
        }
        return g;
    }
    static int[] Remainder(int[] data, int deg) {
        int[] g = Generator(deg);
        int[] res = new int[data.Length + deg];
        Array.Copy(data, 0, res, 0, data.Length);
        for (int i = 0; i < data.Length; i++) {
            int c = res[i];
            if (c != 0) for (int j = 1; j < g.Length; j++) res[i + j] ^= GMul(g[j], c);
        }
        int[] r = new int[deg];
        Array.Copy(res, data.Length, r, 0, deg);
        return r;
    }
    static void Put(System.Collections.Generic.List<int> bits, int v, int n) { for (int i = n - 1; i >= 0; i--) bits.Add((v >> i) & 1); }
    static int[] Codewords(byte[] p) {
        if (p.Length > 42) throw new ArgumentException("payload too long");
        System.Collections.Generic.List<int> bits = new System.Collections.Generic.List<int>();
        Put(bits, 4, 4);
        Put(bits, p.Length, 8);
        for (int i = 0; i < p.Length; i++) Put(bits, p[i], 8);
        int cap = DATA * 8;
        Put(bits, 0, Math.Min(4, cap - bits.Count));
        while (bits.Count % 8 != 0) bits.Add(0);
        int[] all = new int[DATA + EC];
        int n = 0;
        for (int i = 0; i < bits.Count; i += 8) {
            int v = 0;
            for (int j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
            all[n++] = v;
        }
        int k = 0;
        while (n < DATA) { all[n++] = (k % 2 == 0) ? 0xEC : 0x11; k++; }
        int[] data = new int[DATA];
        Array.Copy(all, 0, data, 0, DATA);
        int[] ec = Remainder(data, EC);
        Array.Copy(ec, 0, all, DATA, EC);
        return all;
    }
    static void SetF(bool[,] m, bool[,] f, int r, int c, bool v) { m[r, c] = v; f[r, c] = true; }
    static void Blank(bool[,] m, bool[,] f) {
        int[][] corners = new int[][] { new int[] { 0, 0 }, new int[] { 0, N - 7 }, new int[] { N - 7, 0 } };
        foreach (int[] co in corners) {
            for (int dr = -1; dr <= 7; dr++) for (int dc = -1; dc <= 7; dc++) {
                int r = co[0] + dr, c = co[1] + dc;
                if (r >= 0 && r < N && c >= 0 && c < N) {
                    bool inside = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
                    bool dark = inside && (dr == 0 || dr == 6 || dc == 0 || dc == 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
                    SetF(m, f, r, c, dark);
                }
            }
        }
        for (int i = 8; i < N - 8; i++) { SetF(m, f, 6, i, i % 2 == 0); SetF(m, f, i, 6, i % 2 == 0); }
        for (int dr = -2; dr <= 2; dr++) for (int dc = -2; dc <= 2; dc++)
            SetF(m, f, 22 + dr, 22 + dc, Math.Max(Math.Abs(dr), Math.Abs(dc)) != 1);
        for (int i = 0; i < 9; i++) { f[8, i] = true; f[i, 8] = true; }
        for (int i = 0; i < 8; i++) { f[8, N - 1 - i] = true; f[N - 1 - i, 8] = true; }
        SetF(m, f, N - 8, 8, true);
    }
    static void PlaceData(bool[,] m, bool[,] f, int[] cws) {
        int total = cws.Length * 8 + 7;
        int[] bits = new int[total];
        int n = 0;
        foreach (int cw in cws) for (int i = 7; i >= 0; i--) bits[n++] = (cw >> i) & 1;
        int idx = 0;
        int c = N - 1;
        bool up = true;
        while (c > 0) {
            if (c == 6) c--;
            for (int k = 0; k < N; k++) {
                int r = up ? N - 1 - k : k;
                for (int d = 0; d < 2; d++) {
                    int cc = c - d;
                    if (!f[r, cc]) { m[r, cc] = idx < total && bits[idx] == 1; idx++; }
                }
            }
            up = !up;
            c -= 2;
        }
    }
    static bool MaskBit(int mask, int r, int c) {
        switch (mask) {
            case 0: return (r + c) % 2 == 0;
            case 1: return r % 2 == 0;
            case 2: return c % 3 == 0;
            case 3: return (r + c) % 3 == 0;
            case 4: return (r / 2 + c / 3) % 2 == 0;
            case 5: return (r * c) % 2 + (r * c) % 3 == 0;
            case 6: return ((r * c) % 2 + (r * c) % 3) % 2 == 0;
            default: return ((r + c) % 2 + (r * c) % 3) % 2 == 0;
        }
    }
    static bool[,] ApplyMask(bool[,] m, bool[,] f, int mask) {
        bool[,] o = new bool[N, N];
        for (int r = 0; r < N; r++) for (int c = 0; c < N; c++) {
            o[r, c] = m[r, c];
            if (!f[r, c] && MaskBit(mask, r, c)) o[r, c] = !o[r, c];
        }
        return o;
    }
    static int FormatBits(int mask) {
        int data = mask;
        int rem = data;
        for (int i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        return ((data << 10) | rem) ^ 0x5412;
    }
    static bool FBit(int bits, int i) { return ((bits >> i) & 1) != 0; }
    static void DrawFormat(bool[,] m, int mask) {
        int bits = FormatBits(mask);
        for (int i = 0; i < 6; i++) m[i, 8] = FBit(bits, i);
        m[7, 8] = FBit(bits, 6); m[8, 8] = FBit(bits, 7); m[8, 7] = FBit(bits, 8);
        for (int i = 9; i < 15; i++) m[8, 14 - i] = FBit(bits, i);
        for (int i = 0; i < 8; i++) m[8, N - 1 - i] = FBit(bits, i);
        for (int i = 8; i < 15; i++) m[N - 15 + i, 8] = FBit(bits, i);
        m[N - 8, 8] = true;
    }
    static bool[] PAT1 = new bool[] { true, false, true, true, true, false, true, false, false, false, false };
    static bool[] PAT2 = new bool[] { false, false, false, false, true, false, true, true, true, false, true };
    static int Penalty(bool[,] m) {
        int s = 0;
        for (int pass = 0; pass < 2; pass++) {
            for (int a = 0; a < N; a++) {
                bool[] line = new bool[N];
                for (int b = 0; b < N; b++) line[b] = pass == 0 ? m[a, b] : m[b, a];
                int run = 1;
                for (int i = 1; i < N; i++) {
                    if (line[i] == line[i - 1]) run++;
                    else { if (run >= 5) s += 3 + (run - 5); run = 1; }
                }
                if (run >= 5) s += 3 + (run - 5);
                for (int i = 0; i + 11 <= N; i++) {
                    bool e1 = true, e2 = true;
                    for (int j = 0; j < 11; j++) { if (line[i + j] != PAT1[j]) e1 = false; if (line[i + j] != PAT2[j]) e2 = false; }
                    if (e1 || e2) s += 40;
                }
            }
        }
        for (int r = 0; r < N - 1; r++) for (int c = 0; c < N - 1; c++)
            if (m[r, c] == m[r, c + 1] && m[r, c] == m[r + 1, c] && m[r, c] == m[r + 1, c + 1]) s += 3;
        int dark = 0;
        for (int r = 0; r < N; r++) for (int c = 0; c < N; c++) if (m[r, c]) dark++;
        int total = N * N;
        int k = (Math.Abs(dark * 20 - total * 10) + total - 1) / total - 1;
        s += k * 10;
        return s;
    }
    // Returns the 29 x 29 module grid (true = dark). No quiet zone.
    public static bool[,] Encode(byte[] payload) {
        bool[,] m = new bool[N, N];
        bool[,] f = new bool[N, N];
        Blank(m, f);
        PlaceData(m, f, Codewords(payload));
        bool[,] best = null; int bestP = 0;
        for (int mask = 0; mask < 8; mask++) {
            bool[,] t = ApplyMask(m, f, mask);
            DrawFormat(t, mask);
            int p = Penalty(t);
            if (best == null || p < bestP) { best = t; bestP = p; }
        }
        return best;
    }
    // Used by the build self-test: a fixed text must always give exactly this picture.
    public static string Check() {
        bool[,] m = Encode(Encoding.UTF8.GetBytes("NS3:00112233445566778899aabbccddeeff"));
        StringBuilder sb = new StringBuilder();
        for (int r = 0; r < N; r++) {
            if (r > 0) sb.Append('\n');
            for (int c = 0; c < N; c++) sb.Append(m[r, c] ? '1' : '0');
        }
        using (SHA256 h = SHA256.Create()) {
            byte[] d = h.ComputeHash(Encoding.UTF8.GetBytes(sb.ToString()));
            StringBuilder o = new StringBuilder();
            foreach (byte b in d) o.Append(b.ToString("x2"));
            return o.ToString();
        }
    }
}
//CS-END
'@
Add-Type -ReferencedAssemblies System.Core -TypeDefinition $NsCryptoSource
$script:Quit = $false

$Port = 47800
# After the first pairing the PC keeps a secret key (locked to this Windows user) instead of the code.
$CodeDir = Join-Path $env:APPDATA "NightSend"
$KeyFile = Join-Path $CodeDir "pairing-key.dat"
try { [void](New-Item -ItemType Directory -Force -Path $CodeDir) } catch {}
# One window only. A second start (the right-click "Send via NightSend") hands its files to the open window and leaves.
$script:ArgPaths = @($args | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
$script:OneWin = New-Object Threading.Mutex($false, "Local\NightSendOneWindow")
$gotIt = $true
if (-not $env:NS_SHOT) { try { $gotIt = $script:OneWin.WaitOne(0) } catch { $gotIt = $true } }
if (-not $gotIt) {
    if ($script:ArgPaths.Count) { try { [IO.File]::AppendAllLines((Join-Path $CodeDir "send-queue.txt"), [string[]]$script:ArgPaths) } catch {} }
    exit
}
$script:PairKey = $null   # the session key lives in memory only; an old saved key file is removed
try { Remove-Item -LiteralPath $KeyFile -Force -ErrorAction SilentlyContinue } catch {}
function Save-PairKey($key) { $script:PairKey = $key }
$script:PairSecret = $null; $script:PairSecretAt = $null
function New-PairSecret {
    $b = New-Object byte[] 16
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($b); $rng.Dispose()
    (($b | ForEach-Object { $_.ToString("x2") }) -join "")
}
$StrictFile = Join-Path $CodeDir "strict.flag"
$script:Strict = $false
try { Remove-Item -LiteralPath $StrictFile -Force -ErrorAction SilentlyContinue } catch {}
function Forget-PairKey { $script:PairKey = $null; try { Remove-Item -LiteralPath $KeyFile -Force -ErrorAction SilentlyContinue } catch {} }
$Utf8 = New-Object System.Text.UTF8Encoding($false)
$script:Tcp = $null; $script:Ns = $null; $script:Rd = $null
$script:PhoneIp = $null; $script:PhoneFree = -1; $script:PhonePath = ""; $script:PhoneRoot = ""; $script:DestPath = ""
$script:Queue = New-Object System.Collections.ArrayList
$script:Failed = New-Object System.Collections.ArrayList
$script:Index = 0; $script:Fs = $null; $script:Left = [int64]0
$script:TotalBytes = [int64]0; $script:DoneBytes = [int64]0; $script:CurBytes = [int64]0
$script:StartTime = $null; $script:Running = $false
$script:Pend = $null; $script:PendN = 0; $script:AwaitOk = $false; $script:OkSince = $null
$script:Retries = 0; $script:RetryAt = $null; $script:LastProgress = Get-Date
$script:Buf = New-Object byte[] (1MB)

# ---------- colours ----------
$cBg     = [Drawing.Color]::FromArgb(28,28,34)
$cPanel  = [Drawing.Color]::FromArgb(42,42,50)
$cRail   = [Drawing.Color]::FromArgb(20,20,26)
$cTint   = [Drawing.Color]::FromArgb(42,18,22)
$cText   = [Drawing.Color]::FromArgb(232,232,236)
$cDim    = [Drawing.Color]::FromArgb(154,154,164)
$cAccent = [Drawing.Color]::FromArgb(192,40,60)
$cBad    = [Drawing.Color]::FromArgb(220,70,80)
$cGood   = [Drawing.Color]::FromArgb(90,170,110)
$fUi     = New-Object Drawing.Font("Segoe UI", 10)
$fBold   = New-Object Drawing.Font("Segoe UI Semibold", 10)

# ---------- helpers ----------
function Log([string]$msg) { $txtLog.AppendText((Get-Date -Format "HH:mm:ss") + "  " + $msg + "`r`n") }

function Fmt([double]$b) {
    $u = "B","KB","MB","GB","TB"; $i = 0
    while ($b -ge 1024 -and $i -lt 4) { $b /= 1024; $i++ }
    "{0:N1} {1}" -f $b, $u[$i]
}

function Send-Line([string]$s) {
    $bytes = $Utf8.GetBytes($s + "`n")
    $script:Ns.Write($bytes, 0, $bytes.Length)
    $script:Ns.Flush()
}

function Close-Conn {
    try { if ($script:Ns) { Send-Line "BYE" } } catch {}
    try { if ($script:Tcp) { $script:Tcp.Close() } } catch {}
    $script:Tcp = $null; $script:Ns = $null; $script:Rd = $null
}

function Open-Conn([string]$ip) {
    Close-Conn
    $t = New-Object Net.Sockets.TcpClient
    $t.SendBufferSize = 1MB
    $t.ReceiveTimeout = 30000
    $t.SendTimeout = 30000
    $ar = $t.BeginConnect($ip, $Port, $null, $null)
    if (-not $ar.AsyncWaitHandle.WaitOne(3000)) { $t.Close(); throw "Phone did not answer at $ip" }
    $t.EndConnect($ar)
    $script:Tcp = $t
    $script:Ns = $t.GetStream()
    $script:Rd = New-Object IO.StreamReader($script:Ns, $Utf8)
}

function Say-Hello {
    if ($script:PairSecret -and ((Get-Date) - $script:PairSecretAt).TotalMinutes -gt 10) { $script:PairSecret = $null }
    $code = $script:PairSecret
    if (-not $script:PairKey -and -not $code) { throw "Press 'Pair with QR', scan the picture with the NightSend phone app, then press Find phone." }
    $useKey = $script:PairKey
    if ($code) { $useKey = $null }   # a fresh QR pairing always wins over an old saved key
    $newKey = $null
    try {
        $sec = [NsCrypto]::ClientHandshake($script:Ns, $code, $useKey, [ref]$newKey)
    } catch {
        $e = $_.Exception
        while ($e.InnerException) { $e = $e.InnerException }
        if ($e -is [NsAuthException]) {
            if ($e.Reply -eq "ERR auth") { Forget-PairKey; throw "Session ended (more than 2 minutes since the last link). Scan the new QR code on the phone." }
            if ($e.Reply -eq "ERR code") { $script:PairSecret = $null; throw "The phone did not accept the pairing. On the phone tap 'Scan the PC's QR code' first. If it still fails press New QR code and scan again." }
            throw "The phone has an older NightSend. Install the newest NightSend.apk from Releases."
        }
        throw $e.Message
    }
    $script:Ns = $sec
    $script:Rd = New-Object IO.StreamReader($sec, $Utf8)
    $script:PairSecret = $null   # the QR secret works once
    # strict mode: the key is not kept, the next session needs a new QR
    if ($newKey -and (-not $script:PairKey -or -not [NsCrypto]::Equal([byte[]]$newKey, [byte[]]$script:PairKey))) { Save-PairKey $newKey }
    Send-Line "HELLO"
    $r = $script:Rd.ReadLine()
    if (-not $r -or -not $r.StartsWith("NIGHTSEND|")) { throw "Not a NightSend phone." }
    $p = $r.Split("|")
    $script:PhoneFree = [int64]$p[2]
    $root = $p[3]; if ($p.Length -gt 5 -and $p[5]) { $root = $p[5] }
    return @{ Model = $p[1]; Free = [int64]$p[2]; Path = $p[3]; StorageOk = ($p[4] -eq "1"); Root = $root }
}

# Look for the phone: USB-tethering gateways first, then the PC hotspot range, then every local /24.
function Find-PhoneIp {
    $cands = New-Object System.Collections.ArrayList
    try {
        Get-NetIPConfiguration -ErrorAction SilentlyContinue | ForEach-Object {
            foreach ($g in $_.IPv4DefaultGateway) { if ($g.NextHop -and $g.NextHop -ne "0.0.0.0") { [void]$cands.Add($g.NextHop) } }
        }
    } catch {}
    $locals = @()
    try {
        $locals = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
            Select-Object -ExpandProperty IPAddress
    } catch {}
    $prefixes = @($locals | ForEach-Object { ($_ -split "\.")[0..2] -join "." } | Sort-Object -Unique)
    $prefixes = @($prefixes | Sort-Object { if ($_ -eq "192.168.137") { 0 } else { 1 } })
    foreach ($pre in $prefixes) {
        for ($i = 1; $i -le 254; $i++) {
            $ip = "$pre.$i"
            if ($locals -notcontains $ip -and $cands -notcontains $ip) { [void]$cands.Add($ip) }
        }
    }
    Log ("Searching {0} addresses..." -f $cands.Count)
    $tries = @()
    foreach ($ip in $cands) {
        $c = New-Object Net.Sockets.TcpClient
        $tries += @{ Ip = $ip; Client = $c; Ar = $c.BeginConnect($ip, $Port, $null, $null) }
    }
    $deadline = (Get-Date).AddMilliseconds(6000)
    $found = $null
    while (-not $found -and (Get-Date) -lt $deadline) {
        foreach ($t in $tries) {
            if ($t.Ar.IsCompleted) {
                try { $t.Client.EndConnect($t.Ar); if ($t.Client.Connected) { $found = $t.Ip; break } } catch {}
            }
        }
        Start-Sleep -Milliseconds 100
        [Windows.Forms.Application]::DoEvents()
    }
    foreach ($t in $tries) { try { $t.Client.Close() } catch {} }
    return $found
}

function Set-Busy([bool]$busy) {
    $btnSend.Enabled = -not $busy; $btnFind.Enabled = -not $busy
    $btnBrowse.Enabled = -not $busy; $btnStop.Enabled = $busy; $btnPick.Enabled = -not $busy
    $chkRoot.Enabled = -not $busy; $chkSort.Enabled = -not $busy
    $btnRecv.Enabled = -not $busy; $btnRecvBrowse.Enabled = -not $busy
    if ($btnStopMain) { $btnStopMain.Enabled = $busy; $btnSendFiles.Enabled = -not $busy }
}

# ---------- connect ----------
function Connect-Phone {
    $lblPhone.Text = "Looking for the phone..."; $lblPhone.ForeColor = $cDim
    [Windows.Forms.Application]::DoEvents()
    $ip = $txtIp.Text.Trim()
    if (-not $ip) { $ip = Find-PhoneIp }
    if (-not $ip) {
        $lblPhone.Text = "Phone not found. Open NightSend on the phone and make sure the phone and this PC are on the same Wi-Fi."
        $lblPhone.ForeColor = $cBad
        Set-Chip "Not connected" "bad"
        return $false
    }
    try {
        # A link from the QR pairing is kept open (the phone waits up to 15 minutes), so Send files can use it.
        # Closing it would send BYE, and BYE wipes the phone's key at once.
        $h = $null
        if ($script:Tcp -and $script:Ns -and $script:Rd -and $script:PhoneIp -and ($script:PhoneIp -eq $ip) -and $script:Tcp.Connected) {
            try {
                Send-Line "HELLO"
                $r = $script:Rd.ReadLine()
                if ($r -and $r.StartsWith("NIGHTSEND|")) {
                    $p = $r.Split("|"); $script:PhoneFree = [int64]$p[2]
                    $root = $p[3]; if ($p.Length -gt 5 -and $p[5]) { $root = $p[5] }
                    $h = @{ Model = $p[1]; Free = [int64]$p[2]; Path = $p[3]; StorageOk = ($p[4] -eq "1"); Root = $root }
                }
            } catch { $h = $null }
        }
        if (-not $h) { Open-Conn $ip; $h = Say-Hello }
        $script:PhoneIp = $ip
        $script:PhonePath = $h.Path
        $script:PhoneRoot = $h.Root
        $script:PhoneModel = $h.Model
        Update-PhoneCard
        $txtIp.Text = $ip
        $lblPhone.Text = "Connected: {0}  -  {1} free  -  saving to {2}" -f $h.Model, (Fmt $h.Free), $h.Path
        $lblPhone.ForeColor = $cGood
        Log "Connected to $($h.Model) at $ip."
        Set-Chip "Connected" "good"
        if (-not $h.StorageOk) {
            $lblPhone.Text = "Connected, but the phone app needs storage permission. Tap 'Allow NightSend to save files' on the phone."
            $lblPhone.ForeColor = $cBad
            Set-Chip "Needs permission" "bad"
            Close-Conn
            return $false
        }
        return $true
    } catch {
        $em = $_.Exception.Message
        $lblPhone.Text = "Could not connect: " + $em
        $lblPhone.ForeColor = $cBad
        Set-Chip "Not connected" "bad"
        Close-Conn
        if ($em -like "*new QR*") { New-PairQr; $lblPhone.Text = $em; $lblPhone.ForeColor = $cBad; Set-Chip "Session ended" "bad" }
        return $false
    }
}

# ---------- folder layout ----------
function Clean-Name([string]$n) { ($n -replace '[<>:"|?*]', '').Trim() }

# "Show.Name.S02E05.mkv" -> "Show Name/Season 2/Show.Name.S02E05.mkv"; anything else is left alone.
function Sort-Name([string]$name) {
    $m = [regex]::Match($name, '^(.+?)[ ._-]+[Ss](\d{1,2})[ ._-]?[Ee]\d{1,3}')
    if (-not $m.Success) { $m = [regex]::Match($name, '^(.+?)[ ._-]+(\d{1,2})x\d{1,3}') }
    if ($m.Success) {
        $show = Clean-Name ($m.Groups[1].Value -replace '[._]', ' ')
        if ($show) { return ("{0}/Season {1}/{2}" -f $show, [int]$m.Groups[2].Value, $name) }
    }
    return $name
}

# ---------- send ----------
function Start-Send {
    $files = $script:SendFiles; $script:SendFiles = $null
    $src = $txtSrc.Text.Trim().TrimEnd("\")
    if (-not $files -and -not (Test-Path -LiteralPath $src -PathType Container)) { Log "Source folder not found."; return }
    $script:SendSrc = $(if ($files) { $null } else { $src })
    Set-Busy $true
    if (-not (Connect-Phone)) { $lblStatus.Text = "Not connected. " + $lblPhone.Text; Set-Busy $false; return }

    # Send into the folder picked on the phone (instead of the phone's save folder).
    if ($script:DestPath) {
        try {
            Send-Line ("DEST " + $script:DestPath)
            $r = $script:Rd.ReadLine()
            if (-not $r -or -not $r.StartsWith("OK")) { throw ("phone answered: " + $r) }
            $q = $r.Split("|"); if ($q.Length -gt 1) { $script:PhoneFree = [int64]$q[1] }
        } catch {
            Log ("The phone would not use that folder (" + $_.Exception.Message + "). If it says unknown command, update the NightSend phone app.")
            Close-Conn; Set-Busy $false; return
        }
    }

    $lblStatus.Text = "Reading files on the PC..."; [Windows.Forms.Application]::DoEvents()
    # Keep the chosen folder's own name (e.g. the show folder) unless the phone already saves into a folder of that name.
    $rootName = ""
    if ($chkRoot.Checked -and -not $files) {
        $leaf = Clean-Name (Split-Path $src -Leaf)
        $target = $script:PhonePath; if ($script:DestPath) { $target = $script:DestPath }
        $phoneLeaf = ($target -split "[/\\]")[-1]
        if ($leaf -and -not $leaf.EndsWith(":") -and $leaf -ne $phoneLeaf) { $rootName = $leaf }
    }
    if ($files) { $local = @($files | ForEach-Object { Get-Item -LiteralPath $_ -Force }) }
    else { $local = @(Get-ChildItem -LiteralPath $src -Recurse -File -Force -ErrorAction SilentlyContinue) }

    $lblStatus.Text = "Reading what is already on the phone..."; [Windows.Forms.Application]::DoEvents()
    $have = @{}
    try {
        Send-Line "LIST"
        while ($true) {
            $l = $script:Rd.ReadLine()
            if ($l -eq $null -or $l -eq "END") { break }
            $i = $l.IndexOf("|")
            if ($i -gt 0) { $have[$l.Substring($i + 1)] = [int64]$l.Substring(0, $i) }
        }
    } catch { Log ("Could not read phone files: " + $_.Exception.Message); Close-Conn; Set-Busy $false; return }

    $script:Queue.Clear(); $script:Failed.Clear()
    $script:TotalBytes = 0; $skipped = 0
    foreach ($f in $local) {
        if ($files) { $rel = $f.Name } else { $rel = $f.FullName.Substring($src.Length).TrimStart("\").Replace("\", "/") }
        if ($chkSort.Checked -and $rel -notlike "*/*") { $rel = Sort-Name $rel }
        if ($rootName) { $rel = $rootName + "/" + $rel }
        if ($have.ContainsKey($rel) -and $have[$rel] -eq $f.Length) { $skipped++; continue }
        [void]$script:Queue.Add(@{ Local = $f.FullName; Rel = $rel; Size = [int64]$f.Length })
        $script:TotalBytes += $f.Length
    }
    Log ("{0} files on PC. {1} already on phone (skipped). {2} to send ({3})." -f $local.Count, $skipped, $script:Queue.Count, (Fmt $script:TotalBytes))

    if ($script:Queue.Count -eq 0) {
        $lblStatus.Text = "Everything is already on the phone."; $bar.Value = 1000
        Close-Conn; Set-Busy $false; return
    }
    if ($script:PhoneFree -ge 0 -and $script:PhoneFree -lt $script:TotalBytes) {
        $ans = [Windows.Forms.MessageBox]::Show(
            ("Not enough space on the phone.`r`nNeeded: {0}`r`nFree: {1}`r`n`r`nSend as much as fits anyway?" -f (Fmt $script:TotalBytes), (Fmt $script:PhoneFree)),
            "NightSend", "YesNo", "Warning")
        if ($ans -ne "Yes") { $lblStatus.Text = "Cancelled - not enough space."; Close-Conn; Set-Busy $false; return }
    }

    # The phone shows "Home PC wants to send you N files" with Accept and Decline. An older phone does not know ASK and just receives.
    $ans = $null
    try {
        Send-Line ("ASK {0} {1} {2}" -f $script:Queue.Count, $script:TotalBytes, (Clean-Name $env:COMPUTERNAME))
        $lblStatus.Text = "Waiting for you to tap Accept on the phone..."
        $until = (Get-Date).AddSeconds(70)
        while (-not $script:Ns.DataAvailable -and (Get-Date) -lt $until) { Start-Sleep -Milliseconds 50; [Windows.Forms.Application]::DoEvents() }
        if ($script:Ns.DataAvailable) { $ans = $script:Rd.ReadLine() }
    } catch { Log ("The phone did not answer the question: " + $_.Exception.Message); Close-Conn; Set-Busy $false; $lblStatus.Text = "The phone did not answer."; return }
    if ($ans -eq "NO" -or $ans -eq $null) {
        $lblStatus.Text = "The phone declined. Nothing was sent."
        Log "The phone did not accept the transfer. Nothing was sent."
        Close-Conn; Set-Busy $false; return
    }

    $script:Index = 0; $script:DoneBytes = 0; $script:CurBytes = 0
    $script:Pend = $null; $script:AwaitOk = $false; $script:Retries = 0; $script:RetryAt = $null; $script:LastProgress = Get-Date
    $script:StartTime = Get-Date; $script:Running = $true
    Keep-Awake $true
    Start-Next
    $timer.Start()
}

function Start-Next {
    while ($script:Index -lt $script:Queue.Count) {
        $item = $script:Queue[$script:Index]
        try {
            $script:Fs = [IO.File]::Open($item.Local, "Open", "Read", "Read")
            $lblFile.Text = $item.Rel
            Send-Line ("PUT {0} {1}" -f $item.Size, $item.Rel)
            $script:Left = $item.Size; $script:CurBytes = 0
            $script:LastProgress = Get-Date
            return
        } catch {
            if ($script:Fs) { try { $script:Fs.Close() } catch {}; $script:Fs = $null }
            if (-not $script:Tcp -or -not $script:Tcp.Connected) { Lost $_.Exception.Message; return }
            [void]$script:Failed.Add($item.Rel); Log ("SKIPPED (cannot read on PC): " + $item.Rel)
            $script:DoneBytes += $item.Size; $script:Index++
        }
    }
    Finish-Send
}

# The connection dropped or stalled: reconnect and carry on with the same file (up to 3 times in a row).
function Lost([string]$why) {
    $script:Pend = $null; $script:AwaitOk = $false
    if ($script:Fs) { try { $script:Fs.Close() } catch {}; $script:Fs = $null }
    $script:CurBytes = 0
    Write-Crash ("Connection lost: " + $why)
    if ($script:Retries -ge 3) { Abort-Send ("Connection lost: " + $why + " (gave up after 3 tries)."); return }
    $script:Retries++
    Log ("Connection lost: {0}. Reconnecting ({1} of 3)..." -f $why, $script:Retries)
    $lblStatus.Text = "Connection lost - reconnecting..."
    Close-Conn
    $script:RetryAt = (Get-Date).AddSeconds(3)
}

function Resume-Send {
    try {
        Open-Conn $script:PhoneIp
        [void](Say-Hello)
        if ($script:DestPath) {
            Send-Line ("DEST " + $script:DestPath)
            $r = $script:Rd.ReadLine()
            if (-not $r -or -not $r.StartsWith("OK")) { throw "phone refused the folder" }
        }
    } catch { Lost $_.Exception.Message; return }
    Log "Reconnected. Continuing."
    Start-Next
}

# Never blocks the window: writes are asynchronous and each tick returns quickly.
function On-Tick {
    if (-not $script:Running) { return }
    if ($script:RetryAt) {
        if ((Get-Date) -lt $script:RetryAt) { return }
        $script:RetryAt = $null
        Resume-Send
        return
    }
    if (-not $script:Fs -and -not $script:AwaitOk) { return }
    $item = $script:Queue[$script:Index]
    try {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.ElapsedMilliseconds -lt 100) {
            if ($script:Pend) {
                if (-not $script:Pend.IsCompleted) {
                    if (((Get-Date) - $script:LastProgress).TotalSeconds -gt 20) { throw "no progress for 20 seconds" }
                    break
                }
                $script:Ns.EndWrite($script:Pend); $script:Pend = $null
                $script:Left -= $script:PendN; $script:CurBytes += $script:PendN
                $script:LastProgress = Get-Date
                continue
            }
            if ($script:AwaitOk) {
                if ($script:Ns.DataAvailable) {
                    $resp = $script:Rd.ReadLine()
                    $script:AwaitOk = $false
                    if ($resp -eq $null -or $resp.StartsWith("ERR !")) { Lost "phone stopped answering"; return }
                    if ($resp -ne "OK") { [void]$script:Failed.Add($item.Rel); Log ("FAILED on phone: {0}  ({1})" -f $item.Rel, $resp) }
                    $script:DoneBytes += $item.Size; $script:CurBytes = 0; $script:Index++
                    $script:Retries = 0; $script:LastProgress = Get-Date
                    Update-Progress
                    Start-Next
                    return
                }
                if (((Get-Date) - $script:OkSince).TotalSeconds -gt 120) { throw "phone did not confirm the file" }
                break
            }
            if ($script:Left -le 0) {
                $script:Fs.Close(); $script:Fs = $null
                $script:AwaitOk = $true; $script:OkSince = Get-Date
                continue
            }
            $want = [int][Math]::Min([int64]$script:Buf.Length, [int64]$script:Left)
            $n = $script:Fs.Read($script:Buf, 0, $want)
            if ($n -le 0) { throw "File got shorter while sending: $($item.Rel)" }
            $script:PendN = $n
            $script:Pend = $script:Ns.BeginWrite($script:Buf, 0, $n, $null, $null)
            [void]$script:Pend.AsyncWaitHandle.WaitOne(40)
        }
        Update-Progress
    } catch {
        Lost $_.Exception.Message
    }
}

function Update-Progress {
    $done = $script:DoneBytes + $script:CurBytes
    if ($script:TotalBytes -gt 0) { $bar.Value = [int][Math]::Min(1000, ($done * 1000 / $script:TotalBytes)) }
    $secs = ((Get-Date) - $script:StartTime).TotalSeconds
    $speed = 0; if ($secs -gt 1) { $speed = $done / $secs }
    $eta = ""
    if ($speed -gt 0) {
        $left = [TimeSpan]::FromSeconds([Math]::Min(359999, [Math]::Max(0, ($script:TotalBytes - $done) / $speed)))
        $eta = "  -  about {0}h {1}m left" -f [int][Math]::Floor($left.TotalHours), $left.Minutes
    }
    $lblStatus.Text = ("File {0} of {1}  -  {2} of {3}  -  {4}/s{5}" -f
        [Math]::Min($script:Index + 1, $script:Queue.Count), $script:Queue.Count,
        (Fmt $done), (Fmt $script:TotalBytes), (Fmt $speed), $eta)
}

# Optional: after a send where every file was checked by the phone, move the folder into the archive folder.
# Same drive only (a rename, so nothing is copied or deleted). Nothing is ever removed.
$script:SendSrc = $null
function Archive-Source {
    $src = $script:SendSrc
    if (-not $chkArchive.Checked -or -not $src) { return }
    try {
        $dest = $txtArchive.Text.Trim().TrimEnd("\")
        if (-not $dest) { Log "Archive: no archive folder chosen. Nothing moved."; return }
        $srcFull = [IO.Path]::GetFullPath($src).TrimEnd("\")
        $destFull = [IO.Path]::GetFullPath($dest).TrimEnd("\")
        if ($srcFull.Length -le 3) { Log "Archive: will not move a whole drive. Nothing moved."; return }
        if ($destFull -eq $srcFull -or $destFull.StartsWith($srcFull + "\", [StringComparison]::OrdinalIgnoreCase)) { Log "Archive: the archive folder is inside the folder you sent. Nothing moved."; return }
        if ([IO.Path]::GetPathRoot($srcFull) -ne [IO.Path]::GetPathRoot($destFull)) { Log "Archive: the archive folder is on a different drive, so nothing was moved. Pick a folder on the same drive as the sent folder."; return }
        [void](New-Item -ItemType Directory -Force -Path $destFull)
        $name = Split-Path $srcFull -Leaf
        $target = Join-Path $destFull $name
        if (Test-Path -LiteralPath $target) { $target = Join-Path $destFull ($name + "_" + (Get-Date -Format "yyyyMMdd-HHmmss")) }
        [IO.Directory]::Move($srcFull, $target)
        Log ("Archived: moved " + $srcFull + " to " + $target + ". Nothing was deleted.")
        $script:SendSrc = $null
    } catch {
        Log ("Archive: could not move the folder (" + $_.Exception.Message + "). Files may be open in another program. Nothing was deleted.")
    }
}

function Finish-Send {
    $timer.Stop(); $script:Running = $false; Keep-Awake $false
    Close-Conn
    $bar.Value = 1000; $lblFile.Text = ""
    if ($script:Failed.Count -eq 0) {
        $lblStatus.Text = "Done. All files sent and checked."
        Log "DONE - all files sent and size-checked by the phone."
        Archive-Source
    } else {
        $lblStatus.Text = "Done with $($script:Failed.Count) failed file(s). Press SEND again to retry them."
        Log "Finished. $($script:Failed.Count) file(s) failed - press SEND again to retry only those."
    }
    Set-Busy $false
    Tray-Note "NightSend" $lblStatus.Text
}

function Abort-Send([string]$why) {
    $script:RecvStop = $true
    $timer.Stop(); $script:Running = $false; Keep-Awake $false
    $script:Pend = $null; $script:AwaitOk = $false; $script:RetryAt = $null
    if ($script:Fs) { try { $script:Fs.Close() } catch {}; $script:Fs = $null }
    Close-Conn
    $lblStatus.Text = "Stopped. Press SEND to continue where it left off."
    Log ($why + "  Next SEND skips finished files.")
    Set-Busy $false
    Tray-Note "NightSend stopped" $lblStatus.Text
}

# ---------- pick the folder on the phone ----------
function Get-PhoneDirs([string]$path) {
    Send-Line ("DIRS " + $path)
    $names = New-Object System.Collections.ArrayList
    while ($true) {
        $l = $script:Rd.ReadLine()
        if ($l -eq $null -or $l -eq "END") { break }
        if ($l.StartsWith("ERR")) { throw $l }
        [void]$names.Add($l)
    }
    return ,$names
}

function Ask-Text([string]$title) {
    $f = New-Object Windows.Forms.Form
    $f.Text = $title; $f.ClientSize = New-Object Drawing.Size(360, 90); $f.StartPosition = "CenterParent"
    $f.FormBorderStyle = "FixedDialog"; $f.MaximizeBox = $false; $f.MinimizeBox = $false
    $f.BackColor = $cBg; $f.ForeColor = $cText; $f.Font = $fUi
    $t = New-Object Windows.Forms.TextBox; $t.Location = New-Object Drawing.Point(16, 14); $t.Size = New-Object Drawing.Size(328, 28)
    $t.BackColor = $cPanel; $t.ForeColor = $cText; $t.BorderStyle = "FixedSingle"; $f.Controls.Add($t)
    $ok = New-Object Windows.Forms.Button; $ok.Text = "OK"; $ok.Location = New-Object Drawing.Point(16, 50); $ok.Size = New-Object Drawing.Size(110, 30)
    $ok.FlatStyle = "Flat"; $ok.BackColor = $cAccent; $ok.ForeColor = $cText; $ok.DialogResult = "OK"; $f.Controls.Add($ok)
    $f.AcceptButton = $ok
    $res = $null
    if ($f.ShowDialog($form) -eq "OK") { $res = $t.Text.Trim() }
    $f.Dispose()
    return $res
}

function Pick-PhoneFolder {
    Set-Busy $true; $btnStop.Enabled = $false
    try {
        if (-not (Connect-Phone)) { return }
        $root = $script:PhoneRoot.TrimEnd("/")
        $script:DlgPath = $script:PhonePath
        if ($script:DestPath) { $script:DlgPath = $script:DestPath }
        $script:DlgChoice = $null

        $dlg = New-Object Windows.Forms.Form
        $dlg.Text = "Pick the folder on the phone"; $dlg.ClientSize = New-Object Drawing.Size(560, 490)
        $dlg.BackColor = $cBg; $dlg.ForeColor = $cText; $dlg.Font = $fUi; $dlg.StartPosition = "CenterParent"
        $dlg.FormBorderStyle = "FixedDialog"; $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
        $lblP = New-Object Windows.Forms.Label
        $lblP.Location = New-Object Drawing.Point(16, 12); $lblP.Size = New-Object Drawing.Size(528, 44); $lblP.ForeColor = $cDim
        $dlg.Controls.Add($lblP)
        $list = New-Object Windows.Forms.ListBox
        $list.Location = New-Object Drawing.Point(16, 60); $list.Size = New-Object Drawing.Size(528, 330)
        $list.BackColor = $cPanel; $list.ForeColor = $cText; $list.BorderStyle = "FixedSingle"
        $dlg.Controls.Add($list)
        $mk = {
            param($t, $x, $y, $w)
            $b = New-Object Windows.Forms.Button
            $b.Text = $t; $b.Location = New-Object Drawing.Point($x, $y); $b.Size = New-Object Drawing.Size($w, 32)
            $b.FlatStyle = "Flat"; $b.BackColor = $cPanel; $b.ForeColor = $cText; $b.FlatAppearance.BorderColor = $cAccent
            $dlg.Controls.Add($b); $b
        }
        $bUp = & $mk "Up" 16 400 90
        $bOpen = & $mk "Open" 112 400 90
        $bNew = & $mk "New folder" 208 400 130
        $bUse = & $mk "Use this folder" 16 442 170
        $bUse.BackColor = $cAccent
        $bDef = & $mk "Phone's save folder" 192 442 190
        $bCancel = & $mk "Cancel" 388 442 156

        $refresh = {
            try {
                # The phone may have dropped the idle connection while the window was open: reconnect once.
                if (-not $script:Tcp -or -not $script:Tcp.Connected) { if (-not (Connect-Phone)) { throw "phone not reachable" } }
                $names = Get-PhoneDirs $script:DlgPath
                $list.Items.Clear(); foreach ($n in $names) { [void]$list.Items.Add($n) }
                $lblP.Text = $script:DlgPath; $lblP.ForeColor = $cDim
                if ($list.Items.Count -eq 0) { [void]$list.Items.Add("(no folders here - press Use this folder, or New folder)") }
            } catch {
                $lblP.Text = "Could not read that folder: " + $_.Exception.Message + "   (If it says unknown command, update the phone app.)"
                $lblP.ForeColor = $cBad
            }
        }
        $open = {
            $n = $list.SelectedItem
            if ($n -and -not $n.StartsWith("(no folders")) { $script:DlgPath = $script:DlgPath.TrimEnd("/") + "/" + $n; & $refresh }
        }
        $bUp.Add_Click({
            $p = $script:DlgPath.TrimEnd("/")
            if ($p.Length -gt $root.Length) {
                $script:DlgPath = $p.Substring(0, $p.LastIndexOf("/"))
                if ($script:DlgPath.Length -lt $root.Length) { $script:DlgPath = $root }
                & $refresh
            }
        })
        $bOpen.Add_Click({ & $open })
        $list.Add_DoubleClick({ & $open })
        $bNew.Add_Click({
            $n = Ask-Text "Name of the new folder"
            if ($n) {
                $n = (Clean-Name $n) -replace "[/\\]", " "
                if ($n) {
                    $np = $script:DlgPath.TrimEnd("/") + "/" + $n
                    try {
                        Send-Line ("MKDIR " + $np)
                        $r = $script:Rd.ReadLine()
                        if ($r -eq "OK") { $script:DlgPath = $np } else { throw ("phone answered: " + $r) }
                    } catch { $lblP.Text = "Could not make the folder: " + $_.Exception.Message; $lblP.ForeColor = $cBad; return }
                    & $refresh
                }
            }
        })
        $bUse.Add_Click({ $script:DlgChoice = $script:DlgPath; $dlg.DialogResult = "OK" })
        $bDef.Add_Click({ $script:DlgChoice = ""; $dlg.DialogResult = "OK" })
        $bCancel.Add_Click({ $dlg.DialogResult = "Cancel" })
        & $refresh
        [void]$dlg.ShowDialog($form)
        $dlg.Dispose()
        if ($script:DlgChoice -ne $null) {
            if ($script:DlgChoice -eq $script:PhonePath) { $script:DlgChoice = "" }
            $script:DestPath = $script:DlgChoice
            if ($script:DestPath) { $txtDest.Text = $script:DestPath } else { $txtDest.Text = "(the phone's save folder)" }
        }
    } catch {
        Log ("Could not browse the phone: " + $_.Exception.Message)
    } finally {
        Close-Conn; Set-Busy $false
    }
}

# ---------- pairing QR (shown on the Connect page) ----------
# This PC's Wi-Fi address (the adapter that has a default gateway), as 4 bytes; $null if none.
function Get-LocalIp {
    try {
        foreach ($c in (Get-NetIPConfiguration -ErrorAction SilentlyContinue)) {
            if ($c.IPv4DefaultGateway -and $c.IPv4Address) { return [Net.IPAddress]::Parse([string]$c.IPv4Address[0].IPAddress).GetAddressBytes() }
        }
    } catch {}
    return $null
}
$script:CallPort = 47801
$script:Listener = $null
function Stop-PairListener { try { if ($script:Listener) { $script:Listener.Stop() } } catch {}; $script:Listener = $null }
function Set-Chip([string]$text, [string]$state) {
    $lblChip.Text = $text
    if ($state -eq "good") { $lblChip.ForeColor = $cGood; $lblChip.BackColor = [Drawing.Color]::FromArgb(20,40,30) }
    elseif ($state -eq "bad") { $lblChip.ForeColor = $cBad; $lblChip.BackColor = $cTint }
    else { $lblChip.ForeColor = [Drawing.Color]::FromArgb(255,179,189); $lblChip.BackColor = $cTint }
}
# A fresh code: the QR holds this PC's address, so the phone calls the PC and the PC learns the phone's address from that call. No searching.
function New-PairQr {
    Stop-PairListener
    $script:PairSecret = New-PairSecret
    $script:PairSecretAt = Get-Date
    $ipb = Get-LocalIp
    $payload = "NS3:" + $script:PairSecret
    if ($ipb) {
        try {
            $script:Listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Any, $script:CallPort); $script:Listener.Start()
            $payload = "N4" + $script:PairSecret + (($ipb | ForEach-Object { $_.ToString("x2") }) -join "")
        } catch { $script:Listener = $null }
    }
    $mods = [NsQr]::Encode($Utf8.GetBytes($payload))
    $scale = 6; $quiet = 4; $n = 29
    $px = ($n + 2 * $quiet) * $scale
    $bmp = New-Object Drawing.Bitmap($px, $px)
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.Clear([Drawing.Color]::White)
    $black = New-Object Drawing.SolidBrush([Drawing.Color]::Black)
    for ($r = 0; $r -lt $n; $r++) { for ($c = 0; $c -lt $n; $c++) {
        if ($mods[$r, $c]) { $g.FillRectangle($black, ($c + $quiet) * $scale, ($r + $quiet) * $scale, $scale, $scale) }
    } }
    $black.Dispose(); $g.Dispose()
    $old = $pbQr.Image; $pbQr.Image = $bmp; if ($old) { $old.Dispose() }
    # typed fallback: the 32 letters and numbers (the phone's "Type the code instead"), then press Find phone
    $txtPc.Text = ($script:PairSecret -replace "(.{4})(?=.)", '$1 ')
    Set-Chip "Waiting for phone..." "wait"
    if ($script:Listener) { $lblPhone.Text = ("PC address " + ($ipb -join ".") + ". Scan with the phone and it connects by itself. Typed the 32-character code instead? Press Find phone.") }
    else { $lblPhone.Text = "No Wi-Fi found. Scan the QR, then press Find phone." }
    $lblPhone.ForeColor = $cDim
}

# ---------- receive from the phone ----------
$script:Receiving = $false; $script:RecvStop = $false

# A file name from the phone becomes a path that must stay inside the chosen PC folder (bad characters become _).
function Safe-RecvPath([string]$dest, [string]$rel) {
    $bad = [IO.Path]::GetInvalidFileNameChars()
    $parts = New-Object System.Collections.ArrayList
    foreach ($p in ($rel -split "[/\\]")) {
        if (-not $p -or $p -eq "." -or $p -eq "..") { return $null }
        $c = $p
        foreach ($ch in $bad) { $c = $c.Replace([string]$ch, "_") }
        $c = $c.TrimEnd(".", " ")
        if (-not $c) { return $null }
        # Windows device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9), with or without an extension, are never allowed.
        if ($c -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$') { return $null }
        [void]$parts.Add($c)
    }
    # Programs and shortcuts get ".blocked" added so a double-click cannot run them.
    $leaf = $parts[$parts.Count - 1]
    if ($leaf -match '(?i)\.(exe|bat|cmd|ps1|lnk|scr|vbs|js|msi|com)$') { $parts[$parts.Count - 1] = $leaf + ".blocked" }
    try {
        $full = [IO.Path]::GetFullPath((Join-Path $dest ($parts -join "\")))
        $root = [IO.Path]::GetFullPath($dest).TrimEnd("\") + "\"
    } catch { return $null }
    if (-not $full.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { return $null }
    return $full
}

# The box for what the phone wants to send: file list, total, then Block / Decline / Accept. Closing it counts as Decline.
function Confirm-Incoming([string]$who, $files, [int64]$total) {
    $script:InAns = "decline"
    $dlg = New-Object Windows.Forms.Form
    $dlg.Text = "Incoming transfer"; $dlg.ClientSize = New-Object Drawing.Size(380, 290)
    $dlg.FormBorderStyle = "FixedDialog"; $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    $dlg.StartPosition = "CenterScreen"; $dlg.BackColor = $cBg; $dlg.ForeColor = $cText; $dlg.Font = $fUi; $dlg.TopMost = $true
    $head = New-Object Windows.Forms.Label
    $head.Text = ("{0} wants to send you {1} file(s):" -f $who, $files.Count)
    $head.Location = New-Object Drawing.Point(16, 14); $head.Size = New-Object Drawing.Size(348, 40)
    $dlg.Controls.Add($head)
    $list = New-Object Windows.Forms.TextBox
    $list.Multiline = $true; $list.ReadOnly = $true; $list.BorderStyle = "FixedSingle"; $list.BackColor = $cRail; $list.ForeColor = $cText
    $list.Location = New-Object Drawing.Point(16, 58); $list.Size = New-Object Drawing.Size(348, 130)
    $lines = New-Object System.Collections.ArrayList
    $shown = 0
    foreach ($f in $files) {
        if ($shown -ge 5) { break }
        [void]$lines.Add(("{0}   ({1})" -f $f.Rel, (Fmt $f.Size))); $shown++
    }
    if ($files.Count -gt $shown) { [void]$lines.Add(("...and {0} more" -f ($files.Count - $shown))) }
    $list.Text = ($lines -join "`r`n")
    $dlg.Controls.Add($list)
    $tot = New-Object Windows.Forms.Label
    $tot.Text = "Total: " + (Fmt $total); $tot.ForeColor = $cDim
    $tot.Location = New-Object Drawing.Point(16, 196); $tot.Size = New-Object Drawing.Size(348, 22)
    $dlg.Controls.Add($tot)
    $bBlock = New-Object Windows.Forms.Button; $bBlock.Text = "Block"; $bBlock.Location = New-Object Drawing.Point(16, 238); $bBlock.Size = New-Object Drawing.Size(80, 34)
    $bNo = New-Object Windows.Forms.Button; $bNo.Text = "Decline"; $bNo.Location = New-Object Drawing.Point(104, 238); $bNo.Size = New-Object Drawing.Size(90, 34)
    $bYes = New-Object Windows.Forms.Button; $bYes.Text = "Accept"; $bYes.Location = New-Object Drawing.Point(262, 238); $bYes.Size = New-Object Drawing.Size(102, 34)
    foreach ($b in @($bBlock, $bNo, $bYes)) { $b.FlatStyle = "Flat"; $b.BackColor = $cPanel; $b.ForeColor = $cText; $b.FlatAppearance.BorderColor = [Drawing.Color]::FromArgb(85,85,95); $dlg.Controls.Add($b) }
    $bYes.BackColor = $cAccent; $bYes.Font = $fBold
    $bBlock.Add_Click({ $script:InAns = "block"; $dlg.DialogResult = "OK" })
    $bNo.Add_Click({ $script:InAns = "decline"; $dlg.DialogResult = "OK" })
    $bYes.Add_Click({ $script:InAns = "accept"; $dlg.DialogResult = "OK" })
    $dlg.CancelButton = $bNo
    [void]$dlg.ShowDialog()
    $dlg.Dispose()
    return $script:InAns
}

# Pulls every file from the folder the phone chose to send ("SEND TO PC" on the phone) into the PC folder.
# Files already here with the same size are skipped, so pressing RECEIVE again continues where it stopped.
function Start-Receive {
    $dest = $txtRecv.Text.Trim().TrimEnd("\")
    if (-not $dest) { $lblStatus.Text = "Pick a folder on this PC to save into."; return }
    try { [void][IO.Directory]::CreateDirectory($dest) } catch { $lblStatus.Text = "Cannot use that folder: " + $_.Exception.Message; return }
    $script:Receiving = $true; $script:RecvStop = $false; $script:Running = $true; Keep-Awake $true
    Set-Busy $true
    $bar.Value = 0; $lblFile.Text = ""
    try {
        $lblStatus.Text = "Connecting..."; [Windows.Forms.Application]::DoEvents()
        if (-not (Connect-Phone)) { $lblStatus.Text = "Not connected."; return }
        # Everything below reads straight from the encrypted stream (one line, or exact file bytes), never through the line reader.
        Send-Line "OUTBOX"
        $r = [NsCrypto]::ReadLine($script:Ns)
        if (-not $r) { throw "The phone did not answer." }
        if ($r.StartsWith("ERR unknown")) { throw "The phone app is too old. Install the newest NightSend.apk from Releases." }
        if (-not $r.StartsWith("OK|")) { throw ($r -replace "^ERR\s*", "") }
        Log ("The phone is sharing: " + $r.Substring(3))

        $lblStatus.Text = "Reading the list from the phone..."; [Windows.Forms.Application]::DoEvents()
        Send-Line "OTREE"
        $items = New-Object System.Collections.ArrayList
        while ($true) {
            $l = [NsCrypto]::ReadLine($script:Ns)
            if ($l -eq $null) { throw "The phone closed the connection." }
            if ($l -eq "END") { break }
            if ($l.StartsWith("ERR")) { throw ($l -replace "^ERR\s*", "") }
            $i = $l.IndexOf("|")
            if ($i -lt 1) { continue }
            [void]$items.Add(@{ Size = [int64]$l.Substring(0, $i); Rel = $l.Substring($i + 1) })
        }

        $todo = New-Object System.Collections.ArrayList
        $skipped = 0; $failed = 0
        foreach ($it in $items) {
            $full = Safe-RecvPath $dest $it.Rel
            if (-not $full) { Log ("Skipped (name not allowed): " + $it.Rel); $failed++; continue }
            if ((Test-Path -LiteralPath $full -PathType Leaf) -and ((Get-Item -LiteralPath $full -Force).Length -eq $it.Size)) { $skipped++; continue }
            [void]$todo.Add(@{ Rel = $it.Rel; Size = $it.Size; Full = $full })
        }
        $total = [int64]0
        foreach ($t in $todo) { $total += $t.Size }
        if ($todo.Count -eq 0) {
            $lblStatus.Text = "Nothing new. {0} file(s) already here." -f $skipped
            Log $lblStatus.Text
            return
        }
        $who = $script:PhoneModel; if (-not $who) { $who = "The phone" }
        $answer = Confirm-Incoming $who $todo $total
        if ($answer -eq "block") {
            Forget-PairKey; $script:PhoneIp = $null
            $lblStatus.Text = "Blocked. Scan a new QR code to allow this phone again."; Log $lblStatus.Text
            return
        }
        if ($answer -ne "accept") { $lblStatus.Text = "Declined. Nothing was saved."; Log $lblStatus.Text; return }
        $free = -1
        try { $free = (New-Object IO.DriveInfo ([IO.Path]::GetPathRoot([IO.Path]::GetFullPath($dest)))).AvailableFreeSpace } catch {}
        if ($free -ge 0 -and $free -lt $total) { throw ("Not enough space on this PC: need {0}, {1} free." -f (Fmt $total), (Fmt $free)) }
        Log ("Receiving {0} file(s), {1}." -f $todo.Count, (Fmt $total))

        $start = Get-Date; $lastUi = Get-Date
        $got = [int64]0; $done = 0; $idx = 0
        $buf = $script:Buf
        foreach ($t in $todo) {
            if ($script:RecvStop) { throw "Stopped by you." }
            $idx++
            $lblFile.Text = $t.Rel
            Send-Line ("GET " + $t.Rel)
            $h = [NsCrypto]::ReadLine($script:Ns)
            if ($h -eq $null) { throw "The phone closed the connection." }
            if (-not $h.StartsWith("OK|")) { Log ("The phone refused " + $t.Rel + ": " + $h); $failed++; continue }
            $size = [int64]$h.Substring(3)
            # The phone must send exactly the size it listed; anything else means the stream cannot be trusted.
            if ($size -ne [int64]$t.Size) { throw ("The phone announced a different size for " + $t.Rel + " than it listed. Stopped.") }
            $part = $t.Full + ".nspart"
            [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($t.Full))
            $fs = $null; $ok = $false
            try {
                $fs = New-Object IO.FileStream($part, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None, 1048576)
                $left = $size
                while ($left -gt 0) {
                    $n = $script:Ns.Read($buf, 0, [int][Math]::Min($buf.Length, $left))
                    if ($n -le 0) { throw "The phone closed the connection." }
                    $fs.Write($buf, 0, $n); $left -= $n; $got += $n
                    if (((Get-Date) - $lastUi).TotalMilliseconds -gt 150) {
                        $lastUi = Get-Date
                        $sec = [Math]::Max(0.5, ((Get-Date) - $start).TotalSeconds)
                        $bar.Value = [int][Math]::Min(1000, 1000 * $got / [Math]::Max(1, $total))
                        $lblStatus.Text = "File {0} of {1}  -  {2} of {3}  -  {4}/s" -f $idx, $todo.Count, (Fmt $got), (Fmt $total), (Fmt ($got / $sec))
                        [Windows.Forms.Application]::DoEvents()
                        if ($script:RecvStop) { throw "Stopped by you." }
                    }
                }
                $ok = $true
            } finally {
                if ($fs) { $fs.Close() }
                if (-not $ok) { Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue }
            }
            if ((New-Object IO.FileInfo($part)).Length -ne $size) {
                Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue
                Log ("Size check failed, not kept: " + $t.Rel); $failed++; continue
            }
            $dest = $t.Full
            if (Test-Path -LiteralPath $dest) {
                $dDir = [IO.Path]::GetDirectoryName($dest)
                $dBase = [IO.Path]::GetFileNameWithoutExtension($dest)
                $dExt = [IO.Path]::GetExtension($dest)
                $n = 1
                do { $dest = Join-Path $dDir ("{0} ({1}){2}" -f $dBase, $n, $dExt); $n++ } while ((Test-Path -LiteralPath $dest) -and $n -lt 10000)
            }
            [IO.File]::Move($part, $dest)
            $done++
        }
        $bar.Value = 1000; $lblFile.Text = ""
        $msg = "Done. {0} file(s) received ({1})." -f $done, (Fmt $got)
        if ($skipped) { $msg += " $skipped already here." }
        if ($failed) { $msg += " $failed failed - press RECEIVE again to retry." }
        $lblStatus.Text = $msg
        Log $msg
    } catch {
        $lblStatus.Text = "Stopped: " + $_.Exception.Message
        Log ("Receive stopped: " + $_.Exception.Message + "  Press RECEIVE to continue.")
    } finally {
        Close-Conn
        $script:Receiving = $false; $script:Running = $false; Keep-Awake $false
        Set-Busy $false
        Tray-Note "NightSend" $lblStatus.Text
    }
}

# ---------- UI ----------
$BuildStamp = "build dev"   # the build replaces this line with the real build number and commit
$form = New-Object Windows.Forms.Form
$form.Text = "NightSend"
$form.ClientSize = New-Object Drawing.Size(340, 470)
$form.BackColor = $cBg; $form.ForeColor = $cText; $form.Font = $fUi
$form.FormBorderStyle = "FixedSingle"; $form.MaximizeBox = $false
$form.StartPosition = "CenterScreen"

$script:Into = $form
function L($text, $x, $y, $w, $h, $font, $color) {
    $l = New-Object Windows.Forms.Label
    $l.Text = $text; $l.Location = New-Object Drawing.Point($x, $y); $l.Size = New-Object Drawing.Size($w, $h)
    if ($font) { $l.Font = $font }; if ($color) { $l.ForeColor = $color }
    $script:Into.Controls.Add($l); $l
}
function B($text, $x, $y, $w) {
    $b = New-Object Windows.Forms.Button
    $b.Text = $text; $b.Location = New-Object Drawing.Point($x, $y); $b.Size = New-Object Drawing.Size($w, 32)
    $b.FlatStyle = "Flat"; $b.BackColor = $cPanel; $b.ForeColor = $cText
    $b.FlatAppearance.BorderColor = [Drawing.Color]::FromArgb(85,85,95)
    $script:Into.Controls.Add($b); $b
}
function T($text, $x, $y, $w) {
    $t = New-Object Windows.Forms.TextBox
    $t.Text = $text; $t.Location = New-Object Drawing.Point($x, $y); $t.Size = New-Object Drawing.Size($w, 28)
    $t.BackColor = $cRail; $t.ForeColor = $cText; $t.BorderStyle = "FixedSingle"
    $script:Into.Controls.Add($t); $t
}
function C($text, $x, $y, $w, $checked) {
    $c = New-Object Windows.Forms.CheckBox
    $c.Text = $text; $c.Checked = $checked
    $c.Location = New-Object Drawing.Point($x, $y); $c.Size = New-Object Drawing.Size($w, 26); $c.ForeColor = $cText
    $script:Into.Controls.Add($c); $c
}
# The other pages (pair, send folder, receive, log, settings) open as small windows that are hidden, never destroyed.
function Page-Panel() {
    $p = New-Object Windows.Forms.Panel
    $p.BackColor = $cBg; $p.Location = New-Object Drawing.Point(0, 0); $p.Size = New-Object Drawing.Size(630, 470)
    $p
}
$fHead = New-Object Drawing.Font("Segoe UI Semibold", 16)

# A thin crimson progress bar (the standard one cannot be recoloured).
Add-Type -ReferencedAssemblies System.Windows.Forms, System.Drawing -TypeDefinition @'
using System;
using System.Drawing;
using System.Windows.Forms;
public class NsBar : Control {
    int v; int m = 1000;
    public int Value { get { return v; } set { v = Math.Max(0, Math.Min(m, value)); Invalidate(); } }
    public int Maximum { get { return m; } set { m = Math.Max(1, value); Invalidate(); } }
    public NsBar() { SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint, true); }
    protected override void OnPaint(PaintEventArgs e) {
        e.Graphics.Clear(Color.FromArgb(58, 58, 68));
        int w = (int)((long)Width * v / m);
        if (w > 0) using (SolidBrush b = new SolidBrush(Color.FromArgb(192, 40, 60))) e.Graphics.FillRectangle(b, 0, 0, w, Height);
    }
}
'@

# ----- main window. Part names: status line, toggle switch, transfer card, progress bar, phone card, send arrow,
# Pair new phone button, Send files button, filter pills, version stamp (bottom-left).
$script:Into = $form
$script:RecvOn = $true; $script:Fav = $false; $script:Filter = "All"
$script:PendFiles = $null; $script:SendFiles = $null
$lblReady = L ([string][char]0x25CF + " Ready") 16 10 220 22 $fBold $cGood
$lblIp = L "" 34 32 220 18 $null $cDim
$tgl = New-Object Windows.Forms.Panel
$tgl.Location = New-Object Drawing.Point(284, 14); $tgl.Size = New-Object Drawing.Size(44, 22); $tgl.Cursor = "Hand"; $tgl.BackColor = $cBg
$tgl.Add_Paint({
    param($s, $e)
    $g = $e.Graphics; $g.SmoothingMode = "AntiAlias"
    $on = $script:RecvOn
    $col = [Drawing.Color]::FromArgb(70, 70, 80); if ($on) { $col = [Drawing.Color]::FromArgb(192, 40, 60) }
    $br = New-Object Drawing.SolidBrush($col)
    $gp = New-Object Drawing.Drawing2D.GraphicsPath
    $gp.AddArc(0, 0, 21, 21, 90, 180); $gp.AddArc(22, 0, 21, 21, 270, 180); $gp.CloseFigure()
    $g.FillPath($br, $gp)
    $kx = 3; if ($on) { $kx = 25 }
    $g.FillEllipse([Drawing.Brushes]::White, $kx, 3, 15, 15)
    $br.Dispose(); $gp.Dispose()
})
$form.Controls.Add($tgl)

[void](L "Sending" 16 62 200 18 $null $cDim)
$strip = New-Object Windows.Forms.Panel
$strip.BackColor = $cPanel; $strip.Location = New-Object Drawing.Point(12, 84); $strip.Size = New-Object Drawing.Size(316, 80)
$form.Controls.Add($strip); $script:Into = $strip
$lblFile = L "" 10 6 250 20 $null $cText
$lblPct = L "" 262 6 44 20 $null $cDim; $lblPct.TextAlign = "MiddleRight"
$bar = New-Object NsBar
$bar.Location = New-Object Drawing.Point(10, 30); $bar.Size = New-Object Drawing.Size(296, 6)
$strip.Controls.Add($bar)
$lblStatus = L "Ready." 10 42 236 36 (New-Object Drawing.Font("Segoe UI", 8.5)) $cDim
$btnStopMain = New-Object Windows.Forms.Button
$btnStopMain.Text = "Stop"; $btnStopMain.Location = New-Object Drawing.Point(252, 46); $btnStopMain.Size = New-Object Drawing.Size(54, 26)
$btnStopMain.FlatStyle = "Flat"; $btnStopMain.BackColor = $cPanel; $btnStopMain.ForeColor = $cText; $btnStopMain.Enabled = $false
$btnStopMain.FlatAppearance.BorderColor = [Drawing.Color]::FromArgb(85,85,95)
$strip.Controls.Add($btnStopMain)

$script:Into = $form
[void](L "Paired phone" 16 172 200 18 $null $cDim)
$card = New-Object Windows.Forms.Panel
$card.BackColor = $cPanel; $card.Location = New-Object Drawing.Point(12, 194); $card.Size = New-Object Drawing.Size(316, 64)
$form.Controls.Add($card); $script:Into = $card
$ico = L "" 10 14 36 36 $null $null; $ico.BackColor = $cTint
$ico.Add_Paint({ param($s, $e) $pn = New-Object Drawing.Pen($cAccent, 2); $e.Graphics.DrawRectangle($pn, 11, 7, 13, 21); $pn.Dispose() })
$lblPhoneName = L "No phone paired" 56 10 190 22 $fBold $cText
$lblPhoneSub = L "Press Pair new phone" 56 34 190 20 $null $cDim
$fSym = New-Object Drawing.Font("Segoe UI Symbol", 13)
$lblHeart = L ([string][char]0x2661) 250 16 26 30 $fSym $cDim; $lblHeart.Cursor = "Hand"
$lblSendArrow = L ([string][char]0x27A4) 280 16 30 30 $fSym $cAccent; $lblSendArrow.Cursor = "Hand"

$script:Into = $form
$btnPairNew = B "Pair new phone" 12 270 316; $btnPairNew.Height = 34
$btnSendFiles = B "Send files" 12 322 316; $btnSendFiles.Height = 40; $btnSendFiles.BackColor = $cAccent; $btnSendFiles.Font = $fBold
$pillFav = B "Fav" 276 372 52; $pillFav.Height = 26
$pillAll = B "All" 218 372 52; $pillAll.Height = 26
$lblVersion = L ("v1.2.2 " + [char]0x00B7 + " " + $BuildStamp) 14 408 220 18 (New-Object Drawing.Font("Segoe UI", 8)) $cDim
$lnkSendFolder = L "Send folder" 12 436 76 22 $null $cAccent
$lnkReceive = L "Receive" 94 436 58 22 $null $cAccent
$lnkLog = L "Log" 158 436 34 22 $null $cAccent
$lnkSet = L "Settings" 198 436 60 22 $null $cAccent
foreach ($lk in @($lnkSendFolder, $lnkReceive, $lnkLog, $lnkSet)) { $lk.Cursor = "Hand" }

# ----- page 0: Connect
$pgConnect = Page-Panel; $script:Into = $pgConnect
[void](L "Connect to phone" 40 24 400 34 $fHead $cText)
[void](L "Same Wi-Fi. New code every connection." 42 60 400 20 $null $cDim)
$pbQr = New-Object Windows.Forms.PictureBox
$pbQr.SizeMode = "Zoom"; $pbQr.BackColor = [Drawing.Color]::White
$pbQr.Location = New-Object Drawing.Point(204, 82); $pbQr.Size = New-Object Drawing.Size(222, 222)
$pgConnect.Controls.Add($pbQr)
$txtPc = T "" 70 312 490; $txtPc.ReadOnly = $true; $txtPc.TextAlign = "Center"; $txtPc.Font = New-Object Drawing.Font("Consolas", 9)
$lblChip = New-Object Windows.Forms.Label
$lblChip.Text = "Waiting for phone..."; $lblChip.TextAlign = "MiddleCenter"; $lblChip.ForeColor = $cText; $lblChip.BackColor = $cTint
$lblChip.Location = New-Object Drawing.Point(225, 346); $lblChip.Size = New-Object Drawing.Size(180, 28)
$gp = New-Object Drawing.Drawing2D.GraphicsPath
$gp.AddArc(0, 0, 28, 28, 90, 180); $gp.AddArc(152, 0, 28, 28, 270, 180); $gp.CloseFigure()
$lblChip.Region = New-Object Drawing.Region($gp)
$pgConnect.Controls.Add($lblChip)
$lblPhone = L "Not connected." 40 380 550 36 $null $cDim; $lblPhone.TextAlign = "TopCenter"
$btnPair = B "New QR code" 70 424 150; $btnPair.BackColor = $cAccent
$btnDisconnect = B "Disconnect" 240 424 150
$btnFind2 = B "Find phone" 410 424 150
$txtIp = New-Object Windows.Forms.TextBox   # the phone's address; filled in by the phone's call, never shown

# ----- page 1: Send
$pgSend = Page-Panel; $script:Into = $pgSend
[void](L "Send to phone" 40 24 400 34 $fHead $cText)
[void](L "From this PC" 40 72 200 22 $fBold $cDim)
$txtSrc = T "D:\BnM\TV & Movie\TV" 40 96 450
$btnBrowse = B "Browse" 500 93 90
[void](L "Put it in (phone):" 40 136 130 22 $null $cDim)
$txtDest = T "(the phone's save folder)" 40 160 450; $txtDest.ReadOnly = $true
$btnPick = B "Pick on phone" 500 157 110
$chkRoot = C "Make a folder with its name" 40 202 250 $true
$chkSort = C "Auto-sort loose files by name (Show / Season)" 40 232 400 $true
$chkArchive = C "After a clean send, archive the folder to:" 40 262 300 $false
$txtArchive = T "D:\BnM\Sent to phone" 40 292 450
$btnArchiveBrowse = B "Browse" 500 289 90
$btnSend = B "SEND" 40 340 150; $btnSend.BackColor = $cAccent; $btnSend.Font = $fBold
$btnStop = B "Stop" 200 340 110; $btnStop.Enabled = $false

# ----- page 2: Sync (receive from the phone; folder sync comes later)
$pgSync = Page-Panel; $script:Into = $pgSync
[void](L "Sync" 40 24 400 34 $fHead $cText)
[void](L "Receive the folder the phone chose to send. One-way folder sync comes in a later build." 40 64 560 40 $null $cDim)
[void](L "Save on this PC:" 40 120 140 22 $null $cDim)
$txtRecv = T (Join-Path ([Environment]::GetFolderPath("UserProfile")) "Downloads\From phone") 40 144 450
$btnRecvBrowse = B "Browse" 500 141 90
$btnRecv = B "RECEIVE" 40 192 150; $btnRecv.BackColor = $cAccent; $btnRecv.Font = $fBold

# ----- page 3: Log
$pgLog = Page-Panel; $script:Into = $pgLog
[void](L "Log" 40 24 400 34 $fHead $cText)
$txtLog = New-Object Windows.Forms.TextBox
$txtLog.Multiline = $true; $txtLog.ScrollBars = "Vertical"; $txtLog.ReadOnly = $true
$txtLog.Location = New-Object Drawing.Point(40, 72); $txtLog.Size = New-Object Drawing.Size(550, 380)
$txtLog.BackColor = $cRail; $txtLog.ForeColor = $cDim; $txtLog.BorderStyle = "FixedSingle"
$txtLog.Font = New-Object Drawing.Font("Consolas", 9)
$pgLog.Controls.Add($txtLog)

# ----- page 4: Settings
$pgSet = Page-Panel; $script:Into = $pgSet
[void](L "Settings" 40 24 400 34 $fHead $cText)
[void](L "If the phone cannot call this PC" 40 72 400 22 $fBold $cDim)
$btnFind = B "Search for phone" 40 98 170
[void](L "Searches the Wi-Fi for the phone. Slower; use it only if scanning fails." 220 104 380 40 $null $cDim)
[void](L "Updates" 40 166 300 22 $fBold $cDim)
$btnReleases = B "Open GitHub Releases" 40 192 200
$btnReleases.Add_Click({ try { Start-Process "https://github.com/Blackout-78/NightSend/releases" } catch {} })
[void](L ("NightSend 1.2.2  -  " + $BuildStamp) 40 240 500 22 $null $cDim)
[void](L "Windows right-click menu" 40 330 400 22 $fBold $cDim)
$btnRcOn = B "Add Send via NightSend" 40 356 200; $btnRcOn.Add_Click({ Set-RightClick $true })
$btnRcOff = B "Remove it" 250 356 120; $btnRcOff.Add_Click({ Set-RightClick $false })
[void](L "No pairing is saved. The key lives in memory only and is wiped when you press Disconnect or close the app." 40 272 550 44 $null $cDim)

$script:Pages = @($pgConnect, $pgSend, $pgSync, $pgLog, $pgSet)
$script:SubForms = @{}; $script:SubKill = $false
function Show-Sub([int]$i) {
    $f = $script:SubForms[$i]
    if (-not $f) {
        $names = "Pair new phone", "Send folder", "Receive from phone", "Log", "Settings"
        $f = New-Object Windows.Forms.Form
        $f.Text = "NightSend  -  " + $names[$i]; $f.ClientSize = New-Object Drawing.Size(630, 470)
        $f.BackColor = $cBg; $f.ForeColor = $cText; $f.Font = $fUi
        $f.FormBorderStyle = "FixedSingle"; $f.MaximizeBox = $false; $f.MinimizeBox = $false; $f.ShowInTaskbar = $false
        $f.StartPosition = "CenterParent"
        $f.Controls.Add($script:Pages[$i])
        $f.Add_FormClosing({ if (-not $script:SubKill) { $_.Cancel = $true; $this.Hide() } })
        $script:SubForms[$i] = $f
    }
    if (-not $f.Visible) { $f.Show($form) }
    [void]$f.Activate()
}
function Hide-Sub([int]$i) { if ($script:SubForms[$i]) { $script:SubForms[$i].Hide() } }

function Update-PhoneCard {
    if ($script:PhoneModel -and $script:PhoneIp) {
        $lblPhoneName.Text = $script:PhoneModel
        $lblPhoneSub.Text = ("{0} {1} linked {2}" -f $script:PhoneIp, [char]0x00B7, (Get-Date -Format "HH:mm"))
    } else { $lblPhoneName.Text = "No phone paired"; $lblPhoneSub.Text = "Press Pair new phone" }
}
function Apply-Filter {
    $pillAll.BackColor = $(if ($script:Filter -eq "All") { $cTint } else { $cPanel })
    $pillFav.BackColor = $(if ($script:Filter -eq "Fav") { $cTint } else { $cPanel })
    $card.Visible = ($script:Filter -eq "All") -or $script:Fav
    $lblHeart.Text = $(if ($script:Fav) { [string][char]0x2665 } else { [string][char]0x2661 })
    $lblHeart.ForeColor = $(if ($script:Fav) { $cAccent } else { $cDim })
}
function Set-Receiving([bool]$on) {
    $script:RecvOn = $on; $tgl.Invalidate()
    if ($on) {
        $lblReady.Text = [string][char]0x25CF + " Ready"; $lblReady.ForeColor = $cGood
        if (-not $script:PairKey) { New-PairQr }
    } else {
        Stop-PairListener; $script:PairSecret = $null
        $lblReady.Text = [string][char]0x25CF + " Off"; $lblReady.ForeColor = $cDim
        Set-Chip "Off" "wait"
    }
}
# Files picked in the window, or sent from the Windows right-click menu. Needs a linked phone, else the QR comes first and the files follow.
function Start-SendFiles($paths) {
    if ($script:Running) { Log "A transfer is already running. Try again when it is done."; return }
    $paths = @($paths | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
    if (-not $paths.Count) { return }
    if (-not $script:PairKey) {
        $script:PendFiles = $paths
        Show-Window
        if (-not $script:RecvOn) { Set-Receiving $true }
        Show-Sub 0
        $lblStatus.Text = "Scan the QR code on the phone. The files send right after."
        return
    }
    if ($paths.Count -eq 1 -and (Test-Path -LiteralPath $paths[0] -PathType Container)) { $txtSrc.Text = $paths[0]; Start-Send; return }
    $script:SendFiles = @($paths | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
    if ($script:SendFiles.Count) { Start-Send }
}
# Adds or removes "Send via NightSend" in the Windows right-click menu (this user only). Works from NightSend.exe.
function Set-RightClick([bool]$on) {
    $exe = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    if ($exe -match '(?i)powershell|pwsh') { Log "The right-click menu works from NightSend.exe, not from the script."; return }
    try {
        foreach ($k in "*", "Directory") {
            $base = "Software\Classes\" + $k + "\shell\NightSend"
            if ($on) {
                $r = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($base)
                $r.SetValue("", "Send via NightSend"); $r.SetValue("Icon", $exe)
                $c = $r.CreateSubKey("command"); $c.SetValue("", ('"' + $exe + '" "%1"')); $c.Close(); $r.Close()
            } else { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($base, $false) }
        }
        Log ($(if ($on) { "Right-click menu added: Send via NightSend. On Windows 11 it is under Show more options." } else { "Right-click menu removed." }))
    } catch { Log ("Right-click menu: " + $_.Exception.Message) }
}
$script:PairTimer = New-Object Windows.Forms.Timer
$script:PairTimer.Interval = 300
$script:PairTimer.Add_Tick({
    $lblPct.Text = $(if ($script:Running -or $bar.Value -gt 0) { "{0}%" -f [int]($bar.Value / 10) } else { "" })
    $qf = Join-Path $CodeDir "send-queue.txt"
    if (-not $script:Running -and (Test-Path -LiteralPath $qf)) {
        $ql = @(); try { $ql = @([IO.File]::ReadAllLines($qf)); Remove-Item -LiteralPath $qf -Force } catch {}
        if ($ql.Count) { Show-Window; Start-SendFiles $ql; return }
    }
    if ($script:Listener -and -not $script:Running -and $script:Listener.Pending()) {
        $ip = $null
        try { $cl = $script:Listener.AcceptTcpClient(); $ip = ([Net.IPEndPoint]$cl.Client.RemoteEndPoint).Address.ToString(); $cl.Close() } catch {}
        if (-not $ip) { return }
        $txtIp.Text = $ip
        Set-Chip "Connecting..." "wait"
        Set-Busy $true; $btnStop.Enabled = $false
        $ok = Connect-Phone
        Set-Busy $false
        if ($ok) {
            Stop-PairListener; $old = $pbQr.Image; $pbQr.Image = $null; if ($old) { $old.Dispose() }
            if ($script:PendFiles) { $pf = $script:PendFiles; $script:PendFiles = $null; Hide-Sub 0; Start-SendFiles $pf }
        } else { New-PairQr }
    }
})

$timer = New-Object Windows.Forms.Timer
$timer.Interval = 20
$timer.Add_Tick({ On-Tick })

$btnFind2.Add_Click({ Set-Busy $true; $btnStop.Enabled = $false; [void](Connect-Phone); Set-Busy $false })
$btnFind.Add_Click({ Set-Busy $true; $btnStop.Enabled = $false; [void](Connect-Phone); Set-Busy $false })
$btnPair.Add_Click({ $txtIp.Text = ""; New-PairQr })
$btnDisconnect.Add_Click({
    Close-Conn; Forget-PairKey; $script:PhoneIp = $null; $script:PhoneModel = $null; $txtIp.Text = ""; Update-PhoneCard
    Log "Disconnected. The session key is wiped."
    New-PairQr
})
$btnStopMain.Add_Click({ $btnStop.PerformClick() })
$tgl.Add_Click({ Set-Receiving (-not $script:RecvOn) })
$btnPairNew.Add_Click({ if (-not $script:RecvOn) { Set-Receiving $true }; Show-Sub 0 })
$btnSendFiles.Add_Click({
    $d = New-Object Windows.Forms.OpenFileDialog
    $d.Multiselect = $true; $d.Title = "Pick files to send to the phone"
    if ($d.ShowDialog() -eq "OK") { Start-SendFiles @($d.FileNames) }
})
$lblSendArrow.Add_Click({ $btnSendFiles.PerformClick() })
$lblHeart.Add_Click({ $script:Fav = -not $script:Fav; Apply-Filter })
$pillAll.Add_Click({ $script:Filter = "All"; Apply-Filter })
$pillFav.Add_Click({ $script:Filter = "Fav"; Apply-Filter })
$lnkSendFolder.Add_Click({ Show-Sub 1 })
$lnkReceive.Add_Click({ Show-Sub 2 })
$lnkLog.Add_Click({ Show-Sub 3 })
$lnkSet.Add_Click({ Show-Sub 4 })
$btnArchiveBrowse.Add_Click({
    $d = New-Object Windows.Forms.FolderBrowserDialog
    $d.SelectedPath = $txtArchive.Text
    if ($d.ShowDialog() -eq "OK") { $txtArchive.Text = $d.SelectedPath }
})
$btnSend.Add_Click({ Hide-Sub 1; Start-Send })
$btnPick.Add_Click({ Pick-PhoneFolder })
$btnStop.Add_Click({ if ($script:Receiving) { $script:RecvStop = $true; $btnStop.Enabled = $false } else { Abort-Send "Stopped by you." } })
$btnRecv.Add_Click({ Hide-Sub 2; Start-Receive })
$btnRecvBrowse.Add_Click({
    $d = New-Object Windows.Forms.FolderBrowserDialog
    $d.SelectedPath = $txtRecv.Text
    if ($d.ShowDialog() -eq "OK") { $txtRecv.Text = $d.SelectedPath }
})
$btnBrowse.Add_Click({
    $d = New-Object Windows.Forms.FolderBrowserDialog
    $d.SelectedPath = $txtSrc.Text
    if ($d.ShowDialog() -eq "OK") { $txtSrc.Text = $d.SelectedPath }
})
# ---------- background (system tray) ----------
$tray = New-Object Windows.Forms.NotifyIcon
$tray.Icon = [Drawing.SystemIcons]::Application
$tray.Text = "NightSend"
$tray.Visible = $true
$menu = New-Object Windows.Forms.ContextMenuStrip
[void]$menu.Items.Add("Open NightSend", $null, { Show-Window })
[void]$menu.Items.Add("Exit", $null, { $script:Quit = $true; if ($script:Running) { Show-Window }; $form.Close() })
$tray.ContextMenuStrip = $menu

function Show-Window { $form.Show(); $form.WindowState = "Normal"; [void]$form.Activate() }
function Hide-Window {
    $form.Hide()
    if ($script:Running) { $tray.BalloonTipTitle = "NightSend"; $tray.BalloonTipText = "Still sending in the background. Click the tray icon to open."; $tray.ShowBalloonTip(3000) }
}
function Tray-Note([string]$title, [string]$msg) {
    if (-not $form.Visible) { $tray.BalloonTipTitle = $title; $tray.BalloonTipText = $msg; $tray.ShowBalloonTip(5000) }
}
$tray.Add_DoubleClick({ Show-Window })
$tray.Add_MouseClick({ if ($_.Button -eq "Left") { Show-Window } })
# Minimizing sends it to the tray, and keeps any transfer running.
$form.Add_Resize({ if ($form.WindowState -eq "Minimized") { Hide-Window } })
$form.Add_FormClosing({
    if ($script:Running -and -not $script:Quit) {
        # X while sending: keep sending in the background instead of stopping.
        $_.Cancel = $true; Hide-Window; return
    }
    if ($script:Running) {
        $a = [Windows.Forms.MessageBox]::Show("A transfer is running. Stop it and exit?", "NightSend", "YesNo", "Warning")
        if ($a -ne "Yes") { $script:Quit = $false; $_.Cancel = $true; return }
        Abort-Send "Closed."
    }
    $script:PairTimer.Stop(); Stop-PairListener; $tray.Visible = $false; $tray.Dispose()
    $script:SubKill = $true
    foreach ($sf in @($script:SubForms.Values)) { try { $sf.Close() } catch {} }
})
$form.Add_Shown({
    $ipb = Get-LocalIp; if ($ipb) { $lblIp.Text = ($ipb -join ".") }
    Apply-Filter; Update-PhoneCard
    New-PairQr
    if ($script:ArgPaths.Count) { Start-SendFiles $script:ArgPaths }
    $script:PairTimer.Start()
    Log "NightSend ready. Scan the QR code with the NightSend phone app. It connects by itself."
})

# Application.Run (not ShowDialog): hiding the window to the tray must never end the program.
# Build check only: draws each page to a picture and exits (NS_SHOT = output folder).
if ($env:NS_SHOT) {
    function Shoot($ctl, [string]$name) {
        $w = $ctl.Width; $h = $ctl.Height   # whole window, title bar included
        $shot = New-Object Drawing.Bitmap($w, $h)
        $ctl.DrawToBitmap($shot, (New-Object Drawing.Rectangle(0, 0, $w, $h)))
        $shot.Save((Join-Path $env:NS_SHOT ($name + ".png"))); $shot.Dispose()
    }
    $form.Show(); [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 500; [System.Windows.Forms.Application]::DoEvents()
    $lblPhoneName.Text = "Moto Edge 2024"; $lblPhoneSub.Text = "192.168.1.31 " + [char]0x00B7 + " now"; $lblFile.Text = "holiday-video.mp4"; $bar.Value = 640; $lblStatus.Text = "File 1 of 3  -  263.7 MB of 412.0 MB  -  4.2 MB/s"
    [System.Windows.Forms.Application]::DoEvents()
    Shoot $form "main"
    $kinds = "pair", "send", "receive", "log", "settings"
    for ($i = 0; $i -lt 5; $i++) { Show-Sub $i; [System.Windows.Forms.Application]::DoEvents(); Shoot $script:SubForms[$i] $kinds[$i] }
    $script:SubKill = $true
    $script:PairTimer.Stop(); Stop-PairListener; $tray.Visible = $false; $tray.Dispose(); $form.Dispose(); exit 0
}
try { [System.Windows.Forms.Application]::Run($form) } catch { Write-Crash ("Fatal: " + $_.Exception.ToString()) }
try { $tray.Visible = $false; $tray.Dispose() } catch {}
