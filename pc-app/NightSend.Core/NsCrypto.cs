using System.Security.Cryptography;
using System.Text;

namespace NightSend.Core;

public class NsAuthException : Exception
{
    public string Reply;
    public NsAuthException(string reply) : base(reply) { Reply = reply; }
}

/// <summary>What a finished handshake gives back: the encrypted stream and the key for the next resume.</summary>
public sealed class HandshakeResult
{
    public SecureStream Stream;
    /// <summary>Key to use for a resume (AUTH). Already rotated: an old captured handshake is useless.</summary>
    public byte[] NextKey;
}

public static class NsCrypto
{
    public const int MaxPlain = 262144;
    public const int MaxFrame = 16 + 262144 + 16 + 32;

    public static byte[] Cat(params byte[][] parts)
    {
        int n = 0; foreach (byte[] p in parts) n += p.Length;
        byte[] r = new byte[n]; int o = 0;
        foreach (byte[] p in parts) { Buffer.BlockCopy(p, 0, r, o, p.Length); o += p.Length; }
        return r;
    }
    public static byte[] Utf8(string s) { return new UTF8Encoding(false).GetBytes(s); }
    public static byte[] Hmac(byte[] key, params byte[][] parts)
    {
        using (HMACSHA256 h = new HMACSHA256(key)) { return h.ComputeHash(Cat(parts)); }
    }
    public static byte[] Sha256(byte[] b) { return SHA256.HashData(b); }
    public static string Hex(byte[] b)
    {
        StringBuilder sb = new StringBuilder();
        foreach (byte x in b) sb.Append(x.ToString("x2"));
        return sb.ToString();
    }
    public static bool IsHex(string s, int len)
    {
        if (s == null || s.Length != len) return false;
        foreach (char c in s) { if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false; }
        return true;
    }
    public static byte[] FromHex(string s)
    {
        byte[] r = new byte[s.Length / 2];
        for (int i = 0; i < r.Length; i++) r[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
        return r;
    }
    public static bool Equal(byte[] a, byte[] b) { return CryptographicOperations.FixedTimeEquals(a, b); }
    public static byte[] Seq(ulong n)
    {
        byte[] b = new byte[8];
        for (int i = 7; i >= 0; i--) { b[i] = (byte)(n & 0xFF); n >>= 8; }
        return b;
    }
    public static string KeyId(byte[] key)
    {
        byte[] h = Sha256(key); byte[] r = new byte[8]; Buffer.BlockCopy(h, 0, r, 0, 8); return Hex(r);
    }

    /// <summary>A fresh one-time pairing secret: 128 random bits as 32 hex characters (shown as the QR code).</summary>
    public static string NewPairSecret()
    {
        return Hex(RandomNumberGenerator.GetBytes(16));
    }

    public static ECDiffieHellman NewKey() { return ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256); }

    /// <summary>64 raw bytes: X then Y.</summary>
    public static byte[] PubRaw(ECDiffieHellman k)
    {
        ECParameters p = k.ExportParameters(false);
        byte[] raw = new byte[64];
        Buffer.BlockCopy(p.Q.X, 0, raw, 32 - p.Q.X.Length, p.Q.X.Length);
        Buffer.BlockCopy(p.Q.Y, 0, raw, 64 - p.Q.Y.Length, p.Q.Y.Length);
        return raw;
    }

    /// <summary>SHA-256 of the shared secret: the same value the phone derives.</summary>
    public static byte[] Shared(ECDiffieHellman k, byte[] peerRaw)
    {
        if (peerRaw.Length != 64) throw new IOException("bad public key");
        ECParameters p = new ECParameters { Curve = ECCurve.NamedCurves.nistP256 };
        p.Q.X = peerRaw.AsSpan(0, 32).ToArray();
        p.Q.Y = peerRaw.AsSpan(32, 32).ToArray();
        using (ECDiffieHellman peer = ECDiffieHellman.Create(p))
        {
            return k.DeriveKeyFromHash(peer.PublicKey, HashAlgorithmName.SHA256);
        }
    }

    public static string ReadLine(Stream s)
    {
        StringBuilder sb = new StringBuilder();
        byte[] one = new byte[1];
        while (true)
        {
            int n = s.Read(one, 0, 1);
            if (n <= 0) { if (sb.Length == 0) return null; break; }
            if (one[0] == 10) break;
            if (one[0] != 13) sb.Append((char)one[0]);
            if (sb.Length > 8192) throw new IOException("line too long");
        }
        return sb.ToString();
    }
    public static void WriteLine(Stream s, string line)
    {
        byte[] b = Utf8(line + "\n"); s.Write(b, 0, b.Length); s.Flush();
    }

    /// <summary>
    /// PC side. resumeKey != null: come back with the key of the running session (AUTH).
    /// Otherwise use the one-time 128-bit secret from the QR code (PAIR).
    /// Nothing here is ever written to disk.
    /// </summary>
    public static HandshakeResult ClientHandshake(Stream raw, string code, byte[] resumeKey)
    {
        using ECDiffieHellman k = NewKey();
        byte[] pc = PubRaw(k);
        WriteLine(raw, "NS2 " + Hex(pc));
        string r = ReadLine(raw);
        if (r == null) throw new IOException("The phone closed the connection.");
        if (!IsHex(r, 128)) throw new NsAuthException("ERR version");
        byte[] ph = FromHex(r);
        byte[] t = Cat(pc, ph);
        byte[] zh = Shared(k, ph);
        byte[] key;
        if (resumeKey != null)
        {
            key = resumeKey;
            WriteLine(raw, "AUTH " + KeyId(key) + " " + Hex(Hmac(key, Utf8("NS2-C"), t)));
        }
        else
        {
            key = Utf8(code);
            WriteLine(raw, "PAIR " + Hex(Hmac(key, Utf8("NS2-C"), t)));
        }
        string ok = ReadLine(raw);
        if (ok == null) throw new IOException("The phone closed the connection.");
        if (ok.StartsWith("ERR")) throw new NsAuthException(ok);
        if (!ok.StartsWith("OK ") || !IsHex(ok.Substring(3), 64)) throw new IOException("Unexpected answer from the phone.");
        if (!Equal(FromHex(ok.Substring(3)), Hmac(key, Utf8("NS2-S"), t))) throw new IOException("The phone could not prove who it is. Not trusted.");
        byte[] master = Hmac(key, Utf8("NS2-MASTER"), zh, t);
        byte[] next = resumeKey != null ? Hmac(key, Utf8("NS2-ROT"), zh, t) : Hmac(zh, Utf8("NS2-PAIRKEY"), t);
        return new HandshakeResult
        {
            NextKey = next,
            Stream = new SecureStream(raw,
                Hmac(master, Utf8("c2s-enc")), Hmac(master, Utf8("c2s-mac")),
                Hmac(master, Utf8("s2c-enc")), Hmac(master, Utf8("s2c-mac")))
        };
    }
}
