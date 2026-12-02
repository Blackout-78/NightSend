using System.Security.Cryptography;

namespace NightSend.Core;

/// <summary>AES-256-CBC frames with an HMAC-SHA256 over (sequence number, iv, ciphertext).</summary>
public class SecureStream : Stream
{
    readonly Stream inner;
    readonly byte[] sEnc, sMac, rEnc, rMac;
    ulong sSeq = 0, rSeq = 0;
    byte[] rbuf = new byte[0]; int rpos = 0;
    readonly object wlock = new object();

    public SecureStream(Stream inner, byte[] sEnc, byte[] sMac, byte[] rEnc, byte[] rMac)
    {
        this.inner = inner; this.sEnc = sEnc; this.sMac = sMac; this.rEnc = rEnc; this.rMac = rMac;
    }
    public override bool CanRead { get { return true; } }
    public override bool CanWrite { get { return true; } }
    public override bool CanSeek { get { return false; } }
    public override long Length { get { throw new NotSupportedException(); } }
    public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
    public override long Seek(long o, SeekOrigin so) { throw new NotSupportedException(); }
    public override void SetLength(long v) { throw new NotSupportedException(); }
    public override void Flush() { inner.Flush(); }

    public override void Write(byte[] buffer, int offset, int count)
    {
        lock (wlock)
        {
            while (count > 0)
            {
                int n = Math.Min(count, NsCrypto.MaxPlain);
                byte[] iv = RandomNumberGenerator.GetBytes(16);
                byte[] ct;
                using (Aes aes = Aes.Create())
                {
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

    public override int Read(byte[] buffer, int offset, int count)
    {
        if (count == 0) return 0;
        if (rpos >= rbuf.Length) { if (!NextFrame()) return 0; }
        int n = Math.Min(count, rbuf.Length - rpos);
        Buffer.BlockCopy(rbuf, rpos, buffer, offset, n);
        rpos += n;
        return n;
    }

    byte[] ReadExact(int len, int have, byte[] f)
    {
        while (have < len)
        {
            int m = inner.Read(f, have, len - have);
            if (m <= 0) throw new IOException("connection closed");
            have += m;
        }
        return f;
    }

    bool NextFrame()
    {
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
        using (Aes aes = Aes.Create())
        {
            aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7;
            using (ICryptoTransform t = aes.CreateDecryptor(rEnc, iv)) { rbuf = t.TransformFinalBlock(ct, 0, ct.Length); }
        }
        rpos = 0; rSeq++;
        return true;
    }
}
