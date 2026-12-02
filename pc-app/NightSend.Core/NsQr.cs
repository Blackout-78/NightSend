using System.Security.Cryptography;
using System.Text;

namespace NightSend.Core;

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
