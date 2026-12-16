package com.blackout.nightsend;

import java.util.Locale;

/** What a pairing code holds: the one-time secret, and (new QR) the PC's address so the phone can call the PC. */
final class PairCode {
    final String secret;
    final String ip;   // null for a typed or old code

    private PairCode(String secret, String ip) { this.secret = secret; this.ip = ip; }

    static PairCode parse(String text) {
        if (text == null) return null;
        String t = text.trim().toLowerCase(Locale.US);
        if (t.length() == 42 && t.startsWith("n4") && Secure.isHex(t.substring(2, 34), 32) && Secure.isHex(t.substring(34), 8)) {
            String h = t.substring(34);
            String ip = Integer.parseInt(h.substring(0, 2), 16) + "." + Integer.parseInt(h.substring(2, 4), 16) + "."
                    + Integer.parseInt(h.substring(4, 6), 16) + "." + Integer.parseInt(h.substring(6, 8), 16);
            return new PairCode(t.substring(2, 34), ip);
        }
        if (t.startsWith("ns3:")) t = t.substring(4);
        t = t.replace(" ", "").replace("-", "");
        return Secure.isHex(t, 32) ? new PairCode(t, null) : null;
    }
}
