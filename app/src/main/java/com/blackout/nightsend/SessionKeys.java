package com.blackout.nightsend;

import java.util.Arrays;

/**
 * The one session key. It lives in memory only and is never written to disk.
 * While a PC is connected it stays valid. When the link drops (sleep, Wi-Fi loss, crash)
 * it stays valid for GRACE_MS so the PC can resume without a new QR scan, then it is wiped.
 * A manual disconnect wipes it at once.
 */
final class SessionKeys {
    interface Clock { long now(); }

    static final long GRACE_MS = 2 * 60 * 1000;

    private final Clock clock;
    private byte[] key;
    private String id;
    private long expires;

    SessionKeys(Clock clock) { this.clock = clock; }

    /** Stores a new session key (first pairing, or the rotated key after a resume). Valid while connected. */
    synchronized void set(byte[] k) {
        wipe();
        key = k.clone();
        id = Secure.keyId(k);
        expires = Long.MAX_VALUE;
    }

    /** The key for this id, or null when there is none, the id is wrong, or the grace window is over. */
    synchronized byte[] find(String keyId) {
        if (key == null) return null;
        if (clock.now() > expires) { wipe(); return null; }
        if (!id.equals(keyId)) return null;
        return key.clone();
    }

    /** The link dropped: start the grace window. */
    synchronized void dropped() {
        if (key != null) expires = clock.now() + GRACE_MS;
    }

    /** Wipes the key if its grace window is over. Safe to call at any time. */
    synchronized void expireIfDue() {
        if (key != null && clock.now() > expires) wipe();
    }

    synchronized void wipe() {
        if (key != null) Arrays.fill(key, (byte) 0);
        key = null;
        id = null;
        expires = 0;
    }
}
