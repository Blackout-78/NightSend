package com.blackout.nightsend;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertNull;

import org.junit.Test;

public class SessionKeysTest {
    private long now = 1_000_000L;
    private final SessionKeys keys = new SessionKeys(() -> now);
    private final byte[] k = new byte[32];

    private String id() { return Secure.keyId(k); }

    @Test public void keyWorksWhileConnected() {
        keys.set(k);
        now += 60 * 60 * 1000;   // connected for an hour: still valid
        assertArrayEquals(k, keys.find(id()));
    }

    @Test public void resumeInsideTwoMinutesWorks() {
        keys.set(k);
        keys.dropped();
        now += 119_000;
        assertArrayEquals(k, keys.find(id()));
    }

    @Test public void resumeAfterTwoMinutesNeedsNewQr() {
        keys.set(k);
        keys.dropped();
        now += 121_000;
        assertNull(keys.find(id()));
        assertNull(keys.find(id()));   // and stays gone
    }

    @Test public void manualDisconnectWipesAtOnce() {
        keys.set(k);
        keys.wipe();
        assertNull(keys.find(id()));
    }

    @Test public void wrongIdDoesNotWipeTheRealKey() {
        keys.set(k);
        assertNull(keys.find("0000000000000000"));
        assertArrayEquals(k, keys.find(id()));
    }

    @Test public void newKeyReplacesOldOne() {
        keys.set(k);
        byte[] k2 = new byte[32];
        k2[0] = 1;
        keys.set(k2);
        assertNull(keys.find(Secure.keyId(k)));
        assertArrayEquals(k2, keys.find(Secure.keyId(k2)));
    }
}
