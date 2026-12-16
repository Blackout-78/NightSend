package com.blackout.nightsend;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import org.junit.Test;

public class PairCodeTest {
    private static final String S = "00112233445566778899aabbccddeeff";

    @Test public void v4CodeCarriesPcAddress() {
        PairCode p = PairCode.parse("N4" + S + "c0a80114");
        assertEquals(S, p.secret);
        assertEquals("192.168.1.20", p.ip);
    }

    @Test public void oldCodeStillWorksWithoutAddress() {
        PairCode p = PairCode.parse("NS3:" + S);
        assertEquals(S, p.secret);
        assertNull(p.ip);
    }

    @Test public void typedCodeWithSpacesWorks() {
        PairCode p = PairCode.parse("0011 2233 4455 6677 8899 aabb ccdd eeff");
        assertEquals(S, p.secret);
        assertNull(p.ip);
    }

    @Test public void typedV4CodeWithSpacesCarriesPcAddress() {
        PairCode p = PairCode.parse("N400 1122 3344 5566 7788 99aa bbcc ddee ff c0a8 0114");
        assertEquals(S, p.secret);
        assertEquals("192.168.1.20", p.ip);
    }

    @Test public void garbageIsRejected() {
        assertNull(PairCode.parse("hello"));
        assertNull(PairCode.parse("N4" + S + "zzzzzzzz"));
        assertNull(PairCode.parse(null));
    }
}
