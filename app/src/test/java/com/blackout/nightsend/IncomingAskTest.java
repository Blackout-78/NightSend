package com.blackout.nightsend;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class IncomingAskTest {

    private static boolean askWhileAnswering(IncomingAsk a, boolean accept, long timeout) throws Exception {
        Thread t = new Thread(() -> {
            try {
                while (a.pending() == null) Thread.sleep(5);
                a.answer(accept);
            } catch (InterruptedException ignored) { }
        });
        t.start();
        boolean r = a.ask("Home PC wants to send you 3 files", timeout);
        t.join();
        return r;
    }

    @Test public void acceptReturnsTrue() throws Exception {
        assertTrue(askWhileAnswering(new IncomingAsk(), true, 5000));
    }

    @Test public void declineReturnsFalse() throws Exception {
        assertFalse(askWhileAnswering(new IncomingAsk(), false, 5000));
    }

    @Test public void silenceCountsAsDecline() throws Exception {
        IncomingAsk a = new IncomingAsk();
        assertFalse(a.ask("x", 50));
        assertNull(a.pending());
    }

    @Test public void nothingPendingBeforeAndAfter() throws Exception {
        IncomingAsk a = new IncomingAsk();
        assertNull(a.pending());
        askWhileAnswering(a, true, 5000);
        assertNull(a.pending());
    }

    @Test public void lateAnswerDoesNotLeakIntoNextQuestion() throws Exception {
        IncomingAsk a = new IncomingAsk();
        a.answer(true);                       // nobody is asking: ignored
        assertFalse(a.ask("x", 50));
    }

    @Test public void describeNamesThePcAndCountsFiles() {
        assertEquals("Home PC wants to send you 3 files (412.0 MB).", IncomingAsk.describe("Home PC", 3, "412.0 MB"));
        assertEquals("Home PC wants to send you 1 file (4.6 MB).", IncomingAsk.describe("Home PC", 1, "4.6 MB"));
    }

    @Test public void describeCleansTheName() {
        assertEquals("The PC wants to send you 2 files (1 MB).", IncomingAsk.describe("", 2, "1 MB"));
        assertEquals("The PC wants to send you 2 files (1 MB).", IncomingAsk.describe("\n\t", 2, "1 MB"));
        String d = IncomingAsk.describe("Evil\nPC\u0007" + new String(new char[100]).replace((char) 0, (char) 120), 2, "1 MB");
        assertFalse(d.contains("\n"));
        assertFalse(d.contains("\u0007"));
        assertTrue(d.length() < 90);
    }
}
