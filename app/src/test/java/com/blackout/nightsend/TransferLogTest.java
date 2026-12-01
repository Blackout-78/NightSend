package com.blackout.nightsend;

import static org.junit.Assert.assertEquals;

import java.io.File;
import java.util.List;
import org.junit.Test;

public class TransferLogTest {
    private TransferLog fresh() throws Exception {
        File f = File.createTempFile("nslog", ".txt");
        f.delete();
        f.deleteOnExit();
        return new TransferLog(f);
    }

    @Test public void newestComesFirst() throws Exception {
        TransferLog log = fresh();
        log.add("one");
        log.add("two");
        List<String> r = log.recent(10);
        assertEquals("two", r.get(0));
        assertEquals("one", r.get(1));
    }

    @Test public void keepsOnlyTheNewest300() throws Exception {
        TransferLog log = fresh();
        for (int i = 0; i < 305; i++) log.add("f" + i);
        List<String> r = log.recent(1000);
        assertEquals(300, r.size());
        assertEquals("f304", r.get(0));
        assertEquals("f5", r.get(299));
    }

    @Test public void clearEmptiesTheLog() throws Exception {
        TransferLog log = fresh();
        log.add("x");
        log.clear();
        assertEquals(0, log.recent(10).size());
    }

    @Test public void aNewlineCannotSplitAnEntry() throws Exception {
        TransferLog log = fresh();
        log.add("a\nb");
        assertEquals(1, log.recent(10).size());
    }
}
