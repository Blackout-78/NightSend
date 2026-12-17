package com.blackout.nightsend;

/**
 * One open question at a time: "this PC wants to send you N files. Accept?"
 * The PC's session thread waits in ask(); the screen or the notification answers.
 * Silence counts as Decline.
 */
final class IncomingAsk {
    static final long TIMEOUT_MS = 60_000;

    private final Object lock = new Object();
    private String text;    // non-null while a question is open
    private int answer;     // 0 = waiting, 1 = accept, 2 = decline

    /** The open question, or null when nobody is waiting for an answer. */
    String pending() {
        synchronized (lock) { return answer == 0 ? text : null; }
    }

    /** Blocks until answered or the time is up. True only for Accept. */
    boolean ask(String question, long timeoutMs) throws InterruptedException {
        synchronized (lock) {
            text = question;
            answer = 0;
            long end = System.currentTimeMillis() + timeoutMs;
            while (answer == 0) {
                long left = end - System.currentTimeMillis();
                if (left <= 0) break;
                lock.wait(left);
            }
            boolean ok = answer == 1;
            text = null;
            answer = 0;
            return ok;
        }
    }

    /** Ignored when no question is open. */
    void answer(boolean accept) {
        synchronized (lock) {
            if (text != null && answer == 0) {
                answer = accept ? 1 : 2;
                lock.notifyAll();
            }
        }
    }

    /** The sentence shown to the person. The PC's name is cut to 30 plain characters. */
    static String describe(String pcName, long files, String size) {
        StringBuilder n = new StringBuilder();
        for (int i = 0; i < pcName.length() && n.length() < 30; i++) {
            char c = pcName.charAt(i);
            if (c >= 32 && c != 127) n.append(c);
        }
        String name = n.toString().trim();
        if (name.isEmpty()) name = "The PC";
        return name + " wants to send you " + files + (files == 1 ? " file" : " files") + " (" + size + ").";
    }
}
