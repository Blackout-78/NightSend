package com.blackout.nightsend;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Offline transfer history: one line per file, kept in the app's private storage, newest 300 only. */
final class TransferLog {
    static final int MAX = 300;

    private final File file;

    TransferLog(File file) { this.file = file; }

    synchronized void add(String line) {
        List<String> all = readAll();
        all.add(line.replace('\n', ' '));
        while (all.size() > MAX) all.remove(0);
        try (FileWriter w = new FileWriter(file, false)) {
            for (String s : all) w.write(s + "\n");
        } catch (IOException ignored) { }
    }

    /** Newest first. */
    synchronized List<String> recent(int n) {
        List<String> all = readAll();
        Collections.reverse(all);
        return all.size() > n ? new ArrayList<>(all.subList(0, n)) : all;
    }

    synchronized void clear() { file.delete(); }

    private List<String> readAll() {
        List<String> out = new ArrayList<>();
        if (!file.exists()) return out;
        try (BufferedReader r = new BufferedReader(new FileReader(file))) {
            String s;
            while ((s = r.readLine()) != null) out.add(s);
        } catch (IOException ignored) { }
        return out;
    }
}
