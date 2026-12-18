package com.blackout.nightsend;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ServiceInfo;
import android.media.MediaScannerConnection;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Environment;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PowerManager;
import android.os.StatFs;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Locale;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/**
 * NightSend receiver service. Runs in the foreground so it keeps receiving with the
 * screen off and the app closed. Listens on port 47800 for the NightSend PC app on the
 * same Wi-Fi. No internet, no cloud.
 *
 * Protocol v2: a key exchange (see Secure.java) first, then everything is encrypted. After it,
 * one line commands, UTF-8, ending in \n:
 *   HELLO            -> NIGHTSEND|model|freeBytes|destPath|storageOk(1/0)
 *   DIRS [path]      -> folder names inside path (default: save folder), then END
 *   DEST path        -> OK|freeBytes: this session saves into path instead of the save folder
 *   MKDIR path       -> OK or ERR reason
 *   LIST             -> size|relativePath lines, then END
 *   ASK count bytes pcName -> OK (the person tapped Accept) or NO (Decline, or no answer in 60 s); sent before PUT
 *   PUT size relPath -> (then exactly size bytes) -> OK or ERR reason
 *   OUTBOX           -> OK|path of the folder this phone chose to send to the PC, or ERR reason
 *   OTREE            -> size|relativePath lines of that folder, then END
 *   GET relPath      -> OK|size then exactly size bytes, or ERR reason (only files inside the OUTBOX folder)
 *   BYE
 */
public class TransferService extends Service {

    static final int PORT = 47800;
    static final int PC_PORT = 47801;   // the PC listens here while its QR code is showing
    static final int MAX_WRONG = 3;        // wrong pairing tries before the pairing window is closed
    static final long PAIR_WINDOW_MS = 2 * 60 * 1000;   // a scanned QR code is valid this long, once
    static final long MIN_RESERVE = 16L * 1024 * 1024;   // always leave this much free on the phone
    static final int MAX_LINE = 8192;      // longest command line accepted
    static final String CHANNEL = "nightsend";
    static final int NOTE_ID = 47800;
    static final int ASK_NOTE_ID = 47802;
    static final String ASK_CHANNEL = "nightsend_ask";
    static final String ACT_ACCEPT = "com.blackout.nightsend.ACCEPT";
    static final String ACT_DECLINE = "com.blackout.nightsend.DECLINE";
    static final IncomingAsk ASK = new IncomingAsk();   // "the PC wants to send you N files": answered on the screen or in the notification

    // State shared with the screen (MainActivity only reads it).
    static volatile String pairSecret;     // 128-bit secret from the PC's QR code; held in memory only, works once
    static volatile long pairExpires = 0;
    static volatile int wrongTries = 0;
    static volatile String status = "Starting...";
    static volatile String currentFile = "";
    static volatile long curDone = 0, curSize = 0, sessionBytes = 0, sessionFiles = 0;
    static volatile long sentBytes = 0, sentFiles = 0;   // phone -> PC, this run
    static volatile boolean connected = false;
    static volatile boolean running = false;

    static final SecureRandom RNG = new SecureRandom();

    // Connection limits: a stranger on the network must not be able to lock the real PC out.
    static final int MAX_CONNECTIONS = 4;               // at most this many sockets open at once
    static final long HANDSHAKE_MS = 3000;               // the whole login must finish within this time
    static final int MAX_PREAUTH_PER_IP = 2;             // sockets per source address that may be logging in at once
    static final java.util.concurrent.ConcurrentHashMap<String, Integer> PREAUTH = new java.util.concurrent.ConcurrentHashMap<>();
    static final java.util.concurrent.ConcurrentHashMap<String, Integer> WRONG_BY_IP = new java.util.concurrent.ConcurrentHashMap<>();
    static final Semaphore SLOTS = new Semaphore(MAX_CONNECTIONS);
    static final ReentrantLock SESSION = new ReentrantLock();   // only one logged-in PC at a time
    static final ScheduledExecutorService WATCH = Executors.newSingleThreadScheduledExecutor();

    SharedPreferences prefs;
    ServerSocket server;
    Thread thread;
    PowerManager.WakeLock wakeLock;
    WifiManager.WifiLock wifiLock;
    final Handler ui = new Handler(Looper.getMainLooper());
    String lastNote = "";

    // ---------------------------------------------------------------- shared helpers

    static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences("nightsend", Context.MODE_PRIVATE);
    }

    /**
     * Opens a short pairing window with the secret the PC showed as a QR code (or typed by hand).
     * Returns false if the text is not a valid pairing secret.
     */
    static boolean armPairing(String text) {
        PairCode code = PairCode.parse(text);
        if (code == null) return false;
        pairSecret = code.secret;
        pairExpires = System.currentTimeMillis() + PAIR_WINDOW_MS;
        wrongTries = 0;
        WRONG_BY_IP.clear();
        if (code.ip == null) {
            status = "Ready to pair. Press Find phone on the PC now (2 minutes).";
        } else {
            status = "Telling the PC... (2 minutes)";
            callPc(code.ip);
        }
        return true;
    }

    /** Tells the PC "I scanned your code": the PC reads this phone's address from the call and connects straight back. */
    static void callPc(String ip) {
        new Thread(() -> {
            try (java.net.Socket s = new java.net.Socket()) {
                s.connect(new InetSocketAddress(ip, PC_PORT), 3000);
                s.getOutputStream().write("NSHI\n".getBytes("UTF-8"));
                s.getOutputStream().flush();
                status = "PC told. Connecting...";
            } catch (Exception e) {
                status = "Could not reach the PC at " + ip + ". Same Wi-Fi? Press New QR code on the PC and scan again.";
            }
        }, "ns-call-pc").start();
    }

    static void closePairing() { pairSecret = null; pairExpires = 0; wrongTries = 0; WRONG_BY_IP.clear(); }

    /** Takes one "logging in" place for this address; false when it already has the maximum. */
    static boolean takePre(String ip) {
        boolean[] ok = {false};
        PREAUTH.compute(ip, (k, v) -> {
            int n = v == null ? 0 : v;
            if (n >= MAX_PREAUTH_PER_IP) return v;
            ok[0] = true;
            return n + 1;
        });
        return ok[0];
    }

    /** Gives the place back, once, however often it is called. */
    static void freePre(String ip, java.util.concurrent.atomic.AtomicBoolean held) {
        if (!held.compareAndSet(true, false)) return;
        PREAUTH.compute(ip, (k, v) -> (v == null || v <= 1) ? null : v - 1);
    }

    static final int MAX_PCS = 8;

    /** Paired PCs are kept as "keyId:keyHex;..." in the app's private storage. */
    /** Always strict: no PC is ever remembered on disk, so every session needs a fresh QR scan. */
    static boolean strict(Context c) { return true; }

    /** The session key: memory only. Survives a dropped link for 2 minutes, then it is wiped. */
    static final SessionKeys SESSION_KEYS = new SessionKeys(System::currentTimeMillis);

    /** Offline transfer history (private storage, newest 300). Set when the service starts. */
    static volatile TransferLog LOGGER;
    static void logLine(String line) {
        TransferLog l = LOGGER;
        if (l != null) l.add(new java.text.SimpleDateFormat("MMM d HH:mm", Locale.US).format(new java.util.Date()) + "  " + line);
    }

    /** The saved list, decrypted. An old unencrypted list is moved into encrypted storage on first read. */
    private static String loadKeys(Context c) {
        SharedPreferences p = prefs(c);
        String blob = p.getString("keys2", null);
        if (blob != null) { String s = KeyVault.open(blob); return s == null ? "" : s; }
        String old = p.getString("keys", "");
        if (!old.isEmpty()) saveKeys(c, old);   // also removes the unencrypted copy when it worked
        return old;
    }

    private static void saveKeys(Context c, String list) {
        String blob = KeyVault.seal(list);
        SharedPreferences.Editor e = prefs(c).edit();
        if (blob != null) e.putString("keys2", blob).remove("keys");
        else e.remove("keys2").remove("keys");   // Keystore unusable: never write keys unencrypted, the PC pairs again
        e.apply();
    }

    static synchronized byte[] findKey(Context c, String id) {
        if (strict(c)) return SESSION_KEYS.find(id);
        String all = loadKeys(c);
        for (String e : all.split(";")) {
            String[] p = e.split(":");
            if (p.length == 2 && p[0].equals(id) && Secure.isHex(p[1], 64)) return Secure.unhex(p[1]);
        }
        return null;
    }

    static synchronized void addKey(Context c, byte[] key) {
        if (strict(c)) { SESSION_KEYS.set(key); return; }
        String id = Secure.keyId(key);
        StringBuilder sb = new StringBuilder();
        int n = 0;
        for (String e : loadKeys(c).split(";")) {
            if (e.isEmpty() || e.startsWith(id + ":")) continue;
            if (++n >= MAX_PCS) break;    // oldest ones fall off
            sb.append(e).append(';');
        }
        sb.append(id).append(':').append(Secure.hex(key));
        saveKeys(c, sb.toString());
    }

    /** Locks out every PC: forgets all pairings and makes a new code. */
    static synchronized void forgetAll(Context c) {
        prefs(c).edit().remove("keys").remove("keys2").remove("code").apply();
        SESSION_KEYS.wipe();
        KeyVault.destroy();
        closePairing();
    }

    /** The folder on the phone where received files go. */
    static File destFolder(Context c) {
        String p = prefs(c).getString("dest", null);
        if (p != null && !p.isEmpty()) return new File(p);
        return new File(Environment.getExternalStorageDirectory(), "Movies/TV");
    }

    /** The one folder the PC may take files from (chosen on the phone), or null when nothing is shared. */
    static File outboxFolder(Context c) {
        String p = prefs(c).getString("outbox", null);
        return p == null || p.isEmpty() ? null : new File(p);
    }

    static long freeBytes(File f) {
        try {
            File p = f;
            while (p != null && !p.exists()) p = p.getParentFile();
            if (p == null) return -1;
            return new StatFs(p.getPath()).getAvailableBytes();
        } catch (Exception e) { return -1; }
    }

    static String fmt(long b) {
        String[] u = {"B", "KB", "MB", "GB", "TB"};
        double d = b; int i = 0;
        while (d >= 1024 && i < 4) { d /= 1024; i++; }
        return String.format(Locale.US, "%.1f %s", d, u[i]);
    }

    /** Only folders on the phone's own storage may be browsed or written to, never "..". */
    static boolean allowed(String p) {
        if (p.isEmpty() || !p.startsWith("/")) return false;
        for (String part : p.split("/")) if (part.equals("..")) return false;
        if (p.indexOf('\0') >= 0) return false;
        try {
            // Canonical paths: a symlink or odd path cannot point outside shared storage.
            String c = new File(p).getCanonicalPath();
            String ext = Environment.getExternalStorageDirectory().getCanonicalPath();
            return c.startsWith("/storage/") || c.equals(ext) || c.startsWith(ext + "/");
        } catch (IOException e) { return false; }
    }

    /** Only phone-network addresses (home Wi-Fi, hotspot, USB tether, Wi-Fi Direct) may connect, never the internet. */
    static boolean localPeer(InetAddress a) {
        if (a == null) return false;
        if (a.isLoopbackAddress() || a.isSiteLocalAddress() || a.isLinkLocalAddress()) return true;
        if (a instanceof Inet6Address) return (a.getAddress()[0] & 0xFE) == 0xFC;   // fc00::/7 private range
        return false;
    }

    /** Top of the storage volume a folder is on (phone storage or an SD card). */
    static String rootOf(File dest) {
        String ext = Environment.getExternalStorageDirectory().getPath();
        String p = dest.getPath();
        if (p.startsWith(ext)) return ext;
        if (p.startsWith("/storage/")) { int i = p.indexOf('/', 9); return i < 0 ? p : p.substring(0, i); }
        return ext;
    }

    static boolean hasStorage(Context c) {
        if (Build.VERSION.SDK_INT >= 30) return Environment.isExternalStorageManager();
        return c.checkSelfPermission(android.Manifest.permission.WRITE_EXTERNAL_STORAGE)
                == android.content.pm.PackageManager.PERMISSION_GRANTED;
    }

    // ---------------------------------------------------------------- service

    @Override
    public void onCreate() {
        super.onCreate();
        prefs = prefs(this);
        prefs.edit().remove("code").apply();   // the old 6-digit code no longer exists
        LOGGER = new TransferLog(new File(getFilesDir(), "transfers.log"));

        PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "nightsend:transfer");
        wakeLock.setReferenceCounted(false);
        WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        if (wm != null) {
            wifiLock = wm.createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "nightsend:wifi");
            wifiLock.setReferenceCounted(false);
        }

        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        NotificationChannel ch = new NotificationChannel(CHANNEL, "NightSend", NotificationManager.IMPORTANCE_LOW);
        ch.setShowBadge(false);
        nm.createNotificationChannel(ch);
        NotificationChannel ask = new NotificationChannel(ASK_CHANNEL, "Incoming transfer", NotificationManager.IMPORTANCE_HIGH);
        ask.setShowBadge(false);
        nm.createNotificationChannel(ask);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String act = intent == null ? null : intent.getAction();
        if (ACT_ACCEPT.equals(act) || ACT_DECLINE.equals(act)) {   // buttons on the "incoming transfer" notification
            ASK.answer(ACT_ACCEPT.equals(act));
            clearAsk();
            return START_STICKY;
        }
        Notification n = buildNote("Waiting for PC...");
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTE_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            } else {
                startForeground(NOTE_ID, n);
            }
        } catch (Exception e) {
            // Android refused to run it in the background; the app screen will start it again.
            status = "Could not start in background: " + e.getMessage();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (thread == null) {
            running = true;
            thread = new Thread(this::serverLoop, "nightsend-server");
            thread.start();
            ui.post(noteUpdater);
        }
        return START_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) { return null; }

    @Override
    public void onDestroy() {
        running = false;
        ui.removeCallbacks(noteUpdater);
        try { if (server != null) server.close(); } catch (IOException ignored) { }
        SESSION_KEYS.wipe();   // closing the app wipes the key at once
        releaseLocks();
        thread = null;
        super.onDestroy();
    }

    Notification buildNote(String text) {
        Intent open = new Intent(this, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pi = PendingIntent.getActivity(this, 0, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        return new Notification.Builder(this, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_download)
                .setContentTitle("NightSend")
                .setContentText(text)
                .setContentIntent(pi)
                .setOnlyAlertOnce(true)
                .setOngoing(true)
                .setVisibility(Notification.VISIBILITY_SECRET)   // file names stay off the lock screen
                .build();
    }

    /** Shows the question as a notification with Accept and Decline (the app screen shows it as a sheet too). */
    void announceAsk(String question) {
        try {
            Intent open = new Intent(this, MainActivity.class);
            open.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            int fl = PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT;
            Notification.Action yes = new Notification.Action.Builder(null, "Accept",
                    PendingIntent.getService(this, 1, new Intent(this, TransferService.class).setAction(ACT_ACCEPT), fl)).build();
            Notification.Action no = new Notification.Action.Builder(null, "Decline",
                    PendingIntent.getService(this, 2, new Intent(this, TransferService.class).setAction(ACT_DECLINE), fl)).build();
            Notification n = new Notification.Builder(this, ASK_CHANNEL)
                    .setSmallIcon(android.R.drawable.stat_sys_download)
                    .setContentTitle("Incoming transfer")
                    .setContentText(question)
                    .setContentIntent(PendingIntent.getActivity(this, 3, open, fl))
                    .addAction(no).addAction(yes)
                    .setTimeoutAfter(IncomingAsk.TIMEOUT_MS)
                    .setVisibility(Notification.VISIBILITY_PRIVATE)
                    .build();
            ((NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE)).notify(ASK_NOTE_ID, n);
        } catch (Exception ignored) { }
    }

    void clearAsk() {
        try { ((NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE)).cancel(ASK_NOTE_ID); } catch (Exception ignored) { }
    }

    /** Keeps the notification text in step with what the transfer is doing. */
    final Runnable noteUpdater = new Runnable() {
        @Override public void run() {
            String t;
            if (connected && curSize > 0) {
                t = currentFile + "  " + fmt(curDone) + " of " + fmt(curSize);
            } else if (connected) {
                t = "PC connected  -  " + sessionFiles + " files received";
            } else if (sessionFiles > 0) {
                t = "Waiting for PC  -  " + sessionFiles + " files received (" + fmt(sessionBytes) + ")";
            } else {
                t = "Waiting for PC...";
            }
            if (!t.equals(lastNote)) {
                lastNote = t;
                try {
                    ((NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE)).notify(NOTE_ID, buildNote(t));
                } catch (Exception ignored) { }
            }
            if (running) ui.postDelayed(this, 1500);
        }
    };

    // ---------------------------------------------------------------- network

    void serverLoop() {
        while (running) {
            // (Re)open the listening port. If it is busy, keep trying instead of giving up.
            try {
                server = new ServerSocket();
                server.setReuseAddress(true);
                server.bind(new InetSocketAddress(PORT));
            } catch (IOException e) {
                status = "Could not listen on port " + PORT + ": " + e.getMessage() + " (retrying)";
                try { if (server != null) server.close(); } catch (IOException ignored) { }
                pause(2000);
                continue;
            }
            status = "Waiting for PC...";
            while (running) {
                Socket s;
                try {
                    s = server.accept();
                } catch (IOException e) {
                    if (!running) return;
                    break; // listening socket broke: open a fresh one
                }
                String ip = s.getInetAddress() == null ? "" : s.getInetAddress().getHostAddress();
                Integer bad = WRONG_BY_IP.get(ip);
                if (!localPeer(s.getInetAddress()) || (bad != null && bad >= MAX_WRONG)   // this address already failed pairing too often
                        || !takePre(ip)) {
                    try { s.close(); } catch (IOException ignored) { }
                    continue;
                }
                if (!SLOTS.tryAcquire()) {
                    PREAUTH.compute(ip, (k, v) -> (v == null || v <= 1) ? null : v - 1);
                    try { s.close(); } catch (IOException ignored) { }
                    continue;
                }
                final Socket sock = s;
                final java.util.concurrent.atomic.AtomicBoolean held = new java.util.concurrent.atomic.AtomicBoolean(true);
                new Thread(() -> {
                    try {
                        handle(sock, ip, held);
                    } catch (Throwable t) {
                        // never let one bad connection kill the receiver
                        status = "Connection error: " + t;
                        try { sock.close(); } catch (IOException ignored) { }
                    } finally {
                        freePre(ip, held);
                        SLOTS.release();
                    }
                }, "nightsend-conn").start();
            }
            try { server.close(); } catch (IOException ignored) { }
            pause(500);
        }
    }

    static void pause(long ms) {
        try { Thread.sleep(ms); } catch (InterruptedException ignored) { }
    }

    void handle(Socket s, String ip, java.util.concurrent.atomic.AtomicBoolean pre) {
        // The whole login has a hard time limit, so a slow trickle of bytes cannot hold a slot.
        ScheduledFuture<?> watchdog = WATCH.schedule(() -> {
            try { s.close(); } catch (IOException ignored) { }
        }, HANDSHAKE_MS, TimeUnit.MILLISECONDS);
        try {
            // Nothing is answered or shown until the PC proves it knows the code or a saved key.
            s.setSoTimeout(10000);
            InputStream raw = new BufferedInputStream(s.getInputStream(), 1 << 20);
            OutputStream rawOut = s.getOutputStream();
            String first = readLine(raw);
            if (first == null) return; // a plain "is anyone there?" knock from Find phone
            if (!first.startsWith("NS2 ") || !Secure.isHex(first.substring(4), 128)) {
                send(rawOut, "ERR version"); // an older PC app: it needs the newest NightSend.exe
                return;
            }
            byte[] pc = Secure.unhex(first.substring(4));
            KeyPair kp = Secure.newKeyPair();
            byte[] ph = Secure.pubRaw(kp);
            byte[] zh = Secure.sharedHash(kp, pc);
            send(rawOut, Secure.hex(ph));

            String second = readLine(raw);
            if (second == null) return;
            byte[] t = Secure.cat(pc, ph);
            byte[] k = null;
            byte[] proof = null;
            boolean pairing = false;
            String[] w = second.split(" ");
            if (w.length == 3 && w[0].equals("AUTH") && Secure.isHex(w[1], 16) && Secure.isHex(w[2], 64)) {
                k = findKey(this, w[1]);
                proof = Secure.unhex(w[2]);
            } else if (w.length == 2 && w[0].equals("PAIR") && Secure.isHex(w[1], 64)) {
                pairing = true;
                String sec = pairSecret;
                // Only while a scanned QR code is armed and fresh; otherwise there is nothing to pair with.
                if (sec != null && System.currentTimeMillis() <= pairExpires) k = Secure.utf8(sec);
                proof = Secure.unhex(w[1]);
            }
            boolean good = k != null && proof != null
                    && MessageDigest.isEqual(proof, Secure.hmac(k, Secure.utf8("NS2-C"), t));
            if (!good) {
                if (pairing) {
                    if (k == null) {
                        status = "A PC tried to pair, but pairing is not open. Tap \"Scan the PC's QR code\" first.";
                    } else if (WRONG_BY_IP.merge(ip, 1, Integer::sum) >= MAX_WRONG) {
                        // Only this address is shut out; the pairing window stays open for the real PC.
                        status = "Wrong pairing " + MAX_WRONG + " times from " + ip + ". That address is blocked until you scan the QR code again.";
                    } else {
                        status = "Wrong pairing secret from " + s.getInetAddress().getHostAddress() + ". Blocked.";
                    }
                } else {
                    status = (strict(this) ? "Strict mode: scan the PC's QR code for every session. Blocked " : "Unknown or forgotten PC from ") + s.getInetAddress().getHostAddress() + ".";
                }
                Thread.sleep(1000); // slows down guessing
                send(rawOut, pairing ? "ERR code" : "ERR auth");
                return;
            }
            send(rawOut, "OK " + Secure.hex(Secure.hmac(k, Secure.utf8("NS2-S"), t)));
            if (pairing) {
                addKey(this, Secure.hmac(zh, Secure.utf8("NS2-PAIRKEY"), t));
                closePairing();   // the secret works once: the next PC needs its own QR code
                status = "PC connected. Resume window: 2 minutes, then scan a new QR.";
            } else {
                // Each resume rotates the key, so an old captured handshake is useless.
                addKey(this, Secure.hmac(k, Secure.utf8("NS2-ROT"), zh, t));
            }
            Secure.Keys keys = new Secure.Keys(Secure.hmac(k, Secure.utf8("NS2-MASTER"), zh, t));
            InputStream in = new Secure.In(raw, keys.c2sEnc, keys.c2sMac);
            OutputStream out = new Secure.Out(rawOut, keys.s2cEnc, keys.s2cMac);
            watchdog.cancel(false);
            freePre(ip, pre);
            if (!SESSION.tryLock()) { send(out, "ERR busy"); return; }   // another PC is already connected
            try {
                session(s, in, out);
            } finally {
                SESSION.unlock();
            }
        } catch (Exception e) {
            // ignore: a bad or dropped connection before pairing
        } finally {
            watchdog.cancel(false);
            try { s.close(); } catch (IOException ignored) { }
        }
    }

    void session(Socket s, InputStream in, OutputStream out) {
        connected = true;
        status = "PC connected";
        acquireLocks();
        boolean bye = false;   // true only when the PC said BYE: then the session key is wiped at once
        try {
            s.setSoTimeout(15 * 60 * 1000);   // PC may sit in the folder picker for a while; a dead PC frees the phone after 15 min
            s.setKeepAlive(true);
            byte[] buf = new byte[1 << 20];
            File sessionDest = null;   // set by DEST; lasts for this connection only
            String line;
            while ((line = readLine(in)) != null) {
                File dest = sessionDest != null ? sessionDest : destFolder(this);
                if (line.equals("HELLO")) {
                    dest.mkdirs();
                    send(out, "NIGHTSEND|" + Build.MANUFACTURER + " " + Build.MODEL + "|" + freeBytes(dest) + "|" +
                            dest.getPath() + "|" + (hasStorage(this) ? 1 : 0) + "|" + rootOf(dest));
                } else if (line.equals("DIRS") || line.startsWith("DIRS ")) {
                    String p = line.length() > 5 ? line.substring(5).trim() : "";
                    if (!p.isEmpty() && !allowed(p)) { send(out, "ERR not allowed"); continue; }
                    File[] kids = (p.isEmpty() ? dest : new File(p)).listFiles(f -> f.isDirectory() && !f.getName().startsWith("."));
                    StringBuilder sb = new StringBuilder();
                    if (kids != null) {
                        java.util.Arrays.sort(kids, (x, y) -> x.getName().compareToIgnoreCase(y.getName()));
                        for (File k : kids) sb.append(k.getName()).append('\n');
                    }
                    sb.append("END\n");
                    out.write(sb.toString().getBytes(StandardCharsets.UTF_8));
                    out.flush();
                } else if (line.startsWith("DEST ")) {
                    String p = line.substring(5).trim();
                    File d = new File(p);
                    if (!allowed(p)) send(out, "ERR not allowed");
                    else if (!d.isDirectory() && !d.mkdirs()) send(out, "ERR cannot create folder");
                    else { sessionDest = d; status = "PC connected\nSaving into: " + p; send(out, "OK|" + freeBytes(d)); }
                } else if (line.startsWith("MKDIR ")) {
                    String p = line.substring(6).trim();
                    File d = new File(p);
                    if (!allowed(p)) send(out, "ERR not allowed");
                    else if (!d.isDirectory() && !d.mkdirs()) send(out, "ERR cannot create folder");
                    else send(out, "OK");
                } else if (line.equals("LIST")) {
                    StringBuilder sb = new StringBuilder();
                    walk(dest, "", sb);
                    sb.append("END\n");
                    out.write(sb.toString().getBytes(StandardCharsets.UTF_8));
                    out.flush();
                } else if (line.startsWith("ASK ")) {
                    String[] p = line.split(" ", 4);
                    long n, b;
                    try { n = Long.parseLong(p[1]); b = Long.parseLong(p[2]); } catch (Exception e) { send(out, "ERR bad command"); continue; }
                    if (n < 0 || b < 0) { send(out, "ERR bad command"); continue; }
                    String q = IncomingAsk.describe(p.length > 3 ? p[3] : "", n, fmt(b));
                    status = "Waiting for you: Accept or Decline?\n" + q;
                    announceAsk(q);
                    boolean ok = ASK.ask(q, IncomingAsk.TIMEOUT_MS);
                    clearAsk();
                    status = "PC connected";
                    logLine((ok ? "Accepted: " : "Declined: ") + q);
                    send(out, ok ? "OK" : "NO");
                } else if (line.startsWith("PUT ")) {
                    String[] p = line.split(" ", 3);
                    if (p.length < 3) { send(out, "ERR bad command"); continue; }
                    long size = Long.parseLong(p[1]);
                    String rel = p[2];
                    if (size < 0) { send(out, "ERR bad size"); continue; }
                    long free = freeBytes(dest);
                    if (free >= 0 && size > Math.max(0, free - MIN_RESERVE)) { send(out, "ERR not enough space on the phone"); break; }   // bytes would follow: close instead of desyncing
                    String err = receive(in, dest, rel, size, buf);
                    send(out, err == null ? "OK" : "ERR " + err);
                    if (err != null && err.startsWith("!")) break; // stream broken
                } else if (line.equals("OUTBOX")) {
                    File ob = outboxFolder(this);
                    if (ob == null || !ob.isDirectory()) send(out, "ERR nothing shared - on the phone tap Choose folder to send");
                    else if (!hasStorage(this)) send(out, "ERR the phone app needs storage permission");
                    else send(out, "OK|" + ob.getPath());
                } else if (line.equals("OTREE")) {
                    File ob = outboxFolder(this);
                    if (ob == null || !ob.isDirectory()) { send(out, "ERR nothing shared"); continue; }
                    StringBuilder sb = new StringBuilder();
                    walk(ob, "", sb);
                    sb.append("END\n");
                    out.write(sb.toString().getBytes(StandardCharsets.UTF_8));
                    out.flush();
                } else if (line.startsWith("GET ")) {
                    String err = give(out, outboxFolder(this), line.substring(4), buf);
                    if (err != null) send(out, "ERR " + err);
                } else if (line.equals("BYE")) {
                    bye = true;
                    break;
                } else {
                    send(out, "ERR unknown command");
                }
            }
        } catch (Exception e) {
            status = "Connection lost: " + e.getMessage();
        } finally {
            connected = false;
            curSize = 0; currentFile = "";
            if (bye) {
                SESSION_KEYS.wipe();
            } else {
                // Link dropped (sleep, Wi-Fi loss, crash): keep the key 2 minutes, then wipe it.
                SESSION_KEYS.dropped();
                WATCH.schedule(SESSION_KEYS::expireIfDue, SessionKeys.GRACE_MS + 1000, TimeUnit.MILLISECONDS);
            }
            releaseLocks();
            if (status.equals("PC connected")) status = "Waiting for PC...";
            else status = status + "\nWaiting for PC...";
        }
    }

    /** Returns null on success, an error text otherwise. "!"-prefixed errors mean the stream is out of sync. */
    String receive(InputStream in, File dest, String rel, long size, byte[] buf) {
        String safe = rel.replace('\\', '/');
        boolean bad = safe.isEmpty() || safe.startsWith("/") || safe.endsWith("/") || safe.endsWith(".nspart");
        for (int i = 0; i < safe.length() && !bad; i++) if (safe.charAt(i) < 32) bad = true;   // control characters
        for (String part : safe.split("/")) {
            if (part.equals("..") || part.equals(".") || part.isEmpty()) bad = true;
        }
        if (bad) { skip(in, size, buf); return "bad path"; }
        File target = new File(dest, safe);
        try {
            // A symlink inside the save folder must not lead the file outside it.
            String root = dest.getCanonicalPath();
            String tc = target.getCanonicalPath();
            if (!tc.startsWith(root + "/")) { skip(in, size, buf); return "bad path"; }
            // Never replace a file that is already there: save under a free name like "name (1).ext".
            if (target.exists()) {
                String nm = target.getName();
                int dot = nm.lastIndexOf('.');
                String base = dot > 0 ? nm.substring(0, dot) : nm;
                String ex = dot > 0 ? nm.substring(dot) : "";
                for (int i = 1; target.exists(); i++) {
                    if (i > 9999) { skip(in, size, buf); return "too many copies"; }
                    target = new File(target.getParentFile(), base + " (" + i + ")" + ex);
                }
            }
        } catch (IOException e) { skip(in, size, buf); return "bad path"; }
        File partFile = new File(target.getPath() + ".nspart");
        currentFile = safe; curSize = size; curDone = 0;
        FileOutputStream fo = null;
        String writeErr = null;
        long left = size;
        try {
            File parent = target.getParentFile();
            if (parent != null) parent.mkdirs();
            fo = new FileOutputStream(partFile);
        } catch (IOException e) {
            writeErr = "cannot write (" + e.getMessage() + ")";
        }
        try {
            while (left > 0) {
                int n = in.read(buf, 0, (int) Math.min(buf.length, left));
                if (n < 0) throw new IOException("PC disconnected");
                if (fo != null && writeErr == null) {
                    try { fo.write(buf, 0, n); } catch (IOException e) { writeErr = "write failed (" + e.getMessage() + ")"; }
                }
                left -= n;
                curDone += n;
            }
        } catch (IOException e) {
            closeQuietly(fo);
            partFile.delete();
            return "!" + e.getMessage();
        }
        closeQuietly(fo);
        if (writeErr != null) { partFile.delete(); return writeErr; }
        if (!partFile.renameTo(target)) return "rename failed";
        if (target.length() != size) return "size mismatch";
        try { MediaScannerConnection.scanFile(this, new String[]{target.getPath()}, null, null); } catch (Exception ignored) { }   // tell Android, so Gallery and Blackout see the file at once
        sessionFiles++;
        sessionBytes += size;
        logLine("Received  " + rel + "  (" + fmt(size) + ")");
        return null;
    }

    /**
     * Sends one file from the shared folder: an "OK|size" line, then exactly size bytes.
     * Returns an error text when nothing was sent. A failure after the first byte throws, which ends the connection.
     */
    static String give(OutputStream out, File root, String rel, byte[] buf) throws IOException {
        if (root == null || !root.isDirectory()) return "nothing shared";
        String safe = rel.replace('\\', '/');
        boolean bad = safe.isEmpty() || safe.startsWith("/") || safe.endsWith("/") || safe.endsWith(".nspart");
        for (int i = 0; i < safe.length() && !bad; i++) if (safe.charAt(i) < 32) bad = true;
        for (String part : safe.split("/")) {
            if (part.equals("..") || part.equals(".") || part.isEmpty()) bad = true;
        }
        if (bad) return "bad path";
        File canon;
        try {
            // The real path must stay inside the shared folder (a link pointing outside it is refused).
            canon = new File(root, safe).getCanonicalFile();
            if (!canon.getPath().startsWith(root.getCanonicalPath() + File.separator) || !canon.isFile()) return "no such file";
        } catch (IOException e) {
            return "no such file";
        }
        long size = canon.length();
        java.io.FileInputStream fi;
        try {
            fi = new java.io.FileInputStream(canon);
        } catch (IOException e) {
            return "cannot read (" + e.getMessage() + ")";
        }
        currentFile = safe; curSize = size; curDone = 0;
        try {
            send(out, "OK|" + size);   // its own frame, so the PC reads the header apart from the file bytes
            long left = size;
            while (left > 0) {
                int n = fi.read(buf, 0, (int) Math.min(buf.length, left));
                if (n < 0) throw new IOException("file changed while sending");
                out.write(buf, 0, n);
                left -= n;
                curDone += n;
            }
            out.flush();
        } finally {
            try { fi.close(); } catch (IOException ignored) { }
        }
        sentFiles++;
        sentBytes += size;
        logLine("Sent  " + rel + "  (" + fmt(size) + ")");
        return null;
    }

    static void skip(InputStream in, long size, byte[] buf) {
        try {
            long left = size;
            while (left > 0) {
                int n = in.read(buf, 0, (int) Math.min(buf.length, left));
                if (n < 0) return;
                left -= n;
            }
        } catch (IOException ignored) { }
    }

    static void closeQuietly(FileOutputStream f) {
        if (f == null) return;
        try { f.close(); } catch (IOException ignored) { }
    }

    static void walk(File dir, String prefix, StringBuilder sb) {
        File[] kids = dir.listFiles();
        if (kids == null) return;
        for (File k : kids) {
            String rel = prefix.isEmpty() ? k.getName() : prefix + "/" + k.getName();
            if (k.isDirectory()) walk(k, rel, sb);
            else if (!k.getName().endsWith(".nspart")) sb.append(k.length()).append('|').append(rel).append('\n');
        }
    }

    static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        int c;
        while ((c = in.read()) != -1) {
            if (c == '\n') break;
            if (c != '\r') b.write(c);
            if (b.size() > MAX_LINE) throw new IOException("line too long");
        }
        if (c == -1 && b.size() == 0) return null;
        return new String(b.toByteArray(), StandardCharsets.UTF_8);
    }

    static void send(OutputStream out, String s) throws IOException {
        out.write((s + "\n").getBytes(StandardCharsets.UTF_8));
        out.flush();
    }

    void acquireLocks() {
        try { wakeLock.acquire(12 * 60 * 60 * 1000L); } catch (Exception ignored) { }
        try { if (wifiLock != null) wifiLock.acquire(); } catch (Exception ignored) { }
    }

    void releaseLocks() {
        try { if (wakeLock != null && wakeLock.isHeld()) wakeLock.release(); } catch (Exception ignored) { }
        try { if (wifiLock != null && wifiLock.isHeld()) wifiLock.release(); } catch (Exception ignored) { }
    }
}
