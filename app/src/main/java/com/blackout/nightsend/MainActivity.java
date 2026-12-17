package com.blackout.nightsend;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.drawable.GradientDrawable;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.os.storage.StorageManager;
import android.os.storage.StorageVolume;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * NightSend screen. The receiving itself runs in TransferService, which keeps going
 * with the screen off and this app closed. This screen shows the code, the status and
 * lets you pick the folder on the phone where files are saved.
 */
public class MainActivity extends Activity {

    // Night palette (approved mockup)
    static final int BG = Color.rgb(11, 11, 13);        // #0B0B0D
    static final int PANEL = Color.rgb(22, 22, 26);     // #16161A
    static final int TEXT = Color.rgb(232, 232, 236);   // #E8E8EC
    static final int DIM = Color.rgb(138, 138, 148);    // #8A8A94
    static final int ACCENT = Color.rgb(194, 59, 59);   // #C23B3B crimson
    static final int INK = Color.rgb(224, 110, 110);    // lighter crimson for links
    static final int GOOD = Color.rgb(93, 202, 165);    // #5DCAA5

    final Handler ui = new Handler(Looper.getMainLooper());
    final List<File> volumes = new ArrayList<>();

    TextView pcSubView;
    android.widget.ProgressBar progressBar;
    TextView chipView, statusView, addrView, progressView, storageView, codeView, folderView, outboxView, sendProgressView, syncView, logView;
    final LinearLayout[] pages = new LinearLayout[5];
    final ScrollView[] scrolls = new ScrollView[5];
    final TextView[] tabViews = new TextView[5];
    int tab = 0;
    String pickKey = "dest";   // which setting the folder picker is choosing: "dest" (save folder) or "outbox" (folder sent to the PC)
    Button grantButton;
    SharedPreferences prefs;
    static final int REQ_SCAN = 7;

    // ---------------------------------------------------------------- UI

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // The pairing code is on this screen: keep it out of screenshots and the recent-apps preview.
        getWindow().setFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE,
                android.view.WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        prefs = TransferService.prefs(this);
        loadVolumes();

        LinearLayout shell = new LinearLayout(this);
        shell.setOrientation(LinearLayout.VERTICAL);
        shell.setBackgroundColor(BG);

        TextView title = text("NightSend", 18, TEXT);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        title.setBackgroundColor(Color.rgb(14, 14, 18));
        title.setPadding(dp(16), dp(14), dp(16), dp(14));
        shell.addView(title);   // top app bar
        View line = new View(this);
        line.setBackgroundColor(PANEL);
        shell.addView(line, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));

        FrameLayout body = new FrameLayout(this);
        for (int i = 0; i < pages.length; i++) {
            pages[i] = new LinearLayout(this);
            pages[i].setOrientation(LinearLayout.VERTICAL);
            pages[i].setPadding(dp(16), dp(8), dp(16), dp(16));
            ScrollView sv = new ScrollView(this);
            sv.setBackgroundColor(BG);
            sv.addView(pages[i]);
            scrolls[i] = sv;
            body.addView(sv, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        }
        shell.addView(body, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        // Version stamp, bottom-left, on every screen
        TextView stamp = text("v" + BuildConfig.VERSION_NAME + " · build " + BuildConfig.BUILD_NUMBER, 11, DIM);
        stamp.setPadding(dp(16), dp(4), 0, dp(4));
        shell.addView(stamp);

        LinearLayout nav = new LinearLayout(this);
        nav.setOrientation(LinearLayout.HORIZONTAL);
        nav.setBackgroundColor(Color.rgb(14, 14, 18));
        String[] labels = {"Connect", "Send", "Sync", "Log", "Settings"};
        for (int i = 0; i < labels.length; i++) {
            final int idx = i;
            TextView tv = text(labels[i], 13, DIM);
            tv.setGravity(Gravity.CENTER);
            tv.setPadding(0, dp(14), 0, dp(14));
            tv.setOnClickListener(v -> showTab(idx));
            tabViews[i] = tv;
            if (i == 2) continue;   // Sync is not in the bottom navigation bar any more
            nav.addView(tv, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        }
        shell.addView(nav);

        // ---- Connect
        LinearLayout p0 = pages[0];
        LinearLayout topRow = new LinearLayout(this);          // status line: status chip + receive toggle
        topRow.setOrientation(LinearLayout.HORIZONTAL);
        topRow.setGravity(Gravity.CENTER_VERTICAL);
        chipView = text("Waiting for QR…", 14, INK);           // status chip
        chipView.setPadding(dp(18), dp(6), dp(18), dp(6));
        topRow.addView(chipView, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        android.widget.Switch recvSwitch = new android.widget.Switch(this);   // receive toggle
        recvSwitch.setChecked(prefs.getBoolean("recv_on", true));
        recvSwitch.setOnCheckedChangeListener((b, on) -> {
            prefs.edit().putBoolean("recv_on", on).apply();
            if (on) startReceiver();
            else {
                try { stopService(new Intent(this, TransferService.class)); } catch (Exception ignored) { }
                TransferService.status = "Receiving is off.";
            }
        });
        topRow.addView(recvSwitch);
        p0.addView(topRow);
        statusView = text("", 13, DIM);
        p0.addView(statusView);

        p0.addView(header("PAIRED PC"));
        LinearLayout pcCard = new LinearLayout(this);          // PC card
        pcCard.setOrientation(LinearLayout.HORIZONTAL);
        pcCard.setGravity(Gravity.CENTER_VERTICAL);
        pcCard.setBackgroundColor(PANEL);
        pcCard.setPadding(dp(14), dp(10), dp(14), dp(10));
        LinearLayout pcText = new LinearLayout(this);
        pcText.setOrientation(LinearLayout.VERTICAL);
        pcText.addView(text("Your PC", 16, TEXT));
        pcSubView = text("Not connected", 12, DIM);
        pcText.addView(pcSubView);
        pcCard.addView(pcText, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView sendArrow = text("\u27A4", 22, ACCENT);       // send arrow: opens the Send screen
        sendArrow.setPadding(dp(12), 0, 0, 0);
        sendArrow.setOnClickListener(v -> showTab(1));
        pcCard.addView(sendArrow);
        p0.addView(pcCard);

        p0.addView(header("TRANSFER"));
        LinearLayout xferCard = new LinearLayout(this);        // transfer card
        xferCard.setOrientation(LinearLayout.VERTICAL);
        xferCard.setBackgroundColor(PANEL);
        xferCard.setPadding(dp(14), dp(10), dp(14), dp(10));
        progressView = text("", 13, TEXT);
        xferCard.addView(progressView);
        progressBar = new android.widget.ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);   // progress bar
        progressBar.setMax(1000);
        progressBar.setProgressTintList(android.content.res.ColorStateList.valueOf(ACCENT));
        progressBar.setProgressBackgroundTintList(android.content.res.ColorStateList.valueOf(Color.rgb(58, 58, 68)));
        xferCard.addView(progressBar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(8)));
        p0.addView(xferCard);

        Button scanBtn = new Button(this);                     // Scan PC code button
        scanBtn.setText("Scan PC code");
        scanBtn.setTextColor(Color.WHITE);
        scanBtn.setBackgroundColor(ACCENT);
        scanBtn.setOnClickListener(v -> startActivityForResult(new Intent(this, QrScanActivity.class), REQ_SCAN));
        LinearLayout.LayoutParams sbp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52));
        sbp.setMargins(0, dp(18), 0, 0);
        p0.addView(scanBtn, sbp);
        codeView = text("", 13, DIM);
        TextView typeBtn = text("Type the 32-character code", 13, INK);   // type-code link
        typeBtn.setGravity(Gravity.CENTER);
        typeBtn.setPadding(0, dp(12), 0, dp(12));
        typeBtn.setOnClickListener(v -> typeCode());
        p0.addView(typeBtn);
        LinearLayout saveRow = new LinearLayout(this);        // save-folder row
        saveRow.setOrientation(LinearLayout.HORIZONTAL);
        saveRow.setGravity(Gravity.CENTER_VERTICAL);
        saveRow.setBackgroundColor(PANEL);
        saveRow.setPadding(dp(12), dp(8), dp(12), dp(8));
        LinearLayout saveText = new LinearLayout(this);
        saveText.setOrientation(LinearLayout.VERTICAL);
        saveText.addView(text("Saving to", 11, DIM));
        folderView = text("", 14, TEXT);
        saveText.addView(folderView);
        saveRow.addView(saveText, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView change = text("Change", 13, INK);
        change.setOnClickListener(v -> chooseFolder());
        saveRow.addView(change);
        p0.addView(saveRow);
        TextView disconnect = text("Disconnect and wipe the session key", 13, DIM);   // disconnect link
        disconnect.setGravity(Gravity.CENTER);
        disconnect.setPadding(0, dp(14), 0, dp(14));
        disconnect.setOnClickListener(v -> new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
                .setTitle("Disconnect and wipe?")
                .setMessage("The session key is wiped now. The next connection needs a new QR scan.")
                .setPositiveButton("Wipe", (d, w) -> {
                    TransferService.forgetAll(this);
                    TransferService.status = "Session wiped. Scan the PC's QR code to connect.";
                })
                .setNegativeButton("Cancel", null)
                .show());
        p0.addView(disconnect);

        // ---- Send
        LinearLayout p1 = pages[1];
        sendProgressView = text("", 15, DIM);
        p1.addView(sendProgressView);
        p1.addView(header("SEND TO PC (folder on this phone)"));
        outboxView = text("", 16, TEXT);
        outboxView.setTypeface(Typeface.MONOSPACE);
        p1.addView(outboxView);
        Button sendButton = new Button(this);
        sendButton.setText("Choose folder to send");
        sendButton.setTextColor(Color.WHITE);
        sendButton.setBackgroundColor(PANEL);
        sendButton.setOnClickListener(v -> chooseOutbox());
        LinearLayout.LayoutParams op = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52));
        op.setMargins(0, dp(8), 0, 0);
        p1.addView(sendButton, op);
        TextView stopShare = text("Tap here to stop sharing", 13, INK);
        stopShare.setOnClickListener(v -> { prefs.edit().remove("outbox").apply(); updateDest(); });
        p1.addView(stopShare);
        p1.addView(text("Then press RECEIVE on the PC. The PC can only take files from this one folder. Folders keep their structure.", 14, DIM));

        // ---- Sync
        LinearLayout p2 = pages[2];
        p2.addView(header("FOLDER SYNC"));
        p2.addView(text("One-way sync from a PC folder to this phone is coming in the next build. For now, send folders from the PC and they keep their structure.", 14, DIM));
        syncView = text("", 15, TEXT);
        p2.addView(syncView);

        // ---- Log
        LinearLayout p3 = pages[3];
        p3.addView(header("TRANSFER LOG (stored on this phone only)"));
        logView = text("", 13, TEXT);
        logView.setTypeface(Typeface.MONOSPACE);
        p3.addView(logView);
        TextView clearLog = text("Clear log", 13, INK);
        clearLog.setOnClickListener(v -> {
            TransferLog l = TransferService.LOGGER;
            if (l != null) l.clear();
            refreshLog();
        });
        p3.addView(clearLog);

        // ---- Settings
        LinearLayout p4 = pages[4];
        p4.addView(header("SAVE FOLDER (shown on the Connect screen)"));
        Button chooseButton = new Button(this);
        chooseButton.setText("Choose folder");
        chooseButton.setTextColor(Color.WHITE);
        chooseButton.setBackgroundColor(PANEL);
        chooseButton.setOnClickListener(v -> chooseFolder());
        LinearLayout.LayoutParams cp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52));
        cp.setMargins(0, dp(8), 0, 0);
        p4.addView(chooseButton, cp);
        storageView = text("", 14, DIM);
        p4.addView(storageView);
        grantButton = new Button(this);
        grantButton.setText("Allow NightSend to save files");
        grantButton.setTextColor(Color.WHITE);
        grantButton.setBackgroundColor(ACCENT);
        grantButton.setOnClickListener(v -> askStorage());
        LinearLayout.LayoutParams gp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52));
        gp.setMargins(0, dp(12), 0, 0);
        p4.addView(grantButton, gp);
        p4.addView(header("PHONE ADDRESS"));
        addrView = text("", 16, TEXT);
        addrView.setTypeface(Typeface.MONOSPACE);
        p4.addView(addrView);
        p4.addView(header("BACKGROUND"));
        p4.addView(text("NightSend keeps receiving with the screen off or this app closed. Stop it from the notification. Closing it wipes the session key.", 14, DIM));
        p4.addView(header("SECURITY"));
        p4.addView(text("Fresh QR scan for every connection. No pairing is saved. Keys live in memory only. Resume window after a drop: 2 minutes.", 14, DIM));
        p4.addView(header("UPDATES"));
        Button releasesButton = new Button(this);
        releasesButton.setText("Open GitHub Releases");
        releasesButton.setTextColor(Color.WHITE);
        releasesButton.setBackgroundColor(PANEL);
        releasesButton.setOnClickListener(v -> {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, android.net.Uri.parse("https://github.com/Blackout-78/NightSend/releases")));
            } catch (Exception ignored) { }
        });
        LinearLayout.LayoutParams rp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52));
        rp.setMargins(0, dp(8), 0, dp(8));
        p4.addView(releasesButton, rp);
        p4.addView(text("NightSend " + BuildConfig.VERSION_NAME + " · build " + BuildConfig.BUILD_NUMBER + " · " + BuildConfig.GIT_SHA, 12, DIM));

        setContentView(shell);
        showTab(0);

        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 2);
        }
        startReceiver();
        updateDest();
        ui.post(refresher);
    }

    @Override
    protected void onActivityResult(int req, int result, Intent data) {
        super.onActivityResult(req, result, data);
        if (req == REQ_SCAN && result == RESULT_OK && data != null) {
            if (!TransferService.armPairing(data.getStringExtra("qr")))
                TransferService.status = "That QR code is not a NightSend pairing code.";
        }
    }

    /** Fallback when the camera cannot be used: type the code shown under the PC's QR picture. */
    void typeCode() {
        EditText e = new EditText(this);
        e.setSingleLine(true);
        e.setHint("32 letters and numbers");
        new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
                .setTitle("Code from the PC")
                .setView(e)
                .setPositiveButton("Pair", (d, w) -> {
                    if (!TransferService.armPairing(e.getText().toString()))
                        TransferService.status = "That is not a valid pairing code. Type all 32 letters and numbers shown under the PC QR.";
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    void startReceiver() {
        if (!prefs.getBoolean("recv_on", true)) return;
        try { startForegroundService(new Intent(this, TransferService.class)); } catch (Exception ignored) { }
    }

    boolean visible = false;
    Dialog askDialog;

    @Override
    protected void onPause() {
        visible = false;
        super.onPause();
    }

    @Override
    protected void onResume() {
        super.onResume();
        visible = true;
        startReceiver();
        updateDest();
    }

    @Override
    protected void onDestroy() {
        ui.removeCallbacks(refresher);
        super.onDestroy(); // the service keeps running
    }

    final Runnable refresher = new Runnable() {
        @Override public void run() {
            statusView.setText(TransferService.status);
            long pairLeft = (TransferService.pairExpires - System.currentTimeMillis()) / 1000;
            boolean pairing = TransferService.pairSecret != null && pairLeft > 0;
            String chip = TransferService.connected ? "Connected" : pairing ? "Pairing · " + pairLeft + " s" : "Waiting for QR…";
            int chipColor = TransferService.connected ? GOOD : pairing ? TEXT : INK;
            chipView.setText(chip);
            chipView.setTextColor(chipColor);
            GradientDrawable chipBg = new GradientDrawable();
            chipBg.setCornerRadius(dp(20));
            chipBg.setColor(Color.rgb(42, 18, 22));
            chipBg.setStroke(dp(1), TransferService.connected ? GOOD : ACCENT);
            chipView.setBackground(chipBg);
            pcSubView.setText(TransferService.connected ? "Connected" : "Not connected");
            pcSubView.setTextColor(TransferService.connected ? GOOD : DIM);
            progressBar.setProgress(TransferService.connected && TransferService.curSize > 0
                    ? (int) (1000L * TransferService.curDone / TransferService.curSize) : 0);
            if (TransferService.connected && TransferService.curSize > 0) {
                progressView.setText(String.format(Locale.US, "%s\n%s of %s   |   this session: %d received, %d sent",
                        TransferService.currentFile, TransferService.fmt(TransferService.curDone),
                        TransferService.fmt(TransferService.curSize), TransferService.sessionFiles,
                        TransferService.sentFiles));
            } else if (TransferService.sessionFiles > 0 || TransferService.sentFiles > 0) {
                progressView.setText(String.format(Locale.US, "This session: %d received (%s), %d sent (%s)",
                        TransferService.sessionFiles, TransferService.fmt(TransferService.sessionBytes),
                        TransferService.sentFiles, TransferService.fmt(TransferService.sentBytes)));
            } else {
                progressView.setText("");
            }
            sendProgressView.setText(progressView.getText());
            syncView.setText("Saving into: " + TransferService.destFolder(MainActivity.this).getPath());
            if (tab == 3) refreshLog();
            checkAsk();
            addrView.setText(addresses());
            long left = (TransferService.pairExpires - System.currentTimeMillis()) / 1000;
            if (TransferService.pairSecret != null && left > 0) {
                codeView.setText("Ready to pair: " + left + " s left. Press Find phone on the PC.");
                codeView.setTextColor(GOOD);
            } else {
                codeView.setText("Not pairing. Scan the PC's QR code to connect.");
                codeView.setTextColor(DIM);
            }
            ui.postDelayed(this, 700);
        }
    };

    /** "The PC wants to send you N files": a bottom sheet with Decline and Accept (the notification has the same two buttons). */
    void checkAsk() {
        String q = TransferService.ASK.pending();
        if (q == null && askDialog != null) { try { askDialog.dismiss(); } catch (Exception ignored) { } askDialog = null; }
        if (q != null && askDialog == null && visible && !isFinishing()) showAsk(q);
    }

    void showAsk(String question) {
        try {
            LinearLayout sheet = new LinearLayout(this);
            sheet.setOrientation(LinearLayout.VERTICAL);
            sheet.setPadding(dp(18), dp(14), dp(18), dp(18));
            GradientDrawable bg = new GradientDrawable();
            bg.setColor(PANEL);
            bg.setCornerRadii(new float[]{dp(16), dp(16), dp(16), dp(16), 0, 0, 0, 0});
            sheet.setBackground(bg);
            TextView title = new TextView(this);
            title.setText("Incoming transfer");
            title.setTextColor(TEXT); title.setTextSize(18); title.setTypeface(Typeface.DEFAULT_BOLD);
            sheet.addView(title);
            TextView body = new TextView(this);
            body.setText(question);
            body.setTextColor(DIM); body.setTextSize(15);
            body.setPadding(0, dp(6), 0, dp(16));
            sheet.addView(body);
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            Button no = new Button(this);
            no.setText("Decline"); no.setAllCaps(false); no.setTextColor(TEXT);
            GradientDrawable noBg = new GradientDrawable();
            noBg.setCornerRadius(dp(8)); noBg.setStroke(dp(1), DIM); noBg.setColor(Color.TRANSPARENT);
            no.setBackground(noBg);
            Button yes = new Button(this);
            yes.setText("Accept"); yes.setAllCaps(false); yes.setTextColor(Color.WHITE);
            GradientDrawable yesBg = new GradientDrawable();
            yesBg.setCornerRadius(dp(8)); yesBg.setColor(ACCENT);
            yes.setBackground(yesBg);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(48), 1f);
            lp.setMargins(dp(4), 0, dp(4), 0);
            row.addView(no, lp); row.addView(yes, lp);
            sheet.addView(row);
            Dialog d = new Dialog(this, android.R.style.Theme_DeviceDefault_Dialog_NoActionBar);
            d.setContentView(sheet);
            d.setCancelable(false);
            Window w = d.getWindow();
            if (w != null) {
                w.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
                w.setGravity(Gravity.BOTTOM);
                w.setLayout(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            }
            no.setOnClickListener(v -> { TransferService.ASK.answer(false); d.dismiss(); askDialog = null; });
            yes.setOnClickListener(v -> { TransferService.ASK.answer(true); d.dismiss(); askDialog = null; });
            d.show();
            askDialog = d;
        } catch (Exception ignored) { askDialog = null; }
    }

    void showTab(int i) {
        tab = i;
        for (int k = 0; k < scrolls.length; k++) {
            scrolls[k].setVisibility(k == i ? View.VISIBLE : View.GONE);
            tabViews[k].setTextColor(k == i ? Color.WHITE : DIM);
            tabViews[k].setTypeface(Typeface.DEFAULT, k == i ? Typeface.BOLD : Typeface.NORMAL);
            tabViews[k].setBackgroundColor(k == i ? Color.rgb(42, 18, 22) : Color.TRANSPARENT);
        }
        if (i == 3) refreshLog();
    }

    void refreshLog() {
        TransferLog l = TransferService.LOGGER;
        List<String> r = l == null ? new ArrayList<>() : l.recent(100);
        logView.setText(r.isEmpty() ? "No transfers yet." : android.text.TextUtils.join("\n", r));
    }

    TextView text(String s, int sp, int color) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        t.setPadding(0, dp(4), 0, dp(4));
        return t;
    }

    TextView header(String s) {
        TextView t = text(s, 13, DIM);
        t.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        t.setPadding(0, dp(22), 0, dp(6));
        return t;
    }

    /** The four crimson corners of the scan frame. */
    static class Brackets extends View {
        final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        Brackets(Context c) {
            super(c);
            paint.setColor(ACCENT);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeWidth(c.getResources().getDisplayMetrics().density * 3);
        }
        @Override protected void onDraw(Canvas cv) {
            float w = getWidth(), h = getHeight(), n = 36 * getResources().getDisplayMetrics().density, o = paint.getStrokeWidth() / 2;
            cv.drawLine(o, o, n, o, paint); cv.drawLine(o, o, o, n, paint);
            cv.drawLine(w - n, o, w - o, o, paint); cv.drawLine(w - o, o, w - o, n, paint);
            cv.drawLine(o, h - o, n, h - o, paint); cv.drawLine(o, h - n, o, h - o, paint);
            cv.drawLine(w - n, h - o, w - o, h - o, paint); cv.drawLine(w - o, h - n, w - o, h - o, paint);
        }
    }

    int dp(int v) { return Math.round(v * getResources().getDisplayMetrics().density); }

    // ---------------------------------------------------------------- storage

    void loadVolumes() {
        volumes.clear();
        if (Build.VERSION.SDK_INT >= 30) {
            StorageManager sm = (StorageManager) getSystemService(Context.STORAGE_SERVICE);
            for (StorageVolume v : sm.getStorageVolumes()) {
                File d = v.getDirectory();
                if (d != null) volumes.add(d);
            }
        }
        if (volumes.isEmpty()) volumes.add(Environment.getExternalStorageDirectory());
    }

    void askStorage() {
        if (Build.VERSION.SDK_INT >= 30) {
            try {
                startActivity(new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                        Uri.parse("package:" + getPackageName())));
            } catch (Exception e) {
                startActivity(new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION));
            }
        } else {
            requestPermissions(new String[]{Manifest.permission.WRITE_EXTERNAL_STORAGE}, 1);
        }
    }

    @Override
    public void onRequestPermissionsResult(int code, String[] perms, int[] results) {
        super.onRequestPermissionsResult(code, perms, results);
        updateDest();
    }

    void updateDest() {
        if (folderView == null) return;
        File d = TransferService.destFolder(this);
        boolean ok = TransferService.hasStorage(this);
        grantButton.setVisibility(ok ? View.GONE : View.VISIBLE);
        long free = TransferService.freeBytes(d);
        folderView.setText(d.getPath());
        File ob = TransferService.outboxFolder(this);
        outboxView.setText(ob == null ? "Nothing shared." : ob.getPath());
        storageView.setText((ok ? "" : "Storage permission needed.  ") +
                (free >= 0 ? TransferService.fmt(free) + " free" : ""));
    }

    // ---------------------------------------------------------------- folder picker

    void chooseOutbox() {
        if (!TransferService.hasStorage(this)) { askStorage(); return; }
        pickKey = "outbox";
        File cur = TransferService.outboxFolder(this);
        if (cur == null) cur = Environment.getExternalStorageDirectory();
        while (cur != null && !cur.isDirectory()) cur = cur.getParentFile();
        showFolders(cur);
    }

    void chooseFolder() {
        if (!TransferService.hasStorage(this)) { askStorage(); return; }
        pickKey = "dest";
        File cur = TransferService.destFolder(this);
        while (cur != null && !cur.isDirectory()) cur = cur.getParentFile();
        showFolders(cur);
    }

    /** Lists the folders inside dir. dir == null lists the storage volumes. */
    void showFolders(File dir) {
        List<String> names = new ArrayList<>();
        List<File> targets = new ArrayList<>();
        if (dir == null) {
            for (File v : volumes) { names.add(v.getPath()); targets.add(v); }
        } else {
            names.add("..  (up)");
            targets.add(volumes.contains(dir) ? null : dir.getParentFile());
            File[] kids = dir.listFiles(f -> f.isDirectory());
            if (kids != null) {
                Arrays.sort(kids, (x, y) -> x.getName().compareToIgnoreCase(y.getName()));
                for (File k : kids) { names.add(k.getName()); targets.add(k); }
            }
        }
        final File shown = dir;
        AlertDialog.Builder b = new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert);
        b.setTitle(dir == null ? "Choose storage" : dir.getPath());
        b.setItems(names.toArray(new String[0]), (d, i) -> showFolders(targets.get(i)));
        if (dir != null) {
            final String key = pickKey;
            b.setPositiveButton("Use this folder", (d, w) -> {
                if (key.equals("outbox") && volumes.contains(shown)) {
                    // Sharing a whole storage would let the PC take everything on it.
                    Toast.makeText(this, "Pick a folder inside the storage, not the whole storage.", Toast.LENGTH_LONG).show();
                    return;
                }
                prefs.edit().putString(key, shown.getPath()).apply();
                updateDest();
            });
            if (key.equals("dest")) b.setNeutralButton("New folder", (d, w) -> newFolder(shown));
        }
        b.setNegativeButton("Cancel", null);
        b.show();
    }

    void newFolder(File parent) {
        EditText e = new EditText(this);
        e.setSingleLine(true);
        e.setHint("Folder name");
        new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
                .setTitle("New folder in " + parent.getName())
                .setView(e)
                .setPositiveButton("Create", (d, w) -> {
                    String n = e.getText().toString().trim().replace('/', ' ').replace('\\', ' ');
                    File f = n.isEmpty() ? parent : new File(parent, n);
                    f.mkdirs();
                    showFolders(f.isDirectory() ? f : parent);
                })
                .setNegativeButton("Cancel", (d, w) -> showFolders(parent))
                .show();
    }

    // ---------------------------------------------------------------- network info

    String addresses() {
        StringBuilder sb = new StringBuilder();
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!ni.isUp() || ni.isLoopback()) continue;
                for (InetAddress a : Collections.list(ni.getInetAddresses())) {
                    if (a instanceof Inet4Address) {
                        String n = ni.getName();
                        String kind = n.startsWith("rndis") || n.startsWith("usb") || n.startsWith("ncm") ? "USB" :
                                n.startsWith("wlan") || n.startsWith("swlan") ? "Wi-Fi" : n;
                        if (sb.length() > 0) sb.append('\n');
                        sb.append(a.getHostAddress()).append("   (").append(kind).append(")");
                    }
                }
            }
        } catch (Exception ignored) { }
        return sb.length() == 0 ? "No connection yet - join the same Wi-Fi as the PC." : sb.toString();
    }
}
