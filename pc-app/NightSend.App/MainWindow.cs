using System.Diagnostics;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using NightSend.Core;

namespace NightSend.App;

public sealed class MainWindow : Window
{
    // Night palette (locked)
    static readonly Color cBg = Color.FromRgb(11, 11, 13), cPanel = Color.FromRgb(22, 22, 26), cText = Color.FromRgb(232, 232, 236),
        cDim = Color.FromRgb(138, 138, 148), cAccent = Color.FromRgb(194, 59, 59), cInk = Color.FromRgb(224, 110, 110),
        cGood = Color.FromRgb(93, 202, 165), cBorder = Color.FromRgb(42, 42, 48);
    static SolidColorBrush Br(Color c) { return new SolidColorBrush(c); }

    readonly AppSettings settings = AppSettings.Load();
    readonly PhoneSession session = new PhoneSession();
    readonly TransferLog log = new TransferLog(Path.Combine(AppSettings.Dir, "transfers.log"));
    readonly TransferEngine engine;
    CancellationTokenSource cts;
    string pairSecret;
    DateTime pairShownAt;
    bool busy;

    readonly Control[] pages = new Control[5];
    readonly Button[] railButtons = new Button[5];
    static readonly string[] TabNames = { "Connect", "Send", "Sync", "Log", "Settings" };

    // Connect tab
    QrView qr = new QrView();
    TextBlock qrCode = Dim("", 13), connectStatus = Dim("Not connected.", 15), resumeNote = Dim("", 13);
    TextBox ipBox = new TextBox();
    Button btnQr, btnConnect, btnDisconnect;
    // Send tab
    TextBox srcBox = new TextBox(), recvBox = new TextBox();
    ComboBox skipBox = new ComboBox();
    CheckBox chkRoot = new CheckBox(), chkSort = new CheckBox(), chkVerify = new CheckBox(), chkDelete = new CheckBox(), chkSpeed = new CheckBox(), chkFits = new CheckBox();
    ProgressBar bar = new ProgressBar { Minimum = 0, Maximum = 1000, Height = 10 };
    TextBlock fileLabel = Dim("", 13), sendStatus = Dim("", 14);
    Button btnSend, btnPause, btnCancel, btnRecv;
    // Sync tab
    TextBox syncBox = new TextBox();
    TextBlock syncInfo = Dim("Pick a PC folder, press Preview, then Run sync.", 14);
    Button btnPreview, btnRunSync;
    SendPlan syncPlan;
    ProgressBar syncBar = new ProgressBar { Minimum = 0, Maximum = 1000, Height = 10 };
    TextBlock syncLine = Dim("", 13);
    // Log + settings
    TextBox logBox = new TextBox { IsReadOnly = true, AcceptsReturn = true, FontFamily = new FontFamily("Consolas,Menlo,monospace"), FontSize = 12, Height = 480 };
    StackPanel deviceList = new StackPanel { Spacing = 4 };

    static TextBlock Dim(string t, double size) { return new TextBlock { Text = t, Foreground = Br(cDim), FontSize = size, TextWrapping = TextWrapping.Wrap }; }
    static TextBlock Text(string t, double size = 15, bool bold = false)
    {
        return new TextBlock { Text = t, Foreground = Br(cText), FontSize = size, FontWeight = bold ? FontWeight.Bold : FontWeight.Normal, TextWrapping = TextWrapping.Wrap };
    }
    static Button Btn(string t, bool primary, Action click)
    {
        Button b = new Button
        {
            Content = t, Padding = new Thickness(16, 9), CornerRadius = new CornerRadius(8), FontWeight = FontWeight.SemiBold,
            Background = Br(primary ? cAccent : cPanel), Foreground = Br(primary ? Colors.White : cText),
            BorderBrush = Br(primary ? cAccent : cBorder), BorderThickness = new Thickness(1)
        };
        b.Click += (s, e) => click();
        return b;
    }
    static Border Card(Control child)
    {
        return new Border { Background = Br(cPanel), BorderBrush = Br(cBorder), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(12), Padding = new Thickness(16), Child = child };
    }
    static CheckBox Check(CheckBox c, string text, bool on) { c.Content = text; c.IsChecked = on; c.Foreground = Br(cText); return c; }

    public MainWindow()
    {
        engine = new TransferEngine(session, log);
        engine.Progress += p => Ui(() =>
        {
            double v = p.Total <= 0 ? 0 : Math.Min(1000, 1000.0 * p.Done / p.Total);
            bar.Value = v; syncBar.Value = v;
            fileLabel.Text = p.File; sendStatus.Text = p.Status; syncLine.Text = p.File + "   " + p.Status;
        });
        log.Added += _ => Ui(RefreshLog);

        Title = "NightSend";
        Width = 1020; Height = 720; MinWidth = 860; MinHeight = 600;
        Background = Br(cBg);
        try { Icon = new WindowIcon(AssetLoader.Open(new Uri("avares://NightSend/Assets/icon.png"))); } catch (Exception) { }

        BuildPages();
        Grid root = new Grid { ColumnDefinitions = new ColumnDefinitions("184,*") };
        root.Children.Add(BuildRail());
        Grid host = new Grid { Margin = new Thickness(24) };
        foreach (Control p in pages) host.Children.Add(p);
        Grid.SetColumn(host, 1);
        root.Children.Add(host);
        Content = root;
        ShowTab(0);
        RefreshLog(); RefreshDevices();

        DispatcherTimer timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        timer.Tick += (s, e) => Tick();
        timer.Start();
        Closing += (s, e) => { try { session.Disconnect(); } catch (Exception) { } KeepAwake.Set(false); };
    }

    static void Ui(Action a) { Avalonia.Threading.Dispatcher.UIThread.Post(a); }

    // ------------------------------------------------------------------ layout

    Control BuildRail()
    {
        StackPanel col = new StackPanel { Spacing = 6, Margin = new Thickness(14, 18) };
        StackPanel brand = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10, Margin = new Thickness(0, 0, 0, 18) };
        try { brand.Children.Add(new Image { Width = 40, Height = 40, Source = new Avalonia.Media.Imaging.Bitmap(AssetLoader.Open(new Uri("avares://NightSend/Assets/icon.png"))) }); } catch (Exception) { }
        brand.Children.Add(new TextBlock { Text = "NightSend", Foreground = Br(cText), FontSize = 20, FontWeight = FontWeight.Bold, VerticalAlignment = VerticalAlignment.Center });
        col.Children.Add(brand);
        for (int i = 0; i < 5; i++)
        {
            int idx = i;
            Button b = new Button
            {
                Content = TabNames[i], HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Left,
                Padding = new Thickness(14, 10), CornerRadius = new CornerRadius(8), FontSize = 15, Background = Brushes.Transparent, Foreground = Br(cDim)
            };
            b.Click += (s, e) => ShowTab(idx);
            railButtons[i] = b;
            col.Children.Add(b);
        }
        DockPanel dock = new DockPanel { Background = Br(cPanel) };
        TextBlock stamp = new TextBlock { Text = AppInfo.Stamp, Foreground = Br(cDim), FontSize = 12, Margin = new Thickness(16, 0, 0, 14), VerticalAlignment = VerticalAlignment.Bottom };
        DockPanel.SetDock(stamp, Dock.Bottom);
        dock.Children.Add(stamp);
        dock.Children.Add(col);
        return dock;
    }

    void ShowTab(int i)
    {
        for (int k = 0; k < pages.Length; k++)
        {
            pages[k].IsVisible = k == i;
            railButtons[k].Background = k == i ? Br(Color.FromRgb(42, 24, 26)) : Brushes.Transparent;
            railButtons[k].Foreground = k == i ? Br(cInk) : Br(cDim);
        }
        if (i == 3) RefreshLog();
        if (i == 4) RefreshDevices();
    }

    static Control Page(string title, params Control[] items)
    {
        StackPanel sp = new StackPanel { Spacing = 14 };
        sp.Children.Add(Text(title, 26, true));
        foreach (Control c in items) sp.Children.Add(c);
        return new ScrollViewer { Content = sp, VerticalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Auto };
    }

    static Control Row(params Control[] items)
    {
        StackPanel sp = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        foreach (Control c in items) sp.Children.Add(c);
        return sp;
    }

    void BuildPages()
    {
        // ---- Connect
        btnQr = Btn("Show new QR code", true, ShowQr);
        btnConnect = Btn("Connect", false, () =>
        {
            string code = pairSecret;
            string host = string.IsNullOrWhiteSpace(ipBox.Text) ? null : ipBox.Text.Trim();
            RunAsync(() => ConnectWork(code, host));
        });
        btnDisconnect = Btn("Disconnect and wipe the session", false, DisconnectNow);
        ipBox.Width = 200;
        ipBox.Text = "";
        qr.IsVisible = false;
        pages[0] = Page("Connect",
            Card(new StackPanel
            {
                Spacing = 10,
                Children =
                {
                    Text("Every session starts with a new QR code. Nothing is remembered.", 15),
                    Dim("1. Press Show new QR code.   2. On the phone tap \"Scan the PC's QR code\" and scan it.   3. Press Connect (within 2 minutes).", 13),
                    Row(btnQr, btnConnect),
                    qr, qrCode,
                    Row(Dim("Phone address (optional):", 13), ipBox),
                }
            }),
            Card(new StackPanel { Spacing = 8, Children = { connectStatus, resumeNote, btnDisconnect } }));

        // ---- Send
        skipBox.ItemsSource = new[] { "Skip files the phone already has (same name and size)", "Skip if the phone has the name at all", "Send everything (the phone keeps both)" };
        skipBox.SelectedIndex = Math.Clamp(settings.SkipRule, 0, 2);
        skipBox.Foreground = Br(cText);
        srcBox.Text = settings.SendFolder; srcBox.Width = 520;
        recvBox.Text = settings.ReceiveFolder; recvBox.Width = 520;
        Check(chkRoot, "Keep the folder's own name on the phone", settings.KeepFolderName);
        Check(chkSort, "Sort TV episodes into Show/Season folders", settings.SortShows);
        Check(chkVerify, "Check every file with a SHA-256 hash after it arrives", settings.Verify);
        Check(chkDelete, "Delete the PC file after the hash matched (off by default)", settings.DeleteAfterVerified);
        Check(chkSpeed, "Speed mode (bigger buffer, fewer screen updates)", settings.SpeedMode);
        Check(chkFits, "If the phone is short on space, send what fits", settings.SendWhatFits);
        btnSend = Btn("Send", true, () =>
        {
            string src = srcBox.Text?.Trim(); SendOptions o = Options();
            RunAsync(() => SendWork(src, o));
        });
        btnPause = Btn("Pause", false, TogglePause);
        btnCancel = Btn("Cancel", false, () => cts?.Cancel());
        btnPause.IsEnabled = false; btnCancel.IsEnabled = false;
        btnRecv = Btn("Receive from phone", false, () =>
        {
            string dest = recvBox.Text?.Trim();
            RunAsync(() => ReceiveWork(dest));
        });
        pages[1] = Page("Send",
            Card(new StackPanel
            {
                Spacing = 10,
                Children =
                {
                    Text("PC folder to send"),
                    Row(srcBox, Btn("Browse", false, () => Pick(srcBox, "Pick the folder to send"))),
                    skipBox, chkRoot, chkSort, chkVerify, chkDelete, chkSpeed, chkFits,
                    Row(btnSend, btnPause, btnCancel),
                    bar, fileLabel, sendStatus
                }
            }),
            Card(new StackPanel
            {
                Spacing = 10,
                Children =
                {
                    Text("Receive (files the phone shares with \"Send to PC\")"),
                    Row(recvBox, Btn("Browse", false, () => Pick(recvBox, "Pick where to save"))),
                    btnRecv
                }
            }));

        // ---- Sync
        syncBox.Text = settings.SyncFolder; syncBox.Width = 520;
        btnPreview = Btn("Preview", false, () =>
        {
            string src = syncBox.Text?.Trim(); SendOptions o = Options();
            RunAsync(() => PreviewWork(src, o));
        });
        btnRunSync = Btn("Run sync", true, () =>
        {
            SendOptions o = Options();
            RunAsync(() => SyncWork(o));
        });
        btnRunSync.IsEnabled = false;
        pages[2] = Page("Sync",
            Card(new StackPanel
            {
                Spacing = 10,
                Children =
                {
                    Text("One-way folder sync: PC to phone"),
                    Dim("New and changed files go to the phone. Nothing is ever deleted on the phone, and the phone never overwrites: both copies are kept.", 13),
                    Row(syncBox, Btn("Browse", false, () => Pick(syncBox, "Pick the PC folder to keep on the phone"))),
                    Row(btnPreview, btnRunSync),
                    syncInfo, syncBar, syncLine
                }
            }));

        // ---- Log
        pages[3] = Page("Log",
            Row(Btn("Clear log", false, () => { log.Clear(); RefreshLog(); })),
            logBox);

        // ---- Settings
        pages[4] = Page("Settings",
            Card(new StackPanel
            {
                Spacing = 8,
                Children =
                {
                    Text(AppInfo.Full, 16, true),
                    Dim("Private and offline. Keys exist only in memory. Updates come from GitHub Releases only.", 13),
                    Btn("Open GitHub Releases", false, () =>
                    {
                        try { Process.Start(new ProcessStartInfo(AppInfo.ReleasesUrl) { UseShellExecute = true }); } catch (Exception) { }
                    })
                }
            }),
            Card(new StackPanel { Spacing = 8, Children = { Text("Device history", 16, true), Dim("Phones this PC has connected to (name and date only).", 13), deviceList } }));
    }

    // ------------------------------------------------------------------ helpers

    async void Pick(TextBox target, string title)
    {
        try
        {
            IReadOnlyList<IStorageFolder> f = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { Title = title, AllowMultiple = false });
            if (f.Count > 0) { string p = f[0].TryGetLocalPath(); if (!string.IsNullOrEmpty(p)) { target.Text = p; SaveSettings(); } }
        }
        catch (Exception e) { log.Add("Could not open the folder picker: " + e.Message); }
    }

    void SaveSettings()
    {
        settings.SendFolder = srcBox.Text ?? ""; settings.ReceiveFolder = recvBox.Text ?? ""; settings.SyncFolder = syncBox.Text ?? "";
        settings.SkipRule = Math.Max(0, skipBox.SelectedIndex);
        settings.KeepFolderName = chkRoot.IsChecked == true; settings.SortShows = chkSort.IsChecked == true;
        settings.Verify = chkVerify.IsChecked == true; settings.DeleteAfterVerified = chkDelete.IsChecked == true;
        settings.SpeedMode = chkSpeed.IsChecked == true; settings.SendWhatFits = chkFits.IsChecked == true;
        settings.Save();
    }

    SendOptions Options()
    {
        return new SendOptions
        {
            Skip = (SkipRule)Math.Clamp(skipBox.SelectedIndex, 0, 2),
            KeepFolderName = chkRoot.IsChecked == true, SortShows = chkSort.IsChecked == true,
            Verify = chkVerify.IsChecked == true, DeleteAfterVerified = chkDelete.IsChecked == true,
            SpeedMode = chkSpeed.IsChecked == true, SendAsMuchAsFits = chkFits.IsChecked == true
        };
    }

    void RefreshLog()
    {
        logBox.Text = string.Join("\n", log.Recent());
        logBox.CaretIndex = logBox.Text.Length;
    }

    void RefreshDevices()
    {
        deviceList.Children.Clear();
        List<DeviceEntry> all = DeviceHistory.Load();
        if (all.Count == 0) deviceList.Children.Add(Dim("None yet.", 13));
        foreach (DeviceEntry d in all) deviceList.Children.Add(Text(d.Model + "   " + d.LastSeen + "   (" + d.Sessions + " session" + (d.Sessions == 1 ? "" : "s") + ")", 13));
    }

    void SetBusy(bool b)
    {
        busy = b;
        btnSend.IsEnabled = !b; btnRecv.IsEnabled = !b; btnConnect.IsEnabled = !b; btnPreview.IsEnabled = !b;
        btnRunSync.IsEnabled = !b && syncPlan != null && syncPlan.Items.Count > 0;
        btnPause.IsEnabled = b; btnCancel.IsEnabled = b;
        if (!b) btnPause.Content = "Pause";
        KeepAwake.Set(b);
    }

    void TogglePause()
    {
        if (engine.Paused) { engine.Resume(); btnPause.Content = "Pause"; log.Add("Resumed."); }
        else { engine.Pause(); btnPause.Content = "Continue"; log.Add("Paused."); }
    }

    // ------------------------------------------------------------------ connect / session

    void ShowQr()
    {
        pairSecret = NsCrypto.NewPairSecret();
        pairShownAt = DateTime.UtcNow;
        qr.SetModules(NsQr.Encode(NsCrypto.Utf8("NS3:" + pairSecret)));
        qr.IsVisible = true;
        qrCode.Text = "Typed code: " + pairSecret + "    (works once, for 2 minutes)";
        connectStatus.Text = "QR code ready. Scan it on the phone, then press Connect.";
    }

    void HideQr()
    {
        pairSecret = null; qr.IsVisible = false; qrCode.Text = "";
    }

    void DisconnectNow()
    {
        session.Disconnect();
        HideQr();
        connectStatus.Text = "Disconnected. The session key was wiped. Show a new QR code to connect again.";
        resumeNote.Text = "";
        log.Add("Disconnected by you. Session wiped.");
    }

    void Tick()
    {
        session.ExpireIfDue();
        if (pairSecret != null && DateTime.UtcNow - pairShownAt > TimeSpan.FromMinutes(2))
        {
            HideQr();
            connectStatus.Text = "The QR code expired. Show a new one.";
        }
        if (!session.Connected && session.CanResume)
        {
            resumeNote.Text = "Link lost. It can resume for 2 minutes after the drop, then you need a new QR code.";
        }
        else if (session.Connected) resumeNote.Text = "Connected: " + session.Info?.Model + ".";
        else if (resumeNote.Text.StartsWith("Link lost")) { resumeNote.Text = "The resume window is over. Show a new QR code."; connectStatus.Text = "Session ended."; }
    }

    /// <summary>Runs one blocking job on a worker thread.</summary>
    async void RunAsync(Action work)
    {
        if (busy) return;
        SaveSettings();
        cts = new CancellationTokenSource();
        SetBusy(true);
        try { await Task.Run(work); }
        catch (Exception e) { log.Add("Stopped: " + e.Message); Ui(() => sendStatus.Text = "Stopped: " + e.Message); }
        finally { SetBusy(false); }
    }

    void EnsureConnected()
    {
        if (session.Connected) return;
        if (session.CanResume)
        {
            session.Resume();
            log.Add("Resumed the session (the key was rotated).");
            Ui(() => connectStatus.Text = "Resumed: " + session.Info?.Model);
            return;
        }
        throw new IOException("Not connected. Open the Connect tab, show a new QR code, scan it on the phone and press Connect.");
    }

    void ConnectWork(string code, string host)
    {
        if (code == null) throw new IOException("Show a new QR code and scan it on the phone first.");
        Ui(() => connectStatus.Text = "Looking for the phone...");
        host ??= PhoneSession.FindPhone(m => log.Add(m));
        if (host == null) { Ui(() => connectStatus.Text = "Phone not found. Open NightSend on the phone and use the same Wi-Fi."); return; }
        PhoneInfo info = session.Connect(host, code);
        Ui(HideQr);                               // the QR secret works once
        DeviceHistory.Seen(info.Model);
        log.Add("Connected to " + info.Model + " at " + host + ".");
        Ui(() =>
        {
            ipBox.Text = host;
            connectStatus.Text = info.StorageOk
                ? "Connected: " + info.Model + "  -  " + PathRules.Fmt(info.Free) + " free  -  saving to " + info.Path
                : "Connected, but the phone app needs storage permission. Tap \"Allow NightSend to save files\" on the phone.";
        });
    }

    // ------------------------------------------------------------------ jobs

    void SendWork(string src, SendOptions o)
    {
        if (string.IsNullOrEmpty(src) || !Directory.Exists(src)) { Ui(() => sendStatus.Text = "Source folder not found."); return; }
        try
        {
            EnsureConnected();
            Ui(() => sendStatus.Text = "Reading files on the PC and the phone...");
            SendPlan plan = engine.Plan(src, o);
            log.Add(plan.LocalCount + " files on PC. " + plan.Skipped + " skipped. " + plan.Items.Count + " to send (" + PathRules.Fmt(plan.TotalBytes) + ").");
            TransferResult r = engine.Execute(plan, o, cts.Token);
            Ui(() => { sendStatus.Text = r.Message; fileLabel.Text = ""; if (r.Failed.Count == 0 && !r.Cancelled) bar.Value = 1000; });
        }
        catch (Exception e) when (e is IOException || e is System.Net.Sockets.SocketException)
        {
            session.MarkDropped();
            throw;
        }
    }

    void ReceiveWork(string dest)
    {
        if (string.IsNullOrEmpty(dest)) { Ui(() => sendStatus.Text = "Pick a folder on this PC to save into."); return; }
        try
        {
            EnsureConnected();
            TransferResult r = engine.Receive(dest, cts.Token);
            Ui(() => { sendStatus.Text = r.Message; fileLabel.Text = ""; });
        }
        catch (Exception e) when (e is IOException || e is System.Net.Sockets.SocketException)
        {
            session.MarkDropped();
            throw;
        }
    }

    void PreviewWork(string src, SendOptions o)
    {
        if (string.IsNullOrEmpty(src) || !Directory.Exists(src)) { Ui(() => syncInfo.Text = "Pick a PC folder first."); return; }
        try
        {
            EnsureConnected();
            SendPlan plan = engine.Plan(src, o);
            syncPlan = plan;
            Ui(() => syncInfo.Text = plan.Items.Count == 0
                ? "In sync. Nothing to send (" + plan.Skipped + " already on the phone)."
                : plan.Items.Count + " file(s) to send (" + PathRules.Fmt(plan.TotalBytes) + "), " + plan.Skipped + " already on the phone."
                  + (plan.NotEnoughSpace ? "  Not enough space on the phone." : ""));
        }
        catch (Exception e) when (e is IOException || e is System.Net.Sockets.SocketException)
        {
            session.MarkDropped();
            throw;
        }
    }

    void SyncWork(SendOptions o)
    {
        if (syncPlan == null || syncPlan.Items.Count == 0) { Ui(() => syncInfo.Text = "Press Preview first."); return; }
        try
        {
            EnsureConnected();
            TransferResult r = engine.Execute(syncPlan, o, cts.Token);
            syncPlan = null;
            Ui(() => syncInfo.Text = r.Message);
        }
        catch (Exception e) when (e is IOException || e is System.Net.Sockets.SocketException)
        {
            session.MarkDropped();
            throw;
        }
    }
}
