using System.Diagnostics;
using System.Security.Cryptography;

namespace NightSend.Core;

public enum SkipRule
{
    /// <summary>Skip a file when the phone already has the same name and size (default; makes a re-run continue where it stopped).</summary>
    SameSize,
    /// <summary>Skip a file when the phone already has that name, whatever the size.</summary>
    IfExists,
    /// <summary>Send everything. The phone never overwrites: it keeps both and names the new one "name (1)".</summary>
    Never
}

public sealed class SendOptions
{
    public SkipRule Skip = SkipRule.SameSize;
    public bool SortShows = false;
    public bool KeepFolderName = true;
    public bool Verify = true;                 // ask the phone for the SHA-256 of each file after it arrives
    public bool DeleteAfterVerified = false;   // OFF by default: delete the PC file only after the hash matched
    public bool SpeedMode = false;             // bigger buffer, fewer screen updates
    public bool SendAsMuchAsFits = false;
    public string PhoneDest = null;            // folder picked on the phone, or null for its default
}

public sealed class PlanItem
{
    public string Local;
    public string Rel;
    public long Size;
    public bool ExistedOnPhone;
}

public sealed class SendPlan
{
    public List<PlanItem> Items = new List<PlanItem>();
    public int LocalCount;
    public int Skipped;
    public long TotalBytes;
    public long PhoneFree = -1;
    public bool NotEnoughSpace { get { return PhoneFree >= 0 && PhoneFree < TotalBytes; } }
}

public sealed class ProgressInfo
{
    public string File = "";
    public int Index;
    public int Count;
    public long Done;
    public long Total;
    public double BytesPerSecond;
    public string Status = "";
}

public sealed class TransferResult
{
    public int Done;
    public int Verified;
    public int Skipped;
    public List<string> Failed = new List<string>();
    public bool Cancelled;
    public string Message = "";
}

/// <summary>Queue, pause, cancel, retry, hash check and folder sync. Blocking calls: run them on a worker thread.</summary>
public sealed class TransferEngine
{
    readonly PhoneSession session;
    readonly TransferLog log;
    readonly ManualResetEventSlim running = new ManualResetEventSlim(true);
    public event Action<ProgressInfo> Progress;

    public TransferEngine(PhoneSession session, TransferLog log) { this.session = session; this.log = log; }

    public bool Paused { get { return !running.IsSet; } }
    public void Pause() { running.Reset(); }
    public void Resume() { running.Set(); }

    void Say(string m) { log?.Add(m); }

    // ------------------------------------------------------------------ plan (also the one-way sync preview)

    public SendPlan Plan(string src, SendOptions o)
    {
        if (!Directory.Exists(src)) throw new IOException("Source folder not found.");
        src = Path.GetFullPath(src).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        SendPlan plan = new SendPlan { PhoneFree = session.Info?.Free ?? -1 };
        if (!string.IsNullOrEmpty(o.PhoneDest)) plan.PhoneFree = SelectDest(o.PhoneDest, plan.PhoneFree);

        string rootName = "";
        if (o.KeepFolderName)
        {
            string leaf = PathRules.CleanName(Path.GetFileName(src));
            string target = !string.IsNullOrEmpty(o.PhoneDest) ? o.PhoneDest : (session.Info?.Path ?? "");
            string phoneLeaf = target.Split('/', '\\').LastOrDefault() ?? "";
            if (leaf.Length > 0 && !leaf.EndsWith(":") && leaf != phoneLeaf) rootName = leaf;
        }

        Dictionary<string, long> have = new Dictionary<string, long>();
        session.Send("LIST");
        while (true)
        {
            string l = session.ReadLine();
            if (l == null || l == "END") break;
            int i = l.IndexOf('|');
            if (i > 0 && long.TryParse(l.Substring(0, i), out long sz)) have[l.Substring(i + 1)] = sz;
        }

        List<FileInfo> local = new List<FileInfo>();
        try
        {
            foreach (string f in Directory.EnumerateFiles(src, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 }))
                local.Add(new FileInfo(f));
        }
        catch (Exception) { }
        plan.LocalCount = local.Count;
        foreach (FileInfo f in local)
        {
            string rel = Path.GetRelativePath(src, f.FullName).Replace('\\', '/');
            if (o.SortShows && !rel.Contains('/')) rel = PathRules.SortName(rel);
            if (rootName.Length > 0) rel = rootName + "/" + rel;
            bool existed = have.TryGetValue(rel, out long phoneSize);
            bool skip = o.Skip == SkipRule.SameSize ? (existed && phoneSize == f.Length)
                      : o.Skip == SkipRule.IfExists ? existed : false;
            if (skip) { plan.Skipped++; continue; }
            plan.Items.Add(new PlanItem { Local = f.FullName, Rel = rel, Size = f.Length, ExistedOnPhone = existed });
            plan.TotalBytes += f.Length;
        }
        return plan;
    }

    long SelectDest(string dest, long freeNow)
    {
        session.Send("DEST " + dest);
        string r = session.ReadLine();
        if (r == null || !r.StartsWith("OK")) throw new IOException("The phone would not use that folder (" + r + ").");
        string[] q = r.Split('|');
        return q.Length > 1 && long.TryParse(q[1], out long f) ? f : freeNow;
    }

    // ------------------------------------------------------------------ send

    public TransferResult Execute(SendPlan plan, SendOptions o, CancellationToken ct)
    {
        TransferResult res = new TransferResult { Skipped = plan.Skipped };
        if (plan.Items.Count == 0) { res.Message = "Everything is already on the phone."; return res; }
        if (plan.NotEnoughSpace && !o.SendAsMuchAsFits)
        {
            res.Cancelled = true;
            res.Message = "Not enough space on the phone. Needed " + PathRules.Fmt(plan.TotalBytes) + ", free " + PathRules.Fmt(plan.PhoneFree) + ".";
            return res;
        }
        byte[] buf = new byte[o.SpeedMode ? 1 << 20 : 1 << 18];
        long done = 0; int index = 0; Stopwatch sw = Stopwatch.StartNew(); long lastUi = 0;
        bool warnedOldPhone = false;
        foreach (PlanItem item in plan.Items)
        {
            index++;
            if (ct.IsCancellationRequested) { res.Cancelled = true; break; }
            int tries = 0;
            while (true)
            {
                try
                {
                    string outcome = SendOne(item, o, buf, ct, ref done, plan.TotalBytes, index, plan.Items.Count, sw, ref lastUi, ref warnedOldPhone);
                    if (outcome == "verified") { res.Done++; res.Verified++; }
                    else if (outcome == "sent") res.Done++;
                    else { res.Failed.Add(item.Rel); }
                    break;
                }
                catch (OperationCanceledException) { res.Cancelled = true; break; }
                catch (Exception e) when (e is IOException || e is System.Net.Sockets.SocketException)
                {
                    session.MarkDropped();
                    tries++;
                    Say("Connection lost: " + e.Message + ". Reconnecting (" + tries + " of 3)...");
                    if (tries > 3) { res.Failed.Add(item.Rel); res.Message = "Connection lost (gave up after 3 tries)."; res.Cancelled = true; break; }
                    try
                    {
                        Thread.Sleep(3000);
                        session.Resume();
                        if (!string.IsNullOrEmpty(o.PhoneDest)) SelectDest(o.PhoneDest, -1);
                        Say("Reconnected. Continuing.");
                    }
                    catch (SessionExpiredException se) { res.Failed.Add(item.Rel); res.Message = se.Message; res.Cancelled = true; break; }
                    catch (Exception) { /* try again until the retries run out */ }
                }
            }
            if (res.Cancelled) break;
        }
        if (res.Message.Length == 0)
        {
            res.Message = res.Cancelled ? "Stopped. Press Send again to continue where it left off."
                : res.Failed.Count == 0 ? "Done. " + res.Done + " file(s) sent" + (o.Verify ? ", " + res.Verified + " hash-checked." : ".")
                : "Done with " + res.Failed.Count + " failed file(s). Press Send again to retry only those.";
        }
        Say(res.Message);
        return res;
    }

    string SendOne(PlanItem item, SendOptions o, byte[] buf, CancellationToken ct, ref long done, long total, int index, int count,
                   Stopwatch sw, ref long lastUi, ref bool warnedOldPhone)
    {
        long startDone = done;
        FileStream fs;
        try { fs = new FileStream(item.Local, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16); }
        catch (Exception e) when (e is UnauthorizedAccessException || e is FileNotFoundException || e is DirectoryNotFoundException || (e is IOException && session.Connected))
        {
            Say("SKIPPED (cannot read on PC): " + item.Rel);
            done += item.Size;
            return "failed";
        }
        using (fs)
        using (IncrementalHash sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
        {
            session.Send("PUT " + item.Size + " " + item.Rel);
            long left = item.Size;
            while (left > 0)
            {
                running.Wait(ct);
                ct.ThrowIfCancellationRequested();
                int n = fs.Read(buf, 0, (int)Math.Min(buf.Length, left));
                if (n <= 0) throw new IOException("File got shorter while sending: " + item.Rel);
                sha.AppendData(buf, 0, n);
                session.Stream.Write(buf, 0, n);
                session.Touch();
                left -= n; done += n;
                long ms = sw.ElapsedMilliseconds;
                if (ms - lastUi > (o.SpeedMode ? 400 : 150))
                {
                    lastUi = ms;
                    Report(item.Rel, index, count, done, total, sw);
                }
            }
            session.Stream.Flush();
            string resp = session.ReadLine();
            if (resp == null || resp.StartsWith("ERR !")) throw new IOException("phone stopped answering");
            if (resp != "OK") { Say("FAILED on phone: " + item.Rel + "  (" + resp + ")"); return "failed"; }
            Report(item.Rel, index, count, done, total, sw);
            Say("Sent  " + item.Rel + "  (" + PathRules.Fmt(item.Size) + ")");

            bool verified = false;
            if (o.Verify && !(item.ExistedOnPhone && o.Skip == SkipRule.Never))
            {
                string mine = NsCrypto.Hex(sha.GetHashAndReset());
                session.Send("HASH " + item.Rel);
                string h = session.ReadLine();
                if (h == null) throw new IOException("phone stopped answering");
                if (h.StartsWith("OK|"))
                {
                    if (string.Equals(h.Substring(3).Trim(), mine, StringComparison.OrdinalIgnoreCase)) verified = true;
                    else { Say("HASH MISMATCH, file is damaged on the phone: " + item.Rel); return "failed"; }
                }
                else if (h.StartsWith("ERR unknown") && !warnedOldPhone)
                {
                    warnedOldPhone = true;
                    Say("The phone app is too old for the hash check. Install the newest NightSend.apk. Sizes were still checked.");
                }
            }
            if (verified && o.DeleteAfterVerified)
            {
                try { fs.Dispose(); File.Delete(item.Local); Say("Deleted on PC after verified send: " + item.Rel); }
                catch (Exception e) { Say("Could not delete " + item.Rel + ": " + e.Message); }
            }
            return verified ? "verified" : "sent";
        }
    }

    void Report(string file, int index, int count, long done, long total, Stopwatch sw)
    {
        double sec = Math.Max(0.5, sw.Elapsed.TotalSeconds);
        Progress?.Invoke(new ProgressInfo
        {
            File = file, Index = index, Count = count, Done = done, Total = total, BytesPerSecond = done / sec,
            Status = "File " + index + " of " + count + "  -  " + PathRules.Fmt(done) + " of " + PathRules.Fmt(total) + "  -  " + PathRules.Fmt(done / sec) + "/s"
        });
    }

    // ------------------------------------------------------------------ receive (phone "SEND TO PC")

    public TransferResult Receive(string destDir, CancellationToken ct)
    {
        TransferResult res = new TransferResult();
        Directory.CreateDirectory(destDir);
        session.Send("OUTBOX");
        string r = session.ReadLine();
        if (r == null) throw new IOException("The phone did not answer.");
        if (r.StartsWith("ERR unknown")) throw new IOException("The phone app is too old. Install the newest NightSend.apk from Releases.");
        if (!r.StartsWith("OK|")) throw new IOException(r.Replace("ERR ", ""));
        Say("The phone is sharing: " + r.Substring(3));

        session.Send("OTREE");
        List<(long size, string rel)> items = new List<(long, string)>();
        while (true)
        {
            string l = session.ReadLine();
            if (l == null) throw new IOException("The phone closed the connection.");
            if (l == "END") break;
            if (l.StartsWith("ERR")) throw new IOException(l.Replace("ERR ", ""));
            int i = l.IndexOf('|');
            if (i < 1 || !long.TryParse(l.Substring(0, i), out long sz)) continue;
            items.Add((sz, l.Substring(i + 1)));
        }
        List<(long size, string rel, string full)> todo = new List<(long, string, string)>();
        foreach (var it in items)
        {
            string full = PathRules.SafeRecvPath(destDir, it.rel);
            if (full == null) { Say("Skipped (name not allowed): " + it.rel); res.Failed.Add(it.rel); continue; }
            if (File.Exists(full) && new FileInfo(full).Length == it.size) { res.Skipped++; continue; }
            todo.Add((it.size, it.rel, full));
        }
        long total = todo.Sum(t => t.size);
        if (todo.Count == 0) { res.Message = "Nothing new. " + res.Skipped + " file(s) already here."; Say(res.Message); return res; }
        try
        {
            long free = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(destDir))).AvailableFreeSpace;
            if (free < total) throw new IOException("Not enough space on this PC: need " + PathRules.Fmt(total) + ", " + PathRules.Fmt(free) + " free.");
        }
        catch (ArgumentException) { }
        catch (UnauthorizedAccessException) { }
        Say("Receiving " + todo.Count + " file(s), " + PathRules.Fmt(total) + ".");

        byte[] buf = new byte[1 << 20];
        Stopwatch sw = Stopwatch.StartNew(); long lastUi = 0; long got = 0; int idx = 0;
        foreach (var t in todo)
        {
            running.Wait(ct);
            ct.ThrowIfCancellationRequested();
            idx++;
            session.Send("GET " + t.rel);
            string h = session.ReadLine();
            if (h == null) throw new IOException("The phone closed the connection.");
            if (!h.StartsWith("OK|")) { Say("The phone refused " + t.rel + ": " + h); res.Failed.Add(t.rel); continue; }
            long size = long.Parse(h.Substring(3));
            if (size != t.size) throw new IOException("The phone announced a different size for " + t.rel + " than it listed. Stopped.");
            string part = t.full + ".nspart";
            Directory.CreateDirectory(Path.GetDirectoryName(t.full));
            bool ok = false;
            try
            {
                using (FileStream fs = new FileStream(part, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20))
                {
                    long left = size;
                    while (left > 0)
                    {
                        running.Wait(ct);
                        ct.ThrowIfCancellationRequested();
                        int n = session.Stream.Read(buf, 0, (int)Math.Min(buf.Length, left));
                        if (n <= 0) throw new IOException("The phone closed the connection.");
                        fs.Write(buf, 0, n); left -= n; got += n;
                        session.Touch();
                        if (sw.ElapsedMilliseconds - lastUi > 150) { lastUi = sw.ElapsedMilliseconds; Report(t.rel, idx, todo.Count, got, total, sw); }
                    }
                }
                ok = true;
            }
            finally { if (!ok) { try { File.Delete(part); } catch (Exception) { } } }
            if (new FileInfo(part).Length != size) { File.Delete(part); Say("Size check failed, not kept: " + t.rel); res.Failed.Add(t.rel); continue; }
            string target = t.full;
            if (File.Exists(target))
            {
                string dir = Path.GetDirectoryName(target), b = Path.GetFileNameWithoutExtension(target), x = Path.GetExtension(target);
                int n = 1;
                do { target = Path.Combine(dir, b + " (" + n + ")" + x); n++; } while (File.Exists(target) && n < 10000);
            }
            File.Move(part, target);
            res.Done++;
            Say("Received  " + t.rel + "  (" + PathRules.Fmt(size) + ")");
        }
        res.Message = "Done. " + res.Done + " file(s) received (" + PathRules.Fmt(got) + ")." + (res.Skipped > 0 ? " " + res.Skipped + " already here." : "")
            + (res.Failed.Count > 0 ? " " + res.Failed.Count + " failed - press Receive again to retry." : "");
        Say(res.Message);
        return res;
    }
}
