using System.Security.Cryptography;
using NightSend.Core;
using Xunit;

namespace NightSend.Core.Tests;

public class CoreTests
{
    static PhoneSession NewSession(FakePhone p, Func<DateTime> clock = null)
    {
        PhoneSession s = clock == null ? new PhoneSession() : new PhoneSession(clock);
        s.Port = p.Port;
        return s;
    }

    [Fact]
    public void QrPictureIsWhatTheReferenceMakes()
    {
        Assert.Equal("ab58fb4308d7ab7a050645c269e34e918ef4a81b4a5477d5a9ac6e052257cd0a", NsQr.Check());
    }

    [Fact]
    public void PairSecretIs32Hex()
    {
        string a = NsCrypto.NewPairSecret(), b = NsCrypto.NewPairSecret();
        Assert.True(NsCrypto.IsHex(a, 32));
        Assert.NotEqual(a, b);
    }

    [Fact]
    public void WrongCodeIsRefused()
    {
        using FakePhone p = new FakePhone();
        using PhoneSession s = NewSession(p);
        Exception e = Assert.Throws<IOException>(() => s.Connect("127.0.0.1", "00000000000000000000000000000000"));
        Assert.Contains("did not accept the pairing", e.Message);
    }

    [Fact]
    public void PairThenResumeWithRotatingKeys()
    {
        using FakePhone p = new FakePhone();
        using PhoneSession s = NewSession(p);
        PhoneInfo info = s.Connect("127.0.0.1", p.Code);
        Assert.Equal("Fake Phone", info.Model);
        Assert.True(s.Connected);
        s.MarkDropped();
        Assert.False(s.Connected);
        Assert.True(s.CanResume);
        s.Resume();                      // 1st resume: uses the pairing key
        Assert.True(s.Connected);
        s.MarkDropped();
        s.Resume();                      // 2nd resume: uses the rotated key
        Assert.True(s.Connected);
    }

    [Fact]
    public void ResumeIsRefusedAfterTwoMinutes()
    {
        using FakePhone p = new FakePhone();
        DateTime t = DateTime.UtcNow;
        using PhoneSession s = NewSession(p, () => t);
        s.Connect("127.0.0.1", p.Code);
        s.MarkDropped();
        t = t.AddMinutes(1.9);
        Assert.True(s.CanResume);
        t = t.AddMinutes(0.2);
        Assert.False(s.CanResume);
        Assert.Throws<SessionExpiredException>(() => s.Resume());
        Assert.False(s.CanResume);       // the key is gone for good
    }

    [Fact]
    public void ExpireIfDueWipesTheKey()
    {
        using FakePhone p = new FakePhone();
        DateTime t = DateTime.UtcNow;
        using PhoneSession s = NewSession(p, () => t);
        s.Connect("127.0.0.1", p.Code);
        s.MarkDropped();
        t = t.AddMinutes(3);
        s.ExpireIfDue();
        Assert.False(s.CanResume);
    }

    [Fact]
    public void DisconnectWipesAtOnceAndPhoneForgets()
    {
        using FakePhone p = new FakePhone();
        using PhoneSession s = NewSession(p);
        s.Connect("127.0.0.1", p.Code);
        s.Disconnect();
        Assert.False(s.CanResume);
        Assert.Throws<SessionExpiredException>(() => s.Resume());
        Thread.Sleep(200);
        Assert.Equal(1, p.ByeCount);
    }

    [Fact]
    public void QrSecretWorksOnlyOnce()
    {
        using FakePhone p = new FakePhone();
        using PhoneSession s = NewSession(p);
        s.Connect("127.0.0.1", p.Code);
        s.MarkDropped();
        s.Resume();                      // phone now knows the rotated key
        // A second PC presenting the QR code again is refused: the secret works once.
        using PhoneSession other = NewSession(p);
        Assert.Throws<IOException>(() => other.Connect("127.0.0.1", p.Code));
    }

    [Fact]
    public void SendFolderSkipsFinishedFilesAndVerifiesHash()
    {
        using FakePhone p = new FakePhone();
        using PhoneSession s = NewSession(p);
        s.Connect("127.0.0.1", p.Code);
        string src = Path.Combine(Path.GetTempPath(), "nssrc-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(src, "sub"));
        byte[] big = new byte[1500000]; new Random(7).NextBytes(big);
        File.WriteAllBytes(Path.Combine(src, "a.bin"), big);
        File.WriteAllText(Path.Combine(src, "sub", "b.txt"), "hello");
        try
        {
            TransferEngine eng = new TransferEngine(s, new TransferLog(null));
            SendOptions o = new SendOptions { KeepFolderName = false };
            SendPlan plan = eng.Plan(src, o);
            Assert.Equal(2, plan.Items.Count);
            TransferResult r = eng.Execute(plan, o, CancellationToken.None);
            Assert.Equal(2, r.Done);
            Assert.Equal(2, r.Verified);
            Assert.Empty(r.Failed);
            Assert.Equal(big, File.ReadAllBytes(Path.Combine(p.SaveDir, "a.bin")));
            Assert.Equal("hello", File.ReadAllText(Path.Combine(p.SaveDir, "sub", "b.txt")));
            SendPlan again = eng.Plan(src, o);
            Assert.Empty(again.Items);
            Assert.Equal(2, again.Skipped);
        }
        finally { try { Directory.Delete(src, true); } catch (Exception) { } }
    }

    [Fact]
    public void DeleteAfterVerifiedIsOffByDefaultAndWorksWhenOn()
    {
        Assert.False(new SendOptions().DeleteAfterVerified);
        using FakePhone p = new FakePhone();
        using PhoneSession s = NewSession(p);
        s.Connect("127.0.0.1", p.Code);
        string src = Path.Combine(Path.GetTempPath(), "nsdel-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(src);
        File.WriteAllText(Path.Combine(src, "x.txt"), "bye");
        try
        {
            TransferEngine eng = new TransferEngine(s, new TransferLog(null));
            SendOptions o = new SendOptions { KeepFolderName = false };
            eng.Execute(eng.Plan(src, o), o, CancellationToken.None);
            Assert.True(File.Exists(Path.Combine(src, "x.txt")));      // default: nothing deleted
            File.Delete(Path.Combine(p.SaveDir, "x.txt"));
            o.DeleteAfterVerified = true;
            eng.Execute(eng.Plan(src, o), o, CancellationToken.None);
            Assert.False(File.Exists(Path.Combine(src, "x.txt")));     // deleted only after the hash matched
        }
        finally { try { Directory.Delete(src, true); } catch (Exception) { } }
    }

    [Fact]
    public void SafeRecvPathRefusesEscapesAndBlocksPrograms()
    {
        string d = Path.Combine(Path.GetTempPath(), "nsdest");
        Assert.Null(PathRules.SafeRecvPath(d, "../evil.txt"));
        Assert.Null(PathRules.SafeRecvPath(d, "a/../../evil.txt"));
        Assert.Null(PathRules.SafeRecvPath(d, "/abs.txt"));
        Assert.Null(PathRules.SafeRecvPath(d, "CON.txt"));
        Assert.Null(PathRules.SafeRecvPath(d, ""));
        string ok = PathRules.SafeRecvPath(d, "Music/song.mp3");
        Assert.NotNull(ok);
        Assert.StartsWith(Path.GetFullPath(d), ok);
        Assert.EndsWith("setup.exe.blocked", PathRules.SafeRecvPath(d, "setup.exe"));
    }

    [Fact]
    public void SortNameBuildsShowAndSeason()
    {
        Assert.Equal("Show Name/Season 2/Show.Name.S02E05.mkv", PathRules.SortName("Show.Name.S02E05.mkv"));
        Assert.Equal("holiday.jpg", PathRules.SortName("holiday.jpg"));
    }

    [Fact]
    public void TransferLogKeepsOnlyTheNewest300()
    {
        TransferLog l = new TransferLog(null);
        for (int i = 0; i < 350; i++) l.Add("line " + i);
        Assert.Equal(300, l.Recent().Count);
        Assert.EndsWith("line 349", l.Recent()[299]);
    }
}
