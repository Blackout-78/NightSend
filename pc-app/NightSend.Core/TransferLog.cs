namespace NightSend.Core;

/// <summary>Offline log of what was sent or received. Names and sizes only, never keys. Lives next to the app.</summary>
public sealed class TransferLog
{
    public const int Max = 300;
    readonly string path;
    readonly object gate = new object();
    readonly List<string> lines = new List<string>();

    public event Action<string> Added;

    public TransferLog(string path)
    {
        this.path = path;
        try { if (path != null && File.Exists(path)) lines.AddRange(File.ReadAllLines(path)); } catch (Exception) { }
        Trim();
    }

    public void Add(string text)
    {
        string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + (text ?? "").Replace("\r", " ").Replace("\n", " ");
        lock (gate)
        {
            lines.Add(line);
            Trim();
            try { if (path != null) File.WriteAllLines(path, lines); } catch (Exception) { }
        }
        Added?.Invoke(line);
    }

    public IReadOnlyList<string> Recent()
    {
        lock (gate) { return lines.ToArray(); }
    }

    public void Clear()
    {
        lock (gate) { lines.Clear(); try { if (path != null) File.Delete(path); } catch (Exception) { } }
    }

    void Trim() { while (lines.Count > Max) lines.RemoveAt(0); }
}
