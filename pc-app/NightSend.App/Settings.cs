using System.Text.Json;

namespace NightSend.App;

/// <summary>Only harmless choices are saved (folders, switches, phone names). Keys and QR secrets are never written to disk.</summary>
public sealed class AppSettings
{
    public string SendFolder { get; set; } = "";
    public string ReceiveFolder { get; set; } = "";
    public string SyncFolder { get; set; } = "";
    public int SkipRule { get; set; } = 0;
    public bool KeepFolderName { get; set; } = true;
    public bool SortShows { get; set; } = false;
    public bool Verify { get; set; } = true;
    public bool DeleteAfterVerified { get; set; } = false;   // off unless the user turns it on
    public bool SpeedMode { get; set; } = false;
    public bool SendWhatFits { get; set; } = false;

    public static string Dir
    {
        get
        {
            string d = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NightSend");
            try { Directory.CreateDirectory(d); } catch (Exception) { }
            return d;
        }
    }
    static string FilePath { get { return Path.Combine(Dir, "settings.json"); } }

    public static AppSettings Load()
    {
        try { if (File.Exists(FilePath)) return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath)) ?? new AppSettings(); }
        catch (Exception) { }
        return new AppSettings();
    }

    public void Save()
    {
        try { File.WriteAllText(FilePath, JsonSerializer.Serialize(this)); } catch (Exception) { }
    }
}

public sealed class DeviceEntry
{
    public string Model { get; set; } = "";
    public string LastSeen { get; set; } = "";
    public int Sessions { get; set; }
}

/// <summary>Which phones this PC has talked to (name and date only).</summary>
public static class DeviceHistory
{
    static string FilePath { get { return Path.Combine(AppSettings.Dir, "devices.json"); } }

    public static List<DeviceEntry> Load()
    {
        try { if (File.Exists(FilePath)) return JsonSerializer.Deserialize<List<DeviceEntry>>(File.ReadAllText(FilePath)) ?? new List<DeviceEntry>(); }
        catch (Exception) { }
        return new List<DeviceEntry>();
    }

    public static void Seen(string model)
    {
        List<DeviceEntry> all = Load();
        DeviceEntry e = all.FirstOrDefault(x => x.Model == model);
        if (e == null) { e = new DeviceEntry { Model = model }; all.Add(e); }
        e.Sessions++;
        e.LastSeen = DateTime.Now.ToString("yyyy-MM-dd HH:mm");
        all = all.OrderByDescending(x => x.LastSeen).Take(20).ToList();
        try { File.WriteAllText(FilePath, JsonSerializer.Serialize(all)); } catch (Exception) { }
    }
}
