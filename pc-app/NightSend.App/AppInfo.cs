namespace NightSend.App;

public static class AppInfo
{
    public const string Version = "0.9.1";
    public const string Name = "Night";
    // The build replaces "dev" with the real build number.
    public const string Build = "dev";
    public const string ReleasesUrl = "https://github.com/Blackout-78/NightSend/releases";
    public static string Stamp { get { return "v" + Version + " · build " + Build; } }
    public static string Full { get { return "NightSend " + Version + " " + Name + " (build " + Build + ")"; } }
}
