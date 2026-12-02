using System.Text;
using System.Text.RegularExpressions;

namespace NightSend.Core;

public static class PathRules
{
    public static string CleanName(string n)
    {
        return Regex.Replace(n ?? "", "[<>:\"|?*]", "").Trim();
    }

    /// <summary>"Show.Name.S02E05.mkv" becomes "Show Name/Season 2/Show.Name.S02E05.mkv"; anything else is left alone.</summary>
    public static string SortName(string name)
    {
        Match m = Regex.Match(name, @"^(.+?)[ ._-]+[Ss](\d{1,2})[ ._-]?[Ee]\d{1,3}");
        if (!m.Success) m = Regex.Match(name, @"^(.+?)[ ._-]+(\d{1,2})x\d{1,3}");
        if (m.Success)
        {
            string show = CleanName(Regex.Replace(m.Groups[1].Value, "[._]", " "));
            if (show.Length > 0) return show + "/Season " + int.Parse(m.Groups[2].Value) + "/" + name;
        }
        return name;
    }

    static readonly Regex Device = new Regex(@"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$", RegexOptions.IgnoreCase);
    static readonly Regex Program = new Regex(@"\.(exe|bat|cmd|ps1|lnk|scr|vbs|js|msi|com)$", RegexOptions.IgnoreCase);

    /// <summary>
    /// Maps a name sent by the phone to a path inside dest. Returns null when the name is not allowed
    /// (empty parts, "..", device names, anything that would leave dest). Programs get ".blocked" added.
    /// </summary>
    public static string SafeRecvPath(string dest, string rel)
    {
        if (string.IsNullOrEmpty(rel)) return null;
        char[] bad = Path.GetInvalidFileNameChars();
        List<string> parts = new List<string>();
        foreach (string p in rel.Split('/', '\\'))
        {
            if (p.Length == 0 || p == "." || p == "..") return null;
            StringBuilder sb = new StringBuilder();
            foreach (char ch in p) sb.Append(Array.IndexOf(bad, ch) >= 0 || ch == ':' ? '_' : ch);
            string c = sb.ToString().TrimEnd('.', ' ');
            if (c.Length == 0) return null;
            if (Device.IsMatch(c)) return null;
            parts.Add(c);
        }
        string leaf = parts[parts.Count - 1];
        if (Program.IsMatch(leaf)) parts[parts.Count - 1] = leaf + ".blocked";
        string full, root;
        try
        {
            string rootDir = Path.GetFullPath(dest).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            root = rootDir + Path.DirectorySeparatorChar;
            full = Path.GetFullPath(Path.Combine(rootDir, string.Join(Path.DirectorySeparatorChar.ToString(), parts)));
        }
        catch (Exception) { return null; }
        StringComparison cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (!full.StartsWith(root, cmp)) return null;
        return full;
    }

    public static string Fmt(double b)
    {
        string[] u = { "B", "KB", "MB", "GB", "TB" };
        int i = 0;
        while (b >= 1024 && i < 4) { b /= 1024; i++; }
        return string.Format(System.Globalization.CultureInfo.InvariantCulture, "{0:0.0} {1}", b, u[i]);
    }
}
