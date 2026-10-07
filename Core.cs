using System.Management;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace UsbSentinel;

// ---------------------------------------------------------------- options

public sealed class Opts
{
    public bool Json { get; private set; }
    public bool Verbose { get; private set; }
    public bool Yes { get; private set; }
    public bool DryRun { get; private set; }
    public bool All { get; private set; }
    public bool AutoQuarantine { get; private set; }
    public int AutoQuarantineThreshold { get; private set; } = 75;
    public int MinScore { get; private set; }
    public string? Target { get; private set; }
    public string BaselinePath { get; private set; } = Default("baseline.json");
    public string LogPath { get; private set; } = Default("usbsentinel-audit.jsonl");
    public string QuarantineStatePath { get; private set; } = Default("quarantined.json");

    private static string Default(string name) => Path.Combine(AppContext.BaseDirectory, name);

    public static Opts Parse(IEnumerable<string> argv)
    {
        var o = new Opts();
        var positional = new List<string>();
        foreach (var arg in argv)
        {
            switch (arg)
            {
                case "--json": o.Json = true; break;
                case "--verbose" or "-v": o.Verbose = true; break;
                case "--yes" or "-y": o.Yes = true; break;
                case "--dry-run": o.DryRun = true; break;
                case "--all": o.All = true; break;
                case "--auto-quarantine": o.AutoQuarantine = true; break;
                default:
                    if (TryAssign(arg, "--auto-quarantine=", v => o.AutoQuarantineThreshold = int.Parse(v), () => o.AutoQuarantine = true)) break;
                    if (TryAssign(arg, "--min-score=", v => o.MinScore = int.Parse(v))) break;
                    if (TryAssign(arg, "--baseline=", v => o.BaselinePath = v)) break;
                    if (TryAssign(arg, "--log=", v => o.LogPath = v)) break;
                    if (TryAssign(arg, "--state=", v => o.QuarantineStatePath = v)) break;
                    if (arg.StartsWith("--")) { ConsoleUi.Line(ConsoleColor.DarkYellow, $"warning: unknown option '{arg}' ignored"); break; }
                    positional.Add(arg);
                    break;
            }
        }
        o.Target = positional.FirstOrDefault();
        return o;
    }

    private static bool TryAssign(string arg, string prefix, Action<string> assign, Action? also = null)
    {
        if (!arg.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return false;
        assign(arg[prefix.Length..]);
        also?.Invoke();
        return true;
    }
}

// ---------------------------------------------------------------- console ui

public static class ConsoleUi
{
    public static bool UseColor { get; set; } = !Console.IsOutputRedirected;

    public static void Write(ConsoleColor color, string text)
    {
        if (!UseColor) { Console.Write(text); return; }
        var prev = Console.ForegroundColor;
        Console.ForegroundColor = color;
        Console.Write(text);
        Console.ForegroundColor = prev;
    }

    public static void Line(ConsoleColor color, string text) { Write(color, text); Console.WriteLine(); }

    public static void Rule() => Line(ConsoleColor.DarkGray, new string('-', 100));

    public static ConsoleColor ColorFor(RiskLevel level) => level switch
    {
        RiskLevel.Critical => ConsoleColor.Red,
        RiskLevel.High => ConsoleColor.Yellow,
        RiskLevel.Suspicious => ConsoleColor.DarkYellow,
        _ => ConsoleColor.Gray,
    };
}

// ---------------------------------------------------------------- device model

public enum RiskLevel { Info, Suspicious, High, Critical }

public sealed class UsbDevice
{
    public string InstanceId { get; set; } = "";
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public string Class { get; set; } = "";
    public string Status { get; set; } = "";
    public string Manufacturer { get; set; } = "";
    public string Service { get; set; } = "";
    public int ConfigManagerErrorCode { get; set; }
    public string Vid { get; set; } = "";
    public string Pid { get; set; } = "";
    public string Mi { get; set; } = "";      // composite interface index (MI_xx), empty on parents
    public string Serial { get; set; } = "";

    public string VidPid => string.IsNullOrEmpty(Vid) ? "" : $"VID_{Vid}&PID_{Pid}";
    public bool IsCompositeParent =>
        string.IsNullOrEmpty(Mi)
        && InstanceId.StartsWith("USB\\", StringComparison.OrdinalIgnoreCase)
        && !string.IsNullOrEmpty(Vid);
    public string DisplayName =>
        string.IsNullOrWhiteSpace(Name)
            ? (string.IsNullOrWhiteSpace(Description) ? "(unnamed)" : Description)
            : Name;
}

// USB\VID_05AC&PID_12AB&MI_00\7&1CF817D&0&0000
public static class DeviceIdParser
{
    public static (string vid, string pid, string mi, string serial) Parse(string instanceId)
    {
        string vid = "", pid = "", mi = "", serial = "";
        // Instance IDs carry two backslashes: PREFIX\VID_..&PID_..\serial
        var parts = (instanceId ?? "").Split('\\');
        var head = parts.Length > 1 ? parts[1] : parts[0];
        if (parts.Length > 2) serial = string.Join("\\", parts.Skip(2));
        foreach (var part in head.Split('&'))
        {
            if (part.StartsWith("VID_", StringComparison.OrdinalIgnoreCase)) vid = part[4..];
            else if (part.StartsWith("PID_", StringComparison.OrdinalIgnoreCase)) pid = part[4..];
            else if (part.StartsWith("MI_", StringComparison.OrdinalIgnoreCase)) mi = part[3..];
        }
        return (vid, pid, mi, serial);
    }
}

// ---------------------------------------------------------------- enumeration

public static class DeviceQuery
{
    public static List<UsbDevice> EnumeratePnpDevices()
    {
        var result = new List<UsbDevice>();
        using var searcher = new ManagementObjectSearcher(
            new ManagementScope("root\\CIMV2"),
            new ObjectQuery("SELECT Name, Description, DeviceID, PNPClass, Status, Manufacturer, Service, ConfigManagerErrorCode FROM Win32_PnPEntity"));
        foreach (var obj in searcher.Get())
            using (obj)
            {
                var d = FromManagementObject(obj);
                if (d != null) result.Add(d);
            }
        return result;
    }

    public static UsbDevice? FromManagementObject(ManagementBaseObject o)
    {
        var id = o["DeviceID"] as string;
        if (string.IsNullOrEmpty(id) || id.Length < 4) return null;
        var prefix = id[..4];
        if (!prefix.Equals("USB\\", StringComparison.OrdinalIgnoreCase) &&
            !prefix.Equals("HID\\", StringComparison.OrdinalIgnoreCase)) return null;
        var d = new UsbDevice
        {
            InstanceId = id,
            Name = o["Name"] as string ?? "",
            Description = o["Description"] as string ?? "",
            Class = o["PNPClass"] as string ?? "",
            Status = o["Status"] as string ?? "",
            Manufacturer = o["Manufacturer"] as string ?? "",
            Service = o["Service"] as string ?? "",
            ConfigManagerErrorCode = o["ConfigManagerErrorCode"] is uint c ? (int)c : 0,
        };
        (d.Vid, d.Pid, d.Mi, d.Serial) = DeviceIdParser.Parse(id);
        return d;
    }

    /// VID/PIDs that currently expose a keyboard-class HID interface anywhere on the system.
    public static HashSet<string> KeyboardInterfaceVidPids(IEnumerable<UsbDevice> devices) =>
        devices.Where(d => d.Class.Equals("Keyboard", StringComparison.OrdinalIgnoreCase))
               .Select(d => d.VidPid)
               .Where(v => v.Length > 0)
               .ToHashSet(StringComparer.OrdinalIgnoreCase);

    public static bool IsAdministrator() =>
        new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
}

// ---------------------------------------------------------------- risk engine

public sealed class Assessment
{
    public int Score { get; set; }
    public RiskLevel Level { get; set; }
    public List<string> Reasons { get; } = new();
    public bool BaselineMatch { get; set; }
    public string LevelTag => Level switch
    {
        RiskLevel.Critical => "CRITICAL",
        RiskLevel.High => "HIGH",
        RiskLevel.Suspicious => "SUSPICIOUS",
        _ => "info",
    };
}

public static class RiskEngine
{
    public static RiskLevel LevelFor(int score) =>
        score >= 75 ? RiskLevel.Critical
        : score >= 40 ? RiskLevel.High
        : score >= 20 ? RiskLevel.Suspicious
        : RiskLevel.Info;

    public static Assessment Assess(UsbDevice device, IReadOnlyList<UsbDevice> snapshot, ISet<string> baseline)
    {
        var a = new Assessment();
        if (string.IsNullOrEmpty(device.Vid)) { a.BaselineMatch = true; return a; }

        // VID_0000 devices are software-provided virtual HID devices, not physical USB hardware.
        if (device.Vid.Equals("0000", StringComparison.OrdinalIgnoreCase))
        {
            a.BaselineMatch = true;
            a.Reasons.Add("virtual/software HID device (VID_0000) - no physical USB risk");
            a.Level = RiskLevel.Info;
            return a;
        }

        a.BaselineMatch = baseline.Contains(device.VidPid) || baseline.Contains(device.InstanceId);
        if (!a.BaselineMatch) { a.Score += 25; a.Reasons.Add("not in known-good baseline"); }

        // The BadUSB hallmark: hardware that is not itself a keyboard but exposes a keyboard interface.
        var keyboards = DeviceQuery.KeyboardInterfaceVidPids(snapshot);
        if (keyboards.Contains(device.VidPid) && !device.Class.Equals("Keyboard", StringComparison.OrdinalIgnoreCase))
        {
            a.Score += 45;
            a.Reasons.Add("exposes a HID keyboard interface (keystroke-injection capable)");
            if (device.Class.Equals("Mouse", StringComparison.OrdinalIgnoreCase))
            {
                a.Score += 30;
                a.Reasons.Add("mouse-class device also exposing a keyboard interface - BadUSB impersonation hallmark");
            }
        }

        switch (device.Class.ToLowerInvariant())
        {
            case "usbstor": a.Score += 35; a.Reasons.Add("USB mass-storage class"); break;
            case "diskdrive": a.Score += 30; a.Reasons.Add("disk drive attached via USB"); break;
            case "wpd": a.Score += 20; a.Reasons.Add("portable/removable storage (WPD)"); break;
            case "net":
                a.Score += 50;
                a.Reasons.Add("USB network adapter");
                if ((device.DisplayName + " " + device.Description).ToLowerInvariant().Contains("rndis"))
                {
                    a.Score += 10;
                    a.Reasons.Add("RNDIS gadget - common BadUSB network-impersonation profile");
                }
                break;
            case "hidclass": a.Score += 5; break;
            case "usbdevice": a.Score += 5; break;
        }

        if (device.IsCompositeParent)
        {
            var nIf = snapshot
                .Where(c => c.InstanceId.StartsWith("USB\\", StringComparison.OrdinalIgnoreCase)
                            && c.VidPid.Equals(device.VidPid, StringComparison.OrdinalIgnoreCase)
                            && c.Mi.Length > 0)
                .Select(c => c.Mi)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count();
            if (nIf >= 2) { a.Score += 10; a.Reasons.Add($"composite device with {nIf} USB interfaces"); }
        }

        if (!device.Status.Equals("OK", StringComparison.OrdinalIgnoreCase) && device.Status.Length > 0)
        {
            a.Score += 10;
            a.Reasons.Add($"device status '{device.Status}' (ConfigManagerErrorCode={device.ConfigManagerErrorCode})");
        }

        // Baseline-matched devices keep their reasons (visible in verbose) but are demoted to info:
        // a known-good keyboard exposing a keyboard interface is expected, not an alert.
        a.Level = a.BaselineMatch ? RiskLevel.Info : LevelFor(a.Score);
        return a;
    }
}

// ---------------------------------------------------------------- baseline

public sealed class BaselineEntry
{
    public string VidPid { get; set; } = "";
    public string InstanceId { get; set; } = "";
    public string Name { get; set; } = "";
    public string Class { get; set; } = "";
}

public sealed class BaselineFile
{
    public string GeneratedUtc { get; set; } = "";
    public List<BaselineEntry> Entries { get; set; } = new();
}

public static class BaselineStore
{
    public static HashSet<string> Load(string path)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(path)) return set;
        try
        {
            var file = JsonSerializer.Deserialize<BaselineFile>(File.ReadAllText(path));
            if (file?.Entries == null) return set;
            foreach (var e in file.Entries)
            {
                if (!string.IsNullOrWhiteSpace(e.VidPid)) set.Add(e.VidPid);
                if (!string.IsNullOrWhiteSpace(e.InstanceId)) set.Add(e.InstanceId);
            }
        }
        catch (Exception ex)
        {
            ConsoleUi.Line(ConsoleColor.DarkYellow, $"warning: could not read baseline '{path}': {ex.Message}");
        }
        return set;
    }

    public static void Save(string path, IReadOnlyList<UsbDevice> devices)
    {
        var file = new BaselineFile
        {
            GeneratedUtc = DateTime.UtcNow.ToString("o"),
            Entries = devices
                .Where(d => d.VidPid.Length > 0)
                .GroupBy(d => d.VidPid, StringComparer.OrdinalIgnoreCase)
                .Select(g => new BaselineEntry
                {
                    VidPid = g.Key,
                    InstanceId = g.First().InstanceId,
                    Name = g.First().DisplayName,
                    Class = string.Join(",", g.Select(x => x.Class).Where(c => c.Length > 0).Distinct()),
                })
                .ToList(),
        };
        File.WriteAllText(path, JsonSerializer.Serialize(file, new JsonSerializerOptions { WriteIndented = true }));
    }
}

// ---------------------------------------------------------------- audit trail

public sealed class AuditEvent
{
    [JsonPropertyName("utc")] public string Utc { get; set; } = "";
    [JsonPropertyName("type")] public string Type { get; set; } = "";   // present|arrival|removal|status|quarantine|restore|snapshot
    [JsonPropertyName("instanceId")] public string InstanceId { get; set; } = "";
    [JsonPropertyName("vidpid")] public string VidPid { get; set; } = "";
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    [JsonPropertyName("class")] public string Class { get; set; } = "";
    [JsonPropertyName("score")] public int Score { get; set; }
    [JsonPropertyName("level")] public string Level { get; set; } = "";
    [JsonPropertyName("reasons")] public string[] Reasons { get; set; } = Array.Empty<string>();
    [JsonPropertyName("action")] public string Action { get; set; } = "";
}

public sealed class AuditLog
{
    private readonly string _path;
    private static readonly object Gate = new();

    public AuditLog(string path) => _path = path;

    public void Append(AuditEvent e)
    {
        e.Utc = DateTime.UtcNow.ToString("o");
        lock (Gate)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            File.AppendAllText(_path, JsonSerializer.Serialize(e) + Environment.NewLine);
        }
    }

    public List<AuditEvent> Tail(int count)
    {
        if (!File.Exists(_path)) return new List<AuditEvent>();
        var list = new List<AuditEvent>();
        foreach (var line in File.ReadAllLines(_path))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            try { list.Add(JsonSerializer.Deserialize<AuditEvent>(line)!); }
            catch { /* skip malformed line */ }
        }
        return list.TakeLast(count).ToList();
    }
}

// ---------------------------------------------------------------- session correlation

/// Remembers which interface classes each VID/PID has already shown this session,
/// so a device that re-enumerates with a NEW class (descriptor/role switching) gets flagged.
public sealed class SessionTracker
{
    private readonly Dictionary<string, HashSet<string>> _seen = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();

    public string? CheckReenumeration(UsbDevice d)
    {
        if (string.IsNullOrEmpty(d.VidPid)) return null;
        lock (_gate)
        {
            if (!_seen.TryGetValue(d.VidPid, out var classes))
            {
                _seen[d.VidPid] = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { d.Class };
                return null;
            }
            if (classes.Add(d.Class))
                return $"same VID/PID {d.VidPid} re-appeared this session with a NEW interface class '{d.Class}' (descriptor/role switching hallmark)";
            return null;
        }
    }
}
