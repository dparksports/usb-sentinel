using System.Text.Json;

namespace UsbSentinel;

public static class Commands
{
    public static int Usage(string? error)
    {
        ConsoleUi.Line(ConsoleColor.White, "USB Sentinel - BadUSB device monitoring, tracing, investigation and quarantine");
        if (error != null) ConsoleUi.Line(ConsoleColor.Red, $"error: {error}");
        Console.WriteLine(@"
usage: usbsentinel <command> [target] [options]

commands:
  list                        enumerate present USB/HID devices with risk scores
  snapshot                    write known-good baseline from currently present devices
  monitor                     live monitoring: arrivals, removals, status changes
  investigate <id|vidpid>     deep dive: registry, driver, setupapi history, Kernel-PnP events
  quarantine <id|vidpid>      disable device + write device-installation deny policy (admin)
  restore <id|vidpid|--all>   undo a quarantine (admin)
  log [n]                     show last n audit entries (default 30)

options:
  --baseline=<path>   baseline file       (default: <exe-dir>\baseline.json)
  --log=<path>        audit log, jsonl    (default: <exe-dir>\usbsentinel-audit.jsonl)
  --state=<path>      quarantine state    (default: <exe-dir>\quarantined.json)
  --json              machine-readable output (list)
  --verbose / -v      include baseline-matched devices in list/monitor output
  --min-score=N       list: only show devices scoring >= N
  --dry-run           quarantine: print the plan without acting
  --yes / -y          quarantine: skip the confirmation prompt
  --auto-quarantine[=N]  monitor: auto-quarantine non-baseline arrivals scoring >= N
                         (default 75; requires an elevated prompt)

risk model (auto-quarantine at >= 75):
  +25  not in known-good baseline            +45  exposes a HID keyboard interface
  +30  mouse that also exposes a keyboard    +50  USB network adapter (+10 if RNDIS)
  +35  USB mass storage                      +20  portable storage (WPD)
  +10  composite device (>= 2 interfaces)    +10  abnormal device status
levels: <20 info | 20-39 suspicious | 40-74 high | >=75 critical

typical workflow:
  1. usbsentinel snapshot                      (with only trusted devices plugged in)
  2. usbsentinel monitor                       (leave running; or monitor --auto-quarantine)
  3. usbsentinel investigate VID_xxxx&PID_yyyy (when something looks wrong)
  4. usbsentinel quarantine VID_xxxx&PID_yyyy --dry-run, then without --dry-run
");
        return error is null ? 0 : 2;
    }

    public static int List(Opts o)
    {
        var devices = DeviceQuery.EnumeratePnpDevices();
        var baseline = BaselineStore.Load(o.BaselinePath);
        var rows = devices
            .Select(d => (d, a: RiskEngine.Assess(d, devices, baseline)))
            .Where(x => x.a.Score >= o.MinScore)
            .ToList();

        if (o.Json)
        {
            var payload = rows.Select(x => new
            {
                instanceId = x.d.InstanceId,
                name = x.d.DisplayName,
                @class = x.d.Class,
                status = x.d.Status,
                vidpid = x.d.VidPid,
                score = x.a.Score,
                level = x.a.LevelTag,
                baselineMatch = x.a.BaselineMatch,
                reasons = x.a.Reasons,
            });
            Console.WriteLine(JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true }));
            return 0;
        }

        if (baseline.Count == 0)
            ConsoleUi.Line(ConsoleColor.DarkYellow, "(no baseline loaded - everything will look unknown; run 'usbsentinel snapshot')");

        foreach (var (d, a) in rows)
        {
            var color = ConsoleUi.ColorFor(a.Level);
            ConsoleUi.Write(color, $"{a.Score,5}  {a.LevelTag,-9}  ");
            ConsoleUi.Write(a.BaselineMatch ? ConsoleColor.DarkGray : ConsoleColor.Magenta, $"{(a.BaselineMatch ? "baseline" : "UNKNOWN"),8}  ");
            Console.Write($"{d.Class,-10} {d.DisplayName,-38} {d.InstanceId}");
            Console.WriteLine();
            foreach (var r in a.Reasons) ConsoleUi.Line(color, $"      - {r}");
        }
        ConsoleUi.Line(ConsoleColor.Gray, $"{rows.Count} shown / {devices.Count} entities. Use --min-score=0 --verbose for everything.");
        return 0;
    }

    public static int Snapshot(Opts o)
    {
        var devices = DeviceQuery.EnumeratePnpDevices();
        BaselineStore.Save(o.BaselinePath, devices);
        new AuditLog(o.LogPath).Append(new AuditEvent { Type = "snapshot", Action = $"baseline saved with {devices.Count} entities" });
        ConsoleUi.Line(ConsoleColor.Green, $"baseline written: {o.BaselinePath}");
        ConsoleUi.Line(ConsoleColor.Gray, $"  {devices.Count(d => d.VidPid.Length > 0)} VID/PID entries from {devices.Count} USB/HID PnP entities");
        ConsoleUi.Line(ConsoleColor.DarkGray, "review the file once and delete any entry you do not recognise - the monitor trusts it.");
        return 0;
    }

    public static int ShowLog(Opts o)
    {
        var count = int.TryParse(o.Target, out var n) ? n : 30;
        var events = new AuditLog(o.LogPath).Tail(count);
        if (events.Count == 0)
        {
            ConsoleUi.Line(ConsoleColor.DarkGray, "(audit log is empty)");
            return 0;
        }
        foreach (var e in events)
        {
            var color = e.Score >= 75 ? ConsoleColor.Red : e.Score >= 40 ? ConsoleColor.Yellow : ConsoleColor.Gray;
            ConsoleUi.Write(color, $"[{e.Utc}] {e.Type,-10} ");
            if (e.Score > 0) ConsoleUi.Write(color, $"score={e.Score,-4} {e.Level,-9} ");
            Console.Write($"{e.VidPid} {e.Action}".TrimEnd());
            if (e.InstanceId.Length > 0) Console.Write($"  {e.InstanceId}");
            Console.WriteLine();
        }
        ConsoleUi.Line(ConsoleColor.Gray, $"{events.Count} entries (use 'usbsentinel log 200' for more).");
        return 0;
    }
}
