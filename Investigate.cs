using System.Diagnostics.Eventing.Reader;
using System.Management;
using Microsoft.Win32;

namespace UsbSentinel;

public static class InvestigateCommand
{
    public static int Run(Opts o)
    {
        if (string.IsNullOrWhiteSpace(o.Target))
        {
            ConsoleUi.Line(ConsoleColor.Yellow, "usage: usbsentinel investigate <substring-of-instance-id | VID_xxxx&PID_yyyy>");
            return 2;
        }
        var needle = o.Target.Trim();

        ConsoleUi.Line(ConsoleColor.White, $"investigating: {needle}");
        ConsoleUi.Line(ConsoleColor.DarkGray, "sources: PnP enumeration, registry, driver store, setupapi.dev.log, Kernel-PnP event log");
        ConsoleUi.Rule();

        var all = DeviceQuery.EnumeratePnpDevices();
        var matches = all.Where(d => d.InstanceId.Contains(needle, StringComparison.OrdinalIgnoreCase)
                                  || (d.VidPid.Length > 0 && d.VidPid.Contains(needle, StringComparison.OrdinalIgnoreCase)))
                         .ToList();
        if (matches.Count == 0)
        {
            ConsoleUi.Line(ConsoleColor.Red, "no currently-present device matches. If it was plugged in earlier, try 'usbsentinel log' or search C:\\Windows\\INF\\setupapi.dev.log manually.");
            return 1;
        }

        var primary = matches.FirstOrDefault(d => d.InstanceId.StartsWith("USB\\", StringComparison.OrdinalIgnoreCase) && d.Mi.Length == 0)
                      ?? matches[0];
        var vidpid = primary.VidPid;
        var related = all.Where(d => d.VidPid.Length > 0 && d.VidPid.Equals(vidpid, StringComparison.OrdinalIgnoreCase)).ToList();

        // [1] What interfaces does this hardware expose?
        ConsoleUi.Line(ConsoleColor.White, $"[1] interfaces exposed by {vidpid}");
        foreach (var d in related)
            ConsoleUi.Line(ConsoleColor.Gray, $"    {d.Class,-12} {d.Status,-6} {d.InstanceId}");
        var hasMouse = related.Any(d => d.Class.Equals("Mouse", StringComparison.OrdinalIgnoreCase));
        var hasKeyboard = related.Any(d => d.Class.Equals("Keyboard", StringComparison.OrdinalIgnoreCase));
        if (hasMouse && hasKeyboard)
            ConsoleUi.Line(ConsoleColor.Red, "    !! device presents BOTH mouse and keyboard interfaces - BadUSB impersonation hallmark");
        ConsoleUi.Rule();

        // [2] Registry descriptors
        ConsoleUi.Line(ConsoleColor.White, "[2] registry (HKLM\\SYSTEM\\CurrentControlSet\\Enum)");
        foreach (var d in related) DumpRegistry(d.InstanceId);
        ConsoleUi.Rule();

        // [3] Driver record
        ConsoleUi.Line(ConsoleColor.White, "[3] signed driver");
        DumpDriver(primary.InstanceId);
        ConsoleUi.Rule();

        // [4] Installation history
        ConsoleUi.Line(ConsoleColor.White, "[4] setupapi.dev.log history (when/where this VID/PID was seen before)");
        GrepSetupApi(vidpid, primary.InstanceId);
        ConsoleUi.Rule();

        // [5] Kernel PnP events
        ConsoleUi.Line(ConsoleColor.White, "[5] Kernel-PnP events (Microsoft-Windows-Kernel-PnP/Configuration)");
        DumpKernelPnpEvents(vidpid, primary.InstanceId);
        ConsoleUi.Rule();

        // [6] Verdict
        var baseline = BaselineStore.Load(o.BaselinePath);
        var a = RiskEngine.Assess(primary, all, baseline);
        ConsoleUi.Line(ConsoleColor.White, "[6] risk assessment");
        ConsoleUi.Line(ConsoleUi.ColorFor(a.Level), $"    score {a.Score} -> {a.LevelTag}  (baseline match: {(a.BaselineMatch ? "yes" : "NO")})");
        foreach (var r in a.Reasons) ConsoleUi.Line(ConsoleUi.ColorFor(a.Level), $"    - {r}");
        ConsoleUi.Line(ConsoleColor.Gray, $"    next: 'usbsentinel quarantine {vidpid} --dry-run' to preview, drop --dry-run to execute (elevated prompt).");
        return 0;
    }

    private static void DumpRegistry(string instanceId)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Enum\{instanceId}");
            if (key == null) { ConsoleUi.Line(ConsoleColor.DarkGray, $"    {instanceId}: (no registry key)"); return; }
            ConsoleUi.Line(ConsoleColor.Gray, $"    {instanceId}");
            foreach (var name in key.GetValueNames())
            {
                var raw = key.GetValue(name);
                var text = raw is string[] arr ? string.Join(" ; ", arr) : raw?.ToString() ?? "";
                ConsoleUi.Line(ConsoleColor.DarkGray, $"      {name,-20} = {text}");
            }
        }
        catch (Exception ex) { ConsoleUi.Line(ConsoleColor.DarkYellow, $"    registry read failed for {instanceId}: {ex.Message}"); }
    }

    private static void DumpDriver(string instanceId)
    {
        try
        {
            using var s = new ManagementObjectSearcher(
                "SELECT DeviceID, DriverVersion, DriverDate, DriverProviderName, InfName, IsSigned, DriverName FROM Win32_PnPSignedDriver");
            foreach (var obj in s.Get())
                using (obj)
                {
                    var did = obj["DeviceID"] as string;
                    if (did == null || !did.Equals(instanceId, StringComparison.OrdinalIgnoreCase)) continue;
                    ConsoleUi.Line(ConsoleColor.Gray, $"    device   : {did}");
                    ConsoleUi.Line(ConsoleColor.Gray, $"    driver   : {obj["DriverName"] ?? "?"}  v{obj["DriverVersion"] ?? "?"}  date {obj["DriverDate"] ?? "?"}");
                    ConsoleUi.Line(ConsoleColor.Gray, $"    provider : {obj["DriverProviderName"] ?? "?"}  inf: {obj["InfName"] ?? "?"}  signed: {obj["IsSigned"] ?? "?"}");
                    return;
                }
            ConsoleUi.Line(ConsoleColor.DarkGray, "    (no signed-driver record found for this instance)");
        }
        catch (Exception ex) { ConsoleUi.Line(ConsoleColor.DarkYellow, $"    driver query failed: {ex.Message}"); }
    }

    private static void GrepSetupApi(string vidpid, string instanceId)
    {
        int shown = 0;
        for (int gen = 0; gen < 3 && shown < 8; gen++)
        {
            var path = gen == 0 ? @"C:\Windows\INF\setupapi.dev.log" : $@"C:\Windows\INF\setupapi.dev.log.{gen:00}";
            if (!File.Exists(path)) continue;
            string[] lines;
            try { lines = File.ReadAllLines(path); }
            catch (Exception ex) { ConsoleUi.Line(ConsoleColor.DarkYellow, $"    {path}: {ex.Message}"); continue; }

            for (int i = 0; i < lines.Length && shown < 8; i++)
            {
                var l = lines[i];
                if (!(l.Contains(vidpid, StringComparison.OrdinalIgnoreCase) ||
                      l.Contains(instanceId, StringComparison.OrdinalIgnoreCase))) continue;
                ConsoleUi.Line(ConsoleColor.DarkGray, $"    {Path.GetFileName(path)} line {i + 1}:");
                for (int j = Math.Max(0, i - 2); j <= Math.Min(lines.Length - 1, i + 2); j++)
                    ConsoleUi.Line(ConsoleColor.Gray, $"      {lines[j].TrimEnd()}");
                shown++;
            }
        }
        if (shown == 0) ConsoleUi.Line(ConsoleColor.DarkGray, "    (no matches in setupapi logs)");
    }

    private static void DumpKernelPnpEvents(string vidpid, string instanceId)
    {
        try
        {
            var query = new EventLogQuery(
                "Microsoft-Windows-Kernel-PnP/Configuration",
                PathType.LogName,
                "*[System[(EventID=400) or (EventID=410) or (EventID=420)]]")
            { ReverseDirection = true };
            using var reader = new EventLogReader(query);

            int scanned = 0, hits = 0;
            while (scanned < 2000 && hits < 10)
            {
                using var rec = reader.ReadEvent();
                if (rec == null) break;
                scanned++;
                var msg = rec.FormatDescription() ?? "";
                if (!(msg.Contains(vidpid, StringComparison.OrdinalIgnoreCase) ||
                      msg.Contains(instanceId, StringComparison.OrdinalIgnoreCase))) continue;
                hits++;
                var shortMsg = msg.ReplaceLineEndings(" ").Trim();
                if (shortMsg.Length > 220) shortMsg = shortMsg[..220] + "...";
                ConsoleUi.Line(ConsoleColor.Gray, $"    {rec.TimeCreated?.ToString("yyyy-MM-dd HH:mm:ss") ?? "?"}  [{rec.Id}]  {shortMsg}");
            }
            if (hits == 0) ConsoleUi.Line(ConsoleColor.DarkGray, "    (no matching Kernel-PnP events in the most recent 2000)");
        }
        catch (UnauthorizedAccessException)
        {
            ConsoleUi.Line(ConsoleColor.DarkYellow, "    access denied - rerun from an elevated prompt to read this log");
        }
        catch (Exception ex)
        {
            ConsoleUi.Line(ConsoleColor.DarkYellow, $"    event log query failed: {ex.Message}");
        }
    }
}
