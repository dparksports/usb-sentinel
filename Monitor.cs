using System.Management;

namespace UsbSentinel;

public static class MonitorCommand
{
    public static int Run(Opts o)
    {
        var baseline = BaselineStore.Load(o.BaselinePath);
        var audit = new AuditLog(o.LogPath);
        var tracker = new SessionTracker();

        ConsoleUi.Line(ConsoleColor.White, "USB Sentinel - live monitor (Ctrl+C to stop)");
        ConsoleUi.Line(ConsoleColor.DarkGray, $"  baseline : {o.BaselinePath} ({(baseline.Count > 0 ? $"{baseline.Count} entries" : "EMPTY - run 'usbsentinel snapshot' first, or every device will look unknown")})");
        ConsoleUi.Line(ConsoleColor.DarkGray, $"  audit log: {o.LogPath}");
        ConsoleUi.Line(ConsoleColor.DarkGray, $"  admin    : {(DeviceQuery.IsAdministrator() ? "yes" : "no - auto-quarantine can only report")}");
        if (o.AutoQuarantine)
            ConsoleUi.Line(ConsoleColor.Yellow, $"  auto-quarantine ARMED for non-baseline arrivals scoring >= {o.AutoQuarantineThreshold}");
        ConsoleUi.Rule();

        // Startup sweep - catches devices already plugged in before the monitor started.
        var present = DeviceQuery.EnumeratePnpDevices();
        int flagged = 0;
        foreach (var d in present)
            if (Emit(d, "present", RiskEngine.Assess(d, present, baseline), audit, o)) flagged++;
        ConsoleUi.Line(ConsoleColor.Gray, $"startup sweep: {flagged} of {present.Count} entities flagged (quiet devices are audit-logged only)");
        ConsoleUi.Rule();

        using var quit = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; quit.Cancel(); };

        var wqls = new (string Kind, string Wql)[]
        {
            ("ARRIVAL", "SELECT * FROM __InstanceCreationEvent WITHIN 2 WHERE TargetInstance ISA 'Win32_PnPEntity'"),
            ("REMOVAL", "SELECT * FROM __InstanceDeletionEvent WITHIN 2 WHERE TargetInstance ISA 'Win32_PnPEntity'"),
            ("STATUS",  "SELECT * FROM __InstanceModificationEvent WITHIN 2 WHERE TargetInstance ISA 'Win32_PnPEntity'"),
        };

        var watchers = new List<ManagementEventWatcher>();
        foreach (var (kind, wql) in wqls)
        {
            var watcher = new ManagementEventWatcher(new ManagementScope("root\\CIMV2"), new WqlEventQuery(wql));
            watcher.EventArrived += (_, ea) =>
            {
                try { HandleEvent(kind, ea, baseline, tracker, audit, o); }
                catch (Exception ex) { ConsoleUi.Line(ConsoleColor.DarkRed, $"watcher error ({kind}): {ex.Message}"); }
            };
            watcher.Start();
            watchers.Add(watcher);
        }

        try { Task.WaitAny(Task.Delay(Timeout.Infinite, quit.Token)); }
        finally
        {
            foreach (var w in watchers)
            {
                try { w.Stop(); w.Dispose(); }
                catch { /* best effort */ }
            }
            ConsoleUi.Line(ConsoleColor.Gray, "monitor stopped.");
        }
        return 0;
    }

    private static void HandleEvent(string kind, EventArrivedEventArgs ea, HashSet<string> baseline,
        SessionTracker tracker, AuditLog audit, Opts o)
    {
        if (kind == "REMOVAL")
        {
            var t = (ManagementBaseObject)ea.NewEvent["TargetInstance"];
            var id = t["DeviceID"] as string ?? "";
            if (!IsUsbOrHid(id)) return;
            var ghost = new UsbDevice { InstanceId = id };
            (ghost.Vid, ghost.Pid, ghost.Mi, ghost.Serial) = DeviceIdParser.Parse(id);
            Emit(ghost, "REMOVAL", null, audit, o);
            return;
        }

        if (kind == "STATUS")
        {
            var prev = (ManagementBaseObject)ea.NewEvent["PreviousInstance"];
            var next = (ManagementBaseObject)ea.NewEvent["TargetInstance"];
            var id = next["DeviceID"] as string ?? "";
            if (!IsUsbOrHid(id)) return;
            var s1 = prev["Status"] as string ?? "";
            var s2 = next["Status"] as string ?? "";
            var e1 = (prev["ConfigManagerErrorCode"] as uint?) ?? 0;
            var e2 = (next["ConfigManagerErrorCode"] as uint?) ?? 0;
            if (s1.Equals(s2, StringComparison.OrdinalIgnoreCase) && e1 == e2) return;

            var snap = DeviceQuery.EnumeratePnpDevices();
            var live = snap.FirstOrDefault(d => d.InstanceId.Equals(id, StringComparison.OrdinalIgnoreCase));
            if (live == null) return;
            var a = RiskEngine.Assess(live, snap, baseline);
            Emit(live, $"STATUS {s1}->{s2}", a, audit, o);
            return;
        }

        // ARRIVAL: re-enumerate the live entity for full properties, then score it.
        var tA = (ManagementBaseObject)ea.NewEvent["TargetInstance"];
        var deviceId = tA["DeviceID"] as string ?? "";
        if (!IsUsbOrHid(deviceId)) return;

        var snapshot = DeviceQuery.EnumeratePnpDevices();
        var arrived = snapshot.FirstOrDefault(d => d.InstanceId.Equals(deviceId, StringComparison.OrdinalIgnoreCase))
                      ?? DeviceQuery.FromManagementObject(tA);
        if (arrived == null) return;

        var assessment = RiskEngine.Assess(arrived, snapshot, baseline);
        var reenum = tracker.CheckReenumeration(arrived);
        if (reenum != null)
        {
            assessment.Score += 60;
            assessment.Reasons.Add(reenum);
            assessment.Level = RiskLevel.Critical;
        }
        Emit(arrived, "ARRIVAL", assessment, audit, o);

        if (o.AutoQuarantine && assessment.Score >= o.AutoQuarantineThreshold && !assessment.BaselineMatch)
        {
            ConsoleUi.Line(ConsoleColor.Red, $"  !! auto-quarantine triggered (score {assessment.Score} >= {o.AutoQuarantineThreshold})");
            if (!DeviceQuery.IsAdministrator())
            {
                ConsoleUi.Line(ConsoleColor.Red, "  !! not elevated - cannot disable device or write policy. Rerun monitor as Administrator.");
                audit.Append(new AuditEvent
                {
                    Type = "quarantine",
                    InstanceId = arrived.InstanceId,
                    VidPid = arrived.VidPid,
                    Name = arrived.DisplayName,
                    Score = assessment.Score,
                    Level = assessment.LevelTag,
                    Reasons = assessment.Reasons.ToArray(),
                    Action = "auto-quarantine SKIPPED (not elevated)",
                });
                return;
            }
            QuarantineEngine.Execute(audit, o, arrived.VidPid, new List<string> { arrived.InstanceId }, auto: true);
        }
    }

    private static bool IsUsbOrHid(string id) =>
        id.StartsWith("USB\\", StringComparison.OrdinalIgnoreCase) ||
        id.StartsWith("HID\\", StringComparison.OrdinalIgnoreCase);

    /// Returns true if the event was displayed (vs. silently audit-logged).
    internal static bool Emit(UsbDevice d, string kind, Assessment? a, AuditLog audit, Opts o)
    {
        if (kind == "REMOVAL")
        {
            var stampR = DateTime.Now.ToString("HH:mm:ss");
            ConsoleUi.Line(ConsoleColor.DarkGray, $"[{stampR}] REMOVAL  {d.InstanceId}");
            audit.Append(new AuditEvent { Type = "removal", InstanceId = d.InstanceId, VidPid = d.VidPid });
            return true;
        }

        a ??= new Assessment();
        var type = kind.Split(' ')[0].ToLowerInvariant();
        var show = kind != "present" || !a.BaselineMatch || o.Verbose;
        if (show)
        {
            var stamp = DateTime.Now.ToString("HH:mm:ss");
            var color = ConsoleUi.ColorFor(a.Level);
            ConsoleUi.Write(color, $"[{stamp}] {kind,-15} ");
            ConsoleUi.Write(color, $"[{a.LevelTag,-9}] ");
            Console.WriteLine($"{d.DisplayName}  ({d.Class}, {d.VidPid})");
            ConsoleUi.Line(color, $"                      {d.InstanceId}");
            foreach (var r in a.Reasons) ConsoleUi.Line(color, $"                      - {r}");
        }
        audit.Append(new AuditEvent
        {
            Type = type,
            InstanceId = d.InstanceId,
            VidPid = d.VidPid,
            Name = d.DisplayName,
            Class = d.Class,
            Score = a.Score,
            Level = a.LevelTag,
            Reasons = a.Reasons.ToArray(),
            Action = a.Score >= 40 ? "flagged" : "",
        });
        return show;
    }
}
