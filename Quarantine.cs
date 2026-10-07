using System.Diagnostics;
using Microsoft.Win32;

namespace UsbSentinel;

/// <summary>
/// Quarantine = (1) disable every present instance of the hardware, (2) write Windows
/// Device Installation Restrictions policy so PnP refuses any future install of that
/// hardware ID / instance ID. Everything is recorded so 'restore' can undo it.
/// </summary>
public static class QuarantineEngine
{
    private const string RestrictionsKey = @"SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions";

    // ------------------------------------------------------------- commands

    public static int QuarantineCommand(Opts o)
    {
        if (string.IsNullOrWhiteSpace(o.Target))
        {
            ConsoleUi.Line(ConsoleColor.Yellow, "usage: usbsentinel quarantine <VID_xxxx&PID_yyyy | instance-id> [--dry-run] [--yes]");
            return 2;
        }

        var (vidpid, instanceIds) = Resolve(o.Target);
        if (vidpid.Length == 0)
        {
            ConsoleUi.Line(ConsoleColor.Red, $"no present device matches '{o.Target}'. To block an absent device by hardware ID anyway, pass an explicit VID_xxxx&PID_yyyy.");
            return 1;
        }
        return Execute(new AuditLog(o.LogPath), o, vidpid, instanceIds, auto: false);
    }

    public static int RestoreCommand(Opts o)
    {
        var state = LoadState(o.QuarantineStatePath);
        if (state.Entries.Count == 0) { ConsoleUi.Line(ConsoleColor.Yellow, "nothing quarantined by this tool (state file empty)."); return 1; }

        List<Record> selected;
        if (o.All)
            selected = state.Entries;
        else if (!string.IsNullOrWhiteSpace(o.Target))
        {
            var needle = o.Target.Trim();
            selected = state.Entries.Where(e =>
                    e.VidPid.Equals(needle, StringComparison.OrdinalIgnoreCase) ||
                    e.VidPid.Contains(needle, StringComparison.OrdinalIgnoreCase) ||
                    e.InstanceIds.Any(i => i.Contains(needle, StringComparison.OrdinalIgnoreCase)))
                .ToList();
        }
        else
        {
            ConsoleUi.Line(ConsoleColor.Yellow, "usage: usbsentinel restore <VID_xxxx&PID_yyyy> | --all");
            return 2;
        }
        if (selected.Count == 0) { ConsoleUi.Line(ConsoleColor.Red, "no quarantine record matches that target."); return 1; }
        if (!DeviceQuery.IsAdministrator()) { ConsoleUi.Line(ConsoleColor.Red, "error: restore requires an elevated (Administrator) prompt."); return 3; }

        var audit = new AuditLog(o.LogPath);
        using (var restrictions = Registry.LocalMachine.CreateSubKey(RestrictionsKey, true))
        {
            using (var instSub = restrictions.CreateSubKey("DenyInstanceIDs", true))
            {
                foreach (var e in selected)
                    foreach (var v in e.DenyInstanceValueNames)
                        instSub.DeleteValue(v, throwOnMissingValue: false);
                if (instSub.GetValueNames().Length == 0)
                    restrictions.SetValue("DenyInstanceIDs", 0, RegistryValueKind.DWord);
            }
            using (var devSub = restrictions.CreateSubKey("DenyDeviceIDs", true))
            {
                foreach (var e in selected)
                    foreach (var v in e.DenyDeviceValueNames)
                        devSub.DeleteValue(v, throwOnMissingValue: false);
                if (devSub.GetValueNames().Length == 0)
                    restrictions.SetValue("DenyDeviceIDs", 0, RegistryValueKind.DWord);
            }
        }

        foreach (var e in selected)
            foreach (var id in e.InstanceIds)
            {
                RunPnputil($"/enable-device \"{id}\"");
                audit.Append(new AuditEvent { Type = "restore", InstanceId = id, VidPid = e.VidPid, Action = "device re-enabled + deny policy removed" });
            }

        state.Entries.RemoveAll(e => selected.Contains(e));
        File.WriteAllText(o.QuarantineStatePath, System.Text.Json.JsonSerializer.Serialize(state));
        ConsoleUi.Line(ConsoleColor.Green, $"restored {selected.Count} record(s); devices re-enabled and policy values removed.");
        return 0;
    }

    // ------------------------------------------------------------- core

    public static int Execute(AuditLog audit, Opts o, string vidpid, List<string> instanceIds, bool auto)
    {
        ConsoleUi.Line(ConsoleColor.White, $"quarantine plan for {vidpid}");
        ConsoleUi.Line(ConsoleColor.Gray, "  device instances to disable:");
        foreach (var id in instanceIds) ConsoleUi.Line(ConsoleColor.Gray, $"    {id}");
        if (instanceIds.Count == 0) ConsoleUi.Line(ConsoleColor.DarkGray, "    (none present - policy-only block)");
        ConsoleUi.Line(ConsoleColor.Gray, "  policy writes (Device Installation Restrictions):");
        ConsoleUi.Line(ConsoleColor.Gray, $"    HKLM\\{RestrictionsKey}");
        ConsoleUi.Line(ConsoleColor.Gray, $"      DenyInstanceIDs=1 (+Retroactive) values: {string.Join(", ", instanceIds)}");
        ConsoleUi.Line(ConsoleColor.Gray, $"      DenyDeviceIDs=1   (+Retroactive) value : USB\\{vidpid}   <- blocks every unit of this model");
        ConsoleUi.Line(ConsoleColor.DarkGray, "  effect: PnP refuses future installs of this hardware; present instances are disabled.");

        if (o.DryRun) { ConsoleUi.Line(ConsoleColor.Yellow, "dry-run: no changes made."); return 0; }
        if (!DeviceQuery.IsAdministrator())
        {
            ConsoleUi.Line(ConsoleColor.Red, "error: quarantine requires an elevated (Administrator) prompt.");
            return 3;
        }
        if (!auto && !o.Yes)
        {
            Console.Write("type YES to confirm quarantine: ");
            var answer = Console.ReadLine();
            if (!string.Equals(answer?.Trim(), "YES", StringComparison.Ordinal))
            {
                ConsoleUi.Line(ConsoleColor.Yellow, "aborted.");
                audit.Append(new AuditEvent { Type = "quarantine", VidPid = vidpid, Action = "aborted by user" });
                return 2;
            }
        }

        int disabled = 0;
        foreach (var id in instanceIds)
        {
            var ok = RunPnputil($"/disable-device \"{id}\"");
            if (!ok) ok = DisableViaPowerShell(id);
            if (ok) disabled++;
            audit.Append(new AuditEvent
            {
                Type = "quarantine",
                InstanceId = id,
                VidPid = vidpid,
                Action = ok ? "device disabled" : "disable FAILED",
            });
        }

        var (instValues, devValues) = WriteDenyPolicy(vidpid, instanceIds);
        SaveState(o.QuarantineStatePath, vidpid, instanceIds, instValues, devValues);
        audit.Append(new AuditEvent
        {
            Type = "quarantine",
            VidPid = vidpid,
            Action = $"deny policy written (instance values [{string.Join(",", instValues)}], device values [{string.Join(",", devValues)}])",
        });

        ConsoleUi.Line(ConsoleColor.Green, $"quarantined {vidpid}: {disabled}/{instanceIds.Count} instance(s) disabled, deny policy written.");
        ConsoleUi.Line(ConsoleColor.Gray, $"undo: usbsentinel restore {vidpid}");
        return 0;
    }

    private static (string vidpid, List<string> instanceIds) Resolve(string target)
    {
        var all = DeviceQuery.EnumeratePnpDevices();
        var matches = all.Where(d => d.InstanceId.Contains(target, StringComparison.OrdinalIgnoreCase)
                                  || (d.VidPid.Length > 0 && d.VidPid.Contains(target, StringComparison.OrdinalIgnoreCase)))
                         .ToList();
        if (matches.Count > 0)
        {
            var vidpid = matches[0].VidPid;
            var ids = all.Where(d => d.VidPid.Equals(vidpid, StringComparison.OrdinalIgnoreCase))
                         .Select(d => d.InstanceId)
                         .ToList();
            return (vidpid, ids);
        }
        // Device not present: accept a bare hardware ID for a policy-only block.
        var up = target.ToUpperInvariant();
        if (up.StartsWith("USB\\")) up = up[4..];
        if (up.StartsWith("VID_") && up.Contains("&PID_"))
            return (up, new List<string>());
        return ("", new List<string>());
    }

    private static (List<string> instValues, List<string> devValues) WriteDenyPolicy(string vidpid, List<string> instanceIds)
    {
        var instValues = new List<string>();
        var devValues = new List<string>();
        using (var restrictions = Registry.LocalMachine.CreateSubKey(RestrictionsKey, true))
        {
            restrictions.SetValue("DenyInstanceIDs", 1, RegistryValueKind.DWord);
            restrictions.SetValue("DenyInstanceIDsRetroactive", 1, RegistryValueKind.DWord);
            restrictions.SetValue("DenyDeviceIDs", 1, RegistryValueKind.DWord);
            restrictions.SetValue("DenyDeviceIDsRetroactive", 1, RegistryValueKind.DWord);

            using (var sub = restrictions.CreateSubKey("DenyInstanceIDs", true))
                foreach (var id in instanceIds)
                {
                    var name = NextValueName(sub);
                    sub.SetValue(name, id, RegistryValueKind.String);
                    instValues.Add(name);
                }
            using (var sub = restrictions.CreateSubKey("DenyDeviceIDs", true))
            {
                var name = NextValueName(sub);
                sub.SetValue(name, $"USB\\{vidpid}", RegistryValueKind.String);
                devValues.Add(name);
            }
        }
        return (instValues, devValues);
    }

    private static string NextValueName(RegistryKey key)
    {
        int max = 0;
        foreach (var n in key.GetValueNames())
            if (int.TryParse(n, out var v) && v > max) max = v;
        return (max + 1).ToString();
    }

    // ------------------------------------------------------------- state

    private sealed class QuarantineState { public List<Record> Entries { get; set; } = new(); }
    private sealed class Record
    {
        public string AddedUtc { get; set; } = "";
        public string VidPid { get; set; } = "";
        public List<string> InstanceIds { get; set; } = new();
        public List<string> DenyInstanceValueNames { get; set; } = new();
        public List<string> DenyDeviceValueNames { get; set; } = new();
    }

    private static QuarantineState LoadState(string path) =>
        File.Exists(path)
            ? System.Text.Json.JsonSerializer.Deserialize<QuarantineState>(File.ReadAllText(path)) ?? new QuarantineState()
            : new QuarantineState();

    private static void SaveState(string path, string vidpid, List<string> ids, List<string> instValues, List<string> devValues)
    {
        var state = LoadState(path);
        state.Entries.Add(new Record
        {
            AddedUtc = DateTime.UtcNow.ToString("o"),
            VidPid = vidpid,
            InstanceIds = ids,
            DenyInstanceValueNames = instValues,
            DenyDeviceValueNames = devValues,
        });
        File.WriteAllText(path, System.Text.Json.JsonSerializer.Serialize(state, new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
    }

    // ------------------------------------------------------------- process helpers

    private static bool RunPnputil(string arguments)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "pnputil.exe",
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var p = Process.Start(psi)!;
            var so = p.StandardOutput.ReadToEnd();
            var se = p.StandardError.ReadToEnd();
            p.WaitForExit(15000);
            if (p.ExitCode != 0)
            {
                ConsoleUi.Line(ConsoleColor.DarkYellow, $"    pnputil {arguments} -> exit {p.ExitCode}: {((se + " " + so).Trim())}");
                return false;
            }
            return true;
        }
        catch (Exception ex)
        {
            ConsoleUi.Line(ConsoleColor.DarkYellow, $"    pnputil failed: {ex.Message}");
            return false;
        }
    }

    private static bool DisableViaPowerShell(string instanceId)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -Command \"Disable-PnpDevice -InstanceId '{instanceId}' -Confirm:$false -ErrorAction Stop\"",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var p = Process.Start(psi)!;
            p.WaitForExit(30000);
            return p.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }
}
