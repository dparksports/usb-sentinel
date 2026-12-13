# USB Sentinel

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-lightgrey)
![.NET](https://img.shields.io/badge/.NET-8.0-blueviolet)
![Mode](https://img.shields.io/badge/use-defensive%20security-3fb950)

A Windows console tool for **detecting, tracing, investigating and quarantining** BadUSB-style
devices — e.g. a mouse whose firmware re-enumerates as a keyboard, network adapter or
mass-storage device the moment it is plugged in.

<p align="center">
  <img src="docs/img/architecture.svg" alt="USB Sentinel architecture: device arrival feeds WMI watchers, the risk engine scores each device, and outcomes range from audit-only to auto-quarantine" width="820">
</p>

Written in C# (.NET 8, WMI-based). Runs unelevated for monitoring; quarantine and restore
require an Administrator prompt. Works on Windows 10 / 11.

## Workflow

<p align="center">
  <img src="docs/img/workflow.svg" alt="Five-step workflow: snapshot, monitor, investigate, quarantine, restore" width="820">
</p>

```powershell
cd usb-sentinel
dotnet build -c Release
.\bin\Release\net8.0-windows\usbsentinel.exe help

# 1. baseline the devices you trust (run once, review the file)
usbsentinel snapshot

# 2. guard the machine (elevated prompt enables enforcement)
usbsentinel monitor
usbsentinel monitor --auto-quarantine     # auto-disable + deny at score >= 75

# 3. when something looks wrong
usbsentinel investigate VID_xxxx&PID_yyyy

# 4. block it (preview first, then execute)
usbsentinel quarantine VID_xxxx&PID_yyyy --dry-run
usbsentinel quarantine VID_xxxx&PID_yyyy
usbsentinel restore VID_xxxx&PID_yyyy     # undo
```

## Detection model

Every USB/HID PnP entity is scored against a known-good baseline plus BadUSB heuristics:

<p align="center">
  <img src="docs/img/risk-model.svg" alt="Risk scoring bars for each factor and the info/suspicious/high/critical threshold band" width="820">
</p>

The strongest signal: a device that is **not** a keyboard but exposes a **keyboard-class HID
interface** under its VID/PID (+45, +30 more if it claims to be a mouse) — the signature of a
tainted mouse presenting injection-capable endpoints. The monitor also correlates sessions:
a VID/PID that re-appears with a *new* interface class mid-session is flagged CRITICAL
immediately (descriptor/role switching on re-plug).

## Commands

| Command | What it does |
|---|---|
| `list` | Score every present USB/HID PnP entity (`--min-score=N`, `--json`, `--verbose`) |
| `snapshot` | Write `baseline.json` from currently present devices (the known-good set) |
| `monitor` | Live WMI event watchers for arrivals / removals / status changes; startup sweep catches devices already plugged in |
| `investigate <id>` | Interfaces exposed, registry descriptors, signed driver, `setupapi.dev.log` history, Kernel-PnP events 400/410/420, risk verdict |
| `quarantine <id>` | `pnputil /disable-device` every instance + write Device Installation Restrictions deny policy |
| `restore <id\|--all>` | Reverse a quarantine (policy values removed, devices re-enabled) |
| `log [n]` | Tail the JSONL audit trail |

Targets accept any substring of an instance ID, or `VID_xxxx&PID_yyyy`.
Options: `--json`, `--verbose`, `--min-score=`, `--dry-run`, `--yes`, `--auto-quarantine[=N]`,
`--baseline=`, `--log=`, `--state=`.

## Quarantine mechanism

Two layers, both reversible via `restore` (state recorded in `quarantined.json`):

1. **Immediate**: `pnputil /disable-device <instance>` (PowerShell `Disable-PnpDevice` fallback)
   — the device stays plugged in but its driver is stopped.
2. **Persistent**: `HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions` —
   `DenyInstanceIDs` + `DenyDeviceIDs` (with `*Retroactive` flags). PnP then refuses any
   future install of that exact unit *and* of `USB\VID_xxxx&PID_yyyy` (every unit of that model),
   even if it spoofs a different serial.

In `monitor`, `--auto-quarantine[=N]` performs both automatically for non-baseline arrivals
scoring ≥ N (default 75). Preview with `--dry-run` first; it is aggressive by design.

## State files

Default location is next to the executable; override with `--baseline=`, `--log=`, `--state=`.

- `baseline.json` — known-good device set
- `usbsentinel-audit.jsonl` — append-only JSONL audit trail of every event and action
- `quarantined.json` — quarantine records for `restore`

## Limits (be honest about these)

- A perfect descriptor clone of a baseline device is indistinguishable at enumeration time —
  only behavior (HID reports) gives it away. Layer this tool with EDR and, if you need packet-level
  proof, USBPcap + Wireshark.
- WMI event polling (`WITHIN 2`) has ~2 s latency.
- `monitor --auto-quarantine` will also block *other physical units* of the same model
  (by design: the deny policy is written per VID/PID).
- The baseline is per machine; re-run `snapshot` when your device set legitimately changes.

## Hardening beyond this tool

For fleet-wide default-deny (allow-list instead of deny-list), use Group Policy / Intune
Device Installation Restrictions (`Prevent installation of devices not described by other
policy settings` + allow your hardware IDs), Microsoft Defender for Device Control, and
consider blocking RNDIS explicitly.

---

Copyright © 2026 Dan Park.
Released under the [Apache License 2.0](LICENSE).
Made with ❤️ in California.
