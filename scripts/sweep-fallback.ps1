# USB Sentinel - PowerShell fallback sweep.
# Used when the .NET runtime is unavailable in the execution context.
# Mirrors the C# RiskEngine scoring (minus composite-interface weighting).
# Detection and reporting only - never modifies devices or registry.

$ErrorActionPreference = 'Continue'
$toolDir = Split-Path -Parent $PSScriptRoot
$binDir  = Join-Path $toolDir 'bin\Release\net8.0-windows'
$baselinePath = Join-Path $binDir 'baseline.json'
$auditPath    = Join-Path $binDir 'usbsentinel-audit.jsonl'

# --- known-good baseline ---
$bl = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
if (Test-Path $baselinePath) {
    $bf = Get-Content $baselinePath -Raw | ConvertFrom-Json
    foreach ($e in $bf.Entries) {
        if ($e.VidPid)     { [void]$bl.Add($e.VidPid) }
        if ($e.InstanceId) { [void]$bl.Add($e.InstanceId) }
    }
}
Write-Output ("baseline: {0} entries" -f $bl.Count)

# --- present devices ---
$devices = @(Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'USB\*' -or $_.InstanceId -like 'HID\*' })

function Get-VidPid([string]$id) {
    if ($id -match '(?i)VID_([0-9A-F]{4})&PID_([0-9A-F]{4})') { return ("VID_{0}&PID_{1}" -f $Matches[1], $Matches[2]) }
    return ''
}

# VID/PIDs that expose a keyboard-class interface anywhere on the system
$kbVidPids = @{}
foreach ($d in ($devices | Where-Object { $_.Class -eq 'Keyboard' })) {
    $vp = Get-VidPid $d.InstanceId
    if ($vp) { $kbVidPids[$vp] = $true }
}

$rows = @()
foreach ($d in $devices) {
    $vp = Get-VidPid $d.InstanceId
    if (-not $vp) { continue }                    # root hubs, no VID
    if ($vp -match '^VID_0000&') { continue }     # software-provided virtual HID

    $score = 0; $reasons = @()
    $inBl = $bl.Contains($vp) -or $bl.Contains($d.InstanceId)
    if (-not $inBl) { $score += 25; $reasons += 'not in known-good baseline' }

    if ($kbVidPids.ContainsKey($vp) -and $d.Class -ne 'Keyboard') {
        $score += 45; $reasons += 'exposes a HID keyboard interface (keystroke-injection capable)'
        if ($d.Class -eq 'Mouse') { $score += 30; $reasons += 'mouse-class device also exposing keyboard (impersonation hallmark)' }
    }

    switch ($d.Class) {
        'USBSTOR'   { $score += 35; $reasons += 'USB mass-storage class' }
        'DiskDrive' { $score += 30; $reasons += 'disk drive attached via USB' }
        'WPD'       { $score += 20; $reasons += 'portable/removable storage (WPD)' }
        'Net'       { $score += 50; $reasons += 'USB network adapter' }
        'HIDClass'  { $score += 5 }
        'USBDevice' { $score += 5 }
    }
    if ($d.Status -ne 'OK') { $score += 10; $reasons += ("device status '{0}'" -f $d.Status) }

    if ($inBl) { $level = 'info' }
    else { $level = if ($score -ge 75) { 'CRITICAL' } elseif ($score -ge 40) { 'HIGH' } elseif ($score -ge 20) { 'SUSPICIOUS' } else { 'info' } }

    $rows += [pscustomobject]@{
        Score = $score; Level = $level; Baseline = $inBl; Class = $d.Class
        Status = $d.Status; VidPid = $vp; InstanceId = $d.InstanceId
        Name = $d.FriendlyName; Reasons = $reasons
    }
}

$flagged = @($rows | Where-Object { -not $_.Baseline -or $_.Score -ge 40 })
Write-Output ("SWEEP: {0} devices checked, {1} flagged" -f $rows.Count, $flagged.Count)
foreach ($r in $flagged) {
    Write-Output ("  [{0}] score={1} {2} {3} {4}" -f $r.Level, $r.Score, $r.Class, $r.VidPid, $r.Name)
    Write-Output ("      {0}" -f $r.InstanceId)
    foreach ($reason in $r.Reasons) { Write-Output ("      - {0}" -f $reason) }
}

Write-Output '--- audit tail (15) ---'
if (Test-Path $auditPath) {
    Get-Content $auditPath -Tail 15 | ForEach-Object {
        $j = $_ | ConvertFrom-Json
        Write-Output ("[{0}] {1,-8} score={2,-3} {3,-9} {4} {5}" -f $j.utc, $j.type, $j.score, $j.level, $j.vidpid, $j.action)
    }
}
