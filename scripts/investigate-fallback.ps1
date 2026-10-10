# USB Sentinel - PowerShell fallback investigation.
# Used when the .NET runtime is unavailable. Read-only.

param([Parameter(Mandatory = $true)][string]$Target)
$ErrorActionPreference = 'Continue'

$dev = @(Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like "*$Target*" })
if (-not $dev) { Write-Output "no present device matches $Target"; exit 1 }

Write-Output ("[1] matching present entities: {0}" -f $dev.Count)
foreach ($d in $dev) {
    Write-Output ("  {0,-10} {1,-6} {2}" -f $d.Class, $d.Status, $d.InstanceId)
}

Write-Output '[2] registry descriptors'
foreach ($d in ($dev | Select-Object -First 4)) {
    $k = Get-ItemProperty -Path ("HKLM:\SYSTEM\CurrentControlSet\Enum\" + $d.InstanceId) -ErrorAction SilentlyContinue
    if ($k) {
        Write-Output ("  {0}" -f $d.InstanceId)
        Write-Output ("    DeviceDesc : {0}" -f $k.DeviceDesc)
        Write-Output ("    Mfg        : {0}" -f $k.Mfg)
        Write-Output ("    Service    : {0}" -f $k.Service)
        Write-Output ("    HardwareID : {0}" -f ($k.HardwareID -join ' ; '))
    }
}

Write-Output '[3] signed driver'
Get-CimInstance Win32_PnPSignedDriver |
    Where-Object { $_.DeviceID -like "*$Target*" } |
    Select-Object -First 4 |
    ForEach-Object {
        Write-Output ("  {0} | v{1} | {2} | inf:{3} | signed:{4}" -f $_.DeviceName, $_.DriverVersion, $_.DriverProviderName, $_.InfName, $_.IsSigned)
    }

Write-Output '[4] Kernel-PnP events (exact arrival/config times)'
try {
    Get-WinEvent -LogName 'Microsoft-Windows-Kernel-PnP/Configuration' -MaxEvents 400 -ErrorAction Stop |
        Where-Object { $_.Message -match [regex]::Escape($Target) } |
        Select-Object -First 8 |
        ForEach-Object {
            $m = ($_.Message -replace "\r?\n", ' ')
            if ($m.Length -gt 190) { $m = $m.Substring(0, 190) + '...' }
            Write-Output ("  {0} [{1}] {2}" -f $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'), $_.Id, $m)
        }
} catch { Write-Output ("  event log: {0}" -f $_.Exception.Message) }
