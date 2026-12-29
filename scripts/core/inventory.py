"""Step 1: Read-only Windows 10/11 system inventory (Desktop & Laptop: CPU, DDR4/5, Hybrid GPU, Battery)."""

from __future__ import annotations

from typing import Any

from .ps_runner import run_ps_json

INVENTORY_PS = r"""
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$os = Get-CimInstance Win32_OperatingSystem
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$uptimeDays = if ($os.LastBootUpTime) { [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 2) } else { 0 }

$cbsPend = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
$wuPend = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
$pfroRaw = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
$pfroList = @()
if ($pfroRaw) { $pfroList = @($pfroRaw | Where-Object { $_ }) }

$cpus = @(Get-CimInstance Win32_Processor | ForEach-Object {
    @{
        name = ($_.Name -as [string]).Trim()
        manufacturer = ($_.Manufacturer -as [string]).Trim()
        cores = $_.NumberOfCores
        logical_processors = $_.NumberOfLogicalProcessors
        max_clock_mhz = $_.MaxClockSpeed
        current_clock_mhz = $_.CurrentClockSpeed
        load_pct = $_.LoadPercentage
    }
})

$memTypeMap = @{ 20='DDR'; 21='DDR2'; 24='DDR3'; 26='DDR4'; 30='LPDDR4'; 34='DDR5'; 35='LPDDR5' }
$cs = Get-CimInstance Win32_ComputerSystem
$dimms = @(Get-CimInstance Win32_PhysicalMemory)
$installedBytes = ($dimms | Measure-Object -Property Capacity -Sum).Sum
$osVisibleBytes = [double]$cs.TotalPhysicalMemory
$hwReservedMB = if ($installedBytes -gt 0) { [math]::Round(($installedBytes - $osVisibleBytes) / 1MB, 1) } else { 0 }
$dimmList = @($dimms | ForEach-Object {
    $mt = [int]$_.SMBIOSMemoryType
    @{
        slot = $_.DeviceLocator
        capacity_gb = [math]::Round($_.Capacity / 1GB, 2)
        memory_type = if ($memTypeMap.ContainsKey($mt)) { $memTypeMap[$mt] } else { "Type_$mt" }
        speed_mhz = $_.Speed
        configured_mhz = $_.ConfiguredClockSpeed
        manufacturer = ($_.Manufacturer -as [string]).Trim()
        part_number = ($_.PartNumber -as [string]).Trim()
    }
})

$enclosure = Get-CimInstance Win32_SystemEnclosure -ErrorAction SilentlyContinue | Select-Object -First 1
$laptopTypes = @(8, 9, 10, 11, 14, 30, 31, 32)
$chassisTypes = if ($enclosure -and $enclosure.ChassisTypes) { @($enclosure.ChassisTypes) } else { @() }
$isLaptop = ($chassisTypes | Where-Object { $laptopTypes -contains [int]$_ }).Count -gt 0

$batList = @(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue)
$batteryInfo = $null
if ($batList.Count -gt 0) {
    $isLaptop = $true
    $b = $batList[0]
    $bStatic = Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData -ErrorAction SilentlyContinue | Select-Object -First 1
    $bFull = Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity -ErrorAction SilentlyContinue | Select-Object -First 1
    $bStatus = Get-CimInstance -Namespace root\wmi -ClassName BatteryStatus -ErrorAction SilentlyContinue | Select-Object -First 1
    $design = if ($bStatic) { [double]$bStatic.DesignedCapacity } else { 0 }
    $full = if ($bFull) { [double]$bFull.FullChargedCapacity } else { 0 }
    $wear = if ($design -gt 0 -and $full -gt 0) { [math]::Round((1.0 - ($full / $design)) * 100.0, 1) } else { $null }
    $batteryInfo = @{
        present = $true
        name = $b.Name
        charge_pct = $b.EstimatedChargeRemaining
        battery_status = $b.BatteryStatus
        ac_online = if ($bStatus) { [bool]$bStatus.PowerOnline } else { ($b.BatteryStatus -eq 2) }
        design_capacity_mwh = if ($design -gt 0) { [int]$design } else { $null }
        full_charged_mwh = if ($full -gt 0) { [int]$full } else { $null }
        wear_pct = $wear
    }
}

$board = Get-CimInstance Win32_BaseBoard
$bios = Get-CimInstance Win32_BIOS

$dispClassMap = @{}
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue |
    Where-Object { $_.PSChildName -match '^\d{4}$' } | ForEach-Object {
        $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        if ($p.DriverDesc) {
            $vramMb = if ($p.'HardwareInformation.qwMemorySize') { [math]::Round($p.'HardwareInformation.qwMemorySize' / 1MB, 0) } else { $null }
            $fs = if ($null -ne $p.FeatureScore) { ('0x{0:X}' -f $p.FeatureScore) } else { $null }
            $dispClassMap[$p.DriverDesc] = @{ vram_mb_64 = $vramMb; feature_score = $fs }
        }
    }

$gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object {
    $extra = if ($_.Name -and $dispClassMap.ContainsKey($_.Name)) { $dispClassMap[$_.Name] } else { @{} }
    @{
        name = $_.Name
        driver_version = $_.DriverVersion
        driver_date = if ($_.DriverDate) { $_.DriverDate.ToString('yyyy-MM-dd') } else { $null }
        status = $_.Status
        error_code = $_.ConfigManagerErrorCode
        resolution = if ($_.CurrentHorizontalResolution) { "$($_.CurrentHorizontalResolution)x$($_.CurrentVerticalResolution)@$($_.CurrentRefreshRate)Hz" } else { $null }
        vram_mb = if ($extra.vram_mb_64) { $extra.vram_mb_64 } else { [math]::Round($_.AdapterRAM / 1MB, 0) }
        feature_score = $extra.feature_score
        pnp_device_id = $_.PNPDeviceID
    }
})
$hasDiscrete = ($gpus | Where-Object { $_.pnp_device_id -match 'VEN_10DE' -or ($_.name -match 'RTX|GTX|Radeon RX') }).Count -gt 0
$hasIntegrated = ($gpus | Where-Object { ($_.pnp_device_id -match 'VEN_1002|VEN_8086') -and ($_.name -match 'Radeon\(TM\)|Radeon Graphics|Radeon 8\d0M|UHD|Iris|Arc') }).Count -gt 0

$vols = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
    $pct = if ($_.Size -gt 0) { [math]::Round(($_.FreeSpace / $_.Size) * 100, 1) } else { 0 }
    @{
        drive = $_.DeviceID
        label = $_.VolumeName
        fs = $_.FileSystem
        size_gb = [math]::Round($_.Size / 1GB, 1)
        free_gb = [math]::Round($_.FreeSpace / 1GB, 1)
        free_pct = $pct
    }
})

$powerScheme = (powercfg /getactivescheme 2>&1) -join ' '
$gd = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' -ErrorAction SilentlyContinue

$out = @{
    ok = $true
    is_admin = $isAdmin
    form_factor = if ($isLaptop) { 'laptop' } else { 'desktop' }
    system_model = "$($cs.Manufacturer) $($cs.Model)".Trim()
    battery = $batteryInfo
    os = @{
        caption = $os.Caption
        version = $os.Version
        display_version = $cv.DisplayVersion
        build = "$($cv.CurrentBuild).$($cv.UBR)"
        architecture = $os.OSArchitecture
        last_boot = if ($os.LastBootUpTime) { $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm:ss') } else { $null }
        uptime_days = $uptimeDays
    }
    reboot_pending = @{
        cbs = $cbsPend
        windows_update = $wuPend
        pending_file_rename_count = $pfroList.Count
        pending_file_rename_sample = @($pfroList | Select-Object -First 8)
    }
    cpu = $cpus
    ram = @{
        installed_gb = [math]::Round($installedBytes / 1GB, 2)
        os_visible_gb = [math]::Round($osVisibleBytes / 1GB, 2)
        free_gb = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
        hardware_reserved_mb = $hwReservedMB
        dimms = $dimmList
    }
    motherboard = @{
        manufacturer = ($board.Manufacturer -as [string]).Trim()
        product = ($board.Product -as [string]).Trim()
        bios_manufacturer = ($bios.Manufacturer -as [string]).Trim()
        bios_version = ($bios.SMBIOSBIOSVersion -as [string]).Trim()
        bios_date = if ($bios.ReleaseDate) { $bios.ReleaseDate.ToString('yyyy-MM-dd') } else { $null }
    }
    gpus = $gpus
    is_hybrid_gpu = ($hasDiscrete -and $hasIntegrated)
    graphics_drivers = @{
        hw_sch_mode = $gd.HwSchMode
        tdr_level = $gd.TdrLevel
        tdr_delay = $gd.TdrDelay
    }
    volumes = $vols
    active_power_scheme = $powerScheme.Trim()
    infra_blockers = @()
}
if (-not $isAdmin) {
    $out.infra_blockers += 'Not running elevated (Admin): some Event Logs, SMART, DISM, and WinRE checks may be restricted.'
}
$out | ConvertTo-Json -Depth 6 -Compress
"""


def collect_inventory(timeout: int = 35) -> dict[str, Any]:
    """Collect read-only Windows 10/11 hardware, OS, battery, hybrid GPU, and baseline status."""
    return run_ps_json(INVENTORY_PS, timeout=timeout)
