"""Step 2 & 3: Read-only Event Logs, BSOD/Dumps, Services, Integrity, Scheduler, WMI."""

from __future__ import annotations

from typing import Any

from .ps_runner import run_ps_json


def _build_events_services_ps(days: int, max_groups: int, include_dism: bool) -> str:
    dism_flag = "$true" if include_dism else "$false"
    return rf"""
$days = {int(days)}
$maxGroups = {int(max_groups)}
$includeDism = {dism_flag}
$since = (Get-Date).AddDays(-$days)
$blockers = @()

function Trunc([string]$s, [int]$n = 200) {{
    if (-not $s) {{ return '' }}
    $c = ($s -replace '\r?\n', ' ').Trim()
    if ($c.Length -gt $n) {{ return $c.Substring(0, $n) + '...' }}
    return $c
}}

$logNames = @(
    'System',
    'Application',
    'Microsoft-Windows-Kernel-PnP/Configuration',
    'Microsoft-Windows-WHEA-Logger/Operational',
    'Microsoft-Windows-Kernel-Power/Thermal-Operational',
    'Microsoft-Windows-Diagnostics-Performance/Operational'
)

$logSummaries = @{{}}
foreach ($ln in $logNames) {{
    try {{
        $ev = @(Get-WinEvent -FilterHashtable @{{LogName=$ln; Level=@(1,2); StartTime=$since}} -ErrorAction Stop)
        $grps = @($ev | Group-Object ProviderName, Id, LevelDisplayName | Sort-Object Count -Descending | Select-Object -First $maxGroups | ForEach-Object {{
            $s = $_.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
            @{{
                count = $_.Count
                level = $s.LevelDisplayName
                provider = $s.ProviderName
                id = $s.Id
                last_time = $s.TimeCreated.ToString('yyyy-MM-dd HH:mm')
                sample = Trunc $s.Message 200
            }}
        }})
        $logSummaries[$ln] = @{{ total_level_1_2 = $ev.Count; top_groups = $grps }}
    }} catch {{
        $msg = $_.Exception.Message
        if ($msg -match 'No events were found') {{
            $logSummaries[$ln] = @{{ total_level_1_2 = 0; top_groups = @() }}
        }} else {{
            $logSummaries[$ln] = @{{ total_level_1_2 = $null; error = $msg }}
            $blockers += "EventLog [$ln]: $msg"
        }}
    }}
}}

# Fallback WHEA check in System log (Windows 10 lacks WHEA Operational channel)
$wheaSysCount = 0
try {{
    $wheaEv = @(Get-WinEvent -FilterHashtable @{{LogName='System'; ProviderName='Microsoft-Windows-WHEA-Logger'; StartTime=$since}} -ErrorAction Stop)
    $wheaSysCount = $wheaEv.Count
}} catch {{ $wheaSysCount = 0 }}

# Repeated warnings (Level 3, >=3x) in System & Application
$warnings = @{{}}
foreach ($ln in @('System','Application')) {{
    try {{
        $ev3 = @(Get-WinEvent -FilterHashtable @{{LogName=$ln; Level=3; StartTime=$since}} -ErrorAction Stop)
        $g3 = @($ev3 | Group-Object ProviderName, Id | Where-Object {{ $_.Count -ge 3 }} | Sort-Object Count -Descending | Select-Object -First 12 | ForEach-Object {{
            $s = $_.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
            @{{
                count = $_.Count
                provider = $s.ProviderName
                id = $s.Id
                last_time = $s.TimeCreated.ToString('yyyy-MM-dd HH:mm')
                sample = Trunc $s.Message 180
            }}
        }})
        $warnings[$ln] = @{{ total_level_3 = $ev3.Count; repeated = $g3 }}
    }} catch {{
        $warnings[$ln] = @{{ total_level_3 = 0; repeated = @() }}
    }}
}}

# Kernel-Power 41 details & specific critical graphics/storage/bugcheck events
$kp41 = @()
try {{
    $kpEv = @(Get-WinEvent -FilterHashtable @{{LogName='System'; ProviderName='Microsoft-Windows-Kernel-Power'; Id=41; StartTime=(Get-Date).AddDays(-30)}} -MaxEvents 10 -ErrorAction Stop)
    foreach ($e in $kpEv) {{
        $xml = [xml]$e.ToXml()
        $d = @{{}}
        foreach ($node in $xml.Event.EventData.Data) {{ $d[$node.Name] = $node.'#text' }}
        $kp41 += @{{
            time = $e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            bugcheck_code = $d['BugcheckCode']
            sleep_in_progress = $d['SleepInProgress']
            power_btn_ts = $d['PowerButtonTimestamp']
        }}
    }}
}} catch {{}}

$gfxStorProviders = @('Display','nvlddmkm','amdkmdag','igfx','dxgkrnl','Disk','disk','ntfs','Ntfs','Microsoft-Windows-Ntfs','stornvme','storahci','volmgr','BugCheck')
$gfxStor = @()
try {{
    $spec = @(Get-WinEvent -FilterHashtable @{{LogName='System'; Level=@(1,2,3); StartTime=$since}} -ErrorAction Stop | Where-Object {{
        ($gfxStorProviders -contains $_.ProviderName) -or ($_.Id -in @(4101, 1001, 129, 153, 7, 51, 55, 137, 140))
    }})
    $gfxStor = @($spec | Group-Object ProviderName, Id, LevelDisplayName | Sort-Object Count -Descending | Select-Object -First 15 | ForEach-Object {{
        $s = $_.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
        @{{
            count = $_.Count
            level = $s.LevelDisplayName
            provider = $s.ProviderName
            id = $s.Id
            last_time = $s.TimeCreated.ToString('yyyy-MM-dd HH:mm')
            sample = Trunc $s.Message 180
        }}
    }})
}} catch {{}}

# CrashControl, Minidumps, Reliability, WER
$cc = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' -ErrorAction SilentlyContinue
$minidumps = @()
if (Test-Path 'C:\Windows\Minidump') {{
    $minidumps = @(Get-ChildItem 'C:\Windows\Minidump' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 10 | ForEach-Object {{
        @{{ name = $_.Name; size_kb = [math]::Round($_.Length / 1KB, 1); modified = $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm') }}
    }})
}}
$memDmp = if (Test-Path 'C:\Windows\MEMORY.DMP') {{
    $fi = Get-Item 'C:\Windows\MEMORY.DMP' -ErrorAction SilentlyContinue
    @{{ exists = $true; size_mb = [math]::Round($fi.Length / 1MB, 1); modified = $fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm') }}
}} else {{ @{{ exists = $false }} }}

$stab = Get-CimInstance Win32_ReliabilityStabilityMetrics -ErrorAction SilentlyContinue | Sort-Object TimeGenerated -Descending | Select-Object -First 1
$werCount = if (Test-Path 'C:\ProgramData\Microsoft\Windows\WER\ReportArchive') {{
    @(Get-ChildItem 'C:\ProgramData\Microsoft\Windows\WER\ReportArchive' -ErrorAction SilentlyContinue).Count
}} else {{ 0 }}

# Services: Auto+Stopped (annotated with Delayed/Trigger) & Pending
$svcCim = @(Get-CimInstance Win32_Service)
$autoStopped = @($svcCim | Where-Object {{ $_.StartMode -eq 'Auto' -and $_.State -eq 'Stopped' }} | ForEach-Object {{
    $rp = "HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Name)"
    $delayed = (Get-ItemProperty $rp -Name DelayedAutostart -ErrorAction SilentlyContinue).DelayedAutostart
    $hasTrig = Test-Path "$rp\TriggerInfo"
    @{{
        name = $_.Name
        display_name = $_.DisplayName
        delayed_autostart = ($delayed -eq 1)
        trigger_start = $hasTrig
        exit_code = $_.ExitCode
    }}
}})
$pendingSvcs = @($svcCim | Where-Object {{ $_.State -like '*Pending*' }} | ForEach-Object {{
    @{{ name = $_.Name; state = $_.State; start_mode = $_.StartMode }}
}})

# SCM errors (14d)
$scmErrors = @()
try {{
    $scm = @(Get-WinEvent -FilterHashtable @{{LogName='System'; ProviderName='Service Control Manager'; Level=@(1,2); StartTime=$since}} -ErrorAction Stop)
    $scmErrors = @($scm | Group-Object Id, Message | Sort-Object Count -Descending | Select-Object -First 12 | ForEach-Object {{
        $s = $_.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
        @{{ count = $_.Count; id = $s.Id; last_time = $s.TimeCreated.ToString('yyyy-MM-dd HH:mm'); sample = Trunc $s.Message 200 }}
    }})
}} catch {{}}

# Integrity: DISM CheckHealth, WMI verifyrepository, WinRE
$dismStatus = 'skipped'
if ($includeDism) {{
    $dOut = (dism.exe /online /cleanup-image /checkhealth 2>&1) -join ' '
    $dismStatus = if ($LASTEXITCODE -eq 0) {{ 'healthy' }} else {{ "error_rc_$($LASTEXITCODE): $(Trunc $dOut 180)" }}
}}
$wmiOut = ((winmgmt.exe /verifyrepository 2>&1) -join ' ').Trim()
$winreOut = ((reagentc.exe /info 2>&1) -join ' ')
$winreStatus = if ($winreOut -match 'Enabled') {{ 'Enabled' }} elseif ($winreOut -match 'Disabled') {{ 'Disabled' }} else {{ 'Unknown' }}

# Scheduled tasks with non-zero LastTaskResult
$badTasks = @()
$tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {{ $_.State -ne 'Disabled' }})
foreach ($t in $tasks) {{
    $info = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue
    if ($info -and $info.LastTaskResult -notin @(0, 267009, 267011, 267014) -and $info.LastRunTime -gt (Get-Date '2000-01-01')) {{
        $badTasks += @{{
            task = "$($t.TaskPath)$($t.TaskName)"
            last_run = $info.LastRunTime.ToString('yyyy-MM-dd HH:mm')
            result_hex = ('0x{{0:X8}}' -f ($info.LastTaskResult -band 0xFFFFFFFF))
            missed_runs = $info.NumberOfMissedRuns
        }}
    }}
}}
$badTasks = @($badTasks | Sort-Object last_run -Descending | Select-Object -First 20)

@{{
    ok = $true
    window_days = $days
    event_logs = $logSummaries
    whea_system_events = $wheaSysCount
    repeated_warnings = $warnings
    kernel_power_41_30d = $kp41
    graphics_storage_events = $gfxStor
    crash_control = @{{
        crash_dump_enabled = $cc.CrashDumpEnabled
        auto_reboot = $cc.AutoReboot
        minidump_dir = $cc.MinidumpDir
        minidumps = $minidumps
        memory_dmp = $memDmp
    }}
    reliability = @{{
        stability_index = if ($stab) {{ $stab.SystemStabilityIndex }} else {{ $null }}
        wer_archive_count = $werCount
    }}
    services = @{{
        auto_stopped = $autoStopped
        pending = $pendingSvcs
        scm_errors_14d = $scmErrors
    }}
    integrity = @{{
        dism_checkhealth = $dismStatus
        wmi_repository = $wmiOut
        winre_status = $winreStatus
    }}
    failed_scheduled_tasks = $badTasks
    infra_blockers = $blockers
}} | ConvertTo-Json -Depth 6 -Compress
"""


def collect_events_services(
    days: int = 14,
    max_groups: int = 15,
    include_dism: bool = True,
    timeout: int = 60,
) -> dict[str, Any]:
    """Collect Event Log errors, crashes, services, OS integrity, and failing scheduled tasks."""
    days = max(1, min(int(days), 90))
    max_groups = max(1, min(int(max_groups), 50))
    ps = _build_events_services_ps(days=days, max_groups=max_groups, include_dism=include_dism)
    return run_ps_json(ps, timeout=timeout)
