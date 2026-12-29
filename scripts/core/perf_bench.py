"""Step 5: Performance bottlenecks (AC/DC, S0ix/S3, DPC, VBS) and deterministic before/after benchmarks."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any

from . import DEFAULT_BACKUP_ROOT
from .hardware_smart import query_nvidia_smi
from .ps_runner import run_ps_json

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:
    winreg = None


def _reg_val(root: Any, subkey: str, name: str) -> Any:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, name)
            return val
    except OSError:
        return None


def collect_fast_registry_tuning() -> dict[str, Any]:
    """Zero-PowerShell registry audit (gaming/latency stack + SystemRestore frequency)."""
    if winreg is None:
        return {"ok": False, "error": "winreg unavailable on non-Windows platform"}
    hklm = winreg.HKEY_LOCAL_MACHINE
    hkcu = winreg.HKEY_CURRENT_USER
    return {
        "ok": True,
        "hags_hw_sch_mode": _reg_val(hklm, r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode"),
        "mpo_overlay_test_mode": _reg_val(hklm, r"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode"),
        "mmcss_network_throttling_index": _reg_val(
            hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "NetworkThrottlingIndex"
        ),
        "kernel_distribute_timers": _reg_val(
            hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\kernel", "DistributeTimers"
        ),
        "power_throttling_off": _reg_val(
            hklm, r"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling", "PowerThrottlingOff"
        ),
        "large_system_cache": _reg_val(
            hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management", "LargeSystemCache"
        ),
        "disable_paging_executive": _reg_val(
            hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management", "DisablePagingExecutive"
        ),
        "win32_priority_separation": _reg_val(
            hklm, r"SYSTEM\CurrentControlSet\Control\PriorityControl", "Win32PrioritySeparation"
        ),
        "allow_game_dvr": _reg_val(
            hklm, r"SOFTWARE\Microsoft\PolicyManager\default\ApplicationManagement\AllowGameDVR", "value"
        ),
        "auto_game_mode_enabled": _reg_val(hkcu, r"Software\Microsoft\GameBar", "AutoGameModeEnabled"),
        "system_restore_freq_min": _reg_val(
            hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore", "SystemRestorePointCreationFrequency"
        ),
    }


def _build_perf_audit_ps(counter_samples: int) -> str:
    return rf"""
$samplesN = {int(counter_samples)}
$blockers = @()

$schemeLine = ((powercfg /getactivescheme 2>&1) -join ' ').Trim()
$sleepRaw = ((powercfg /a 2>&1) -join "`n")
$sleepMode = if ($sleepRaw -match 'S0 Low Power Idle|S0.*низк') {{ 'ModernStandby_S0ix' }} elseif ($sleepRaw -match 'Standby \(S3\)|Ждущий режим \(S3\)') {{ 'S3_Legacy' }} else {{ 'Unknown' }}

function Get-PowerSettingPair([string]$sub, [string]$guid) {{
    $lines = @(powercfg /qh SCHEME_CURRENT $sub $guid 2>&1)
    $acVal = $null
    $dcVal = $null
    foreach ($l in $lines) {{
        if ($l -match '0x[0-9a-fA-F]{{8}}') {{
            if ($l -match 'AC|от сети') {{ $acVal = [Convert]::ToInt32($matches[0], 16) }}
            elseif ($l -match 'DC|от батарей') {{ $dcVal = [Convert]::ToInt32($matches[0], 16) }}
        }}
    }}
    return @{{ ac = $acVal; dc = $dcVal }}
}}

$pMin = Get-PowerSettingPair 'SUB_PROCESSOR' '893dee8e-2bef-41e0-89c6-b55d0929964c'
$pMax = Get-PowerSettingPair 'SUB_PROCESSOR' 'bc5038f7-23e0-4960-96da-33abaf5935ec'
$pBoost = Get-PowerSettingPair 'SUB_PROCESSOR' 'be337238-0d82-4146-a960-4f3749d470c7'
$pCores = Get-PowerSettingPair 'SUB_PROCESSOR' '0cc5b647-c1df-4637-891a-dec35c318583'
$pIdle = Get-PowerSettingPair 'SUB_PROCESSOR' '5d76a2ca-e8c0-402f-a133-2158492d58ad'
$pCheck = Get-PowerSettingPair 'SUB_PROCESSOR' '4d2b0152-7d5c-498b-88e2-34345392a2c5'
$pEpp = Get-PowerSettingPair 'SUB_PROCESSOR' '36687f9e-e3a5-4dbf-b1dc-15eb381c6863'
$pAspm = Get-PowerSettingPair 'SUB_PCIEXPRESS' 'ee12f906-d277-404b-b6da-e5fa1a576df5'
$pDisk = Get-PowerSettingPair 'SUB_DISK' '6738e2c4-e8a5-4a42-b16a-e040e769756e'

$powerDetails = @{{
    active_scheme = $schemeLine
    sleep_state = $sleepMode
    proc_throttle_min_pct = $pMin.ac
    proc_throttle_max_pct = $pMax.ac
    proc_throttle_max_dc_pct = $pMax.dc
    perf_boost_mode = $pBoost.ac
    perf_boost_mode_dc = $pBoost.dc
    cp_min_cores_pct = $pCores.ac
    idle_disable = $pIdle.ac
    perf_check_ms = $pCheck.ac
    perf_epp = $pEpp.ac
    perf_epp_dc = $pEpp.dc
    pcie_aspm = $pAspm.ac
    pcie_aspm_dc = $pAspm.dc
    disk_idle_sec = $pDisk.ac
}}

$dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
$vbs = if ($dg) {{
    @{{
        status = $dg.VirtualizationBasedSecurityStatus
        services_configured = @($dg.SecurityServicesConfigured)
        services_running = @($dg.SecurityServicesRunning)
    }}
}} else {{ $null }}

$cs = Get-CimInstance Win32_ComputerSystem
$pfUse = @(Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue | ForEach-Object {{
    @{{ name = $_.Name; allocated_mb = $_.AllocatedBaseSize; current_mb = $_.CurrentUsage; peak_mb = $_.PeakUsage; temp = $_.TempPageFile }}
}})

$procs = @(Get-Process -ErrorAction SilentlyContinue)
$topMem = @($procs | Sort-Object WorkingSet64 -Descending | Select-Object -First 12 | ForEach-Object {{
    @{{ name = $_.ProcessName; pid = $_.Id; ws_mb = [math]::Round($_.WorkingSet64/1MB,1); pm_mb = [math]::Round($_.PrivateMemorySize64/1MB,1); handles = $_.HandleCount; cpu_s = if ($_.CPU) {{ [math]::Round($_.CPU,1) }} else {{ 0 }} }}
}})
$topCpu = @($procs | Sort-Object CPU -Descending | Select-Object -First 10 | ForEach-Object {{
    @{{ name = $_.ProcessName; pid = $_.Id; cpu_s = if ($_.CPU) {{ [math]::Round($_.CPU,1) }} else {{ 0 }}; ws_mb = [math]::Round($_.WorkingSet64/1MB,1) }}
}})
$topHandles = @($procs | Sort-Object HandleCount -Descending | Select-Object -First 8 | ForEach-Object {{
    @{{ name = $_.ProcessName; pid = $_.Id; handles = $_.HandleCount; ws_mb = [math]::Round($_.WorkingSet64/1MB,1) }}
}})

$startup = @{{ run_hkcu = @(); run_hklm = @(); approved_hkcu = @{{}}; non_windows_logon_tasks = @() }}
foreach ($pair in @(@('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','run_hkcu'), @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','run_hklm'))) {{
    if (Test-Path $pair[0]) {{
        $p = Get-ItemProperty $pair[0] -ErrorAction SilentlyContinue
        $p.PSObject.Properties | Where-Object {{ $_.Name -notmatch '^PS' }} | ForEach-Object {{
            $startup[$pair[1]] += @{{ name = $_.Name; command = [string]$_.Value }}
        }}
    }}
}}
if (Test-Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run') {{
    $p = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run' -ErrorAction SilentlyContinue
    $p.PSObject.Properties | Where-Object {{ $_.Name -notmatch '^PS' }} | ForEach-Object {{
        $b = $_.Value
        $st = if ($b -is [byte[]] -and $b.Length -ge 1) {{ if ($b[0] -in @(2,6)) {{ 'Enabled' }} else {{ "Disabled(0x$($b[0].ToString('X2')))" }} }} else {{ 'Unknown' }}
        $startup.approved_hkcu[$_.Name] = $st
    }}
}}
$startup.non_windows_logon_tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {{
    $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\Microsoft\Windows\*' -and
    ($_.Triggers | Where-Object {{ $_.CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger' }})
}} | ForEach-Object {{
    @{{ task = "$($_.TaskPath)$($_.TaskName)"; state = [string]$_.State }}
}})

$counterSpecs = @(
    '\Processor(_Total)\% Processor Time',
    '\Processor(_Total)\% DPC Time',
    '\Processor(_Total)\% Interrupt Time',
    '\System\Processor Queue Length',
    '\Memory\Available MBytes',
    '\Memory\Pages/sec',
    '\PhysicalDisk(_Total)\Avg. Disk Queue Length',
    '\PhysicalDisk(_Total)\% Disk Time'
)
$perfCounters = @{{}}
try {{
    $samples = @(Get-Counter -Counter $counterSpecs -SampleInterval 1 -MaxSamples $samplesN -ErrorAction Stop)
    $byPath = @{{}}
    foreach ($s in $samples) {{
        foreach ($csamp in $s.CounterSamples) {{
            $k = $csamp.Path -replace '^\\\\[^\\]+', ''
            if (-not $byPath.ContainsKey($k)) {{ $byPath[$k] = @() }}
            $byPath[$k] += [double]$csamp.CookedValue
        }}
    }}
    foreach ($k in $byPath.Keys) {{
        $vals = $byPath[$k]
        $perfCounters[$k] = @{{
            min = [math]::Round(($vals | Measure-Object -Minimum).Minimum, 2)
            avg = [math]::Round(($vals | Measure-Object -Average).Average, 2)
            max = [math]::Round(($vals | Measure-Object -Maximum).Maximum, 2)
        }}
    }}
}} catch {{
    $blockers += "Get-Counter failed: $($_.Exception.Message)"
}}

@{{
    ok = $true
    power = $powerDetails
    vbs = $vbs
    pagefile = @{{ automatic = $cs.AutomaticManagedPagefile; usage = $pfUse }}
    counters = $perfCounters
    top_memory = $topMem
    top_cpu = $topCpu
    top_handles = $topHandles
    startup = $startup
    infra_blockers = $blockers
}} | ConvertTo-Json -Depth 6 -Compress
"""


def collect_perf_audit(counter_samples: int = 3, timeout: int = 50) -> dict[str, Any]:
    """Collect power settings (AC/DC/S0ix), VBS, pagefile, performance counters, process load, and startup items."""
    counter_samples = max(1, min(int(counter_samples), 15))
    data = run_ps_json(_build_perf_audit_ps(counter_samples), timeout=timeout)
    if not data.get("ok"):
        return data
    data["registry_tuning"] = collect_fast_registry_tuning()
    return data


def _compute_delta(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Compare two benchmark payloads (negative delta_pct on latency = faster/better)."""
    metrics = [
        "cpu_sha256_120k_ms",
        "timer_jitter_p50_ms",
        "timer_jitter_p95_ms",
        "timer_jitter_max_ms",
        "ssd_small_io_128x4k_ms",
    ]
    diff: dict[str, Any] = {}
    for m in metrics:
        b = before.get(m)
        a = after.get(m)
        if isinstance(b, (int, float)) and isinstance(a, (int, float)):
            delta = round(a - b, 3)
            pct = round(((a - b) / b) * 100.0, 2) if b > 0 else 0.0
            diff[m] = {"before": b, "after": a, "delta": delta, "delta_pct": pct}
    return diff


def run_benchmark(
    label: str = "latest",
    bench_dir: Path | str | None = None,
    compare_with: str | None = None,
    save: bool = True,
) -> dict[str, Any]:
    """Run deterministic CPU / Timer Jitter / SSD 4K IO micro-benchmark + live OS/GPU snapshot."""
    safe_label = "".join(ch for ch in label if ch.isalnum() or ch in ("-", "_")) or "latest"
    target_dir = Path(bench_dir) if bench_dir else (DEFAULT_BACKUP_ROOT / "benchmarks")

    t0 = time.perf_counter()
    h = b"pc_doctor_benchmark_seed_v1"
    for _ in range(120_000):
        h = hashlib.sha256(h).digest()
    cpu_sha_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    jitters: list[float] = []
    for _ in range(40):
        ts = time.perf_counter()
        time.sleep(0.005)
        elapsed_ms = (time.perf_counter() - ts) * 1000.0
        jitters.append(max(0.0, elapsed_ms - 5.0))
    jitters.sort()
    timer_p50_ms = round(jitters[len(jitters) // 2], 3)
    timer_p95_ms = round(jitters[int(len(jitters) * 0.95)], 3)
    timer_max_ms = round(jitters[-1], 3)

    io_dir = Path(tempfile.mkdtemp(prefix="pc_doctor_io_"))
    block = os.urandom(4096)
    t_io = time.perf_counter()
    try:
        for i in range(128):
            fp = io_dir / f"b_{i}.bin"
            fp.write_bytes(block)
            _ = fp.read_bytes()
            fp.unlink()
    finally:
        try:
            io_dir.rmdir()
        except OSError:
            pass
    ssd_io_ms = round((time.perf_counter() - t_io) * 1000.0, 2)

    os_snap = run_ps_json(
        r"""
        $os = Get-CimInstance Win32_OperatingSystem
        $procs = @(Get-Process -ErrorAction SilentlyContinue).Count
        $svcs = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' }).Count
        @{
            ok = $true
            free_ram_mb = [math]::Round($os.FreePhysicalMemory / 1024, 1)
            total_ram_mb = [math]::Round($os.TotalVisibleMemorySize / 1024, 1)
            process_count = $procs
            running_services = $svcs
        } | ConvertTo-Json -Compress
        """,
        timeout=20,
    )

    result: dict[str, Any] = {
        "ok": True,
        "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "label": safe_label,
        "cpu_sha256_120k_ms": cpu_sha_ms,
        "timer_jitter_p50_ms": timer_p50_ms,
        "timer_jitter_p95_ms": timer_p95_ms,
        "timer_jitter_max_ms": timer_max_ms,
        "ssd_small_io_128x4k_ms": ssd_io_ms,
        "os_snapshot": os_snap if os_snap.get("ok") else {},
        "nvidia": query_nvidia_smi(),
    }

    if save:
        target_dir.mkdir(parents=True, exist_ok=True)
        out_file = target_dir / f"{safe_label}.json"
        out_file.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        result["saved_to"] = str(out_file)

    if compare_with:
        cmp_safe = "".join(ch for ch in compare_with if ch.isalnum() or ch in ("-", "_"))
        cmp_path = target_dir / f"{cmp_safe}.json"
        if cmp_path.exists():
            try:
                before = json.loads(cmp_path.read_text(encoding="utf-8-sig"))
                result["comparison"] = {
                    "baseline_label": cmp_safe,
                    "deltas": _compute_delta(before, result),
                }
            except Exception as exc:
                result["comparison_error"] = str(exc)
        else:
            result["comparison_error"] = f"Baseline file not found: {cmp_path}"

    return result
