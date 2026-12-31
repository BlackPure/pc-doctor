"""Universal evidence-based Windows 10/11 tweak evaluator and anti-myth detector."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import TWEAK_CATALOG_PATH
from .ps_runner import run_ps_json

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:
    winreg = None


SYSTEM_PROBES_PS = r"""
$os = Get-CimInstance Win32_OperatingSystem
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$buildNum = 0
[void][int]::TryParse([string]$cv.CurrentBuild, [ref]$buildNum)
$isWin11 = ($buildNum -ge 22000)

$enclosure = Get-CimInstance Win32_SystemEnclosure -ErrorAction SilentlyContinue | Select-Object -First 1
$laptopTypes = @(8, 9, 10, 11, 14, 30, 31, 32)
$chassisTypes = if ($enclosure -and $enclosure.ChassisTypes) { @($enclosure.ChassisTypes) } else { @() }
$isLaptop = ($chassisTypes | Where-Object { $laptopTypes -contains [int]$_ }).Count -gt 0
if (@(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue).Count -gt 0) { $isLaptop = $true }
$formFactor = if ($isLaptop) { 'laptop' } else { 'desktop' }

$cpus = @(Get-CimInstance Win32_Processor)
$totalCores = ($cpus | Measure-Object -Property NumberOfCores -Sum).Sum
$cpuNames = @($cpus | ForEach-Object { ($_.Name -as [string]).Trim() })
$cpuVendor = if (($cpuNames -join ' ') -match 'AMD|Ryzen') { 'amd' } elseif (($cpuNames -join ' ') -match 'Intel') { 'intel' } else { 'other' }

$dimms = @(Get-CimInstance Win32_PhysicalMemory)
$ramGb = [math]::Round((($dimms | Measure-Object -Property Capacity -Sum).Sum) / 1GB, 1)

$gpus = @(Get-CimInstance Win32_VideoController)
$gpuVendors = @()
$hasDiscrete = $false
$gpuMsiAllOk = $true
$discreteCount = 0
foreach ($g in $gpus) {
    $pidStr = [string]$g.PNPDeviceID
    if ($pidStr -match 'VEN_10DE') {
        if ($gpuVendors -notcontains 'nvidia') { $gpuVendors += 'nvidia' }
        $hasDiscrete = $true
        $discreteCount++
    } elseif ($pidStr -match 'VEN_1002') {
        if ($gpuVendors -notcontains 'amd') { $gpuVendors += 'amd' }
        if ($g.Name -match 'Radeon RX|Pro W|Radeon VII') { $hasDiscrete = $true; $discreteCount++ }
    } elseif ($pidStr -match 'VEN_8086') {
        if ($gpuVendors -notcontains 'intel') { $gpuVendors += 'intel' }
        if ($g.Name -match 'Arc A|Arc B') { $hasDiscrete = $true; $discreteCount++ }
    }
    if ($pidStr -match '^PCI\\VEN_(10DE|1002)') {
        $msiKey = "HKLM:\SYSTEM\CurrentControlSet\Enum\$pidStr\Device Parameters\Interrupt Management\MessageSignaledInterruptProperties"
        $msiVal = (Get-ItemProperty $msiKey -Name MSISupported -ErrorAction SilentlyContinue).MSISupported
        if ($msiVal -ne 1) { $gpuMsiAllOk = $false }
    }
}
if ($discreteCount -eq 0) { $gpuMsiAllOk = $true }

function Get-PowerAc([string]$sub, [string]$guid) {
    $lines = @(powercfg /qh SCHEME_CURRENT $sub $guid 2>&1)
    foreach ($l in $lines) {
        if ($l -match '0x[0-9a-fA-F]{8}' -and ($l -match 'AC|от сети')) {
            return [Convert]::ToInt32($matches[0], 16)
        }
    }
    return $null
}

$perfCheck = Get-PowerAc 'SUB_PROCESSOR' '4d2b0152-7d5c-498b-88e2-34345392a2c5'
$cpMinCores = Get-PowerAc 'SUB_PROCESSOR' '0cc5b647-c1df-4637-891a-dec35c318583'
$idleDisable = Get-PowerAc 'SUB_PROCESSOR' '5d76a2ca-e8c0-402f-a133-2158492d58ad'
$pcieAspm = Get-PowerAc 'SUB_PCIEXPRESS' 'ee12f906-d277-404b-b6da-e5fa1a576df5'
$usbSusp = Get-PowerAc '2a737441-1930-4402-8d77-b2bebba308a3' '48e6b7a6-50f5-4782-a5d4-53bb8f07e226'

$dpsSvc = Get-Service -Name DPS -ErrorAction SilentlyContinue
$dpsOk = [bool]($dpsSvc -and $dpsSvc.Status -eq 'Running' -and [string]$dpsSvc.StartType -ne 'Disabled')

$nvTel = Get-Service -Name NvTelemetryContainer -ErrorAction SilentlyContinue
$nvTelOk = [bool]((-not $nvTel) -or ([string]$nvTel.StartType -eq 'Disabled'))

$trimStr = ((fsutil.exe behavior query DisableDeleteNotify 2>&1) -join ' ')
$trimOk = ($trimStr -match '=\s*0\b')

$tcpGlobal = ((netsh.exe int tcp show global 2>&1) -join "`n")
$tcpAuto = 'unknown'
if ($tcpGlobal -match '(?im)(Receive Window Auto-Tuning Level|Уровень автонастройки окна получения)\s*:\s*(\S+)') {
    $rawAuto = $matches[2].Trim().ToLower()
    if ($rawAuto -match 'normal|обычн') { $tcpAuto = 'normal' }
    elseif ($rawAuto -match 'disabled|отключ') { $tcpAuto = 'disabled' }
    else { $tcpAuto = $rawAuto }
}

$tcpHeur = ((netsh.exe int tcp show heuristics 2>&1) -join "`n")
$heurState = 'unknown'
if ($tcpHeur -match '(?im)(Window Scaling heuristics|Эвристика масштабирования окон)\s*:\s*(\S+)') {
    $rawH = $matches[2].Trim().ToLower()
    if ($rawH -match 'disabled|отключ') { $heurState = 'disabled' }
    elseif ($rawH -match 'enabled|включ') { $heurState = 'enabled' }
    else { $heurState = $rawH }
}

$teredoOut = ((netsh.exe interface teredo show state 2>&1) -join "`n")
$teredoDisabled = [bool]($teredoOut -match '(?im)(Type|Тип)\s*:\s*(disabled|отключ)')

$eeeDisabled = $true
$activeNics = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })
foreach ($nic in $activeNics) {
    $props = @(Get-NetAdapterAdvancedProperty -Name $nic.Name -ErrorAction SilentlyContinue | Where-Object {
        $_.RegistryKeyword -match '^(EEE|\*EEE|EnergyEfficientEthernet|GreenEthernet|PowerSavingMode)$'
    })
    foreach ($pr in $props) {
        if ([string]$pr.RegistryValue -ne '0') { $eeeDisabled = $false }
    }
}

$telTasks = @(
    '\Microsoft\Windows\Customer Experience Improvement Program\Consolidator',
    '\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip',
    '\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser',
    '\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector'
)
$telTasksAllOff = $true
foreach ($full in $telTasks) {
    $idx = $full.LastIndexOf('\')
    $tp = $full.Substring(0, $idx + 1)
    $tn = $full.Substring($idx + 1)
    $t = Get-ScheduledTask -TaskPath $tp -TaskName $tn -ErrorAction SilentlyContinue
    if ($t -and [string]$t.State -ne 'Disabled') { $telTasksAllOff = $false }
}

$bcdOut = ((bcdedit.exe /enum '{current}' 2>&1) -join "`n")
$bcdHpet = [bool]($bcdOut -match '(?im)^\s*useplatformclock\s+(Yes|Да)\s*$')
$bcdDynTick = [bool]($bcdOut -match '(?im)^\s*disabledynamictick\s+(Yes|Да)\s*$')
$bcdTsc = [bool]($bcdOut -match '(?im)^\s*tscsyncpolicy\s+\S+')

$memComp = $true
try {
    $mm = Get-MMAgent -ErrorAction Stop
    $memComp = [bool]$mm.MemoryCompression
} catch {}

$fsSub = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\FontSubstitutes' -ErrorAction SilentlyContinue
$segoeSub = if ($fsSub) { [string]$fsSub.'Segoe UI' } else { '' }
$segoeHijacked = [bool]($segoeSub -and $segoeSub.Trim().Length -gt 0 -and $segoeSub.Trim() -ne 'Segoe UI')

@{
    ok = $true
    system_profile = @{
        os_family = if ($isWin11) { 'win11' } else { 'win10' }
        os_caption = $os.Caption
        build_number = $buildNum
        form_factor = $formFactor
        cpu_vendor = $cpuVendor
        cpu_cores = [int]$totalCores
        ram_gb = [double]$ramGb
        gpu_vendors = $gpuVendors
        has_discrete_gpu = $hasDiscrete
    }
    probes = @{
        svc_dps_ok = $dpsOk
        power_perfcheck_ac_ms = $perfCheck
        power_cpmincores_ac_pct = $cpMinCores
        power_pcie_aspm_ac = $pcieAspm
        power_usb_suspend_ac = $usbSusp
        power_idledisable_ac = $idleDisable
        gpu_msi_all_enabled = $gpuMsiAllOk
        svc_nvtelemetry_disabled_or_absent = $nvTelOk
        ntfs_trim_enabled = $trimOk
        net_tcp_autotuning = $tcpAuto
        net_tcp_heuristics = $heurState
        net_teredo_disabled = $teredoDisabled
        nic_eee_disabled_desktop = $eeeDisabled
        telemetry_tasks_all_disabled = $telTasksAllOff
        bcd_useplatformclock_yes = $bcdHpet
        bcd_disabledynamictick_yes = $bcdDynTick
        bcd_tscsyncpolicy_set = $bcdTsc
        memory_compression_enabled = $memComp
        segoe_ui_hijacked = $segoeHijacked
    }
} | ConvertTo-Json -Depth 6 -Compress
"""


def load_tweak_catalog(catalog_path: Path | None = None) -> dict[str, Any]:
    """Load curated tweak catalog JSON."""
    path = catalog_path or TWEAK_CATALOG_PATH
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _hive_handle(hive: str) -> Any:
    if winreg is None:
        return None
    m = {
        "HKLM": winreg.HKEY_LOCAL_MACHINE,
        "HKCU": winreg.HKEY_CURRENT_USER,
        "HKCR": winreg.HKEY_CLASSES_ROOT,
        "HKU": winreg.HKEY_USERS,
    }
    return m.get(hive.upper())


def _read_reg_value(hive: str, path: str, name: str) -> Any:
    if winreg is None:
        return None
    root = _hive_handle(hive)
    if root is None:
        return None
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ) as k:
            val, rtype = winreg.QueryValueEx(k, name)
            if rtype == winreg.REG_DWORD and isinstance(val, int) and val < 0:
                val = val & 0xFFFFFFFF
            return val
    except OSError:
        return None


def _reg_key_exists(hive: str, path: str) -> bool:
    if winreg is None:
        return False
    root = _hive_handle(hive)
    if root is None:
        return False
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ):
            return True
    except OSError:
        return False


def _values_equal(actual: Any, expected: Any) -> bool:
    if isinstance(actual, int) and isinstance(expected, int) and not isinstance(actual, bool) and not isinstance(expected, bool):
        return (actual & 0xFFFFFFFF) == (expected & 0xFFFFFFFF)
    if isinstance(actual, str) and isinstance(expected, str):
        return actual.strip().lower() == expected.strip().lower()
    return actual == expected


def _check_applies(applies_to: dict[str, Any], profile: dict[str, Any]) -> tuple[bool, str | None]:
    os_req = str(applies_to.get("os", "any")).lower()
    os_cur = str(profile.get("os_family", "win10")).lower()
    if os_req != "any" and os_req != os_cur:
        return False, f"Requires OS={os_req} (current={os_cur})"

    ff_req = str(applies_to.get("form_factor", "any")).lower()
    ff_cur = str(profile.get("form_factor", "desktop")).lower()
    if ff_req != "any" and ff_req != ff_cur:
        return False, f"Requires form_factor={ff_req} (current={ff_cur})"

    min_build = applies_to.get("min_build")
    if isinstance(min_build, int) and int(profile.get("build_number", 0)) < min_build:
        return False, f"Requires Windows build >= {min_build}"

    min_cores = applies_to.get("min_cpu_cores")
    if isinstance(min_cores, int) and int(profile.get("cpu_cores", 0)) < min_cores:
        return False, f"Requires >= {min_cores} CPU cores"

    min_ram = applies_to.get("min_ram_gb")
    if isinstance(min_ram, (int, float)) and float(profile.get("ram_gb", 0)) < float(min_ram):
        return False, f"Requires >= {min_ram} GB RAM"

    gpu_req = str(applies_to.get("gpu_vendor", "any")).lower()
    vendors = [str(v).lower() for v in profile.get("gpu_vendors", [])]
    if gpu_req == "any_discrete" and not profile.get("has_discrete_gpu", False):
        return False, "No discrete PCIe GPU detected"
    if gpu_req not in ("any", "any_discrete") and gpu_req not in vendors:
        return False, f"Requires GPU vendor={gpu_req} (detected={vendors})"

    return True, None


def _evaluate_detect(
    detect: dict[str, Any],
    probes: dict[str, Any],
    reg_reader: Any,
    key_exists_fn: Any,
) -> tuple[bool, Any]:
    """Evaluate a single tweak's detect spec.

    For normal tier1/tier2 tweaks: returns (is_applied, current_value).
    For blocked_myth entries (using harmful_when): returns (is_harmful_detected, current_value).
    """
    kind = str(detect.get("kind", ""))

    def _match_target(val: Any, spec: dict[str, Any]) -> bool:
        if "harmful_when" in spec:
            return _values_equal(val, spec["harmful_when"])
        if "expected_in" in spec:
            return any(_values_equal(val, exp) for exp in spec["expected_in"])
        op = spec.get("op", "==")
        exp = spec.get("expected")
        if op == "<=":
            return isinstance(val, (int, float)) and float(val) <= float(exp)
        if op == ">=":
            return isinstance(val, (int, float)) and float(val) >= float(exp)
        return _values_equal(val, exp)

    if kind == "registry":
        val = reg_reader(detect["hive"], detect["path"], detect["name"])
        return _match_target(val, detect), val

    if kind == "registry_key_exists":
        exists = bool(key_exists_fn(detect["hive"], detect["path"]))
        return _match_target(exists, detect), exists

    if kind == "registry_multi":
        cur_map: dict[str, Any] = {}
        all_ok = True
        for chk in detect.get("checks", []):
            val = reg_reader(chk["hive"], chk["path"], chk["name"])
            cur_map[chk["name"]] = val
            if not _match_target(val, chk):
                all_ok = False
        return all_ok, cur_map

    if kind == "probe":
        pkey = detect["probe_key"]
        val = probes.get(pkey)
        if val is None and "harmful_when" not in detect and detect.get("op") in ("<=", ">="):
            # Missing hidden power setting on some laptops -> do not false-positive
            return True, None
        return _match_target(val, detect), val

    return False, None


def evaluate_catalog_against_state(
    catalog: dict[str, Any],
    system_profile: dict[str, Any],
    probes: dict[str, Any],
    reg_reader: Any = _read_reg_value,
    key_exists_fn: Any = _reg_key_exists,
    category_filter: str | None = None,
) -> dict[str, Any]:
    """Pure evaluation engine (100% unit-testable with mocked registry/probes)."""
    already_optimized: list[dict[str, Any]] = []
    recommended_tier1: list[dict[str, Any]] = []
    recommended_tier2: list[dict[str, Any]] = []
    harmful_myths: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    tweaks = catalog.get("tweaks", [])
    for tw in tweaks:
        cat = str(tw.get("category", ""))
        if category_filter and cat.lower() != category_filter.lower():
            continue

        applies, skip_reason = _check_applies(tw.get("applies_to") or {}, system_profile)
        if not applies:
            skipped.append({"id": tw["id"], "name": tw["name"], "category": cat, "reason": skip_reason})
            continue

        tier = str(tw.get("tier", "tier2"))
        matched, current_val = _evaluate_detect(tw.get("detect") or {}, probes, reg_reader, key_exists_fn)

        if tier == "blocked_myth":
            if matched:
                harmful_myths.append(
                    {
                        "id": tw["id"],
                        "name": tw["name"],
                        "category": cat,
                        "tier": "tier1",  # Reverting a harmful myth is a safe Tier-1 repair
                        "original_classification": "blocked_myth",
                        "sources": tw.get("sources", []),
                        "current_value": current_val,
                        "requires_reboot": bool(tw.get("requires_reboot", False)),
                        "evidence": tw.get("evidence", ""),
                        "tradeoff": tw.get("tradeoff", ""),
                        "apply_ps": tw.get("apply_ps", ""),
                        "revert_ps": tw.get("revert_ps", ""),
                        "verify_ps": tw.get("verify_ps", ""),
                    }
                )
            else:
                already_optimized.append(
                    {
                        "id": tw["id"],
                        "name": tw["name"],
                        "category": cat,
                        "tier": "blocked_myth_clean",
                    }
                )
            continue

        if matched:
            already_optimized.append(
                {
                    "id": tw["id"],
                    "name": tw["name"],
                    "category": cat,
                    "tier": tier,
                    "current_value": current_val,
                }
            )
        else:
            rec = {
                "id": tw["id"],
                "name": tw["name"],
                "category": cat,
                "tier": tier,
                "sources": tw.get("sources", []),
                "current_value": current_val,
                "requires_reboot": bool(tw.get("requires_reboot", False)),
                "evidence": tw.get("evidence", ""),
                "tradeoff": tw.get("tradeoff", ""),
                "apply_ps": tw.get("apply_ps", ""),
                "revert_ps": tw.get("revert_ps", ""),
                "verify_ps": tw.get("verify_ps", ""),
            }
            if tier == "tier1":
                recommended_tier1.append(rec)
            else:
                recommended_tier2.append(rec)

    applicable_total = (
        len(already_optimized) + len(recommended_tier1) + len(recommended_tier2) + len(harmful_myths)
    )
    score_pct = (
        round((len(already_optimized) / applicable_total) * 100.0, 1) if applicable_total > 0 else 100.0
    )

    return {
        "ok": True,
        "catalog_version": catalog.get("version", "2.0.0"),
        "catalog_sources": catalog.get("sources", []),
        "system_profile": system_profile,
        "summary": {
            "total_catalog_entries": len(tweaks),
            "applicable_entries": applicable_total,
            "already_optimized_count": len(already_optimized),
            "recommended_tier1_count": len(recommended_tier1),
            "recommended_tier2_count": len(recommended_tier2),
            "harmful_myths_detected_count": len(harmful_myths),
            "skipped_not_applicable_count": len(skipped),
            "optimization_score_pct": score_pct,
        },
        "harmful_or_myth_detected": harmful_myths,
        "recommended_tier1": recommended_tier1,
        "recommended_tier2": recommended_tier2,
        "already_optimized": already_optimized,
        "skipped_not_applicable": skipped,
    }


def audit_tweaks(
    category_filter: str | None = None,
    include_already_applied: bool = True,
    catalog_path: Path | None = None,
    timeout: int = 40,
) -> dict[str, Any]:
    """Read-only live PC audit against the universal 10-source tweak catalog and anti-myth detectors."""
    catalog = load_tweak_catalog(catalog_path)
    probe_res = run_ps_json(SYSTEM_PROBES_PS, timeout=timeout)
    if not probe_res.get("ok"):
        return {"ok": False, "error": probe_res.get("error", "System probe failed")}

    result = evaluate_catalog_against_state(
        catalog=catalog,
        system_profile=probe_res.get("system_profile") or {},
        probes=probe_res.get("probes") or {},
        category_filter=category_filter,
    )
    if not include_already_applied:
        result["already_optimized"] = []
    return result
