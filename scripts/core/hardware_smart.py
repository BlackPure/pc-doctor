"""Step 4: PnP devices, network/audio/USB, ATA SMART + NVMe reliability decoder, and NVIDIA PCIe/ReBAR."""

from __future__ import annotations

import base64
import re
import subprocess
from typing import Any, Sequence

from .ps_runner import CREATE_NO_WINDOW, run_ps_json

PNP_ERROR_DESCRIPTIONS: dict[int, str] = {
    1: "CM_PROB_NOT_CONFIGURED (device not configured correctly)",
    10: "CM_PROB_FAILED_START (device cannot start)",
    12: "CM_PROB_NORMAL_CONFLICT (insufficient free resources)",
    14: "CM_PROB_NEED_RESTART (restart required)",
    18: "CM_PROB_REINSTALL (reinstall drivers)",
    22: "CM_PROB_DISABLED (device disabled)",
    28: "CM_PROB_FAILED_INSTALL (drivers are not installed)",
    31: "CM_PROB_FAILED_ADD (Windows cannot load required drivers)",
    43: "CM_PROB_FAILED_POST_START (device reported problems and was stopped)",
    45: "CM_PROB_PHANTOM (device currently not connected)",
    52: "CM_PROB_UNSIGNED_DRIVER (driver signature verification failed)",
}

SMART_ATTR_NAMES: dict[int, str] = {
    0x01: "Raw_Read_Error_Rate",
    0x05: "Reallocated_Sector_Ct",
    0x09: "Power_On_Hours",
    0x0C: "Power_Cycle_Count",
    0xA0: "Uncorrectable_Error_Ct",
    0xA1: "Valid_Spare_Blocks",
    0xA3: "Initial_Bad_Blocks",
    0xA7: "Avg_Erase_Count",
    0xA8: "Max_Erase_Spec",
    0xA9: "Remain_Life_Pct",
    0xAB: "Program_Fail_Ct",
    0xAC: "Erase_Fail_Ct",
    0xAD: "Wear_Leveling_Ct",
    0xAE: "Unexpected_Power_Loss",
    0xAF: "Program_Fail_Count_Chip",
    0xB4: "Unused_Rsvd_Blk_Cnt_Tot",
    0xBB: "Reported_Uncorrect",
    0xBE: "Airflow_Temperature_Cel",
    0xC0: "PowerOff_Retract_Ct",
    0xC2: "Temperature_Celsius",
    0xC3: "Hardware_ECC_Recovered",
    0xC4: "Reallocated_Event_Ct",
    0xC5: "Current_Pending_Sector",
    0xC6: "Offline_Uncorrectable",
    0xC7: "UDMA_CRC_Error_Ct",
    0xE7: "SSD_Life_Left",
    0xE8: "Available_Reservd_Space",
    0xE9: "Media_Wearout_Indicator",
    0xEA: "Thermal_Throttle_Or_NAND",
    0xF1: "Total_LBAs_Written",
    0xF2: "Total_LBAs_Read",
}


def decode_smart_vendor_specific(vendor_specific: Sequence[int] | bytes) -> list[dict[str, Any]]:
    """Decode ATA SMART 362-byte VendorSpecific buffer (2-byte version + up to 30 x 12-byte entries)."""
    buf = bytes(int(b) & 0xFF for b in vendor_specific)
    if len(buf) < 14:
        return []
    limit = min(len(buf), 362)
    attrs: list[dict[str, Any]] = []
    for offset in range(2, limit - 11, 12):
        attr_id = buf[offset]
        if attr_id == 0:
            continue
        flags = buf[offset + 1] | (buf[offset + 2] << 8)
        current = buf[offset + 3]
        worst = buf[offset + 4]
        raw_val = 0
        for b_idx in range(6):
            raw_val |= buf[offset + 5 + b_idx] << (8 * b_idx)
        entry: dict[str, Any] = {
            "id": attr_id,
            "id_hex": f"0x{attr_id:02X}",
            "name": SMART_ATTR_NAMES.get(attr_id, f"Attr_0x{attr_id:02X}"),
            "flags": flags,
            "current": current,
            "worst": worst,
            "raw": raw_val,
            "raw_hex": f"0x{raw_val:X}",
        }
        if attr_id == 0xC2:
            entry["temp_c"] = raw_val & 0xFF
        attrs.append(entry)
    return attrs


def evaluate_smart_health(
    attrs: list[dict[str, Any]],
    predict_failure: bool = False,
) -> dict[str, Any]:
    """Classify ATA drive risk strictly from decoded SMART attributes and PredictFailure flag."""
    by_id = {int(a["id"]): a for a in attrs}
    reasons: list[str] = []
    risk = "healthy"

    if predict_failure:
        risk = "critical"
        reasons.append("SMART PredictFailure flag is TRUE")

    reallocated = int(by_id[0x05]["raw"]) if 0x05 in by_id else 0
    pending = int(by_id[0xC5]["raw"]) if 0xC5 in by_id else 0
    offline_uncorr = int(by_id[0xC6]["raw"]) if 0xC6 in by_id else 0
    crc_err = int(by_id[0xC7]["raw"]) if 0xC7 in by_id else 0
    reported_uncorr = int(by_id[0xBB]["raw"]) if 0xBB in by_id else 0

    if reallocated > 0 or pending > 0 or offline_uncorr > 0 or reported_uncorr > 0:
        risk = "critical" if (reallocated >= 10 or pending > 0 or offline_uncorr > 0) else "warning"
        reasons.append(
            f"Media sector errors detected (Reallocated={reallocated}, Pending={pending}, "
            f"OfflineUncorr={offline_uncorr}, ReportedUncorr={reported_uncorr})"
        )

    if crc_err > 0:
        if risk == "healthy":
            risk = "warning"
        reasons.append(f"SATA interface UDMA_CRC_Error_Ct={crc_err} (check SATA cable/port)")

    ssd_life_left: int | None = None
    if 0xE7 in by_id:
        ssd_life_left = int(by_id[0xE7]["current"])
        if ssd_life_left <= 10:
            risk = "critical"
            reasons.append(f"SSD remaining life critically low ({ssd_life_left}%)")
        elif ssd_life_left <= 25 and risk == "healthy":
            risk = "warning"
            reasons.append(f"SSD remaining life moderate/low ({ssd_life_left}%)")

    temp_c: int | None = None
    if 0xC2 in by_id:
        temp_c = int(by_id[0xC2].get("temp_c", by_id[0xC2]["raw"] & 0xFF))
        if temp_c >= 70:
            risk = "critical"
            reasons.append(f"Drive temperature critically high ({temp_c}C)")
        elif temp_c >= 55 and risk == "healthy":
            risk = "warning"
            reasons.append(f"Drive temperature elevated ({temp_c}C)")

    return {
        "source": "ata_smart",
        "risk_level": risk,
        "predict_failure": bool(predict_failure),
        "reasons": reasons,
        "summary": {
            "reallocated_sectors": reallocated,
            "current_pending_sectors": pending,
            "offline_uncorrectable": offline_uncorr,
            "udma_crc_errors": crc_err,
            "ssd_life_left_pct": ssd_life_left,
            "temperature_c": temp_c,
            "power_on_hours": int(by_id[0x09]["raw"]) if 0x09 in by_id else None,
            "unexpected_power_loss": int(by_id[0xC0]["raw"]) if 0xC0 in by_id else None,
            "total_lbas_written": int(by_id[0xF1]["raw"]) if 0xF1 in by_id else None,
            "total_lbas_read": int(by_id[0xF2]["raw"]) if 0xF2 in by_id else None,
        },
    }


def evaluate_nvme_reliability(
    disk_name: str,
    health_status: str,
    rel: dict[str, Any] | None,
) -> dict[str, Any]:
    """Evaluate native Windows NVMe/StorageReliabilityCounter telemetry (for laptops/NVMe without ATA WMI)."""
    reasons: list[str] = []
    risk = "healthy"
    hs = (health_status or "").strip().lower()
    if hs and hs != "healthy":
        risk = "critical" if hs == "unhealthy" else "warning"
        reasons.append(f"PhysicalDisk HealthStatus is '{health_status}'")

    if not rel:
        return {
            "drive": disk_name,
            "source": "nvme_storage_reliability",
            "risk_level": risk,
            "reasons": reasons or ["StorageReliabilityCounter unavailable"],
            "summary": {},
        }

    read_err = rel.get("read_errors_uncorrected") or 0
    write_err = rel.get("write_errors_uncorrected") or 0
    wear_pct = rel.get("wear_pct")
    temp_c = rel.get("temperature_c")
    flush_ms = rel.get("flush_latency_max_ms")

    if read_err > 0 or write_err > 0:
        risk = "critical"
        reasons.append(f"NVMe uncorrected media errors (Read={read_err}, Write={write_err})")

    if isinstance(wear_pct, (int, float)):
        if wear_pct >= 90:
            risk = "critical"
            reasons.append(f"NVMe wear critically high ({wear_pct}% used)")
        elif wear_pct >= 75 and risk == "healthy":
            risk = "warning"
            reasons.append(f"NVMe wear elevated ({wear_pct}% used)")

    if isinstance(temp_c, (int, float)):
        if temp_c >= 75:
            risk = "critical"
            reasons.append(f"NVMe temperature critically high ({temp_c}C)")
        elif temp_c >= 65 and risk == "healthy":
            risk = "warning"
            reasons.append(f"NVMe temperature elevated ({temp_c}C)")

    if isinstance(flush_ms, (int, float)) and flush_ms >= 2000 and risk == "healthy":
        reasons.append(f"High peak flush latency observed ({flush_ms} ms)")

    return {
        "drive": disk_name,
        "source": "nvme_storage_reliability",
        "risk_level": risk,
        "reasons": reasons,
        "summary": {
            "wear_used_pct": wear_pct,
            "life_left_pct": (100 - int(wear_pct)) if isinstance(wear_pct, (int, float)) else None,
            "temperature_c": temp_c,
            "temperature_max_c": rel.get("temperature_max_c"),
            "read_errors_uncorrected": read_err,
            "write_errors_uncorrected": write_err,
            "power_on_hours": rel.get("power_on_hours"),
            "flush_latency_max_ms": flush_ms,
        },
    }


def query_nvidia_smi() -> dict[str, Any]:
    """Query live NVIDIA GPU PCIe link, BAR1 (ReBAR), power limit, clocks, and temperature."""
    try:
        res = subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=name,driver_version,temperature.gpu,power.draw,power.limit,clocks.gr,clocks.mem,utilization.gpu,memory.used,memory.total,pcie.link.gen.current,pcie.link.gen.max,pcie.link.width.current,pcie.link.width.max,pstate",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=5,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return {"ok": False, "error": res.stderr.strip() or "nvidia-smi unavailable"}
        parts = [p.strip() for p in res.stdout.strip().splitlines()[0].split(",")]
        if len(parts) < 15:
            return {"ok": False, "error": "Unexpected nvidia-smi CSV column count"}

        bar1_mib = None
        res_q = subprocess.run(
            ["nvidia-smi", "-q"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=5,
        )
        if res_q.returncode == 0:
            m = re.search(r"BAR1 Memory Usage\s+Total\s*:\s*(\d+)\s*MiB", res_q.stdout)
            if m:
                bar1_mib = int(m.group(1))

        def _f(v: str) -> float | None:
            try:
                return round(float(v), 1)
            except Exception:
                return None

        def _i(v: str) -> int | None:
            try:
                return int(float(v))
            except Exception:
                return None

        return {
            "ok": True,
            "name": parts[0],
            "driver_version": parts[1],
            "temp_c": _f(parts[2]),
            "power_draw_w": _f(parts[3]),
            "power_limit_w": _f(parts[4]),
            "clock_gr_mhz": _i(parts[5]),
            "clock_mem_mhz": _i(parts[6]),
            "util_gpu_pct": _i(parts[7]),
            "vram_used_mb": _i(parts[8]),
            "vram_total_mb": _i(parts[9]),
            "pcie_gen_current": _i(parts[10]),
            "pcie_gen_max": _i(parts[11]),
            "pcie_width_current": _i(parts[12]),
            "pcie_width_max": _i(parts[13]),
            "pstate": parts[14],
            "bar1_total_mib": bar1_mib,
        }
    except FileNotFoundError:
        return {"ok": False, "error": "nvidia-smi not found (non-NVIDIA GPU or driver missing)"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


HARDWARE_SMART_PS = r"""
$blockers = @()

$pnpBad = @(Get-CimInstance Win32_PnPEntity | Where-Object { $_.ConfigManagerErrorCode -ne 0 -or ($_.Status -and $_.Status -ne 'OK') } | ForEach-Object {
    @{
        name = $_.Name
        pnp_class = $_.PNPClass
        status = $_.Status
        error_code = $_.ConfigManagerErrorCode
        instance_id = $_.PNPDeviceID
        hardware_ids = @($_.HardwareID | Select-Object -First 3)
    }
})

$disks = @(Get-PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object {
    $rel = Get-StorageReliabilityCounter -PhysicalDisk $_ -ErrorAction SilentlyContinue
    @{
        friendly_name = $_.FriendlyName
        bus_type = [string]$_.BusType
        media_type = [string]$_.MediaType
        size_gb = [math]::Round($_.Size / 1GB, 1)
        health_status = [string]$_.HealthStatus
        operational_status = ($_.OperationalStatus -join ',')
        firmware = $_.FirmwareVersion
        reliability = if ($rel) {
            @{
                temperature_c = $rel.Temperature
                temperature_max_c = $rel.TemperatureMax
                wear_pct = $rel.Wear
                read_errors_uncorrected = $rel.ReadErrorsUncorrected
                write_errors_uncorrected = $rel.WriteErrorsUncorrected
                power_on_hours = $rel.PowerOnHours
                flush_latency_max_ms = $rel.FlushLatencyMax
            }
        } else { $null }
    }
})

$trimOut = ((fsutil.exe behavior query DisableDeleteNotify 2>&1) -join ' | ').Trim()

$nics = @(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {
    $st = Get-NetAdapterStatistics -Name $_.Name -ErrorAction SilentlyContinue
    @{
        name = $_.Name
        description = $_.InterfaceDescription
        status = [string]$_.Status
        link_speed = $_.LinkSpeed
        driver_version = $_.DriverVersion
        driver_date = if ($_.DriverDate) { $_.DriverDate } else { $null }
        rx_errors = if ($st) { $st.ReceivedPacketErrors } else { $null }
        tx_errors = if ($st) { $st.OutboundPacketErrors } else { $null }
        rx_discards = if ($st) { $st.ReceivedDiscardedPackets } else { $null }
        tx_discards = if ($st) { $st.OutboundDiscardedPackets } else { $null }
    }
})

$audio = @(Get-PnpDevice -Class 'MEDIA','AudioEndpoint' -PresentOnly -ErrorAction SilentlyContinue | ForEach-Object {
    @{ status = [string]$_.Status; class = $_.Class; name = $_.FriendlyName }
})

$usb = @(Get-PnpDevice -Class 'USB' -PresentOnly -ErrorAction SilentlyContinue | Where-Object {
    $_.Status -ne 'OK' -or $_.FriendlyName -match 'Controller|Host|Hub|xHCI|USB4'
} | ForEach-Object {
    @{ status = [string]$_.Status; name = $_.FriendlyName; instance_id = $_.InstanceId }
})

# Raw WMI ATA SMART buffers (decoded in Python; NVMe uses StorageReliabilityCounter above)
$failMap = @{}
try {
    Get-CimInstance -Namespace root\wmi -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction Stop | ForEach-Object {
        $failMap[$_.InstanceName] = @{ predict_failure = [bool]$_.PredictFailure; reason = $_.Reason }
    }
} catch {}

$smartRaw = @()
try {
    Get-CimInstance -Namespace root\wmi -ClassName MSStorageDriver_ATAPISmartData -ErrorAction Stop | ForEach-Object {
        $fm = if ($failMap.ContainsKey($_.InstanceName)) { $failMap[$_.InstanceName] } else { @{ predict_failure = $false; reason = 0 } }
        $smartRaw += @{
            instance_name = $_.InstanceName
            predict_failure = $fm.predict_failure
            vendor_specific_b64 = [Convert]::ToBase64String([byte[]]$_.VendorSpecific)
        }
    }
} catch {}

@{
    ok = $true
    pnp_problem_devices = $pnpBad
    physical_disks = $disks
    trim_status = $trimOut
    network_adapters = $nics
    audio_devices = $audio
    usb_controllers = $usb
    smart_raw = $smartRaw
    infra_blockers = $blockers
} | ConvertTo-Json -Depth 6 -Compress
"""


def collect_hardware_smart(timeout: int = 45) -> dict[str, Any]:
    """Collect PnP issues, storage/network/audio/USB health, NVIDIA PCIe/ReBAR, and ATA+NVMe SMART."""
    data = run_ps_json(HARDWARE_SMART_PS, timeout=timeout)
    if not data.get("ok"):
        return data

    for dev in data.get("pnp_problem_devices", []):
        code = dev.get("error_code")
        if isinstance(code, int):
            dev["error_description"] = PNP_ERROR_DESCRIPTIONS.get(code, f"CM_PROB_{code}")

    decoded_smart: list[dict[str, Any]] = []
    for item in data.pop("smart_raw", []):
        b64 = item.get("vendor_specific_b64", "")
        raw_bytes = base64.b64decode(b64) if b64 else b""
        attrs = decode_smart_vendor_specific(raw_bytes)
        verdict = evaluate_smart_health(attrs, predict_failure=bool(item.get("predict_failure")))
        decoded_smart.append(
            {
                "instance_name": item.get("instance_name"),
                "verdict": verdict,
                "attributes": attrs,
            }
        )
    data["smart_decoded"] = decoded_smart

    # Evaluate NVMe drives via native StorageReliabilityCounter
    nvme_verdicts: list[dict[str, Any]] = []
    for d in data.get("physical_disks", []):
        bus = str(d.get("bus_type", "")).upper()
        if bus == "NVME" or (not decoded_smart and d.get("reliability")):
            nvme_verdicts.append(
                evaluate_nvme_reliability(
                    disk_name=str(d.get("friendly_name", "Unknown")),
                    health_status=str(d.get("health_status", "")),
                    rel=d.get("reliability"),
                )
            )
    data["nvme_health"] = nvme_verdicts

    if not decoded_smart and not nvme_verdicts and data.get("physical_disks"):
        data.setdefault("infra_blockers", []).append(
            "Neither ATA SMART nor NVMe StorageReliabilityCounter returned telemetry (check admin rights or RAID driver)."
        )

    data["nvidia_telemetry"] = query_nvidia_smi()
    if not data["nvidia_telemetry"].get("ok"):
        data.setdefault("infra_blockers", []).append(
            f"nvidia-smi: {data['nvidia_telemetry'].get('error')}"
        )
    return data
