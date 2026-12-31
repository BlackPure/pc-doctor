"""Controlled short read-only load stress profiler (CPU/Frequency/DPC/SSD Flush/Under-Load GPU PCIe)."""

from __future__ import annotations

import concurrent.futures
import hashlib
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from .hardware_smart import query_nvidia_smi
from .ps_runner import run_ps_json


def _cpu_worker(stop_event: threading.Event) -> int:
    """Release GIL in native C OpenSSL PBKDF2-HMAC-SHA256 to generate real multi-core CPU load."""
    iterations = 0
    salt = b"pc_doctor_stress_salt_v2"
    pwd = b"pc_doctor_load_probe"
    while not stop_event.is_set():
        hashlib.pbkdf2_hmac("sha256", pwd, salt, 25_000)
        iterations += 1
    return iterations


def _ssd_load_worker(duration_sec: float) -> dict[str, Any]:
    """Measure sustained sequential write throughput and 4K fsync flush latency in an auto-cleaned temp dir."""
    flush_times_ms: list[float] = []
    seq_mb_written = 0.0
    seq_elapsed_s = 0.0
    chunk_1m = os.urandom(1024 * 1024)
    block_4k = os.urandom(4096)

    with tempfile.TemporaryDirectory(prefix="pc_doctor_stress_io_") as td:
        tdir = Path(td)
        # 1. Sequential 64 MB burst with fsync
        seq_file = tdir / "seq_burst.bin"
        t0 = time.perf_counter()
        with open(seq_file, "wb") as f:
            for _ in range(64):
                f.write(chunk_1m)
            f.flush()
            os.fsync(f.fileno())
        seq_elapsed_s = max(0.001, time.perf_counter() - t0)
        seq_mb_written = 64.0
        try:
            seq_file.unlink()
        except OSError:
            pass

        # 2. Repeated 4K fsync flush latency probes until ~70% of duration_sec
        deadline = time.perf_counter() + max(1.0, duration_sec * 0.7)
        probe_file = tdir / "flush_4k.bin"
        idx = 0
        while time.perf_counter() < deadline and idx < 160:
            tf = time.perf_counter()
            with open(probe_file, "wb") as f:
                f.write(block_4k)
                f.flush()
                os.fsync(f.fileno())
            flush_times_ms.append(round((time.perf_counter() - tf) * 1000.0, 2))
            idx += 1
            time.sleep(0.03)

    flush_times_ms.sort()
    n = len(flush_times_ms)
    return {
        "seq_write_mb_s": round(seq_mb_written / seq_elapsed_s, 1),
        "flush_4k_samples": n,
        "flush_4k_p50_ms": flush_times_ms[n // 2] if n else None,
        "flush_4k_p95_ms": flush_times_ms[int(n * 0.95)] if n else None,
        "flush_4k_max_ms": flush_times_ms[-1] if n else None,
    }


def _build_counter_sampler_ps(samples: int) -> str:
    return rf"""
$n = {int(samples)}
$specs = @(
    '\Processor(_Total)\% Processor Time',
    '\Processor Information(_Total)\% Processor Performance',
    '\Processor Information(_Total)\Processor Frequency',
    '\Processor(_Total)\% DPC Time',
    '\Processor(_Total)\% Interrupt Time',
    '\System\Processor Queue Length',
    '\PhysicalDisk(_Total)\Avg. Disk Queue Length',
    '\Memory\Available MBytes'
)
$res = @{{}}
$blockers = @()
try {{
    $raw = @(Get-Counter -Counter $specs -SampleInterval 1 -MaxSamples $n -ErrorAction Stop)
    $byPath = @{{}}
    foreach ($s in $raw) {{
        foreach ($cs in $s.CounterSamples) {{
            $k = $cs.Path -replace '^\\\\[^\\]+', ''
            if (-not $byPath.ContainsKey($k)) {{ $byPath[$k] = @() }}
            $byPath[$k] += [double]$cs.CookedValue
        }}
    }}
    foreach ($k in $byPath.Keys) {{
        $v = $byPath[$k]
        $res[$k] = @{{
            min = [math]::Round(($v | Measure-Object -Minimum).Minimum, 2)
            avg = [math]::Round(($v | Measure-Object -Average).Average, 2)
            max = [math]::Round(($v | Measure-Object -Maximum).Maximum, 2)
            last = [math]::Round($v[$v.Count - 1], 2)
        }}
    }}
}} catch {{
    $blockers += "Get-Counter failed: $($_.Exception.Message)"
}}
@{{ ok = $true; counters = $res; infra_blockers = $blockers }} | ConvertTo-Json -Depth 5 -Compress
"""


def _find_counter(counters: dict[str, Any], suffix: str) -> dict[str, Any] | None:
    low = suffix.lower()
    for k, v in counters.items():
        if k.lower().endswith(low):
            return v
    return None


def analyze_stress_telemetry(
    counters: dict[str, Any],
    ssd_metrics: dict[str, Any],
    gpu_samples: list[dict[str, Any]],
) -> dict[str, Any]:
    """Pure-Python deterministic verdict engine for stress-profile telemetry (100% unit-testable)."""
    findings: list[dict[str, Any]] = []

    cpu_load = _find_counter(counters, r"\% processor time") or {}
    cpu_perf = _find_counter(counters, r"\% processor performance") or {}
    dpc = _find_counter(counters, r"\% dpc time") or {}
    intr = _find_counter(counters, r"\% interrupt time") or {}
    disk_q = _find_counter(counters, r"\avg. disk queue length") or {}

    cpu_throttling = False
    if (
        isinstance(cpu_load.get("avg"), (int, float))
        and cpu_load["avg"] >= 65.0
        and isinstance(cpu_perf.get("min"), (int, float))
        and cpu_perf["min"] < 80.0
    ):
        cpu_throttling = True
        findings.append(
            {
                "severity": "P1",
                "component": "CPU",
                "issue": "CPU frequency throttling under load",
                "evidence": f"% Processor Performance dropped to min={cpu_perf['min']}% (avg={cpu_perf.get('avg')}%) at {cpu_load['avg']}% CPU load.",
            }
        )

    dpc_spike = False
    if (isinstance(dpc.get("max"), (int, float)) and dpc["max"] >= 5.0) or (
        isinstance(dpc.get("avg"), (int, float)) and dpc["avg"] >= 2.5
    ):
        dpc_spike = True
        findings.append(
            {
                "severity": "P1",
                "component": "DPC",
                "issue": "Elevated DPC latency under load",
                "evidence": f"% DPC Time avg={dpc.get('avg')}% / max={dpc.get('max')}% (healthy < 2%).",
            }
        )

    intr_spike = False
    if (isinstance(intr.get("max"), (int, float)) and intr["max"] >= 5.0) or (
        isinstance(intr.get("avg"), (int, float)) and intr["avg"] >= 2.5
    ):
        intr_spike = True
        findings.append(
            {
                "severity": "P2",
                "component": "Interrupts",
                "issue": "Elevated hardware interrupt load",
                "evidence": f"% Interrupt Time avg={intr.get('avg')}% / max={intr.get('max')}%.",
            }
        )

    ssd_bottleneck = False
    f_max = ssd_metrics.get("flush_4k_max_ms")
    f_p95 = ssd_metrics.get("flush_4k_p95_ms")
    if (isinstance(f_max, (int, float)) and f_max >= 250.0) or (
        isinstance(f_p95, (int, float)) and f_p95 >= 50.0
    ):
        ssd_bottleneck = True
        findings.append(
            {
                "severity": "P2",
                "component": "Storage",
                "issue": "High SSD 4K fsync flush latency under load",
                "evidence": f"flush_4k p95={f_p95} ms, max={f_max} ms, seq_write={ssd_metrics.get('seq_write_mb_s')} MB/s.",
            }
        )

    # Under-load GPU telemetry summary (distinguishes idle ASPM Gen1 from real width downgrade!)
    gpu_summary: dict[str, Any] = {"available": False}
    gpu_pcie_bottleneck = False
    gpu_thermal_throttle = False
    valid_gpu = [g for g in gpu_samples if g.get("ok")]
    if valid_gpu:
        temps = [g["temp_c"] for g in valid_gpu if isinstance(g.get("temp_c"), (int, float))]
        powers = [g["power_draw_w"] for g in valid_gpu if isinstance(g.get("power_draw_w"), (int, float))]
        clocks = [g["clock_gr_mhz"] for g in valid_gpu if isinstance(g.get("clock_gr_mhz"), int)]
        gens = [g["pcie_gen_current"] for g in valid_gpu if isinstance(g.get("pcie_gen_current"), int)]
        widths = [g["pcie_width_current"] for g in valid_gpu if isinstance(g.get("pcie_width_current"), int)]
        pstates = sorted({str(g.get("pstate", "")) for g in valid_gpu if g.get("pstate")})

        gen_max = valid_gpu[0].get("pcie_gen_max")
        width_max = valid_gpu[0].get("pcie_width_max")
        obs_gen_max = max(gens) if gens else None
        obs_width_max = max(widths) if widths else None
        temp_max = max(temps) if temps else None

        gpu_summary = {
            "available": True,
            "name": valid_gpu[0].get("name"),
            "samples": len(valid_gpu),
            "temp_min_c": min(temps) if temps else None,
            "temp_max_c": temp_max,
            "power_max_w": max(powers) if powers else None,
            "power_limit_w": valid_gpu[0].get("power_limit_w"),
            "clock_gr_max_mhz": max(clocks) if clocks else None,
            "pstates_observed": pstates,
            "pcie_gen_observed_max": obs_gen_max,
            "pcie_gen_spec_max": gen_max,
            "pcie_width_observed_max": obs_width_max,
            "pcie_width_spec_max": width_max,
            "bar1_total_mib": valid_gpu[0].get("bar1_total_mib"),
        }

        # PCIe lane WIDTH (e.g. x4 instead of x16) NEVER scales down for ASPM idle power saving!
        # PCIe Gen can drop to Gen1 in P8 idle, so Gen mismatch is only flagged if GPU reached P0/P2.
        if isinstance(obs_width_max, int) and isinstance(width_max, int) and obs_width_max < width_max:
            gpu_pcie_bottleneck = True
            findings.append(
                {
                    "severity": "P0",
                    "component": "GPU_PCIe",
                    "issue": "GPU PCIe lane width bottleneck detected",
                    "evidence": f"PCIe width stuck at x{obs_width_max} instead of x{width_max} (Gen {obs_gen_max}/{gen_max}). Physical slot/reseat or BIOS lane bifurcation issue.",
                }
            )
        elif (
            isinstance(obs_gen_max, int)
            and isinstance(gen_max, int)
            and obs_gen_max < gen_max
            and any(ps in ("P0", "P1", "P2") for ps in pstates)
        ):
            gpu_pcie_bottleneck = True
            findings.append(
                {
                    "severity": "P1",
                    "component": "GPU_PCIe",
                    "issue": "GPU PCIe Gen downgrade in active P-state",
                    "evidence": f"PCIe Gen remained Gen{obs_gen_max} (spec Gen{gen_max}) during active pstates={pstates}.",
                }
            )

        if isinstance(temp_max, (int, float)) and temp_max >= 83.0:
            gpu_thermal_throttle = True
            findings.append(
                {
                    "severity": "P1",
                    "component": "GPU_Thermal",
                    "issue": "GPU approaching/hitting thermal throttle threshold",
                    "evidence": f"Peak GPU temperature reached {temp_max}C during short stress window.",
                }
            )

    return {
        "cpu_throttling_detected": cpu_throttling,
        "dpc_latency_spike_detected": dpc_spike,
        "interrupt_storm_detected": intr_spike,
        "ssd_flush_bottleneck_detected": ssd_bottleneck,
        "gpu_pcie_bottleneck_detected": gpu_pcie_bottleneck,
        "gpu_thermal_throttle_detected": gpu_thermal_throttle,
        "disk_queue_avg": disk_q.get("avg"),
        "gpu_summary": gpu_summary,
        "findings": findings,
    }


def run_stress_profile(
    duration_sec: int = 12,
    cpu_threads: int | None = None,
    include_ssd_test: bool = True,
) -> dict[str, Any]:
    """Run controlled read-only multi-core CPU + SSD flush + live DPC/Freq/GPU telemetry profiler."""
    dur = max(4, min(int(duration_sec), 30))
    logical_cpus = os.cpu_count() or 4
    workers = max(1, min(int(cpu_threads or logical_cpus), logical_cpus))

    stop_event = threading.Event()
    gpu_samples: list[dict[str, Any]] = []
    ssd_metrics: dict[str, Any] = {}
    counter_res: dict[str, Any] = {}

    def _gpu_poll_loop() -> None:
        deadline = time.perf_counter() + dur
        while not stop_event.is_set() and time.perf_counter() < deadline:
            snap = query_nvidia_smi()
            gpu_samples.append(snap)
            if not snap.get("ok"):
                break
            time.sleep(1.0)

    def _counter_thread() -> None:
        nonlocal counter_res
        counter_res = run_ps_json(_build_counter_sampler_ps(samples=dur), timeout=dur + 25)

    def _ssd_thread() -> None:
        nonlocal ssd_metrics
        if include_ssd_test:
            ssd_metrics = _ssd_load_worker(float(dur))

    t_start = time.perf_counter()
    t_cnt = threading.Thread(target=_counter_thread, daemon=True)
    t_gpu = threading.Thread(target=_gpu_poll_loop, daemon=True)
    t_ssd = threading.Thread(target=_ssd_thread, daemon=True)

    t_cnt.start()
    t_gpu.start()
    t_ssd.start()

    total_pbkdf2_ops = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(_cpu_worker, stop_event) for _ in range(workers)]
        time.sleep(dur)
        stop_event.set()
        for f in futs:
            total_pbkdf2_ops += int(f.result())

    t_cnt.join(timeout=dur + 25)
    t_gpu.join(timeout=6)
    t_ssd.join(timeout=15)
    elapsed = round(time.perf_counter() - t_start, 2)

    counters = counter_res.get("counters", {}) if isinstance(counter_res, dict) else {}
    verdict = analyze_stress_telemetry(counters, ssd_metrics, gpu_samples)

    infra_blockers = list(counter_res.get("infra_blockers", [])) if isinstance(counter_res, dict) else []
    if gpu_samples and not gpu_samples[0].get("ok"):
        infra_blockers.append(f"nvidia-smi: {gpu_samples[0].get('error')}")

    return {
        "ok": True,
        "duration_requested_sec": dur,
        "elapsed_sec": elapsed,
        "cpu_load_workers": workers,
        "cpu_pbkdf2_25k_batches": total_pbkdf2_ops,
        "cpu_throughput_batches_per_sec": round(total_pbkdf2_ops / max(0.1, elapsed), 2),
        "counters": counters,
        "ssd_stress": ssd_metrics,
        "verdict": verdict,
        "infra_blockers": infra_blockers,
    }
