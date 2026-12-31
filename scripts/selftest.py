#!/usr/bin/env python3
"""Self-test suite for pc-doctor v2.0: runs all unit/AST/catalog tests + live read-only smoke test of all 9 read-only MCP tools."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = PLUGIN_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from pc_doctor_mcp import dispatch_tool


def main() -> int:
    print("=== 1. UNIT, CATALOG AST & ISOLATED GATE TESTS ===")
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=str(PLUGIN_ROOT / "tests"), pattern="test_*.py")
    runner = unittest.TextTestRunner(verbosity=2)
    unit_res = runner.run(suite)
    if not unit_res.wasSuccessful():
        print("SELFTEST_FAIL: unit tests failed")
        return 1

    print("\n=== 2. LIVE READ-ONLY MCP TOOLS SMOKE TEST (9 TOOLS, 0 OS CHANGES) ===")
    smoke_calls = [
        ("pc_inventory", {}),
        ("pc_events_services", {"days": 7, "max_groups": 5, "include_dism": True}),
        ("pc_hardware_smart", {}),
        (
            "pc_perf_bench",
            {
                "mode": "both",
                "counter_samples": 2,
                "bench_label": "selftest_smoke",
                "save_bench": False,
            },
        ),
        ("pc_visual_audit", {"dwm_sample_sec": 2}),
        ("pc_invariants_check", {"strict_service_presence": False}),
        ("pc_tweak_audit", {"include_already_applied": False}),
        ("pc_driver_advisor", {"online_lookup": True, "stale_years": 3, "max_lookups": 2}),
        ("pc_stress_profile", {"duration_sec": 4, "include_ssd_test": True}),
    ]

    all_ok = True
    for tool_name, args in smoke_calls:
        res = dispatch_tool(tool_name, args)
        ok = bool(res.get("ok"))
        if not ok:
            all_ok = False
        if tool_name == "pc_inventory":
            info = {
                "ok": ok,
                "os": res.get("os", {}).get("build"),
                "form_factor": res.get("form_factor"),
                "is_hybrid_gpu": res.get("is_hybrid_gpu"),
                "is_admin": res.get("is_admin"),
                "ram_gb": res.get("ram", {}).get("installed_gb"),
                "gpus": len(res.get("gpus", [])),
            }
        elif tool_name == "pc_events_services":
            info = {
                "ok": ok,
                "dism": res.get("integrity", {}).get("dism_checkhealth"),
                "wmi": res.get("integrity", {}).get("wmi_repository"),
                "winre": res.get("integrity", {}).get("winre_status"),
                "scm_errors": len(res.get("services", {}).get("scm_errors_14d", [])),
            }
        elif tool_name == "pc_hardware_smart":
            info = {
                "ok": ok,
                "pnp_errors": len(res.get("pnp_problem_devices", [])),
                "smart_drives": len(res.get("smart_decoded", [])),
                "smart_risks": [d.get("verdict", {}).get("risk_level") for d in res.get("smart_decoded", [])],
                "nvidia_ok": res.get("nvidia_telemetry", {}).get("ok"),
            }
        elif tool_name == "pc_perf_bench":
            b = res.get("benchmark", {})
            a = res.get("audit", {})
            info = {
                "ok": ok,
                "sleep_state": a.get("power", {}).get("sleep_state"),
                "sr_freq_min": a.get("registry_tuning", {}).get("system_restore_freq_min"),
                "cpu_sha256_ms": b.get("cpu_sha256_120k_ms"),
                "timer_p50_ms": b.get("timer_jitter_p50_ms"),
                "ssd_4k_ms": b.get("ssd_small_io_128x4k_ms"),
            }
        elif tool_name == "pc_visual_audit":
            info = {
                "ok": ok,
                "screens": [s.get("current_mode") for s in res.get("screens", [])],
                "cleartype": res.get("fonts_cleartype", {}).get("font_smoothing_type"),
                "mpo_key": res.get("graphics_stack", {}).get("mpo_overlay_test_mode"),
                "oled_dark": (res.get("oled_care") or {}).get("apps_dark_mode"),
                "dwm_cpu_avg_pct": (res.get("dwm_live_sample") or {}).get("dwm_cpu_avg_pct"),
            }
        elif tool_name == "pc_invariants_check":
            info = {
                "ok": ok,
                "failures": res.get("failures", []),
                "protected_present": len(res.get("live_invariants", {}).get("protected_services_present", [])),
                "protected_disabled": res.get("live_invariants", {}).get("protected_services_disabled", []),
            }
        elif tool_name == "pc_tweak_audit":
            info = {
                "ok": ok,
                "profile": res.get("system_profile", {}),
                "summary": res.get("summary", {}),
                "myths_detected": [m.get("id") for m in res.get("harmful_or_myth_detected", [])],
            }
        elif tool_name == "pc_driver_advisor":
            info = {
                "ok": ok,
                "os_target": res.get("os_target"),
                "summary": res.get("summary", {}),
                "infra_blockers": res.get("infra_blockers", []),
            }
        else:
            v = res.get("verdict", {})
            info = {
                "ok": ok,
                "elapsed_sec": res.get("elapsed_sec"),
                "cpu_workers": res.get("cpu_load_workers"),
                "cpu_batches_s": res.get("cpu_throughput_batches_per_sec"),
                "ssd_stress": res.get("ssd_stress"),
                "gpu_pcie_bottleneck": v.get("gpu_pcie_bottleneck_detected"),
                "cpu_throttling": v.get("cpu_throttling_detected"),
                "dpc_spike": v.get("dpc_latency_spike_detected"),
                "findings_count": len(v.get("findings", [])),
            }
        print(f"  [{'OK' if ok else 'FAIL'}] {tool_name}: {json.dumps(info, ensure_ascii=False)}")

    if not all_ok:
        print("SELFTEST_FAIL: one or more live read-only tools returned ok=False")
        return 1

    print("\nSELFTEST_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
