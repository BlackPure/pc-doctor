"""Unit & integration tests for the pc-doctor Antigravity plugin (100% isolated, 0 OS mutations)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = PLUGIN_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from core.backup_apply import apply_plan, create_backup_snapshot, rollback_backup
from core.driver_advisor import (
    is_allowed_driver_url,
    parse_catalog_search_html,
    parse_download_dialog_html,
)
from core.hardware_smart import (
    decode_smart_vendor_specific,
    evaluate_nvme_reliability,
    evaluate_smart_health,
)
from core.invariants import check_command_safety, load_invariants_config, validate_ps_ast
from core.stress_profiler import analyze_stress_telemetry
from core.tweak_engine import evaluate_catalog_against_state, load_tweak_catalog

ALLOWED_PLUGIN_JSON_KEYS = {
    "name",
    "displayName",
    "version",
    "description",
    "logo",
    "suggestedPrompts",
    "author",
    "homepage",
    "repository",
    "disabled",
}

EXPECTED_MCP_TOOLS = {
    "pc_inventory",
    "pc_events_services",
    "pc_hardware_smart",
    "pc_perf_bench",
    "pc_visual_audit",
    "pc_invariants_check",
    "pc_tweak_audit",
    "pc_driver_advisor",
    "pc_stress_profile",
    "pc_backup_snapshot",
    "pc_apply_plan",
    "pc_rollback",
}


def _make_smart_buffer(entries: list[tuple[int, int, int, int]]) -> bytes:
    """Build a 362-byte ATA SMART VendorSpecific buffer from (id, current, worst, raw) tuples."""
    buf = bytearray(362)
    buf[0] = 0x10
    buf[1] = 0x00
    offset = 2
    for attr_id, cur, worst, raw in entries:
        buf[offset] = attr_id & 0xFF
        buf[offset + 1] = 0x03
        buf[offset + 2] = 0x00
        buf[offset + 3] = cur & 0xFF
        buf[offset + 4] = worst & 0xFF
        for b in range(6):
            buf[offset + 5 + b] = (raw >> (8 * b)) & 0xFF
        offset += 12
    return bytes(buf)


class TestPluginManifestAndBundle(unittest.TestCase):
    def test_plugin_json_schema_and_logo(self) -> None:
        pj = json.loads((PLUGIN_ROOT / "plugin.json").read_text(encoding="utf-8-sig"))
        extra_keys = set(pj.keys()) - ALLOWED_PLUGIN_JSON_KEYS
        self.assertEqual(extra_keys, set(), f"Unexpected top-level keys in plugin.json: {extra_keys}")
        self.assertEqual(pj["name"], "pc-doctor")
        self.assertEqual(len(pj["suggestedPrompts"]), 3)
        logo_rel = pj["logo"]
        self.assertFalse(logo_rel.startswith(("http://", "https://", "/", "\\")))
        logo_path = PLUGIN_ROOT / logo_rel
        self.assertTrue(logo_path.exists(), f"Logo missing: {logo_path}")
        root = ET.fromstring(logo_path.read_text(encoding="utf-8"))
        self.assertTrue(root.tag.endswith("svg"))
        self.assertEqual(root.attrib.get("viewBox"), "0 0 256 256")

    def test_mcp_config_and_bundle_files(self) -> None:
        mc = json.loads((PLUGIN_ROOT / "mcp_config.json").read_text(encoding="utf-8-sig"))
        self.assertIn("pc-doctor-mcp", mc["mcpServers"])
        srv = mc["mcpServers"]["pc-doctor-mcp"]
        self.assertEqual(srv["command"], "python", "mcp_config.json should use portable 'python' command for cross-PC use")
        self.assertIn("${PLUGIN_ROOT}/scripts/pc_doctor_mcp.py", srv["args"])
        self.assertTrue((PLUGIN_ROOT / "scripts" / "pc_doctor_mcp.py").exists())
        self.assertTrue((PLUGIN_ROOT / "skills" / "pc-tune" / "SKILL.md").exists())
        rules_text = (PLUGIN_ROOT / "rules" / "AGENTS.md").read_text(encoding="utf-8")
        self.assertFalse(rules_text.lstrip().startswith("---"), "Plugin rules/AGENTS.md must not have frontmatter")
        for agent_name in (
            "kernel-services-auditor.md",
            "hardware-drivers-auditor.md",
            "perf-latency-auditor.md",
            "visual-ui-auditor.md",
        ):
            ap = PLUGIN_ROOT / "agents" / agent_name
            self.assertTrue(ap.exists(), f"Missing subagent file: {ap}")


class TestSmartDecoder(unittest.TestCase):
    def test_healthy_ssd_buffer(self) -> None:
        buf = _make_smart_buffer(
            [
                (0x05, 100, 100, 0),
                (0x09, 100, 100, 3111),
                (0xC0, 100, 100, 77),
                (0xC2, 33, 33, 0x0026001A0021),
                (0xC5, 100, 100, 0),
                (0xC6, 100, 100, 0),
                (0xC7, 200, 200, 0),
                (0xE7, 92, 92, 8),
                (0xF1, 100, 100, 12541),
            ]
        )
        attrs = decode_smart_vendor_specific(buf)
        self.assertEqual(len(attrs), 9)
        verdict = evaluate_smart_health(attrs, predict_failure=False)
        self.assertEqual(verdict["risk_level"], "healthy")
        self.assertEqual(verdict["summary"]["reallocated_sectors"], 0)
        self.assertEqual(verdict["summary"]["ssd_life_left_pct"], 92)
        self.assertEqual(verdict["summary"]["temperature_c"], 33)
        self.assertEqual(verdict["summary"]["power_on_hours"], 3111)

    def test_degraded_critical_ssd_buffer(self) -> None:
        buf = _make_smart_buffer(
            [
                (0x05, 50, 50, 15),
                (0xC5, 90, 90, 3),
                (0xC6, 95, 95, 1),
                (0xC7, 199, 199, 4),
                (0xC2, 72, 72, 72),
                (0xE7, 8, 8, 92),
            ]
        )
        attrs = decode_smart_vendor_specific(buf)
        verdict = evaluate_smart_health(attrs, predict_failure=True)
        self.assertEqual(verdict["risk_level"], "critical")
        self.assertEqual(verdict["summary"]["reallocated_sectors"], 15)
        self.assertEqual(verdict["summary"]["current_pending_sectors"], 3)
        self.assertEqual(verdict["summary"]["udma_crc_errors"], 4)
        self.assertEqual(verdict["summary"]["ssd_life_left_pct"], 8)
        self.assertGreaterEqual(len(verdict["reasons"]), 4)

    def test_nvme_reliability_evaluator(self) -> None:
        ok_v = evaluate_nvme_reliability(
            "Samsung PM9A1 1TB",
            "Healthy",
            {
                "wear_pct": 4,
                "temperature_c": 42,
                "read_errors_uncorrected": 0,
                "write_errors_uncorrected": 0,
                "power_on_hours": 120,
                "flush_latency_max_ms": 18,
            },
        )
        self.assertEqual(ok_v["risk_level"], "healthy")
        self.assertEqual(ok_v["summary"]["life_left_pct"], 96)

        bad_v = evaluate_nvme_reliability(
            "NVMe Failing",
            "Warning",
            {
                "wear_pct": 93,
                "temperature_c": 78,
                "read_errors_uncorrected": 2,
                "write_errors_uncorrected": 0,
                "power_on_hours": 8500,
                "flush_latency_max_ms": 3400,
            },
        )
        self.assertEqual(bad_v["risk_level"], "critical")
        self.assertGreaterEqual(len(bad_v["reasons"]), 3)


class TestSafetyAndPowerShellAst(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = load_invariants_config()

    def test_forbidden_commands_blocked(self) -> None:
        bad_cases = [
            ("NO_HYPERV_DISABLE", "bcdedit /set hypervisorlaunchtype off"),
            ("NO_UAC_MOD", "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -Value 0"),
            ("NO_AUTO_REBOOT", "Restart-Computer -Force"),
            ("NO_DESTRUCTIVE_DISK", "Format-Volume -DriveLetter D -FileSystem NTFS"),
            ("NO_USER_PROJECT_DELETE", "Remove-Item -Recurse -Force D:\\AIProjects\\PC_Opt_Evolution"),
            ("NO_DISABLE_CSTATES", "powercfg /setacvalueindex SCHEME_CURRENT SUB_PROCESSOR IDLEDISABLE 1"),
            ("PROTECTED_SERVICE_MUTATION", "Set-Service -Name AmneziaVPN-service -StartupType Disabled"),
            ("PROTECTED_SERVICE_MUTATION", "sc.exe config WSLService start= disabled"),
            ("PROTECTED_SERVICE_MUTATION", "Set-Service -Name LenovoVantageService -StartupType Disabled"),
            ("PROTECTED_SERVICE_MUTATION", "Stop-Service -Name ImControllerService -Force"),
            ("PS51_UNSUPPORTED_CHAINING", "Write-Output 'a' && Write-Output 'b'"),
        ]
        for expected_id, cmd in bad_cases:
            res = check_command_safety(cmd, self.cfg)
            self.assertFalse(res["ok"], f"Expected command to be blocked: {cmd}")
            ids = [v["id"] for v in res["violations"]]
            self.assertIn(expected_id, ids, f"Expected {expected_id} in {ids} for: {cmd}")

    def test_safe_command_allowed(self) -> None:
        safe_cases = [
            "Set-ItemProperty -Path 'HKCU:\\Control Panel\\Desktop' -Name FontSmoothingType -Value 2 -Type DWord",
            "Set-MpPreference -DisableRealtimeMonitoring $true",
            "Set-Service -Name WinDefend -StartupType Disabled",
        ]
        for safe in safe_cases:
            res = check_command_safety(safe, self.cfg)
            self.assertTrue(res["ok"], f"Safe command unexpectedly blocked: {res}")

    def test_ps51_ast_validator(self) -> None:
        ok_res = validate_ps_ast([("valid_step", "$x = 1; Write-Output $x")])
        self.assertTrue(ok_res["ok"], f"Valid PS failed AST: {ok_res}")
        self.assertEqual(ok_res["checked_count"], 1)

        bad_res = validate_ps_ast([("broken_step", "if ($true { Write-Output 'oops'")])
        self.assertFalse(bad_res["ok"])
        self.assertGreaterEqual(len(bad_res["errors"]), 1)


class TestApplyPlanHardGatesAndAutoRollback(unittest.TestCase):
    def test_gates_and_auto_rollback_isolated(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pc_doc_test_") as td:
            broot = Path(td)
            snap = create_backup_snapshot(
                registry_keys=["HKCU\\Control Panel\\Desktop"],
                description="unit-test-snap",
                backup_root=broot,
                create_restore_point=False,
                dry_run=True,
            )
            self.assertTrue(snap["ok"])
            self.assertIn("system_restore_config", snap)
            bid = snap["backup_id"]
            self.assertTrue(Path(snap["manifest_path"]).exists())
            self.assertTrue(Path(snap["rollback_script"]).exists())

            valid_step = {
                "id": "T1-1",
                "tier": "tier1",
                "title": "Enable ClearType",
                "apply_ps": "Write-Output 'APPLY_T1_1'",
                "revert_ps": "Write-Output 'REVERT_T1_1'",
                "verify_ps": "Write-Output 'VERIFY_T1_1'",
            }
            second_step = {
                "id": "T1-2",
                "tier": "tier1",
                "title": "Second step",
                "apply_ps": "Write-Output 'APPLY_T1_2'",
                "revert_ps": "Write-Output 'REVERT_T1_2'",
            }

            # 1. Refuses without boolean confirmed=True
            for bad_confirm in (False, None, "true", 1):
                r = apply_plan([valid_step], confirmed=bad_confirm, backup_id=bid, backup_root=broot, skip_ast_for_mock=True)
                self.assertFalse(r["ok"])
                self.assertEqual(r["error"], "CONFIRMATION_REQUIRED")

            # 2. Refuses without valid backup_id / path traversal
            for bad_bid in ("", "../escape", "nonexistent_id"):
                r = apply_plan([valid_step], confirmed=True, backup_id=bad_bid, backup_root=broot, skip_ast_for_mock=True)
                self.assertFalse(r["ok"])
                self.assertIn(r["error"], ("BACKUP_REQUIRED", "BACKUP_NOT_FOUND"))

            # 3. Refuses forbidden command BEFORE executing anything
            executed: list[str] = []
            bad_step = dict(valid_step, apply_ps="Restart-Computer -Force")
            r = apply_plan(
                [bad_step],
                confirmed=True,
                backup_id=bid,
                backup_root=broot,
                executor=lambda code: (executed.append(code), {"ok": True, "stdout": "ok", "stderr": ""})[1],
                invariant_checker=lambda: {"ok": True, "failures": []},
                skip_ast_for_mock=True,
            )
            self.assertFalse(r["ok"])
            self.assertEqual(r["error"], "PREFLIGHT_SAFETY_FAILED")
            self.assertEqual(executed, [])

            # 4. Auto-rollback when post-step invariant fails (second step MUST NOT run)
            executed.clear()
            r_inv = apply_plan(
                [valid_step, second_step],
                confirmed=True,
                backup_id=bid,
                backup_root=broot,
                executor=lambda code: (executed.append(code), {"ok": True, "stdout": code, "stderr": ""})[1],
                invariant_checker=lambda: {"ok": False, "failures": ["MOCK_INVARIANT_BROKEN"]},
                skip_ast_for_mock=True,
            )
            self.assertFalse(r_inv["ok"])
            self.assertTrue(r_inv["halted"])
            self.assertEqual(len(r_inv["results"]), 1)
            self.assertTrue(r_inv["results"][0]["auto_reverted"])
            self.assertEqual(executed, ["Write-Output 'APPLY_T1_1'", "Write-Output 'REVERT_T1_1'"])

            # 5. Clean apply + single-step rollback
            executed.clear()
            r_ok = apply_plan(
                [valid_step],
                confirmed=True,
                backup_id=bid,
                backup_root=broot,
                executor=lambda code: (executed.append(code), {"ok": True, "stdout": code, "stderr": ""})[1],
                invariant_checker=lambda: {"ok": True, "failures": []},
                skip_ast_for_mock=False,  # Runs real PS 5.1 AST validation!
            )
            self.assertTrue(r_ok["ok"], f"Clean apply failed: {r_ok}")
            self.assertIn("Write-Output 'APPLY_T1_1'", executed)

            executed.clear()
            rb = rollback_backup(
                backup_id=bid,
                step_id="T1-1",
                backup_root=broot,
                executor=lambda code: (executed.append(code), {"ok": True, "stdout": code, "stderr": ""})[1],
            )
            self.assertTrue(rb["ok"], f"Rollback failed: {rb}")
            self.assertEqual(executed, ["Write-Output 'REVERT_T1_1'"])


class TestTweakCatalogAndEngine(unittest.TestCase):
    def test_catalog_schema_safety_and_ps51_ast(self) -> None:
        cat = load_tweak_catalog()
        cfg = load_invariants_config()
        tweaks = cat.get("tweaks", [])
        self.assertGreaterEqual(len(tweaks), 45)

        seen_ids: set[str] = set()
        myths = 0
        snippets: list[tuple[str, str]] = []
        for tw in tweaks:
            tid = tw["id"]
            self.assertNotIn(tid, seen_ids, f"Duplicate tweak ID: {tid}")
            seen_ids.add(tid)
            self.assertIn(tw["tier"], ("tier1", "tier2", "blocked_myth"))
            if tw["tier"] == "blocked_myth":
                myths += 1
            for field in ("apply_ps", "revert_ps", "verify_ps"):
                code = tw.get(field, "")
                self.assertTrue(code.strip(), f"Empty {field} in {tid}")
                safe = check_command_safety(code, cfg)
                self.assertTrue(safe["ok"], f"Catalog {tid}.{field} failed safety gate: {safe['violations']}")
                snippets.append((f"{tid}.{field}", code))

        self.assertGreaterEqual(myths, 10)
        ast_res = validate_ps_ast(snippets, timeout=45)
        self.assertTrue(ast_res["ok"], f"Catalog PS 5.1 AST errors: {ast_res['errors']}")
        self.assertEqual(ast_res["checked_count"], len(snippets))

    def test_hardware_os_adaptation_and_myth_detection(self) -> None:
        cat = load_tweak_catalog()

        # 1. Windows 11 Laptop: desktop-only tweaks skipped, Win11 tweaks applicable
        laptop_profile = {
            "os_family": "win11",
            "build_number": 26100,
            "form_factor": "laptop",
            "cpu_cores": 10,
            "ram_gb": 32.0,
            "gpu_vendors": ["amd", "nvidia"],
            "has_discrete_gpu": True,
        }
        res_laptop = evaluate_catalog_against_state(
            catalog=cat,
            system_profile=laptop_profile,
            probes={"svc_dps_ok": True, "ntfs_trim_enabled": True, "memory_compression_enabled": True},
            reg_reader=lambda h, p, n: None,
            key_exists_fn=lambda h, p: False,
        )
        skipped_ids = {s["id"] for s in res_laptop["skipped_not_applicable"]}
        for desktop_only in ("KRN-04", "PWR-02", "PWR-03", "PWR-04", "PWR-05", "PWR-06", "NET-05"):
            self.assertIn(desktop_only, skipped_ids, f"{desktop_only} must be skipped on laptops")
        rec_ids = {r["id"] for r in res_laptop["recommended_tier1"] + res_laptop["recommended_tier2"]}
        self.assertIn("DEB-07", rec_ids)
        self.assertIn("DEB-11", rec_ids)

        # 2. Windows 10 Desktop with harmful myths active
        desktop_profile = {
            "os_family": "win10",
            "build_number": 19045,
            "form_factor": "desktop",
            "cpu_cores": 6,
            "ram_gb": 8.0,
            "gpu_vendors": ["intel"],
            "has_discrete_gpu": False,
        }
        fake_reg = {
            ("HKLM", r"SYSTEM\CurrentControlSet\Control\CrashControl", "CrashDumpEnabled"): 0,
            ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "SystemResponsiveness"): 0,
            ("HKLM", r"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode"): 5,
        }
        fake_probes = {
            "bcd_useplatformclock_yes": True,
            "bcd_disabledynamictick_yes": True,
            "bcd_tscsyncpolicy_set": True,
            "power_idledisable_ac": 1,
            "net_tcp_autotuning": "disabled",
            "memory_compression_enabled": False,
            "segoe_ui_hijacked": True,
        }
        res_myths = evaluate_catalog_against_state(
            catalog=cat,
            system_profile=desktop_profile,
            probes=fake_probes,
            reg_reader=lambda h, p, n: fake_reg.get((h, p, n)),
            key_exists_fn=lambda h, p: False,
        )
        detected_myths = {m["id"] for m in res_myths["harmful_or_myth_detected"]}
        for mid in ("MYTH-01", "MYTH-02", "MYTH-03", "MYTH-04", "MYTH-05", "MYTH-06", "MYTH-07", "MYTH-08", "MYTH-09", "MYTH-10"):
            self.assertIn(mid, detected_myths, f"Expected myth detector {mid} to fire")
        # Low-RAM + iGPU-only skips STO-03, GPU-07, GPU-08, DEB-07
        skip_low = {s["id"] for s in res_myths["skipped_not_applicable"]}
        self.assertTrue({"STO-03", "GPU-07", "GPU-08", "DEB-07"}.issubset(skip_low))


class TestDriverAdvisorAndStressProfiler(unittest.TestCase):
    def test_driver_url_whitelist_and_catalog_html_parsers(self) -> None:
        self.assertTrue(is_allowed_driver_url("https://catalog.s.download.windowsupdate.com/d/msdownload/update/driver/test.cab"))
        self.assertFalse(is_allowed_driver_url("https://evil-drivers.example.com/test.cab"))
        self.assertFalse(is_allowed_driver_url("file:///C:/Windows/cmd.exe"))

        sample_search = """
        <table>
          <tr id="11111111-2222-3333-4444-555555555555_R0">
            <td><input/></td><td>Intel - System - 10.1.18836.8283</td><td>Windows 10</td><td>Drivers</td><td>1/15/2022</td><td>10.1.18836.8283</td><td>64 KB</td>
          </tr>
          <tr id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee_R1">
            <td><input/></td><td>Intel - System - 10.1.19600.8418</td><td>Windows 11</td><td>Drivers</td><td>6/10/2025</td><td>10.1.19600.8418</td><td>72 KB</td>
          </tr>
          <tr id="99999999-8888-7777-6666-555555555555_R2">
            <td><input/></td><td>Intel ARM64 System Driver</td><td>Windows 11 ARM64</td><td>Drivers</td><td>9/1/2026</td><td>10.2.0.1</td><td>70 KB</td>
          </tr>
        </table>
        """
        parsed = parse_catalog_search_html(sample_search, os_target="Windows 11")
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["update_id"], "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        self.assertEqual(parsed[0]["last_updated"], "2025-06-10")

        sample_dlg = """
        downloadInformation[0].files[0].url = 'http://catalog.s.download.windowsupdate.com/c/msdownload/update/driver/drvs/2025/06/test_abc.cab';
        downloadInformation[0].files[1].url = 'https://untrusted.badsite.net/malware.cab';
        """
        urls = parse_download_dialog_html(sample_dlg)
        self.assertEqual(urls, ["https://catalog.s.download.windowsupdate.com/c/msdownload/update/driver/drvs/2025/06/test_abc.cab"])

    def test_stress_profiler_verdict_healthy_vs_degraded(self) -> None:
        healthy = analyze_stress_telemetry(
            counters={
                r"\processor(_total)\% processor time": {"min": 80.0, "avg": 92.0, "max": 99.0},
                r"\processor information(_total)\% processor performance": {"min": 115.0, "avg": 120.0, "max": 122.0},
                r"\processor(_total)\% dpc time": {"min": 0.1, "avg": 0.4, "max": 1.1},
                r"\processor(_total)\% interrupt time": {"min": 0.1, "avg": 0.3, "max": 0.8},
                r"\physicaldisk(_total)\avg. disk queue length": {"min": 0.0, "avg": 0.2, "max": 0.8},
            },
            ssd_metrics={"seq_write_mb_s": 1450.0, "flush_4k_p50_ms": 2.1, "flush_4k_p95_ms": 8.4, "flush_4k_max_ms": 18.0},
            gpu_samples=[
                {"ok": True, "name": "RTX 5070", "temp_c": 42.0, "power_draw_w": 15.0, "power_limit_w": 115.0, "clock_gr_mhz": 210, "pstate": "P8", "pcie_gen_current": 1, "pcie_gen_max": 4, "pcie_width_current": 16, "pcie_width_max": 16, "bar1_total_mib": 16384}
            ],
        )
        self.assertFalse(healthy["cpu_throttling_detected"])
        self.assertFalse(healthy["gpu_pcie_bottleneck_detected"])
        self.assertEqual(healthy["findings"], [])

        degraded = analyze_stress_telemetry(
            counters={
                r"\processor(_total)\% processor time": {"min": 75.0, "avg": 90.0, "max": 99.0},
                r"\processor information(_total)\% processor performance": {"min": 55.0, "avg": 68.0, "max": 95.0},
                r"\processor(_total)\% dpc time": {"min": 1.0, "avg": 3.2, "max": 7.4},
                r"\processor(_total)\% interrupt time": {"min": 0.5, "avg": 1.2, "max": 6.1},
            },
            ssd_metrics={"seq_write_mb_s": 95.0, "flush_4k_p50_ms": 14.0, "flush_4k_p95_ms": 82.0, "flush_4k_max_ms": 390.0},
            gpu_samples=[
                {"ok": True, "name": "RTX 3050", "temp_c": 86.0, "power_draw_w": 129.0, "power_limit_w": 130.0, "clock_gr_mhz": 1850, "pstate": "P0", "pcie_gen_current": 3, "pcie_gen_max": 4, "pcie_width_current": 4, "pcie_width_max": 16, "bar1_total_mib": 256}
            ],
        )
        self.assertTrue(degraded["cpu_throttling_detected"])
        self.assertTrue(degraded["dpc_latency_spike_detected"])
        self.assertTrue(degraded["interrupt_storm_detected"])
        self.assertTrue(degraded["ssd_flush_bottleneck_detected"])
        self.assertTrue(degraded["gpu_pcie_bottleneck_detected"])
        self.assertTrue(degraded["gpu_thermal_throttle_detected"])
        self.assertTrue(any(f["severity"] == "P0" and f["component"] == "GPU_PCIe" for f in degraded["findings"]))


class TestMcpServerHandshake(unittest.TestCase):
    def _send_framed(self, proc: subprocess.Popen[bytes], payload: dict) -> dict | None:
        raw = json.dumps(payload).encode("utf-8")
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
        proc.stdin.flush()
        if "id" not in payload:
            return None
        headers: dict[str, str] = {}
        while True:
            line = proc.stdout.readline()
            if not line or line in (b"\r\n", b"\n"):
                break
            k, v = line.decode("ascii").split(":", 1)
            headers[k.strip().lower()] = v.strip()
        length = int(headers["content-length"])
        body = proc.stdout.read(length)
        return json.loads(body.decode("utf-8"))

    def test_mcp_stdio_initialize_tools_list_and_gate(self) -> None:
        mcp_script = str(PLUGIN_ROOT / "scripts" / "pc_doctor_mcp.py")
        proc = subprocess.Popen(
            [sys.executable, mcp_script],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            init = self._send_framed(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}},
                },
            )
            self.assertIsNotNone(init)
            self.assertEqual(init["result"]["serverInfo"]["name"], "pc-doctor-mcp")

            self._send_framed(proc, {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})

            ping = self._send_framed(proc, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
            self.assertEqual(ping["result"], {})

            tools_resp = self._send_framed(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
            tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
            self.assertEqual(tool_names, EXPECTED_MCP_TOOLS)

            # Live MCP call to pc_apply_plan with confirmed=False must fail safely
            call_resp = self._send_framed(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "pc_apply_plan",
                        "arguments": {"confirmed": False, "backup_id": "none", "steps": []},
                    },
                },
            )
            self.assertTrue(call_resp["result"]["isError"])
            inner = json.loads(call_resp["result"]["content"][0]["text"])
            self.assertEqual(inner["error"], "CONFIRMATION_REQUIRED")
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=10)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
