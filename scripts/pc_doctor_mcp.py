#!/usr/bin/env python3
"""pc-doctor-mcp — Local Windows Deep Diagnostics, Benchmark & Safe Optimization MCP Server.

Stdlib-only Python 3.15+ stdio JSON-RPC 2.0 server (supports Content-Length framing and NDJSON)
plus --cli direct invocation mode. Never writes non-protocol text to stdout.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

# Ensure scripts/ is importable regardless of CWD
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from core.backup_apply import apply_plan, create_backup_snapshot, rollback_backup
from core.driver_advisor import advise_drivers
from core.events_services import collect_events_services
from core.hardware_smart import collect_hardware_smart
from core.invariants import check_system_invariants
from core.inventory import collect_inventory
from core.perf_bench import collect_perf_audit, run_benchmark
from core.stress_profiler import run_stress_profile
from core.tweak_engine import audit_tweaks
from core.visual_ui import collect_visual_audit

SERVER_NAME = "pc-doctor-mcp"
SERVER_VERSION = "2.0.0"
_EOF_SENTINEL = object()

TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "pc_inventory",
        "description": (
            "Read-only Windows system passport: OS build, uptime, admin elevation, pending reboot/PFRO, "
            "CPU, RAM DIMMs & hardware reserved memory, motherboard/BIOS, GPUs/VRAM/WDDM, volumes, active power scheme."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "pc_events_services",
        "description": (
            "Read-only deep audit of Windows Event Logs (Level 1-2 + repeated Level 3), Kernel-Power 41/BSOD, "
            "graphics/storage errors, minidumps & CrashControl, reliability index, Auto/Stopped services (with Delayed/Trigger flags), "
            "SCM errors, DISM /CheckHealth, WMI repository, WinRE status, and failing scheduled tasks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "days": {"type": "integer", "minimum": 1, "maximum": 90, "default": 14},
                "max_groups": {"type": "integer", "minimum": 1, "maximum": 50, "default": 15},
                "include_dism": {"type": "boolean", "default": True},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "pc_hardware_smart",
        "description": (
            "Read-only audit of PnP devices with errors (ConfigManagerErrorCode != 0), physical disks & storage reliability, "
            "raw 12-byte WMI SMART attribute decoder & risk verdict, TRIM status, network adapters & packet stats, "
            "audio/USB controllers, and live NVIDIA PCIe link/ReBAR/power telemetry via nvidia-smi."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "pc_perf_bench",
        "description": (
            "Read-only performance bottleneck audit (powercfg /qh hidden CPU/PCIe/disk settings, VBS, pagefile, "
            "DPC/Interrupt/CPU/Disk counters, top processes, startup entries, fast gaming/OS registry tuning checks) "
            "and/or deterministic CPU/Timer Jitter/SSD 4K IO micro-benchmark with before/after comparison."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["audit", "bench", "both"],
                    "default": "both",
                },
                "counter_samples": {"type": "integer", "minimum": 1, "maximum": 15, "default": 3},
                "bench_label": {"type": "string", "default": "latest"},
                "compare_with": {"type": "string", "description": "Optional previous benchmark label to diff against."},
                "save_bench": {"type": "boolean", "default": True},
                "bench_dir": {"type": "string", "description": "Optional override directory for benchmark JSON files."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "pc_visual_audit",
        "description": (
            "Read-only visual & display subsystem audit: monitors (WMI + EnumDisplaySettings current vs max Hz/resolution), "
            "DPI, ClearType/Avalon, FontSubstitutes & Segoe UI file integrity, VisualFX, HAGS/MPO, HDR/ICC, "
            "shell processes, and live dwm.exe CPU/GPU utilization sample."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dwm_sample_sec": {"type": "integer", "minimum": 1, "maximum": 30, "default": 15},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "pc_invariants_check",
        "description": (
            "Read-only safety verification gate: verifies all protected Windows/user services, pagefile, and CPU C-states "
            "are intact, and optionally runs static safety + Windows PowerShell 5.1 AST syntax validation on candidate scripts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "strict_service_presence": {"type": "boolean", "default": False},
                "ps_snippets": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "label": {"type": "string"},
                            "code": {"type": "string"},
                        },
                        "required": ["label", "code"],
                    },
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "pc_tweak_audit",
        "description": (
            "Read-only universal Windows 10/11 optimization & anti-myth audit against the curated 10-source catalog "
            "(AtlasOS, ReviOS, WinUtil, Win11Debloat, RyTuneX, ET-Optimizer, Hellzerg Optimizer, BoosterX, PC_Opt_Evolution, technical guides). "
            "Auto-filters by OS/Desktop-vs-Laptop/CPU/RAM/GPU, returns Tier-1 & Tier-2 recommendations with AST-verified PowerShell steps, "
            "and actively flags harmful internet myths/placebo tweaks currently present on the PC."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "category_filter": {
                    "type": "string",
                    "description": "Optional category filter (e.g. kernel_scheduler, cpu_power, gpu_directx_msi, memory_storage, network_nic, input_usb_hid, debloat_privacy_tasks, visual_display_oled, recovery_diagnostics, anti_myth_detectors).",
                },
                "include_already_applied": {"type": "boolean", "default": True},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "pc_driver_advisor",
        "description": (
            "Read-only universal WHQL driver advisor: scans PnP devices for missing drivers (ErrCode 28) or outdated (>N years) "
            "hardware drivers, queries official Microsoft Update Catalog by HardwareID, and returns whitelisted HTTPS windowsupdate.com "
            "WHQL .cab URLs plus signed Phase 2 install templates."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "online_lookup": {"type": "boolean", "default": True},
                "stale_years": {"type": "integer", "minimum": 1, "maximum": 15, "default": 3},
                "max_lookups": {"type": "integer", "minimum": 0, "maximum": 12, "default": 6},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "pc_stress_profile",
        "description": (
            "Controlled short (4-30s) read-only load profiler across multi-core CPU compute, temp SSD sequential + 4K fsync flush latency, "
            "live DPC/Interrupt/Processor Performance counters, and live NVIDIA GPU temperature/power/clocks/PCIe link width & gen under load."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "duration_sec": {"type": "integer", "minimum": 4, "maximum": 30, "default": 12},
                "cpu_threads": {"type": "integer", "minimum": 1, "maximum": 128},
                "include_ssd_test": {"type": "boolean", "default": True},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "pc_backup_snapshot",
        "description": (
            "Phase 2 pre-flight backup: exports specified (or default) Windows registry hives to .reg files, "
            "attempts Checkpoint-Computer restore point creation, writes manifest.json, and generates standalone rollback.ps1."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "registry_keys": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Registry keys to export (defaults to invariants.json default_registry_backups).",
                },
                "description": {"type": "string", "default": "pc-doctor-snapshot"},
                "create_restore_point": {"type": "boolean", "default": True},
                "backup_root": {"type": "string", "description": "Optional override directory for backups."},
                "dry_run": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "pc_apply_plan",
        "description": (
            "Phase 2 hard-gated execution engine: physically refuses execution unless confirmed=true AND a valid "
            "backup_id exists AND every step passes safety + PS 5.1 AST checks. Executes steps one-by-one with "
            "post-step pc_invariants_check and automatic step rollback on failure or invariant violation."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "confirmed": {
                    "type": "boolean",
                    "description": "Must be explicitly true ONLY after the operator approved the exact steps.",
                },
                "backup_id": {
                    "type": "string",
                    "description": "Backup snapshot ID returned by pc_backup_snapshot.",
                },
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "tier": {"type": "string", "enum": ["tier1", "tier2"]},
                            "title": {"type": "string"},
                            "apply_ps": {"type": "string"},
                            "revert_ps": {"type": "string"},
                            "verify_ps": {"type": "string"},
                        },
                        "required": ["id", "tier", "apply_ps", "revert_ps"],
                    },
                },
                "backup_root": {"type": "string"},
            },
            "required": ["confirmed", "backup_id", "steps"],
            "additionalProperties": False,
        },
    },
    {
        "name": "pc_rollback",
        "description": (
            "Reverts either a single applied step_id or an entire backup_id snapshot (steps in LIFO order + .reg imports)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "backup_id": {"type": "string"},
                "step_id": {"type": "string", "description": "Optional single step ID to revert."},
                "backup_root": {"type": "string"},
            },
            "required": ["backup_id"],
            "additionalProperties": False,
        },
    },
]


def dispatch_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Route MCP tool calls to core modules."""
    if name == "pc_inventory":
        return collect_inventory()

    if name == "pc_events_services":
        return collect_events_services(
            days=int(args.get("days", 14)),
            max_groups=int(args.get("max_groups", 15)),
            include_dism=bool(args.get("include_dism", True)),
        )

    if name == "pc_hardware_smart":
        return collect_hardware_smart()

    if name == "pc_perf_bench":
        mode = str(args.get("mode", "both"))
        out: dict[str, Any] = {"ok": True, "mode": mode}
        if mode in ("audit", "both"):
            audit = collect_perf_audit(counter_samples=int(args.get("counter_samples", 3)))
            out["audit"] = audit
            if not audit.get("ok"):
                out["ok"] = False
        if mode in ("bench", "both"):
            bench = run_benchmark(
                label=str(args.get("bench_label", "latest")),
                bench_dir=args.get("bench_dir"),
                compare_with=args.get("compare_with"),
                save=bool(args.get("save_bench", True)),
            )
            out["benchmark"] = bench
            if not bench.get("ok"):
                out["ok"] = False
        return out

    if name == "pc_visual_audit":
        return collect_visual_audit(dwm_sample_sec=int(args.get("dwm_sample_sec", 15)))

    if name == "pc_invariants_check":
        raw_snips = args.get("ps_snippets") or []
        snippets = [
            (str(it.get("label", f"snip_{i}")), str(it.get("code", "")))
            for i, it in enumerate(raw_snips)
            if isinstance(it, dict)
        ]
        return check_system_invariants(
            ps_snippets=snippets or None,
            strict_service_presence=bool(args.get("strict_service_presence", False)),
        )

    if name == "pc_tweak_audit":
        return audit_tweaks(
            category_filter=args.get("category_filter"),
            include_already_applied=bool(args.get("include_already_applied", True)),
        )

    if name == "pc_driver_advisor":
        return advise_drivers(
            online_lookup=bool(args.get("online_lookup", True)),
            stale_years=int(args.get("stale_years", 3)),
            max_lookups=int(args.get("max_lookups", 6)),
        )

    if name == "pc_stress_profile":
        return run_stress_profile(
            duration_sec=int(args.get("duration_sec", 12)),
            cpu_threads=args.get("cpu_threads"),
            include_ssd_test=bool(args.get("include_ssd_test", True)),
        )

    if name == "pc_backup_snapshot":
        return create_backup_snapshot(
            registry_keys=args.get("registry_keys"),
            description=str(args.get("description", "pc-doctor-snapshot")),
            backup_root=args.get("backup_root"),
            create_restore_point=bool(args.get("create_restore_point", True)),
            dry_run=bool(args.get("dry_run", False)),
        )

    if name == "pc_apply_plan":
        return apply_plan(
            steps=args.get("steps") or [],
            confirmed=args.get("confirmed"),
            backup_id=str(args.get("backup_id", "")),
            backup_root=args.get("backup_root"),
        )

    if name == "pc_rollback":
        return rollback_backup(
            backup_id=str(args.get("backup_id", "")),
            step_id=args.get("step_id"),
            backup_root=args.get("backup_root"),
        )

    return {"ok": False, "error": f"Unknown tool: {name}"}


def _read_mcp_message() -> tuple[Any, bool]:
    """Read one JSON-RPC message (supports both Content-Length framing and newline-delimited JSON)."""
    inp = sys.stdin.buffer
    while True:
        line = inp.readline()
        if not line:
            return _EOF_SENTINEL, False
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:") or (
            b":" in stripped and not stripped.startswith(b"{") and not stripped.startswith(b"[")
        ):
            headers: dict[str, str] = {}
            cur = stripped
            while True:
                if b":" in cur:
                    k, v = cur.split(b":", 1)
                    headers[k.strip().lower().decode("ascii", errors="ignore")] = v.strip().decode(
                        "ascii", errors="ignore"
                    )
                hdr = inp.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
                cur = hdr.strip()
            if "content-length" not in headers:
                raise ValueError("Missing Content-Length header in framed MCP message")
            length = int(headers["content-length"])
            if length < 0 or length > 32 * 1024 * 1024:
                raise ValueError(f"Invalid Content-Length: {length}")
            body = inp.read(length)
            if len(body) < length:
                return _EOF_SENTINEL, True
            return json.loads(body.decode("utf-8")), True
        return json.loads(stripped.decode("utf-8")), False


def _write_mcp_response(payload: dict[str, Any], use_content_length: bool) -> None:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    out = sys.stdout.buffer
    if use_content_length:
        header = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        out.write(header + raw)
    else:
        out.write(raw + b"\n")
    out.flush()


def run_mcp_stdio() -> None:
    """Main stdio JSON-RPC 2.0 loop."""
    while True:
        try:
            msg, framed = _read_mcp_message()
        except Exception as exc:
            sys.stderr.write(f"[{SERVER_NAME}] read error: {exc}\n")
            sys.stderr.flush()
            break

        if msg is _EOF_SENTINEL:
            break

        if not isinstance(msg, dict):
            _write_mcp_response(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
                },
                use_content_length=framed,
            )
            continue

        method = msg.get("method")
        msg_id = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        # Notifications have no id and expect no response
        if msg_id is None:
            continue

        try:
            if method == "initialize":
                req_ver = params.get("protocolVersion") or "2024-11-05"
                resp: dict[str, Any] = {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "protocolVersion": req_ver,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                    },
                }
            elif method == "ping":
                resp = {"jsonrpc": "2.0", "id": msg_id, "result": {}}
            elif method == "tools/list":
                resp = {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS_SCHEMA}}
            elif method == "tools/call":
                t_name = str(params.get("name", ""))
                t_args = params.get("arguments") or {}
                if not isinstance(t_args, dict):
                    raise ValueError("Tool arguments must be a JSON object")
                result = dispatch_tool(t_name, t_args)
                resp = {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [
                            {"type": "text", "text": json.dumps(result, ensure_ascii=False, indent=2)}
                        ],
                        "isError": not bool(result.get("ok", True)),
                    },
                }
            else:
                resp = {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }
        except Exception as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32000, "message": str(exc)},
            }

        _write_mcp_response(resp, use_content_length=framed)


def main() -> None:
    parser = argparse.ArgumentParser(description=f"{SERVER_NAME} v{SERVER_VERSION}")
    parser.add_argument("--cli", dest="cli_tool", default="", help="Run a single tool directly and emit JSON.")
    parser.add_argument("--json-args", default="{}", help="JSON arguments for --cli mode.")
    parser.add_argument("--json-file", default="", help="JSON file path (or '-' for stdin) for --cli mode.")
    args = parser.parse_args()

    if args.cli_tool:
        if args.json_file == "-":
            parsed = json.loads(sys.stdin.read().lstrip("\ufeff"))
        elif args.json_file:
            parsed = json.loads(Path(args.json_file).read_text(encoding="utf-8-sig"))
        else:
            parsed = json.loads(args.json_args.lstrip("\ufeff"))
        res = dispatch_tool(args.cli_tool, parsed)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        if not res.get("ok", True):
            sys.exit(1)
    else:
        run_mcp_stdio()


if __name__ == "__main__":
    main()
