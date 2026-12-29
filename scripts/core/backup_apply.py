"""Phase 2 backup snapshots, hard-gated plan execution with auto-rollback, and standalone rollback."""

from __future__ import annotations

import datetime as dt
import json
import re
import subprocess
from pathlib import Path
from typing import Any, Callable

from . import DEFAULT_BACKUP_ROOT
from .invariants import (
    check_command_safety,
    check_system_invariants,
    load_invariants_config,
    validate_ps_ast,
)
from .ps_runner import CREATE_NO_WINDOW, run_ps

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:
    winreg = None

SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._\-]{1,80}$")


def _read_system_restore_config() -> dict[str, Any]:
    if winreg is None:
        return {"frequency_min": None, "disable_sr": None}
    sub = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore"
    freq = None
    dis = None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub, 0, winreg.KEY_READ) as k:
            try:
                freq, _ = winreg.QueryValueEx(k, "SystemRestorePointCreationFrequency")
            except OSError:
                freq = None
            try:
                dis, _ = winreg.QueryValueEx(k, "DisableSR")
            except OSError:
                dis = None
    except OSError:
        pass
    return {
        "frequency_min": freq,
        "throttle_24h_default": freq is None,
        "disable_sr": dis,
    }


def _sanitize_filename(reg_key: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_\-]+", "_", reg_key.strip("\\/"))
    return cleaned[:90] + ".reg"


def _write_rollback_ps1(backup_dir: Path, manifest: dict[str, Any]) -> Path:
    lines = [
        "# Auto-generated standalone rollback script by pc-doctor",
        f"# Backup ID: {manifest['backup_id']}",
        f"# Created:   {manifest['created_at']}",
        "$ErrorActionPreference = 'Continue'",
        "$OutputEncoding = [System.Text.Encoding]::UTF8",
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8",
        "",
    ]
    applied = [s for s in manifest.get("applied_steps", []) if s.get("status") == "applied"]
    if applied:
        lines.append("Write-Output '=== Reverting applied steps (LIFO) ==='")
        for step in reversed(applied):
            sid = step.get("id", "unknown")
            rev = step.get("revert_ps", "")
            if rev.strip():
                lines.append(f"Write-Output 'Reverting step {sid}...'")
                lines.append(rev.strip())
                lines.append("")

    reg_files = [r for r in manifest.get("registry_exports", []) if r.get("exported")]
    if reg_files:
        lines.append("Write-Output '=== Restoring exported registry backups ==='")
        for rf in reg_files:
            fname = rf["file"]
            lines.append(f"Write-Output 'Importing {fname}...'")
            lines.append(f"reg.exe import \"$PSScriptRoot\\{fname}\"")
        lines.append("")

    lines.append("Write-Output 'ROLLBACK_COMPLETE'")
    rb_path = backup_dir / "rollback.ps1"
    rb_path.write_text("\n".join(lines) + "\n", encoding="utf-8-sig")
    return rb_path


def create_backup_snapshot(
    registry_keys: list[str] | None = None,
    description: str = "pc-doctor-snapshot",
    backup_root: Path | str | None = None,
    create_restore_point: bool = True,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Export target registry hives to .reg files, attempt restore point, and generate rollback.ps1."""
    cfg = load_invariants_config()
    keys = registry_keys if registry_keys is not None else cfg.get("default_registry_backups", [])
    root = Path(backup_root) if backup_root else DEFAULT_BACKUP_ROOT
    ts_id = dt.datetime.now().strftime("%Y-%m-%d_%H%M%S")
    backup_dir = root / ts_id
    # Avoid collision if called twice in the same second
    suffix = 1
    while backup_dir.exists():
        ts_id = f"{dt.datetime.now().strftime('%Y-%m-%d_%H%M%S')}_{suffix}"
        backup_dir = root / ts_id
        suffix += 1
    backup_dir.mkdir(parents=True, exist_ok=True)

    exports: list[dict[str, Any]] = []
    infra_blockers: list[str] = []

    for rk in keys:
        fname = _sanitize_filename(rk)
        out_path = backup_dir / fname
        if dry_run:
            out_path.write_text(
                f"Windows Registry Editor Version 5.00\r\n; DRY RUN export for {rk}\r\n",
                encoding="utf-16",
            )
            exports.append({"key": rk, "file": fname, "exported": True, "bytes": out_path.stat().st_size, "dry_run": True})
            continue
        try:
            proc = subprocess.run(
                ["reg.exe", "export", rk, str(out_path), "/y"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=CREATE_NO_WINDOW,
                timeout=20,
            )
            ok = proc.returncode == 0 and out_path.exists() and out_path.stat().st_size > 0
            exports.append(
                {
                    "key": rk,
                    "file": fname,
                    "exported": ok,
                    "bytes": out_path.stat().st_size if out_path.exists() else 0,
                    "message": (proc.stdout or proc.stderr).strip()[:200],
                }
            )
        except Exception as exc:
            exports.append({"key": rk, "file": fname, "exported": False, "bytes": 0, "message": str(exc)})

    sr_cfg = _read_system_restore_config()
    rp_status = "skipped"
    if create_restore_point and not dry_run:
        safe_desc = re.sub(r"[^A-Za-z0-9 _\-]", "", description)[:60] or "pc-doctor-snapshot"
        rp_res = run_ps(
            f"Checkpoint-Computer -Description '{safe_desc}' -RestorePointType MODIFY_SETTINGS -ErrorAction Stop; Write-Output 'RP_OK'",
            timeout=60,
            stop_on_error=True,
        )
        if rp_res["ok"] and "RP_OK" in rp_res["stdout"]:
            rp_status = "created"
        else:
            rp_status = "infra-blocker"
            hint = (
                " (hint: set SystemRestorePointCreationFrequency=0 to lift the 24h throttle)"
                if sr_cfg.get("throttle_24h_default")
                else ""
            )
            infra_blockers.append(
                f"Checkpoint-Computer unavailable: {rp_res['stderr'] or rp_res['stdout'] or 'unknown error'}{hint}"
            )
    elif dry_run:
        rp_status = "dry_run_skipped"

    manifest: dict[str, Any] = {
        "backup_id": ts_id,
        "backup_dir": str(backup_dir),
        "description": description,
        "created_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "restore_point_status": rp_status,
        "system_restore_config": sr_cfg,
        "registry_exports": exports,
        "applied_steps": [],
        "infra_blockers": infra_blockers,
    }
    manifest_path = backup_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    rb_path = _write_rollback_ps1(backup_dir, manifest)

    return {
        "ok": True,
        "backup_id": ts_id,
        "backup_dir": str(backup_dir),
        "manifest_path": str(manifest_path),
        "rollback_script": str(rb_path),
        "restore_point_status": rp_status,
        "system_restore_config": sr_cfg,
        "exported_count": sum(1 for e in exports if e["exported"]),
        "total_requested": len(keys),
        "registry_exports": exports,
        "infra_blockers": infra_blockers,
    }


def apply_plan(
    steps: list[dict[str, Any]],
    confirmed: Any,
    backup_id: str,
    backup_root: Path | str | None = None,
    executor: Callable[[str], dict[str, Any]] | None = None,
    invariant_checker: Callable[[], dict[str, Any]] | None = None,
    skip_ast_for_mock: bool = False,
) -> dict[str, Any]:
    """Execute confirmed Tier-1/Tier-2 optimization steps one-by-one with post-step invariant gate & auto-rollback."""
    # HARD GATE 1: Explicit boolean confirmation
    if confirmed is not True:
        return {
            "ok": False,
            "error": "CONFIRMATION_REQUIRED",
            "message": "pc_apply_plan rejected: confirmed must be explicitly boolean true after operator approval.",
        }

    # HARD GATE 2: Existing verified backup manifest
    if not isinstance(backup_id, str) or not SAFE_ID_RE.match(backup_id):
        return {
            "ok": False,
            "error": "BACKUP_REQUIRED",
            "message": "pc_apply_plan rejected: valid backup_id from pc_backup_snapshot is required.",
        }
    root = Path(backup_root) if backup_root else DEFAULT_BACKUP_ROOT
    backup_dir = root / backup_id
    manifest_path = backup_dir / "manifest.json"
    if not manifest_path.exists():
        return {
            "ok": False,
            "error": "BACKUP_NOT_FOUND",
            "message": f"Backup manifest not found: {manifest_path}",
        }

    if not isinstance(steps, list) or len(steps) == 0:
        return {
            "ok": False,
            "error": "EMPTY_PLAN",
            "message": "No optimization steps provided.",
        }

    # HARD GATE 3: Schema, static safety, and PowerShell 5.1 AST preflight on ALL steps before any execution
    cfg = load_invariants_config()
    snippets: list[tuple[str, str]] = []
    preflight_errors: list[str] = []

    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            preflight_errors.append(f"step[{idx}]: must be an object")
            continue
        sid = str(step.get("id", "")).strip()
        tier = str(step.get("tier", "")).strip().lower()
        apply_ps = str(step.get("apply_ps", "")).strip()
        revert_ps = str(step.get("revert_ps", "")).strip()
        if not sid:
            preflight_errors.append(f"step[{idx}]: missing id")
        if tier not in ("tier1", "tier2"):
            preflight_errors.append(f"step[{sid or idx}]: tier must be 'tier1' or 'tier2'")
        if not apply_ps:
            preflight_errors.append(f"step[{sid or idx}]: missing apply_ps")
        if not revert_ps:
            preflight_errors.append(f"step[{sid or idx}]: missing revert_ps (every step must be reversible)")

        if apply_ps:
            chk_a = check_command_safety(apply_ps, cfg)
            if not chk_a["ok"]:
                for v in chk_a["violations"]:
                    preflight_errors.append(f"step[{sid}]:apply_ps:{v['id']}:{v['reason']}")
            snippets.append((f"{sid}:apply_ps", apply_ps))
        if revert_ps:
            chk_r = check_command_safety(revert_ps, cfg)
            if not chk_r["ok"]:
                for v in chk_r["violations"]:
                    preflight_errors.append(f"step[{sid}]:revert_ps:{v['id']}:{v['reason']}")
            snippets.append((f"{sid}:revert_ps", revert_ps))

    if preflight_errors:
        return {
            "ok": False,
            "error": "PREFLIGHT_SAFETY_FAILED",
            "errors": preflight_errors,
            "executed_steps": 0,
        }

    if not skip_ast_for_mock:
        ast_res = validate_ps_ast(snippets)
        if not ast_res["ok"]:
            return {
                "ok": False,
                "error": "PREFLIGHT_AST_FAILED",
                "errors": ast_res["errors"],
                "executed_steps": 0,
            }

    manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    exec_fn = executor or (lambda code: run_ps(code, timeout=60, stop_on_error=True))
    inv_fn = invariant_checker or (lambda: check_system_invariants(cfg))

    results: list[dict[str, Any]] = []
    halted = False
    halt_reason = ""

    for step in steps:
        sid = str(step["id"]).strip()
        apply_ps = str(step["apply_ps"]).strip()
        revert_ps = str(step["revert_ps"]).strip()
        verify_ps = str(step.get("verify_ps", "")).strip()

        apply_res = exec_fn(apply_ps)
        step_record: dict[str, Any] = {
            "id": sid,
            "tier": step["tier"],
            "title": step.get("title", sid),
            "apply_ok": bool(apply_res.get("ok")),
            "apply_stdout": str(apply_res.get("stdout", ""))[:500],
            "apply_stderr": str(apply_res.get("stderr", ""))[:500],
            "revert_ps": revert_ps,
            "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "auto_reverted": False,
            "status": "applied",
        }

        if not step_record["apply_ok"]:
            rev_res = exec_fn(revert_ps)
            step_record["status"] = "failed_auto_reverted"
            step_record["auto_reverted"] = True
            step_record["revert_ok"] = bool(rev_res.get("ok"))
            step_record["revert_output"] = (rev_res.get("stdout") or rev_res.get("stderr") or "")[:400]
            results.append(step_record)
            manifest.setdefault("applied_steps", []).append(step_record)
            halted = True
            halt_reason = f"Step '{sid}' failed execution and was automatically reverted."
            break

        # Post-step invariant verification gate
        inv_res = inv_fn()
        step_record["invariants_ok"] = bool(inv_res.get("ok"))
        if not step_record["invariants_ok"]:
            rev_res = exec_fn(revert_ps)
            step_record["status"] = "invariant_failed_auto_reverted"
            step_record["auto_reverted"] = True
            step_record["invariant_failures"] = inv_res.get("failures", [])
            step_record["revert_ok"] = bool(rev_res.get("ok"))
            step_record["revert_output"] = (rev_res.get("stdout") or rev_res.get("stderr") or "")[:400]
            results.append(step_record)
            manifest.setdefault("applied_steps", []).append(step_record)
            halted = True
            halt_reason = (
                f"Step '{sid}' violated OS invariants ({inv_res.get('failures', [])}) "
                f"and was automatically reverted."
            )
            break

        if verify_ps:
            v_res = exec_fn(verify_ps)
            step_record["verify_ok"] = bool(v_res.get("ok"))
            step_record["verify_output"] = (v_res.get("stdout") or v_res.get("stderr") or "")[:400]

        results.append(step_record)
        manifest.setdefault("applied_steps", []).append(step_record)

    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    rb_path = _write_rollback_ps1(backup_dir, manifest)

    return {
        "ok": not halted,
        "backup_id": backup_id,
        "rollback_script": str(rb_path),
        "halted": halted,
        "halt_reason": halt_reason,
        "results": results,
    }


def rollback_backup(
    backup_id: str,
    step_id: str | None = None,
    backup_root: Path | str | None = None,
    executor: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Revert either a single step_id or an entire backup_id snapshot (steps LIFO + .reg exports)."""
    if not isinstance(backup_id, str) or not SAFE_ID_RE.match(backup_id):
        return {"ok": False, "error": "INVALID_BACKUP_ID"}
    root = Path(backup_root) if backup_root else DEFAULT_BACKUP_ROOT
    backup_dir = root / backup_id
    manifest_path = backup_dir / "manifest.json"
    if not manifest_path.exists():
        return {"ok": False, "error": f"Manifest not found: {manifest_path}"}

    manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    exec_fn = executor or (lambda code: run_ps(code, timeout=60))
    reverted_steps: list[dict[str, Any]] = []
    restored_regs: list[dict[str, Any]] = []
    all_ok = True

    steps_to_revert = [s for s in manifest.get("applied_steps", []) if s.get("status") == "applied"]
    if step_id:
        steps_to_revert = [s for s in steps_to_revert if s.get("id") == step_id]
        if not steps_to_revert:
            return {"ok": False, "error": f"Applied step '{step_id}' not found in backup '{backup_id}'"}

    for s in reversed(steps_to_revert):
        rev_ps = str(s.get("revert_ps", "")).strip()
        r = exec_fn(rev_ps) if rev_ps else {"ok": False, "stderr": "No revert_ps recorded"}
        ok = bool(r.get("ok"))
        if not ok:
            all_ok = False
        else:
            s["status"] = "reverted"
            s["reverted_at"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        reverted_steps.append(
            {"id": s.get("id"), "ok": ok, "output": (r.get("stdout") or r.get("stderr") or "")[:300]}
        )

    # Only re-import .reg files on full backup rollback (when step_id is not specified)
    if not step_id:
        for rf in manifest.get("registry_exports", []):
            if not rf.get("exported"):
                continue
            reg_path = backup_dir / rf["file"]
            if not reg_path.exists():
                restored_regs.append({"file": rf["file"], "ok": False, "error": "file missing"})
                all_ok = False
                continue
            r = exec_fn(f'reg.exe import "{reg_path}"')
            ok = bool(r.get("ok"))
            if not ok:
                all_ok = False
            restored_regs.append(
                {"file": rf["file"], "key": rf.get("key"), "ok": ok, "output": (r.get("stdout") or r.get("stderr") or "")[:200]}
            )

    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    return {
        "ok": all_ok,
        "backup_id": backup_id,
        "step_id": step_id,
        "reverted_steps": reverted_steps,
        "restored_registry_files": restored_regs,
    }
