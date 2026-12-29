"""Safe Windows PowerShell 5.1 subprocess runner (stdlib-only, zero console flash)."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile
import time
from typing import Any

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

PS_UTF8_PROLOGUE = (
    "$ErrorActionPreference = 'SilentlyContinue'\n"
    "$ProgressPreference = 'SilentlyContinue'\n"
    "$OutputEncoding = [System.Text.Encoding]::UTF8\n"
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
)


def run_ps(
    script: str,
    timeout: int = 45,
    stop_on_error: bool = False,
) -> dict[str, Any]:
    """Run a Windows PowerShell 5.1 snippet cleanly and return structured output."""
    prologue = PS_UTF8_PROLOGUE
    if stop_on_error:
        prologue = prologue.replace("'SilentlyContinue'", "'Stop'", 1)
    full_script = prologue + script
    t0 = time.perf_counter()
    tmp_path: str | None = None
    try:
        # Use EncodedCommand for compact scripts; temp UTF-8-BOM file for large ones
        raw_utf16 = full_script.encode("utf-16le")
        if len(raw_utf16) <= 5500:
            encoded = base64.b64encode(raw_utf16).decode("ascii")
            cmd = [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                encoded,
            ]
        else:
            with tempfile.NamedTemporaryFile(
                "w", suffix=".ps1", delete=False, encoding="utf-8-sig"
            ) as tf:
                tf.write(full_script)
                tmp_path = tf.name
            cmd = [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                tmp_path,
            ]

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=timeout,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
            "elapsed_ms": elapsed_ms,
        }
    except subprocess.TimeoutExpired:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "ok": False,
            "returncode": -1,
            "stdout": "",
            "stderr": f"PowerShell timeout after {timeout}s",
            "elapsed_ms": elapsed_ms,
        }
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "ok": False,
            "returncode": -2,
            "stdout": "",
            "stderr": str(exc),
            "elapsed_ms": elapsed_ms,
        }
    finally:
        if tmp_path:
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def run_ps_json(script: str, timeout: int = 45) -> dict[str, Any]:
    """Run a PowerShell script expected to emit a single JSON object on stdout."""
    res = run_ps(script, timeout=timeout)
    out = res["stdout"].lstrip("\ufeff").strip()
    if not out:
        return {
            "ok": False,
            "error": res["stderr"] or "Empty PowerShell JSON output",
            "returncode": res["returncode"],
            "elapsed_ms": res["elapsed_ms"],
        }
    # Locate first JSON object/array boundary in case of stray warnings
    start_idx = min(
        [idx for idx in (out.find("{"), out.find("[")) if idx >= 0],
        default=-1,
    )
    if start_idx > 0:
        out = out[start_idx:]
    try:
        parsed = json.loads(out, strict=False)
        if isinstance(parsed, dict):
            parsed.setdefault("ok", res["ok"])
            parsed["elapsed_ms"] = res["elapsed_ms"]
            if res["stderr"]:
                parsed.setdefault("ps_stderr", res["stderr"][:500])
            return parsed
        return {
            "ok": res["ok"],
            "data": parsed,
            "elapsed_ms": res["elapsed_ms"],
        }
    except json.JSONDecodeError as exc:
        return {
            "ok": False,
            "error": f"Failed to parse PowerShell JSON: {exc}",
            "raw_head": out[:600],
            "stderr": res["stderr"][:400],
            "elapsed_ms": res["elapsed_ms"],
        }
