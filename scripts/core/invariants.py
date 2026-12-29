"""Safety invariants, forbidden command filter, and Windows PowerShell 5.1 AST gate."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from . import CONFIG_PATH
from .ps_runner import run_ps, run_ps_json

SERVICE_MUTATION_RE = re.compile(
    r"(?i)(?:Set-Service|Stop-Service|sc(?:\.exe)?\s+(?:config|stop|delete)|"
    r"Set-ItemProperty[^\r\n]*\\Services\\(?P<regsvc>[A-Za-z0-9_.\-*]+))"
    r"(?:[^\r\n]*(?:-Name\s+)?['\"]?(?P<svc>[A-Za-z0-9_.\-*]+)['\"]?)?"
)

# Detect PowerShell 7+/bash chaining tokens `&&` or `||` outside simple single-quoted literals
PS51_CHAIN_RE = re.compile(r"(?:^|[^&])&&(?:[^&]|$)|(?:^|[^|])\|\|(?:[^|]|$)")


def load_invariants_config(config_path: Path | None = None) -> dict[str, Any]:
    """Load invariants policy from config/invariants.json."""
    path = config_path or CONFIG_PATH
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _matches_protected_service(name: str, config: dict[str, Any]) -> bool:
    if not name:
        return False
    low = name.strip().lower()
    for svc in config.get("protected_services", []):
        if low == svc.lower():
            return True
    for pat in config.get("protected_service_patterns", []):
        if fnmatch.fnmatch(low, pat.lower()):
            return True
    return False


def check_command_safety(
    ps_code: str,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Static safety gate against forbidden OS/security/service/destructive PowerShell actions."""
    cfg = config or load_invariants_config()
    violations: list[dict[str, str]] = []
    if not isinstance(ps_code, str) or not ps_code.strip():
        return {
            "ok": False,
            "violations": [{"id": "EMPTY_COMMAND", "reason": "PowerShell command is empty"}],
        }

    # 1. Check explicit forbidden regex rules
    for rule in cfg.get("forbidden_command_regexes", []):
        if re.search(rule["pattern"], ps_code):
            violations.append({"id": rule["id"], "reason": rule["reason"]})

    # 2. Check disabling/stopping protected services directly via Set-Service / Stop-Service / sc.exe / Registry
    for line in ps_code.splitlines():
        low_line = line.lower()
        mutates_svc = any(
            tok in low_line
            for tok in (
                "set-service",
                "stop-service",
                "sc.exe config",
                "sc config",
                "sc.exe stop",
                "sc stop",
                "sc.exe delete",
                "sc delete",
                "\\services\\",
            )
        )
        if not mutates_svc:
            continue
        # Only flag service mutation if disabling, stopping, deleting, or setting Start=4
        destructive_svc = bool(
            re.search(r"(?i)(disabled|stop-service|\bstop\b|\bdelete\b|-value\s+4\b|start\s*=\s*4)", line)
        )
        if not destructive_svc:
            continue
        # Check every word/token in the line against protected services & patterns
        tokens = re.findall(r"[A-Za-z0-9_.\-]+", line)
        for tok in tokens:
            if _matches_protected_service(tok, cfg):
                violations.append(
                    {
                        "id": "PROTECTED_SERVICE_MUTATION",
                        "reason": f"Attempt to stop/disable/delete protected service '{tok}'",
                    }
                )
                break

    # 3. Check PowerShell 5.1 incompatible chaining (&& / ||)
    # Strip single/double quoted strings to avoid false positives in messages/regexes
    unquoted = re.sub(r"'[^']*'|\"[^\"]*\"", " ", ps_code)
    if PS51_CHAIN_RE.search(unquoted):
        violations.append(
            {
                "id": "PS51_UNSUPPORTED_CHAINING",
                "reason": "Operators '&&' / '||' are invalid in Windows PowerShell 5.1",
            }
        )

    return {"ok": len(violations) == 0, "violations": violations}


def validate_ps_ast(snippets: list[tuple[str, str]], timeout: int = 35) -> dict[str, Any]:
    """Batch-validate PowerShell 5.1 syntax using official Language.Parser::ParseInput."""
    if not snippets:
        return {"ok": True, "checked_count": 0, "errors": []}

    payload = [{"label": label, "code": code} for label, code in snippets]
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        ) as tf:
            json.dump(payload, tf, ensure_ascii=False)
            tmp_path = tf.name

        escaped_path = tmp_path.replace("'", "''")
        ps = (
            f"$items = Get-Content -Raw -Encoding UTF8 '{escaped_path}' | ConvertFrom-Json\n"
            "$errs = @()\n"
            "foreach ($it in $items) {\n"
            "  $t = $null; $e = $null\n"
            "  [void][System.Management.Automation.Language.Parser]::ParseInput([string]$it.code, [ref]$t, [ref]$e)\n"
            "  if ($e -and $e.Count -gt 0) {\n"
            "    $errs += \"$($it.label): $($e[0].Message)\"\n"
            "  }\n"
            "}\n"
            "@{ ok = ($errs.Count -eq 0); checked_count = @($items).Count; errors = @($errs) } | ConvertTo-Json -Depth 4 -Compress\n"
        )
        res = run_ps_json(ps, timeout=timeout)
        if "errors" not in res:
            return {
                "ok": False,
                "checked_count": len(snippets),
                "errors": [res.get("error", "AST parser failed")],
            }
        return {
            "ok": bool(res.get("ok")) and len(res.get("errors", [])) == 0,
            "checked_count": int(res.get("checked_count", len(snippets))),
            "errors": list(res.get("errors", [])),
        }
    finally:
        if tmp_path:
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def check_system_invariants(
    config: dict[str, Any] | None = None,
    ps_snippets: list[tuple[str, str]] | None = None,
    strict_service_presence: bool = False,
    timeout: int = 35,
) -> dict[str, Any]:
    """Verify live Windows OS invariants + optional static safety and PS 5.1 AST validation."""
    cfg = config or load_invariants_config()
    svcs = cfg.get("protected_services", [])
    svcs_ps_array = ",".join("'" + s.replace("'", "''") + "'" for s in svcs)

    live_ps = rf"""
$svcs = @({svcs_ps_array})
$present = @()
$disabled = @()
$missing = @()
foreach ($s in $svcs) {{
    $obj = Get-Service -Name $s -ErrorAction SilentlyContinue
    if (-not $obj) {{
        $missing += $s
    }} else {{
        $present += @{{ name = $s; status = [string]$obj.Status; start_type = [string]$obj.StartType }}
        if ([string]$obj.StartType -eq 'Disabled') {{
            $disabled += $s
        }}
    }}
}}

$cs = Get-CimInstance Win32_ComputerSystem
$pfReg = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' -Name PagingFiles -ErrorAction SilentlyContinue).PagingFiles
$pfUsage = @(Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue)
$pagefileOk = [bool]($cs.AutomaticManagedPagefile -or ($pfReg -and ($pfReg -join '').Trim().Length -gt 0) -or $pfUsage.Count -gt 0)

$idleLines = @(powercfg /qh SCHEME_CURRENT SUB_PROCESSOR 5d76a2ca-e8c0-402f-a133-2158492d58ad 2>&1)
$idleAcVal = $null
foreach ($l in $idleLines) {{
    if ($l -match '0x[0-9a-fA-F]{{8}}' -and ($l -match 'AC|от сети')) {{
        $idleAcVal = [Convert]::ToInt32($matches[0], 16)
        break
    }}
}}
$cstatesOk = ($null -eq $idleAcVal) -or ($idleAcVal -eq 0)

@{{
    ok = $true
    protected_services_present = $present
    protected_services_disabled = $disabled
    protected_services_missing = $missing
    pagefile_ok = $pagefileOk
    cstates_ok = $cstatesOk
    idle_disable_ac = $idleAcVal
}} | ConvertTo-Json -Depth 5 -Compress
"""
    live = run_ps_json(live_ps, timeout=timeout)
    failures: list[str] = []
    if not live.get("ok"):
        failures.append(f"Live invariant query failed: {live.get('error')}")
    else:
        for svc in live.get("protected_services_disabled", []):
            failures.append(f"DISABLED_PROTECTED_SERVICE:{svc}")
        if strict_service_presence:
            for svc in live.get("protected_services_missing", []):
                failures.append(f"MISSING_PROTECTED_SERVICE:{svc}")
        if not live.get("pagefile_ok", False):
            failures.append("PAGEFILE_DISABLED_OR_MISSING")
        if not live.get("cstates_ok", False):
            failures.append(f"CPU_CSTATES_DISABLED (IDLEDISABLE={live.get('idle_disable_ac')})")

    safety_results: list[dict[str, Any]] = []
    ast_result: dict[str, Any] = {"ok": True, "checked_count": 0, "errors": []}
    if ps_snippets:
        for label, code in ps_snippets:
            chk = check_command_safety(code, cfg)
            if not chk["ok"]:
                safety_results.append({"label": label, "violations": chk["violations"]})
                failures.append(f"SAFETY_VIOLATION:{label}:{chk['violations'][0]['id']}")
        ast_result = validate_ps_ast(ps_snippets, timeout=timeout)
        if not ast_result["ok"]:
            for err in ast_result["errors"]:
                failures.append(f"PS_AST_ERROR:{err}")

    return {
        "ok": len(failures) == 0,
        "failures": failures,
        "live_invariants": live,
        "safety_violations": safety_results,
        "ast_validation": ast_result,
    }
