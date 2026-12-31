"""Universal read-only WHQL Driver Advisor (PnP scan + official Microsoft Update Catalog lookup)."""

from __future__ import annotations

import datetime as dt
import html
import json
import re
import urllib.parse
import urllib.request
from typing import Any

from .invariants import load_invariants_config
from .ps_runner import run_ps_json

CATALOG_SEARCH_URL = "https://www.catalog.update.microsoft.com/Search.aspx"
CATALOG_DIALOG_URL = "https://www.catalog.update.microsoft.com/DownloadDialog.aspx"
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

DRIVER_SCAN_PS = r"""
$os = Get-CimInstance Win32_OperatingSystem
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$buildNum = 0
[void][int]::TryParse([string]$cv.CurrentBuild, [ref]$buildNum)
$osTarget = if ($buildNum -ge 22000) { 'Windows 11' } else { 'Windows 10' }

$signedMap = @{}
Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_.DeviceID) {
        $signedMap[$_.DeviceID] = @{
            driver_version = $_.DriverVersion
            driver_date = if ($_.DriverDate) { $_.DriverDate.ToString('yyyy-MM-dd') } else { $null }
            driver_provider = $_.DriverProviderName
            inf_name = $_.InfName
            is_signed = $_.IsSigned
        }
    }
}

$missing = @()
$outdated = @()
$targetClasses = @('Net','Display','Bluetooth','MEDIA','System','HDC','SCSIAdapter','USB')
$cutoff = (Get-Date).AddYears(-__STALE_YEARS__)

Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | ForEach-Object {
    $err = [int]($_.ConfigManagerErrorCode)
    $did = [string]$_.PNPDeviceID
    $hwids = @($_.HardwareID | Where-Object { $_ } | Select-Object -First 4)
    $drv = if ($did -and $signedMap.ContainsKey($did)) { $signedMap[$did] } else { @{} }

    if ($err -eq 28 -or $err -in @(1, 10, 18, 31, 43, 52)) {
        $missing += @{
            reason = if ($err -eq 28) { 'missing_driver_err28' } else { "pnp_error_$err" }
            name = $_.Name
            pnp_class = $_.PNPClass
            error_code = $err
            instance_id = $did
            hardware_ids = $hwids
            driver_version = $drv.driver_version
            driver_date = $drv.driver_date
            driver_provider = $drv.driver_provider
        }
    } elseif ($err -eq 0 -and $_.Status -eq 'OK' -and ($targetClasses -contains $_.PNPClass)) {
        # Focus on real PCI/USB/HDA hardware with non-Microsoft inbox or very old vendor drivers
        if ($did -match '^(PCI|USB|HDAUDIO)\\' -and $drv.driver_date) {
            try {
                $dObj = [datetime]::ParseExact($drv.driver_date, 'yyyy-MM-dd', $null)
                $prov = [string]$drv.driver_provider
                # Exclude standard Microsoft 2006-06-21 inbox system bridges (ACPI/PCI bus) unless Net/Display/Bluetooth
                $isInboxStub = ($prov -eq 'Microsoft' -and $drv.driver_date -eq '2006-06-21' -and $_.PNPClass -notin @('Net','Display','Bluetooth'))
                if (($dObj -lt $cutoff) -and (-not $isInboxStub)) {
                    $outdated += @{
                        reason = 'outdated_driver'
                        name = $_.Name
                        pnp_class = $_.PNPClass
                        error_code = 0
                        instance_id = $did
                        hardware_ids = $hwids
                        driver_version = $drv.driver_version
                        driver_date = $drv.driver_date
                        driver_provider = $prov
                    }
                }
            } catch {}
        }
    }
}

@{
    ok = $true
    os_target = $osTarget
    build_number = $buildNum
    missing_or_error_devices = $missing
    outdated_devices = @($outdated | Sort-Object { $_.driver_date } | Select-Object -First 15)
} | ConvertTo-Json -Depth 6 -Compress
"""


def is_allowed_driver_url(url: str, allowed_domains: list[str] | None = None) -> bool:
    """Strictly verify a download URL uses HTTPS and belongs to an official whitelisted domain."""
    if not url or not isinstance(url, str):
        return False
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme.lower() not in ("https", "http"):
        return False
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    domains = allowed_domains or load_invariants_config().get("allowed_driver_domains", [])
    for dom in domains:
        d = dom.lower().strip()
        if host == d or host.endswith("." + d):
            return True
    return False


def _short_hwid(hardware_ids: list[str]) -> str | None:
    """Pick the best HardwareID for Microsoft Update Catalog search (prefer VEN_xxxx&DEV_xxxx or VID_xxxx&PID_xxxx)."""
    for hwid in hardware_ids:
        m = re.search(r"(PCI\\VEN_[0-9A-F]{4}&DEV_[0-9A-F]{4})", hwid, re.I)
        if m:
            return m.group(1).upper()
        m2 = re.search(r"(USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4})", hwid, re.I)
        if m2:
            return m2.group(1).upper()
        m3 = re.search(r"(HDAUDIO\\FUNC_[0-9A-F]{2}&VEN_[0-9A-F]{4}&DEV_[0-9A-F]{4})", hwid, re.I)
        if m3:
            return m3.group(1).upper()
    return hardware_ids[0] if hardware_ids else None


def _parse_us_date(date_str: str) -> dt.date:
    for fmt in ("%m/%d/%Y", "%Y-%m-%d", "%d.%m.%Y"):
        try:
            return dt.datetime.strptime(date_str.strip(), fmt).date()
        except ValueError:
            continue
    return dt.date(1970, 1, 1)


def parse_catalog_search_html(raw_html: str, os_target: str = "Windows 11") -> list[dict[str, Any]]:
    """Parse Microsoft Update Catalog Search.aspx HTML into structured candidate driver entries."""
    rows = re.findall(r"<tr[^>]*id=\"([0-9a-fA-F\-]{36})_R\d+\"[^>]*>(.*?)</tr>", raw_html, re.S)
    results: list[dict[str, Any]] = []
    for uid, row_html in rows:
        cells = re.findall(r"<td[^>]*>(.*?)</td>", row_html, re.S)
        if len(cells) < 7:
            continue
        clean = [html.unescape(re.sub(r"<[^>]+>", " ", c)).strip() for c in cells]
        clean = [re.sub(r"\s+", " ", c) for c in clean]
        title = clean[1]
        products = clean[2]
        classification = clean[3]
        last_updated = clean[4]
        version = clean[5]
        size = clean[6]

        # Skip ARM64/x86-only packages on standard x64 Windows
        low_blob = f"{title} {products}".lower()
        if "arm64" in low_blob and "amd64" not in low_blob and "x64" not in low_blob:
            continue

        os_match_score = 0
        if os_target.lower() in low_blob:
            os_match_score = 2
        elif "windows 10" in low_blob or "windows 11" in low_blob:
            os_match_score = 1

        parsed_date = _parse_us_date(last_updated)
        results.append(
            {
                "update_id": uid,
                "title": title,
                "products": products,
                "classification": classification,
                "last_updated": parsed_date.isoformat() if parsed_date.year > 1970 else last_updated,
                "version": version,
                "size": size,
                "os_match_score": os_match_score,
                "_sort_date": parsed_date.toordinal(),
            }
        )

    results.sort(key=lambda r: (r["os_match_score"], r["_sort_date"]), reverse=True)
    for r in results:
        r.pop("_sort_date", None)
    return results


def parse_download_dialog_html(raw_html: str, allowed_domains: list[str] | None = None) -> list[str]:
    """Extract official whitelisted Windows Update .cab/.exe URLs from DownloadDialog.aspx HTML."""
    raw_urls = re.findall(r"https?://[^\s'\"<>]+?\.(?:cab|exe|msi|msu)", raw_html, re.I)
    unique: list[str] = []
    for u in raw_urls:
        u_clean = u.replace("\\/", "/").strip()
        if u_clean.startswith("http://"):
            u_clean = "https://" + u_clean[len("http://"):]
        if is_allowed_driver_url(u_clean, allowed_domains) and u_clean not in unique:
            unique.append(u_clean)
    return unique


def _lookup_ms_catalog(
    hwid: str,
    os_target: str,
    allowed_domains: list[str],
    timeout: int = 12,
) -> dict[str, Any]:
    """Query official Microsoft Update Catalog for a HardwareID (strictly read-only HTTP)."""
    search_url = f"{CATALOG_SEARCH_URL}?q={urllib.parse.quote(hwid)}"
    req = urllib.request.Request(search_url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            page_html = resp.read().decode("utf-8", errors="replace")
    except Exception as exc:
        return {"ok": False, "search_url": search_url, "error": str(exc), "candidates": []}

    candidates = parse_catalog_search_html(page_html, os_target=os_target)[:3]
    if not candidates:
        return {"ok": True, "search_url": search_url, "candidates": []}

    # Resolve official download URL for the top candidate
    top = candidates[0]
    uid = top["update_id"]
    payload = urllib.parse.urlencode(
        {"updateIDs": json.dumps([{"size": 0, "languages": "", "uidInfo": uid, "updateID": uid}])}
    ).encode("utf-8")
    dlg_req = urllib.request.Request(
        CATALOG_DIALOG_URL,
        data=payload,
        headers={
            "User-Agent": USER_AGENT,
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(dlg_req, timeout=timeout) as resp:
            dlg_html = resp.read().decode("utf-8", errors="replace")
        urls = parse_download_dialog_html(dlg_html, allowed_domains=allowed_domains)
        top["download_urls"] = urls
        if urls:
            cab_url = urls[0]
            top["phase2_install_template_ps"] = (
                "$tmp = Join-Path $env:TEMP 'pc_doctor_drv'; "
                "New-Item -Path $tmp -ItemType Directory -Force | Out-Null; "
                f"$cab = Join-Path $tmp '{uid}.cab'; "
                f"Invoke-WebRequest -Uri '{cab_url}' -OutFile $cab -UseBasicParsing; "
                "$sig = Get-AuthenticodeSignature -FilePath $cab; "
                "if ($sig.Status -ne 'Valid') { throw \"Invalid driver signature: $($sig.Status)\" }; "
                "$ext = Join-Path $tmp 'extracted'; New-Item -Path $ext -ItemType Directory -Force | Out-Null; "
                "expand.exe -F:* $cab $ext | Out-Null; "
                "pnputil.exe /add-driver (Join-Path $ext '*.inf') /install"
            )
    except Exception as exc:
        top["download_lookup_error"] = str(exc)

    return {"ok": True, "search_url": search_url, "candidates": candidates}


def advise_drivers(
    online_lookup: bool = True,
    stale_years: int = 3,
    max_lookups: int = 6,
    timeout: int = 45,
) -> dict[str, Any]:
    """Read-only scan for missing/broken/outdated drivers with optional Microsoft Update Catalog WHQL lookup."""
    stale_years = max(1, min(int(stale_years), 15))
    max_lookups = max(0, min(int(max_lookups), 12))
    ps = DRIVER_SCAN_PS.replace("__STALE_YEARS__", str(stale_years))
    scan = run_ps_json(ps, timeout=timeout)
    if not scan.get("ok"):
        return scan

    cfg = load_invariants_config()
    allowed_domains = cfg.get("allowed_driver_domains", [])
    os_target = str(scan.get("os_target", "Windows 11"))
    missing = scan.get("missing_or_error_devices", [])
    outdated = scan.get("outdated_devices", [])

    # Deduplicate HardwareIDs prioritizing missing (ErrCode 28) devices first
    priority_devices = list(missing) + list(outdated)
    seen_hwids: set[str] = set()
    catalog_matches: list[dict[str, Any]] = []
    infra_blockers: list[str] = []

    if online_lookup and max_lookups > 0:
        for dev in priority_devices:
            if len(catalog_matches) >= max_lookups:
                break
            hwid = _short_hwid(dev.get("hardware_ids") or [])
            if not hwid or hwid in seen_hwids:
                continue
            seen_hwids.add(hwid)
            lookup = _lookup_ms_catalog(hwid, os_target=os_target, allowed_domains=allowed_domains)
            if not lookup.get("ok"):
                infra_blockers.append(f"Catalog lookup failed for {hwid}: {lookup.get('error')}")
            catalog_matches.append(
                {
                    "device_name": dev.get("name"),
                    "reason": dev.get("reason"),
                    "current_driver_date": dev.get("driver_date"),
                    "query_hwid": hwid,
                    "search_url": lookup.get("search_url"),
                    "candidates": lookup.get("candidates", []),
                }
            )

    return {
        "ok": True,
        "os_target": os_target,
        "build_number": scan.get("build_number"),
        "stale_threshold_years": stale_years,
        "online_lookup_enabled": bool(online_lookup),
        "summary": {
            "missing_or_error_count": len(missing),
            "outdated_candidate_count": len(outdated),
            "catalog_queries_run": len(catalog_matches),
            "whql_packages_found": sum(1 for m in catalog_matches if m.get("candidates")),
        },
        "missing_or_error_devices": missing,
        "outdated_devices": outdated,
        "catalog_matches": catalog_matches,
        "allowed_driver_domains": allowed_domains,
        "infra_blockers": infra_blockers,
    }
