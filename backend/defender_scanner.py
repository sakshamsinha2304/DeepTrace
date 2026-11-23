"""Run an on-demand Microsoft Defender scan on an isolated temporary copy.

This module never executes submitted bytes. It scans a temporary copy and
confirms results from Defender events or the output of the targeted scan.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any
import xml.etree.ElementTree as ET


ENGINE_NAME = "Microsoft Defender Antivirus"
EVENT_CHANNEL = "Microsoft-Windows-Windows Defender/Operational"
SCAN_TIMEOUT_SECONDS = 120
EVENT_QUERY_WINDOW_MS = 600_000


def _unavailable(note: str, exclusion_check: str | None = None) -> dict[str, Any]:
    result = {
        "status": "UNAVAILABLE",
        "engine": ENGINE_NAME,
        "detections": [],
        "note": note,
    }
    if exclusion_check is not None:
        result["exclusion_check"] = exclusion_check
    return result


def _find_mpcmdrun() -> str | None:
    program_data = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
    platform_dir = program_data / "Microsoft" / "Windows Defender" / "Platform"
    try:
        versions = sorted(
            (path for path in platform_dir.iterdir() if path.is_dir()),
            key=lambda path: path.name,
            reverse=True,
        )
        for version in versions:
            candidate = version / "MpCmdRun.exe"
            if candidate.is_file():
                return str(candidate)
    except OSError:
        pass

    program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    candidate = program_files / "Windows Defender" / "MpCmdRun.exe"
    if candidate.is_file():
        return str(candidate)
    return shutil.which("MpCmdRun.exe")


def _find_wevtutil() -> str | None:
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    candidate = system_root / "System32" / "wevtutil.exe"
    return str(candidate) if candidate.is_file() else shutil.which("wevtutil.exe")


def _decode_xml(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    if raw.startswith(b"<\x00"):
        return raw.decode("utf-16-le", errors="replace")
    if raw.startswith(b"\x00<"):
        return raw.decode("utf-16-be", errors="replace")
    return raw.decode("utf-8-sig", errors="replace")


def _event_fields(event: ET.Element) -> dict[str, str]:
    fields: dict[str, str] = {}
    for element in event.iter():
        if element.tag.rsplit("}", 1)[-1] != "Data":
            continue
        name = element.attrib.get("Name", "").strip()
        if name and element.text:
            fields[re.sub(r"[^a-z0-9]", "", name.casefold())] = element.text.strip()

    system_time = next(
        (element.attrib.get("SystemTime") for element in event.iter()
         if element.tag.rsplit("}", 1)[-1] == "TimeCreated"),
        None,
    )
    if system_time:
        fields["detectedat"] = system_time
    return fields


def _query_scan_events(wevtutil: str, path_token: str) -> tuple[bool, list[dict[str, Any]], bool, bool]:
    query = (
        f"*[System[(EventID=1116 or EventID=1000 or EventID=1001 or EventID=1002 or EventID=1005) and "
        f"TimeCreated[timediff(@SystemTime) <= {EVENT_QUERY_WINDOW_MS}]]]"
    )
    try:
        result = subprocess.run(
            [wevtutil, "qe", EVENT_CHANNEL, f"/q:{query}", "/f:xml", "/c:100"],
            capture_output=True,
            timeout=15,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.TimeoutExpired):
        return False, [], False, False
    if result.returncode != 0:
        return False, [], False, False

    xml_text = _decode_xml(result.stdout)
    xml_text = re.sub(r"^\s*<\?xml[^>]*\?>", "", xml_text, count=1)
    if not xml_text.strip() or "<Event" not in xml_text:
        return True, [], False, False
    try:
        root = ET.fromstring(f"<Events>{xml_text}</Events>")
    except ET.ParseError:
        # Some wevtutil versions wrap each event separately; parsing the raw
        # document still works when the output contains a single event.
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return False, [], False, False

    token = path_token.casefold()
    detections: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    scan_ids: set[str] = set()
    completion_ids: set[str] = set()
    failed_ids: set[str] = set()
    for event in root.iter():
        if event.tag.rsplit("}", 1)[-1] != "Event":
            continue
        fields = _event_fields(event)
        event_id = next((element.text for element in event.iter()
                         if element.tag.rsplit("}", 1)[-1] == "EventID"), None)
        scan_id = fields.get("scanid")
        if event_id == "1000" and scan_id and any(token in value.casefold() for value in fields.values()):
            scan_ids.add(scan_id)
        elif event_id == "1001" and scan_id:
            completion_ids.add(scan_id)
        elif event_id in {"1002", "1005"} and scan_id:
            failed_ids.add(scan_id)

        if event_id != "1116":
            continue
        event_path = fields.get("path", "")
        if token not in event_path.casefold():
            continue

        threat_name = fields.get("threatname") or fields.get("name")
        if not threat_name:
            continue
        key = (threat_name.casefold(), event_path.casefold())
        if key in seen:
            continue
        seen.add(key)
        if len(detections) < 20:
            detections.append({
                "threat_name": threat_name,
                "severity": fields.get("severityname") or fields.get("severity"),
                "category": fields.get("categoryname") or fields.get("category"),
                "detection_type": fields.get("detectiontype"),
                "detection_source": fields.get("detectionsource"),
                "signature_version": fields.get("securityintelligenceversion") or fields.get("signatureversion"),
                "engine_version": fields.get("engineversion"),
                "detected_at": fields.get("detectedat"),
            })
    scan_confirmed = bool(scan_ids & completion_ids)
    scan_failed = bool(scan_ids & failed_ids)
    return True, detections, scan_confirmed, scan_failed


def _poll_scan_events(
    wevtutil: str | None,
    path_token: str,
    attempts: int = 4,
    delay_seconds: float = 0.35,
    stop_when_confirmed: bool = False,
) -> tuple[bool, list[dict[str, Any]], bool, bool]:
    """Poll briefly for a path-matched detection event that may arrive late."""
    if not wevtutil:
        return False, [], False, False
    attempts = min(max(1, attempts), 4)
    for attempt in range(attempts):
        log_readable, detections, scan_confirmed, scan_failed = _query_scan_events(wevtutil, path_token)
        if detections or not log_readable:
            return log_readable, detections, scan_confirmed, scan_failed
        if stop_when_confirmed and scan_confirmed and not scan_failed:
            return log_readable, detections, scan_confirmed, scan_failed
        if attempt + 1 < attempts:
            time.sleep(max(0.0, min(delay_seconds, 1.0)))
    return log_readable, detections, scan_confirmed, scan_failed


def _check_exclusion(mpcmdrun: str, sample_path: Path) -> bool | None | str:
    """Return True if excluded, False if eligible, or None if unknown."""
    try:
        result = subprocess.run(
            [mpcmdrun, "-CheckExclusion", "-Path", str(sample_path)],
            capture_output=True,
            timeout=10,
            check=False,
            cwd=str(Path(mpcmdrun).parent),
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except PermissionError:
        return "ACCESS_DENIED"
    except OSError as exc:
        if getattr(exc, "winerror", None) == 5 or exc.errno == 5:
            return "ACCESS_DENIED"
        return None
    except subprocess.TimeoutExpired:
        return None
    output = _scan_output_text(result).casefold()
    denied_markers = (
        "access is denied", "access denied", "permission denied", "unauthorized",
        "insufficient privilege", "insufficient privileges", "insufficient rights", "requires elevation",
        "requires administrator", "administrator privileges", "administrator rights",
        "0x80070005", "error 5",
    )
    if result.returncode in {5, 2147942405, -2147024891} or any(marker in output for marker in denied_markers):
        return "ACCESS_DENIED"
    if "is excluded" in output and "is not excluded" not in output:
        return True
    if "is not excluded" in output:
        return False
    return None


def _detection_result(
    detections: list[dict[str, Any]],
    exclusion_check: str | None = None,
    result_source: str = "Windows Defender event log",
) -> dict[str, Any]:
    result = {
        "status": "DETECTED",
        "engine": ENGINE_NAME,
        "detections": detections,
        "note": f"Microsoft Defender reported a detection in the temporary scan copy ({result_source}).",
    }
    if exclusion_check is not None:
        result["exclusion_check"] = exclusion_check
    return result


def _scan_output_text(scan_result: Any) -> str:
    parts: list[str] = []
    for value in (getattr(scan_result, "stdout", b""), getattr(scan_result, "stderr", b"")):
        if isinstance(value, bytes):
            parts.append(value.decode("utf-8", errors="replace"))
        elif isinstance(value, str):
            parts.append(value)
    return "\n".join(part for part in parts if part)


def _stdout_scan_verdict(scan_result: Any, sample_path: Path) -> tuple[str | None, list[dict[str, Any]]]:
    """Interpret a targeted MpCmdRun result when the event log is unavailable."""
    return_code = getattr(scan_result, "returncode", None)
    if return_code not in (0, 2):
        return None, []

    output = _scan_output_text(scan_result)
    normalized = re.sub(r"\s+", " ", output.casefold())
    no_threats = re.search(
        r"\b(?:found\s+(?:no|0)\s+threats?|no\s+(?:malware|threats?)\s+(?:were\s+)?found|"
        r"0\s+threats?\s+found|no\s+threats?\s+detected)\b",
        normalized,
    )
    if no_threats:
        return ("NO_DETECTION", []) if return_code == 0 else (None, [])

    threats_found = re.search(
        r"\b(?:found\s+(?:(?:\d+)\s+)?threats?|threats?\s+(?:found|detected)|"
        r"detected\s+(?:(?:\d+)\s+)?threats?|malware\s+(?:found|detected))\b",
        normalized,
    )
    if not threats_found:
        return None, []

    names: list[str] = []
    name_patterns = (
        r"(?im)^\s*Threat\s*Name\s*[:=]\s*([^\r\n]+)",
        r"(?im)^\s*ThreatName\s*[:=]\s*([^\r\n]+)",
        r"(?im)^\s*(?:Found|Detected)\s+Threat\s*[:=]\s*([^\r\n]+)",
        r"(?im)^\s*Threat\s+Detected\s*[:=]\s*([^\r\n]+)",
        r"(?im)^\s*Threat\s*[:=]\s*([^\r\n]+)",
        r"(?im)^\s*Malware\s+(?:Found|Detected)\s*[:=]\s*([^\r\n]+)",
        r"(?im)^\s*Threats?\s+found\s*[:=]\s*([^\r\n]+)",
    )
    for pattern in name_patterns:
        for match in re.finditer(pattern, output):
            name = match.group(1).strip().strip("'\"").rstrip(".")
            if name and name.casefold() not in {item.casefold() for item in names}:
                names.append(name)

    if not names:
        names = ["Microsoft Defender detection"]
    detections = [{
        "threat_name": name,
        "severity": None,
        "category": None,
        "detection_type": "Custom file scan",
        "detection_source": "MpCmdRun output",
        "signature_version": None,
        "engine_version": None,
        "detected_at": None,
        "file_path": str(sample_path),
    } for name in names[:20]]
    return "DETECTED", detections


def _stdout_confirms_no_threats(scan_result: Any, sample_path: Path) -> bool:
    """Use exact scan output as secondary confirmation when event correlation is incomplete."""
    verdict, _ = _stdout_scan_verdict(scan_result, sample_path)
    return verdict == "NO_DETECTION"


def scan_with_defender(data: bytes, filename: str) -> dict[str, Any]:
    """Scan a temporary copy using Defender, preferring events and scan output."""
    if os.name != "nt":
        return _unavailable("Microsoft Defender file scanning is available only through the Windows local service.")

    mpcmdrun = _find_mpcmdrun()
    if not mpcmdrun:
        return _unavailable("Microsoft Defender's scan command was not found on this computer.")
    wevtutil = _find_wevtutil()

    suffix = Path(filename.replace("\\", "/")).suffix
    if not re.fullmatch(r"\.[A-Za-z0-9]{1,16}", suffix):
        suffix = ".bin"

    exclusion_check = "not checked"
    try:
        with tempfile.TemporaryDirectory(prefix="deeptrace-defender-") as temp_dir:
            path_token = Path(temp_dir).name
            sample_path = Path(temp_dir) / f"{path_token}_sample{suffix}"
            try:
                sample_path.write_bytes(data)
            except OSError:
                return _unavailable("A temporary copy could not be prepared for the Defender scan.", exclusion_check)
            exclusion = _check_exclusion(mpcmdrun, sample_path)
            if exclusion == "ACCESS_DENIED":
                exclusion_check = "skipped (requires admin)"
            elif exclusion is False:
                exclusion_check = "not excluded"
            elif exclusion is True:
                exclusion_check = "excluded"
            else:
                exclusion_check = "unavailable"
            if exclusion is None:
                _, detections, _, _ = _poll_scan_events(wevtutil, path_token)
                if detections:
                    return _detection_result(detections, exclusion_check)
                return _unavailable("Defender's scan exclusion status could not be checked.", exclusion_check)
            try:
                scan_result = subprocess.run(
                    [mpcmdrun, "-Scan", "-ScanType", "3", "-File", str(sample_path), "-DisableRemediation"],
                    capture_output=True,
                    timeout=SCAN_TIMEOUT_SECONDS,
                    check=False,
                    cwd=str(Path(mpcmdrun).parent),
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except subprocess.TimeoutExpired:
                _, detections, _, _ = _poll_scan_events(wevtutil, path_token)
                if detections:
                    return _detection_result(detections, exclusion_check)
                return _unavailable("The Defender scan did not finish within two minutes.", exclusion_check)
            except OSError:
                logging.getLogger(__name__).exception("Could not start Microsoft Defender scan")
                _, detections, _, _ = _poll_scan_events(wevtutil, path_token)
                if detections:
                    return _detection_result(detections, exclusion_check)
                return _unavailable("Microsoft Defender could not start a scan on the temporary file copy.", exclusion_check)

            log_readable, detections, scan_confirmed, scan_failed = _poll_scan_events(
                wevtutil,
                path_token,
                stop_when_confirmed=scan_result.returncode == 0,
            )
            if detections:
                return _detection_result(detections, exclusion_check)
            stdout_verdict, stdout_detections = _stdout_scan_verdict(scan_result, sample_path)
            if stdout_verdict == "DETECTED":
                return _detection_result(stdout_detections, exclusion_check, "MpCmdRun output")
            if scan_result.returncode == 0 and (scan_confirmed or stdout_verdict == "NO_DETECTION") and not scan_failed:
                return {
                    "status": "NO_DETECTION",
                    "engine": ENGINE_NAME,
                    "detections": [],
                    "note": "MpCmdRun confirmed that no threats were found." if stdout_verdict == "NO_DETECTION" else "Microsoft Defender completed the scan with no matching detection.",
                    "exclusion_check": exclusion_check,
                }
            if not log_readable:
                return _unavailable("The scan ran, but Windows did not provide readable detection events.", exclusion_check)
            if not scan_confirmed or scan_failed:
                return _unavailable("The scan did not produce a matching Defender completion record.", exclusion_check)
            return _unavailable("Microsoft Defender did not complete the scan successfully.", exclusion_check)
    except OSError:
        logging.getLogger(__name__).exception("Could not prepare temporary Defender scan copy")
        return _unavailable("A temporary copy could not be prepared for the Defender scan.")
