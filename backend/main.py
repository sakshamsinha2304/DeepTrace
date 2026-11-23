"""DeepTrace local static file analysis API."""

import datetime
import importlib.util
import os
import time
from typing import Any, Optional
from urllib.parse import urlparse
from fastapi import FastAPI, UploadFile, File, Form, Header, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware
from starlette.concurrency import run_in_threadpool

from forensic_parser import (
    calculate_hashes,
    calculate_shannon_entropy,
    compute_entropy_blocks,
    extract_strings,
    parse_pe_structure
)
from attack_vector_engine import (
    analyze_corruption_root_cause,
    correlate_forensic_timeline,
    reconstruct_attack_vector
)
from static_triage import score_static_indicators
from provenance import choose_local_file, inspect_browser_history, inspect_local_file
from safe_signatures import inspect_eicar_test_pattern
from malconv_detector import score_pe_bytes
from defender_scanner import scan_with_defender
from analysis_summary import build_primary_finding
from authenticode import inspect_authenticode
from malwarebazaar_lookup import lookup_sha256
from yara_scanner import scan_with_yara_x

app = FastAPI(
    title="DeepTrace Local File Analysis API",
    description="Static file inspection for educational malware triage.",
    version="1.0.0"
)

MAX_UPLOAD_BYTES = 100 * 1024 * 1024
ALLOWED_ORIGINS = [origin.strip() for origin in os.getenv(
    "DEEPTRACE_ALLOWED_ORIGINS", "http://127.0.0.1:5173,http://localhost:5173"
).split(",") if origin.strip()]


def parse_zone_identifier(text: str) -> dict:
    """Read the small subset of Windows Zone.Identifier used for provenance."""
    fields = {}
    in_zone_transfer = False
    for line in text[:8192].splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            in_zone_transfer = line[1:-1].casefold() == "zonetransfer"
            continue
        if in_zone_transfer and "=" in line:
            key, value = line.split("=", 1)
            fields[key.strip().casefold()] = value.strip()[:2048]

    result = {"zone_id": None, "host_url": None, "referrer_url": None}
    try:
        zone_id = int(fields.get("zoneid", ""))
        if zone_id in range(5):
            result["zone_id"] = zone_id
    except ValueError:
        pass
    for field, key in (("hosturl", "host_url"), ("referrerurl", "referrer_url")):
        candidate = fields.get(field, "")
        parsed = urlparse(candidate)
        if parsed.scheme in {"http", "https"} and parsed.hostname:
            result[key] = candidate
    return result

# Local frontend origins by default; deployments can set an explicit allowlist.
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-DeepTrace-Local-Picker", "X-DeepTrace-Threat-Intel"],
)


@app.get("/api/health")
def health_check():
    return {
        "status": "ONLINE",
        "service": "Static File Analysis API",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "components": {
            "pe_parser": "ACTIVE",
            "entropy_engine": "ACTIVE",
            "timestamp_comparison": "ACTIVE",
            "static_risk_scoring": "ACTIVE",
            "authenticode_verification": "ACTIVE" if os.name == "nt" else "WINDOWS_ONLY",
            "yara_x_rules": "ACTIVE" if importlib.util.find_spec("yara_x") else "UNAVAILABLE"
        }
    }


def analyze_data(
    data: bytes,
    filename: str,
    zone_identifier: str = "",
    provenance: Optional[dict[str, Any]] = None,
    precomputed_hashes: Optional[dict[str, str]] = None,
    include_threat_intel: bool = False,
    source_path: Optional[str] = None,
    auto_browser_history: bool = False,
) -> dict[str, Any]:
    """Run bounded, repeatable static checks. Submitted files are never executed."""
    analysis_started = time.perf_counter()
    if not data:
        raise HTTPException(status_code=400, detail="Empty payload received")
    provenance_result = {
        "acquisition_method": "Browser file upload",
        "browser_download": None,
        "browser_profiles_checked": [],
        "browser_profiles_read": [],
        "browser_profiles_unavailable": [],
        "browser_lookup_note": "No browser download record was matched.",
        **(provenance or {}),
    }
    provenance_result.setdefault("zone_identifier", parse_zone_identifier(zone_identifier))
    # 1. Deterministic Hashes
    hashes = precomputed_hashes or calculate_hashes(data)
    if auto_browser_history:
        provenance_result.update(inspect_browser_history(filename, len(data), hashes["sha256"]))
    
    # 2. Overall Shannon Entropy and Block Profiling
    overall_entropy = calculate_shannon_entropy(data)
    entropy_blocks = compute_entropy_blocks(data, num_blocks=40)
    
    # 3. PE Header & Structural Dissection
    pe_info = parse_pe_structure(data)

    # 4. String Carving (ASCII & UTF-16LE)
    extracted_strings = extract_strings(data, min_length=4, max_strings=120)
    # Avoid counting an API twice when the same name is both carved as a string
    # and listed in the PE imports. API-like strings absent from imports can
    # still be relevant when code resolves APIs dynamically.
    imported_apis = {
        name.casefold() for name in pe_info.get("suspicious_imports", [])
    }
    suspicious_string_count = sum(
        1 for s in extracted_strings
        if s["suspicious"] and (
            s["category"] != "API_RESOLVER"
            or any(api.casefold() not in imported_apis for api in s.get("matched_apis", []))
        )
    )
    
    # 5. Corruption & Evasion Analysis
    corruption_info = analyze_corruption_root_cause(data, pe_info)
    
    # 6. Compare embedded timestamps and list host-side records
    timeline = correlate_forensic_timeline(
        compile_ts=pe_info.get("compile_timestamp"),
        debug_ts=pe_info.get("debug_timestamp"),
        extracted_strings=extracted_strings,
        download_record=provenance_result.get("browser_download"),
        file_created_at=provenance_result.get("file_created_at"),
        file_modified_at=provenance_result.get("file_modified_at"),
        reproducible_build_marker=pe_info.get("reproducible_build_marker", False),
    )
    
    # 7. Attack Vector & Provenance Reconstruction
    attack_vector = reconstruct_attack_vector(
        filename=filename or "unknown_binary.bin",
        data=data,
        pe_info=pe_info,
        corruption_info=corruption_info,
        extracted_strings=extracted_strings,
        origin_metadata=parse_zone_identifier(zone_identifier),
        download_record=provenance_result.get("browser_download"),
    )
    
    # 8. Explainable static triage score
    authenticode = inspect_authenticode(
        data=data,
        is_pe=bool(pe_info.get("is_pe", False)),
        filename=filename or "selected-file",
        source_path=source_path,
        expected_sha256=hashes.get("sha256"),
    )
    yara_detection = scan_with_yara_x(data)
    static_triage = score_static_indicators(
        data=data,
        pe_info=pe_info,
        corruption_info=corruption_info,
        entropy_score=overall_entropy,
        suspicious_string_count=suspicious_string_count,
        authenticode_status=authenticode["status"],
    )

    # These are separate evidence sources: EICAR is an exact harmless test
    # signature, while MalConv uses the bundled EMBER 2018 weights for PE files.
    eicar_test = inspect_eicar_test_pattern(data, filename or "selected-file")
    malconv_detection = score_pe_bytes(data, pe_info.get("is_pe", False))
    antivirus_scan = scan_with_defender(data, filename or "selected-file")
    threat_intel = lookup_sha256(hashes["sha256"], pe_info.get("imphash")) if include_threat_intel else {
        "status": "NOT_REQUESTED",
        "source": "MalwareBazaar",
        "signature": None,
        "first_seen": None,
        "file_name": None,
        "file_type": None,
        "delivery_method": None,
        "record_url": None,
        "note": "Optional hash lookup was not requested.",
    }
    primary_finding = build_primary_finding(
        antivirus_scan=antivirus_scan,
        threat_intel=threat_intel,
        eicar_test=eicar_test,
        static_triage=static_triage,
        malconv_detection=malconv_detection,
        yara_detection=yara_detection,
    )

    # The interface renders 256 bytes in its hex preview.
    hex_preview = data[:256].hex().upper()
    analysis_time_ms = max(0, round((time.perf_counter() - analysis_started) * 1000))

    return {
        "filename": os.path.basename((filename or "uploaded-file").replace("\\", "/"))[:255],
        "file_size": len(data),
        "file_modified_time": (provenance or {}).get("file_modified_time_ms"),
        "analysis": {
            "analysis_time_ms": analysis_time_ms,
            "hashes": hashes,
            "overall_entropy": overall_entropy,
            "entropy_blocks": entropy_blocks,
            "extracted_strings": extracted_strings,
            "pe_info": pe_info,
            "corruption_info": corruption_info,
            "timeline": timeline,
            "attack_vector": attack_vector,
            "static_triage": static_triage,
            "authenticode": authenticode,
            "yara_detection": yara_detection,
            "eicar_test": eicar_test,
            "malconv_detection": malconv_detection,
            "antivirus_scan": antivirus_scan,
            "threat_intel": threat_intel,
            "primary_finding": primary_finding,
            "provenance": provenance_result,
        },
        "synthetic_bytes": hex_preview
    }


@app.post("/api/analyze-upload")
async def analyze_upload(
    file: UploadFile = File(...),
    zone_identifier: str = Form(default=""),
    file_modified_time_ms: Optional[int] = Form(default=None),
    include_threat_intel: bool = Form(default=False),
):
    """Inspect a bounded browser upload without executing it."""
    chunks = bytearray()
    while chunk := await file.read(1024 * 1024):
        chunks.extend(chunk)
        if len(chunks) > MAX_UPLOAD_BYTES:
            await file.close()
            raise HTTPException(status_code=413, detail="File exceeds the 100 MB upload limit")
    await file.close()
    if not chunks:
        raise HTTPException(status_code=400, detail="Empty payload received")
    filename = file.filename or "unknown_binary.bin"
    return await run_in_threadpool(
        analyze_data,
        bytes(chunks),
        filename,
        zone_identifier,
        {"file_modified_time_ms": file_modified_time_ms} if file_modified_time_ms else None,
        None,
        include_threat_intel,
        auto_browser_history=True,
    )


@app.post("/api/analyze-local-file", response_model=None)
def analyze_local_file(
    x_deeptrace_local_picker: str = Header(..., alias="X-DeepTrace-Local-Picker"),
    x_deeptrace_threat_intel: Optional[str] = Header(default=None, alias="X-DeepTrace-Threat-Intel"),
):
    """Show a native picker and read provenance for the file the user selects."""
    if x_deeptrace_local_picker != "open":
        raise HTTPException(status_code=400, detail="Local file picker request was not authorized by the app.")
    try:
        file_path = choose_local_file()
    except RuntimeError as exc:
        raise HTTPException(status_code=501, detail=str(exc)) from exc
    if not file_path:
        return Response(status_code=204)
    try:
        file_size = os.path.getsize(file_path)
        if file_size > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="File exceeds the 100 MB analysis limit")
        with open(file_path, "rb") as stream:
            data = stream.read(MAX_UPLOAD_BYTES + 1)
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="File exceeds the 100 MB analysis limit")
        if len(data) != file_size:
            raise HTTPException(status_code=409, detail="The file changed while it was being read. Select it again.")
        hashes = calculate_hashes(data)
        metadata = inspect_local_file(file_path, hashes["sha256"])
        if metadata["file_size"] != len(data):
            raise HTTPException(status_code=409, detail="The file changed during provenance collection. Select it again.")
        zone_text = metadata.pop("zone_identifier_text") or ""
        metadata["file_modified_time_ms"] = int(os.path.getmtime(file_path) * 1000)
        return analyze_data(data, os.path.basename(file_path), zone_text, metadata, hashes, x_deeptrace_threat_intel == "on", source_path=file_path)
    except HTTPException:
        raise
    except OSError as exc:
        raise HTTPException(status_code=400, detail=f"Could not read the selected file: {exc}") from exc


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=False)
