"""Run a small, path-free benchmark over signed Windows system binaries.

The output records aggregates only. It does not inspect browser history or
write selected file names, local paths, URLs, or hashes to the report.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import statistics
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

from authenticode import inspect_authenticode
from main import analyze_data
from provenance import _read_download_rows, _read_firefox_download_rows
from safe_signatures import EICAR_SIGNATURE, inspect_eicar_test_pattern
from yara_scanner import RULE_COUNT


def _verified_windows_samples(limit: int) -> list[tuple[Path, bytes, str]]:
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    candidates = sorted(system32.glob("*.exe"), key=lambda item: (item.stat().st_size, item.name.casefold()))
    selected = []
    for path in candidates:
        try:
            size = path.stat().st_size
            if not 0 < size <= 20 * 1024 * 1024:
                continue
            data = path.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            signature = inspect_authenticode(data, True, path.name, str(path), digest)
            if signature["status"] == "VALID":
                selected.append((path, data, digest))
                if len(selected) >= limit:
                    break
        except OSError:
            continue
    return selected


def _firefox_fixture(connection: sqlite3.Connection, file_path: str, file_size: int, index: int) -> tuple[list[dict[str, Any]], bool]:
    connection.executescript("""
        CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT);
        CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name TEXT);
        CREATE TABLE moz_annos (place_id INTEGER, anno_attribute_id INTEGER, content TEXT, dateAdded INTEGER);
    """)
    connection.execute("INSERT INTO moz_places VALUES (1, ?)", (f"https://fixture.example.test/{index}.bin",))
    connection.execute("INSERT INTO moz_anno_attributes VALUES (1, 'downloads/destinationFileURI')")
    connection.execute("INSERT INTO moz_anno_attributes VALUES (2, 'downloads/metaData')")
    uri = "file:///" + quote(file_path.replace("\\", "/").lstrip("/"), safe=":/")
    connection.execute("INSERT INTO moz_annos VALUES (1, 1, ?, ?)", (uri, 1_760_000_000_000_000))
    connection.execute(
        "INSERT INTO moz_annos VALUES (1, 2, ?, ?)",
        (json.dumps({"state": 1, "endTime": 1_760_000_000_000, "fileSize": file_size}), 1_760_000_000_000_000),
    )
    return _read_firefox_download_rows(connection, "Mozilla Firefox", file_path, file_size)


def _chromium_fixture(connection: sqlite3.Connection, product: str, file_path: str, file_size: int, digest: str) -> tuple[list[dict[str, Any]], bool]:
    connection.executescript("""
        CREATE TABLE downloads (
            id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER, end_time INTEGER,
            total_bytes INTEGER, received_bytes INTEGER, state INTEGER, url TEXT,
            tab_url TEXT, tab_referrer_url TEXT, hash BLOB
        );
        CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT);
    """)
    connection.execute(
        "INSERT INTO downloads VALUES (1, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)",
        (file_path, 13_500_000_000_000_000, 13_500_001_000_000_000, file_size, file_size,
         f"https://fixture.example.test/{product}/file", "https://fixture.example.test/page",
         "https://fixture.example.test/referrer", bytes.fromhex(digest)),
    )
    connection.execute("INSERT INTO downloads_url_chains VALUES (1, 0, ?)", (f"https://fixture.example.test/{product}/file",))
    return _read_download_rows(connection, product, file_path, file_size, digest)


def _provenance_fixture_results(cases: int = 10) -> dict[str, int]:
    products = ["Google Chrome", "Google Chrome", "Google Chrome", "Microsoft Edge", "Microsoft Edge", "Microsoft Edge", "Brave", "Brave", "Mozilla Firefox", "Mozilla Firefox"]
    products = products[:cases]
    hits = 0
    hits_by_browser: dict[str, int] = {}
    for index, product in enumerate(products):
        file_path = rf"C:\DeepTraceFixture\download-{index}.bin"
        file_size = 256 + index
        digest = hashlib.sha256(f"fixture-{index}".encode("ascii")).hexdigest()
        connection = sqlite3.connect(":memory:")
        try:
            matches, readable = (
                _firefox_fixture(connection, file_path, file_size, index)
                if product == "Mozilla Firefox"
                else _chromium_fixture(connection, product, file_path, file_size, digest)
            )
            matched = int(readable and len(matches) == 1)
            hits += matched
            hits_by_browser[product] = hits_by_browser.get(product, 0) + matched
        finally:
            connection.close()
    return {"cases": len(products), "hits": hits, "hits_by_browser": hits_by_browser}


def run_benchmark(count: int) -> dict[str, Any]:
    samples = _verified_windows_samples(count)
    latencies_ms: list[float] = []
    statuses: dict[str, int] = {}
    model_statuses: dict[str, int] = {}
    review_flags = 0
    yaramatches = 0
    authenticode_valid = 0
    model_flags = 0
    for path, data, digest in samples:
        started = time.perf_counter()
        response = analyze_data(
            data=data,
            filename=path.name,
            precomputed_hashes={"sha256": digest, "sha1": hashlib.sha1(data).hexdigest(), "md5": hashlib.md5(data).hexdigest()},
            source_path=str(path),
        )
        latencies_ms.append((time.perf_counter() - started) * 1000)
        analysis = response["analysis"]
        status = analysis["antivirus_scan"]["status"]
        statuses[status] = statuses.get(status, 0) + 1
        model_status = analysis["malconv_detection"]["status"]
        model_statuses[model_status] = model_statuses.get(model_status, 0) + 1
        model_flags += int(analysis["malconv_detection"].get("label") == "MODEL_FLAG")
        review_flags += int(analysis["primary_finding"]["status"] == "NEEDS_REVIEW")
        yaramatches += len(analysis["yara_detection"].get("matches", []))
        authenticode_valid += int(analysis["authenticode"]["status"] == "VALID")

    eicar = inspect_eicar_test_pattern(EICAR_SIGNATURE, "memory-fixture")
    provenance = _provenance_fixture_results(10)
    if latencies_ms:
        sorted_latency = sorted(latencies_ms)
        p95_index = min(len(sorted_latency) - 1, max(0, int(0.95 * len(sorted_latency) + 0.999) - 1))
        latency = {
            "mean_ms": round(statistics.mean(latencies_ms), 1),
            "median_ms": round(statistics.median(latencies_ms), 1),
            "p95_ms": round(sorted_latency[p95_index], 1),
        }
    else:
        latency = {"mean_ms": None, "median_ms": None, "p95_ms": None}

    return {
        "sample_type": "Windows System32 executables with Windows-valid Authenticode signatures",
        "requested_sample_count": count,
        "sample_count": len(samples),
        "authenticode_valid_count": authenticode_valid,
        "latency": latency,
        "defender_status_counts": statuses,
        "malconv_status_counts": model_statuses,
        "malconv_review_flags": model_flags,
        "primary_needs_review_count": review_flags,
        "local_yara_rule_count": RULE_COUNT,
        "yara_match_count": yaramatches,
        "eicar_fixture_status": eicar["status"],
        "synthetic_provenance_fixture_cases": provenance["cases"],
        "synthetic_provenance_fixture_hits": provenance["hits"],
        "synthetic_provenance_fixture_hits_by_browser": provenance["hits_by_browser"],
        "metrics_note": "Signed Windows binaries are a benign proxy set, not an independently labeled dataset. Review-flag rate is not a formal false-positive rate. No malicious corpus was supplied, so recall, precision, and malware accuracy were not measured. Synthetic browser fixtures test schema/path matching, not real-user browser-history coverage.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=25, help="number of signed system executables (default: 25)")
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parent / "benchmark-results.json")
    arguments = parser.parse_args()
    result = run_benchmark(max(1, min(arguments.count, 50)))
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    print(f"Aggregate results saved to {arguments.output.name}.")


if __name__ == "__main__":
    main()
