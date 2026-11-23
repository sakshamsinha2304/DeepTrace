"""Combine detailed evidence into one concise primary finding."""

from __future__ import annotations

from typing import Any


def build_primary_finding(
    antivirus_scan: dict[str, Any],
    threat_intel: dict[str, Any],
    eicar_test: dict[str, Any],
    static_triage: dict[str, Any],
    malconv_detection: dict[str, Any],
    yara_detection: dict[str, Any] | None = None,
) -> dict[str, str]:
    yara_detection = yara_detection or {}
    yara_matches = yara_detection.get("matches") or []
    detections = antivirus_scan.get("detections") or []
    if antivirus_scan.get("status") == "DETECTED":
        names = list(dict.fromkeys(
            str(item.get("threat_name")) for item in detections if item.get("threat_name")
        ))
        non_test_names = [name for name in names if "eicar" not in name.casefold()]
        eicar_only_match = bool(eicar_test.get("status") == "MATCHED" and names and not non_test_names)
        if not eicar_only_match:
            return {
                "status": "DETECTED",
                "title": "Threat detected",
                "message": f"{antivirus_scan.get('engine', 'Antivirus scan')} identified {', '.join(non_test_names or names) or 'a threat'}.",
                "source": str(antivirus_scan.get("engine", "Antivirus scan")),
            }

    static_flag = (static_triage.get("risk_index") or 0) >= 25
    model_flag = malconv_detection.get("status") == "SCORED" and malconv_detection.get("label") == "MODEL_FLAG"
    yara_flag = bool(yara_matches)

    def indicator_names() -> list[str]:
        names = []
        if static_flag:
            names.append("static rules")
        if model_flag:
            names.append("MalConv model")
        if yara_flag:
            count = len(yara_matches)
            names.append(f"{count} YARA match" + ("es" if count != 1 else ""))
        return names

    def join_names(names: list[str]) -> str:
        if len(names) < 2:
            return names[0] if names else ""
        if len(names) == 2:
            return f"{names[0]} and {names[1]}"
        return f"{', '.join(names[:-1])}, and {names[-1]}"

    if eicar_test.get("status") == "MATCHED":
        return {
            "status": "TEST_PATTERN",
            "title": "EICAR test pattern found",
            "message": "The exact EICAR antivirus test pattern matched.",
            "source": "Exact byte signature",
        }

    if threat_intel.get("status") == "FOUND":
        family = threat_intel.get("signature") or "a known sample"
        first_seen = threat_intel.get("first_seen")
        date_note = f" (first seen {first_seen} UTC)" if first_seen else ""
        return {
            "status": "THREAT_INTEL_MATCH",
            "title": "Known hash match",
            "message": f"MalwareBazaar lists this SHA-256 as {family}{date_note}.",
            "source": "MalwareBazaar hash record",
        }

    if antivirus_scan.get("status") == "NO_DETECTION":
        indicators = indicator_names()
        if indicators:
            return {
                "status": "NEEDS_REVIEW",
                "title": "Needs review",
                "message": f"Flagged by {join_names(indicators)}.",
                "source": "Defender scan plus secondary checks",
            }
        return {
            "status": "NO_DETECTION",
            "title": "No Defender match",
            "message": f"Defender reported no matching signature. Static triage score: {static_triage.get('risk_index', 0)}/100.",
            "source": str(antivirus_scan.get("engine", "Antivirus scan")),
        }

    indicators = indicator_names()
    if indicators:
        return {
            "status": "NEEDS_REVIEW",
            "title": "Needs review",
            "message": f"Flagged by {join_names(indicators)}.",
            "source": "Available local checks",
        }

    return {
        "status": "UNVERIFIED",
        "title": "No findings recorded",
        "message": "No findings were recorded by the checks that returned results.",
        "source": "Available checks",
    }
