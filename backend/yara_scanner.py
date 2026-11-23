"""Bounded scans with DeepTrace's small, review-oriented YARA-X rule set."""

from __future__ import annotations

import logging
from functools import lru_cache
from pathlib import Path
from typing import Any


LOGGER = logging.getLogger(__name__)
RULES_PATH = Path(__file__).with_name("yara_rules") / "deeptrace_rules.yar"
SCAN_TIMEOUT_SECONDS = 5
MAX_MATCHES_PER_PATTERN = 100
RULE_COUNT = 21


def _result(status: str, note: str, **fields: Any) -> dict[str, Any]:
    return {
        "status": status,
        "engine": "YARA-X",
        "rule_count": 0,
        "matches": [],
        "note": note,
        **fields,
    }


@lru_cache(maxsize=1)
def _compiled_rules():
    import yara_x

    source = RULES_PATH.read_text(encoding="utf-8")
    return yara_x.compile(source)


def scan_with_yara_x(data: bytes) -> dict[str, Any]:
    """Run local rules with a hard scan timeout; no rules are downloaded."""
    try:
        import yara_x
    except ImportError:
        return _result("UNAVAILABLE", "YARA-X is not installed in this Python environment.")

    try:
        rules = _compiled_rules()
        scanner = yara_x.Scanner(rules)
        scanner.set_timeout(SCAN_TIMEOUT_SECONDS)
        scanner.max_matches_per_pattern(MAX_MATCHES_PER_PATTERN)
        scan = scanner.scan(data)
        matches = []
        for rule in scan.matching_rules:
            metadata = dict(rule.metadata)
            matches.append({
                "rule_id": rule.identifier,
                "title": str(metadata.get("title") or rule.identifier),
                "description": str(metadata.get("description") or "A local rule pattern matched."),
                "technique_id": str(metadata.get("technique_id") or "") or None,
                "technique_name": str(metadata.get("technique_name") or "") or None,
                "technique_url": (
                    f"https://attack.mitre.org/techniques/{metadata['technique_id'].replace('.', '/')}/"
                    if metadata.get("technique_id") else None
                ),
            })
        matches.sort(key=lambda item: (item["technique_id"] or "", item["rule_id"]))
        return _result(
            "MATCHES" if matches else "NO_MATCH",
            "Rule matches are static clues associated with possible behavior. They do not prove execution, malware, or a malware family.",
            rule_count=RULE_COUNT,
            matches=matches,
        )
    except getattr(yara_x, "TimeoutError", TimeoutError):
        return _result("TIMEOUT", f"YARA-X stopped after {SCAN_TIMEOUT_SECONDS} seconds; other checks are unchanged.", rule_count=RULE_COUNT)
    except Exception:
        LOGGER.exception("YARA-X scan failed")
        return _result("UNAVAILABLE", "YARA-X could not scan this file; other checks are unchanged.", rule_count=RULE_COUNT)
