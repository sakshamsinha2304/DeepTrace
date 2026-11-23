"""Exact checks for harmless antivirus test patterns."""

from __future__ import annotations

from dataclasses import dataclass
from io import BytesIO
import zlib
from zipfile import BadZipFile, LargeZipFile, ZipFile


EICAR_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
_EICAR_TRAILING_WHITESPACE = frozenset(b" \t\r\n\x1a")
_MAX_EICAR_LENGTH = 128
_MAX_ARCHIVE_DEPTH = 2
_MAX_ARCHIVE_ENTRIES = 256
_MAX_EXPANDED_ARCHIVE_BYTES = 100 * 1024 * 1024
_CHUNK_SIZE = 64 * 1024


@dataclass
class _ScanBudget:
    entries: int = 0
    expanded_bytes: int = 0
    partial: bool = False


def _is_eicar_test_payload(data: bytes) -> bool:
    if len(data) < len(EICAR_SIGNATURE) or not data.startswith(EICAR_SIGNATURE):
        return False
    trailing = data[len(EICAR_SIGNATURE):]
    return len(data) <= _MAX_EICAR_LENGTH and all(byte in _EICAR_TRAILING_WHITESPACE for byte in trailing)


def _scan_payload(data: bytes, location: str, depth: int, budget: _ScanBudget) -> str | None:
    # The standard EICAR test file is defined by a prefix, so ordinary entries
    # only need a small read. A full member is read only if it is itself a ZIP.
    if _is_eicar_test_payload(data):
        return location

    if not data.startswith(b"PK\x03\x04"):
        return None

    try:
        with ZipFile(BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) > _MAX_ARCHIVE_ENTRIES:
                budget.partial = True
                entries = entries[:_MAX_ARCHIVE_ENTRIES]

            for entry in entries:
                if entry.is_dir():
                    continue
                budget.entries += 1
                if budget.entries > _MAX_ARCHIVE_ENTRIES:
                    budget.partial = True
                    break

                remaining = _MAX_EXPANDED_ARCHIVE_BYTES - budget.expanded_bytes
                if remaining <= 0 or entry.file_size > remaining:
                    budget.partial = True
                    continue

                try:
                    with archive.open(entry) as member:
                        prefix = member.read(_MAX_EICAR_LENGTH + 1)
                        member_location = f"{location} › {entry.filename[:180]}"
                        if _is_eicar_test_payload(prefix):
                            return member_location
                        if not prefix.startswith(b"PK\x03\x04"):
                            continue
                        if depth >= _MAX_ARCHIVE_DEPTH:
                            budget.partial = True
                            continue

                        nested = bytearray(prefix)
                        while len(nested) <= remaining:
                            chunk = member.read(min(_CHUNK_SIZE, remaining + 1 - len(nested)))
                            if not chunk:
                                break
                            nested.extend(chunk)
                        budget.expanded_bytes += len(nested)
                        if len(nested) > remaining:
                            budget.partial = True
                            continue
                        match = _scan_payload(bytes(nested), member_location, depth + 1, budget)
                        if match:
                            return match
                except (BadZipFile, OSError, RuntimeError, EOFError, NotImplementedError, zlib.error):
                    budget.partial = True
    except (BadZipFile, LargeZipFile, OSError, RuntimeError, EOFError, NotImplementedError, zlib.error):
        budget.partial = True

    return None


def inspect_eicar_test_pattern(data: bytes, filename: str) -> dict:
    """Find the exact EICAR test payload in a file or bounded ZIP contents.

    A match identifies a harmless antivirus test pattern only. It is never
    promoted to a malware verdict. Archives are inspected in memory without
    extracting files to disk.
    """
    budget = _ScanBudget()
    location = _scan_payload(data, filename[:180] or "Selected file", 0, budget)
    if location:
        return {
            "status": "MATCHED",
            "name": "EICAR antivirus test pattern",
            "classification": "Harmless EICAR test pattern found",
            "matched_location": location,
            "note": "This exact pattern is used to test antivirus responses. If it appears inside an archive, this match does not classify the other entries.",
        }
    if budget.partial:
        return {
            "status": "PARTIAL",
            "name": "EICAR antivirus test pattern",
            "classification": "Could not finish archive check",
            "matched_location": None,
            "note": "Archive limits or a damaged archive prevented a complete EICAR test-pattern check.",
        }
    return {
        "status": "NOT_FOUND",
        "name": "EICAR antivirus test pattern",
        "classification": "No EICAR pattern found",
        "matched_location": None,
        "note": "This checks for the EICAR test pattern only. No match does not mean the file is safe.",
    }
