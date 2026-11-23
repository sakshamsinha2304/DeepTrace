"""Explainable static triage scoring; this is not a trained malware classifier."""
from typing import Any, Dict


def score_static_indicators(data: bytes, pe_info: Dict[str, Any], corruption_info: Dict[str, Any], entropy_score: float, suspicious_string_count: int, authenticode_status: str = "UNAVAILABLE") -> Dict[str, Any]:
    """Return repeatable review points and the indicators behind them."""
    del data  # File type alone does not increase suspicion.
    factors = []
    if corruption_info.get("is_corrupted"):
        factors.append((45, "Malformed file structure", "PE header checks"))
    if entropy_score >= 7.2:
        factors.append((25, "High file randomness (compressed or packed)", f"Byte randomness: {entropy_score:.2f} / 8.00"))
    if suspicious_string_count:
        plural = "s" if suspicious_string_count != 1 else ""
        factors.append((min(30, suspicious_string_count * 6), f"{suspicious_string_count} string pattern{plural}", "Extracted file strings"))

    high_entropy_sections = [
        section for section in pe_info.get("sections", [])
        if section.get("entropy", 0) >= 7.5
    ]
    if high_entropy_sections and entropy_score < 7.2:
        names = ", ".join(section.get("name") or "unnamed" for section in high_entropy_sections[:3])
        extra = f" (+{len(high_entropy_sections) - 3} more)" if len(high_entropy_sections) > 3 else ""
        factors.append((10, "High file randomness (compressed or packed)", f"Sections: {names}{extra}"))

    # Score section layout anomalies separately from entropy.
    layout_anomalies = [
        section for section in pe_info.get("sections", [])
        if section.get("anomaly") in {"UNINITIALIZED_MEMORY_SECTION", "VIRTUAL_SIZE_LARGER_THAN_RAW"}
    ]
    if layout_anomalies:
        names = ", ".join(section.get("name") or "unnamed" for section in layout_anomalies[:3])
        extra = f" (+{len(layout_anomalies) - 3} more)" if len(layout_anomalies) > 3 else ""
        upx_name = next((name.upper() for name in names.split(", ") if name.casefold() in {"upx0", "upx1"}), None)
        feature = f"Packed section found ({upx_name})" if upx_name else "Unusual section sizes"
        factors.append((10, feature, f"Sections: {names}{extra}"))

    sensitive_imports = pe_info.get("suspicious_imports", [])
    if len(sensitive_imports) >= 2:
        imports = ", ".join(sensitive_imports[:4])
        extra = f" (+{len(sensitive_imports) - 4} more)" if len(sensitive_imports) > 4 else ""
        plural = "s" if len(sensitive_imports) != 1 else ""
        factors.append((10, f"{len(sensitive_imports)} process-access import{plural}", f"Imported functions: {imports}{extra}"))

    unadjusted_score = min(100, sum(weight for weight, _, _ in factors))
    # A valid signer is modest context only. Direct detections and the primary
    # finding are evaluated separately and never suppressed by this adjustment.
    signature_adjustment = -5 if authenticode_status == "VALID" and unadjusted_score >= 25 else 0
    score = max(0, unadjusted_score + signature_adjustment)
    classification = "Significant static indicators" if score >= 50 else "Static indicators to review" if score >= 25 else "No major static indicator observed"
    attributions = [
        {"feature": label, "points": weight, "description": source}
        for weight, label, source in factors
    ] or [{"feature": "No major indicator observed", "points": 0, "description": "Static checks completed"}]
    return {
        "method": "Fixed, explainable static rules",
        "risk_index": score,
        "unadjusted_risk_index": unadjusted_score,
        "signature_adjustment": signature_adjustment,
        "classification": classification,
        "feature_attributions": attributions,
        "precision_rating": "Fixed points from selected static file indicators.",
    }
