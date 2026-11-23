"""Read Windows Authenticode metadata without running the selected file."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Optional


POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$signature = Get-AuthenticodeSignature -LiteralPath $env:DEEPTRACE_AUTHENTICODE_PATH
$certificate = $signature.SignerCertificate
$publisher = $null
if ($certificate) {
  $publisher = $certificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
}
[pscustomobject]@{
  status = [string]$signature.Status
  status_message = [string]$signature.StatusMessage
  publisher = $publisher
  subject = if ($certificate) { [string]$certificate.Subject } else { $null }
  issuer = if ($certificate) { [string]$certificate.Issuer } else { $null }
  thumbprint = if ($certificate) { [string]$certificate.Thumbprint } else { $null }
  valid_from = if ($certificate) { $certificate.NotBefore.ToUniversalTime().ToString('o') } else { $null }
  valid_until = if ($certificate) { $certificate.NotAfter.ToUniversalTime().ToString('o') } else { $null }
} | ConvertTo-Json -Compress
"""


def _result(status: str, note: str, **fields: Any) -> dict[str, Any]:
    return {
        "status": status,
        "publisher": None,
        "subject": None,
        "issuer": None,
        "thumbprint": None,
        "valid_from": None,
        "valid_until": None,
        "windows_status": None,
        "status_message": None,
        "verification_scope": None,
        "note": note,
        **fields,
    }


def _run_powershell(sample_path: str) -> dict[str, Any]:
    environment = os.environ.copy()
    environment["DEEPTRACE_AUTHENTICODE_PATH"] = sample_path
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    powershell = system_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    # Codex and other bundled PowerShell distributions can prepend an
    # incompatible Microsoft.PowerShell.Security module. Pin the built-in
    # Windows PowerShell module directory for this signature query.
    environment["PSModulePath"] = str(system_root / "System32" / "WindowsPowerShell" / "v1.0" / "Modules")
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    completed = subprocess.run(
        [str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", POWERSHELL_SCRIPT],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        env=environment,
        creationflags=creation_flags,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError("PowerShell could not read the Authenticode signature.")
    # PowerShell can emit a harmless warning before the JSON result.
    lines = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
    if not lines:
        raise ValueError("PowerShell returned no signature result.")
    payload = json.loads(lines[-1])
    if not isinstance(payload, dict):
        raise ValueError("PowerShell returned an invalid signature result.")
    return payload


def inspect_authenticode(
    data: bytes,
    is_pe: bool,
    filename: str,
    source_path: Optional[str] = None,
    expected_sha256: Optional[str] = None,
) -> dict[str, Any]:
    """Verify the selected PE copy and return its publisher and trust status.

    Uploaded bytes are copied to a temporary file for Windows' signature API.
    For a local-picker selection, the original path is used so catalog signatures
    remain available; its hash is checked before and after the system query.
    """
    if not is_pe:
        return _result("NOT_APPLICABLE", "Authenticode is checked for supported Windows PE files.")
    if os.name != "nt":
        return _result("UNAVAILABLE", "Windows Authenticode verification is available on Windows only.")

    temp_path: Optional[Path] = None
    selected_path: Optional[str] = source_path if source_path and os.path.isfile(source_path) else None
    try:
        if selected_path and expected_sha256:
            before = hashlib.sha256(Path(selected_path).read_bytes()).hexdigest()
            if before.casefold() != expected_sha256.casefold():
                return _result("UNAVAILABLE", "The file changed before its signature could be checked.")
        used_original_path = selected_path is not None
        if not selected_path:
            handle, path = tempfile.mkstemp(prefix="deeptrace-signature-", suffix=".exe")
            os.close(handle)
            temp_path = Path(path)
            temp_path.write_bytes(data)
            selected_path = str(temp_path)

        payload = _run_powershell(selected_path)
        if source_path and selected_path == source_path and expected_sha256:
            after = hashlib.sha256(Path(selected_path).read_bytes()).hexdigest()
            if after.casefold() != expected_sha256.casefold():
                return _result("UNAVAILABLE", "The file changed while its signature was being checked.")

        windows_status = str(payload.get("status") or "UnknownError")
        status = "VALID" if windows_status.casefold() == "valid" else "NOT_SIGNED" if windows_status.casefold() == "notsigned" else "INVALID"
        if status == "VALID":
            note = "Windows reports a valid signature. A valid signature identifies a signer; it does not prove the file is harmless."
        elif status == "NOT_SIGNED" and used_original_path:
            note = "No embedded or catalog Authenticode signature was found."
        elif status == "NOT_SIGNED":
            note = "No embedded signature was found in the uploaded bytes. Catalog signatures cannot be checked without the original file path."
        else:
            note = "Windows did not validate this signature. Review the status and certificate details."
        return _result(
            status,
            note,
            publisher=payload.get("publisher"),
            subject=payload.get("subject"),
            issuer=payload.get("issuer"),
            thumbprint=payload.get("thumbprint"),
            valid_from=payload.get("valid_from"),
            valid_until=payload.get("valid_until"),
            windows_status=windows_status,
            status_message=payload.get("status_message"),
            verification_scope="Original file path (embedded and catalog signatures)" if used_original_path else "Temporary copy (embedded signature only)",
        )
    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError, json.JSONDecodeError):
        return _result("UNAVAILABLE", "Windows could not complete the Authenticode check.")
    finally:
        if temp_path:
            temp_path.unlink(missing_ok=True)
