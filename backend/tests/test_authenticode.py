import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import authenticode


class AuthenticodeTests(unittest.TestCase):
    @patch("authenticode._run_powershell")
    def test_valid_signature_reports_publisher_without_claiming_safety(self, run_powershell):
        if os.name != "nt":
            self.skipTest("Windows Authenticode is available on Windows only")
        run_powershell.return_value = {
            "status": "Valid",
            "publisher": "Example Publisher",
            "subject": "CN=Example Publisher",
            "issuer": "CN=Example CA",
            "thumbprint": "abcd",
            "valid_from": None,
            "valid_until": None,
            "status_message": "Signature verified.",
        }
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "sample.exe"
            data = b"MZ" + bytes(32)
            sample.write_bytes(data)
            result = authenticode.inspect_authenticode(data, True, sample.name, str(sample), hashlib.sha256(data).hexdigest())
        self.assertEqual(result["status"], "VALID")
        self.assertEqual(result["publisher"], "Example Publisher")
        self.assertIn("does not prove", result["note"])

    @patch("authenticode._run_powershell")
    def test_unsigned_status_is_not_reported_as_valid(self, run_powershell):
        if os.name != "nt":
            self.skipTest("Windows Authenticode is available on Windows only")
        run_powershell.return_value = {"status": "NotSigned"}
        result = authenticode.inspect_authenticode(b"MZ" + bytes(32), True, "sample.exe")
        self.assertEqual(result["status"], "NOT_SIGNED")
        self.assertIn("Catalog signatures cannot be checked", result["note"])
        self.assertEqual(result["verification_scope"], "Temporary copy (embedded signature only)")

    @patch("authenticode._run_powershell")
    def test_changed_source_file_is_not_verified(self, run_powershell):
        if os.name != "nt":
            self.skipTest("Windows Authenticode is available on Windows only")
        data = b"MZ" + bytes(32)
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "sample.exe"
            sample.write_bytes(data)
            result = authenticode.inspect_authenticode(data, True, sample.name, str(sample), "0" * 64)
        self.assertEqual(result["status"], "UNAVAILABLE")
        run_powershell.assert_not_called()

    def test_non_pe_file_is_not_applicable(self):
        self.assertEqual(authenticode.inspect_authenticode(b"text", False, "note.txt")["status"], "NOT_APPLICABLE")

    def test_windows_signed_notepad_reports_microsoft_publisher(self):
        if os.name != "nt":
            self.skipTest("Windows Authenticode is available on Windows only")
        sample = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "notepad.exe"
        if not sample.is_file():
            self.skipTest("The standard signed Windows Notepad binary is unavailable")
        data = sample.read_bytes()
        result = authenticode.inspect_authenticode(data, True, sample.name, str(sample), hashlib.sha256(data).hexdigest())
        self.assertEqual(result["status"], "VALID", result["note"])
        self.assertIn("Microsoft", result["publisher"])


if __name__ == "__main__":
    unittest.main()
