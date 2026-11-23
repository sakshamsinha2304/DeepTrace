import os
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import defender_scanner


class DefenderScannerTests(unittest.TestCase):
    @patch("defender_scanner.subprocess.run")
    def test_access_denied_is_classified_for_scan_fallback(self, run):
        run.return_value = SimpleNamespace(returncode=2, stdout=b"[Failed][0x80070005] Access is denied.", stderr=b"")
        result = defender_scanner._check_exclusion("MpCmdRun.exe", Path("sample.txt"))
        self.assertEqual(result, "ACCESS_DENIED")

    @patch("defender_scanner.subprocess.run")
    def test_permission_exception_is_classified_as_access_denied(self, run):
        run.side_effect = PermissionError("Access is denied")
        result = defender_scanner._check_exclusion("MpCmdRun.exe", Path("sample.txt"))
        self.assertEqual(result, "ACCESS_DENIED")

    @patch("defender_scanner.subprocess.run")
    def test_not_excluded_path_is_eligible(self, run):
        run.return_value = SimpleNamespace(returncode=0, stdout=b"The path is not excluded.", stderr=b"")
        result = defender_scanner._check_exclusion("MpCmdRun.exe", Path("sample.txt"))
        self.assertIs(result, False)

    def test_scan_output_confirms_clean_file_without_event_log(self):
        result = SimpleNamespace(returncode=0, stdout=b"Scan finished. Found no threats.", stderr=b"")
        verdict, detections = defender_scanner._stdout_scan_verdict(result, Path("sample.exe"))
        self.assertEqual(verdict, "NO_DETECTION")
        self.assertEqual(detections, [])

    def test_scan_output_extracts_threat_name(self):
        result = SimpleNamespace(
            returncode=2,
            stdout=b"Found threats:\r\nThreat Name: Trojan:Win32/Example.A!ml\r\n",
            stderr=b"",
        )
        verdict, detections = defender_scanner._stdout_scan_verdict(result, Path("sample.exe"))
        self.assertEqual(verdict, "DETECTED")
        self.assertEqual(detections[0]["threat_name"], "Trojan:Win32/Example.A!ml")

    @unittest.skipUnless(os.name == "nt", "Defender scan flow is Windows-only")
    @patch("defender_scanner._find_mpcmdrun", return_value=r"C:\Defender\MpCmdRun.exe")
    @patch("defender_scanner._find_wevtutil", return_value=None)
    @patch("defender_scanner._check_exclusion", return_value="ACCESS_DENIED")
    @patch("defender_scanner.subprocess.run")
    def test_access_denied_exclusion_continues_to_targeted_scan(self, run, _check, _wevtutil, _mpcmdrun):
        run.return_value = SimpleNamespace(returncode=0, stdout=b"No threats found.", stderr=b"")
        result = defender_scanner.scan_with_defender(b"notepad sample", "notepad.exe")
        self.assertEqual(result["status"], "NO_DETECTION")
        self.assertEqual(result["exclusion_check"], "skipped (requires admin)")
        self.assertIn("-DisableRemediation", run.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
