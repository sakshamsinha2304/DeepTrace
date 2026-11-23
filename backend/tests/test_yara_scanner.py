import importlib.util
import unittest

import yara_scanner


@unittest.skipUnless(importlib.util.find_spec("yara_x"), "YARA-X package is not installed")
class YaraScannerTests(unittest.TestCase):
    def test_rules_compile_and_report_a_concrete_review_clue(self):
        result = yara_scanner.scan_with_yara_x(b"powershell.exe -EncodedCommand AAAA")
        self.assertEqual(result["status"], "MATCHES")
        self.assertGreaterEqual(result["rule_count"], 20)
        self.assertTrue(any(match["technique_id"] == "T1059.001" for match in result["matches"]))
        self.assertIn("do not prove", result["note"])

    def test_unrelated_harmless_content_has_no_rule_match(self):
        result = yara_scanner.scan_with_yara_x(b"A simple document with ordinary words and no command strings.")
        self.assertEqual(result["status"], "NO_MATCH")
        self.assertEqual(result["matches"], [])


if __name__ == "__main__":
    unittest.main()
