import unittest

from analysis_summary import build_primary_finding


class PrimaryFindingTests(unittest.TestCase):
    def test_yara_clue_promotes_to_review_but_not_detection(self):
        result = build_primary_finding(
            antivirus_scan={"status": "NO_DETECTION", "engine": "Microsoft Defender", "detections": []},
            threat_intel={"status": "NO_MATCH"},
            eicar_test={"status": "NOT_FOUND"},
            static_triage={"risk_index": 0},
            malconv_detection={"status": "NOT_APPLICABLE"},
            yara_detection={"status": "MATCHES", "matches": [{"rule_id": "DT_Test"}]},
        )
        self.assertEqual(result["status"], "NEEDS_REVIEW")
        self.assertEqual(result["title"], "Needs review")
        self.assertIn("1 YARA match", result["message"])
        self.assertNotEqual(result["status"], "DETECTED")

    def test_direct_antivirus_detection_stays_primary(self):
        result = build_primary_finding(
            antivirus_scan={"status": "DETECTED", "engine": "Microsoft Defender", "detections": [{"threat_name": "Test.Trojan"}]},
            threat_intel={"status": "NO_MATCH"},
            eicar_test={"status": "NOT_FOUND"},
            static_triage={"risk_index": 0},
            malconv_detection={"status": "NOT_APPLICABLE"},
            yara_detection={"status": "MATCHES", "matches": [{"rule_id": "DT_Test"}]},
        )
        self.assertEqual(result["status"], "DETECTED")
        self.assertEqual(result["source"], "Microsoft Defender")


if __name__ == "__main__":
    unittest.main()
