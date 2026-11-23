import unittest

from static_triage import score_static_indicators


class StaticTriageTests(unittest.TestCase):
    def test_valid_signature_only_adjusts_review_score_modestly(self):
        common = {
            "data": b"x",
            "pe_info": {"sections": []},
            "corruption_info": {"is_corrupted": False},
            "entropy_score": 7.2,
            "suspicious_string_count": 0,
        }
        unsigned = score_static_indicators(**common)
        signed = score_static_indicators(**common, authenticode_status="VALID")
        self.assertEqual(unsigned["risk_index"], 25)
        self.assertEqual(signed["unadjusted_risk_index"], 25)
        self.assertEqual(signed["risk_index"], 20)
        self.assertEqual(signed["signature_adjustment"], -5)


if __name__ == "__main__":
    unittest.main()
