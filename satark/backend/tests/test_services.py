import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.services import database
from app.services.incidents import get_incident, list_incidents
from app.services.language import resolve_language
from app.services.risk import analyze_text
from app.main import FeedbackRequest, TextRequest, analyze_endpoint, feedback, health, incident_detail, incidents, stats


class LanguageAndPrivacyTests(unittest.TestCase):
    def test_auto_detects_hindi_script(self):
        self.assertEqual("hi", resolve_language("auto", "कृपया अपना OTP भेजें"))

    def test_auto_detects_bengali_script(self):
        self.assertEqual("bn", resolve_language("auto", "আপনার OTP পাঠান"))

    def test_hindi_otp_request_has_structured_signal_and_language(self):
        result = analyze_text("कृपया अपना OTP भेजें", "auto")
        self.assertEqual("hi", result["language"])
        self.assertIn("OTP_REQUEST", [signal["code"] for signal in result["riskSignals"]])

    def test_sensitive_code_is_redacted_from_result(self):
        result = analyze_text("My OTP is 123456; share this code now")
        self.assertNotIn("123456", result["extractedText"])
        self.assertTrue(result["sensitiveDataRedacted"])
        self.assertIn("SENSITIVE_DATA_EXPOSED", [signal["code"] for signal in result["riskSignals"]])

    def test_private_url_query_value_is_not_echoed_in_result(self):
        result = analyze_text("Open https://bit.ly/offer?token=SECRET123")
        self.assertNotIn("SECRET123", str(result))

    def test_score_maps_to_four_clear_levels(self):
        self.assertEqual("LOW", analyze_text("hello") ["riskLevel"])
        self.assertIn(analyze_text("Guaranteed 40% monthly return. Act now. Share your OTP.")["riskLevel"], {"HIGH", "CRITICAL"})


class IncidentLibraryTests(unittest.TestCase):
    def test_library_contains_distinct_synthetic_case_studies(self):
        cases = list_incidents()
        self.assertGreaterEqual(len(cases), 14)
        self.assertTrue(all(case["sourceType"] == "SYNTHETIC_EDUCATIONAL_EXAMPLE" for case in cases))
        self.assertTrue(all(case["preventionChecklist"] for case in cases))

    def test_search_covers_warning_signals(self):
        self.assertTrue(any(case["id"] == "otp-scam" for case in list_incidents(query="OTP_REQUEST")))

    def test_unknown_case_returns_none(self):
        self.assertIsNone(get_incident("not-a-case"))


class PersistentMetadataTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = database.DB_PATH
        database.DB_PATH = Path(self.temp.name) / "test.sqlite3"
        database.init_db()

    def tearDown(self):
        database.DB_PATH = self.original
        self.temp.cleanup()

    def test_analysis_persists_only_metadata_and_signal_ids(self):
        row_id = database.record_analysis("text", "SUSPICIOUS", ["OTP_REQUEST"])
        row = database.history()[0]
        self.assertEqual(row_id, row["id"])
        self.assertEqual(["OTP_REQUEST"], row["signals"])
        self.assertNotIn("text", row)
        self.assertNotIn("summary", row)

    def test_stats_are_derived_from_saved_rows(self):
        database.record_analysis("text", "SUSPICIOUS", ["OTP_REQUEST"])
        database.record_analysis("url", "LOW_APPARENT_RISK", [])
        data = database.stats()
        self.assertEqual(2, data["totalAnalyses"])
        self.assertEqual(1, data["highRiskAnalyses"])
        self.assertEqual("OTP_REQUEST", data["commonSignals"][0]["code"])

    def test_feedback_keeps_only_vote_and_optional_history_reference(self):
        analysis_id = database.record_analysis("text", "LOW_APPARENT_RISK", [])
        database.add_feedback(analysis_id, True)
        self.assertEqual({"helpful": 1, "notHelpful": 0}, database.stats()["feedback"])

    def test_delete_individual_and_clear_history(self):
        row_id = database.record_analysis("image", "LOW_APPARENT_RISK", [])
        self.assertTrue(database.delete_analysis(row_id))
        self.assertEqual([], database.history())

    def test_health_contract(self):
        self.assertEqual({"status", "service", "version", "provider", "ocr", "database", "contentRetention"}, set(health()))
        self.assertEqual("ok", health()["status"])

    def test_text_api_saves_only_when_explicitly_opted_in(self):
        result = analyze_endpoint(TextRequest(text="Please share your OTP", language="auto"))
        self.assertNotIn("historyId", result)
        self.assertEqual([], database.history())
        saved = analyze_endpoint(TextRequest(text="Please share your OTP", language="auto", save=True))
        self.assertGreater(saved["historyId"], 0)
        self.assertEqual(["OTP_REQUEST"], database.history()[0]["signals"])

    def test_incident_search_endpoint_and_detail(self):
        found = incidents(query="OTP")
        self.assertTrue(found["synthetic"])
        self.assertTrue(any(case["id"] == "otp-scam" for case in found["items"]))
        self.assertEqual("OTP request during a support call", incident_detail("otp-scam")["title"])

    def test_feedback_endpoint_records_review_vote(self):
        feedback(FeedbackRequest(helpful=False))
        self.assertEqual({"helpful": 0, "notHelpful": 1}, stats()["feedback"])


if __name__ == "__main__":
    unittest.main()
