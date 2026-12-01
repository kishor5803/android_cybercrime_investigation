import gc
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path

# Ensure project root is importable
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("SECRET_KEY", "test-secret-key")
import app as flask_app
from ml_engine import ForensicMLEngine


class ForensicAppTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        tmp_path = Path(self.tmpdir.name)
        flask_app.DB_PATH = tmp_path / "test_forensics.db"
        flask_app.UPLOAD_DIR = tmp_path / "uploads"
        flask_app.REPORT_DIR = tmp_path / "reports"
        flask_app.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
        flask_app.REPORT_DIR.mkdir(parents=True, exist_ok=True)
        flask_app.init_db()
        flask_app.app.config["TESTING"] = True
        self.client = flask_app.app.test_client()

    def tearDown(self):
        gc.collect()
        self.tmpdir.cleanup()

    def login(self, username="admin", password="ChangeThisPassword123!"):
        return self.client.post(
            "/login",
            data={"username": username, "password": password},
            follow_redirects=True,
        )

    def test_health_endpoint(self):
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "ok")

    def test_auth_login_and_logout(self):
        bad = self.login(password="wrong-password")
        self.assertIn(b"Invalid username or password", bad.data)

        good = self.login()
        self.assertEqual(good.status_code, 200)
        self.assertIn(b"Investigation", good.data)

        out = self.client.get("/logout", follow_redirects=True)
        self.assertIn(b"Sign in", out.data)

    def test_ml_engine_and_models_dashboard(self):
        self.login()
        resp = self.client.get("/models")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Logistic Regression", resp.data)
        self.assertIn(b"Multinomial Naive Bayes", resp.data)
        self.assertIn(b"Random Forest", resp.data)

        # Live SMS XAI API
        sms_resp = self.client.post(
            "/api/models/test",
            json={
                "type": "sms",
                "input": "URGENT: Your bank account is blocked. Verify KYC at http://fake-bank.link",
                "model": "Logistic Regression",
            },
        )
        self.assertEqual(sms_resp.status_code, 200)
        sms_data = sms_resp.get_json()["result"]
        self.assertGreaterEqual(sms_data["score"], 50.0)
        self.assertTrue(len(sms_data["token_contributions"]) > 0)

        # Live URL XAI API
        url_resp = self.client.post(
            "/api/models/test",
            json={"type": "url", "input": "http://192.168.1.100/login/verify.php"},
        )
        self.assertEqual(url_resp.status_code, 200)
        url_data = url_resp.get_json()["result"]
        self.assertGreaterEqual(url_data["score"], 50.0)
        self.assertTrue(len(url_data["reasons"]) > 0)

    def test_end_to_end_case_upload_correlate_report(self):
        self.login()
        # 1. Create a case
        create_resp = self.client.post(
            "/cases",
            data={"title": "Automated Test Case", "description": "Testing full pipeline"},
            follow_redirects=True,
        )
        self.assertEqual(create_resp.status_code, 200)
        self.assertIn(b"Automated Test Case", create_resp.data)

        with flask_app.db() as con:
            case_id = con.execute("SELECT id FROM cases ORDER BY id DESC LIMIT 1").fetchone()[0]

        # 2. Upload sample_sms.csv
        sms_bytes = (ROOT / "sample_sms.csv").read_bytes()
        up_sms = self.client.post(
            f"/case/{case_id}/upload",
            data={"evidence": (io.BytesIO(sms_bytes), "sample_sms.csv"), "source": "Test Suite"},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(up_sms.status_code, 200)
        self.assertIn(b"Evidence preserved and processed", up_sms.data)

        # 3. Upload sample_urls.csv
        url_bytes = (ROOT / "sample_urls.csv").read_bytes()
        up_url = self.client.post(
            f"/case/{case_id}/upload",
            data={"evidence": (io.BytesIO(url_bytes), "sample_urls.csv"), "source": "Test Suite"},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(up_url.status_code, 200)
        self.assertIn(b"Evidence preserved and processed", up_url.data)

        # 4. Verify SHA-256 integrity
        with flask_app.db() as con:
            ev_id = con.execute("SELECT id FROM evidence WHERE case_id=? LIMIT 1", (case_id,)).fetchone()[0]
        ver_resp = self.client.get(f"/case/{case_id}/verify/{ev_id}", follow_redirects=True)
        self.assertIn(b"hash matches", ver_resp.data)

        # 5. Correlation & Timeline API
        corr_resp = self.client.get(f"/case/{case_id}/analyse")
        self.assertEqual(corr_resp.status_code, 200)
        tl_resp = self.client.get(f"/api/case/{case_id}/timeline")
        self.assertEqual(tl_resp.status_code, 200)
        self.assertEqual(len(tl_resp.get_json()["events"]), 4)

        # 6. PDF Report Generation
        pdf_resp = self.client.get(f"/case/{case_id}/report")
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertTrue(pdf_resp.data.startswith(b"%PDF-"))
        pdf_resp.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)

