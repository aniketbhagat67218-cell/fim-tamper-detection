import unittest
import io
import os
import hashlib
import tempfile
from pathlib import Path

import config
import database.db_manager
import core.vault
from database.db_manager import DBManager
from core.vault import SnapshotVault
import web_app


class TestLargeFileAndJsonErrors(unittest.TestCase):
    """
    Tests 10 MB binary baseline/verification workflows (both multipart and
    serverless SHA-256 hash-manifest mode), non-JSON error conversion,
    UNVERIFIED missing baseline status, and baseline immutability during verify.
    """

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.test_db_path = Path(self.temp_dir.name) / "test_large_fim.sqlite3"
        self.test_vault_dir = Path(self.temp_dir.name) / ".test_large_vault"

        self.test_db = DBManager(self.test_db_path)
        self.test_vault = SnapshotVault(
            vault_dir=self.test_vault_dir,
            max_size_bytes=config.MAX_SNAPSHOT_SIZE_BYTES,
            db=self.test_db,
        )

        self._orig_db_class_instance = DBManager._instance
        self._orig_get_db = database.db_manager.get_db
        self._orig_get_vault = core.vault.get_vault
        self._orig_webapp_db = web_app.db
        self._orig_webapp_vault = web_app.vault

        DBManager._instance = self.test_db
        database.db_manager.get_db = lambda *args, **kwargs: self.test_db
        core.vault.get_vault = lambda *args, **kwargs: self.test_vault
        web_app.db = self.test_db
        web_app.vault = self.test_vault

        web_app.app.config["TESTING"] = True
        self.client = web_app.app.test_client()

    def tearDown(self):
        self.test_db.close()
        DBManager._instance = self._orig_db_class_instance
        database.db_manager.get_db = self._orig_get_db
        core.vault.get_vault = self._orig_get_vault
        web_app.db = self._orig_webapp_db
        web_app.vault = self._orig_webapp_vault
        self.temp_dir.cleanup()

    def test_10mb_binary_hash_manifest_lifecycle(self):
        """
        Simulates Vercel serverless handling of a 10 MB file ('dummy-10MB (1).bin')
        via SHA-256 hash-manifest JSON endpoints:
          1. Verify without baseline -> 404 UNVERIFIED
          2. Smart scan / baseline -> BASELINED and persisted
          3. Verify unchanged -> UNCHANGED
          4. Verify modified -> MODIFIED, event logged, baseline NOT overwritten
          5. Re-verify original -> UNCHANGED again (proving baseline preserved!)
        """
        ten_mb_bytes = b"\x00\x01\x02\x03" * ((10 * 1024 * 1024) // 4)
        baseline_sha256 = hashlib.sha256(ten_mb_bytes).hexdigest()
        modified_bytes = ten_mb_bytes[:-1] + b"\xff"
        modified_sha256 = hashlib.sha256(modified_bytes).hexdigest()
        filename = "dummy-10MB (1).bin"

        # 1. Verify without baseline -> UNVERIFIED
        unv_res = self.client.post(
            "/api/hash_verify",
            json={
                "file_name": filename,
                "file_size": len(ten_mb_bytes),
                "sha256": baseline_sha256,
                "is_binary": True,
            },
        )
        self.assertEqual(unv_res.status_code, 404)
        unv_data = unv_res.get_json()
        self.assertEqual(unv_data["status"], "UNVERIFIED")
        self.assertIn("UNVERIFIED", unv_data["error"])

        # 2. First smart scan -> establishes baseline cleanly
        scan_res = self.client.post(
            "/api/hash_scan",
            json={
                "file_name": filename,
                "file_size": len(ten_mb_bytes),
                "sha256": baseline_sha256,
                "is_binary": True,
            },
        )
        self.assertEqual(scan_res.status_code, 200)
        scan_data = scan_res.get_json()
        self.assertEqual(scan_data["action"], "BASELINED")
        self.assertEqual(scan_data["sha256"], baseline_sha256)
        self.assertEqual(scan_data["file_size"], len(ten_mb_bytes))
        self.assertIn("scanned_at", scan_data)
        file_id = scan_data["file_id"]

        # 3. Verify unchanged 10 MB file -> UNCHANGED
        ver_ok = self.client.post(
            "/api/hash_verify",
            json={
                "file_name": filename,
                "file_size": len(ten_mb_bytes),
                "sha256": baseline_sha256,
                "is_binary": True,
            },
        )
        self.assertEqual(ver_ok.status_code, 200)
        ok_data = ver_ok.get_json()
        self.assertEqual(ok_data["status"], "UNCHANGED")
        self.assertEqual(ok_data["baseline_sha256"], baseline_sha256)

        # 4. Verify tampered 10 MB file -> MODIFIED
        ver_tamper = self.client.post(
            "/api/hash_verify",
            json={
                "file_name": filename,
                "file_size": len(modified_bytes),
                "sha256": modified_sha256,
                "is_binary": True,
            },
        )
        self.assertEqual(ver_tamper.status_code, 200)
        tamper_data = ver_tamper.get_json()
        self.assertEqual(tamper_data["status"], "MODIFIED")
        self.assertEqual(tamper_data["baseline_sha256"], baseline_sha256)
        self.assertEqual(tamper_data["sha256"], modified_sha256)
        self.assertIn("event_id", tamper_data)

        # Verify trusted baseline in DB was NOT overwritten by tampered hash!
        rec = self.test_db.get_monitored_file_by_id(file_id)
        self.assertEqual(rec["sha256"], baseline_sha256)

        # 5. Re-verify with original untampered bytes -> UNCHANGED again
        ver_restore = self.client.post(
            "/api/hash_verify",
            json={
                "file_name": filename,
                "file_size": len(ten_mb_bytes),
                "sha256": baseline_sha256,
                "is_binary": True,
            },
        )
        self.assertEqual(ver_restore.status_code, 200)
        self.assertEqual(ver_restore.get_json()["status"], "UNCHANGED")

    def test_10mb_multipart_upload_works_locally(self):
        """
        Ensures multipart/form-data upload of 10 MB works within Flask's 15 MB limit.
        """
        ten_mb_bytes = b"\x7fELF" + (b"\x00" * (10 * 1024 * 1024 - 4))
        res = self.client.post(
            "/api/smart_scan",
            data={"file": (io.BytesIO(ten_mb_bytes), "dummy-10MB (1).bin")},
            content_type="multipart/form-data",
        )
        self.assertEqual(res.status_code, 200)
        d = res.get_json()
        self.assertEqual(d["action"], "BASELINED")
        self.assertEqual(d["file_size"], len(ten_mb_bytes))

    def test_oversized_upload_returns_json_413(self):
        """
        Requests exceeding MAX_UPLOAD_SIZE_BYTES must return valid JSON 413,
        never an HTML Request Entity Too Large error page.
        """
        res = self.client.post(
            "/api/hash_baseline",
            json={
                "file_name": "too_big.bin",
                "file_size": config.MAX_UPLOAD_SIZE_BYTES + 1024,
                "sha256": "a" * 64,
                "is_binary": True,
            },
        )
        self.assertEqual(res.status_code, 413)
        d = res.get_json()
        self.assertIsNotNone(d)
        self.assertIn("error", d)
        self.assertEqual(d["code"], 413)

    def test_missing_api_route_returns_json_404(self):
        """
        Non-existent /api/* routes must return JSON 404, not HTML.
        """
        res = self.client.get("/api/nonexistent_route_xyz")
        self.assertEqual(res.status_code, 404)
        d = res.get_json()
        self.assertIsNotNone(d)
        self.assertIn("error", d)

    def test_stats_exposes_limits_and_real_ai_status(self):
        """
        GET /api/stats must expose max_upload_bytes and max_direct_upload_bytes.
        """
        res = self.client.get("/api/stats")
        self.assertEqual(res.status_code, 200)
        d = res.get_json()
        self.assertIn("max_upload_bytes", d)
        self.assertIn("max_direct_upload_bytes", d)
        self.assertIn("ai_enabled", d)


if __name__ == "__main__":
    unittest.main()
