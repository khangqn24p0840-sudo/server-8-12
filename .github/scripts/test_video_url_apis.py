import base64
import json
import os
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

_TEST_DATA = tempfile.TemporaryDirectory(prefix="scamshield-video-url-test-")
os.environ.setdefault("DATA_DIR", _TEST_DATA.name)
os.environ.setdefault("DB_PATH", str(Path(_TEST_DATA.name) / "video-url-test.db"))
os.environ.setdefault("SECRET_KEY", "video-url-test-secret")
os.environ.setdefault("ADMIN_KEY", "")
os.environ.setdefault("NEWS_ENABLED", "false")
os.environ.setdefault("ALLOW_REGISTRATION", "true")
os.environ["AI_PROVIDER"] = "gemini"

import server


class _FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")

    def read(self, size=-1):
        return self.payload if size < 0 else self.payload[:size]

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class VideoAndVirusTotalApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        server.app.config.update(TESTING=True)
        cls.client = server.app.test_client()

    def setUp(self):
        server._hits.clear()

    def register(self):
        email = f"media-{uuid.uuid4().hex[:10]}@example.test"
        response = self.client.post(
            "/api/register",
            json={"email": email, "password": "test-password-123", "username": "Media"},
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        return {"Authorization": "Bearer " + response.get_json()["token"]}

    def _frame(self, timestamp_ms):
        return {
            "timestamp_ms": timestamp_ms,
            "mime": "image/jpeg",
            "data": base64.b64encode(b"fake-jpeg-frame").decode("ascii"),
        }

    def test_video_endpoint_requires_authentication(self):
        response = self.client.post(
            "/api/analyze/video",
            json={"duration_ms": 4400, "frames": [self._frame(0), self._frame(2200), self._frame(4400)]},
        )
        self.assertIn(response.status_code, (401, 403))

    def test_video_endpoint_matches_android_frame_payload(self):
        headers = self.register()
        raw = json.dumps({
            "fake_probability": 0.72,
            "confidence": "HIGH",
            "note": "Một số thay đổi hình học khuôn mặt giữa các mẫu cần kiểm tra thêm.",
        }, ensure_ascii=False)
        with (
            patch.object(server, "provider_is_configured", return_value=True),
            patch.object(server, "ai_generate", return_value=raw) as ai_call,
        ):
            response = self.client.post(
                "/api/analyze/video",
                json={"duration_ms": 4400, "frames": [self._frame(0), self._frame(2200), self._frame(4400)]},
                headers=headers,
            )
        self.assertEqual(response.status_code, 200, response.get_json())
        payload = response.get_json()
        self.assertEqual(payload["verdict"], "likely_fake")
        self.assertEqual(payload["frames_analyzed"], 3)
        self.assertEqual(payload["confidence"], "LOW")
        self.assertTrue(payload["ai"])
        ai_call.assert_called_once()

    def test_video_endpoint_rejects_non_monotonic_timestamps(self):
        headers = self.register()
        with patch.object(server, "provider_is_configured", return_value=True):
            response = self.client.post(
                "/api/analyze/video",
                json={"duration_ms": 4400, "frames": [self._frame(0), self._frame(2200), self._frame(2100)]},
                headers=headers,
            )
        self.assertEqual(response.status_code, 400)

    def test_virustotal_requires_authentication(self):
        response = self.client.post("/api/scan/url", json={"url": "https://example.com"})
        self.assertIn(response.status_code, (401, 403))

    def test_virustotal_requires_server_api_key(self):
        headers = self.register()
        with patch.object(server, "VIRUSTOTAL_API_KEY", ""):
            response = self.client.post("/api/scan/url", json={"url": "https://example.com"}, headers=headers)
        self.assertEqual(response.status_code, 503)

    def test_virustotal_rejects_private_addresses_without_network_request(self):
        headers = self.register()
        with (
            patch.object(server, "VIRUSTOTAL_API_KEY", "test-key"),
            patch.object(server.urllib.request, "urlopen") as urlopen,
        ):
            response = self.client.post("/api/scan/url", json={"url": "http://127.0.0.1/admin"}, headers=headers)
        self.assertEqual(response.status_code, 400)
        urlopen.assert_not_called()

    def test_virustotal_returns_aggregate_report_counts(self):
        headers = self.register()
        report = {"data": {"attributes": {"last_analysis_stats": {
            "malicious": 3, "suspicious": 1, "harmless": 55, "undetected": 8,
        }}}}
        with (
            patch.object(server, "VIRUSTOTAL_API_KEY", "test-key"),
            patch.object(server.urllib.request, "urlopen", return_value=_FakeResponse(report)) as urlopen,
        ):
            response = self.client.post("/api/scan/url", json={"url": "https://example.com/login"}, headers=headers)
        self.assertEqual(response.status_code, 200, response.get_json())
        payload = response.get_json()
        self.assertEqual(payload["verdict"], "malicious")
        self.assertEqual(payload["malicious"], 3)
        self.assertEqual(payload["suspicious"], 1)
        self.assertEqual(payload["total"], 67)
        request = urlopen.call_args.args[0]
        self.assertEqual(request.get_method(), "GET")
        self.assertIn("x-apikey", {key.lower() for key in request.headers})

    def test_virustotal_submits_unknown_url_and_returns_pending(self):
        headers = self.register()
        missing = server.urllib.error.HTTPError("https://www.virustotal.com/api/v3/urls/id", 404, "missing", {}, None)
        submitted = {"data": {"id": "analysis-123"}}
        with (
            patch.object(server, "VIRUSTOTAL_API_KEY", "test-key"),
            patch.object(server.urllib.request, "urlopen", side_effect=[missing, _FakeResponse(submitted)]) as urlopen,
        ):
            response = self.client.post("/api/scan/url", json={"url": "https://new-domain.example/landing"}, headers=headers)
        self.assertEqual(response.status_code, 202, response.get_json())
        self.assertEqual(response.get_json()["verdict"], "pending")
        self.assertEqual(response.get_json()["analysis_id"], "analysis-123")
        self.assertEqual(urlopen.call_count, 2)
        self.assertEqual(urlopen.call_args_list[1].args[0].get_method(), "POST")


if __name__ == "__main__":
    unittest.main()
