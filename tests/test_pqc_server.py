import json
import os
import socket
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import pqc_server


def _fake_public_resolver(host: str, port: int, type: int = 0):  # noqa: A002
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


def _fake_private_resolver(host: str, port: int, type: int = 0):  # noqa: A002
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]


class PqcServerTests(unittest.TestCase):
    def test_validate_public_hostname_blocks_ssrf_and_normalizes(self):
        self.assertEqual(
            pqc_server.validate_public_hostname("https://Stripe.com/docs", resolver=_fake_public_resolver),
            "stripe.com",
        )
        bad_inputs = [
            "",
            "localhost",
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "203.236.144.229",
            "example.com;id",
            "http://user:pass@example.com",
            "http://example.com:8443",
            "internal.local",
        ]
        for bad in bad_inputs:
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                pqc_server.validate_public_hostname(bad, resolver=_fake_public_resolver)

        # Reject hostname resolving to loopback / private IP
        with self.assertRaises(ValueError):
            pqc_server.validate_public_hostname("evil-rebind.example.com", resolver=_fake_private_resolver)

        # Reject hostname resolving to our own public server IP
        def _self_resolver(host, port, type=0):  # noqa: A002
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.236.144.229", port))]

        with self.assertRaises(ValueError):
            pqc_server.validate_public_hostname("self.example.com", resolver=_self_resolver)

        # Allow explicit public dogfood domains even on our own public IP
        self.assertEqual(
            pqc_server.validate_public_hostname("pqc.r7ai.xyz", resolver=_self_resolver),
            "pqc.r7ai.xyz",
        )

    def test_render_svg_badge_escapes_xml_and_maps_colors(self):
        green = pqc_server.render_svg_badge(
            "openai.com",
            {"verdict": {"https_pqc_ready": True, "surface_verdict": "HTTPS_ONLY_PQC_READY"}, "https": {}},
        )
        self.assertIn("#10b981", green)
        self.assertIn("X25519MLKEM768 READY", green)

        amber = pqc_server.render_svg_badge(
            "github.com",
            {"verdict": {"https_pqc_ready": False, "ssh_pqc_ready": True, "surface_verdict": "PROTOCOL_INVERSION"}, "https": {}},
        )
        self.assertIn("#f59e0b", amber)
        self.assertIn("SSH PQC / HTTPS CLASSICAL", amber)

        red = pqc_server.render_svg_badge(
            'a<b&c".com',
            {"verdict": {"https_pqc_ready": False, "ssh_pqc_ready": False, "surface_verdict": "CLASSICAL"}, "https": {}},
        )
        self.assertIn("#ef4444", red)
        self.assertIn("CLASSICAL X25519", red)
        self.assertIn("a&lt;b&amp;c&quot;.com", red)
        self.assertNotIn("a<b", red)

    def test_http_endpoints_and_cors(self):
        os.environ["PQC_QUIET"] = "1"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            web_index = tmp_path / "index.html"
            web_index.write_text("<html><body>PQC-Radar</body></html>", encoding="utf-8")
            census_path = tmp_path / "census.json"
            census_path.write_text(json.dumps({"overall": {"tls_reachable": 1, "tls_pqc_count": 1}, "hosts": []}), encoding="utf-8")
            db_path = tmp_path / "telemetry.db"

            def _mock_probe(host, tls_port=443, ssh_port=22, timeout=3.5):
                return {
                    "host": host,
                    "verdict": {
                        "surface_verdict": "HTTPS_ONLY_PQC_READY",
                        "https_pqc_ready": True,
                        "ssh_reachable": False,
                        "ssh_pqc_ready": False,
                        "inversion_note": None,
                    },
                    "https": {"raw_pqc_probe": {"selected_group_id": "0x11ec", "selected_group": "X25519MLKEM768"}},
                    "ssh": {"reachable": False},
                }

            server = pqc_server.create_server(
                host="127.0.0.1",
                port=0,
                web_index=web_index,
                census_path=census_path,
                telemetry_db=db_path,
                prober=_mock_probe,
                resolver=_fake_public_resolver,
            )
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                req_head = urllib.request.Request(f"{base}/healthz", method="HEAD")
                with urllib.request.urlopen(req_head, timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.read(), b"")

                with urllib.request.urlopen(f"{base}/healthz", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.headers.get("Access-Control-Allow-Origin"), "*")
                    self.assertTrue(json.loads(r.read().decode())["ok"])

                with urllib.request.urlopen(f"{base}/api/census", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.headers.get("Access-Control-Allow-Origin"), "*")
                    self.assertEqual(json.loads(r.read().decode())["overall"]["tls_pqc_count"], 1)

                with urllib.request.urlopen(f"{base}/badge/example.com.svg", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.headers.get("Access-Control-Allow-Origin"), "*")
                    svg = r.read().decode()
                    self.assertIn("X25519MLKEM768 READY", svg)

                with urllib.request.urlopen(f"{base}/api/stats", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.headers.get("Access-Control-Allow-Origin"), "*")
                    st = json.loads(r.read().decode())
                    self.assertEqual(st["badge_renders"], 1)

                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"{base}/api/probe?host=127.0.0.1", timeout=5)
                self.assertEqual(ctx.exception.code, 400)
            finally:
                server.shutdown()
                server.server_close()

    def test_wal_mode_alerts_and_telemetry(self):
        os.environ["PQC_QUIET"] = "1"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            web_index = tmp_path / "index.html"
            web_index.write_text("<html><body>PQC-Radar</body></html>", encoding="utf-8")
            census_path = tmp_path / "census.json"
            census_path.write_text(json.dumps({"overall": {"tls_reachable": 1, "tls_pqc_count": 1}, "hosts": []}), encoding="utf-8")
            db_path = tmp_path / "telemetry.db"

            server = pqc_server.create_server(
                host="127.0.0.1",
                port=0,
                web_index=web_index,
                census_path=census_path,
                telemetry_db=db_path,
                resolver=_fake_public_resolver,
            )
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"

                # Verify SQLite WAL mode is enabled on the telemetry database
                conn = sqlite3.connect(str(db_path))
                try:
                    mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
                    self.assertEqual(str(mode).lower(), "wal")
                finally:
                    conn.close()

                def _post_json(path: str, payload: dict):
                    body = json.dumps(payload).encode("utf-8")
                    req = urllib.request.Request(
                        f"{base}{path}",
                        data=body,
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    return urllib.request.urlopen(req, timeout=5)

                # Valid email alert registration
                with _post_json("/api/alerts", {"host": "https://Example.com/path", "contact": "sec@example.com"}) as r:
                    self.assertEqual(r.status, 200)
                    self.assertIn("POST", r.headers.get("Access-Control-Allow-Methods", ""))
                    res = json.loads(r.read().decode())
                    self.assertTrue(res["ok"])
                    self.assertEqual(res["host"], "example.com")
                    self.assertEqual(res["channel"], "email")
                    self.assertEqual(res["message"], "Alert registered")

                # Valid https webhook alert registration
                with _post_json(
                    "/api/alerts",
                    {"host": "github.com", "contact": "https://hooks.slack.com/services/T000/B000/XXXX"},
                ) as r:
                    self.assertEqual(r.status, 200)
                    res = json.loads(r.read().decode())
                    self.assertTrue(res["ok"])
                    self.assertEqual(res["host"], "github.com")
                    self.assertEqual(res["channel"], "webhook")
                    self.assertEqual(res["message"], "Alert registered")

                # Invalid alert inputs must return 400
                bad_payloads = [
                    {"host": "127.0.0.1", "contact": "sec@example.com"},
                    {"host": "example.com", "contact": "ab"},
                    {"host": "example.com", "contact": "not-an-email-or-url"},
                    {"host": "example.com", "contact": "http://insecure.example.com/hook"},
                    {"host": "example.com", "contact": "https://127.0.0.1/hook"},
                    {"host": "example.com", "contact": "a" * 195 + "@example.com"},
                    {"host": "example.com", "contact": "bad@@example.com"},
                ]
                for payload in bad_payloads:
                    with self.assertRaises(urllib.error.HTTPError, msg=f"Should reject {payload!r}") as ctx:
                        _post_json("/api/alerts", payload)
                    self.assertEqual(ctx.exception.code, 400)

                # Telemetry ci_copy event + invalid event_type 400
                with _post_json("/api/telemetry", {"event_type": "ci_copy", "host": "github.com"}) as r:
                    self.assertEqual(r.status, 200)
                    self.assertTrue(json.loads(r.read().decode())["ok"])

                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    _post_json("/api/telemetry", {"event_type": "unknown_evt", "host": "github.com"})
                self.assertEqual(ctx.exception.code, 400)

                # Verify /api/stats reflects alerts_registered and ci_copies without exposing contacts
                with urllib.request.urlopen(f"{base}/api/stats", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    st = json.loads(r.read().decode())
                    self.assertEqual(st["alerts_registered"], 2)
                    self.assertEqual(st["ci_copies"], 1)
                    self.assertNotIn("sec@example.com", json.dumps(st))
                    self.assertNotIn("hooks.slack.com", json.dumps(st))

                # Verify rows stored in alerts table
                conn = sqlite3.connect(str(db_path))
                try:
                    rows = conn.execute("SELECT host, contact, channel FROM alerts ORDER BY id ASC").fetchall()
                    self.assertEqual(
                        rows,
                        [
                            ("example.com", "sec@example.com", "email"),
                            ("github.com", "https://hooks.slack.com/services/T000/B000/XXXX", "webhook"),
                        ],
                    )
                finally:
                    conn.close()
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
