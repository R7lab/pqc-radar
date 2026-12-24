import json
import os
import socket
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


if __name__ == "__main__":
    unittest.main()
