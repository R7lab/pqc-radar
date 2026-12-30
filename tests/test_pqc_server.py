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

        # Actual negotiated PQ group for microsoft.com (SecP256r1MLKEM768)
        msft = pqc_server.render_svg_badge(
            "microsoft.com",
            {
                "verdict": {"https_pqc_ready": True, "surface_verdict": "HTTPS_ONLY_PQC_READY"},
                "https": {
                    "protocol": "TLSv1.3",
                    "raw_pqc_probe": {"selected_group": "SecP256r1MLKEM768", "selected_group_id": "0x11eb"},
                    "pq_groups": {"X25519MLKEM768": True, "SecP256r1MLKEM768": True, "SecP384r1MLKEM1024": False},
                    "error": None,
                },
            },
        )
        self.assertIn("SecP256r1MLKEM768 READY", msft)
        self.assertIn("#10b981", msft)

        # CNSA 2.0 0x11ed badge for binance.com
        binance = pqc_server.render_svg_badge(
            "binance.com",
            {
                "verdict": {"https_pqc_ready": True, "surface_verdict": "HTTPS_ONLY_PQC_READY"},
                "https": {
                    "protocol": "TLSv1.3",
                    "raw_pqc_probe": {"selected_group": "X25519MLKEM768"},
                    "pq_groups": {"X25519MLKEM768": True, "SecP384r1MLKEM1024": True},
                    "error": None,
                },
            },
        )
        self.assertIn("CNSA 2.0 0x11ed", binance)

        # TLS 1.2 ONLY badge for toss.im (even with census error=None)
        toss = pqc_server.render_svg_badge(
            "toss.im",
            {
                "verdict": {"https_pqc_ready": False, "ssh_pqc_ready": False, "surface_verdict": "CLASSICAL_EXPOSED"},
                "https": {
                    "protocol": "TLSv1.2",
                    "posture": "TLS12_LEGACY_ONLY",
                    "raw_pqc_probe": {"tls_alert": True, "alert_code": 40, "alert_description": "handshake_failure"},
                    "error": None,
                },
            },
        )
        self.assertIn("TLS 1.2 ONLY", toss)
        self.assertNotIn("CLASSICAL X25519", toss)
        self.assertIn("#ef4444", toss)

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
                    self.assertIn("image/svg+xml", r.headers.get("Content-Type", ""))
                    self.assertIn("default-src 'none'", r.headers.get("Content-Security-Policy", ""))
                    self.assertTrue(r.headers.get("ETag"))
                    self.assertIn("max-age=3600", r.headers.get("Cache-Control", ""))
                    svg = r.read().decode()
                    self.assertIn('height="20"', svg)
                    self.assertIn("ML-KEM-768", svg)
                    self.assertIn("#16A34A", svg)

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

    def test_prewarm_singleflight_xff_ratelimit_and_static_assets(self):
        import concurrent.futures
        import time

        os.environ["PQC_QUIET"] = "1"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            web_index = tmp_path / "index.html"
            web_index.write_text("<html><body>PQC-Radar</body></html>", encoding="utf-8")
            (tmp_path / "og.png").write_bytes(b"\x89PNG\r\n\x1a\nFAKEPNG")
            census_path = tmp_path / "census.json"
            census_path.write_text(
                json.dumps(
                    {
                        "captured_at": "2026-12-25T03:35:09Z",
                        "overall": {"tls_reachable": 1, "tls_pqc_count": 1},
                        "hosts": [
                            {
                                "host": "stripe.com",
                                "verdict": {
                                    "surface_verdict": "HTTPS_ONLY_PQC_READY",
                                    "https_pqc_ready": True,
                                    "ssh_reachable": False,
                                    "ssh_pqc_ready": False,
                                    "inversion_note": None,
                                },
                                "https": {
                                    "protocol": "TLSv1.3",
                                    "raw_pqc_probe": {"selected_group": "X25519MLKEM768", "selected_group_id": "0x11ec"},
                                    "pq_groups": {"X25519MLKEM768": True},
                                    "error": None,
                                },
                                "ssh": {"reachable": False},
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            db_path = tmp_path / "telemetry.db"

            probe_calls: dict[str, int] = {}
            call_lock = threading.Lock()

            def _slow_probe(host, tls_port=443, ssh_port=22, timeout=3.5):
                time.sleep(0.12)
                with call_lock:
                    probe_calls[host] = probe_calls.get(host, 0) + 1
                return {
                    "host": host,
                    "verdict": {
                        "surface_verdict": "HTTPS_ONLY_PQC_READY",
                        "https_pqc_ready": True,
                        "ssh_reachable": False,
                        "ssh_pqc_ready": False,
                        "inversion_note": None,
                    },
                    "https": {"protocol": "TLSv1.3", "raw_pqc_probe": {"selected_group": "X25519MLKEM768"}},
                    "ssh": {"reachable": False},
                }

            server = pqc_server.create_server(
                host="127.0.0.1",
                port=0,
                web_index=web_index,
                census_path=census_path,
                telemetry_db=db_path,
                prober=_slow_probe,
                resolver=_fake_public_resolver,
                rate_limit_max_req=2,
                rate_limit_window_s=60.0,
            )
            self.assertTrue(server.daemon_threads)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"

                # 1. Pre-warmed census host returns cached immediately without calling prober
                with urllib.request.urlopen(f"{base}/api/probe?host=stripe.com", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    data = json.loads(r.read().decode())
                    self.assertTrue(data["cached"])
                    self.assertEqual(data["host"], "stripe.com")
                self.assertEqual(probe_calls.get("stripe.com", 0), 0)

                # 2. Singleflight coalescing: 8 concurrent requests for same uncached host -> 1 probe!
                def _fetch_cold(idx: int):
                    req = urllib.request.Request(
                        f"{base}/api/probe?host=coalesce.example.com",
                        headers={"X-Forwarded-For": f"198.51.100.{idx + 1}"},
                    )
                    with urllib.request.urlopen(req, timeout=5) as r:
                        return r.status, json.loads(r.read().decode())

                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                    results = list(pool.map(_fetch_cold, range(8)))
                self.assertTrue(all(st == 200 for st, _ in results))
                self.assertEqual(probe_calls.get("coalesce.example.com"), 1)

                # 3. Rightmost X-Forwarded-For rate-limit enforcement (spoofed leftmost IP cannot bypass)
                for idx, h in enumerate(("alpha.example.com", "beta.example.com")):
                    req = urllib.request.Request(
                        f"{base}/api/probe?host={h}",
                        headers={"X-Forwarded-For": f"198.51.100.{idx + 10}, 203.0.113.55"},
                    )
                    with urllib.request.urlopen(req, timeout=5) as r:
                        self.assertEqual(r.status, 200)

                req_blocked = urllib.request.Request(
                    f"{base}/api/probe?host=gamma.example.com",
                    headers={"X-Forwarded-For": "198.51.100.99, 203.0.113.55"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req_blocked, timeout=5)
                self.assertEqual(ctx.exception.code, 429)

                # 4. Static assets: /og.png, /llms-full.txt, /robots.txt, /sitemap.xml
                with urllib.request.urlopen(f"{base}/og.png", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.headers.get("Content-Type"), "image/png")
                    self.assertTrue(r.read().startswith(b"\x89PNG"))

                with urllib.request.urlopen(f"{base}/llms-full.txt", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    txt = r.read().decode("utf-8")
                    self.assertIn("RFC 8446", txt)
                    self.assertIn("https://r7ai.xyz/geo", txt)

                with urllib.request.urlopen(f"{base}/robots.txt", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertIn("Sitemap: https://pqc.r7ai.xyz/sitemap.xml", r.read().decode("utf-8"))

                with urllib.request.urlopen(f"{base}/sitemap.xml", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertIn("<loc>https://pqc.r7ai.xyz/</loc>", r.read().decode("utf-8"))
            finally:
                server.shutdown()
                server.server_close()

    def test_ssr_site_reports_sitemap_and_nav(self):
        import re
        import xml.etree.ElementTree as ET

        os.environ["PQC_QUIET"] = "1"
        real_census = pqc_server.DEFAULT_CENSUS_PATH
        real_web_index = pqc_server.DEFAULT_WEB_INDEX
        self.assertTrue(real_census.exists(), "Real Top-50 census JSON must exist")
        self.assertTrue(real_web_index.exists(), "Real web/index.html must exist")

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "telemetry.db"
            probe_calls: list[str] = []

            def _mock_probe(host, tls_port=443, ssh_port=22, timeout=3.5):
                probe_calls.append(host)
                return {
                    "host": host,
                    "verdict": {
                        "surface_verdict": "HTTPS_ONLY_PQC_READY",
                        "https_pqc_ready": True,
                        "ssh_reachable": False,
                        "ssh_pqc_ready": False,
                        "inversion_note": None,
                    },
                    "https": {
                        "protocol": "TLSv1.3",
                        "posture": "PQC_HYBRID_READY",
                        "raw_pqc_probe": {
                            "selected_group": "X25519MLKEM768",
                            "selected_group_id": "0x11ec",
                            "cipher_id": "0x1301",
                        },
                        "pq_groups": {
                            "X25519MLKEM768": True,
                            "SecP256r1MLKEM768": False,
                            "SecP384r1MLKEM1024": False,
                            "MLKEM768": False,
                            "MLKEM1024": False,
                        },
                        "leaf_cert": {
                            "pubkey_alg": "id-ecPublicKey",
                            "pubkey_bits": 256,
                            "curve": "prime256v1",
                            "sig_alg": "ecdsa-with-SHA256",
                            "not_after": "Apr  1 23:59:59 2027 GMT",
                            "validity_days": 90.0,
                            "pki_agility": "HIGH_AUTOMATED_<=90D",
                        },
                    },
                    "ssh": {"reachable": False, "error": "TimeoutError: timed out"},
                }

            server = pqc_server.create_server(
                host="127.0.0.1",
                port=0,
                web_index=real_web_index,
                census_path=real_census,
                telemetry_db=db_path,
                prober=_mock_probe,
                resolver=_fake_public_resolver,
            )
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"

                # 1. GET /site/github.com -> 200, PROTOCOL INVERSION, FAQPage, TechArticle, canonical, GEO CTA, zero outbound probe
                with urllib.request.urlopen(f"{base}/site/github.com", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertIn("text/html", r.headers.get("Content-Type", ""))
                    gh_html = r.read().decode("utf-8")
                self.assertIn("Does github.com Support Post-Quantum TLS 1.3 (ML-KEM)? — PQC-Radar", gh_html)
                self.assertIn("Post-Quantum TLS 1.3 &amp; SSH Audit: github.com", gh_html)
                self.assertIn("PROTOCOL INVERSION", gh_html)
                self.assertIn("FAQPage", gh_html)
                self.assertIn("TechArticle", gh_html)
                self.assertIn('<link rel="canonical" href="https://pqc.r7ai.xyz/site/github.com" />', gh_html)
                self.assertIn("https://r7ai.xyz/geo?host=github.com", gh_html)
                self.assertIn("https://pqc.r7ai.xyz/?host=github.com", gh_html)
                self.assertIn("/badge/github.com.svg", gh_html)
                self.assertIn("R7lab/pqc-radar@v1", gh_html)
                self.assertIn("X25519MLKEM768", gh_html)
                self.assertIn("0x11ed", gh_html)
                self.assertIn("0x0201", gh_html)
                self.assertIn("0x0202", gh_html)
                self.assertIn("https://r7ai.xyz/mrr", gh_html)
                self.assertIn("https://r7ai.xyz/mcp", gh_html)
                self.assertEqual(probe_calls, [], "Top-50 census SSR page must not trigger outbound live probe")

                # Validate JSON-LD parses cleanly as JSON
                ld_match = re.search(
                    r'<script type="application/ld\+json">\s*(.*?)\s*</script>',
                    gh_html,
                    flags=re.DOTALL,
                )
                self.assertIsNotNone(ld_match)
                ld_data = json.loads(ld_match.group(1))
                types = [node.get("@type") for node in ld_data.get("@graph", [])]
                self.assertIn("TechArticle", types)
                self.assertIn("FAQPage", types)

                # Verify 6 sibling Top-50 links present
                sib_links = re.findall(r'class="sib-card" href="/site/([^"]+)"', gh_html)
                self.assertEqual(len(sib_links), 6)
                self.assertNotIn("github.com", sib_links)
                self.assertIn("binance.com", sib_links)
                self.assertIn("microsoft.com", sib_links)
                self.assertIn("stripe.com", sib_links)

                # 2. GET /site/binance.com -> 200, CNSA 2.0 0x11ed
                with urllib.request.urlopen(f"{base}/site/binance.com", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    bin_html = r.read().decode("utf-8")
                self.assertIn("CNSA 2.0 0x11ed", bin_html)
                self.assertIn("0x11ed", bin_html)
                self.assertIn("SecP384r1MLKEM1024", bin_html)

                # 3. GET /site/stripe.com -> 200, PQC READY + longitudinal note since 2026-12-12
                with urllib.request.urlopen(f"{base}/site/stripe.com", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    stripe_html = r.read().decode("utf-8")
                self.assertIn("PQC READY", stripe_html)
                self.assertIn("2026-12-12", stripe_html)

                # 4. GET /site/toss.im -> 200, TLS 1.2 ONLY
                with urllib.request.urlopen(f"{base}/site/toss.im", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    toss_html = r.read().decode("utf-8")
                self.assertIn("TLS 1.2 ONLY", toss_html)

                # 5. SSRF protection: GET /site/127.0.0.1 -> HTTP 400
                for bad in ("127.0.0.1", "localhost", "169.254.169.254", "internal.local"):
                    with self.assertRaises(urllib.error.HTTPError, msg=f"Should block /site/{bad}") as ctx:
                        urllib.request.urlopen(f"{base}/site/{bad}", timeout=5)
                    self.assertEqual(ctx.exception.code, 400)

                # 6. Non-Top-50 valid public host triggers live probe once and caches
                with urllib.request.urlopen(f"{base}/site/custom-domain.example.com", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    custom_html = r.read().decode("utf-8")
                self.assertIn("Post-Quantum TLS 1.3 &amp; SSH Audit: custom-domain.example.com", custom_html)
                self.assertEqual(probe_calls, ["custom-domain.example.com"])

                with urllib.request.urlopen(f"{base}/site/custom-domain.example.com", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                self.assertEqual(probe_calls, ["custom-domain.example.com"])

                # 7. GET /sitemap.xml -> valid XML with >= 55 <loc> entries including /site/github.com & /mrr
                with urllib.request.urlopen(f"{base}/sitemap.xml", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    sm_xml = r.read().decode("utf-8")
                root = ET.fromstring(sm_xml)
                ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
                locs = [el.text for el in root.findall("sm:url/sm:loc", ns)]
                self.assertGreaterEqual(len(locs), 55)
                self.assertIn("https://pqc.r7ai.xyz/", locs)
                self.assertIn("https://r7ai.xyz/geo", locs)
                self.assertIn("https://r7ai.xyz/arb", locs)
                self.assertIn("https://r7ai.xyz/mrr", locs)
                self.assertIn("https://r7ai.xyz/mcp", locs)
                self.assertIn("https://pqc.r7ai.xyz/site/github.com", locs)
                self.assertIn("https://pqc.r7ai.xyz/site/binance.com", locs)

                # 8. GET /llms-full.txt mentions /mrr and /site/<host>
                with urllib.request.urlopen(f"{base}/llms-full.txt", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    llms_full = r.read().decode("utf-8")
                self.assertIn("https://r7ai.xyz/mrr", llms_full)
                self.assertIn("/site/<host>", llms_full)
                self.assertIn("https://pqc.r7ai.xyz/site/github.com", llms_full)

                # 9. GET / includes unified nav (/mrr, /mcp) + static Top-50 /site/ crawlable links
                with urllib.request.urlopen(f"{base}/", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    idx_html = r.read().decode("utf-8")
                self.assertIn("https://r7ai.xyz/mrr", idx_html)
                self.assertIn("https://r7ai.xyz/mcp", idx_html)
                self.assertIn('href="/site/github.com"', idx_html)
                self.assertIn('href="/site/binance.com"', idx_html)
            finally:
                server.shutdown()
                server.server_close()

    def test_api40_census_prewarm_ssr_sitemap_and_mcp_strip(self):
        import re
        import xml.etree.ElementTree as ET

        os.environ["PQC_QUIET"] = "1"
        real_census = pqc_server.DEFAULT_CENSUS_PATH
        real_api_census = pqc_server.DEFAULT_API_CENSUS_PATH
        real_web_index = pqc_server.DEFAULT_WEB_INDEX
        self.assertTrue(real_census.exists(), "Real Top-50 census JSON must exist")
        self.assertTrue(real_api_census.exists(), "Real 40-API census JSON must exist")
        self.assertTrue(real_web_index.exists(), "Real web/index.html must exist")

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "telemetry.db"
            probe_calls: list[str] = []

            def _fail_if_probed(host, tls_port=443, ssh_port=22, timeout=3.5):
                probe_calls.append(host)
                raise AssertionError(f"Unexpected outbound probe for pre-warmed host {host}")

            server = pqc_server.create_server(
                host="127.0.0.1",
                port=0,
                web_index=real_web_index,
                census_path=real_census,
                api_census_path=real_api_census,
                telemetry_db=db_path,
                prober=_fail_if_probed,
                resolver=_fake_public_resolver,
            )
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"

                # 1. GET /api/census stays exact Top-50 payload
                with urllib.request.urlopen(f"{base}/api/census", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    top50 = json.loads(r.read().decode("utf-8"))
                self.assertEqual(top50["total_hosts"], 50)
                self.assertEqual(len(top50["hosts"]), 50)

                # 2. Pre-warmed 40-API hosts return cached immediately via /api/probe (zero outbound probes)
                for api_host in (
                    "api.github.com",
                    "ghcr.io",
                    "registry-1.docker.io",
                    "api.openai.com",
                    "api.anthropic.com",
                    "pypi.org",
                    "registry.npmjs.org",
                    "crates.io",
                    "api.stripe.com",
                ):
                    with urllib.request.urlopen(f"{base}/api/probe?host={api_host}", timeout=5) as r:
                        self.assertEqual(r.status, 200)
                        pdata = json.loads(r.read().decode("utf-8"))
                    self.assertTrue(pdata["cached"], msg=f"{api_host} must be pre-warmed in cache")
                    self.assertEqual(pdata["host"], api_host)

                # 3. GET /site/api.github.com -> 200, CLASSICAL X25519, 5-group matrix, FAQPage, CI YAML, sibling links
                with urllib.request.urlopen(f"{base}/site/api.github.com", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    gh_api_html = r.read().decode("utf-8")
                self.assertIn("Post-Quantum TLS 1.3 &amp; SSH Audit: api.github.com", gh_api_html)
                self.assertIn("CLASSICAL X25519", gh_api_html)
                self.assertIn("X25519MLKEM768", gh_api_html)
                self.assertIn("0x11ed", gh_api_html)
                self.assertIn("FAQPage", gh_api_html)
                self.assertIn("R7lab/pqc-radar@v1", gh_api_html)
                self.assertIn("Remediation &amp; Upgrade Playbook", gh_api_html)
                sib_links = re.findall(r'class="sib-card" href="/site/([^"]+)"', gh_api_html)
                self.assertEqual(len(sib_links), 6)
                self.assertNotIn("api.github.com", sib_links)

                # 4. GET /site/registry-1.docker.io -> 200, CNSA 2.0 0x11ed, SecP384r1MLKEM1024, leaf cert, FAQPage
                with urllib.request.urlopen(f"{base}/site/registry-1.docker.io", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    docker_html = r.read().decode("utf-8")
                self.assertIn("Post-Quantum TLS 1.3 &amp; SSH Audit: registry-1.docker.io", docker_html)
                self.assertIn("CNSA 2.0 0x11ed", docker_html)
                self.assertIn("SecP384r1MLKEM1024", docker_html)
                self.assertIn("3 / 5 PQ Groups Supported", docker_html)
                self.assertIn("FAQPage", docker_html)

                # 5. Other flagship API/registry SSR pages render cleanly with zero outbound probes
                for api_host in (
                    "api.openai.com",
                    "api.anthropic.com",
                    "ghcr.io",
                    "pypi.org",
                    "registry.npmjs.org",
                    "crates.io",
                    "api.stripe.com",
                ):
                    with urllib.request.urlopen(f"{base}/site/{api_host}", timeout=5) as r:
                        self.assertEqual(r.status, 200)
                        body = r.read().decode("utf-8")
                    self.assertIn(f"Post-Quantum TLS 1.3 &amp; SSH Audit: {api_host}", body)
                    self.assertIn("FAQPage", body)
                self.assertEqual(probe_calls, [])

                # 6. GET /sitemap.xml -> exact deduplicated 94 URLs (6 core + 88 unique hosts)
                with urllib.request.urlopen(f"{base}/sitemap.xml", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    sm_xml = r.read().decode("utf-8")
                root = ET.fromstring(sm_xml)
                ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
                locs = [el.text for el in root.findall("sm:url/sm:loc", ns)]
                self.assertEqual(len(locs), len(set(locs)), "Sitemap URLs must be deduplicated")
                self.assertEqual(len(locs), 96)
                for expected_url in (
                    "https://pqc.r7ai.xyz/site/api.github.com",
                    "https://pqc.r7ai.xyz/site/registry-1.docker.io",
                    "https://pqc.r7ai.xyz/site/api.openai.com",
                    "https://pqc.r7ai.xyz/site/api.anthropic.com",
                    "https://pqc.r7ai.xyz/site/ghcr.io",
                    "https://pqc.r7ai.xyz/site/pypi.org",
                    "https://pqc.r7ai.xyz/site/registry.npmjs.org",
                    "https://pqc.r7ai.xyz/site/crates.io",
                    "https://pqc.r7ai.xyz/site/api.stripe.com",
                ):
                    self.assertIn(expected_url, locs)

                # 7. /llms.txt and /llms-full.txt mention 90+ programmatic /site/<host> reports
                for path in ("/llms.txt", "/llms-full.txt"):
                    with urllib.request.urlopen(f"{base}{path}", timeout=5) as r:
                        self.assertEqual(r.status, 200)
                        txt = r.read().decode("utf-8")
                    self.assertIn("90+", txt)
                    self.assertIn("/site/<host>", txt)

                # 8. GET / features Zero-Key Remote MCP Copy Strip + API /site/ links
                with urllib.request.urlopen(f"{base}/", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    idx_html = r.read().decode("utf-8")
                self.assertIn("Connect via MCP (Zero-Key Remote Server)", idx_html)
                self.assertIn("claude mcp add --transport http pqc-radar https://pqc.r7ai.xyz/api/mcp", idx_html)
                self.assertIn('{"mcpServers":{"pqc-radar":{"url":"https://pqc.r7ai.xyz/api/mcp"}}}', idx_html)
                self.assertIn("io.github.R7lab/pqc-radar", idx_html)
                self.assertIn("https://glama.ai/mcp/connectors/io.github.R7lab/pqc-radar", idx_html)
                self.assertIn('href="/site/api.github.com"', idx_html)
                self.assertIn('href="/site/registry-1.docker.io"', idx_html)
            finally:
                server.shutdown()
                server.server_close()

        # 9. Gracefully handles missing optional api_census_path
        with tempfile.TemporaryDirectory() as tmp2:
            srv2 = pqc_server.create_server(
                host="127.0.0.1",
                port=0,
                web_index=real_web_index,
                census_path=real_census,
                api_census_path=Path(tmp2) / "missing_api_census.json",
                telemetry_db=Path(tmp2) / "telemetry.db",
                resolver=_fake_public_resolver,
            )
            p2 = srv2.server_address[1]
            t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
            t2.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{p2}/sitemap.xml", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    sm2 = r.read().decode("utf-8")
                self.assertEqual(sm2.count("<loc>"), 58)
            finally:
                srv2.shutdown()
                srv2.server_close()


    def test_shields_badge_rendering_and_label_sanitization(self):
        # PQC-ready 768
        svg_pqc, ok_pqc = pqc_server.render_shields_pqc_badge(
            "cloudflare.com",
            {"verdict": {"https_pqc_ready": True}, "https": {"raw_pqc_probe": {"selected_group": "X25519MLKEM768"}}},
        )
        self.assertTrue(ok_pqc)
        self.assertIn('height="20"', svg_pqc)
        self.assertIn("pqc tls", svg_pqc)
        self.assertIn("ML-KEM-768", svg_pqc)
        self.assertIn("#16A34A", svg_pqc)

        # PQC-ready 1024
        svg_1024, ok_1024 = pqc_server.render_shields_pqc_badge(
            "binance.com",
            {"verdict": {"https_pqc_ready": True}, "https": {"raw_pqc_probe": {"selected_group": "SecP384r1MLKEM1024"}}},
        )
        self.assertTrue(ok_1024)
        self.assertIn("ML-KEM-1024", svg_1024)
        self.assertIn("#16A34A", svg_1024)

        # Classical TLS
        svg_cls, ok_cls = pqc_server.render_shields_pqc_badge(
            "github.com",
            {"verdict": {"https_pqc_ready": False}, "https": {"protocol": "TLSv1.3", "raw_pqc_probe": {"selected_group": "X25519"}}},
        )
        self.assertTrue(ok_cls)
        self.assertIn("classical", svg_cls)
        self.assertIn("#D97706", svg_cls)

        # Unreachable / probe error
        svg_err, ok_err = pqc_server.render_shields_pqc_badge(
            "dead.example.com",
            {"verdict": {}, "https": {"error": "timeout"}},
        )
        self.assertFalse(ok_err)
        self.assertIn("unknown", svg_err)
        self.assertIn("#64748B", svg_err)

        # Custom label sanitization & XML escaping (XSS safe)
        svg_xss, _ = pqc_server.render_shields_pqc_badge(
            'a<b&c".com',
            {"verdict": {}, "https": {"error": "timeout"}},
            label="<script>alert(1)</script> very-long-label-text",
        )
        self.assertNotIn("<script>", svg_xss)
        self.assertNotIn("alert(1)</script>", svg_xss)
        self.assertIn("a&lt;b&amp;c&quot;.com", svg_xss)
        self.assertEqual(pqc_server.sanitize_badge_label("  my-pqc  check  "), "my-pqc check")
        self.assertLessEqual(len(pqc_server.sanitize_badge_label("a" * 50)), 20)
        self.assertEqual(pqc_server.sanitize_badge_label("<<<>>>"), "pqc tls")

    def test_badge_http_ssrf_cache_etag_rate_limit_and_widget(self):
        os.environ["PQC_QUIET"] = "1"
        calls: list[str] = []

        def _mock_probe(host, tls_port=443, ssh_port=22, timeout=3.5):
            calls.append(host)
            if host == "classical.example.com":
                return {
                    "host": host,
                    "verdict": {"https_pqc_ready": False},
                    "https": {"protocol": "TLSv1.3", "raw_pqc_probe": {"selected_group": "X25519"}},
                }
            if host == "broken.example.com":
                raise OSError("connection refused")
            return {
                "host": host,
                "verdict": {"https_pqc_ready": True},
                "https": {"protocol": "TLSv1.3", "raw_pqc_probe": {"selected_group": "X25519MLKEM768"}},
            }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            web_index = tmp_path / "index.html"
            web_index.write_text("<html><body>PQC-Radar</body></html>", encoding="utf-8")
            census_path = tmp_path / "census.json"
            census_path.write_text(json.dumps({"overall": {}, "hosts": []}), encoding="utf-8")
            db_path = tmp_path / "telemetry.db"

            srv = pqc_server.create_server(
                host="127.0.0.1",
                port=0,
                web_index=web_index,
                census_path=census_path,
                telemetry_db=db_path,
                prober=_mock_probe,
                resolver=_fake_public_resolver,
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"

                # /badge widget page
                with urllib.request.urlopen(f"{base}/badge", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertIn("text/html", r.headers.get("Content-Type", ""))
                    html = r.read().decode("utf-8")
                    self.assertIn("https://pqc.r7ai.xyz/badge/cloudflare.com.svg", html)

                # SSRF rejections MUST return 400 JSON
                for bad_path in (
                    "/badge/127.0.0.1.svg",
                    "/badge/localhost.svg",
                    "/badge/169.254.169.254.svg",
                    "/badge/10.0.0.1.svg",
                    "/badge/evil.com:8080.svg",
                    "/badge/foo/bar.svg",
                    "/badge/::1.svg",
                    "/badge/db.internal.svg",
                    "/badge/printer.local.svg",
                    "/badge?host=127.0.0.1",
                ):
                    with self.assertRaises(urllib.error.HTTPError, msg=f"Expected 400 for {bad_path}") as ctx:
                        urllib.request.urlopen(f"{base}{bad_path}", timeout=5)
                    self.assertEqual(ctx.exception.code, 400, msg=bad_path)
                    self.assertIn("application/json", ctx.exception.headers.get("Content-Type", ""))
                    self.assertEqual(ctx.exception.headers.get("X-Content-Type-Options"), "nosniff")

                # Cache hit & ETag -> 304
                with urllib.request.urlopen(f"{base}/badge/pqc.example.com.svg", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    etag = r.headers.get("ETag")
                    self.assertTrue(etag)
                    self.assertIn("default-src 'none'", r.headers.get("Content-Security-Policy", ""))
                    self.assertEqual(r.headers.get("X-Content-Type-Options"), "nosniff")
                    self.assertIn("max-age=3600", r.headers.get("Cache-Control", ""))
                    body1 = r.read().decode("utf-8")
                    self.assertIn("ML-KEM-768", body1)

                # Second request hits cache (no extra probe call)
                with urllib.request.urlopen(f"{base}/badge/pqc.example.com.svg", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                self.assertEqual(calls.count("pqc.example.com"), 1)

                # Conditional GET returns 304
                req_304 = urllib.request.Request(
                    f"{base}/badge/pqc.example.com.svg",
                    headers={"If-None-Match": etag},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx304:
                    urllib.request.urlopen(req_304, timeout=5)
                self.assertEqual(ctx304.exception.code, 304)
                self.assertEqual(ctx304.exception.headers.get("ETag"), etag)

                # Query param form /badge?host=...&label=...
                with urllib.request.urlopen(
                    f"{base}/badge?host=classical.example.com&label=tls%20check",
                    timeout=5,
                ) as r:
                    self.assertEqual(r.status, 200)
                    body_cls = r.read().decode("utf-8")
                    self.assertIn("tls check", body_cls)
                    self.assertIn("classical", body_cls)
                    self.assertIn("#D97706", body_cls)

                # Probe error returns 200 slate unknown badge with 5m Cache-Control
                with urllib.request.urlopen(f"{base}/badge/broken.example.com.svg", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertIn("max-age=300", r.headers.get("Cache-Control", ""))
                    body_err = r.read().decode("utf-8")
                    self.assertIn("unknown", body_err)
                    self.assertIn("#64748B", body_err)

                # Uncached rate limit enforcement via BadgeEngine directly
                eng = pqc_server.BadgeEngine(
                    prober=_mock_probe,
                    probe_sem=threading.Semaphore(4),
                    cached_rate_max=120,
                    uncached_rate_max=2,
                )
                eng.get_probe("h1.example.com", "1.2.3.4")
                eng.get_probe("h2.example.com", "1.2.3.4")
                # Cached host still works even after uncached budget exhausted
                _, from_cache, _ = eng.get_probe("h1.example.com", "1.2.3.4")
                self.assertTrue(from_cache)
                # 3rd uncached host from same IP is rejected
                with self.assertRaises(RuntimeError):
                    eng.get_probe("h3.example.com", "1.2.3.4")
            finally:
                srv.shutdown()
                srv.server_close()


    def test_top100_leaderboard_snapshot_schema(self):
        snap_path = pqc_server.DEFAULT_LEADERBOARD_PATH
        self.assertTrue(snap_path.exists(), f"Expected live snapshot at {snap_path}")
        snap = json.loads(snap_path.read_text(encoding="utf-8"))
        for key in ("scanned_at", "total_domains", "overall_adoption_pct", "summary", "categories", "domains"):
            self.assertIn(key, snap)
        domains = snap["domains"]
        categories = snap["categories"]
        self.assertEqual(len(domains), 100)
        self.assertEqual(snap["total_domains"], 100)
        self.assertEqual(len(categories), 5)
        self.assertEqual(sum(c["total"] for c in categories), 100)

        seen_domains: set[str] = set()
        for row in domains:
            for field in ("domain", "category", "category_id", "reachable", "pqc_ready", "group", "tls_version", "latency_ms", "error"):
                self.assertIn(field, row)
            self.assertNotIn(row["domain"], seen_domains)
            seen_domains.add(row["domain"])
            if row["reachable"]:
                self.assertIsNone(row["error"])
                self.assertIsNotNone(row["group"])
            if row["pqc_ready"]:
                self.assertTrue(row["reachable"])

        summary = snap["summary"]
        expected_pqc = sum(1 for r in domains if r["pqc_ready"])
        self.assertEqual(summary["pqc_ready_count"], expected_pqc)
        self.assertAlmostEqual(summary["overall_adoption_pct"], round(100.0 * expected_pqc / 100, 1), places=1)
        for cat in categories:
            cat_rows = [r for r in domains if r["category_id"] == cat["id"]]
            self.assertEqual(cat["total"], len(cat_rows))
            self.assertEqual(cat["pqc_ready_count"], sum(1 for r in cat_rows if r["pqc_ready"]))

    def test_leaderboard_api_html_mtime_reload_and_home_nav(self):
        os.environ["PQC_QUIET"] = "1"
        sample_v1 = {
            "title": "The 2027 Post-Quantum TLS Readiness Index",
            "scanned_at": "2026-12-30T17:16:00Z",
            "total_domains": 3,
            "overall_adoption_pct": 66.7,
            "summary": {
                "total": 3,
                "reachable": 3,
                "unreachable": 0,
                "pqc_ready_count": 2,
                "classical_count": 1,
                "overall_adoption_pct": 66.7,
                "reachable_adoption_pct": 66.7,
                "pq_group_counts": {
                    "X25519MLKEM768": 2,
                    "SecP256r1MLKEM768": 1,
                    "SecP384r1MLKEM1024": 0,
                    "MLKEM768": 0,
                    "MLKEM1024": 0,
                },
                "negotiated_group_counts": {"X25519MLKEM768": 2, "X25519": 1},
                "median_latency_ms": 24.5,
            },
            "categories": [
                {
                    "id": "ai-labs",
                    "name": "AI Labs & Models",
                    "total": 1,
                    "reachable": 1,
                    "unreachable": 0,
                    "pqc_ready_count": 1,
                    "classical_count": 0,
                    "adoption_pct": 100.0,
                    "reachable_adoption_pct": 100.0,
                    "passes": ["openai.com"],
                    "fails": [],
                    "unreachable_domains": [],
                },
                {
                    "id": "big-tech",
                    "name": "Big Tech & Web Platforms",
                    "total": 2,
                    "reachable": 2,
                    "unreachable": 0,
                    "pqc_ready_count": 1,
                    "classical_count": 1,
                    "adoption_pct": 50.0,
                    "reachable_adoption_pct": 50.0,
                    "passes": ["aws.amazon.com"],
                    "fails": ["amazon.com"],
                    "unreachable_domains": [],
                },
            ],
            "domains": [
                {
                    "domain": "openai.com",
                    "badge_host": "openai.com",
                    "category": "AI Labs & Models",
                    "category_id": "ai-labs",
                    "reachable": True,
                    "pqc_ready": True,
                    "group": "X25519MLKEM768",
                    "group_id": "0x11ec",
                    "pq_groups": {"X25519MLKEM768": True, "SecP256r1MLKEM768": False, "SecP384r1MLKEM1024": False, "MLKEM768": False, "MLKEM1024": False},
                    "pq_groups_supported": ["X25519MLKEM768"],
                    "tls_version": "TLSv1.3",
                    "cipher": "TLS_AES_256_GCM_SHA384",
                    "posture": "PQC_HYBRID_READY",
                    "latency_ms": 14.2,
                    "error": None,
                },
                {
                    "domain": "aws.amazon.com",
                    "badge_host": "aws.amazon.com",
                    "category": "Big Tech & Web Platforms",
                    "category_id": "big-tech",
                    "reachable": True,
                    "pqc_ready": True,
                    "group": "X25519MLKEM768",
                    "group_id": "0x11ec",
                    "pq_groups": {"X25519MLKEM768": True, "SecP256r1MLKEM768": True, "SecP384r1MLKEM1024": False, "MLKEM768": False, "MLKEM1024": False},
                    "pq_groups_supported": ["X25519MLKEM768", "SecP256r1MLKEM768"],
                    "tls_version": "TLSv1.3",
                    "cipher": "TLS_AES_256_GCM_SHA384",
                    "posture": "PQC_HYBRID_READY",
                    "latency_ms": 24.5,
                    "error": None,
                },
                {
                    "domain": "amazon.com",
                    "badge_host": "amazon.com",
                    "category": "Big Tech & Web Platforms",
                    "category_id": "big-tech",
                    "reachable": True,
                    "pqc_ready": False,
                    "group": "X25519",
                    "group_id": "0x001d",
                    "pq_groups": {"X25519MLKEM768": False, "SecP256r1MLKEM768": False, "SecP384r1MLKEM1024": False, "MLKEM768": False, "MLKEM1024": False},
                    "pq_groups_supported": [],
                    "tls_version": "TLSv1.3",
                    "cipher": "TLS_AES_256_GCM_SHA384",
                    "posture": "TLS13_CLASSICAL_ONLY",
                    "latency_ms": 48.1,
                    "error": None,
                },
            ],
        }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            census_path = tmp_path / "census.json"
            census_path.write_text(json.dumps({"overall": {}, "hosts": []}), encoding="utf-8")
            lb_path = tmp_path / "leaderboard.json"
            lb_path.write_text(json.dumps(sample_v1), encoding="utf-8")
            db_path = tmp_path / "telemetry.db"

            srv = pqc_server.create_server(
                host="127.0.0.1",
                port=0,
                web_index=pqc_server.DEFAULT_WEB_INDEX,
                census_path=census_path,
                leaderboard_path=lb_path,
                telemetry_db=db_path,
                prober=lambda *a, **k: {},
                resolver=_fake_public_resolver,
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"

                # 1. Home page nav contains prominent Top-100 Index link -> /leaderboard
                with urllib.request.urlopen(f"{base}/", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    home_html = r.read().decode("utf-8")
                    self.assertIn('href="/leaderboard"', home_html)
                    self.assertIn("Top-100 Index", home_html)

                # 2. GET /api/leaderboard returns JSON + Cache-Control: public, max-age=300
                with urllib.request.urlopen(f"{base}/api/leaderboard", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertIn("application/json", r.headers.get("Content-Type", ""))
                    self.assertEqual(r.headers.get("Cache-Control"), "public, max-age=300")
                    self.assertEqual(r.headers.get("Access-Control-Allow-Origin"), "*")
                    api_data = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(api_data["summary"]["pqc_ready_count"], 2)
                    self.assertEqual(len(api_data["domains"]), 3)

                # 3. GET /leaderboard renders interactive dark-mode scorecard HTML
                with urllib.request.urlopen(f"{base}/leaderboard", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertIn("text/html", r.headers.get("Content-Type", ""))
                    self.assertEqual(r.headers.get("Cache-Control"), "public, max-age=300")
                    lb_html = r.read().decode("utf-8")
                    self.assertIn("2027 Post-Quantum TLS Readiness Index", lb_html)
                    self.assertIn("2/3", lb_html)
                    self.assertIn("X25519MLKEM768", lb_html)
                    self.assertIn("amazon.com", lb_html)
                    self.assertIn("/?host=amazon.com", lb_html)
                    self.assertIn('data-md-host="openai.com"', lb_html)
                    self.assertIn("/badge/openai.com.svg", lb_html)
                    self.assertIn("https://pqc.r7ai.xyz/mcp", lb_html)
                    self.assertIn("R7lab/pqc-radar@v1", lb_html)
                    self.assertIn("https://github.com/R7lab/pqc-radar", lb_html)

                # 4. Auto-reload when snapshot file mtime changes (no server restart!)
                sample_v2 = json.loads(json.dumps(sample_v1))
                sample_v2["scanned_at"] = "2026-12-30T18:00:00Z"
                sample_v2["summary"]["pqc_ready_count"] = 3
                sample_v2["summary"]["classical_count"] = 0
                sample_v2["summary"]["overall_adoption_pct"] = 100.0
                sample_v2["domains"][2]["pqc_ready"] = True
                sample_v2["domains"][2]["group"] = "X25519MLKEM768"
                lb_path.write_text(json.dumps(sample_v2), encoding="utf-8")
                st = lb_path.stat()
                os.utime(lb_path, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))

                with urllib.request.urlopen(f"{base}/api/leaderboard", timeout=5) as r:
                    api_v2 = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(api_v2["scanned_at"], "2026-12-30T18:00:00Z")
                    self.assertEqual(api_v2["summary"]["pqc_ready_count"], 3)

                with urllib.request.urlopen(f"{base}/leaderboard", timeout=5) as r:
                    html_v2 = r.read().decode("utf-8")
                    self.assertIn("3/3", html_v2)
                    self.assertIn("100%", html_v2)

                # 5. Missing snapshot returns clean 404
                lb_path.unlink()
                with self.assertRaises(urllib.error.HTTPError) as ctx404:
                    urllib.request.urlopen(f"{base}/api/leaderboard", timeout=5)
                self.assertEqual(ctx404.exception.code, 404)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
