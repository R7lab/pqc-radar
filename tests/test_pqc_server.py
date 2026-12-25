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


if __name__ == "__main__":
    unittest.main()
