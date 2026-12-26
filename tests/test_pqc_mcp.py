import io
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import pqc_server


def _fake_public_resolver(host: str, port: int, type: int = 0):  # noqa: A002
    if host == "rebind-private.example.com":
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))]
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


def _http_req(
    url: str,
    *,
    method: str = "GET",
    body: bytes | dict | list | None = None,
    headers: dict[str, str] | None = None,
):
    hdrs = dict(headers or {})
    data: bytes | None = None
    if isinstance(body, (dict, list)):
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(body, bytes):
        data = body
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers.items()), err.read()


class PqcMcpServerTests(unittest.TestCase):
    def setUp(self):
        os.environ["PQC_QUIET"] = "1"
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "telemetry.db"
        self.probe_calls: list[str] = []

        def _mock_probe(host, tls_port=443, ssh_port=22, timeout=3.5):
            self.probe_calls.append(host)
            if host == "expiring.example.com":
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
                        "server_supports_pqc_hybrid": True,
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
                            "days_remaining": 5.0,
                            "validity_days": 90.0,
                            "pki_agility": "HIGH_AUTOMATED_<=90D",
                        },
                    },
                    "ssh": {"reachable": False, "error": "TimeoutError: timed out"},
                }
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
                    "server_supports_pqc_hybrid": True,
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
                        "days_remaining": 62.5,
                        "validity_days": 90.0,
                        "pki_agility": "HIGH_AUTOMATED_<=90D",
                    },
                },
                "ssh": {"reachable": False, "error": "TimeoutError: timed out"},
            }

        self.server = pqc_server.create_server(
            host="127.0.0.1",
            port=0,
            web_index=pqc_server.DEFAULT_WEB_INDEX,
            census_path=pqc_server.DEFAULT_CENSUS_PATH,
            telemetry_db=self.db_path,
            prober=_mock_probe,
            resolver=_fake_public_resolver,
            mcp_rate_limit_max_req=30,
            mcp_rate_limit_window_s=3600.0,
        )
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.mcp_url = f"{self.base}/api/mcp"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self._tmp.cleanup()

    def _call_tool(self, name: str, arguments: dict, *, req_id: int = 10, headers: dict | None = None):
        status, resp_hdrs, raw = _http_req(
            self.mcp_url,
            method="POST",
            body={
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
            headers=headers,
        )
        self.assertEqual(status, 200)
        parsed = json.loads(raw.decode("utf-8"))
        return parsed, resp_hdrs

    def test_cors_options_get_discovery_and_llms_txt(self):
        status, hdrs, body = _http_req(self.mcp_url, method="OPTIONS")
        self.assertEqual(status, 204)
        self.assertEqual(body, b"")
        self.assertEqual(hdrs.get("Access-Control-Allow-Origin"), "*")
        self.assertIn("POST", hdrs.get("Access-Control-Allow-Methods", ""))
        self.assertIn("DELETE", hdrs.get("Access-Control-Allow-Methods", ""))
        self.assertIn("Mcp-Session-Id", hdrs.get("Access-Control-Allow-Headers", ""))
        self.assertIn("Mcp-Session-Id", hdrs.get("Access-Control-Expose-Headers", ""))

        status, hdrs, raw = _http_req(self.mcp_url, method="GET")
        self.assertEqual(status, 200)
        disc = json.loads(raw.decode("utf-8"))
        self.assertEqual(disc["name"], "pqc-radar")
        self.assertEqual(disc["protocolVersion"], "2025-03-26")
        self.assertEqual(disc["transport"], "streamable-http")
        self.assertEqual(disc["endpoint"], "https://pqc.r7ai.xyz/api/mcp")
        self.assertEqual(len(disc["tools"]), 3)
        self.assertIn("claude_desktop", disc["client_config"])
        self.assertIn("cursor", disc["client_config"])

        # Strict SSE-only GET returns 405 Method Not Allowed
        status_sse, hdrs_sse, _ = _http_req(
            self.mcp_url, method="GET", headers={"Accept": "text/event-stream"}
        )
        self.assertEqual(status_sse, 405)
        self.assertIn("POST", hdrs_sse.get("Allow", ""))

        # /llms.txt and /llms-full.txt both advertise https://pqc.r7ai.xyz/api/mcp
        for path in ("/llms.txt", "/llms-full.txt"):
            st, _, txt_bytes = _http_req(f"{self.base}{path}")
            self.assertEqual(st, 200)
            self.assertIn("https://pqc.r7ai.xyz/api/mcp", txt_bytes.decode("utf-8"))

    def test_mcp_lifecycle_batch_and_telemetry(self):
        # 1. initialize
        status, hdrs, raw = _http_req(
            self.mcp_url,
            method="POST",
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "clientInfo": {"name": "test"}},
            },
        )
        self.assertEqual(status, 200)
        sid = hdrs.get("Mcp-Session-Id")
        self.assertTrue(sid and len(sid) >= 16)
        init_res = json.loads(raw.decode("utf-8"))
        self.assertEqual(init_res["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(init_res["result"]["serverInfo"]["name"], "pqc-radar")
        self.assertEqual(init_res["result"]["serverInfo"]["version"], "1.1.0")

        # 2. notifications/initialized -> 202 empty body
        status, hdrs, raw = _http_req(
            self.mcp_url,
            method="POST",
            body={"jsonrpc": "2.0", "method": "notifications/initialized"},
            headers={"Mcp-Session-Id": sid},
        )
        self.assertEqual(status, 202)
        self.assertEqual(raw, b"")
        self.assertEqual(hdrs.get("Mcp-Session-Id"), sid)

        # 3. tools/list
        status, _, raw = _http_req(
            self.mcp_url,
            method="POST",
            body={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            headers={"Mcp-Session-Id": sid},
        )
        self.assertEqual(status, 200)
        tools = json.loads(raw.decode("utf-8"))["result"]["tools"]
        self.assertEqual(
            [t["name"] for t in tools],
            ["audit_host_pqc_tls_ssh", "get_top50_pqc_census", "evaluate_pqc_ci_policy"],
        )
        for tool in tools:
            ann = tool.get("annotations")
            self.assertIsInstance(ann, dict, tool["name"])
            self.assertTrue(ann.get("title"), tool["name"])
            self.assertIs(ann.get("readOnlyHint"), True, tool["name"])
            self.assertIs(ann.get("destructiveHint"), False, tool["name"])
            self.assertIs(ann.get("idempotentHint"), True, tool["name"])
            expected_open = tool["name"] != "get_top50_pqc_census"
            self.assertIs(ann.get("openWorldHint"), expected_open, tool["name"])
            out_schema = tool.get("outputSchema")
            self.assertIsInstance(out_schema, dict, tool["name"])
            self.assertEqual(out_schema.get("required"), ["tool", "data", "_meta"], tool["name"])

        # 4. JSON-RPC batch (ping + notification)
        status, _, raw = _http_req(
            self.mcp_url,
            method="POST",
            body=[
                {"jsonrpc": "2.0", "id": 3, "method": "ping"},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
            ],
            headers={"Mcp-Session-Id": sid},
        )
        self.assertEqual(status, 200)
        batch_out = json.loads(raw.decode("utf-8"))
        self.assertEqual(len(batch_out), 1)
        self.assertEqual(batch_out[0]["id"], 3)
        self.assertEqual(batch_out[0]["result"], {})

        # 5. Notification-only batch -> 202
        status, _, raw = _http_req(
            self.mcp_url,
            method="POST",
            body=[{"jsonrpc": "2.0", "method": "notifications/initialized"}],
        )
        self.assertEqual(status, 202)
        self.assertEqual(raw, b"")

        # 6. DELETE session teardown -> 204
        status, _, _ = _http_req(
            self.mcp_url, method="DELETE", headers={"Mcp-Session-Id": sid}
        )
        self.assertEqual(status, 204)

        # 7. Verify mcp_init & mcp_list logged in pqc_telemetry.db events table
        conn = sqlite3.connect(str(self.db_path))
        try:
            rows = conn.execute(
                "SELECT event_type, COUNT(*) FROM events WHERE event_type LIKE 'mcp_%' GROUP BY event_type"
            ).fetchall()
            counts = dict(rows)
            self.assertEqual(counts.get("mcp_init"), 1)
            self.assertEqual(counts.get("mcp_list"), 1)
        finally:
            conn.close()

    def test_tool_audit_host_pqc_tls_ssh(self):
        # Cached Top-50 protocol-inversion host (github.com) -> zero outbound probe
        resp, _ = self._call_tool("audit_host_pqc_tls_ssh", {"host": "github.com"})
        result = resp["result"]
        self.assertFalse(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        data = payload["data"]
        self.assertEqual(data["host"], "github.com")
        self.assertTrue(data["cached"])
        self.assertEqual(data["report_url"], "https://pqc.r7ai.xyz/site/github.com")
        self.assertFalse(data["verdict"]["https_pqc_ready"])
        self.assertTrue(data["verdict"]["ssh_pqc_ready"])
        self.assertTrue(data["verdict"]["protocol_inversion"])
        self.assertEqual(
            sorted(data["tls"]["pq_matrix"].keys()),
            sorted(["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024"]),
        )
        self.assertEqual(data["tls"]["pq_matrix"]["SecP384r1MLKEM1024"]["codepoint"], "0x11ed")
        self.assertEqual(self.probe_calls, [])

        # check_ssh=false omits SSH & inversion flag
        resp_nossh, _ = self._call_tool(
            "audit_host_pqc_tls_ssh", {"host": "https://github.com/R7lab", "check_ssh": False}
        )
        data_nossh = json.loads(resp_nossh["result"]["content"][0]["text"])["data"]
        self.assertFalse(data_nossh["ssh"]["checked"])
        self.assertFalse(data_nossh["verdict"]["protocol_inversion"])

        # Cold non-census host probes once, then hits cache
        resp_cold, _ = self._call_tool("audit_host_pqc_tls_ssh", {"host": "fresh.example.com"})
        data_cold = json.loads(resp_cold["result"]["content"][0]["text"])["data"]
        self.assertFalse(data_cold["cached"])
        self.assertTrue(data_cold["verdict"]["https_pqc_ready"])
        self.assertEqual(self.probe_calls, ["fresh.example.com"])

        resp_warm, _ = self._call_tool("audit_host_pqc_tls_ssh", {"host": "fresh.example.com"})
        data_warm = json.loads(resp_warm["result"]["content"][0]["text"])["data"]
        self.assertTrue(data_warm["cached"])
        self.assertEqual(self.probe_calls, ["fresh.example.com"])

    def test_tool_get_top50_pqc_census(self):
        census_snapshot = json.loads(pqc_server.DEFAULT_CENSUS_PATH.read_text(encoding="utf-8"))
        expected_ready = census_snapshot["overall"]["tls_pqc_count"]
        expected_holdouts = {
            r["host"]
            for r in census_snapshot["hosts"]
            if not (r.get("verdict") or {}).get("https_pqc_ready")
        }

        # Holdouts
        resp, _ = self._call_tool("get_top50_pqc_census", {"filter": "holdout"})
        self.assertFalse(resp["result"]["isError"])
        data = json.loads(resp["result"]["content"][0]["text"])["data"]
        self.assertEqual(data["summary"]["total_hosts"], 50)
        self.assertEqual(data["summary"]["tls_pqc_ready"], expected_ready)
        self.assertEqual(data["summary"]["holdouts"], len(expected_holdouts))
        holdout_hosts = {d["host"] for d in data["domains"]}
        self.assertEqual(holdout_hosts, expected_holdouts)
        self.assertIn("github.com", holdout_hosts)

        # CNSA 2.0 (0x11ed)
        resp_cnsa, _ = self._call_tool("get_top50_pqc_census", {"filter": "cnsa2"})
        data_cnsa = json.loads(resp_cnsa["result"]["content"][0]["text"])["data"]
        self.assertIn("binance.com", [d["host"] for d in data_cnsa["domains"]])

        # Pure ML-KEM (0x0201 / 0x0202)
        resp_pure, _ = self._call_tool("get_top50_pqc_census", {"filter": "pure_mlkem"})
        data_pure = json.loads(resp_pure["result"]["content"][0]["text"])["data"]
        self.assertEqual(data_pure["matched_count"], 3)
        self.assertIn("google.com", [d["host"] for d in data_pure["domains"]])

        # Protocol inversion
        resp_inv, _ = self._call_tool("get_top50_pqc_census", {"filter": "inversion"})
        data_inv = json.loads(resp_inv["result"]["content"][0]["text"])["data"]
        self.assertEqual([d["host"] for d in data_inv["domains"]], ["github.com"])

        # Category filter
        resp_cat, _ = self._call_tool(
            "get_top50_pqc_census", {"filter": "ready", "category": "AI Frontier"}
        )
        data_cat = json.loads(resp_cat["result"]["content"][0]["text"])["data"]
        self.assertEqual(data_cat["matched_count"], 10)
        self.assertEqual(
            resp_cat["result"]["structuredContent"]["data"]["matched_count"], 10
        )

        # Single-host census lookup filter
        resp_host, _ = self._call_tool(
            "get_top50_pqc_census", {"host": "openai.com"}
        )
        data_host = json.loads(resp_host["result"]["content"][0]["text"])["data"]
        self.assertEqual(data_host["host"], "openai.com")
        self.assertEqual([d["host"] for d in data_host["domains"]], ["openai.com"])

    def test_tool_evaluate_pqc_ci_policy(self):
        # Mixed pass/fail: cloudflare.com passes, github.com fails
        resp, _ = self._call_tool(
            "evaluate_pqc_ci_policy",
            {
                "hosts": ["cloudflare.com", "github.com"],
                "require_https_pqc": True,
                "require_cnsa2": False,
                "fail_on_inversion": True,
                "min_cert_days": 14,
            },
        )
        self.assertFalse(resp["result"]["isError"])
        data = json.loads(resp["result"]["content"][0]["text"])["data"]
        self.assertFalse(data["passed"])
        self.assertEqual(data["summary"]["total_hosts"], 2)
        self.assertEqual(data["summary"]["passed_hosts"], 1)
        self.assertEqual(data["summary"]["failed_hosts"], 1)
        by_host = {row["host"]: row for row in data["hosts"]}
        self.assertTrue(by_host["cloudflare.com"]["passed"])
        self.assertFalse(by_host["github.com"]["passed"])
        self.assertTrue(any("PROTOCOL_INVERSION" in f for f in data["failures"]))
        self.assertIn("uses: R7lab/pqc-radar@v1", data["github_action_yaml"])
        self.assertIn('hosts: "cloudflare.com github.com"', data["github_action_yaml"])

        # CNSA 2.0 requirement passes for binance.com and fails for cloudflare.com
        resp_ok, _ = self._call_tool(
            "evaluate_pqc_ci_policy",
            {"hosts": ["binance.com"], "require_cnsa2": True, "min_cert_days": 0},
        )
        data_ok = json.loads(resp_ok["result"]["content"][0]["text"])["data"]
        self.assertTrue(data_ok["passed"])

        resp_no_cnsa, _ = self._call_tool(
            "evaluate_pqc_ci_policy",
            {"hosts": ["cloudflare.com"], "require_cnsa2": True, "min_cert_days": 0},
        )
        data_no_cnsa = json.loads(resp_no_cnsa["result"]["content"][0]["text"])["data"]
        self.assertFalse(data_no_cnsa["passed"])
        self.assertTrue(any("0x11ed" in f for f in data_no_cnsa["failures"]))

        # Leaf certificate expiry threshold failure
        resp_exp, _ = self._call_tool(
            "evaluate_pqc_ci_policy",
            {"hosts": ["expiring.example.com"], "min_cert_days": 14},
        )
        data_exp = json.loads(resp_exp["result"]["content"][0]["text"])["data"]
        self.assertFalse(data_exp["passed"])
        self.assertTrue(any("expires in 5.0d" in f for f in data_exp["failures"]))

    def test_ssrf_guard_invalid_params_and_errors(self):
        # SSRF private IPs, localhost, metadata IP, and DNS rebind all rejected with zero probes
        for bad_host in (
            "127.0.0.1",
            "localhost",
            "169.254.169.254",
            "10.0.0.1",
            "rebind-private.example.com",
        ):
            resp, _ = self._call_tool("audit_host_pqc_tls_ssh", {"host": bad_host})
            self.assertTrue(resp["result"]["isError"], msg=f"Must reject {bad_host}")
            err = json.loads(resp["result"]["content"][0]["text"])
            self.assertEqual(err["error"], "invalid_arguments")

            resp_ci, _ = self._call_tool("evaluate_pqc_ci_policy", {"hosts": ["cloudflare.com", bad_host]})
            self.assertTrue(resp_ci["result"]["isError"], msg=f"CI policy must reject {bad_host}")
        self.assertEqual(self.probe_calls, [])

        # Invalid tool arguments
        resp_bad_flt, _ = self._call_tool("get_top50_pqc_census", {"filter": "nonexistent"})
        self.assertTrue(resp_bad_flt["result"]["isError"])

        resp_too_many, _ = self._call_tool(
            "evaluate_pqc_ci_policy",
            {"hosts": [f"h{i}.example.com" for i in range(11)]},
        )
        self.assertTrue(resp_too_many["result"]["isError"])

        resp_bad_days, _ = self._call_tool(
            "evaluate_pqc_ci_policy", {"hosts": ["cloudflare.com"], "min_cert_days": True}
        )
        self.assertTrue(resp_bad_days["result"]["isError"])

        # Unknown tool -> JSON-RPC -32602
        resp_unk, _ = self._call_tool("no_such_tool", {})
        self.assertEqual(resp_unk["error"]["code"], -32602)

        # Unknown method -> JSON-RPC -32601
        st, _, raw = _http_req(
            self.mcp_url,
            method="POST",
            body={"jsonrpc": "2.0", "id": 99, "method": "resources/list", "params": {}},
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw.decode("utf-8"))["error"]["code"], -32601)

        # Malformed JSON -> HTTP 400 + JSON-RPC -32700
        st, _, raw = _http_req(self.mcp_url, method="POST", body=b"{not-json")
        self.assertEqual(st, 400)
        self.assertEqual(json.loads(raw.decode("utf-8"))["error"]["code"], -32700)

        # Empty batch -> HTTP 400 + JSON-RPC -32600
        st, _, raw = _http_req(self.mcp_url, method="POST", body=[])
        self.assertEqual(st, 400)
        self.assertEqual(json.loads(raw.decode("utf-8"))["error"]["code"], -32600)

    def test_mcp_rate_limit_rightmost_xff_and_stats(self):
        with tempfile.TemporaryDirectory() as tmp2:
            db2 = Path(tmp2) / "rl.db"
            srv = pqc_server.create_server(
                host="127.0.0.1",
                port=0,
                web_index=pqc_server.DEFAULT_WEB_INDEX,
                census_path=pqc_server.DEFAULT_CENSUS_PATH,
                telemetry_db=db2,
                resolver=_fake_public_resolver,
                mcp_rate_limit_max_req=2,
                mcp_rate_limit_window_s=3600.0,
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                url = f"http://127.0.0.1:{port}/api/mcp"
                # 2 allowed calls with spoofed leftmost XFF, same rightmost proxy IP
                for idx in range(2):
                    st, _, raw = _http_req(
                        url,
                        method="POST",
                        body={
                            "jsonrpc": "2.0",
                            "id": idx + 1,
                            "method": "tools/call",
                            "params": {"name": "get_top50_pqc_census", "arguments": {"filter": "inversion"}},
                        },
                        headers={"X-Forwarded-For": f"198.51.100.{idx + 1}, 203.0.113.77"},
                    )
                    self.assertEqual(st, 200)
                    self.assertFalse(json.loads(raw.decode("utf-8"))["result"]["isError"])

                # 3rd call from same rightmost IP must be rate-limited even with new spoofed leftmost IP
                st, hdrs, raw = _http_req(
                    url,
                    method="POST",
                    body={
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "get_top50_pqc_census", "arguments": {"filter": "inversion"}},
                    },
                    headers={"X-Forwarded-For": "198.51.100.99, 203.0.113.77"},
                )
                self.assertEqual(st, 200)
                parsed = json.loads(raw.decode("utf-8"))
                self.assertTrue(parsed["result"]["isError"])
                self.assertTrue(parsed["result"]["_meta"]["rate_limited"])
                self.assertIn("Retry-After", hdrs)

                # Different rightmost IP is unaffected
                st, _, raw = _http_req(
                    url,
                    method="POST",
                    body={
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "get_top50_pqc_census", "arguments": {"filter": "inversion"}},
                    },
                    headers={"X-Forwarded-For": "198.51.100.99, 203.0.113.88"},
                )
                self.assertEqual(st, 200)
                self.assertFalse(json.loads(raw.decode("utf-8"))["result"]["isError"])

                # Verify /api/stats reflects mcp_calls
                st, _, stats_raw = _http_req(f"http://127.0.0.1:{port}/api/stats")
                self.assertEqual(st, 200)
                stats = json.loads(stats_raw.decode("utf-8"))
                self.assertEqual(stats["mcp_calls"], 4)
            finally:
                srv.shutdown()
                srv.server_close()


class PqcStdioMcpTests(unittest.TestCase):
    def _make_mock_prober(self):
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
                    "server_supports_pqc_hybrid": True,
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
                        "days_remaining": 45.0,
                        "validity_days": 90.0,
                        "pki_agility": "HIGH_AUTOMATED_<=90D",
                    },
                },
                "ssh": {"reachable": False, "error": "TimeoutError: timed out"},
            }

        return _mock_probe, probe_calls

    def test_stdio_full_roundtrip_and_malformed_json(self):
        mock_probe, probe_calls = self._make_mock_prober()
        requests_lines = [
            "",
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26", "clientInfo": {"name": "stdio-test"}},
                }
            ),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "get_top50_pqc_census", "arguments": {"filter": "holdout"}},
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "audit_host_pqc_tls_ssh", "arguments": {"host": "fresh-stdio.example.com"}},
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "audit_host_pqc_tls_ssh", "arguments": {"host": "fresh-stdio.example.com"}},
                }
            ),
            "{not-valid-json",
            "[]",
            json.dumps(
                [
                    {"jsonrpc": "2.0", "id": 7, "method": "ping"},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                ]
            ),
            json.dumps({"jsonrpc": "2.0", "id": 8, "method": "unknown/method"}),
        ]
        stdin = io.StringIO("\n".join(requests_lines) + "\n")
        stdout = io.StringIO()

        rc = pqc_server.run_stdio_mcp(
            stdin=stdin,
            stdout=stdout,
            prober=mock_probe,
            resolver=_fake_public_resolver,
            allow_private=False,
        )
        self.assertEqual(rc, 0)

        out_lines = [ln for ln in stdout.getvalue().splitlines() if ln.strip()]
        # 11 non-empty messages minus 1 standalone notification = 10 NDJSON responses
        self.assertEqual(len(out_lines), 10)
        parsed = [json.loads(ln) for ln in out_lines]

        # 1. initialize
        self.assertEqual(parsed[0]["id"], 1)
        self.assertEqual(parsed[0]["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(parsed[0]["result"]["serverInfo"]["name"], "pqc-radar")
        self.assertIn("Stdio", parsed[0]["result"]["instructions"])

        # 2. ping (notification produced zero output)
        self.assertEqual(parsed[1]["id"], 2)
        self.assertEqual(parsed[1]["result"], {})

        # 3. tools/list
        self.assertEqual(parsed[2]["id"], 3)
        self.assertEqual(
            [t["name"] for t in parsed[2]["result"]["tools"]],
            ["audit_host_pqc_tls_ssh", "get_top50_pqc_census", "evaluate_pqc_ci_policy"],
        )

        # 4. get_top50_pqc_census
        census_snapshot = json.loads(pqc_server.DEFAULT_CENSUS_PATH.read_text(encoding="utf-8"))
        expected_holdouts = {
            r["host"]
            for r in census_snapshot["hosts"]
            if not (r.get("verdict") or {}).get("https_pqc_ready")
        }
        self.assertEqual(parsed[3]["id"], 4)
        self.assertFalse(parsed[3]["result"]["isError"])
        self.assertEqual(parsed[3]["result"]["_meta"]["transport"], "stdio")
        census_data = json.loads(parsed[3]["result"]["content"][0]["text"])["data"]
        self.assertEqual(census_data["summary"]["holdouts"], len(expected_holdouts))
        self.assertEqual({d["host"] for d in census_data["domains"]}, expected_holdouts)

        # 5 & 6. audit_host_pqc_tls_ssh cold -> warm cache
        cold = json.loads(parsed[4]["result"]["content"][0]["text"])["data"]
        warm = json.loads(parsed[5]["result"]["content"][0]["text"])["data"]
        self.assertFalse(cold["cached"])
        self.assertTrue(warm["cached"])
        self.assertEqual(cold["host"], "fresh-stdio.example.com")
        self.assertTrue(cold["verdict"]["https_pqc_ready"])
        self.assertEqual(probe_calls, ["fresh-stdio.example.com"])

        # 7. malformed JSON -> -32700
        self.assertEqual(parsed[6]["error"]["code"], -32700)

        # 8. empty batch -> -32600
        self.assertEqual(parsed[7]["error"]["code"], -32600)

        # 9. batch [ping, notification] -> 1-element array
        self.assertIsInstance(parsed[8], list)
        self.assertEqual(len(parsed[8]), 1)
        self.assertEqual(parsed[8][0]["id"], 7)

        # 10. unknown method -> -32601
        self.assertEqual(parsed[9]["id"], 8)
        self.assertEqual(parsed[9]["error"]["code"], -32601)

    def test_stdio_allow_private_vpc_mode_and_default_ssrf_guard(self):
        mock_probe, probe_calls = self._make_mock_prober()

        def _private_resolver(host: str, port: int, type: int = 0):  # noqa: A002
            if host in {"internal-gw", "api.corp.local", "rebind-private.example.com"}:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.40", port))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        # Default stdio (allow_private=False) MUST reject private IPs and internal hostnames
        stdin_strict = io.StringIO(
            "\n".join(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": idx,
                        "method": "tools/call",
                        "params": {"name": "audit_host_pqc_tls_ssh", "arguments": {"host": h}},
                    }
                )
                for idx, h in enumerate(["10.0.0.5", "127.0.0.1", "internal-gw", "rebind-private.example.com"], 1)
            )
            + "\n"
        )
        stdout_strict = io.StringIO()
        pqc_server.run_stdio_mcp(
            stdin=stdin_strict,
            stdout=stdout_strict,
            prober=mock_probe,
            resolver=_private_resolver,
            allow_private=False,
        )
        for ln in stdout_strict.getvalue().splitlines():
            resp = json.loads(ln)
            self.assertTrue(resp["result"]["isError"])
        self.assertEqual(probe_calls, [])

        # Opt-in --allow-private permits RFC1918 IPs, single-label internal DNS, and .local hosts
        targets = ["10.0.0.5", "https://192.168.1.10/health", "internal-gw", "api.corp.local", "user:pass@10.0.0.5"]
        stdin_priv = io.StringIO(
            "\n".join(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": idx,
                        "method": "tools/call",
                        "params": {"name": "audit_host_pqc_tls_ssh", "arguments": {"host": h}},
                    }
                )
                for idx, h in enumerate(targets, 1)
            )
            + "\n"
        )
        stdout_priv = io.StringIO()
        pqc_server.run_stdio_mcp(
            stdin=stdin_priv,
            stdout=stdout_priv,
            prober=mock_probe,
            resolver=_private_resolver,
            allow_private=True,
        )
        priv_resps = [json.loads(ln) for ln in stdout_priv.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(priv_resps), 5)
        for r in priv_resps[:4]:
            self.assertFalse(r["result"]["isError"], msg=f"Unexpected error: {r}")
        # Credentials in host string must still be rejected even with --allow-private
        self.assertTrue(priv_resps[4]["result"]["isError"])
        self.assertEqual(probe_calls, ["10.0.0.5", "192.168.1.10", "internal-gw", "api.corp.local"])

        # CLI must reject --allow-private without --stdio
        with self.assertRaises(SystemExit) as ctx:
            pqc_server.main(["--allow-private"])
        self.assertNotEqual(ctx.exception.code, 0)

    def test_stdio_cli_subprocess_smoke(self):
        script_path = Path(pqc_server.__file__).resolve()
        msgs = "\n".join(
            [
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {"protocolVersion": "2025-03-26", "clientInfo": {"name": "subproc"}},
                    }
                ),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            ]
        ) + "\n"
        proc = subprocess.run(
            [sys.executable, str(script_path), "--stdio"],
            input=msgs,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 2)
        init_obj = json.loads(lines[0])
        tools_obj = json.loads(lines[1])
        self.assertEqual(init_obj["result"]["serverInfo"]["name"], "pqc-radar")
        self.assertEqual(len(tools_obj["result"]["tools"]), 3)


if __name__ == "__main__":
    unittest.main()
