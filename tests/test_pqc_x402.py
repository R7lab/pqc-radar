"""Unit & HTTP integration tests for PQC-Radar pure-stdlib PayAI x402 batch API."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

import pqc_server

TEST_WALLET = "0xfE8e047fD66443b4Cf69DB519d12c31E34c1cd0B"


def _fake_public_resolver(host: str, port: int, type: int = 0):  # noqa: A002
    if host == "private.internal.test":
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))]
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


def _make_payment_header(
    network: str = "eip155:8453",
    nonce: str = "0xaaa1",
    *,
    x402_version: int = 2,
    amount: str = "10000",
) -> str:
    asset = (
        pqc_server.USDC_BASE_ADDRESS
        if network == "eip155:8453"
        else pqc_server.USDC_POLYGON_ADDRESS
    )
    payload = {
        "x402Version": x402_version,
        "resource": {
            "url": pqc_server.X402_BATCH_PUBLIC_URL,
            "description": "PQC-Radar Bulk Batch Wire Audit",
            "mimeType": "application/json",
        },
        "accepted": {
            "scheme": "exact",
            "network": network,
            "amount": amount,
            "asset": asset,
            "payTo": TEST_WALLET,
            "maxTimeoutSeconds": 60,
            "extra": {"name": "USD Coin", "version": "2"},
        },
        "payload": {
            "signature": "0x" + "11" * 65,
            "authorization": {
                "from": "0x1111111111111111111111111111111111111111",
                "to": TEST_WALLET,
                "value": amount,
                "validAfter": "0",
                "validBefore": "9999999999",
                "nonce": nonce,
            },
        },
    }
    return base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")


def _http_req(
    url: str,
    *,
    method: str = "GET",
    body: dict | None = None,
    headers: dict[str, str] | None = None,
):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


class PqcX402BatchTests(unittest.TestCase):
    def setUp(self) -> None:
        os.environ["PQC_QUIET"] = "1"
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "pqc_x402.db"
        self.verify_calls: list[dict] = []
        self.settle_calls: list[dict] = []
        self.verify_ok = True
        self.settle_ok = True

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
                    "leaf_cert": {"days_remaining": 60.0},
                },
                "ssh": {"reachable": False},
            }

        def _mock_verify(payload, req):
            self.verify_calls.append({"payload": payload, "req": req})
            if not self.verify_ok:
                return {"isValid": False, "invalidReason": "invalid_signature"}
            return {"isValid": True, "payer": "0x1111111111111111111111111111111111111111"}

        def _mock_settle(payload, req):
            self.settle_calls.append({"payload": payload, "req": req})
            if not self.settle_ok:
                return {"success": False, "errorReason": "insufficient_funds"}
            return {
                "success": True,
                "transaction": "0xdeadbeef1234",
                "network": req["network"],
                "payer": "0x1111111111111111111111111111111111111111",
            }

        self.server = pqc_server.create_server(
            host="127.0.0.1",
            port=0,
            web_index=pqc_server.DEFAULT_WEB_INDEX,
            census_path=pqc_server.DEFAULT_CENSUS_PATH,
            telemetry_db=self.db_path,
            prober=_mock_probe,
            resolver=_fake_public_resolver,
            x402_wallet=TEST_WALLET,
            x402_verifier=_mock_verify,
            x402_settler=_mock_settle,
        )
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=3)
        self._tmp.cleanup()

    def test_well_known_catalog_and_unpaid_402_challenge(self) -> None:
        base_raw = None
        for path in ("/.well-known/x402", "/.well-known/x402.json", "/api/v1/x402"):
            st, hdrs, raw = _http_req(f"{self.base}{path}")
            self.assertEqual(st, 200, path)
            self.assertEqual(hdrs.get("access-control-allow-origin"), "*", path)
            self.assertIn("application/json", hdrs.get("content-type", ""), path)
            if base_raw is None:
                base_raw = raw
            else:
                self.assertEqual(raw, base_raw, f"{path} must match /.well-known/x402 identically")
            cat = json.loads(raw.decode("utf-8"))
            self.assertEqual(cat["version"], 2)
            self.assertEqual(cat["x402Version"], 2)
            self.assertEqual(cat["payTo"], TEST_WALLET)
            self.assertEqual(cat["networks"], ["eip155:8453", "eip155:137"])
            self.assertEqual(cat["resources"], ["https://pqc.r7ai.xyz/api/v1/audit-batch"])
            self.assertEqual(cat["endpoints"][0]["amount"], "10000")
            self.assertEqual(cat["endpoints"][0]["networks"], ["eip155:8453", "eip155:137"])

        # OpenAPI 3.1.0 discovery spec with contact, x-guidance, x-payment-info & strict v2 402 response
        st_oa, hdrs_oa, raw_oa = _http_req(f"{self.base}/openapi.json")
        self.assertEqual(st_oa, 200)
        self.assertEqual(hdrs_oa.get("access-control-allow-origin"), "*")
        self.assertIn("application/json", hdrs_oa.get("content-type", ""))
        oa = json.loads(raw_oa.decode("utf-8"))
        self.assertEqual(oa["openapi"], "3.1.0")
        self.assertEqual(
            oa["info"]["contact"],
            {"name": "R7Lab", "email": "hello@r7ai.xyz", "url": "https://r7ai.xyz"},
        )
        self.assertTrue(len(oa["info"].get("x-guidance", "")) > 40)
        op = oa["paths"]["/api/v1/audit-batch"]["post"]
        self.assertEqual(op["security"], [])
        self.assertIn("200", op["responses"])
        self.assertIn("402", op["responses"])
        self.assertIn("application/json", op["requestBody"]["content"])
        self.assertEqual(op["x-payment-info"]["authMode"], "payment-required")
        self.assertEqual(op["x-payment-info"]["price"], {"mode": "fixed", "currency": "USD", "amount": "0.01"})
        x402_info = op["x-payment-info"]["protocols"][0]["x402"]
        self.assertEqual(x402_info["version"], 2)
        self.assertEqual(x402_info["networks"], ["eip155:8453", "eip155:137"])

        # GET /api/v1/audit-batch -> 402 x402 v2 PAYMENT-REQUIRED header + body
        st_get, hdrs_get, raw_get = _http_req(f"{self.base}/api/v1/audit-batch")
        self.assertEqual(st_get, 402)
        self.assertIn("payment-required", hdrs_get)
        expose = hdrs_get.get("access-control-expose-headers", "")
        for h in ("PAYMENT-REQUIRED", "PAYMENT-RESPONSE", "X-PAYMENT-RESPONSE"):
            self.assertIn(h, expose)
        p402 = json.loads(raw_get.decode("utf-8"))
        hdr_p402 = json.loads(base64.b64decode(hdrs_get["payment-required"]).decode("utf-8"))
        self.assertEqual(hdr_p402, p402)
        self.assertEqual(p402["x402Version"], 2)
        self.assertEqual(p402["resource"]["url"], "https://pqc.r7ai.xyz/api/v1/audit-batch")
        self.assertEqual(p402["resource"]["mimeType"], "application/json")
        self.assertEqual([a["network"] for a in p402["accepts"]], ["eip155:8453", "eip155:137"])
        for acc in p402["accepts"]:
            self.assertEqual(acc["amount"], "10000")
            self.assertEqual(acc["scheme"], "exact")
            self.assertEqual(acc["payTo"], TEST_WALLET)
            self.assertEqual(acc["maxTimeoutSeconds"], 60)
            self.assertEqual(acc["extra"], {"name": "USD Coin", "version": "2"})
        bazaar = p402["extensions"]["bazaar"]
        self.assertIn("body", bazaar["schema"]["properties"]["input"]["properties"])
        self.assertIn("example", bazaar["schema"]["properties"]["output"]["properties"])

        # Unpaid POST (both with and without body) -> 402 with PAYMENT-REQUIRED header
        for post_body in (None, {"hosts": ["example.com"]}):
            st_post, hdrs_post, raw_post = _http_req(
                f"{self.base}/api/v1/audit-batch",
                method="POST",
                body=post_body,
            )
            self.assertEqual(st_post, 402)
            self.assertIn("payment-required", hdrs_post)
            self.assertEqual(
                json.loads(base64.b64decode(hdrs_post["payment-required"]).decode("utf-8")),
                json.loads(raw_post.decode("utf-8")),
            )

        # GET & HEAD /favicon.ico -> HTTP 200 valid ICO binary
        for m in ("GET", "HEAD"):
            st_fav, hdrs_fav, raw_fav = _http_req(f"{self.base}/favicon.ico", method=m)
            self.assertEqual(st_fav, 200, m)
            self.assertIn("image/", hdrs_fav.get("content-type", ""), m)
            if m == "GET":
                self.assertEqual(raw_fav[:4], b"\x00\x00\x01\x00")
                self.assertGreater(len(raw_fav), 100)

    def test_bad_input_never_verifies_or_charges(self) -> None:
        hdr = _make_payment_header(nonce="0xbad1")
        st, _, raw = _http_req(
            f"{self.base}/api/v1/audit-batch",
            method="POST",
            body={"hosts": ["private.internal.test"]},
            headers={"PAYMENT-SIGNATURE": hdr},
        )
        self.assertEqual(st, 400)
        self.assertEqual(len(self.verify_calls), 0)
        self.assertEqual(len(self.settle_calls), 0)
        self.assertEqual(json.loads(raw.decode("utf-8"))["error"], "invalid_arguments")

    def test_paid_15_host_batch_and_replay_protection(self) -> None:
        hosts = [f"svc{i}.example.com" for i in range(15)]
        hdr = _make_payment_header(network="eip155:8453", nonce="0xok15")
        st, hdrs, raw = _http_req(
            f"{self.base}/api/v1/audit-batch",
            method="POST",
            body={"hosts": hosts, "min_cert_days": 14},
            headers={"PAYMENT-SIGNATURE": hdr},
        )
        self.assertEqual(st, 200)
        self.assertEqual(len(self.verify_calls), 1)
        self.assertEqual(len(self.settle_calls), 1)
        self.assertEqual(self.verify_calls[0]["req"]["network"], "eip155:8453")
        self.assertEqual(self.verify_calls[0]["req"]["amount"], "10000")
        self.assertIn("payment-response", hdrs)
        self.assertIn("x-payment-response", hdrs)
        self.assertEqual(hdrs["payment-response"], hdrs["x-payment-response"])
        receipt = json.loads(base64.b64decode(hdrs["payment-response"]).decode("utf-8"))
        self.assertTrue(receipt["success"])
        self.assertEqual(receipt["transaction"], "0xdeadbeef1234")
        self.assertEqual(receipt["network"], "eip155:8453")
        body = json.loads(raw.decode("utf-8"))
        self.assertTrue(body["ok"])
        self.assertEqual(body["data"]["summary"]["total_hosts"], 15)
        self.assertEqual(body["data"]["summary"]["passed_hosts"], 15)

        # Replay of exact same PAYMENT-SIGNATURE rejected with 402 + PAYMENT-REQUIRED without hitting facilitator
        st_rep, hdrs_rep, raw_rep = _http_req(
            f"{self.base}/api/v1/audit-batch",
            method="POST",
            body={"hosts": ["svc0.example.com"]},
            headers={"PAYMENT-SIGNATURE": hdr},
        )
        self.assertEqual(st_rep, 402)
        self.assertIn("payment-required", hdrs_rep)
        self.assertEqual(json.loads(raw_rep.decode("utf-8"))["invalidReason"], "payment_already_used")
        self.assertEqual(len(self.verify_calls), 1)
        self.assertEqual(len(self.settle_calls), 1)

        # X-PAYMENT alias also works on Polygon (eip155:137)
        hdr_poly = _make_payment_header(network="eip155:137", nonce="0xpoly1")
        st_poly, hdrs_poly, _ = _http_req(
            f"{self.base}/api/v1/audit-batch",
            method="POST",
            body={"hosts": ["svc0.example.com"]},
            headers={"X-PAYMENT": hdr_poly},
        )
        self.assertEqual(st_poly, 200)
        receipt_poly = json.loads(base64.b64decode(hdrs_poly["payment-response"]).decode("utf-8"))
        self.assertEqual(receipt_poly["network"], "eip155:137")

        # Stats tracks paid calls
        st_stats, _, raw_stats = _http_req(f"{self.base}/api/stats")
        self.assertEqual(st_stats, 200)
        self.assertEqual(json.loads(raw_stats.decode("utf-8"))["x402_paid_calls"], 2)

    def test_failed_verify_or_settle_returns_402(self) -> None:
        # v1 header rejected with 402 unsupported_x402_version
        st_v1, hdrs_v1, raw_v1 = _http_req(
            f"{self.base}/api/v1/audit-batch",
            method="POST",
            body={"hosts": ["a.example.com"]},
            headers={"PAYMENT-SIGNATURE": _make_payment_header(nonce="0xv1", x402_version=1)},
        )
        self.assertEqual(st_v1, 402)
        self.assertIn("payment-required", hdrs_v1)
        self.assertEqual(json.loads(raw_v1.decode("utf-8"))["invalidReason"], "unsupported_x402_version")

        self.verify_ok = False
        st, hdrs, raw = _http_req(
            f"{self.base}/api/v1/audit-batch",
            method="POST",
            body={"hosts": ["a.example.com"]},
            headers={"PAYMENT-SIGNATURE": _make_payment_header(nonce="0xfailv")},
        )
        self.assertEqual(st, 402)
        self.assertIn("payment-required", hdrs)
        self.assertEqual(json.loads(raw.decode("utf-8"))["invalidReason"], "invalid_signature")
        self.assertEqual(len(self.settle_calls), 0)

        self.verify_ok = True
        self.settle_ok = False
        st2, hdrs2, raw2 = _http_req(
            f"{self.base}/api/v1/audit-batch",
            method="POST",
            body={"hosts": ["b.example.com"]},
            headers={"PAYMENT-SIGNATURE": _make_payment_header(nonce="0xfails")},
        )
        self.assertEqual(st2, 402)
        self.assertIn("payment-required", hdrs2)
        self.assertEqual(json.loads(raw2.decode("utf-8"))["invalidReason"], "insufficient_funds")


if __name__ == "__main__":
    unittest.main()
