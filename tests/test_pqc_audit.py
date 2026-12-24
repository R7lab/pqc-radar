"""Offline unit tests for pqc_audit.py."""

from __future__ import annotations

from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import pqc_audit


class PqcAuditTests(unittest.TestCase):
    def test_classify_file_role(self) -> None:
        self.assertEqual(pqc_audit.classify_file_role("src/crypto/tls.py"), "production")
        self.assertEqual(pqc_audit.classify_file_role("tests/test_auth.py"), "test")
        self.assertEqual(pqc_audit.classify_file_role("pkg/tls_test.go"), "test")
        self.assertEqual(pqc_audit.classify_file_role("docs/architecture.md"), "docs")
        self.assertEqual(pqc_audit.classify_file_role("certs/server.pem"), "pem_artifact")
        self.assertEqual(pqc_audit.classify_file_role("Cargo.toml"), "manifest")

    def test_scan_text_skips_comments_and_detects_hndl(self) -> None:
        code = "\n".join(
            [
                "# X25519 comment should be ignored",
                "curve = ec.SECP256R1()",
                "kex = 'X25519'",
                "hybrid = 'X25519MLKEM768'",
            ]
        )
        findings = pqc_audit.scan_text_content(code, "app/tls.py")
        rule_ids = [f.rule_id for f in findings]
        self.assertIn("ECC-NIST-P256-384", rule_ids)
        self.assertIn("HNDL-ECDH-X25519", rule_ids)
        self.assertIn("PQC-PRESENT", rule_ids)
        self.assertEqual([f.line for f in findings if f.rule_id == "HNDL-ECDH-X25519"], [3])

    def test_inspect_manifest_legacy_vs_pqc(self) -> None:
        cargo = """
        [dependencies]
        x25519-dalek = "2.0"
        k256 = "0.13"
        ml-kem = "0.2"
        """
        res = pqc_audit.inspect_manifest(cargo, "Cargo.toml")
        self.assertIn("x25519-dalek", res["legacy_crypto_deps"])
        self.assertIn("k256", res["legacy_crypto_deps"])
        self.assertIn("ml-kem", res["pqc_crypto_deps"])

    def test_scan_repository_separates_tests_and_grades_hndl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "kex.py").write_text(
                "MODE = 'X25519'\nSIGN = 'ES256'\n", encoding="utf-8"
            )
            (root / "tests" / "test_kex.py").write_text(
                "TEST_CURVE = 'secp256k1'\n", encoding="utf-8"
            )
            (root / "requirements.txt").write_text("cryptography==43.0.0\n", encoding="utf-8")

            prod_only = pqc_audit.scan_repository(root, include_tests=False)
            self.assertEqual(prod_only["prod_classical_findings"], 2)
            self.assertEqual(prod_only["hndl_critical_findings"], 1)
            self.assertEqual(prod_only["test_or_docs_findings"], 0)
            self.assertTrue(prod_only["readiness_grade"].startswith("D "))

            with_tests = pqc_audit.scan_repository(root, include_tests=True)
            self.assertEqual(with_tests["test_or_docs_findings"], 1)

    @unittest.skipUnless(shutil.which("openssl"), "openssl binary required for PEM test")
    def test_inspect_pem_artifact_real_p256_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pem_path = Path(tmp) / "test_ec.key"
            subprocess.run(
                ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(pem_path)],
                check=True,
                capture_output=True,
            )
            findings = pqc_audit.inspect_pem_with_openssl(pem_path, "certs/test_ec.key")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "PEM-ECC-ARTIFACT")
            self.assertIn("prime256v1", findings[0].match)

    def test_tls13_client_hello_and_server_hello_parser(self) -> None:
        ch = pqc_audit.build_tls13_pqc_client_hello("example.com", groups=[0x11EB])
        self.assertEqual(ch[0], 22)
        self.assertIn(b"example.com", ch)
        # RFC 8446 empty client_shares vector: ext 0x0033, ext_len 0x0002, vec_len 0x0000
        self.assertIn(b"\x00\x33\x00\x02\x00\x00", ch)

        def _synth_sh(group_id: int) -> bytes:
            key_share_ext = struct.pack(">HHHH", 0x0033, 4, group_id, 0)
            body = (
                struct.pack(">H", 0x0303)
                + (b"\x11" * 32)
                + struct.pack(">B", 0)
                + struct.pack(">HB", 0x1301, 0)
                + struct.pack(">H", len(key_share_ext))
                + key_share_ext
            )
            return struct.pack(">B", 2) + len(body).to_bytes(3, "big") + body

        for gid, expected_name in (
            (0x11EC, "X25519MLKEM768"),
            (0x11EB, "SecP256r1MLKEM768"),
            (0x11ED, "SecP384r1MLKEM1024"),
            (0x0202, "MLKEM1024"),
        ):
            parsed = pqc_audit.parse_tls_server_hello(_synth_sh(gid))
            self.assertTrue(parsed["server_supports_pqc_hybrid"])
            self.assertEqual(parsed["selected_group"], expected_name)
            self.assertFalse(parsed["is_hello_retry_request"])

    def test_tls_alert_and_posture_classification(self) -> None:
        alert = pqc_audit.parse_tls_alert(bytes([2, 40]))
        self.assertTrue(alert["tls_alert"])
        self.assertEqual(alert["alert_level"], "fatal")
        self.assertEqual(alert["alert_description"], "handshake_failure")

        self.assertEqual(
            pqc_audit.classify_tls_posture(
                {"protocol": "TLSv1.2", "server_supports_pqc_hybrid": False, "raw_pqc_probe": alert}
            ),
            "TLS12_LEGACY_ONLY",
        )
        self.assertEqual(
            pqc_audit.classify_tls_posture(
                {"protocol": "TLSv1.3", "server_supports_pqc_hybrid": False, "raw_pqc_probe": alert}
            ),
            "PQC_CLIENTHELLO_INTOLERANT",
        )
        self.assertEqual(
            pqc_audit.classify_tls_posture(
                {"protocol": "TLSv1.3", "server_supports_pqc_hybrid": True, "raw_pqc_probe": {}}
            ),
            "PQC_HYBRID_READY",
        )

    def test_remediation_plan_prioritizes_hndl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "dh.rs").write_text("use x25519_dalek::EphemeralSecret;\n", encoding="utf-8")
            (root / "Cargo.toml").write_text("x25519-dalek = \"2.0\"\n", encoding="utf-8")
            summary = pqc_audit.scan_repository(root)
            plan = pqc_audit.build_remediation_plan(summary)
            self.assertEqual(plan["steps"][0]["rule_id"], "HNDL-ECDH-X25519")
            self.assertIn("P0", plan["steps"][0]["priority"])
            self.assertEqual(plan["dependency_upgrades"][0]["package"], "x25519-dalek")

    def test_data_and_lockfiles_classified_separately(self) -> None:
        self.assertEqual(pqc_audit.classify_file_role("data/hypotheses.json"), "data_or_lock")
        self.assertEqual(pqc_audit.classify_file_role("package-lock.json"), "data_or_lock")

    def test_parse_x509_text_agility(self) -> None:
        sample = """
        notBefore=Nov  1 00:00:00 2026 GMT
        notAfter=Jan 30 00:00:00 2027 GMT
        Signature Algorithm: ecdsa-with-SHA256
        Public Key Algorithm: id-ecPublicKey
        Public-Key: (256 bit)
        ASN1 OID: prime256v1
        """
        parsed = pqc_audit.parse_x509_text(sample)
        self.assertEqual(parsed["pubkey_alg"], "id-ecPublicKey")
        self.assertEqual(parsed["pubkey_bits"], 256)
        self.assertEqual(parsed["curve"], "prime256v1")
        self.assertEqual(parsed["validity_days"], 90.0)
        self.assertEqual(parsed["pki_agility"], "HIGH_AUTOMATED_<=90D")

    def test_generate_tls_config_patch_nginx(self) -> None:
        nginx = "server {\n    ssl_protocols TLSv1.1 TLSv1.2;\n    ssl_ecdh_curve secp384r1;\n}\n"
        patched, changes = pqc_audit.generate_tls_config_patch(nginx, "nginx.conf")
        self.assertEqual(len(changes), 2)
        self.assertIn("ssl_protocols TLSv1.2 TLSv1.3;", patched)
        self.assertIn("ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;", patched)

    def test_parse_openssl_version_tuple_and_runtime_check(self) -> None:
        self.assertEqual(pqc_audit.parse_openssl_version_tuple("OpenSSL 3.0.13 30 Jan 2024"), (3, 0, 13))
        self.assertEqual(pqc_audit.parse_openssl_version_tuple("3.5.10"), (3, 5, 10))
        self.assertIsNone(pqc_audit.parse_openssl_version_tuple("unknown"))
        rt = pqc_audit.check_local_runtimes()
        self.assertIn("python", rt)
        self.assertIn("system_openssl", rt)

    def test_summarize_latencies(self) -> None:
        self.assertEqual(pqc_audit.summarize_latencies([]), {"n": 0})
        stats = pqc_audit.summarize_latencies([12.0, 10.0, 14.0, 11.0])
        self.assertEqual(stats["n"], 4)
        self.assertAlmostEqual(stats["min_ms"], 10.0)
        self.assertAlmostEqual(stats["p50_ms"], 11.5)
        self.assertAlmostEqual(stats["max_ms"], 14.0)

    def test_parse_ssh_kexinit_pqc_and_classical(self) -> None:
        def _pack_kexinit(kex_list: str, host_keys: str) -> bytes:
            fields = [kex_list, host_keys] + [""] * 8
            body = bytearray([20]) + (b"\x00" * 16)
            for f in fields:
                raw = f.encode("ascii")
                body += struct.pack(">I", len(raw)) + raw
            return bytes(body)

        mlkem = pqc_audit.parse_ssh_kexinit(
            _pack_kexinit("mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519,ssh-rsa")
        )
        self.assertEqual(mlkem["posture"], "SSH_MLKEM_HYBRID_READY")
        self.assertTrue(mlkem["mlkem_preferred"])
        self.assertEqual(mlkem["legacy_host_keys"], ["ssh-rsa"])

        sntrup = pqc_audit.parse_ssh_kexinit(
            _pack_kexinit("sntrup761x25519-sha512@openssh.com,curve25519-sha256", "ssh-ed25519")
        )
        self.assertEqual(sntrup["posture"], "SSH_SNTRUP_HYBRID_READY")
        self.assertFalse(sntrup["mlkem_preferred"])

        classic = pqc_audit.parse_ssh_kexinit(_pack_kexinit("curve25519-sha256", "ssh-ed25519"))
        self.assertEqual(classic["posture"], "SSH_CLASSICAL_ONLY")

    def test_synthesize_host_verdict_all_states(self) -> None:
        v_dual = pqc_audit.synthesize_host_verdict(
            {"server_supports_pqc_hybrid": True},
            {"posture": "SSH_MLKEM_HYBRID_READY"},
        )
        self.assertEqual(v_dual["surface_verdict"], "DUAL_PQC_READY")

        v_inv = pqc_audit.synthesize_host_verdict(
            {"server_supports_pqc_hybrid": False},
            {"posture": "SSH_MLKEM_HYBRID_READY"},
        )
        self.assertEqual(v_inv["surface_verdict"], "PROTOCOL_INVERSION")
        self.assertIn("HTTPS", v_inv["inversion_note"])

        v_https = pqc_audit.synthesize_host_verdict(
            {"server_supports_pqc_hybrid": True},
            {"error": "ConnectionRefusedError"},
        )
        self.assertEqual(v_https["surface_verdict"], "HTTPS_ONLY_PQC_READY")

        v_classic = pqc_audit.synthesize_host_verdict(
            {"server_supports_pqc_hybrid": False},
            {"posture": "SSH_CLASSICAL_ONLY"},
        )
        self.assertEqual(v_classic["surface_verdict"], "CLASSICAL_EXPOSED")

    def test_parse_host_targets(self) -> None:
        self.assertEqual(
            pqc_audit.parse_host_targets("a.example, b.example:8443\nc.example; d.example"),
            [("a.example", 443), ("b.example", 8443), ("c.example", 443), ("d.example", 443)],
        )

    def test_run_ci_gate_pass_and_failures(self) -> None:
        def _ok_tls(host: str, port: int = 443) -> dict:
            return {
                "host": host,
                "port": port,
                "server_supports_pqc_hybrid": True,
                "posture": "PQC_HYBRID_READY",
                "raw_pqc_probe": {"selected_group": "X25519MLKEM768"},
                "pq_groups": {"X25519MLKEM768": True, "SecP384r1MLKEM1024": False},
                "leaf_cert": {"days_remaining": 45},
            }

        def _classic_tls(host: str, port: int = 443) -> dict:
            return {
                "host": host,
                "port": port,
                "server_supports_pqc_hybrid": False,
                "posture": "CLASSICAL_ONLY",
                "raw_pqc_probe": {"selected_group": "X25519"},
                "pq_groups": {"X25519MLKEM768": False},
                "leaf_cert": {"days_remaining": 3},
            }

        res_ok = pqc_audit.run_ci_gate(
            hosts="pqc.example",
            require_https_pqc=True,
            fail_on_inversion=True,
            min_cert_days=14,
            probe_tls_fn=_ok_tls,
            probe_ssh_fn=lambda h, p=22: {"posture": "SSH_MLKEM_HYBRID_READY"},
        )
        self.assertTrue(res_ok["passed"])
        self.assertEqual(res_ok["failures"], [])
        self.assertEqual(res_ok["hosts"][0]["surface_verdict"], "DUAL_PQC_READY")

        # Require CNSA 2.0 fails when only 0x11ec is supported
        res_cnsa = pqc_audit.run_ci_gate(
            hosts="pqc.example",
            require_cnsa2=True,
            probe_tls_fn=_ok_tls,
        )
        self.assertFalse(res_cnsa["passed"])
        self.assertTrue(any("CNSA 2.0" in f for f in res_cnsa["failures"]))

        # Classical HTTPS + PROTOCOL_INVERSION + low cert days all trigger
        res_fail = pqc_audit.run_ci_gate(
            hosts="github.example",
            require_https_pqc=True,
            fail_on_inversion=True,
            min_cert_days=7,
            probe_tls_fn=_classic_tls,
            probe_ssh_fn=lambda h, p=22: {"posture": "SSH_MLKEM_HYBRID_READY"},
        )
        self.assertFalse(res_fail["passed"])
        joined = "\n".join(res_fail["failures"])
        self.assertIn("lacks hybrid PQC", joined)
        self.assertIn("PROTOCOL_INVERSION", joined)
        self.assertIn("expires in 3.0d", joined)

    def test_run_ci_gate_repo_max_hndl_and_github_summary(self) -> None:
        import os
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            (root / "app.py").write_text("kex = 'X25519'\n", encoding="utf-8")
            summary_file = Path(tmp) / "step_summary.md"

            with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary_file)}):
                rc = pqc_audit.main(
                    [
                        "ci-gate",
                        "--scan-path",
                        str(root),
                        "--max-hndl",
                        "0",
                        "--github-summary",
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertTrue(summary_file.exists())
            content = summary_file.read_text(encoding="utf-8")
            self.assertIn("PQC-Radar CI Gate: **FAIL**", content)
            self.assertIn("HNDL critical findings", content)


if __name__ == "__main__":
    unittest.main()
