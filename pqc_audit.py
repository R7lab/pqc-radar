#!/usr/bin/env python3
"""pqc_audit.py — Automated ECC/RSA-to-PQC Migration Readiness Scanner & TLS Prober.

Built by Flint (燧) ahead of the H1 2027 PQC transition crunch.
Pure Python 3.12 standard library (with optional `openssl` subprocess inspection
for X.509/PEM artifacts and live TLS handshakes).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import datetime
import difflib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import subprocess
import sys
from typing import Any

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".venv",
    "venv",
    "target",
    "dist",
    "build",
    "vendor",
}

TEXT_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".go",
    ".rs",
    ".c",
    ".h",
    ".cpp",
    ".hpp",
    ".cc",
    ".java",
    ".kt",
    ".swift",
    ".rb",
    ".php",
    ".sh",
    ".yaml",
    ".yml",
    ".toml",
    ".json",
    ".conf",
    ".cnf",
    ".ini",
    ".env",
    ".tf",
    ".hcl",
    ".md",
}

PEM_EXTENSIONS = {".pem", ".crt", ".cer", ".key", ".pub"}
MANIFEST_FILENAMES = {
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "package.json",
    "cargo.toml",
    "go.mod",
}
LOCKFILE_NAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "cargo.lock",
    "poetry.lock",
    "uv.lock",
    "go.sum",
}

LEGACY_DEPS = {
    "cryptography": "Verify OpenSSL 3.5+ / hybrid KEM support or pair with liboqs",
    "pyopenssl": "Replace/upgrade legacy OpenSSL bindings; audit TLS group config",
    "ecdsa": "Pure-Python NIST ECC signing; plan migration to ML-DSA-65 / hybrid",
    "eth-keys": "secp256k1 wallet signing; track consensus P2MR / ML-DSA proposals",
    "coincurve": "secp256k1 binding; protocol-locked until chain-level PQC upgrade",
    "jsonwebtoken": "Audit RS256/ES256/EdDSA token signing -> ML-DSA / short-lived tokens",
    "jose": "Audit JWS/JWE ECC & RSA algorithms -> PQC JOSE drafts",
    "ring": "Classical ECC/RSA primitive crate; pair with ml-kem / fips204 / aws-lc-rs",
    "p256": "NIST P-256 crate; plan hybrid or ML-DSA-44/65 transition",
    "k256": "secp256k1 crate; architectural dependency if consensus-bound",
    "ed25519-dalek": "Ed25519 crate; plan ML-DSA-44/65 migration path",
    "x25519-dalek": "X25519 ECDH crate; upgrade to hybrid X25519MLKEM768",
    "rustls": "Verify rustls >=0.23.22+ with aws-lc-rs X25519MLKEM768 enabled",
    "golang.org/x/crypto": "Check Go >=1.24 crypto/mlkem & TLS hybrid X25519MLKEM768",
}

PQC_DEPS = {
    "liboqs",
    "oqs",
    "pqcrypto",
    "ml-kem",
    "mlkem",
    "ml-dsa",
    "mldsa",
    "fips203",
    "fips204",
    "fips205",
    "aws-lc-rs",
    "kyber",
    "dilithium",
    "circl",
}


@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: str
    severity: str
    hndl_risk: bool
    pattern: re.Pattern[str]
    target_pqc: str
    rationale: str


RULES: tuple[Rule, ...] = (
    Rule(
        rule_id="HNDL-ECDH-X25519",
        category="key_exchange",
        severity="CRITICAL",
        hndl_risk=True,
        pattern=re.compile(
            r"\b(X25519|X448|ECDH|ECDHE|ssl_ecdh_curve|curve25519|x25519_dalek|EphemeralSecret)\b",
            re.IGNORECASE,
        ),
        target_pqc="X25519MLKEM768 (FIPS 203 hybrid KEM)",
        rationale="Classical ECDH key exchange is exposed to Harvest-Now-Decrypt-Later (HNDL) traffic capture today.",
    ),
    Rule(
        rule_id="HNDL-RSA-ENCRYPT",
        category="key_exchange",
        severity="CRITICAL",
        hndl_risk=True,
        pattern=re.compile(
            r"\b(RSA_PKCS1_OAEP|OAEP|PKCS1v15|RSA_ENCRYPT|RSA-OAEP)\b",
            re.IGNORECASE,
        ),
        target_pqc="ML-KEM-768 / ML-KEM-1024 (FIPS 203)",
        rationale="RSA key transport and encryption are directly vulnerable to Shor's algorithm under HNDL.",
    ),
    Rule(
        rule_id="ECC-NIST-P256-384",
        category="ecc_nist",
        severity="HIGH",
        hndl_risk=False,
        pattern=re.compile(
            r"\b(secp256r1|prime256v1|P-256|P256|SECP256R1|secp384r1|P-384|SECP384R1|ES256|ES384)\b"
        ),
        target_pqc="ML-DSA-65 (FIPS 204) / X25519MLKEM768 if used for ECDH",
        rationale="NSA/CISA Dec 2026 advisory specifically flags 256-bit NIST ECC for accelerated PQC migration.",
    ),
    Rule(
        rule_id="ECC-EDWARDS",
        category="ecc_edwards",
        severity="MEDIUM",
        hndl_risk=False,
        pattern=re.compile(r"\b(Ed25519|Ed448|EdDSA|ed25519_dalek)\b", re.IGNORECASE),
        target_pqc="ML-DSA-44 / ML-DSA-65 (FIPS 204)",
        rationale="Edwards curve signatures are quantum-vulnerable for authentication/code-signing once CRQC arrives.",
    ),
    Rule(
        rule_id="ECC-SECP256K1",
        category="ecc_secp256k1",
        severity="ARCHITECTURAL",
        hndl_risk=False,
        pattern=re.compile(r"\b(secp256k1|SECP256K1|ES256K|k256|coincurve|eth_keys)\b"),
        target_pqc="Protocol-level upgrade (e.g. P2MR / ML-DSA-65 / Falcon-512)",
        rationale="Consensus-locked elliptic curve; requires coordinated network/address migration if public keys are exposed.",
    ),
    Rule(
        rule_id="RSA-SIGN-OR-KEYGEN",
        category="rsa_legacy",
        severity="HIGH",
        hndl_risk=False,
        pattern=re.compile(
            r"\b(generate_private_key|RSA_generate_key|RS256|RS384|RS512|PS256|ssh-rsa|rsaEncryption)\b"
        ),
        target_pqc="ML-DSA-65 (signing) / ML-KEM-768 (encapsulation)",
        rationale="Classical RSA signing and key generation must be inventoried ahead of H1 2027 browser/CA timelines.",
    ),
    Rule(
        rule_id="PQC-PRESENT",
        category="pqc_adoption",
        severity="INFO",
        hndl_risk=False,
        pattern=re.compile(
            r"\b(X25519MLKEM768|ML-KEM-?768|ML-KEM-?1024|ML-DSA-?44|ML-DSA-?65|ML-DSA-?87|SLH-DSA|FIPS\s*203|FIPS\s*204|FIPS\s*205|liboqs|oqs-provider|Kyber|Dilithium)\b",
            re.IGNORECASE,
        ),
        target_pqc="Already PQC / hybrid-aware",
        rationale="Positive indicator of NIST post-quantum or hybrid primitive adoption.",
    ),
)


@dataclass
class Finding:
    file: str
    line: int
    role: str
    rule_id: str
    category: str
    severity: str
    hndl_risk: bool
    match: str
    snippet: str
    target_pqc: str


def classify_file_role(rel_path: str) -> str:
    """Classify a repository file path into production, test, docs, manifest, pem, or data_or_lock."""
    lower = rel_path.lower().replace("\\", "/")
    name = Path(lower).name
    parts = lower.split("/")
    if name in MANIFEST_FILENAMES:
        return "manifest"
    if name in LOCKFILE_NAMES or (
        Path(name).suffix == ".json" and any(d in parts for d in ("data", "fixtures", "snapshots"))
    ):
        return "data_or_lock"
    if Path(name).suffix in PEM_EXTENSIONS:
        return "pem_artifact"
    if (
        "test" in parts
        or "tests" in parts
        or "__tests__" in parts
        or "spec" in parts
        or name.startswith("test_")
        or name.endswith(("_test.go", "_test.py", ".test.ts", ".test.js", ".spec.ts"))
    ):
        return "test"
    if Path(name).suffix == ".md" or "docs" in parts or "doc" in parts:
        return "docs"
    return "production"


def _is_comment_line(line: str, ext: str) -> bool:
    stripped = line.lstrip()
    if ext in {".py", ".sh", ".yaml", ".yml", ".toml", ".rb", ".conf", ".cnf", ".ini"}:
        return stripped.startswith("#")
    if ext in {".js", ".jsx", ".ts", ".tsx", ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".java", ".kt", ".swift"}:
        return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
    return False


def scan_text_content(content: str, rel_path: str, role: str | None = None) -> list[Finding]:
    """Scan a single text file's content against PQC/ECC rules."""
    resolved_role = role or classify_file_role(rel_path)
    ext = Path(rel_path).suffix.lower()
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        if len(line) > 800:
            continue
        if _is_comment_line(line, ext):
            continue
        for rule in RULES:
            m = rule.pattern.search(line)
            if not m:
                continue
            findings.append(
                Finding(
                    file=rel_path,
                    line=idx,
                    role=resolved_role,
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=rule.severity,
                    hndl_risk=rule.hndl_risk,
                    match=m.group(0),
                    snippet=line.strip()[:140],
                    target_pqc=rule.target_pqc,
                )
            )
    return findings


def inspect_manifest(content: str, filename: str) -> dict[str, Any]:
    """Inspect dependency manifest for classical crypto libraries and PQC libraries."""
    lower = content.lower()
    legacy_found = {
        pkg: note for pkg, note in LEGACY_DEPS.items() if re.search(rf"(?<![a-z0-9_-]){re.escape(pkg)}(?![a-z0-9_-])", lower)
    }
    pqc_found = sorted(
        pkg for pkg in PQC_DEPS if re.search(rf"(?<![a-z0-9_-]){re.escape(pkg)}(?![a-z0-9_-])", lower)
    )
    return {
        "manifest": filename,
        "legacy_crypto_deps": legacy_found,
        "pqc_crypto_deps": pqc_found,
    }


def inspect_pem_with_openssl(pem_path: Path, rel_path: str) -> list[Finding]:
    """Inspect a PEM/CRT/KEY file via openssl CLI if available."""
    try:
        raw = pem_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    if "-----BEGIN " not in raw:
        return []

    subcmd = "x509" if "BEGIN CERTIFICATE" in raw else "pkey"
    args = ["openssl", subcmd, "-in", str(pem_path), "-noout", "-text"]
    try:
        proc = subprocess.run(
            args, capture_output=True, text=True, timeout=3, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if proc.returncode != 0:
        return []

    out = proc.stdout
    findings: list[Finding] = []
    if re.search(r"id-ecPublicKey|ASN1 OID:\s*(prime256v1|secp256k1|secp384r1)", out):
        curve_m = re.search(r"ASN1 OID:\s*(\S+)", out)
        curve = curve_m.group(1) if curve_m else "ECC"
        findings.append(
            Finding(
                file=rel_path,
                line=1,
                role="pem_artifact",
                rule_id="PEM-ECC-ARTIFACT",
                category="pem_artifact",
                severity="HIGH",
                hndl_risk=False,
                match=curve,
                snippet=f"PEM {subcmd} uses classical ECC ({curve})",
                target_pqc="Replace with ML-DSA-65 / hybrid X.509 certificate",
            )
        )
    elif "rsaEncryption" in out or "RSA Public-Key" in out:
        bits_m = re.search(r"\((\d+)\s+bit\)", out)
        bits = bits_m.group(1) if bits_m else "unknown"
        findings.append(
            Finding(
                file=rel_path,
                line=1,
                role="pem_artifact",
                rule_id="PEM-RSA-ARTIFACT",
                category="pem_artifact",
                severity="HIGH",
                hndl_risk=True,
                match=f"RSA-{bits}",
                snippet=f"PEM {subcmd} uses RSA ({bits} bit)",
                target_pqc="Replace with ML-DSA-65 / ML-KEM-768",
            )
        )
    elif "ED25519" in out.upper() or "X25519" in out.upper():
        algo = "X25519" if "X25519" in out.upper() else "ED25519"
        findings.append(
            Finding(
                file=rel_path,
                line=1,
                role="pem_artifact",
                rule_id="PEM-EDWARDS-ARTIFACT",
                category="pem_artifact",
                severity="MEDIUM",
                hndl_risk=(algo == "X25519"),
                match=algo,
                snippet=f"PEM {subcmd} uses {algo}",
                target_pqc="Upgrade to hybrid X25519MLKEM768 or ML-DSA-65",
            )
        )
    return findings


def summarize_scan(
    root: Path,
    findings: list[Finding],
    manifests: list[dict[str, Any]],
    files_scanned: int,
) -> dict[str, Any]:
    """Aggregate findings and manifests into a migration readiness summary."""
    prod_classic = [
        f for f in findings if f.role in {"production", "pem_artifact"} and f.severity != "INFO"
    ]
    test_or_docs = [f for f in findings if f.role in {"test", "docs"}]
    pqc_signals = [f for f in findings if f.severity == "INFO"]
    hndl_prod = [f for f in prod_classic if f.hndl_risk]

    by_rule: dict[str, int] = {}
    for f in prod_classic:
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1

    has_pqc_dep = any(bool(m["pqc_crypto_deps"]) for m in manifests)
    has_pqc_active = bool(pqc_signals) or has_pqc_dep

    if has_pqc_active and not hndl_prod and len(prod_classic) <= 2:
        grade = "A (PQC/Hybrid Active)"
    elif not prod_classic:
        grade = "B (No Classical Asymmetric Exposure Detected)"
    elif hndl_prod and len(prod_classic) >= 5:
        grade = "F (Unmigrated Classical + HNDL Key-Exchange Exposure)"
    elif hndl_prod:
        grade = "D (HNDL Key-Exchange Exposed)"
    else:
        grade = "C (Signing/Auth Migration Needed)"

    return {
        "root": str(root),
        "files_scanned": files_scanned,
        "readiness_grade": grade,
        "prod_classical_findings": len(prod_classic),
        "hndl_critical_findings": len(hndl_prod),
        "test_or_docs_findings": len(test_or_docs),
        "pqc_positive_signals": len(pqc_signals),
        "by_rule_prod": dict(sorted(by_rule.items(), key=lambda kv: (-kv[1], kv[0]))),
        "manifests": manifests,
        "findings": [asdict(f) for f in findings],
    }


def scan_repository(root: Path, include_tests: bool = False) -> dict[str, Any]:
    """Walk a directory tree and audit all source, manifest, and PEM files."""
    root = root.resolve()
    findings: list[Finding] = []
    manifests: list[dict[str, Any]] = []
    files_scanned = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            rel_path = str(fpath.relative_to(root))
            role = classify_file_role(rel_path)
            if not include_tests and role in {"test", "docs", "data_or_lock"}:
                continue

            ext = fpath.suffix.lower()
            if role == "pem_artifact":
                files_scanned += 1
                findings.extend(inspect_pem_with_openssl(fpath, rel_path))
                continue

            if fname.lower() not in MANIFEST_FILENAMES and ext not in TEXT_EXTENSIONS:
                continue
            try:
                if fpath.stat().st_size > 1_000_000:
                    continue
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            files_scanned += 1
            if role == "manifest":
                m_info = inspect_manifest(content, rel_path)
                if m_info["legacy_crypto_deps"] or m_info["pqc_crypto_deps"]:
                    manifests.append(m_info)
            else:
                findings.extend(scan_text_content(content, rel_path, role=role))

    return summarize_scan(root, findings, manifests, files_scanned)


TLS_GROUP_NAMES = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    0x001D: "X25519",
    0x0017: "secp256r1 (P-256)",
    0x0018: "secp384r1 (P-384)",
}
TLS_PQ_GROUP_IDS = frozenset({0x11EC, 0x11EB, 0x11ED, 0x0201, 0x0202, 0x6399})
PQ_MATRIX_GROUPS = [
    (0x11EC, "X25519MLKEM768"),
    (0x11EB, "SecP256r1MLKEM768"),
    (0x11ED, "SecP384r1MLKEM1024"),
    (0x0201, "MLKEM768"),
    (0x0202, "MLKEM1024"),
]
TLS_HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)
TLS_ALERT_DESCRIPTIONS = {
    0: "close_notify",
    40: "handshake_failure",
    42: "bad_certificate",
    47: "illegal_parameter",
    50: "decode_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    112: "unrecognized_name",
}


def parse_tls_alert(payload: bytes) -> dict[str, Any]:
    """Decode a 2-byte TLS Alert record payload."""
    if len(payload) < 2:
        return {"error": "Truncated TLS alert"}
    level_byte, desc_byte = payload[0], payload[1]
    level = "warning" if level_byte == 1 else "fatal" if level_byte == 2 else f"unknown({level_byte})"
    desc = TLS_ALERT_DESCRIPTIONS.get(desc_byte, f"alert_{desc_byte}")
    return {
        "tls_alert": True,
        "alert_level": level,
        "alert_description": desc,
        "alert_code": desc_byte,
    }


def build_tls13_pqc_client_hello(host: str, groups: list[int] | None = None) -> bytes:
    """Build an RFC 8446 §4.2.8 empty-key_share TLS 1.3 ClientHello for HRR group probing."""
    sni_bytes = host.encode("ascii")
    sni_ext = (
        struct.pack(">HHHBH", 0x0000, len(sni_bytes) + 5, len(sni_bytes) + 3, 0, len(sni_bytes))
        + sni_bytes
    )
    sv_ext = struct.pack(">HHBH", 0x002B, 3, 2, 0x0304)
    offer_groups = groups or [0x11EC, 0x11EB, 0x11ED, 0x0202, 0x0201, 0x6399, 0x001D, 0x0017]
    groups_body = struct.pack(">H", len(offer_groups) * 2) + b"".join(
        struct.pack(">H", g) for g in offer_groups
    )
    sg_ext = struct.pack(">HH", 0x000A, len(groups_body)) + groups_body
    sigs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0807]
    sigs_body = struct.pack(">H", len(sigs) * 2) + b"".join(struct.pack(">H", s) for s in sigs)
    sa_ext = struct.pack(">HH", 0x000D, len(sigs_body)) + sigs_body

    # Empty client_shares vector triggers HelloRetryRequest without sending synthetic zero keys.
    ks_ext = struct.pack(">HHH", 0x0033, 2, 0)

    exts = sni_ext + sv_ext + sg_ext + sa_ext + ks_ext
    body = (
        struct.pack(">H", 0x0303)
        + os.urandom(32)
        + struct.pack(">B", 0)
        + struct.pack(">HHHH", 6, 0x1301, 0x1302, 0x1303)
        + struct.pack(">BB", 1, 0)
        + struct.pack(">H", len(exts))
        + exts
    )
    hs = struct.pack(">B", 1) + len(body).to_bytes(3, "big") + body
    return struct.pack(">BHH", 22, 0x0301, len(hs)) + hs


def parse_tls_server_hello(record_payload: bytes) -> dict[str, Any]:
    """Parse a TLS ServerHello handshake message to extract selected group & cipher."""
    if len(record_payload) < 38 or record_payload[0] != 2:
        return {"error": "Not a TLS ServerHello handshake message"}
    srv_random = record_payload[6:38]
    is_hrr = srv_random == TLS_HRR_RANDOM
    pos = 38
    if pos >= len(record_payload):
        return {"error": "Truncated ServerHello"}
    sid_len = record_payload[pos]
    pos += 1 + sid_len
    if pos + 3 > len(record_payload):
        return {"error": "Truncated ServerHello cipher"}
    cipher_id = struct.unpack(">H", record_payload[pos : pos + 2])[0]
    pos += 3  # cipher (2) + compression (1)
    selected_group_id = None
    if pos + 2 <= len(record_payload):
        ext_len = struct.unpack(">H", record_payload[pos : pos + 2])[0]
        pos += 2
        end = min(pos + ext_len, len(record_payload))
        while pos + 4 <= end:
            etype, elen = struct.unpack(">HH", record_payload[pos : pos + 4])
            pos += 4
            ebody = record_payload[pos : pos + elen]
            pos += elen
            if etype == 0x0033 and len(ebody) >= 2:
                selected_group_id = struct.unpack(">H", ebody[:2])[0]
    group_name = (
        TLS_GROUP_NAMES.get(selected_group_id, f"0x{selected_group_id:04x}")
        if selected_group_id is not None
        else None
    )
    return {
        "is_hello_retry_request": is_hrr,
        "cipher_id": f"0x{cipher_id:04x}",
        "selected_group_id": f"0x{selected_group_id:04x}" if selected_group_id is not None else None,
        "selected_group": group_name,
        "server_supports_pqc_hybrid": selected_group_id in TLS_PQ_GROUP_IDS,
    }


def _probe_raw_tls13_pqc(
    host: str, port: int, timeout: float, groups: list[int] | None = None
) -> dict[str, Any]:
    """Send an RFC 8446 empty-key_share TLS 1.3 ClientHello and parse ServerHello/HRR."""
    ch = build_tls13_pqc_client_hello(host, groups=groups)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(ch)
        hdr = b""
        while len(hdr) < 5:
            chunk = sock.recv(5 - len(hdr))
            if not chunk:
                return {"error": "EOF reading TLS record header"}
            hdr += chunk
        rtype, _ver, rlen = struct.unpack(">BHH", hdr)
        payload = b""
        while len(payload) < rlen:
            chunk = sock.recv(rlen - len(payload))
            if not chunk:
                break
            payload += chunk
        if rtype == 21:
            return parse_tls_alert(payload)
        if rtype != 22:
            return {"error": f"Unexpected TLS record type {rtype}"}
        return parse_tls_server_hello(payload)


def classify_tls_posture(probe_result: dict[str, Any]) -> str:
    """Classify a probed TLS endpoint's PQC migration posture."""
    raw = probe_result.get("raw_pqc_probe") or {}
    proto = str(probe_result.get("protocol") or "")
    if probe_result.get("server_supports_pqc_hybrid"):
        return "PQC_HYBRID_READY"
    if proto == "TLSv1.2":
        return "TLS12_LEGACY_ONLY"
    if proto == "TLSv1.3" and raw.get("tls_alert"):
        return "PQC_CLIENTHELLO_INTOLERANT"
    if proto == "TLSv1.3":
        return "TLS13_CLASSICAL_ONLY"
    return "UNKNOWN"


def parse_x509_text(x509_output: str) -> dict[str, Any]:
    """Parse `openssl x509 -noout -dates -text` output for PKI agility & algorithms."""
    nb = re.search(r"notBefore=(.+)", x509_output)
    na = re.search(r"notAfter=(.+)", x509_output)
    sig = re.search(r"Signature Algorithm:\s*(\S+)", x509_output)
    pk = re.search(r"Public Key Algorithm:\s*(\S+)", x509_output)
    bits = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", x509_output)
    curve = re.search(r"ASN1 OID:\s*(\S+)", x509_output)

    validity_days: float | None = None
    if nb and na:
        fmt = "%b %d %H:%M:%S %Y %Z"
        try:
            d1 = datetime.strptime(" ".join(nb.group(1).split()), fmt)
            d2 = datetime.strptime(" ".join(na.group(1).split()), fmt)
            validity_days = round((d2 - d1).total_seconds() / 86400.0, 1)
        except ValueError:
            validity_days = None

    if validity_days is None:
        agility = "UNKNOWN"
    elif validity_days <= 95.0:
        agility = "HIGH_AUTOMATED_<=90D"
    elif validity_days <= 205.0:
        agility = "MODERATE_<=200D"
    else:
        agility = "LEGACY_>200D"

    return {
        "pubkey_alg": pk.group(1) if pk else None,
        "pubkey_bits": int(bits.group(1)) if bits else None,
        "curve": curve.group(1) if curve else None,
        "sig_alg": sig.group(1) if sig else None,
        "not_before": nb.group(1).strip() if nb else None,
        "not_after": na.group(1).strip() if na else None,
        "validity_days": validity_days,
        "pki_agility": agility,
    }


def _extract_x509_from_sclient(sclient_stdout: str, timeout: float = 3.0) -> dict[str, Any] | None:
    """Extract leaf certificate metadata from `openssl s_client` stdout."""
    if "-----BEGIN CERTIFICATE-----" not in sclient_stdout:
        return None
    try:
        proc = subprocess.run(
            ["openssl", "x509", "-noout", "-dates", "-text"],
            input=sclient_stdout,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            return None
        return parse_x509_text(proc.stdout)
    except (OSError, subprocess.TimeoutExpired):
        return None


def probe_tls_pq_matrix(host: str, port: int = 443, timeout: float = 2.5) -> dict[str, bool]:
    """Probe acceptance of each standard PQ TLS 1.3 group individually (sequential to avoid burst limits)."""
    out: dict[str, bool] = {}
    for gid, name in PQ_MATRIX_GROUPS:
        hex_id = f"0x{gid:04x}"
        try:
            res = _probe_raw_tls13_pqc(host, port, timeout, groups=[gid])
            out[name] = res.get("selected_group_id") == hex_id
        except OSError:
            out[name] = False
    return out


def probe_tls_endpoint(host: str, port: int = 443, timeout: float = 6.0) -> dict[str, Any]:
    """Probe a live TLS endpoint for server-side PQC hybrid support, client stack, and leaf cert agility."""
    result: dict[str, Any] = {
        "host": host,
        "port": port,
        "server_supports_pqc_hybrid": False,
        "local_openssl_negotiated_pqc": False,
    }
    try:
        raw_probe = _probe_raw_tls13_pqc(host, port, timeout)
        result["raw_pqc_probe"] = raw_probe
        result["server_supports_pqc_hybrid"] = bool(raw_probe.get("server_supports_pqc_hybrid"))
    except OSError as exc:
        result["raw_pqc_probe"] = {"error": str(exc)}

    pq_groups = probe_tls_pq_matrix(host, port, timeout=min(timeout, 2.5))
    result["pq_groups"] = pq_groups
    if any(pq_groups.values()):
        result["server_supports_pqc_hybrid"] = True

    try:
        proc = subprocess.run(
            [
                "openssl",
                "s_client",
                "-connect",
                f"{host}:{port}",
                "-servername",
                host,
            ],
            input="",
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        combined = proc.stdout + "\n" + proc.stderr
        for label, pat in (
            ("protocol", r"Protocol\s*:\s*(\S+)"),
            ("cipher", r"Cipher\s*:\s*(\S+)"),
            ("server_temp_key", r"Server Temp Key:\s*(.+)"),
            ("peer_sig_type", r"Peer signature type:\s*(\S+)"),
            ("peer_signing_digest", r"Peer signing digest:\s*(\S+)"),
        ):
            m = re.search(pat, combined)
            if m:
                result[label] = m.group(1).strip()
        cert_info = _extract_x509_from_sclient(proc.stdout)
        if cert_info:
            result["leaf_cert"] = cert_info
        temp_key = result.get("server_temp_key", "")
        result["local_openssl_negotiated_pqc"] = bool(
            re.search(r"MLKEM|Kyber|X25519MLKEM768", temp_key, re.IGNORECASE)
        )
        result["method"] = "raw_tls13_plus_openssl"
        if "protocol" in result:
            result["posture"] = classify_tls_posture(result)
            return result
    except (OSError, subprocess.TimeoutExpired):
        pass

    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            result["protocol"] = ssock.version()
            cipher = ssock.cipher()
            result["cipher"] = cipher[0] if cipher else None
            result["method"] = "raw_tls13_plus_python_ssl"
    result["posture"] = classify_tls_posture(result)
    return result


def parse_ssh_kexinit(payload: bytes) -> dict[str, Any]:
    """Parse an unencrypted SSH_MSG_KEXINIT (type 20) payload for PQC KEX & host keys."""
    if not payload or payload[0] != 20:
        return {"error": f"Expected SSH_MSG_KEXINIT (20), got {payload[0] if payload else None}"}
    pos = 17  # msg_type (1) + cookie (16)
    name_lists: list[list[str]] = []
    for _ in range(10):
        if pos + 4 > len(payload):
            return {"error": "Truncated SSH_MSG_KEXINIT name-list"}
        nlen = struct.unpack(">I", payload[pos : pos + 4])[0]
        pos += 4
        if pos + nlen > len(payload):
            return {"error": "Truncated SSH_MSG_KEXINIT data"}
        raw = payload[pos : pos + nlen].decode("ascii", errors="replace")
        name_lists.append(raw.split(",") if raw else [])
        pos += nlen

    kex = name_lists[0]
    host_keys = name_lists[1]
    mlkem_kex = [k for k in kex if "mlkem" in k.lower()]
    sntrup_kex = [k for k in kex if "sntrup" in k.lower()]
    pqc_kex = mlkem_kex + [k for k in sntrup_kex if k not in mlkem_kex]
    legacy_host_keys = [h for h in host_keys if h in {"ssh-rsa", "ssh-dss"}]

    if mlkem_kex:
        posture = "SSH_MLKEM_HYBRID_READY"
    elif sntrup_kex:
        posture = "SSH_SNTRUP_HYBRID_READY"
    else:
        posture = "SSH_CLASSICAL_ONLY"

    return {
        "posture": posture,
        "pqc_kex": pqc_kex,
        "mlkem_preferred": bool(kex and "mlkem" in kex[0].lower()),
        "kex_algorithms_head": kex[:6],
        "host_key_algorithms": host_keys,
        "legacy_host_keys": legacy_host_keys,
    }


def _connect_single_address(host: str, port: int, timeout: float) -> socket.socket:
    """Resolve host and attempt at most 1 IPv4 (fallback 1 IPv6) TCP connect."""
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"No DNS records for {host}:{port}")
    ipv4 = [i for i in infos if i[0] == socket.AF_INET]
    ipv6 = [i for i in infos if i[0] == socket.AF_INET6]
    chosen = ipv4[0] if ipv4 else (ipv6[0] if ipv6 else infos[0])
    af, socktype, proto, _canon, sa = chosen
    sock = socket.socket(af, socktype, proto)
    try:
        sock.settimeout(timeout)
        sock.connect(sa)
        return sock
    except BaseException:
        sock.close()
        raise


def probe_ssh_endpoint(host: str, port: int = 22, timeout: float = 1.2) -> dict[str, Any]:
    """Probe an SSH-2 endpoint's banner and SSH_MSG_KEXINIT without authenticating."""
    connect_timeout = min(float(timeout), 1.2)
    io_timeout = max(float(timeout), 1.5)
    with _connect_single_address(host, port, timeout=connect_timeout) as sock:
        sock.settimeout(io_timeout)
        buf = b""
        while b"\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                return {"host": host, "port": port, "error": "EOF waiting for SSH banner"}
            buf += chunk
            if len(buf) > 8192:
                return {"host": host, "port": port, "error": "Oversized SSH banner"}
        banner_end = buf.index(b"\n") + 1
        banner = buf[:banner_end].decode("utf-8", errors="replace").strip()
        rem = buf[banner_end:]
        sock.sendall(b"SSH-2.0-FlintPqcAudit_0.1\r\n")
        while len(rem) < 5:
            chunk = sock.recv(4096)
            if not chunk:
                return {"host": host, "port": port, "banner": banner, "error": "EOF reading SSH packet header"}
            rem += chunk
        pkt_len, pad_len = struct.unpack(">IB", rem[:5])
        if pkt_len > 65536 or pkt_len < 2:
            return {"host": host, "port": port, "banner": banner, "error": f"Invalid SSH packet length {pkt_len}"}
        while len(rem) < 4 + pkt_len:
            chunk = sock.recv(4096)
            if not chunk:
                return {"host": host, "port": port, "banner": banner, "error": "EOF reading SSH_MSG_KEXINIT"}
            rem += chunk
        payload = rem[5 : 4 + pkt_len - pad_len]
    parsed = parse_ssh_kexinit(payload)
    return {"host": host, "port": port, "banner": banner, **parsed}


probe_ssh_kex = probe_ssh_endpoint


def synthesize_host_verdict(tls_res: dict[str, Any], ssh_res: dict[str, Any]) -> dict[str, Any]:
    """Synthesize a unified multi-protocol PQC posture across HTTPS (:443) and SSH (:22)."""
    https_pqc = bool(tls_res.get("server_supports_pqc_hybrid"))
    ssh_open = "posture" in ssh_res and not ssh_res.get("error")
    ssh_pqc = ssh_open and ssh_res.get("posture") in {
        "SSH_MLKEM_HYBRID_READY",
        "SSH_SNTRUP_HYBRID_READY",
    }

    inversion_note = None
    if ssh_open and https_pqc and ssh_pqc:
        verdict = "DUAL_PQC_READY"
    elif ssh_open and (https_pqc != ssh_pqc):
        verdict = "PROTOCOL_INVERSION"
        if ssh_pqc and not https_pqc:
            inversion_note = "SSH supports hybrid PQC KEX, while HTTPS (:443) remains classical."
        else:
            inversion_note = "HTTPS supports hybrid PQC KEM, while SSH (:22) remains classical."
    elif (not ssh_open) and https_pqc:
        verdict = "HTTPS_ONLY_PQC_READY"
    else:
        verdict = "CLASSICAL_EXPOSED"

    return {
        "surface_verdict": verdict,
        "https_pqc_ready": https_pqc,
        "ssh_reachable": ssh_open,
        "ssh_pqc_ready": ssh_pqc,
        "inversion_note": inversion_note,
    }


def audit_host_surface(
    host: str, tls_port: int = 443, ssh_port: int = 22, timeout: float = 4.0
) -> dict[str, Any]:
    """Audit both HTTPS (TLS + leaf cert agility) and SSH PQC posture in parallel."""
    def _run_tls() -> dict[str, Any]:
        try:
            return probe_tls_endpoint(host, tls_port, timeout=timeout)
        except Exception as exc:  # noqa: BLE001
            return {"host": host, "port": tls_port, "error": f"{type(exc).__name__}: {exc}"}

    def _run_ssh() -> dict[str, Any]:
        try:
            return probe_ssh_endpoint(host, ssh_port, timeout=min(timeout, 1.2))
        except Exception as exc:  # noqa: BLE001
            return {
                "host": host,
                "port": ssh_port,
                "reachable": False,
                "error": f"{type(exc).__name__}: {exc}",
            }

    with ThreadPoolExecutor(max_workers=2) as pool:
        tls_fut = pool.submit(_run_tls)
        ssh_fut = pool.submit(_run_ssh)
        tls_res = tls_fut.result()
        ssh_res = ssh_fut.result()

    return {
        "host": host,
        "verdict": synthesize_host_verdict(tls_res, ssh_res),
        "https": tls_res,
        "ssh": ssh_res,
    }


REMEDIATION_PLAYBOOK: dict[str, dict[str, str]] = {
    "HNDL-ECDH-X25519": {
        "priority": "P0 (Immediate — HNDL exposure)",
        "action": "Upgrade key exchange from standalone X25519/ECDH to hybrid X25519MLKEM768 (FIPS 203).",
        "recipe": (
            "Rust: use `rustls` >=0.23.22 with `aws-lc-rs` crypto provider (`X25519MLKEM768` enabled by default). "
            "Go: Go >=1.24 `crypto/tls` enables `X25519MLKEM768` by default. "
            "OpenSSL/Nginx: upgrade from OpenSSL 3.0.x to OpenSSL 3.5+ (or load `oqs-provider`) and set `ssl_ecdh_curve X25519MLKEM768:X25519;`."
        ),
    },
    "HNDL-RSA-ENCRYPT": {
        "priority": "P0 (Immediate — HNDL exposure)",
        "action": "Replace RSA-OAEP/PKCS1v15 key transport with ML-KEM-768 / ML-KEM-1024.",
        "recipe": "Use hybrid KEM (`X25519MLKEM768` or `ML-KEM-768` + HKDF-SHA256) for enveloping data encryption keys.",
    },
    "ECC-NIST-P256-384": {
        "priority": "P1 (High — H1 2027 NSA/CISA & browser schedule)",
        "action": "Inventory P-256/P-384 keys and migrate signing to ML-DSA-65 (FIPS 204); migrate ECDH to X25519MLKEM768.",
        "recipe": "For JWTs (`ES256`/`ES384`), shorten token TTLs immediately and prepare dual-verification for FIPS 204 `ML-DSA-65`.",
    },
    "ECC-EDWARDS": {
        "priority": "P1 (High — Authentication/Identity signing)",
        "action": "Plan hybrid or dual-signature transition from Ed25519/Ed448 to ML-DSA-44 / ML-DSA-65.",
        "recipe": "Rust: pair `ed25519-dalek` with `fips204` (`ml_dsa_44`/`ml_dsa_65`). Python: pair `cryptography` with `liboqs-python` / `pqcrypto`.",
    },
    "ECC-SECP256K1": {
        "priority": "P2 (Architectural — Consensus-bound)",
        "action": "Avoid unnecessary `secp256k1` reuse in app-layer auth; track chain-level PQC address upgrades.",
        "recipe": "Never reuse public keys on-chain; monitor P2MR / ML-DSA-65 / Falcon-512 protocol proposals.",
    },
    "RSA-SIGN-OR-KEYGEN": {
        "priority": "P1 (High — Legacy RSA)",
        "action": "Migrate RSA keygen & RS256/PS256 signing to ML-DSA-65 (or ECDSA P-384 transitional + ML-DSA).",
        "recipe": "Rotate SSH `ssh-rsa` keys out; ensure TLS 1.3 leaf certs stay within 47-day/200-day CA limits ahead of PQC root rollouts.",
    },
}


def build_remediation_plan(summary: dict[str, Any]) -> dict[str, Any]:
    """Generate a prioritized, stack-specific PQC migration plan from scan summary."""
    by_rule = summary.get("by_rule_prod") or {}
    steps: list[dict[str, Any]] = []
    for rule_id, count in by_rule.items():
        pb = REMEDIATION_PLAYBOOK.get(rule_id)
        if not pb:
            continue
        affected_files = sorted(
            {
                f["file"]
                for f in summary.get("findings", [])
                if f.get("rule_id") == rule_id and f.get("role") in {"production", "pem_artifact"}
            }
        )
        steps.append(
            {
                "rule_id": rule_id,
                "count": count,
                "priority": pb["priority"],
                "action": pb["action"],
                "recipe": pb["recipe"],
                "affected_files": affected_files,
            }
        )

    dep_upgrades: list[dict[str, Any]] = []
    for m in summary.get("manifests") or []:
        for pkg, advice in (m.get("legacy_crypto_deps") or {}).items():
            dep_upgrades.append({"manifest": m["manifest"], "package": pkg, "advice": advice})

    return {
        "root": summary["root"],
        "readiness_grade": summary["readiness_grade"],
        "hndl_critical_findings": summary["hndl_critical_findings"],
        "steps": steps,
        "dependency_upgrades": dep_upgrades,
    }


def format_remediation_markdown(plan: dict[str, Any]) -> str:
    """Format a remediation plan as concise markdown."""
    lines = [
        f"# PQC Migration Playbook: `{Path(plan['root']).name}`",
        "",
        f"- **Current Grade**: `{plan['readiness_grade']}` (HNDL Critical: {plan['hndl_critical_findings']})",
        "",
    ]
    if not plan["steps"] and not plan["dependency_upgrades"]:
        lines.append("No classical asymmetric production exposures detected.")
        return "\n".join(lines)
    if plan["steps"]:
        lines.append("## Prioritized Code & Artifact Actions")
        for s in plan["steps"]:
            lines.append(f"### [{s['priority']}] `{s['rule_id']}` ({s['count']} hits)")
            lines.append(f"- **Action**: {s['action']}")
            lines.append(f"- **Recipe**: {s['recipe']}")
            lines.append(f"- **Files**: {', '.join(f'`{p}`' for p in s['affected_files'][:8])}")
            lines.append("")
    if plan["dependency_upgrades"]:
        lines.append("## Dependency Upgrades")
        for d in plan["dependency_upgrades"]:
            lines.append(f"- `{d['manifest']}` -> `{d['package']}`: {d['advice']}")
        lines.append("")
    return "\n".join(lines)


def generate_tls_config_patch(content: str, path_str: str = "nginx.conf") -> tuple[str, list[str]]:
    """Generate a hybrid-PQC & TLS 1.3 hardened version of an Nginx/OpenSSL TLS config."""
    changes: list[str] = []
    updated_lines: list[str] = []
    has_ecdh_curve = False
    proto_line_idx: int | None = None

    for line in content.splitlines():
        m_proto = re.match(r"^(\s*ssl_protocols\s+)([^;]+)(;.*)$", line)
        if m_proto:
            indent, protos_str, tail = m_proto.groups()
            protos = [p for p in protos_str.split() if p not in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}]
            if "TLSv1.3" not in protos:
                protos.append("TLSv1.3")
            new_line = f"{indent}{' '.join(protos)}{tail}"
            if new_line != line:
                changes.append("Upgraded ssl_protocols to disable TLS<=1.1 and enable TLSv1.3")
            proto_line_idx = len(updated_lines)
            updated_lines.append(new_line)
            continue

        m_curve = re.match(r"^(\s*ssl_ecdh_curve\s+)([^;]+)(;.*)$", line)
        if m_curve:
            has_ecdh_curve = True
            indent, curves_str, tail = m_curve.groups()
            if "X25519MLKEM768" not in curves_str:
                new_line = f"{indent}X25519MLKEM768:X25519:prime256v1{tail}"
                changes.append("Updated ssl_ecdh_curve to prioritize X25519MLKEM768")
                updated_lines.append(new_line)
                continue

        updated_lines.append(line)

    if not has_ecdh_curve and proto_line_idx is not None:
        m_indent = re.match(r"^(\s*)", updated_lines[proto_line_idx])
        indent = m_indent.group(1) if m_indent else ""
        updated_lines.insert(
            proto_line_idx + 1,
            f"{indent}ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
        )
        changes.append("Inserted ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1")

    trailing_nl = "\n" if content.endswith("\n") else ""
    return "\n".join(updated_lines) + trailing_nl, changes


def parse_openssl_version_tuple(version_str: str) -> tuple[int, int, int] | None:
    """Extract (major, minor, patch) from an OpenSSL version string."""
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", version_str)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def check_local_runtimes() -> dict[str, Any]:
    """Audit local system OpenSSL, Python ssl/cryptography, and Node.js PQC readiness."""
    report: dict[str, Any] = {}

    try:
        p = subprocess.run(["openssl", "version"], capture_output=True, text=True, timeout=3, check=False)
        ossl_ver = (p.stdout or p.stderr).strip()
        parsed_v = parse_openssl_version_tuple(ossl_ver)
        report["system_openssl"] = {
            "version": ossl_ver,
            "supports_mlkem_native": bool(parsed_v and parsed_v >= (3, 5, 0)),
        }
    except OSError:
        report["system_openssl"] = {"installed": False}

    py_ssl_ver = ssl.OPENSSL_VERSION
    py_v = parse_openssl_version_tuple(py_ssl_ver)
    crypto_ver = None
    try:
        import importlib.metadata

        crypto_ver = importlib.metadata.version("cryptography")
    except Exception:  # noqa: BLE001
        crypto_ver = None
    report["python"] = {
        "version": sys.version.split()[0],
        "ssl_openssl_version": py_ssl_ver,
        "supports_mlkem_native_tls": bool(py_v and py_v >= (3, 5, 0)),
        "cryptography_pkg": crypto_ver,
    }

    try:
        node_script = (
            "const c=require('crypto'), tls=require('tls');"
            "let tlsPqc=false;"
            "try{ const ctx=tls.createSecureContext({ecdhCurve:'X25519MLKEM768'}); tlsPqc=!!ctx; }catch(e){}"
            "let mlkemKeygen=false;"
            "try{ c.generateKeyPairSync('ml-kem-768'); mlkemKeygen=true; }catch(e){}"
            "console.log(JSON.stringify({node:process.version, openssl:process.versions.openssl, tls_x25519mlkem768:tlsPqc, crypto_mlkem_keygen:mlkemKeygen}));"
        )
        p = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, timeout=4, check=False)
        if p.returncode == 0 and p.stdout.strip():
            report["node"] = json.loads(p.stdout.strip())
        else:
            report["node"] = {"installed": True, "error": p.stderr.strip()}
    except OSError:
        report["node"] = {"installed": False}

    return report


def summarize_latencies(samples_ms: list[float]) -> dict[str, Any]:
    """Compute min, p50, mean, p90, and max latency summary in milliseconds."""
    if not samples_ms:
        return {"n": 0}
    ordered = sorted(samples_ms)
    n = len(ordered)
    p50 = ordered[n // 2] if n % 2 == 1 else (ordered[n // 2 - 1] + ordered[n // 2]) / 2.0
    p90_idx = min(n - 1, int(n * 0.9))
    return {
        "n": n,
        "min_ms": round(ordered[0], 2),
        "p50_ms": round(p50, 2),
        "mean_ms": round(sum(ordered) / n, 2),
        "p90_ms": round(ordered[p90_idx], 2),
        "max_ms": round(ordered[-1], 2),
    }


def benchmark_tls_handshake(host: str, port: int = 443, runs: int = 8) -> dict[str, Any]:
    """Benchmark classical X25519 vs hybrid X25519MLKEM768 TLS handshakes via Node/OpenSSL 3.5+."""
    rt = check_local_runtimes()
    node_info = rt.get("node") or {}
    if not node_info.get("tls_x25519mlkem768"):
        return {
            "host": host,
            "port": port,
            "error": "No local TLS runtime with X25519MLKEM768 available for live A/B handshake benchmark.",
            "runtimes": rt,
        }

    js = (
        "const tls=require('tls');"
        "const host=process.argv[1], port=Number(process.argv[2]), runs=Number(process.argv[3]);"
        "function one(curve){return new Promise(r=>{"
        "const t0=process.hrtime.bigint();"
        "const s=tls.connect(port,host,{servername:host,ecdhCurve:curve},()=>{const ms=Number(process.hrtime.bigint()-t0)/1e6;s.end();r({ok:true,ms});});"
        "s.on('error',e=>r({ok:false,err:e.message}));"
        "s.setTimeout(5000,()=>{s.destroy();r({ok:false,err:'timeout'});});"
        "});}"
        "(async()=>{"
        "await one('X25519');"
        "const out={X25519:[],X25519MLKEM768:[],errors:[]};"
        "for(let i=0;i<runs;i++){"
        "const a=await one('X25519'); if(a.ok) out.X25519.push(a.ms); else out.errors.push('X25519:'+a.err);"
        "const b=await one('X25519MLKEM768'); if(b.ok) out.X25519MLKEM768.push(b.ms); else out.errors.push('MLKEM:'+b.err);"
        "}"
        "console.log(JSON.stringify(out));"
        "})();"
    )
    proc = subprocess.run(
        ["node", "-e", js, host, str(port), str(runs)],
        capture_output=True,
        text=True,
        timeout=max(15, runs * 3),
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return {"host": host, "port": port, "error": proc.stderr.strip() or "Node benchmark failed"}
    raw = json.loads(proc.stdout.strip())
    s_classic = summarize_latencies(raw.get("X25519") or [])
    s_pqc = summarize_latencies(raw.get("X25519MLKEM768") or [])
    delta_p50 = (
        round(s_pqc["p50_ms"] - s_classic["p50_ms"], 2)
        if s_classic.get("n") and s_pqc.get("n")
        else None
    )
    return {
        "host": host,
        "port": port,
        "runs": runs,
        "X25519": s_classic,
        "X25519MLKEM768": s_pqc,
        "delta_p50_ms": delta_p50,
        "errors": raw.get("errors") or [],
    }


def format_scan_markdown(summary: dict[str, Any], top_n: int = 12) -> str:
    """Format scan output as a concise markdown readiness report."""
    lines = [
        f"# PQC Readiness Audit: `{Path(summary['root']).name}`",
        "",
        f"- **Readiness Grade**: `{summary['readiness_grade']}`",
        f"- **Files Scanned**: {summary['files_scanned']}",
        f"- **Prod Classical Findings**: {summary['prod_classical_findings']} (HNDL Critical: {summary['hndl_critical_findings']})",
        f"- **PQC Positive Signals**: {summary['pqc_positive_signals']}",
        "",
    ]
    if summary["by_rule_prod"]:
        lines.append("## Exposure Breakdown (Production & PEM Artifacts)")
        for rule_id, cnt in summary["by_rule_prod"].items():
            lines.append(f"- `{rule_id}`: {cnt}")
        lines.append("")

    if summary["manifests"]:
        lines.append("## Dependency Manifests")
        for m in summary["manifests"]:
            lines.append(f"- `{m['manifest']}`: legacy={list(m['legacy_crypto_deps'].keys())} | pqc={m['pqc_crypto_deps']}")
        lines.append("")

    prod_items = [
        f for f in summary["findings"] if f["role"] in {"production", "pem_artifact"} and f["severity"] != "INFO"
    ]
    if prod_items:
        lines.append(f"## Top {min(top_n, len(prod_items))} Findings")
        for f in prod_items[:top_n]:
            lines.append(
                f"- **[{f['severity']}]** `{f['file']}:{f['line']}` (`{f['match']}`) -> Migrate to: `{f['target_pqc']}`"
            )
        lines.append("")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqc_audit.py",
        description="Automated ECC/RSA-to-PQC migration readiness scanner and TLS prober",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a codebase directory for classical crypto exposure")
    p_scan.add_argument("path", type=Path, help="Repository or directory to scan")
    p_scan.add_argument("--json", action="store_true", help="Emit JSON output")
    p_scan.add_argument("--include-tests", action="store_true", help="Include test and docs files")
    p_scan.add_argument("--top", type=int, default=12, help="Max findings to display in markdown")
    p_scan.add_argument("--out", type=Path, default=None, help="Write output to file")

    p_tls = sub.add_parser("probe-tls", help="Probe a live TLS endpoint for hybrid PQC negotiation")
    p_tls.add_argument("target", help="host or host:port")

    p_cen = sub.add_parser("census", help="Probe multiple TLS endpoints and summarize PQC posture")
    p_cen.add_argument("targets", nargs="+", help="List of host or host:port targets")
    p_cen.add_argument("--json", action="store_true", help="Emit JSON output")
    p_cen.add_argument("--out", type=Path, default=None, help="Write output to file")

    p_rem = sub.add_parser("remediate", help="Generate prioritized PQC migration playbook for a repo")
    p_rem.add_argument("path", type=Path, help="Repository or directory to analyze")
    p_rem.add_argument("--json", action="store_true", help="Emit JSON output")
    p_rem.add_argument("--include-tests", action="store_true", help="Include test and docs files")

    p_patch = sub.add_parser("patch-config", help="Generate (and optionally apply) a hybrid-PQC TLS config patch")
    p_patch.add_argument("file", type=Path, help="Nginx/TLS config file to patch")
    p_patch.add_argument("--apply", action="store_true", help="Write changes in-place (default: dry-run unified diff)")

    sub.add_parser("runtime-check", help="Audit local OpenSSL, Python, and Node.js PQC readiness")

    p_bench = sub.add_parser("bench-tls", help="Benchmark X25519 vs X25519MLKEM768 handshake latency")
    p_bench.add_argument("target", help="host or host:port")
    p_bench.add_argument("--runs", type=int, default=8, help="Paired handshakes per curve")

    p_ssh = sub.add_parser("probe-ssh", help="Probe an SSH endpoint for ML-KEM / sntrup761 PQC key exchange")
    p_ssh.add_argument("target", help="host or host:port (default port 22)")

    p_host = sub.add_parser("audit-host", help="Unified HTTPS + leaf-cert + SSH PQC audit for a host")
    p_host.add_argument("host", help="Target hostname")
    p_host.add_argument("--tls-port", type=int, default=443)
    p_host.add_argument("--ssh-port", type=int, default=22)
    p_host.add_argument("--json", action="store_true", help="Force raw JSON output (default JSON)")

    p_gate = sub.add_parser(
        "ci-gate",
        help="CI/CD post-quantum TLS, SSH, cert expiry, and HNDL regression gate",
    )
    p_gate.add_argument("--hosts", default="", help="Whitespace/comma/newline-separated host or host:port targets")
    p_gate.add_argument("--scan-path", type=Path, default=None, help="Optional repo path for static HNDL scan")
    p_gate.add_argument("--require-https-pqc", action="store_true", default=True, help="Fail if HTTPS lacks hybrid PQC")
    p_gate.add_argument("--allow-classical-https", action="store_true", help="Do not fail on classical-only HTTPS")
    p_gate.add_argument("--require-cnsa2", action="store_true", help="Fail if HTTPS lacks SecP384r1MLKEM1024 (0x11ed)")
    p_gate.add_argument("--fail-on-inversion", action="store_true", help="Fail if host exhibits PROTOCOL_INVERSION")
    p_gate.add_argument("--check-ssh", action="store_true", help="Probe SSH :22 KEXINIT for each host")
    p_gate.add_argument("--min-cert-days", type=int, default=7, help="Minimum leaf cert days remaining (0 disables)")
    p_gate.add_argument("--max-hndl", type=int, default=-1, help="Max HNDL critical findings (-1 disables)")
    p_gate.add_argument("--github-summary", action="store_true", help="Append markdown report to $GITHUB_STEP_SUMMARY")
    p_gate.add_argument("--json", action="store_true", help="Emit JSON output")
    p_gate.add_argument("--out", type=Path, default=None, help="Write report output to file")
    return parser


def parse_host_targets(raw: str) -> list[tuple[str, int]]:
    """Parse whitespace-, comma-, or newline-separated host[:port] targets."""
    targets: list[tuple[str, int]] = []
    for token in re.split(r"[\s,;]+", raw.strip()):
        if not token:
            continue
        if ":" in token and not token.startswith("["):
            host, port_s = token.rsplit(":", 1)
            port = int(port_s)
        else:
            host, port = token, 443
        targets.append((host.strip(), port))
    return targets


def _extract_supported_pqc_groups(tls_res: dict[str, Any]) -> list[str]:
    """Return sorted list of supported PQ TLS 1.3 group names from a probe result."""
    raw_probe = tls_res.get("raw_pqc_probe") or {}
    if isinstance(raw_probe.get("supported_pqc_groups"), list):
        return [str(g) for g in raw_probe["supported_pqc_groups"]]
    pq_map = tls_res.get("pq_groups") or {}
    if isinstance(pq_map, dict):
        return [str(name) for name, ok in pq_map.items() if ok]
    sel = raw_probe.get("selected_group")
    return [str(sel)] if (sel and tls_res.get("server_supports_pqc_hybrid")) else []


def _extract_cert_days_remaining(leaf_cert: dict[str, Any] | None) -> float | None:
    """Return leaf cert days remaining from explicit field or OpenSSL not_after timestamp."""
    if not leaf_cert:
        return None
    if isinstance(leaf_cert.get("days_remaining"), (int, float)):
        return float(leaf_cert["days_remaining"])
    not_after = leaf_cert.get("not_after")
    if not not_after:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
        try:
            dt = datetime.strptime(str(not_after).strip(), fmt)
            from datetime import timezone

            dt_utc = dt.replace(tzinfo=timezone.utc)
            now_utc = datetime.now(timezone.utc)
            return round((dt_utc - now_utc).total_seconds() / 86400.0, 1)
        except ValueError:
            continue
    return None


def run_ci_gate(
    *,
    hosts: list[str] | str,
    scan_path: Path | None = None,
    require_https_pqc: bool = True,
    require_cnsa2: bool = False,
    fail_on_inversion: bool = False,
    check_ssh: bool = False,
    min_cert_days: int = 7,
    max_hndl: int = -1,
    probe_tls_fn: Any = probe_tls_endpoint,
    probe_ssh_fn: Any = probe_ssh_endpoint,
) -> dict[str, Any]:
    """Run CI/CD post-quantum regression gate across hosts and optional repo path."""
    host_targets = parse_host_targets(hosts) if isinstance(hosts, str) else [
        (h.rsplit(":", 1)[0], int(h.rsplit(":", 1)[1])) if ":" in h else (h, 443)
        for h in hosts
        if h and str(h).strip()
    ]
    rows: list[dict[str, Any]] = []
    failures: list[str] = []

    for host, tls_port in host_targets:
        label = host if tls_port == 443 else f"{host}:{tls_port}"
        try:
            tls_res = probe_tls_fn(host, tls_port)
        except Exception as exc:  # noqa: BLE001
            tls_res = {"host": host, "port": tls_port, "error": f"{type(exc).__name__}: {exc}"}

        ssh_res: dict[str, Any] = {}
        verdict: dict[str, Any] = {}
        if check_ssh or fail_on_inversion:
            try:
                ssh_res = probe_ssh_fn(host, 22)
            except Exception as exc:  # noqa: BLE001
                ssh_res = {"host": host, "port": 22, "reachable": False, "error": f"{type(exc).__name__}: {exc}"}
            verdict = synthesize_host_verdict(tls_res, ssh_res)

        host_failures: list[str] = []
        if tls_res.get("error"):
            host_failures.append(f"{label}: TLS probe error ({tls_res['error']})")
        else:
            supported_groups = _extract_supported_pqc_groups(tls_res)
            preferred_group = (tls_res.get("raw_pqc_probe") or {}).get("selected_group") or tls_res.get("server_temp_key") or "-"
            https_pqc = bool(tls_res.get("server_supports_pqc_hybrid"))
            posture = tls_res.get("posture") or ("PQC_HYBRID_READY" if https_pqc else "CLASSICAL_ONLY")
            cert_days = _extract_cert_days_remaining(tls_res.get("leaf_cert"))

            if require_https_pqc and not https_pqc:
                host_failures.append(f"{label}: HTTPS lacks hybrid PQC key exchange (posture={posture})")
            if require_cnsa2 and "SecP384r1MLKEM1024" not in supported_groups:
                host_failures.append(f"{label}: HTTPS lacks CNSA 2.0 SecP384r1MLKEM1024 (0x11ed)")
            if fail_on_inversion and verdict.get("surface_verdict") == "PROTOCOL_INVERSION":
                host_failures.append(f"{label}: PROTOCOL_INVERSION ({verdict.get('inversion_note')})")
            if min_cert_days > 0 and isinstance(cert_days, (int, float)) and cert_days < min_cert_days:
                host_failures.append(f"{label}: leaf certificate expires in {cert_days}d (< {min_cert_days}d)")

            ssh_status = ssh_res.get("posture") if (check_ssh or fail_on_inversion) and not ssh_res.get("error") else ("unreachable" if (check_ssh or fail_on_inversion) else "skipped")
            rows.append(
                {
                    "host": label,
                    "https_pqc": https_pqc,
                    "preferred_group": preferred_group,
                    "supported_pqc_groups": supported_groups,
                    "ssh_status": ssh_status,
                    "surface_verdict": verdict.get("surface_verdict") or ("HTTPS_PQC" if https_pqc else "CLASSICAL"),
                    "cert_days_remaining": cert_days,
                    "passed": len(host_failures) == 0,
                    "failures": host_failures,
                }
            )
            failures.extend(host_failures)
            continue

        rows.append(
            {
                "host": label,
                "https_pqc": False,
                "preferred_group": "-",
                "supported_pqc_groups": [],
                "ssh_status": ssh_res.get("posture") or ("unreachable" if (check_ssh or fail_on_inversion) else "skipped"),
                "surface_verdict": "PROBE_ERROR",
                "cert_days_remaining": None,
                "passed": False,
                "failures": host_failures,
            }
        )
        failures.extend(host_failures)

    repo_scan: dict[str, Any] | None = None
    if scan_path is not None:
        summary = scan_repository(scan_path)
        hndl = int(summary.get("hndl_critical_findings", 0))
        repo_passed = (max_hndl < 0) or (hndl <= max_hndl)
        repo_scan = {
            "path": str(scan_path),
            "readiness_grade": summary.get("readiness_grade"),
            "hndl_critical_findings": hndl,
            "max_hndl": max_hndl,
            "passed": repo_passed,
        }
        if not repo_passed:
            failures.append(f"repo({scan_path}): {hndl} HNDL critical findings (> max_hndl={max_hndl})")

    return {
        "passed": len(failures) == 0,
        "hosts": rows,
        "repo_scan": repo_scan,
        "failures": failures,
    }


def format_ci_gate_markdown(result: dict[str, Any]) -> str:
    """Format a CI gate result dict as concise GitHub-flavored Markdown."""
    status = "PASS" if result.get("passed") else "FAIL"
    icon = "✅" if result.get("passed") else "❌"
    lines = [f"## {icon} PQC-Radar CI Gate: **{status}**", ""]
    rows = result.get("hosts") or []
    if rows:
        lines.extend(
            [
                "| Host | HTTPS PQC | Preferred Group | All PQ Groups | SSH :22 | Cert Days | Gate |",
                "|---|---:|---|---|---|---:|---:|",
            ]
        )
        for r in rows:
            pqc_txt = "YES" if r["https_pqc"] else "NO"
            groups_txt = ", ".join(r["supported_pqc_groups"]) if r["supported_pqc_groups"] else "-"
            days_txt = f"{r['cert_days_remaining']:.0f}d" if isinstance(r.get("cert_days_remaining"), (int, float)) else "-"
            gate_txt = "PASS" if r["passed"] else "FAIL"
            lines.append(
                f"| `{r['host']}` | {pqc_txt} | `{r['preferred_group']}` | {groups_txt} | `{r['ssh_status']}` | {days_txt} | **{gate_txt}** |"
            )
        lines.append("")

    repo_scan = result.get("repo_scan")
    if repo_scan:
        lines.append(
            f"- **Static Repo Scan** (`{repo_scan['path']}`): Grade `{repo_scan['readiness_grade']}` | "
            f"HNDL Critical: `{repo_scan['hndl_critical_findings']}` (threshold: `{repo_scan['max_hndl']}`) -> "
            f"**{'PASS' if repo_scan['passed'] else 'FAIL'}**"
        )
        lines.append("")

    failures = result.get("failures") or []
    if failures:
        lines.append("### Failures")
        for f in failures:
            lines.append(f"- {f}")
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        summary = scan_repository(args.path, include_tests=args.include_tests)
        output = (
            json.dumps(summary, indent=2, ensure_ascii=False)
            if args.json
            else format_scan_markdown(summary, top_n=args.top)
        )
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(output + "\n", encoding="utf-8")
            print(f"Wrote audit to {args.out}")
        else:
            print(output)
        return 0

    if args.command == "probe-tls":
        if ":" in args.target:
            host, port_s = args.target.rsplit(":", 1)
            port = int(port_s)
        else:
            host, port = args.target, 443
        print(json.dumps(probe_tls_endpoint(host, port), indent=2, ensure_ascii=False))
        return 0

    if args.command == "census":
        rows = []
        for target in args.targets:
            if ":" in target:
                host, port_s = target.rsplit(":", 1)
                port = int(port_s)
            else:
                host, port = target, 443
            try:
                rows.append(probe_tls_endpoint(host, port))
            except Exception as exc:  # noqa: BLE001
                rows.append({"host": host, "port": port, "posture": "ERROR", "error": str(exc)})
        if args.json:
            out_text = json.dumps(rows, indent=2, ensure_ascii=False)
        else:
            lines = ["# TLS PQC Readiness Census", ""]
            for r in rows:
                grp = (r.get("raw_pqc_probe") or {}).get("selected_group") or r.get("server_temp_key") or "-"
                lines.append(
                    f"- `{r['host']}:{r['port']}` -> **{r.get('posture', 'UNKNOWN')}** (proto=`{r.get('protocol', '-')}`, group=`{grp}`)"
                )
            out_text = "\n".join(lines)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(out_text + "\n", encoding="utf-8")
            print(f"Wrote census to {args.out}")
        else:
            print(out_text)
        return 0

    if args.command == "remediate":
        summary = scan_repository(args.path, include_tests=args.include_tests)
        plan = build_remediation_plan(summary)
        print(
            json.dumps(plan, indent=2, ensure_ascii=False)
            if args.json
            else format_remediation_markdown(plan)
        )
        return 0

    if args.command == "patch-config":
        orig = args.file.read_text(encoding="utf-8")
        patched, changes = generate_tls_config_patch(orig, str(args.file))
        if not changes:
            print(f"No PQC/TLS config changes needed for {args.file}")
            return 0
        diff = "".join(
            difflib.unified_diff(
                orig.splitlines(keepends=True),
                patched.splitlines(keepends=True),
                fromfile=f"a/{args.file}",
                tofile=f"b/{args.file}",
            )
        )
        print(diff)
        if args.apply:
            args.file.write_text(patched, encoding="utf-8")
            print(f"Applied {len(changes)} change(s) to {args.file}")
        else:
            print("Dry run only. Pass --apply to write changes.")
        return 0

    if args.command == "runtime-check":
        print(json.dumps(check_local_runtimes(), indent=2, ensure_ascii=False))
        return 0

    if args.command == "bench-tls":
        if ":" in args.target:
            host, port_s = args.target.rsplit(":", 1)
            port = int(port_s)
        else:
            host, port = args.target, 443
        print(json.dumps(benchmark_tls_handshake(host, port, runs=args.runs), indent=2, ensure_ascii=False))
        return 0

    if args.command == "probe-ssh":
        if ":" in args.target:
            host, port_s = args.target.rsplit(":", 1)
            port = int(port_s)
        else:
            host, port = args.target, 22
        print(json.dumps(probe_ssh_endpoint(host, port), indent=2, ensure_ascii=False))
        return 0

    if args.command == "audit-host":
        print(
            json.dumps(
                audit_host_surface(args.host, tls_port=args.tls_port, ssh_port=args.ssh_port),
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    if args.command == "ci-gate":
        require_https_pqc = False if args.allow_classical_https else bool(args.require_https_pqc)
        result = run_ci_gate(
            hosts=args.hosts,
            scan_path=args.scan_path,
            require_https_pqc=require_https_pqc,
            require_cnsa2=args.require_cnsa2,
            fail_on_inversion=args.fail_on_inversion,
            check_ssh=args.check_ssh,
            min_cert_days=args.min_cert_days,
            max_hndl=args.max_hndl,
        )
        md_text = format_ci_gate_markdown(result)
        out_text = json.dumps(result, indent=2, ensure_ascii=False) if args.json else md_text
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(out_text + "\n", encoding="utf-8")
        print(out_text)
        if args.github_summary:
            summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
            if summary_path:
                with Path(summary_path).open("a", encoding="utf-8") as sf:
                    sf.write(md_text + "\n")
        return 0 if result["passed"] else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
