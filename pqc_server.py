#!/usr/bin/env python3
"""Production HTTP server for PQC-Radar (pure Python 3.12 stdlib).

Serves:
  - GET /                    -> web/index.html
  - GET /healthz             -> {"ok": true}
  - GET /api/census          -> data/pqc_top50_census_latest.json
  - GET /api/probe?host=...  -> SSRF-hardened live TLS 1.3 + SSH PQC probe
  - GET /badge/<host>.svg    -> Embeddable shields-style SVG status badge
  - GET /api/stats           -> Aggregated anonymous telemetry counters
  - POST /api/alerts         -> Rate-limited regression alert registration (email / https webhook)
  - POST /api/telemetry      -> Anonymous UI conversion event counter (e.g. ci_copy)
"""

from __future__ import annotations

import argparse
from collections import OrderedDict, deque
import contextlib
from datetime import datetime, timezone
import hashlib
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse
import xml.sax.saxutils as saxutils

import pqc_audit

ROOT = Path(__file__).resolve().parent
DEFAULT_WEB_INDEX = ROOT / "web" / "index.html"
DEFAULT_CENSUS_PATH = ROOT / "data" / "pqc_top50_census_latest.json"
DEFAULT_TELEMETRY_DB = ROOT / "data" / "pqc_telemetry.db"

SELF_PUBLIC_IPS = frozenset({"203.236.144.229", "210.126.232.11"})
SELF_ALLOWLIST_HOSTS = frozenset({"r7ai.xyz", "www.r7ai.xyz", "pqc.r7ai.xyz"})
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
IP_LITERAL_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
BADGE_PATH_RE = re.compile(r"^/badge/([^/]+)\.svg$")

CACHE_TTL_SECONDS = 600.0
PREWARM_TTL_SECONDS = 1800.0
CACHE_MAX_ITEMS = 2048
MAX_CONCURRENT_PROBES = 12
RATE_LIMIT_MAX_REQ = 30
RATE_LIMIT_WINDOW_S = 60.0
ALERT_RATE_LIMIT_MAX_REQ = 15
ALERT_RATE_LIMIT_WINDOW_S = 60.0
TELEMETRY_RATE_LIMIT_MAX_REQ = 60
TELEMETRY_RATE_LIMIT_WINDOW_S = 60.0
MAX_JSON_BODY_BYTES = 4096
ALLOWED_CLIENT_EVENTS = frozenset({"ci_copy", "badge_copy"})


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_day() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def validate_public_hostname(
    raw: str,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> str:
    """Normalize and strictly validate a public multi-label DNS hostname against SSRF."""
    if not isinstance(raw, str):
        raise ValueError("Hostname must be a string.")
    s = raw.strip().lower()
    if not s:
        raise ValueError("Hostname is required.")

    # Strip optional http:// or https:// prefix and path/query/fragment
    if s.startswith("http://") or s.startswith("https://"):
        parsed = urlparse(s)
        if parsed.username or parsed.password or parsed.port is not None:
            raise ValueError("URLs with credentials or explicit ports are not allowed.")
        s = (parsed.hostname or "").strip().lower()
    else:
        if any(ch in s for ch in ("@", ":", "?", "#", "\\", " ", ";", "`", "$", "|", "&")):
            raise ValueError("Invalid characters in hostname.")
        s = s.split("/", 1)[0].strip().lower()

    s = s.rstrip(".")
    if not s or s == "localhost" or s.endswith(".localhost") or s.endswith(".local"):
        raise ValueError("Local hostnames are not allowed.")
    if IP_LITERAL_RE.match(s):
        raise ValueError("Raw IP literals are not allowed; provide a domain name.")
    try:
        ipaddress.ip_address(s)
        raise ValueError("Raw IP literals are not allowed; provide a domain name.")
    except ValueError as exc:
        if "Raw IP literals" in str(exc):
            raise
    if not HOSTNAME_RE.match(s):
        raise ValueError(f"Invalid public hostname: {raw!r}")

    try:
        infos = resolver(s, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for {s}: {exc}") from exc

    if not infos:
        raise ValueError(f"No DNS records found for {s}")

    for info in infos:
        ip_str = str(info[4][0]).split("%", 1)[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if not ip_obj.is_global or (ip_str in SELF_PUBLIC_IPS and s not in SELF_ALLOWLIST_HOSTS):
            raise ValueError(f"Resolved IP {ip_str} for {s} is not permitted.")

    return s


def sanitize_referrer_domain(referer: str | None) -> str:
    if not referer:
        return "direct"
    try:
        host = (urlparse(referer).hostname or "").strip().lower()
        return host[:120] if host else "direct"
    except Exception:
        return "direct"


def validate_alert_contact(raw: Any) -> tuple[str, str]:
    """Validate an alert contact (email or https:// webhook URL, length 3..200) -> (contact, channel)."""
    if not isinstance(raw, str):
        raise ValueError("Contact must be a string.")
    contact = raw.strip()
    if len(contact) < 3 or len(contact) > 200:
        raise ValueError("Contact must be between 3 and 200 characters.")
    if any(ch.isspace() or ord(ch) < 32 for ch in contact):
        raise ValueError("Contact must not contain whitespace or control characters.")

    if contact.lower().startswith("https://"):
        parsed = urlparse(contact)
        if parsed.scheme.lower() != "https" or parsed.username or parsed.password:
            raise ValueError("Webhook URL must be a valid https:// URL without credentials.")
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host or host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
            raise ValueError("Webhook URL must target a public hostname.")
        if IP_LITERAL_RE.match(host):
            raise ValueError("Webhook URL must not use a raw IP literal.")
        try:
            ipaddress.ip_address(host)
            raise ValueError("Webhook URL must not use a raw IP literal.")
        except ValueError as exc:
            if "raw IP literal" in str(exc):
                raise
        if not HOSTNAME_RE.match(host):
            raise ValueError("Webhook URL has an invalid hostname.")
        return contact, "webhook"

    if "@" in contact:
        if contact.count("@") != 1:
            raise ValueError("Invalid email address.")
        local, domain = contact.split("@", 1)
        domain_clean = domain.strip().lower().rstrip(".")
        if not local or not domain_clean or not HOSTNAME_RE.match(domain_clean):
            raise ValueError("Invalid email address.")
        return contact, "email"

    raise ValueError("Contact must be an email address containing '@' or an https:// webhook URL.")


class TTLCache:
    """Thread-safe bounded TTL cache."""

    def __init__(self, ttl_seconds: float = CACHE_TTL_SECONDS, max_items: int = CACHE_MAX_ITEMS) -> None:
        self._ttl = ttl_seconds
        self._max_items = max_items
        self._lock = threading.Lock()
        self._data: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()

    def get(self, key: str) -> dict[str, Any] | None:
        now = time.monotonic()
        with self._lock:
            entry = self._data.get(key)
            if not entry:
                return None
            expires_at, val = entry
            if now >= expires_at:
                del self._data[key]
                return None
            self._data.move_to_end(key)
            return val

    def set(self, key: str, value: dict[str, Any], ttl_seconds: float | None = None) -> None:
        now = time.monotonic()
        ttl = self._ttl if ttl_seconds is None else ttl_seconds
        with self._lock:
            self._data[key] = (now + ttl, value)
            self._data.move_to_end(key)
            while len(self._data) > self._max_items:
                self._data.popitem(last=False)


class RateLimiter:
    """Sliding-window per-client rate limiter for uncached live probes."""

    def __init__(self, max_requests: int = RATE_LIMIT_MAX_REQ, window_seconds: float = RATE_LIMIT_WINDOW_S) -> None:
        self._max = max_requests
        self._window = window_seconds
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            dq = self._hits.setdefault(key, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self._max:
                return False
            dq.append(now)
            if len(self._hits) > 4096:
                stale = [k for k, v in self._hits.items() if not v or v[-1] <= cutoff]
                for k in stale:
                    del self._hits[k]
            return True


class TelemetryStore:
    """Anonymous daily-salted SQLite telemetry store (never stores raw client IPs)."""

    def __init__(self, db_path: Path = DEFAULT_TELEMETRY_DB) -> None:
        self._db_path = db_path
        self._lock = threading.Lock()
        self._salt_day = ""
        self._salt = ""
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with self._lock, contextlib.closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts TEXT NOT NULL,
                        day TEXT NOT NULL,
                        visitor_hash TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        host TEXT,
                        referrer TEXT
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_type_day ON events(event_type, day)")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS alerts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts TEXT NOT NULL,
                        host TEXT NOT NULL,
                        contact TEXT NOT NULL,
                        channel TEXT NOT NULL
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_host ON alerts(host)")

    def hash_visitor(self, client_ip: str) -> tuple[str, str]:
        day = utc_day()
        with self._lock:
            if day != self._salt_day:
                self._salt_day = day
                self._salt = secrets.token_hex(16)
            salt = self._salt
        digest = hashlib.sha256(f"{salt}:{client_ip}".encode("utf-8")).hexdigest()[:24]
        return day, digest

    def record(self, client_ip: str, event_type: str, host: str | None = None, referrer: str | None = None) -> None:
        day, vhash = self.hash_visitor(client_ip)
        ref = sanitize_referrer_domain(referrer)
        with self._lock, contextlib.closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    "INSERT INTO events (ts, day, visitor_hash, event_type, host, referrer) VALUES (?, ?, ?, ?, ?, ?)",
                    (utc_iso(), day, vhash, event_type, host, ref),
                )

    def register_alert(self, host: str, contact: str, channel: str) -> int:
        with self._lock, contextlib.closing(self._connect()) as conn:
            with conn:
                cur = conn.execute(
                    "INSERT INTO alerts (ts, host, contact, channel) VALUES (?, ?, ?, ?)",
                    (utc_iso(), host, contact, channel),
                )
                return int(cur.lastrowid or 0)

    def stats(self) -> dict[str, Any]:
        with self._lock, contextlib.closing(self._connect()) as conn:
            totals = conn.execute(
                """
                SELECT
                    SUM(CASE WHEN event_type = 'pageview' THEN 1 ELSE 0 END) AS pageviews,
                    COUNT(DISTINCT visitor_hash) AS unique_visitors,
                    SUM(CASE WHEN event_type = 'probe' THEN 1 ELSE 0 END) AS live_probes,
                    SUM(CASE WHEN event_type = 'badge' THEN 1 ELSE 0 END) AS badge_renders,
                    SUM(CASE WHEN event_type = 'ci_copy' THEN 1 ELSE 0 END) AS ci_copies,
                    SUM(CASE WHEN event_type = 'badge_copy' THEN 1 ELSE 0 END) AS badge_copies
                FROM events
                """
            ).fetchone()
            alerts_row = conn.execute("SELECT COUNT(*) AS cnt FROM alerts").fetchone()
            top_hosts = conn.execute(
                """
                SELECT host, COUNT(*) AS cnt
                FROM events
                WHERE event_type IN ('probe', 'badge') AND host IS NOT NULL AND host != ''
                GROUP BY host
                ORDER BY cnt DESC
                LIMIT 10
                """
            ).fetchall()
            top_refs = conn.execute(
                """
                SELECT referrer, COUNT(*) AS cnt
                FROM events
                WHERE event_type = 'pageview' AND referrer IS NOT NULL
                GROUP BY referrer
                ORDER BY cnt DESC
                LIMIT 10
                """
            ).fetchall()
        return {
            "pageviews": int(totals["pageviews"] or 0),
            "unique_visitors": int(totals["unique_visitors"] or 0),
            "live_probes": int(totals["live_probes"] or 0),
            "badge_renders": int(totals["badge_renders"] or 0),
            "ci_copies": int(totals["ci_copies"] or 0),
            "badge_copies": int(totals["badge_copies"] or 0),
            "alerts_registered": int(alerts_row["cnt"] or 0),
            "top_probed_hosts": [{"host": r["host"], "count": int(r["cnt"])} for r in top_hosts],
            "top_referrers": [{"referrer": r["referrer"], "count": int(r["cnt"])} for r in top_refs],
        }


def badge_label_and_color(result: dict[str, Any]) -> tuple[str, str]:
    """Map an audit_host_surface verdict dict to (status_text, hex_color)."""
    verdict = result.get("verdict") or {}
    https = result.get("https") or {}
    raw_probe = https.get("raw_pqc_probe") or {}
    pq_groups = https.get("pq_groups") or {}
    https_ok = not bool(https.get("error"))
    https_pqc = bool(verdict.get("https_pqc_ready"))
    ssh_pqc = bool(verdict.get("ssh_pqc_ready"))
    sv = str(verdict.get("surface_verdict") or "")
    proto = str(https.get("protocol") or "")
    posture = str(https.get("posture") or "")
    selected_group = str(raw_probe.get("selected_group") or "").strip()

    if https_pqc:
        if pq_groups.get("SecP384r1MLKEM1024") or selected_group == "SecP384r1MLKEM1024":
            return ("CNSA 2.0 0x11ed", "#059669")
        if selected_group and selected_group != "X25519MLKEM768":
            return (f"{selected_group} READY", "#10b981")
        return ("X25519MLKEM768 READY", "#10b981")
    if sv == "PROTOCOL_INVERSION" or (ssh_pqc and not https_pqc):
        return ("SSH PQC / HTTPS CLASSICAL", "#f59e0b")
    if not https_ok:
        return ("UNREACHABLE", "#64748b")
    if proto == "TLSv1.2" or posture == "TLS12_LEGACY_ONLY":
        return ("TLS 1.2 ONLY", "#ef4444")
    if selected_group and selected_group != "X25519":
        return (f"CLASSICAL {selected_group}", "#ef4444")
    if proto == "TLSv1.3" and not selected_group:
        return ("CLASSICAL TLS 1.3", "#ef4444")
    return ("CLASSICAL X25519", "#ef4444")


def render_svg_badge(host: str, result: dict[str, Any]) -> str:
    """Render a crisp XML-escaped shields-style SVG badge."""
    status_text, color = badge_label_and_color(result)
    label_text = f"PQC | {host}"
    esc_label = saxutils.escape(label_text, {'"': "&quot;", "'": "&apos;"})
    esc_status = saxutils.escape(status_text, {'"': "&quot;", "'": "&apos;"})

    # Approximate monospace pixel widths with comfortable padding
    left_w = max(84, int(len(label_text) * 6.8) + 20)
    right_w = max(124, int(len(status_text) * 6.9) + 22)
    total_w = left_w + right_w
    left_x = left_w / 2.0
    right_x = left_w + (right_w / 2.0)

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="24" role="img" '
        f'aria-label="{esc_label}: {esc_status}">'
        f'<title>{esc_label}: {esc_status}</title>'
        f'<clipPath id="r"><rect width="{total_w}" height="24" rx="4" fill="#fff"/></clipPath>'
        f'<g clip-path="url(#r)">'
        f'<rect width="{left_w}" height="24" fill="#0f172a"/>'
        f'<rect x="{left_w}" width="{right_w}" height="24" fill="{color}"/>'
        f'</g>'
        f'<g fill="#fff" text-anchor="middle" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" '
        f'font-size="11" font-weight="600">'
        f'<text x="{left_x:.1f}" y="16">{esc_label}</text>'
        f'<text x="{right_x:.1f}" y="16">{esc_status}</text>'
        f'</g>'
        f'</svg>'
    )


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


LLMS_TXT_BYTES = (
    "# R7Lab — Post-Quantum TLS 1.3, AI Search Readiness & Prediction Market Infra\n\n"
    "> Live RFC 8446 §4.2.8 5-group Post-Quantum TLS 1.3 (ML-KEM / RFC 10024) wire prober, "
    "AI Search Readiness (GEO/AEO + /llms.txt) auditor, live prediction market arbitrage radar, "
    "and 256MB pure-HTTP Apify MCP tools.\n\n"
    "## Live Web Tools\n"
    "- [PQC-Radar Live Prober & Top-50 Leaderboard](https://pqc.r7ai.xyz): "
    "Wire-level TLS 1.3 ML-KEM & SSH KEXINIT auditor, SVG badges, and regression alerts.\n"
    "- [AI Search Readiness & GEO/AEO Auditor](https://r7ai.xyz/geo): "
    "Instant /llms.txt, 10-bot AI crawler robots.txt, Schema.org JSON-LD & PQC TLS 1.3 domain audit.\n"
    "- [PM Arb Radar](https://r7ai.xyz/arb): "
    "Live Kalshi × Polymarket × Manifold cross-venue spread scanner & API.\n"
    "- [Full Machine-Readable Documentation (/llms-full.txt)](https://pqc.r7ai.xyz/llms-full.txt): "
    "Complete Top-50 census data, RFC 8446 HRR methodology, CLI/GitHub Action usage, and MCP endpoints.\n\n"
    "## Open Source & MCP Ecosystem\n"
    "- [R7lab/pqc-radar](https://github.com/R7lab/pqc-radar): "
    "Zero-dependency Python 3.12 CLI and GitHub Action (`R7lab/pqc-radar@v1`).\n"
    "- [R7lab/r7lab-mcp-actors](https://github.com/R7lab/r7lab-mcp-actors): "
    "Claude Desktop / Cursor MCP configs and Python SDK examples for 5 ultra-lightweight 256MB Apify Actors.\n"
    "- [R7Lab on Apify Store](https://apify.com/r7lab): "
    "GEO/AEO Auditor, Kalshi+Polymarket Arb API, TrustMRR, Naver Blog/Finance & Musinsa Actors.\n"
).encode("utf-8")

LLMS_FULL_TXT_BYTES = (
    "# R7Lab PQC-Radar & AI Infrastructure — Full Reference (/llms-full.txt)\n\n"
    "> Complete machine-readable summary of PQC-Radar (https://pqc.r7ai.xyz), Top-50 Post-Quantum TLS 1.3 census, "
    "RFC 8446 §4.2.8 empty-key_share HelloRetryRequest wire probing methodology, CLI & GitHub Action CI gate, "
    "GEO/AEO Auditor (https://r7ai.xyz/geo), PM Arb Radar (https://r7ai.xyz/arb), and MCP endpoints.\n\n"
    "## 1. Top-50 Post-Quantum TLS 1.3 Wire Census (Dec 2026)\n"
    "- **Overall TLS 1.3 PQC Adoption**: 46 / 50 (92.0%) accept hybrid ML-KEM (`X25519MLKEM768`, `0x11ec`, RFC 10024).\n"
    "- **5-Group ML-KEM Matrix**:\n"
    "  - `X25519MLKEM768` (`0x11ec`): 46 / 50 (92.0%)\n"
    "  - `SecP256r1MLKEM768` (`0x11eb`): 8 / 50 (16.0%) — `microsoft.com` accepts both `0x11ec` & `0x11eb` and prefers `0x11eb`\n"
    "  - `SecP384r1MLKEM1024` (`0x11ed`, NSA CNSA 2.0): 1 / 50 (2.0%) — `binance.com` only (plus `registry-1.docker.io` in our 40-API audit)\n"
    "  - Pure `MLKEM1024` (`0x0202`): 3 / 50 (6.0%) — `google.com`, `cloud.google.com`, `deepmind.google`\n"
    "  - Pure `MLKEM768` (`0x0201`): 0 / 50 (0.0%)\n"
    "- **Remaining 4 Classical Holdouts**:\n"
    "  - `github.com`: Protocol inversion — SSH `:22` negotiates hybrid PQC KEX, while HTTPS `:443`, `api.github.com`, and `ghcr.io` stay classical `X25519` (`raw.githubusercontent.com`, `gitlab.com`, `bitbucket.org` are PQC on HTTPS).\n"
    "  - `okx.com`: TLS 1.3 classical `X25519` (`www.okx.com` supports `0x11ec`).\n"
    "  - `toss.im` and `samsung.com`: TLS 1.2 legacy only (fatal alert 40 `handshake_failure` on TLS 1.3 ClientHello).\n"
    "- **40-API / Registry Audit Highlights**: 10 / 10 major AI APIs accept `X25519MLKEM768`; `registry-1.docker.io` adds CNSA 2.0 `0x11ed`.\n\n"
    "## 2. RFC 8446 §4.2.8 Empty-`key_share` HRR Probing Methodology\n"
    "- Naive PQC scanners that send synthetic all-zero `ML-KEM-768` key shares trigger `fatal alert 47 (illegal_parameter)` on strict TLS 1.3 stacks such as `microsoft.com`, producing false classical readings.\n"
    "- PQC-Radar sends an RFC 8446 §4.2.8 compliant TLS 1.3 `ClientHello` with an empty `client_shares` vector (`0x0033`, length `0x0002`, vector length `0x0000`).\n"
    "- Compliant TLS 1.3 servers respond with a `HelloRetryRequest` naming their preferred `NamedGroup` (`0x11ec`, `0x11eb`, `0x11ed`, `0x0201`, `0x0202`), allowing pure Python 3.12 stdlib sockets to probe all 5 ML-KEM codepoints independently without OpenSSL 3.5 locally.\n"
    "- Parallel SSH `:22` `SSH_MSG_KEXINIT` probing detects `mlkem768x25519-sha256` and `sntrup761x25519-sha512@openssh.com` with a strict 1.2s single-address connect cap.\n"
    "- **Scope Limits**: External wire KEX, leaf X.509 certificate metadata, and public SSH `:22` only; CDN-to-origin hops and future WebPKI post-quantum signatures are outside external wire visibility.\n\n"
    "## 3. Live API, CLI & GitHub Action CI Gate\n"
    "- **Live Wire Probe API**: `GET https://pqc.r7ai.xyz/api/probe?host=<domain>` (SSRF-hardened, 10m cache, Top-50 pre-warmed)\n"
    "- **Top-50 Census JSON**: `GET https://pqc.r7ai.xyz/api/census`\n"
    "- **Embeddable Live SVG Badge**: `GET https://pqc.r7ai.xyz/badge/<domain>.svg`\n"
    "- **Regression Alerts**: `POST https://pqc.r7ai.xyz/api/alerts` (`{\"host\": \"example.com\", \"contact\": \"sec@example.com\"}`)\n"
    "- **Zero-Dep CLI**:\n"
    "  - `python3 pqc_audit.py audit-host microsoft.com`\n"
    "  - `python3 pqc_audit.py probe-tls binance.com`\n"
    "  - `python3 pqc_audit.py scan /path/to/repo`\n"
    "  - `python3 pqc_audit.py ci-gate --hosts \"yourdomain.com\" --require-https-pqc --fail-on-inversion --min-cert-days 14`\n"
    "- **GitHub Action**: `uses: R7lab/pqc-radar@v1` (supports `hosts`, `require-https-pqc`, `require-cnsa2`, `fail-on-inversion`, `check-ssh`, `min-cert-days`, `scan-path`, `max-hndl`).\n\n"
    "## 4. R7Lab Ecosystem: GEO/AEO Auditor, PM Arb Radar & MCP Tools\n"
    "- **GEO/AEO & AI Search Readiness Auditor**: [https://r7ai.xyz/geo](https://r7ai.xyz/geo) (`GET https://r7ai.xyz/geo/api/audit?host=<domain>`, SVG badge `/geo/badge/<domain>.svg`). Scores `/llms.txt` (with soft-404 rejection), 10-bot `robots.txt` AI crawler policy, Schema.org JSON-LD, RAG text extractability, and ML-KEM TLS 1.3.\n"
    "- **PM Arb Radar**: [https://r7ai.xyz/arb](https://r7ai.xyz/arb) — Live cross-venue Kalshi × Polymarket × Manifold prediction market spread scanner.\n"
    "- **Remote MCP Endpoint**: `https://r7ai.xyz/mcp` and Apify MCP (`https://mcp.apify.com/?actors=r7lab/geo-aeo-llms-auditor`).\n"
    "- **Source & Apify Store**: [https://github.com/R7lab/pqc-radar](https://github.com/R7lab/pqc-radar) · [https://github.com/R7lab/r7lab-mcp-actors](https://github.com/R7lab/r7lab-mcp-actors) · [https://apify.com/r7lab](https://apify.com/r7lab)\n"
).encode("utf-8")

SITEMAP_XML_BYTES = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
    '  <url><loc>https://pqc.r7ai.xyz/</loc><changefreq>daily</changefreq><priority>1.0</priority></url>\n'
    '  <url><loc>https://r7ai.xyz/geo</loc><changefreq>daily</changefreq><priority>0.9</priority></url>\n'
    '  <url><loc>https://r7ai.xyz/arb</loc><changefreq>hourly</changefreq><priority>0.8</priority></url>\n'
    '  <url><loc>https://pqc.r7ai.xyz/llms.txt</loc><changefreq>weekly</changefreq><priority>0.7</priority></url>\n'
    '  <url><loc>https://pqc.r7ai.xyz/llms-full.txt</loc><changefreq>weekly</changefreq><priority>0.7</priority></url>\n'
    '</urlset>\n'
).encode("utf-8")


def create_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    web_index: Path = DEFAULT_WEB_INDEX,
    census_path: Path = DEFAULT_CENSUS_PATH,
    telemetry_db: Path = DEFAULT_TELEMETRY_DB,
    prober: Callable[..., dict[str, Any]] = pqc_audit.audit_host_surface,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
    rate_limit_max_req: int = RATE_LIMIT_MAX_REQ,
    rate_limit_window_s: float = RATE_LIMIT_WINDOW_S,
) -> ThreadingHTTPServer:
    cache = TTLCache()
    limiter = RateLimiter(max_requests=rate_limit_max_req, window_seconds=rate_limit_window_s)
    alert_limiter = RateLimiter(max_requests=ALERT_RATE_LIMIT_MAX_REQ, window_seconds=ALERT_RATE_LIMIT_WINDOW_S)
    telemetry_limiter = RateLimiter(
        max_requests=TELEMETRY_RATE_LIMIT_MAX_REQ,
        window_seconds=TELEMETRY_RATE_LIMIT_WINDOW_S,
    )
    telemetry = TelemetryStore(telemetry_db)
    probe_sem = threading.Semaphore(MAX_CONCURRENT_PROBES)
    inflight_lock = threading.Lock()
    inflight_events: dict[str, threading.Event] = {}
    web_dir = web_index.parent
    census_hosts: dict[str, dict[str, Any]] = {}
    if census_path.exists():
        try:
            c_raw = json.loads(census_path.read_text(encoding="utf-8"))
            captured_at = c_raw.get("captured_at") or utc_iso()
            for row in c_raw.get("hosts", []):
                h_key = str(row.get("host") or "").strip().lower()
                if h_key:
                    census_hosts[h_key] = row
                    warm_entry = dict(row)
                    warm_entry.setdefault("probed_at", captured_at)
                    cache.set(h_key, warm_entry, ttl_seconds=PREWARM_TTL_SECONDS)
        except Exception:  # noqa: BLE001
            pass

    class PqcRadarHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            if os.environ.get("PQC_QUIET") == "1":
                return
            super().log_message(format, *args)

        def _client_ip(self) -> str:
            peer_ip = self.client_address[0] if self.client_address else "unknown"
            xff = self.headers.get("X-Forwarded-For", "").strip()
            if xff and peer_ip in {"127.0.0.1", "::1"}:
                parts = [p.strip() for p in xff.split(",") if p.strip()]
                if parts:
                    # Behind loopback reverse proxy (Caddy), rightmost entry is appended by proxy.
                    return parts[-1]
            return peer_ip

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str,
            cors: bool = True,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            if cors:
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if not getattr(self, "_is_head", False):
                self.wfile.write(body)

        def _send_json(self, status: int, payload: Any, cache_control: str = "no-store") -> None:
            body = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
            self._send_bytes(
                status,
                body,
                "application/json; charset=utf-8",
                extra_headers={"Cache-Control": cache_control},
            )

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._send_bytes(HTTPStatus.NO_CONTENT, b"", "text/plain")

        def do_HEAD(self) -> None:  # noqa: N802
            self._is_head = True
            try:
                self.do_GET()
            finally:
                self._is_head = False

        def _read_json_body(self, max_bytes: int = MAX_JSON_BODY_BYTES) -> dict[str, Any]:
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                raise ValueError("Content-Length header is required.")
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header.") from exc
            if length <= 0 or length > max_bytes:
                raise ValueError(f"Request body must be between 1 and {max_bytes} bytes.")
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError("Invalid JSON request body.") from exc
            if not isinstance(data, dict):
                raise ValueError("JSON body must be an object.")
            return data

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            client_ip = self._client_ip()
            referer = self.headers.get("Referer")

            if path == "/api/alerts":
                if not alert_limiter.allow(client_ip):
                    self._send_json(
                        HTTPStatus.TOO_MANY_REQUESTS,
                        {"error": "Rate limit exceeded for alert registrations."},
                    )
                    return
                try:
                    body = self._read_json_body()
                    clean_host = validate_public_hostname(body.get("host", ""), resolver=resolver)
                    contact, channel = validate_alert_contact(body.get("contact", ""))
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                telemetry.register_alert(clean_host, contact, channel)
                telemetry.record(client_ip, "alert_signup", host=clean_host, referrer=referer)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "host": clean_host,
                        "channel": channel,
                        "message": "Alert registered",
                    },
                )
                return

            if path == "/api/telemetry":
                if not telemetry_limiter.allow(client_ip):
                    self._send_json(
                        HTTPStatus.TOO_MANY_REQUESTS,
                        {"error": "Rate limit exceeded."},
                    )
                    return
                try:
                    body = self._read_json_body()
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                event_type = str(body.get("event_type") or "").strip()
                if event_type not in ALLOWED_CLIENT_EVENTS:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Unsupported event_type."})
                    return
                raw_host = body.get("host")
                clean_host: str | None = None
                if isinstance(raw_host, str):
                    candidate = raw_host.strip().lower().rstrip(".")
                    if HOSTNAME_RE.match(candidate):
                        clean_host = candidate
                telemetry.record(client_ip, event_type, host=clean_host, referrer=referer)
                self._send_json(HTTPStatus.OK, {"ok": True, "event_type": event_type})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def _probe_with_cache(
            self,
            clean_host: str,
            client_ip: str,
            force_fresh: bool = False,
        ) -> tuple[dict[str, Any], bool]:
            if not force_fresh:
                cached = cache.get(clean_host)
                if cached is not None:
                    return cached, True

            wait_event: threading.Event | None = None
            own_event: threading.Event | None = None
            with inflight_lock:
                if not force_fresh:
                    cached = cache.get(clean_host)
                    if cached is not None:
                        return cached, True
                existing = inflight_events.get(clean_host)
                if existing is not None:
                    wait_event = existing
                else:
                    if not limiter.allow(client_ip):
                        raise RuntimeError("RATE_LIMITED")
                    own_event = threading.Event()
                    inflight_events[clean_host] = own_event

            if wait_event is not None:
                wait_event.wait(timeout=15.0)
                cached = cache.get(clean_host)
                if cached is not None:
                    return cached, True
                if not limiter.allow(client_ip):
                    raise RuntimeError("RATE_LIMITED")
                with probe_sem:
                    res = prober(clean_host, 443, 22, 3.5)
                res = dict(res)
                res["probed_at"] = utc_iso()
                cache.set(clean_host, res)
                return res, False

            assert own_event is not None
            try:
                with probe_sem:
                    res = prober(clean_host, 443, 22, 3.5)
                res = dict(res)
                res["probed_at"] = utc_iso()
                cache.set(clean_host, res)
                return res, False
            finally:
                with inflight_lock:
                    if inflight_events.get(clean_host) is own_event:
                        del inflight_events[clean_host]
                    own_event.set()

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            client_ip = self._client_ip()
            referer = self.headers.get("Referer")

            if path == "/healthz":
                self._send_json(HTTPStatus.OK, {"ok": True, "ts": utc_iso()})
                return

            if path == "/favicon.ico":
                self._send_bytes(HTTPStatus.NO_CONTENT, b"", "image/x-icon", cors=False, extra_headers={"Cache-Control": "public, max-age=86400"})
                return

            if path == "/" or path == "/index.html":
                if not web_index.exists():
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "UI bundle missing"})
                    return
                if not getattr(self, "_is_head", False):
                    telemetry.record(client_ip, "pageview", referrer=referer)
                html = web_index.read_bytes()
                self._send_bytes(
                    HTTPStatus.OK,
                    html,
                    "text/html; charset=utf-8",
                    cors=False,
                    extra_headers={"Cache-Control": "public, max-age=60"},
                )
                return

            if path == "/robots.txt":
                robots = (
                    "User-agent: *\nAllow: /\n\n"
                    "User-agent: GPTBot\nAllow: /\n\n"
                    "User-agent: OAI-SearchBot\nAllow: /\n\n"
                    "User-agent: ChatGPT-User\nAllow: /\n\n"
                    "User-agent: ClaudeBot\nAllow: /\n\n"
                    "User-agent: anthropic-ai\nAllow: /\n\n"
                    "User-agent: PerplexityBot\nAllow: /\n\n"
                    "User-agent: Google-Extended\nAllow: /\n\n"
                    "User-agent: CCBot\nAllow: /\n\n"
                    "User-agent: Applebot-Extended\nAllow: /\n\n"
                    "User-agent: Bytespider\nAllow: /\n\n"
                    "Sitemap: https://pqc.r7ai.xyz/sitemap.xml\n"
                ).encode("utf-8")
                self._send_bytes(
                    HTTPStatus.OK,
                    robots,
                    "text/plain; charset=utf-8",
                    extra_headers={"Cache-Control": "public, max-age=3600"},
                )
                return

            if path == "/sitemap.xml":
                self._send_bytes(
                    HTTPStatus.OK,
                    SITEMAP_XML_BYTES,
                    "application/xml; charset=utf-8",
                    extra_headers={"Cache-Control": "public, max-age=3600"},
                )
                return

            if path == "/llms.txt":
                self._send_bytes(
                    HTTPStatus.OK,
                    LLMS_TXT_BYTES,
                    "text/markdown; charset=utf-8",
                    extra_headers={"Cache-Control": "public, max-age=3600"},
                )
                return

            if path == "/llms-full.txt":
                self._send_bytes(
                    HTTPStatus.OK,
                    LLMS_FULL_TXT_BYTES,
                    "text/markdown; charset=utf-8",
                    extra_headers={"Cache-Control": "public, max-age=3600"},
                )
                return

            if path in ("/og.png", "/geo-og.png", "/arb-og.png", "/og-arb.png"):
                fname = "arb-og.png" if path == "/og-arb.png" else path.lstrip("/")
                og_path = web_dir / fname
                if not og_path.exists():
                    og_path = ROOT / "web" / fname
                if not og_path.exists():
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "OG image missing"})
                    return
                self._send_bytes(
                    HTTPStatus.OK,
                    og_path.read_bytes(),
                    "image/png",
                    extra_headers={"Cache-Control": "public, max-age=3600"},
                )
                return

            if path == "/social-card.svg":
                card_path = ROOT / "docs" / "social-card.svg"
                if not card_path.exists():
                    card_path = ROOT / "web" / "social-card.svg"
                if not card_path.exists():
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Social card missing"})
                    return
                self._send_bytes(
                    HTTPStatus.OK,
                    card_path.read_bytes(),
                    "image/svg+xml; charset=utf-8",
                    extra_headers={"Cache-Control": "public, max-age=3600"},
                )
                return

            if path == "/api/census":
                if not census_path.exists():
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Census data missing"})
                    return
                raw = census_path.read_bytes()
                self._send_bytes(
                    HTTPStatus.OK,
                    raw,
                    "application/json; charset=utf-8",
                    extra_headers={"Cache-Control": "public, max-age=120"},
                )
                return

            if path == "/api/stats":
                self._send_json(HTTPStatus.OK, telemetry.stats(), cache_control="public, max-age=15")
                return

            if path == "/api/probe":
                raw_host = (qs.get("host") or [""])[0]
                want_fresh = (qs.get("fresh") or ["0"])[0] == "1"
                try:
                    clean_host = validate_public_hostname(raw_host, resolver=resolver)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                try:
                    result, was_cached = self._probe_with_cache(
                        clean_host, client_ip, force_fresh=want_fresh
                    )
                except RuntimeError:
                    self._send_json(
                        HTTPStatus.TOO_MANY_REQUESTS,
                        {"error": "Rate limit exceeded (max 30 live probes / minute)."},
                    )
                    return
                except Exception as exc:  # noqa: BLE001
                    self._send_json(HTTPStatus.BAD_GATEWAY, {"error": f"Probe failed: {exc}"})
                    return

                telemetry.record(client_ip, "probe", host=clean_host, referrer=referer)
                out = dict(result)
                out["cached"] = was_cached
                self._send_json(HTTPStatus.OK, out, cache_control="public, max-age=300")
                return

            badge_match = BADGE_PATH_RE.match(path)
            if badge_match:
                raw_host = badge_match.group(1)
                try:
                    clean_host = validate_public_hostname(raw_host, resolver=resolver)
                except ValueError:
                    svg = render_svg_badge("invalid", {"verdict": {}, "https": {"error": "invalid"}})
                    self._send_bytes(
                        HTTPStatus.BAD_REQUEST,
                        svg.encode("utf-8"),
                        "image/svg+xml; charset=utf-8",
                        extra_headers={"Cache-Control": "no-store"},
                    )
                    return
                try:
                    cached = cache.get(clean_host)
                    want_fresh = (qs.get("fresh") or ["0"])[0] == "1"
                    if cached is not None:
                        result = cached
                    elif not want_fresh and clean_host in census_hosts:
                        result = census_hosts[clean_host]
                    else:
                        result, _ = self._probe_with_cache(clean_host, client_ip)
                except RuntimeError:
                    self._send_bytes(
                        HTTPStatus.TOO_MANY_REQUESTS,
                        b"Rate limited",
                        "text/plain; charset=utf-8",
                    )
                    return
                except Exception:  # noqa: BLE001
                    result = {"verdict": {}, "https": {"error": "probe_error"}}

                telemetry.record(client_ip, "badge", host=clean_host, referrer=referer)
                svg = render_svg_badge(clean_host, result)
                self._send_bytes(
                    HTTPStatus.OK,
                    svg.encode("utf-8"),
                    "image/svg+xml; charset=utf-8",
                    extra_headers={"Cache-Control": "public, max-age=600"},
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    return ReusableThreadingHTTPServer((host, port), PqcRadarHandler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PQC-Radar live HTTP server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--web-index", type=Path, default=DEFAULT_WEB_INDEX)
    parser.add_argument("--census", type=Path, default=DEFAULT_CENSUS_PATH)
    parser.add_argument("--telemetry-db", type=Path, default=DEFAULT_TELEMETRY_DB)
    args = parser.parse_args(argv)

    server = create_server(
        host=args.host,
        port=args.port,
        web_index=args.web_index,
        census_path=args.census,
        telemetry_db=args.telemetry_db,
    )
    print(f"PQC-Radar listening on http://{args.host}:{args.port} (census={args.census})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
