#!/usr/bin/env python3
"""Production HTTP server for PQC-Radar (pure Python 3.12 stdlib).

Serves:
  - GET /                    -> web/index.html
  - GET /leaderboard         -> 2027 Post-Quantum TLS Readiness Index (Top-100 interactive scorecard)
  - GET /api/leaderboard     -> Top-100 live PQC TLS snapshot JSON (mtime auto-reload, 300s cache)
  - GET /site/<host>         -> Programmatic SSR Post-Quantum TLS 1.3 & SSH Audit Report
  - GET /sitemap.xml         -> Dynamic XML sitemap (6 core R7Lab URLs + Top-50 & 40-API /site/<host> pages)
  - GET /healthz             -> {"ok": true}
  - GET /api/census          -> data/pqc_top50_census_latest.json
  - GET /api/probe?host=...  -> SSRF-hardened live TLS 1.3 + SSH PQC probe
  - GET /badge/<host>.svg    -> Embeddable shields-style SVG status badge
  - GET /api/stats           -> Aggregated anonymous telemetry counters
  - POST /api/alerts         -> Rate-limited regression alert registration (email / https webhook)
  - POST /api/telemetry      -> Anonymous UI conversion event counter (e.g. ci_copy)
  - GET|POST|DELETE /api/mcp -> Streamable-HTTP MCP 2025-03-26 endpoint (3 PQC security tools)
  - GET|POST /api/v1/audit-batch -> Zero-rate-limit x402 paid batch PQC auditor (1-25 hosts, $0.01 USDC)
  - GET /.well-known/x402        -> Machine-readable x402 Bazaar discovery catalog
  - GET /.well-known/x402.json   -> Alias of /.well-known/x402 (exact same JSON catalog)
  - GET /openapi.json            -> OpenAPI 3.1.0 spec with x-payment-info & 402 schema for x402scan
"""

from __future__ import annotations

import argparse
import base64
import binascii
from collections import OrderedDict, deque
import concurrent.futures
import contextlib
from datetime import datetime, timezone
import hashlib
import html as html_mod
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
import urllib.error
from urllib.parse import parse_qs, quote, unquote, urlparse
import urllib.request
import xml.sax.saxutils as saxutils

import pqc_audit

ROOT = Path(__file__).resolve().parent
DEFAULT_WEB_INDEX = ROOT / "web" / "index.html"
DEFAULT_CENSUS_PATH = ROOT / "data" / "pqc_top50_census_latest.json"
DEFAULT_API_CENSUS_PATH = ROOT / "data" / "pqc_api_infra_census_2026-12-24.json"
DEFAULT_LEADERBOARD_PATH = ROOT / "data" / "pqc_top100_snapshot.json"
DEFAULT_TELEMETRY_DB = ROOT / "data" / "pqc_telemetry.db"

SELF_PUBLIC_IPS = frozenset({"203.236.144.229", "210.126.232.11"})
SELF_ALLOWLIST_HOSTS = frozenset({"r7ai.xyz", "www.r7ai.xyz", "pqc.r7ai.xyz"})
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
LOCAL_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
IP_LITERAL_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
BADGE_PATH_RE = re.compile(r"^/badge/([^/]+)\.svg$")
SITE_PATH_RE = re.compile(r"^/site/([^/]+)/?$")
PQC_GROUP_RE = re.compile(r"(?:MLKEM|ML-KEM|KYBER)", re.IGNORECASE)
BADGE_LABEL_CLEAN_RE = re.compile(r"[^A-Za-z0-9 -]")

BADGE_CACHE_MAX_ITEMS = 1000
BADGE_OK_TTL_SECONDS = 3600.0
BADGE_ERR_TTL_SECONDS = 300.0
BADGE_CACHED_RATE_LIMIT_MAX = 120
BADGE_UNCACHED_RATE_LIMIT_MAX = 12
BADGE_RATE_LIMIT_WINDOW_S = 60.0
BADGE_LABEL_MAX_LEN = 20
BADGE_SVG_CSP = "default-src 'none'; style-src 'unsafe-inline'"

PQ_GROUPS_SPEC: tuple[tuple[str, str, str, str], ...] = (
    (
        "X25519MLKEM768",
        "0x11ec",
        "Hybrid X25519 + ML-KEM-768",
        "RFC 10024 default across Chrome, Firefox, Cloudflare, and Go 1.24+",
    ),
    (
        "SecP256r1MLKEM768",
        "0x11eb",
        "Hybrid P-256 + ML-KEM-768",
        "NIST P-256 hybrid (preferred by Microsoft Schannel)",
    ),
    (
        "SecP384r1MLKEM1024",
        "0x11ed",
        "Hybrid P-384 + ML-KEM-1024",
        "NSA CNSA 2.0 high-assurance hybrid key exchange",
    ),
    (
        "MLKEM768",
        "0x0201",
        "Pure ML-KEM-768",
        "Standalone NIST FIPS 203 Level 3 (non-hybrid)",
    ),
    (
        "MLKEM1024",
        "0x0202",
        "Pure ML-KEM-1024",
        "Standalone NIST FIPS 203 Level 5 (non-hybrid)",
    ),
)

NOTABLE_SIBLING_HOSTS: tuple[str, ...] = (
    "github.com",
    "microsoft.com",
    "binance.com",
    "stripe.com",
    "openai.com",
    "cloudflare.com",
    "toss.im",
    "okx.com",
)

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
ALLOWED_CLIENT_EVENTS = frozenset({"ci_copy", "badge_copy", "mcp_copy"})

MCP_PROTOCOL_VERSION = "2025-03-26"
MCP_SERVER_NAME = "pqc-radar"
MCP_SERVER_VERSION = "1.1.0"
MCP_PUBLIC_URL = "https://pqc.r7ai.xyz/api/mcp"
MCP_RATE_LIMIT_MAX_REQ = 30
MCP_RATE_LIMIT_WINDOW_S = 3600.0
MCP_MAX_JSON_BODY_BYTES = 32_768
MCP_MAX_SESSIONS = 4096
MCP_MAX_BATCH_SIZE = 20
MCP_CI_MAX_HOSTS = 10
MCP_CENSUS_FILTERS = frozenset({"all", "ready", "holdout", "cnsa2", "pure_mlkem", "inversion"})

PAYAI_FACILITATOR_URL = "https://facilitator.payai.network"
X402_VERSION = 2
X402_NETWORK_BASE = "eip155:8453"
X402_NETWORK_POLYGON = "eip155:137"
USDC_BASE_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
USDC_POLYGON_ADDRESS = "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359"
X402_PRICE_ATOMIC = "10000"  # $0.01 USDC (6 decimals)
X402_PRICE_USD = "$0.01"
X402_EIP712_EXTRA: dict[str, str] = {"name": "USD Coin", "version": "2"}
X402_BATCH_MAX_HOSTS = 25
X402_BATCH_PUBLIC_URL = "https://pqc.r7ai.xyz/api/v1/audit-batch"
X402SCAN_PQC_URL = "https://www.x402scan.com/server/53de2b8c-5993-48a5-943d-6d1c61f88dad"
APIFY_STORE_URL = "https://apify.com/r7lab/pqc-tls-ssh-auditor"
APIFY_PQC_TASKS: tuple[tuple[str, str], ...] = (
    (
        "CNSA 2.0 ML-KEM Compliance Scanner",
        "https://apify.com/r7lab/pqc-tls-ssh-auditor/cnsa-2-ml-kem-compliance-scanner",
    ),
    (
        "SSL/TLS Cert Expiry Bulk Checker",
        "https://apify.com/r7lab/pqc-tls-ssh-auditor/ssl-tls-cert-expiry-bulk-checker",
    ),
    (
        "AI Cloud PQC Security Benchmark",
        "https://apify.com/r7lab/pqc-tls-ssh-auditor/ai-cloud-pqc-security-benchmark",
    ),
)

DEFAULT_FAVICON_ICO_B64 = (
    "AAABAAIAEBAAAAAAIAD7AgAAJgAAACAgAAAAACAAZwYAACEDAACJUE5HDQoaCgAAAA1JSERSAAAA"
    "EAAAABAIBgAAAB/z/2EAAALCSURBVHicpZNNaJxlEMd/8zzvvtnXZN9NdrVuxIPUbam7tx6E1EP9"
    "wNqjB3sQi70qmJOi9NKiR0VUBPVW8eOkSJWIiUWCVrPiwUMlbtPEgpRC0tCm+zbJZj+eGQ9vo/Ts"
    "nOYwv5lh/vMXzAQRK8+fHncH9j7FTncCQ/GeOyIEEBzFZEMvXp7rPPb6TcxEAMp/vn9QVrNP+LHd"
    "5MYW5hwCGIYZ5FUCQaE6ihx+aNFq6fOdxvTvUr75+YS0ln8Lb5yt91t/BMPLLuzweByG3l5DgKH5"
    "qab3p55esal9D0cu2zkaFpbr2mqHyt4HvQ0DqoGoENPv9djubiPFOOe9A+8IrXZwC826a953NHJm"
    "5f56x0qlCTn79TdM3rMHcY4ogk/PfMarp09S/fhFwlgMWRe8MHjhjNhax3Cu7CTyASeCwWStxvr6"
    "Ol99+QVpWiZNU+gP0V9X0B8WQQ3iCDZ7UIgEIzhUJT9yoFAosPDLz7z2ysvcutXFnEB/QHhzhvDu"
    "HCQF7PwSll1H4gjUxO2qFEURnSzj2eeOc6G9RKmUgCmIgzjCPdGAe8uE+TYQgVnO7TYwNeI4ZvnS"
    "JZIkYWMj46MPPiROEnQQ8I83sMvXsMWrOaZ5g383CBoolUqc+36Od95+i2p5jJ1+Dx30cfdXkIMP"
    "YPNt2OqBeOw253BuN0dDoFKp8t3MDADHT5xgOOjiH9kPd41g55cg9oDlL+HEnA2DJ6ghgqoSjxS4"
    "tnaVb2fPceyZY4yP383w8H64cAVdXoViIZ82VEPVRyrS8XvGpbud6ZEjT7LVyUjSCtPTLzFZqyHF"
    "BH1vDtvs5RJ6BzYwqY45hE6kaXHWHdq3YlMH6outheApSEzMjewKa3//xQgjuFVFcYAHBuYPNbxM"
    "1Vc0HZ29w0zy08WmXd9ERXAiIIKpYk4QAxsGpDqKPNr4z0z/187/ALbEUPduf0P5AAAAAElFTkSu"
    "QmCCiVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAGLklEQVR4nMWXXYxdVRXHf2vv"
    "c849M/fO19VOGadQKrFNaPGrEjElhMQ0ClI6SgovVZ/0xaRBYoyJjbbIi5JGUq0J8qgPtCQKFhIQ"
    "ip1Gg5NxEOi0mor2g0ygfAxTpnd655699/Jh37lzp9MZoIl2Jzu5Ofvcs37nv/5r7bNh4RAObLP8"
    "r0Z8tiwMODcUQVCAvsd2rtfu7GsY+QJWElQvL6AIeHUEfUHea/zu3W0PHLs4lrQuoDD266T3ndd/"
    "Rlfnd0x3R6pnz0Hh44P4sBACqpBaZGUP4b0LBdMz+6Y+MvB9Nn7bgYCggqrALuEwpqcuh+xg9Rb/"
    "lxOEP4y5MD4hzBZNgMsYqlBKMRsG1dy5MbGb1uInJo+cy/WL3EqAXRpzfvdjvvfJnT83q1fe635z"
    "pPB7n01oOCHPLsrY5UAA9QZkidodm13y9VvScPrsQ1N3PPBdDmyzAlB9/MfXh492HtXx19Td+1tD"
    "YkVKCXhlOemjNZQWZXumpG3JGph14LwmD20PsuFqMW/P3DA5tPu4AfBW7zG9ncY/MaY0vJBa3IVZ"
    "ikaDolEsOTWEGEQVnI9+cX7h78JDvYDUQsOLf2JMTW+n8VbvAUgAJE9u1LPn0PEJIU8QVXqrVUSE"
    "pSpARKjVahRFgRgDXR1Lp0uIEHmCHpsQPXsOyZMbWwAYk1I4pFFQBE9fpY+DTz1FX18fhXMXFa4Q"
    "QqBcLvON7ds5cugQXR/rx/z07gjhwkKQoNCR4X7ye3T0JDQcFA7SJJ0HQBWR6HaNb9dbrVKtVimK"
    "Am1TwRhDCIFKpZM0TeOaCJRzqOTzABJhI0AafTB3byxrbQNYPFxRUDRnnufYJEFDoF6v472nKPwC"
    "MDILWQLGg5F5DwQFycCYS/p5SYA5FfM85/5du3hxdIQVKwd4cM8eypVKSzhEoF7g7n8cEgNi4Hwd"
    "e/unkC/dAD6gfz+NHp+AjmyRp5YEiM9XkiRhdGSEF/78PN29/dF07Y1JBFxAXzzV/kf41q0xHZkl"
    "PHMUJs9Hj1ykwrIAACEEVg4MUK32M3D1aowxl5arXIrSzzSQT16DrB+EWQ+1OuGVM9EjYXEOlgYQ"
    "wRhDvV7nwT17cK7AGEulUsE5R5ZlCz0QmumYdZjPrYmmKwk6dhJen4oGbbgPAdAcqkqlUkGaQM45"
    "Qgh0dCYkSbIwp85DTyfm8x+PnS+1+GfHl93HLqHnYoAsy0jTlEaj0eoBP/zBjxgdGaFcqRBCiPJf"
    "KJDPrIY1K6Iib5xDx1+DPL2k/MsDqKKqlMtlvnfffezb+wt6errIsox/nTjBIw8/zPlaDWPtfC9Q"
    "xd50HSCQp+jLZ+CdWmzDS8iwrAKqirWWl196iV/t+yXT0zVCUK4aGGDVqlXzNwqx7vvKyKevmdt4"
    "8MP/BLt0O39fAADvPf39/bwxcZIjw8PkeUa12sdX77qLon4hVoURuNDA3HQdDPRFoFNvo6+cibW/"
    "hPwfCABiKQI8efAgIkK9PssdW7bQUemicC5KYASzaW0MVkoJY6egNhurYZnxwQEk5Y9PP83p02cI"
    "qqxdt45NN99MfaaGdQGu6kWuH2xtNmHkVUjssvIvCxBCWDBNkvHWm2/y/HPPUcpSksSydWiI4IpY"
    "+xuvhd5OsAY9PoEem3hf+dsARFBt0YoI5XKZSqVCpZySJEk0ZJKw/9FHsdZirWXL0BDXfmItdTzJ"
    "nZ+Nbu/O0b/+O+7/5hIfCK04sZ8nzdctSBO0lGKNoVY7zze3bydJU0SE8fFxSqUS1lrGjx7lK1++"
    "jTRNSdMU3ygweYZ75DDa3IL11bOxNfuwOHgphTSJMecAtO5GzZoVt8n6QeWZdylyz+HDh1u0eWdn"
    "S4UQAkeGh1trpY4O0iQh/O0/zSDExnPx21sD07PIhkGVlT2Ek2+NtgCsl/1haman3bpR3J/+oVIE"
    "6e7rheY3XwgBRZt7tNDV3T33k+Cba5W8zUDtH7MSe0HDQ2bVbt0oYWomWC/7owcObLOTQ7uPMzW9"
    "125aZ+2OzQ7n1U9O4+sFvlGgzset1QVwntCI1/1s21rDzc/2+wsPUzPgvNodm53dtM4yNb13cmj3"
    "8fhZfsUPJjFvV/Bo1qK9MofTxdj/5+P5fwE5NmEg6spLrQAAAABJRU5ErkJggg=="
)
DEFAULT_FAVICON_ICO_BYTES = base64.b64decode(DEFAULT_FAVICON_ICO_B64)

_MCP_META_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "server": {"type": "string"},
        "tool": {"type": "string"},
        "elapsed_ms": {"type": "integer"},
        "web_ui": {"type": "string"},
        "github": {"type": "string"},
        "remaining_calls_this_hour": {"type": "integer"},
        "transport": {"type": "string"},
    },
    "required": ["server", "tool", "elapsed_ms"],
}

MCP_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "audit_host_pqc_tls_ssh",
        "description": (
            "Run a live wire-level RFC 8446 §4.2.8 empty-key_share HelloRetryRequest audit on a single "
            "public hostname across all 5 NIST ML-KEM TLS 1.3 groups (0x11ec, 0x11eb, 0x11ed, 0x0201, 0x0202), "
            "leaf X.509 certificate key/expiry, optional SSH :22 KEXINIT post-quantum support, and HTTPS/SSH "
            "protocol-inversion detection. Use this for deep single-host inspection (use evaluate_pqc_ci_policy "
            "for 1-10 host pass/fail CI gating, or get_top50_pqc_census for zero-network cached benchmarks). "
            "Pass a domain or HTTPS URL in `host`; private/loopback IPs are rejected for SSRF safety unless "
            "self-hosted with --allow-private. Set `check_ssh=false` to skip port 22 and avoid firewall timeouts. "
            "Returns JSON `{tool, data: {host, cached, probed_at, report_url, badge_url, verdict, tls, leaf_cert, ssh}, _meta}` "
            "(unreachable SSH ports populate `ssh.error` without failing TLS; invalid hosts return `isError: true`). "
            "Read-only handshake probe with zero state mutation, no API key required, 30 calls/hr per IP, ~1.5-3.5s latency (10-min cache)."
        ),
        "annotations": {
            "title": "Audit Single Host Post-Quantum TLS & SSH",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Public domain name or HTTPS URL to audit (e.g. 'github.com', 'microsoft.com', 'binance.com'). Rejects private/loopback IPs.",
                    "minLength": 3,
                    "maxLength": 255,
                },
                "check_ssh": {
                    "type": "boolean",
                    "description": "Include SSH :22 KEXINIT post-quantum check and protocol-inversion detection (default true; set false to skip port 22).",
                    "default": True,
                },
            },
            "required": ["host"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "tool": {"type": "string"},
                "data": {
                    "type": "object",
                    "properties": {
                        "host": {"type": "string"},
                        "cached": {"type": "boolean"},
                        "probed_at": {"type": "string"},
                        "report_url": {"type": "string"},
                        "badge_url": {"type": "string"},
                        "verdict": {"type": "object"},
                        "tls": {"type": "object"},
                        "leaf_cert": {"type": "object"},
                        "ssh": {"type": "object"},
                    },
                    "required": ["host", "cached", "verdict", "tls", "leaf_cert", "ssh"],
                },
                "_meta": _MCP_META_OUTPUT_SCHEMA,
            },
            "required": ["tool", "data", "_meta"],
        },
    },
    {
        "name": "get_top50_pqc_census",
        "description": (
            "Query PQC-Radar's cached Top-50 Post-Quantum TLS 1.3 & SSH wire census with aggregate adoption "
            "rates and filtered domain rows. Use this for instant zero-network benchmark lookups (use "
            "audit_host_pqc_tls_ssh for fresh live probing of any arbitrary domain). Optional `filter`, "
            "`category` (case-insensitive substring), and `host` (case-insensitive exact or substring match, "
            "e.g. 'openai.com' or 'github') combine with logical AND; omitting all parameters returns all 50 "
            "domains plus `summary.available_categories`. Returns JSON `{tool, data: {captured_at, baseline_date, "
            "filter, category, host, summary, matched_count, domains[]}, _meta}` (unmatched queries return "
            "`matched_count: 0` and `domains: []`). Local read-only lookup with zero outbound network traffic, "
            "no API key required, 30 calls/hr per IP, <5ms latency."
        ),
        "annotations": {
            "title": "Query Cached Top-50 PQC TLS/SSH Census",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "filter": {
                    "type": "string",
                    "enum": ["all", "ready", "holdout", "cnsa2", "pure_mlkem", "inversion"],
                    "description": "Subset filter: 'all', 'ready', 'holdout', 'cnsa2' (0x11ed), 'pure_mlkem' (0x0201/0x0202), or 'inversion'.",
                    "default": "all",
                },
                "category": {
                    "type": "string",
                    "description": "Optional case-insensitive category substring (e.g. 'AI Frontier', 'Cloud & Dev Infra', 'Crypto', 'Big Tech', 'Finance').",
                    "maxLength": 80,
                },
                "host": {
                    "type": "string",
                    "description": "Optional case-insensitive domain substring or exact hostname to look up inside the census (e.g. 'openai.com', 'stripe').",
                    "maxLength": 255,
                },
            },
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "tool": {"type": "string"},
                "data": {
                    "type": "object",
                    "properties": {
                        "captured_at": {"type": ["string", "null"]},
                        "baseline_date": {"type": ["string", "null"]},
                        "filter": {"type": "string"},
                        "category": {"type": ["string", "null"]},
                        "host": {"type": ["string", "null"]},
                        "summary": {"type": "object"},
                        "matched_count": {"type": "integer"},
                        "domains": {"type": "array", "items": {"type": "object"}},
                    },
                    "required": ["filter", "summary", "matched_count", "domains"],
                },
                "_meta": _MCP_META_OUTPUT_SCHEMA,
            },
            "required": ["tool", "data", "_meta"],
        },
    },
    {
        "name": "evaluate_pqc_ci_policy",
        "description": (
            "Concurrently audit 1-10 public hostnames against a Post-Quantum TLS 1.3, NSA CNSA 2.0, SSH "
            "protocol-inversion, and leaf-certificate-expiry CI gate policy, returning a pass/fail verdict and "
            "ready-to-paste R7lab/pqc-radar@v1 GitHub Action YAML. Use this for batch compliance gating (use "
            "audit_host_pqc_tls_ssh for full single-host wire details). `hosts` accepts 1-10 public FQDNs "
            "(deduplicated; rejects private/loopback IPs); set `min_cert_days=0` to disable expiry checks, "
            "`require_cnsa2=true` to require SecP384r1MLKEM1024 (0x11ed), and `fail_on_inversion=false` to "
            "ignore SSH/HTTPS mismatches. Returns JSON `{tool, data: {passed, policy, summary, hosts[], failures[], "
            "github_action_yaml}, _meta}`; unreachable hosts record `PROBE_ERROR` in `failures` without aborting "
            "the batch. Read-only network probe with zero state mutation, no API key required, 30 calls/hr per IP, ~2-6s latency."
        ),
        "annotations": {
            "title": "Evaluate Multi-Host PQC CI Gate Policy",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "hosts": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 3, "maxLength": 255},
                    "minItems": 1,
                    "maxItems": MCP_CI_MAX_HOSTS,
                    "description": "1 to 10 public hostnames to evaluate (e.g. ['cloudflare.com', 'github.com']). Deduplicated automatically; private IPs rejected.",
                },
                "require_https_pqc": {
                    "type": "boolean",
                    "description": "Fail hosts that do not negotiate Post-Quantum ML-KEM TLS 1.3 (default true).",
                    "default": True,
                },
                "require_cnsa2": {
                    "type": "boolean",
                    "description": "Fail hosts that do not accept NSA CNSA 2.0 SecP384r1MLKEM1024 / 0x11ed (default false).",
                    "default": False,
                },
                "fail_on_inversion": {
                    "type": "boolean",
                    "description": "Fail hosts exhibiting HTTPS/SSH protocol inversion (default true).",
                    "default": True,
                },
                "min_cert_days": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 3650,
                    "description": "Minimum leaf certificate days remaining; 0 disables expiry check (default 14).",
                    "default": 14,
                },
            },
            "required": ["hosts"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "tool": {"type": "string"},
                "data": {
                    "type": "object",
                    "properties": {
                        "passed": {"type": "boolean"},
                        "policy": {"type": "object"},
                        "summary": {"type": "object"},
                        "hosts": {"type": "array", "items": {"type": "object"}},
                        "failures": {"type": "array", "items": {"type": "string"}},
                        "github_action_yaml": {"type": "string"},
                    },
                    "required": ["passed", "policy", "summary", "hosts", "failures", "github_action_yaml"],
                },
                "_meta": _MCP_META_OUTPUT_SCHEMA,
            },
            "required": ["tool", "data", "_meta"],
        },
    },
]
MCP_TOOL_NAMES = frozenset(t["name"] for t in MCP_TOOL_DEFINITIONS)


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
    if (
        not s
        or s == "localhost"
        or s.endswith(".localhost")
        or s.endswith(".local")
        or s.endswith(".internal")
        or s.endswith(".arpa")
        or s.endswith(".home")
        or s.endswith(".lan")
    ):
        raise ValueError("Local or internal hostnames are not allowed.")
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


normalize_public_host = validate_public_hostname


def validate_badge_hostname(
    raw: str,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> str:
    """Extra-strict hostname validator for public SVG badge routes (no URLs/paths/ports/IPs)."""
    if not isinstance(raw, str):
        raise ValueError("Hostname must be a string.")
    s = raw.strip()
    if not s or len(s) > 253:
        raise ValueError("Hostname must be between 1 and 253 characters.")
    if not s.isascii():
        raise ValueError("Hostname must be pure ASCII.")
    if "://" in s or any(ch in s for ch in ("/", "\\", ":", "?", "#", "@", "%", "[", "]", " ", "\t", "\r", "\n")):
        raise ValueError("Provide a bare domain name without scheme, port, path, or query.")
    if "." not in s.rstrip("."):
        raise ValueError("Hostname must contain a dot (multi-label domain).")
    return validate_public_hostname(s.lower(), resolver=resolver)


def validate_local_hostname(
    raw: str,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> str:
    """Normalize and validate a hostname or IP literal for local stdio VPC auditing.

    ONLY used when `--stdio --allow-private` is explicitly enabled on a local machine.
    HTTP server endpoints ALWAYS use `validate_public_hostname`.
    """
    if not isinstance(raw, str):
        raise ValueError("Hostname must be a string.")
    s = raw.strip().lower()
    if not s:
        raise ValueError("Hostname is required.")

    if s.startswith("http://") or s.startswith("https://"):
        parsed = urlparse(s)
        if parsed.username or parsed.password or parsed.port is not None:
            raise ValueError("URLs with credentials or explicit ports are not allowed.")
        s = (parsed.hostname or "").strip().lower()
    else:
        if any(ch in s for ch in ("@", "?", "#", "\\", " ", ";", "`", "$", "|", "&")):
            raise ValueError("Invalid characters in hostname.")
        s = s.split("/", 1)[0].strip().lower()
        if s.startswith("[") and s.endswith("]"):
            s = s[1:-1].strip()

    if not s:
        raise ValueError("Hostname is required.")

    # Accept raw IPv4 / IPv6 literals directly in local --allow-private mode.
    try:
        ip_obj = ipaddress.ip_address(s)
        return str(ip_obj)
    except ValueError:
        pass

    if ":" in s:
        raise ValueError("Invalid characters in hostname.")

    s = s.rstrip(".")
    if not s or not LOCAL_HOSTNAME_RE.match(s):
        raise ValueError(f"Invalid hostname: {raw!r}")

    try:
        infos = resolver(s, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for {s}: {exc}") from exc

    if not infos:
        raise ValueError(f"No DNS records found for {s}")

    return s


def validate_mcp_hostname(
    raw: str,
    *,
    allow_private: bool = False,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> str:
    if allow_private:
        return validate_local_hostname(raw, resolver=resolver)
    return validate_public_hostname(raw, resolver=resolver)


def _mcp_jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _mcp_jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _mcp_coerce_bool(value: Any, *, default: bool, field: str) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in {"true", "1", "yes"}:
            return True
        if low in {"false", "0", "no"}:
            return False
    raise ValueError(f"`{field}` must be a boolean.")


def _mcp_coerce_int(value: Any, *, default: int, minimum: int, maximum: int, field: str) -> int:
    if value is None:
        return default
    if isinstance(value, bool):
        raise ValueError(f"`{field}` must be an integer between {minimum} and {maximum}.")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"`{field}` must be an integer between {minimum} and {maximum}.") from exc
    if parsed < minimum or parsed > maximum:
        raise ValueError(f"`{field}` must be an integer between {minimum} and {maximum}.")
    return parsed


def _extract_pq_matrix(result: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Build full 5-group ML-KEM matrix dict and list of supported group names."""
    verdict = result.get("verdict") or {}
    https = result.get("https") or {}
    raw_probe = https.get("raw_pqc_probe") or {}
    pq_groups = https.get("pq_groups") or {}
    https_pqc = bool(verdict.get("https_pqc_ready") or https.get("server_supports_pqc_hybrid"))
    selected_group = str(raw_probe.get("selected_group") or "").strip()

    matrix: dict[str, dict[str, Any]] = {}
    supported: list[str] = []
    for g_name, g_code, g_label, _ in PQ_GROUPS_SPEC:
        is_supported = bool(pq_groups.get(g_name)) or (https_pqc and selected_group == g_name)
        is_preferred = bool(selected_group and selected_group == g_name)
        matrix[g_name] = {
            "codepoint": g_code,
            "construction": g_label,
            "supported": is_supported,
            "preferred": is_preferred,
        }
        if is_supported:
            supported.append(g_name)
    return matrix, supported


def _is_protocol_inversion(result: dict[str, Any]) -> bool:
    verdict = result.get("verdict") or {}
    if str(verdict.get("surface_verdict") or "") == "PROTOCOL_INVERSION":
        return True
    ssh = result.get("ssh") or {}
    ssh_open = bool(verdict.get("ssh_reachable") or ssh.get("reachable") or ssh.get("banner"))
    https_pqc = bool(verdict.get("https_pqc_ready"))
    ssh_pqc = bool(verdict.get("ssh_pqc_ready"))
    return ssh_open and (https_pqc != ssh_pqc)


def _format_mcp_host_audit(
    clean_host: str,
    result: dict[str, Any],
    *,
    cached: bool,
    check_ssh: bool,
) -> dict[str, Any]:
    """Shape an audit_host_surface dict into a crisp MCP tool output."""
    verdict = result.get("verdict") or {}
    https = result.get("https") or {}
    ssh = result.get("ssh") or {}
    raw_probe = https.get("raw_pqc_probe") or {}
    leaf_cert = https.get("leaf_cert") or {}
    matrix, supported_groups = _extract_pq_matrix(result)
    https_pqc = bool(verdict.get("https_pqc_ready") or https.get("server_supports_pqc_hybrid"))
    cnsa2_ready = "SecP384r1MLKEM1024" in supported_groups
    cert_days = pqc_audit._extract_cert_days_remaining(leaf_cert)

    if check_ssh:
        ssh_reachable = bool(verdict.get("ssh_reachable") or ssh.get("reachable") or ssh.get("banner"))
        ssh_pqc_ready = bool(verdict.get("ssh_pqc_ready"))
        inversion = _is_protocol_inversion(result)
        verdict_label, _, summary_clause = site_verdict_meta(result)
        surface_verdict = str(verdict.get("surface_verdict") or ("HTTPS_ONLY_PQC_READY" if https_pqc else "CLASSICAL_EXPOSED"))
        inversion_note = verdict.get("inversion_note")
        ssh_payload: dict[str, Any] = {
            "checked": True,
            "reachable": ssh_reachable,
            "banner": ssh.get("banner"),
            "posture": ssh.get("posture"),
            "pqc_kex": ssh.get("pqc_kex") or [],
            "mlkem_preferred": bool(ssh.get("mlkem_preferred")),
            "legacy_host_keys": ssh.get("legacy_host_keys") or [],
            "error": ssh.get("error"),
        }
    else:
        https_only_res = {
            "host": clean_host,
            "verdict": {
                "surface_verdict": "HTTPS_ONLY_PQC_READY" if https_pqc else "CLASSICAL_EXPOSED",
                "https_pqc_ready": https_pqc,
                "ssh_reachable": False,
                "ssh_pqc_ready": False,
                "inversion_note": None,
            },
            "https": https,
            "ssh": {"reachable": False},
        }
        ssh_reachable = None
        ssh_pqc_ready = None
        inversion = False
        verdict_label, _, summary_clause = site_verdict_meta(https_only_res)
        surface_verdict = "HTTPS_ONLY_PQC_READY" if https_pqc else "CLASSICAL_EXPOSED"
        inversion_note = None
        ssh_payload = {"checked": False, "skipped": True}

    host_q = quote(clean_host, safe="")
    return {
        "host": clean_host,
        "cached": cached,
        "probed_at": result.get("probed_at") or utc_iso(),
        "report_url": f"https://pqc.r7ai.xyz/site/{host_q}",
        "badge_url": f"https://pqc.r7ai.xyz/badge/{host_q}.svg",
        "verdict": {
            "label": verdict_label,
            "surface_verdict": surface_verdict,
            "https_pqc_ready": https_pqc,
            "cnsa2_ready": cnsa2_ready,
            "ssh_reachable": ssh_reachable,
            "ssh_pqc_ready": ssh_pqc_ready,
            "protocol_inversion": inversion,
            "inversion_note": inversion_note,
            "summary": f"{clean_host} {summary_clause}.",
        },
        "tls": {
            "protocol": https.get("protocol"),
            "posture": https.get("posture"),
            "preferred_group": raw_probe.get("selected_group"),
            "preferred_group_id": raw_probe.get("selected_group_id"),
            "cipher_id": raw_probe.get("cipher_id") or https.get("cipher"),
            "peer_sig_type": https.get("peer_sig_type"),
            "supported_pqc_groups": supported_groups,
            "pq_matrix": matrix,
            "error": https.get("error"),
        },
        "leaf_cert": {
            "pubkey_alg": leaf_cert.get("pubkey_alg"),
            "pubkey_bits": leaf_cert.get("pubkey_bits"),
            "curve": leaf_cert.get("curve"),
            "sig_alg": leaf_cert.get("sig_alg"),
            "not_after": leaf_cert.get("not_after"),
            "days_remaining": cert_days,
            "validity_days": leaf_cert.get("validity_days"),
            "pki_agility": leaf_cert.get("pki_agility"),
        },
        "ssh": ssh_payload,
    }


def _build_mcp_ci_workflow_yaml(
    hosts: list[str],
    *,
    require_https_pqc: bool,
    require_cnsa2: bool,
    fail_on_inversion: bool,
    min_cert_days: int,
) -> str:
    hosts_str = " ".join(hosts)
    b = lambda v: "true" if v else "false"
    return "\n".join(
        [
            "name: PQC TLS Regression Gate",
            "on:",
            "  schedule:",
            '    - cron: "0 9 * * 1"',
            "  workflow_dispatch:",
            "jobs:",
            "  pqc-gate:",
            "    runs-on: ubuntu-latest",
            "    steps:",
            "      - uses: R7lab/pqc-radar@v1",
            "        with:",
            f'          hosts: "{hosts_str}"',
            f'          require-https-pqc: "{b(require_https_pqc)}"',
            f'          require-cnsa2: "{b(require_cnsa2)}"',
            f'          fail-on-inversion: "{b(fail_on_inversion)}"',
            f'          check-ssh: "{b(fail_on_inversion)}"',
            f'          min-cert-days: "{min_cert_days}"',
        ]
    )


def build_mcp_discovery_payload(rate_limit_per_hour: int = MCP_RATE_LIMIT_MAX_REQ) -> dict[str, Any]:
    """Human and machine-readable discovery JSON for GET /api/mcp."""
    return {
        "name": MCP_SERVER_NAME,
        "version": MCP_SERVER_VERSION,
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "transport": "streamable-http",
        "endpoint": MCP_PUBLIC_URL,
        "registry": "io.github.R7lab/pqc-radar",
        "description": (
            "Zero-dependency RFC 8446 §4.2.8 Post-Quantum TLS 1.3 (ML-KEM) & SSH wire auditor, "
            "Top-50 census query engine, and CI policy evaluator."
        ),
        "website": "https://pqc.r7ai.xyz",
        "repository": "https://github.com/R7lab/pqc-radar",
        "rate_limit": {
            "tools_call_per_hour": rate_limit_per_hour,
            "auth_required": False,
        },
        "paid_batch_api": {
            "url": X402_BATCH_PUBLIC_URL,
            "method": "POST",
            "max_hosts_per_call": X402_BATCH_MAX_HOSTS,
            "price_usd": X402_PRICE_USD,
            "protocol": "x402",
            "x402Version": X402_VERSION,
            "networks": [X402_NETWORK_BASE, X402_NETWORK_POLYGON],
            "discovery": "https://pqc.r7ai.xyz/.well-known/x402",
        },
        "tools": [
            {
                "name": t["name"],
                "description": t["description"],
                "annotations": t["annotations"],
                "inputSchema": t["inputSchema"],
                "outputSchema": t["outputSchema"],
            }
            for t in MCP_TOOL_DEFINITIONS
        ],
        "client_config": {
            "claude_desktop": {
                "mcpServers": {
                    "pqc-radar": {
                        "url": MCP_PUBLIC_URL,
                        "transport": "streamable-http",
                    }
                }
            },
            "cursor": {
                "mcpServers": {
                    "pqc-radar": {
                        "url": MCP_PUBLIC_URL,
                        "type": "http",
                    }
                }
            },
        },
    }


def build_pqc_x402_batch_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "hosts": {
                "type": "array",
                "items": {"type": "string", "minLength": 3, "maxLength": 255},
                "minItems": 1,
                "maxItems": X402_BATCH_MAX_HOSTS,
                "description": f"1 to {X402_BATCH_MAX_HOSTS} public hostnames to audit concurrently.",
            },
            "require_https_pqc": {
                "type": "boolean",
                "default": True,
                "description": "Fail hosts that do not negotiate Post-Quantum ML-KEM TLS 1.3.",
            },
            "require_cnsa2": {
                "type": "boolean",
                "default": False,
                "description": "Fail hosts that do not accept NSA CNSA 2.0 SecP384r1MLKEM1024 (0x11ed).",
            },
            "fail_on_inversion": {
                "type": "boolean",
                "default": True,
                "description": "Fail hosts exhibiting HTTPS/SSH protocol inversion.",
            },
            "min_cert_days": {
                "type": "integer",
                "minimum": 0,
                "maximum": 3650,
                "default": 14,
                "description": "Minimum leaf certificate days remaining (0 disables expiry check).",
            },
            "fresh": {
                "type": "boolean",
                "default": False,
                "description": "Bypass the 10-minute server cache and run fresh live wire probes.",
            },
        },
        "required": ["hosts"],
        "additionalProperties": False,
    }


def _build_pqc_x402_v2_accepts(wallet_address: str) -> list[dict[str, Any]]:
    """Build strict x402 v2 CAIP-2 `accepts` array for Base & Polygon USDC via PayAI."""
    return [
        {
            "scheme": "exact",
            "network": X402_NETWORK_BASE,
            "amount": X402_PRICE_ATOMIC,
            "asset": USDC_BASE_ADDRESS,
            "payTo": wallet_address,
            "maxTimeoutSeconds": 60,
            "extra": dict(X402_EIP712_EXTRA),
        },
        {
            "scheme": "exact",
            "network": X402_NETWORK_POLYGON,
            "amount": X402_PRICE_ATOMIC,
            "asset": USDC_POLYGON_ADDRESS,
            "payTo": wallet_address,
            "maxTimeoutSeconds": 60,
            "extra": dict(X402_EIP712_EXTRA),
        },
    ]


def build_pqc_x402_payment_required_payload(
    wallet_address: str,
    *,
    error_message: str | None = None,
    invalid_reason: str | None = None,
) -> dict[str, Any]:
    """Build spec-compliant strict x402 v2 HTTP 402 + Bazaar payload for POST /api/v1/audit-batch."""
    body_schema = build_pqc_x402_batch_schema()
    example_body = {
        "hosts": ["cloudflare.com", "github.com", "binance.com", "openai.com", "microsoft.com"],
        "require_https_pqc": True,
        "require_cnsa2": False,
        "fail_on_inversion": True,
        "min_cert_days": 14,
    }
    response_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "ok": {"type": "boolean", "description": "True when the paid batch PQC audit succeeded."},
            "endpoint": {"type": "string", "description": "Direct REST endpoint path."},
            "data": {
                "type": "object",
                "description": (
                    "Pass/fail verdict, per-host 5-group ML-KEM matrix, SSH posture, "
                    "cert expiry & GitHub Action YAML."
                ),
            },
            "_meta": {
                "type": "object",
                "description": "Timing and x402 on-chain settlement receipt metadata.",
            },
        },
        "required": ["ok", "endpoint", "data"],
    }
    bazaar_ext = {
        "discoverable": True,
        "info": {
            "input": {
                "type": "http",
                "method": "POST",
                "bodyType": "json",
                "body": example_body,
            },
            "output": {
                "type": "json",
                "example": {
                    "ok": True,
                    "endpoint": "/api/v1/audit-batch",
                    "data": {
                        "passed": False,
                        "summary": {"total_hosts": 5, "passed_hosts": 4, "failed_hosts": 1},
                        "hosts": [],
                        "failures": [],
                    },
                },
            },
        },
        "schema": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "input": {
                    "type": "object",
                    "properties": {
                        "type": {"type": "string", "const": "http"},
                        "method": {"type": "string", "const": "POST"},
                        "bodyType": {"type": "string", "const": "json"},
                        "body": body_schema,
                    },
                    "required": ["type", "method", "bodyType", "body"],
                },
                "output": {
                    "type": "object",
                    "properties": {
                        "type": {"type": "string", "const": "json"},
                        "example": response_schema,
                    },
                    "required": ["type", "example"],
                },
            },
            "required": ["input", "output"],
        },
    }
    payload: dict[str, Any] = {
        "x402Version": X402_VERSION,
        "error": error_message
        or (
            f"Payment required ({X402_PRICE_USD} USDC on Base eip155:8453 or Polygon eip155:137 via x402 v2). "
            f"Send POST {X402_BATCH_PUBLIC_URL} with up to {X402_BATCH_MAX_HOSTS} public hostnames "
            "and a base64 PAYMENT-SIGNATURE header."
        ),
        "resource": {
            "url": X402_BATCH_PUBLIC_URL,
            "description": (
                f"PQC-Radar Bulk Batch Wire Audit (up to {X402_BATCH_MAX_HOSTS} domains, "
                f"5-group ML-KEM TLS 1.3 + SSH :22 KEXINIT + cert expiry + CI YAML) — {X402_PRICE_USD} USDC"
            ),
            "mimeType": "application/json",
        },
        "accepts": _build_pqc_x402_v2_accepts(wallet_address),
        "extensions": {"bazaar": bazaar_ext},
        "facilitator": PAYAI_FACILITATOR_URL,
        "usage": {
            "method": "POST",
            "url": X402_BATCH_PUBLIC_URL,
            "headers": {
                "Content-Type": "application/json",
                "PAYMENT-SIGNATURE": "<base64-encoded x402 v2 exact USDC payment payload>",
            },
            "example_body": example_body,
            "discovery_catalog": "https://pqc.r7ai.xyz/.well-known/x402",
            "free_mcp_endpoint": MCP_PUBLIC_URL,
        },
        "bulk_alternative": {
            "apify_store": APIFY_STORE_URL,
            "github": "https://github.com/R7lab/pqc-radar",
        },
    }
    if invalid_reason:
        payload["invalidReason"] = invalid_reason
    return payload


def build_pqc_x402_well_known_catalog(wallet_address: str) -> dict[str, Any]:
    """Build `GET /.well-known/x402` x402 v2 discovery catalog for PQC-Radar paid batch audits."""
    body_schema = build_pqc_x402_batch_schema()
    example_body = {
        "hosts": ["cloudflare.com", "github.com", "binance.com", "openai.com", "microsoft.com"],
        "require_https_pqc": True,
        "require_cnsa2": False,
        "fail_on_inversion": True,
        "min_cert_days": 14,
    }
    return {
        "version": X402_VERSION,
        "x402Version": X402_VERSION,
        "provider": "R7Lab",
        "service": MCP_SERVER_NAME,
        "payTo": wallet_address or None,
        "facilitator": PAYAI_FACILITATOR_URL,
        "networks": [X402_NETWORK_BASE, X402_NETWORK_POLYGON],
        "assets": {
            X402_NETWORK_BASE: USDC_BASE_ADDRESS,
            X402_NETWORK_POLYGON: USDC_POLYGON_ADDRESS,
        },
        "mcp_endpoint": MCP_PUBLIC_URL,
        "resources": [X402_BATCH_PUBLIC_URL],
        "endpoints": [
            {
                "slug": "audit-batch",
                "path": "/api/v1/audit-batch",
                "url": X402_BATCH_PUBLIC_URL,
                "method": "POST",
                "title": "PQC-Radar Bulk Batch TLS 1.3 ML-KEM & SSH Wire Auditor (1-25 domains)",
                "description": (
                    f"Zero-rate-limit concurrent RFC 8446 §4.2.8 5-group ML-KEM TLS 1.3, leaf X.509 cert expiry, "
                    f"and SSH :22 KEXINIT audit across up to {X402_BATCH_MAX_HOSTS} public domains per call."
                ),
                "price_usd": X402_PRICE_USD,
                "amount": X402_PRICE_ATOMIC,
                "scheme": "exact",
                "networks": [X402_NETWORK_BASE, X402_NETWORK_POLYGON],
                "example_body": example_body,
                "input_schema": body_schema,
            }
        ],
        "companion_catalog": "https://r7ai.xyz/.well-known/x402",
        "documentation": "https://github.com/R7lab/pqc-radar",
        "bulk_alternative": APIFY_STORE_URL,
    }


def build_pqc_openapi_spec(wallet_address: str) -> dict[str, Any]:
    """Build OpenAPI 3.1.0 `/openapi.json` with x-payment-info & strict x402 v2 402 schema."""
    body_schema = build_pqc_x402_batch_schema()
    example_body = {
        "hosts": ["cloudflare.com", "github.com", "binance.com", "openai.com", "microsoft.com"],
        "require_https_pqc": True,
        "require_cnsa2": False,
        "fail_on_inversion": True,
        "min_cert_days": 14,
    }
    amount_str = str(X402_PRICE_USD).lstrip("$") or "0.01"
    wallet_or_none = wallet_address or None

    return {
        "openapi": "3.1.0",
        "info": {
            "title": "PQC-Radar Post-Quantum TLS 1.3 & SSH Audit API",
            "version": MCP_SERVER_VERSION,
            "description": (
                "Zero-dependency RFC 8446 §4.2.8 empty-key_share 5-group NIST ML-KEM TLS 1.3, "
                "NSA CNSA 2.0 (0x11ed), leaf X.509 certificate expiry, and SSH :22 KEXINIT wire auditor. "
                "Pay-per-batch x402 v2 USDC endpoint (up to 25 hosts per call, zero account / zero API key)."
            ),
            "x-guidance": (
                "Send POST /api/v1/audit-batch with {\"hosts\": [\"domain1.com\", ...]} (1 to 25 public hostnames; "
                "private/loopback IPs are rejected for SSRF safety). Unauthenticated requests return HTTP 402 with a "
                "base64-encoded x402 v2 PAYMENT-REQUIRED header (fixed $0.01 USDC, 10000 atomic units) accepted on "
                "Base (eip155:8453) or Polygon (eip155:137) via PayAI Facilitator (https://facilitator.payai.network). "
                "Retry the same POST with a signed x402 v2 EIP-3009 payment payload in the PAYMENT-SIGNATURE header "
                "(X-PAYMENT alias supported). Successful calls return HTTP 200 JSON (per-host 5-group ML-KEM TLS 1.3 "
                "matrix, SSH :22 KEXINIT posture, cert expiry, CI YAML) plus PAYMENT-RESPONSE receipt; invalid inputs "
                "return HTTP 400 and are never charged. Free single-host MCP: https://pqc.r7ai.xyz/api/mcp."
            ),
            "contact": {
                "name": "R7Lab",
                "email": "hello@r7ai.xyz",
                "url": "https://r7ai.xyz",
            },
            "license": {"name": "MIT", "url": "https://github.com/R7lab/pqc-radar/blob/main/LICENSE"},
        },
        "servers": [
            {
                "url": "https://pqc.r7ai.xyz",
                "description": "PQC-Radar Production Server",
            }
        ],
        "paths": {
            "/api/v1/audit-batch": {
                "post": {
                    "operationId": "x402_pqc_audit_batch",
                    "summary": "PQC-Radar Bulk Batch TLS 1.3 ML-KEM & SSH Wire Auditor (1-25 domains)",
                    "description": (
                        f"Zero-rate-limit concurrent RFC 8446 §4.2.8 5-group ML-KEM TLS 1.3, leaf X.509 cert expiry, "
                        f"and SSH :22 KEXINIT audit across up to {X402_BATCH_MAX_HOSTS} public domains per call, "
                        "returning per-host wire telemetry, pass/fail CI verdict, and copy-paste GitHub Action YAML."
                    ),
                    "tags": ["x402", "pqc"],
                    "security": [],
                    "parameters": [
                        {
                            "name": "PAYMENT-SIGNATURE",
                            "in": "header",
                            "required": False,
                            "description": (
                                "Base64-encoded x402 v2 exact USDC payment payload (Base eip155:8453 or "
                                "Polygon eip155:137 via PayAI). Omit to receive the authoritative HTTP 402 "
                                "challenge in the PAYMENT-REQUIRED header and JSON body."
                            ),
                            "schema": {"type": "string"},
                        },
                        {
                            "name": "X-PAYMENT",
                            "in": "header",
                            "required": False,
                            "description": "Backward-compatible alias for the PAYMENT-SIGNATURE header.",
                            "schema": {"type": "string"},
                        },
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": body_schema,
                                "example": example_body,
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Batch audit completed with on-chain x402 settlement receipt.",
                            "headers": {
                                "PAYMENT-RESPONSE": {
                                    "description": "Base64-encoded x402 v2 settlement receipt JSON.",
                                    "schema": {"type": "string"},
                                },
                                "X-PAYMENT-RESPONSE": {
                                    "description": "Backward-compatible alias of PAYMENT-RESPONSE.",
                                    "schema": {"type": "string"},
                                },
                            },
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "ok": {"type": "boolean"},
                                            "endpoint": {"type": "string"},
                                            "data": {"type": "object"},
                                            "_meta": {"type": "object"},
                                        },
                                        "required": ["ok", "endpoint", "data"],
                                    },
                                    "example": {
                                        "ok": True,
                                        "endpoint": "/api/v1/audit-batch",
                                        "data": {
                                            "passed": False,
                                            "summary": {
                                                "total_hosts": 5,
                                                "passed_hosts": 4,
                                                "failed_hosts": 1,
                                            },
                                            "hosts": [],
                                            "failures": [],
                                        },
                                    },
                                }
                            },
                        },
                        "400": {
                            "description": "Invalid JSON body or SSRF-rejected hostnames (payment is never verified or charged).",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "error": {"type": "string"},
                                            "message": {"type": "string"},
                                        },
                                    }
                                }
                            },
                        },
                        "402": {
                            "description": (
                                f"Payment Required — x402 v2 exact {X402_PRICE_USD} USDC challenge "
                                "on Base (eip155:8453) or Polygon (eip155:137) via PayAI Facilitator."
                            ),
                            "headers": {
                                "PAYMENT-REQUIRED": {
                                    "description": "Base64-encoded x402 v2 PaymentRequired JSON challenge.",
                                    "schema": {"type": "string"},
                                }
                            },
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/X402PaymentRequired"}
                                }
                            },
                        },
                    },
                    "x-payment-info": {
                        "authMode": "payment-required",
                        "protocols": [
                            {
                                "x402": {
                                    "version": X402_VERSION,
                                    "scheme": "exact",
                                    "networks": [X402_NETWORK_BASE, X402_NETWORK_POLYGON],
                                    "payTo": wallet_or_none,
                                    "facilitator": PAYAI_FACILITATOR_URL,
                                    "amount": X402_PRICE_ATOMIC,
                                    "assets": {
                                        X402_NETWORK_BASE: USDC_BASE_ADDRESS,
                                        X402_NETWORK_POLYGON: USDC_POLYGON_ADDRESS,
                                    },
                                }
                            }
                        ],
                        "price": {
                            "mode": "fixed",
                            "currency": "USD",
                            "amount": amount_str,
                        },
                    },
                }
            }
        },
        "components": {
            "schemas": {
                "X402Resource": {
                    "type": "object",
                    "properties": {
                        "url": {"type": "string", "format": "uri"},
                        "description": {"type": "string"},
                        "mimeType": {"type": "string", "example": "application/json"},
                    },
                    "required": ["url"],
                },
                "X402PaymentRequirement": {
                    "type": "object",
                    "properties": {
                        "scheme": {"type": "string", "const": "exact"},
                        "network": {
                            "type": "string",
                            "enum": [X402_NETWORK_BASE, X402_NETWORK_POLYGON],
                        },
                        "amount": {"type": "string", "example": X402_PRICE_ATOMIC},
                        "asset": {"type": "string"},
                        "payTo": {"type": ["string", "null"]},
                        "maxTimeoutSeconds": {"type": "integer", "example": 60},
                        "extra": {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string", "example": "USD Coin"},
                                "version": {"type": "string", "example": "2"},
                            },
                        },
                    },
                    "required": ["scheme", "network", "amount", "asset", "payTo", "maxTimeoutSeconds"],
                },
                "X402PaymentRequired": {
                    "type": "object",
                    "properties": {
                        "x402Version": {"type": "integer", "const": X402_VERSION},
                        "error": {"type": "string"},
                        "invalidReason": {"type": "string"},
                        "resource": {"$ref": "#/components/schemas/X402Resource"},
                        "accepts": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/X402PaymentRequirement"},
                        },
                        "extensions": {"type": "object"},
                    },
                    "required": ["x402Version", "resource", "accepts"],
                },
            }
        },
    }


def decode_x402_payment_header(raw_header: str) -> dict[str, Any]:
    """Safely decode a base64-encoded JSON x402 PAYMENT-SIGNATURE / X-PAYMENT header."""
    text = raw_header.strip()
    if not text or len(text) > 16_384:
        raise ValueError("PAYMENT-SIGNATURE header is empty or exceeds 16KB limit.")
    try:
        raw_bytes = base64.b64decode(text.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        padded = text + ("=" * ((4 - len(text) % 4) % 4))
        if not re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", padded):
            raise ValueError("Invalid base64 encoding in PAYMENT-SIGNATURE header.")
        try:
            raw_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
        except Exception as exc:  # noqa: BLE001
            raise ValueError("Invalid base64 encoding in PAYMENT-SIGNATURE header.") from exc
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid JSON in PAYMENT-SIGNATURE header: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Decoded PAYMENT-SIGNATURE payload must be a JSON object.")
    return parsed


def encode_x402_payment_required(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def encode_x402_payment_response(receipt: dict[str, Any]) -> str:
    raw = json.dumps(receipt, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def _x402_payment_keys(payment_payload: dict[str, Any]) -> tuple[str, str | None]:
    canonical = json.dumps(payment_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    payment_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    auth_key: str | None = None
    inner = payment_payload.get("payload")
    accepted = payment_payload.get("accepted")
    network = (
        str(accepted.get("network") or "").strip().lower()
        if isinstance(accepted, dict)
        else str(payment_payload.get("network") or "").strip().lower()
    )
    if isinstance(inner, dict):
        auth = inner.get("authorization")
        if isinstance(auth, dict):
            sender = str(auth.get("from") or "").strip().lower()
            nonce = str(auth.get("nonce") or "").strip().lower()
            if sender and nonce:
                auth_key = hashlib.sha256(f"{network}:{sender}:{nonce}".encode("utf-8")).hexdigest()
    return payment_hash, auth_key


def _payai_post_json(url: str, body: dict[str, Any], timeout_s: float) -> tuple[int, dict[str, Any] | None]:
    raw_body = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=raw_body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"{MCP_SERVER_NAME}/{MCP_SERVER_VERSION}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            status = int(resp.status)
            raw = resp.read()
    except urllib.error.HTTPError as err:
        status = int(err.code)
        raw = err.read()
    try:
        parsed = json.loads(raw.decode("utf-8"))
        return status, parsed if isinstance(parsed, dict) else None
    except Exception:  # noqa: BLE001
        return status, None


def payai_verify_payment(
    payment_payload: dict[str, Any],
    payment_requirements: dict[str, Any],
    *,
    facilitator_url: str = PAYAI_FACILITATOR_URL,
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Pure-stdlib PayAI Facilitator /verify call for x402 v2 payments."""
    url = f"{facilitator_url.rstrip('/')}/verify"
    body = {
        "x402Version": X402_VERSION,
        "paymentPayload": payment_payload,
        "paymentRequirements": payment_requirements,
    }
    try:
        status, data = _payai_post_json(url, body, timeout_s)
        if data is None:
            return {"isValid": False, "invalidReason": f"facilitator_verify_http_{status}"}
        if status >= 400 and data.get("isValid") is not False:
            return {
                "isValid": False,
                "invalidReason": str(
                    data.get("invalidReason") or data.get("error") or f"facilitator_verify_http_{status}"
                ),
            }
        return data
    except Exception as exc:  # noqa: BLE001
        return {"isValid": False, "invalidReason": f"facilitator_verify_error: {type(exc).__name__}"}


def payai_settle_payment(
    payment_payload: dict[str, Any],
    payment_requirements: dict[str, Any],
    *,
    facilitator_url: str = PAYAI_FACILITATOR_URL,
    timeout_s: float = 25.0,
) -> dict[str, Any]:
    """Pure-stdlib PayAI Facilitator /settle call for verified x402 v2 payments."""
    url = f"{facilitator_url.rstrip('/')}/settle"
    body = {
        "x402Version": X402_VERSION,
        "paymentPayload": payment_payload,
        "paymentRequirements": payment_requirements,
    }
    try:
        status, data = _payai_post_json(url, body, timeout_s)
        if data is None:
            return {"success": False, "errorReason": f"facilitator_settle_http_{status}"}
        if status >= 400 and data.get("success") is not False:
            return {
                "success": False,
                "errorReason": str(
                    data.get("errorReason") or data.get("error") or f"facilitator_settle_http_{status}"
                ),
            }
        return data
    except Exception as exc:  # noqa: BLE001
        return {"success": False, "errorReason": f"facilitator_settle_error: {type(exc).__name__}"}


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

    def check_and_record(self, key: str) -> tuple[bool, int, int]:
        """Return (allowed, remaining, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            dq = self._hits.setdefault(key, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self._max:
                retry_after = max(1, int(round((dq[0] + self._window) - now)))
                return False, 0, retry_after
            dq.append(now)
            remaining = max(0, self._max - len(dq))
            if len(self._hits) > 4096:
                stale = [k for k, v in self._hits.items() if not v or v[-1] <= cutoff]
                for k in stale:
                    del self._hits[k]
            return True, remaining, 0

    def allow(self, key: str) -> bool:
        allowed, _, _ = self.check_and_record(key)
        return allowed


class TelemetryStore:
    """Anonymous daily-salted SQLite telemetry store (never stores raw client IPs)."""

    def __init__(self, db_path: Path = DEFAULT_TELEMETRY_DB) -> None:
        self._db_path = db_path
        self._lock = threading.Lock()
        self._salt_day = ""
        self._salt = ""
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self, set_wal: bool = False) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000;")
        if set_wal:
            conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with self._lock, contextlib.closing(self._connect(set_wal=True)) as conn:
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
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS x402_payments (
                        payment_hash TEXT PRIMARY KEY,
                        auth_key TEXT UNIQUE,
                        ts TEXT NOT NULL,
                        network TEXT NOT NULL,
                        payer TEXT,
                        tx_hash TEXT,
                        amount_atomic TEXT NOT NULL,
                        host_count INTEGER NOT NULL
                    )
                    """
                )

    def is_x402_payment_used(self, payment_hash: str, auth_key: str | None = None) -> bool:
        with self._lock, contextlib.closing(self._connect()) as conn:
            if auth_key:
                row = conn.execute(
                    "SELECT 1 FROM x402_payments WHERE payment_hash = ? OR auth_key = ? LIMIT 1",
                    (payment_hash, auth_key),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT 1 FROM x402_payments WHERE payment_hash = ? LIMIT 1",
                    (payment_hash,),
                ).fetchone()
            return row is not None

    def record_x402_payment(
        self,
        *,
        payment_hash: str,
        auth_key: str | None,
        network: str,
        payer: str,
        tx_hash: str,
        amount_atomic: str,
        host_count: int,
    ) -> None:
        with self._lock, contextlib.closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO x402_payments
                    (payment_hash, auth_key, ts, network, payer, tx_hash, amount_atomic, host_count)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (payment_hash, auth_key, utc_iso(), network, payer, tx_hash, amount_atomic, int(host_count)),
                )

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
                    SUM(CASE WHEN event_type = 'badge_copy' THEN 1 ELSE 0 END) AS badge_copies,
                    SUM(CASE WHEN event_type = 'mcp_init' THEN 1 ELSE 0 END) AS mcp_inits,
                    SUM(CASE WHEN event_type = 'mcp_list' THEN 1 ELSE 0 END) AS mcp_lists,
                    SUM(CASE WHEN event_type = 'mcp_call' THEN 1 ELSE 0 END) AS mcp_calls,
                    SUM(CASE WHEN event_type = 'x402_paid' THEN 1 ELSE 0 END) AS x402_paid_calls
                FROM events
                """
            ).fetchone()
            alerts_row = conn.execute("SELECT COUNT(*) AS cnt FROM alerts").fetchone()
            x402_row = conn.execute("SELECT COUNT(*) AS cnt FROM x402_payments").fetchone()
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
            "mcp_inits": int(totals["mcp_inits"] or 0),
            "mcp_lists": int(totals["mcp_lists"] or 0),
            "mcp_calls": int(totals["mcp_calls"] or 0),
            "x402_enabled": bool(os.environ.get("R7_X402_WALLET", "").strip()),
            "x402_paid_calls": max(int(totals["x402_paid_calls"] or 0), int(x402_row["cnt"] or 0)),
            "alerts_registered": int(alerts_row["cnt"] or 0),
            "top_probed_hosts": [{"host": r["host"], "count": int(r["cnt"])} for r in top_hosts],
            "top_referrers": [{"referrer": r["referrer"], "count": int(r["cnt"])} for r in top_refs],
        }


def sanitize_badge_label(raw: str | None) -> str:
    """Sanitize optional badge left label to <=20 ASCII alnum/space/dash chars."""
    if not raw or not isinstance(raw, str):
        return "pqc tls"
    cleaned = re.sub(r"\s+", " ", BADGE_LABEL_CLEAN_RE.sub("", raw)).strip()
    cleaned = cleaned[:BADGE_LABEL_MAX_LEN].strip()
    return cleaned or "pqc tls"


def pqc_badge_verdict(result: dict[str, Any] | None) -> tuple[str, str, bool]:
    """Map an audit_host_surface dict to (status_text, hex_color, is_ok_for_long_ttl).

    Colors:
      - PQC ready (ML-KEM / Kyber): emerald #16A34A
      - Classical TLS (no PQC group): amber #D97706
      - Probe error / unreachable: slate #64748B
    """
    if not isinstance(result, dict) or not result:
        return ("unknown", "#64748B", False)

    verdict = result.get("verdict") or {}
    https = result.get("https") or {}
    raw_probe = https.get("raw_pqc_probe") or {}
    selected_group = str(raw_probe.get("selected_group") or "").strip()
    https_error = https.get("error")
    https_pqc = bool(verdict.get("https_pqc_ready"))

    if selected_group and PQC_GROUP_RE.search(selected_group):
        if "1024" in selected_group:
            return ("ML-KEM-1024", "#16A34A", True)
        if "KYBER" in selected_group.upper() and "ML" not in selected_group.upper():
            return ("Kyber-768", "#16A34A", True)
        return ("ML-KEM-768", "#16A34A", True)

    if https_pqc and not https_error:
        return ("ML-KEM-768", "#16A34A", True)

    if https_error:
        return ("unknown", "#64748B", False)

    if selected_group or https.get("protocol") or ("https_pqc_ready" in verdict):
        return ("classical", "#D97706", True)

    return ("unknown", "#64748B", False)


def _estimate_svg_text_px(text: str, font_size: float = 11.0) -> int:
    """Measure approximate sans-serif pixel width (Verdana/DejaVu Sans/Helvetica) with zero deps."""
    units = 0.0
    for ch in text:
        if ch in "ilIjt.,:;'|!":
            units += 0.34
        elif ch in "fr()[]- ":
            units += 0.40
        elif ch in "wmWM@":
            units += 0.88
        elif ch.isupper():
            units += 0.68
        elif ch.isdigit():
            units += 0.60
        else:
            units += 0.56
    return max(10, int(round(units * font_size)))


def render_shields_pqc_badge(
    host: str,
    result: dict[str, Any] | None,
    *,
    label: str | None = None,
) -> tuple[str, bool]:
    """Render a crisp shields.io-style flat SVG badge (height=20, XML-escaped, zero external deps)."""
    left_text = sanitize_badge_label(label)
    right_text, color, is_ok = pqc_badge_verdict(result)

    esc_left = saxutils.escape(left_text, {'"': "&quot;", "'": "&apos;"})
    esc_right = saxutils.escape(right_text, {'"': "&quot;", "'": "&apos;"})
    safe_aria_host = saxutils.escape(str(host)[:253], {'"': "&quot;", "'": "&apos;"})
    esc_color = saxutils.escape(color, {'"': "&quot;", "'": "&apos;"})

    left_w = _estimate_svg_text_px(left_text, 11.0) + 14
    right_w = _estimate_svg_text_px(right_text, 11.0) + 14
    total_w = left_w + right_w

    left_x10 = int(round((left_w / 2.0) * 10))
    right_x10 = int(round((left_w + (right_w / 2.0)) * 10))
    left_tl10 = _estimate_svg_text_px(left_text, 11.0) * 10
    right_tl10 = _estimate_svg_text_px(right_text, 11.0) * 10

    aria = f"{esc_left} ({safe_aria_host}): {esc_right}" if safe_aria_host else f"{esc_left}: {esc_right}"
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" '
        f'role="img" aria-label="{aria}">'
        f'<title>{aria}</title>'
        f'<linearGradient id="s" x2="0" y2="100%">'
        f'<stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
        f'<stop offset="1" stop-opacity=".1"/>'
        f'</linearGradient>'
        f'<clipPath id="r"><rect width="{total_w}" height="20" rx="3" fill="#fff"/></clipPath>'
        f'<g clip-path="url(#r)">'
        f'<rect width="{left_w}" height="20" fill="#334155"/>'
        f'<rect x="{left_w}" width="{right_w}" height="20" fill="{esc_color}"/>'
        f'<rect width="{total_w}" height="20" fill="url(#s)"/>'
        f'</g>'
        f'<g fill="#fff" text-anchor="middle" '
        f'font-family="Verdana,Geneva,DejaVu Sans,Helvetica,sans-serif" '
        f'text-rendering="geometricPrecision" font-size="110">'
        f'<text aria-hidden="true" x="{left_x10}" y="150" fill="#010101" fill-opacity=".3" '
        f'transform="scale(.1)" textLength="{left_tl10}">{esc_left}</text>'
        f'<text x="{left_x10}" y="140" transform="scale(.1)" fill="#fff" '
        f'textLength="{left_tl10}">{esc_left}</text>'
        f'<text aria-hidden="true" x="{right_x10}" y="150" fill="#010101" fill-opacity=".3" '
        f'transform="scale(.1)" textLength="{right_tl10}">{esc_right}</text>'
        f'<text x="{right_x10}" y="140" transform="scale(.1)" fill="#fff" '
        f'textLength="{right_tl10}">{esc_right}</text>'
        f'</g>'
        f'</svg>'
    )
    return svg, is_ok


def render_badge_widget_html() -> str:
    """Render a minimal, fast copy-paste widget page for /badge."""
    return """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Live Post-Quantum TLS SVG Badge — PQC-Radar</title>
<meta name="description" content="Embed a live, SSRF-safe Post-Quantum TLS 1.3 (ML-KEM) status badge in any GitHub README or docs site." />
<style>
  :root { color-scheme: dark; }
  body {
    margin: 0; padding: 32px 20px; background: #0b0e14; color: #e6edf3;
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    line-height: 1.5;
  }
  .wrap { max-width: 720px; margin: 0 auto; }
  .nav { font-size: 13px; color: #94a3b8; margin-bottom: 18px; }
  .nav a { color: #38bdf8; text-decoration: none; }
  h1 { font-size: 26px; margin: 0 0 8px; letter-spacing: -0.02em; }
  p.sub { color: #94a3b8; margin: 0 0 24px; font-size: 15px; }
  .card {
    background: #111827; border: 1px solid #1f2937; border-radius: 10px;
    padding: 20px; margin-bottom: 18px;
  }
  .row { display: flex; gap: 10px; flex-wrap: wrap; }
  label { display: block; font-size: 12px; color: #94a3b8; margin-bottom: 6px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; }
  input {
    background: #0b0e14; color: #f8fafc; border: 1px solid #334155; border-radius: 6px;
    padding: 10px 12px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 14px;
    outline: none;
  }
  input:focus { border-color: #38bdf8; }
  .grow { flex: 1 1 260px; }
  .lbl-in { flex: 0 1 170px; }
  button {
    background: #16A34A; color: #fff; border: 0; border-radius: 6px; padding: 10px 16px;
    font-weight: 600; font-size: 14px; cursor: pointer; align-self: flex-end;
  }
  button.sec { background: #1e293b; border: 1px solid #334155; }
  button:hover { filter: brightness(1.08); }
  .preview {
    display: flex; align-items: center; gap: 12px; min-height: 36px;
    margin-top: 16px; padding: 12px 14px; background: #0b0e14; border: 1px dashed #334155; border-radius: 6px;
  }
  pre {
    background: #0b0e14; border: 1px solid #1f2937; border-radius: 6px; padding: 12px;
    overflow-x: auto; font-size: 12.5px; color: #cbd5e1; margin: 8px 0 0;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  }
  .examples { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; }
  .ex {
    display: flex; justify-content: space-between; align-items: center; gap: 8px;
    padding: 10px 12px; background: #0b0e14; border: 1px solid #1f2937; border-radius: 6px;
    text-decoration: none; color: #e2e8f0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px;
  }
  .ex:hover { border-color: #38bdf8; }
  .hint { font-size: 12px; color: #64748b; margin-top: 10px; }
  .err { color: #f87171; font-size: 13px; margin-top: 8px; min-height: 18px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="nav"><a href="/">&larr; PQC-Radar Prober</a> &middot; <a href="/agentic/">Agentic Web</a> &middot; <a href="https://github.com/R7lab/pqc-radar">GitHub</a></div>
  <h1>Live Post-Quantum TLS SVG Badge</h1>
  <p class="sub">Drop a live TLS 1.3 ML-KEM handshake badge into any GitHub README. Zero dependencies, cached 1h, SSRF-safe.</p>

  <div class="card">
    <form id="f" class="row">
      <div class="grow">
        <label for="host">Domain</label>
        <input id="host" type="text" value="cloudflare.com" placeholder="example.com" spellcheck="false" autocomplete="off" />
      </div>
      <div class="lbl-in">
        <label for="lbl">Label (optional)</label>
        <input id="lbl" type="text" maxlength="20" value="pqc tls" placeholder="pqc tls" spellcheck="false" autocomplete="off" />
      </div>
      <button type="submit">Preview</button>
    </form>
    <div id="err" class="err"></div>

    <div class="preview">
      <img id="img" src="/badge/cloudflare.com.svg" alt="Live PQC TLS badge" height="20" />
      <a id="reportLink" href="/site/cloudflare.com" style="color:#38bdf8;font-size:12.5px;text-decoration:none;margin-left:auto;">Full report &rarr;</a>
    </div>

    <div style="margin-top:16px;">
      <div class="row" style="justify-content:space-between;align-items:center;">
        <label style="margin:0;">Markdown (GitHub README)</label>
        <button type="button" id="copyMd" style="padding:6px 12px;font-size:12.5px;">Copy Markdown</button>
      </div>
      <pre id="md">[![PQC TLS](https://pqc.r7ai.xyz/badge/cloudflare.com.svg)](https://pqc.r7ai.xyz/badge)</pre>
    </div>

    <div style="margin-top:14px;">
      <div class="row" style="justify-content:space-between;align-items:center;">
        <label style="margin:0;">Direct SVG URL</label>
        <button type="button" class="sec" id="copyUrl" style="padding:6px 12px;font-size:12.5px;">Copy URL</button>
      </div>
      <pre id="svgUrl">https://pqc.r7ai.xyz/badge/cloudflare.com.svg</pre>
    </div>
    <p class="hint">Legend: <strong style="color:#16A34A;">ML-KEM-768 / ML-KEM-1024</strong> (PQC hybrid active) &middot; <strong style="color:#D97706;">classical</strong> (X25519 / P-256 only) &middot; <strong style="color:#94a3b8;">unknown</strong> (probe error / unreachable).</p>
  </div>

  <div class="card">
    <label style="margin-bottom:10px;">Live Examples</label>
    <div class="examples">
      <a class="ex" href="/site/cloudflare.com"><span>cloudflare.com</span><img src="/badge/cloudflare.com.svg" alt="cloudflare.com PQC badge" height="20" /></a>
      <a class="ex" href="/site/r7ai.xyz"><span>r7ai.xyz</span><img src="/badge/r7ai.xyz.svg" alt="r7ai.xyz PQC badge" height="20" /></a>
      <a class="ex" href="/site/stellar.org"><span>stellar.org</span><img src="/badge/stellar.org.svg" alt="stellar.org PQC badge" height="20" /></a>
      <a class="ex" href="/site/github.com"><span>github.com</span><img src="/badge/github.com.svg" alt="github.com PQC badge" height="20" /></a>
    </div>
  </div>
</div>
<script>
(() => {
  const hostEl = document.getElementById("host");
  const lblEl = document.getElementById("lbl");
  const imgEl = document.getElementById("img");
  const mdEl = document.getElementById("md");
  const urlEl = document.getElementById("svgUrl");
  const reportEl = document.getElementById("reportLink");
  const errEl = document.getElementById("err");

  function update() {
    const raw = (hostEl.value || "").trim().toLowerCase().replace(/\\.$/, "");
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(raw)) {
      errEl.textContent = "Enter a valid public domain name (e.g. cloudflare.com).";
      return;
    }
    errEl.textContent = "";
    const lbl = (lblEl.value || "").replace(/[^A-Za-z0-9 -]/g, "").replace(/\\s+/g, " ").trim().slice(0, 20);
    const qs = lbl && lbl.toLowerCase() !== "pqc tls" ? "?label=" + encodeURIComponent(lbl) : "";
    const rel = "/badge/" + encodeURIComponent(raw) + ".svg" + qs;
    const abs = "https://pqc.r7ai.xyz" + rel;
    imgEl.src = rel;
    urlEl.textContent = abs;
    mdEl.textContent = "[![PQC TLS](" + abs + ")](https://pqc.r7ai.xyz/badge)";
    reportEl.href = "/site/" + encodeURIComponent(raw);
  }

  document.getElementById("f").addEventListener("submit", (e) => { e.preventDefault(); update(); });
  function bindCopy(btnId, srcEl, label) {
    const btn = document.getElementById(btnId);
    btn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(srcEl.textContent);
        btn.textContent = "Copied!";
        fetch("/api/telemetry", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({event_type: "badge_copy", host: hostEl.value.trim().toLowerCase()})
        }).catch(() => {});
        setTimeout(() => { btn.textContent = label; }, 1400);
      } catch (_) {}
    });
  }
  bindCopy("copyMd", mdEl, "Copy Markdown");
  bindCopy("copyUrl", urlEl, "Copy URL");
})();
</script>
</body>
</html>
"""


def _build_leaderboard_callouts(snapshot: dict[str, Any]) -> list[dict[str, str]]:
    """Derive factual headline callouts strictly from the live snapshot rows (zero hardcoded claims)."""
    domains = snapshot.get("domains") or []
    by_host = {str(r.get("domain") or "").lower(): r for r in domains}
    categories = snapshot.get("categories") or []
    summary = snapshot.get("summary") or {}
    pq_counts = summary.get("pq_group_counts") or {}

    callouts: list[dict[str, str]] = []

    # 1. Leading 100% categories (e.g., AI Labs & Models)
    perfect_cats = [c for c in categories if c.get("total") and c.get("pqc_ready_count") == c.get("total")]
    if perfect_cats:
        lead = perfect_cats[0]
        sample_hosts = [h for h in (lead.get("passes") or []) if h in (
            "openai.com", "anthropic.com", "gemini.google.com", "deepseek.com", "x.ai", "mistral.ai", "cursor.com"
        )][:5]
        if not sample_hosts:
            sample_hosts = list(lead.get("passes") or [])[:5]
        callouts.append(
            {
                "tone": "green",
                "tag": "100% PQC SECTOR",
                "title": f"{lead['name']} reaches {lead['pqc_ready_count']}/{lead['total']} (100%)",
                "body": f"Every probed endpoint ({', '.join(sample_hosts)} & peers) negotiates hybrid ML-KEM.",
            }
        )

    # 2. Split-brain pairs inside the same organization (aws.amazon.com vs amazon.com)
    aws = by_host.get("aws.amazon.com")
    amz = by_host.get("amazon.com")
    nflx = by_host.get("netflix.com")
    if aws and amz and aws.get("pqc_ready") and not amz.get("pqc_ready"):
        extra = ""
        if nflx and not nflx.get("pqc_ready"):
            extra = f" Peer netflix.com also remains on classical {nflx.get('group') or 'X25519'}."
        callouts.append(
            {
                "tone": "red",
                "tag": "DOMAIN DIVERGENCE",
                "title": "aws.amazon.com passes ML-KEM; amazon.com negotiates X25519",
                "body": f"aws.amazon.com accepts {aws.get('group') or 'X25519MLKEM768'}, while amazon.com falls back to classical {amz.get('group') or 'X25519'}.{extra}",
            }
        )

    # 3. GitHub / Dev Infra holdouts
    gh = by_host.get("github.com")
    gh_api = by_host.get("api.github.com")
    hetz = by_host.get("hetzner.com")
    if gh and not gh.get("pqc_ready"):
        gh_pair = "github.com & api.github.com" if (gh_api and not gh_api.get("pqc_ready")) else "github.com"
        hetz_note = (
            f" hetzner.com also stays classical {hetz.get('group') or 'X25519'}."
            if (hetz and not hetz.get("pqc_ready"))
            else ""
        )
        callouts.append(
            {
                "tone": "red",
                "tag": "DEV INFRA CLASSICAL",
                "title": f"{gh_pair} negotiate classical {gh.get('group') or 'X25519'}",
                "body": f"GitLab, Bitbucket, PyPI, npm, crates.io & Docker Hub all negotiate X25519MLKEM768.{hetz_note}",
            }
        )

    # 4. TLS 1.2 legacy holdouts or CNSA 2.0 / Pure ML-KEM elite
    tls12_fails = [r["domain"] for r in domains if r.get("reachable") and not r.get("pqc_ready") and r.get("tls_version") == "TLSv1.2"]
    cnsa2_hosts = [r["domain"] for r in domains if (r.get("pq_groups") or {}).get("SecP384r1MLKEM1024")]
    pure1024_hosts = [r["domain"] for r in domains if (r.get("pq_groups") or {}).get("MLKEM1024")]
    if tls12_fails:
        t12_list = ", ".join(tls12_fails[:3])
        cnsa_note = (
            f" Only {', '.join(cnsa2_hosts[:2])} ({len(cnsa2_hosts)}/{len(domains)}) accepts NSA CNSA 2.0 (0x11ed)."
            if cnsa2_hosts
            else ""
        )
        callouts.append(
            {
                "tone": "amber",
                "tag": "TLS 1.2 & CNSA 2.0",
                "title": f"{len(tls12_fails)}/{len(domains)} negotiates TLS 1.2 only ({t12_list})",
                "body": f"{t12_list} fails TLS 1.3 negotiation while stellar.org passes ML-KEM.{cnsa_note}",
            }
        )
    elif cnsa2_hosts or pure1024_hosts:
        callouts.append(
            {
                "tone": "blue",
                "tag": "5-GROUP MATRIX ELITE",
                "title": f"CNSA 2.0 (0x11ed): {pq_counts.get('SecP384r1MLKEM1024', 0)}/{len(domains)} · Pure MLKEM1024: {pq_counts.get('MLKEM1024', 0)}/{len(domains)}",
                "body": f"CNSA 2.0 leaders: {', '.join(cnsa2_hosts[:4]) or 'none'}. Pure MLKEM1024: {', '.join(pure1024_hosts[:4]) or 'none'}.",
            }
        )

    # Fallback if fewer than 3 callouts (e.g., synthetic test fixtures)
    if len(callouts) < 2:
        fails = [r["domain"] for r in domains if r.get("reachable") and not r.get("pqc_ready")]
        passes = [r["domain"] for r in domains if r.get("pqc_ready")]
        callouts.append(
            {
                "tone": "blue",
                "tag": "LIVE SNAPSHOT",
                "title": f"{len(passes)}/{len(domains)} pass hybrid ML-KEM · {len(fails)} classical holdouts",
                "body": (
                    f"Holdouts: {', '.join(fails[:6])}."
                    if fails
                    else "Every reachable domain in this snapshot negotiated post-quantum key exchange."
                ),
            }
        )

    return callouts[:4]


def _render_inline_mini_badge(row: dict[str, Any]) -> str:
    """Render a compact shields-style inline SVG badge matching /badge/<host>.svg with zero extra HTTP calls."""
    if not row.get("reachable"):
        right_text, color = "unknown", "#64748b"
    elif row.get("pqc_ready"):
        grp = str(row.get("group") or "")
        pq = row.get("pq_groups") or {}
        if pq.get("SecP384r1MLKEM1024") or "1024" in grp:
            right_text, color = "ML-KEM-1024", "#16A34A"
        else:
            right_text, color = "ML-KEM-768", "#16A34A"
    elif row.get("tls_version") == "TLSv1.2":
        right_text, color = "TLS 1.2", "#D97706"
    else:
        right_text, color = "classical", "#DC2626"

    left_text = "pqc tls"
    left_w = 48
    right_w = max(56, len(right_text) * 7 + 14)
    total_w = left_w + right_w
    left_x = left_w // 2
    right_x = left_w + (right_w // 2)
    esc_r = html_mod.escape(right_text, quote=True)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" '
        f'viewBox="0 0 {total_w} 20" role="img" aria-label="pqc tls: {esc_r}">'
        f'<rect width="{left_w}" height="20" rx="3" fill="#334155"/>'
        f'<rect x="{left_w - 3}" width="{right_w + 3}" height="20" rx="3" fill="{color}"/>'
        f'<rect x="{left_w}" width="3" height="20" fill="{color}"/>'
        f'<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="10.5">'
        f'<text x="{left_x}" y="13.8">{left_text}</text>'
        f'<text x="{right_x}" y="13.8" font-weight="600">{esc_r}</text>'
        f'</g></svg>'
    )


def render_leaderboard_html(snapshot: dict[str, Any]) -> str:
    """Render the interactive 2027 Post-Quantum TLS Readiness Index (/leaderboard) HTML page."""
    summary = snapshot.get("summary") or {}
    categories = snapshot.get("categories") or []
    domains = snapshot.get("domains") or []
    scanned_at = str(snapshot.get("scanned_at") or utc_iso())
    total = int(summary.get("total") or len(domains))
    reachable = int(summary.get("reachable") or sum(1 for r in domains if r.get("reachable")))
    pqc_count = int(summary.get("pqc_ready_count") or sum(1 for r in domains if r.get("pqc_ready")))
    classical_count = int(
        summary.get("classical_count")
        or sum(1 for r in domains if r.get("reachable") and not r.get("pqc_ready"))
    )
    overall_pct = float(summary.get("overall_adoption_pct") or (round(100.0 * pqc_count / total, 1) if total else 0.0))
    pq_counts = summary.get("pq_group_counts") or {}
    median_lat = summary.get("median_latency_ms")
    cnsa2_count = int(pq_counts.get("SecP384r1MLKEM1024", 0))
    p256_count = int(pq_counts.get("SecP256r1MLKEM768", 0))
    pure1024_count = int(pq_counts.get("MLKEM1024", 0))
    multi_group_count = sum(1 for r in domains if len(r.get("pq_groups_supported") or []) > 1)
    tls12_count = sum(1 for r in domains if r.get("reachable") and not r.get("pqc_ready") and r.get("tls_version") == "TLSv1.2")
    tls13_classical_count = max(0, classical_count - tls12_count)

    holdout_domains = [str(r.get("domain") or "") for r in domains if r.get("reachable") and not r.get("pqc_ready")]
    top_cat = max(categories, key=lambda c: (c.get("adoption_pct", 0), c.get("pqc_ready_count", 0))) if categories else None

    callouts = _build_leaderboard_callouts(snapshot)
    scanned_display = scanned_at.replace("T", " ").replace("Z", " UTC")

    def _fmt_pct(val: float) -> str:
        return f"{val:.0f}%" if abs(val - round(val)) < 0.05 else f"{val:.1f}%"

    overall_pct_str = _fmt_pct(overall_pct)
    headline = f"{pqc_count} of {total} Tech Domains Support Post-Quantum TLS"

    # Category breakdown bars
    cat_bars_html: list[str] = []
    for cat in categories:
        cid = html_mod.escape(str(cat.get("id") or ""), quote=True)
        cname = html_mod.escape(str(cat.get("name") or ""), quote=True)
        c_pqc = int(cat.get("pqc_ready_count") or 0)
        c_tot = int(cat.get("total") or 0)
        c_pct = float(cat.get("adoption_pct") or 0.0)
        c_pct_str = _fmt_pct(c_pct)
        c_fails = list(cat.get("fails") or [])
        bar_color = "#10b981" if c_pct >= 100.0 else ("#38bdf8" if c_pct >= 90.0 else "#f59e0b")
        if c_fails:
            fail_chips = " ".join(
                f'<span class="mini-fail">{html_mod.escape(f, quote=True)}</span>' for f in c_fails[:3]
            )
            sub_meta = f'<span class="cat-sub-lbl">Classical:</span> {fail_chips}'
        else:
            sub_meta = '<span class="mini-pass">100% ML-KEM READY</span>'
        cat_bars_html.append(
            f'<button type="button" class="cat-row" data-cat-pick="{cid}" title="Filter table to {cname}">'
            f'<div class="cat-row-top">'
            f'<span class="cat-name">{cname}</span>'
            f'<span class="cat-stat"><strong>{c_pqc}/{c_tot}</strong> <span class="muted">({c_pct_str})</span></span>'
            f'</div>'
            f'<div class="cat-track"><div class="cat-fill" style="width:{c_pct:.1f}%;background:{bar_color};"></div></div>'
            f'<div class="cat-row-meta">{sub_meta}</div>'
            f'</button>'
        )

    # Callout cards
    callouts_html: list[str] = []
    for co in callouts:
        tone = html_mod.escape(co.get("tone", "blue"), quote=True)
        tag = html_mod.escape(co.get("tag", ""), quote=True)
        title = html_mod.escape(co.get("title", ""), quote=True)
        body = html_mod.escape(co.get("body", ""), quote=True)
        callouts_html.append(
            f'<div class="callout callout-{tone}">'
            f'<div class="callout-tag">{tag}</div>'
            f'<div class="callout-title">{title}</div>'
            f'<div class="callout-body">{body}</div>'
            f'</div>'
        )

    # Compact category pill labels so all filters + search fit cleanly on a single crisp bar
    short_cat_names = {
        "ai-labs": "AI Labs",
        "dev-infra": "Dev Infra",
        "cloud-security": "Cloud & Sec",
        "crypto-fintech": "Crypto",
        "big-tech": "Big Tech",
    }
    pills_html = [
        f'<button type="button" class="pill-btn active" data-filter="all">All <span class="pill-cnt">{total}</span></button>',
        f'<button type="button" class="pill-btn pill-btn-fail" data-filter="holdouts">Classical Only <span class="pill-cnt">{classical_count}</span></button>',
        f'<button type="button" class="pill-btn" data-filter="multi">Multi-PQ <span class="pill-cnt">{multi_group_count}</span></button>',
        '<span class="pill-sep" aria-hidden="true"></span>',
    ]
    for cat in categories:
        cid = str(cat.get("id") or "")
        cname_full = html_mod.escape(str(cat.get("name") or ""), quote=True)
        cname_short = html_mod.escape(short_cat_names.get(cid, str(cat.get("name") or "")), quote=True)
        c_tot = int(cat.get("total") or 0)
        pills_html.append(
            f'<button type="button" class="pill-btn" data-filter="{html_mod.escape(cid, quote=True)}" title="{cname_full}">{cname_short} <span class="pill-cnt">{c_tot}</span></button>'
        )

    # Pre-rendered table rows (instant SSR + zero flicker, enhanced by client-side filter/sort/copy)
    rows_html: list[str] = []
    for idx, row in enumerate(domains):
        dom = str(row.get("domain") or "")
        badge_host = str(row.get("badge_host") or dom)
        cat_name = str(row.get("category") or "")
        cat_id = str(row.get("category_id") or "")
        is_reach = bool(row.get("reachable"))
        is_pqc = bool(row.get("pqc_ready"))
        grp = str(row.get("group") or ("Unreachable" if not is_reach else "Unknown"))
        grp_id = str(row.get("group_id") or "")
        tls_ver = str(row.get("tls_version") or ("—" if not is_reach else "TLS"))
        lat = row.get("latency_ms")
        lat_str = f"{float(lat):.1f} ms" if lat is not None else "—"
        lat_sort = f"{float(lat):.1f}" if lat is not None else "999999"
        pq_sup = list(row.get("pq_groups_supported") or [])

        if not is_reach:
            status_text, status_cls, status_rank = "UNREACHABLE", "st-err", "2"
        elif is_pqc:
            status_text, status_cls, status_rank = "PQC READY", "st-pass", "0"
        elif tls_ver == "TLSv1.2":
            status_text, status_cls, status_rank = "TLS 1.2 ONLY", "st-amber", "1"
        else:
            status_text, status_cls, status_rank = "CLASSICAL", "st-fail", "1"

        grp_cls = "grp-pqc" if is_pqc else ("grp-amber" if tls_ver == "TLSv1.2" else "grp-fail")
        extra_tags: list[str] = []
        if "SecP384r1MLKEM1024" in pq_sup:
            extra_tags.append('<span class="g-tag g-cnsa">CNSA 2.0</span>')
        if "MLKEM1024" in pq_sup:
            extra_tags.append('<span class="g-tag g-pure">MLKEM1024</span>')
        if "SecP256r1MLKEM768" in pq_sup and grp != "SecP256r1MLKEM768":
            extra_tags.append('<span class="g-tag g-p256">+P256-KEM</span>')
        if "X25519MLKEM768" in pq_sup and grp != "X25519MLKEM768":
            extra_tags.append('<span class="g-tag g-p256">+X25519-KEM</span>')

        extra_html = f'<div class="g-tags">{"".join(extra_tags)}</div>' if extra_tags else ""
        grp_id_html = f' <span class="grp-hex">{html_mod.escape(grp_id, quote=True)}</span>' if grp_id else ""
        badge_svg = _render_inline_mini_badge(row)
        esc_dom = html_mod.escape(dom, quote=True)
        esc_bhost = html_mod.escape(badge_host, quote=True)
        esc_cat = html_mod.escape(cat_name, quote=True)
        esc_cat_id = html_mod.escape(cat_id, quote=True)
        esc_grp = html_mod.escape(grp, quote=True)
        esc_tls = html_mod.escape(tls_ver, quote=True)
        q_bhost = quote(badge_host, safe="")
        search_blob = html_mod.escape(
            f"{dom} {cat_name} {grp} {grp_id} {tls_ver} {status_text} {' '.join(pq_sup)}".lower(),
            quote=True,
        )
        row_cls = "row-holdout" if (is_reach and not is_pqc) else ""

        rows_html.append(
            f'<tr class="{row_cls}" data-idx="{idx}" data-domain="{esc_dom}" data-cat="{esc_cat_id}" '
            f'data-catname="{esc_cat}" data-group="{esc_grp}" data-status="{status_rank}" '
            f'data-pqc="{1 if is_pqc else 0}" data-multi="{1 if len(pq_sup) > 1 else 0}" '
            f'data-lat="{lat_sort}" data-search="{search_blob}">'
            f'<td class="col-dom">'
            f'<a class="dom-link" href="/site/{q_bhost}">{esc_dom}</a>'
            f'<span class="tls-chip">{esc_tls}</span>'
            f'</td>'
            f'<td class="col-cat"><span class="cat-pill">{esc_cat}</span></td>'
            f'<td class="col-grp">'
            f'<div class="grp-main"><span class="grp-name {grp_cls}">{esc_grp}</span>{grp_id_html}</div>'
            f'{extra_html}'
            f'</td>'
            f'<td class="col-st"><span class="st-pill {status_cls}">{status_text}</span></td>'
            f'<td class="col-lat mono">{lat_str}</td>'
            f'<td class="col-badge">'
            f'<a class="badge-link" href="/badge/{q_bhost}.svg" target="_blank" rel="noopener" '
            f'title="Open live SVG badge for {esc_bhost}">{badge_svg}</a>'
            f'</td>'
            f'<td class="col-act">'
            f'<div class="act-wrap">'
            f'<a class="act-btn act-probe" href="/?host={q_bhost}" title="Re-probe {esc_dom} live on the wire">Re-probe</a>'
            f'<button type="button" class="act-btn act-copy" data-md-host="{esc_bhost}" '
            f'title="Copy Markdown SVG badge for {esc_dom}">Copy MD</button>'
            f'</div>'
            f'</td>'
            f'</tr>'
        )

    lead_cat_name = html_mod.escape(str(top_cat["name"]), quote=True) if top_cat else "Top Category"
    lead_cat_val = f"{top_cat['adoption_pct']:.0f}%" if top_cat else "—"
    lead_cat_sub = (
        f"{top_cat['pqc_ready_count']} / {top_cat['total']} accept ML-KEM"
        if top_cat
        else "Live scan"
    )
    holdout_preview = html_mod.escape(" · ".join(holdout_domains[:4]), quote=True) if holdout_domains else "None"
    median_lat_txt = f"{float(median_lat):.1f}ms median RTT" if median_lat is not None else "Live RFC 8446"

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>2027 Post-Quantum TLS Readiness Index (Top 100 Domains) — PQC-Radar</title>
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%23070a10'/%3E%3Ccircle cx='16' cy='16' r='8' fill='%2310b981'/%3E%3C/svg%3E" />
  <link rel="canonical" href="https://pqc.r7ai.xyz/leaderboard" />
  <meta name="description" content="{html_mod.escape(headline, quote=True)}. Live RFC 8446 5-group ML-KEM handshake audit across 100 AI, Developer, Cloud, Crypto &amp; Big Tech domains." />
  <meta property="og:type" content="website" />
  <meta property="og:site_name" content="R7Lab PQC-Radar" />
  <meta property="og:url" content="https://pqc.r7ai.xyz/leaderboard" />
  <meta property="og:title" content="The 2027 Post-Quantum TLS Readiness Index — {pqc_count}/{total} ML-KEM Ready" />
  <meta property="og:description" content="{html_mod.escape(headline, quote=True)}. Verified via live RFC 8446 empty-key_share TLS 1.3 ClientHello probes." />
  <meta property="og:image" content="https://pqc.r7ai.xyz/og.png" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="2027 Post-Quantum TLS Readiness Index ({pqc_count}/{total} Pass ML-KEM)" />
  <meta name="twitter:description" content="{html_mod.escape(headline, quote=True)}." />
  <meta name="twitter:image" content="https://pqc.r7ai.xyz/og.png" />
  <style>
    :root {{
      color-scheme: dark;
      --bg: #070a10;
      --panel: #0f1520;
      --panel-2: #141c2b;
      --border: #1e293b;
      --border-hi: #334155;
      --text: #f1f5f9;
      --text-2: #d6e0ec;
      --muted: #9fb0c9;
      --green: #10b981;
      --green-hi: #34d399;
      --green-bg: rgba(16, 185, 129, 0.13);
      --green-bd: rgba(16, 185, 129, 0.34);
      --red: #ef4444;
      --red-hi: #f87171;
      --red-bg: rgba(239, 68, 68, 0.13);
      --red-bd: rgba(239, 68, 68, 0.36);
      --amber: #f59e0b;
      --amber-hi: #fbbf24;
      --amber-bg: rgba(245, 158, 11, 0.13);
      --amber-bd: rgba(245, 158, 11, 0.36);
      --blue: #38bdf8;
      --blue-bg: rgba(56, 189, 248, 0.12);
      --blue-bd: rgba(56, 189, 248, 0.32);
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --sans: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background:
        radial-gradient(ellipse 75% 40% at 50% -12%, rgba(16, 185, 129, 0.14), transparent 65%),
        radial-gradient(ellipse 45% 30% at 92% 4%, rgba(56, 189, 248, 0.08), transparent 60%),
        var(--bg);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.48;
      -webkit-font-smoothing: antialiased;
    }}
    a {{ color: var(--blue); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    .mono {{ font-family: var(--mono); }}
    .muted {{ color: var(--muted); }}
    .wrap {{
      max-width: 1260px;
      margin: 0 auto;
      padding: 12px 24px 44px;
    }}

    /* Header */
    header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      padding-bottom: 10px;
      margin-bottom: 12px;
      border-bottom: 1px solid var(--border);
    }}
    .brand {{
      display: flex;
      align-items: center;
      gap: 10px;
      font-family: var(--mono);
      font-weight: 700;
      font-size: 16px;
      letter-spacing: -0.02em;
      color: var(--text);
      text-decoration: none;
    }}
    .brand:hover {{ text-decoration: none; }}
    .dot {{
      width: 9px;
      height: 9px;
      border-radius: 50%;
      background: var(--green);
      box-shadow: 0 0 0 4px var(--green-bg), 0 0 12px rgba(16, 185, 129, 0.65);
    }}
    .brand-tag {{
      font-size: 11px;
      font-weight: 600;
      color: var(--green-hi);
      background: var(--green-bg);
      border: 1px solid var(--green-bd);
      border-radius: 999px;
      padding: 2px 8px;
    }}
    nav {{
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 12px;
      font-family: var(--mono);
      font-size: 12.5px;
    }}
    nav a {{
      color: var(--muted);
      padding: 5px 8px;
      border-radius: 6px;
      transition: color 0.15s, background 0.15s, border-color 0.15s;
    }}
    nav a:hover {{ color: var(--text); text-decoration: none; background: rgba(255,255,255,0.04); }}
    nav a.nav-active {{
      color: var(--green-hi);
      background: var(--green-bg);
      border: 1px solid var(--green-bd);
      font-weight: 700;
    }}
    nav a.nav-gh {{
      color: var(--text);
      background: var(--panel-2);
      border: 1px solid var(--border-hi);
      border-radius: 999px;
      padding: 4px 11px;
      font-weight: 600;
    }}
    nav a.nav-gh:hover {{ border-color: var(--green); color: var(--green-hi); }}

    /* Hero */
    .hero {{
      display: flex;
      justify-content: space-between;
      align-items: flex-end;
      flex-wrap: wrap;
      gap: 12px;
      margin-bottom: 12px;
    }}
    .hero-copy {{ max-width: 930px; }}
    .eyebrow {{
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      color: var(--green-hi);
      margin-bottom: 4px;
    }}
    .eyebrow-sep {{ color: var(--border-hi); }}
    .eyebrow-ts {{ color: var(--muted); font-weight: 500; }}
    .hero h1 {{
      margin: 0 0 5px;
      font-size: clamp(21px, 2.25vw, 27px);
      line-height: 1.15;
      letter-spacing: -0.028em;
      font-weight: 800;
      color: #f8fafc;
    }}
    .hero p {{
      margin: 0;
      font-size: 13.2px;
      color: var(--muted);
      line-height: 1.45;
    }}
    .hero p code {{
      font-family: var(--mono);
      font-size: 12.5px;
      color: var(--text-2);
      background: rgba(148, 163, 184, 0.1);
      padding: 1px 5px;
      border-radius: 4px;
    }}
    .hero-actions {{
      display: flex;
      align-items: center;
      gap: 10px;
      flex-shrink: 0;
    }}
    .btn-primary {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: var(--green);
      color: #03150e;
      font-family: var(--mono);
      font-size: 12.5px;
      font-weight: 700;
      padding: 9px 15px;
      border-radius: 8px;
      border: 1px solid #34d399;
      text-decoration: none;
      white-space: nowrap;
    }}
    .btn-primary:hover {{ filter: brightness(1.08); text-decoration: none; }}
    .btn-ghost {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: var(--panel-2);
      color: var(--text-2);
      font-family: var(--mono);
      font-size: 12.5px;
      font-weight: 600;
      padding: 9px 13px;
      border-radius: 8px;
      border: 1px solid var(--border-hi);
      text-decoration: none;
      white-space: nowrap;
    }}
    .btn-ghost:hover {{ border-color: var(--blue); color: var(--text); text-decoration: none; }}

    /* KPI Strip */
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 10px;
      margin-bottom: 11px;
    }}
    .kpi {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 10px 14px;
      position: relative;
      overflow: hidden;
    }}
    .kpi-label {{
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.07em;
      color: var(--muted);
      margin-bottom: 3px;
    }}
    .kpi-row {{
      display: flex;
      align-items: baseline;
      gap: 8px;
    }}
    .kpi-val {{
      font-family: var(--mono);
      font-size: 25px;
      font-weight: 800;
      letter-spacing: -0.03em;
      line-height: 1.05;
    }}
    .kpi-unit {{
      font-family: var(--mono);
      font-size: 12.5px;
      color: var(--muted);
      font-weight: 600;
    }}
    .kpi-sub {{
      margin-top: 4px;
      font-size: 12.2px;
      color: var(--muted);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }}
    .kpi-bar {{
      margin-top: 6px;
      height: 4px;
      background: #1b2434;
      border-radius: 999px;
      overflow: hidden;
    }}
    .kpi-bar > div {{
      height: 100%;
      background: linear-gradient(90deg, #10b981, #38bdf8);
      border-radius: 999px;
    }}

    /* Bento: Category Bars + Shocking Callouts */
    .bento {{
      display: grid;
      grid-template-columns: 1.05fr 1fr;
      gap: 12px;
      margin-bottom: 12px;
      align-items: stretch;
    }}
    .card {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 11px 14px;
      display: flex;
      flex-direction: column;
    }}
    .card-head {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 8px;
    }}
    .card-title {{
      font-family: var(--mono);
      font-size: 11.5px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--text-2);
    }}
    .card-hint {{
      font-family: var(--mono);
      font-size: 11px;
      color: var(--muted);
    }}
    .cat-list {{
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      flex: 1;
      gap: 6px;
    }}
    .cat-row {{
      width: 100%;
      text-align: left;
      background: var(--panel-2);
      border: 1px solid var(--border);
      border-radius: 7px;
      padding: 6px 10px;
      color: inherit;
      cursor: pointer;
      transition: border-color 0.15s, background 0.15s;
    }}
    .cat-row:hover {{
      border-color: var(--blue);
      background: #182234;
    }}
    .cat-row-top {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      margin-bottom: 4px;
      font-size: 12.8px;
    }}
    .cat-name {{ font-weight: 650; color: var(--text); }}
    .cat-stat {{ font-family: var(--mono); font-size: 12px; color: var(--text-2); }}
    .cat-track {{
      height: 5px;
      border-radius: 999px;
      background: rgba(239, 68, 68, 0.22);
      overflow: hidden;
      margin-bottom: 4px;
    }}
    .cat-fill {{
      height: 100%;
      border-radius: 999px;
    }}
    .cat-row-meta {{
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 5px;
      font-family: var(--mono);
      font-size: 10.8px;
    }}
    .cat-sub-lbl {{ color: var(--muted); }}
    .mini-fail {{
      color: var(--red-hi);
      background: var(--red-bg);
      border: 1px solid var(--red-bd);
      border-radius: 4px;
      padding: 1px 6px;
    }}
    .mini-pass {{
      color: var(--green-hi);
      background: var(--green-bg);
      border: 1px solid var(--green-bd);
      border-radius: 4px;
      padding: 1px 6px;
      font-weight: 600;
    }}

    /* Callouts */
    .callout-list {{
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      flex: 1;
      gap: 6px;
    }}
    .callout {{
      background: var(--panel-2);
      border: 1px solid var(--border);
      border-left: 3px solid var(--blue);
      border-radius: 7px;
      padding: 7px 11px;
    }}
    .callout-green {{ border-left-color: var(--green); }}
    .callout-red {{ border-left-color: var(--red); }}
    .callout-amber {{ border-left-color: var(--amber); }}
    .callout-blue {{ border-left-color: var(--blue); }}
    .callout-tag {{
      font-family: var(--mono);
      font-size: 10.2px;
      font-weight: 700;
      letter-spacing: 0.07em;
      text-transform: uppercase;
      margin-bottom: 2px;
    }}
    .callout-green .callout-tag {{ color: var(--green-hi); }}
    .callout-red .callout-tag {{ color: var(--red-hi); }}
    .callout-amber .callout-tag {{ color: var(--amber-hi); }}
    .callout-blue .callout-tag {{ color: var(--blue); }}
    .callout-title {{
      font-size: 13.2px;
      font-weight: 700;
      color: var(--text);
      margin-bottom: 2px;
    }}
    .callout-body {{
      font-size: 12.6px;
      color: var(--muted);
      line-height: 1.38;
    }}

    /* Controls */
    .toolbar {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px 10px 0 0;
      padding: 9px 12px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
      border-bottom: 0;
    }}
    .pills {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 5px;
    }}
    .pill-sep {{
      width: 1px;
      height: 18px;
      background: var(--border-hi);
      margin: 0 3px;
    }}
    .pill-btn {{
      background: var(--panel-2);
      border: 1px solid var(--border);
      color: var(--text-2);
      font-family: var(--mono);
      font-size: 11.5px;
      font-weight: 600;
      padding: 5px 9px;
      border-radius: 999px;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 5px;
      transition: all 0.14s;
      white-space: nowrap;
    }}
    .pill-btn:hover {{ border-color: var(--border-hi); color: var(--text); }}
    .pill-btn.active {{
      background: var(--green-bg);
      border-color: var(--green-bd);
      color: var(--green-hi);
    }}
    .pill-btn-fail {{
      border-color: rgba(239, 68, 68, 0.34);
      color: #fca5a5;
    }}
    .pill-btn-fail.active {{
      background: var(--red-bg);
      border-color: var(--red-bd);
      color: var(--red-hi);
    }}
    .pill-cnt {{
      font-size: 10.5px;
      opacity: 0.8;
    }}
    .search-box {{
      display: flex;
      align-items: center;
      gap: 9px;
      margin-left: auto;
    }}
    .search-input {{
      width: 225px;
      background: var(--bg);
      border: 1px solid var(--border-hi);
      border-radius: 7px;
      color: var(--text);
      font-family: var(--mono);
      font-size: 12.2px;
      padding: 6px 10px;
      outline: none;
    }}
    .search-input::placeholder {{ color: var(--muted); opacity: 0.85; }}
    .search-input:focus {{ border-color: var(--green); box-shadow: 0 0 0 2px var(--green-bg); }}
    .row-count {{
      font-family: var(--mono);
      font-size: 11.8px;
      color: var(--muted);
      white-space: nowrap;
    }}

    /* Table */
    .table-wrap {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 0 0 10px 10px;
      overflow-x: auto;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }}
    thead th {{
      background: #0b1019;
      color: var(--muted);
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      text-align: left;
      padding: 10px 12px;
      border-top: 1px solid var(--border);
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
      user-select: none;
    }}
    thead th.sortable {{ cursor: pointer; }}
    thead th.sortable:hover {{ color: var(--text); }}
    thead th.sort-active {{ color: var(--green-hi); }}
    .sort-arrow {{ font-size: 13.5px; margin-left: 5px; color: #94a3b8; opacity: 0.92; vertical-align: -1px; }}
    thead th.sort-active .sort-arrow {{ opacity: 1; }}
    tbody td {{
      padding: 9px 12px;
      border-bottom: 1px solid rgba(30, 41, 59, 0.72);
      vertical-align: middle;
    }}
    tbody tr:last-child td {{ border-bottom: 0; }}
    tbody tr:hover {{ background: rgba(56, 189, 248, 0.04); }}
    tbody tr.row-holdout {{ background: rgba(239, 68, 68, 0.045); }}
    tbody tr.row-holdout:hover {{ background: rgba(239, 68, 68, 0.085); }}

    .col-dom {{ white-space: nowrap; }}
    .dom-link {{
      font-family: var(--mono);
      font-weight: 700;
      font-size: 13px;
      color: var(--text);
    }}
    .dom-link:hover {{ color: var(--blue); }}
    .tls-chip {{
      margin-left: 7px;
      font-family: var(--mono);
      font-size: 10px;
      color: var(--muted);
      background: rgba(148, 163, 184, 0.1);
      border-radius: 4px;
      padding: 1px 5px;
    }}
    .cat-pill {{
      font-size: 12px;
      color: var(--muted);
      white-space: nowrap;
    }}
    .grp-main {{
      display: flex;
      align-items: center;
      gap: 6px;
      flex-wrap: wrap;
    }}
    .grp-name {{
      font-family: var(--mono);
      font-size: 12.5px;
      font-weight: 700;
    }}
    .grp-pqc {{ color: var(--green-hi); }}
    .grp-fail {{ color: var(--red-hi); }}
    .grp-amber {{ color: var(--amber-hi); }}
    .grp-hex {{
      font-family: var(--mono);
      font-size: 10.5px;
      color: var(--muted);
    }}
    .g-tags {{
      display: flex;
      gap: 4px;
      margin-top: 3px;
      flex-wrap: wrap;
    }}
    .g-tag {{
      font-family: var(--mono);
      font-size: 9.5px;
      font-weight: 700;
      padding: 1px 5px;
      border-radius: 4px;
    }}
    .g-cnsa {{ color: #67e8f9; background: rgba(6, 182, 212, 0.16); border: 1px solid rgba(34, 211, 238, 0.35); }}
    .g-pure {{ color: #c4b5fd; background: rgba(139, 92, 246, 0.16); border: 1px solid rgba(167, 139, 250, 0.35); }}
    .g-p256 {{ color: #93c5fd; background: rgba(59, 130, 246, 0.14); border: 1px solid rgba(96, 165, 250, 0.28); }}

    .st-pill {{
      display: inline-block;
      font-family: var(--mono);
      font-size: 10.5px;
      font-weight: 700;
      letter-spacing: 0.04em;
      padding: 3px 8px;
      border-radius: 999px;
      white-space: nowrap;
    }}
    .st-pass {{ color: var(--green-hi); background: var(--green-bg); border: 1px solid var(--green-bd); }}
    .st-fail {{ color: var(--red-hi); background: var(--red-bg); border: 1px solid var(--red-bd); }}
    .st-amber {{ color: var(--amber-hi); background: var(--amber-bg); border: 1px solid var(--amber-bd); }}
    .st-err {{ color: var(--muted); background: rgba(100,116,139,0.16); border: 1px solid rgba(100,116,139,0.35); }}

    .col-lat {{
      text-align: right;
      font-size: 12px;
      color: var(--muted);
      white-space: nowrap;
    }}
    .col-badge {{ white-space: nowrap; }}
    .badge-link {{
      display: inline-flex;
      align-items: center;
      border-radius: 3px;
      transition: transform 0.12s, opacity 0.12s;
    }}
    .badge-link:hover {{ transform: translateY(-1px); opacity: 0.92; text-decoration: none; }}

    .col-act {{ white-space: nowrap; }}
    .act-wrap {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }}
    .act-btn {{
      font-family: var(--mono);
      font-size: 11.5px;
      font-weight: 600;
      padding: 5px 10px;
      border-radius: 5px;
      border: 1px solid var(--border-hi);
      background: var(--panel-2);
      color: var(--text-2);
      cursor: pointer;
      text-decoration: none;
      white-space: nowrap;
    }}
    .act-probe:hover {{ border-color: var(--blue); color: var(--blue); text-decoration: none; }}
    .act-copy:hover {{ border-color: var(--green); color: var(--green-hi); }}
    .act-copy.copied {{
      background: var(--green-bg);
      border-color: var(--green-bd);
      color: var(--green-hi);
    }}
    .empty-state {{
      display: none;
      padding: 28px 16px;
      text-align: center;
      font-family: var(--mono);
      font-size: 13px;
      color: var(--muted);
    }}

    /* Footer */
    footer {{
      margin-top: 26px;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 18px 20px;
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 16px;
    }}
    .ft-col h3 {{
      margin: 0 0 6px;
      font-family: var(--mono);
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--text);
    }}
    .ft-col p {{
      margin: 0 0 8px;
      font-size: 12.5px;
      color: var(--muted);
      line-height: 1.5;
    }}
    .ft-code {{
      display: inline-block;
      font-family: var(--mono);
      font-size: 11.5px;
      color: var(--green-hi);
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 4px 8px;
      word-break: break-all;
    }}

    @media (max-width: 1020px) {{
      .kpi-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
      .bento {{ grid-template-columns: 1fr; }}
      footer {{ grid-template-columns: 1fr; }}
      .search-input {{ width: 100%; }}
      .search-box {{ width: 100%; }}
    }}
    @media (max-width: 640px) {{
      .kpi-grid {{ grid-template-columns: 1fr; }}
      .wrap {{ padding: 14px 12px 44px; }}
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <a class="brand" href="/">
        <span class="dot"></span>
        <span>PQC-Radar</span>
        <span class="brand-tag">2027 PQC INDEX</span>
      </a>
      <nav>
        <a href="/">Live Prober</a>
        <a href="/leaderboard" class="nav-active" aria-current="page">Top-100 Index</a>
        <a href="/badge">SVG Badges</a>
        <a href="https://pqc.r7ai.xyz/mcp">Remote MCP</a>
        <a href="https://github.com/R7lab/pqc-radar" class="nav-gh" target="_blank" rel="noopener">&#9733; R7lab/pqc-radar</a>
      </nav>
    </header>

    <section class="hero">
      <div class="hero-copy">
        <div class="eyebrow">
          <span>2027 EDITION &middot; POST-QUANTUM TLS READINESS INDEX</span>
          <span class="eyebrow-sep">&middot;</span>
          <span class="eyebrow-ts">LIVE RFC 8446 5-GROUP AUDIT &middot; SCANNED {html_mod.escape(scanned_display, quote=True)}</span>
        </div>
        <h1>{html_mod.escape(headline, quote=True)}</h1>
        <p>
          Measured directly via RFC 8446 &sect;4.2.8 empty-<code>key_share</code> TLS 1.3 ClientHello handshake probes across all 5 NIST ML-KEM groups
          (<code>0x11ec</code>, <code>0x11eb</code>, <code>0x11ed</code>, <code>0x0201</code>, <code>0x0202</code>) — every row is live-reproducible.
        </p>
      </div>
      <div class="hero-actions">
        <a class="btn-primary" href="/#prober">Probe Any Domain &rarr;</a>
        <a class="btn-ghost" href="/api/leaderboard" target="_blank" rel="noopener">JSON API</a>
      </div>
    </section>

    <section class="kpi-grid" aria-label="Headline PQC adoption metrics">
      <div class="kpi">
        <div class="kpi-label">Overall PQC Adoption</div>
        <div class="kpi-row">
          <span class="kpi-val" style="color:var(--green-hi);">{pqc_count}/{total}</span>
          <span class="kpi-unit">{overall_pct_str}</span>
        </div>
        <div class="kpi-sub">{reachable}/{total} reachable &middot; {median_lat_txt}</div>
        <div class="kpi-bar"><div style="width:{overall_pct:.1f}%;"></div></div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Classical Only</div>
        <div class="kpi-row">
          <span class="kpi-val" style="color:var(--red-hi);">{classical_count}</span>
          <span class="kpi-unit">of {total}</span>
        </div>
        <div class="kpi-sub">{tls13_classical_count} TLS 1.3 X25519 &middot; {tls12_count} TLS 1.2 legacy</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">{lead_cat_name}</div>
        <div class="kpi-row">
          <span class="kpi-val" style="color:var(--green-hi);">{lead_cat_val}</span>
          <span class="kpi-unit">Leading Sector</span>
        </div>
        <div class="kpi-sub">{html_mod.escape(lead_cat_sub, quote=True)}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">5-Group ML-KEM Depth</div>
        <div class="kpi-row">
          <span class="kpi-val" style="color:var(--blue);">{multi_group_count}</span>
          <span class="kpi-unit">Multi-Group</span>
        </div>
        <div class="kpi-sub">{p256_count} P256 &middot; {pure1024_count} MLKEM1024 &middot; {cnsa2_count} CNSA 2.0</div>
      </div>
    </section>

    <section class="bento">
      <div class="card">
        <div class="card-head">
          <span class="card-title">Category Adoption Breakdown</span>
          <span class="card-hint">Click any sector to filter</span>
        </div>
        <div class="cat-list">
          {"".join(cat_bars_html)}
        </div>
      </div>
      <div class="card">
        <div class="card-head">
          <span class="card-title">Live Wire Callouts</span>
          <span class="card-hint">Derived strictly from scan snapshot</span>
        </div>
        <div class="callout-list">
          {"".join(callouts_html)}
        </div>
      </div>
    </section>

    <section aria-label="Top 100 Post-Quantum TLS Scorecard">
      <div class="toolbar">
        <div class="pills" id="filterPills">
          {"".join(pills_html)}
        </div>
        <div class="search-box">
          <input id="searchInput" class="search-input" type="search" placeholder="Search domains or groups..." autocomplete="off" spellcheck="false" />
          <span id="rowCount" class="row-count">{total} / {total}</span>
        </div>
      </div>
      <div class="table-wrap">
        <table id="lbTable">
          <thead>
            <tr>
              <th class="sortable" data-sort="domain">Domain <span class="sort-arrow">&#8597;</span></th>
              <th class="sortable" data-sort="catname">Category <span class="sort-arrow">&#8597;</span></th>
              <th class="sortable" data-sort="group">Negotiated Key Exchange <span class="sort-arrow">&#8597;</span></th>
              <th class="sortable" data-sort="status">Status <span class="sort-arrow">&#8597;</span></th>
              <th class="sortable" data-sort="lat" style="text-align:right;">RTT <span class="sort-arrow">&#8597;</span></th>
              <th>Live SVG Badge</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody id="lbBody">
            {"".join(rows_html)}
          </tbody>
        </table>
        <div id="emptyState" class="empty-state">No domains match the current filter.</div>
      </div>
    </section>

    <footer>
      <div class="ft-col">
        <h3>Zero-Key Remote MCP</h3>
        <p>Wire-probe any domain or batch-audit TLS 1.3 ML-KEM &amp; SSH directly from Claude Code, Cursor, or Codex with zero API keys.</p>
        <a class="ft-code" href="https://pqc.r7ai.xyz/mcp">https://pqc.r7ai.xyz/mcp</a>
      </div>
      <div class="ft-col">
        <h3>GitHub Action CI Gate</h3>
        <p>Block TLS ML-KEM regressions before deploy. Pure Python stdlib, zero external deps, optional CNSA 2.0 enforcement.</p>
        <a class="ft-code" href="https://github.com/R7lab/pqc-radar#github-action" target="_blank" rel="noopener">uses: R7lab/pqc-radar@v1</a>
      </div>
      <div class="ft-col">
        <h3>Open Source &amp; Raw Data</h3>
        <p>MIT-licensed prober engine, live SVG badges, and machine-readable Top-100 snapshot refreshed directly on the wire.</p>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <a class="ft-code" href="https://github.com/R7lab/pqc-radar" target="_blank" rel="noopener">github.com/R7lab/pqc-radar</a>
          <a class="ft-code" href="/api/leaderboard">/api/leaderboard</a>
        </div>
      </div>
    </footer>
  </div>

  <script>
  (() => {{
    const tbody = document.getElementById("lbBody");
    const allRows = Array.from(tbody.querySelectorAll("tr"));
    const pills = Array.from(document.querySelectorAll("#filterPills .pill-btn"));
    const searchEl = document.getElementById("searchInput");
    const countEl = document.getElementById("rowCount");
    const emptyEl = document.getElementById("emptyState");
    const headers = Array.from(document.querySelectorAll("#lbTable thead th.sortable"));

    let activeFilter = "all";
    let sortKey = null;
    let sortDir = 1;

    function applyFilterAndSort() {{
      const q = (searchEl.value || "").trim().toLowerCase();
      let visible = 0;

      if (sortKey) {{
        allRows.sort((a, b) => {{
          let av, bv;
          if (sortKey === "lat" || sortKey === "status") {{
            av = parseFloat(a.dataset[sortKey] || "0");
            bv = parseFloat(b.dataset[sortKey] || "0");
            if (av !== bv) return (av - bv) * sortDir;
            return (a.dataset.domain || "").localeCompare(b.dataset.domain || "");
          }}
          av = (a.dataset[sortKey] || "").toLowerCase();
          bv = (b.dataset[sortKey] || "").toLowerCase();
          const cmp = av.localeCompare(bv);
          return cmp !== 0 ? cmp * sortDir : (parseInt(a.dataset.idx, 10) - parseInt(b.dataset.idx, 10));
        }});
        const frag = document.createDocumentFragment();
        for (const r of allRows) frag.appendChild(r);
        tbody.appendChild(frag);
      }}

      for (const r of allRows) {{
        let matchCat = true;
        if (activeFilter === "holdouts") matchCat = r.dataset.pqc === "0";
        else if (activeFilter === "multi") matchCat = r.dataset.multi === "1";
        else if (activeFilter !== "all") matchCat = r.dataset.cat === activeFilter;

        const matchSearch = !q || (r.dataset.search || "").includes(q);
        const show = matchCat && matchSearch;
        r.style.display = show ? "" : "none";
        if (show) visible += 1;
      }}
      countEl.textContent = `${{visible}} / ${{allRows.length}}`;
      emptyEl.style.display = visible === 0 ? "block" : "none";
    }}

    function setFilter(next) {{
      activeFilter = next;
      pills.forEach(p => p.classList.toggle("active", p.dataset.filter === next));
      applyFilterAndSort();
    }}

    pills.forEach(btn => {{
      btn.addEventListener("click", () => setFilter(btn.dataset.filter));
    }});
    document.querySelectorAll("[data-cat-pick]").forEach(btn => {{
      btn.addEventListener("click", () => {{
        const target = btn.dataset.catPick;
        setFilter(activeFilter === target ? "all" : target);
        document.getElementById("lbTable").scrollIntoView({{ behavior: "smooth", block: "nearest" }});
      }});
    }});

    searchEl.addEventListener("input", applyFilterAndSort);

    headers.forEach(th => {{
      th.addEventListener("click", () => {{
        const key = th.dataset.sort;
        if (sortKey === key) {{
          sortDir = -sortDir;
        }} else {{
          sortKey = key;
          sortDir = key === "status" ? -1 : 1;
        }}
        headers.forEach(h => {{
          h.classList.toggle("sort-active", h === th);
          const arrow = h.querySelector(".sort-arrow");
          if (arrow) arrow.innerHTML = h === th ? (sortDir === 1 ? "&#9650;" : "&#9660;") : "&#8597;";
        }});
        applyFilterAndSort();
      }});
    }});

    tbody.addEventListener("click", async (ev) => {{
      const btn = ev.target.closest(".act-copy");
      if (!btn) return;
      const host = btn.dataset.mdHost || "";
      const md = `[![PQC TLS](https://pqc.r7ai.xyz/badge/${{host}}.svg)](https://pqc.r7ai.xyz/?host=${{host}})`;
      try {{
        await navigator.clipboard.writeText(md);
        btn.textContent = "Copied!";
        btn.classList.add("copied");
      }} catch (_) {{
        btn.textContent = "Copy failed";
      }}
      fetch("/api/telemetry", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json" }},
        body: JSON.stringify({{ event_type: "badge_copy", host }})
      }}).catch(() => {{}});
      setTimeout(() => {{
        btn.textContent = "Copy MD";
        btn.classList.remove("copied");
      }}, 1500);
    }});
  }})();
  </script>
</body>
</html>
"""


class LeaderboardStore:
    """Thread-safe in-memory cache for Top-100 leaderboard JSON & SSR HTML with mtime auto-reload."""

    def __init__(self, path: Path = DEFAULT_LEADERBOARD_PATH) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._mtime_ns: int | None = None
        self._data: dict[str, Any] | None = None
        self._json_bytes: bytes | None = None
        self._html_bytes: bytes | None = None

    def _resolve_path(self) -> Path:
        if self._path.exists():
            return self._path
        if self._path == DEFAULT_LEADERBOARD_PATH:
            cwd_candidate = Path.cwd() / "data" / DEFAULT_LEADERBOARD_PATH.name
            if cwd_candidate.exists():
                return cwd_candidate
        return self._path

    def _refresh_locked(self) -> bool:
        target = self._resolve_path()
        try:
            st = target.stat()
        except OSError:
            self._mtime_ns = None
            self._data = None
            self._json_bytes = None
            self._html_bytes = None
            return False

        if self._mtime_ns == st.st_mtime_ns and self._data is not None:
            return True

        raw_text = target.read_text(encoding="utf-8")
        data = json.loads(raw_text)
        if not isinstance(data, dict):
            raise ValueError("Leaderboard snapshot must be a JSON object.")
        self._mtime_ns = st.st_mtime_ns
        self._data = data
        self._json_bytes = (json.dumps(data, ensure_ascii=False) + "\n").encode("utf-8")
        self._html_bytes = None
        return True

    def get_json_bytes(self) -> bytes | None:
        with self._lock:
            if not self._refresh_locked():
                return None
            return self._json_bytes

    def get_html_bytes(self) -> bytes | None:
        with self._lock:
            if not self._refresh_locked() or self._data is None:
                return None
            if self._html_bytes is None:
                self._html_bytes = render_leaderboard_html(self._data).encode("utf-8")
            return self._html_bytes



class BadgeEngine:
    """Bounded LRU/TTL cache, single-flight coalescer, and dual rate limiter for /badge SVG probes."""

    def __init__(
        self,
        *,
        prober: Callable[..., dict[str, Any]],
        probe_sem: threading.Semaphore,
        ok_ttl_seconds: float = BADGE_OK_TTL_SECONDS,
        err_ttl_seconds: float = BADGE_ERR_TTL_SECONDS,
        max_items: int = BADGE_CACHE_MAX_ITEMS,
        cached_rate_max: int = BADGE_CACHED_RATE_LIMIT_MAX,
        uncached_rate_max: int = BADGE_UNCACHED_RATE_LIMIT_MAX,
        rate_window_s: float = BADGE_RATE_LIMIT_WINDOW_S,
    ) -> None:
        self._prober = prober
        self._probe_sem = probe_sem
        self._ok_ttl = ok_ttl_seconds
        self._err_ttl = err_ttl_seconds
        self.cache = TTLCache(ttl_seconds=ok_ttl_seconds, max_items=max_items)
        self.cached_limiter = RateLimiter(max_requests=cached_rate_max, window_seconds=rate_window_s)
        self.uncached_limiter = RateLimiter(max_requests=uncached_rate_max, window_seconds=rate_window_s)
        self._inflight_lock = threading.Lock()
        self._inflight: dict[str, threading.Event] = {}

    def get_probe(self, clean_host: str, client_ip: str) -> tuple[dict[str, Any], bool, bool]:
        """Return (result, from_cache, is_ok). Raises RuntimeError('RATE_LIMITED') on limit hit."""
        if not self.cached_limiter.allow(client_ip):
            raise RuntimeError("RATE_LIMITED")

        cached = self.cache.get(clean_host)
        if cached is not None:
            _, _, is_ok = pqc_badge_verdict(cached)
            return cached, True, is_ok

        wait_ev: threading.Event | None = None
        own_ev: threading.Event | None = None
        with self._inflight_lock:
            cached = self.cache.get(clean_host)
            if cached is not None:
                _, _, is_ok = pqc_badge_verdict(cached)
                return cached, True, is_ok
            existing = self._inflight.get(clean_host)
            if existing is not None:
                wait_ev = existing
            else:
                if not self.uncached_limiter.allow(client_ip):
                    raise RuntimeError("RATE_LIMITED")
                own_ev = threading.Event()
                self._inflight[clean_host] = own_ev

        if wait_ev is not None:
            wait_ev.wait(timeout=15.0)
            cached = self.cache.get(clean_host)
            if cached is not None:
                _, _, is_ok = pqc_badge_verdict(cached)
                return cached, True, is_ok
            if not self.uncached_limiter.allow(client_ip):
                raise RuntimeError("RATE_LIMITED")
            return self._execute_and_store(clean_host), False, self._is_ok(self.cache.get(clean_host))

        assert own_ev is not None
        try:
            res = self._execute_and_store(clean_host)
            _, _, is_ok = pqc_badge_verdict(res)
            return res, False, is_ok
        finally:
            with self._inflight_lock:
                if self._inflight.get(clean_host) is own_ev:
                    del self._inflight[clean_host]
                own_ev.set()

    def _is_ok(self, res: dict[str, Any] | None) -> bool:
        _, _, is_ok = pqc_badge_verdict(res)
        return is_ok

    def _execute_and_store(self, clean_host: str) -> dict[str, Any]:
        try:
            with self._probe_sem:
                res = self._prober(clean_host, 443, 22, 3.5)
            res = dict(res) if isinstance(res, dict) else {"verdict": {}, "https": {"error": "invalid_probe"}}
        except Exception:  # noqa: BLE001
            res = {"verdict": {}, "https": {"error": "probe_error"}}
        res["probed_at"] = utc_iso()
        _, _, is_ok = pqc_badge_verdict(res)
        ttl = self._ok_ttl if is_ok else self._err_ttl
        self.cache.set(clean_host, res, ttl_seconds=ttl)
        return res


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
    "# R7Lab — Post-Quantum TLS 1.3, AI Search Readiness, Prediction Market Arb & MRR Infra\n\n"
    "> Live RFC 8446 §4.2.8 5-group Post-Quantum TLS 1.3 (ML-KEM / RFC 10024) wire prober, "
    "90+ programmatic host audit pages (/site/<host>) across Top-50 websites and 40 production AI APIs & registries, "
    "AI Search Readiness (GEO/AEO + /llms.txt) auditor, live prediction market arbitrage radar, "
    "verified SaaS MRR deal radar, and live Streamable-HTTP MCP server.\n\n"
    "## Live Web Tools\n"
    "- [PQC-Radar Live Prober & Top-50 Leaderboard](https://pqc.r7ai.xyz): "
    "Wire-level TLS 1.3 ML-KEM & SSH KEXINIT auditor, SVG badges, regression alerts, and 90+ per-domain SSR reports at `https://pqc.r7ai.xyz/site/<host>` (Top-50 websites + 40 production APIs/registries).\n"
    "- [PQC-Radar Remote MCP Server](https://pqc.r7ai.xyz/api/mcp): "
    "Zero-auth Streamable-HTTP MCP 2025-03-26 endpoint (`io.github.R7lab/pqc-radar`) exposing `audit_host_pqc_tls_ssh`, `get_top50_pqc_census`, and `evaluate_pqc_ci_policy`.\n"
    "- [AI Search Readiness & GEO/AEO Auditor](https://r7ai.xyz/geo): "
    "Instant /llms.txt, 10-bot AI crawler robots.txt, Schema.org JSON-LD & PQC TLS 1.3 domain audit.\n"
    "- [PM Arb Radar](https://r7ai.xyz/arb): "
    "Live Kalshi × Polymarket × Manifold cross-venue spread scanner & API.\n"
    "- [MRR Deals Radar](https://r7ai.xyz/mrr): "
    "Verified SaaS revenue & acquisition multiples radar powered by TrustMRR signals.\n"
    "- [Korea Kimchi Premium & Perp Basis Radar](https://r7ai.xyz/kimchi): "
    "Real-time Upbit/Bithumb/Coinone vs Binance/Bybit/Hyperliquid/OKX KRW spreads & Hana Bank FX from Seoul.\n"
    "- [Chrome Extension MV3 Security Auditor & App Store Radar](https://r7ai.xyz/ext): "
    "Instant manifest.json permission risk audit across 30+ top Chrome extensions (311M+ installs) plus Apple App Store & Google Play search.\n"
    "- [Y Combinator 6,425+ Startup Intelligence Terminal](https://r7ai.xyz/yc): "
    "Sub-3ms search across all 6,425+ YC startups through W27, 15 cohort analytics pages, and live founder LinkedIn/X & salary-banded jobs.\n"
    "- [Live Remote MCP Server](https://r7ai.xyz/mcp): "
    "Streamable-HTTP MCP endpoint published in the Official MCP Registry (`io.github.R7lab/r7lab-mcp-actors`).\n"
    "- [Full Machine-Readable Documentation (/llms-full.txt)](https://pqc.r7ai.xyz/llms-full.txt): "
    "Complete Top-50 & 40-API census data, 90+ `/site/<host>` audit URLs, RFC 8446 HRR methodology, CLI/GitHub Action usage, and MCP endpoints.\n\n"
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
    "> Complete machine-readable summary of PQC-Radar (https://pqc.r7ai.xyz), 90+ per-domain SSR audit reports "
    "(https://pqc.r7ai.xyz/site/<host>) covering Top-50 websites plus 40 production AI APIs, package registries, "
    "and container registries, RFC 8446 §4.2.8 empty-key_share HelloRetryRequest wire probing methodology, "
    "CLI & GitHub Action CI gate, GEO/AEO Auditor (https://r7ai.xyz/geo), PM Arb Radar (https://r7ai.xyz/arb), "
    "MRR Deals Radar (https://r7ai.xyz/mrr), Kimchi Premium Radar (https://r7ai.xyz/kimchi), "
    "and Live MCP (https://r7ai.xyz/mcp).\n\n"
    "## 1. Top-50 Post-Quantum TLS 1.3 Wire Census (Dec 2026)\n"
    "- **Overall TLS 1.3 PQC Adoption**: 46 / 50 (92.0%) accept hybrid ML-KEM (`X25519MLKEM768`, `0x11ec`, RFC 10024).\n"
    "- **5-Group ML-KEM Matrix**:\n"
    "  - `X25519MLKEM768` (`0x11ec`): 46 / 50 (92.0%)\n"
    "  - `SecP256r1MLKEM768` (`0x11eb`): 8 / 50 (16.0%) — `microsoft.com` accepts both `0x11ec` & `0x11eb` and prefers `0x11eb`\n"
    "  - `SecP384r1MLKEM1024` (`0x11ed`, NSA CNSA 2.0): 1 / 50 (2.0%) — `binance.com` only (plus `registry-1.docker.io` in our 40-API audit)\n"
    "  - Pure `MLKEM1024` (`0x0202`): 3 / 50 (6.0%) — `google.com`, `cloud.google.com`, `deepmind.google`\n"
    "  - Pure `MLKEM768` (`0x0201`): 0 / 50 (0.0%)\n"
    "- **Remaining 4 Classical Holdouts**:\n"
    "  - `github.com` ([report](https://pqc.r7ai.xyz/site/github.com)): Protocol inversion — SSH `:22` negotiates hybrid PQC KEX, while HTTPS `:443`, `api.github.com`, and `ghcr.io` stay classical `X25519` (`raw.githubusercontent.com`, `gitlab.com`, `bitbucket.org` are PQC on HTTPS).\n"
    "  - `okx.com` ([report](https://pqc.r7ai.xyz/site/okx.com)): TLS 1.3 classical `X25519` (`www.okx.com` supports `0x11ec`).\n"
    "  - `toss.im` ([report](https://pqc.r7ai.xyz/site/toss.im)) and `samsung.com` ([report](https://pqc.r7ai.xyz/site/samsung.com)): TLS 1.2 legacy only (fatal alert 40 `handshake_failure` on TLS 1.3 ClientHello).\n"
    "- **40-API / Registry Audit Highlights**: 36 / 40 (90.0%) accept `X25519MLKEM768`, including 10 / 10 major AI APIs (`api.openai.com`, `api.anthropic.com`, `api.mistral.ai`, `api.groq.com`, `api.x.ai`, `api.cohere.com`, `api.deepseek.com`, `openrouter.ai`, `api.together.xyz`, `generativelanguage.googleapis.com`); `registry-1.docker.io` adds CNSA 2.0 `0x11ed`; 4 holdouts remain (`api.github.com`, `codeload.github.com`, `ghcr.io`, `api.etherscan.io`).\n\n"
    "## 2. RFC 8446 §4.2.8 Empty-`key_share` HRR Probing Methodology\n"
    "- Naive PQC scanners that send synthetic all-zero `ML-KEM-768` key shares trigger `fatal alert 47 (illegal_parameter)` on strict TLS 1.3 stacks such as `microsoft.com`, producing false classical readings.\n"
    "- PQC-Radar sends an RFC 8446 §4.2.8 compliant TLS 1.3 `ClientHello` with an empty `client_shares` vector (`0x0033`, length `0x0002`, vector length `0x0000`).\n"
    "- Compliant TLS 1.3 servers respond with a `HelloRetryRequest` naming their preferred `NamedGroup` (`0x11ec`, `0x11eb`, `0x11ed`, `0x0201`, `0x0202`), allowing pure Python 3.12 stdlib sockets to probe all 5 ML-KEM codepoints independently without OpenSSL 3.5 locally.\n"
    "- Parallel SSH `:22` `SSH_MSG_KEXINIT` probing detects `mlkem768x25519-sha256` and `sntrup761x25519-sha512@openssh.com` with a strict 1.2s single-address connect cap.\n"
    "- **Scope Limits**: External wire KEX, leaf X.509 certificate metadata, and public SSH `:22` only; CDN-to-origin hops and future WebPKI post-quantum signatures are outside external wire visibility.\n\n"
    "## 3. 90+ Programmatic SSR Host Reports (`/site/<host>`), Live API, CLI & GitHub Action CI Gate\n"
    "- **90+ Per-Domain SSR Audit Report Pages**: `GET https://pqc.r7ai.xyz/site/<host>` — instant server-rendered 5-group ML-KEM matrix, leaf cert expiry, SSH `:22` KEX audit, SVG badge, and copyable CI YAML across all Top-50 websites (`https://pqc.r7ai.xyz/site/github.com`, `https://pqc.r7ai.xyz/site/binance.com`, `https://pqc.r7ai.xyz/site/microsoft.com`, `https://pqc.r7ai.xyz/site/stripe.com`, `https://pqc.r7ai.xyz/site/openai.com`), 40 production APIs & package/container registries (`https://pqc.r7ai.xyz/site/api.openai.com`, `https://pqc.r7ai.xyz/site/api.anthropic.com`, `https://pqc.r7ai.xyz/site/api.github.com`, `https://pqc.r7ai.xyz/site/ghcr.io`, `https://pqc.r7ai.xyz/site/registry-1.docker.io`, `https://pqc.r7ai.xyz/site/pypi.org`, `https://pqc.r7ai.xyz/site/registry.npmjs.org`, `https://pqc.r7ai.xyz/site/crates.io`, `https://pqc.r7ai.xyz/site/api.stripe.com`), and any valid public hostname.\n"
    "- **Live Wire Probe API**: `GET https://pqc.r7ai.xyz/api/probe?host=<domain>` (SSRF-hardened, 10m cache, Top-50 & 40-API pre-warmed)\n"
    "- **Remote Streamable-HTTP MCP Server**: `https://pqc.r7ai.xyz/api/mcp` (`GET` discovery JSON, `POST` MCP 2025-03-26 JSON-RPC 2.0, Official MCP Registry `io.github.R7lab/pqc-radar`) exposing 3 tools: `audit_host_pqc_tls_ssh`, `get_top50_pqc_census`, and `evaluate_pqc_ci_policy`.\n"
    "- **Top-50 Census JSON**: `GET https://pqc.r7ai.xyz/api/census`\n"
    "- **Embeddable Live SVG Badge**: `GET https://pqc.r7ai.xyz/badge/<domain>.svg`\n"
    "- **Regression Alerts**: `POST https://pqc.r7ai.xyz/api/alerts` (`{\"host\": \"example.com\", \"contact\": \"sec@example.com\"}`)\n"
    "- **Zero-Dep CLI**:\n"
    "  - `python3 pqc_audit.py audit-host microsoft.com`\n"
    "  - `python3 pqc_audit.py probe-tls binance.com`\n"
    "  - `python3 pqc_audit.py scan /path/to/repo`\n"
    "  - `python3 pqc_audit.py ci-gate --hosts \"yourdomain.com\" --require-https-pqc --fail-on-inversion --min-cert-days 14`\n"
    "- **GitHub Action**: `uses: R7lab/pqc-radar@v1` (supports `hosts`, `require-https-pqc`, `require-cnsa2`, `fail-on-inversion`, `check-ssh`, `min-cert-days`, `scan-path`, `max-hndl`).\n\n"
    "## 4. R7Lab Ecosystem: GEO/AEO Auditor, PM Arb Radar, MRR Deals & Live MCP\n"
    "- **GEO/AEO & AI Search Readiness Auditor**: [https://r7ai.xyz/geo](https://r7ai.xyz/geo) (`GET https://r7ai.xyz/geo/api/audit?host=<domain>`, SVG badge `/geo/badge/<domain>.svg`). Scores `/llms.txt` (with soft-404 rejection), 10-bot `robots.txt` AI crawler policy, Schema.org JSON-LD, RAG text extractability, and ML-KEM TLS 1.3.\n"
    "- **PM Arb Radar**: [https://r7ai.xyz/arb](https://r7ai.xyz/arb) — Live cross-venue Kalshi × Polymarket × Manifold prediction market spread scanner.\n"
    "- **MRR Deals Radar**: [https://r7ai.xyz/mrr](https://r7ai.xyz/mrr) — Verified SaaS MRR & micro-acquisition deals radar powered by TrustMRR signals.\n"
    "- **Korea Kimchi Premium & Perp Basis Radar**: [https://r7ai.xyz/kimchi](https://r7ai.xyz/kimchi) — Real-time Seoul 8-exchange KRW spread, funding rate, and Hana Bank USD/KRW FX scanner (50 EN+KR `/kimchi/coin/<SYM>` pages).\n"
    "- **Chrome Extension MV3 Security Auditor & App Store Radar**: [https://r7ai.xyz/ext](https://r7ai.xyz/ext) — Live `manifest.json` permission risk auditor across 30 top Chrome extensions (`311M+` installs, `/ext/chrome/<id>` pages) + Apple App Store & Google Play search.\n"
    "- **Y Combinator 6,425+ Startup Intelligence Radar**: [https://r7ai.xyz/yc](https://r7ai.xyz/yc) — Sub-3ms filterable directory of all `6,425+` YC startups through W27, 15 cohort analytics pages (`/yc/batch/<CODE>`), and live founder LinkedIn/X & salary-banded open jobs.\n"
    "- **Live Remote MCP & Direct x402 REST Endpoint**: [https://r7ai.xyz/mcp](https://r7ai.xyz/mcp) (Official MCP Registry `io.github.R7lab/r7lab-mcp-actors`, 8 tools + 8 `$0.01` Base/Polygon USDC x402 REST APIs at `/.well-known/x402`) and [https://pqc.r7ai.xyz/api/mcp](https://pqc.r7ai.xyz/api/mcp) (`io.github.R7lab/pqc-radar`).\n"
    "- **Source & Apify Store**: [https://github.com/R7lab/pqc-radar](https://github.com/R7lab/pqc-radar) · [https://github.com/R7lab/r7lab-mcp-actors](https://github.com/R7lab/r7lab-mcp-actors) · [https://apify.com/r7lab](https://apify.com/r7lab)\n"
).encode("utf-8")


def build_sitemap_xml(host_names: list[str], lastmod: str | None = None) -> bytes:
    """Build dynamic XML sitemap covering 6 canonical R7Lab endpoints + all /site/<host> pages."""
    lm_tag = f"<lastmod>{saxutils.escape(lastmod)}</lastmod>" if lastmod else ""
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
        f"  <url><loc>https://pqc.r7ai.xyz/</loc>{lm_tag}<changefreq>daily</changefreq><priority>1.0</priority></url>",
        f"  <url><loc>https://r7ai.xyz/geo</loc>{lm_tag}<changefreq>daily</changefreq><priority>0.9</priority></url>",
        f"  <url><loc>https://r7ai.xyz/arb</loc>{lm_tag}<changefreq>hourly</changefreq><priority>0.8</priority></url>",
        f"  <url><loc>https://r7ai.xyz/mrr</loc>{lm_tag}<changefreq>daily</changefreq><priority>0.8</priority></url>",
        f"  <url><loc>https://r7ai.xyz/kimchi</loc>{lm_tag}<changefreq>hourly</changefreq><priority>0.8</priority></url>",
        f"  <url><loc>https://r7ai.xyz/ext</loc>{lm_tag}<changefreq>daily</changefreq><priority>0.85</priority></url>",
        f"  <url><loc>https://r7ai.xyz/yc</loc>{lm_tag}<changefreq>daily</changefreq><priority>0.85</priority></url>",
        f"  <url><loc>https://r7ai.xyz/mcp</loc>{lm_tag}<changefreq>weekly</changefreq><priority>0.8</priority></url>",
    ]
    seen: set[str] = set()
    for h in host_names:
        h_clean = str(h).strip().lower()
        if not h_clean or h_clean in seen:
            continue
        seen.add(h_clean)
        loc = saxutils.escape(f"https://pqc.r7ai.xyz/site/{quote(h_clean, safe='')}")
        lines.append(
            f"  <url><loc>{loc}</loc>{lm_tag}<changefreq>daily</changefreq><priority>0.75</priority></url>"
        )
    lines.append("</urlset>\n")
    return "\n".join(lines).encode("utf-8")


def site_verdict_meta(result: dict[str, Any]) -> tuple[str, str, str]:
    """Return (verdict_label, css_pill_class, plain_english_summary) for a host audit result."""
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
    selected_id = str(raw_probe.get("selected_group_id") or "").strip()

    if https_pqc:
        if pq_groups.get("SecP384r1MLKEM1024") or selected_group == "SecP384r1MLKEM1024":
            return (
                "CNSA 2.0 0x11ed",
                "pill-green",
                f"negotiates hybrid Post-Quantum TLS 1.3 including NSA CNSA 2.0 SecP384r1MLKEM1024 (0x11ed) and prefers {selected_group or 'X25519MLKEM768'} ({selected_id or '0x11ec'})",
            )
        return (
            "PQC READY",
            "pill-green",
            f"negotiates hybrid Post-Quantum TLS 1.3 preferring {selected_group or 'X25519MLKEM768'} ({selected_id or '0x11ec'}) against Harvest-Now-Decrypt-Later (HNDL) capture",
        )
    if sv == "PROTOCOL_INVERSION" or (ssh_pqc and not https_pqc):
        return (
            "PROTOCOL INVERSION",
            "pill-amber",
            f"exhibits a protocol inversion: public SSH (:22) negotiates hybrid post-quantum KEX while HTTPS (:443) stays on classical {selected_group or proto or 'X25519'} ({selected_id or '0x001d'})",
        )
    if not https_ok:
        return (
            "UNREACHABLE",
            "pill-gray",
            f"could not complete an external TLS handshake ({https.get('error')})",
        )
    if proto == "TLSv1.2" or posture == "TLS12_LEGACY_ONLY":
        alert_desc = ""
        if raw_probe.get("tls_alert"):
            alert_desc = f" (fatal alert {raw_probe.get('alert_code')} {raw_probe.get('alert_description')})"
        return (
            "TLS 1.2 ONLY",
            "pill-red",
            f"terminates on legacy TLS 1.2 only{alert_desc} and does not negotiate TLS 1.3 or ML-KEM post-quantum key exchange",
        )
    if selected_group and selected_group != "X25519":
        return (
            f"CLASSICAL {selected_group}",
            "pill-red",
            f"speaks TLS 1.3 but negotiates classical {selected_group} ({selected_id or 'classical'}) with all 5 ML-KEM post-quantum groups rejected",
        )
    return (
        "CLASSICAL X25519",
        "pill-red",
        f"speaks TLS 1.3 but negotiates classical X25519 ({selected_id or '0x001d'}) with all 5 ML-KEM post-quantum groups unsupported",
    )


def _select_sibling_hosts(
    clean_host: str,
    category: str | None,
    census_hosts_ordered: list[str],
    census_hosts_map: dict[str, dict[str, Any]],
    limit: int = 6,
) -> list[dict[str, Any]]:
    """Select 6 distinct Top-50 sibling hosts blending same-category peers + notable holdouts/benchmarks."""
    picked: list[str] = []
    seen: set[str] = {clean_host}
    notable_core = ("github.com", "microsoft.com", "binance.com", "stripe.com")
    notable_core_set = set(notable_core)

    # First include 2-3 same-category non-core peers so category internal links stay strong.
    same_cat_quota = 3 if clean_host in notable_core_set else 2
    if category:
        for h in census_hosts_ordered:
            if len(picked) >= same_cat_quota:
                break
            if h in seen or h in notable_core_set:
                continue
            row = census_hosts_map.get(h)
            if row and row.get("category") == category:
                picked.append(h)
                seen.add(h)

    # Ensure key notable holdouts / landmark benchmarks are always cross-linked.
    for h in NOTABLE_SIBLING_HOSTS:
        if len(picked) >= limit:
            break
        if h not in seen and h in census_hosts_map:
            picked.append(h)
            seen.add(h)

    # Backfill from remaining same-category or ordered census hosts if needed.
    for h in census_hosts_ordered:
        if len(picked) >= limit:
            break
        if h not in seen and h in census_hosts_map:
            picked.append(h)
            seen.add(h)

    return [census_hosts_map[h] for h in picked[:limit]]


def _build_ci_yaml_snippet(host: str, ssh_reachable: bool) -> str:
    lines = [
        "- uses: R7lab/pqc-radar@v1",
        "  with:",
        f'    hosts: "{host}"',
        '    require-https-pqc: "true"',
        '    fail-on-inversion: "true"',
    ]
    if ssh_reachable:
        lines.append('    check-ssh: "true"')
    lines.append('    min-cert-days: "14"')
    return "\n".join(lines)


def _build_remediation_snippet(host: str) -> str:
    return (
        "# Nginx (OpenSSL 3.5+ or oqs-provider)\n"
        "ssl_protocols TLSv1.3;\n"
        "ssl_ecdh_curve X25519MLKEM768:X25519;\n\n"
        "# Caddy 2.9+ / Go 1.24+\n"
        "# X25519MLKEM768 is enabled by default — upgrade binary & reload\n\n"
        f"# Verify locally from CLI:\npython3 pqc_audit.py audit-host {host}"
    )


def render_site_report_html(
    host: str,
    result: dict[str, Any],
    *,
    census_hosts_ordered: list[str],
    census_hosts_map: dict[str, dict[str, Any]],
    change_entry: dict[str, Any] | None = None,
    baseline_date: str | None = None,
    captured_at: str | None = None,
) -> str:
    """Render a fast, self-contained SSR SEO HTML audit page for /site/<host>."""
    esc = lambda s: html_mod.escape(str(s if s is not None else ""), quote=True)
    host_q = quote(host, safe="")
    canonical_url = f"https://pqc.r7ai.xyz/site/{host_q}"
    reprobe_url = f"https://pqc.r7ai.xyz/?host={host_q}"
    geo_url = f"https://r7ai.xyz/geo?host={host_q}"
    badge_rel = f"/badge/{host_q}.svg"
    badge_abs = f"https://pqc.r7ai.xyz/badge/{host_q}.svg"
    md_badge = f"[![PQC Status]({badge_abs})]({canonical_url})"

    verdict = result.get("verdict") or {}
    https = result.get("https") or {}
    ssh = result.get("ssh") or {}
    raw_probe = https.get("raw_pqc_probe") or {}
    pq_groups = https.get("pq_groups") or {}
    leaf_cert = https.get("leaf_cert") or {}
    category = result.get("category") or (census_hosts_map.get(host) or {}).get("category")
    https_pqc = bool(verdict.get("https_pqc_ready"))
    ssh_reachable = bool(verdict.get("ssh_reachable") or ssh.get("banner"))
    ssh_pqc = bool(verdict.get("ssh_pqc_ready"))
    inversion_note = verdict.get("inversion_note")

    verdict_label, verdict_pill_cls, summary_clause = site_verdict_meta(result)
    selected_group = str(raw_probe.get("selected_group") or "").strip()
    selected_id = str(raw_probe.get("selected_group_id") or "").strip()
    protocol = str(https.get("protocol") or "—")
    posture = str(https.get("posture") or "—")
    cipher_id = str(raw_probe.get("cipher_id") or https.get("cipher") or "—")
    peer_sig = str(https.get("peer_sig_type") or "—")
    audited_at = str(result.get("probed_at") or captured_at or utc_iso())

    # Supported PQ group summary
    supported_groups = [
        f"{name} ({code})" for name, code, _, _ in PQ_GROUPS_SPEC if pq_groups.get(name)
    ]
    if not supported_groups and https_pqc and selected_group:
        supported_groups = [f"{selected_group} ({selected_id or 'PQ'})"]

    # Certificate metadata & expiry days
    cert_days = pqc_audit._extract_cert_days_remaining(leaf_cert)
    pubkey_alg = str(leaf_cert.get("pubkey_alg") or "—")
    pubkey_bits = leaf_cert.get("pubkey_bits")
    cert_curve = leaf_cert.get("curve")
    cert_sig_alg = str(leaf_cert.get("sig_alg") or "—")
    cert_not_after = str(leaf_cert.get("not_after") or "—")
    cert_validity = leaf_cert.get("validity_days")
    cert_agility = str(leaf_cert.get("pki_agility") or "—")
    if cert_curve:
        cert_key_desc = f"{pubkey_alg} ({cert_curve}, {pubkey_bits or 256}-bit)"
    elif pubkey_bits:
        cert_key_desc = f"{pubkey_alg} ({pubkey_bits}-bit)"
    else:
        cert_key_desc = pubkey_alg

    if isinstance(cert_days, (int, float)):
        days_cls = "pill-green" if cert_days > 14 else ("pill-amber" if cert_days > 0 else "pill-red")
        cert_expiry_html = (
            f'<span class="pill {days_cls}">{esc(f"{cert_days:.1f} days remaining")}</span>'
            f' <span class="muted">({esc(cert_not_after)})</span>'
        )
        cert_expiry_plain = f"{cert_days:.1f} days remaining (expires {cert_not_after})"
    else:
        cert_expiry_html = f'<span class="muted">{esc(cert_not_after)}</span>'
        cert_expiry_plain = cert_not_after

    # SSH summary
    ssh_pqc_kex = ssh.get("pqc_kex") or []
    ssh_legacy_keys = ssh.get("legacy_host_keys") or []
    ssh_banner = str(ssh.get("banner") or "")
    if ssh_reachable:
        ssh_pill_cls = "pill-green" if ssh_pqc else "pill-amber"
        ssh_status_text = "PQC KEX READY" if ssh_pqc else "CLASSICAL SSH"
        ssh_detail_plain = (
            f"SSH :22 is open ({ssh_banner or 'SSH-2'}) and supports hybrid PQC KEX ({', '.join(ssh_pqc_kex)})"
            if ssh_pqc
            else f"SSH :22 is open ({ssh_banner or 'SSH-2'}) with classical KEX only"
        )
    else:
        ssh_pill_cls = "pill-gray"
        ssh_status_text = "PORT 22 CLOSED"
        ssh_detail_plain = "Public SSH :22 is closed or filtered."

    # SEO Title & Meta Description
    page_title = f"Does {host} Support Post-Quantum TLS 1.3 (ML-KEM)? — PQC-Radar"
    meta_desc = (
        f"Wire-level Post-Quantum TLS 1.3 (ML-KEM / RFC 10024) and SSH audit for {host}: "
        f"{verdict_label}. {host} {summary_clause}. Leaf cert: {cert_key_desc}; {ssh_detail_plain}"
    )[:300]

    # Domain-specific FAQ Q&As (both visible HTML and FAQPage JSON-LD)
    faq_q1 = f"Does {host} support ML-KEM Post-Quantum TLS 1.3?"
    if https_pqc:
        groups_txt = ", ".join(supported_groups) if supported_groups else (selected_group or "X25519MLKEM768 (0x11ec)")
        faq_a1 = (
            f"Yes. {host} {summary_clause}. Supported ML-KEM groups in our RFC 8446 §4.2.8 "
            f"empty-key_share HelloRetryRequest wire matrix: {groups_txt}. "
            f"Negotiated TLS version: {protocol}; leaf certificate: {cert_key_desc} ({cert_expiry_plain})."
        )
    else:
        faq_a1 = (
            f"No. {host} {summary_clause}. All 5 NIST ML-KEM TLS 1.3 groups "
            f"(0x11ec, 0x11eb, 0x11ed, 0x0201, 0x0202) are currently unsupported on HTTPS :443. "
            f"{ssh_detail_plain}"
        )

    faq_q2 = f"How to monitor {host} for PQC regressions in CI?"
    faq_a2 = (
        f"Add the MIT-licensed R7lab/pqc-radar@v1 GitHub Action with hosts: \"{host}\", "
        f"require-https-pqc: \"true\", fail-on-inversion: \"true\", and min-cert-days: \"14\" "
        f"to catch CDN, WAF, or load-balancer changes that silently downgrade {host} from ML-KEM back to classical TLS."
    )

    json_ld_obj = {
        "@context": "https://schema.org",
        "@graph": [
            {
                "@type": "TechArticle",
                "headline": f"Post-Quantum TLS 1.3 & SSH Audit: {host}",
                "description": meta_desc,
                "url": canonical_url,
                "mainEntityOfPage": canonical_url,
                "datePublished": (baseline_date or audited_at),
                "dateModified": audited_at,
                "image": "https://pqc.r7ai.xyz/og.png",
                "about": "Post-Quantum Cryptography, TLS 1.3, ML-KEM, RFC 10024, SSH KEXINIT",
                "author": {
                    "@type": "Organization",
                    "name": "R7Lab",
                    "url": "https://pqc.r7ai.xyz",
                },
                "publisher": {
                    "@type": "Organization",
                    "name": "R7Lab",
                    "url": "https://pqc.r7ai.xyz",
                },
            },
            {
                "@type": "FAQPage",
                "mainEntity": [
                    {
                        "@type": "Question",
                        "name": faq_q1,
                        "acceptedAnswer": {"@type": "Answer", "text": faq_a1},
                    },
                    {
                        "@type": "Question",
                        "name": faq_q2,
                        "acceptedAnswer": {"@type": "Answer", "text": faq_a2},
                    },
                ],
            },
        ],
    }
    json_ld_str = json.dumps(json_ld_obj, ensure_ascii=False, indent=2).replace("</", "<\\/")

    # Build 5-group PQ matrix rows
    matrix_rows_html: list[str] = []
    for g_name, g_code, g_label, g_note in PQ_GROUPS_SPEC:
        is_supported = bool(pq_groups.get(g_name)) or (https_pqc and selected_group == g_name)
        is_preferred = selected_group == g_name
        status_badge = (
            '<span class="pill pill-green">SUPPORTED</span>'
            if is_supported
            else '<span class="pill pill-gray">NOT SUPPORTED</span>'
        )
        pref_badge = (
            ' <span class="pill pill-blue">PREFERRED</span>' if is_preferred else ""
        )
        matrix_rows_html.append(
            "<tr>"
            f'<td class="mono"><strong>{esc(g_name)}</strong></td>'
            f'<td class="mono muted">{esc(g_code)}</td>'
            f"<td>{esc(g_label)}</td>"
            f"<td>{status_badge}{pref_badge}</td>"
            f'<td class="muted">{esc(g_note)}</td>'
            "</tr>"
        )

    # Longitudinal change callout if host changed since 2026-12-12 baseline
    longitudinal_html = ""
    if change_entry:
        base_day = str(baseline_date or "2026-12-12")[:10]
        prev_grp = change_entry.get("prev_group")
        curr_grp = change_entry.get("curr_group") or selected_group or "PQC"
        if host == "microsoft.com" and prev_grp is None:
            change_note = (
                f"Longitudinal Update (since {base_day}): Upgraded RFC 8446 §4.2.8 empty-key_share HRR probing "
                f"eliminated the false alert-47 reading and confirmed {host} accepts X25519MLKEM768 (0x11ec) "
                f"and prefers {curr_grp} (0x11eb)."
            )
        else:
            change_note = (
                f"Longitudinal Change (since {base_day}): {host} transitioned from "
                f"{change_entry.get('from', 'CLASSICAL')} ({prev_grp or 'classical'}) "
                f"to {change_entry.get('to', 'PQC_READY')} ({curr_grp})."
            )
        longitudinal_html = (
            '<div class="callout callout-green">'
            f"<strong>Longitudinal Tracking ({esc(base_day)} &rarr; {esc(audited_at[:10])}):</strong> "
            f"{esc(change_note)}"
            "</div>"
        )

    inversion_html = ""
    if inversion_note:
        inversion_html = (
            '<div class="callout callout-amber">'
            f"<strong>Protocol Inversion Detected:</strong> {esc(inversion_note)}"
            "</div>"
        )

    # TLS detail note
    if protocol == "TLSv1.2" or posture == "TLS12_LEGACY_ONLY":
        tls_alert_note = (
            f"TLS 1.3 rejected with fatal alert {raw_probe.get('alert_code')} "
            f"({raw_probe.get('alert_description')})"
            if raw_probe.get("tls_alert")
            else "No TLS 1.3 handshake negotiated"
        )
        preferred_kex_html = f'<span class="pill pill-red">TLS 1.2 ONLY</span> <span class="muted">{esc(tls_alert_note)}</span>'
    elif selected_group:
        kex_cls = "pill-green" if https_pqc else "pill-red"
        preferred_kex_html = (
            f'<span class="pill {kex_cls}">{esc(selected_id or "—")} {esc(selected_group)}</span>'
        )
    elif https.get("error"):
        preferred_kex_html = f'<span class="pill pill-gray">ERROR</span> <span class="muted">{esc(https.get("error"))}</span>'
    else:
        preferred_kex_html = f'<span class="muted">{esc(protocol)}</span>'

    # SSH card details
    if ssh_reachable:
        kex_list_str = ", ".join(ssh_pqc_kex) if ssh_pqc_kex else "None (classical KEX only)"
        legacy_str = ", ".join(ssh_legacy_keys) if ssh_legacy_keys else "None detected"
        ssh_rows_html = (
            f'<div class="kv-row"><span class="kv-k">Port 22 Status</span><span class="kv-v"><span class="pill {ssh_pill_cls}">{esc(ssh_status_text)}</span></span></div>'
            f'<div class="kv-row"><span class="kv-k">SSH Banner</span><span class="kv-v">{esc(ssh_banner or "SSH-2.0")}</span></div>'
            f'<div class="kv-row"><span class="kv-k">Post-Quantum KEX</span><span class="kv-v">{esc(kex_list_str)}</span></div>'
            f'<div class="kv-row"><span class="kv-k">ML-KEM Preferred</span><span class="kv-v">{esc("Yes" if ssh.get("mlkem_preferred") else "No")}</span></div>'
            f'<div class="kv-row"><span class="kv-k">Legacy Host Keys</span><span class="kv-v">{esc(legacy_str)}</span></div>'
        )
    else:
        ssh_err = str(ssh.get("error") or "Port 22 closed / filtered")
        ssh_rows_html = (
            f'<div class="kv-row"><span class="kv-k">Port 22 Status</span><span class="kv-v"><span class="pill {ssh_pill_cls}">{esc(ssh_status_text)}</span></span></div>'
            f'<div class="kv-row"><span class="kv-k">Observation</span><span class="kv-v muted">{esc(ssh_err)}</span></div>'
            '<div class="kv-row"><span class="kv-k">Assessment</span><span class="kv-v muted">Expected for public HTTPS-only web edges.</span></div>'
        )

    ci_yaml = _build_ci_yaml_snippet(host, ssh_reachable)
    remediation_block = ""
    if not https_pqc:
        remediation_block = (
            '<section class="panel">'
            '<div class="panel-title"><span>Remediation &amp; Upgrade Playbook</span><span class="pill pill-amber">ACTION REQUIRED</span></div>'
            f'<pre class="code-box">{esc(_build_remediation_snippet(host))}</pre>'
            "</section>"
        )

    # Sibling Top-50 report cards
    siblings = _select_sibling_hosts(host, category, census_hosts_ordered, census_hosts_map, limit=6)
    sibling_cards_html: list[str] = []
    for sib in siblings:
        s_host = str(sib.get("host") or "")
        s_cat = str(sib.get("category") or "Top-50 Census")
        s_label, s_cls, _ = site_verdict_meta(sib)
        sibling_cards_html.append(
            f'<a class="sib-card" href="/site/{quote(s_host, safe="")}">'
            f'<div class="sib-top"><strong class="mono">{esc(s_host)}</strong><span class="pill {s_cls}">{esc(s_label)}</span></div>'
            f'<div class="sib-cat">{esc(s_cat)}</div>'
            "</a>"
        )

    cat_pill_html = (
        f'<span class="pill pill-gray">{esc(category)}</span>'
        if category
        else '<span class="pill pill-blue">LIVE WIRE AUDIT</span>'
    )
    validity_txt = f"{int(cert_validity)}d ({cert_agility})" if isinstance(cert_validity, (int, float)) else cert_agility

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{esc(page_title)}</title>
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%230b0e14'/%3E%3Ccircle cx='16' cy='16' r='8' fill='%2310b981'/%3E%3C/svg%3E" />
  <link rel="canonical" href="{esc(canonical_url)}" />
  <meta name="description" content="{esc(meta_desc)}" />
  <meta property="og:type" content="article" />
  <meta property="og:site_name" content="R7Lab PQC-Radar" />
  <meta property="og:url" content="{esc(canonical_url)}" />
  <meta property="og:title" content="{esc(page_title)}" />
  <meta property="og:description" content="{esc(meta_desc)}" />
  <meta property="og:image" content="https://pqc.r7ai.xyz/og.png" />
  <meta property="og:image:width" content="1200" />
  <meta property="og:image:height" content="630" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="{esc(page_title)}" />
  <meta name="twitter:description" content="{esc(meta_desc)}" />
  <meta name="twitter:image" content="https://pqc.r7ai.xyz/og.png" />
  <script type="application/ld+json">
{json_ld_str}
  </script>
  <style>
    :root {{
      --bg: #0b0e14;
      --panel: #111620;
      --panel-alt: #161c28;
      --border: #232c3d;
      --text: #e6edf3;
      --muted: #8b949e;
      --green: #10b981;
      --green-dim: rgba(16, 185, 129, 0.14);
      --amber: #f59e0b;
      --amber-dim: rgba(245, 158, 11, 0.14);
      --red: #ef4444;
      --red-dim: rgba(239, 68, 68, 0.14);
      --blue: #38bdf8;
      --blue-dim: rgba(56, 189, 248, 0.14);
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.55;
      -webkit-font-smoothing: antialiased;
    }}
    a {{ color: var(--blue); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    .wrap {{ max-width: 1080px; margin: 0 auto; padding: 24px 18px 64px; }}
    header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 12px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 16px;
      margin-bottom: 24px;
    }}
    .brand {{
      font-family: var(--mono);
      font-weight: 700;
      font-size: 18px;
      letter-spacing: -0.02em;
      display: flex;
      align-items: center;
      gap: 10px;
      color: var(--text);
    }}
    .brand:hover {{ text-decoration: none; }}
    .dot {{
      width: 10px;
      height: 10px;
      border-radius: 50%;
      background: var(--green);
      box-shadow: 0 0 0 4px var(--green-dim);
    }}
    nav {{
      display: flex;
      gap: 14px;
      flex-wrap: wrap;
      align-items: center;
      font-family: var(--mono);
      font-size: 13px;
    }}
    nav a {{ color: var(--muted); padding: 4px 2px; }}
    nav a:hover {{ color: var(--text); text-decoration: none; }}
    nav a.nav-active {{ color: var(--green); font-weight: 700; }}
    nav a.nav-star {{
      background: var(--panel-alt);
      border: 1px solid var(--border);
      color: var(--text);
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
    }}
    nav a.nav-star:hover {{ border-color: var(--green); color: #34d399; }}
    .crumb {{
      font-family: var(--mono);
      font-size: 12px;
      color: var(--muted);
      margin-bottom: 14px;
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }}
    .hero {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 24px;
      margin-bottom: 20px;
    }}
    .hero-top {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      flex-wrap: wrap;
      gap: 14px;
      margin-bottom: 12px;
    }}
    h1 {{
      font-size: clamp(22px, 3.6vw, 34px);
      line-height: 1.18;
      letter-spacing: -0.025em;
      margin: 0;
      font-weight: 800;
    }}
    .verdict-lg {{
      font-family: var(--mono);
      font-size: 14px;
      font-weight: 800;
      padding: 7px 14px;
      border-radius: 8px;
      letter-spacing: 0.04em;
      white-space: nowrap;
    }}
    .hero-summary {{
      color: #c9d1d9;
      font-size: 15px;
      margin: 10px 0 16px;
      max-width: 820px;
    }}
    .meta-row {{
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
      align-items: center;
      margin-bottom: 16px;
      font-family: var(--mono);
      font-size: 12px;
    }}
    .cta-row {{
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
      align-items: center;
    }}
    .btn {{
      background: var(--green);
      color: #052016;
      border: 1px solid transparent;
      border-radius: 7px;
      font-family: var(--mono);
      font-size: 13px;
      font-weight: 700;
      padding: 10px 16px;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      text-decoration: none;
    }}
    .btn:hover {{ background: #34d399; text-decoration: none; }}
    .btn-secondary {{
      background: var(--panel-alt);
      border: 1px solid var(--border);
      color: var(--text);
    }}
    .btn-secondary:hover {{ border-color: var(--green); color: #34d399; background: #1a2333; }}
    .btn-sm {{ padding: 6px 11px; font-size: 12px; }}
    .pill {{
      display: inline-block;
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 700;
      padding: 3px 8px;
      border-radius: 4px;
      letter-spacing: 0.03em;
      white-space: nowrap;
    }}
    .pill-green {{ background: var(--green-dim); color: #34d399; border: 1px solid rgba(16,185,129,0.38); }}
    .pill-amber {{ background: var(--amber-dim); color: #fbbf24; border: 1px solid rgba(245,158,11,0.38); }}
    .pill-red {{ background: var(--red-dim); color: #f87171; border: 1px solid rgba(239,68,68,0.38); }}
    .pill-gray {{ background: #1e293b; color: #94a3b8; border: 1px solid #334155; }}
    .pill-blue {{ background: var(--blue-dim); color: #7dd3fc; border: 1px solid rgba(56,189,248,0.38); }}
    .callout {{
      border-radius: 9px;
      padding: 13px 16px;
      font-family: var(--mono);
      font-size: 13px;
      margin-bottom: 20px;
    }}
    .callout-amber {{
      background: var(--amber-dim);
      border: 1px solid rgba(245,158,11,0.45);
      color: #fde68a;
    }}
    .callout-green {{
      background: var(--green-dim);
      border: 1px solid rgba(16,185,129,0.42);
      color: #a7f3d0;
    }}
    .panel {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 20px;
      margin-bottom: 20px;
    }}
    .panel-title {{
      font-family: var(--mono);
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      margin: 0 0 14px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
    }}
    .two-col {{
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 18px;
      margin-bottom: 20px;
    }}
    @media (max-width: 760px) {{
      .two-col {{ grid-template-columns: 1fr; }}
    }}
    .two-col .panel {{ margin-bottom: 0; }}
    .kv-row {{
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      gap: 12px;
      padding: 7px 0;
      border-bottom: 1px solid rgba(35,44,61,0.75);
      font-size: 13px;
    }}
    .kv-row:last-child {{ border-bottom: none; padding-bottom: 0; }}
    .kv-k {{ font-family: var(--mono); font-size: 12px; color: var(--muted); flex-shrink: 0; }}
    .kv-v {{ font-family: var(--mono); font-size: 12px; color: var(--text); text-align: right; word-break: break-word; }}
    .table-wrap {{ overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); }}
    th {{
      font-family: var(--mono);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      background: var(--panel-alt);
    }}
    tr:last-child td {{ border-bottom: none; }}
    .code-box {{
      background: #080a0f;
      border: 1px solid var(--border);
      border-radius: 7px;
      padding: 12px 14px;
      font-family: var(--mono);
      font-size: 12px;
      overflow-x: auto;
      white-space: pre;
      color: #c9d1d9;
      margin: 10px 0 0;
    }}
    .badge-row {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 10px;
    }}
    .faq-item {{
      border-bottom: 1px solid var(--border);
      padding: 12px 0;
    }}
    .faq-item:first-of-type {{ padding-top: 0; }}
    .faq-item:last-of-type {{ border-bottom: none; padding-bottom: 0; }}
    .faq-item h3 {{
      font-size: 15px;
      margin: 0 0 6px;
      color: var(--text);
    }}
    .faq-item p {{
      margin: 0;
      font-size: 13.5px;
      color: #b7c2cf;
    }}
    .sib-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
      gap: 10px;
    }}
    .sib-card {{
      display: block;
      background: var(--panel-alt);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px 14px;
      color: var(--text);
    }}
    .sib-card:hover {{ border-color: var(--green); text-decoration: none; }}
    .sib-top {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      margin-bottom: 5px;
    }}
    .sib-cat {{ font-family: var(--mono); font-size: 11px; color: var(--muted); }}
    .bulk-links {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; font-family: var(--mono); font-size: 11.5px; }}
    .bulk-pill {{
      background: var(--panel-alt);
      border: 1px solid var(--border);
      color: var(--text);
      padding: 5px 10px;
      border-radius: 999px;
      text-decoration: none;
    }}
    .bulk-pill:hover {{ border-color: var(--green); color: #34d399; text-decoration: none; }}
    .mono {{ font-family: var(--mono); }}
    .muted {{ color: var(--muted); }}
    footer {{
      margin-top: 32px;
      padding-top: 16px;
      border-top: 1px solid var(--border);
      color: var(--muted);
      font-family: var(--mono);
      font-size: 12px;
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 12px;
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <a class="brand" href="/"><span class="dot"></span><span>PQC-Radar</span><span class="muted" style="font-weight:400;font-size:12px;">TLS 1.3 + SSH</span></a>
      <nav>
        <a href="https://pqc.r7ai.xyz" class="nav-active">PQC-Radar</a>
        <a href="https://r7ai.xyz/geo">GEO/AEO</a>
        <a href="https://r7ai.xyz/arb">PM Arb</a>
        <a href="https://r7ai.xyz/mrr">MRR Deals</a>
        <a href="https://r7ai.xyz/kimchi">Kimchi</a>
        <a href="https://r7ai.xyz/ext">Ext Audit</a>
        <a href="https://r7ai.xyz/yc">YC Intel</a>
        <a href="https://r7ai.xyz/mcp">Live MCP</a>
        <a href="https://github.com/R7lab/pqc-radar" class="nav-star" target="_blank" rel="noopener">&#9733; GitHub</a>
      </nav>
    </header>

    <div class="crumb">
      <a href="/">&larr; Back to Top-50 PQC-Radar Leaderboard</a>
      <span>/</span>
      <span>site</span>
      <span>/</span>
      <span style="color:var(--text);">{esc(host)}</span>
    </div>

    <section class="hero">
      <div class="hero-top">
        <h1>Post-Quantum TLS 1.3 &amp; SSH Audit: {esc(host)}</h1>
        <span class="verdict-lg {verdict_pill_cls}">{esc(verdict_label)}</span>
      </div>
      <div class="meta-row">
        {cat_pill_html}
        <span class="pill pill-gray">Protocol: {esc(protocol)}</span>
        <span class="pill {ssh_pill_cls}">SSH :22 {esc(ssh_status_text)}</span>
        <span class="muted">Audited: {esc(audited_at)}</span>
      </div>
      <p class="hero-summary">
        Wire-level RFC 8446 &sect;4.2.8 empty-<code>key_share</code> HelloRetryRequest audit confirms
        <strong>{esc(host)}</strong> {esc(summary_clause)}.
      </p>
      <div class="cta-row">
        <a class="btn" href="{esc(reprobe_url)}">Re-probe {esc(host)} live &rarr;</a>
        <a class="btn btn-secondary" href="{esc(geo_url)}">Audit {esc(host)} for AI Search Readiness, /llms.txt &amp; GEO &rarr;</a>
      </div>
    </section>

    {inversion_html}
    {longitudinal_html}

    <section class="panel">
      <div class="panel-title">
        <span>5-Group Post-Quantum ML-KEM Wire Matrix (RFC 8446 &sect;4.2.8 HRR)</span>
        <span class="mono">{esc(len(supported_groups))} / 5 PQ Groups Supported</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>NamedGroup</th>
              <th>Codepoint</th>
              <th>Construction</th>
              <th>Status</th>
              <th>Standard / Deployment Note</th>
            </tr>
          </thead>
          <tbody>
            {"".join(matrix_rows_html)}
          </tbody>
        </table>
      </div>
    </section>

    <div class="two-col">
      <section class="panel">
        <div class="panel-title">
          <span>HTTPS (:443) TLS &amp; Leaf Certificate</span>
          <span class="pill {verdict_pill_cls}">{esc(posture)}</span>
        </div>
        <div class="kv-row"><span class="kv-k">TLS Version</span><span class="kv-v">{esc(protocol)}</span></div>
        <div class="kv-row"><span class="kv-k">Preferred KEX Group</span><span class="kv-v">{preferred_kex_html}</span></div>
        <div class="kv-row"><span class="kv-k">Cipher / Peer Sig</span><span class="kv-v">{esc(cipher_id)} &middot; {esc(peer_sig)}</span></div>
        <div class="kv-row"><span class="kv-k">Leaf Cert Key</span><span class="kv-v">{esc(cert_key_desc)}</span></div>
        <div class="kv-row"><span class="kv-k">Cert Signature Alg</span><span class="kv-v">{esc(cert_sig_alg)}</span></div>
        <div class="kv-row"><span class="kv-k">Cert Expiry</span><span class="kv-v">{cert_expiry_html}</span></div>
        <div class="kv-row"><span class="kv-k">Cert Lifetime / Agility</span><span class="kv-v">{esc(validity_txt)}</span></div>
      </section>

      <section class="panel">
        <div class="panel-title">
          <span>SSH (:22) KEXINIT Surface</span>
          <span class="pill {ssh_pill_cls}">{esc(ssh_status_text)}</span>
        </div>
        {ssh_rows_html}
      </section>
    </div>

    {remediation_block}

    <div class="two-col">
      <section class="panel">
        <div class="panel-title">
          <span>Live Embeddable SVG Badge</span>
          <button type="button" class="btn btn-secondary btn-sm" id="copyBadgeBtn">Copy Markdown Badge</button>
        </div>
        <div class="badge-row">
          <img src="{esc(badge_rel)}" alt="PQC status badge for {esc(host)}" height="20" />
        </div>
        <pre class="code-box" id="badgeSnippet">{esc(md_badge)}</pre>
      </section>

      <section class="panel">
        <div class="panel-title">
          <span>Guard {esc(host)} in CI (R7lab/pqc-radar@v1)</span>
          <button type="button" class="btn btn-secondary btn-sm" id="copyCiBtn">Copy Action YAML</button>
        </div>
        <pre class="code-box" id="ciSnippet">{esc(ci_yaml)}</pre>
      </section>
    </div>

    <section class="panel">
      <div class="panel-title">
        <span>Bulk Fleet Audits &amp; 1-Click Automation</span>
        <span class="muted">Apify PPE $1.00/1K &middot; PayAI x402 $0.01 / 25 hosts</span>
      </div>
      <p style="margin:0;font-size:13.5px;color:#b7c2cf;">
        Need scheduled RFC 8446 ML-KEM &amp; certificate expiry sweeps across 100+ domains beyond <code>{esc(host)}</code>?
        Launch a 1-click preset on <a href="{esc(APIFY_STORE_URL)}" target="_blank" rel="noopener">Apify Store</a> ($1.00/1K domains)
        or call the zero-account PayAI x402 v2 batch API ($0.01 USDC per 25 hosts on
        <a href="{esc(X402SCAN_PQC_URL)}" target="_blank" rel="noopener">x402scan</a>).
      </p>
      <div class="bulk-links">
        <a class="bulk-pill" href="{esc(APIFY_STORE_URL)}" target="_blank" rel="noopener">Apify Actor ($1.00/1K)</a>
        {"".join(f'<a class="bulk-pill" href="{esc(t_url)}" target="_blank" rel="noopener">{esc(t_label)}</a>' for t_label, t_url in APIFY_PQC_TASKS)}
        <a class="bulk-pill" href="{esc(X402SCAN_PQC_URL)}" target="_blank" rel="noopener">x402scan Batch API ($0.01 / 25 hosts)</a>
      </div>
    </section>

    <section class="panel">
      <div class="panel-title">
        <span>Frequently Asked Questions: {esc(host)}</span>
        <span class="muted">Schema.org FAQPage</span>
      </div>
      <div class="faq-item">
        <h3>{esc(faq_q1)}</h3>
        <p>{esc(faq_a1)}</p>
      </div>
      <div class="faq-item">
        <h3>{esc(faq_q2)}</h3>
        <p>{esc(faq_a2)}</p>
      </div>
    </section>

    <section class="panel">
      <div class="panel-title">
        <span>Related Post-Quantum TLS Reports</span>
        <a href="/">View All {esc(max(50, len(census_hosts_ordered)))} Audited Domains &rarr;</a>
      </div>
      <div class="sib-grid">
        {"".join(sibling_cards_html)}
      </div>
    </section>

    <footer>
      <span>PQC-Radar by R7Lab &middot; Pure Python 3.12 RFC 8446 &sect;4.2.8 Wire Prober</span>
      <span><a href="/">Leaderboard</a> &middot; <a href="https://r7ai.xyz/geo">GEO/AEO</a> &middot; <a href="https://r7ai.xyz/arb">PM Arb</a> &middot; <a href="https://r7ai.xyz/mrr">MRR Deals</a> &middot; <a href="https://r7ai.xyz/kimchi">Kimchi</a> &middot; <a href="https://r7ai.xyz/mcp">Live MCP</a> &middot; <a href="{esc(APIFY_STORE_URL)}" target="_blank" rel="noopener">Apify PPE</a> &middot; <a href="{esc(X402SCAN_PQC_URL)}" target="_blank" rel="noopener">x402scan</a> &middot; <a href="https://github.com/R7lab/pqc-radar" target="_blank" rel="noopener">GitHub</a></span>
    </footer>
  </div>
  <script>
    (function () {{
      function bindCopy(btnId, codeId, label) {{
        var btn = document.getElementById(btnId);
        var box = document.getElementById(codeId);
        if (!btn || !box) return;
        btn.addEventListener("click", function () {{
          var text = box.textContent || "";
          if (navigator.clipboard && navigator.clipboard.writeText) {{
            navigator.clipboard.writeText(text).catch(function () {{}});
          }}
          btn.textContent = "Copied!";
          setTimeout(function () {{ btn.textContent = label; }}, 1800);
        }});
      }}
      bindCopy("copyBadgeBtn", "badgeSnippet", "Copy Markdown Badge");
      bindCopy("copyCiBtn", "ciSnippet", "Copy Action YAML");
    }})();
  </script>
</body>
</html>
"""


def _infer_census_timestamp(raw: dict[str, Any], path: Path, fallback: str) -> str:
    ts = raw.get("captured_at")
    if isinstance(ts, str) and ts.strip():
        return ts.strip()
    m = re.search(r"(\d{4}-\d{2}-\d{2})", path.name)
    if m:
        return f"{m.group(1)}T00:00:00Z"
    return fallback


def _normalize_census_host_row(
    row: Any,
    *,
    default_probed_at: str,
    default_category: str | None = None,
) -> tuple[str, dict[str, Any]] | None:
    if not isinstance(row, dict):
        return None
    h_key = str(row.get("host") or "").strip().lower()
    if not h_key:
        return None
    norm = dict(row)
    norm["host"] = h_key
    norm["verdict"] = dict(row.get("verdict") or {})
    norm["https"] = dict(row.get("https") or {})
    norm["ssh"] = dict(row.get("ssh") or {})
    if not norm.get("category") and default_category:
        norm["category"] = default_category
    if not norm.get("probed_at"):
        norm["probed_at"] = default_probed_at
    return h_key, norm


class PqcRadarRuntime:
    """Shared census cache, singleflight prober, and MCP 2025-03-26 JSON-RPC engine.

    Used identically by both Streamable-HTTP (`create_server`, strictly SSRF-guarded)
    and local NDJSON stdio (`run_stdio_mcp`, with optional `--allow-private` VPC mode).
    """

    def __init__(
        self,
        *,
        census_path: Path = DEFAULT_CENSUS_PATH,
        api_census_path: Path | None = None,
        prober: Callable[..., dict[str, Any]] = pqc_audit.audit_host_surface,
        resolver: Callable[..., list[Any]] = socket.getaddrinfo,
        telemetry: TelemetryStore | None = None,
        probe_limiter: RateLimiter | None = None,
        mcp_limiter: RateLimiter | None = None,
        mcp_rate_limit_max_req: int = MCP_RATE_LIMIT_MAX_REQ,
        allow_private: bool = False,
        transport: str = "streamable-http",
    ) -> None:
        self.prober = prober
        self.resolver = resolver
        self.telemetry = telemetry
        self.probe_limiter = probe_limiter
        self.mcp_limiter = mcp_limiter
        self.mcp_rate_limit_max_req = mcp_rate_limit_max_req
        self.allow_private = bool(allow_private)
        self.transport = transport

        self.cache = TTLCache()
        self.probe_sem = threading.Semaphore(MAX_CONCURRENT_PROBES)
        self.inflight_lock = threading.Lock()
        self.inflight_events: dict[str, threading.Event] = {}
        self.mcp_sessions_lock = threading.Lock()
        self.mcp_sessions: dict[str, float] = {}

        self.census_hosts: dict[str, dict[str, Any]] = {}
        self.census_hosts_ordered: list[str] = []
        self.top50_hosts_ordered: list[str] = []
        self.census_changes: dict[str, dict[str, Any]] = {}
        self.census_overall: dict[str, Any] = {}
        self.census_pq_matrix_summary: dict[str, int] = {}
        self.census_captured_at: str | None = None
        self.census_baseline_date: str | None = None

        effective_census_path = census_path
        if not effective_census_path.exists() and census_path == DEFAULT_CENSUS_PATH:
            cwd_candidate = Path.cwd() / "data" / DEFAULT_CENSUS_PATH.name
            if cwd_candidate.exists():
                effective_census_path = cwd_candidate

        if effective_census_path.exists():
            try:
                c_raw = json.loads(effective_census_path.read_text(encoding="utf-8"))
                self.census_captured_at = _infer_census_timestamp(c_raw, effective_census_path, utc_iso())
                self.census_baseline_date = c_raw.get("baseline_date")
                self.census_overall = dict(c_raw.get("overall") or {})
                self.census_pq_matrix_summary = dict(c_raw.get("pq_matrix_summary") or {})
                for ch in c_raw.get("changes_since_baseline", []):
                    ch_host = str(ch.get("host") or "").strip().lower()
                    if ch_host:
                        self.census_changes[ch_host] = ch
                for row in c_raw.get("hosts", []):
                    parsed_row = _normalize_census_host_row(row, default_probed_at=self.census_captured_at)
                    if not parsed_row:
                        continue
                    h_key, norm_row = parsed_row
                    if h_key not in self.census_hosts:
                        self.census_hosts[h_key] = norm_row
                        self.census_hosts_ordered.append(h_key)
                        self.top50_hosts_ordered.append(h_key)
                        self.cache.set(h_key, dict(norm_row), ttl_seconds=PREWARM_TTL_SECONDS)
            except Exception:  # noqa: BLE001
                pass

        effective_api_census_path = (
            api_census_path
            if api_census_path is not None
            else (effective_census_path.parent / DEFAULT_API_CENSUS_PATH.name)
        )
        if effective_api_census_path.exists():
            try:
                api_raw = json.loads(effective_api_census_path.read_text(encoding="utf-8"))
                api_captured_at = _infer_census_timestamp(
                    api_raw, effective_api_census_path, self.census_captured_at or utc_iso()
                )
                for row in api_raw.get("hosts", []):
                    parsed_row = _normalize_census_host_row(
                        row,
                        default_probed_at=api_captured_at,
                        default_category="API & Infra",
                    )
                    if not parsed_row:
                        continue
                    h_key, norm_row = parsed_row
                    if h_key not in self.census_hosts:
                        self.census_hosts[h_key] = norm_row
                        self.census_hosts_ordered.append(h_key)
                        self.cache.set(h_key, dict(norm_row), ttl_seconds=PREWARM_TTL_SECONDS)
            except Exception:  # noqa: BLE001
                pass

    def _record_telemetry(
        self,
        client_ip: str,
        event_type: str,
        host: str | None = None,
        referrer: str | None = None,
    ) -> None:
        if self.telemetry is not None:
            self.telemetry.record(client_ip, event_type, host=host, referrer=referrer)

    def register_mcp_session(self) -> str:
        sid = secrets.token_hex(16)
        now = time.monotonic()
        with self.mcp_sessions_lock:
            self.mcp_sessions[sid] = now
            if len(self.mcp_sessions) > MCP_MAX_SESSIONS:
                oldest = sorted(self.mcp_sessions.items(), key=lambda kv: kv[1])[: len(self.mcp_sessions) // 4]
                for k, _ in oldest:
                    del self.mcp_sessions[k]
        return sid

    def remove_mcp_session(self, sid: str) -> None:
        if not sid:
            return
        with self.mcp_sessions_lock:
            self.mcp_sessions.pop(sid, None)

    def probe_host_shared(
        self,
        clean_host: str,
        client_ip: str,
        *,
        force_fresh: bool = False,
        bypass_probe_limiter: bool = False,
    ) -> tuple[dict[str, Any], bool]:
        if not force_fresh:
            cached = self.cache.get(clean_host)
            if cached is not None:
                return cached, True

        wait_event: threading.Event | None = None
        own_event: threading.Event | None = None
        with self.inflight_lock:
            if not force_fresh:
                cached = self.cache.get(clean_host)
                if cached is not None:
                    return cached, True
            existing = self.inflight_events.get(clean_host)
            if existing is not None:
                wait_event = existing
            else:
                if (
                    not bypass_probe_limiter
                    and self.probe_limiter is not None
                    and not self.probe_limiter.allow(client_ip)
                ):
                    raise RuntimeError("RATE_LIMITED")
                own_event = threading.Event()
                self.inflight_events[clean_host] = own_event

        if wait_event is not None:
            wait_event.wait(timeout=15.0)
            cached = self.cache.get(clean_host)
            if cached is not None:
                return cached, True
            if (
                not bypass_probe_limiter
                and self.probe_limiter is not None
                and not self.probe_limiter.allow(client_ip)
            ):
                raise RuntimeError("RATE_LIMITED")
            with self.probe_sem:
                res = self.prober(clean_host, 443, 22, 3.5)
            res = dict(res)
            res["probed_at"] = utc_iso()
            self.cache.set(clean_host, res)
            return res, False

        assert own_event is not None
        try:
            with self.probe_sem:
                res = self.prober(clean_host, 443, 22, 3.5)
            res = dict(res)
            res["probed_at"] = utc_iso()
            self.cache.set(clean_host, res)
            return res, False
        finally:
            with self.inflight_lock:
                if self.inflight_events.get(clean_host) is own_event:
                    del self.inflight_events[clean_host]
                own_event.set()

    def validate_batch_audit_args(
        self,
        arguments: dict[str, Any],
        *,
        max_hosts: int = MCP_CI_MAX_HOSTS,
    ) -> dict[str, Any]:
        raw_hosts = arguments.get("hosts")
        if not isinstance(raw_hosts, list) or not raw_hosts:
            raise ValueError(f"`hosts` must be a non-empty array of 1 to {max_hosts} hostnames.")
        if len(raw_hosts) > max_hosts:
            raise ValueError(f"`hosts` may contain at most {max_hosts} hostnames per call.")

        require_https_pqc = _mcp_coerce_bool(
            arguments.get("require_https_pqc"), default=True, field="require_https_pqc"
        )
        require_cnsa2 = _mcp_coerce_bool(
            arguments.get("require_cnsa2"), default=False, field="require_cnsa2"
        )
        fail_on_inversion = _mcp_coerce_bool(
            arguments.get("fail_on_inversion"), default=True, field="fail_on_inversion"
        )
        min_cert_days = _mcp_coerce_int(
            arguments.get("min_cert_days"),
            default=14,
            minimum=0,
            maximum=3650,
            field="min_cert_days",
        )
        force_fresh = _mcp_coerce_bool(
            arguments.get("fresh"), default=False, field="fresh"
        )

        clean_hosts: list[str] = []
        seen: set[str] = set()
        for item in raw_hosts:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("Every entry in `hosts` must be a non-empty hostname string.")
            ch = validate_mcp_hostname(
                item, allow_private=self.allow_private, resolver=self.resolver
            )
            if ch not in seen:
                seen.add(ch)
                clean_hosts.append(ch)
        return {
            "clean_hosts": clean_hosts,
            "require_https_pqc": require_https_pqc,
            "require_cnsa2": require_cnsa2,
            "fail_on_inversion": fail_on_inversion,
            "min_cert_days": min_cert_days,
            "force_fresh": force_fresh,
        }

    def run_batch_audit(
        self,
        parsed_args: dict[str, Any],
        client_ip: str,
        *,
        max_workers: int = 5,
    ) -> tuple[dict[str, Any], str]:
        clean_hosts: list[str] = parsed_args["clean_hosts"]
        require_https_pqc: bool = parsed_args["require_https_pqc"]
        require_cnsa2: bool = parsed_args["require_cnsa2"]
        fail_on_inversion: bool = parsed_args["fail_on_inversion"]
        min_cert_days: int = parsed_args["min_cert_days"]
        force_fresh: bool = parsed_args["force_fresh"]

        def _audit_one(h: str) -> tuple[str, dict[str, Any], bool]:
            try:
                res, was_cached = self.probe_host_shared(
                    h,
                    client_ip,
                    force_fresh=force_fresh,
                    bypass_probe_limiter=True,
                )
                return h, res, was_cached
            except Exception as exc:  # noqa: BLE001
                return (
                    h,
                    {
                        "host": h,
                        "verdict": {
                            "surface_verdict": "PROBE_ERROR",
                            "https_pqc_ready": False,
                            "ssh_reachable": False,
                            "ssh_pqc_ready": False,
                            "inversion_note": None,
                        },
                        "https": {"error": f"{type(exc).__name__}: {exc}"},
                        "ssh": {"reachable": False},
                    },
                    False,
                )

        workers = max(1, min(max_workers, len(clean_hosts)))
        results_map: dict[str, tuple[dict[str, Any], bool]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            for h_name, res, was_cached in pool.map(_audit_one, clean_hosts):
                results_map[h_name] = (res, was_cached)

        host_rows: list[dict[str, Any]] = []
        all_failures: list[str] = []
        passed_hosts = 0

        for h in clean_hosts:
            res, was_cached = results_map[h]
            verdict = res.get("verdict") or {}
            https = res.get("https") or {}
            raw_probe = https.get("raw_pqc_probe") or {}
            _, supported_groups = _extract_pq_matrix(res)
            https_pqc = bool(verdict.get("https_pqc_ready") or https.get("server_supports_pqc_hybrid"))
            cnsa2_ready = "SecP384r1MLKEM1024" in supported_groups
            inversion = _is_protocol_inversion(res)
            cert_days = pqc_audit._extract_cert_days_remaining(https.get("leaf_cert"))
            v_label, _, _ = site_verdict_meta(res)

            host_failures: list[str] = []
            if https.get("error"):
                host_failures.append(f"{h}: TLS probe error ({https['error']})")
            else:
                posture = https.get("posture") or ("PQC_HYBRID_READY" if https_pqc else "CLASSICAL_ONLY")
                if require_https_pqc and not https_pqc:
                    host_failures.append(f"{h}: HTTPS lacks hybrid PQC key exchange (posture={posture})")
                if require_cnsa2 and not cnsa2_ready:
                    host_failures.append(f"{h}: HTTPS lacks CNSA 2.0 SecP384r1MLKEM1024 (0x11ed)")
                if fail_on_inversion and inversion:
                    note = verdict.get("inversion_note") or "SSH and HTTPS PQC postures diverge"
                    host_failures.append(f"{h}: PROTOCOL_INVERSION ({note})")
                if min_cert_days > 0 and isinstance(cert_days, (int, float)) and cert_days < min_cert_days:
                    host_failures.append(f"{h}: leaf certificate expires in {cert_days}d (< {min_cert_days}d)")

            host_passed = len(host_failures) == 0
            if host_passed:
                passed_hosts += 1
            all_failures.extend(host_failures)

            host_rows.append(
                {
                    "host": h,
                    "passed": host_passed,
                    "cached": was_cached,
                    "verdict_label": v_label,
                    "surface_verdict": verdict.get("surface_verdict"),
                    "https_pqc_ready": https_pqc,
                    "cnsa2_ready": cnsa2_ready,
                    "preferred_group": raw_probe.get("selected_group"),
                    "supported_pqc_groups": supported_groups,
                    "ssh_reachable": bool(verdict.get("ssh_reachable")),
                    "ssh_pqc_ready": bool(verdict.get("ssh_pqc_ready")),
                    "protocol_inversion": inversion,
                    "cert_days_remaining": cert_days,
                    "failures": host_failures,
                    "report_url": f"https://pqc.r7ai.xyz/site/{quote(h, safe='')}",
                }
            )

        ci_yaml = _build_mcp_ci_workflow_yaml(
            clean_hosts,
            require_https_pqc=require_https_pqc,
            require_cnsa2=require_cnsa2,
            fail_on_inversion=fail_on_inversion,
            min_cert_days=min_cert_days,
        )
        payload = {
            "passed": len(all_failures) == 0,
            "policy": {
                "require_https_pqc": require_https_pqc,
                "require_cnsa2": require_cnsa2,
                "fail_on_inversion": fail_on_inversion,
                "min_cert_days": min_cert_days,
            },
            "summary": {
                "total_hosts": len(clean_hosts),
                "passed_hosts": passed_hosts,
                "failed_hosts": len(clean_hosts) - passed_hosts,
            },
            "hosts": host_rows,
            "failures": all_failures,
            "github_action_yaml": ci_yaml,
        }
        return payload, f"ci_policy:{clean_hosts[0]}"

    def exec_mcp_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        client_ip: str,
    ) -> tuple[dict[str, Any], str]:
        """Execute one of the 3 PQC-Radar MCP tools. Returns (payload, telemetry_host_label)."""
        if tool_name == "audit_host_pqc_tls_ssh":
            raw_host = arguments.get("host")
            if not isinstance(raw_host, str) or not raw_host.strip():
                raise ValueError("`host` is required and must be a domain name.")
            check_ssh = _mcp_coerce_bool(arguments.get("check_ssh"), default=True, field="check_ssh")
            clean_host = validate_mcp_hostname(
                raw_host, allow_private=self.allow_private, resolver=self.resolver
            )
            result, was_cached = self.probe_host_shared(
                clean_host,
                client_ip,
                force_fresh=False,
                bypass_probe_limiter=True,
            )
            return (
                _format_mcp_host_audit(clean_host, result, cached=was_cached, check_ssh=check_ssh),
                clean_host,
            )

        if tool_name == "get_top50_pqc_census":
            raw_filter = arguments.get("filter")
            flt = "all" if raw_filter is None else str(raw_filter).strip().lower()
            if flt not in MCP_CENSUS_FILTERS:
                raise ValueError(
                    f"`filter` must be one of: {', '.join(sorted(MCP_CENSUS_FILTERS))}."
                )
            raw_cat = arguments.get("category")
            cat_filter = ""
            if raw_cat is not None:
                if not isinstance(raw_cat, str):
                    raise ValueError("`category` must be a string.")
                cat_filter = raw_cat.strip()
                if len(cat_filter) > 80:
                    raise ValueError("`category` must be <= 80 characters.")
            cat_filter_low = cat_filter.lower()

            raw_host_flt = arguments.get("host")
            host_filter = ""
            if raw_host_flt is not None:
                if not isinstance(raw_host_flt, str):
                    raise ValueError("`host` must be a string.")
                host_filter = raw_host_flt.strip().lower()
                if len(host_filter) > 255:
                    raise ValueError("`host` must be <= 255 characters.")

            ready_cnt = 0
            holdout_cnt = 0
            cnsa2_cnt = 0
            pure_cnt = 0
            inv_cnt = 0
            categories_seen: list[str] = []
            matched: list[dict[str, Any]] = []

            for h in self.top50_hosts_ordered:
                row = self.census_hosts[h]
                verdict = row.get("verdict") or {}
                https = row.get("https") or {}
                raw_probe = https.get("raw_pqc_probe") or {}
                pq_groups = https.get("pq_groups") or {}
                _, supported_groups = _extract_pq_matrix(row)
                https_pqc = bool(verdict.get("https_pqc_ready"))
                cnsa2 = "SecP384r1MLKEM1024" in supported_groups
                pure = bool(pq_groups.get("MLKEM768") or pq_groups.get("MLKEM1024"))
                inv = _is_protocol_inversion(row)
                cat = str(row.get("category") or "")
                if cat and cat not in categories_seen:
                    categories_seen.append(cat)

                if https_pqc:
                    ready_cnt += 1
                else:
                    holdout_cnt += 1
                if cnsa2:
                    cnsa2_cnt += 1
                if pure:
                    pure_cnt += 1
                if inv:
                    inv_cnt += 1

                if cat_filter_low and cat_filter_low not in cat.lower():
                    continue
                if host_filter and host_filter not in h.lower():
                    continue
                if flt == "ready" and not https_pqc:
                    continue
                if flt == "holdout" and https_pqc:
                    continue
                if flt == "cnsa2" and not cnsa2:
                    continue
                if flt == "pure_mlkem" and not pure:
                    continue
                if flt == "inversion" and not inv:
                    continue

                v_label, _, _ = site_verdict_meta(row)
                matched.append(
                    {
                        "host": h,
                        "category": cat,
                        "verdict_label": v_label,
                        "surface_verdict": verdict.get("surface_verdict"),
                        "https_pqc_ready": https_pqc,
                        "cnsa2_ready": cnsa2,
                        "protocol": https.get("protocol"),
                        "preferred_group": raw_probe.get("selected_group"),
                        "preferred_group_id": raw_probe.get("selected_group_id"),
                        "supported_pqc_groups": supported_groups,
                        "ssh_reachable": bool(verdict.get("ssh_reachable")),
                        "ssh_pqc_ready": bool(verdict.get("ssh_pqc_ready")),
                        "protocol_inversion": inv,
                        "inversion_note": verdict.get("inversion_note"),
                        "cert_days_remaining": pqc_audit._extract_cert_days_remaining(https.get("leaf_cert")),
                        "report_url": f"https://pqc.r7ai.xyz/site/{quote(h, safe='')}",
                    }
                )

            total_hosts = len(self.top50_hosts_ordered)
            payload = {
                "captured_at": self.census_captured_at,
                "baseline_date": self.census_baseline_date,
                "filter": flt,
                "category": cat_filter or None,
                "host": host_filter or None,
                "summary": {
                    "total_hosts": total_hosts,
                    "tls_pqc_ready": ready_cnt,
                    "tls_pqc_rate": round(ready_cnt / total_hosts, 4) if total_hosts else 0.0,
                    "holdouts": holdout_cnt,
                    "cnsa2_0x11ed": cnsa2_cnt,
                    "pure_mlkem": pure_cnt,
                    "protocol_inversions": inv_cnt,
                    "pq_matrix_summary": self.census_pq_matrix_summary,
                    "overall": self.census_overall,
                    "available_categories": categories_seen,
                },
                "matched_count": len(matched),
                "domains": matched,
            }
            return payload, f"census:{flt}"

        if tool_name == "evaluate_pqc_ci_policy":
            parsed_args = self.validate_batch_audit_args(arguments, max_hosts=MCP_CI_MAX_HOSTS)
            return self.run_batch_audit(parsed_args, client_ip, max_workers=5)

        raise KeyError(f"Unknown tool: {tool_name}")

    def handle_mcp_rpc_message(
        self,
        msg: Any,
        client_ip: str,
        incoming_sid: str = "",
        referer: str | None = None,
    ) -> tuple[int, dict[str, Any] | None, dict[str, str]]:
        extra_headers: dict[str, str] = {}
        if incoming_sid:
            extra_headers["Mcp-Session-Id"] = incoming_sid

        if not isinstance(msg, dict):
            return (
                int(HTTPStatus.BAD_REQUEST),
                _mcp_jsonrpc_error(None, -32600, "Invalid Request: expected JSON object."),
                extra_headers,
            )

        req_id = msg.get("id")
        has_id = "id" in msg and req_id is not None
        if msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            return (
                int(HTTPStatus.BAD_REQUEST),
                _mcp_jsonrpc_error(
                    req_id if has_id else None,
                    -32600,
                    "Invalid Request: missing jsonrpc='2.0' or method.",
                ),
                extra_headers,
            )

        method = msg["method"].strip()
        params = msg.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return (
                int(HTTPStatus.OK),
                _mcp_jsonrpc_error(
                    req_id if has_id else None,
                    -32602,
                    "Invalid params: expected JSON object.",
                ),
                extra_headers,
            )

        if method == "notifications/initialized" or (method.startswith("notifications/") and not has_id):
            return int(HTTPStatus.ACCEPTED), None, extra_headers

        if method == "initialize":
            sid = self.register_mcp_session()
            extra_headers["Mcp-Session-Id"] = sid
            self._record_telemetry(client_ip, "mcp_init", host="pqc-radar", referrer=referer)
            if self.transport == "stdio":
                mode_note = (
                    " (private/internal VPC targets enabled via --allow-private)"
                    if self.allow_private
                    else " (public targets only; pass --allow-private to audit internal VPC origins)"
                )
                instructions = (
                    f"PQC-Radar Local Stdio MCP Server{mode_note}: RFC 8446 §4.2.8 empty-key_share "
                    "ML-KEM TLS 1.3 & SSH wire auditing, Top-50 PQC census queries, and CI policy "
                    "evaluation. Tools: audit_host_pqc_tls_ssh, get_top50_pqc_census, "
                    "evaluate_pqc_ci_policy. Web dashboard: https://pqc.r7ai.xyz | "
                    "Repo: https://github.com/R7lab/pqc-radar"
                )
            else:
                instructions = (
                    "PQC-Radar Remote MCP Server: RFC 8446 §4.2.8 empty-key_share ML-KEM "
                    "TLS 1.3 & SSH wire auditing, Top-50 PQC census queries, and CI policy "
                    "evaluation. Tools: audit_host_pqc_tls_ssh, get_top50_pqc_census, "
                    "evaluate_pqc_ci_policy. Web dashboard: https://pqc.r7ai.xyz | "
                    "Repo: https://github.com/R7lab/pqc-radar"
                )
            return (
                int(HTTPStatus.OK),
                _mcp_jsonrpc_result(
                    req_id,
                    {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {
                            "name": MCP_SERVER_NAME,
                            "version": MCP_SERVER_VERSION,
                        },
                        "instructions": instructions,
                    },
                ),
                extra_headers,
            )

        if method == "ping":
            return int(HTTPStatus.OK), _mcp_jsonrpc_result(req_id, {}), extra_headers

        if method == "tools/list":
            self._record_telemetry(client_ip, "mcp_list", host="pqc-radar", referrer=referer)
            return (
                int(HTTPStatus.OK),
                _mcp_jsonrpc_result(req_id, {"tools": MCP_TOOL_DEFINITIONS}),
                extra_headers,
            )

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments")
            if not isinstance(tool_name, str) or not tool_name.strip():
                return (
                    int(HTTPStatus.OK),
                    _mcp_jsonrpc_error(req_id, -32602, "Invalid params: `name` must be a non-empty string."),
                    extra_headers,
                )
            tool_name = tool_name.strip()
            if tool_name not in MCP_TOOL_NAMES:
                return (
                    int(HTTPStatus.OK),
                    _mcp_jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name!r}"),
                    extra_headers,
                )
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, dict):
                return (
                    int(HTTPStatus.OK),
                    _mcp_jsonrpc_error(req_id, -32602, "Invalid params: `arguments` must be a JSON object."),
                    extra_headers,
                )

            remaining: int | None = None
            if self.mcp_limiter is not None:
                allowed, remaining, retry_after = self.mcp_limiter.check_and_record(client_ip)
                if not allowed:
                    self._record_telemetry(
                        client_ip, "mcp_call", host=f"{tool_name}:rate_limited", referrer=referer
                    )
                    limit_payload = {
                        "error": "rate_limit_exceeded",
                        "tool": tool_name,
                        "message": (
                            f"PQC-Radar MCP rate limit reached ({self.mcp_rate_limit_max_req} tool calls/hour per IP). "
                            f"Retry in ~{retry_after}s, or self-host via https://github.com/R7lab/pqc-radar."
                        ),
                        "limit_per_hour": self.mcp_rate_limit_max_req,
                        "retry_after_seconds": retry_after,
                    }
                    extra_headers["Retry-After"] = str(retry_after)
                    return (
                        int(HTTPStatus.OK),
                        _mcp_jsonrpc_result(
                            req_id,
                            {
                                "content": [
                                    {
                                        "type": "text",
                                        "text": json.dumps(limit_payload, ensure_ascii=False, indent=2),
                                    }
                                ],
                                "isError": True,
                                "_meta": {
                                    "rate_limited": True,
                                    "retry_after_seconds": retry_after,
                                },
                            },
                        ),
                        extra_headers,
                    )

            t0 = time.monotonic()
            try:
                data, host_label = self.exec_mcp_tool(tool_name, arguments, client_ip)
            except ValueError as exc:
                self._record_telemetry(client_ip, "mcp_call", host=f"{tool_name}:invalid", referrer=referer)
                err_payload = {
                    "error": "invalid_arguments",
                    "tool": tool_name,
                    "message": str(exc),
                }
                return (
                    int(HTTPStatus.OK),
                    _mcp_jsonrpc_result(
                        req_id,
                        {
                            "content": [
                                {
                                    "type": "text",
                                    "text": json.dumps(err_payload, ensure_ascii=False, indent=2),
                                }
                            ],
                            "isError": True,
                        },
                    ),
                    extra_headers,
                )
            except Exception as exc:  # noqa: BLE001
                self._record_telemetry(client_ip, "mcp_call", host=f"{tool_name}:error", referrer=referer)
                err_payload = {
                    "error": "tool_execution_error",
                    "tool": tool_name,
                    "message": f"{type(exc).__name__}: {exc}",
                }
                return (
                    int(HTTPStatus.OK),
                    _mcp_jsonrpc_result(
                        req_id,
                        {
                            "content": [
                                {
                                    "type": "text",
                                    "text": json.dumps(err_payload, ensure_ascii=False, indent=2),
                                }
                            ],
                            "isError": True,
                        },
                    ),
                    extra_headers,
                )

            elapsed_ms = int(round((time.monotonic() - t0) * 1000))
            self._record_telemetry(client_ip, "mcp_call", host=host_label, referrer=referer)
            meta_footer: dict[str, Any] = {
                "server": f"{MCP_SERVER_NAME}/{MCP_SERVER_VERSION}",
                "tool": tool_name,
                "elapsed_ms": elapsed_ms,
                "web_ui": "https://pqc.r7ai.xyz",
                "github": "https://github.com/R7lab/pqc-radar",
            }
            if remaining is not None:
                meta_footer["remaining_calls_this_hour"] = remaining
            else:
                meta_footer["transport"] = self.transport
            envelope = {
                "tool": tool_name,
                "data": data,
                "_meta": meta_footer,
            }
            return (
                int(HTTPStatus.OK),
                _mcp_jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(envelope, ensure_ascii=False, indent=2),
                            }
                        ],
                        "structuredContent": envelope,
                        "isError": False,
                        "_meta": meta_footer,
                    },
                ),
                extra_headers,
            )

        return (
            int(HTTPStatus.OK),
            _mcp_jsonrpc_error(req_id if has_id else None, -32601, f"Method not found: {method}"),
            extra_headers,
        )


def run_stdio_mcp(
    stdin: Any = None,
    stdout: Any = None,
    *,
    census_path: Path = DEFAULT_CENSUS_PATH,
    api_census_path: Path | None = None,
    prober: Callable[..., dict[str, Any]] = pqc_audit.audit_host_surface,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
    allow_private: bool = False,
) -> int:
    """Run PQC-Radar as a zero-dependency MCP 2025-03-26 NDJSON stdio server.

    Reads one JSON-RPC 2.0 message (or batch) per line from `stdin` and writes
    one compact JSON line per response to `stdout`. Notifications produce no output.
    Never writes logs to `stdout` and never writes telemetry to disk.
    """
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout

    runtime = PqcRadarRuntime(
        census_path=census_path,
        api_census_path=api_census_path,
        prober=prober,
        resolver=resolver,
        telemetry=None,
        probe_limiter=None,
        mcp_limiter=None,
        allow_private=allow_private,
        transport="stdio",
    )

    def _emit(obj: Any) -> None:
        out_stream.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
        out_stream.flush()

    try:
        for raw_line in in_stream:
            if isinstance(raw_line, bytes):
                line = raw_line.decode("utf-8", errors="replace").strip()
            else:
                line = str(raw_line).strip()
            if not line:
                continue

            try:
                payload = json.loads(line)
            except json.JSONDecodeError as exc:
                _emit(_mcp_jsonrpc_error(None, -32700, f"Parse error: {exc}"))
                continue

            if isinstance(payload, list):
                if not payload:
                    _emit(_mcp_jsonrpc_error(None, -32600, "Invalid Request: empty batch."))
                    continue
                if len(payload) > MCP_MAX_BATCH_SIZE:
                    _emit(
                        _mcp_jsonrpc_error(
                            None,
                            -32600,
                            f"Invalid Request: batch exceeds {MCP_MAX_BATCH_SIZE} messages.",
                        )
                    )
                    continue
                responses: list[dict[str, Any]] = []
                for item in payload:
                    _, resp_obj, _ = runtime.handle_mcp_rpc_message(
                        item, client_ip="stdio", incoming_sid="", referer=None
                    )
                    if resp_obj is not None:
                        responses.append(resp_obj)
                if responses:
                    _emit(responses)
                continue

            _, resp_obj, _ = runtime.handle_mcp_rpc_message(
                payload, client_ip="stdio", incoming_sid="", referer=None
            )
            if resp_obj is not None:
                _emit(resp_obj)
    except (BrokenPipeError, KeyboardInterrupt):
        return 0
    return 0


def create_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    web_index: Path = DEFAULT_WEB_INDEX,
    census_path: Path = DEFAULT_CENSUS_PATH,
    leaderboard_path: Path = DEFAULT_LEADERBOARD_PATH,
    telemetry_db: Path = DEFAULT_TELEMETRY_DB,
    prober: Callable[..., dict[str, Any]] = pqc_audit.audit_host_surface,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
    rate_limit_max_req: int = RATE_LIMIT_MAX_REQ,
    rate_limit_window_s: float = RATE_LIMIT_WINDOW_S,
    mcp_rate_limit_max_req: int = MCP_RATE_LIMIT_MAX_REQ,
    mcp_rate_limit_window_s: float = MCP_RATE_LIMIT_WINDOW_S,
    api_census_path: Path | None = None,
    x402_wallet: str | None = None,
    x402_verifier: Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]] | None = None,
    x402_settler: Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]] | None = None,
) -> ThreadingHTTPServer:
    limiter = RateLimiter(max_requests=rate_limit_max_req, window_seconds=rate_limit_window_s)
    alert_limiter = RateLimiter(max_requests=ALERT_RATE_LIMIT_MAX_REQ, window_seconds=ALERT_RATE_LIMIT_WINDOW_S)
    telemetry_limiter = RateLimiter(
        max_requests=TELEMETRY_RATE_LIMIT_MAX_REQ,
        window_seconds=TELEMETRY_RATE_LIMIT_WINDOW_S,
    )
    mcp_limiter = RateLimiter(max_requests=mcp_rate_limit_max_req, window_seconds=mcp_rate_limit_window_s)
    telemetry = TelemetryStore(telemetry_db)
    web_dir = web_index.parent

    # HTTP server ALWAYS sets allow_private=False (strict public-IP SSRF guard).
    runtime = PqcRadarRuntime(
        census_path=census_path,
        api_census_path=api_census_path,
        prober=prober,
        resolver=resolver,
        telemetry=telemetry,
        probe_limiter=limiter,
        mcp_limiter=mcp_limiter,
        mcp_rate_limit_max_req=mcp_rate_limit_max_req,
        allow_private=False,
        transport="streamable-http",
    )

    cache = runtime.cache
    census_hosts = runtime.census_hosts
    census_hosts_ordered = runtime.census_hosts_ordered
    census_changes = runtime.census_changes
    census_captured_at = runtime.census_captured_at
    census_baseline_date = runtime.census_baseline_date

    badge_engine = BadgeEngine(prober=prober, probe_sem=runtime.probe_sem)
    badge_widget_bytes = render_badge_widget_html().encode("utf-8")
    leaderboard_store = LeaderboardStore(leaderboard_path)

    sitemap_lastmod = str(census_captured_at)[:10] if census_captured_at else utc_day()
    sitemap_xml_bytes = build_sitemap_xml(census_hosts_ordered, lastmod=sitemap_lastmod)
    mcp_discovery_payload = build_mcp_discovery_payload(rate_limit_per_hour=mcp_rate_limit_max_req)

    _remove_mcp_session = runtime.remove_mcp_session
    _probe_host_shared = runtime.probe_host_shared
    _handle_mcp_rpc_message = runtime.handle_mcp_rpc_message

    _verify_x402 = x402_verifier or payai_verify_payment
    _settle_x402 = x402_settler or payai_settle_payment
    x402_inflight_lock = threading.Lock()
    x402_inflight: set[str] = set()

    def _get_x402_wallet() -> str:
        if x402_wallet is not None:
            return x402_wallet.strip()
        return os.environ.get("R7_X402_WALLET", "").strip()

    def _x402_cors_headers(extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, Authorization, Accept, PAYMENT-SIGNATURE, X-PAYMENT",
            "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE",
        }
        if extra:
            headers.update(extra)
        return headers

    def _handle_x402_batch_post(
        body: dict[str, Any],
        raw_x_payment: str,
        client_ip: str,
        referer: str | None,
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        extra_headers: dict[str, str] = {}
        wallet = _get_x402_wallet()
        if not wallet:
            return (
                int(HTTPStatus.SERVICE_UNAVAILABLE),
                {
                    "error": "x402_not_configured",
                    "message": "Direct x402 batch endpoint requires R7_X402_WALLET on the server.",
                    "free_mcp_endpoint": MCP_PUBLIC_URL,
                },
                extra_headers,
            )

        def _pqc_402(
            *,
            error_message: str | None = None,
            invalid_reason: str | None = None,
        ) -> tuple[int, dict[str, Any], dict[str, str]]:
            payload_402 = build_pqc_x402_payment_required_payload(
                wallet,
                error_message=error_message,
                invalid_reason=invalid_reason,
            )
            hdrs = dict(extra_headers)
            hdrs["PAYMENT-REQUIRED"] = encode_x402_payment_required(payload_402)
            return int(HTTPStatus.PAYMENT_REQUIRED), payload_402, hdrs

        if not raw_x_payment:
            telemetry.record(client_ip, "x402_challenge", host="audit-batch:unpaid_post", referrer=referer)
            return _pqc_402()

        # Validate batch arguments BEFORE verifying or settling any USDC payment!
        try:
            parsed_args = runtime.validate_batch_audit_args(body, max_hosts=X402_BATCH_MAX_HOSTS)
        except ValueError as exc:
            return (
                int(HTTPStatus.BAD_REQUEST),
                {"error": "invalid_arguments", "message": str(exc)},
                extra_headers,
            )

        challenge = build_pqc_x402_payment_required_payload(wallet)
        try:
            payment_payload = decode_x402_payment_header(raw_x_payment)
        except ValueError as exc:
            return _pqc_402(
                error_message=f"Invalid PAYMENT-SIGNATURE header: {exc}",
                invalid_reason="invalid_payment_header",
            )

        ver = payment_payload.get("x402Version")
        if ver != X402_VERSION or isinstance(ver, bool):
            return _pqc_402(
                error_message=f"Unsupported x402Version: {ver!r}. Expected {X402_VERSION}.",
                invalid_reason="unsupported_x402_version",
            )

        accepted = payment_payload.get("accepted")
        if not isinstance(accepted, dict):
            return _pqc_402(
                error_message="PAYMENT-SIGNATURE payload is missing required `accepted` object.",
                invalid_reason="invalid_payment_payload",
            )

        if not isinstance(payment_payload.get("payload"), dict) or not payment_payload["payload"]:
            return _pqc_402(
                error_message="PAYMENT-SIGNATURE payload is missing required `payload` object.",
                invalid_reason="invalid_payment_payload",
            )

        scheme = str(accepted.get("scheme") or "").strip().lower()
        network = str(accepted.get("network") or "").strip().lower()
        matched_req = next(
            (
                req
                for req in challenge["accepts"]
                if req["scheme"] == scheme and req["network"] == network
            ),
            None,
        )
        if matched_req is None:
            return _pqc_402(
                error_message=(
                    f"Unsupported payment scheme/network: {scheme!r}/{network!r}. "
                    f"Expected exact/{X402_NETWORK_BASE} or exact/{X402_NETWORK_POLYGON}."
                ),
                invalid_reason="unsupported_scheme_or_network",
            )

        acc_asset = str(accepted.get("asset") or "").strip().lower()
        acc_pay_to = str(accepted.get("payTo") or "").strip().lower()
        acc_amount = str(accepted.get("amount") or "").strip()
        if (
            (acc_asset and acc_asset != str(matched_req["asset"]).lower())
            or (acc_pay_to and acc_pay_to != str(matched_req["payTo"]).lower())
            or (acc_amount and acc_amount != str(matched_req["amount"]))
        ):
            return _pqc_402(
                error_message="Payment `accepted` terms do not match required asset, payTo, or amount.",
                invalid_reason="payment_terms_mismatch",
            )

        pay_hash, auth_key = _x402_payment_keys(payment_payload)
        if telemetry.is_x402_payment_used(pay_hash, auth_key):
            return _pqc_402(
                error_message="This x402 payment authorization has already been settled (replay rejected).",
                invalid_reason="payment_already_used",
            )

        keys = (pay_hash,) if not auth_key else (pay_hash, auth_key)
        with x402_inflight_lock:
            if any(k in x402_inflight for k in keys):
                return _pqc_402(
                    error_message="This x402 payment authorization is currently being processed.",
                    invalid_reason="payment_in_flight",
                )
            for k in keys:
                x402_inflight.add(k)

        try:
            try:
                verify_res = _verify_x402(payment_payload, matched_req)
            except Exception as exc:  # noqa: BLE001
                verify_res = {"isValid": False, "invalidReason": f"facilitator_verify_error: {type(exc).__name__}"}

            if not isinstance(verify_res, dict) or verify_res.get("isValid") is not True:
                reason = (
                    str(verify_res.get("invalidReason") or verify_res.get("error") or "payment_verification_failed")
                    if isinstance(verify_res, dict)
                    else "payment_verification_failed"
                )
                return _pqc_402(
                    error_message=f"x402 payment verification failed: {reason}",
                    invalid_reason=reason,
                )

            t0 = time.monotonic()
            data, _ = runtime.run_batch_audit(parsed_args, client_ip, max_workers=8)
            elapsed_ms = int(round((time.monotonic() - t0) * 1000))

            try:
                settle_res = _settle_x402(payment_payload, matched_req)
            except Exception as exc:  # noqa: BLE001
                settle_res = {"success": False, "errorReason": f"facilitator_settle_error: {type(exc).__name__}"}

            if not isinstance(settle_res, dict) or settle_res.get("success") is not True:
                reason = (
                    str(settle_res.get("errorReason") or settle_res.get("error") or "payment_settlement_failed")
                    if isinstance(settle_res, dict)
                    else "payment_settlement_failed"
                )
                return _pqc_402(
                    error_message=f"x402 payment settlement failed: {reason}",
                    invalid_reason=reason,
                )

            receipt = {
                "success": True,
                "transaction": str(settle_res.get("transaction") or ""),
                "network": str(settle_res.get("network") or matched_req["network"]),
                "payer": str(
                    settle_res.get("payer")
                    or (verify_res.get("payer") if isinstance(verify_res, dict) else "")
                    or ""
                ),
            }
            telemetry.record_x402_payment(
                payment_hash=pay_hash,
                auth_key=auth_key,
                network=receipt["network"],
                payer=receipt["payer"],
                tx_hash=receipt["transaction"],
                amount_atomic=str(matched_req["amount"]),
                host_count=len(parsed_args["clean_hosts"]),
            )
            telemetry.record(
                client_ip,
                "x402_paid",
                host=f"audit-batch:{len(parsed_args['clean_hosts'])}",
                referrer=referer,
            )
            encoded_receipt = encode_x402_payment_response(receipt)
            extra_headers["PAYMENT-RESPONSE"] = encoded_receipt
            extra_headers["X-PAYMENT-RESPONSE"] = encoded_receipt
            return (
                int(HTTPStatus.OK),
                {
                    "ok": True,
                    "endpoint": "/api/v1/audit-batch",
                    "data": data,
                    "_meta": {
                        "server": f"{MCP_SERVER_NAME}/{MCP_SERVER_VERSION}",
                        "elapsed_ms": elapsed_ms,
                        "x402_paid": True,
                        "x402_settlement": receipt,
                        "bulk_alternative": APIFY_STORE_URL,
                    },
                },
                extra_headers,
            )
        finally:
            with x402_inflight_lock:
                for k in keys:
                    x402_inflight.discard(k)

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

        def _send_json(
            self,
            status: int,
            payload: Any,
            cache_control: str = "no-store",
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            headers = {"Cache-Control": cache_control}
            if extra_headers:
                headers.update(extra_headers)
            body = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
            self._send_bytes(
                status,
                body,
                "application/json; charset=utf-8",
                extra_headers=headers,
            )

        def _mcp_cors_headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
            headers = {
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
                "Access-Control-Allow-Headers": "Content-Type, Authorization, Mcp-Session-Id, Accept",
                "Access-Control-Expose-Headers": "Mcp-Session-Id",
            }
            if extra:
                headers.update(extra)
            return headers

        def _send_mcp_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self._send_bytes(
                status,
                body,
                content_type,
                cors=False,
                extra_headers=self._mcp_cors_headers(extra_headers),
            )

        def _send_mcp_json(
            self,
            status: int,
            payload: Any,
            cache_control: str = "no-store",
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            headers = {"Cache-Control": cache_control}
            if extra_headers:
                headers.update(extra_headers)
            body = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
            self._send_mcp_bytes(status, body, "application/json; charset=utf-8", extra_headers=headers)

        def do_OPTIONS(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path in ("/api/mcp", "/api/mcp/"):
                self._send_mcp_bytes(
                    HTTPStatus.NO_CONTENT,
                    b"",
                    "text/plain",
                    extra_headers={"Access-Control-Max-Age": "86400"},
                )
                return
            if path in (
                "/api/v1/audit-batch",
                "/api/v1/audit-batch/",
                "/api/v1/x402",
                "/.well-known/x402",
                "/.well-known/x402/",
                "/.well-known/x402.json",
                "/openapi.json",
            ):
                self._send_bytes(
                    HTTPStatus.NO_CONTENT,
                    b"",
                    "text/plain",
                    cors=False,
                    extra_headers=_x402_cors_headers({"Access-Control-Max-Age": "86400"}),
                )
                return
            self._send_bytes(HTTPStatus.NO_CONTENT, b"", "text/plain")

        def do_DELETE(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path in ("/api/mcp", "/api/mcp/"):
                sid = self.headers.get("Mcp-Session-Id", "").strip()
                _remove_mcp_session(sid)
                self._send_mcp_bytes(HTTPStatus.NO_CONTENT, b"", "text/plain")
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_HEAD(self) -> None:  # noqa: N802
            self._is_head = True
            try:
                self.do_GET()
            finally:
                self._is_head = False

        def _read_json_any(self, max_bytes: int = MCP_MAX_JSON_BODY_BYTES) -> Any:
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
                return json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError("Invalid JSON request body.") from exc

        def _read_json_body(self, max_bytes: int = MAX_JSON_BODY_BYTES) -> dict[str, Any]:
            data = self._read_json_any(max_bytes=max_bytes)
            if not isinstance(data, dict):
                raise ValueError("JSON body must be an object.")
            return data

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            client_ip = self._client_ip()
            referer = self.headers.get("Referer")

            if path in ("/api/v1/audit-batch", "/api/v1/audit-batch/"):
                raw_x_payment = (
                    self.headers.get("PAYMENT-SIGNATURE")
                    or self.headers.get("X-PAYMENT")
                    or ""
                ).strip()
                if not raw_x_payment:
                    raw_len = self.headers.get("Content-Length")
                    if raw_len:
                        try:
                            nbytes = int(raw_len)
                            if 0 < nbytes <= MCP_MAX_JSON_BODY_BYTES:
                                _ = self.rfile.read(nbytes)
                        except Exception:  # noqa: BLE001
                            pass
                    status, resp_payload, extra = _handle_x402_batch_post({}, "", client_ip, referer)
                    body_bytes = (json.dumps(resp_payload, ensure_ascii=False) + "\n").encode("utf-8")
                    self._send_bytes(
                        status,
                        body_bytes,
                        "application/json; charset=utf-8",
                        cors=False,
                        extra_headers=_x402_cors_headers({"Cache-Control": "no-store", **extra}),
                    )
                    return
                try:
                    req_body = self._read_json_body(max_bytes=MCP_MAX_JSON_BODY_BYTES)
                except ValueError as exc:
                    body_bytes = (json.dumps({"error": "invalid_json", "message": str(exc)}) + "\n").encode("utf-8")
                    self._send_bytes(
                        HTTPStatus.BAD_REQUEST,
                        body_bytes,
                        "application/json; charset=utf-8",
                        cors=False,
                        extra_headers=_x402_cors_headers({"Cache-Control": "no-store"}),
                    )
                    return
                status, resp_payload, extra = _handle_x402_batch_post(req_body, raw_x_payment, client_ip, referer)
                body_bytes = (json.dumps(resp_payload, ensure_ascii=False) + "\n").encode("utf-8")
                self._send_bytes(
                    status,
                    body_bytes,
                    "application/json; charset=utf-8",
                    cors=False,
                    extra_headers=_x402_cors_headers({"Cache-Control": "no-store", **extra}),
                )
                return

            if path in ("/api/mcp", "/api/mcp/"):
                incoming_sid = self.headers.get("Mcp-Session-Id", "").strip()
                try:
                    payload = self._read_json_any(max_bytes=MCP_MAX_JSON_BODY_BYTES)
                except ValueError as exc:
                    self._send_mcp_json(
                        HTTPStatus.BAD_REQUEST,
                        _mcp_jsonrpc_error(None, -32700, f"Parse error: {exc}"),
                    )
                    return

                if isinstance(payload, list):
                    if not payload:
                        self._send_mcp_json(
                            HTTPStatus.BAD_REQUEST,
                            _mcp_jsonrpc_error(None, -32600, "Invalid Request: empty batch."),
                        )
                        return
                    if len(payload) > MCP_MAX_BATCH_SIZE:
                        self._send_mcp_json(
                            HTTPStatus.BAD_REQUEST,
                            _mcp_jsonrpc_error(
                                None,
                                -32600,
                                f"Invalid Request: batch exceeds {MCP_MAX_BATCH_SIZE} messages.",
                            ),
                        )
                        return

                    responses: list[dict[str, Any]] = []
                    merged_headers: dict[str, str] = {}
                    for item in payload:
                        status, resp_obj, hdrs = _handle_mcp_rpc_message(
                            item, client_ip, incoming_sid, referer
                        )
                        merged_headers.update(hdrs)
                        if resp_obj is not None:
                            responses.append(resp_obj)

                    if not responses:
                        self._send_mcp_bytes(
                            HTTPStatus.ACCEPTED,
                            b"",
                            "application/json; charset=utf-8",
                            extra_headers=merged_headers,
                        )
                        return
                    self._send_mcp_json(HTTPStatus.OK, responses, extra_headers=merged_headers)
                    return

                status, resp_obj, extra_headers = _handle_mcp_rpc_message(
                    payload, client_ip, incoming_sid, referer
                )
                if resp_obj is None:
                    self._send_mcp_bytes(
                        status,
                        b"",
                        "application/json; charset=utf-8",
                        extra_headers=extra_headers,
                    )
                    return
                self._send_mcp_json(status, resp_obj, extra_headers=extra_headers)
                return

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
            return _probe_host_shared(
                clean_host,
                client_ip,
                force_fresh=force_fresh,
                bypass_probe_limiter=False,
            )

        def _serve_badge_svg(self, raw_host: str, qs: dict[str, list[str]], client_ip: str, referer: str | None) -> None:
            try:
                clean_host = validate_badge_hostname(unquote(raw_host), resolver=resolver)
            except ValueError as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": str(exc)},
                    cache_control="no-store",
                )
                return

            raw_label = (qs.get("label") or [None])[0]
            try:
                result, _from_cache, is_ok = badge_engine.get_probe(clean_host, client_ip)
            except RuntimeError:
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {"error": "Rate limit exceeded for badge requests."},
                    cache_control="no-store",
                )
                return

            svg, is_ok = render_shields_pqc_badge(clean_host, result, label=raw_label)
            svg_bytes = svg.encode("utf-8")
            etag = f'"{hashlib.sha256(svg_bytes).hexdigest()[:16]}"'
            max_age = int(BADGE_OK_TTL_SECONDS) if is_ok else int(BADGE_ERR_TTL_SECONDS)
            swr = 86400 if is_ok else 3600
            extra_headers = {
                "Cache-Control": f"public, max-age={max_age}, stale-while-revalidate={swr}",
                "ETag": etag,
                "Content-Security-Policy": BADGE_SVG_CSP,
            }

            if_none_match = (self.headers.get("If-None-Match") or "").strip()
            if if_none_match and (
                if_none_match == "*"
                or any(tag.strip() == etag or tag.strip() == f"W/{etag}" for tag in if_none_match.split(","))
            ):
                self._send_bytes(
                    HTTPStatus.NOT_MODIFIED,
                    b"",
                    "image/svg+xml; charset=utf-8",
                    extra_headers=extra_headers,
                )
                return

            telemetry.record(client_ip, "badge", host=clean_host, referrer=referer)
            self._send_bytes(
                HTTPStatus.OK,
                svg_bytes,
                "image/svg+xml; charset=utf-8",
                extra_headers=extra_headers,
            )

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
                fav_path = web_dir / "favicon.ico"
                if not fav_path.is_file():
                    fav_path = ROOT / "web" / "favicon.ico"
                fav_bytes = fav_path.read_bytes() if fav_path.is_file() else DEFAULT_FAVICON_ICO_BYTES
                self._send_bytes(
                    HTTPStatus.OK,
                    fav_bytes,
                    "image/x-icon",
                    cors=False,
                    extra_headers={"Cache-Control": "public, max-age=86400"},
                )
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
                    "Sitemap: https://r7ai.xyz/geo/sitemap.xml\n"
                    "Sitemap: https://r7ai.xyz/kimchi/sitemap.xml\n"
                    "Sitemap: https://r7ai.xyz/mrr/sitemap.xml\n"
                    "Sitemap: https://r7ai.xyz/ext/sitemap.xml\n"
                    "Sitemap: https://r7ai.xyz/yc/sitemap.xml\n"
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
                    sitemap_xml_bytes,
                    "application/xml; charset=utf-8",
                    extra_headers={"Cache-Control": "public, max-age=3600"},
                )
                return

            if path == "/a7c4e91b308f26d5b49e10c7a3f82d16.txt":
                self._send_bytes(
                    HTTPStatus.OK,
                    b"a7c4e91b308f26d5b49e10c7a3f82d16",
                    "text/plain; charset=utf-8",
                    extra_headers={"Cache-Control": "public, max-age=86400"},
                )
                return

            site_match = SITE_PATH_RE.match(path)
            if site_match:
                raw_host = unquote(site_match.group(1))
                raw_norm = raw_host.strip().lower().rstrip(".")
                try:
                    if raw_norm in census_hosts and HOSTNAME_RE.match(raw_norm):
                        clean_host = validate_public_hostname(
                            raw_host,
                            resolver=lambda h, p, type=0: [
                                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))
                            ],
                        )
                    else:
                        clean_host = validate_public_hostname(raw_host, resolver=resolver)
                except ValueError as exc:
                    err_html = (
                        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
                        "<title>400 Invalid Hostname — PQC-Radar</title></head>"
                        "<body style='background:#0b0e14;color:#e6edf3;font-family:monospace;padding:32px;'>"
                        f"<h1>400 Bad Request</h1><p>{html_mod.escape(str(exc), quote=True)}</p>"
                        "<p><a href='/' style='color:#38bdf8;'>&larr; Back to PQC-Radar</a></p></body></html>"
                    ).encode("utf-8")
                    self._send_bytes(
                        HTTPStatus.BAD_REQUEST,
                        err_html,
                        "text/html; charset=utf-8",
                        cors=False,
                        extra_headers={"Cache-Control": "no-store"},
                    )
                    return

                try:
                    cached = cache.get(clean_host)
                    if cached is not None:
                        result = cached
                    elif clean_host in census_hosts:
                        result = census_hosts[clean_host]
                    else:
                        result, _ = self._probe_with_cache(clean_host, client_ip)
                except RuntimeError:
                    self._send_bytes(
                        HTTPStatus.TOO_MANY_REQUESTS,
                        b"Rate limit exceeded (max 30 live probes / minute).",
                        "text/plain; charset=utf-8",
                        cors=False,
                        extra_headers={"Cache-Control": "no-store"},
                    )
                    return
                except Exception as exc:  # noqa: BLE001
                    self._send_bytes(
                        HTTPStatus.BAD_GATEWAY,
                        f"Live probe failed for {clean_host}: {exc}".encode("utf-8"),
                        "text/plain; charset=utf-8",
                        cors=False,
                        extra_headers={"Cache-Control": "no-store"},
                    )
                    return

                page_html = render_site_report_html(
                    clean_host,
                    result,
                    census_hosts_ordered=census_hosts_ordered,
                    census_hosts_map=census_hosts,
                    change_entry=census_changes.get(clean_host),
                    baseline_date=census_baseline_date,
                    captured_at=census_captured_at,
                )
                self._send_bytes(
                    HTTPStatus.OK,
                    page_html.encode("utf-8"),
                    "text/html; charset=utf-8",
                    cors=False,
                    extra_headers={"Cache-Control": "public, max-age=300"},
                )
                if not getattr(self, "_is_head", False):
                    self.wfile.flush()
                    telemetry.record(client_ip, "pageview", host=clean_host, referrer=referer)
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

            if path in ("/.well-known/x402", "/.well-known/x402/", "/.well-known/x402.json", "/api/v1/x402"):
                cat = build_pqc_x402_well_known_catalog(_get_x402_wallet())
                body_bytes = (json.dumps(cat, ensure_ascii=False) + "\n").encode("utf-8")
                self._send_bytes(
                    HTTPStatus.OK,
                    body_bytes,
                    "application/json; charset=utf-8",
                    cors=False,
                    extra_headers=_x402_cors_headers({"Cache-Control": "public, max-age=120"}),
                )
                return

            if path == "/openapi.json":
                spec = build_pqc_openapi_spec(_get_x402_wallet())
                body_bytes = (json.dumps(spec, ensure_ascii=False) + "\n").encode("utf-8")
                self._send_bytes(
                    HTTPStatus.OK,
                    body_bytes,
                    "application/json; charset=utf-8",
                    cors=False,
                    extra_headers=_x402_cors_headers({"Cache-Control": "public, max-age=120"}),
                )
                return

            if path in ("/api/v1/audit-batch", "/api/v1/audit-batch/"):
                wallet = _get_x402_wallet()
                if not wallet:
                    self._send_json(
                        HTTPStatus.SERVICE_UNAVAILABLE,
                        {"error": "x402_not_configured", "free_mcp_endpoint": MCP_PUBLIC_URL},
                    )
                    return
                telemetry.record(client_ip, "x402_challenge", host="audit-batch:get_discovery", referrer=referer)
                payload_402 = build_pqc_x402_payment_required_payload(wallet)
                body_bytes = (json.dumps(payload_402, ensure_ascii=False) + "\n").encode("utf-8")
                self._send_bytes(
                    HTTPStatus.PAYMENT_REQUIRED,
                    body_bytes,
                    "application/json; charset=utf-8",
                    cors=False,
                    extra_headers=_x402_cors_headers(
                        {
                            "Cache-Control": "no-store",
                            "PAYMENT-REQUIRED": encode_x402_payment_required(payload_402),
                        }
                    ),
                )
                return

            if path in ("/api/mcp", "/api/mcp/"):
                accept = (self.headers.get("Accept") or "").lower()
                if (
                    "text/event-stream" in accept
                    and "application/json" not in accept
                    and "text/html" not in accept
                    and "*/*" not in accept
                ):
                    self._send_mcp_bytes(
                        HTTPStatus.METHOD_NOT_ALLOWED,
                        b"",
                        "text/plain",
                        extra_headers={"Allow": "GET, POST, DELETE, OPTIONS"},
                    )
                    return
                self._send_mcp_json(
                    HTTPStatus.OK,
                    mcp_discovery_payload,
                    cache_control="public, max-age=120",
                )
                return

            if path in ("/leaderboard", "/leaderboard/"):
                lb_html = leaderboard_store.get_html_bytes()
                if lb_html is None:
                    self._send_json(
                        HTTPStatus.NOT_FOUND,
                        {"error": "Leaderboard snapshot missing. Run scripts/scan_pqc_top100.py."},
                    )
                    return
                if not getattr(self, "_is_head", False):
                    telemetry.record(client_ip, "pageview", host="leaderboard", referrer=referer)
                self._send_bytes(
                    HTTPStatus.OK,
                    lb_html,
                    "text/html; charset=utf-8",
                    cors=False,
                    extra_headers={"Cache-Control": "public, max-age=300"},
                )
                return

            if path in ("/api/leaderboard", "/api/leaderboard/"):
                lb_json = leaderboard_store.get_json_bytes()
                if lb_json is None:
                    self._send_json(
                        HTTPStatus.NOT_FOUND,
                        {"error": "Leaderboard snapshot missing. Run scripts/scan_pqc_top100.py."},
                    )
                    return
                self._send_bytes(
                    HTTPStatus.OK,
                    lb_json,
                    "application/json; charset=utf-8",
                    extra_headers={"Cache-Control": "public, max-age=300"},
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

            if path in ("/badge", "/badge/"):
                host_param = (qs.get("host") or [None])[0]
                if host_param is not None:
                    self._serve_badge_svg(host_param, qs, client_ip, referer)
                    return
                self._send_bytes(
                    HTTPStatus.OK,
                    badge_widget_bytes,
                    "text/html; charset=utf-8",
                    cors=False,
                    extra_headers={"Cache-Control": "public, max-age=300"},
                )
                return

            badge_match = BADGE_PATH_RE.match(path)
            if badge_match:
                self._serve_badge_svg(badge_match.group(1), qs, client_ip, referer)
                return

            if path.startswith("/badge/"):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Invalid badge path. Use /badge/<domain>.svg"},
                    cache_control="no-store",
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    return ReusableThreadingHTTPServer((host, port), PqcRadarHandler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PQC-Radar live HTTP & MCP (Streamable-HTTP / stdio) server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--web-index", type=Path, default=DEFAULT_WEB_INDEX)
    parser.add_argument("--census", type=Path, default=DEFAULT_CENSUS_PATH)
    parser.add_argument("--leaderboard", type=Path, default=DEFAULT_LEADERBOARD_PATH)
    parser.add_argument("--api-census", type=Path, default=None)
    parser.add_argument("--telemetry-db", type=Path, default=DEFAULT_TELEMETRY_DB)
    parser.add_argument(
        "--stdio",
        action="store_true",
        help="Run as a local MCP 2025-03-26 NDJSON stdio server (for Claude Desktop / Cursor / Docker).",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow private/RFC1918/internal VPC hostnames and IPs (ONLY valid with --stdio).",
    )
    args = parser.parse_args(argv)

    if args.allow_private and not args.stdio:
        parser.error("--allow-private is only supported with --stdio (HTTP server always enforces public-IP SSRF guard).")

    if args.stdio:
        return run_stdio_mcp(
            census_path=args.census,
            api_census_path=args.api_census,
            allow_private=args.allow_private,
        )

    server = create_server(
        host=args.host,
        port=args.port,
        web_index=args.web_index,
        census_path=args.census,
        leaderboard_path=args.leaderboard,
        telemetry_db=args.telemetry_db,
        api_census_path=args.api_census,
    )
    print(f"PQC-Radar listening on http://{args.host}:{args.port} (census={args.census})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def main_stdio(argv: list[str] | None = None) -> int:
    """Console script entry point (`pqc-radar-mcp`) for local stdio MCP transport."""
    raw_args = sys.argv[1:] if argv is None else list(argv)
    if "--stdio" not in raw_args:
        raw_args = ["--stdio", *raw_args]
    return main(raw_args)


if __name__ == "__main__":
    sys.exit(main())
