#!/usr/bin/env python3
"""Scan the Top 100 AI, Cloud, Dev, Crypto & Big Tech domains for live Post-Quantum TLS 1.3 (ML-KEM) readiness.

Uses the existing `pqc_audit` RFC 8446 §4.2.8 empty-key_share 5-group wire prober
(pure Python stdlib, zero fabricated values) and writes the snapshot to
`data/pqc_top100_snapshot.json`.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
from pathlib import Path
import statistics
import sys
import time
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pqc_audit

DEFAULT_OUTPUT = ROOT / "data" / "pqc_top100_snapshot.json"

CATEGORIES: tuple[dict[str, Any], ...] = (
    {
        "id": "ai-labs",
        "name": "AI Labs & Models",
        "domains": (
            "openai.com",
            "api.openai.com",
            "chatgpt.com",
            "anthropic.com",
            "claude.ai",
            "api.anthropic.com",
            "gemini.google.com",
            "huggingface.co",
            "perplexity.ai",
            "x.ai",
            "mistral.ai",
            "deepseek.com",
            "cohere.com",
            "replicate.com",
            "groq.com",
            "together.ai",
            "cursor.com",
            "windsurf.com",
            "midjourney.com",
            "openrouter.ai",
        ),
    },
    {
        "id": "dev-infra",
        "name": "Developer & Package Infra",
        "domains": (
            "github.com",
            "api.github.com",
            "gitlab.com",
            "bitbucket.org",
            "pypi.org",
            "registry.npmjs.org",
            "crates.io",
            "hub.docker.com",
            "vercel.com",
            "netlify.com",
            "fly.io",
            "render.com",
            "railway.com",
            "supabase.com",
            "neon.tech",
            "linear.app",
            "figma.com",
            "notion.so",
            "stackoverflow.com",
            "news.ycombinator.com",
        ),
    },
    {
        "id": "cloud-security",
        "name": "Cloud, CDN & Security",
        "domains": (
            "cloudflare.com",
            "1.1.1.1",
            "aws.amazon.com",
            "cloud.google.com",
            "azure.microsoft.com",
            "fastly.com",
            "akamai.com",
            "digitalocean.com",
            "hetzner.com",
            "tailscale.com",
            "1password.com",
            "bitwarden.com",
            "okta.com",
            "auth0.com",
            "snyk.io",
            "datadoghq.com",
            "sentry.io",
            "letsencrypt.org",
            "signal.org",
            "proton.me",
        ),
    },
    {
        "id": "crypto-fintech",
        "name": "Crypto, Chains & Fintech",
        "domains": (
            "stripe.com",
            "api.stripe.com",
            "coinbase.com",
            "binance.com",
            "kraken.com",
            "okx.com",
            "stellar.org",
            "horizon.stellar.org",
            "solana.com",
            "ethereum.org",
            "base.org",
            "uniswap.org",
            "aave.com",
            "alchemy.com",
            "infura.io",
            "phantom.app",
            "metamask.io",
            "paypal.com",
            "wise.com",
            "robinhood.com",
        ),
    },
    {
        "id": "big-tech",
        "name": "Big Tech & Web Platforms",
        "domains": (
            "google.com",
            "apple.com",
            "microsoft.com",
            "amazon.com",
            "meta.com",
            "x.com",
            "reddit.com",
            "discord.com",
            "slack.com",
            "zoom.us",
            "linkedin.com",
            "youtube.com",
            "wikipedia.org",
            "bbc.com",
            "nytimes.com",
            "shopify.com",
            "airbnb.com",
            "uber.com",
            "netflix.com",
            "r7ai.xyz",
        ),
    },
)

PQ_GROUP_ORDER: tuple[str, ...] = tuple(name for _gid, name in pqc_audit.PQ_MATRIX_GROUPS)


def utc_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _derive_group(tls_res: dict[str, Any], pq_groups: dict[str, bool]) -> tuple[str | None, str | None]:
    raw = tls_res.get("raw_pqc_probe") or {}
    sel_group = raw.get("selected_group")
    sel_group_id = raw.get("selected_group_id")
    if sel_group:
        return str(sel_group), (str(sel_group_id) if sel_group_id else None)
    for gid, name in pqc_audit.PQ_MATRIX_GROUPS:
        if pq_groups.get(name):
            return name, f"0x{gid:04x}"
    temp_key = str(tls_res.get("server_temp_key") or "").strip()
    if temp_key:
        # e.g. "X25519, 253 bits" -> "X25519"
        return temp_key.split(",", 1)[0].strip(), None
    proto = str(tls_res.get("protocol") or "")
    if proto == "TLSv1.2":
        return "Classical (TLS 1.2)", None
    if raw.get("tls_alert"):
        return f"Alert ({raw['tls_alert']})", None
    return None, None


def probe_one_domain(
    domain: str,
    category_id: str,
    category_name: str,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Run live RFC 8446 5-group TLS probe for a single domain using `pqc_audit`."""
    latency_ms: float | None = None
    t0 = time.perf_counter()
    try:
        # Single-RTT live RFC 8446 empty-key_share handshake for accurate latency measurement
        _ = pqc_audit._probe_raw_tls13_pqc(domain, 443, timeout)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    except OSError:
        latency_ms = None

    error_msg: str | None = None
    tls_res: dict[str, Any] = {}
    t_full = time.perf_counter()
    try:
        tls_res = pqc_audit.probe_tls_endpoint(domain, port=443, timeout=timeout)
        if latency_ms is None:
            latency_ms = round((time.perf_counter() - t_full) * 1000.0, 1)
    except Exception as exc:  # noqa: BLE001
        error_msg = f"{type(exc).__name__}: {exc}"

    raw = tls_res.get("raw_pqc_probe") or {}
    pq_groups_raw = tls_res.get("pq_groups") or {}
    pq_groups = {name: bool(pq_groups_raw.get(name, False)) for name in PQ_GROUP_ORDER}
    pq_supported = [name for name in PQ_GROUP_ORDER if pq_groups[name]]

    tls_version = tls_res.get("protocol")
    reachable = bool(
        error_msg is None
        and (
            tls_version is not None
            or raw.get("selected_group") is not None
            or raw.get("tls_alert") is not None
            or any(pq_groups.values())
        )
    )
    if not reachable and error_msg is None:
        error_msg = str(raw.get("error") or "TLS endpoint unreachable")

    pqc_ready = bool(
        reachable
        and (
            tls_res.get("server_supports_pqc_hybrid")
            or raw.get("server_supports_pqc_hybrid")
            or any(pq_groups.values())
        )
    )

    group, group_id = _derive_group(tls_res, pq_groups)
    if not reachable:
        posture = "UNREACHABLE"
        group = None
        group_id = None
    else:
        posture = str(tls_res.get("posture") or pqc_audit.classify_tls_posture(tls_res))
        if pqc_ready and posture != "PQC_HYBRID_READY":
            posture = "PQC_HYBRID_READY"

    badge_host = "one.one.one.one" if domain == "1.1.1.1" else domain
    leaf_cert = tls_res.get("leaf_cert")
    cert_summary = None
    if isinstance(leaf_cert, dict):
        cert_summary = {
            "pubkey_alg": leaf_cert.get("pubkey_alg"),
            "pubkey_bits": leaf_cert.get("pubkey_bits"),
            "curve": leaf_cert.get("curve"),
            "validity_days": leaf_cert.get("validity_days"),
            "pki_agility": leaf_cert.get("pki_agility"),
        }

    return {
        "domain": domain,
        "badge_host": badge_host,
        "category": category_name,
        "category_id": category_id,
        "reachable": reachable,
        "pqc_ready": pqc_ready,
        "group": group,
        "group_id": group_id,
        "pq_groups": pq_groups,
        "pq_groups_supported": pq_supported,
        "tls_version": tls_version,
        "cipher": tls_res.get("cipher"),
        "posture": posture,
        "latency_ms": latency_ms,
        "leaf_cert": cert_summary,
        "error": error_msg,
    }


def build_snapshot(results: list[dict[str, Any]], scanned_at: str) -> dict[str, Any]:
    total = len(results)
    reachable_rows = [r for r in results if r["reachable"]]
    pqc_rows = [r for r in results if r["pqc_ready"]]
    classical_rows = [r for r in results if r["reachable"] and not r["pqc_ready"]]
    unreachable_rows = [r for r in results if not r["reachable"]]

    pq_group_counts = {
        name: sum(1 for r in results if (r.get("pq_groups") or {}).get(name))
        for name in PQ_GROUP_ORDER
    }
    negotiated_counts: dict[str, int] = {}
    for r in results:
        key = r["group"] or ("Unreachable" if not r["reachable"] else "Unknown")
        negotiated_counts[key] = negotiated_counts.get(key, 0) + 1
    negotiated_counts = dict(sorted(negotiated_counts.items(), key=lambda kv: (-kv[1], kv[0])))

    latencies = [float(r["latency_ms"]) for r in reachable_rows if r.get("latency_ms") is not None]
    median_latency_ms = round(statistics.median(latencies), 1) if latencies else None

    overall_pct = round((100.0 * len(pqc_rows) / total), 1) if total else 0.0
    reachable_pct = round((100.0 * len(pqc_rows) / len(reachable_rows)), 1) if reachable_rows else 0.0

    cat_summaries: list[dict[str, Any]] = []
    for cat in CATEGORIES:
        cid = cat["id"]
        cname = cat["name"]
        rows = [r for r in results if r["category_id"] == cid]
        c_total = len(rows)
        c_reach = [r for r in rows if r["reachable"]]
        c_pqc = [r for r in rows if r["pqc_ready"]]
        c_fail = [r for r in rows if r["reachable"] and not r["pqc_ready"]]
        c_unreach = [r for r in rows if not r["reachable"]]
        cat_summaries.append(
            {
                "id": cid,
                "name": cname,
                "total": c_total,
                "reachable": len(c_reach),
                "unreachable": len(c_unreach),
                "pqc_ready_count": len(c_pqc),
                "classical_count": len(c_fail),
                "adoption_pct": round((100.0 * len(c_pqc) / c_total), 1) if c_total else 0.0,
                "reachable_adoption_pct": round((100.0 * len(c_pqc) / len(c_reach)), 1) if c_reach else 0.0,
                "passes": [r["domain"] for r in c_pqc],
                "fails": [r["domain"] for r in c_fail],
                "unreachable_domains": [r["domain"] for r in c_unreach],
            }
        )

    return {
        "title": "The 2027 Post-Quantum TLS Readiness Index",
        "subtitle": "Top 100 AI, Developer, Cloud, Crypto & Big Tech Domains — Live RFC 8446 5-Group ML-KEM Handshake Audit",
        "scanned_at": scanned_at,
        "methodology": "RFC 8446 §4.2.8 empty-key_share TLS 1.3 ClientHello probing all 5 NIST ML-KEM groups (0x11ec, 0x11eb, 0x11ed, 0x0201, 0x0202) via pqc-radar pure-Python stdlib engine.",
        "total_domains": total,
        "overall_adoption_pct": overall_pct,
        "summary": {
            "total": total,
            "reachable": len(reachable_rows),
            "unreachable": len(unreachable_rows),
            "pqc_ready_count": len(pqc_rows),
            "classical_count": len(classical_rows),
            "overall_adoption_pct": overall_pct,
            "reachable_adoption_pct": reachable_pct,
            "pq_group_counts": pq_group_counts,
            "negotiated_group_counts": negotiated_counts,
            "median_latency_ms": median_latency_ms,
        },
        "categories": cat_summaries,
        "domains": results,
    }


def scan_all(workers: int = 14, timeout: float = 6.0, verbose: bool = True) -> dict[str, Any]:
    targets: list[tuple[int, str, str, str]] = []
    idx = 0
    for cat in CATEGORIES:
        for dom in cat["domains"]:
            targets.append((idx, dom, cat["id"], cat["name"]))
            idx += 1

    ordered: list[dict[str, Any] | None] = [None] * len(targets)
    started = time.perf_counter()

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {
            pool.submit(probe_one_domain, dom, cid, cname, timeout): (i, dom)
            for i, dom, cid, cname in targets
        }
        done = 0
        for fut in as_completed(futs):
            i, dom = futs[fut]
            done += 1
            try:
                res = fut.result()
            except Exception as exc:  # noqa: BLE001
                _, d, cid, cname = targets[i]
                res = {
                    "domain": d,
                    "badge_host": "one.one.one.one" if d == "1.1.1.1" else d,
                    "category": cname,
                    "category_id": cid,
                    "reachable": False,
                    "pqc_ready": False,
                    "group": None,
                    "group_id": None,
                    "pq_groups": {name: False for name in PQ_GROUP_ORDER},
                    "pq_groups_supported": [],
                    "tls_version": None,
                    "cipher": None,
                    "posture": "UNREACHABLE",
                    "latency_ms": None,
                    "leaf_cert": None,
                    "error": f"{type(exc).__name__}: {exc}",
                }
            ordered[i] = res
            if verbose:
                status = "PQC" if res["pqc_ready"] else ("FAIL" if res["reachable"] else "ERR")
                grp = res["group"] or res["error"] or "-"
                lat = f"{res['latency_ms']}ms" if res["latency_ms"] is not None else "-"
                print(f"[{done:3d}/{len(targets)}] {status:4s} {dom:26s} {grp:22s} {lat}", flush=True)

    elapsed = round(time.perf_counter() - started, 1)
    rows = [r for r in ordered if r is not None]
    snap = build_snapshot(rows, scanned_at=utc_iso())
    snap["scan_duration_s"] = elapsed
    return snap


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Live RFC 8446 5-group PQC TLS Top-100 scanner.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--workers", type=int, default=14)
    parser.add_argument("--timeout", type=float, default=6.0)
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    snap = scan_all(workers=max(1, args.workers), timeout=max(1.0, args.timeout), verbose=not args.quiet)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = args.output.with_suffix(".tmp")
    tmp_path.write_text(json.dumps(snap, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp_path.replace(args.output)

    s = snap["summary"]
    print(
        f"\nSaved {args.output} ({s['pqc_ready_count']}/{s['total']} PQC-ready = "
        f"{s['overall_adoption_pct']}%, reachable={s['reachable']}, classical={s['classical_count']}, "
        f"unreachable={s['unreachable']}, duration={snap['scan_duration_s']}s)",
        flush=True,
    )
    for c in snap["categories"]:
        print(
            f"  - {c['name']:26s}: {c['pqc_ready_count']:2d}/{c['total']} ({c['adoption_pct']:5.1f}%) "
            f"| fails={c['fails']} | unreach={c['unreachable_domains']}",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
