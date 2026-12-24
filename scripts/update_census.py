#!/usr/bin/env python3
"""Refresh data/pqc_top50_census_latest.json and docs/census.json against live TLS 1.3 + SSH.

Preserves longitudinal diff against data/pqc_top50_baseline_2026-12-12.json and refuses to
overwrite outputs if fewer than 40 of 50 hosts are reachable (transient runner outage guard).
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pqc_audit  # noqa: E402

BASELINE_PATH = ROOT / "data" / "pqc_top50_baseline_2026-12-12.json"
LATEST_PATH = ROOT / "data" / "pqc_top50_census_latest.json"
DOCS_CENSUS_PATH = ROOT / "docs" / "census.json"
MIN_REACHABLE = 40


def main() -> int:
    ref_path = BASELINE_PATH if BASELINE_PATH.exists() else LATEST_PATH
    ref_data = json.loads(ref_path.read_text(encoding="utf-8"))
    ref_by_host = {h["host"]: h for h in ref_data["hosts"]}
    cat_order = list(ref_data["categories"].keys())
    tasks = [(h["category"], h["host"]) for h in ref_data["hosts"]]

    results_by_host: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=12) as pool:
        futs = {
            pool.submit(pqc_audit.audit_host_surface, host, 443, 22, 4.0): (cat, host)
            for cat, host in tasks
        }
        for fut in as_completed(futs):
            cat, host = futs[fut]
            res = fut.result()
            res["category"] = cat
            results_by_host[host] = res

    ordered = [results_by_host[host] for _, host in tasks]
    summary: dict[str, dict] = {}
    inversions: list[dict] = []
    changes: list[dict] = []
    total_tls_ok = 0
    total_tls_pqc = 0
    total_ssh_ok = 0
    total_ssh_pqc = 0

    for cat in cat_order:
        rows = [r for r in ordered if r["category"] == cat]
        tls_ok = [r for r in rows if "error" not in r["https"]]
        tls_pqc = [r for r in tls_ok if r["verdict"].get("https_pqc_ready")]
        ssh_ok = [r for r in rows if r["verdict"].get("ssh_reachable")]
        ssh_pqc = [r for r in ssh_ok if r["verdict"].get("ssh_pqc_ready")]
        total_tls_ok += len(tls_ok)
        total_tls_pqc += len(tls_pqc)
        total_ssh_ok += len(ssh_ok)
        total_ssh_pqc += len(ssh_pqc)
        summary[cat] = {
            "hosts": len(rows),
            "tls_reachable": len(tls_ok),
            "tls_pqc_count": len(tls_pqc),
            "tls_pqc_rate": round(len(tls_pqc) / len(tls_ok), 4) if tls_ok else 0.0,
            "ssh_reachable": len(ssh_ok),
            "ssh_pqc_count": len(ssh_pqc),
            "pqc_leaders_tls": [r["host"] for r in tls_pqc],
            "laggards_tls": [r["host"] for r in tls_ok if not r["verdict"].get("https_pqc_ready")],
            "unreachable_tls": [r["host"] for r in rows if "error" in r["https"]],
        }
        for r in rows:
            if r["verdict"].get("surface_verdict") == "PROTOCOL_INVERSION":
                inversions.append(
                    {
                        "host": r["host"],
                        "category": cat,
                        "note": r["verdict"].get("inversion_note"),
                        "https_group": r["https"].get("raw_pqc_probe", {}).get("selected_group"),
                        "ssh_pqc": r["verdict"].get("ssh_pqc_ready"),
                    }
                )
            prev = ref_by_host.get(r["host"])
            if prev:
                prev_ready = bool(prev["verdict"].get("https_pqc_ready"))
                curr_ready = bool(r["verdict"].get("https_pqc_ready"))
                if prev_ready != curr_ready:
                    changes.append(
                        {
                            "host": r["host"],
                            "category": cat,
                            "from": "PQC_READY" if prev_ready else "CLASSICAL",
                            "to": "PQC_READY" if curr_ready else "CLASSICAL",
                            "prev_group": prev["https"].get("raw_pqc_probe", {}).get("selected_group"),
                            "curr_group": r["https"].get("raw_pqc_probe", {}).get("selected_group"),
                        }
                    )

    if total_tls_ok < MIN_REACHABLE:
        print(
            f"Aborting update: only {total_tls_ok}/{len(tasks)} hosts reachable (min={MIN_REACHABLE}).",
            file=sys.stderr,
        )
        return 1

    pq_matrix_summary = {
        name: sum(1 for r in ordered if (r.get("https", {}).get("pq_groups") or {}).get(name))
        for _, name in pqc_audit.PQ_MATRIX_GROUPS
    }

    payload = {
        "captured_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "baseline_date": ref_data.get("baseline_date") or ref_data.get("captured_at"),
        "total_hosts": len(tasks),
        "overall": {
            "tls_reachable": total_tls_ok,
            "tls_pqc_count": total_tls_pqc,
            "tls_pqc_rate": round(total_tls_pqc / total_tls_ok, 4) if total_tls_ok else 0.0,
            "ssh_reachable": total_ssh_ok,
            "ssh_pqc_count": total_ssh_pqc,
        },
        "pq_matrix_summary": pq_matrix_summary,
        "categories": summary,
        "protocol_inversions": inversions,
        "changes_since_baseline": changes,
        "hosts": ordered,
    }
    encoded = json.dumps(payload, indent=2) + "\n"
    LATEST_PATH.write_text(encoded, encoding="utf-8")
    DOCS_CENSUS_PATH.write_text(encoded, encoding="utf-8")
    print(
        f"Updated census: {total_tls_pqc}/{total_tls_ok} "
        f"({payload['overall']['tls_pqc_rate'] * 100:.1f}%), changes={len(changes)}, inversions={len(inversions)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
