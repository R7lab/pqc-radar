---
name: pqc-radar
description: "Audit Post-Quantum TLS 1.3 (all 5 NIST ML-KEM & NSA CNSA 2.0 groups via RFC 8446 §4.2.8 HRR), SSH :22 KEXINIT, leaf X.509 certificate expiry, HTTPS/SSH protocol inversion, and GitHub Actions CI gates via PQC-Radar zero-key Remote MCP, local VPC Docker stdio, R7lab/pqc-radar@v1 Action, Apify PPE bulk Actors, or $0.01 x402 v2 USDC REST."
license: MIT
metadata:
  author: R7Lab
  version: "1.0.0"
  homepage: "https://pqc.r7ai.xyz"
---

# PQC-Radar — Post-Quantum TLS 1.3 & SSH Auditor (`pqc-radar`)

Use this skill whenever the user asks to check Post-Quantum Cryptography (PQC) readiness, NIST ML-KEM TLS 1.3 support, NSA CNSA 2.0 compliance (`SecP384r1MLKEM1024` / `0x11ed`), SSH `:22` `KEXINIT` post-quantum key exchange, HTTPS/SSH protocol inversion, SSL/TLS certificate expiry, or CI/CD PQC regression gating.

## How the Probe Works

PQC-Radar sends **RFC 8446 §4.2.8 empty-`key_share` `ClientHello`** probes so strict TLS stacks respond with an authoritative `HelloRetryRequest` instead of rejecting synthetic key shares. Every audit evaluates all 5 NIST ML-KEM TLS 1.3 groups plus leaf X.509 certificate expiry and optional SSH `:22` `KEXINIT`:

| Group | IANA Codepoint | Standard / Significance |
| :--- | :---: | :--- |
| `X25519MLKEM768` | `0x11ec` | RFC 10024 universal web baseline |
| `SecP256r1MLKEM768` | `0x11eb` | Enterprise NIST P-256 hybrid (preferred by Microsoft, AWS, Binance) |
| `SecP384r1MLKEM1024` | `0x11ed` | **NSA CNSA 2.0** Level-5 hybrid compliance |
| `MLKEM768` | `0x0201` | Pure post-quantum ML-KEM-768 |
| `MLKEM1024` | `0x0202` | Pure post-quantum ML-KEM-1024 (Google) |

## Pick the Right Execution Rail

| Need | Rail | Endpoint / Package | Auth & Cost |
| :--- | :--- | :--- | :--- |
| **1–10 public hosts / interactive** | Free Remote MCP (`io.github.R7lab/pqc-radar`) | `https://pqc.r7ai.xyz/api/mcp` | Zero signup (`30 calls/hr` free) |
| **Private VPC / RFC 1918 / internal hosts** | Local OCI Stdio MCP | `ghcr.io/r7lab/pqc-radar:latest --allow-private` | Local Docker, unlimited, free |
| **Repo PR / weekly CI gate** | GitHub Action | `R7lab/pqc-radar@v1` | Free open-source MIT |
| **25–5,000 domains bulk / scheduled** | Apify Store 256 MB PPE Actor | `r7lab/pqc-tls-ssh-auditor` | `$1.00 / 1K` domains (`~60 MB` RAM) |
| **1–25 public hosts, zero rate limit** | Pay-Per-Call x402 v2 REST | `POST https://pqc.r7ai.xyz/api/v1/audit-batch` | `$0.01` USDC (Base/Polygon via PayAI) |

---

## Workflow 1 — Free Zero-Key Remote MCP (Public Domains)

Add to Claude Code (`claude mcp add --transport http pqc-radar https://pqc.r7ai.xyz/api/mcp`) or `.cursor/mcp.json` / Claude Desktop:

```json
{
  "mcpServers": {
    "pqc-radar": {
      "url": "https://pqc.r7ai.xyz/api/mcp",
      "transport": "streamable-http"
    }
  }
}
```

Available MCP tools (exact schemas):
- `audit_host_pqc_tls_ssh(host, check_ssh=true)` — Live RFC 8446 §4.2.8 5-group ML-KEM wire audit of 1 public host, leaf X.509 key/expiry, SSH `:22` `KEXINIT`, protocol inversion, `/site/<host>` report & SVG badge URL. Set `check_ssh=false` if port 22 is firewalled.
- `get_top50_pqc_census(filter="all", category?, host?)` — Zero-network cached Top-50 benchmark (`filter`: `all` | `ready` | `holdout` | `cnsa2` | `pure_mlkem` | `inversion`).
- `evaluate_pqc_ci_policy(hosts, require_https_pqc=true, require_cnsa2=false, fail_on_inversion=true, min_cert_days=14)` — Concurrent 1–10 host pass/fail policy check with copy-paste `R7lab/pqc-radar@v1` GitHub Action YAML.

---

## Workflow 2 — Private VPC / Internal Origin Audits (Local OCI Stdio)

The hosted endpoint blocks private/loopback IPs for SSRF safety. For internal corporate hosts (`10.x.x.x`, staging origins behind firewalls), run the official multi-arch GHCR container locally with `--allow-private`:

```bash
docker run -i --rm ghcr.io/r7lab/pqc-radar:latest --allow-private
```

MCP client configuration (`claude_desktop_config.json` / `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "pqc-radar-vpc": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "ghcr.io/r7lab/pqc-radar:latest", "--allow-private"]
    }
  }
}
```

Or run the zero-dependency Python CLI directly from a local clone:

```bash
python3 pqc_audit.py audit-host microsoft.com
python3 pqc_audit.py scan /path/to/repo
```

---

## Workflow 3 — GitHub Actions CI/CD Regression Gate (`R7lab/pqc-radar@v1`)

Prevent silent rollbacks to classical `X25519`, expiring certificates, or HNDL crypto exposure in code:

```yaml
name: Post-Quantum TLS & Cert Gate
on:
  push:
    branches: [main]
  schedule:
    - cron: "0 6 * * 1"

jobs:
  pqc-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: R7lab/pqc-radar@v1
        with:
          hosts: "yourdomain.com api.yourdomain.com"
          require-https-pqc: "true"
          require-cnsa2: "false"
          fail-on-inversion: "true"
          check-ssh: "true"
          min-cert-days: "14"
          scan-path: "."
          max-hndl: "0"
```

---

## Workflow 4 — Bulk Fleet Audits via Apify Store PPE (`$1.00 / 1K` Domains)

For inventories of 25–5,000 domains, use the 256 MB pure-Python Apify Actor [`r7lab/pqc-tls-ssh-auditor`](https://apify.com/r7lab/pqc-tls-ssh-auditor) or its 3 pre-configured 1-click public tasks:

| 1-Click Apify Task | Slug / Direct Link | Use Case |
| :--- | :--- | :--- |
| **CNSA 2.0 & ML-KEM Scanner** | [`r7lab/cnsa-2-ml-kem-compliance-scanner`](https://apify.com/r7lab/pqc-tls-ssh-auditor/cnsa-2-ml-kem-compliance-scanner) | Strict NSA CNSA 2.0 (`0x11ed`) & NIST ML-KEM compliance |
| **Bulk Cert Expiry & SSH Auditor** | [`r7lab/ssl-tls-cert-expiry-bulk-checker`](https://apify.com/r7lab/pqc-tls-ssh-auditor/ssl-tls-cert-expiry-bulk-checker) | Fleet leaf X.509 expiry alerting + SSH `:22` KEXINIT audit |
| **AI & Cloud PQC Benchmark** | [`r7lab/ai-cloud-pqc-security-benchmark`](https://apify.com/r7lab/pqc-tls-ssh-auditor/ai-cloud-pqc-security-benchmark) | Benchmark AI frontier & cloud APIs for PQC readiness |

Python SDK (`pip install apify-client`):

```python
from apify_client import ApifyClient

client = ApifyClient("YOUR_APIFY_API_TOKEN")
run = client.actor("r7lab/pqc-tls-ssh-auditor").call(
    run_input={
        "hosts": ["cloudflare.com", "github.com", "binance.com", "microsoft.com"],
        "checkSsh": True,
        "requireHttpsPqc": True,
        "requireCnsa2": False,
        "minCertDays": 14,
    },
    memory_mbytes=256,
)
for row in client.dataset(run["defaultDatasetId"]).iterate_items():
    print(row["host"], row.get("pqc_tls_ready"), row.get("cnsa2_ready"), row.get("cert_days_remaining"))
```

Or trigger a 1-click task directly: `client.task("r7lab/cnsa-2-ml-kem-compliance-scanner").call()`.

---

## Workflow 5 — Autonomous Pay-Per-Call x402 v2 REST (`$0.01` USDC / 25 Hosts)

For autonomous `x402-fetch` agents with zero API keys and zero hourly caps:

- **Endpoint**: `POST https://pqc.r7ai.xyz/api/v1/audit-batch`
- **Price**: `$0.01` USDC per call (up to **25 hosts** concurrently) on Base (`eip155:8453`) or Polygon (`eip155:137`) via PayAI Facilitator (`X-PAYMENT` / `PAYMENT-SIGNATURE`; settlement runs only after probes succeed)
- **Discovery & Listing**: [`https://pqc.r7ai.xyz/.well-known/x402`](https://pqc.r7ai.xyz/.well-known/x402) · [x402scan Server Listing](https://www.x402scan.com/server/53de2b8c-5993-48a5-943d-6d1c61f88dad)

```bash
# Probe HTTP 402 payment challenge + Bazaar schema (pay with x402-fetch / X-PAYMENT)
curl -i -X POST https://pqc.r7ai.xyz/api/v1/audit-batch \
  -H "Content-Type: application/json" \
  -d '{
    "hosts": ["cloudflare.com", "github.com", "binance.com", "openai.com", "microsoft.com"],
    "require_https_pqc": true,
    "require_cnsa2": false,
    "fail_on_inversion": true,
    "min_cert_days": 14
  }'
```

---

## Quick Remediation Checklist

1. **Missing TLS 1.3 ML-KEM (`0x11ec`)**: Upgrade edge TLS stack to OpenSSL `>= 3.5`, BoringSSL, Go `>= 1.24` (`Caddy >= 2.10`), or enable Cloudflare Post-Quantum Cryptography.
2. **Missing CNSA 2.0 (`0x11ed`)**: Explicitly enable `SecP384r1MLKEM1024` in TLS 1.3 `groups` / `ssl_ecdh_curve`.
3. **Protocol Inversion (SSH PQC, HTTPS Classical)**: Upgrade the HTTPS reverse proxy/CDN edge to match OpenSSH `>= 9.9` (`mlkem768x25519-sha256`).
4. **Live README Badge**: `[![PQC Status](https://pqc.r7ai.xyz/badge/yourdomain.com.svg)](https://pqc.r7ai.xyz/?host=yourdomain.com)`
