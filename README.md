# PQC-Radar

[![Glama MCP Server](https://glama.ai/mcp/servers/R7lab/pqc-radar/badges/score.svg)](https://glama.ai/mcp/servers/R7lab/pqc-radar)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-r7lab-pqc-radar-b814c8eb/badge.svg)](https://www.tensorblock.co/mcp/servers/github-r7lab-pqc-radar-b814c8eb)


**English** · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

![The 2027 Post-Quantum TLS Readiness Index — Top 100 Tech Domains](assets/leaderboard-2027.png)

**`94 / 100` (`94.0%`) of the Top 100 AI, Developer, Cloud, Crypto, and Big Tech domains already accept post-quantum TLS 1.3 (`X25519MLKEM768`, `0x11ec`), led by `20 / 20` (`100.0%`) across AI Labs & Models — yet only `1 / 100` (`binance.com`) accepts NSA CNSA 2.0 `SecP384r1MLKEM1024` (`0x11ed`). Six classical holdouts remain: `github.com`, `api.github.com`, `amazon.com`, `netflix.com`, `hetzner.com`, and `horizon.stellar.org` (the lone TLS 1.2 endpoint).**

- **Live 2027 Top-100 Index**: [https://pqc.r7ai.xyz/leaderboard](https://pqc.r7ai.xyz/leaderboard) · **JSON API**: [`/api/leaderboard`](https://pqc.r7ai.xyz/api/leaderboard)
- **Live Domain Prober & Badges**: [https://pqc.r7ai.xyz](https://pqc.r7ai.xyz) *(GitHub Pages mirror: [r7lab.github.io/pqc-radar](https://r7lab.github.io/pqc-radar/))*
- **Need Bulk API Scans?**: Grab an instant `r7k_` key with **500 free trial credits** at [**r7ai.xyz/mcp/credits**](https://r7ai.xyz/mcp/credits) (`$10 = 25,000` calls via Base/Solana USDC, zero signup/KYC) · Custom feeds: [r7ai.xyz/mcp/wholesale](https://r7ai.xyz/mcp/wholesale).
- **Zero Dependencies**: pure Python 3.12 stdlib RFC 8446 §4.2.8 empty-`key_share` TLS 1.3 `HelloRetryRequest` 5-group prober + SSH-2 `KEXINIT` wire prober (`100/100` reachable, `66.5 ms` median RTT, `18.6 s` full sweep).
- **Honest Limits**: Measures public TLS 1.3 key-exchange groups, leaf certificate algorithm, and SSH `:22` `KEXINIT` only; internal endpoints, private repos, and future WebPKI post-quantum certificates/signatures are outside what an external wire scan can observe.

- **40-Endpoint API / Registry Audit (Dec 24)**: [docs/api-infra-audit.md](docs/api-infra-audit.md) (`10/10` AI APIs PQC; GitHub core APIs `api.github.com`, `codeload.github.com`, `ghcr.io` & `api.etherscan.io` remain classical `X25519`; `www.okx.com` passes `0x11ec`; `registry-1.docker.io` adds CNSA 2.0 `0x11ed`).

## Live Badge

[![PQC | pqc.r7ai.xyz](https://pqc.r7ai.xyz/badge/pqc.r7ai.xyz.svg)](https://pqc.r7ai.xyz/?host=pqc.r7ai.xyz)
[![PQC | openai.com](https://pqc.r7ai.xyz/badge/openai.com.svg)](https://pqc.r7ai.xyz/?host=openai.com)
[![PQC | binance.com](https://pqc.r7ai.xyz/badge/binance.com.svg)](https://pqc.r7ai.xyz/?host=binance.com)
[![PQC | github.com](https://pqc.r7ai.xyz/badge/github.com.svg)](https://pqc.r7ai.xyz/?host=github.com)

Embed your domain's clickable live status badge in any Markdown README:

```markdown
[![PQC Status](https://pqc.r7ai.xyz/badge/yourdomain.com.svg)](https://pqc.r7ai.xyz/?host=yourdomain.com)
```

## CI/CD Regression Gate (GitHub Action)

Keep your production domains from silently regressing back to classical TLS 1.3 (`X25519`) or expiring early by adding a weekly GitHub Actions check:

```yaml
- uses: R7lab/pqc-radar@v1
  with:
    hosts: "yourdomain.com api.yourdomain.com"
    require-https-pqc: "true"
    fail-on-inversion: "true"
    min-cert-days: "14"
```

Supports optional `require-cnsa2: "true"` (NSA CNSA 2.0 `0x11ed`), `check-ssh: "true"`, and static repo scanning (`scan-path` + `max-hndl`), and writes a Markdown summary table straight to `$GITHUB_STEP_SUMMARY`.

## Connect via MCP & Agent Skills (Claude Code / Claude Desktop / Cursor)

Install the [Agent Skill](skills/pqc-radar/SKILL.md) in one command across Claude Code, Cursor, Codex, and Windsurf:

```bash
npx skills add R7lab/pqc-radar
```

PQC-Radar also ships a zero-dependency **MCP (`2025-03-26`)** server supporting both **Remote Streamable-HTTP** and **Local Stdio / Docker** transports (Official MCP Registry: `io.github.R7lab/pqc-radar`).

### Option A — Remote Zero-Key MCP (`https://pqc.r7ai.xyz/mcp`)

Connect instantly without installing anything (30 free tool calls/hour per IP, zero API key required; alias `/api/mcp` also supported):

```json
{
  "mcpServers": {
    "pqc-radar": {
      "url": "https://pqc.r7ai.xyz/mcp",
      "transport": "streamable-http"
    }
  }
}
```

### Option B — Local Stdio MCP (Private VPC / Internal Origins)

Run locally via the official multi-arch GHCR container (`linux/amd64` + `linux/arm64`) or directly with zero third-party Python dependencies inside Claude Code, Claude Desktop, or Cursor. Pass `--allow-private` **only in local `--stdio` mode** to audit RFC 1918 IPs (`10.x.x.x`), internal corporate hostnames, or private VPC origins behind Cloudflare/firewalls (the public HTTP server always enforces strict public-IP SSRF guards):

```bash
# 1-line GHCR container for private VPC / internal origin audits (no clone needed)
docker run -i --rm ghcr.io/r7lab/pqc-radar:latest --allow-private

# Or direct Python (zero pip dependencies, Python >= 3.11)
python3 pqc_server.py --stdio
python3 pqc_server.py --stdio --allow-private

# Or install CLI entry points (`pqc-radar` + `pqc-radar-mcp`)
pip install .
pqc-radar-mcp --allow-private
```

Add local stdio mode to Claude Desktop (`claude_desktop_config.json`), Claude Code, or Cursor (`~/.cursor/mcp.json`):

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

### Try Online on Glama

View the PQC-Radar MCP server listing on [Glama (`R7lab/pqc-radar`)](https://glama.ai/mcp/servers/R7lab/pqc-radar) to:
- Browse all 3 MCP tools, schemas, and the live quality score badge.
- Test the server online before installing using [Glama MCP Inspector](https://glama.ai/mcp/inspector).

Available MCP tools:
- **`audit_host_pqc_tls_ssh`**: Full RFC 8446 §4.2.8 5-group ML-KEM TLS 1.3 matrix (`0x11ec`, `0x11eb`, `0x11ed`, `0x0201`, `0x0202`), leaf cert key/expiry, SSH `:22` KEXINIT, protocol-inversion detection & `/site/<host>` report URL.
- **`get_top50_pqc_census`**: Query the live Top-50 census filtered by `all`, `ready`, `holdout`, `cnsa2`, `pure_mlkem`, or `inversion` plus optional `category`.
- **`evaluate_pqc_ci_policy`**: Concurrently audit 1–10 hostnames against ML-KEM, CNSA 2.0, protocol-inversion, and certificate-expiry policies, returning a pass/fail gate verdict and copy-paste `R7lab/pqc-radar@v1` GitHub Action YAML.

## Bulk Audits & Paid APIs (256MB Apify Actor + PayAI x402 USDC)

Interactive web probes and the hosted Remote MCP endpoint are free (rate-limited per IP). For large domain inventories, scheduled enterprise sweeps, or autonomous pay-per-call pipelines with zero browser overhead:

- **Apify Store PPE Actor (LIVE)**: [`r7lab/pqc-tls-ssh-auditor`](https://apify.com/r7lab/pqc-tls-ssh-auditor) — **`$1.00 / 1,000 domains`** (`$0.001` per `domain-audit`), 256 MB pure-Python (~60 MB peak RAM, zero Chromium), auditing up to 5,000 domains per run across all 5 NIST ML-KEM TLS 1.3 groups (`0x11ec`–`0x0202`, including CNSA 2.0 `0x11ed`), leaf X.509 certificate key/expiry, SSH `:22` `KEXINIT`, and HTTPS/SSH protocol inversion.
- **PayAI x402 Batch API (LIVE)**: `POST https://pqc.r7ai.xyz/api/v1/audit-batch` — **`$0.01` USDC on Base or Polygon** per concurrent batch of up to **25 public hosts**, zero account / zero API key (spec-compliant HTTP `402` challenge with `X-PAYMENT` / `PAYMENT-SIGNATURE` via PayAI Facilitator; on-chain settlement runs only after probes succeed).
  - Discovery catalog: [`https://pqc.r7ai.xyz/.well-known/x402`](https://pqc.r7ai.xyz/.well-known/x402) ([`.well-known/x402.json`](https://pqc.r7ai.xyz/.well-known/x402.json))
  - OpenAPI 3.1.0 spec (`x-payment-info`): [`https://pqc.r7ai.xyz/openapi.json`](https://pqc.r7ai.xyz/openapi.json)

```bash
# Inspect x402 payment spec & Bazaar schema (returns HTTP 402 without X-PAYMENT)
curl -i -X POST https://pqc.r7ai.xyz/api/v1/audit-batch \
  -H "Content-Type: application/json" \
  -d '{"hosts":["cloudflare.com","github.com","binance.com"],"min_cert_days":14}'
```

## 2027 Top-100 Post-Quantum TLS Readiness Index (`2026-12-30T17:16:17Z`)

Live interactive index: **[`https://pqc.r7ai.xyz/leaderboard`](https://pqc.r7ai.xyz/leaderboard)** · Reproducible JSON snapshot: **`curl -s https://pqc.r7ai.xyz/api/leaderboard`**

### 5-Group NIST ML-KEM Matrix (`100 / 100` Reachable · `18` Multi-PQ Domains)

| TLS 1.3 Group | Codepoint | Supported | Negotiated Primary | Notable Findings |
|---|---|---:|---:|---|
| **`X25519MLKEM768`** (RFC 10024) | `0x11ec` | **`94 / 100` (94.0%)** | `93 / 100` | Universal PQC baseline across all 5 sectors (`20/20` AI Labs) |
| **`SecP256r1MLKEM768`** | `0x11eb` | **`14 / 100` (14.0%)** | `1 / 100` | `microsoft.com` (**prefers `0x11eb` primary**), `aws.amazon.com`, `binance.com`, `huggingface.co`, `deepseek.com`, `figma.com`, `okta.com`, `datadoghq.com`, `proton.me`, `okx.com`, `uniswap.org`, `infura.io`, `robinhood.com`, `slack.com` |
| **Pure `MLKEM1024`** | `0x0202` | **`4 / 100` (4.0%)** | `0 / 100` | All 4 Google properties: `gemini.google.com`, `cloud.google.com`, `google.com`, `youtube.com` |
| **`SecP384r1MLKEM1024`** (NSA CNSA 2.0) | `0x11ed` | **`1 / 100` (1.0%)** | `0 / 100` | **`binance.com` only** (lone 3-group ML-KEM domain) |
| **Pure `MLKEM768`** | `0x0201` | **`0 / 100` (0.0%)** | `0 / 100` | None yet |

> **Why Empty-`key_share` Probing Matters:** Earlier naive scanners sent a synthetic all-zero `ML-KEM-768` `key_share`, triggering `fatal alert 47 (illegal_parameter)` on strict TLS stacks such as `microsoft.com`. Using RFC 8446 §4.2.8 empty-`client_shares` `HelloRetryRequest` probing (independently confirmed with OpenSSL 3.5.10) verifies that `microsoft.com` supports **both** `X25519MLKEM768` (`0x11ec`) and `SecP256r1MLKEM768` (`0x11eb`), and **prefers `SecP256r1MLKEM768`** when offered all groups.

### Sector Breakdown & Remaining Classical Holdouts (`6 / 100`)

| Sector | PQC Ready | Remaining Classical Holdouts |
|---|---:|---|
| **AI Labs & Models** | **`20 / 20` (100.0%)** | — (`openai.com`, `anthropic.com`, `gemini.google.com`, `deepseek.com`, `mistral.ai`, `x.ai` & peers all pass) |
| **Cloud, CDN & Security** | **`19 / 20` (95.0%)** | `hetzner.com` (TLS 1.3 `X25519`) |
| **Crypto, Chains & Fintech** | **`19 / 20` (95.0%)** | `horizon.stellar.org` (**lone TLS 1.2 `ECDH` domain**; `stellar.org` passes `0x11ec`) |
| **Developer & Package Infra** | **`18 / 20` (90.0%)** | `github.com`, `api.github.com` (TLS 1.3 `X25519`; `gitlab.com`, `bitbucket.org`, `pypi.org`, `registry.npmjs.org`, `crates.io` & `hub.docker.com` all pass) |
| **Big Tech & Web Platforms** | **`18 / 20` (90.0%)** | `amazon.com` (`aws.amazon.com` passes `0x11ec`+`0x11eb`), `netflix.com` (both TLS 1.3 `X25519`) |

## Zero-Dependency CLI Usage

```bash
# Audit both HTTPS (:443 TLS 1.3 5-group PQ matrix + leaf cert) and SSH (:22 KEXINIT)
python3 pqc_audit.py audit-host microsoft.com
python3 pqc_audit.py audit-host github.com

# Batch census across multiple domains
python3 pqc_audit.py census openai.com binance.com github.com

# Static code & PEM key audit for ECC/RSA HNDL exposure
python3 pqc_audit.py scan /path/to/your/repo

# Run local HTTP API + web dashboard + SVG badges
python3 pqc_server.py --host 127.0.0.1 --port 8787
```

## Quick Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — © 2026 R7lab

## Deep-Dive & Companion Tools

- **Empirical Write-Up**: [RFC 8446 §4.2.8 Empty-`key_share` 5-Group ML-KEM Wire Census (`2026-12-25`)](docs/wire-census-2026-12.md)
- **AI Search Readiness (`GEO/AEO`, `/llms.txt`) + PQC TLS Live Auditor**: [https://r7ai.xyz/geo](https://r7ai.xyz/geo)
- **Live Prediction Markets Arb Radar (`Kalshi × Polymarket × Manifold`)**: [https://r7ai.xyz/arb](https://r7ai.xyz/arb)
- **R7Lab 256MB Apify MCP Tools**: [R7lab/r7lab-mcp-actors](https://github.com/R7lab/r7lab-mcp-actors)

## Standalone Batch Pro Suite ($9 · Zero API Keys)

Need concurrent 100-domain **PQC TLS 1.3 + AI Search (`/llms.txt` / 10 bots) + Chrome CRX3** audits exported to Markdown, CSV, and JSON — with zero external API keys or Docker required?

- **[Website Security, PQC TLS and AI Search Pro Suite ($9 one-time)](https://agensi.io/skills/website-security-pqc-tls-and-ai-search-pro-suite)** — standalone pure Python 3 CLI bundle on Agensi
- [Browse all 8 R7Lab Agent Skills (6 free + 2 Pro)](https://agensi.io/creators/r7lab)
