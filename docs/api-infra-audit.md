# 90-Endpoint Post-Quantum TLS 1.3 & SSH Audit: Marketing Sites vs. Real Production APIs

- **Captured**: `2026-12-24` (Seoul vantage point, RFC 8446 §4.2.8 empty-`key_share` `HelloRetryRequest` 5-group matrix via `pqc_audit.py`)
- **Cohort**: 50 high-profile websites (`data/pqc_top50_census_latest.json`) + 40 real production API, package-registry, git/SSH, and exchange endpoints (`data/pqc_api_infra_census_2026-12-24.json`).

## Headline Findings

1. **All 10 Major AI Inference APIs Are Already Post-Quantum (`10 / 10`)**
   - `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com` (`+MLKEM1024`), `api.deepseek.com` (`+SecP256r1MLKEM768`), `api.x.ai`, `api.mistral.ai`, `openrouter.ai`, `api.groq.com`, `api.together.xyz`, and `api.cohere.com` all negotiate `X25519MLKEM768` (`0x11ec`, RFC 10024).
2. **GitHub Accounts for 3 of the 4 Production API/Registry Holdouts**
   - **`api.github.com`**, **`codeload.github.com`**, and **`ghcr.io`** remain classical `X25519` alongside **`github.com:443`** — even though **`github.com:22` (SSH)** already supports hybrid PQC KEX and **`raw.githubusercontent.com`** (Fastly CDN) already negotiates `X25519MLKEM768`.
   - Meanwhile, **`gitlab.com`** (HTTPS + SSH) and **`bitbucket.org`** (HTTPS + SSH) are **both dual-protocol PQC ready**.
3. **Subdomain / Apex Splits Exposed**
   - **`www.okx.com`** accepts `0x11ec X25519MLKEM768`, while bare apex **`okx.com`** returned a TLS 1.3 `HelloRetryRequest` selecting classical `0x001d X25519` (0/5 PQ groups accepted) in the Top-50 scan.
   - **`api.etherscan.io`** remains classical `X25519` even though apex `etherscan.io` negotiates `X25519MLKEM768`.
4. **CNSA 2.0 (`SecP384r1MLKEM1024`, `0x11ed`) Remains Rare (`2 / 90`)**
   - Across all 90 websites + API endpoints, only **`binance.com`** (apex — not `api.binance.com`) and **`registry-1.docker.io`** accepted `SecP384r1MLKEM1024`.
5. **Pure Non-Hybrid `MLKEM1024` (`0x0202`)**: Supported on Google endpoints (`google.com`, `cloud.google.com`, `deepmind.google`, `generativelanguage.googleapis.com`, `proxy.golang.org`).

## Production API / Infra Breakdown (`36 / 40 = 90.0%`)

| Category | PQ Ready | Holdouts | Notable Extra Groups |
|---|---:|---|---|
| **AI APIs** | **`10 / 10`** | — | `api.deepseek.com` (`+0x11eb`), `generativelanguage.googleapis.com` (`+0x0202`) |
| **Package Registries** | **`9 / 10`** | `ghcr.io` | `registry-1.docker.io` (`+0x11eb`, **`+0x11ed` CNSA 2.0**), `proxy.golang.org` (`+0x0202`) |
| **Dev & Git APIs** | **`8 / 10`** | `api.github.com`, `codeload.github.com` | `gitlab.com` & `bitbucket.org` both **HTTPS + SSH PQC** |
| **Exchange APIs** | **`9 / 10`** | `api.etherscan.io` | `api.binance.com`, `api.hyperliquid.xyz`, `api.upbit.com`, `gamma-api.polymarket.com` (`+0x11eb`) |

## Honest Limits

- Measures external TLS 1.3 key-exchange acceptance, SSH-2 `KEXINIT`, and leaf certificate algorithm from a single Seoul vantage point on `2026-12-24`; does not inspect internal east-west traffic or future WebPKI PQ signatures.
- In the Top-50 census, apex `okx.com` returned a TLS 1.3 `HelloRetryRequest` for classical `0x001d X25519` (while `www.okx.com` accepts `0x11ec X25519MLKEM768`), whereas `toss.im` and `samsung.com` returned `fatal alert 40 handshake_failure` on TLS 1.3 PQ probes (negotiating TLS 1.2 only).
