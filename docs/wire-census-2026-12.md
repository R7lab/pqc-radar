---
title: "We Wire-Probed TLS 1.3 on the Top 50 Domains: 46/50 Speak ML-KEM Post-Quantum — GitHub HTTPS Doesn't (While GitHub SSH Does)"
published: true
description: "Why naive single-group TLS checks miss Microsoft's 0x11eb preference, how RFC 8446 empty-key_share HelloRetryRequest probing eliminates false negatives, and live 5-group ML-KEM census results across 50 major domains."
tags: security, cryptography, devops, python
canonical_url: https://pqc.r7ai.xyz
---

Most "Post-Quantum TLS" readiness checkers make one of two mistakes: they either scrape marketing blog posts instead of talking to port `443`, or they send a single `X25519MLKEM768` (`0x11ec`) `ClientHello` and assume any server that picks something else isn't post-quantum ready.

That second mistake produces real false negatives in production.

Over the past two weeks (`2026-12-12` to `2026-12-25`), we built [**PQC-Radar**](https://pqc.r7ai.xyz) ([source on GitHub](https://github.com/R7lab/pqc-radar)) — a zero-dependency pure-Python 3.12 wire-level prober — and ran a 5-group RFC 10024 / NIST ML-KEM TLS 1.3 + SSH `KEXINIT` census across 50 high-traffic domains spanning Cloud, AI, Dev Infra, Big Tech, Finance, and Crypto.

## The Wire-Level Results (`2026-12-25`, 50/50 Reachable)

- **46 / 50 (92.0%)** negotiate hybrid Post-Quantum TLS 1.3 (`X25519MLKEM768`, `0x11ec`)
- **8 / 50** also accept NIST-curve hybrid **`SecP256r1MLKEM768` (`0x11eb`)**
- **1 / 50** (`binance.com`) accepts NSA CNSA 2.0 **`SecP384r1MLKEM1024` (`0x11ed`)**
- **3 / 50** (Google hosts) accept pure **`MLKEM1024` (`0x0202`)**
- **4 / 50** remain classical-only on HTTPS (`:443`): **`github.com`**, **`okx.com`**, **`toss.im`**, and **`samsung.com`**

## Surprise #1: The GitHub Protocol Inversion

When you probe both HTTPS (`:443`) and SSH (`:22`) on `github.com`, you hit an unexpected split:

- **`github.com:22` (SSH)**: Negotiates hybrid post-quantum `sntrup761x25519-sha512` / `mlkem768x25519-sha256` cleanly in its `SSH_MSG_KEXINIT`.
- **`github.com:443` (HTTPS)**: Still negotiates classical `X25519` (`0x001d`) across all 5 ML-KEM groups.

In other words, `git push` over SSH is already Harvest-Now-Decrypt-Later (HNDL) resistant on GitHub, while browser/API HTTPS traffic to `github.com` still uses classical ECDHE key exchange.

## Surprise #2: Why Naive Probers Misclassify `microsoft.com`

If you send a single `ClientHello` advertising `X25519MLKEM768` (`0x11ec`) with a classical `X25519` `key_share`, or fail to handle `HelloRetryRequest` properly, `microsoft.com` can look classical or prefer NIST P-256 hybrid **`SecP256r1MLKEM768` (`0x11eb`)** over `X25519MLKEM768`.

Sending full 1,184-byte ML-KEM `key_share` payloads for all 5 groups in a single `ClientHello` bloats packets past MTU and triggers middlebox fragmentation drops.

### The Clean RFC 8446 §4.2.8 Trick: Empty `key_share` HRR Probing

Instead of guessing key shares or requiring OpenSSL 3.5+ binaries on every runner, RFC 8446 §4.2.8 gives us a deterministic, lightweight wire probe:

1. Construct a valid TLS 1.3 `ClientHello` offering **one specific target PQ `NamedGroup`** (e.g., `0x11ec`, `0x11eb`, `0x11ed`, `0x0201`, or `0x0202`) in `supported_groups`, plus an **empty `key_share` extension** (`client_shares` length = `0`).
2. If the server supports that exact PQ group, it MUST respond with a TLS 1.3 **`HelloRetryRequest`** (identified by the SHA-256("HelloRetryRequest") magic `ServerRandom`: `cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c`) whose `key_share` extension explicitly names the exact `NamedGroup` it selected.
3. If the server does not support that group, it sends a `handshake_failure` / `illegal_parameter` alert or falls back.

That lets us probe **all 5 ML-KEM groups independently** using pure Python 3.12 stdlib sockets (`0` external dependencies, `< 200 ms` per host), verified directly against OpenSSL 3.5.10.

| NamedGroup | Codepoint | Top-50 Adoption (`2026-12-25`) | Notable Hosts |
| :--- | :---: | :---: | :--- |
| `X25519MLKEM768` | `0x11ec` | **46 / 50 (92%)** | Cloudflare, AWS, Google, OpenAI, Stripe, Slack, Naver, Kakao |
| `SecP256r1MLKEM768` | `0x11eb` | **8 / 50 (16%)** | `microsoft.com` (preferred), Google, Cloudflare |
| `SecP384r1MLKEM1024` | `0x11ed` | **1 / 50 (2%)** | `binance.com` (only CNSA 2.0 host in Top 50) |
| `MLKEM1024` (pure) | `0x0202` | **3 / 50 (6%)** | Google edge hosts |
| `MLKEM768` (pure) | `0x0201` | **0 / 50 (0%)** | None yet |

## Surprise #3: Longitudinal Movement in Just 13 Days

Between `2026-12-12` and `2026-12-25`, **`stripe.com`** and **`slack.com`** both flipped from classical `X25519` to hybrid `X25519MLKEM768` in production — and our upgraded 5-group prober correctly picked up **`microsoft.com`** on `0x11eb`.

Because CDN configs and reverse-proxy upgrades silently regress (for example, switching an origin or load balancer policy drops ML-KEM back to `X25519` without breaking any browser!), we also packaged the prober as a **zero-config GitHub Action** (`R7lab/pqc-radar@v1`):

```yaml
name: PQC TLS Regression Gate
on:
  schedule:
    - cron: '0 6 * * 1'
  workflow_dispatch:

jobs:
  pqc-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: R7lab/pqc-radar@v1
        with:
          hosts: "your-domain.com api.your-domain.com"
          require-https-pqc: "true"
          min-cert-days: "14"
```

## Try It Live (Zero Login)

- **Live Web Wire Prober & Top-50 Leaderboard**: [https://pqc.r7ai.xyz](https://pqc.r7ai.xyz) (includes live SVG status badges and free regression webhook/email alerts)
- **Open-Source CLI & GitHub Action (MIT)**: [https://github.com/R7lab/pqc-radar](https://github.com/R7lab/pqc-radar)
- **Combined AI Search Readiness (`GEO/AEO`, `/llms.txt`, AI Crawler Matrix) + PQC TLS Auditor**: [https://r7ai.xyz/geo](https://r7ai.xyz/geo)

If your domain still shows classical `X25519`, check your edge termination layer (Nginx `1.27+` with OpenSSL `3.5+`, Caddy `2.10+` with Go `1.24+`, or Cloudflare/Fastly edge TLS settings) — turning on `X25519MLKEM768` now takes less than 5 minutes and immediately stops Harvest-Now-Decrypt-Later collection against your TLS traffic.
