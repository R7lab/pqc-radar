# PQC-Radar

**English** · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

**90.0% of the Top 50 tech, AI, crypto, and finance sites already negotiate post-quantum TLS 1.3 (`0x11ec X25519MLKEM768`). Five holdouts remain — including `github.com` on HTTPS (while its SSH `:22` is already PQC).**

- **Live Leaderboard & Domain Prober**: [https://r7lab.github.io/pqc-radar/](https://r7lab.github.io/pqc-radar/)
- **Direct API / Server**: `https://act-electric-nowhere-pregnancy.trycloudflare.com` (also served at `http://203.236.144.229/`)
- **Zero Dependencies**: pure Python 3.12 stdlib raw TLS 1.3 `ClientHello` (`X25519MLKEM768`, **RFC 10024**) + SSH-2 `KEXINIT` wire prober.
- **Honest Limits**: Measures the public TLS 1.3 key-exchange group, leaf certificate algorithm, and SSH `:22` `KEXINIT` only; internal endpoints, private repos, and future WebPKI post-quantum certificates/signatures are outside what an external wire scan can observe.

## Live Badge

![PQC | openai.com](https://act-electric-nowhere-pregnancy.trycloudflare.com/badge/openai.com.svg)
![PQC | stripe.com](https://act-electric-nowhere-pregnancy.trycloudflare.com/badge/stripe.com.svg)
![PQC | github.com](https://act-electric-nowhere-pregnancy.trycloudflare.com/badge/github.com.svg)

Embed your domain's live status in any Markdown README:

```markdown
![PQC Status](https://act-electric-nowhere-pregnancy.trycloudflare.com/badge/yourdomain.com.svg)
```

## Longitudinal Census (Dec 12 → Dec 24, 2026)

| Metric | 2026-12-12 | 2026-12-24 | Delta |
|---|---:|---:|---:|
| **TLS 1.3 `X25519MLKEM768` Ready** | `43 / 50` (86.0%) | **`45 / 50` (90.0%)** | **`+2` flipped** (`stripe.com`, `slack.com`) |
| **AI Frontier** | `10 / 10` (100%) | **`10 / 10` (100%)** | — |
| **Crypto & Prediction Markets** | `9 / 10` (90%) | **`9 / 10` (90%)** | `okx.com` holdout |
| **Cloud & Dev Infra** | `8 / 10` (80%) | **`9 / 10` (90%)** | **`stripe.com` upgraded**; `github.com` HTTPS still classical |
| **Big Tech & Social** | `8 / 10` (80%) | **`9 / 10` (90%)** | **`slack.com` upgraded**; `microsoft.com` holdout |
| **Finance & Korea Local** | `8 / 10` (80%) | **`8 / 10` (80%)** | `toss.im`, `samsung.com` holdouts |

### Remaining 5 Holdouts (as of `2026-12-24T09:52:24Z`)

| Host | Category | HTTPS (`:443`) | SSH (`:22`) | Note |
|---|---|---|---|---|
| `github.com` | Cloud & Dev Infra | `0x001d X25519` | **PQC KEX** | **Protocol inversion**: SSH upgraded, HTTPS classical |
| `microsoft.com` | Big Tech & Social | `0x001d X25519` | closed | `azure.microsoft.com` already upgraded |
| `okx.com` | Crypto & Prediction Markets | `0x001d X25519` | closed | Only crypto holdout in Top 10 |
| `toss.im` | Finance & Korea Local | `0x001d X25519` | closed | Classical ECDHE |
| `samsung.com` | Finance & Korea Local | `0x001d X25519` | closed | Classical ECDHE |

## Zero-Dependency CLI Usage

```bash
# Audit both HTTPS (:443 TLS 1.3 + leaf cert) and SSH (:22 KEXINIT)
python3 pqc_audit.py audit-host github.com

# Batch census across multiple domains
python3 pqc_audit.py census openai.com stripe.com github.com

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
