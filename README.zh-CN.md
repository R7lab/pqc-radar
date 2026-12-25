# PQC-Radar
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-r7lab-pqc-radar-b814c8eb/badge.svg)](https://www.tensorblock.co/mcp/servers/github-r7lab-pqc-radar-b814c8eb)


[English](README.md) · **简体中文** · [日本語](README.ja.md) · [한국어](README.ko.md)

![PQC-Radar Top-50 5-Group Post-Quantum TLS 1.3 Census](docs/social-card.svg)

**全球 Top 50 科技 / AI / 加密 / 金融站点中，已有 92.0%（46/50）支持后量子 TLS 1.3（`X25519MLKEM768`，RFC 10024），但仅 `1/50`（`binance.com`）支持 NSA CNSA 2.0 `SecP384r1MLKEM1024`。仅剩 4 家零 PQC 掉队站点——包括 HTTPS 仍为经典 `X25519`、但 SSH 已升级的 `github.com`。**

- **在线红黑榜与域名实时探针**：[https://r7lab.github.io/pqc-radar/](https://r7lab.github.io/pqc-radar/)
- **API / 徽章服务**：`https://pqc.r7ai.xyz`
- **零依赖纯 Python 3.12 标准库**：使用 RFC 8446 §4.2.8 空 `key_share` `HelloRetryRequest` 探测 5 组后量子密钥交换及 SSH-2 `KEXINIT`。

[![PQC | pqc.r7ai.xyz](https://pqc.r7ai.xyz/badge/pqc.r7ai.xyz.svg)](https://pqc.r7ai.xyz/?host=pqc.r7ai.xyz)
[![PQC | github.com](https://pqc.r7ai.xyz/badge/github.com.svg)](https://pqc.r7ai.xyz/?host=github.com)

## 5 组后量子 TLS 1.3 矩阵实测（`2026-12-24`）

| 协议组 | 编号 | 支持数 | 关键发现 |
|---|---|---:|---|
| **`X25519MLKEM768`** (RFC 10024) | `0x11ec` | **`46/50` (92%)** | AI (`10/10`) 与 Big Tech (`10/10`) 全员覆盖 |
| **`SecP256r1MLKEM768`** | `0x11eb` | **`8/50` (16%)** | 含 `microsoft.com`（**首选 `0x11eb`**）、`aws.amazon.com`、`binance.com` 等 |
| **`SecP384r1MLKEM1024`** (CNSA 2.0) | `0x11ed` | **`1/50` (2%)** | 仅 `binance.com` |
| **纯 `MLKEM1024`** | `0x0202` | **`3/50` (6%)** | `google.com`、`cloud.google.com`、`deepmind.google` |
| **纯 `MLKEM768`** | `0x0201` | **`0/50` (0%)** | 暂无 |

> **勘误说明（2026-12-24）**：旧版探针发送的全零合成 `ML-KEM-768` 公钥触发了 `microsoft.com` 严格校验证的 `alert 47`。升级为空 `key_share` HRR 探测并经 OpenSSL 3.5.10 交叉复核后，确认 `microsoft.com` 同时支持 `0x11ec` 与 `0x11eb`（且首选 `0x11eb`）。

**剩余 4 家零 PQC 掉队域名**：`github.com`（协议倒挂：SSH 已 PQC，HTTPS 仍经典）、`okx.com`、`toss.im`、`samsung.com`。

```bash
python3 pqc_audit.py audit-host microsoft.com
python3 pqc_audit.py scan /path/to/repo
python3 pqc_audit.py ci-gate --hosts "pqc.r7ai.xyz yourdomain.com" --require-https-pqc --fail-on-inversion
```

## CI/CD 后量子防退化门禁（GitHub Action）

每周自动巡检线上域名，防止 TLS 升级或网关变更意外回退到经典 `X25519` 或证书临期：

```yaml
- uses: R7lab/pqc-radar@v1
  with:
    hosts: "yourdomain.com api.yourdomain.com"
    require-https-pqc: "true"
    fail-on-inversion: "true"
    min-cert-days: "14"
```

MIT License — © 2026 R7lab
