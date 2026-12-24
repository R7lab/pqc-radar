# PQC-Radar

[English](README.md) · **简体中文** · [日本語](README.ja.md) · [한국어](README.ko.md)

**全球 Top 50 科技 / AI / 加密 / 金融站点中，已有 90.0%（45/50）上线后量子混合 TLS 1.3（`0x11ec X25519MLKEM768`）。仅剩 5 家巨头掉队——包括 HTTPS 仍未升级、但 SSH 已升级的 `github.com`。**

- **在线红黑榜与域名实时探针**：[https://r7lab.github.io/pqc-radar/](https://r7lab.github.io/pqc-radar/)
- **API / 徽章服务**：`https://act-electric-nowhere-pregnancy.trycloudflare.com`
- **零依赖纯 Python 3.12 标准库**：直接构造 TLS 1.3 `ClientHello` 与 SSH-2 `KEXINIT` 握手包，实测线缆协议，不靠猜测。

## 一行嵌入实时徽章

![PQC | openai.com](https://act-electric-nowhere-pregnancy.trycloudflare.com/badge/openai.com.svg)
![PQC | stripe.com](https://act-electric-nowhere-pregnancy.trycloudflare.com/badge/stripe.com.svg)
![PQC | github.com](https://act-electric-nowhere-pregnancy.trycloudflare.com/badge/github.com.svg)

```markdown
![PQC Status](https://act-electric-nowhere-pregnancy.trycloudflare.com/badge/yourdomain.com.svg)
```

## 12 天实测变化（2026-12-12 → 2026-12-24）

- **总体达标率**：`43/50 (86.0%)` → **`45/50 (90.0%)`**
- **新增完成升级**：`stripe.com`、`slack.com`（从经典 `X25519` 切换至 `X25519MLKEM768`）
- **仅剩 5 家掉队域名**：`github.com`（协议倒挂：SSH 已 PQC，HTTPS 仍经典）、`microsoft.com`、`okx.com`、`toss.im`、`samsung.com`

## 命令行快速使用

```bash
python3 pqc_audit.py audit-host github.com
python3 pqc_audit.py scan /path/to/repo
python3 pqc_server.py --host 127.0.0.1 --port 8787
```

MIT License — © 2026 R7lab
