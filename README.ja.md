# PQC-Radar

[English](README.md) · [简体中文](README.zh-CN.md) · **日本語** · [한국어](README.ko.md)

**主要テック・AI・暗号資産・金融トップ50サイトのうち 90.0%（45/50）がすでに耐量子ハイブリッド TLS 1.3（`0x11ec X25519MLKEM768`）を導入済み。残る未対応は 5 社のみです（SSH は PQC 済みだが HTTPS が従来型の `github.com` を含む）。**

- **ライブランキング＆ドメイン診断**: [https://r7lab.github.io/pqc-radar/](https://r7lab.github.io/pqc-radar/)
- **バッジ埋め込み**:

```markdown
![PQC Status](https://act-electric-nowhere-pregnancy.trycloudflare.com/badge/yourdomain.com.svg)
```

## 12日間の変化（2026-12-12 → 2026-12-24）

- `stripe.com` と `slack.com` が `X25519MLKEM768` へ移行完了（`86.0%` → **`90.0%`**）。
- 残り 5 社：`github.com`、`microsoft.com`、`okx.com`、`toss.im`、`samsung.com`。

## CLI 実行（Python 3.12 標準ライブラリのみ）

```bash
python3 pqc_audit.py audit-host github.com
python3 pqc_server.py --host 127.0.0.1 --port 8787
```

MIT License — © 2026 R7lab
