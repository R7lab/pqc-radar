# PQC-Radar
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-r7lab-pqc-radar-b814c8eb/badge.svg)](https://www.tensorblock.co/mcp/servers/github-r7lab-pqc-radar-b814c8eb)


[English](README.md) · [简体中文](README.zh-CN.md) · **日本語** · [한국어](README.ko.md)

**主要テック・AI・暗号資産・金融トップ50サイトのうち 92.0%（46/50）が耐量子 TLS 1.3（`X25519MLKEM768`、RFC 10024）に対応済み。一方、NSA CNSA 2.0 `SecP384r1MLKEM1024` 対応は `binance.com`（`1/50`）のみ。未対応は残り 4 社（`github.com` HTTPS、`okx.com`、`toss.im`、`samsung.com`）です。**

- **ライブランキング＆ドメイン診断**: [https://r7lab.github.io/pqc-radar/](https://r7lab.github.io/pqc-radar/)
- **5グループ実測（`2026-12-24`）**: `X25519MLKEM768` `46/50` · `SecP256r1MLKEM768` `8/50`（`microsoft.com` は `0x11eb` を優先）· `SecP384r1MLKEM1024` `1/50`（`binance.com`）· 純粋 `MLKEM1024` `3/50`（Google系）· 純粋 `MLKEM768` `0/50`。

> **訂正（2026-12-24）**: 従来の全ゼロ擬似 `key_share` が `microsoft.com` で `alert 47` を誘発していた問題を、RFC 8446 §4.2.8 空 `key_share` HRR 方式へ修正し、OpenSSL 3.5.10 でも再検証しました。

```bash
python3 pqc_audit.py audit-host microsoft.com
```

MIT License — © 2026 R7lab
