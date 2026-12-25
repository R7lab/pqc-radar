# PQC-Radar
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-r7lab-pqc-radar-b814c8eb/badge.svg)](https://www.tensorblock.co/mcp/servers/github-r7lab-pqc-radar-b814c8eb)


[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · **한국어**

**글로벌 Top 50 테크·AI·크립토·금융 사이트 중 92.0%(46/50)가 양자내성 TLS 1.3(`X25519MLKEM768`, RFC 10024)을 지원하지만, NSA CNSA 2.0 `SecP384r1MLKEM1024` 지원은 `binance.com`(1/50)뿐입니다. 완전 미지원 도메인은 단 4곳(`github.com` HTTPS, `okx.com`, `toss.im`, `samsung.com`)입니다.**

- **실시간 리더보드 & 도메인 진단**: [https://r7lab.github.io/pqc-radar/](https://r7lab.github.io/pqc-radar/)
- **5그룹 실측 (`2026-12-24`)**: `X25519MLKEM768` `46/50` · `SecP256r1MLKEM768` `8/50` (`microsoft.com`은 `0x11eb` 선호) · `SecP384r1MLKEM1024` `1/50` (`binance.com`) · 순수 `MLKEM1024` `3/50` (Google) · 순수 `MLKEM768` `0/50`.
- **한국 로컬**: `naver.com`, `kakao.com`, `upbit.com` 전환 완료 / `toss.im`, `samsung.com` 미지원.

> **정정 (2026-12-24)**: 기존 0-바이트 합성 `key_share`가 `microsoft.com`에서 `alert 47`을 유발하던 버그를 RFC 8446 §4.2.8 빈 `key_share` HRR 방식으로 수정하고 OpenSSL 3.5.10으로 재검증했습니다.

```bash
python3 pqc_audit.py audit-host microsoft.com
```

MIT License — © 2026 R7lab
