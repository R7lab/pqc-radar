# PQC-Radar

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · **한국어**

**글로벌 Top 50 테크·AI·크립토·금융 사이트 중 90.0%(45/50)가 이미 양자내성 하이브리드 TLS 1.3(`0x11ec X25519MLKEM768`)을 배포했습니다. 남은 미전환 도메인은 단 5곳(`github.com`, `microsoft.com`, `okx.com`, `toss.im`, `samsung.com`)입니다.**

- **실시간 리더보드 & 도메인 진단**: [https://r7lab.github.io/pqc-radar/](https://r7lab.github.io/pqc-radar/)
- **배지 임베드**:

```markdown
![PQC Status](https://act-electric-nowhere-pregnancy.trycloudflare.com/badge/yourdomain.com.svg)
```

## 12일간 변화 (2026-12-12 → 2026-12-24)

- `stripe.com`, `slack.com`이 `X25519MLKEM768`으로 전환 완료(`86.0%` → **`90.0%`**).
- 한국 로컬: `naver.com`, `kakao.com`, `upbit.com` 전환 완료 / `toss.im`, `samsung.com` 미전환.

## CLI 실행 (외부 의존성 없음, Python 3.12 표준 라이브러리)

```bash
python3 pqc_audit.py audit-host github.com
python3 pqc_server.py --host 127.0.0.1 --port 8787
```

MIT License — © 2026 R7lab
