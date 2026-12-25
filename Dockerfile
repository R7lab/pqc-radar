FROM python:3.12-slim

LABEL io.modelcontextprotocol.server.name="io.github.R7lab/pqc-radar" \
      org.opencontainers.image.title="PQC-Radar MCP Server" \
      org.opencontainers.image.description="Zero-dependency RFC 8446 Post-Quantum TLS 1.3 (ML-KEM) & SSH KEXINIT wire auditor MCP server" \
      org.opencontainers.image.url="https://pqc.r7ai.xyz" \
      org.opencontainers.image.source="https://github.com/R7lab/pqc-radar" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY LICENSE pqc_audit.py pqc_server.py /app/
COPY data/ /app/data/
COPY web/ /app/web/

RUN useradd --system --no-create-home --uid 10001 appuser && \
    chown -R 10001:10001 /app/data

USER 10001:10001

ENTRYPOINT ["python3", "pqc_server.py", "--stdio"]
CMD []
