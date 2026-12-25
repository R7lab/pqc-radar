FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY . /app

ENTRYPOINT ["python3", "pqc_server.py", "--stdio"]
