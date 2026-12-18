FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    SYSCHECKER_DB=/data/syschecker.db \
    SYSCHECKER_BOOT_DIR=/data/boot \
    SYSCHECKER_AGENT_DIR=/app/agent

# sftp/ssh-keyscan und smbclient für die Backup-Kopie an einen zweiten Ort
# apt-get upgrade: Sicherheitsupdates des Grundabbilds, auch wenn das Abbild auf dem Docker-Hub älter ist
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends openssh-client smbclient \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml ./
COPY server ./server
COPY agent ./agent
COPY CHANGELOG.md ./
RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir . && useradd -r -u 10001 syschecker && mkdir -p /data && chown syschecker /data

USER syschecker
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz')" || exit 1
CMD ["syschecker-server"]
