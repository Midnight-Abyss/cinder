# MalwareForge — Dockerfile
# Security research tool for malware analysis
FROM python:3.12-slim-bookworm

LABEL maintainer="morningstar"
LABEL org.opencontainers.image.title="MalwareForge"
LABEL org.opencontainers.image.description="Malware analysis and detection research tool"

ARG UID=1000 GID=1000

RUN apt-get update && apt-get install -y --no-install-recommends \
    git curl wget python3-pip \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u $UID -g $GID -s /bin/bash researcher \
    && mkdir -p /workspace /home/researcher/.config \
    && chown -R $UID:$GID /workspace

# Install Python deps
COPY MalwareForge/requirements.txt /tmp/reqs.txt 2>/dev/null || true
RUN pip install --no-cache-dir -r /tmp/reqs.txt 2>/dev/null || true \
    && rm -f /tmp/reqs.txt

WORKDIR /workspace
COPY --chown=$UID:$GID MalwareForge/ /workspace/MalwareForge/

USER researcher
ENV PYTHONUNBUFFERED=1

# NOTE: AI models (LSTM) require pytorch+transformers — load separately
CMD ["python3", "-c", "print('MalwareForge ready. Run: python3 MalwareForge.py --help')"]
