# MalwareForge — unprivileged analysis and development image.
FROM python:3.12-slim-bookworm

LABEL org.opencontainers.image.title="MalwareForge"
LABEL org.opencontainers.image.description="Malware analysis and detection research tool"

ARG UID=10001
ARG GID=10001

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential libmagic1 libmagic-dev \
    && groupadd --gid "${GID}" researcher \
    && useradd --uid "${UID}" --gid "${GID}" --create-home \
       --shell /usr/sbin/nologin researcher \
    && mkdir -p /workspace /home/researcher/.config \
    && chown -R "${UID}:${GID}" /workspace /home/researcher \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
COPY requirements.txt /tmp/requirements.txt
RUN python -m pip install --no-cache-dir -r /tmp/requirements.txt \
    && rm -f /tmp/requirements.txt
COPY --chown=researcher:researcher . /workspace/

USER researcher
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/workspace

CMD ["python3", "MalwareForge.py", "--help"]
