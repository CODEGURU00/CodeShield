FROM python:3.11-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

ARG SYFT_VERSION=1.58.0
ARG OSV_SCANNER_VERSION=2.8.1
ARG GITLEAKS_VERSION=8.30.1

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates tar \
    && rm -rf /var/lib/apt/lists/*

# Install pinned scanner binaries
RUN curl -fsSL "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz" | tar -xz -C /usr/local/bin syft \
    && curl -fsSL "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64" -o /usr/local/bin/osv-scanner \
    && chmod 755 /usr/local/bin/osv-scanner \
    && curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" | tar -xz -C /usr/local/bin gitleaks \
    && mkdir -p /etc/codeshield \
    && curl -fsSL "https://raw.githubusercontent.com/gitleaks/gitleaks/v${GITLEAKS_VERSION}/config/gitleaks.toml" -o /etc/codeshield/gitleaks.toml

ENV SYFT_PATH=/usr/local/bin/syft \
    OSV_SCANNER_PATH=/usr/local/bin/osv-scanner \
    GITLEAKS_PATH=/usr/local/bin/gitleaks \
    GITLEAKS_CONFIG_PATH=/etc/codeshield/gitleaks.toml

RUN groupadd --system codeshield && useradd --system --gid codeshield --home /app codeshield \
    && mkdir -p /var/lib/codeshield/uploads /var/lib/codeshield/reports /var/lib/codeshield/work \
    && chown -R codeshield:codeshield /var/lib/codeshield

WORKDIR /app

COPY packages/engine packages/engine
COPY apps/api apps/api
COPY apps/worker apps/worker

RUN pip install --upgrade pip \
    && pip install ./packages/engine ./apps/api ./apps/worker

USER codeshield

CMD ["celery", "-A", "codeshield_worker.celery_app:celery_app", "worker", "-Q", "codeshield", "-l", "info", "--concurrency=2"]
