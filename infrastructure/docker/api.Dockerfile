FROM python:3.11-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd --system codeshield && useradd --system --gid codeshield --home /app codeshield \
    && mkdir -p /var/lib/codeshield/uploads /var/lib/codeshield/reports /var/lib/codeshield/work \
    && chown -R codeshield:codeshield /var/lib/codeshield

WORKDIR /app

COPY packages/engine packages/engine
COPY apps/api apps/api
COPY infrastructure/migrations infrastructure/migrations

RUN pip install --upgrade pip \
    && pip install ./packages/engine ./apps/api

USER codeshield

EXPOSE 8000
CMD ["sh", "-c", "alembic -c apps/api/alembic.ini upgrade head && uvicorn codeshield_api.main:app --host 0.0.0.0 --port 8000"]
