FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PROMETHEUS_MULTIPROC_DIR=/tmp/paca-prometheus

RUN groupadd --system paca && useradd --system --gid paca --home-dir /app paca \
    && mkdir -p /app /var/lib/paca/files \
    && chown -R paca:paca /app /var/lib/paca

WORKDIR /app
COPY pyproject.toml /app/pyproject.toml
COPY requirements.lock /app/requirements.lock
COPY paca_service /app/paca_service
RUN pip install --no-cache-dir --require-hashes -r /app/requirements.lock \
    && pip install --no-cache-dir --no-build-isolation --no-deps . \\
    && pip uninstall -y setuptools wheel

USER paca
EXPOSE 8000
CMD ["sh", "-c", "mkdir -p \"$PROMETHEUS_MULTIPROC_DIR\" && find \"$PROMETHEUS_MULTIPROC_DIR\" -mindepth 1 -maxdepth 1 -type f -delete && exec uvicorn paca_service.bootstrap:app --host 0.0.0.0 --port 8000 --workers 2 --no-access-log"]
