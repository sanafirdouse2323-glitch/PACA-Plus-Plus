FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

# Patch release-scan findings without changing the pinned base image digest.
# Exact vendor-fixed versions; the release scan must confirm the installed state.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade \
        libc-bin=2.41-12+deb13u6 libc6=2.41-12+deb13u6 \
        libssl3t64=3.5.10-1~deb13u1 openssl=3.5.10-1~deb13u1 \
        openssl-provider-legacy=3.5.10-1~deb13u1 libzstd1=1.5.7+dfsg-1+deb13u1 \
        login.defs=1:4.17.5-0+deb13u1 passwd=1:4.17.5-0+deb13u1 \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PROMETHEUS_MULTIPROC_DIR=/tmp/paca-prometheus

RUN groupadd --system paca && useradd --system --gid paca --home-dir /app paca \
    && mkdir -p /app /var/lib/paca/files \
    && chown -R paca:paca /var/lib/paca

# Only individually allowlisted public synthetic documents enter this layer.
COPY --chown=0:0 trusted_documents/ /opt/paca/documents/
RUN rm -f /opt/paca/documents/.keep \
    && chmod 0555 /opt/paca /opt/paca/documents \
    && cd /opt/paca/documents \
    && python -c 'import hashlib, pathlib, sys; sys.exit(any(p.is_symlink() or not p.is_file() or not 0 < p.stat().st_size <= 65536 or hashlib.sha256(p.read_bytes()).hexdigest() != p.name for p in pathlib.Path(".").iterdir()))' \
    && find . -type f -exec chmod 0444 {} +

WORKDIR /app
COPY pyproject.toml /app/pyproject.toml
COPY requirements.lock /app/requirements.lock
COPY paca_service /app/paca_service
RUN pip install --no-cache-dir --require-hashes -r /app/requirements.lock \
    && pip install --no-cache-dir --no-build-isolation --no-deps . \
    && pip uninstall -y setuptools wheel \
    && python -m pip uninstall -y pip \
    && python -c 'import ensurepip, pathlib, shutil; shutil.rmtree(pathlib.Path(ensurepip.__file__).parent)' \
    && python -c 'from importlib.util import find_spec; assert find_spec("pip") is None and find_spec("ensurepip") is None; import uvicorn, fastapi, psycopg, paca_service'

USER paca
# Application and installed code must not be mutable by the runtime identity.
RUN test ! -w /app && test ! -w /app/paca_service \
    && test -w /var/lib/paca/files \
    && test -r /opt/paca/documents && test -x /opt/paca/documents \
    && test ! -w /opt && test ! -w /opt/paca && test ! -w /opt/paca/documents
EXPOSE 8000
CMD ["sh", "-c", "mkdir -p \"$PROMETHEUS_MULTIPROC_DIR\" && find \"$PROMETHEUS_MULTIPROC_DIR\" -mindepth 1 -maxdepth 1 -type f -delete && exec uvicorn paca_service.bootstrap:app --host 0.0.0.0 --port 8000 --workers 2 --no-access-log"]
