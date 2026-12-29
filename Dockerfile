# Pinned by digest; Dependabot's docker updater keeps the digest current.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

ARG BUILD_COMMIT=unknown

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data \
    BRANDING_DIR=/app/branding \
    OSW_DEPLOY_MODE=docker \
    OSW_BUILD_COMMIT=${BUILD_COMMIT}

WORKDIR /app
LABEL org.opencontainers.image.licenses="AGPL-3.0-or-later"

# Pick up Debian security fixes published after the base image was built (OpenSSL, glibc, etc.).
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

RUN addgroup --system opensigweave && adduser --system --ingroup opensigweave opensigweave

COPY requirements.txt ./
# pip is only needed at build time. Removing it (and ensurepip) keeps pip's vendored urllib3, msgpack
# and pkg_resources copies out of the runtime image. Docker installs update by pulling a new image.
RUN pip install --no-cache-dir -r requirements.txt \
    && pip uninstall -y pip \
    && rm -rf /usr/local/lib/python3.*/ensurepip

COPY . .

RUN mkdir -p /data /data/assets /data/backups /app/branding && chown -R opensigweave:opensigweave /app /data

USER opensigweave

EXPOSE 8085

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request, sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8085/healthz', timeout=3).status == 200 else 1)"

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8085", "--proxy-headers"]
