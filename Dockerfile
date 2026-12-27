# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
FROM ghcr.io/astral-sh/uv:0.8.13@sha256:4de5495181a281bc744845b9579acf7b221d6791f99bcc211b9ec13f417c2853 AS uv

FROM docker:29.10.2-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 AS docker-cli

FROM python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc AS base

ARG SOURCE_DATE_EPOCH=1756684800
ARG ALPINE_BUSYBOX_VERSION=1.38.0-r13
ARG ALPINE_SQLITE_VERSION=3.54.1-r1
ARG ALPINE_KRB5_VERSION=1.22.5-r0

RUN apk add --no-cache \
       "busybox=${ALPINE_BUSYBOX_VERSION}" \
       "busybox-binsh=${ALPINE_BUSYBOX_VERSION}" \
       "ssl_client=${ALPINE_BUSYBOX_VERSION}" \
       "sqlite-libs=${ALPINE_SQLITE_VERSION}" \
       "krb5-libs=${ALPINE_KRB5_VERSION}" \
    && for package in busybox busybox-binsh ssl_client; do \
         apk list --installed "${package}" \
           | grep -q "^${package}-${ALPINE_BUSYBOX_VERSION} "; \
       done \
    && apk list --installed sqlite-libs \
         | grep -q "^sqlite-libs-${ALPINE_SQLITE_VERSION} " \
    && apk list --installed krb5-libs \
         | grep -q "^krb5-libs-${ALPINE_KRB5_VERSION} " \
    && rm -f /var/log/apk.log \
    && rm -rf /usr/local/lib/python3.12/site-packages/pip \
       /usr/local/lib/python3.12/site-packages/pip-*.dist-info \
       /usr/local/lib/python3.12/ensurepip \
       /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.12 \
    && ! python -m pip --version 2>/dev/null \
    && ! python -m ensurepip --version 2>/dev/null

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_HTTP_RETRIES=10 \
    UV_HTTP_TIMEOUT=60 \
    UV_LINK_MODE=copy \
    SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    PATH="/app/.venv/bin:${PATH}"

RUN addgroup -g 10001 anva \
    && adduser -u 10001 -G anva -h /home/anva -D anva

WORKDIR /app
COPY --from=uv /uv /uvx /bin/
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project --no-dev

FROM base AS release-builder
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project --no-default-groups --group release

FROM release-builder AS wheel-builder
COPY src ./src
COPY contracts ./contracts
COPY packages/anva-skills ./packages/anva-skills
RUN --mount=type=cache,target=/root/.cache/uv \
    uv build --python /app/.venv/bin/python --no-build-isolation --offline \
    --wheel --out-dir /dist

FROM base AS runtime
ARG ANVA_VERSION=0.1.8
ARG ANVA_REVISION=unknown
ARG ANVA_BUILD_INPUT_SHA256=0000000000000000000000000000000000000000000000000000000000000000
ARG ANVA_SOURCE=https://github.com/rishavt/anva
COPY --from=wheel-builder /dist /dist
RUN UV_COMPILE_BYTECODE=false uv pip install --no-cache --no-deps /dist/*.whl \
    && dist_info="$(dirname "$(find /app/.venv/lib/python3.12/site-packages \
       -path '*/anva-*.dist-info/uv_cache.json' -print -quit)")" \
    && test -n "${dist_info}" \
    && rm "${dist_info}/uv_cache.json" \
    && sed -i '\|/uv_cache\.json,|d' "${dist_info}/RECORD" \
    && python -m anva.manage collectstatic --noinput \
    && ANVA_BUILD_REVISION="${ANVA_REVISION}" ANVA_BUILD_INPUT_SHA256="${ANVA_BUILD_INPUT_SHA256}" \
       python -c 'import json, os; from pathlib import Path; from anva.acceptance.provenance import package_sha256; root = Path(__import__("anva").__file__).resolve().parent; output = Path("/app/anva-build-provenance.json"); output.write_text(json.dumps({"schema_version": 1, "product_commit": os.environ["ANVA_BUILD_REVISION"], "build_input_sha256": os.environ["ANVA_BUILD_INPUT_SHA256"], "package_sha256": package_sha256(root)}, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8"); output.chmod(0o444)' \
    && mkdir -p /app/acceptance/canonical \
    && chmod 01777 /app/acceptance/canonical \
    && chown -R anva:anva /app
USER 10001:10001
LABEL org.opencontainers.image.title="Anva" \
    org.opencontainers.image.version=${ANVA_VERSION} \
    org.opencontainers.image.revision=${ANVA_REVISION} \
    org.opencontainers.image.source=${ANVA_SOURCE} \
    org.opencontainers.image.licenses="LicenseRef-MITNC-1.1"
CMD ["gunicorn", "anva.config.wsgi:application", "--bind=0.0.0.0:8000", "--access-logfile=/dev/null", "--error-logfile=-"]

FROM base AS test
USER root
RUN apk add --no-cache \
       bash=5.3.9-r2 \
       make=4.4.1-r4 \
    && rm -f /var/log/apk.log
COPY src ./src
COPY contracts ./contracts
COPY packages/anva-skills ./packages/anva-skills
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen
COPY tests ./tests
RUN mkdir -p /app/staticfiles \
    && chown -R anva:anva /app
USER 10001:10001
CMD ["pytest"]

FROM test AS browser-test
USER root
RUN apk add --no-cache chromium chromium-chromedriver \
    && rm -f /var/log/apk.log
USER 10001:10001
CMD ["pytest", "-m", "browser"]

FROM test AS docker-test
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins/docker-compose \
    /usr/local/libexec/docker/cli-plugins/docker-compose
