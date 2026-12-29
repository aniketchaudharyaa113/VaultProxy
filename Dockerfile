# Multi-stage Dockerfile for VaultProxy
# Default builds include Antardhan vision dependencies (RapidOCR, Pillow, pyzbar, pytesseract).
# Named targets:
#   docker build --target runner-slim -t vaultproxy:slim .
#   docker build --target runner-vision -t vaultproxy:vision .
# Backwards-compatible build-arg:
#   docker build --build-arg INSTALL_VISION=false -t vaultproxy:text .

FROM python:3.12-slim AS builder-slim

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md ./
COPY vaultproxy/ ./vaultproxy/
COPY demo/ ./demo/
COPY bench/ ./bench/

RUN pip install --no-cache-dir --upgrade pip && \
    pip wheel --no-cache-dir --wheel-dir /build/wheels "."

FROM python:3.12-slim AS builder-vision

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md ./
COPY vaultproxy/ ./vaultproxy/
COPY demo/ ./demo/
COPY bench/ ./bench/

RUN pip install --no-cache-dir --upgrade pip && \
    pip wheel --no-cache-dir --wheel-dir /build/wheels ".[vision]"

FROM python:3.12-slim AS base-runner

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -g 10001 vaultproxy && \
    useradd -u 10001 -g vaultproxy -s /bin/bash -m vaultproxy

COPY --chown=vaultproxy:vaultproxy demo/ ./demo/
COPY --chown=vaultproxy:vaultproxy bench/ ./bench/

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8000/healthz || exit 1

ENTRYPOINT ["vaultproxy"]
CMD ["run", "--host", "0.0.0.0", "--port", "8000"]

# Minimal text-only image (no OCR, OpenCV, ZBar, or Tesseract runtime deps)
FROM base-runner AS runner-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder-slim /build/wheels /wheels
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir --no-index --find-links=/wheels /wheels/*.whl && \
    rm -rf /wheels

USER vaultproxy

# Vision-enabled image (RapidOCR, Pillow, pyzbar, pytesseract, PDF system deps)
FROM base-runner AS runner-vision

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        curl ca-certificates libgl1 libglib2.0-0 libgomp1 libzbar0 fonts-dejavu-core tesseract-ocr && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder-vision /build/wheels /wheels
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir --no-index --find-links=/wheels /wheels/*.whl && \
    rm -rf /wheels

USER vaultproxy

# Backwards-compatible default stage controlled by INSTALL_VISION=true|false
FROM python:3.12-slim AS builder

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md ./
COPY vaultproxy/ ./vaultproxy/
COPY demo/ ./demo/
COPY bench/ ./bench/

ARG INSTALL_VISION=true

RUN pip install --no-cache-dir --upgrade pip && \
    if [ "$INSTALL_VISION" = "true" ]; then \
        pip wheel --no-cache-dir --wheel-dir /build/wheels ".[vision]"; \
    else \
        pip wheel --no-cache-dir --wheel-dir /build/wheels "."; \
    fi

FROM base-runner AS runner

ARG INSTALL_VISION=true

RUN apt-get update && \
    PACKAGES="curl ca-certificates" && \
    if [ "$INSTALL_VISION" = "true" ]; then \
        PACKAGES="$PACKAGES libgl1 libglib2.0-0 libgomp1 libzbar0 fonts-dejavu-core tesseract-ocr"; \
    fi && \
    apt-get install -y --no-install-recommends $PACKAGES && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/wheels /wheels
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir --no-index --find-links=/wheels /wheels/*.whl && \
    rm -rf /wheels

USER vaultproxy
