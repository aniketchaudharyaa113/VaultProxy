# Multi-stage Dockerfile for VaultProxy
# Default builds include Antardhan vision dependencies (RapidOCR, Pillow, pyzbar, pytesseract).
# Build minimal text-only image with:
#   docker build --build-arg INSTALL_VISION=false -t vaultproxy:text .

FROM python:3.10-slim AS builder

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

# Stage 2: Minimal runtime
FROM python:3.10-slim AS runner

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

ARG INSTALL_VISION=true

RUN apt-get update && \
    PACKAGES="curl ca-certificates" && \
    if [ "$INSTALL_VISION" = "true" ]; then \
        PACKAGES="$PACKAGES libgl1 libglib2.0-0 libgomp1 libzbar0 fonts-dejavu-core tesseract-ocr"; \
    fi && \
    apt-get install -y --no-install-recommends $PACKAGES && \
    rm -rf /var/lib/apt/lists/*

# Create non-root system user
RUN groupadd -g 10001 vaultproxy && \
    useradd -u 10001 -g vaultproxy -s /bin/bash -m vaultproxy

COPY --from=builder /build/wheels /wheels
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir --no-index --find-links=/wheels /wheels/*.whl && \
    rm -rf /wheels

# Copy workbench console, synthetic vision samples, mock upstream, and benchmark snapshots
COPY --chown=vaultproxy:vaultproxy demo/ ./demo/
COPY --chown=vaultproxy:vaultproxy bench/ ./bench/

# Drop to non-root user
USER vaultproxy

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8000/healthz || exit 1

ENTRYPOINT ["vaultproxy"]
CMD ["run", "--host", "0.0.0.0", "--port", "8000"]
