#!/usr/bin/env bash
set -euo pipefail

# One-command local VaultProxy + mock upstream demo using Docker Compose.
# Workbench UI: http://127.0.0.1:8000/demo/vision
DEMO_MODE=true \
VISION_ENABLED=true \
UPSTREAM_BASE_URL=http://mock-upstream:8001 \
docker compose --profile demo up --build -d

echo "VaultProxy running at http://127.0.0.1:8000"
echo "Workbench UI:       http://127.0.0.1:8000/demo/vision"
echo "Stop with:          docker compose --profile demo down"
