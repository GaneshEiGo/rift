#!/usr/bin/env bash
# Single-Server Virtax + Demo App Bootstrap Script
# Requires: Linux x86_64/arm64, KVM (/dev/kvm), kernel >= 6.17, vx CLI logged in.
set -euo pipefail

NET_NAME="${NET_NAME:-rift-prod}"
VM_NAME="${VM_NAME:-rift-demo-app}"
IMAGE="${IMAGE:-docker.io/library/python:3.11-slim}"

echo "[1/4] Verifying vx CLI..."
command -v vx >/dev/null 2>&1 || {
  echo "vx not found. Install with: curl -fsSL https://storage.googleapis.com/virtax-releases/install-vx.sh | sh"
  exit 1
}

echo "[2/4] Creating private eBPF network '${NET_NAME}'..."
NET_ID=$(vx network create --name "${NET_NAME}" --json | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])")
echo "Network ID: ${NET_ID}"

echo "[3/4] Creating CoW boot disk from ${IMAGE}..."
DISK_ID=$(vx disk from-image "${IMAGE}" --name "${VM_NAME}-boot" --json | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])")
vx disk wait "${DISK_ID}"

echo "[4/4] Creating Virtax microVM '${VM_NAME}'..."
VM_ID=$(vx machine create "${DISK_ID}" \
  --name "${VM_NAME}" \
  --cpus 2 \
  --memory 512M \
  --net "main=${NET_ID}" \
  --json \
  -- sh -c "pip install --no-cache-dir aiohttp && mkdir -p /app && sleep infinity" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])")

echo "Provisioned VM ID: ${VM_ID}"
echo "Upload demo_app/server.py:"
echo "  vx machine fs write ${VM_ID} /app/server.py --input demo_app/server.py"
echo "Start demo app inside VM:"
echo "  vx machine exec ${VM_ID} -- python3 /app/server.py"
echo "Then export RIFT_MACHINE_ID=${VM_ID} and run: rift up"