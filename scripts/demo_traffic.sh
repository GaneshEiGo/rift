#!/usr/bin/env bash
# Deterministic 3-Act Demo Traffic Script for Rift (<= 3-minute hackathon video)
set -euo pipefail

RIFT_URL="${RIFT_URL:-http://127.0.0.1:8080}"

echo "=== ACT 1: Stateful RAM Preservation & Zero-RAM Sleep/Wake ==="
curl -sS -i "${RIFT_URL}/" | head -n 12
echo ""
curl -sS "${RIFT_URL}/"
echo ""

echo "--- Waiting for idle hibernation (11s) ---"
sleep 11

echo "--- Sending request to HIBERNATED VM (watch X-Rift-State & X-Rift-Wake-Ms) ---"
curl -sS -i "${RIFT_URL}/" | head -n 14
echo ""

echo "=== ACT 2: Production Crash & Parallel 3-Universe Time-Travel Heal ==="
echo "--- Triggering deterministic HTTP 500 crash ---"
curl -sS -i "${RIFT_URL}/checkout?promo=CRASH" | head -n 12 || true
echo ""

echo "--- Running parallel 3-universe counterfactual heal + applying winner ---"
rift heal --api "${RIFT_URL}" --apply
echo ""

echo "--- Re-testing /checkout?promo=CRASH on live production VM ---"
curl -sS -i "${RIFT_URL}/checkout?promo=CRASH" | head -n 12
echo ""

echo "=== ACT 3: Silent Exploit Shunt (egress=False) & Forensics ==="
echo "--- Sending Path Traversal exploit ---"
curl -sS -i "${RIFT_URL}/?file=../../etc/passwd" | head -n 12
echo ""

echo "--- Listing frozen forensic trap VMs ---"
rift forensics list --api "${RIFT_URL}"
echo ""

echo "--- Final Metering Ledger ---"
rift stats --api "${RIFT_URL}"