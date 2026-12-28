#!/usr/bin/env bash
# End-to-end HTTP walkthrough: seal -> release -> audit.
set -euo pipefail
cd "$(dirname "$0")/.."

go build -o /tmp/sealed-secret-broker ./cmd/broker
/tmp/sealed-secret-broker -addr :18080 &
SERVER_PID=$!
trap 'kill $SERVER_PID' EXIT
sleep 1

MEAS="9f2c1ab4e5d60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
echo "== seal =="
curl -s -X POST localhost:18080/v1/secrets -d "{
  \"id\": \"db-password\", \"plaintext\": \"s3cr3t-db-password\",
  \"policy\": {\"tenant\": \"acme-payments\", \"allowed_measurements\": [\"$MEAS\"],
              \"min_tcb_version\": 7, \"max_evidence_age_seconds\": 120}}"
echo; echo "== release with attestation evidence =="
curl -s -X POST localhost:18080/v1/secrets/db-password/release -d "{
  \"tenant\": \"acme-payments\", \"workload\": \"checkout-api\",
  \"measurement\": \"$MEAS\", \"tcb_version\": 9, \"nonce\": \"nonce-001\",
  \"issued_at\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}"
echo; echo "== audit chain =="
curl -s localhost:18080/v1/audit
echo
