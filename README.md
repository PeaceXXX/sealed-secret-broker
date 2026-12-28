# sealed-secret-broker

Attestation-gated secret release for confidential-computing workloads: a secret
is envelope-encrypted at rest and is decrypted **only** for a workload whose
attestation evidence satisfies the secret's release policy — right tenant,
allowlisted image measurement, minimum TCB version, fresh single-use nonce.

Built with Go's standard library only (AES-256-GCM, `net/http`, SHA-256 hash
chain). No third-party dependencies.

> **Clean-room note:** this project is built from public confidential-computing
> concepts (remote attestation, measurement-based key release, envelope
> encryption). It contains no Intel-internal code, APIs, or non-public
> details. The evidence format is a simplified JSON stand-in for a real TEE
> quote; in production the claims would come from verifying a hardware quote
> or a cloud attestation token, never from the workload asserting them.

## Why this exists

Attestation answers "what is running, and on what?" — but the business value
lands at **key release**: the moment a KMS decides whether this exact workload
image, on a sufficiently patched TCB, may receive the database password, the
model decryption key, or the signing key. That decision point is where
confidential computing meets everyday platform engineering (tenancy, replay
protection, revocation, audit), and it is the piece most demos skip. This
project implements that decision point end to end, small enough to read in one
sitting.

## Architecture

```
                admin (X-Admin-Token)
                      │  create / revoke
                      ▼
┌──────────────────────────────────────────────────────────────┐
│                    sealed-secret-broker                       │
│                                                               │
│  ┌────────────┐   ┌──────────────┐   ┌─────────────────────┐  │
│  │  HTTP API  │──▶│ policy check │──▶│ envelope decryption │  │
│  └────────────┘   │ tenant       │   │ DEK unwrapped by    │  │
│        ▲          │ measurement  │   │ master key, secret  │  │
│        │          │ min TCB      │   │ decrypted by DEK    │  │
│        │          │ freshness    │   └─────────────────────┘  │
│        │          │ nonce replay │                            │
│        │          └──────────────┘   ┌─────────────────────┐  │
│        │                             │ hash-chained audit  │  │
│        └──── evidence (JSON)         │ log (every attempt) │  │
│              from workload           └─────────────────────┘  │
└──────────────────────────────────────────────────────────────┘
        ▲
        │  in production: claims extracted from a verified
        │  TDX/SGX quote or cloud attestation token
   TEE workload
```

Key properties:

- **Envelope encryption** — each secret gets a fresh random 256-bit DEK;
  the DEK is wrapped by the broker master key. Stored form is ciphertext +
  wrapped DEK only; plaintext is never persisted.
- **Policy-gated release** — tenant match, measurement allowlist, minimum
  TCB version, evidence freshness window.
- **Replay protection** — evidence nonces are single-use per tenant.
- **Revocation** — a revoked secret can never be released again.
- **Tamper-evident audit** — every create/release/deny/revoke is appended to
  a SHA-256 hash chain; editing any entry breaks verification.
- **Short-lived leases** — releases carry an expiry (default 5 minutes).

## Quickstart

Requires Go 1.24+.

```bash
# 1. In-process demo (seal → release → deny → replay-deny → revoke → audit)
go run ./cmd/broker -demo

# 2. Run the HTTP service
go run ./cmd/broker -addr :8080
```

Demo output (verified):

```
1. sealed secret 'db-password' for tenant acme-payments (measurement allowlist, TCB >= 7)
2. attested workload released secret: "s3cr3t-db-password" (lease until ...)
3. wrong measurement denied: release denied by policy: measurement not in allowlist
4. nonce replay denied: evidence nonce already used
5. after revoke, release denied: secret revoked
6. audit chain: 6 entries, valid=true
```

### HTTP walkthrough

```bash
# Seal a secret (admin)
curl -s -X POST localhost:8080/v1/secrets -d '{
  "id": "db-password",
  "plaintext": "s3cr3t-db-password",
  "policy": {
    "tenant": "acme-payments",
    "allowed_measurements": ["9f2c1ab4e5d60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"],
    "min_tcb_version": 7,
    "max_evidence_age_seconds": 120
  }
}'

# Release it with attestation evidence
curl -s -X POST localhost:8080/v1/secrets/db-password/release -d "{
  \"tenant\": \"acme-payments\",
  \"workload\": \"checkout-api\",
  \"measurement\": \"9f2c1ab4e5d60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90\",
  \"tcb_version\": 9,
  \"nonce\": \"nonce-001\",
  \"issued_at\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"
}"

# Inspect the tamper-evident audit chain
curl -s localhost:8080/v1/audit
```

Or run the scripted version: `./examples/demo.sh` (starts the server, walks
the flow, shuts it down).

### Configuration

| Variable         | Meaning                                                        |
|------------------|----------------------------------------------------------------|
| `MASTER_KEY_HEX` | 64 hex chars (32 bytes). Unset → ephemeral demo key.           |
| `ADMIN_TOKEN`    | If set, create/revoke require header `X-Admin-Token`.          |

### Docker

```bash
docker build -t sealed-secret-broker .
docker run --rm -p 8080:8080 sealed-secret-broker
```

## API reference

| Method & path                        | Auth  | Description                                   |
|--------------------------------------|-------|-----------------------------------------------|
| `GET /healthz`                       | —     | Liveness probe                                |
| `POST /v1/secrets`                   | admin | Seal a secret under a release policy          |
| `POST /v1/secrets/{id}/release`      | —     | Release if evidence satisfies policy          |
| `DELETE /v1/secrets/{id}`            | admin | Revoke a secret permanently                   |
| `GET /v1/audit`                      | —     | Audit entries + chain verification result     |

Release responses: `200` with `{secret_id, plaintext, expires_at}`;
`403` policy denial / replay / revoked; `404` unknown secret.
Denial reasons are specific (tenant mismatch, measurement not in allowlist,
TCB below minimum, stale evidence, nonce replay) and every attempt — success
or denial — is audit-logged.

## Tests

```bash
go test ./...
```

Covers the happy path, plaintext-never-stored, six denial cases (tenant,
measurement, TCB, stale, future-dated, missing nonce), nonce replay,
revocation, audit-chain tamper detection, and the full HTTP flow.

## What this demonstrates (interview talking points)

- **Key release is the product surface of attestation.** Verifying a quote is
  necessary but not sufficient; the release policy (who, which image, how
  patched, how fresh) is where security decisions actually happen.
- **Envelope encryption done right:** per-secret DEKs limit blast radius,
  allow cheap master-key rotation (re-wrap DEKs, don't re-encrypt data), and
  keep plaintext out of storage entirely.
- **Freshness + single-use nonces** stop evidence replay — a captured good
  quote must not become a permanent skeleton key.
- **Fail-closed, specific denials, total audit:** every attempt is logged in a
  hash chain, so "who got which secret, when, under what evidence" is
  answerable and tamper-evident.
- **Stdlib-only Go:** AES-GCM, HTTP routing with method patterns, and
  concurrency-safe state with a single mutex — no dependency supply-chain
  surface for a security-sensitive component.

## Limitations / how I'd productionize it

- **Evidence is simulated.** Production: verify a real TDX/SGX quote (or
  cloud attestation token) against vendor collateral, extract claims, and
  bind the nonce into the quote's report data.
- **Master key in process memory.** Production: HSM/KMS-backed wrapping with
  key-usage audit; the broker never sees raw master-key material.
- **In-memory state.** Production: durable store for secrets/nonces/audit,
  with nonce consumption made atomic (compare-and-set) across replicas.
- **No transport security or workload identity** beyond evidence. Production:
  mTLS / attested TLS so the released secret is bound to the attested channel.
- **Static measurement allowlists.** Production: sign allowlists from the
  build pipeline (e.g. SLSA provenance) and roll them out with the release.
- **Lease expiry is advisory.** Production: pair with short-lived credentials
  the downstream system enforces (e.g. dynamic DB credentials).

## License

MIT — see [LICENSE](LICENSE).
