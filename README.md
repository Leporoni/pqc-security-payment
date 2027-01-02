# pqc-security-payment

**Post-quantum key management and payment validation platform built in Rust.**

`pqc-security-payment` is a modular, security-first backend for issuing and using **post-quantum cryptographic keys** in secure payment flows. It exposes a RESTful API for managing **ML-KEM** (FIPS 203, key encapsulation) and **ML-DSA** (FIPS 204, digital signatures) key pairs, protects access with JWT-based authentication and scope-based authorization, persists key metadata in PostgreSQL, and delegates cryptographic key operations to a **Hardware Security Module (HSM)** through a vendor-agnostic broker.

The project is designed for both learning modern Rust and serving as a clean architectural foundation for payment-grade cryptography: every HSM-specific protocol detail is isolated behind a single broker, so hardware backends can be swapped without changing business logic.

---

## What it does

- **PQC key lifecycle:** generates and manages NIST-standardized ML-KEM and ML-DSA key pairs (`512/768/1024` and `44/65/87` parameter sets).
- **Authenticated REST API:** JWT access tokens with short expiry, rotating refresh tokens, public key discovery (JWKS), and scope/RBAC enforcement on protected routes.
- **HSM-backed key custody:** private keys are intended to be **non-exportable** inside the HSM; signing and decapsulation happen at the hardware boundary, with the application storing only key handles/references.
- **Secure defaults:** secret key material is never returned unless explicitly requested in a development context, never written to logs, and encrypted at rest before HSM integration.
- **Multi-HSM architecture:** the broker routes operations to the configured vendor backend. **Thales Luna HSM (firmware 7.9+ / 8) via PKCS#11 / Cryptoki** is the primary PQC backend, with native ML-KEM and ML-DSA support; **Thales payShield** is the backend for classic payment cryptography (PIN, MAC, 3DES/AES), with payShield 11K PQC to follow once its command contract is publicly documented.
- **Development without hardware:** a local **SoftHSMv2 + OpenSSL 3.5** PKCS#11 module provides real ML-KEM and ML-DSA operations in software, so the full stack can be exercised with the same Cryptoki contract used against Luna.

---

## Architecture

```
Client
  │  HTTPS / REST + JWT
  ▼
┌──────────────────────────────────────────────────────────┐
│ api                 Axum HTTP entrypoint, routing, docs  │
├──────────────────────────────────────────────────────────┤
│ pqc-auth            JWT issuance/verification, scopes    │
│ pqc-keymanager      PQC key generation and lifecycle     │
│ payment-service     Payment validation rules             │
├──────────────────────────────────────────────────────────┤
│ pqc-broker          Sole HSM protocol/command adapter    │
│   ├── backend       Vendor selection (luna | payshield) │
│   ├── transport     PKCS#11 (Cryptoki) / TCP payShield   │
│   └── commands      <vendor>/<domain> command mappings   │
├──────────────────────────────────────────────────────────┤
│ common              Shared config, errors, telemetry     │
└──────────────────────────────────────────────────────────┘
          │                              │
          ▼                              ▼
   PostgreSQL                   pqc-broker → HSM
 (keys, metadata,         (Thales Luna 7.9+/8 via PKCS#11;
  refresh tokens)          SoftHSMv2 in dev; payShield for
                           classic payment operations)
```

A Cargo workspace splits responsibilities into focused crates. Business modules never assemble HSM commands — they call typed, high-level operations on `pqc-broker`, which translates requests into the protocol of the selected HSM (for example, PKCS#11 `C_GenerateKeyPair` with `CKM_ML_KEM_KEY_PAIR_GEN` and `CKP_ML_KEM_768`, returning only a key handle and `CKA_PUBLIC_KEY_INFO`) and maps responses back into domain results.

---

## Crates

| Crate | Responsibility |
| --- | --- |
| `api` | HTTP server (Axum), routing, middleware, OpenAPI documentation |
| `common` | Shared configuration, error types, and telemetry setup |
| `pqc-auth` | Authentication and authorization: JWT signing/verification, refresh tokens, scopes |
| `pqc-keymanager` | ML-KEM and ML-DSA key generation, validation, and persistence |
| `pqc-broker` | Exclusive HSM integration layer, organized by vendor and domain (`commands/luna/keymanager` for PQC, `commands/payshield/keymanager` for classic keys) |
| `pkcs11-dev-harness` | Local PKCS#11 development harness backed by SoftHSMv2 + OpenSSL 3.5 (ML-KEM/ML-DSA in software) |
| `payment-service` | Secure payment validation workflows using PQC keys and HSM operations |

---

## Security model

| Area | Approach |
| --- | --- |
| Key export | `export_secret=false` by default; public key and metadata only. Secret export is an explicit development opt-in. |
| Key custody | With HSM enabled, private keys are non-exportable (`CKA_PRIVATE`, `CKA_SENSITIVE`, `CKA_EXTRACTABLE=false`); the database stores only public keys, metadata, and HSM handles. |
| Encryption at rest | Before HSM integration, secret material is wrapped with an application KEK supplied via environment/secret manager; never stored in plaintext. |
| Logging | Key material, PIN blocks, and clear data are never logged; `tracing` records only safe metadata (mechanisms, key handles, error codes). |
| API access | Short-lived JWT access tokens, rotating/revocable refresh tokens stored hashed, scope-based authorization, rate limiting on token endpoints, TLS outside local development. |
| Transport | HTTPS/TLS for clients; broker transport isolated and configurable per HSM vendor. |

---

## Technology stack

- **Language:** Rust (stable, Edition 2024) — memory safety with zero-cost abstractions
- **Async runtime & HTTP:** Tokio, Axum, Tower
- **PQC:** RustCrypto `ml-kem` (FIPS 203) and `ml-dsa` (FIPS 204), CSPRNG via `OsRng`
- **Auth:** JWT (`jsonwebtoken`), Argon2 for password hashing
- **Persistence:** PostgreSQL with async SQLx and versioned migrations
- **HSM interface:** PKCS#11 / Cryptoki (Luna Client 10.9+ in production, SoftHSMv2 + OpenSSL 3.5 in development)
- **Observability:** `tracing` / `tracing-subscriber`, OpenAPI via `utoipa`
- **Packaging:** multi-stage Docker builds and Docker Compose (API, PostgreSQL, SoftHSMv2 dev harness)

---

## Getting started

### Requirements

- Rust toolchain pinned by `rust-toolchain.toml` (install via [rustup](https://rustup.rs/))
- PostgreSQL (local or via Docker Compose) for persistence-enabled workflows
- SoftHSMv2 built with OpenSSL 3.5 (`--enable-mlkem --enable-mldsa`) for local HSM-backed development

### Run locally

Secure by default: with `AUTH_DEV_MODE=false`, `AUTH_SIGNING_KEY_PKCS8_BASE64` must be provided (base64 of a PKCS#8 DER Ed25519 key, e.g. `openssl genpkey -algorithm ED25519 -outform DER | base64 -w0`). For local learning, opt in explicitly to ephemeral dev credentials:

```bash
RUST_LOG=info,tower_http=warn \
AUTH_DEV_MODE=true \
AUTH_DEV_CLIENT_ID=dev-client \
AUTH_DEV_CLIENT_SECRET=local-dev-secret-123 \
PQC_KEK_BASE64="$(openssl rand -base64 32)" \
cargo run -p api

curl http://127.0.0.1:8080/health
# {"status":"ok","service":"pqc-security-payment"}

TOKEN=$(curl -fsS -X POST http://127.0.0.1:8080/v1/auth/token \
  -H 'content-type: application/json' \
  -d '{"grant_type":"client_credentials","client_id":"dev-client","client_secret":"local-dev-secret-123"}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

curl -fsS -X POST http://127.0.0.1:8080/v1/keys/ml-kem \
  -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"parameter_set":"ML-KEM-768","export_secret":false}'
```

With `DATABASE_URL` set, apply `migrations/0001_init.sql` before starting the API to persist clients, refresh tokens, and key metadata in PostgreSQL.

### Configuration

Configuration is environment-driven (see `.env.example`):

| Variable | Description | Default |
| --- | --- | --- |
| `API_HOST` | HTTP bind host | `127.0.0.1` |
| `API_PORT` | HTTP bind port | `8080` |
| `RUST_LOG` | Tracing filter | `info` |
| `AUTH_DEV_MODE` | Enable ephemeral signing key and in-memory dev client credentials (local development only) | `false` |
| `AUTH_SIGNING_KEY_PKCS8_BASE64` | Base64 PKCS#8 DER Ed25519 signing key; required when `AUTH_DEV_MODE=false` | — |
| `DATABASE_URL` | PostgreSQL connection string | — |
| `PQC_KEK_BASE64` | Base64 of a 32-byte AES-256 KEK wrapping secret key seeds at rest | — |
| `PQC_ALLOW_SECRET_EXPORT` | Dev-only opt-in allowing `export_secret=true` (requires `PQC_KEK_BASE64`) | `false` |
| `HSM_VENDOR` | HSM backend (`luna`, `payshield`) | `luna` |
| `PKCS11_MODULE_PATH` | PKCS#11 module (`libsofthsm2.so` in dev, Luna Client in production) | — |
| `PKCS11_SLOT_LABEL` | Token/partition label | — |
| `PKCS11_USER_PIN` | PKCS#11 user PIN (local development) | — |
| `PKCS11_SO_PIN` | Security-officer PIN used only by `scripts/init-softhsm2.sh` | — |

### Local PKCS#11 harness

With SoftHSMv2 built against OpenSSL 3.5 (`--with-crypto-backend=openssl-v3 --enable-mlkem --enable-mldsa`), initialize a local token and run the real PKCS#11 smoke test:

```bash
# Point PQC_DEV_PREFIX to where OpenSSL 3.5 and SoftHSMv2 were installed.
PQC_DEV_PREFIX=/path/to/pqc-dev-prefix

export LD_LIBRARY_PATH="$PQC_DEV_PREFIX/lib64"
export SOFTHSM2_UTIL="$PQC_DEV_PREFIX/bin/softhsm2-util"
# Required in every terminal loading libsofthsm2.so:
export SOFTHSM2_CONF="${XDG_STATE_HOME:-$HOME/.local/state}/pqc-security-payment/softhsm2.conf"
export PKCS11_MODULE_PATH="$PQC_DEV_PREFIX/lib64/softhsm/libsofthsm2.so"
export PKCS11_SLOT_LABEL=pqc-dev
export PKCS11_USER_PIN='local-dev-pin-123'
export PKCS11_SO_PIN='local-dev-so-pin-123'

./scripts/init-softhsm2.sh
cargo run -p pkcs11-dev-harness --bin pkcs11-smoke -- --operations
```

The harness generates ML-KEM-768 and ML-DSA-65 keys with non-exportable private templates, checks the SPKI OIDs and key attributes, and exercises encapsulate/decapsulate and sign/verify — logging only mechanisms, handles, and PKCS#11 status codes.

### Quality checks

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
