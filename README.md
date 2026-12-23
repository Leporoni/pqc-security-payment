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
- **Multi-HSM architecture:** the broker routes operations to the configured vendor backend. **Thales payShield 10K** is the primary target; **Thales Luna HSM** is prepared as an additional backend with distinct command mappings.
- **Development without hardware:** a local payShield 10K-compatible simulator implements the host-command protocol so the full stack can be exercised in CI and on developer machines.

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
│   ├── backend       Vendor selection (payshield | luna) │
│   ├── transport     TCP / in-process simulated transport │
│   └── commands      <vendor>/<domain> command mappings   │
├──────────────────────────────────────────────────────────┤
│ common              Shared config, errors, telemetry     │
└──────────────────────────────────────────────────────────┘
          │                              │
          ▼                              ▼
   PostgreSQL                   pqc-broker → HSM
 (keys, metadata,          (Thales payShield 10K / Luna,
  refresh tokens)           or hsm-simulator in dev)
```

A Cargo workspace splits responsibilities into focused crates. Business modules never assemble HSM commands — they call typed, high-level operations on `pqc-broker`, which translates requests into the wire protocol of the selected HSM (for example, payShield `M0` request → `M1` response) and maps responses back into domain results.

---

## Crates

| Crate | Responsibility |
| --- | --- |
| `api` | HTTP server (Axum), routing, middleware, OpenAPI documentation |
| `common` | Shared configuration, error types, and telemetry setup |
| `pqc-auth` | Authentication and authorization: JWT signing/verification, refresh tokens, scopes |
| `pqc-keymanager` | ML-KEM and ML-DSA key generation, validation, and persistence |
| `pqc-broker` | Exclusive HSM integration layer, organized by vendor and domain (`commands/payshield/keymanager`, `commands/luna/keymanager`) |
| `hsm-simulator` | Local emulator of the Thales payShield 10K host-command protocol |
| `payment-service` | Secure payment validation workflows using PQC keys and HSM operations |

---

## Security model

| Area | Approach |
| --- | --- |
| Key export | `export_secret=false` by default; public key and metadata only. Secret export is an explicit development opt-in. |
| Key custody | With HSM enabled, private keys are non-exportable; the database stores only public keys, metadata, and HSM handles. |
| Encryption at rest | Before HSM integration, secret material is wrapped with an application KEK supplied via environment/secret manager; never stored in plaintext. |
| Logging | Key material, PIN blocks, and clear data are never logged; `tracing` records only safe metadata (command codes, error codes, correlation headers). |
| API access | Short-lived JWT access tokens, rotating/revocable refresh tokens stored hashed, scope-based authorization, rate limiting on token endpoints, TLS outside local development. |
| Transport | HTTPS/TLS for clients; broker transport isolated and configurable per HSM vendor. |

---

## Technology stack

- **Language:** Rust (stable, Edition 2024) — memory safety with zero-cost abstractions
- **Async runtime & HTTP:** Tokio, Axum, Tower
- **PQC:** RustCrypto `ml-kem` (FIPS 203) and `ml-dsa` (FIPS 204), CSPRNG via `OsRng`
- **Auth:** JWT (`jsonwebtoken` / `jwt-simple`), Argon2 for password hashing
- **Persistence:** PostgreSQL with async SQLx and versioned migrations
- **Observability:** `tracing` / `tracing-subscriber`, OpenAPI via `utoipa`
- **Packaging:** multi-stage Docker builds and Docker Compose (API, PostgreSQL, HSM simulator)

---

## Getting started

### Requirements

- Rust toolchain pinned by `rust-toolchain.toml` (install via [rustup](https://rustup.rs/))
- PostgreSQL (local or via Docker Compose) for persistence-enabled workflows

### Run locally

```bash
cargo run -p api
curl http://127.0.0.1:8080/health
# {"status":"ok","service":"pqc-security-payment"}
```

### Configuration

Configuration is environment-driven (see `.env.example`):

| Variable | Description | Default |
| --- | --- | --- |
| `API_HOST` | HTTP bind host | `127.0.0.1` |
| `API_PORT` | HTTP bind port | `8080` |
| `RUST_LOG` | Tracing filter | `info` |
| `DATABASE_URL` | PostgreSQL connection string | — |
| `HSM_VENDOR` | HSM backend (`payshield`, `luna`) | `payshield` |
| `HSM_HOST` / `HSM_PORT` | HSM endpoint | `127.0.0.1:1500` |

### Quality checks

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
