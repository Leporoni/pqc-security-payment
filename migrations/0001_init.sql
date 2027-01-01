-- Initial schema for authentication and PQC key management.
-- SQLx migrate-compatible (migrations/0001_init.sql).

CREATE TABLE IF NOT EXISTS auth_clients (
    client_id   TEXT PRIMARY KEY,
    secret_hash TEXT NOT NULL,
    scopes      TEXT NOT NULL,
    active      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash TEXT PRIMARY KEY,
    client_id  TEXT NOT NULL,
    sub        TEXT NOT NULL,
    scope      TEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    jti        TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS refresh_tokens_expires_at_idx ON refresh_tokens (expires_at);

CREATE TABLE IF NOT EXISTS pqc_keys (
    id               UUID PRIMARY KEY,
    algorithm        TEXT NOT NULL CHECK (algorithm IN ('ml-kem', 'ml-dsa')),
    parameter_set    TEXT NOT NULL CHECK (parameter_set IN (
        'ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024',
        'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'
    )),
    public_key       BYTEA NOT NULL,
    fingerprint      TEXT NOT NULL,
    secret_encrypted BYTEA,
    created_at       BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS pqc_keys_created_at_idx ON pqc_keys (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS pqc_keys_algorithm_idx ON pqc_keys (algorithm, parameter_set);
