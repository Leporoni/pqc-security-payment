//! PostgreSQL-backed credential and refresh-token stores.
//!
//! Client secrets are stored only as Argon2id PHC hashes; refresh tokens are
//! stored only as SHA-256 digests and consumed atomically for single-use rotation.

use sqlx::{FromRow, PgPool};

use crate::{
    error::AuthError,
    password,
    store::{AuthFuture, ClientIdentity, ClientStore, RefreshEntry, RefreshTokenStore},
};

/// Verifies client credentials against `auth_clients`.
#[derive(Clone)]
pub struct PostgresClientStore {
    pool: PgPool,
}

impl PostgresClientStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(Debug, FromRow)]
struct ClientRow {
    client_id: String,
    secret_hash: String,
    scopes: String,
}

impl ClientStore for PostgresClientStore {
    fn authenticate(&self, client_id: &str, client_secret: &str) -> AuthFuture<'_, ClientIdentity> {
        let client_id = client_id.to_owned();
        let client_secret = client_secret.to_owned();
        Box::pin(async move {
            let row = sqlx::query_as::<_, ClientRow>(
                "SELECT client_id, secret_hash, scopes FROM auth_clients \
                 WHERE client_id = $1 AND active = TRUE",
            )
            .bind(&client_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|err| AuthError::Internal(format!("client lookup failed: {err}")))?;

            let Some(row) = row else {
                tracing::warn!(client_id = %client_id, "failed client authentication");
                return Err(AuthError::InvalidCredentials);
            };

            if !password::verify_password(&client_secret, &row.secret_hash)? {
                tracing::warn!(client_id = %client_id, "failed client authentication");
                return Err(AuthError::InvalidCredentials);
            }

            let sub = format!("client:{}", row.client_id);
            Ok(ClientIdentity {
                client_id: row.client_id,
                sub,
                scopes: row.scopes.split_whitespace().map(str::to_owned).collect(),
            })
        })
    }
}

/// Atomic, revocable refresh-token store backed by `refresh_tokens`.
#[derive(Clone)]
pub struct PostgresRefreshStore {
    pool: PgPool,
}

impl PostgresRefreshStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(Debug, FromRow)]
struct RefreshRow {
    client_id: String,
    sub: String,
    scope: String,
    expires_at: i64,
    jti: String,
}

impl RefreshTokenStore for PostgresRefreshStore {
    fn insert(&self, entry: RefreshEntry) -> AuthFuture<'_, ()> {
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO refresh_tokens \
                 (token_hash, client_id, sub, scope, expires_at, jti) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(entry.hash)
            .bind(entry.client_id)
            .bind(entry.sub)
            .bind(entry.scope)
            .bind(entry.expires_at as i64)
            .bind(entry.jti)
            .execute(&self.pool)
            .await
            .map_err(|err| AuthError::Internal(format!("refresh token insert failed: {err}")))?;
            Ok(())
        })
    }

    fn consume(&self, hash: &str) -> AuthFuture<'_, RefreshEntry> {
        let hash = hash.to_owned();
        Box::pin(async move {
            // Single statement guarantees single-use rotation under concurrency.
            let row = sqlx::query_as::<_, RefreshRow>(
                "DELETE FROM refresh_tokens WHERE token_hash = $1 \
                 RETURNING client_id, sub, scope, expires_at, jti",
            )
            .bind(&hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(|err| AuthError::Internal(format!("refresh token consume failed: {err}")))?
            .ok_or(AuthError::InvalidGrant)?;

            Ok(RefreshEntry {
                hash,
                client_id: row.client_id,
                sub: row.sub,
                scope: row.scope,
                expires_at: row.expires_at.max(0) as u64,
                jti: row.jti,
            })
        })
    }

    fn revoke(&self, hash: &str) -> AuthFuture<'_, ()> {
        let hash = hash.to_owned();
        Box::pin(async move {
            sqlx::query("DELETE FROM refresh_tokens WHERE token_hash = $1")
                .bind(hash)
                .execute(&self.pool)
                .await
                .map_err(|err| {
                    AuthError::Internal(format!("refresh token revoke failed: {err}"))
                })?;
            Ok(())
        })
    }
}
