//! Storage contracts for client credentials and refresh tokens.
//!
//! Fase 1 ships in-memory implementations. Fase 2 replaces them with
//! PostgreSQL-backed implementations without changing `AuthService`.

use std::{
    collections::HashMap,
    fmt,
    future::Future,
    pin::Pin,
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::{error::AuthError, password};

/// Boxed async result for dyn-compatible storage traits.
pub type AuthFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, AuthError>> + Send + 'a>>;

/// Authenticated OAuth client identity (no secret material).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    pub client_id: String,
    pub sub: String,
    pub scopes: Vec<String>,
}

impl ClientIdentity {
    #[must_use]
    pub fn new(client_id: impl Into<String>, scopes: Vec<String>) -> Self {
        let client_id = client_id.into();
        let sub = format!("client:{client_id}");
        Self {
            client_id,
            sub,
            scopes,
        }
    }

    #[must_use]
    pub fn scope_string(&self) -> String {
        self.scopes.join(" ")
    }
}

/// Async client credential verifier.
pub trait ClientStore: Send + Sync {
    fn authenticate(&self, client_id: &str, client_secret: &str) -> AuthFuture<'_, ClientIdentity>;
}

/// Hashed refresh-token record. The raw token is never persisted.
pub struct RefreshEntry {
    /// Base64url SHA-256 digest of the opaque refresh token.
    pub hash: String,
    pub client_id: String,
    pub sub: String,
    pub scope: String,
    /// Unix epoch seconds.
    pub expires_at: u64,
    pub jti: String,
}

impl fmt::Debug for RefreshEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshEntry")
            .field("hash", &"[redacted]")
            .field("client_id", &self.client_id)
            .field("sub", &self.sub)
            .field("scope", &self.scope)
            .field("expires_at", &self.expires_at)
            .field("jti", &self.jti)
            .finish()
    }
}

/// Single-use, revocable refresh-token storage.
pub trait RefreshTokenStore: Send + Sync {
    /// Stores a new hashed refresh token.
    fn insert(&self, entry: RefreshEntry) -> AuthFuture<'_, ()>;

    /// Atomically consumes a refresh token (rotation / single-use enforcement).
    fn consume(&self, hash: &str) -> AuthFuture<'_, RefreshEntry>;

    /// Revokes a refresh token if present (idempotent).
    fn revoke(&self, hash: &str) -> AuthFuture<'_, ()>;
}

/// Dev-only client store holding an Argon2id password hash in memory.
pub struct DevClientStore {
    client_id: String,
    password_hash: String,
    scopes: Vec<String>,
}

impl DevClientStore {
    /// Creates a store with a single client, hashing the secret with Argon2id.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: &str,
        scopes: Vec<String>,
    ) -> Result<Self, AuthError> {
        if client_secret.is_empty() {
            return Err(AuthError::Config(
                "client secret must not be empty".to_owned(),
            ));
        }
        Ok(Self {
            client_id: client_id.into(),
            password_hash: password::hash_password(client_secret)?,
            scopes,
        })
    }

    /// Loads dev client credentials from the environment (requires `AUTH_DEV_MODE=true`).
    pub fn from_env() -> Result<Self, AuthError> {
        let client_id = std::env::var("AUTH_DEV_CLIENT_ID")
            .map_err(|_| AuthError::NotConfigured)?
            .trim()
            .to_owned();
        let client_secret =
            std::env::var("AUTH_DEV_CLIENT_SECRET").map_err(|_| AuthError::NotConfigured)?;
        let scopes = std::env::var("AUTH_DEV_CLIENT_SCOPES")
            .unwrap_or_else(|_| "keys:read keys:generate payment:validate profile:read".to_owned())
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        Self::new(client_id, &client_secret, scopes)
    }
}

impl fmt::Debug for DevClientStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevClientStore")
            .field("client_id", &self.client_id)
            .field("password_hash", &"[redacted]")
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl ClientStore for DevClientStore {
    fn authenticate(&self, client_id: &str, client_secret: &str) -> AuthFuture<'_, ClientIdentity> {
        let client_id = client_id.to_owned();
        let client_secret = client_secret.to_owned();
        Box::pin(async move {
            if client_id != self.client_id
                || !password::verify_password(&client_secret, &self.password_hash)?
            {
                tracing::warn!(client_id = %client_id, "failed client authentication");
                return Err(AuthError::InvalidCredentials);
            }
            Ok(ClientIdentity::new(
                self.client_id.clone(),
                self.scopes.clone(),
            ))
        })
    }
}

/// Placeholder client store used when dev mode is disabled and no persistent
/// credential store is wired yet (Fase 2 will provide the Postgres-backed store).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoClientStore;

impl ClientStore for NoClientStore {
    fn authenticate(
        &self,
        _client_id: &str,
        _client_secret: &str,
    ) -> AuthFuture<'_, ClientIdentity> {
        Box::pin(async { Err(AuthError::NotConfigured) })
    }
}

/// In-memory refresh-token store for Fase 1 (to be replaced by Postgres in Fase 2).
#[derive(Debug, Default, Clone)]
pub struct InMemoryRefreshStore {
    entries: Arc<RwLock<HashMap<String, RefreshEntry>>>,
}

impl InMemoryRefreshStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl RefreshTokenStore for InMemoryRefreshStore {
    fn insert(&self, entry: RefreshEntry) -> AuthFuture<'_, ()> {
        Box::pin(async move {
            let mut entries = self
                .entries
                .write()
                .map_err(|_| AuthError::Internal("refresh store lock poisoned".to_owned()))?;
            let now = unix_now();
            entries.retain(|_, existing| existing.expires_at > now);
            if entries.contains_key(&entry.hash) {
                return Err(AuthError::Internal(
                    "duplicate refresh token hash".to_owned(),
                ));
            }
            entries.insert(entry.hash.clone(), entry);
            Ok(())
        })
    }

    fn consume(&self, hash: &str) -> AuthFuture<'_, RefreshEntry> {
        let hash = hash.to_owned();
        Box::pin(async move {
            let mut entries = self
                .entries
                .write()
                .map_err(|_| AuthError::Internal("refresh store lock poisoned".to_owned()))?;
            let entry = entries.remove(&hash).ok_or(AuthError::InvalidGrant)?;
            if entry.expires_at <= unix_now() {
                return Err(AuthError::InvalidGrant);
            }
            Ok(entry)
        })
    }

    fn revoke(&self, hash: &str) -> AuthFuture<'_, ()> {
        let hash = hash.to_owned();
        Box::pin(async move {
            let mut entries = self
                .entries
                .write()
                .map_err(|_| AuthError::Internal("refresh store lock poisoned".to_owned()))?;
            entries.remove(&hash);
            Ok(())
        })
    }
}

/// Current Unix timestamp in seconds.
#[must_use]
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}
