//! Authentication and authorization for `pqc-security-payment`.
//!
//! Responsibilities:
//! - JWT access tokens signed with EdDSA (future: ML-DSA / HSM-backed signing)
//! - Public JWKS for inter-service verification
//! - Opaque, high-entropy refresh tokens stored only as SHA-256 digests,
//!   with single-use rotation and revocation
//! - Argon2id credential hashing
//! - Axum middleware/extractor and scope-based authorization
//!
//! Secret key material is never logged or serialized.

mod config;
mod error;
mod keys;
mod middleware;
mod password;
mod postgres;
mod store;
mod token;

pub use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, JwkSet, KeyAlgorithm};

pub use config::AuthConfig;
pub use error::AuthError;
pub use keys::SigningKey;
pub use middleware::{Authenticated, authenticate_request, enforce_scope};
pub use password::{hash_password, verify_password};
pub use postgres::{PostgresClientStore, PostgresRefreshStore};
pub use store::{
    AuthFuture, ClientIdentity, ClientStore, DevClientStore, InMemoryRefreshStore, NoClientStore,
    RefreshEntry, RefreshTokenStore,
};
pub use token::{
    AuthService, Claims, RefreshRequest, TokenRequest, TokenResponse, hash_refresh_token,
    scope_set, validation_for,
};
