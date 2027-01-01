//! Post-quantum key management (ML-KEM / ML-DSA) with secure-by-default secret handling.
//!
//! Responsibilities:
//! - FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) keypair generation in pure Rust
//! - Envelope encryption of secret seeds with an application KEK before HSM custody
//! - Metadata and public key persistence (in-memory dev store or PostgreSQL)
//! - API DTOs and service operations used by `api`
//!
//! Secret material is zeroized on drop and never logged or serialized by default.

mod algorithm;
mod error;
mod keys;
mod protect;
mod service;
mod store;

pub use algorithm::{Algorithm, AlgorithmInfo, ParameterSet, supported_algorithms};
pub use error::KeyManagerError;
pub use keys::{GeneratedKeyPair, fingerprint, generate};
pub use protect::SecretProtector;
pub use service::{
    GenerateKeyRequest, KeyListResponse, KeyManagerService, KeyMetadata, KeyResponse, ListKeysQuery,
};
pub use store::{InMemoryKeyStore, KeyPage, KeyRecord, KeyStore, PostgresKeyStore};
