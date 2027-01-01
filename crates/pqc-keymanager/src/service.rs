//! High-level key management operations and API DTOs.

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgPool;
use uuid::Uuid;

use crate::{
    algorithm::{Algorithm, ParameterSet, supported_algorithms},
    error::KeyManagerError,
    keys,
    protect::{SecretProtector, aad_for},
    store::{InMemoryKeyStore, KeyRecord, KeyStore, PostgresKeyStore},
};

const MAX_PAGE_SIZE: u32 = 100;

/// Request body for `POST /v1/keys/ml-kem` and `POST /v1/keys/ml-dsa`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct GenerateKeyRequest {
    /// Defaults to ML-KEM-768 / ML-DSA-65 when omitted.
    pub parameter_set: Option<String>,
    /// Explicit opt-in to receive the secret seed in the response.
    #[serde(default)]
    pub export_secret: bool,
}

/// Query parameters for `GET /v1/keys`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ListKeysQuery {
    pub limit: Option<u32>,
    pub offset: Option<u64>,
}

/// Public key metadata (never includes secret material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyMetadata {
    pub id: String,
    pub algorithm: String,
    pub parameter_set: String,
    pub public_key_base64: String,
    pub fingerprint: String,
    pub created_at: u64,
}

impl From<&KeyRecord> for KeyMetadata {
    fn from(record: &KeyRecord) -> Self {
        Self {
            id: record.id.to_string(),
            algorithm: record.algorithm.as_str().to_owned(),
            parameter_set: record.parameter_set.as_str().to_owned(),
            public_key_base64: STANDARD.encode(&record.public_key),
            fingerprint: record.fingerprint.clone(),
            created_at: record.created_at,
        }
    }
}

/// Key response, optionally including the secret seed for explicit dev export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyResponse {
    pub id: String,
    pub algorithm: String,
    pub parameter_set: String,
    pub public_key_base64: String,
    pub fingerprint: String,
    pub created_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_base64: Option<String>,
}

impl KeyResponse {
    fn new(record: &KeyRecord, secret_base64: Option<String>) -> Self {
        let metadata = KeyMetadata::from(record);
        Self {
            id: metadata.id,
            algorithm: metadata.algorithm,
            parameter_set: metadata.parameter_set,
            public_key_base64: metadata.public_key_base64,
            fingerprint: metadata.fingerprint,
            created_at: metadata.created_at,
            secret_base64,
        }
    }
}

/// Paginated list of key metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyListResponse {
    pub items: Vec<KeyMetadata>,
    pub limit: u32,
    pub offset: u64,
    pub total: u64,
}

/// Orchestrates key generation, envelope encryption, and persistence.
#[derive(Clone)]
pub struct KeyManagerService {
    store: Arc<dyn KeyStore>,
    protector: Option<Arc<SecretProtector>>,
    allow_secret_export: bool,
}

impl KeyManagerService {
    /// Creates a service with explicit storage and encryption policy.
    #[must_use]
    pub fn new(
        store: impl KeyStore + 'static,
        protector: Option<SecretProtector>,
        allow_secret_export: bool,
    ) -> Self {
        Self {
            store: Arc::new(store),
            protector: protector.map(Arc::new),
            allow_secret_export,
        }
    }

    /// Builds the service from environment configuration, including `DATABASE_URL`.
    ///
    /// # Errors
    /// Returns `Config` for malformed KEK/flag values or an invalid `DATABASE_URL`.
    pub fn from_env() -> Result<Self, KeyManagerError> {
        let pool =
            match std::env::var("DATABASE_URL")
                .ok()
                .filter(|value| !value.trim().is_empty())
            {
                Some(url) => Some(PgPool::connect_lazy(&url).map_err(|err| {
                    KeyManagerError::Config(format!("invalid DATABASE_URL: {err}"))
                })?),
                None => None,
            };
        Self::from_env_with_pool(pool)
    }

    /// Builds the service from environment configuration using a shared `PgPool`.
    ///
    /// - `pool` set → PostgreSQL store; otherwise an in-memory store (dev only).
    /// - `PQC_KEK_BASE64` set → 32-byte AES-256 KEK for envelope encryption.
    /// - `PQC_ALLOW_SECRET_EXPORT=true` → dev opt-in allowing `export_secret=true`.
    ///   Requires a KEK so secret seeds are never stored unencrypted.
    ///
    /// # Errors
    /// Returns `Config` for malformed KEK/flag values.
    pub fn from_env_with_pool(pool: Option<PgPool>) -> Result<Self, KeyManagerError> {
        let protector = SecretProtector::from_env()?;
        let allow_secret_export = env_flag("PQC_ALLOW_SECRET_EXPORT")?;
        if allow_secret_export && protector.is_none() {
            return Err(KeyManagerError::Config(
                "PQC_ALLOW_SECRET_EXPORT requires PQC_KEK_BASE64".to_owned(),
            ));
        }

        let store: Arc<dyn KeyStore> = match pool {
            Some(pool) => Arc::new(PostgresKeyStore::new(pool)),
            None => {
                tracing::warn!(
                    "DATABASE_URL is unset: using in-memory key store (keys are not persisted)"
                );
                Arc::new(InMemoryKeyStore::new())
            }
        };

        Ok(Self {
            store,
            protector: protector.map(Arc::new),
            allow_secret_export,
        })
    }

    /// Supported algorithms and parameter sets.
    #[must_use]
    pub fn algorithms(&self) -> Vec<crate::algorithm::AlgorithmInfo> {
        supported_algorithms()
    }

    /// Generates and stores a new PQC keypair.
    pub async fn generate(
        &self,
        algorithm: Algorithm,
        request: &GenerateKeyRequest,
    ) -> Result<KeyResponse, KeyManagerError> {
        self.check_export(request.export_secret)?;
        let requested = request
            .parameter_set
            .as_deref()
            .unwrap_or_else(|| ParameterSet::default_for(algorithm).as_str());
        let parameter_set = ParameterSet::parse_for(algorithm, requested)?;
        let pair = keys::generate(algorithm, parameter_set)?;

        let id = Uuid::new_v4();
        let aad = aad_for(id, algorithm, parameter_set);
        let secret_encrypted = self
            .protector
            .as_ref()
            .map(|protector| protector.encrypt(&aad, &pair.secret_seed))
            .transpose()?;

        let record = KeyRecord {
            id,
            algorithm,
            parameter_set,
            public_key: pair.public_key.clone(),
            fingerprint: keys::fingerprint(&pair.public_key),
            secret_encrypted,
            created_at: unix_now(),
        };
        self.store.insert(record.clone()).await?;

        tracing::info!(
            %id,
            algorithm = algorithm.as_str(),
            parameter_set = parameter_set.as_str(),
            "generated pqc key"
        );

        let secret_base64 = request
            .export_secret
            .then(|| STANDARD.encode(&pair.secret_seed));
        Ok(KeyResponse::new(&record, secret_base64))
    }

    /// Retrieves key metadata and public key; decrypts the secret only on explicit opt-in.
    pub async fn get(&self, id: Uuid, export_secret: bool) -> Result<KeyResponse, KeyManagerError> {
        self.check_export(export_secret)?;
        let record = self.store.get(id).await?.ok_or(KeyManagerError::NotFound)?;

        let secret_base64 = if export_secret {
            let protector = self
                .protector
                .as_ref()
                .ok_or(KeyManagerError::SecretExportDisabled)?;
            let sealed = record
                .secret_encrypted
                .as_deref()
                .ok_or(KeyManagerError::SecretExportDisabled)?;
            let aad = aad_for(record.id, record.algorithm, record.parameter_set);
            let seed = protector.decrypt(&aad, sealed)?;
            Some(STANDARD.encode(&seed))
        } else {
            None
        };

        Ok(KeyResponse::new(&record, secret_base64))
    }

    /// Lists key metadata without secret material, newest first.
    pub async fn list(&self, query: &ListKeysQuery) -> Result<KeyListResponse, KeyManagerError> {
        let limit = query.limit.unwrap_or(20);
        if limit == 0 || limit > MAX_PAGE_SIZE {
            return Err(KeyManagerError::InvalidPagination(limit.to_string()));
        }
        let offset = query.offset.unwrap_or(0);
        let page = self.store.list(limit, offset).await?;
        Ok(KeyListResponse {
            items: page.records.iter().map(KeyMetadata::from).collect(),
            limit,
            offset,
            total: page.total,
        })
    }

    fn check_export(&self, export_secret: bool) -> Result<(), KeyManagerError> {
        if export_secret && !self.allow_secret_export {
            return Err(KeyManagerError::SecretExportDisabled);
        }
        Ok(())
    }
}

fn env_flag(key: &str) -> Result<bool, KeyManagerError> {
    match std::env::var(key).ok().as_deref() {
        None | Some("") | Some("false") | Some("0") => Ok(false),
        Some("true") | Some("1") => Ok(true),
        Some(_) => Err(KeyManagerError::Config(format!(
            "{key} must be true or false"
        ))),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protect::SecretProtector;

    fn service(allow_export: bool) -> KeyManagerService {
        KeyManagerService::new(
            InMemoryKeyStore::new(),
            Some(SecretProtector::new(&[3u8; 32])),
            allow_export,
        )
    }

    #[tokio::test]
    async fn generates_ml_kem_with_defaults_and_no_secret() {
        let service = service(false);
        let key = service
            .generate(Algorithm::MlKem, &GenerateKeyRequest::default())
            .await
            .unwrap();
        assert_eq!(key.algorithm, "ml-kem");
        assert_eq!(key.parameter_set, "ML-KEM-768");
        assert_eq!(STANDARD.decode(&key.public_key_base64).unwrap().len(), 1184);
        assert_eq!(key.fingerprint.len(), 64);
        assert!(key.secret_base64.is_none());
        assert!(Uuid::parse_str(&key.id).is_ok());

        let fetched = service
            .get(Uuid::parse_str(&key.id).unwrap(), false)
            .await
            .unwrap();
        assert_eq!(fetched, key);
    }

    #[tokio::test]
    async fn generates_ml_dsa_with_defaults() {
        let service = service(false);
        let key = service
            .generate(Algorithm::MlDsa, &GenerateKeyRequest::default())
            .await
            .unwrap();
        assert_eq!(key.algorithm, "ml-dsa");
        assert_eq!(key.parameter_set, "ML-DSA-65");
        assert_eq!(STANDARD.decode(&key.public_key_base64).unwrap().len(), 1952);
    }

    #[tokio::test]
    async fn rejects_parameter_set_for_wrong_algorithm() {
        let service = service(false);
        let request = GenerateKeyRequest {
            parameter_set: Some("ML-KEM-768".to_owned()),
            export_secret: false,
        };
        assert!(matches!(
            service.generate(Algorithm::MlDsa, &request).await,
            Err(KeyManagerError::InvalidParameterSet(_))
        ));
    }

    #[tokio::test]
    async fn secret_export_requires_server_opt_in() {
        let locked = service(false);
        let request = GenerateKeyRequest {
            parameter_set: None,
            export_secret: true,
        };
        assert!(matches!(
            locked.generate(Algorithm::MlKem, &request).await,
            Err(KeyManagerError::SecretExportDisabled)
        ));

        let open = service(true);
        let key = open.generate(Algorithm::MlKem, &request).await.unwrap();
        let seed = STANDARD
            .decode(key.secret_base64.as_ref().unwrap())
            .unwrap();
        assert_eq!(seed.len(), 64);

        let id = Uuid::parse_str(&key.id).unwrap();
        let fetched = open.get(id, false).await.unwrap();
        assert!(fetched.secret_base64.is_none());
        let exported = open.get(id, true).await.unwrap();
        assert_eq!(exported.secret_base64, key.secret_base64);
    }

    #[tokio::test]
    async fn secret_is_stored_encrypted() {
        let service = service(true);
        let request = GenerateKeyRequest {
            parameter_set: None,
            export_secret: true,
        };
        let key = service.generate(Algorithm::MlDsa, &request).await.unwrap();
        let seed = STANDARD.decode(key.secret_base64.unwrap()).unwrap();
        let id = Uuid::parse_str(&key.id).unwrap();
        let record = service.store.get(id).await.unwrap().unwrap();
        let sealed = record.secret_encrypted.unwrap();
        assert_ne!(sealed, seed);
        assert!(
            !sealed
                .windows(seed.len())
                .any(|window| window == seed.as_slice())
        );
    }

    #[tokio::test]
    async fn get_returns_not_found_for_unknown_id() {
        let service = service(false);
        assert!(matches!(
            service.get(Uuid::new_v4(), false).await,
            Err(KeyManagerError::NotFound)
        ));
    }

    #[tokio::test]
    async fn list_paginates_and_validates_limit() {
        let service = service(false);
        for _ in 0..3 {
            service
                .generate(Algorithm::MlKem, &GenerateKeyRequest::default())
                .await
                .unwrap();
        }
        let first = service
            .list(&ListKeysQuery {
                limit: Some(2),
                offset: Some(0),
            })
            .await
            .unwrap();
        assert_eq!(first.items.len(), 2);
        assert_eq!(first.total, 3);
        assert!(first.items.iter().all(|item| item.algorithm == "ml-kem"));

        let too_large = service
            .list(&ListKeysQuery {
                limit: Some(101),
                offset: None,
            })
            .await;
        assert!(matches!(
            too_large,
            Err(KeyManagerError::InvalidPagination(_))
        ));
        assert!(matches!(
            service
                .list(&ListKeysQuery {
                    limit: Some(0),
                    offset: None,
                })
                .await,
            Err(KeyManagerError::InvalidPagination(_))
        ));
    }
}
