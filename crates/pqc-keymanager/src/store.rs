//! Key persistence contracts, in-memory dev store, and PostgreSQL store.

use std::{
    collections::BTreeMap,
    fmt,
    future::Future,
    pin::Pin,
    str::FromStr,
    sync::{Arc, RwLock},
};

use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::{
    algorithm::{Algorithm, ParameterSet},
    error::KeyManagerError,
};

/// Boxed async result for dyn-compatible key storage.
pub type KeyFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, KeyManagerError>> + Send + 'a>>;

/// Persisted key record. `secret_encrypted` contains `nonce || ciphertext || tag`.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyRecord {
    pub id: Uuid,
    pub algorithm: Algorithm,
    pub parameter_set: ParameterSet,
    pub public_key: Vec<u8>,
    pub fingerprint: String,
    pub secret_encrypted: Option<Vec<u8>>,
    /// Unix epoch seconds.
    pub created_at: u64,
}

impl fmt::Debug for KeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRecord")
            .field("id", &self.id)
            .field("algorithm", &self.algorithm)
            .field("parameter_set", &self.parameter_set)
            .field("public_key_len", &self.public_key.len())
            .field("fingerprint", &self.fingerprint)
            .field("secret_encrypted", &"[redacted]")
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// One page of key records plus the total number of stored keys.
#[derive(Debug, Clone)]
pub struct KeyPage {
    pub records: Vec<KeyRecord>,
    pub total: u64,
}

/// Async key storage contract.
pub trait KeyStore: Send + Sync {
    fn insert(&self, record: KeyRecord) -> KeyFuture<'_, ()>;
    fn get(&self, id: Uuid) -> KeyFuture<'_, Option<KeyRecord>>;
    fn list(&self, limit: u32, offset: u64) -> KeyFuture<'_, KeyPage>;
}

/// In-memory store for tests and local runs without `DATABASE_URL`.
#[derive(Debug, Default, Clone)]
pub struct InMemoryKeyStore {
    records: Arc<RwLock<BTreeMap<Uuid, KeyRecord>>>,
}

impl InMemoryKeyStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeyStore for InMemoryKeyStore {
    fn insert(&self, record: KeyRecord) -> KeyFuture<'_, ()> {
        Box::pin(async move {
            let mut records = self
                .records
                .write()
                .map_err(|_| KeyManagerError::Storage("key store lock poisoned".to_owned()))?;
            records.insert(record.id, record);
            Ok(())
        })
    }

    fn get(&self, id: Uuid) -> KeyFuture<'_, Option<KeyRecord>> {
        Box::pin(async move {
            let records = self
                .records
                .read()
                .map_err(|_| KeyManagerError::Storage("key store lock poisoned".to_owned()))?;
            Ok(records.get(&id).cloned())
        })
    }

    fn list(&self, limit: u32, offset: u64) -> KeyFuture<'_, KeyPage> {
        Box::pin(async move {
            let records = self
                .records
                .read()
                .map_err(|_| KeyManagerError::Storage("key store lock poisoned".to_owned()))?;
            let total = records.len() as u64;
            let mut sorted: Vec<&KeyRecord> = records.values().collect();
            sorted.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.id.cmp(&a.id)));
            let page = sorted
                .into_iter()
                .skip(offset as usize)
                .take(limit as usize)
                .cloned()
                .collect();
            Ok(KeyPage {
                records: page,
                total,
            })
        })
    }
}

/// PostgreSQL-backed key store.
#[derive(Clone)]
pub struct PostgresKeyStore {
    pool: PgPool,
}

impl PostgresKeyStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(Debug, FromRow)]
struct KeyRow {
    id: Uuid,
    algorithm: String,
    parameter_set: String,
    public_key: Vec<u8>,
    fingerprint: String,
    secret_encrypted: Option<Vec<u8>>,
    created_at: i64,
}

impl TryFrom<KeyRow> for KeyRecord {
    type Error = KeyManagerError;

    fn try_from(row: KeyRow) -> Result<Self, Self::Error> {
        let algorithm = Algorithm::from_str(&row.algorithm)
            .map_err(|_| KeyManagerError::Storage("invalid algorithm in database".to_owned()))?;
        let parameter_set = ParameterSet::from_str(&row.parameter_set).map_err(|_| {
            KeyManagerError::Storage("invalid parameter set in database".to_owned())
        })?;
        Ok(Self {
            id: row.id,
            algorithm,
            parameter_set,
            public_key: row.public_key,
            fingerprint: row.fingerprint,
            secret_encrypted: row.secret_encrypted,
            created_at: row.created_at.max(0) as u64,
        })
    }
}

impl KeyStore for PostgresKeyStore {
    fn insert(&self, record: KeyRecord) -> KeyFuture<'_, ()> {
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO pqc_keys \
                 (id, algorithm, parameter_set, public_key, fingerprint, secret_encrypted, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(record.id)
            .bind(record.algorithm.as_str())
            .bind(record.parameter_set.as_str())
            .bind(record.public_key)
            .bind(record.fingerprint)
            .bind(record.secret_encrypted)
            .bind(record.created_at as i64)
            .execute(&self.pool)
            .await
            .map_err(|err| KeyManagerError::Storage(err.to_string()))?;
            Ok(())
        })
    }

    fn get(&self, id: Uuid) -> KeyFuture<'_, Option<KeyRecord>> {
        Box::pin(async move {
            let row = sqlx::query_as::<_, KeyRow>(
                "SELECT id, algorithm, parameter_set, public_key, fingerprint, secret_encrypted, created_at \
                 FROM pqc_keys WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|err| KeyManagerError::Storage(err.to_string()))?;
            row.map(KeyRecord::try_from).transpose()
        })
    }

    fn list(&self, limit: u32, offset: u64) -> KeyFuture<'_, KeyPage> {
        Box::pin(async move {
            let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM pqc_keys")
                .fetch_one(&self.pool)
                .await
                .map_err(|err| KeyManagerError::Storage(err.to_string()))?;

            let rows = sqlx::query_as::<_, KeyRow>(
                "SELECT id, algorithm, parameter_set, public_key, fingerprint, secret_encrypted, created_at \
                 FROM pqc_keys ORDER BY created_at DESC, id DESC LIMIT $1 OFFSET $2",
            )
            .bind(i64::from(limit))
            .bind(offset as i64)
            .fetch_all(&self.pool)
            .await
            .map_err(|err| KeyManagerError::Storage(err.to_string()))?;

            let records = rows
                .into_iter()
                .map(KeyRecord::try_from)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(KeyPage {
                records,
                total: total.max(0) as u64,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protect::aad_for;

    fn record(id: Uuid, created_at: u64) -> KeyRecord {
        KeyRecord {
            id,
            algorithm: Algorithm::MlKem,
            parameter_set: ParameterSet::MlKem768,
            public_key: vec![1, 2, 3],
            fingerprint: "fp".to_owned(),
            secret_encrypted: Some(aad_for(id, Algorithm::MlKem, ParameterSet::MlKem768)),
            created_at,
        }
    }

    #[tokio::test]
    async fn in_memory_store_insert_get_and_paginate() {
        let store = InMemoryKeyStore::new();
        let (a, b, c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        store.insert(record(a, 100)).await.unwrap();
        store.insert(record(b, 200)).await.unwrap();
        store.insert(record(c, 300)).await.unwrap();

        assert_eq!(store.get(b).await.unwrap().unwrap().id, b);
        assert!(store.get(Uuid::new_v4()).await.unwrap().is_none());

        let first = store.list(2, 0).await.unwrap();
        assert_eq!(first.total, 3);
        assert_eq!(
            first.records.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![c, b]
        );
        let second = store.list(2, 2).await.unwrap();
        assert_eq!(second.records.len(), 1);
        assert_eq!(second.records[0].id, a);
    }

    #[test]
    fn debug_redacts_encrypted_secret() {
        let text = format!("{:?}", record(Uuid::new_v4(), 1));
        assert!(text.contains("[redacted]"));
    }
}
