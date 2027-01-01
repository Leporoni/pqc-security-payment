//! Key manager errors and HTTP mapping.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;

/// Errors produced by key generation, encryption, and persistence.
#[derive(Debug, thiserror::Error)]
pub enum KeyManagerError {
    #[error("invalid configuration: {0}")]
    Config(String),

    #[error("invalid parameter set: {0}")]
    InvalidParameterSet(String),

    #[error("invalid key id: {0}")]
    InvalidKeyId(String),

    #[error("invalid pagination: {0}")]
    InvalidPagination(String),

    #[error("secret export is disabled")]
    SecretExportDisabled,

    #[error("key not found")]
    NotFound,

    #[error("storage error")]
    Storage(String),

    #[error("cryptographic operation failed")]
    Crypto(String),
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: &'static str,
    error_description: &'static str,
}

impl KeyManagerError {
    fn code_and_description(&self) -> (StatusCode, &'static str, &'static str) {
        match self {
            Self::Config(msg) => {
                tracing::error!(error = %msg, "invalid keymanager configuration");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "invalid keymanager configuration",
                )
            }
            Self::InvalidParameterSet(msg) => {
                tracing::warn!(parameter_set = %msg, "rejected invalid parameter set");
                (
                    StatusCode::BAD_REQUEST,
                    "invalid_parameter_set",
                    "unsupported parameter set for the requested algorithm",
                )
            }
            Self::InvalidKeyId(msg) => {
                tracing::warn!(key_id = %msg, "rejected invalid key id");
                (
                    StatusCode::BAD_REQUEST,
                    "invalid_key_id",
                    "key id must be a valid UUID",
                )
            }
            Self::InvalidPagination(msg) => {
                tracing::warn!(pagination = %msg, "rejected invalid pagination");
                (
                    StatusCode::BAD_REQUEST,
                    "invalid_pagination",
                    "limit must be between 1 and 100",
                )
            }
            Self::SecretExportDisabled => (
                StatusCode::FORBIDDEN,
                "secret_export_disabled",
                "secret export requires explicit server-side dev opt-in",
            ),
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                "key_not_found",
                "the requested key does not exist",
            ),
            Self::Storage(msg) => {
                tracing::error!(error = %msg, "key store failure");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "storage_error",
                    "key storage operation failed",
                )
            }
            Self::Crypto(msg) => {
                tracing::error!(error = %msg, "key cryptographic operation failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "crypto_error",
                    "cryptographic operation failed",
                )
            }
        }
    }
}

impl IntoResponse for KeyManagerError {
    fn into_response(self) -> Response {
        let (status, error, error_description) = self.code_and_description();
        (
            status,
            Json(ErrorBody {
                error,
                error_description,
            }),
        )
            .into_response()
    }
}

impl From<KeyManagerError> for common::AppError {
    fn from(err: KeyManagerError) -> Self {
        common::AppError::Internal(err.to_string())
    }
}
