//! Authentication error types and HTTP mapping.

use axum::{
    Json,
    http::{StatusCode, header::WWW_AUTHENTICATE},
    response::{IntoResponse, Response},
};
use serde::Serialize;

/// Errors produced by authentication, token issuance and authorization.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("invalid configuration: {0}")]
    Config(String),

    #[error("authentication service is not configured")]
    NotConfigured,

    #[error("invalid client credentials")]
    InvalidCredentials,

    #[error("invalid access token")]
    InvalidToken,

    #[error("invalid or expired refresh token")]
    InvalidGrant,

    #[error("insufficient scope")]
    InsufficientScope,

    #[error("internal authentication error")]
    Internal(String),
}

/// OAuth 2.0-style error payload returned to clients (never contains secrets).
#[derive(Debug, Serialize)]
struct ErrorBody {
    error: &'static str,
    error_description: &'static str,
}

impl AuthError {
    fn code_and_description(&self) -> (StatusCode, &'static str, &'static str) {
        match self {
            Self::Config(msg) => {
                tracing::error!(error = %msg, "invalid auth configuration");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "invalid auth configuration",
                )
            }
            Self::NotConfigured => (
                StatusCode::SERVICE_UNAVAILABLE,
                "service_unavailable",
                "authentication is not configured",
            ),
            Self::InvalidCredentials => (
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "invalid client credentials",
            ),
            Self::InvalidToken => (
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "invalid access token",
            ),
            Self::InvalidGrant => (
                StatusCode::UNAUTHORIZED,
                "invalid_grant",
                "invalid or expired refresh token",
            ),
            Self::InsufficientScope => (
                StatusCode::FORBIDDEN,
                "insufficient_scope",
                "token does not grant the required scope",
            ),
            Self::Internal(msg) => {
                tracing::error!(error = %msg, "internal authentication error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "internal authentication error",
                )
            }
        }
    }
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let (status, error, error_description) = self.code_and_description();
        let mut response = (
            status,
            Json(ErrorBody {
                error,
                error_description,
            }),
        )
            .into_response();
        if status == StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                WWW_AUTHENTICATE,
                axum::http::HeaderValue::from_static("Bearer"),
            );
        }
        response
    }
}

impl From<AuthError> for common::AppError {
    fn from(err: AuthError) -> Self {
        common::AppError::Internal(err.to_string())
    }
}
