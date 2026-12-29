//! Axum authentication middleware, extractor and scope-based authorization.

use axum::{
    extract::{Extension, FromRequestParts, Request, State},
    http::{header::AUTHORIZATION, request::Parts},
    response::Response,
};
use std::sync::Arc;

use crate::{
    error::AuthError,
    token::{AuthService, Claims},
};

/// Extractor providing verified claims on protected routes.
///
/// Requires `authenticate_request` middleware on the router (or a parent router).
#[derive(Debug, Clone)]
pub struct Authenticated(pub Claims);

impl<S: Send + Sync> FromRequestParts<S> for Authenticated {
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let Extension(claims) = Extension::<Claims>::from_request_parts(parts, state)
            .await
            .map_err(|_| AuthError::InvalidToken)?;
        Ok(Self(claims))
    }
}

/// Verifies the `Authorization: Bearer <jwt>` header and stores `Claims` in
/// request extensions for the `Authenticated` extractor and scope checks.
pub async fn authenticate_request(
    State(auth): State<Arc<AuthService>>,
    mut req: Request,
    next: axum::middleware::Next,
) -> Result<Response, AuthError> {
    let header = req
        .headers()
        .get(AUTHORIZATION)
        .ok_or(AuthError::InvalidToken)?
        .to_str()
        .map_err(|_| AuthError::InvalidToken)?;
    let token = header
        .strip_prefix("Bearer ")
        .filter(|token| !token.is_empty() && !token.contains(char::is_whitespace))
        .ok_or(AuthError::InvalidToken)?;

    let claims = auth.verify_access(token)?;
    req.extensions_mut().insert(claims);
    Ok(next.run(req).await)
}

/// Route-level scope check via `axum::middleware::from_fn_with_state`.
///
/// Returns `403 insufficient_scope` when the token lacks the required scope.
pub async fn enforce_scope(
    State(scope): State<&'static str>,
    Extension(claims): Extension<Claims>,
    req: Request,
    next: axum::middleware::Next,
) -> Result<Response, AuthError> {
    if claims.has_scope(scope) {
        Ok(next.run(req).await)
    } else {
        Err(AuthError::InsufficientScope)
    }
}
