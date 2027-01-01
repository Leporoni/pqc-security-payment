//! JWT access-token issuance/verification and opaque refresh-token rotation.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Header, Validation, decode, encode, jwk::JwkSet};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, fmt, sync::Arc};

use crate::{
    config::AuthConfig,
    error::AuthError,
    keys::{SigningKey, algorithm},
    store::{
        ClientIdentity, ClientStore, DevClientStore, InMemoryRefreshStore, NoClientStore,
        RefreshEntry, RefreshTokenStore, unix_now,
    },
};

const TOKEN_TYPE_ACCESS: &str = "access";
const GRANT_TYPE_CLIENT_CREDENTIALS: &str = "client_credentials";
const REQUIRED_SPEC_CLAIMS: &[&str] = &["exp", "nbf", "iat", "iss", "aud", "sub"];

/// JWT claims (no sensitive data; only identity and authorization metadata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub iss: String,
    pub aud: String,
    pub iat: u64,
    pub nbf: u64,
    pub exp: u64,
    pub jti: String,
    /// Space-separated scopes (RFC 6749 style).
    pub scope: String,
    pub client_id: String,
    /// Distinguishes access tokens from future token types.
    pub typ: String,
}

impl Claims {
    /// Returns true when the token carries the exact requested scope.
    #[must_use]
    pub fn has_scope(&self, required: &str) -> bool {
        self.scope.split_whitespace().any(|scope| scope == required)
    }
}

/// OAuth 2.0 client-credentials token request.
#[derive(Debug, Clone, Deserialize)]
pub struct TokenRequest {
    pub grant_type: String,
    pub client_id: String,
    pub client_secret: String,
}

/// Refresh-token grant request.
#[derive(Debug, Clone, Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

/// Token response returned by `/v1/auth/token` and `/v1/auth/refresh`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub refresh_token: String,
    pub scope: String,
}

/// Core authentication service shared by API handlers and middleware.
#[derive(Clone)]
pub struct AuthService {
    config: AuthConfig,
    signing_key: Arc<SigningKey>,
    clients: Arc<dyn ClientStore>,
    refresh_tokens: Arc<dyn RefreshTokenStore>,
}

impl fmt::Debug for AuthService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthService")
            .field("issuer", &self.config.issuer)
            .field("audience", &self.config.audience)
            .field("kid", &self.signing_key.kid())
            .field("clients", &"[opaque store]")
            .field("refresh_tokens", &"[opaque store]")
            .finish()
    }
}

impl AuthService {
    /// Creates a service with custom storage backends.
    pub fn new(
        config: AuthConfig,
        signing_key: SigningKey,
        clients: impl ClientStore + 'static,
        refresh_tokens: impl RefreshTokenStore + 'static,
    ) -> Self {
        Self {
            config,
            signing_key: Arc::new(signing_key),
            clients: Arc::new(clients),
            refresh_tokens: Arc::new(refresh_tokens),
        }
    }

    /// Builds the service from environment configuration with in-memory dev stores.
    ///
    /// With `AUTH_DEV_MODE=true`: ephemeral signing key + dev client credentials.
    /// Without dev mode: `AUTH_SIGNING_KEY_PKCS8_BASE64` is required, and token
    /// issuance stays disabled (`503`) until a persistent `ClientStore` is wired.
    pub fn from_env() -> Result<Self, AuthError> {
        let (clients, refresh_tokens): (Arc<dyn ClientStore>, Arc<dyn RefreshTokenStore>) =
            if AuthConfig::from_env()?.dev_mode {
                (
                    Arc::new(DevClientStore::from_env()?),
                    Arc::new(InMemoryRefreshStore::new()),
                )
            } else {
                (
                    Arc::new(NoClientStore),
                    Arc::new(InMemoryRefreshStore::new()),
                )
            };
        Self::from_env_with_stores(clients, refresh_tokens)
    }

    /// Builds the service from environment configuration with explicit stores,
    /// allowing PostgreSQL-backed credentials and refresh tokens.
    pub fn from_env_with_stores(
        clients: Arc<dyn ClientStore>,
        refresh_tokens: Arc<dyn RefreshTokenStore>,
    ) -> Result<Self, AuthError> {
        let config = AuthConfig::from_env()?;
        let signing_key = SigningKey::from_env(&config)?;
        Ok(Self {
            config,
            signing_key: Arc::new(signing_key),
            clients,
            refresh_tokens,
        })
    }

    /// Authenticates a client and issues a short-lived access token + refresh token.
    pub async fn token(&self, request: &TokenRequest) -> Result<TokenResponse, AuthError> {
        if request.grant_type != GRANT_TYPE_CLIENT_CREDENTIALS {
            return Err(AuthError::InvalidGrant);
        }
        let identity = self
            .clients
            .authenticate(&request.client_id, &request.client_secret)
            .await?;
        self.issue_token_pair(&identity).await
    }

    /// Atomically rotates a refresh token: consumes the old one and issues a new pair.
    pub async fn refresh(&self, refresh_token: &str) -> Result<TokenResponse, AuthError> {
        let hash = hash_refresh_token(refresh_token);
        let entry = self.refresh_tokens.consume(&hash).await?;
        if entry.expires_at <= unix_now() {
            return Err(AuthError::InvalidGrant);
        }

        let identity = ClientIdentity {
            client_id: entry.client_id,
            sub: entry.sub,
            scopes: entry.scope.split_whitespace().map(str::to_owned).collect(),
        };
        let response = self.issue_token_pair(&identity).await?;
        tracing::info!(client_id = %identity.client_id, "rotated refresh token");
        Ok(response)
    }

    /// Revokes a refresh token (idempotent).
    pub async fn revoke(&self, refresh_token: &str) -> Result<(), AuthError> {
        self.refresh_tokens
            .revoke(&hash_refresh_token(refresh_token))
            .await
    }

    /// Verifies signature, algorithm, `kid`, issuer, audience, times and token type.
    pub fn verify_access(&self, token: &str) -> Result<Claims, AuthError> {
        let mut validation = Validation::new(algorithm());
        validation.set_issuer(&[&self.config.issuer]);
        validation.set_audience(&[&self.config.audience]);
        validation.set_required_spec_claims(REQUIRED_SPEC_CLAIMS);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.validate_aud = true;
        validation.leeway = 5;

        let data = decode::<Claims>(token, self.signing_key.decoding_key(), &validation)
            .map_err(|_| AuthError::InvalidToken)?;
        if data.header.kid.as_deref() != Some(self.signing_key.kid()) {
            return Err(AuthError::InvalidToken);
        }
        if data.claims.typ != TOKEN_TYPE_ACCESS {
            return Err(AuthError::InvalidToken);
        }
        Ok(data.claims)
    }

    /// Public JWK set for other services to verify access tokens.
    #[must_use]
    pub fn jwk_set(&self) -> JwkSet {
        self.signing_key.jwk_set()
    }

    /// Current signing key ID.
    #[must_use]
    pub fn kid(&self) -> &str {
        self.signing_key.kid()
    }

    async fn issue_token_pair(
        &self,
        identity: &ClientIdentity,
    ) -> Result<TokenResponse, AuthError> {
        let now = unix_now();
        let scope = identity.scope_string();
        let claims = Claims {
            sub: identity.sub.clone(),
            iss: self.config.issuer.clone(),
            aud: self.config.audience.clone(),
            iat: now,
            nbf: now,
            exp: now + self.config.access_ttl_secs,
            jti: uuid::Uuid::new_v4().to_string(),
            scope: scope.clone(),
            client_id: identity.client_id.clone(),
            typ: TOKEN_TYPE_ACCESS.to_owned(),
        };

        let mut header = Header::new(algorithm());
        header.kid = Some(self.signing_key.kid().to_owned());
        let access_token = encode(&header, &claims, self.signing_key.encoding_key())
            .map_err(|_| AuthError::Internal("failed to sign access token".to_owned()))?;

        let mut refresh_bytes = [0u8; 32];
        rand::fill(&mut refresh_bytes);
        let refresh_token = URL_SAFE_NO_PAD.encode(refresh_bytes);
        self.refresh_tokens
            .insert(RefreshEntry {
                hash: hash_refresh_token(&refresh_token),
                client_id: identity.client_id.clone(),
                sub: identity.sub.clone(),
                scope: scope.clone(),
                expires_at: now + self.config.refresh_ttl_secs,
                jti: uuid::Uuid::new_v4().to_string(),
            })
            .await?;

        tracing::info!(client_id = %identity.client_id, jti = %claims.jti, "issued access token");
        Ok(TokenResponse {
            access_token,
            token_type: "Bearer".to_owned(),
            expires_in: self.config.access_ttl_secs,
            refresh_token,
            scope,
        })
    }
}

/// SHA-256 over a 256-bit random refresh token is sufficient (high-entropy input);
/// the digest is what gets stored so a database leak cannot replay tokens.
#[must_use]
pub fn hash_refresh_token(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))
}

/// Builds a `Validation` matching the configured issuer/audience for external verifiers.
#[must_use]
pub fn validation_for(config: &AuthConfig) -> Validation {
    let mut validation = Validation::new(algorithm());
    validation.set_issuer(&[&config.issuer]);
    validation.set_audience(&[&config.audience]);
    validation.set_required_spec_claims(REQUIRED_SPEC_CLAIMS);
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.validate_aud = true;
    validation.leeway = 5;
    validation
}

/// Parses a space-separated scope string into a set for downstream checks.
#[must_use]
pub fn scope_set(scope: &str) -> HashSet<&str> {
    scope.split_whitespace().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::InMemoryRefreshStore;

    fn service() -> AuthService {
        AuthService::new(
            AuthConfig::new_dev(),
            SigningKey::generate_ephemeral().unwrap(),
            DevClientStore::new(
                "test-client",
                "super-secret-dev-value",
                vec!["keys:read".to_owned(), "profile:read".to_owned()],
            )
            .unwrap(),
            InMemoryRefreshStore::new(),
        )
    }

    fn token_request() -> TokenRequest {
        TokenRequest {
            grant_type: "client_credentials".to_owned(),
            client_id: "test-client".to_owned(),
            client_secret: "super-secret-dev-value".to_owned(),
        }
    }

    #[tokio::test]
    async fn issues_and_verifies_access_token() {
        let auth = service();
        let tokens = auth.token(&token_request()).await.unwrap();
        assert_eq!(tokens.token_type, "Bearer");
        assert_eq!(tokens.expires_in, auth.config.access_ttl_secs);

        let claims = auth.verify_access(&tokens.access_token).unwrap();
        assert_eq!(claims.sub, "client:test-client");
        assert_eq!(claims.iss, "pqc-security-payment");
        assert_eq!(claims.client_id, "test-client");
        assert!(claims.has_scope("keys:read"));
        assert!(!claims.has_scope("admin"));
    }

    #[tokio::test]
    async fn rejects_wrong_credentials_and_bad_grant() {
        let auth = service();
        let mut bad = token_request();
        bad.client_secret = "wrong".to_owned();
        assert!(matches!(
            auth.token(&bad).await,
            Err(AuthError::InvalidCredentials)
        ));
        bad = token_request();
        bad.grant_type = "password".to_owned();
        assert!(matches!(
            auth.token(&bad).await,
            Err(AuthError::InvalidGrant)
        ));
    }

    #[tokio::test]
    async fn refresh_rotates_single_use_tokens() {
        let auth = service();
        let first = auth.token(&token_request()).await.unwrap();
        let second = auth.refresh(&first.refresh_token).await.unwrap();

        assert_ne!(first.refresh_token, second.refresh_token);
        assert_ne!(first.access_token, second.access_token);
        assert!(auth.verify_access(&second.access_token).is_ok());
        assert!(matches!(
            auth.refresh(&first.refresh_token).await,
            Err(AuthError::InvalidGrant)
        ));
    }

    #[tokio::test]
    async fn revoke_prevents_refresh() {
        let auth = service();
        let tokens = auth.token(&token_request()).await.unwrap();
        auth.revoke(&tokens.refresh_token).await.unwrap();
        assert!(matches!(
            auth.refresh(&tokens.refresh_token).await,
            Err(AuthError::InvalidGrant)
        ));
    }

    #[test]
    fn refresh_tokens_are_hashed_before_storage() {
        let token = "always-rotate-me";
        let hash = hash_refresh_token(token);
        assert_ne!(hash, token);
        assert_eq!(hash.len(), 43);
    }
}
