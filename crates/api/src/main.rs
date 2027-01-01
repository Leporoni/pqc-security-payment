//! HTTP entrypoint for `pqc-security-payment`.

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    middleware,
    routing::{get, post},
};
use common::{AppError, AppResult, Config};
use pqc_auth::{
    AuthConfig, AuthError, AuthService, Authenticated, ClientStore, DevClientStore, JwkSet,
    PostgresClientStore, PostgresRefreshStore, RefreshRequest, TokenRequest, TokenResponse,
    authenticate_request, enforce_scope,
};
use pqc_keymanager::{
    Algorithm, AlgorithmInfo, GenerateKeyRequest, KeyListResponse, KeyManagerError,
    KeyManagerService, KeyResponse, ListKeysQuery,
};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgPool;
use std::sync::Arc;
use tower_http::trace::TraceLayer;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use uuid::Uuid;

#[derive(Clone)]
struct AppState {
    auth: Arc<AuthService>,
    keys: Arc<KeyManagerService>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct HealthResponse {
    status: String,
    service: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MeResponse {
    sub: String,
    client_id: String,
    scope: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct KeyQuery {
    #[serde(default)]
    export_secret: Option<bool>,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_owned(),
        service: "pqc-security-payment".to_owned(),
    })
}

async fn token(
    State(state): State<AppState>,
    Json(request): Json<TokenRequest>,
) -> Result<Json<TokenResponse>, AuthError> {
    let response = state.auth.token(&request).await?;
    Ok(Json(response))
}

async fn refresh(
    State(state): State<AppState>,
    Json(request): Json<RefreshRequest>,
) -> Result<Json<TokenResponse>, AuthError> {
    let response = state.auth.refresh(&request.refresh_token).await?;
    Ok(Json(response))
}

async fn jwks(State(state): State<AppState>) -> Json<JwkSet> {
    Json(state.auth.jwk_set())
}

async fn me(Authenticated(claims): Authenticated) -> Json<MeResponse> {
    Json(MeResponse {
        sub: claims.sub,
        client_id: claims.client_id,
        scope: claims.scope,
    })
}

async fn algorithms(State(state): State<AppState>) -> Json<Vec<AlgorithmInfo>> {
    Json(state.keys.algorithms())
}

async fn generate_key(
    State(state): State<AppState>,
    algorithm: Algorithm,
    Json(request): Json<GenerateKeyRequest>,
) -> Result<Json<KeyResponse>, KeyManagerError> {
    let response = state.keys.generate(algorithm, &request).await?;
    Ok(Json(response))
}

async fn get_key(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<KeyQuery>,
) -> Result<Json<KeyResponse>, KeyManagerError> {
    let id = Uuid::parse_str(&id).map_err(|_| KeyManagerError::InvalidKeyId(id.clone()))?;
    let response = state
        .keys
        .get(id, query.export_secret.unwrap_or(false))
        .await?;
    Ok(Json(response))
}

async fn list_keys(
    State(state): State<AppState>,
    Query(query): Query<ListKeysQuery>,
) -> Result<Json<KeyListResponse>, KeyManagerError> {
    let response = state.keys.list(&query).await?;
    Ok(Json(response))
}

fn router(state: AppState) -> Router {
    let auth = Arc::clone(&state.auth);
    let public = Router::new()
        .route("/health", get(health))
        .route("/v1/auth/token", post(token))
        .route("/v1/auth/refresh", post(refresh))
        .route("/v1/auth/jwks", get(jwks))
        .route("/v1/algorithms", get(algorithms));

    let protected = Router::new()
        .route(
            "/v1/auth/me",
            get(me).layer(middleware::from_fn_with_state(
                "profile:read",
                enforce_scope,
            )),
        )
        .route(
            "/v1/keys/ml-kem",
            post(|state, body| generate_key(state, Algorithm::MlKem, body)).layer(
                middleware::from_fn_with_state("keys:generate", enforce_scope),
            ),
        )
        .route(
            "/v1/keys/ml-dsa",
            post(|state, body| generate_key(state, Algorithm::MlDsa, body)).layer(
                middleware::from_fn_with_state("keys:generate", enforce_scope),
            ),
        )
        .route(
            "/v1/keys",
            get(list_keys).layer(middleware::from_fn_with_state("keys:read", enforce_scope)),
        )
        .route(
            "/v1/keys/{id}",
            get(get_key).layer(middleware::from_fn_with_state("keys:read", enforce_scope)),
        )
        .layer(middleware::from_fn_with_state(auth, authenticate_request));

    Router::new()
        .merge(public)
        .merge(protected)
        .with_state(state)
        .layer(TraceLayer::new_for_http())
}

fn database_pool() -> AppResult<Option<PgPool>> {
    match std::env::var("DATABASE_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
    {
        Some(url) => {
            let pool = PgPool::connect_lazy(&url)
                .map_err(|err| AppError::Config(format!("invalid DATABASE_URL: {err}")))?;
            tracing::info!("using PostgreSQL persistence");
            Ok(Some(pool))
        }
        None => Ok(None),
    }
}

fn build_auth(pool: Option<PgPool>) -> AppResult<Arc<AuthService>> {
    let auth = match pool {
        Some(pool) => {
            let clients: Arc<dyn ClientStore> = if AuthConfig::from_env()?.dev_mode {
                Arc::new(DevClientStore::from_env()?)
            } else {
                Arc::new(PostgresClientStore::new(pool.clone()))
            };
            AuthService::from_env_with_stores(clients, Arc::new(PostgresRefreshStore::new(pool)))?
        }
        None => AuthService::from_env()?,
    };
    Ok(Arc::new(auth))
}

#[tokio::main]
async fn main() -> AppResult<()> {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,tower_http=debug".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let config = Config::from_env()?;
    let pool = database_pool()?;
    let auth = build_auth(pool.clone())?;
    let keys = Arc::new(KeyManagerService::from_env_with_pool(pool)?);
    let state = AppState { auth, keys };

    let listener = tokio::net::TcpListener::bind(config.bind_addr())
        .await
        .map_err(|err| {
            AppError::Internal(format!("failed to bind {}: {err}", config.bind_addr()))
        })?;

    tracing::info!(addr = %config.bind_addr(), "starting api");
    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|err| AppError::Internal(format!("server error: {err}")))?;

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }

    tracing::info!("shutdown signal received");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{
            Method, Request, StatusCode,
            header::{AUTHORIZATION, WWW_AUTHENTICATE},
        },
    };
    use pqc_auth::{
        AlgorithmParameters, AuthConfig, InMemoryRefreshStore, KeyAlgorithm, SigningKey,
    };
    use pqc_keymanager::{InMemoryKeyStore, SecretProtector};
    use tower::ServiceExt;

    fn test_state(scopes: Vec<&str>) -> AppState {
        AppState {
            auth: Arc::new(AuthService::new(
                AuthConfig::new_dev(),
                SigningKey::generate_ephemeral().unwrap(),
                DevClientStore::new(
                    "dev-client",
                    "dev-secret-value",
                    scopes.into_iter().map(str::to_owned).collect(),
                )
                .unwrap(),
                InMemoryRefreshStore::new(),
            )),
            keys: Arc::new(KeyManagerService::new(
                InMemoryKeyStore::new(),
                Some(SecretProtector::new(&[5u8; 32])),
                false,
            )),
        }
    }

    fn token_payload(secret: &str) -> serde_json::Value {
        serde_json::json!({
            "grant_type": "client_credentials",
            "client_id": "dev-client",
            "client_secret": secret,
        })
    }

    fn json_request(method: Method, uri: &str, body: serde_json::Value) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    fn bearer_request(method: Method, uri: &str, token: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    }

    async fn obtain_tokens(state: &AppState) -> TokenResponse {
        let response = router(state.clone())
            .oneshot(json_request(
                Method::POST,
                "/v1/auth/token",
                token_payload("dev-secret-value"),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    async fn post_key(
        state: &AppState,
        uri: &str,
        token: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let response = router(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(uri)
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn health_returns_ok() {
        let response = router(test_state(vec![]))
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let payload: HealthResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            payload,
            HealthResponse {
                status: "ok".to_owned(),
                service: "pqc-security-payment".to_owned(),
            }
        );
    }

    #[tokio::test]
    async fn token_endpoint_issues_verifiable_jwt() {
        let state = test_state(vec!["keys:read", "profile:read"]);
        let tokens = obtain_tokens(&state).await;

        assert_eq!(tokens.token_type, "Bearer");
        let claims = state.auth.verify_access(&tokens.access_token).unwrap();
        assert_eq!(claims.sub, "client:dev-client");
        assert!(claims.has_scope("profile:read"));
        assert_eq!(
            state.auth.jwk_set().keys[0].common.key_id.as_deref(),
            Some(state.auth.kid())
        );
    }

    #[tokio::test]
    async fn token_endpoint_rejects_bad_credentials_with_www_authenticate() {
        let response = router(test_state(vec!["profile:read"]))
            .oneshot(json_request(
                Method::POST,
                "/v1/auth/token",
                token_payload("wrong-secret"),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers().get(WWW_AUTHENTICATE).unwrap(), "Bearer");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "invalid_client");
    }

    #[tokio::test]
    async fn jwks_exposes_only_public_ed25519_key() {
        let state = test_state(vec![]);
        let response = router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/v1/auth/jwks")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let payload: JwkSet = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload.keys.len(), 1);
        let jwk = &payload.keys[0];
        assert_eq!(jwk.common.key_algorithm, Some(KeyAlgorithm::EdDSA));
        assert_eq!(jwk.common.key_id.as_deref(), Some(state.auth.kid()));
        assert!(matches!(
            jwk.algorithm,
            AlgorithmParameters::OctetKeyPair(_)
        ));
        assert!(!body.windows(2).any(|pair| pair == b"\"d\""));
    }

    #[tokio::test]
    async fn protected_route_requires_valid_token_and_scope() {
        let state = test_state(vec!["keys:read", "profile:read"]);
        let response = router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/v1/auth/me")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let tokens = obtain_tokens(&state).await;
        let response = router(state.clone())
            .oneshot(bearer_request(
                Method::GET,
                "/v1/auth/me",
                &tokens.access_token,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let me: MeResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(me.sub, "client:dev-client");
        assert!(me.scope.contains("profile:read"));

        let restricted = test_state(vec!["keys:read"]);
        let restricted_tokens = obtain_tokens(&restricted).await;
        let response = router(restricted)
            .oneshot(bearer_request(
                Method::GET,
                "/v1/auth/me",
                &restricted_tokens.access_token,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn refresh_endpoint_rotates_and_rejects_replay() {
        let state = test_state(vec!["profile:read"]);
        let first = obtain_tokens(&state).await;
        let response = router(state.clone())
            .oneshot(json_request(
                Method::POST,
                "/v1/auth/refresh",
                serde_json::json!({ "refresh_token": first.refresh_token }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let second: TokenResponse = serde_json::from_slice(&body).unwrap();
        assert_ne!(second.refresh_token, first.refresh_token);

        let replay = router(state)
            .oneshot(json_request(
                Method::POST,
                "/v1/auth/refresh",
                serde_json::json!({ "refresh_token": first.refresh_token }),
            ))
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn tampered_token_is_rejected() {
        let state = test_state(vec!["profile:read"]);
        let mut tokens = obtain_tokens(&state).await;
        tokens.access_token.push('x');
        let response = router(state)
            .oneshot(bearer_request(
                Method::GET,
                "/v1/auth/me",
                &tokens.access_token,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn algorithms_endpoint_is_public() {
        let response = router(test_state(vec![]))
            .oneshot(
                Request::builder()
                    .uri("/v1/algorithms")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let algorithms: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let algorithms = algorithms.as_array().unwrap();
        assert_eq!(algorithms.len(), 2);
        assert_eq!(algorithms[0]["default"], "ML-KEM-768");
        assert_eq!(algorithms[1]["default"], "ML-DSA-65");
    }

    #[tokio::test]
    async fn key_generation_requires_scope_and_hides_secrets_by_default() {
        let state = test_state(vec!["keys:read", "keys:generate"]);
        let tokens = obtain_tokens(&state).await;

        let response = router(state.clone())
            .oneshot(json_request(
                Method::POST,
                "/v1/keys/ml-kem",
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let (status, created) = post_key(
            &state,
            "/v1/keys/ml-kem",
            &tokens.access_token,
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(created["algorithm"], "ml-kem");
        assert_eq!(created["parameter_set"], "ML-KEM-768");
        assert!(created.get("secret_base64").is_none());

        // Secret export must be rejected when server-side dev opt-in is disabled.
        let (status, error) = post_key(
            &state,
            "/v1/keys/ml-dsa",
            &tokens.access_token,
            serde_json::json!({ "export_secret": true }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error["error"], "secret_export_disabled");

        let id = created["id"].as_str().unwrap();
        let response = router(state.clone())
            .oneshot(bearer_request(
                Method::GET,
                &format!("/v1/keys/{id}"),
                &tokens.access_token,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let fetched: KeyResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(fetched.id, id);
        assert!(fetched.secret_base64.is_none());

        let response = router(state.clone())
            .oneshot(bearer_request(
                Method::GET,
                "/v1/keys?limit=10&offset=0",
                &tokens.access_token,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let list: KeyListResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(list.total, 1);
        assert_eq!(list.items.len(), 1);
        assert_eq!(list.items[0].id, id);
    }

    #[tokio::test]
    async fn key_routes_enforce_scopes_and_validate_inputs() {
        let state = test_state(vec!["keys:read"]);
        let tokens = obtain_tokens(&state).await;

        let (status, _) = post_key(
            &state,
            "/v1/keys/ml-kem",
            &tokens.access_token,
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let response = router(state.clone())
            .oneshot(bearer_request(
                Method::GET,
                "/v1/keys/not-a-uuid",
                &tokens.access_token,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let response = router(state.clone())
            .oneshot(bearer_request(
                Method::GET,
                "/v1/keys?limit=101",
                &tokens.access_token,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let response = router(state)
            .oneshot(bearer_request(
                Method::GET,
                "/v1/keys/unknown-export?export_secret=maybe",
                "unused",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
