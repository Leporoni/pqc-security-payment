//! Runtime configuration for authentication.
//!
//! Secure by default: signing keys and client credentials must be supplied
//! explicitly. Local development requires an explicit `AUTH_DEV_MODE=true` opt-in.

use crate::error::AuthError;

const DEFAULT_ISSUER: &str = "pqc-security-payment";
const DEFAULT_AUDIENCE: &str = "pqc-security-payment-api";
const DEFAULT_ACCESS_TTL_SECS: u64 = 900; // 15 minutes
const DEFAULT_REFRESH_TTL_SECS: u64 = 604_800; // 7 days

/// JWT and credential settings loaded from the environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthConfig {
    pub issuer: String,
    pub audience: String,
    pub access_ttl_secs: u64,
    pub refresh_ttl_secs: u64,
    pub dev_mode: bool,
}

impl AuthConfig {
    /// Loads configuration from the environment, rejecting insecure misconfiguration.
    pub fn from_env() -> Result<Self, AuthError> {
        let dev_mode = env_flag("AUTH_DEV_MODE")?;
        let issuer = env_or("AUTH_ISSUER", DEFAULT_ISSUER);
        let audience = env_or("AUTH_AUDIENCE", DEFAULT_AUDIENCE);
        let access_ttl_secs = env_u64("AUTH_ACCESS_TTL_SECS", DEFAULT_ACCESS_TTL_SECS)?;
        let refresh_ttl_secs = env_u64("AUTH_REFRESH_TTL_SECS", DEFAULT_REFRESH_TTL_SECS)?;

        if access_ttl_secs == 0 || refresh_ttl_secs == 0 {
            return Err(AuthError::Config(
                "token TTLs must be greater than zero".to_owned(),
            ));
        }
        if refresh_ttl_secs <= access_ttl_secs {
            return Err(AuthError::Config(
                "refresh TTL must be greater than access TTL".to_owned(),
            ));
        }

        Ok(Self {
            issuer,
            audience,
            access_ttl_secs,
            refresh_ttl_secs,
            dev_mode,
        })
    }

    /// Configuration for unit and integration tests (explicit dev opt-in).
    #[must_use]
    pub fn new_dev() -> Self {
        Self {
            issuer: DEFAULT_ISSUER.to_owned(),
            audience: DEFAULT_AUDIENCE.to_owned(),
            access_ttl_secs: DEFAULT_ACCESS_TTL_SECS,
            refresh_ttl_secs: DEFAULT_REFRESH_TTL_SECS,
            dev_mode: true,
        }
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| default.to_owned())
}

fn env_flag(key: &str) -> Result<bool, AuthError> {
    match std::env::var(key).ok().as_deref() {
        None | Some("") | Some("false") | Some("0") => Ok(false),
        Some("true") | Some("1") => Ok(true),
        Some(_) => Err(AuthError::Config(format!("{key} must be true or false"))),
    }
}

fn env_u64(key: &str, default: u64) -> Result<u64, AuthError> {
    match std::env::var(key).ok().as_deref() {
        None | Some("") => Ok(default),
        Some(value) => value
            .parse::<u64>()
            .map_err(|_| AuthError::Config(format!("{key} must be a positive integer"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_config_is_valid() {
        let cfg = AuthConfig::new_dev();
        assert!(cfg.dev_mode);
        assert!(cfg.refresh_ttl_secs > cfg.access_ttl_secs);
    }
}
