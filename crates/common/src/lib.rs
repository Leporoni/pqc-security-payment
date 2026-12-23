//! Shared types and errors for the `pqc-security-payment` workspace.

use serde::{Deserialize, Serialize};

/// Application error type shared across crates.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("invalid configuration: {0}")]
    Config(String),

    #[error("internal error: {0}")]
    Internal(String),
}

/// Convenience result alias for application code.
pub type AppResult<T> = Result<T, AppError>;

/// Runtime configuration loaded from environment variables.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Config {
    pub api_host: String,
    pub api_port: u16,
}

impl Config {
    /// Loads configuration from environment, falling back to local dev defaults.
    pub fn from_env() -> AppResult<Self> {
        let api_host = std::env::var("API_HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
        let api_port = std::env::var("API_PORT")
            .unwrap_or_else(|_| "8080".to_owned())
            .parse::<u16>()
            .map_err(|err| AppError::Config(format!("invalid API_PORT: {err}")))?;

        Ok(Self { api_host, api_port })
    }

    /// Socket address for the HTTP server.
    pub fn bind_addr(&self) -> String {
        format!("{}:{}", self.api_host, self.api_port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_bind_addr_uses_host_and_port() {
        let cfg = Config {
            api_host: "127.0.0.1".to_owned(),
            api_port: 8080,
        };
        assert_eq!(cfg.bind_addr(), "127.0.0.1:8080");
    }
}
