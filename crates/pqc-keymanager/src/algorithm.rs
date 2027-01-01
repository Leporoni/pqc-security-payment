//! Supported PQC algorithms and parameter sets (FIPS 203 / FIPS 204).

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

use crate::error::KeyManagerError;

/// PQC algorithm family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Algorithm {
    MlKem,
    MlDsa,
}

impl Algorithm {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlKem => "ml-kem",
            Self::MlDsa => "ml-dsa",
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Algorithm {
    type Err = KeyManagerError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "ml-kem" => Ok(Self::MlKem),
            "ml-dsa" => Ok(Self::MlDsa),
            other => Err(KeyManagerError::InvalidParameterSet(other.to_owned())),
        }
    }
}

/// Concrete NIST parameter set for either ML-KEM or ML-DSA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ParameterSet {
    MlKem512,
    MlKem768,
    MlKem1024,
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl ParameterSet {
    /// Default parameter set for an algorithm (ML-KEM-768 / ML-DSA-65).
    #[must_use]
    pub const fn default_for(algorithm: Algorithm) -> Self {
        match algorithm {
            Algorithm::MlKem => Self::MlKem768,
            Algorithm::MlDsa => Self::MlDsa65,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    #[must_use]
    pub const fn algorithm(self) -> Algorithm {
        match self {
            Self::MlKem512 | Self::MlKem768 | Self::MlKem1024 => Algorithm::MlKem,
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => Algorithm::MlDsa,
        }
    }

    /// Encoded public key size in bytes (FIPS 203 / FIPS 204).
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlKem512 => 800,
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// Compact secret seed size in bytes.
    #[must_use]
    pub const fn secret_seed_len(self) -> usize {
        match self {
            Self::MlKem512 | Self::MlKem768 | Self::MlKem1024 => 64,
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => 32,
        }
    }

    /// Parses a parameter set and ensures it belongs to the requested algorithm.
    pub fn parse_for(algorithm: Algorithm, value: &str) -> Result<Self, KeyManagerError> {
        let params = Self::from_str(value)?;
        if params.algorithm() == algorithm {
            Ok(params)
        } else {
            Err(KeyManagerError::InvalidParameterSet(value.to_owned()))
        }
    }
}

impl fmt::Display for ParameterSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ParameterSet {
    type Err = KeyManagerError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "ML-KEM-512" => Ok(Self::MlKem512),
            "ML-KEM-768" => Ok(Self::MlKem768),
            "ML-KEM-1024" => Ok(Self::MlKem1024),
            "ML-DSA-44" => Ok(Self::MlDsa44),
            "ML-DSA-65" => Ok(Self::MlDsa65),
            "ML-DSA-87" => Ok(Self::MlDsa87),
            other => Err(KeyManagerError::InvalidParameterSet(other.to_owned())),
        }
    }
}

/// Public description of a supported algorithm, returned by `/v1/algorithms`.
#[derive(Debug, Clone, Serialize)]
pub struct AlgorithmInfo {
    pub name: &'static str,
    pub parameter_sets: &'static [&'static str],
    pub default: &'static str,
}

#[must_use]
pub fn supported_algorithms() -> Vec<AlgorithmInfo> {
    vec![
        AlgorithmInfo {
            name: Algorithm::MlKem.as_str(),
            parameter_sets: &["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"],
            default: ParameterSet::MlKem768.as_str(),
        },
        AlgorithmInfo {
            name: Algorithm::MlDsa.as_str(),
            parameter_sets: &["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
            default: ParameterSet::MlDsa65.as_str(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_plan() {
        assert_eq!(
            ParameterSet::default_for(Algorithm::MlKem),
            ParameterSet::MlKem768
        );
        assert_eq!(
            ParameterSet::default_for(Algorithm::MlDsa),
            ParameterSet::MlDsa65
        );
    }

    #[test]
    fn parse_for_rejects_mismatched_algorithm() {
        assert!(ParameterSet::parse_for(Algorithm::MlDsa, "ML-KEM-768").is_err());
        assert_eq!(
            ParameterSet::parse_for(Algorithm::MlKem, "ML-KEM-768").unwrap(),
            ParameterSet::MlKem768
        );
        assert!(ParameterSet::parse_for(Algorithm::MlKem, "ML-KEM-999").is_err());
    }

    #[test]
    fn public_key_lengths_match_fips() {
        assert_eq!(ParameterSet::MlKem768.public_key_len(), 1184);
        assert_eq!(ParameterSet::MlDsa65.public_key_len(), 1952);
        assert_eq!(ParameterSet::MlKem768.secret_seed_len(), 64);
        assert_eq!(ParameterSet::MlDsa65.secret_seed_len(), 32);
    }
}
