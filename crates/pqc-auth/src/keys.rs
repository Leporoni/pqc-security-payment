//! Ed25519 JWT signing key and public JWK (RFC 7517 / RFC 7638).
//!
//! EdDSA is used for the MVP. The design keeps signing behind this type so a
//! future ML-DSA or HSM-backed signer (via `pqc-broker`) can be swapped in
//! without changing the API contract.

use base64::{Engine, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey,
    jwk::{
        CommonParameters, EllipticCurve, Jwk, JwkSet, KeyAlgorithm, OctetKeyPairParameters,
        OctetKeyPairType, PublicKeyUse,
    },
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};
use std::fmt;

use crate::{config::AuthConfig, error::AuthError};

/// Ed25519 key pair used to sign and verify access tokens.
///
/// The private key is never exposed, serialized or logged.
pub struct SigningKey {
    encoding: EncodingKey,
    decoding: DecodingKey,
    kid: String,
    jwk: Jwk,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("algorithm", &"EdDSA")
            .field("kid", &self.kid)
            .field("private_key", &"[redacted]")
            .finish()
    }
}

impl SigningKey {
    /// Loads the signing key from the environment.
    ///
    /// - `AUTH_DEV_MODE=true`: generates an ephemeral in-memory Ed25519 key (dev only).
    /// - Otherwise: requires `AUTH_SIGNING_KEY_PKCS8_BASE64` (standard base64 of a
    ///   PKCS#8 DER Ed25519 private key). In production this key should eventually
    ///   live in the HSM and be accessed through `pqc-broker`.
    pub fn from_env(config: &AuthConfig) -> Result<Self, AuthError> {
        if config.dev_mode {
            tracing::warn!(
                "AUTH_DEV_MODE is enabled: using an ephemeral JWT signing key and dev client credentials"
            );
            return Self::generate_ephemeral();
        }

        let encoded = std::env::var("AUTH_SIGNING_KEY_PKCS8_BASE64").map_err(|_| {
            AuthError::Config(
                "AUTH_SIGNING_KEY_PKCS8_BASE64 is required when AUTH_DEV_MODE is not enabled"
                    .to_owned(),
            )
        })?;
        let der = STANDARD.decode(encoded.trim()).map_err(|_| {
            AuthError::Config("AUTH_SIGNING_KEY_PKCS8_BASE64 must be standard base64".to_owned())
        })?;
        Self::from_pkcs8_der(&der)
    }

    /// Generates an ephemeral Ed25519 key pair. Intended for local development and tests.
    pub fn generate_ephemeral() -> Result<Self, AuthError> {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| AuthError::Internal("failed to generate Ed25519 key pair".to_owned()))?;
        Self::from_pkcs8_der(pkcs8.as_ref())
    }

    /// Imports a PKCS#8 DER-encoded Ed25519 private key (48 bytes, RFC 8410 v1).
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, AuthError> {
        let pair = Ed25519KeyPair::from_pkcs8(der)
            .map_err(|_| AuthError::Config("invalid PKCS#8 Ed25519 private key".to_owned()))?;
        let public = pair.public_key().as_ref();
        let x = URL_SAFE_NO_PAD.encode(public);
        let kid = compute_thumbprint(&x);
        let jwk = Jwk {
            common: CommonParameters {
                public_key_use: Some(PublicKeyUse::Signature),
                key_algorithm: Some(KeyAlgorithm::EdDSA),
                key_id: Some(kid.clone()),
                ..Default::default()
            },
            algorithm: jsonwebtoken::jwk::AlgorithmParameters::OctetKeyPair(
                OctetKeyPairParameters {
                    key_type: OctetKeyPairType::OctetKeyPair,
                    curve: EllipticCurve::Ed25519,
                    x: x.clone(),
                },
            ),
        };

        Ok(Self {
            encoding: EncodingKey::from_ed_der(der),
            decoding: DecodingKey::from_ed_der(public),
            kid,
            jwk,
        })
    }

    /// Key ID derived from the RFC 7638 JWK thumbprint (SHA-256, base64url).
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Signing key used by `jsonwebtoken::encode`.
    #[must_use]
    pub(crate) fn encoding_key(&self) -> &EncodingKey {
        &self.encoding
    }

    /// Verification key used by `jsonwebtoken::decode`.
    #[must_use]
    pub(crate) fn decoding_key(&self) -> &DecodingKey {
        &self.decoding
    }

    /// Public JWK set published at `/v1/auth/jwks`.
    #[must_use]
    pub fn jwk_set(&self) -> JwkSet {
        JwkSet {
            keys: vec![self.jwk.clone()],
        }
    }
}

/// RFC 7638 canonical representation for an OKP Ed25519 public JWK,
/// hashed with SHA-256 and encoded as base64url without padding.
fn compute_thumbprint(x: &str) -> String {
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// JWT signing algorithm pinned by this crate.
#[must_use]
pub fn algorithm() -> Algorithm {
    Algorithm::EdDSA
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::jwk::AlgorithmParameters;

    #[test]
    fn jwk_contains_only_public_material_and_stable_kid() {
        let key = SigningKey::generate_ephemeral().unwrap();
        let jwk = &key.jwk_set().keys[0];
        assert_eq!(jwk.common.key_id.as_deref(), Some(key.kid()));
        assert_eq!(jwk.common.key_algorithm, Some(KeyAlgorithm::EdDSA));
        assert_eq!(jwk.common.public_key_use, Some(PublicKeyUse::Signature));
        match &jwk.algorithm {
            AlgorithmParameters::OctetKeyPair(params) => {
                let public = URL_SAFE_NO_PAD.decode(&params.x).unwrap();
                assert_eq!(public.len(), 32);
                assert_eq!(key.kid(), &compute_thumbprint(&params.x));
            }
            other => panic!("unexpected JWK parameters: {other:?}"),
        }
    }

    #[test]
    fn rejects_invalid_pkcs8() {
        assert!(SigningKey::from_pkcs8_der(&[0u8; 12]).is_err());
    }
}
