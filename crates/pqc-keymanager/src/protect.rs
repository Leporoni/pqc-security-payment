//! Envelope encryption for secret key seeds before HSM integration.
//!
//! A 32-byte KEK from `PQC_KEK_BASE64` (standard base64) protects each secret
//! with AES-256-GCM using a fresh 12-byte nonce and key-bound AAD. This is an
//! MVP for local/learning environments; production key custody belongs in an HSM.

use aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rand::fill;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    algorithm::{Algorithm, ParameterSet},
    error::KeyManagerError,
};

const KEK_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// Encrypts and decrypts secret key seeds with an in-memory KEK.
pub struct SecretProtector {
    kek: Zeroizing<[u8; KEK_LEN]>,
}

impl SecretProtector {
    /// Creates a protector from a 32-byte AES-256 KEK.
    #[must_use]
    pub fn new(kek: &[u8; KEK_LEN]) -> Self {
        Self {
            kek: Zeroizing::new(*kek),
        }
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(&self.kek[..]).expect("32 bytes is a valid AES-256-GCM key")
    }

    /// Loads the KEK from `PQC_KEK_BASE64`. Returns `None` when unset.
    ///
    /// # Errors
    /// Returns `Config` if the variable is set but is not base64 of exactly 32 bytes.
    pub fn from_env() -> Result<Option<Self>, KeyManagerError> {
        let Some(encoded) = std::env::var("PQC_KEK_BASE64")
            .ok()
            .filter(|value| !value.trim().is_empty())
        else {
            return Ok(None);
        };

        let bytes = STANDARD.decode(encoded.trim()).map_err(|_| {
            KeyManagerError::Config("PQC_KEK_BASE64 is not valid base64".to_owned())
        })?;
        let kek: [u8; KEK_LEN] = bytes.try_into().map_err(|_| {
            KeyManagerError::Config("PQC_KEK_BASE64 must decode to 32 bytes".to_owned())
        })?;
        Ok(Some(Self::new(&kek)))
    }

    /// Encrypts `plaintext`, returning `nonce || ciphertext || tag`.
    pub fn encrypt(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, KeyManagerError> {
        let mut nonce = [0u8; NONCE_LEN];
        fill(&mut nonce);
        let ciphertext = self
            .cipher()
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| KeyManagerError::Crypto("secret encryption failed".to_owned()))?;

        let mut sealed = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&ciphertext);
        Ok(sealed)
    }

    /// Decrypts `nonce || ciphertext || tag` and returns the zeroizing secret seed.
    pub fn decrypt(
        &self,
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyManagerError> {
        if sealed.len() < NONCE_LEN + TAG_LEN {
            return Err(KeyManagerError::Crypto(
                "invalid sealed secret length".to_owned(),
            ));
        }
        let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
        let plaintext = self
            .cipher()
            .decrypt(
                &Nonce::try_from(nonce)
                    .map_err(|_| KeyManagerError::Crypto("invalid nonce".to_owned()))?,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| KeyManagerError::Crypto("secret decryption failed".to_owned()))?;
        Ok(Zeroizing::new(plaintext))
    }

    /// Reference to the KEK (only for tests verifying memory hygiene).
    #[cfg(test)]
    #[must_use]
    pub fn kek(&self) -> &[u8; KEK_LEN] {
        &self.kek
    }
}

/// Builds AAD binding a sealed secret to its key identity and algorithm.
#[must_use]
pub fn aad_for(id: Uuid, algorithm: Algorithm, parameter_set: ParameterSet) -> Vec<u8> {
    format!("{id}|{}|{}", algorithm.as_str(), parameter_set.as_str()).into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn protector() -> SecretProtector {
        SecretProtector::new(&[7u8; KEK_LEN])
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let protector = protector();
        let id = Uuid::new_v4();
        let aad = aad_for(id, Algorithm::MlKem, ParameterSet::MlKem768);
        let seed = vec![0x42u8; 64];

        let sealed = protector.encrypt(&aad, &seed).unwrap();
        assert_ne!(sealed, seed);
        assert_eq!(protector.decrypt(&aad, &sealed).unwrap().as_slice(), seed);
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let protector = protector();
        let aad = aad_for(Uuid::new_v4(), Algorithm::MlDsa, ParameterSet::MlDsa65);
        let mut sealed = protector.encrypt(&aad, &[1u8; 32]).unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 0x01;
        assert!(protector.decrypt(&aad, &sealed).is_err());
    }

    #[test]
    fn aad_mismatch_is_rejected() {
        let protector = protector();
        let id = Uuid::new_v4();
        let sealed = protector
            .encrypt(
                &aad_for(id, Algorithm::MlKem, ParameterSet::MlKem768),
                &[9u8; 64],
            )
            .unwrap();
        assert!(
            protector
                .decrypt(
                    &aad_for(id, Algorithm::MlDsa, ParameterSet::MlDsa65),
                    &sealed
                )
                .is_err()
        );
    }
}
