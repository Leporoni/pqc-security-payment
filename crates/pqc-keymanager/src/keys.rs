//! Pure-Rust PQC keypair generation (FIPS 203 / FIPS 204).
//!
//! Secret material is represented as compact seeds and wrapped in `Zeroizing`
//! so it is cleared from memory on drop. It is never logged or formatted.

use std::fmt;

use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, SigningKey};
use ml_kem::{MlKem512, MlKem768, MlKem1024, kem::Kem};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    algorithm::{Algorithm, ParameterSet},
    error::KeyManagerError,
};

/// Generated keypair: encoded public key and compact secret seed.
pub struct GeneratedKeyPair {
    pub public_key: Vec<u8>,
    pub secret_seed: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for GeneratedKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedKeyPair")
            .field("public_key_len", &self.public_key.len())
            .field("secret_seed", &"[redacted]")
            .finish()
    }
}

/// Generates a keypair for the given algorithm and parameter set.
pub fn generate(
    algorithm: Algorithm,
    parameter_set: ParameterSet,
) -> Result<GeneratedKeyPair, KeyManagerError> {
    if parameter_set.algorithm() != algorithm {
        return Err(KeyManagerError::InvalidParameterSet(
            parameter_set.as_str().to_owned(),
        ));
    }

    let pair = match parameter_set {
        ParameterSet::MlKem512 => generate_kem::<MlKem512>(),
        ParameterSet::MlKem768 => generate_kem::<MlKem768>(),
        ParameterSet::MlKem1024 => generate_kem::<MlKem1024>(),
        ParameterSet::MlDsa44 => generate_dsa::<MlDsa44>(),
        ParameterSet::MlDsa65 => generate_dsa::<MlDsa65>(),
        ParameterSet::MlDsa87 => generate_dsa::<MlDsa87>(),
    };

    debug_assert_eq!(pair.public_key.len(), parameter_set.public_key_len());
    debug_assert_eq!(pair.secret_seed.len(), parameter_set.secret_seed_len());
    Ok(pair)
}

fn generate_kem<
    P: Kem<DecapsulationKey: ml_kem::kem::KeyExport, EncapsulationKey: ml_kem::kem::KeyExport>,
>() -> GeneratedKeyPair {
    let (dk, ek) = P::generate_keypair();
    GeneratedKeyPair {
        public_key: ml_kem::kem::KeyExport::to_bytes(&ek).to_vec(),
        secret_seed: Zeroizing::new(ml_kem::kem::KeyExport::to_bytes(&dk).to_vec()),
    }
}

fn generate_dsa<P: ml_dsa::MlDsaParams>() -> GeneratedKeyPair
where
    SigningKey<P>: ml_dsa::Generate + ml_dsa::KeyExport + ml_dsa::Keypair,
    <SigningKey<P> as ml_dsa::Keypair>::VerifyingKey: ml_dsa::KeyExport,
{
    let sk = <SigningKey<P> as ml_dsa::Generate>::generate();
    let vk = ml_dsa::Keypair::verifying_key(&sk);
    GeneratedKeyPair {
        public_key: ml_dsa::KeyExport::to_bytes(&vk).to_vec(),
        secret_seed: Zeroizing::new(ml_dsa::KeyExport::to_bytes(&sk).to_vec()),
    }
}

/// SHA-256 fingerprint (lowercase hex) of an encoded public key.
#[must_use]
pub fn fingerprint(public_key: &[u8]) -> String {
    hex::encode(Sha256::digest(public_key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{KeyInit as DsaKeyInit, Signer, Verifier};
    use ml_kem::{Decapsulate, Encapsulate, FromSeed, TryKeyInit};

    #[test]
    fn generates_all_parameter_sets_with_expected_sizes() {
        for algorithm in [Algorithm::MlKem, Algorithm::MlDsa] {
            let sets: &[ParameterSet] = match algorithm {
                Algorithm::MlKem => &[
                    ParameterSet::MlKem512,
                    ParameterSet::MlKem768,
                    ParameterSet::MlKem1024,
                ],
                Algorithm::MlDsa => &[
                    ParameterSet::MlDsa44,
                    ParameterSet::MlDsa65,
                    ParameterSet::MlDsa87,
                ],
            };
            for &params in sets {
                let pair = generate(algorithm, params).unwrap();
                assert_eq!(pair.public_key.len(), params.public_key_len());
                assert_eq!(pair.secret_seed.len(), params.secret_seed_len());
                assert_eq!(fingerprint(&pair.public_key).len(), 64);
            }
        }
    }

    #[test]
    fn generated_keys_are_unique_and_fingerprint_is_stable() {
        let a = generate(Algorithm::MlKem, ParameterSet::MlKem768).unwrap();
        let b = generate(Algorithm::MlKem, ParameterSet::MlKem768).unwrap();
        assert_ne!(a.public_key, b.public_key);
        assert_ne!(fingerprint(&a.public_key), fingerprint(&b.public_key));
        assert_eq!(fingerprint(&a.public_key), fingerprint(&a.public_key));
    }

    #[test]
    fn debug_output_redacts_secret_seed() {
        let pair = generate(Algorithm::MlDsa, ParameterSet::MlDsa65).unwrap();
        let text = format!("{pair:?}");
        assert!(text.contains("[redacted]"));
        assert!(!text.contains("secret_seed: ["));
    }

    #[test]
    fn ml_kem_seed_roundtrip_encapsulates_and_decapsulates() {
        let pair = generate(Algorithm::MlKem, ParameterSet::MlKem768).unwrap();
        let seed = ml_kem::Seed::try_from(pair.secret_seed.as_slice()).unwrap();
        let (dk, _) = MlKem768::from_seed(&seed);
        let ek = <MlKem768 as Kem>::EncapsulationKey::new_from_slice(&pair.public_key).unwrap();

        let (ct, shared) = ek.encapsulate();
        assert_eq!(dk.decapsulate(&ct), shared);
    }

    #[test]
    fn ml_dsa_seed_roundtrip_signs_and_verifies() {
        let pair = generate(Algorithm::MlDsa, ParameterSet::MlDsa65).unwrap();
        let sk = SigningKey::<MlDsa65>::new_from_slice(&pair.secret_seed).unwrap();
        let vk = ml_dsa::VerifyingKey::<MlDsa65>::new_from_slice(&pair.public_key).unwrap();

        let message = b"pqc keymanager roundtrip";
        let signature = sk.sign(message);
        vk.verify(message, &signature).unwrap();
    }
}
