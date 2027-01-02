//! Local PKCS#11 development harness backed by SoftHSMv2 + OpenSSL 3.5.
//!
//! This crate speaks **real PKCS#11 / Cryptoki** (v3.2) — it is not a fake HSM
//! protocol. It is intended only for local development and automated tests;
//! production traffic must go through `pqc-broker` against a Luna HSM.
//!
//! # Security policy (mirrors `00-plano-inicial.md` §7.1)
//!
//! - Private keys are generated with `CKA_PRIVATE`, `CKA_SENSITIVE` and
//!   `CKA_EXTRACTABLE = false`; `CKA_VALUE` / `CKA_SEED` are never read.
//! - Logs contain only mechanism names, object handles, labels, SPKI length and
//!   PKCS#11 return codes (`CKR_*`). Never secret key material or PINs.
//! - The PIN is accepted from the environment for development only; in
//!   production, credentials come from a Luna partition / secret manager.

use std::{fmt, path::PathBuf};

use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Function, Pkcs11},
    mechanism::{
        Mechanism,
        dsa::{HedgeType, SignAdditionalContext},
    },
    object::{
        Attribute, AttributeType, KeyType, MlDsaParameterSetType, MlKemParameterSetType,
        ObjectClass, ObjectHandle, ParameterSetType,
    },
    session::{Session, UserType},
    slot::Slot,
    types::AuthPin,
};
use thiserror::Error;
use tracing::{debug, info};

/// DER-encoded OID `2.16.840.1.101.3.4.4.2` (`id-ml-kem-768`).
pub const ML_KEM_768_OID_DER: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02,
];
/// DER-encoded OID `2.16.840.1.101.3.4.3.18` (`id-ML-DSA-65`).
pub const ML_DSA_65_OID_DER: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
];

#[derive(Debug, Error)]
pub enum HarnessError {
    #[error("PKCS#11 error: {0}")]
    Pkcs11(#[from] cryptoki::error::Error),
    #[error("missing environment variable: {0}")]
    MissingEnv(&'static str),
    #[error("PKCS#11 token with label '{0}' not found")]
    SlotNotFound(String),
    #[error("unexpected attribute type returned for '{0}'")]
    UnexpectedAttribute(&'static str),
    #[error("private key violates non-exportable/sensitive policy")]
    SecretKeyPolicy,
    #[error("unsupported PKCS#11 function: {0}")]
    UnsupportedFunction(Function),
    #[error("subject public key info does not contain the expected algorithm OID")]
    UnexpectedSpkiOid,
    #[error("parameter set mismatch for '{0}'")]
    ParameterSetMismatch(&'static str),
}

/// Connection settings for the local SoftHSMv2 token.
#[derive(Clone, PartialEq, Eq)]
pub struct DevHarnessConfig {
    pub module_path: PathBuf,
    pub slot_label: String,
    pub user_pin: String,
}

impl fmt::Debug for DevHarnessConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevHarnessConfig")
            .field("module_path", &self.module_path)
            .field("slot_label", &self.slot_label)
            .field("user_pin", &"<redacted>")
            .finish()
    }
}

impl DevHarnessConfig {
    /// Reads `PKCS11_MODULE_PATH`, `PKCS11_SLOT_LABEL` and `PKCS11_USER_PIN`.
    pub fn from_env() -> Result<Self, HarnessError> {
        let module_path = required_env("PKCS11_MODULE_PATH")?.into();
        let slot_label = required_env("PKCS11_SLOT_LABEL")?;
        let user_pin = required_env("PKCS11_USER_PIN")?;
        Ok(Self {
            module_path,
            slot_label,
            user_pin,
        })
    }
}

fn required_env(name: &'static str) -> Result<String, HarnessError> {
    let value = std::env::var(name).map_err(|_| HarnessError::MissingEnv(name))?;
    if value.trim().is_empty() {
        return Err(HarnessError::MissingEnv(name));
    }
    Ok(value)
}

/// Public handles and non-secret metadata of a generated PQC key pair.
#[derive(Clone, PartialEq, Eq)]
pub struct GeneratedKeyPair {
    pub public: ObjectHandle,
    pub private: ObjectHandle,
    pub mechanism: &'static str,
    pub parameter_set: &'static str,
    /// DER SubjectPublicKeyInfo (public material only).
    pub public_key_info: Vec<u8>,
    pub spki_oid_verified: bool,
}

impl fmt::Debug for GeneratedKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedKeyPair")
            .field("public", &format_args!("{:08X}", self.public))
            .field("private", &format_args!("{:08X}", self.private))
            .field("mechanism", &self.mechanism)
            .field("parameter_set", &self.parameter_set)
            .field("public_key_info_len", &self.public_key_info.len())
            .field("spki_oid_verified", &self.spki_oid_verified)
            .finish()
    }
}

/// An authenticated PKCS#11 RW session against the local dev token.
pub struct DevHarness {
    pkcs11: Pkcs11,
    slot: Slot,
    session: Session,
    slot_label: String,
}

impl DevHarness {
    /// Loads the PKCS#11 module, initializes Cryptoki, selects the token by
    /// label, opens an RW session and logs in as `CKU_USER`.
    pub fn connect(config: &DevHarnessConfig) -> Result<Self, HarnessError> {
        debug!(module = %config.module_path.display(), "loading PKCS#11 module");
        let pkcs11 = Pkcs11::new(&config.module_path)?;
        pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;
        info!(cryptoki_version = ?pkcs11.get_library_info()?.cryptoki_version(), "PKCS#11 initialized");

        let slot = pkcs11
            .get_slots_with_token()?
            .into_iter()
            .find(|slot| {
                pkcs11
                    .get_token_info(*slot)
                    .is_ok_and(|info| info.label().trim() == config.slot_label)
            })
            .ok_or_else(|| HarnessError::SlotNotFound(config.slot_label.clone()))?;

        let session = pkcs11.open_rw_session(slot)?;
        // AuthPin wraps SecretString; the PIN is never logged or exposed via Debug.
        session.login(
            UserType::User,
            Some(&AuthPin::new(config.user_pin.clone().into())),
        )?;
        info!(slot_label = %config.slot_label, "logged in to PKCS#11 dev token");

        Ok(Self {
            pkcs11,
            slot,
            session,
            slot_label: config.slot_label.clone(),
        })
    }

    pub fn slot_label(&self) -> &str {
        &self.slot_label
    }

    pub fn is_fn_supported(&self, function: Function) -> bool {
        self.pkcs11.is_fn_supported(function)
    }

    /// Reports the PKCS#11 3.2 capabilities needed by the broker contract.
    pub fn capabilities(&self) -> Capabilities {
        Capabilities {
            encapsulate_key: self.is_fn_supported(Function::EncapsulateKey),
            decapsulate_key: self.is_fn_supported(Function::DecapsulateKey),
            sign: self.is_fn_supported(Function::Sign),
            verify: self.is_fn_supported(Function::Verify),
            verify_signature: self.is_fn_supported(Function::VerifySignature),
            generate_key_pair: self.is_fn_supported(Function::GenerateKeyPair),
        }
    }

    /// `C_GenerateKeyPair(CKM_ML_KEM_KEY_PAIR_GEN, CKP_ML_KEM_768)`.
    pub fn generate_ml_kem_768(&self, label: &str) -> Result<GeneratedKeyPair, HarnessError> {
        let label_bytes = label.as_bytes().to_vec();
        let pub_template = vec![
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::KeyType(KeyType::ML_KEM),
            Attribute::ParameterSet(MlKemParameterSetType::ML_KEM_768.into()),
            Attribute::Encapsulate(true),
            Attribute::Label(label_bytes.clone()),
        ];
        let priv_template = vec![
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::KeyType(KeyType::ML_KEM),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Decapsulate(true),
            Attribute::Label(label_bytes),
        ];

        let (public, private) = self.session.generate_key_pair(
            &Mechanism::MlKemKeyPairGen,
            &pub_template,
            &priv_template,
        )?;
        self.finalize_generated_key_pair(
            public,
            private,
            "CKM_ML_KEM_KEY_PAIR_GEN",
            "CKP_ML_KEM_768",
            "ML-KEM-768",
            ML_KEM_768_OID_DER,
            MlKemParameterSetType::ML_KEM_768.into(),
        )
    }

    /// `C_GenerateKeyPair(CKM_ML_DSA_KEY_PAIR_GEN, CKP_ML_DSA_65)`.
    pub fn generate_ml_dsa_65(&self, label: &str) -> Result<GeneratedKeyPair, HarnessError> {
        let label_bytes = label.as_bytes().to_vec();
        let pub_template = vec![
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::KeyType(KeyType::ML_DSA),
            Attribute::ParameterSet(MlDsaParameterSetType::ML_DSA_65.into()),
            Attribute::Verify(true),
            Attribute::Label(label_bytes.clone()),
        ];
        let priv_template = vec![
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::KeyType(KeyType::ML_DSA),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Sign(true),
            Attribute::Label(label_bytes),
        ];

        let (public, private) = self.session.generate_key_pair(
            &Mechanism::MlDsaKeyPairGen,
            &pub_template,
            &priv_template,
        )?;
        self.finalize_generated_key_pair(
            public,
            private,
            "CKM_ML_DSA_KEY_PAIR_GEN",
            "CKP_ML_DSA_65",
            "ML-DSA-65",
            ML_DSA_65_OID_DER,
            MlDsaParameterSetType::ML_DSA_65.into(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_generated_key_pair(
        &self,
        public: ObjectHandle,
        private: ObjectHandle,
        mechanism: &'static str,
        parameter_set: &'static str,
        algorithm: &'static str,
        oid_der: &[u8],
        expected_param: ParameterSetType,
    ) -> Result<GeneratedKeyPair, HarnessError> {
        self.assert_private_key_policy(private)?;
        self.assert_parameter_set(public, expected_param, algorithm)?;
        let spki = self.public_key_info(public, oid_der)?;
        let spki_oid_verified = spki.windows(oid_der.len()).any(|window| window == oid_der);
        if !spki_oid_verified {
            return Err(HarnessError::UnexpectedSpkiOid);
        }

        let result = GeneratedKeyPair {
            public,
            private,
            mechanism,
            parameter_set,
            public_key_info: spki,
            spki_oid_verified,
        };
        info!(?result, "C_GenerateKeyPair OK");
        Ok(result)
    }

    /// Reads only boolean policy attributes — never `CKA_VALUE` or `CKA_SEED`.
    pub fn assert_private_key_policy(&self, handle: ObjectHandle) -> Result<(), HarnessError> {
        let attrs = self.session.get_attributes(
            handle,
            &[
                AttributeType::Private,
                AttributeType::Sensitive,
                AttributeType::Extractable,
                AttributeType::Token,
            ],
        )?;
        let mut private = None;
        let mut sensitive = None;
        let mut extractable = None;
        let mut token = None;
        for attr in attrs {
            match attr {
                Attribute::Private(v) => private = Some(v),
                Attribute::Sensitive(v) => sensitive = Some(v),
                Attribute::Extractable(v) => extractable = Some(v),
                Attribute::Token(v) => token = Some(v),
                _ => return Err(HarnessError::UnexpectedAttribute("private key policy")),
            }
        }
        if private != Some(true)
            || sensitive != Some(true)
            || extractable != Some(false)
            || token != Some(true)
        {
            return Err(HarnessError::SecretKeyPolicy);
        }
        debug!(handle = %format_args!("{:08X}", handle), "private key policy verified");
        Ok(())
    }

    fn assert_parameter_set(
        &self,
        public: ObjectHandle,
        expected: ParameterSetType,
        algorithm: &'static str,
    ) -> Result<(), HarnessError> {
        let attrs = self
            .session
            .get_attributes(public, &[AttributeType::ParameterSet])?;
        match attrs.into_iter().next() {
            Some(Attribute::ParameterSet(actual)) if actual == expected => Ok(()),
            _ => Err(HarnessError::ParameterSetMismatch(algorithm)),
        }
    }

    /// Returns the public SPKI DER — public material only.
    ///
    /// Luna computes `CKA_PUBLIC_KEY_INFO` on key generation. SoftHSMv2 2.7
    /// accepts the attribute but leaves it empty (documented TODO in
    /// `P11Objects.cpp`), so we derive SPKI from the public key's `CKA_VALUE`
    /// (also public material) using the FIPS 203/204 OID. This keeps the
    /// `pqc-broker` contract identical across dev and production.
    pub fn public_key_info(
        &self,
        public: ObjectHandle,
        oid_der: &[u8],
    ) -> Result<Vec<u8>, HarnessError> {
        let attrs = self
            .session
            .get_attributes(public, &[AttributeType::PublicKeyInfo])?;
        if let Some(Attribute::PublicKeyInfo(spki)) = attrs.into_iter().next()
            && !spki.is_empty()
        {
            debug!(
                len = spki.len(),
                "read CKA_PUBLIC_KEY_INFO (public material)"
            );
            return Ok(spki);
        }
        let attrs = self
            .session
            .get_attributes(public, &[AttributeType::Value])?;
        let key_bytes = match attrs.into_iter().next() {
            Some(Attribute::Value(bytes)) => bytes,
            _ => return Err(HarnessError::UnexpectedAttribute("public CKA_VALUE")),
        };
        debug!(
            public_key_len = key_bytes.len(),
            "deriving SPKI from public CKA_VALUE"
        );
        Ok(spki_der(oid_der, &key_bytes))
    }

    /// Optional end-to-end ML-KEM check: encapsulate + decapsulate and prove
    /// both derived AES handles are equivalent via AES-ECB without ever
    /// extracting secret key bytes.
    pub fn ml_kem_roundtrip(
        &self,
        pair: &GeneratedKeyPair,
    ) -> Result<MlKemRoundtrip, HarnessError> {
        if !self.is_fn_supported(Function::EncapsulateKey)
            || !self.is_fn_supported(Function::DecapsulateKey)
        {
            return Err(HarnessError::UnsupportedFunction(Function::EncapsulateKey));
        }
        let secret_template = vec![
            Attribute::Token(false),
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(KeyType::AES),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Encrypt(true),
            Attribute::Decrypt(true),
        ];
        let (ciphertext, encapsulated_key) =
            self.session
                .encapsulate_key(&Mechanism::MlKem, pair.public, &secret_template)?;
        let decapsulated_key = self.session.decapsulate_key(
            &Mechanism::MlKem,
            pair.private,
            &secret_template,
            &ciphertext,
        )?;

        // Prove the two handles hold the same secret without reading CKA_VALUE.
        let nonce = [0x42_u8; 16];
        let ct = self
            .session
            .encrypt(&Mechanism::AesEcb, encapsulated_key, &nonce)?;
        let pt = self
            .session
            .decrypt(&Mechanism::AesEcb, decapsulated_key, &ct)?;
        let matched = pt == nonce;

        self.session.destroy_object(encapsulated_key)?;
        self.session.destroy_object(decapsulated_key)?;
        let report = MlKemRoundtrip {
            ciphertext_len: ciphertext.len(),
            derived_secret_matched: matched,
        };
        info!(?report, "ML-KEM encapsulate/decapsulate OK");
        Ok(report)
    }

    /// Optional end-to-end ML-DSA check: sign + verify (lengths only logged).
    pub fn ml_dsa_roundtrip(
        &self,
        pair: &GeneratedKeyPair,
    ) -> Result<MlDsaRoundtrip, HarnessError> {
        let mechanism = Mechanism::MlDsa(SignAdditionalContext::new(HedgeType::Preferred, None));
        let message = b"pkcs11-dev-harness-fase3-smoke";
        let signature = self.session.sign(&mechanism, pair.private, message)?;
        self.session
            .verify(&mechanism, pair.public, message, &signature)?;
        let report = MlDsaRoundtrip {
            signature_len: signature.len(),
            verified: true,
        };
        info!(?report, "ML-DSA sign/verify OK");
        Ok(report)
    }

    /// Deletes a generated key pair from the token (dev cleanup).
    pub fn destroy_key_pair(&self, pair: &GeneratedKeyPair) -> Result<(), HarnessError> {
        self.session.destroy_object(pair.private)?;
        self.session.destroy_object(pair.public)?;
        debug!(mechanism = pair.mechanism, "generated key pair destroyed");
        Ok(())
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    pub fn slot(&self) -> Slot {
        self.slot
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    pub generate_key_pair: bool,
    pub encapsulate_key: bool,
    pub decapsulate_key: bool,
    pub sign: bool,
    pub verify: bool,
    pub verify_signature: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MlKemRoundtrip {
    pub ciphertext_len: usize,
    pub derived_secret_matched: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MlDsaRoundtrip {
    pub signature_len: usize,
    pub verified: bool,
}

/// DER length encoding (short form for < 128, long form otherwise).
fn der_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let bytes = len.to_be_bytes();
    let first = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    let significant = &bytes[first..];
    let mut out = Vec::with_capacity(significant.len() + 1);
    out.push(0x80 | significant.len() as u8);
    out.extend_from_slice(significant);
    out
}

/// SubjectPublicKeyInfo DER for ML-KEM / ML-DSA (RFC 9861 / RFC 9879):
/// `SEQUENCE { AlgorithmIdentifier { OID }, BIT STRING (0x00 || public_key) }`.
fn spki_der(oid_der: &[u8], public_key: &[u8]) -> Vec<u8> {
    let mut alg_id = vec![0x30];
    alg_id.extend(der_length(oid_der.len()));
    alg_id.extend_from_slice(oid_der);

    let bit_string_content_len = public_key.len() + 1; // unused-bits octet
    let mut bit_string = vec![0x03];
    bit_string.extend(der_length(bit_string_content_len));
    bit_string.push(0x00);
    bit_string.extend_from_slice(public_key);

    let mut spki = vec![0x30];
    spki.extend(der_length(alg_id.len() + bit_string.len()));
    spki.extend_from_slice(&alg_id);
    spki.extend_from_slice(&bit_string);
    spki
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_debug_redacts_pin() {
        let config = DevHarnessConfig {
            module_path: "/tmp/libsofthsm2.so".into(),
            slot_label: "pqc-dev".into(),
            user_pin: "super-secret-pin".into(),
        };
        let rendered = format!("{config:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("super-secret-pin"));
    }

    #[test]
    fn oid_der_contains_fips_oids() {
        // 2.16.840.1.101.3.4.4.2 (ML-KEM-768) and 2.16.840.1.101.3.4.3.18 (ML-DSA-65)
        assert_eq!(ML_KEM_768_OID_DER.len(), 11);
        assert_eq!(ML_DSA_65_OID_DER.len(), 11);
        assert_eq!(ML_KEM_768_OID_DER[10], 0x02);
        assert_eq!(ML_DSA_65_OID_DER[10], 0x12);
    }

    #[test]
    fn spki_der_encodes_expected_lengths() {
        let spki = spki_der(ML_KEM_768_OID_DER, &[0xAA; 1184]);
        assert_eq!(spki[0], 0x30);
        assert!(
            spki.windows(ML_KEM_768_OID_DER.len())
                .any(|w| w == ML_KEM_768_OID_DER)
        );
        assert_eq!(spki.len(), 4 + 13 + 4 + 1 + 1184); // SEQUENCE hdr + AlgId + BIT STRING hdr + unused-bits + key
    }
}
