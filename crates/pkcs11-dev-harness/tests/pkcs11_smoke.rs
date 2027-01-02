//! Integration test against a live SoftHSMv2 token (PKCS#11 v3.2).
//!
//! Run after `scripts/init-softhsm2.sh`:
//!   PKCS11_MODULE_PATH=... PKCS11_SLOT_LABEL=pqc-dev PKCS11_USER_PIN=... \
//!     cargo test -p pkcs11-dev-harness --test pkcs11_smoke -- --ignored --nocapture

use pkcs11_dev_harness::{DevHarness, DevHarnessConfig, ML_DSA_65_OID_DER, ML_KEM_768_OID_DER};

#[test]
#[ignore = "requires an initialized SoftHSMv2 token and PKCS11_* env vars"]
fn generate_pqc_keypairs_over_real_pkcs11() {
    let config = DevHarnessConfig::from_env().expect("PKCS11_* env vars");
    let harness = DevHarness::connect(&config).expect("connect to token");
    let caps = harness.capabilities();
    assert!(caps.generate_key_pair);
    assert!(caps.encapsulate_key && caps.decapsulate_key);
    assert!(caps.sign && caps.verify);

    let kem = harness
        .generate_ml_kem_768("test-ml-kem-768")
        .expect("generate ML-KEM-768");
    assert_eq!(kem.parameter_set, "CKP_ML_KEM_768");
    assert!(kem.spki_oid_verified);
    assert!(
        kem.public_key_info
            .windows(ML_KEM_768_OID_DER.len())
            .any(|w| w == ML_KEM_768_OID_DER)
    );
    let kem_roundtrip = harness.ml_kem_roundtrip(&kem).expect("ML-KEM roundtrip");
    assert_eq!(kem_roundtrip.ciphertext_len, 1088);
    assert!(kem_roundtrip.derived_secret_matched);

    let dsa = harness
        .generate_ml_dsa_65("test-ml-dsa-65")
        .expect("generate ML-DSA-65");
    assert_eq!(dsa.parameter_set, "CKP_ML_DSA_65");
    assert!(dsa.spki_oid_verified);
    assert!(
        dsa.public_key_info
            .windows(ML_DSA_65_OID_DER.len())
            .any(|w| w == ML_DSA_65_OID_DER)
    );
    let dsa_roundtrip = harness.ml_dsa_roundtrip(&dsa).expect("ML-DSA roundtrip");
    assert_eq!(dsa_roundtrip.signature_len, 3309);
    assert!(dsa_roundtrip.verified);

    harness.destroy_key_pair(&kem).expect("destroy ML-KEM keys");
    harness.destroy_key_pair(&dsa).expect("destroy ML-DSA keys");
}
