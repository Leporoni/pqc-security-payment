//! Fase 3 smoke test for the real PKCS#11 dev harness (SoftHSMv2 + OpenSSL 3.5).
//!
//! Usage:
//!   PKCS11_MODULE_PATH=... PKCS11_SLOT_LABEL=pqc-dev PKCS11_USER_PIN=... \
//!     cargo run -p pkcs11-dev-harness --bin pkcs11-smoke -- [--operations] [--keep-keys]
//!
//! Logs only mechanism names, object handles, labels, public SPKI lengths and
//! PKCS#11 return codes. Never prints PINs or secret key material.

use std::process::ExitCode;

use pkcs11_dev_harness::{DevHarness, DevHarnessConfig, HarnessError};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    match run() {
        Ok(()) => {
            info!("Fase 3 PKCS#11 smoke test passed");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("PKCS#11 smoke test failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), HarnessError> {
    let args: Vec<String> = std::env::args().collect();
    let with_operations = args.iter().any(|arg| arg == "--operations");
    let keep_keys = args.iter().any(|arg| arg == "--keep-keys");

    let config = DevHarnessConfig::from_env()?;
    let harness = DevHarness::connect(&config)?;
    info!(
        slot_label = harness.slot_label(),
        capabilities = ?harness.capabilities(),
        "PKCS#11 dev token capabilities"
    );

    let ml_kem = harness.generate_ml_kem_768("pqc-dev-ml-kem-768")?;
    let ml_dsa = harness.generate_ml_dsa_65("pqc-dev-ml-dsa-65")?;

    if with_operations {
        info!("running optional PQC operations");
        let kem_report = harness.ml_kem_roundtrip(&ml_kem)?;
        if !kem_report.derived_secret_matched {
            return Err(HarnessError::SecretKeyPolicy);
        }
        harness.ml_dsa_roundtrip(&ml_dsa)?;
    } else {
        warn!(
            "skipping PQC operations (pass --operations to exercise encapsulate/decapsulate and sign/verify)"
        );
    }

    if !keep_keys {
        harness.destroy_key_pair(&ml_kem)?;
        harness.destroy_key_pair(&ml_dsa)?;
    }
    Ok(())
}
