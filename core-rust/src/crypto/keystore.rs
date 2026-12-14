//! OS-Native Secure Keystore Abstraction
//!
//! - Windows: Windows Credential Manager (DPAPI-backed)
//! - macOS: Apple Keychain Services
//! - Linux: Secret Service / KWallet
//! - Android: Android Keystore System (via JNI/Kotlin bridge trait)
//!
//! NEVER writes plaintext secrets to config files, `.env`, or SQLite.

use super::{CryptoError, ProvisioningSecrets};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
#[cfg(not(target_os = "android"))]
use keyring::Entry;
use zeroize::Zeroize;

#[cfg(not(target_os = "android"))]
const SERVICE_NAME: &str = "com.aegis.rmm.zerotrust";
const KEY_MASTER_ROOT_SEED: &str = "master_root_ed25519_seed";
const KEY_API_SIGNING_SECRET: &str = "cloudflare_api_signing_secret";
const KEY_CF_SCOPED_TOKEN: &str = "cloudflare_scoped_api_token";

/// Cross-platform secure secret storage trait.
pub trait SecureKeystore: Send + Sync {
    fn set_secret(&self, account: &str, secret_b64: &str) -> Result<(), CryptoError>;
    fn get_secret(&self, account: &str) -> Result<String, CryptoError>;
    fn delete_secret(&self, account: &str) -> Result<(), CryptoError>;
}

/// Desktop implementation backed by OS Keychain / Windows Credential Manager / Secret Service.
pub struct OsKeystore;

#[cfg(not(target_os = "android"))]
impl SecureKeystore for OsKeystore {
    fn set_secret(&self, account: &str, secret_b64: &str) -> Result<(), CryptoError> {
        let entry = Entry::new(SERVICE_NAME, account)
            .map_err(|e| CryptoError::Keystore(e.to_string()))?;
        entry
            .set_password(secret_b64)
            .map_err(|e| CryptoError::Keystore(e.to_string()))
    }

    fn get_secret(&self, account: &str) -> Result<String, CryptoError> {
        let entry = Entry::new(SERVICE_NAME, account)
            .map_err(|e| CryptoError::Keystore(e.to_string()))?;
        entry
            .get_password()
            .map_err(|e| CryptoError::Keystore(e.to_string()))
    }

    fn delete_secret(&self, account: &str) -> Result<(), CryptoError> {
        let entry = Entry::new(SERVICE_NAME, account)
            .map_err(|e| CryptoError::Keystore(e.to_string()))?;
        entry
            .delete_credential()
            .map_err(|e| CryptoError::Keystore(e.to_string()))
    }
}

#[cfg(target_os = "android")]
impl SecureKeystore for OsKeystore {
    fn set_secret(&self, _account: &str, _secret_b64: &str) -> Result<(), CryptoError> {
        Err(CryptoError::Keystore(
            "Use AndroidKeystoreVault on Android".into(),
        ))
    }

    fn get_secret(&self, _account: &str) -> Result<String, CryptoError> {
        Err(CryptoError::Keystore(
            "Use AndroidKeystoreVault on Android".into(),
        ))
    }

    fn delete_secret(&self, _account: &str) -> Result<(), CryptoError> {
        Err(CryptoError::Keystore(
            "Use AndroidKeystoreVault on Android".into(),
        ))
    }
}

/// Persist generated Master Root Key & API Signing Secret into OS Secure Keystore,
/// zeroizing intermediate base64 buffers immediately after storage.
pub fn store_provisioning_secrets(
    keystore: &dyn SecureKeystore,
    secrets: &ProvisioningSecrets,
    cf_scoped_token: Option<&str>,
) -> Result<(), CryptoError> {
    let mut seed_b64 = B64.encode(secrets.master_root_key_seed);
    let res1 = keystore.set_secret(KEY_MASTER_ROOT_SEED, &seed_b64);
    seed_b64.zeroize();
    res1?;

    let mut api_b64 = B64.encode(secrets.api_signing_secret);
    let res2 = keystore.set_secret(KEY_API_SIGNING_SECRET, &api_b64);
    api_b64.zeroize();
    res2?;

    if let Some(token) = cf_scoped_token {
        keystore.set_secret(KEY_CF_SCOPED_TOKEN, token)?;
    }

    Ok(())
}
