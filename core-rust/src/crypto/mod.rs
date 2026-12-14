//! Zero-Trust Cryptographic Primitives & E2EE Session Engine
//!
//! - Identity & Mutual Signing: Ed25519 (`ed25519-dalek`)
//! - Ephemeral Key Exchange: X25519 ECDH (`x25519-dalek`) + HKDF-SHA256 (`ring::hkdf`)
//! - Authenticated Encryption: ChaCha20-Poly1305 (`chacha20poly1305`)
//! - Memory Hygiene: `Zeroize` / `ZeroizeOnDrop` on all private keys, session keys,
//!   and clipboard buffers.
//! - Anti-MitM: Visual Verification Code (6-digit number + 4 Emoji derived from session key hash).

pub mod keystore;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use ring::hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("AEAD encryption failed")]
    EncryptionFailed,
    #[error("AEAD decryption/authentication failed")]
    DecryptionFailed,
    #[error("Invalid key or signature length")]
    InvalidKeyLength,
    #[error("Ed25519 mutual signature verification failed (possible MitM)")]
    SignatureVerificationFailed,
    #[error("HKDF key derivation failed")]
    KeyDerivationFailed,
    #[error("Nonce sequence replay or out-of-order detected")]
    ReplayDetected,
    #[error("Keystore error: {0}")]
    Keystore(String),
}

/// Sensitive root credentials generated on-device during 1-Click Cloudflare Setup.
/// Automatically zeroized from RAM when dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ProvisioningSecrets {
    pub master_root_key_seed: [u8; 32],
    pub api_signing_secret: [u8; 64],
}

impl ProvisioningSecrets {
    pub fn generate() -> Self {
        let mut master_root_key_seed = [0u8; 32];
        let mut api_signing_secret = [0u8; 64];
        OsRng.fill_bytes(&mut master_root_key_seed);
        OsRng.fill_bytes(&mut api_signing_secret);
        Self {
            master_root_key_seed,
            api_signing_secret,
        }
    }

    pub fn master_public_key_b64(&self) -> String {
        let signing = SigningKey::from_bytes(&self.master_root_key_seed);
        B64.encode(signing.verifying_key().as_bytes())
    }

    pub fn api_signing_secret_hex(&self) -> String {
        hex::encode(self.api_signing_secret)
    }
}

/// Clipboard buffer that wipes itself from RAM immediately on Drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecureClipboardBuffer {
    pub data: Vec<u8>,
}

impl SecureClipboardBuffer {
    pub fn new(data: Vec<u8>) -> Self {
        Self { data }
    }
}

/// Visual Verification Code displayed on both Viewer & Host screens to defeat MitM.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VisualVerificationCode {
    pub numeric_code: String, // e.g. "482-915"
    pub emojis: [String; 4],  // 4 high-contrast emojis
}

const VISUAL_EMOJIS: [&str; 64] = [
    "🛡️", "🔑", "🚀", "🦊", "🔒", "⚡", "🧭", "💎",
    "🦉", "🌋", "🌊", "🌲", "🔥", "❄️", "🌙", "☀️",
    "🦅", "🐬", "🦁", "🐼", "🦋", "🐢", "🐙", "🐝",
    "🎯", "🧩", "📡", "🛰️", "⚓", "⚙️", "🧪", "🔭",
    "🎸", "🎺", "🎻", "🥁", "🎨", "📚", "🏆", "🎖️",
    "🍎", "🍋", "🍉", "🍇", "🍓", "🍒", "🥝", "🥑",
    "🚗", "✈️", "🚢", "🚲", "🚂", "🚁", "⛵", "🛸",
    "🏠", "🏰", "🗼", "🌉", "🗽", "🎡", "⛺", "🏔️",
];

/// Signed ephemeral handshake bundle exchanged through the Zero-Knowledge Signaling Worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeBundle {
    pub session_id: String,
    pub ephemeral_x25519_pub_b64: String,
    pub ed25519_signature_b64: String,
}

/// Ephemeral X25519 keypair + Ed25519 mutual authentication state.
pub struct E2eeHandshake {
    session_id: String,
    ephemeral_secret: X25519StaticSecret,
    ephemeral_public: X25519PublicKey,
}

impl E2eeHandshake {
    /// Start a new ephemeral X25519 handshake and sign the public key with our device's Ed25519 key.
    pub fn initiate(
        session_id: String,
        local_ed25519_seed: &[u8; 32],
    ) -> (Self, HandshakeBundle) {
        let ephemeral_secret = X25519StaticSecret::random_from_rng(OsRng);
        let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);

        let signing_key = SigningKey::from_bytes(local_ed25519_seed);
        let mut msg = Vec::with_capacity(session_id.len() + 32);
        msg.extend_from_slice(session_id.as_bytes());
        msg.extend_from_slice(ephemeral_public.as_bytes());

        let sig: Signature = signing_key.sign(&msg);
        let bundle = HandshakeBundle {
            session_id: session_id.clone(),
            ephemeral_x25519_pub_b64: B64.encode(ephemeral_public.as_bytes()),
            ed25519_signature_b64: B64.encode(sig.to_bytes()),
        };

        (
            Self {
                session_id,
                ephemeral_secret,
                ephemeral_public,
            },
            bundle,
        )
    }

    /// Complete the handshake by verifying the peer's Ed25519 signature against their pinned
    /// public key from D1, then deriving the ChaCha20-Poly1305 session key via X25519 + HKDF-SHA256.
    pub fn complete(
        self,
        peer_bundle: &HandshakeBundle,
        peer_ed25519_pubkey_b64: &str,
    ) -> Result<SessionCipher, CryptoError> {
        if peer_bundle.session_id != self.session_id {
            return Err(CryptoError::SignatureVerificationFailed);
        }

        let peer_ed_bytes = B64
            .decode(peer_ed25519_pubkey_b64)
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        let peer_ed_arr: [u8; 32] = peer_ed_bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        let verifying_key = VerifyingKey::from_bytes(&peer_ed_arr)
            .map_err(|_| CryptoError::InvalidKeyLength)?;

        let peer_x_bytes = B64
            .decode(&peer_bundle.ephemeral_x25519_pub_b64)
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        let peer_x_arr: [u8; 32] = peer_x_bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength)?;

        let sig_bytes = B64
            .decode(&peer_bundle.ed25519_signature_b64)
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        let signature = Signature::from_bytes(&sig_arr);

        let mut msg = Vec::with_capacity(self.session_id.len() + 32);
        msg.extend_from_slice(self.session_id.as_bytes());
        msg.extend_from_slice(&peer_x_arr);

        verifying_key
            .verify(&msg, &signature)
            .map_err(|_| CryptoError::SignatureVerificationFailed)?;

        // X25519 Diffie-Hellman
        let peer_x_pub = X25519PublicKey::from(peer_x_arr);
        let shared = self.ephemeral_secret.diffie_hellman(&peer_x_pub);
        let mut shared_bytes = *shared.as_bytes();

        // Derive 32-byte ChaCha20-Poly1305 key via HKDF-SHA256
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, self.session_id.as_bytes());
        let prk = salt.extract(&shared_bytes);
        shared_bytes.zeroize();

        let mut session_key = [0u8; 32];
        let info = [b"aegis-rmm-e2ee-session-v1".as_slice()];
        prk.expand(&info, HkdfLen(32))
            .map_err(|_| CryptoError::KeyDerivationFailed)?
            .fill(&mut session_key)
            .map_err(|_| CryptoError::KeyDerivationFailed)?;

        let visual_code = derive_visual_verification_code(&self.session_id, &session_key);

        Ok(SessionCipher {
            session_key,
            tx_counter: AtomicU64::new(1),
            rx_highest_counter: AtomicU64::new(0),
            visual_code,
        })
    }

    pub fn local_ephemeral_public_b64(&self) -> String {
        B64.encode(self.ephemeral_public.as_bytes())
    }
}

struct HkdfLen(usize);
impl hkdf::KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Active E2EE Session Cipher using ChaCha20-Poly1305 with monotonic counter nonces.
/// Wipes `session_key` from RAM automatically when the session ends.
pub struct SessionCipher {
    session_key: [u8; 32],
    tx_counter: AtomicU64,
    rx_highest_counter: AtomicU64,
    visual_code: VisualVerificationCode,
}

impl Drop for SessionCipher {
    fn drop(&mut self) {
        self.session_key.zeroize();
    }
}

impl SessionCipher {
    pub fn visual_verification_code(&self) -> &VisualVerificationCode {
        &self.visual_code
    }

    /// Encrypt a frame (video, mouse/keyboard, file chunk, clipboard) with ChaCha20-Poly1305.
    /// Returns `(sequence_counter, ciphertext)`.
    pub fn encrypt_frame(&self, plaintext: &[u8]) -> Result<(u64, Vec<u8>), CryptoError> {
        let seq = self.tx_counter.fetch_add(1, Ordering::SeqCst);
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());

        let cipher = ChaCha20Poly1305::new((&self.session_key).into());
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|_| CryptoError::EncryptionFailed)?;
        Ok((seq, ciphertext))
    }

    /// Decrypt and authenticate a frame, rejecting replayed sequence numbers.
    pub fn decrypt_frame(&self, seq: u64, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let prev = self.rx_highest_counter.load(Ordering::SeqCst);
        if seq <= prev {
            return Err(CryptoError::ReplayDetected);
        }

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());

        let cipher = ChaCha20Poly1305::new((&self.session_key).into());
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext)
            .map_err(|_| CryptoError::DecryptionFailed)?;

        self.rx_highest_counter.store(seq, Ordering::SeqCst);
        Ok(plaintext)
    }
}

/// Deterministically derive a 6-digit code + 4 Emojis from `SHA-256(session_id || session_key)`.
pub fn derive_visual_verification_code(
    session_id: &str,
    session_key: &[u8; 32],
) -> VisualVerificationCode {
    let mut hasher = Sha256::new();
    hasher.update(b"aegis-visual-verify-v1:");
    hasher.update(session_id.as_bytes());
    hasher.update(session_key);
    let digest = hasher.finalize();

    let raw_num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    let numeric_code = format!("{:03}-{:03}", raw_num / 1000, raw_num % 1000);

    let emojis = [
        VISUAL_EMOJIS[(digest[4] as usize) % VISUAL_EMOJIS.len()].to_string(),
        VISUAL_EMOJIS[(digest[5] as usize) % VISUAL_EMOJIS.len()].to_string(),
        VISUAL_EMOJIS[(digest[6] as usize) % VISUAL_EMOJIS.len()].to_string(),
        VISUAL_EMOJIS[(digest[7] as usize) % VISUAL_EMOJIS.len()].to_string(),
    ];

    VisualVerificationCode {
        numeric_code,
        emojis,
    }
}

/// Standalone AEAD helper for one-off encryption with random 12-byte nonce.
pub fn encrypt_aead(key: &[u8; 32], plaintext: &[u8]) -> Result<(Vec<u8>, [u8; 12]), CryptoError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|_| CryptoError::EncryptionFailed)?;
    Ok((ciphertext, nonce_bytes))
}

pub fn decrypt_aead(
    key: &[u8; 32],
    nonce_bytes: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
        .map_err(|_| CryptoError::DecryptionFailed)
}
