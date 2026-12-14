//! Chunked End-to-End Encrypted File Transfer Engine
//!
//! Security Controls:
//!   1. Dangerous extension & double-extension blocking (prevents malware drop)
//!   2. Path traversal sanitization (blocks `..`, drive letters, absolute paths)
//!   3. Per-chunk ChaCha20-Poly1305 encryption via `SessionCipher`
//!   4. Per-chunk SHA-256 + Whole-File SHA-256 Integrity Verification

use crate::crypto::{CryptoError, SessionCipher};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const DEFAULT_CHUNK_SIZE: usize = 256 * 1024; // 256 KiB

const BLOCKED_EXTENSIONS: &[&str] = &[
    "exe", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "msi", "msp", "scr",
    "pif", "com", "hta", "cpl", "jar", "dll", "sys", "reg", "inf", "lnk", "sh", "bash", "zsh",
    "app", "dmg", "pkg", "apk", "dex", "elf",
];

#[derive(Debug, Error)]
pub enum FileTransferError {
    #[error("Blocked dangerous file extension or double-extension: {0}")]
    DangerousExtension(String),
    #[error("Invalid or unsafe file name (path traversal blocked): {0}")]
    UnsafeFileName(String),
    #[error("SHA-256 integrity mismatch on chunk {0}")]
    ChunkHashMismatch(u32),
    #[error("Whole-file SHA-256 integrity mismatch")]
    FileHashMismatch,
    #[error("Crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferManifest {
    pub transfer_id: String,
    pub file_name: String,
    pub total_bytes: u64,
    pub total_chunks: u32,
    pub file_sha256_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedFileChunk {
    pub transfer_id: String,
    pub chunk_index: u32,
    pub sequence_counter: u64,
    pub plaintext_sha256_hex: String,
    pub ciphertext: Vec<u8>,
}

/// Reject path traversal, hidden control chars, and dangerous executable/script extensions.
pub fn validate_safe_filename(file_name: &str) -> Result<String, FileTransferError> {
    let trimmed = file_name.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.contains(':')
    {
        return Err(FileTransferError::UnsafeFileName(file_name.to_string()));
    }

    let lower = trimmed.to_lowercase();
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() >= 2 {
        // Check final extension AND penultimate extension (catches `report.pdf.exe` or `doc.exe.txt`)
        let last_ext = parts[parts.len() - 1];
        if BLOCKED_EXTENSIONS.contains(&last_ext) {
            return Err(FileTransferError::DangerousExtension(trimmed.to_string()));
        }
        if parts.len() >= 3 {
            let second_last = parts[parts.len() - 2];
            if BLOCKED_EXTENSIONS.contains(&second_last) {
                return Err(FileTransferError::DangerousExtension(trimmed.to_string()));
            }
        }
    }

    Ok(trimmed.to_string())
}

/// Split a local file into encrypted chunks with SHA-256 manifest.
pub fn prepare_encrypted_chunks(
    path: &Path,
    transfer_id: &str,
    cipher: &SessionCipher,
) -> Result<(TransferManifest, Vec<EncryptedFileChunk>), FileTransferError> {
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| FileTransferError::UnsafeFileName(path.display().to_string()))?;
    let safe_name = validate_safe_filename(file_name)?;

    let mut file = File::open(path)?;
    let total_bytes = file.metadata()?.len();
    let mut whole_hasher = Sha256::new();
    let mut chunks = Vec::new();
    let mut buf = vec![0u8; DEFAULT_CHUNK_SIZE];
    let mut chunk_index: u32 = 0;

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        whole_hasher.update(slice);

        let chunk_hash = hex::encode(Sha256::digest(slice));
        let (seq, ciphertext) = cipher.encrypt_frame(slice)?;

        chunks.push(EncryptedFileChunk {
            transfer_id: transfer_id.to_string(),
            chunk_index,
            sequence_counter: seq,
            plaintext_sha256_hex: chunk_hash,
            ciphertext,
        });
        chunk_index += 1;
    }

    let manifest = TransferManifest {
        transfer_id: transfer_id.to_string(),
        file_name: safe_name,
        total_bytes,
        total_chunks: chunk_index,
        file_sha256_hex: hex::encode(whole_hasher.finalize()),
    };

    Ok((manifest, chunks))
}

/// Decrypt, verify per-chunk & whole-file SHA-256, and atomically write to `dest_dir`.
pub fn receive_and_verify_file(
    dest_dir: &Path,
    manifest: &TransferManifest,
    encrypted_chunks: &[EncryptedFileChunk],
    cipher: &SessionCipher,
) -> Result<PathBuf, FileTransferError> {
    let safe_name = validate_safe_filename(&manifest.file_name)?;
    fs::create_dir_all(dest_dir)?;

    let tmp_path = dest_dir.join(format!(".{}.part", manifest.transfer_id));
    let final_path = dest_dir.join(&safe_name);

    let mut out = File::create(&tmp_path)?;
    let mut whole_hasher = Sha256::new();

    for chunk in encrypted_chunks {
        let plaintext = cipher.decrypt_frame(chunk.sequence_counter, &chunk.ciphertext)?;
        let actual_hash = hex::encode(Sha256::digest(&plaintext));
        if actual_hash != chunk.plaintext_sha256_hex {
            let _ = fs::remove_file(&tmp_path);
            return Err(FileTransferError::ChunkHashMismatch(chunk.chunk_index));
        }
        whole_hasher.update(&plaintext);
        out.write_all(&plaintext)?;
    }
    out.flush()?;
    drop(out);

    let actual_file_hash = hex::encode(whole_hasher.finalize());
    if actual_file_hash != manifest.file_sha256_hex {
        let _ = fs::remove_file(&tmp_path);
        return Err(FileTransferError::FileHashMismatch);
    }

    fs::rename(&tmp_path, &final_path)?;
    Ok(final_path)
}
