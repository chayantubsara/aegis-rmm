//! Secure Encrypted Remote Printing (PDF -> Default Printer)
//!
//! 1. Decrypts PDF bytes using `SessionCipher`
//! 2. Verifies SHA-256 integrity hash AND `%PDF-` magic header
//! 3. Writes to an isolated temp file, dispatches to OS Default Printer,
//!    and immediately removes the temp file after dispatch.

use aegis_core::crypto::SessionCipher;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Write;
use std::process::Command;
use uuid::Uuid;

pub fn print_encrypted_pdf(
    sequence_counter: u64,
    ciphertext: &[u8],
    expected_sha256_hex: &str,
    cipher: &SessionCipher,
) -> Result<(), String> {
    let pdf_bytes = cipher
        .decrypt_frame(sequence_counter, ciphertext)
        .map_err(|e| format!("PDF E2EE decryption failed: {}", e))?;

    // Verify SHA-256 integrity
    let actual_hash = hex::encode(Sha256::digest(&pdf_bytes));
    if actual_hash != expected_sha256_hex {
        return Err("PDF SHA-256 integrity verification failed".into());
    }

    // Verify PDF magic bytes (`%PDF-`) to prevent arbitrary file execution
    if !pdf_bytes.starts_with(b"%PDF-") {
        return Err("Rejected remote print payload: invalid PDF header".into());
    }

    let tmp_path = std::env::temp_dir().join(format!("aegis-print-{}.pdf", Uuid::new_v4()));
    {
        let mut f = File::create(&tmp_path).map_err(|e| e.to_string())?;
        f.write_all(&pdf_bytes).map_err(|e| e.to_string())?;
        f.flush().map_err(|e| e.to_string())?;
    }

    let print_result = dispatch_to_default_printer(&tmp_path);
    let _ = fs::remove_file(&tmp_path);
    print_result
}

#[cfg(target_os = "windows")]
fn dispatch_to_default_printer(path: &std::path::Path) -> Result<(), String> {
    let status = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("Start-Process -FilePath '{}' -Verb Print -WindowStyle Hidden", path.display()),
        ])
        .status()
        .map_err(|e| format!("Failed to invoke Windows Print spooler: {}", e))?;

    if !status.success() {
        return Err("Windows Print command exited with non-zero status".into());
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn dispatch_to_default_printer(path: &std::path::Path) -> Result<(), String> {
    let status = Command::new("lp")
        .arg(path)
        .status()
        .map_err(|e| format!("Failed to invoke CUPS `lp`: {}", e))?;

    if !status.success() {
        return Err("CUPS `lp` exited with non-zero status".into());
    }
    Ok(())
}
