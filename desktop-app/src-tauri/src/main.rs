#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Aegis RMM Desktop Agent (Viewer & Host) — Tauri v2 Rust Backend
//!
//! Integrates:
//!   - 1-Click Cloudflare Setup Wizard (`CloudflareProvisioner` + `OsKeystore`)
//!   - E2EE X25519 + Ed25519 Handshake & Visual Verification Code (Anti-MitM)
//!   - Windows Service (`NT AUTHORITY\SYSTEM`), Secure UAC Elevation, `WDA_EXCLUDEFROMCAPTURE`
//!   - Local User Priority / Anti-Hijacking `InputGuard`
//!   - Multi-Monitor `xcap` E2EE Capture, Chunked File Transfer & Encrypted Remote Print

mod capture;
mod remote_print;
mod windows_security;

use aegis_core::crypto::keystore::OsKeystore;
use aegis_core::crypto::{
    E2eeHandshake, HandshakeBundle, SecureClipboardBuffer, SessionCipher, VisualVerificationCode,
};
use aegis_core::file_transfer::{
    prepare_encrypted_chunks, receive_and_verify_file, EncryptedFileChunk, TransferManifest,
};
use aegis_core::provisioning::{CloudflareProvisioner, ProvisionRequest, ProvisionResult};
use std::path::Path;
use std::sync::Mutex;
use windows_security::{
    enable_window_capture_protection, evaluate_uac_elevation, windows_service_install_command,
    InputGuard, UacElevationDecision, UacElevationRequest,
};

pub struct DesktopAgentState {
    pub active_cipher: Mutex<Option<SessionCipher>>,
    pub clipboard_buf: Mutex<Option<SecureClipboardBuffer>>,
    pub input_guard: InputGuard,
}

impl DesktopAgentState {
    pub fn new() -> Self {
        Self {
            active_cipher: Mutex::new(None),
            clipboard_buf: Mutex::new(None),
            input_guard: InputGuard::new(3_000), // 3s local user priority grace period
        }
    }

    /// Immediately terminate session and zeroize SessionKey & ClipboardBuffer from RAM.
    pub fn end_session_and_zeroize(&self) {
        if let Ok(mut guard) = self.active_cipher.lock() {
            *guard = None; // `Drop` on `SessionCipher` calls `zeroize()`
        }
        if let Ok(mut clip) = self.clipboard_buf.lock() {
            *clip = None; // `Drop` on `SecureClipboardBuffer` calls `zeroize()`
        }
    }
}

pub async fn run_cloudflare_setup_wizard(
    request: ProvisionRequest,
) -> Result<ProvisionResult, String> {
    let keystore = OsKeystore;
    let provisioner =
        CloudflareProvisioner::new(request.cf_api_token.clone()).map_err(|e| e.to_string())?;
    provisioner
        .provision_all(&request, &keystore)
        .await
        .map_err(|e| e.to_string())
}

pub fn establish_e2ee_session(
    state: &DesktopAgentState,
    session_id: String,
    local_ed25519_seed: &[u8; 32],
    peer_bundle: &HandshakeBundle,
    peer_ed25519_pubkey_b64: &str,
) -> Result<VisualVerificationCode, String> {
    let (handshake, _local_bundle) = E2eeHandshake::initiate(session_id, local_ed25519_seed);
    let cipher = handshake
        .complete(peer_bundle, peer_ed25519_pubkey_b64)
        .map_err(|e| e.to_string())?;
    let visual = cipher.visual_verification_code().clone();

    let mut guard = state.active_cipher.lock().map_err(|_| "State lock poisoned")?;
    *guard = Some(cipher);
    Ok(visual)
}

pub fn request_uac_elevation(
    req: UacElevationRequest,
    totp_verified_by_worker: bool,
    customer_confirmed: bool,
) -> UacElevationDecision {
    evaluate_uac_elevation(&req, totp_verified_by_worker, customer_confirmed)
}

pub fn send_file_encrypted(
    state: &DesktopAgentState,
    file_path: &Path,
    transfer_id: &str,
) -> Result<(TransferManifest, Vec<EncryptedFileChunk>), String> {
    let guard = state.active_cipher.lock().map_err(|_| "State lock poisoned")?;
    let cipher = guard.as_ref().ok_or("No active E2EE session")?;
    prepare_encrypted_chunks(file_path, transfer_id, cipher).map_err(|e| e.to_string())
}

pub fn receive_file_encrypted(
    state: &DesktopAgentState,
    dest_dir: &Path,
    manifest: &TransferManifest,
    chunks: &[EncryptedFileChunk],
) -> Result<String, String> {
    let guard = state.active_cipher.lock().map_err(|_| "State lock poisoned")?;
    let cipher = guard.as_ref().ok_or("No active E2EE session")?;
    let saved =
        receive_and_verify_file(dest_dir, manifest, chunks, cipher).map_err(|e| e.to_string())?;
    Ok(saved.display().to_string())
}

pub fn print_remote_pdf(
    state: &DesktopAgentState,
    seq: u64,
    ciphertext: &[u8],
    expected_sha256_hex: &str,
) -> Result<(), String> {
    let guard = state.active_cipher.lock().map_err(|_| "State lock poisoned")?;
    let cipher = guard.as_ref().ok_or("No active E2EE session")?;
    remote_print::print_encrypted_pdf(seq, ciphertext, expected_sha256_hex, cipher)
}

pub fn protect_sensitive_window(hwnd: isize) -> Result<(), String> {
    enable_window_capture_protection(hwnd)
}

fn main() {
    let state = DesktopAgentState::new();
    let _service_cmd =
        windows_service_install_command("C:\\Program Files\\AegisRMM\\aegis-desktop.exe");
    let _monitors = capture::list_monitors();
    let _allowed = state.input_guard.is_remote_input_allowed();

    tauri::Builder::default()
        .manage(state)
        .run(tauri::generate_context!())
        .expect("error while running Aegis RMM desktop application");
}
