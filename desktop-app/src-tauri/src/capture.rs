//! Multi-Monitor Screen Capture (`xcap`) + E2EE Frame Encryption

use aegis_core::crypto::SessionCipher;
use serde::Serialize;
use xcap::Monitor;

#[derive(Debug, Clone, Serialize)]
pub struct MonitorInfo {
    pub id: u32,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub is_primary: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct EncryptedVideoFrame {
    pub monitor_id: u32,
    pub width: u32,
    pub height: u32,
    pub sequence_counter: u64,
    pub ciphertext: Vec<u8>,
}

/// Enumerate all connected displays for Multi-Monitor switching.
pub fn list_monitors() -> Result<Vec<MonitorInfo>, String> {
    let monitors = Monitor::all().map_err(|e| format!("Failed to enumerate monitors: {}", e))?;
    Ok(monitors
        .into_iter()
        .map(|m| MonitorInfo {
            id: m.id(),
            name: m.name().to_string(),
            width: m.width(),
            height: m.height(),
            is_primary: m.is_primary(),
        })
        .collect())
}

/// Capture a single frame from `monitor_id` and immediately encrypt the raw RGBA
/// buffer with ChaCha20-Poly1305 (`SessionCipher`) before leaving the Host.
pub fn capture_encrypted_frame(
    monitor_id: u32,
    cipher: &SessionCipher,
) -> Result<EncryptedVideoFrame, String> {
    let monitors = Monitor::all().map_err(|e| format!("Failed to enumerate monitors: {}", e))?;
    let monitor = monitors
        .into_iter()
        .find(|m| m.id() == monitor_id)
        .ok_or_else(|| format!("Monitor {} not found", monitor_id))?;

    let image = monitor
        .capture_image()
        .map_err(|e| format!("Screen capture failed: {}", e))?;
    let width = image.width();
    let height = image.height();
    let raw_rgba = image.into_raw();

    let (seq, ciphertext) = cipher
        .encrypt_frame(&raw_rgba)
        .map_err(|e| format!("Frame E2EE encryption failed: {}", e))?;

    Ok(EncryptedVideoFrame {
        monitor_id,
        width,
        height,
        sequence_counter: seq,
        ciphertext,
    })
}
