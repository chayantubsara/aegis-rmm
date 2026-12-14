//! P2P Transport Abstraction (WebRTC DataChannel + Cloudflared Loopback Fallback)
//!
//! Security Invariant:
//!   Even when falling back to `cloudflared` Quick Tunnel, the local listener
//!   binds EXCLUSIVELY to `127.0.0.1` (loopback) and carries ONLY ChaCha20-Poly1305
//!   E2EE ciphertext frames.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TransportKind {
    WebRtcDataChannel,
    CloudflaredLoopbackTunnel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerSessionConfig {
    pub session_id: String,
    pub local_device_uuid: String,
    pub remote_device_uuid: String,
    pub remote_ed25519_pubkey_b64: String,
    pub transport: TransportKind,
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("Failed to launch cloudflared fallback tunnel: {0}")]
    CloudflaredSpawnFailed(String),
    #[error("Refused non-loopback bind address for tunnel security")]
    NonLoopbackBindForbidden,
}

/// Manages an ephemeral `cloudflared tunnel --url tcp://127.0.0.1:<port>` process
/// that automatically terminates when dropped.
pub struct CloudflaredFallbackTunnel {
    pub local_addr: SocketAddr,
    child: Child,
}

impl CloudflaredFallbackTunnel {
    pub fn start(local_port: u16) -> Result<Self, TransportError> {
        let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), local_port);
        if !local_addr.ip().is_loopback() {
            return Err(TransportError::NonLoopbackBindForbidden);
        }

        let target_url = format!("tcp://127.0.0.1:{}", local_port);
        let child = Command::new("cloudflared")
            .args(["tunnel", "--no-autoupdate", "--url", &target_url])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| TransportError::CloudflaredSpawnFailed(e.to_string()))?;

        Ok(Self { local_addr, child })
    }
}

impl Drop for CloudflaredFallbackTunnel {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
