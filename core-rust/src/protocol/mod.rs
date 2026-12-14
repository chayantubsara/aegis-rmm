//! Binary Protocol Serialization for E2EE Remote Desktop & RMM Frames.
//!
//! All payloads are encrypted end-to-end with ChaCha20-Poly1305 before hitting
//! WebRTC DataChannels or QUIC streams; the Cloudflare Worker only relays opaque
//! signaling envelopes.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlFrame {
    VideoPacket { sequence: u64, keyframe: bool, payload: Vec<u8> },
    InputEvent { timestamp_ms: u64, payload: Vec<u8> },
    FileChunk { transfer_id: String, chunk_index: u32, sha256: [u8; 32], data: Vec<u8> },
    ClipboardSync { mime_type: String, data: Vec<u8> },
    ConsentRequest { requester_email: String, requested_scopes: Vec<String> },
    ConsentDecision { approved: bool, session_nonce: [u8; 16] },
}
