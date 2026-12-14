# Aegis RMM — Zero-Trust, 100% Serverless Cross-Platform Remote Desktop & RMM

> **BYOC (Bring Your Own Cloudflare)** · **End-to-End Encrypted (E2EE)** · **Windows / macOS / Linux / Android**

## Architecture Principles

1. **Zero-Server / BYOC Cloudflare**: Every organization deploys its own isolated Cloudflare D1, Worker (Zero-Knowledge Signaling + Auth + Device Registry), and Cloudflare Pages (Admin Dashboard) via the **1-Click Cloudflare Setup Wizard**.
2. **End-to-End Encryption (E2EE)**:
   - Device Identity & Signing: `Ed25519` (`ed25519-dalek`)
   - Ephemeral Session Key Exchange: `X25519` (`x25519-dalek`)
   - Stream & File Encryption: `ChaCha20-Poly1305` (`chacha20poly1305`)
   - Memory Hygiene: `zeroize` on all secret structs
   - Secret Storage: OS Keychain / Windows Credential Manager / Linux Secret Service / Android Keystore (never plaintext on disk)
3. **Tamper-Evident Audit Trail**: `immutable_audit_logs` in Cloudflare D1 uses SHA-256 hash chaining (`prev_hash` -> `entry_hash`) with SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers that abort tampering attempts.

## Monorepo Structure

```text
aegis-rmm/
├── Cargo.toml                          # Root Rust Workspace
├── package.json                        # Root Node Workspaces
├── .gitignore
├── README.md
├── core-rust/                          # Shared Rust Core Engine
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs
│       ├── crypto/
│       │   ├── mod.rs                  # Ed25519, ChaCha20-Poly1305, OsRng, Zeroize
│       │   └── keystore.rs             # OS Keychain / Windows Credential Manager / Android Keystore
│       ├── protocol/mod.rs             # E2EE binary frame definitions
│       ├── transport/mod.rs            # WebRTC / QUIC P2P abstraction
│       ├── file_transfer/mod.rs        # Chunked E2EE file transfer
│       └── provisioning/mod.rs         # 1-Click Cloudflare Auto-Provisioner (Rust)
├── desktop-app/                        # Tauri v2 (Windows / macOS / Linux)
│   ├── src-tauri/
│   │   ├── Cargo.toml
│   │   └── src/main.rs
│   └── src/App.tsx
├── mobile-android/                     # Android Native Bridge (MediaProjection + Accessibility)
│   └── kotlin-plugin/src/main/kotlin/com/aegis/rmm/
│       ├── ScreenCaptureService.kt
│       └── RemoteInputService.kt
└── cloudflare-backend/                 # Cloudflare Worker + D1 + Pages
    ├── package.json
    ├── tsconfig.json
    ├── wrangler.toml.template
    ├── d1/schema.sql                   # Full Zero-Trust D1 Schema + Hash-Chained Audit Log
    ├── scripts/provision.ts            # 1-Click Cloudflare Auto-Provisioner (TypeScript)
    └── worker/src/index.ts             # Zero-Knowledge Signaling & Hash-Chained Audit Worker
```
