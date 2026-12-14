-- ============================================================================
-- Aegis RMM — Zero-Trust Serverless Remote Desktop & RMM
-- Cloudflare D1 (SQLite) Production Security Schema
-- ============================================================================
-- Security Principles:
--   1. Zero-Knowledge Signaling: Private keys NEVER touch D1. Only Ed25519
--      public keys, Argon2id password hashes, and AEAD-encrypted TOTP secrets
--      are stored here.
--   2. Tamper-Evident Audit Trail: `immutable_audit_logs` uses SHA-256 hash
--      chaining (`prev_hash` -> `entry_hash`) plus SQLite triggers that ABORT
--      any UPDATE or DELETE attempt.
--   3. Least-Privilege Granular RBAC: Per-device, per-user capability flags.
--   4. Immediate Session Revocation: `revoked_tokens` JTI blacklist.
-- ============================================================================

PRAGMA foreign_keys = ON;

-- ----------------------------------------------------------------------------
-- 1. COMPANY / ORGANIZATION PROFILE & GLOBAL SECURITY POLICIES
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS company_profile (
    id                      TEXT PRIMARY KEY NOT NULL,          -- UUID v4
    company_name            TEXT NOT NULL,
    domain                  TEXT,
    master_ed25519_pubkey   TEXT NOT NULL,                      -- Base64 Ed25519 Root Public Key
    enforce_2fa             INTEGER NOT NULL DEFAULT 1          -- 1 = Mandatory TOTP 2FA
                            CHECK (enforce_2fa IN (0, 1)),
    enforce_user_consent    INTEGER NOT NULL DEFAULT 1          -- 1 = Require remote user approval
                            CHECK (enforce_user_consent IN (0, 1)),
    ip_whitelist_json       TEXT NOT NULL DEFAULT '[]',         -- JSON array of CIDR strings
    session_timeout_minutes INTEGER NOT NULL DEFAULT 30
                            CHECK (session_timeout_minutes BETWEEN 5 AND 1440),
    max_failed_logins       INTEGER NOT NULL DEFAULT 5
                            CHECK (max_failed_logins BETWEEN 3 AND 20),
    lockout_duration_mins   INTEGER NOT NULL DEFAULT 15
                            CHECK (lockout_duration_mins BETWEEN 1 AND 1440),
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- ----------------------------------------------------------------------------
-- 2. USERS (Argon2id + Encrypted TOTP 2FA + Brute-Force Protection)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id                      TEXT PRIMARY KEY NOT NULL,          -- UUID v4
    company_id              TEXT NOT NULL,
    email                   TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name            TEXT NOT NULL,
    password_hash           TEXT NOT NULL,                      -- PHC Argon2id string ($argon2id$...)
    totp_secret_encrypted   TEXT,                               -- AEAD ciphertext (nonce:ciphertext b64)
    totp_enabled            INTEGER NOT NULL DEFAULT 0
                            CHECK (totp_enabled IN (0, 1)),
    role                    TEXT NOT NULL
                            CHECK (role IN ('super_admin', 'admin', 'technician', 'employee')),
    status                  TEXT NOT NULL DEFAULT 'pending'
                            CHECK (status IN ('pending', 'active', 'suspended')),
    failed_login_attempts   INTEGER NOT NULL DEFAULT 0,
    locked_until            TEXT,                               -- ISO-8601 UTC timestamp
    last_login_at           TEXT,
    last_login_ip           TEXT,
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (company_id) REFERENCES company_profile(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_users_company_role ON users(company_id, role);
CREATE INDEX IF NOT EXISTS idx_users_status ON users(status);

-- ----------------------------------------------------------------------------
-- 3. DEVICES (Zero-Trust Hardware Identity + Ed25519 Public Key Pinning)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS devices (
    device_uuid             TEXT PRIMARY KEY NOT NULL,          -- UUID v4 generated on endpoint
    company_id              TEXT NOT NULL,
    owner_user_id           TEXT,                               -- Nullable for shared/unattended servers
    hostname                TEXT NOT NULL,
    os_type                 TEXT NOT NULL
                            CHECK (os_type IN ('windows', 'macos', 'linux', 'android')),
    os_version              TEXT NOT NULL,
    agent_version           TEXT NOT NULL,
    hardware_fingerprint    TEXT NOT NULL UNIQUE,               -- SHA-256 of TPM/Board/CPU/Android ID
    ed25519_public_key      TEXT NOT NULL UNIQUE,               -- Base64 Ed25519 Device Public Key
    public_ip               TEXT,
    local_ip                TEXT,
    status                  TEXT NOT NULL DEFAULT 'offline'
                            CHECK (status IN ('online', 'offline', 'in_session', 'quarantined')),
    require_consent_override INTEGER                            -- NULL = inherit company policy
                            CHECK (require_consent_override IS NULL OR require_consent_override IN (0, 1)),
    last_heartbeat_at       TEXT,
    registered_at           TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (company_id) REFERENCES company_profile(id) ON DELETE CASCADE,
    FOREIGN KEY (owner_user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_devices_company_status ON devices(company_id, status);
CREATE INDEX IF NOT EXISTS idx_devices_owner ON devices(owner_user_id);
CREATE INDEX IF NOT EXISTS idx_devices_heartbeat ON devices(last_heartbeat_at);

-- ----------------------------------------------------------------------------
-- 4. DEVICE PERMISSIONS (Granular RBAC Matrix)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS device_permissions (
    id                      TEXT PRIMARY KEY NOT NULL,          -- UUID v4
    user_id                 TEXT NOT NULL,
    device_uuid             TEXT NOT NULL,
    can_view_only           INTEGER NOT NULL DEFAULT 1 CHECK (can_view_only IN (0, 1)),
    can_full_control        INTEGER NOT NULL DEFAULT 0 CHECK (can_full_control IN (0, 1)),
    can_file_transfer       INTEGER NOT NULL DEFAULT 0 CHECK (can_file_transfer IN (0, 1)),
    can_remote_print        INTEGER NOT NULL DEFAULT 0 CHECK (can_remote_print IN (0, 1)),
    can_uac_elevation       INTEGER NOT NULL DEFAULT 0 CHECK (can_uac_elevation IN (0, 1)),
    granted_by_user_id      TEXT NOT NULL,
    expires_at              TEXT,                               -- Optional JIT (Just-in-Time) expiry
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (user_id, device_uuid),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (device_uuid) REFERENCES devices(device_uuid) ON DELETE CASCADE,
    FOREIGN KEY (granted_by_user_id) REFERENCES users(id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_device_perms_user ON device_permissions(user_id);
CREATE INDEX IF NOT EXISTS idx_device_perms_device ON device_permissions(device_uuid);

-- ----------------------------------------------------------------------------
-- 5. REVOKED TOKENS (Immediate JWT / Session Blacklist)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti                     TEXT PRIMARY KEY NOT NULL,          -- JWT ID claim
    user_id                 TEXT NOT NULL,
    reason                  TEXT NOT NULL,                      -- e.g. 'logout', 'compromise', 'role_changed'
    revoked_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    expires_at              TEXT NOT NULL,                      -- Original JWT exp for GC cleanup
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires ON revoked_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_user ON revoked_tokens(user_id);

-- ----------------------------------------------------------------------------
-- 6. IMMUTABLE HASH-CHAINED AUDIT LOGS (Tamper-Evident Ledger)
-- ----------------------------------------------------------------------------
-- Each row stores:
--   - `prev_hash`: SHA-256 hex digest of the previous row's `entry_hash`
--                  (or 64 zeros for the genesis record).
--   - `entry_hash`: SHA-256(seq || '|' || company_id || '|' || actor_user_id ||
--                   '|' || action || '|' || target_id || '|' || metadata_json ||
--                   '|' || created_at || '|' || prev_hash)
--   - Triggers below block UPDATE and DELETE at the database engine level.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS immutable_audit_logs (
    seq                     INTEGER PRIMARY KEY AUTOINCREMENT,
    id                      TEXT NOT NULL UNIQUE,               -- UUID v4
    company_id              TEXT NOT NULL,
    actor_user_id           TEXT,                               -- NULL for system/unauthenticated events
    actor_device_uuid       TEXT,
    action                  TEXT NOT NULL,                      -- e.g. 'SESSION_START', 'UAC_ELEVATE', 'FILE_TRANSFER'
    target_type             TEXT NOT NULL,                      -- 'device', 'user', 'policy', 'session'
    target_id               TEXT NOT NULL,
    source_ip               TEXT,
    severity                TEXT NOT NULL DEFAULT 'info'
                            CHECK (severity IN ('info', 'warning', 'critical')),
    metadata_json           TEXT NOT NULL DEFAULT '{}',         -- Sanitized context (NEVER secrets)
    prev_hash               TEXT NOT NULL CHECK (length(prev_hash) = 64),
    entry_hash              TEXT NOT NULL UNIQUE CHECK (length(entry_hash) = 64),
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (company_id) REFERENCES company_profile(id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_audit_company_seq ON immutable_audit_logs(company_id, seq DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON immutable_audit_logs(action);

-- Enforce Append-Only Immutability on `immutable_audit_logs`
CREATE TRIGGER IF NOT EXISTS trg_audit_prevent_update
BEFORE UPDATE ON immutable_audit_logs
BEGIN
    SELECT RAISE(ABORT, 'SECURITY_VIOLATION: immutable_audit_logs is append-only; UPDATE is forbidden.');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_prevent_delete
BEFORE DELETE ON immutable_audit_logs
BEGIN
    SELECT RAISE(ABORT, 'SECURITY_VIOLATION: immutable_audit_logs is append-only; DELETE is forbidden.');
END;

-- ----------------------------------------------------------------------------
-- 7. SECURITY NOTIFICATIONS & ALERTS
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS notifications (
    id                      TEXT PRIMARY KEY NOT NULL,          -- UUID v4
    company_id              TEXT NOT NULL,
    recipient_user_id       TEXT,                               -- NULL = broadcast to admins
    category                TEXT NOT NULL
                            CHECK (category IN ('security_alert', 'consent_request', 'device_offline', 'system')),
    title                   TEXT NOT NULL,
    message                 TEXT NOT NULL,
    related_audit_id        TEXT,
    is_read                 INTEGER NOT NULL DEFAULT 0 CHECK (is_read IN (0, 1)),
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (company_id) REFERENCES company_profile(id) ON DELETE CASCADE,
    FOREIGN KEY (recipient_user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (related_audit_id) REFERENCES immutable_audit_logs(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_notifications_recipient ON notifications(recipient_user_id, is_read);

-- ----------------------------------------------------------------------------
-- 8. ZERO-KNOWLEDGE SIGNALING SESSIONS (WebRTC SDP + Ephemeral X25519 PubKeys)
-- ----------------------------------------------------------------------------
-- Cloudflare Worker ONLY relays opaque SDP + Ephemeral X25519 Public Keys.
-- Shared Session Keys are derived directly on Controller & Target endpoints.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS signaling_sessions (
    session_id              TEXT PRIMARY KEY NOT NULL,          -- UUID v4
    company_id              TEXT NOT NULL,
    controller_user_id      TEXT NOT NULL,
    target_device_uuid      TEXT NOT NULL,
    requested_scopes_json   TEXT NOT NULL,                      -- JSON array of RBAC scopes
    status                  TEXT NOT NULL DEFAULT 'pending_consent'
                            CHECK (status IN ('pending_consent', 'active', 'rejected', 'closed', 'expired')),
    controller_x25519_pub   TEXT NOT NULL,                      -- Base64 Ephemeral X25519 Public Key
    target_x25519_pub       TEXT,                               -- Base64 Ephemeral X25519 Public Key
    sdp_offer               TEXT NOT NULL,                      -- WebRTC SDP Offer / Tunnel Endpoint
    sdp_answer              TEXT,                               -- WebRTC SDP Answer / Tunnel Endpoint
    controller_ice_json     TEXT NOT NULL DEFAULT '[]',         -- JSON array of ICE candidates
    target_ice_json         TEXT NOT NULL DEFAULT '[]',         -- JSON array of ICE candidates
    expires_at              TEXT NOT NULL,                      -- Short-lived signaling TTL
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    FOREIGN KEY (company_id) REFERENCES company_profile(id) ON DELETE CASCADE,
    FOREIGN KEY (controller_user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (target_device_uuid) REFERENCES devices(device_uuid) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_signaling_target_status ON signaling_sessions(target_device_uuid, status);
CREATE INDEX IF NOT EXISTS idx_signaling_expires ON signaling_sessions(expires_at);

