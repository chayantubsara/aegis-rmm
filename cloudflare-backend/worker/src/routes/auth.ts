/**
 * Authentication & 2FA Routes
 *
 * - POST /api/auth/register : PBKDF2-SHA512 hashing, encrypted TOTP provisioning, status='pending'
 * - POST /api/auth/login    : Account Lockout (>=5 failures), TOTP 2FA verification,
 *                             15m Access Token + 7d Rotating Refresh Token
 * - POST /api/auth/refresh  : Refresh Token rotation + blacklist check
 * - POST /api/auth/logout   : Immediate JWT revocation in `revoked_tokens`
 */

import { Hono } from "hono";
import { appendAuditLog } from "../audit";
import {
  decryptTotpSecret,
  encryptTotpSecret,
  generateTotpSecretBase32,
  hashPassword,
  signJwt,
  verifyJwt,
  verifyPassword,
  verifyTotpCode,
} from "../crypto";
import { getClientIp, jwtAuthMiddleware, rateLimitMiddleware } from "../middleware";
import type { AppBindings, CompanyRow, UserRow } from "../types";

const ACCESS_TOKEN_TTL_SECONDS = 15 * 60; // 15 minutes
const REFRESH_TOKEN_TTL_SECONDS = 7 * 24 * 60 * 60; // 7 days

export const authRoutes = new Hono<AppBindings>();

/**
 * One-time organization & Super Admin bootstrap (only succeeds when DB has 0 companies).
 * Allows immediate first-time setup from the Admin Dashboard without manual SQL seeding.
 */
authRoutes.post("/bootstrap", rateLimitMiddleware(5, 60), async (c) => {
  const existing = await c.env.DB.prepare("SELECT COUNT(*) as cnt FROM company_profile").first<{
    cnt: number;
  }>();
  if (existing && existing.cnt > 0) {
    return c.json({ error: "Organization is already initialized" }, 409);
  }

  const body = await c.req.json<{
    company_name?: string;
    email?: string;
    display_name?: string;
    password?: string;
    enforce_2fa?: boolean;
  }>();

  const companyName = body.company_name?.trim() || "Aegis Zero-Trust Org";
  const email = body.email?.trim().toLowerCase();
  const displayName = body.display_name?.trim() || "Super Admin";
  const password = body.password;

  if (!email || !password || password.length < 12) {
    return c.json({ error: "Valid email and password (min 12 chars) are required" }, 400);
  }

  // Generate an Ed25519 Root Public Key placeholder for web bootstrap (can be rotated by Desktop Wizard)
  const keyPair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const pubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
  let bin = "";
  for (let i = 0; i < pubRaw.length; i++) bin += String.fromCharCode(pubRaw[i]);
  const masterPubB64 = btoa(bin);

  const companyId = crypto.randomUUID();
  const userId = crypto.randomUUID();
  const passwordHash = await hashPassword(password);
  const totpSecret = generateTotpSecretBase32();
  const totpEncrypted = await encryptTotpSecret(totpSecret, c.env.API_SIGNING_SECRET);
  const enforce2fa = body.enforce_2fa ? 1 : 0;

  await c.env.DB.prepare(
    `INSERT INTO company_profile (id, company_name, master_ed25519_pubkey, enforce_2fa, enforce_user_consent)
     VALUES (?1, ?2, ?3, ?4, 1)`
  )
    .bind(companyId, companyName, masterPubB64, enforce2fa)
    .run();

  await c.env.DB.prepare(
    `INSERT INTO users (id, company_id, email, display_name, password_hash, totp_secret_encrypted, totp_enabled, role, status)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'super_admin', 'active')`
  )
    .bind(userId, companyId, email, displayName, passwordHash, totpEncrypted, enforce2fa)
    .run();

  await appendAuditLog(c.env.DB, {
    companyId,
    actorUserId: userId,
    action: "ORG_BOOTSTRAPPED",
    targetType: "policy",
    targetId: companyId,
    sourceIp: getClientIp(c),
    severity: "info",
    metadata: { email, company_name: companyName },
  });

  const otpauthUri = `otpauth://totp/${encodeURIComponent(companyName)}:${encodeURIComponent(email)}?secret=${totpSecret}&issuer=${encodeURIComponent(companyName)}`;

  return c.json(
    {
      status: "bootstrapped",
      company_id: companyId,
      user_id: userId,
      totp_secret: totpSecret,
      totp_provisioning_uri: otpauthUri,
    },
    201
  );
});

authRoutes.get("/status", async (c) => {
  const existing = await c.env.DB.prepare("SELECT id, company_name, enforce_2fa FROM company_profile LIMIT 1").first<{
    id: string;
    company_name: string;
    enforce_2fa: number;
  }>();
  return c.json({
    initialized: Boolean(existing),
    company_id: existing?.id ?? null,
    company_name: existing?.company_name ?? null,
    enforce_2fa: existing?.enforce_2fa === 1,
  });
});

authRoutes.post("/register", rateLimitMiddleware(10, 60), async (c) => {
  const body = await c.req.json<{
    company_id?: string;
    email?: string;
    display_name?: string;
    password?: string;
  }>();

  const companyId = body.company_id?.trim();
  const email = body.email?.trim().toLowerCase();
  const displayName = body.display_name?.trim();
  const password = body.password;

  if (!companyId || !email || !displayName || !password) {
    return c.json({ error: "company_id, email, display_name, and password are required" }, 400);
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return c.json({ error: "Invalid email address" }, 400);
  }
  if (password.length < 12) {
    return c.json({ error: "Password must be at least 12 characters long" }, 400);
  }

  const company = await c.env.DB.prepare("SELECT id, company_name FROM company_profile WHERE id = ?1")
    .bind(companyId)
    .first<Pick<CompanyRow, "id" | "company_name">>();
  if (!company) {
    return c.json({ error: "Organization not found" }, 404);
  }

  const existing = await c.env.DB.prepare("SELECT id FROM users WHERE email = ?1")
    .bind(email)
    .first<{ id: string }>();
  if (existing) {
    return c.json({ error: "Email is already registered" }, 409);
  }

  const userId = crypto.randomUUID();
  const passwordHash = await hashPassword(password);
  const totpSecret = generateTotpSecretBase32();
  const totpEncrypted = await encryptTotpSecret(totpSecret, c.env.API_SIGNING_SECRET);

  await c.env.DB.prepare(
    `INSERT INTO users (id, company_id, email, display_name, password_hash, totp_secret_encrypted, totp_enabled, role, status)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, 'employee', 'pending')`
  )
    .bind(userId, companyId, email, displayName, passwordHash, totpEncrypted)
    .run();

  await appendAuditLog(c.env.DB, {
    companyId,
    actorUserId: userId,
    action: "USER_REGISTERED",
    targetType: "user",
    targetId: userId,
    sourceIp: getClientIp(c),
    severity: "info",
    metadata: { email, status: "pending" },
  });

  const otpauthUri = `otpauth://totp/${encodeURIComponent(company.company_name)}:${encodeURIComponent(email)}?secret=${totpSecret}&issuer=${encodeURIComponent(company.company_name)}`;

  return c.json(
    {
      user_id: userId,
      status: "pending",
      message: "Registration submitted. Awaiting administrator approval.",
      totp_provisioning_uri: otpauthUri,
    },
    201
  );
});

authRoutes.post("/login", rateLimitMiddleware(15, 60), async (c) => {
  const body = await c.req.json<{
    email?: string;
    password?: string;
    totp_code?: string;
  }>();

  const email = body.email?.trim().toLowerCase();
  const password = body.password;
  const totpCode = body.totp_code?.trim();
  const clientIp = getClientIp(c);

  if (!email || !password) {
    return c.json({ error: "email and password are required" }, 400);
  }

  const user = await c.env.DB.prepare("SELECT * FROM users WHERE email = ?1")
    .bind(email)
    .first<UserRow>();

  if (!user) {
    return c.json({ error: "Invalid credentials" }, 401);
  }

  const company = await c.env.DB.prepare("SELECT * FROM company_profile WHERE id = ?1")
    .bind(user.company_id)
    .first<CompanyRow>();
  if (!company) {
    return c.json({ error: "Organization configuration missing" }, 500);
  }

  // Enforce Company IP Whitelist if configured
  const whitelist = JSON.parse(company.ip_whitelist_json || "[]") as string[];
  if (whitelist.length > 0 && !whitelist.includes(clientIp)) {
    await appendAuditLog(c.env.DB, {
      companyId: user.company_id,
      actorUserId: user.id,
      action: "LOGIN_BLOCKED_IP",
      targetType: "user",
      targetId: user.id,
      sourceIp: clientIp,
      severity: "warning",
      metadata: { reason: "ip_not_whitelisted" },
    });
    return c.json({ error: "Access denied from this IP address" }, 403);
  }

  if (user.status !== "active") {
    return c.json({ error: `Account is ${user.status}` }, 403);
  }

  // Check Temporary Account Lockout
  if (user.locked_until && new Date(user.locked_until).getTime() > Date.now()) {
    return c.json(
      { error: "Account temporarily locked due to repeated failed login attempts", locked_until: user.locked_until },
      423
    );
  }

  const passwordValid = await verifyPassword(password, user.password_hash);
  if (!passwordValid) {
    const newFailures = user.failed_login_attempts + 1;
    const shouldLock = newFailures >= company.max_failed_logins;
    const lockedUntil = shouldLock
      ? new Date(Date.now() + company.lockout_duration_mins * 60_000).toISOString()
      : null;

    await c.env.DB.prepare(
      `UPDATE users
       SET failed_login_attempts = ?1, locked_until = ?2, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
       WHERE id = ?3`
    )
      .bind(newFailures, lockedUntil, user.id)
      .run();

    await appendAuditLog(c.env.DB, {
      companyId: user.company_id,
      actorUserId: user.id,
      action: shouldLock ? "ACCOUNT_LOCKED" : "LOGIN_FAILED",
      targetType: "user",
      targetId: user.id,
      sourceIp: clientIp,
      severity: shouldLock ? "critical" : "warning",
      metadata: { failed_attempts: newFailures, locked_until: lockedUntil },
    });

    return c.json({ error: "Invalid credentials" }, 401);
  }

  // Verify TOTP 2FA if enforced by organization or enabled on user
  if (company.enforce_2fa === 1 || user.totp_enabled === 1) {
    if (!totpCode || !user.totp_secret_encrypted) {
      return c.json({ error: "TOTP 2FA code is required" }, 401);
    }
    const secretBase32 = await decryptTotpSecret(
      user.totp_secret_encrypted,
      c.env.API_SIGNING_SECRET
    );
    const totpValid = await verifyTotpCode(secretBase32, totpCode);
    if (!totpValid) {
      await appendAuditLog(c.env.DB, {
        companyId: user.company_id,
        actorUserId: user.id,
        action: "LOGIN_2FA_FAILED",
        targetType: "user",
        targetId: user.id,
        sourceIp: clientIp,
        severity: "warning",
      });
      return c.json({ error: "Invalid TOTP 2FA code" }, 401);
    }
  }

  // Reset failed login counter & update last login metadata
  await c.env.DB.prepare(
    `UPDATE users
     SET failed_login_attempts = 0, locked_until = NULL,
         last_login_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
         last_login_ip = ?1,
         updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
     WHERE id = ?2`
  )
    .bind(clientIp, user.id)
    .run();

  const nowSec = Math.floor(Date.now() / 1000);
  const accessToken = await signJwt(
    {
      jti: crypto.randomUUID(),
      sub: user.id,
      company_id: user.company_id,
      role: user.role,
      type: "access",
      iat: nowSec,
      exp: nowSec + ACCESS_TOKEN_TTL_SECONDS,
    },
    c.env.API_SIGNING_SECRET
  );

  const refreshToken = await signJwt(
    {
      jti: crypto.randomUUID(),
      sub: user.id,
      company_id: user.company_id,
      role: user.role,
      type: "refresh",
      iat: nowSec,
      exp: nowSec + REFRESH_TOKEN_TTL_SECONDS,
    },
    c.env.API_SIGNING_SECRET
  );

  await appendAuditLog(c.env.DB, {
    companyId: user.company_id,
    actorUserId: user.id,
    action: "LOGIN_SUCCESS",
    targetType: "user",
    targetId: user.id,
    sourceIp: clientIp,
    severity: "info",
  });

  return c.json({
    access_token: accessToken,
    refresh_token: refreshToken,
    token_type: "Bearer",
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    user: {
      id: user.id,
      email: user.email,
      display_name: user.display_name,
      role: user.role,
      company_id: user.company_id,
    },
  });
});

authRoutes.post("/refresh", rateLimitMiddleware(20, 60), async (c) => {
  const body = await c.req.json<{ refresh_token?: string }>();
  if (!body.refresh_token) {
    return c.json({ error: "refresh_token is required" }, 400);
  }

  const claims = await verifyJwt(body.refresh_token, c.env.API_SIGNING_SECRET);
  if (!claims || claims.type !== "refresh") {
    return c.json({ error: "Invalid or expired refresh token" }, 401);
  }

  const revoked = await c.env.DB.prepare("SELECT jti FROM revoked_tokens WHERE jti = ?1")
    .bind(claims.jti)
    .first<{ jti: string }>();
  if (revoked) {
    // Reuse of a rotated refresh token indicates potential token theft
    await appendAuditLog(c.env.DB, {
      companyId: claims.company_id,
      actorUserId: claims.sub,
      action: "REFRESH_TOKEN_REUSE_DETECTED",
      targetType: "user",
      targetId: claims.sub,
      sourceIp: getClientIp(c),
      severity: "critical",
      metadata: { jti: claims.jti },
    });
    return c.json({ error: "Refresh token has been revoked" }, 401);
  }

  // Immediately revoke the consumed refresh token (Rotation)
  await c.env.DB.prepare(
    `INSERT INTO revoked_tokens (jti, user_id, reason, expires_at)
     VALUES (?1, ?2, 'rotated', ?3)`
  )
    .bind(claims.jti, claims.sub, new Date(claims.exp * 1000).toISOString())
    .run();

  const user = await c.env.DB.prepare("SELECT id, company_id, role, status FROM users WHERE id = ?1")
    .bind(claims.sub)
    .first<Pick<UserRow, "id" | "company_id" | "role" | "status">>();
  if (!user || user.status !== "active") {
    return c.json({ error: "Account is no longer active" }, 403);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const newAccessToken = await signJwt(
    {
      jti: crypto.randomUUID(),
      sub: user.id,
      company_id: user.company_id,
      role: user.role,
      type: "access",
      iat: nowSec,
      exp: nowSec + ACCESS_TOKEN_TTL_SECONDS,
    },
    c.env.API_SIGNING_SECRET
  );

  const newRefreshToken = await signJwt(
    {
      jti: crypto.randomUUID(),
      sub: user.id,
      company_id: user.company_id,
      role: user.role,
      type: "refresh",
      iat: nowSec,
      exp: nowSec + REFRESH_TOKEN_TTL_SECONDS,
    },
    c.env.API_SIGNING_SECRET
  );

  return c.json({
    access_token: newAccessToken,
    refresh_token: newRefreshToken,
    token_type: "Bearer",
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
  });
});

authRoutes.post("/logout", jwtAuthMiddleware(), async (c) => {
  const user = c.get("user")!;
  const body = await c.req.json<{ refresh_token?: string }>().catch(() => ({} as { refresh_token?: string }));

  await c.env.DB.prepare(
    `INSERT OR IGNORE INTO revoked_tokens (jti, user_id, reason, expires_at)
     VALUES (?1, ?2, 'logout', ?3)`
  )
    .bind(user.jti, user.sub, new Date(user.exp * 1000).toISOString())
    .run();

  if (body.refresh_token) {
    const refreshClaims = await verifyJwt(body.refresh_token, c.env.API_SIGNING_SECRET);
    if (refreshClaims && refreshClaims.sub === user.sub) {
      await c.env.DB.prepare(
        `INSERT OR IGNORE INTO revoked_tokens (jti, user_id, reason, expires_at)
         VALUES (?1, ?2, 'logout', ?3)`
      )
        .bind(refreshClaims.jti, user.sub, new Date(refreshClaims.exp * 1000).toISOString())
        .run();
    }
  }

  await appendAuditLog(c.env.DB, {
    companyId: user.company_id,
    actorUserId: user.sub,
    action: "LOGOUT",
    targetType: "user",
    targetId: user.sub,
    sourceIp: getClientIp(c),
    severity: "info",
  });

  return c.json({ status: "logged_out" });
});
