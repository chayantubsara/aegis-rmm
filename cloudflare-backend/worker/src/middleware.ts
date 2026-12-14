/**
 * Zero-Trust Security Middlewares for Hono + Cloudflare Workers
 *
 * 1. `securityHeadersMiddleware`: HSTS, CSP, X-Frame-Options: DENY, nosniff, etc.
 * 2. `rateLimitMiddleware`: Per-IP + per-route sliding window via KV / Cache API.
 * 3. `jwtAuthMiddleware`: HS256 JWT validation + `revoked_tokens` blacklist check.
 * 4. `deviceAuthMiddleware`: Anti-Spoofing & Anti-Replay for Desktop/Android Agents:
 *    - Enforces `X-Device-ID`, `X-Timestamp`, `X-Nonce` (UUIDv4), `X-Signature` (Ed25519)
 *    - Rejects timestamp skew > 15 seconds
 *    - Rejects replayed nonces via Cloudflare KV (`NONCE_KV`) or Cache API
 *    - Verifies Ed25519 signature over `METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256(BODY)`
 *      using the device's registered `ed25519_public_key` from Cloudflare D1.
 */

import type { MiddlewareHandler } from "hono";
import { sha256Hex, verifyEd25519Signature, verifyJwt } from "./crypto";
import type { AppBindings, DeviceRow, UserRole } from "./types";

const UUID_V4_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const MAX_CLOCK_SKEW_SECONDS = 15;

export function getClientIp(c: { req: { header: (name: string) => string | undefined } }): string {
  return (
    c.req.header("CF-Connecting-IP") ??
    c.req.header("X-Forwarded-For")?.split(",")[0]?.trim() ??
    "0.0.0.0"
  );
}

export const securityHeadersMiddleware: MiddlewareHandler<AppBindings> = async (c, next) => {
  await next();
  c.header("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload");
  c.header(
    "Content-Security-Policy",
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
  );
  c.header("X-Frame-Options", "DENY");
  c.header("X-Content-Type-Options", "nosniff");
  c.header("Referrer-Policy", "no-referrer");
  c.header("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
  c.header("Cache-Control", "no-store");
};

/**
 * Per-IP rate limiter backed by Cloudflare KV (or Cache API fallback).
 */
export function rateLimitMiddleware(
  maxRequests: number,
  windowSeconds: number
): MiddlewareHandler<AppBindings> {
  return async (c, next) => {
    const ip = getClientIp(c);
    const bucket = Math.floor(Date.now() / 1000 / windowSeconds);
    const key = `rl:${c.req.path}:${ip}:${bucket}`;

    let count = 0;
    if (c.env.NONCE_KV) {
      const current = await c.env.NONCE_KV.get(key);
      count = current ? Number.parseInt(current, 10) : 0;
      if (count >= maxRequests) {
        return c.json(
          { error: "Too Many Requests", retry_after_seconds: windowSeconds },
          429
        );
      }
      await c.env.NONCE_KV.put(key, String(count + 1), {
        expirationTtl: Math.max(windowSeconds, 60),
      });
    } else {
      const cache = (caches as unknown as { default: Cache }).default;
      const cacheKey = new Request(`https://ratelimit.aegis.internal/${encodeURIComponent(key)}`);
      const cached = await cache.match(cacheKey);
      if (cached) {
        count = Number.parseInt(await cached.text(), 10) || 0;
      }
      if (count >= maxRequests) {
        return c.json(
          { error: "Too Many Requests", retry_after_seconds: windowSeconds },
          429
        );
      }
      await cache.put(
        cacheKey,
        new Response(String(count + 1), {
          headers: { "Cache-Control": `public, max-age=${windowSeconds}` },
        })
      );
    }

    await next();
  };
}

/**
 * JWT Authentication Middleware + Immediate Revocation Blacklist Check.
 */
export function jwtAuthMiddleware(allowedRoles?: UserRole[]): MiddlewareHandler<AppBindings> {
  return async (c, next) => {
    const authHeader = c.req.header("Authorization");
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      return c.json({ error: "Missing or malformed Authorization header" }, 401);
    }

    const token = authHeader.slice(7).trim();
    const claims = await verifyJwt(token, c.env.API_SIGNING_SECRET);
    if (!claims || claims.type !== "access") {
      return c.json({ error: "Invalid or expired access token" }, 401);
    }

    const revoked = await c.env.DB.prepare("SELECT jti FROM revoked_tokens WHERE jti = ?1")
      .bind(claims.jti)
      .first<{ jti: string }>();
    if (revoked) {
      return c.json({ error: "Token has been revoked" }, 401);
    }

    if (allowedRoles && !allowedRoles.includes(claims.role)) {
      return c.json({ error: "Forbidden: insufficient role privileges" }, 403);
    }

    c.set("user", claims);
    await next();
  };
}

/**
 * Anti-Spoofing & Anti-Replay Middleware for Desktop & Android Agents.
 */
export const deviceAuthMiddleware: MiddlewareHandler<AppBindings> = async (c, next) => {
  const deviceId = c.req.header("X-Device-ID")?.trim();
  const timestampStr = c.req.header("X-Timestamp")?.trim();
  const nonce = c.req.header("X-Nonce")?.trim();
  const signature = c.req.header("X-Signature")?.trim();

  if (!deviceId || !timestampStr || !nonce || !signature) {
    return c.json(
      { error: "Missing required Zero-Trust headers: X-Device-ID, X-Timestamp, X-Nonce, X-Signature" },
      401
    );
  }

  // 1. Validate Timestamp Skew (±15 seconds)
  const ts = Number.parseInt(timestampStr, 10);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > MAX_CLOCK_SKEW_SECONDS) {
    return c.json({ error: "Timestamp skew exceeded (±15s window)" }, 401);
  }

  // 2. Validate UUIDv4 Nonce Format & Check Replay Protection
  if (!UUID_V4_REGEX.test(nonce)) {
    return c.json({ error: "X-Nonce must be a valid UUIDv4" }, 400);
  }

  const nonceKey = `nonce:${deviceId}:${nonce}`;
  if (c.env.NONCE_KV) {
    const seen = await c.env.NONCE_KV.get(nonceKey);
    if (seen) {
      return c.json({ error: "Replay attack detected: nonce already used" }, 401);
    }
    await c.env.NONCE_KV.put(nonceKey, "1", { expirationTtl: 60 });
  } else {
    const cache = (caches as unknown as { default: Cache }).default;
    const cacheReq = new Request(`https://nonce.aegis.internal/${encodeURIComponent(nonceKey)}`);
    const seen = await cache.match(cacheReq);
    if (seen) {
      return c.json({ error: "Replay attack detected: nonce already used" }, 401);
    }
    await cache.put(
      cacheReq,
      new Response("1", { headers: { "Cache-Control": "public, max-age=60" } })
    );
  }

  // 3. Look up Registered Device & Ed25519 Public Key in D1
  const device = await c.env.DB.prepare(
    "SELECT device_uuid, company_id, ed25519_public_key, status FROM devices WHERE device_uuid = ?1"
  )
    .bind(deviceId)
    .first<Pick<DeviceRow, "device_uuid" | "company_id" | "ed25519_public_key" | "status">>();

  if (!device) {
    return c.json({ error: "Unknown device" }, 401);
  }
  if (device.status === "quarantined") {
    return c.json({ error: "Device is quarantined" }, 403);
  }

  // 4. Verify Ed25519 Signature over Canonical Request String
  const rawBody = await c.req.text();
  const bodyHash = await sha256Hex(rawBody);
  const url = new URL(c.req.url);
  const canonicalMessage = `${c.req.method.toUpperCase()}\n${url.pathname}\n${timestampStr}\n${nonce}\n${bodyHash}`;

  const validSig = await verifyEd25519Signature(
    device.ed25519_public_key,
    canonicalMessage,
    signature
  );
  if (!validSig) {
    return c.json({ error: "Invalid Ed25519 device signature" }, 401);
  }

  c.set("device", device);
  c.set("rawBody", rawBody);
  await next();
};
