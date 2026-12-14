/**
 * Quick Support Mode (AnyDesk-Style 9-Digit Code — No Login/Register Required)
 *
 * Security Invariants:
 *  - Zero-Knowledge: Worker ONLY relays opaque SDP + Ephemeral X25519/Ed25519 public keys.
 *  - Ephemeral 9-Digit CSPRNG Code (`XXX-XXX-XXX`) with strict 10-minute TTL in Cloudflare KV.
 *  - Mandatory Explicit Consent: Viewer CANNOT connect until Host calls `/decision` with `approved: true`.
 *  - One-Time Destruction: Closing or rejecting immediately deletes the 9-digit code from KV.
 */

import { Hono } from "hono";
import { rateLimitMiddleware } from "../middleware";
import type { AppBindings } from "../types";

const QUICK_TTL_SECONDS = 600; // 10 minutes

interface QuickSessionRecord {
  code: string;
  host_name: string;
  os_type: string;
  host_ed25519_pub: string;
  host_x25519_pub: string;
  host_token: string;
  status: "waiting" | "pending_consent" | "active" | "rejected";
  viewer_name?: string;
  viewer_x25519_pub?: string;
  viewer_token?: string;
  sdp_offer?: string;
  sdp_answer?: string;
  created_at: string;
  expires_at: string;
}

function generateNineDigitCode(): string {
  const arr = new Uint32Array(3);
  crypto.getRandomValues(arr);
  const p1 = (arr[0] % 900 + 100).toString();
  const p2 = (arr[1] % 900 + 100).toString();
  const p3 = (arr[2] % 900 + 100).toString();
  return `${p1}-${p2}-${p3}`;
}

function normalizeCode(raw: string): string {
  const digits = raw.replace(/\D/g, "");
  if (digits.length !== 9) return "";
  return `${digits.slice(0, 3)}-${digits.slice(3, 6)}-${digits.slice(6, 9)}`;
}

export const quickRoutes = new Hono<AppBindings>();

quickRoutes.post("/create", rateLimitMiddleware(20, 60), async (c) => {
  if (!c.env.NONCE_KV) {
    return c.json({ error: "KV namespace not configured for Quick Support" }, 503);
  }

  const body = await c.req.json<{
    host_name?: string;
    os_type?: string;
    host_ed25519_pub?: string;
    host_x25519_pub?: string;
  }>();

  if (!body.host_ed25519_pub || !body.host_x25519_pub) {
    return c.json({ error: "host_ed25519_pub and host_x25519_pub are required" }, 400);
  }

  // Generate collision-free 9-digit code
  let code = "";
  for (let attempt = 0; attempt < 5; attempt++) {
    const candidate = generateNineDigitCode();
    const exists = await c.env.NONCE_KV.get(`quick:${candidate}`);
    if (!exists) {
      code = candidate;
      break;
    }
  }
  if (!code) {
    return c.json({ error: "Unable to allocate Quick Support code, retry" }, 503);
  }

  const hostToken = crypto.randomUUID();
  const now = Date.now();
  const record: QuickSessionRecord = {
    code,
    host_name: (body.host_name || "Guest Device").slice(0, 64),
    os_type: (body.os_type || "unknown").slice(0, 24),
    host_ed25519_pub: body.host_ed25519_pub,
    host_x25519_pub: body.host_x25519_pub,
    host_token: hostToken,
    status: "waiting",
    created_at: new Date(now).toISOString(),
    expires_at: new Date(now + QUICK_TTL_SECONDS * 1000).toISOString(),
  };

  await c.env.NONCE_KV.put(`quick:${code}`, JSON.stringify(record), {
    expirationTtl: QUICK_TTL_SECONDS,
  });

  return c.json(
    {
      code,
      host_token: hostToken,
      expires_in_seconds: QUICK_TTL_SECONDS,
      expires_at: record.expires_at,
    },
    201
  );
});

quickRoutes.post("/join", rateLimitMiddleware(20, 60), async (c) => {
  if (!c.env.NONCE_KV) {
    return c.json({ error: "KV namespace not configured" }, 503);
  }

  const body = await c.req.json<{
    code?: string;
    viewer_name?: string;
    viewer_x25519_pub?: string;
    sdp_offer?: string;
  }>();

  const code = normalizeCode(body.code || "");
  if (!code || !body.viewer_x25519_pub || !body.sdp_offer) {
    return c.json({ error: "Valid 9-digit code, viewer_x25519_pub, and sdp_offer are required" }, 400);
  }

  const raw = await c.env.NONCE_KV.get(`quick:${code}`);
  if (!raw) {
    return c.json({ error: "Invalid or expired 9-digit Quick Support code" }, 404);
  }

  const record = JSON.parse(raw) as QuickSessionRecord;
  if (record.status !== "waiting") {
    return c.json({ error: "This Quick Support code is already in use" }, 409);
  }

  const viewerToken = crypto.randomUUID();
  record.status = "pending_consent";
  record.viewer_name = (body.viewer_name || "Remote Helper").slice(0, 64);
  record.viewer_x25519_pub = body.viewer_x25519_pub;
  record.viewer_token = viewerToken;
  record.sdp_offer = body.sdp_offer;

  await c.env.NONCE_KV.put(`quick:${code}`, JSON.stringify(record), {
    expirationTtl: QUICK_TTL_SECONDS,
  });

  return c.json({
    code,
    status: record.status,
    viewer_token: viewerToken,
    host_name: record.host_name,
    os_type: record.os_type,
    host_ed25519_pub: record.host_ed25519_pub,
    host_x25519_pub: record.host_x25519_pub,
  });
});

quickRoutes.get("/:code/poll", async (c) => {
  if (!c.env.NONCE_KV) return c.json({ error: "KV unavailable" }, 503);
  const code = normalizeCode(c.req.param("code"));
  const raw = await c.env.NONCE_KV.get(`quick:${code}`);
  if (!raw) return c.json({ error: "Session expired or closed" }, 404);

  const record = JSON.parse(raw) as QuickSessionRecord;
  const hostToken = c.req.header("X-Host-Token");
  const viewerToken = c.req.header("X-Viewer-Token");

  if (hostToken && hostToken === record.host_token) {
    return c.json({
      role: "host",
      status: record.status,
      viewer_name: record.viewer_name ?? null,
      viewer_x25519_pub: record.viewer_x25519_pub ?? null,
      sdp_offer: record.sdp_offer ?? null,
      expires_at: record.expires_at,
    });
  }

  if (viewerToken && viewerToken === record.viewer_token) {
    return c.json({
      role: "viewer",
      status: record.status,
      sdp_answer: record.sdp_answer ?? null,
      expires_at: record.expires_at,
    });
  }

  return c.json({ error: "Unauthorized Quick Support token" }, 401);
});

quickRoutes.post("/:code/decision", async (c) => {
  if (!c.env.NONCE_KV) return c.json({ error: "KV unavailable" }, 503);
  const code = normalizeCode(c.req.param("code"));
  const hostToken = c.req.header("X-Host-Token");
  const raw = await c.env.NONCE_KV.get(`quick:${code}`);
  if (!raw) return c.json({ error: "Session expired or closed" }, 404);

  const record = JSON.parse(raw) as QuickSessionRecord;
  if (!hostToken || hostToken !== record.host_token) {
    return c.json({ error: "Unauthorized host token" }, 401);
  }

  const body = await c.req.json<{ approved?: boolean; sdp_answer?: string }>();
  if (!body.approved) {
    await c.env.NONCE_KV.delete(`quick:${code}`);
    return c.json({ code, status: "rejected" });
  }

  if (!body.sdp_answer) {
    return c.json({ error: "sdp_answer is required when approving" }, 400);
  }

  record.status = "active";
  record.sdp_answer = body.sdp_answer;
  await c.env.NONCE_KV.put(`quick:${code}`, JSON.stringify(record), {
    expirationTtl: QUICK_TTL_SECONDS,
  });

  return c.json({ code, status: "active" });
});

quickRoutes.post("/:code/close", async (c) => {
  if (!c.env.NONCE_KV) return c.json({ error: "KV unavailable" }, 503);
  const code = normalizeCode(c.req.param("code"));
  const raw = await c.env.NONCE_KV.get(`quick:${code}`);
  if (!raw) return c.json({ status: "closed" });

  const record = JSON.parse(raw) as QuickSessionRecord;
  const hostToken = c.req.header("X-Host-Token");
  const viewerToken = c.req.header("X-Viewer-Token");
  if (
    (hostToken && hostToken === record.host_token) ||
    (viewerToken && viewerToken === record.viewer_token)
  ) {
    await c.env.NONCE_KV.delete(`quick:${code}`);
    return c.json({ status: "closed" });
  }

  return c.json({ error: "Unauthorized" }, 401);
});
