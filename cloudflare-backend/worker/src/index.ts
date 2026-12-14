/**
 * Aegis RMM — Zero-Trust Serverless Cloudflare Worker Entrypoint (Hono)
 *
 * All responses enforce strict security headers (HSTS, CSP, X-Frame-Options: DENY).
 * Agent endpoints enforce Ed25519 signature + ±15s timestamp + UUIDv4 Nonce anti-replay.
 * User endpoints enforce HS256 JWT + `revoked_tokens` blacklist + Granular RBAC.
 */

import { Hono } from "hono";
import { cors } from "hono/cors";
import { securityHeadersMiddleware } from "./middleware";
import { authRoutes } from "./routes/auth";
import { companyRoutes } from "./routes/company";
import { deviceRoutes } from "./routes/devices";
import { quickRoutes } from "./routes/quick";
import { sessionRoutes } from "./routes/session";
import type { AppBindings } from "./types";

const app = new Hono<AppBindings>();

// Allow BYOC Stateless Admin Dashboard (Cloudflare Pages & local dev) to talk directly to Worker
app.use(
  "*",
  cors({
    origin: "*",
    allowMethods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allowHeaders: [
      "Content-Type",
      "Authorization",
      "X-Device-ID",
      "X-Timestamp",
      "X-Nonce",
      "X-Signature",
      "X-Host-Token",
      "X-Viewer-Token",
    ],
    maxAge: 600,
  })
);

// Enforce hardened security headers on every response
app.use("*", securityHeadersMiddleware);

app.get("/health", (c) =>
  c.json({
    status: "ok",
    service: "aegis-rmm-zero-knowledge-signaling",
    timestamp: Math.floor(Date.now() / 1000),
  })
);

app.route("/api/auth", authRoutes);
app.route("/api", companyRoutes);
app.route("/api/devices", deviceRoutes);
app.route("/api/quick", quickRoutes);
app.route("/api/session", sessionRoutes);

app.notFound((c) => c.json({ error: "Not Found" }, 404));

app.onError((err, c) => {
  console.error("Unhandled Worker error:", err);
  return c.json({ error: "Internal Server Error" }, 500);
});

export default app;
