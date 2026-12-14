/**
 * Zero-Knowledge Signaling & Mutual Authentication Routes
 *
 * - POST /api/session/request            : Controller requests remote session (RBAC check,
 *                                          ephemeral session token, notification, SDP + X25519 pubkey)
 * - POST /api/session/:sessionId/accept  : Target device (Ed25519 signed) accepts/rejects and
 *                                          submits its Ephemeral X25519 pubkey + SDP Answer
 * - GET  /api/session/:sessionId/signal  : Controller polls signaling state, target X25519 pubkey & SDP
 * - POST /api/session/:sessionId/ice     : Exchange ICE candidates (Controller via JWT, Target via Ed25519)
 */

import { Hono } from "hono";
import { appendAuditLog } from "../audit";
import { signJwt } from "../crypto";
import { deviceAuthMiddleware, getClientIp, jwtAuthMiddleware } from "../middleware";
import type {
  AppBindings,
  CompanyRow,
  DevicePermissionRow,
  DeviceRow,
  RbacScope,
  SignalingSessionRow,
} from "../types";

const SESSION_SIGNAL_TTL_SECONDS = 5 * 60; // 5 minutes for handshake completion

function hasRequiredScopes(perm: DevicePermissionRow, scopes: RbacScope[]): boolean {
  for (const scope of scopes) {
    if (scope === "view_only" && perm.can_view_only !== 1) return false;
    if (scope === "full_control" && perm.can_full_control !== 1) return false;
    if (scope === "file_transfer" && perm.can_file_transfer !== 1) return false;
    if (scope === "remote_print" && perm.can_remote_print !== 1) return false;
    if (scope === "uac_elevation" && perm.can_uac_elevation !== 1) return false;
  }
  return true;
}

export const sessionRoutes = new Hono<AppBindings>();

sessionRoutes.post("/request", jwtAuthMiddleware(), async (c) => {
  const user = c.get("user")!;
  const body = await c.req.json<{
    target_device_uuid?: string;
    requested_scopes?: RbacScope[];
    controller_x25519_pub?: string;
    sdp_offer?: string;
  }>();

  if (
    !body.target_device_uuid ||
    !body.requested_scopes ||
    body.requested_scopes.length === 0 ||
    !body.controller_x25519_pub ||
    !body.sdp_offer
  ) {
    return c.json(
      { error: "target_device_uuid, requested_scopes, controller_x25519_pub, and sdp_offer are required" },
      400
    );
  }

  const device = await c.env.DB.prepare(
    "SELECT * FROM devices WHERE device_uuid = ?1 AND company_id = ?2"
  )
    .bind(body.target_device_uuid, user.company_id)
    .first<DeviceRow>();

  if (!device) {
    return c.json({ error: "Target device not found in your organization" }, 404);
  }
  if (device.status === "quarantined") {
    return c.json({ error: "Target device is quarantined" }, 403);
  }

  // Enforce Granular RBAC (super_admin bypasses explicit row; others require valid non-expired permission)
  if (user.role !== "super_admin") {
    const perm = await c.env.DB.prepare(
      `SELECT * FROM device_permissions
       WHERE user_id = ?1 AND device_uuid = ?2
         AND (expires_at IS NULL OR expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`
    )
      .bind(user.sub, device.device_uuid)
      .first<DevicePermissionRow>();

    if (!perm || !hasRequiredScopes(perm, body.requested_scopes)) {
      await appendAuditLog(c.env.DB, {
        companyId: user.company_id,
        actorUserId: user.sub,
        action: "SESSION_RBAC_DENIED",
        targetType: "device",
        targetId: device.device_uuid,
        sourceIp: getClientIp(c),
        severity: "warning",
        metadata: { requested_scopes: body.requested_scopes },
      });
      return c.json({ error: "Forbidden: insufficient device permissions" }, 403);
    }
  }

  const company = await c.env.DB.prepare("SELECT enforce_user_consent FROM company_profile WHERE id = ?1")
    .bind(user.company_id)
    .first<Pick<CompanyRow, "enforce_user_consent">>();

  const requireConsent =
    device.require_consent_override !== null
      ? device.require_consent_override === 1
      : (company?.enforce_user_consent ?? 1) === 1;

  const sessionId = crypto.randomUUID();
  const nowSec = Math.floor(Date.now() / 1000);
  const expiresAt = new Date((nowSec + SESSION_SIGNAL_TTL_SECONDS) * 1000).toISOString();

  await c.env.DB.prepare(
    `INSERT INTO signaling_sessions
     (session_id, company_id, controller_user_id, target_device_uuid, requested_scopes_json,
      status, controller_x25519_pub, sdp_offer, expires_at)
     VALUES (?1, ?2, ?3, ?4, ?5, 'pending_consent', ?6, ?7, ?8)`
  )
    .bind(
      sessionId,
      user.company_id,
      user.sub,
      device.device_uuid,
      JSON.stringify(body.requested_scopes),
      body.controller_x25519_pub,
      body.sdp_offer,
      expiresAt
    )
    .run();

  const ephemeralSessionToken = await signJwt(
    {
      jti: crypto.randomUUID(),
      sub: user.sub,
      company_id: user.company_id,
      role: user.role,
      type: "session",
      session_id: sessionId,
      target_device_uuid: device.device_uuid,
      scopes: body.requested_scopes,
      iat: nowSec,
      exp: nowSec + SESSION_SIGNAL_TTL_SECONDS,
    },
    c.env.API_SIGNING_SECRET
  );

  const audit = await appendAuditLog(c.env.DB, {
    companyId: user.company_id,
    actorUserId: user.sub,
    action: "SESSION_REQUESTED",
    targetType: "session",
    targetId: sessionId,
    sourceIp: getClientIp(c),
    severity: "info",
    metadata: {
      target_device_uuid: device.device_uuid,
      scopes: body.requested_scopes,
      require_consent: requireConsent,
    },
  });

  // Notify target device owner
  await c.env.DB.prepare(
    `INSERT INTO notifications (id, company_id, recipient_user_id, category, title, message, related_audit_id)
     VALUES (?1, ?2, ?3, 'consent_request', ?4, ?5, ?6)`
  )
    .bind(
      crypto.randomUUID(),
      user.company_id,
      device.owner_user_id,
      "Remote Session Request",
      `Session ${sessionId} requested on ${device.hostname} (scopes: ${body.requested_scopes.join(", ")})`,
      audit.id
    )
    .run();

  return c.json(
    {
      session_id: sessionId,
      ephemeral_session_token: ephemeralSessionToken,
      target_ed25519_public_key: device.ed25519_public_key,
      require_user_consent: requireConsent,
      expires_at: expiresAt,
    },
    201
  );
});

sessionRoutes.post("/:sessionId/accept", deviceAuthMiddleware, async (c) => {
  const device = c.get("device")!;
  const sessionId = c.req.param("sessionId");
  const body = JSON.parse(c.get("rawBody") || "{}") as {
    approved?: boolean;
    target_x25519_pub?: string;
    sdp_answer?: string;
  };

  const session = await c.env.DB.prepare(
    "SELECT * FROM signaling_sessions WHERE session_id = ?1 AND target_device_uuid = ?2"
  )
    .bind(sessionId, device.device_uuid)
    .first<SignalingSessionRow>();

  if (!session) {
    return c.json({ error: "Signaling session not found" }, 404);
  }
  if (session.status !== "pending_consent") {
    return c.json({ error: `Session is already ${session.status}` }, 409);
  }

  if (!body.approved) {
    await c.env.DB.prepare(
      `UPDATE signaling_sessions SET status = 'rejected', updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
       WHERE session_id = ?1`
    )
      .bind(sessionId)
      .run();

    await appendAuditLog(c.env.DB, {
      companyId: device.company_id,
      actorDeviceUuid: device.device_uuid,
      action: "SESSION_REJECTED",
      targetType: "session",
      targetId: sessionId,
      sourceIp: getClientIp(c),
      severity: "info",
    });

    return c.json({ session_id: sessionId, status: "rejected" });
  }

  if (!body.target_x25519_pub || !body.sdp_answer) {
    return c.json({ error: "target_x25519_pub and sdp_answer are required when approving" }, 400);
  }

  await c.env.DB.prepare(
    `UPDATE signaling_sessions
     SET status = 'active', target_x25519_pub = ?1, sdp_answer = ?2,
         updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
     WHERE session_id = ?3`
  )
    .bind(body.target_x25519_pub, body.sdp_answer, sessionId)
    .run();

  await appendAuditLog(c.env.DB, {
    companyId: device.company_id,
    actorDeviceUuid: device.device_uuid,
    action: "SESSION_ACCEPTED",
    targetType: "session",
    targetId: sessionId,
    sourceIp: getClientIp(c),
    severity: "info",
  });

  return c.json({ session_id: sessionId, status: "active" });
});

sessionRoutes.get("/:sessionId/signal", jwtAuthMiddleware(), async (c) => {
  const user = c.get("user")!;
  const sessionId = c.req.param("sessionId");

  const session = await c.env.DB.prepare(
    "SELECT * FROM signaling_sessions WHERE session_id = ?1 AND controller_user_id = ?2"
  )
    .bind(sessionId, user.sub)
    .first<SignalingSessionRow>();

  if (!session) {
    return c.json({ error: "Signaling session not found" }, 404);
  }

  return c.json({
    session_id: session.session_id,
    status: session.status,
    target_x25519_pub: session.target_x25519_pub,
    sdp_answer: session.sdp_answer,
    target_ice: JSON.parse(session.target_ice_json || "[]"),
    expires_at: session.expires_at,
  });
});

sessionRoutes.post("/:sessionId/ice/controller", jwtAuthMiddleware(), async (c) => {
  const user = c.get("user")!;
  const sessionId = c.req.param("sessionId");
  const body = await c.req.json<{ candidate?: unknown }>();
  if (!body.candidate) return c.json({ error: "candidate is required" }, 400);

  const session = await c.env.DB.prepare(
    "SELECT controller_ice_json FROM signaling_sessions WHERE session_id = ?1 AND controller_user_id = ?2"
  )
    .bind(sessionId, user.sub)
    .first<{ controller_ice_json: string }>();
  if (!session) return c.json({ error: "Session not found" }, 404);

  const list = JSON.parse(session.controller_ice_json || "[]") as unknown[];
  list.push(body.candidate);

  await c.env.DB.prepare(
    `UPDATE signaling_sessions SET controller_ice_json = ?1, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
     WHERE session_id = ?2`
  )
    .bind(JSON.stringify(list), sessionId)
    .run();

  return c.json({ status: "ice_added", count: list.length });
});

sessionRoutes.post("/:sessionId/ice/target", deviceAuthMiddleware, async (c) => {
  const device = c.get("device")!;
  const sessionId = c.req.param("sessionId");
  const body = JSON.parse(c.get("rawBody") || "{}") as { candidate?: unknown };
  if (!body.candidate) return c.json({ error: "candidate is required" }, 400);

  const session = await c.env.DB.prepare(
    "SELECT target_ice_json FROM signaling_sessions WHERE session_id = ?1 AND target_device_uuid = ?2"
  )
    .bind(sessionId, device.device_uuid)
    .first<{ target_ice_json: string }>();
  if (!session) return c.json({ error: "Session not found" }, 404);

  const list = JSON.parse(session.target_ice_json || "[]") as unknown[];
  list.push(body.candidate);

  await c.env.DB.prepare(
    `UPDATE signaling_sessions SET target_ice_json = ?1, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
     WHERE session_id = ?2`
  )
    .bind(JSON.stringify(list), sessionId)
    .run();

  return c.json({ status: "ice_added", count: list.length });
});
