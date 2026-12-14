/**
 * Device Registry & Heartbeat Routes
 *
 * - POST /api/devices/enroll    : Enrolls a Windows/macOS/Linux/Android device with
 *                                 Proof-of-Possession Ed25519 signature verification.
 * - POST /api/devices/heartbeat : Protected by `deviceAuthMiddleware` (Ed25519 + Nonce + ±15s).
 *                                 Updates online status, IPs, and returns pending signaling requests.
 * - GET  /api/devices           : Lists devices belonging to the authenticated user's company.
 */

import { Hono } from "hono";
import { appendAuditLog } from "../audit";
import { verifyEd25519Signature } from "../crypto";
import { deviceAuthMiddleware, getClientIp, jwtAuthMiddleware } from "../middleware";
import type { AppBindings, DeviceOsType, DeviceStatus } from "../types";

const VALID_OS_TYPES: DeviceOsType[] = ["windows", "macos", "linux", "android"];

export const deviceRoutes = new Hono<AppBindings>();

deviceRoutes.post("/enroll", jwtAuthMiddleware(), async (c) => {
  const user = c.get("user")!;
  const body = await c.req.json<{
    device_uuid?: string;
    hostname?: string;
    os_type?: DeviceOsType;
    os_version?: string;
    agent_version?: string;
    hardware_fingerprint?: string;
    ed25519_public_key?: string;
    local_ip?: string;
    /** Ed25519 signature over `ENROLL:${device_uuid}:${hardware_fingerprint}` proving private key possession */
    proof_of_possession_sig?: string;
  }>();

  if (
    !body.device_uuid ||
    !body.hostname ||
    !body.os_type ||
    !VALID_OS_TYPES.includes(body.os_type) ||
    !body.os_version ||
    !body.agent_version ||
    !body.hardware_fingerprint ||
    !body.ed25519_public_key ||
    !body.proof_of_possession_sig
  ) {
    return c.json({ error: "Missing or invalid device enrollment fields" }, 400);
  }

  // Verify Proof-of-Possession so nobody can register a spoofed public key
  const popMessage = `ENROLL:${body.device_uuid}:${body.hardware_fingerprint}`;
  const popValid = await verifyEd25519Signature(
    body.ed25519_public_key,
    popMessage,
    body.proof_of_possession_sig
  );
  if (!popValid) {
    return c.json({ error: "Invalid Ed25519 Proof-of-Possession signature" }, 401);
  }

  const publicIp = getClientIp(c);

  await c.env.DB.prepare(
    `INSERT INTO devices
     (device_uuid, company_id, owner_user_id, hostname, os_type, os_version, agent_version,
      hardware_fingerprint, ed25519_public_key, public_ip, local_ip, status, last_heartbeat_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'online', strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`
  )
    .bind(
      body.device_uuid,
      user.company_id,
      user.sub,
      body.hostname,
      body.os_type,
      body.os_version,
      body.agent_version,
      body.hardware_fingerprint,
      body.ed25519_public_key,
      publicIp,
      body.local_ip ?? null
    )
    .run();

  await appendAuditLog(c.env.DB, {
    companyId: user.company_id,
    actorUserId: user.sub,
    actorDeviceUuid: body.device_uuid,
    action: "DEVICE_ENROLLED",
    targetType: "device",
    targetId: body.device_uuid,
    sourceIp: publicIp,
    severity: "info",
    metadata: { hostname: body.hostname, os_type: body.os_type },
  });

  return c.json({ status: "enrolled", device_uuid: body.device_uuid }, 201);
});

deviceRoutes.post("/heartbeat", deviceAuthMiddleware, async (c) => {
  const device = c.get("device")!;
  const rawBody = c.get("rawBody") ?? "{}";
  const body = JSON.parse(rawBody || "{}") as {
    local_ip?: string;
    status?: DeviceStatus;
    agent_version?: string;
  };

  const publicIp = getClientIp(c);
  const nextStatus: DeviceStatus =
    body.status === "in_session" || body.status === "online" ? body.status : "online";

  await c.env.DB.prepare(
    `UPDATE devices
     SET public_ip = ?1,
         local_ip = COALESCE(?2, local_ip),
         agent_version = COALESCE(?3, agent_version),
         status = ?4,
         last_heartbeat_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
         updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
     WHERE device_uuid = ?5`
  )
    .bind(publicIp, body.local_ip ?? null, body.agent_version ?? null, nextStatus, device.device_uuid)
    .run();

  // Return any pending Zero-Knowledge signaling requests for this device
  const { results: pendingSessions } = await c.env.DB.prepare(
    `SELECT session_id, controller_user_id, requested_scopes_json, controller_x25519_pub, sdp_offer, expires_at
     FROM signaling_sessions
     WHERE target_device_uuid = ?1
       AND status = 'pending_consent'
       AND expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')`
  )
    .bind(device.device_uuid)
    .all();

  return c.json({
    status: "ok",
    server_time: Math.floor(Date.now() / 1000),
    pending_sessions: pendingSessions,
  });
});

deviceRoutes.get("/", jwtAuthMiddleware(), async (c) => {
  const user = c.get("user")!;
  const { results } = await c.env.DB.prepare(
    `SELECT device_uuid, owner_user_id, hostname, os_type, os_version, agent_version,
            ed25519_public_key, public_ip, local_ip, status, last_heartbeat_at, registered_at
     FROM devices
     WHERE company_id = ?1
     ORDER BY last_heartbeat_at DESC`
  )
    .bind(user.company_id)
    .all();

  return c.json({ devices: results });
});
