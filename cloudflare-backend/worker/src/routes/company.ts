/**
 * Company Profile Management & Immutable Audit Log Verification Routes
 *
 * - GET  /api/company     : Read organization profile & security policies
 * - PUT  /api/company     : Update security policies (super_admin / admin only)
 * - GET  /api/audit-logs  : Query hash-chained audit logs (+ optional ?verify=1)
 */

import { Hono } from "hono";
import { appendAuditLog, verifyAuditChain } from "../audit";
import { getClientIp, jwtAuthMiddleware } from "../middleware";
import type { AppBindings, CompanyRow } from "../types";

export const companyRoutes = new Hono<AppBindings>();

companyRoutes.get("/company", jwtAuthMiddleware(), async (c) => {
  const user = c.get("user")!;
  const company = await c.env.DB.prepare("SELECT * FROM company_profile WHERE id = ?1")
    .bind(user.company_id)
    .first<CompanyRow>();

  if (!company) {
    return c.json({ error: "Company profile not found" }, 404);
  }

  return c.json({
    ...company,
    ip_whitelist: JSON.parse(company.ip_whitelist_json || "[]"),
  });
});

companyRoutes.put("/company", jwtAuthMiddleware(["super_admin", "admin"]), async (c) => {
  const user = c.get("user")!;
  const body = await c.req.json<{
    company_name?: string;
    domain?: string | null;
    enforce_2fa?: boolean;
    enforce_user_consent?: boolean;
    ip_whitelist?: string[];
    session_timeout_minutes?: number;
    max_failed_logins?: number;
    lockout_duration_mins?: number;
  }>();

  const existing = await c.env.DB.prepare("SELECT * FROM company_profile WHERE id = ?1")
    .bind(user.company_id)
    .first<CompanyRow>();
  if (!existing) {
    return c.json({ error: "Company profile not found" }, 404);
  }

  const companyName = body.company_name?.trim() || existing.company_name;
  const domain = body.domain !== undefined ? body.domain : existing.domain;
  const enforce2fa = body.enforce_2fa !== undefined ? (body.enforce_2fa ? 1 : 0) : existing.enforce_2fa;
  const enforceConsent =
    body.enforce_user_consent !== undefined
      ? body.enforce_user_consent
        ? 1
        : 0
      : existing.enforce_user_consent;
  const ipWhitelistJson =
    body.ip_whitelist !== undefined
      ? JSON.stringify(body.ip_whitelist)
      : existing.ip_whitelist_json;
  const sessionTimeout = body.session_timeout_minutes ?? existing.session_timeout_minutes;
  const maxFailedLogins = body.max_failed_logins ?? existing.max_failed_logins;
  const lockoutDuration = body.lockout_duration_mins ?? existing.lockout_duration_mins;

  if (sessionTimeout < 5 || sessionTimeout > 1440) {
    return c.json({ error: "session_timeout_minutes must be between 5 and 1440" }, 400);
  }
  if (maxFailedLogins < 3 || maxFailedLogins > 20) {
    return c.json({ error: "max_failed_logins must be between 3 and 20" }, 400);
  }
  if (lockoutDuration < 1 || lockoutDuration > 1440) {
    return c.json({ error: "lockout_duration_mins must be between 1 and 1440" }, 400);
  }

  await c.env.DB.prepare(
    `UPDATE company_profile
     SET company_name = ?1, domain = ?2, enforce_2fa = ?3, enforce_user_consent = ?4,
         ip_whitelist_json = ?5, session_timeout_minutes = ?6, max_failed_logins = ?7,
         lockout_duration_mins = ?8, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
     WHERE id = ?9`
  )
    .bind(
      companyName,
      domain,
      enforce2fa,
      enforceConsent,
      ipWhitelistJson,
      sessionTimeout,
      maxFailedLogins,
      lockoutDuration,
      user.company_id
    )
    .run();

  await appendAuditLog(c.env.DB, {
    companyId: user.company_id,
    actorUserId: user.sub,
    action: "COMPANY_POLICY_UPDATED",
    targetType: "policy",
    targetId: user.company_id,
    sourceIp: getClientIp(c),
    severity: "warning",
    metadata: {
      enforce_2fa: enforce2fa === 1,
      enforce_user_consent: enforceConsent === 1,
      session_timeout_minutes: sessionTimeout,
      max_failed_logins: maxFailedLogins,
    },
  });

  return c.json({ status: "updated", company_id: user.company_id });
});

companyRoutes.get("/audit-logs", jwtAuthMiddleware(["super_admin", "admin"]), async (c) => {
  const user = c.get("user")!;
  const limit = Math.min(Number.parseInt(c.req.query("limit") ?? "50", 10) || 50, 200);
  const shouldVerify = c.req.query("verify") === "1";

  const { results } = await c.env.DB.prepare(
    `SELECT seq, id, actor_user_id, actor_device_uuid, action, target_type, target_id,
            source_ip, severity, metadata_json, prev_hash, entry_hash, created_at
     FROM immutable_audit_logs
     WHERE company_id = ?1
     ORDER BY seq DESC
     LIMIT ?2`
  )
    .bind(user.company_id, limit)
    .all();

  const integrity = shouldVerify ? await verifyAuditChain(c.env.DB, user.company_id) : undefined;

  return c.json({
    logs: results,
    chain_integrity: integrity,
  });
});

companyRoutes.get("/users", jwtAuthMiddleware(["super_admin", "admin"]), async (c) => {
  const user = c.get("user")!;
  const { results } = await c.env.DB.prepare(
    `SELECT id, email, display_name, role, status, totp_enabled, last_login_at, created_at
     FROM users WHERE company_id = ?1 ORDER BY created_at DESC`
  )
    .bind(user.company_id)
    .all();
  return c.json({ users: results });
});

companyRoutes.post("/users/:userId/approve", jwtAuthMiddleware(["super_admin", "admin"]), async (c) => {
  const actor = c.get("user")!;
  const targetUserId = c.req.param("userId");
  const body = await c.req.json<{ role?: string; status?: string }>().catch(() => ({} as { role?: string; status?: string }));
  const nextStatus = body.status === "suspended" ? "suspended" : "active";
  const nextRole =
    body.role && ["admin", "technician", "employee"].includes(body.role) ? body.role : "technician";

  await c.env.DB.prepare(
    `UPDATE users SET status = ?1, role = ?2, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
     WHERE id = ?3 AND company_id = ?4`
  )
    .bind(nextStatus, nextRole, targetUserId, actor.company_id)
    .run();

  await appendAuditLog(c.env.DB, {
    companyId: actor.company_id,
    actorUserId: actor.sub,
    action: nextStatus === "active" ? "USER_APPROVED" : "USER_SUSPENDED",
    targetType: "user",
    targetId: targetUserId,
    sourceIp: getClientIp(c),
    severity: "info",
    metadata: { role: nextRole, status: nextStatus },
  });

  return c.json({ status: nextStatus, role: nextRole, user_id: targetUserId });
});
