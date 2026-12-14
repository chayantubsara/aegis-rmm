/**
 * Tamper-Evident Hash-Chained Audit Log Engine
 *
 * Every entry's SHA-256 hash binds its canonical fields + `prev_hash` of the
 * immediately preceding entry for the same company. Combined with D1 triggers
 * that forbid UPDATE/DELETE, any tampering breaks the cryptographic chain.
 */

import { sha256Hex } from "./crypto";

const GENESIS_HASH = "0".repeat(64);

export interface AuditLogInput {
  companyId: string;
  actorUserId?: string | null;
  actorDeviceUuid?: string | null;
  action: string;
  targetType: string;
  targetId: string;
  sourceIp?: string | null;
  severity?: "info" | "warning" | "critical";
  metadata?: Record<string, unknown>;
}

export async function appendAuditLog(
  db: D1Database,
  entry: AuditLogInput
): Promise<{ id: string; entryHash: string }> {
  const latest = await db
    .prepare(
      "SELECT entry_hash FROM immutable_audit_logs WHERE company_id = ?1 ORDER BY seq DESC LIMIT 1"
    )
    .bind(entry.companyId)
    .first<{ entry_hash: string }>();

  const prevHash = latest?.entry_hash ?? GENESIS_HASH;
  const id = crypto.randomUUID();
  const createdAt = new Date().toISOString();
  const metadataJson = JSON.stringify(entry.metadata ?? {});

  const canonical = [
    id,
    entry.companyId,
    entry.actorUserId ?? "",
    entry.actorDeviceUuid ?? "",
    entry.action,
    entry.targetType,
    entry.targetId,
    metadataJson,
    createdAt,
    prevHash,
  ].join("|");

  const entryHash = await sha256Hex(canonical);

  await db
    .prepare(
      `INSERT INTO immutable_audit_logs
       (id, company_id, actor_user_id, actor_device_uuid, action, target_type, target_id, source_ip, severity, metadata_json, prev_hash, entry_hash, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)`
    )
    .bind(
      id,
      entry.companyId,
      entry.actorUserId ?? null,
      entry.actorDeviceUuid ?? null,
      entry.action,
      entry.targetType,
      entry.targetId,
      entry.sourceIp ?? null,
      entry.severity ?? "info",
      metadataJson,
      prevHash,
      entryHash,
      createdAt
    )
    .run();

  return { id, entryHash };
}

export async function verifyAuditChain(
  db: D1Database,
  companyId: string
): Promise<{ valid: boolean; checkedCount: number; brokenAtSeq?: number }> {
  const { results } = await db
    .prepare(
      `SELECT seq, id, company_id, actor_user_id, actor_device_uuid, action, target_type, target_id, metadata_json, prev_hash, entry_hash, created_at
       FROM immutable_audit_logs
       WHERE company_id = ?1
       ORDER BY seq ASC`
    )
    .bind(companyId)
    .all<{
      seq: number;
      id: string;
      company_id: string;
      actor_user_id: string | null;
      actor_device_uuid: string | null;
      action: string;
      target_type: string;
      target_id: string;
      metadata_json: string;
      prev_hash: string;
      entry_hash: string;
      created_at: string;
    }>();

  let expectedPrev = GENESIS_HASH;
  for (const row of results) {
    if (row.prev_hash !== expectedPrev) {
      return { valid: false, checkedCount: results.length, brokenAtSeq: row.seq };
    }
    const canonical = [
      row.id,
      row.company_id,
      row.actor_user_id ?? "",
      row.actor_device_uuid ?? "",
      row.action,
      row.target_type,
      row.target_id,
      row.metadata_json,
      row.created_at,
      row.prev_hash,
    ].join("|");
    const recomputed = await sha256Hex(canonical);
    if (recomputed !== row.entry_hash) {
      return { valid: false, checkedCount: results.length, brokenAtSeq: row.seq };
    }
    expectedPrev = row.entry_hash;
  }

  return { valid: true, checkedCount: results.length };
}
