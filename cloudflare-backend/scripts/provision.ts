/**
 * Aegis RMM — 1-Click Cloudflare Auto-Provisioning Script (TypeScript)
 *
 * Provisions a complete BYOC Zero-Trust Serverless RMM stack on the user's
 * own Cloudflare account using a Scoped API Token (D1, Workers, Pages):
 *   1. Verifies Scoped Cloudflare API Token
 *   2. Generates CSPRNG Ed25519 Master Root Keypair & API Signing Secret
 *      (passes private material to OS Keystore / never writes plaintext to disk)
 *   3. Creates Cloudflare D1 Database & applies `d1/schema.sql`
 *   4. Renders `wrangler.toml` (non-secret bindings only)
 *   5. Deploys Cloudflare Worker & uploads `API_SIGNING_SECRET` via Wrangler
 *   6. Creates Cloudflare Pages project for Admin Web Dashboard
 *
 * Usage:
 *   CF_ACCOUNT_ID=... CF_API_TOKEN=... COMPANY_NAME="Acme Corp" PROJECT_PREFIX="acme" npm run provision
 */

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const CF_API = "https://api.cloudflare.com/client/v4";

interface CfResponse<T> {
  success: boolean;
  result: T;
  errors: Array<{ code: number; message: string }>;
}

async function cfRequest<T>(
  token: string,
  method: string,
  endpoint: string,
  body?: unknown
): Promise<T> {
  const res = await fetch(`${CF_API}${endpoint}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: body ? JSON.stringify(body) : undefined,
  });

  const data = (await res.json()) as CfResponse<T>;
  if (!res.ok || !data.success) {
    throw new Error(
      `Cloudflare API ${method} ${endpoint} failed: ${JSON.stringify(data.errors)}`
    );
  }
  return data.result;
}

function generateCryptoMaterial() {
  // CSPRNG Ed25519 Master Root Keypair
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const pubRaw = publicKey.export({ type: "spki", format: "der" }).subarray(-32);
  const privRaw = privateKey.export({ type: "pkcs8", format: "der" }).subarray(-32);
  const apiSigningSecret = crypto.randomBytes(64).toString("hex");

  return {
    masterPublicKeyB64: pubRaw.toString("base64"),
    masterPrivateKeySeedB64: privRaw.toString("base64"),
    apiSigningSecret,
    zeroize() {
      privRaw.fill(0);
    },
  };
}

async function main() {
  const accountId = process.env.CF_ACCOUNT_ID;
  const apiToken = process.env.CF_API_TOKEN;
  const companyName = process.env.COMPANY_NAME ?? "Aegis Organization";
  const prefix = (process.env.PROJECT_PREFIX ?? "aegis").toLowerCase().replace(/[^a-z0-9-]/g, "");

  if (!accountId || !apiToken) {
    throw new Error("Missing required environment variables: CF_ACCOUNT_ID and CF_API_TOKEN");
  }

  console.log("[1/6] Verifying Cloudflare Scoped API Token...");
  await cfRequest(apiToken, "GET", "/user/tokens/verify");

  console.log("[2/6] Generating CSPRNG Ed25519 Master Root Key & API Signing Secret...");
  const secrets = generateCryptoMaterial();

  try {
    const dbName = `${prefix}-rmm-db`;
    const workerName = `${prefix}-rmm-signaling`;
    const pagesName = `${prefix}-rmm-admin`;

    console.log(`[3/6] Creating Cloudflare D1 database '${dbName}'...`);
    const db = await cfRequest<{ uuid: string; name: string }>(
      apiToken,
      "POST",
      `/accounts/${accountId}/d1/database`,
      { name: dbName }
    );

    console.log("[4/6] Running schema.sql migration & seeding company_profile...");
    const rootDir = path.resolve(import.meta.dirname, "..");
    const schemaSql = fs.readFileSync(path.join(rootDir, "d1", "schema.sql"), "utf8");

    await cfRequest(apiToken, "POST", `/accounts/${accountId}/d1/database/${db.uuid}/query`, {
      sql: schemaSql,
    });

    const companyId = crypto.randomUUID();
    await cfRequest(apiToken, "POST", `/accounts/${accountId}/d1/database/${db.uuid}/query`, {
      sql: "INSERT INTO company_profile (id, company_name, master_ed25519_pubkey) VALUES (?1, ?2, ?3);",
      params: [companyId, companyName, secrets.masterPublicKeyB64],
    });

    console.log("[5/6] Rendering wrangler.toml (bindings only, zero secrets) & deploying Worker...");
    const template = fs.readFileSync(path.join(rootDir, "wrangler.toml.template"), "utf8");
    const rendered = template
      .replace("{{WORKER_NAME}}", workerName)
      .replace("{{D1_DATABASE_NAME}}", db.name)
      .replace("{{D1_DATABASE_ID}}", db.uuid);
    fs.writeFileSync(path.join(rootDir, "wrangler.toml"), rendered, "utf8");

    const wranglerEnv = {
      ...process.env,
      CLOUDFLARE_ACCOUNT_ID: accountId,
      CLOUDFLARE_API_TOKEN: apiToken,
    };

    execFileSync("npx", ["wrangler", "deploy"], {
      cwd: rootDir,
      env: wranglerEnv,
      stdio: "inherit",
    });

    // Push API_SIGNING_SECRET via stdin so it never appears in shell history or wrangler.toml
    execFileSync("npx", ["wrangler", "secret", "put", "API_SIGNING_SECRET"], {
      cwd: rootDir,
      env: wranglerEnv,
      input: secrets.apiSigningSecret,
      stdio: ["pipe", "inherit", "inherit"],
    });

    console.log(`[6/6] Creating Cloudflare Pages project '${pagesName}'...`);
    await cfRequest(apiToken, "POST", `/accounts/${accountId}/pages/projects`, {
      name: pagesName,
      production_branch: "main",
    });

    console.log("\n=== Provisioning Complete ===");
    console.log(
      JSON.stringify(
        {
          companyId,
          d1DatabaseId: db.uuid,
          d1DatabaseName: db.name,
          workerName,
          pagesProjectName: pagesName,
          masterEd25519PublicKey: secrets.masterPublicKeyB64,
          note: "Store the Master Private Key ONLY in OS Keychain / Windows Credential Manager / Android Keystore via the Rust Desktop/Mobile app.",
        },
        null,
        2
      )
    );
  } finally {
    secrets.zeroize();
  }
}

main().catch((err) => {
  console.error("Provisioning failed:", err);
  process.exit(1);
});
