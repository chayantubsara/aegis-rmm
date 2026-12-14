export interface DeviceItem {
  device_uuid: string;
  hostname: string;
  os_type: "windows" | "macos" | "linux" | "android";
  os_version: string;
  agent_version: string;
  ed25519_public_key: string;
  public_ip: string;
  local_ip: string;
  status: "online" | "offline" | "in_session" | "quarantined";
  last_heartbeat_at: string;
}

export interface AuditLogItem {
  seq: number;
  id: string;
  action: string;
  target_type: string;
  target_id: string;
  source_ip: string;
  severity: "info" | "warning" | "critical";
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export interface CompanyPolicy {
  company_name: string;
  domain: string;
  enforce_2fa: boolean;
  enforce_user_consent: boolean;
  session_timeout_minutes: number;
  max_failed_logins: number;
  lockout_duration_mins: number;
  ip_whitelist: string[];
}

export const DEMO_DEVICES: DeviceItem[] = [
  {
    device_uuid: "9d2c4f81-118b-4c4e-92a1-8e7b1102fa01",
    hostname: "WIN-FINANCE-04",
    os_type: "windows",
    os_version: "Windows 11 Pro 24H2",
    agent_version: "0.1.0",
    ed25519_public_key: "mX9vQ2L8pZ4rT7kN1bW6yH3cV5fJ0dS8uA2eP4qR9wM=",
    public_ip: "203.150.42.18",
    local_ip: "10.20.4.14",
    status: "online",
    last_heartbeat_at: "2026-12-14T06:46:10Z",
  },
  {
    device_uuid: "4a8e19b0-7731-41f9-8e2d-3f0c910a22b7",
    hostname: "PIXEL-9-OPS-01",
    os_type: "android",
    os_version: "Android 15 (StrongBox TEE)",
    agent_version: "0.1.0",
    ed25519_public_key: "kR4nB7tV2xM9pL1cQ8wF5jH3zD6sG0yN2vK8mP1qE4U=",
    public_ip: "184.22.109.77",
    local_ip: "192.168.1.48",
    status: "in_session",
    last_heartbeat_at: "2026-12-14T06:47:02Z",
  },
  {
    device_uuid: "7f11c3d2-509a-491b-b72c-1c90e441bb08",
    hostname: "UBUNTU-DB-EDGE-02",
    os_type: "linux",
    os_version: "Ubuntu 24.04.1 LTS",
    agent_version: "0.1.0",
    ed25519_public_key: "pL2wX5mN8qR1tY4vB7cF0hJ3kM6sD9zG2nQ5wE8rT1Y=",
    public_ip: "103.86.14.205",
    local_ip: "172.16.0.22",
    status: "online",
    last_heartbeat_at: "2026-12-14T06:45:55Z",
  },
  {
    device_uuid: "e209b4a1-330f-4c99-a011-77bc21a904f3",
    hostname: "MACBOOK-SEC-LEAD",
    os_type: "macos",
    os_version: "macOS 15.2 Sequoia",
    agent_version: "0.1.0",
    ed25519_public_key: "qW7eR4tY1uI8oP5aS2dF9gH6jK3lZ0xC7vB4nM1qW8E=",
    public_ip: "171.96.210.44",
    local_ip: "192.168.50.11",
    status: "offline",
    last_heartbeat_at: "2026-12-14T05:12:00Z",
  },
];

export const DEMO_AUDIT_LOGS: AuditLogItem[] = [
  {
    seq: 42,
    id: "aud-9942",
    action: "SESSION_ACCEPTED",
    target_type: "session",
    target_id: "sess-71f2a9",
    source_ip: "184.22.109.77",
    severity: "info",
    prev_hash: "8c3e1b7a94f2d0e6a1b5c9f3d7e2a4b8c6f0d1e9a3b7c5f2d8e4a6b0c2f9d1e7",
    entry_hash: "4f9a2c6e81b3d5f709a1c3e5b7d9f1a3c5e7b9d1f3a5c7e9b1d3f5a7c9e1b3d5",
    created_at: "2026-12-14T06:47:01Z",
  },
  {
    seq: 41,
    id: "aud-9941",
    action: "UAC_ELEVATION_GRANTED",
    target_type: "device",
    target_id: "9d2c4f81-118b-4c4e-92a1-8e7b1102fa01",
    source_ip: "203.150.42.18",
    severity: "warning",
    prev_hash: "2b4d6f8a0c2e4a6c8e0a2c4e6a8c0e2a4c6e8a0c2e4a6c8e0a2c4e6a8c0e2a4c",
    entry_hash: "8c3e1b7a94f2d0e6a1b5c9f3d7e2a4b8c6f0d1e9a3b7c5f2d8e4a6b0c2f9d1e7",
    created_at: "2026-12-14T06:31:19Z",
  },
  {
    seq: 40,
    id: "aud-9940",
    action: "ACCOUNT_LOCKED",
    target_type: "user",
    target_id: "usr-0192",
    source_ip: "45.142.120.9",
    severity: "critical",
    prev_hash: "0000000000000000000000000000000000000000000000000000000000000000",
    entry_hash: "2b4d6f8a0c2e4a6c8e0a2c4e6a8c0e2a4c6e8a0c2e4a6c8e0a2c4e6a8c0e2a4c",
    created_at: "2026-12-14T06:04:42Z",
  },
];

export async function fetchFromWorker<T>(
  workerUrl: string,
  token: string,
  path: string
): Promise<T> {
  const res = await fetch(`${workerUrl.replace(/\/$/, "")}${path}`, {
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
  });
  if (!res.ok) {
    throw new Error(`Worker API ${path} returned ${res.status}`);
  }
  return (await res.json()) as T;
}
