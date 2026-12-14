export type UserRole = "super_admin" | "admin" | "technician" | "employee";
export type UserStatus = "pending" | "active" | "suspended";
export type DeviceOsType = "windows" | "macos" | "linux" | "android";
export type DeviceStatus = "online" | "offline" | "in_session" | "quarantined";
export type RbacScope =
  | "view_only"
  | "full_control"
  | "file_transfer"
  | "remote_print"
  | "uac_elevation";

export interface Env {
  DB: D1Database;
  NONCE_KV?: KVNamespace;
  API_SIGNING_SECRET: string;
}

export interface JwtClaims {
  jti: string;
  sub: string;
  company_id: string;
  role: UserRole;
  type: "access" | "refresh" | "session";
  iat: number;
  exp: number;
  session_id?: string;
  target_device_uuid?: string;
  scopes?: RbacScope[];
}

export interface DeviceContext {
  device_uuid: string;
  company_id: string;
  ed25519_public_key: string;
  status: DeviceStatus;
}

export interface AppVariables {
  user?: JwtClaims;
  device?: DeviceContext;
  rawBody?: string;
}

export interface AppBindings {
  Bindings: Env;
  Variables: AppVariables;
}

export interface CompanyRow {
  id: string;
  company_name: string;
  domain: string | null;
  master_ed25519_pubkey: string;
  enforce_2fa: number;
  enforce_user_consent: number;
  ip_whitelist_json: string;
  session_timeout_minutes: number;
  max_failed_logins: number;
  lockout_duration_mins: number;
  created_at: string;
  updated_at: string;
}

export interface UserRow {
  id: string;
  company_id: string;
  email: string;
  display_name: string;
  password_hash: string;
  totp_secret_encrypted: string | null;
  totp_enabled: number;
  role: UserRole;
  status: UserStatus;
  failed_login_attempts: number;
  locked_until: string | null;
  last_login_at: string | null;
  last_login_ip: string | null;
  created_at: string;
  updated_at: string;
}

export interface DeviceRow {
  device_uuid: string;
  company_id: string;
  owner_user_id: string | null;
  hostname: string;
  os_type: DeviceOsType;
  os_version: string;
  agent_version: string;
  hardware_fingerprint: string;
  ed25519_public_key: string;
  public_ip: string | null;
  local_ip: string | null;
  status: DeviceStatus;
  require_consent_override: number | null;
  last_heartbeat_at: string | null;
  registered_at: string;
  updated_at: string;
}

export interface DevicePermissionRow {
  id: string;
  user_id: string;
  device_uuid: string;
  can_view_only: number;
  can_full_control: number;
  can_file_transfer: number;
  can_remote_print: number;
  can_uac_elevation: number;
  granted_by_user_id: string;
  expires_at: string | null;
}

export interface SignalingSessionRow {
  session_id: string;
  company_id: string;
  controller_user_id: string;
  target_device_uuid: string;
  requested_scopes_json: string;
  status: "pending_consent" | "active" | "rejected" | "closed" | "expired";
  controller_x25519_pub: string;
  target_x25519_pub: string | null;
  sdp_offer: string;
  sdp_answer: string | null;
  controller_ice_json: string;
  target_ice_json: string;
  expires_at: string;
  created_at: string;
  updated_at: string;
}
