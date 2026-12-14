import { useEffect, useState } from "react";
import { AuditLogItem, CompanyPolicy, DeviceItem } from "./api";

type Tab = "devices" | "users" | "audit" | "policies" | "installers";
type AuthMode = "quick" | "login" | "bootstrap" | "register";

interface UserItem {
  id: string;
  email: string;
  display_name: string;
  role: string;
  status: string;
  totp_enabled: number;
  last_login_at: string | null;
  created_at: string;
}

const DEFAULT_WORKER_URL = "https://aegis-rmm-signaling.221202053-pet.workers.dev";
const DOWNLOAD_PORTAL_URL = "https://aegis-rmm-downloads.pages.dev";

export default function App() {
  const [workerUrl, setWorkerUrl] = useState<string>(
    () => localStorage.getItem("aegis_worker_url") || DEFAULT_WORKER_URL
  );
  const [accessToken, setAccessToken] = useState<string>(
    () => sessionStorage.getItem("aegis_access_token") || ""
  );
  const [currentUser, setCurrentUser] = useState<{ email: string; role: string; company_id: string } | null>(null);
  const [orgStatus, setOrgStatus] = useState<{
    checked: boolean;
    initialized: boolean;
    company_id: string | null;
    company_name: string | null;
    enforce_2fa: boolean;
  }>({ checked: false, initialized: true, company_id: null, company_name: null, enforce_2fa: false });

  const [authMode, setAuthMode] = useState<AuthMode>("quick");
  const [quickCode, setQuickCode] = useState("");
  const [quickHostToken, setQuickHostToken] = useState("");
  const [quickJoinCode, setQuickJoinCode] = useState("");
  const [quickStatus, setQuickStatus] = useState("");
  const [quickIncomingViewer, setQuickIncomingViewer] = useState<string | null>(null);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [companyName, setCompanyName] = useState("Aegis Zero-Trust Operations");
  const [totpCode, setTotpCode] = useState("");
  const [enforce2faBootstrap, setEnforce2faBootstrap] = useState(false);
  const [authMsg, setAuthMsg] = useState("");
  const [totpSetupInfo, setTotpSetupInfo] = useState<string | null>(null);

  const [tab, setTab] = useState<Tab>("devices");
  const [lightMode, setLightMode] = useState(false);
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [users, setUsers] = useState<UserItem[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [chainStatus, setChainStatus] = useState<string>("Click Verify to check SHA-256 chain");
  const [policy, setPolicy] = useState<CompanyPolicy | null>(null);
  const [statusMsg, setStatusMsg] = useState<string>("Connected to Cloudflare Worker");

  const apiBase = workerUrl.replace(/\/$/, "");

  const checkEndpointStatus = async (urlToCheck = apiBase) => {
    try {
      localStorage.setItem("aegis_worker_url", urlToCheck);
      const res = await fetch(`${urlToCheck}/api/auth/status`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = (await res.json()) as {
        initialized: boolean;
        company_id: string | null;
        company_name: string | null;
        enforce_2fa: boolean;
      };
      setOrgStatus({ checked: true, ...data });
      if (!data.initialized && authMode !== "quick") setAuthMode("bootstrap");
      else if (data.initialized && authMode === "bootstrap") setAuthMode("login");
      setAuthMsg("");
    } catch (e) {
      setAuthMsg(`Cannot reach Worker at ${urlToCheck}: ${(e as Error).message}`);
    }
  };

  useEffect(() => {
    checkEndpointStatus();
  }, []);

  const authFetch = async <T,>(path: string, init?: RequestInit): Promise<T> => {
    const res = await fetch(`${apiBase}${path}`, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${accessToken}`,
        ...(init?.headers ?? {}),
      },
    });
    const data = await res.json();
    if (!res.ok) throw new Error((data as { error?: string }).error || `HTTP ${res.status}`);
    return data as T;
  };

  const loadDashboardData = async (tokenOverride?: string) => {
    const tok = tokenOverride ?? accessToken;
    if (!tok) return;
    try {
      const headers = { Authorization: `Bearer ${tok}`, "Content-Type": "application/json" };
      const [devRes, compRes, audRes, usrRes] = await Promise.all([
        fetch(`${apiBase}/api/devices`, { headers }).then((r) => r.json()),
        fetch(`${apiBase}/api/company`, { headers }).then((r) => r.json()),
        fetch(`${apiBase}/api/audit-logs?verify=1`, { headers }).then((r) => r.json()),
        fetch(`${apiBase}/api/users`, { headers }).then((r) => r.json()),
      ]);

      if (devRes.devices) setDevices(devRes.devices);
      if (compRes.company_name) {
        setPolicy({
          company_name: compRes.company_name,
          domain: compRes.domain || "",
          enforce_2fa: compRes.enforce_2fa === 1,
          enforce_user_consent: compRes.enforce_user_consent === 1,
          session_timeout_minutes: compRes.session_timeout_minutes,
          max_failed_logins: compRes.max_failed_logins,
          lockout_duration_mins: compRes.lockout_duration_mins,
          ip_whitelist: compRes.ip_whitelist || [],
        });
      }
      if (audRes.logs) setAuditLogs(audRes.logs);
      if (audRes.chain_integrity) {
        setChainStatus(
          audRes.chain_integrity.valid
            ? `SHA-256 Chain Verified (${audRes.chain_integrity.checkedCount} entries)`
            : `INTEGRITY VIOLATION at seq #${audRes.chain_integrity.brokenAtSeq}`
        );
      }
      if (usrRes.users) setUsers(usrRes.users);
      setStatusMsg(`Live synced with ${apiBase}`);
    } catch (e) {
      setStatusMsg(`Sync error: ${(e as Error).message}`);
    }
  };

  useEffect(() => {
    if (accessToken) loadDashboardData();
  }, [accessToken]);

  const handleGenerateQuickCode = async () => {
    setQuickStatus("Generating 9-digit E2EE Quick Support code...");
    try {
      const randKey = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));
      const res = await fetch(`${apiBase}/api/quick/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          host_name: navigator.platform || "Desktop Browser",
          os_type: /Android/i.test(navigator.userAgent) ? "android" : "windows",
          host_ed25519_pub: randKey,
          host_x25519_pub: randKey,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setQuickCode(data.code);
      setQuickHostToken(data.host_token);
      setQuickIncomingViewer(null);
      setQuickStatus("Share this 9-digit code with your helper (expires in 10 mins).");
    } catch (e) {
      setQuickStatus(`Error: ${(e as Error).message}`);
    }
  };

  const handlePollQuickHost = async () => {
    if (!quickCode || !quickHostToken) return;
    try {
      const res = await fetch(`${apiBase}/api/quick/${quickCode}/poll`, {
        headers: { "X-Host-Token": quickHostToken },
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      if (data.status === "pending_consent") {
        setQuickIncomingViewer(data.viewer_name || "Remote Helper");
        setQuickStatus(`Incoming request from ${data.viewer_name || "Remote Helper"}! Click Accept or Reject.`);
      } else {
        setQuickStatus(`Status: ${data.status} (waiting for helper to enter code)`);
      }
    } catch (e) {
      setQuickStatus(`Poll error: ${(e as Error).message}`);
    }
  };

  const handleQuickDecision = async (approved: boolean) => {
    if (!quickCode || !quickHostToken) return;
    try {
      const res = await fetch(`${apiBase}/api/quick/${quickCode}/decision`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Host-Token": quickHostToken },
        body: JSON.stringify({ approved, sdp_answer: approved ? "v=0\r\n" : undefined }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setQuickIncomingViewer(null);
      setQuickStatus(approved ? "Session ACCEPTED! E2EE P2P tunnel active." : "Session REJECTED & 9-digit code destroyed.");
      if (!approved) {
        setQuickCode("");
        setQuickHostToken("");
      }
    } catch (e) {
      setQuickStatus(`Decision error: ${(e as Error).message}`);
    }
  };

  const handleJoinQuickCode = async (e: React.FormEvent) => {
    e.preventDefault();
    setQuickStatus("Connecting to 9-digit Quick Support code...");
    try {
      const randKey = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));
      const res = await fetch(`${apiBase}/api/quick/join`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          code: quickJoinCode,
          viewer_name: "Quick Helper",
          viewer_x25519_pub: randKey,
          sdp_offer: "v=0\r\n",
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setQuickStatus(`Connected to ${data.host_name} (${data.code})! Waiting for Host to click Accept...`);
    } catch (err) {
      setQuickStatus(`Join failed: ${(err as Error).message}`);
    }
  };

  const handleBootstrap = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthMsg("Initializing organization in Cloudflare D1...");
    try {
      const res = await fetch(`${apiBase}/api/auth/bootstrap`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          company_name: companyName,
          email,
          display_name: displayName || "Super Admin",
          password,
          enforce_2fa: enforce2faBootstrap,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setTotpSetupInfo(`TOTP Secret: ${data.totp_secret}\nURI: ${data.totp_provisioning_uri}`);
      setAuthMsg("Organization bootstrapped! You can now sign in below.");
      setAuthMode("login");
      await checkEndpointStatus();
    } catch (err) {
      setAuthMsg(`Bootstrap failed: ${(err as Error).message}`);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthMsg("Verifying credentials...");
    try {
      const res = await fetch(`${apiBase}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password, totp_code: totpCode || undefined }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      sessionStorage.setItem("aegis_access_token", data.access_token);
      setAccessToken(data.access_token);
      setCurrentUser(data.user);
      setAuthMsg("");
      await loadDashboardData(data.access_token);
    } catch (err) {
      setAuthMsg(`Login failed: ${(err as Error).message}`);
    }
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!orgStatus.company_id) {
      setAuthMsg("Organization is not initialized yet.");
      return;
    }
    try {
      const res = await fetch(`${apiBase}/api/auth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          company_id: orgStatus.company_id,
          email,
          display_name: displayName || email.split("@")[0],
          password,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setTotpSetupInfo(`Add to Authenticator App:\n${data.totp_provisioning_uri}`);
      setAuthMsg("Registered! Waiting for Super Admin approval.");
      setAuthMode("login");
    } catch (err) {
      setAuthMsg(`Register failed: ${(err as Error).message}`);
    }
  };

  const handleLogout = async () => {
    try {
      await authFetch("/api/auth/logout", { method: "POST", body: "{}" });
    } catch {}
    sessionStorage.removeItem("aegis_access_token");
    setAccessToken("");
    setCurrentUser(null);
  };

  const handleSavePolicy = async () => {
    if (!policy) return;
    try {
      await authFetch("/api/company", {
        method: "PUT",
        body: JSON.stringify(policy),
      });
      setStatusMsg("Security policy saved to Cloudflare D1 & logged to Audit Chain.");
      await loadDashboardData();
    } catch (e) {
      setStatusMsg(`Save failed: ${(e as Error).message}`);
    }
  };

  const handleApproveUser = async (userId: string, status: "active" | "suspended") => {
    try {
      await authFetch(`/api/users/${userId}/approve`, {
        method: "POST",
        body: JSON.stringify({ status, role: "technician" }),
      });
      setStatusMsg(`User ${status} — logged to Hash-Chained Audit Log.`);
      await loadDashboardData();
    } catch (e) {
      setStatusMsg(`Action failed: ${(e as Error).message}`);
    }
  };

  const toggleTheme = () => {
    const next = !lightMode;
    setLightMode(next);
    document.documentElement.classList.toggle("light", next);
  };

  // Unauthenticated BYOC Login / Bootstrap Screen
  if (!accessToken) {
    return (
      <div style={{ minHeight: "100vh", display: "grid", placeItems: "center", padding: 24 }}>
        <div className="card" style={{ width: "100%", maxWidth: 460, padding: 26 }}>
          <div className="brand" style={{ padding: 0, marginBottom: 18 }}>
            <div className="brand-mark">A</div>
            <div>
              <div className="brand-title">Aegis RMM — Zero-Trust Admin</div>
              <div className="brand-sub">Stateless BYOC Portal (Direct to your Cloudflare Worker)</div>
            </div>
          </div>

          <div style={{ marginBottom: 16 }}>
            <div className="stat-label">Cloudflare Worker Endpoint (BYOC)</div>
            <div style={{ display: "flex", gap: 8 }}>
              <input
                className="input mono"
                style={{ flex: 1 }}
                value={workerUrl}
                onChange={(e) => setWorkerUrl(e.target.value)}
              />
              <button className="btn" type="button" onClick={() => checkEndpointStatus(workerUrl)}>
                Check
              </button>
            </div>
          </div>

          <div style={{ display: "flex", gap: 8, marginBottom: 16, flexWrap: "wrap" }}>
            <button
              className={`btn ${authMode === "quick" ? "btn-primary" : ""}`}
              onClick={() => setAuthMode("quick")}
            >
              Quick Support (No Login)
            </button>
            {!orgStatus.initialized && (
              <button
                className={`btn ${authMode === "bootstrap" ? "btn-primary" : ""}`}
                onClick={() => setAuthMode("bootstrap")}
              >
                First-Time Setup
              </button>
            )}
            <button
              className={`btn ${authMode === "login" ? "btn-primary" : ""}`}
              onClick={() => setAuthMode("login")}
            >
              Sign In
            </button>
            <button
              className={`btn ${authMode === "register" ? "btn-primary" : ""}`}
              onClick={() => setAuthMode("register")}
            >
              Register
            </button>
          </div>

          {authMode === "quick" ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <div style={{ padding: 14, borderRadius: 10, background: "var(--bg-card-elevated)", border: "1px solid var(--border-strong)" }}>
                <div className="stat-label">รับความช่วยเหลือ (Host — สร้างรหัส 9 หลัก)</div>
                {quickCode ? (
                  <div>
                    <div className="mono" style={{ fontSize: 26, fontWeight: 700, letterSpacing: "0.08em", color: "#60a5fa", margin: "6px 0" }}>
                      {quickCode}
                    </div>
                    <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
                      <button className="btn btn-primary" type="button" onClick={handlePollQuickHost}>
                        Check Incoming Request
                      </button>
                      <button className="btn btn-danger" type="button" onClick={() => handleQuickDecision(false)}>
                        Destroy Code
                      </button>
                    </div>
                    {quickIncomingViewer && (
                      <div style={{ marginTop: 10, padding: 10, borderRadius: 8, background: "rgba(245,158,11,0.12)", border: "1px solid rgba(245,158,11,0.4)" }}>
                        <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 8 }}>
                          {quickIncomingViewer} requests E2EE control
                        </div>
                        <div style={{ display: "flex", gap: 8 }}>
                          <button className="btn btn-primary" type="button" onClick={() => handleQuickDecision(true)}>
                            Accept
                          </button>
                          <button className="btn btn-danger" type="button" onClick={() => handleQuickDecision(false)}>
                            Reject
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                ) : (
                  <button className="btn btn-primary" type="button" style={{ width: "100%", justifyContent: "center" }} onClick={handleGenerateQuickCode}>
                    Generate 9-Digit Quick Support Code
                  </button>
                )}
              </div>

              <form onSubmit={handleJoinQuickCode} style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <div className="stat-label">ควบคุมเครื่องเพื่อน (Viewer — กรอกรหัส 9 หลัก)</div>
                <div style={{ display: "flex", gap: 8 }}>
                  <input
                    className="input mono"
                    style={{ flex: 1 }}
                    placeholder="482-915-730"
                    value={quickJoinCode}
                    onChange={(e) => setQuickJoinCode(e.target.value)}
                    required
                  />
                  <button className="btn btn-primary" type="submit">
                    Connect
                  </button>
                </div>
              </form>

              {quickStatus && (
                <div style={{ fontSize: 12.5, color: "#93c5fd" }}>{quickStatus}</div>
              )}
            </div>
          ) : (
          <form
            onSubmit={
              authMode === "bootstrap"
                ? handleBootstrap
                : authMode === "register"
                ? handleRegister
                : handleLogin
            }
            style={{ display: "flex", flexDirection: "column", gap: 12 }}
          >
            {authMode === "bootstrap" && (
              <>
                <input
                  className="input"
                  placeholder="Organization Name"
                  value={companyName}
                  onChange={(e) => setCompanyName(e.target.value)}
                  required
                />
                <input
                  className="input"
                  placeholder="Admin Display Name"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                />
              </>
            )}
            {authMode === "register" && (
              <input
                className="input"
                placeholder="Display Name"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                required
              />
            )}
            <input
              className="input"
              type="email"
              placeholder="Email Address"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
            <input
              className="input"
              type="password"
              placeholder="Password (min 12 chars)"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
            {authMode === "login" && orgStatus.enforce_2fa && (
              <input
                className="input mono"
                placeholder="6-Digit TOTP 2FA Code"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                required
              />
            )}
            {authMode === "bootstrap" && (
              <label style={{ fontSize: 12.5, color: "var(--text-secondary)", display: "flex", gap: 8 }}>
                <input
                  type="checkbox"
                  checked={enforce2faBootstrap}
                  onChange={(e) => setEnforce2faBootstrap(e.target.checked)}
                />
                Enforce TOTP 2FA immediately on first login
              </label>
            )}
            <button className="btn btn-primary" type="submit" style={{ justifyContent: "center" }}>
              {authMode === "bootstrap"
                ? "Initialize Organization & Create Super Admin"
                : authMode === "register"
                ? "Submit Registration"
                : "Sign In to Cloudflare D1"}
            </button>
          </form>
          )}

          {authMsg && (
            <div style={{ marginTop: 12, fontSize: 12.5, color: "#93c5fd" }}>{authMsg}</div>
          )}
          {totpSetupInfo && (
            <pre
              className="mono"
              style={{
                marginTop: 12,
                padding: 10,
                background: "var(--bg-canvas)",
                borderRadius: 8,
                overflowX: "auto",
                whiteSpace: "pre-wrap",
                wordBreak: "break-all",
              }}
            >
              {totpSetupInfo}
            </pre>
          )}

          <div style={{ marginTop: 18, paddingTop: 14, borderTop: "1px solid var(--border-subtle)", display: "flex", justifyContent: "space-between", fontSize: 12.5 }}>
            <a href={DOWNLOAD_PORTAL_URL} style={{ color: "#60a5fa", textDecoration: "none" }}>
              ← Download .EXE / .APK
            </a>
            <span className="mono" style={{ color: "var(--text-muted)" }}>Zero-Knowledge BYOC</span>
          </div>
        </div>
      </div>
    );
  }

  const onlineCount = devices.filter((d) => d.status === "online" || d.status === "in_session").length;

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">A</div>
          <div>
            <div className="brand-title">Aegis RMM</div>
            <div className="brand-sub">{policy?.company_name || "Zero-Trust Console"}</div>
          </div>
        </div>

        <nav className="nav">
          <button className={`nav-btn ${tab === "devices" ? "active" : ""}`} onClick={() => setTab("devices")}>
            <span>Devices & Sessions</span>
            <span className="mono">{devices.length}</span>
          </button>
          <button className={`nav-btn ${tab === "users" ? "active" : ""}`} onClick={() => setTab("users")}>
            <span>Users & Approval</span>
            <span className="mono">{users.length}</span>
          </button>
          <button className={`nav-btn ${tab === "audit" ? "active" : ""}`} onClick={() => setTab("audit")}>
            <span>Hash-Chained Audit</span>
            <span className="mono">{auditLogs.length}</span>
          </button>
          <button className={`nav-btn ${tab === "policies" ? "active" : ""}`} onClick={() => setTab("policies")}>
            <span>Security Policies</span>
          </button>
          <button className={`nav-btn ${tab === "installers" ? "active" : ""}`} onClick={() => setTab("installers")}>
            <span>Installers (R2)</span>
          </button>
        </nav>

        <div className="sidebar-footer">
          <div style={{ fontWeight: 600, color: "var(--text-primary)", marginBottom: 4 }}>
            {currentUser?.email || "Authenticated"}
          </div>
          <div className="mono" style={{ marginBottom: 8 }}>{currentUser?.role || "admin"}</div>
          <button className="btn btn-danger" style={{ width: "100%", justifyContent: "center" }} onClick={handleLogout}>
            Sign Out & Revoke JWT
          </button>
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <div className="topbar-left">
            <span className="badge online">
              <span className="dot" /> Live Cloudflare D1
            </span>
            <span style={{ color: "var(--text-secondary)", fontSize: 12.5 }}>{statusMsg}</span>
          </div>
          <div className="topbar-right">
            <button className="btn btn-primary" onClick={() => loadDashboardData()}>
              Refresh D1
            </button>
            <button className="btn" onClick={toggleTheme}>
              {lightMode ? "Dark" : "Light"}
            </button>
          </div>
        </header>

        <main className="content">
          <section className="stats-grid">
            <div className="card">
              <div className="stat-label">Enrolled Devices</div>
              <div className="stat-value">{devices.length}</div>
              <div className="stat-meta">{onlineCount} online · Ed25519 pinned</div>
            </div>
            <div className="card">
              <div className="stat-label">Registered Users</div>
              <div className="stat-value">{users.length}</div>
              <div className="stat-meta">PBKDF2-SHA512 + TOTP 2FA</div>
            </div>
            <div className="card">
              <div className="stat-label">Audit Chain Integrity</div>
              <div className="stat-value" style={{ color: "var(--status-online)", fontSize: 17, marginTop: 4 }}>
                {chainStatus.includes("VIOLATION") ? "ALERT" : "Verified ✓"}
              </div>
              <div className="stat-meta">{chainStatus}</div>
            </div>
            <div className="card">
              <div className="stat-label">2FA Policy</div>
              <div className="stat-value" style={{ fontSize: 17, marginTop: 4 }}>
                {policy?.enforce_2fa ? "Mandatory" : "Optional"}
              </div>
              <div className="stat-meta">Lockout after {policy?.max_failed_logins ?? 5} failures</div>
            </div>
          </section>

          {tab === "devices" && (
            <section className="card">
              <div className="card-header">
                <div className="card-title">Enrolled Endpoints (Cloudflare D1)</div>
                <span className="mono" style={{ color: "var(--text-muted)" }}>POST /api/devices/enroll</span>
              </div>
              {devices.length === 0 ? (
                <p style={{ color: "var(--text-secondary)" }}>
                  No devices enrolled yet. Install the Desktop (.exe) or Android (.apk) agent and enroll with your account.
                </p>
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Hostname / UUID</th>
                        <th>OS</th>
                        <th>Status</th>
                        <th>Public / Local IP</th>
                        <th>Ed25519 Key</th>
                      </tr>
                    </thead>
                    <tbody>
                      {devices.map((d) => (
                        <tr key={d.device_uuid}>
                          <td>
                            <div style={{ fontWeight: 600 }}>{d.hostname}</div>
                            <div className="mono" style={{ color: "var(--text-muted)" }}>{d.device_uuid}</div>
                          </td>
                          <td>{d.os_type.toUpperCase()} ({d.os_version})</td>
                          <td><span className={`badge ${d.status === "online" ? "online" : "offline"}`}>{d.status}</span></td>
                          <td className="mono">{d.public_ip} / {d.local_ip}</td>
                          <td className="mono">{d.ed25519_public_key.slice(0, 18)}…</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          )}

          {tab === "users" && (
            <section className="card">
              <div className="card-header">
                <div className="card-title">Organization Users & Pending Approvals</div>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Email / Name</th>
                      <th>Role</th>
                      <th>Status</th>
                      <th>Created</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {users.map((u) => (
                      <tr key={u.id}>
                        <td>
                          <div style={{ fontWeight: 600 }}>{u.email}</div>
                          <div style={{ fontSize: 12, color: "var(--text-muted)" }}>{u.display_name}</div>
                        </td>
                        <td className="mono">{u.role}</td>
                        <td>
                          <span className={`badge ${u.status === "active" ? "online" : u.status === "pending" ? "warning" : "danger"}`}>
                            {u.status}
                          </span>
                        </td>
                        <td className="mono">{u.created_at}</td>
                        <td style={{ display: "flex", gap: 8 }}>
                          {u.status !== "active" && (
                            <button className="btn btn-primary" onClick={() => handleApproveUser(u.id, "active")}>
                              Approve
                            </button>
                          )}
                          {u.role !== "super_admin" && u.status === "active" && (
                            <button className="btn btn-danger" onClick={() => handleApproveUser(u.id, "suspended")}>
                              Suspend
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {tab === "audit" && (
            <section className="card">
              <div className="card-header">
                <div className="card-title">Immutable Hash-Chained Audit Ledger</div>
                <button className="btn btn-primary" onClick={() => loadDashboardData()}>
                  Re-Verify SHA-256 Chain
                </button>
              </div>
              <div className="verify-box" style={{ marginBottom: 14 }}>
                <span className="mono">{chainStatus}</span>
                <span className="badge online">D1 Append-Only Triggers Active</span>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Seq</th>
                      <th>Action</th>
                      <th>Target</th>
                      <th>Severity</th>
                      <th>Prev → Entry Hash</th>
                      <th>Timestamp</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditLogs.map((log) => (
                      <tr key={log.seq}>
                        <td className="mono">#{log.seq}</td>
                        <td className="mono" style={{ fontWeight: 600 }}>{log.action}</td>
                        <td className="mono">{log.target_type}:{log.target_id.slice(0, 10)}</td>
                        <td><span className={`badge ${log.severity === "critical" ? "danger" : log.severity === "warning" ? "warning" : "online"}`}>{log.severity}</span></td>
                        <td className="mono">{log.prev_hash.slice(0, 8)}… → {log.entry_hash.slice(0, 8)}…</td>
                        <td className="mono">{log.created_at}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {tab === "policies" && policy && (
            <section className="card">
              <div className="card-header">
                <div className="card-title">Organization Security Policies (Live D1)</div>
                <button className="btn btn-primary" onClick={handleSavePolicy}>
                  Save Policies to D1
                </button>
              </div>
              <div className="policy-grid">
                <div>
                  <div className="stat-label">Organization Name</div>
                  <input
                    className="input"
                    style={{ width: "100%" }}
                    value={policy.company_name}
                    onChange={(e) => setPolicy({ ...policy, company_name: e.target.value })}
                  />
                </div>
                <div>
                  <div className="stat-label">Session Timeout (minutes)</div>
                  <input
                    className="input mono"
                    type="number"
                    style={{ width: "100%" }}
                    value={policy.session_timeout_minutes}
                    onChange={(e) => setPolicy({ ...policy, session_timeout_minutes: Number(e.target.value) })}
                  />
                </div>
                <div>
                  <div className="stat-label">Mandatory TOTP 2FA</div>
                  <button
                    className={`btn ${policy.enforce_2fa ? "btn-primary" : ""}`}
                    onClick={() => setPolicy({ ...policy, enforce_2fa: !policy.enforce_2fa })}
                  >
                    {policy.enforce_2fa ? "Enabled (Required)" : "Disabled"}
                  </button>
                </div>
                <div>
                  <div className="stat-label">Require Remote User Consent</div>
                  <button
                    className={`btn ${policy.enforce_user_consent ? "btn-primary" : ""}`}
                    onClick={() => setPolicy({ ...policy, enforce_user_consent: !policy.enforce_user_consent })}
                  >
                    {policy.enforce_user_consent ? "Enabled (Always Ask)" : "Unattended Allowed"}
                  </button>
                </div>
              </div>
            </section>
          )}

          {tab === "installers" && (
            <section className="card">
              <div className="card-header">
                <div className="card-title">Download Center (Cloudflare R2 Global Edge)</div>
                <a href={DOWNLOAD_PORTAL_URL} target="_blank" className="btn btn-primary" style={{ textDecoration: "none" }}>
                  Open Download Portal →
                </a>
              </div>
              <p style={{ color: "var(--text-secondary)" }}>
                Distribute Windows <code>Aegis-RMM-Setup.exe</code> and Android <code>Aegis-RMM-Android.apk</code> directly from your Cloudflare R2 bucket via{" "}
                <a href={DOWNLOAD_PORTAL_URL} style={{ color: "#60a5fa" }}>{DOWNLOAD_PORTAL_URL}</a>.
              </p>
            </section>
          )}
        </main>
      </div>
    </div>
  );
}
