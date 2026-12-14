//! Windows Service (`NT AUTHORITY\SYSTEM`), Secure UAC Elevation,
//! Screen Capture Protection (`WDA_EXCLUDEFROMCAPTURE`), and Local User Priority Guard.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Prevent screen capture / hijacking of sensitive windows (Login, 2FA, Settings)
/// using Win32 `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)`.
#[cfg(target_os = "windows")]
pub fn enable_window_capture_protection(hwnd: isize) -> Result<(), String> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE,
    };
    let ok = unsafe { SetWindowDisplayAffinity(hwnd as *mut core::ffi::c_void, WDA_EXCLUDEFROMCAPTURE) };
    if ok == 0 {
        return Err("SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE) failed".into());
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn enable_window_capture_protection(_hwnd: isize) -> Result<(), String> {
    // On macOS, set NSWindow.sharingType = NSWindowSharingNone via objc2/tauri window API.
    Ok(())
}

/// Command to install the Host Agent as a Windows Service running under `NT AUTHORITY\SYSTEM`
/// so it can render and interact with Windows Secure Desktop / UAC prompts.
pub fn windows_service_install_command(exe_path: &str) -> Vec<String> {
    vec![
        "sc.exe".into(),
        "create".into(),
        "AegisRmmHostService".into(),
        format!("binPath= \"{}\" --service", exe_path),
        "start= auto".into(),
        "obj= LocalSystem".into(),
        "DisplayName= \"Aegis Zero-Trust RMM Host Service\"".into(),
    ]
}

/// Anti-Hijacking & Local User Priority Guard.
/// Immediately locks out remote input whenever the physical user moves the mouse
/// or triggers the `Ctrl+Alt+Del` emergency disconnect.
pub struct InputGuard {
    remote_input_locked: AtomicBool,
    emergency_disconnected: AtomicBool,
    last_local_activity_ms: AtomicU64,
    lockout_grace_ms: u64,
}

impl InputGuard {
    pub fn new(lockout_grace_ms: u64) -> Self {
        Self {
            remote_input_locked: AtomicBool::new(false),
            emergency_disconnected: AtomicBool::new(false),
            last_local_activity_ms: AtomicU64::new(0),
            lockout_grace_ms,
        }
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    /// Called by the OS low-level mouse/keyboard hook when physical user input is detected.
    pub fn on_local_user_mouse_move(&self) {
        self.last_local_activity_ms
            .store(Self::now_ms(), Ordering::SeqCst);
        self.remote_input_locked.store(true, Ordering::SeqCst);
    }

    /// Called when `Ctrl+Alt+Del` or the Emergency Disconnect hotkey is pressed.
    pub fn on_emergency_disconnect(&self) {
        self.remote_input_locked.store(true, Ordering::SeqCst);
        self.emergency_disconnected.store(true, Ordering::SeqCst);
    }

    /// Returns true ONLY if remote input is currently permitted.
    pub fn is_remote_input_allowed(&self) -> bool {
        if self.emergency_disconnected.load(Ordering::SeqCst) {
            return false;
        }
        if self.remote_input_locked.load(Ordering::SeqCst) {
            let elapsed = Self::now_ms().saturating_sub(self.last_local_activity_ms.load(Ordering::SeqCst));
            if elapsed < self.lockout_grace_ms {
                return false;
            }
            self.remote_input_locked.store(false, Ordering::SeqCst);
        }
        true
    }
}

/// Secure UAC Elevation Request — NEVER silent.
/// Requires controller's fresh TOTP 2FA code + visible customer banner notification + audit log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UacElevationRequest {
    pub session_id: String,
    pub controller_email: String,
    pub totp_code: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UacElevationDecision {
    pub approved: bool,
    pub customer_banner_message: String,
    pub audit_action: String,
}

pub fn evaluate_uac_elevation(
    req: &UacElevationRequest,
    totp_verified_by_worker: bool,
    customer_confirmed: bool,
) -> UacElevationDecision {
    let banner = format!(
        "SECURITY NOTICE: {} requested Administrator (UAC) elevation. Reason: {}",
        req.controller_email, req.reason
    );

    if !totp_verified_by_worker {
        return UacElevationDecision {
            approved: false,
            customer_banner_message: banner,
            audit_action: "UAC_ELEVATION_DENIED_2FA".into(),
        };
    }

    if !customer_confirmed {
        return UacElevationDecision {
            approved: false,
            customer_banner_message: banner,
            audit_action: "UAC_ELEVATION_DENIED_BY_USER".into(),
        };
    }

    UacElevationDecision {
        approved: true,
        customer_banner_message: banner,
        audit_action: "UAC_ELEVATION_GRANTED".into(),
    }
}
