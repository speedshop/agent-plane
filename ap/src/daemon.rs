mod client;
mod health;
mod supervisor;
mod types;

#[cfg(test)]
mod tests;

pub use client::{
    fetch_status, send_stop, send_upgrade, write_launchd_plist, write_systemd_unit,
};
pub use supervisor::serve_daemon;
pub use types::{
    DaemonConfig, HealthCheck, HealthStatus, Manifest, ServiceSpec, ServiceState, UpgradeRequest,
};

use anyhow::Result;
use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

pub const DAEMON_DIR: &str = "daemon";
pub const MANIFEST_FILE: &str = "services.json";
pub const SOCKET_FILE: &str = "daemon.sock";
const LOCK_FILE: &str = "daemon.lock";
const LOGS_DIR: &str = "logs";

pub const LAUNCHD_LABEL: &str = "dev.agent-plane.daemon";
pub const LAUNCHD_PLIST_NAME: &str = "dev.agent-plane.daemon.plist";
pub const SYSTEMD_UNIT_NAME: &str = "agent-plane-daemon.service";

const MAX_REQUEST_BYTES: usize = 64 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_millis(500);

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SIGNAL_STOP.store(true, Ordering::SeqCst);
}

/// Entrypoint for `ap daemon`.
pub fn run(home: &Path, uid: u32) -> Result<()> {
    let home = crate::private_home(home, uid, true)?;
    let daemon_dir = crate::ensure_private_dir(&home.join(DAEMON_DIR), uid)?;
    SIGNAL_STOP.store(false, Ordering::SeqCst);
    #[allow(unsafe_code)]
    // SAFETY: `handle_signal` is an async-signal-safe `extern "C"` function that only sets an atomic flag.
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(serve_daemon(daemon_dir, DaemonConfig::default(), None))
}
