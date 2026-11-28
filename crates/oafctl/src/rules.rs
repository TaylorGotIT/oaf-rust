// SPDX-License-Identifier: MIT
//! iptables NFQUEUE rule lifecycle + graceful-shutdown signal handling.

use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{bail, Context, Result};

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: libc::c_int) {
    // Signal handlers must stay async-signal-safe: only flip a flag here.
    SHUTDOWN.store(true, Ordering::SeqCst);
}

/// Install SIGTERM/SIGINT handlers that request a graceful shutdown.
pub fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as libc::sighandler_t);
    }
}

/// Whether a shutdown signal has been received.
pub fn shutdown_requested() -> bool {
    SHUTDOWN.load(Ordering::SeqCst)
}

fn rule_args(queue: u16, chain: &str, insert: bool) -> Vec<String> {
    vec![
        if insert { "-I" } else { "-D" }.to_string(),
        chain.to_string(),
        "-j".to_string(),
        "NFQUEUE".to_string(),
        "--queue-num".to_string(),
        queue.to_string(),
        // Fail-open: if no userspace listener, let packets pass instead of
        // black-holing the LAN when the daemon dies.
        "--queue-bypass".to_string(),
    ]
}

fn run_iptables(args: &[String]) -> Result<()> {
    let out = Command::new("iptables")
        .args(args)
        .output()
        .context("failed to run iptables (is it installed?)")?;
    if !out.status.success() {
        bail!(
            "iptables {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Install `<chain> -> NFQUEUE --queue-num N --queue-bypass`.
///
/// Any stale copy from a previous crash is removed first, so a restart cannot
/// stack duplicate rules.
pub fn install(queue: u16, chain: &str) -> Result<()> {
    let _ = run_iptables(&rule_args(queue, chain, false));
    run_iptables(&rule_args(queue, chain, true))
}

/// Remove the rule installed by [`install`]; errors are ignored (best effort).
pub fn remove(queue: u16, chain: &str) {
    let _ = run_iptables(&rule_args(queue, chain, false));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_args_insert_and_delete() {
        let a = rule_args(1, "FORWARD", true);
        assert_eq!(a[0], "-I");
        assert!(a.contains(&"NFQUEUE".to_string()));
        assert!(a.contains(&"--queue-bypass".to_string()));

        let b = rule_args(2, "OUTPUT", false);
        assert_eq!(b[0], "-D");
        assert!(b.contains(&"2".to_string()));
    }
}
