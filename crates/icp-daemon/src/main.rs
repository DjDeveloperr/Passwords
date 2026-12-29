//! `icp-keychaind` — Native Rust iCloud Keychain daemon & CLI for Linux.
//!
//! Drop-in replacement for `icp_orion_daemon.py`, `icp_orion_passkeys.py`,
//! and `icp_orion_export.py` serving both the `Passwords` desktop app and
//! the `Cirrus` browser.

mod auth;
mod cli;
mod fido2;
mod native_messaging;
mod server;

use icp_vault::hardening::disable_core_dumps;

fn main() {
    // Hardening: disable core dumps and non-root ptrace before touching any key material.
    let _ = disable_core_dumps();

    let code = cli::run();
    std::process::exit(code);
}
