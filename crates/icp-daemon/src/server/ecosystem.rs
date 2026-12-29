//! One-way Hub snapshot. No daemon RPC, vault data or login context is serialized.
use super::{DaemonState, Session};
use icp_vault::hardening::write_private_atomic;
use serde::Serialize;
use std::path::PathBuf;

#[derive(Default, Clone, PartialEq, Serialize)]
struct Snapshot {
    signed_in: bool,
    vault_unlocked: bool,
    account_email: Option<String>,
    item_count: usize,
    last_sync_unix: Option<u64>,
    octagon_enrolled: bool,
    daemon_running: bool,
}

#[derive(Default)]
pub(super) struct Publisher {
    path: Option<PathBuf>,
    current: Snapshot,
    published: Option<Snapshot>,
}

impl DaemonState {
    pub(super) fn start_publishing(&mut self) {
        let Some(home) = std::env::var_os("HOME").filter(|s| !s.is_empty()) else {
            return;
        };
        self.hub.path =
            Some(PathBuf::from(home).join(".local/state/passwords/ecosystem-status.json"));
        self.hub.current.daemon_running = true;
        let session = self.io().load_session().ok().flatten();
        let last_success = self.io().load_rate_limit().last_success;
        self.publish_account(session.as_ref(), last_success);
    }

    pub(super) fn publish_account(&mut self, session: Option<&Session>, last_success: f64) {
        let account = session.filter(|s| s.is_logged_in());
        let status = &mut self.hub.current;
        status.signed_in = account.is_some();
        status.octagon_enrolled = account.is_some_and(Session::is_joined);
        status.account_email = account
            .map(|s| s.username.trim())
            .filter(|s| s.contains('@') && !s.contains(char::is_whitespace))
            .map(str::to_owned);
        status.last_sync_unix =
            (status.signed_in && last_success >= 1.0).then_some(last_success as u64);
        self.publish_vault();
    }

    pub(super) fn publish_vault(&mut self) {
        let Some(path) = self.hub.path.as_ref() else {
            return;
        };
        let status = &mut self.hub.current;
        status.vault_unlocked = status.daemon_running && status.signed_in && self.unlocked;
        // TOTP is a property of a password, not an additional item.
        status.item_count = if status.signed_in {
            self.counts.passwords + self.counts.passkeys + self.counts.wifi
        } else {
            0
        };
        if self.hub.published.as_ref() == Some(status) {
            return;
        }
        if let Ok(bytes) = serde_json::to_vec(status) {
            if write_private_atomic(path, &bytes).is_ok() {
                self.hub.published = Some(status.clone());
            } else {
                tracing::warn!("could not update Passwords Hub status");
            }
        }
    }

    pub(super) fn stop_publishing(&mut self) {
        self.hub.current.daemon_running = false;
        self.publish_vault();
        self.hub.path = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use icp_vault::{hw_security::BackendKind, paths::IcpPaths};
    use serde_json::{Value, json};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn private_snapshot_contains_only_hub_fields() {
        let tmp = tempfile::tempdir().unwrap();
        let mut state =
            DaemonState::new_with_backend(IcpPaths::from_dir(tmp.path()), BackendKind::Keyfile);
        let path = tmp.path().join("hub/ecosystem-status.json");
        let read = || serde_json::from_slice::<Value>(&std::fs::read(&path).unwrap()).unwrap();
        state.hub.path = Some(path.clone());
        state.hub.current.daemon_running = true;
        state.unlocked = true;
        state.counts.passwords = 3;
        state.counts.totp = 2;
        state.counts.passkeys = 1;
        state.counts.wifi = 1;
        let session = Session {
            username: "example@example.org".into(),
            dsid: "private-id".into(),
            pet: "private-token".into(),
            octagon: Some(json!({"joined": true, "peer_id":"private"})),
            ..Default::default()
        };
        state.publish_account(Some(&session), 123.9);
        assert_eq!(
            read(),
            json!({
                "signed_in":true, "vault_unlocked":true, "account_email":"example@example.org",
                "item_count":5, "last_sync_unix":123, "octagon_enrolled":true, "daemon_running":true
            })
        );
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        state.config.require_auth_on_reveal = true;
        state.lock_memory();
        assert_eq!(read()["vault_unlocked"], false);
        state.publish_account(None, 0.);
        state.stop_publishing();
        assert_eq!(read(), serde_json::to_value(Snapshot::default()).unwrap());
    }
}
