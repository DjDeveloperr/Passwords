use super::*;

const PLACEMENT_DELAY: Duration = Duration::from_millis(500);

#[derive(Default)]
pub(super) struct SaveDeadline(Option<Instant>);

impl SaveDeadline {
    fn moved(&mut self, now: Instant) {
        self.0 = Some(now + PLACEMENT_DELAY);
    }

    fn remaining(&self, now: Instant) -> Option<Duration> {
        self.0
            .map(|deadline| deadline.saturating_duration_since(now))
    }
}

impl PasswordsApp {
    pub fn placement_changed(&mut self, tx: &mut Tx) {
        self.prefs_save.moved(Instant::now());
        tx.wake_after(PLACEMENT_DELAY);
    }

    pub fn prefs_changed(&mut self) {
        // A pending placement save also includes any intervening settings changes.
        self.prefs_save.0.get_or_insert_with(Instant::now);
    }

    pub(super) fn poll_prefs(&mut self, tx: &mut Tx) {
        match self.prefs_save.remaining(Instant::now()) {
            Some(Duration::ZERO) => self.flush_prefs(tx),
            Some(wait) => tx.wake_after(wait),
            None => {}
        }
    }

    pub fn flush_prefs(&mut self, _: &mut Tx) {
        if self.prefs_save.0.take().is_some() {
            self.prefs.save();
        }
    }
}

#[derive(Default)]
pub(super) struct TotpSchedule {
    expires: Option<i64>,
    pub(super) in_flight: bool,
    retry_at: Option<Instant>,
    failures: u32,
}

impl TotpSchedule {
    pub(super) fn from_vault(vault: &VaultData) -> Self {
        let expires = vault
            .credentials
            .iter()
            .filter(|c| c.has_totp && c.totp_expires > 0)
            .map(|c| c.totp_expires)
            .min();
        Self {
            expires,
            ..Default::default()
        }
    }

    pub(super) fn due(&self, unix: i64, now: Instant) -> bool {
        !self.in_flight
            && self.expires.is_some_and(|expiry| unix >= expiry)
            && self.retry_at.is_none_or(|deadline| now >= deadline)
    }

    pub(super) fn finish(&mut self, vault: &VaultData, unix: i64, now: Instant) {
        let failures = self.failures;
        *self = Self::from_vault(vault);
        // A partial or empty response can leave an expired entry just like a failed RPC.
        if self.due(unix, now) {
            self.retry_at = Some(now + Duration::from_secs((5 << failures).min(60)));
            self.failures = (failures + 1).min(4);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placement_debounce_survives_other_polls_and_restarts_on_move() {
        let mut save = SaveDeadline::default();
        let start = Instant::now();
        assert_eq!(save.remaining(start), None);
        save.moved(start);
        let again = start + Duration::from_millis(400);
        assert_eq!(save.remaining(again), Some(Duration::from_millis(100)));
        save.moved(again);
        assert_eq!(
            save.remaining(start + PLACEMENT_DELAY),
            Some(Duration::from_millis(400))
        );
        assert_eq!(
            save.remaining(again + PLACEMENT_DELAY),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn totp_backoff_covers_stale_results_and_resets_on_success() {
        let mut vault = VaultData::default();
        for expiry in [140, 0, 100] {
            vault.credentials.push(CredentialItem {
                has_totp: true,
                totp_expires: expiry,
                ..Default::default()
            });
        }
        let mut timer = TotpSchedule::from_vault(&vault);
        let mut now = Instant::now();
        assert!(!timer.due(99, now));
        for secs in [5, 10, 20, 40, 60, 60] {
            assert!(timer.due(100, now));
            timer.in_flight = true;
            assert!(!timer.due(100, now));
            timer.finish(&vault, 100, now);
            now += Duration::from_secs(secs);
            assert!(!timer.due(100, now - Duration::from_millis(1)));
        }
        vault.credentials[2].totp_expires = 160;
        timer.finish(&vault, 100, now);
        assert_eq!(timer.failures, 0);
        assert!(!timer.due(139, now));
        assert!(timer.due(140, now));
    }
}
