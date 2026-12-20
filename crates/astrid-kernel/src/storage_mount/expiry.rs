//! Enforce idle time across wall-clock changes and retain the wire expiry.
use super::lease_authority::callback::{IdleDeadline, idle_cutoffs};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Preserve the native provider protocol's one-hour idle window.
const IDLE_TIMEOUT: Duration = Duration::from_hours(1);

#[derive(Clone, Copy)]
struct Clock {
    monotonic: Instant,
    wall: SystemTime,
}

impl Clock {
    fn now() -> Self {
        Self {
            monotonic: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    fn epoch_secs(self) -> Option<u64> {
        Some(self.wall.duration_since(UNIX_EPOCH).ok()?.as_secs())
    }
}

type Deadline = IdleDeadline<Instant>;

fn cutoffs(now: Clock) -> Option<(Instant, u64)> {
    idle_cutoffs(now.epoch_secs(), IDLE_TIMEOUT.as_secs(), || {
        now.monotonic.checked_add(IDLE_TIMEOUT)
    })
}

fn deadline(now: Clock) -> Option<Deadline> {
    let (monotonic, epoch_secs) = cutoffs(now)?;
    Some(Deadline {
        monotonic: Some(monotonic),
        epoch_secs,
    })
}

fn within_idle(cutoff: Option<Instant>, now: Clock) -> bool {
    cutoff.is_some_and(|end| now.monotonic <= end)
}

fn observe(deadline: &mut Deadline, now: Clock) -> bool {
    deadline.observe(within_idle(deadline.monotonic, now), now.epoch_secs())
}

fn renew(deadline: &mut Deadline, sample: impl FnOnce() -> Clock) -> bool {
    deadline.sample_then_renew(|cutoff| {
        let now = sample();
        (within_idle(cutoff, now), now.epoch_secs(), cutoffs(now))
    });
    deadline.monotonic.is_some()
}

pub(super) struct LeaseExpiry(Mutex<Deadline>);

impl LeaseExpiry {
    pub(super) fn new() -> Result<Self, String> {
        deadline(Clock::now())
            .map(|deadline| Self(Mutex::new(deadline)))
            .ok_or_else(|| "cannot establish the native mount lease deadline".to_owned())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Deadline> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn live(&self) -> bool {
        observe(&mut self.lock(), Clock::now())
    }

    pub(super) fn while_live<T>(&self, poll: impl FnOnce() -> T) -> Option<T> {
        let mut deadline = self.lock();
        deadline.sample_then_poll(
            |cutoff| {
                let now = Clock::now();
                (
                    cutoff.is_some_and(|end| now.monotonic <= end),
                    now.epoch_secs(),
                )
            },
            poll,
        )
    }

    pub(super) fn renew(&self) -> bool {
        self.renew_with(Clock::now)
    }

    /// The clock is read only while the deadline lock is held.
    fn renew_with(&self, sample: impl FnOnce() -> Clock) -> bool {
        renew(&mut self.lock(), sample)
    }

    #[cfg(test)]
    pub(super) fn elapse_idle_for_test(&self) {
        self.lock().monotonic = Instant::now().checked_sub(Duration::from_secs(1));
    }

    pub(super) fn epoch_secs(&self) -> u64 {
        self.lock().epoch_secs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clock() -> Clock {
        Clock {
            monotonic: Instant::now(),
            wall: UNIX_EPOCH
                .checked_add(Duration::from_secs(100_000))
                .unwrap(),
        }
    }

    #[test]
    fn reply_poll_holds_the_deadline_lock_and_never_renews_it() {
        let expiry = LeaseExpiry::new().unwrap();
        let epoch = expiry.epoch_secs();
        assert_eq!(
            expiry.while_live(|| {
                assert!(matches!(
                    expiry.0.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                ));
                7
            }),
            Some(7)
        );
        assert!(expiry.0.try_lock().is_ok());
        assert_eq!(expiry.epoch_secs(), epoch);

        expiry.elapse_idle_for_test();
        assert_eq!(
            expiry.while_live(|| panic!("an expired lease cannot poll the transport")),
            None::<()>
        );
        assert!(expiry.0.try_lock().is_ok());
        assert_eq!(expiry.epoch_secs(), epoch);
    }

    #[test]
    fn backward_wall_time_cannot_extend_idle_time_or_revive_a_lease() {
        let start = clock();
        let mut deadline = deadline(start).unwrap();
        let late = Clock {
            monotonic: start.monotonic + IDLE_TIMEOUT + Duration::from_secs(1),
            wall: start.wall - Duration::from_secs(10),
        };
        assert!(!observe(&mut deadline, late));
        assert!(!renew(&mut deadline, || late));
        assert!(!observe(&mut deadline, late));
    }

    #[test]
    fn missing_wall_time_refuses_issuance_and_permanently_closes_a_sampled_lease() {
        let start = clock();
        let missing = Clock {
            wall: UNIX_EPOCH - Duration::from_secs(1),
            ..start
        };
        assert!(deadline(missing).is_none());
        let mut deadline = deadline(start).unwrap();
        assert!(!renew(&mut deadline, || missing));
        assert!(!observe(&mut deadline, start));
    }

    #[test]
    fn renewal_moves_both_deadlines_and_keeps_the_advertised_cutoff() {
        let start = clock();
        let mut deadline = deadline(start).unwrap();
        let active = Clock {
            monotonic: start.monotonic + IDLE_TIMEOUT,
            wall: start.wall + IDLE_TIMEOUT,
        };
        assert!(renew(&mut deadline, || active));
        assert_eq!(
            deadline.epoch_secs,
            active.epoch_secs().unwrap() + IDLE_TIMEOUT.as_secs()
        );
        assert!(observe(
            &mut deadline,
            Clock {
                monotonic: active.monotonic + IDLE_TIMEOUT,
                ..active
            }
        ));
        let after_wall = Clock {
            wall: active.wall + IDLE_TIMEOUT + Duration::from_secs(1),
            ..active
        };
        assert!(!observe(&mut deadline, after_wall));
        assert!(!observe(&mut deadline, active));
    }

    #[test]
    fn renewal_samples_the_clock_under_the_deadline_lock() {
        let expiry = LeaseExpiry::new().unwrap();
        let start = clock();
        assert!(expiry.renew_with(|| {
            assert!(matches!(
                expiry.0.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ));
            start
        }));
        assert!(expiry.0.try_lock().is_ok());
        assert_eq!(
            expiry.epoch_secs(),
            start.epoch_secs().unwrap() + IDLE_TIMEOUT.as_secs()
        );
    }
}
