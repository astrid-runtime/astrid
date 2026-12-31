//! Lifetime of signed device sessions served by the local daemon.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};

use tokio::sync::watch;

mod phase;
pub use phase::DeviceRetirement;
use phase::{Entry, Phase, RetirementScope};

use super::{DeviceKeyId, DeviceRegistrationId, DeviceRevocationTarget};
use crate::PrincipalId;
use crate::principal::retirement;

/// Failure to establish or retire local device authority.
#[derive(Debug, thiserror::Error)]
pub enum DeviceSessionError {
    /// The device was removed after the handshake started.
    #[error("device retired during handshake")]
    Retired,
    /// The principal is being retired and cannot open a signed session.
    #[error("principal retirement blocks new device sessions")]
    PrincipalRetiring,
    /// The registry cannot establish the state of its entries.
    #[error("device session registry unavailable")]
    Unavailable,
}

/// Shared by the signed handshake and the device-revocation handler.
#[derive(Clone, Default, Debug)]
pub struct DeviceSessions(Arc<Mutex<SessionRegistry>>);

#[derive(Debug, Default)]
struct SessionRegistry {
    entries: Vec<Entry<watch::Sender<bool>>>,
    retiring: HashSet<PrincipalId>,
}

/// A challenge registered before its nonce is sent.
pub struct DeviceChallenge {
    principal: PrincipalId,
    sessions: DeviceSessions,
    signal: watch::Sender<bool>,
    receiver: watch::Receiver<bool>,
}

/// One unkeyed effect retained in the authenticated principal's retirement drain.
pub struct PrincipalEffect {
    retirement: watch::Receiver<bool>,
}

impl PrincipalEffect {
    /// Poll a synchronous admission observation before principal retirement can signal.
    pub fn with_live_poll<T>(&self, effect: impl FnOnce() -> T) -> Option<T> {
        let retirement = self.retirement.borrow();
        phase::poll_live(*retirement, effect)
    }
}

/// Held until the serving future and its transport have been dropped.
#[derive(Debug)]
pub struct DeviceSession {
    principal: PrincipalId,
    fingerprint: DeviceKeyId,
    signal: Arc<SessionSignal>,
    registration: Option<DeviceRegistrationId>,
}

#[derive(Debug)]
struct SessionSignal {
    retirement: watch::Receiver<bool>,
    closed: Mutex<bool>,
}

impl SessionSignal {
    fn new(retirement: watch::Receiver<bool>) -> Arc<Self> {
        Arc::new(Self {
            retirement,
            closed: Mutex::new(false),
        })
    }
}

/// A queued effect may attempt to borrow the original live connection.
/// Keeping this handle does not participate in the retirement drain.
#[derive(Clone, Debug)]
pub struct DeferredDeviceSession {
    principal: PrincipalId,
    fingerprint: DeviceKeyId,
    signal: Weak<SessionSignal>,
    registration: Option<DeviceRegistrationId>,
}

impl DeferredDeviceSession {
    /// Poll a synchronous effect under the original connection's live signal.
    /// Keep both close and retirement guarded through the callback.
    /// The callback must not suspend or re-enter session management.
    #[must_use]
    pub fn with_live_poll<T>(&self, operation: impl FnOnce() -> T) -> Option<T> {
        let signal = self.signal.upgrade()?;
        let closed = signal.closed.lock().ok()?;
        let retired = signal.retirement.borrow();
        phase::poll_deferred_live(*closed, *retired, operation)
    }

    /// Admit against the original connection and retain its retirement channel.
    #[must_use]
    pub fn admit(&self) -> Option<DeviceSession> {
        let signal = self.signal.upgrade()?;
        // Serialize close with receipt construction. The watch read guard
        // independently orders receipt construction against retirement.
        let closed = signal.closed.lock().ok()?;
        let retired = signal.retirement.borrow();
        phase::poll_deferred_live(*closed, *retired, || DeviceSession {
            principal: self.principal.clone(),
            fingerprint: self.fingerprint.clone(),
            signal: SessionSignal::new(signal.retirement.clone()),
            registration: self.registration,
        })
    }
}

impl Drop for DeviceSession {
    fn drop(&mut self) {
        if let Ok(mut closed) = self.signal.closed.lock() {
            *closed = true;
        }
    }
}

impl DeviceSessions {
    /// Register before consulting the profile or issuing a challenge.
    ///
    /// # Errors
    /// Refuses if the principal is retiring or the registry is unavailable.
    pub fn challenge(&self, principal: PrincipalId) -> Result<DeviceChallenge, DeviceSessionError> {
        let (signal, receiver) = watch::channel(false);
        let mut registry = self.0.lock().map_err(|_| DeviceSessionError::Unavailable)?;
        if retirement::fenced(&registry.retiring, &principal) {
            return Err(DeviceSessionError::PrincipalRetiring);
        }
        registry.entries.retain(|entry| !entry.signal.is_closed());
        registry.entries.push(Entry {
            owner: principal.as_str().to_owned(),
            phase: Phase::challenge(),
            signal: signal.clone(),
        });
        Ok(DeviceChallenge {
            principal,
            sessions: self.clone(),
            signal,
            receiver,
        })
    }

    /// Retain an unkeyed effect in the principal drain without binding a device.
    /// # Errors
    /// Refuses if principal retirement closed admission or the registry is unavailable.
    pub fn principal_effect(
        &self,
        principal: &PrincipalId,
    ) -> Result<PrincipalEffect, DeviceSessionError> {
        let challenge = self.challenge(principal.clone())?;
        Ok(PrincipalEffect {
            retirement: challenge.receiver,
        })
    }

    /// Register the challenge before resolving the current profile, then bind the
    /// selected key under the same challenge. A concurrent removal can fence
    /// the pending challenge even when the profile lookup still sees that key.
    ///
    /// # Errors
    /// Returns the lookup error, a registry failure, or retirement during lookup.
    pub fn bind_current(
        &self,
        principal: &PrincipalId,
        key: DeviceKeyId,
        resolve: impl FnOnce(
            &PrincipalId,
            &DeviceKeyId,
        ) -> Result<Option<DeviceRegistrationId>, DeviceSessionError>,
    ) -> Result<DeviceSession, DeviceSessionError> {
        let challenge = self.challenge(principal.clone())?;
        let generation = resolve(principal, &key)?;
        challenge.bind(key, generation)
    }

    /// After durable removal, invalidate outstanding challenges for this key
    /// and wait until every matching admitted connection stops serving.
    ///
    /// # Errors
    /// Returns an error if the registry cannot establish that all sessions drained.
    pub async fn retire(
        &self,
        principal: &PrincipalId,
        key: &DeviceKeyId,
    ) -> Result<(), DeviceSessionError> {
        self.retire_with_receipt(principal, key).await.map(|_| ())
    }

    /// Retire sessions and return the principal and key certified by the registry.
    ///
    /// # Errors
    /// Fails if closure cannot be established for all selected channels.
    pub async fn retire_with_receipt<'a>(
        &self,
        principal: &'a PrincipalId,
        key: &'a DeviceKeyId,
    ) -> Result<DeviceRetirement<'a>, DeviceSessionError> {
        self.retire_selected(principal, key, RetirementScope::Fingerprint)
            .await
    }

    /// Signal the exact registration now without waiting for its transport to close.
    /// Use [`Self::retire_registration`] before acknowledging durable removal.
    ///
    /// # Errors
    /// Refuses if the registry cannot select the current device sessions.
    pub fn begin_registration_retirement(
        &self,
        principal: &PrincipalId,
        target: &DeviceRevocationTarget,
    ) -> Result<(), DeviceSessionError> {
        self.signal_selected(
            principal,
            target.key(),
            RetirementScope::Registration(registration_generation(target.registration())),
        )
        .map(|_| ())
    }

    /// Drain only sessions bound to the removed registration. Pending challenges
    /// are fenced by fingerprint until they have selected a registration.
    ///
    /// # Errors
    /// Fails if closure cannot be established for all selected channels.
    pub async fn retire_registration<'a>(
        &self,
        principal: &'a PrincipalId,
        target: &'a DeviceRevocationTarget,
    ) -> Result<DeviceRetirement<'a>, DeviceSessionError> {
        self.retire_selected(
            principal,
            target.key(),
            RetirementScope::Registration(registration_generation(target.registration())),
        )
        .await
    }

    /// Restore the signed-session admission fence before starting the listener.
    ///
    /// # Errors
    /// Fails if the registry is unavailable.
    pub fn restore_principal_retirement(
        &self,
        principal: PrincipalId,
    ) -> Result<(), DeviceSessionError> {
        let mut registry = self.0.lock().map_err(|_| DeviceSessionError::Unavailable)?;
        retirement::fence(&mut registry.retiring, principal);
        Ok(())
    }

    /// Close admission and drain every existing challenge and signed session.
    ///
    /// Cancelling the drain leaves admission closed. A later drain may wait
    /// again for the same closing channels.
    ///
    /// # Errors
    /// Fails if the registry is unavailable.
    pub async fn retire_principal(
        &self,
        principal: &PrincipalId,
    ) -> Result<(), DeviceSessionError> {
        let signals = {
            let mut registry = self.0.lock().map_err(|_| DeviceSessionError::Unavailable)?;
            retirement::fence(&mut registry.retiring, principal.clone());
            registry.entries.retain(|entry| !entry.signal.is_closed());
            phase::principal_slots(&registry.entries, principal.as_str())
                .into_iter()
                .map(|slot| {
                    let signal = &registry.entries[slot].signal;
                    signal.send_replace(true);
                    signal.clone()
                })
                .collect::<Vec<_>>()
        };
        for signal in signals {
            signal.closed().await;
        }
        Ok(())
    }

    /// Release the alias fence after the durable owner was removed.
    ///
    /// # Errors
    /// Fails if the registry is unavailable or an old channel has not closed.
    pub fn finish_principal_retirement(
        &self,
        principal: &PrincipalId,
    ) -> Result<(), DeviceSessionError> {
        let mut registry = self.0.lock().map_err(|_| DeviceSessionError::Unavailable)?;
        if phase::principal_slots(&registry.entries, principal.as_str())
            .into_iter()
            .any(|slot| !registry.entries[slot].signal.is_closed())
        {
            return Err(DeviceSessionError::Unavailable);
        }
        retirement::release(&mut registry.retiring, principal);
        Ok(())
    }

    async fn retire_selected<'a>(
        &self,
        principal: &'a PrincipalId,
        key: &'a DeviceKeyId,
        scope: RetirementScope,
    ) -> Result<DeviceRetirement<'a>, DeviceSessionError> {
        let batch = self.signal_selected(principal, key, scope)?;
        for signal in batch.signals() {
            signal.closed().await;
        }
        batch
            .certify(|signal| phase::receivers_drained(signal.receiver_count()))
            .ok_or(DeviceSessionError::Unavailable)
    }

    fn signal_selected<'a>(
        &self,
        principal: &'a PrincipalId,
        key: &'a DeviceKeyId,
        scope: RetirementScope,
    ) -> Result<phase::DrainBatch<'a, watch::Sender<bool>>, DeviceSessionError> {
        let mut registry = self.0.lock().map_err(|_| DeviceSessionError::Unavailable)?;
        registry.entries.retain(|entry| !entry.signal.is_closed());
        Ok(phase::retire_and_capture(
            &mut registry.entries,
            principal.as_str(),
            key.as_str(),
            scope,
            |signal| {
                signal.send_replace(true);
                signal.clone()
            },
        ))
    }
}

fn registration_generation(registration: Option<DeviceRegistrationId>) -> Option<u128> {
    registration.map(|id| uuid::Uuid::from(id).as_u128())
}

impl DeviceRetirement<'_> {
    /// Check that this receipt covers the exact removed registration.
    #[must_use]
    pub fn certifies_registration(&self, target: &DeviceRevocationTarget) -> bool {
        self.key_id() == target.key().as_str()
            && self.certifies_generation(registration_generation(target.registration()))
    }
}

impl DeviceChallenge {
    /// Resolves when principal retirement cancels the pending challenge.
    pub async fn retired(&mut self) {
        let _ = self.receiver.wait_for(|retired| *retired).await;
    }

    /// Bind the key that verified the signature, unless it retired during
    /// this particular challenge (including removal followed by re-pairing).
    ///
    /// # Errors
    /// Fails if the key retired or the registry state is unavailable.
    pub fn bind(
        self,
        key: DeviceKeyId,
        registration: Option<DeviceRegistrationId>,
    ) -> Result<DeviceSession, DeviceSessionError> {
        self.bind_retaining(key, registration)
            .map_err(|(_, error)| error)
    }

    /// Bind a challenge or return it so its owner can finish dropping the transport.
    ///
    /// # Errors
    /// Returns the original challenge alongside any binding error.
    pub fn bind_retaining(
        self,
        key: DeviceKeyId,
        registration: Option<DeviceRegistrationId>,
    ) -> Result<DeviceSession, (Self, DeviceSessionError)> {
        let binding = self.mark_bound(&key, registration);
        let Self {
            principal,
            sessions,
            signal,
            receiver,
        } = self;
        phase::finish_bound_channel(binding, (principal, receiver), |(principal, receiver)| {
            DeviceSession {
                principal,
                fingerprint: key,
                signal: SessionSignal::new(receiver),
                registration,
            }
        })
        .map_err(|((principal, receiver), error)| {
            (
                Self {
                    principal,
                    sessions,
                    signal,
                    receiver,
                },
                error,
            )
        })
    }

    fn mark_bound(
        &self,
        key: &DeviceKeyId,
        registration: Option<DeviceRegistrationId>,
    ) -> Result<(), DeviceSessionError> {
        let mut registry = self
            .sessions
            .0
            .lock()
            .map_err(|_| DeviceSessionError::Unavailable)?;
        let retired = *self.receiver.borrow();
        match phase::bind_live_registered(
            &mut registry.entries,
            retired,
            &self.signal,
            key.as_str().to_owned(),
            registration_generation(registration),
            watch::Sender::same_channel,
        ) {
            phase::Binding::Bound => Ok(()),
            phase::Binding::Retired => Err(DeviceSessionError::Retired),
            phase::Binding::Missing => Err(DeviceSessionError::Unavailable),
        }
    }
}

// Rust drops fields in declaration order. This also covers a connection
// discarded before the returned future is polled for the first time.
struct ServingSession<Start> {
    start: Start,
    session: DeviceSession,
}

impl<Start> ServingSession<Start> {
    async fn run<F: Future<Output = ()>>(mut self)
    where
        Start: FnOnce() -> F,
    {
        // The select owns the work and only borrows the receiver. Cancellation
        // drops the select and its work before releasing the receiver.
        tokio::select! {
            biased;
            () = self.session.retired() => {},
            () = (self.start)() => {},
        }
    }
}

impl DeviceSession {
    /// Principal and fingerprint bound to this exact retirement channel.
    #[must_use]
    pub fn subject(&self) -> (&PrincipalId, &DeviceKeyId) {
        (&self.principal, &self.fingerprint)
    }

    /// Registration that signed the challenge. Legacy profile entries have no generation.
    #[must_use]
    pub fn registration(&self) -> Option<DeviceRegistrationId> {
        self.registration
    }

    /// Own the serving future and release its transport and pending operations
    /// before the registry can observe this session closed.
    pub fn serve<F: Future<Output = ()>>(
        self,
        start: impl FnOnce() -> F,
    ) -> impl Future<Output = ()> {
        ServingSession {
            start,
            session: self,
        }
        .run()
    }

    /// Retain this exact admitted session for a deferred host effect.
    /// The retirement drain includes the retained receiver.
    #[must_use]
    pub fn retain_for_effect(&self) -> Self {
        Self {
            principal: self.principal.clone(),
            fingerprint: self.fingerprint.clone(),
            signal: SessionSignal::new(self.signal.retirement.clone()),
            registration: self.registration,
        }
    }

    /// Capture this session without retaining it while waiting in a queue.
    #[must_use]
    pub fn defer_effect(&self) -> DeferredDeviceSession {
        DeferredDeviceSession {
            principal: self.principal.clone(),
            fingerprint: self.fingerprint.clone(),
            signal: Arc::downgrade(&self.signal),
            registration: self.registration,
        }
    }

    /// Whether retirement has been signalled. The caller must retain the
    /// session throughout a synchronous effect admitted by this observation.
    #[must_use]
    pub fn is_retired(&self) -> bool {
        *self.signal.retirement.borrow()
    }

    /// Retain the retirement read guard through a short synchronous enqueue.
    /// Release it before notifying observers or re-entering session management.
    #[must_use]
    pub fn hold_live(&self) -> Option<impl Sized + use<'_>> {
        phase::retain_live_session(
            self,
            |session| session.signal.retirement.borrow(),
            |signal| **signal,
        )
    }

    /// Poll one synchronous effect while holding this session's retirement signal.
    /// The effect must not call back into session management or suspend.
    pub fn with_live_poll<T>(&self, effect: impl FnOnce() -> T) -> Option<T> {
        phase::poll_live_session(
            self,
            |session| session.signal.retirement.borrow(),
            |signal| **signal,
            effect,
        )
    }

    /// Run one operation under this session. Retirement cancels the operation,
    /// and the receiver stays live until its future has been dropped.
    pub async fn while_live<F: Future>(&self, operation: F) -> Option<F::Output> {
        let mut signal = self.signal.retirement.clone();
        let mut retirement = std::pin::pin!(signal.wait_for(|retired| *retired));
        let mut operation = std::pin::pin!(operation);
        std::future::poll_fn(|cx| {
            phase::poll_retirement_first(
                cx,
                |cx| {
                    let ready = retirement.as_mut().poll(cx).is_ready();
                    (cx, ready)
                },
                |cx| operation.as_mut().poll(cx),
            )
            .map_or(std::task::Poll::Ready(None), |work| work.map(Some))
        })
        .await
    }

    /// Resolves on retirement, including retirement before the first poll.
    pub async fn retired(&mut self) {
        let _ = self
            .signal
            .retirement
            .clone()
            .wait_for(|retired| *retired)
            .await;
    }

    /// Clone of the retirement watch.
    ///
    /// The original session stays with the caller. `DeviceSessions::retire`
    /// finishes only after that session and this future have both been dropped.
    #[must_use = "the retirement watch must be polled to observe retirement"]
    pub fn watch_retired(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let mut signal = self.signal.retirement.clone();
        Box::pin(async move {
            let _ = signal.wait_for(|retired| *retired).await;
        })
    }
}

#[cfg(test)]
mod tests;
