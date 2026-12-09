//! Astrid's built-in local socket server.
//!
//! This is the baseline control-plane transport. Distributions may add
//! frontends, but daemon boot and the `astrid` CLI do not depend on one.

mod delivery_queue;
mod egress;
mod framing;
#[cfg(all(test, unix))]
mod grant_reply_tests;
mod handshake;
mod input;
mod output;
pub mod private_elicit;
mod readiness;
mod recipient;
#[cfg(all(test, unix))]
mod recovery_tests;
#[cfg(all(test, unix))]
mod rejection_tests;
mod reply_claim;
mod routing;
#[cfg(all(test, unix))]
mod tests;
mod topic_policy;
mod transport_identity;
mod turn_correlation;
mod write_authority;

use std::collections::HashMap;
use std::sync::Arc;

use astrid_core::dirs::AstridHome;
use astrid_core::kernel_api::{KernelRequest, KernelResponse};
#[cfg(all(test, unix))]
use astrid_core::local_transport::LocalWriteHalf;
use astrid_core::local_transport::{self, LocalListener, LocalStream};
use astrid_core::profile::device_sessions::{DeviceSession, DeviceSessions};
use astrid_core::session_token::SessionToken;
use astrid_events::{AstridEvent, ClientLifecyclePublisher, EventBus, EventMetadata};
use astrid_types::Topic;
use astrid_types::ipc::{IpcMessage, IpcPayload, MessageOrigin};
use tokio::io::AsyncWrite;
#[cfg(all(test, unix))]
use tokio::io::AsyncWriteExt;

use framing::FramedReader;
use handshake::AuthenticatedIdentity;
#[cfg(all(test, unix))]
use input::input_chat_session;
use input::{PendingInput, complete_pending, handle_connection_input, wait_pending};
#[cfg(all(test, unix))]
use output::forward_outbound;
use output::{drain_outbound_on_shutdown, forward_connection_egress};
use readiness::ConnectionServices;
use write_authority::NativeDeliveryBinding;

const MAX_PENDING_HANDSHAKES: usize = 8;
const MAX_ESTABLISHED_CONNECTIONS: usize = 128;
const RESERVED_ADMIN_CONNECTIONS: usize = 8;
const RESERVED_ADMIN_ADMISSION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
const RESERVED_ADMIN_LIFETIME: std::time::Duration = std::time::Duration::from_mins(1);
// A valid payload is at most 1 MiB. Allow another MiB for the JSON envelope,
// topic, and provenance fields without permitting a small set of peers to
// force 50 MiB allocations with ignored metadata.
const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;
const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
const CLIENT_EGRESS_CAPACITY: usize = 1024;
const WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
// Native cancellation must release a turn even if a live consumer has stopped
// draining. This bounds best-effort forwarding, not ordinary input admission.
const CANCEL_FORWARD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
const EVENT_SOURCE: &str = astrid_events::ipc::NATIVE_UPLINK_SOURCE;

pub use write_authority::{
    AuditWriteScope, DeviceWriteScope, PrincipalAuthority, PrincipalBindingProbe,
    PrincipalWriteScope,
};

struct ReservedResponse {
    topic: String,
}

struct ConnectionAdmission<'a> {
    device_session: Option<&'a DeviceSession>,
    _permit: tokio::sync::OwnedSemaphorePermit,
    initial_message: Option<IpcMessage>,
    reserved_response: Option<ReservedResponse>,
}

impl<'a> ConnectionAdmission<'a> {
    fn take_initial_input<'b>(
        &mut self,
        event_bus: &'b EventBus,
        identity: &'b AuthenticatedIdentity,
        receiver: &'b egress::Subscription,
    ) -> Option<PendingInput<'b>>
    where
        'a: 'b,
    {
        self.initial_message.take().map(|message| {
            PendingInput::with_device_session(
                event_bus,
                identity,
                receiver,
                message,
                None,
                self.device_session,
            )
        })
    }
}

struct ConnectionRuntime {
    device_sessions: DeviceSessions,
    services: ConnectionServices,
    session_token: Arc<SessionToken>,
    home: AstridHome,
    event_bus: Arc<EventBus>,
    client_lifecycle: Arc<ClientLifecyclePublisher>,
    egress_registry: Arc<egress::Registry>,
    established_permits: Arc<tokio::sync::Semaphore>,
    reserved_admin_permits: Arc<tokio::sync::Semaphore>,
    shutdown: tokio::sync::watch::Receiver<bool>,
}

impl ConnectionRuntime {
    async fn handle(
        self: Arc<Self>,
        stream: LocalStream,
        handshake_permit: tokio::sync::OwnedSemaphorePermit,
    ) {
        let mut shutdown = self.shutdown.clone();
        let (stream, identity, session) = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
                return;
            },
            result = handshake::authenticate(
                stream,
                &self.session_token,
                &self.home,
                &self.device_sessions,
                self.services.principal_binding.as_ref(),
            ) => {
                match result {
                    Ok(identity) => identity,
                    Err(reason) => {
                        tracing::warn!(
                            security_event = true,
                            %reason,
                            "rejected local uplink connection"
                        );
                        return;
                    },
                }
            },
        };
        let serve = self.serve_authenticated(
            stream,
            handshake_permit,
            identity,
            shutdown,
            session.as_ref(),
        );
        if let Some(session) = &session {
            // The serving future borrows the exact session, so the transport
            // and pending effects are dropped before its receiver can close.
            let _ = session.while_live(Box::pin(serve)).await;
        } else {
            serve.await;
        }
    }

    async fn serve_authenticated(
        &self,
        mut stream: LocalStream,
        handshake_permit: tokio::sync::OwnedSemaphorePermit,
        identity: AuthenticatedIdentity,
        shutdown: tokio::sync::watch::Receiver<bool>,
        device_session: Option<&DeviceSession>,
    ) {
        let admission =
            if let Ok(permit) = Arc::clone(&self.established_permits).try_acquire_owned() {
                ConnectionAdmission {
                    device_session,
                    _permit: permit,
                    initial_message: None,
                    reserved_response: None,
                }
            } else {
                let Some(admission) = self.admit_reserved_admin(&mut stream, device_session).await
                else {
                    return;
                };
                admission
            };
        drop(handshake_permit);
        let egress = self.egress_registry.subscribe_bound(
            identity.principal.to_string(),
            identity.principal_uid,
            identity.device_stamp(),
            identity.request_owner,
        );
        serve_connection(
            stream,
            identity,
            LifecycleBus {
                bus: Arc::clone(&self.event_bus),
                publisher: Arc::clone(&self.client_lifecycle),
            },
            egress,
            shutdown,
            admission,
            self.services.clone(),
        )
        .await;
    }

    async fn admit_reserved_admin<'a>(
        &self,
        stream: &mut LocalStream,
        device_session: Option<&'a DeviceSession>,
    ) -> Option<ConnectionAdmission<'a>> {
        let mut reader = FramedReader::new(stream);
        let message =
            match tokio::time::timeout(RESERVED_ADMIN_ADMISSION_TIMEOUT, reader.read_message())
                .await
            {
                Ok(Ok(Some(message))) => message,
                Ok(Ok(None)) => return None,
                Ok(Err(error)) => {
                    tracing::warn!(%error, "reserved admin admission read failed");
                    return None;
                },
                Err(_) => {
                    tracing::warn!("reserved admin admission timed out");
                    return None;
                },
            };
        if let Err(reason) = validate_ingress(&message) {
            tracing::warn!(security_event = true, %reason, "reserved admin admission rejected");
            return None;
        }
        let Some(reserved_response) = reserved_response_for(&message) else {
            tracing::warn!("non-admin request rejected from reserved connection lane");
            return None;
        };
        let Ok(permit) = Arc::clone(&self.reserved_admin_permits).try_acquire_owned() else {
            tracing::warn!("reserved admin connection limit exhausted");
            return None;
        };
        Some(ConnectionAdmission {
            device_session,
            _permit: permit,
            initial_message: Some(message),
            reserved_response: Some(reserved_response),
        })
    }
}

/// Handles required by the Astrid-owned local uplink server.
pub struct NativeUplink {
    /// Kernel-bound listener. Only this server should accept from it.
    pub listener: Arc<tokio::sync::Mutex<LocalListener>>,
    /// Session token generated for this daemon boot.
    pub session_token: Arc<SessionToken>,
    /// Runtime home used to resolve registered principal keys.
    pub home: AstridHome,
    /// Kernel event bus.
    pub event_bus: Arc<EventBus>,
    /// Authority to publish listener lifecycle on [`Self::event_bus`].
    /// The daemon builds this from `Kernel::client_lifecycle_publisher`.
    /// It is not the capsule context field or the host-state copy.
    pub client_lifecycle: Arc<ClientLifecyclePublisher>,
    /// Daemon shutdown signal.
    pub shutdown: tokio::sync::watch::Receiver<bool>,
}

impl NativeUplink {
    /// Spawn the accept loop. The returned task exits when daemon shutdown is
    /// requested or the listener becomes unusable.
    #[must_use]
    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(self.run(ConnectionServices::default(), DeviceSessions::default()))
    }

    /// Attach a runtime-owned private reply handler without changing legacy
    /// bus ingress. The handler must enforce pending-request authority.
    #[must_use]
    pub fn spawn_with_private_elicits(
        self,
        handler: Arc<dyn private_elicit::PrivateElicitResponder>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(self.run(Some(handler).into(), DeviceSessions::default()))
    }

    /// Attach principal-scoped capsule readiness to native input admission.
    /// Management and cancellation stay independent of capsule loading.
    #[must_use]
    pub fn spawn_with_capsule_readiness(
        self,
        probe: astrid_core::kernel_api::CapsuleTopicProbe,
        private_elicits: Option<Arc<dyn private_elicit::PrivateElicitResponder>>,
    ) -> tokio::task::JoinHandle<()> {
        self.spawn_with_device_sessions(probe, private_elicits, DeviceSessions::default())
    }

    /// Attach the kernel registry that drains connections on device removal.
    #[must_use]
    pub fn spawn_with_device_sessions(
        self,
        probe: astrid_core::kernel_api::CapsuleTopicProbe,
        private_elicits: Option<Arc<dyn private_elicit::PrivateElicitResponder>>,
        device_sessions: DeviceSessions,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(self.run(
            ConnectionServices {
                private_elicits,
                topic_probe: Some(probe),
                principal_binding: None,
            },
            device_sessions,
        ))
    }

    /// Start the hosted listener with the daemon's durable identity lookup.
    #[must_use]
    pub fn spawn_with_principal_binding(
        self,
        probe: astrid_core::kernel_api::CapsuleTopicProbe,
        private_elicits: Option<Arc<dyn private_elicit::PrivateElicitResponder>>,
        device_sessions: DeviceSessions,
        principal_binding: PrincipalAuthority,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(self.run(
            ConnectionServices {
                private_elicits,
                topic_probe: Some(probe),
                principal_binding: Some(principal_binding),
            },
            device_sessions,
        ))
    }

    async fn run(mut self, services: ConnectionServices, device_sessions: DeviceSessions) {
        let handshake_permits = Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_HANDSHAKES));
        let established_permits =
            Arc::new(tokio::sync::Semaphore::new(MAX_ESTABLISHED_CONNECTIONS));
        let reserved_admin_permits =
            Arc::new(tokio::sync::Semaphore::new(RESERVED_ADMIN_CONNECTIONS));
        let egress_registry = egress::Registry::install(&self.event_bus);
        let (connection_shutdown_tx, connection_shutdown_rx) = tokio::sync::watch::channel(false);
        let runtime = Arc::new(ConnectionRuntime {
            device_sessions,
            services,
            session_token: Arc::clone(&self.session_token),
            home: self.home.clone(),
            event_bus: Arc::clone(&self.event_bus),
            client_lifecycle: Arc::clone(&self.client_lifecycle),
            egress_registry,
            established_permits,
            reserved_admin_permits,
            shutdown: connection_shutdown_rx,
        });
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let permit = tokio::select! {
                changed = self.shutdown.changed() => {
                    if changed.is_err() || *self.shutdown.borrow() {
                        break;
                    }
                    continue;
                },
                permit = Arc::clone(&handshake_permits).acquire_owned() => match permit {
                    Ok(permit) => permit,
                    Err(_) => break,
                },
            };
            let accepted = tokio::select! {
                changed = self.shutdown.changed() => {
                    drop(permit);
                    if changed.is_err() || *self.shutdown.borrow() {
                        break;
                    }
                    continue;
                },
                result = async {
                    let listener = self.listener.lock().await;
                    local_transport::accept(&listener).await
                } => result,
            };
            let stream = match accepted {
                Ok(stream) => stream,
                Err(error) => {
                    tracing::warn!(%error, "native local uplink accept failed");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                },
            };
            connections.spawn(Arc::clone(&runtime).handle(stream, permit));
            while let Some(result) = connections.try_join_next() {
                if let Err(error) = result {
                    tracing::warn!(%error, "native local uplink connection task failed");
                }
            }
        }
        let _ = connection_shutdown_tx.send(true);
        while let Some(result) = connections.join_next().await {
            if let Err(error) = result {
                tracing::warn!(%error, "native local uplink connection task failed");
            }
        }
    }
}

fn event_topic(event: &AstridEvent) -> Option<&str> {
    let AstridEvent::Ipc { message, .. } = event else {
        return None;
    };
    Some(message.topic.as_str())
}

async fn publish_trusted_ingress(
    event_bus: &EventBus,
    identity: &AuthenticatedIdentity,
    request_owner: astrid_types::ipc::RequestOwnerId,
    message: IpcMessage,
    device_session: Option<&DeviceSession>,
) -> Result<(), &'static str> {
    let device_session = match (identity.device_stamp(), device_session) {
        (stamp, Some(session))
            if write_authority::matches_session(&identity.principal, stamp, session) =>
        {
            Some(session)
        },
        (stamp, None) if stamp == astrid_events::ipc::DeviceStamp::default() => None,
        _ => return Err("runtime input delivery is unavailable"),
    };
    // Rebuild the envelope so every provenance field is host-derived. The
    // client controls only the allowlisted topic and payload.
    let mut trusted = IpcMessage::new(message.topic, message.payload, uuid::Uuid::nil())
        .with_principal(identity.principal.as_str())
        .with_request_owner(request_owner);
    trusted.transport_principal_uid = identity.principal_uid.map(|uid| *uid.as_bytes());
    trusted.device_key_id.clone_from(&identity.device_key_id);
    trusted.device_registration_id = identity.registration.map(Into::into);
    trusted.origin = if identity.is_principal_verified() {
        MessageOrigin::LocalSocket
    } else {
        MessageOrigin::System
    };
    let mut metadata = EventMetadata::new(EVENT_SOURCE);
    if let Some(session) = device_session {
        metadata = metadata
            .with_native_install(&trusted, session)
            .with_native_grant_reply(&trusted, session);
    }
    let event = AstridEvent::Ipc {
        metadata,
        message: trusted,
    };
    if event_bus.has_hosted_elicitation()
        && let AstridEvent::Ipc { message, .. } = &event
        && let IpcPayload::ElicitResponse { request_id, .. } = &message.payload
    {
        let session = device_session.ok_or("runtime input delivery is unavailable")?;
        let owner = identity
            .principal_uid
            .ok_or("runtime input delivery is unavailable")?;
        let authority = astrid_events::HostedElicitAuthority::native(*request_id, owner, session);
        return event_bus
            .deliver_hosted_elicit(event, &authority)
            .map_err(|_| "runtime input delivery is unavailable");
    }
    let publication = event_bus
        .reserve_publication(event)
        .await
        .map_err(|_| "runtime input delivery is unavailable")?;
    publication
        .publish_guarded(|| match device_session {
            Some(session) => session.hold_live().map(Some),
            None => Some(None),
        })
        .map_err(|_| "runtime input delivery is unavailable")?;
    Ok(())
}

fn reserved_response_for(message: &IpcMessage) -> Option<ReservedResponse> {
    let (operation, correlation) = message
        .topic
        .as_str()
        .strip_prefix("astrid.v1.request.")?
        .split_once('.')?;
    if correlation.is_empty() || correlation.contains('.') {
        return None;
    }
    let IpcPayload::RawJson(value) = &message.payload else {
        return None;
    };
    let request: KernelRequest = serde_json::from_value(value.clone()).ok()?;
    let matches_operation = matches!(
        (operation, request),
        ("status", KernelRequest::GetStatus) | ("shutdown", KernelRequest::Shutdown { .. })
    );
    matches_operation.then(|| ReservedResponse {
        topic: format!("astrid.v1.response.{operation}.{correlation}"),
    })
}

fn reserved_response_matches(event: &AstridEvent, expected: &ReservedResponse) -> bool {
    let AstridEvent::Ipc { message, .. } = event else {
        return false;
    };
    if message.topic.as_str() != expected.topic {
        return false;
    }
    let IpcPayload::RawJson(value) = &message.payload else {
        return true;
    };
    !matches!(
        serde_json::from_value::<KernelResponse>(value.clone()),
        Ok(KernelResponse::Working)
    )
}

struct UnpublishedTurn<'a> {
    receiver: &'a egress::Subscription,
    owner: Option<astrid_types::ipc::RequestOwnerId>,
}

impl Drop for UnpublishedTurn<'_> {
    fn drop(&mut self) {
        if let Some(owner) = self.owner {
            self.receiver.abandon_unpublished_turn(owner);
        }
    }
}

/// Ingress that has already passed [`validate_ingress`].
///
/// Constructed only through validation so readiness and publication cannot
/// observe an unvalidated payload on the `PendingInput` path.
struct ValidatedIngress(IpcMessage);

impl ValidatedIngress {
    fn new(message: IpcMessage) -> Result<Self, &'static str> {
        validate_ingress(&message)?;
        Ok(Self(message))
    }

    fn message(&self) -> &IpcMessage {
        &self.0
    }
}

async fn process_validated_inbound(
    event_bus: &EventBus,
    identity: &AuthenticatedIdentity,
    principal: &str,
    receiver: &egress::Subscription,
    validated: ValidatedIngress,
    device_session: Option<&DeviceSession>,
) -> Result<(), &'static str> {
    let message = validated.0;
    let mut cancelled_session = None;
    let mut admitted = UnpublishedTurn {
        receiver,
        owner: None,
    };
    if message.topic.as_str() == routing::CHAT_REQUEST_TOPIC {
        let session = routing::payload_session_id(&message.payload)
            .ok_or("chat request is missing a session ID")?;
        if routing::is_cancel_turn(&message.payload) {
            if receiver.session().as_deref() != Some(session) {
                return Err("cancellation does not match this connection's active session");
            }
            cancelled_session = Some(session.to_owned());
        } else if !receiver.begin_turn(session) {
            return Err("this principal or connection already has an active turn");
        } else {
            admitted.owner = receiver.turn_owner();
        }
    }
    // Human replies retain the owner of their delivered request, not whichever
    // chat happens to be active when the user responds.
    let human_reply = receiver.claim_human_reply(&message)?;
    // Only turn input inherits the current turn's authority.
    // Independent management requests may finish after the chat turn ends;
    // their replies must retain the connection owner throughout that interval.
    let topic = message.topic.as_str();
    let turn_scoped = topic == routing::CHAT_REQUEST_TOPIC;
    let request_owner = if let Some(reply) = human_reply.as_ref() {
        reply.owner
    } else if turn_scoped {
        receiver.turn_owner().unwrap_or(identity.request_owner)
    } else {
        identity.request_owner
    };
    let forwarding =
        publish_trusted_ingress(event_bus, identity, request_owner, message, device_session);
    let forwarding = if cancelled_session.is_some() {
        tokio::time::timeout(CANCEL_FORWARD_TIMEOUT, forwarding)
            .await
            .unwrap_or(Err("cancellation forwarding exceeded its capacity wait"))
    } else {
        forwarding.await
    };
    if cancelled_session.is_none() {
        forwarding?;
    } else if let Err(reason) = forwarding {
        tracing::warn!(
            reason,
            "Cancellation forwarding failed; retiring native turn"
        );
    }
    admitted.owner = None;
    if let Some(reply) = human_reply {
        reply.complete();
    }
    if let Some(session_id) = cancelled_session {
        // Attempt forwarding first, but do not require an available consumer or
        // a producer acknowledgement. The retired turn's owner fences delayed replies
        // from a subsequent request on this same connection and conversation.
        let terminal = IpcMessage::new(
            Topic::from_raw("agent.v1.response"),
            IpcPayload::AgentResponse {
                text: "Request cancelled.".to_owned(),
                is_final: true,
                session_id,
            },
            uuid::Uuid::nil(),
        )
        .with_principal(principal)
        .with_request_owner(request_owner);
        event_bus.publish(AstridEvent::Ipc {
            metadata: EventMetadata::new(EVENT_SOURCE),
            message: terminal,
        });
    }
    Ok(())
}

/// Checked raw-entry wrapper for test/direct callers.
///
/// Production `PendingInput` uses [`ValidatedIngress`] + [`process_validated_inbound`]
/// so validation runs once before readiness. Keeping this wrapper avoids a
/// bool/skip flag while preserving the validate-before-publish boundary for
/// every remaining raw caller (test-only after the typed helper).
#[cfg(test)]
async fn process_inbound(
    event_bus: &EventBus,
    identity: &AuthenticatedIdentity,
    principal: &str,
    receiver: &egress::Subscription,
    message: IpcMessage,
) -> Result<(), &'static str> {
    let validated = ValidatedIngress::new(message)?;
    process_validated_inbound(event_bus, identity, principal, receiver, validated, None).await
}

struct LifecycleBus {
    bus: Arc<EventBus>,
    publisher: Arc<ClientLifecyclePublisher>,
}

struct ConnectedClient<'a> {
    bus: &'a EventBus,
    publisher: &'a ClientLifecyclePublisher,
    principal: &'a str,
}

impl<'a> ConnectedClient<'a> {
    fn connect(
        bus: &'a EventBus,
        publisher: &'a ClientLifecyclePublisher,
        principal: &'a str,
    ) -> Self {
        publish_listener_transition(publisher, bus, Topic::client_connect(), principal, None);
        Self {
            bus,
            publisher,
            principal,
        }
    }
}

impl Drop for ConnectedClient<'_> {
    fn drop(&mut self) {
        publish_listener_transition(
            self.publisher,
            self.bus,
            Topic::client_disconnect(),
            self.principal,
            Some("socket closed"),
        );
        tracing::info!(principal = %self.principal, "local client disconnected");
    }
}

async fn serve_connection(
    stream: LocalStream,
    identity: AuthenticatedIdentity,
    LifecycleBus {
        bus: event_bus,
        publisher,
    }: LifecycleBus,
    receiver: egress::Subscription,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    mut admission: ConnectionAdmission<'_>,
    services: impl Into<ConnectionServices>,
) {
    let services = services.into();
    let principal = identity.principal.to_string();
    let authority = services.principal_binding.as_ref();
    let Some((binding, egress)) = NativeDeliveryBinding::open(
        &identity,
        authority.map(|binding| &binding.lookup),
        &receiver,
    ) else {
        tracing::error!(security_event = true, %principal, "socket handshake owner does not match the registered delivery queue");
        return;
    };
    let (reader, writer) = local_transport::split(stream);
    let mut writer =
        write_authority::ScopedWriter::new(writer, &identity, authority, admission.device_session);
    let mut reader = FramedReader::new(reader);
    let mut stream_accumulators = HashMap::new();
    let reserved_admin = admission.reserved_response.is_some();
    let reserved_deadline = tokio::time::Instant::now()
        .checked_add(RESERVED_ADMIN_LIFETIME)
        .unwrap_or_else(tokio::time::Instant::now);
    // Pending inputs drop before disconnect publication, including on revocation.
    let _connected = ConnectedClient::connect(&event_bus, &publisher, &principal);
    let mut pending = admission.take_initial_input(&event_bus, &identity, &receiver);
    // One separately bounded human reply can unblock an admitted request;
    // it must not sit behind the ordinary input whose grant it answers.
    let mut control: Option<PendingInput<'_>> = None;
    // Cancellation must remain available while ordinary input and a human
    // reply both wait. Exactly one independently polled, timeout-bounded slot.
    let mut cancellation: Option<PendingInput<'_>> = None;
    tracing::info!(%principal, authenticated = identity.is_principal_verified(), "local client connected");

    loop {
        tokio::select! {
            () = tokio::time::sleep_until(reserved_deadline), if reserved_admin => {
                tracing::warn!(%principal, "reserved admin connection exceeded its lifetime");
                break;
            },
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    // A management shutdown response is published before the
                    // kernel flips this watch channel. Both become ready in
                    // the same scheduler turn, so drain already-buffered
                    // outbound frames before closing the transport. Without
                    // this, `select!` can observe shutdown first and discard
                    // the acknowledgement the CLI is waiting for.
                    drain_outbound_on_shutdown(
                        &mut writer,
                        &egress,
                        &binding,
                        &mut stream_accumulators,
                    ).await;
                    break;
                }
            },
            result = wait_pending(&mut pending),
                if pending.as_ref().is_some_and(|input| !input.starts_turn || cancellation.is_none()) => {
                if complete_pending(&mut writer, &identity, &mut pending, result).await.is_err() {
                    break;
                }
            },
            result = wait_pending(&mut control), if control.is_some() => {
                if complete_pending(&mut writer, &identity, &mut control, result).await.is_err() {
                    break;
                }
            },
            result = wait_pending(&mut cancellation), if cancellation.is_some() => {
                if complete_pending(&mut writer, &identity, &mut cancellation, result).await.is_err() {
                    break;
                }
            },
            inbound = reader.read_message() => match inbound {
                Ok(Some(message)) => {
                    if !binding.permits_inbound(reserved_admin) {
                        break;
                    }
                    if handle_connection_input(&mut writer, &event_bus, &identity,
                        &receiver, services.input_services(admission.device_session), message,
                        (&mut pending, &mut control, &mut cancellation)).await.is_err()
                    {
                        break;
                    }
                },
                Ok(None) => break,
                Err(error) => {
                    tracing::warn!(%principal, %error, "local uplink read failed");
                    break;
                },
            },
            outbound = egress.recv() => {
                let Some(event) = forward_connection_egress(&mut writer, outbound,
                    &binding, &mut stream_accumulators).await else {
                    break;
                };
                if admission
                    .reserved_response
                    .as_ref()
                    .is_some_and(|expected| reserved_response_matches(&event, expected))
                {
                    break;
                }
            },
        }
    }
}

/// Private replies must be consumed before ordinary bus admission. Even an
/// unsupported/expired reply gets a direct rejection, never an IPC fallback.
#[cfg(all(test, unix))]
async fn route_connection_message(
    writer: &mut (impl AsyncWrite + Unpin),
    event_bus: &EventBus,
    identity: &AuthenticatedIdentity,
    receiver: &egress::Subscription,
    private_elicits: Option<&dyn private_elicit::PrivateElicitResponder>,
    message: IpcMessage,
) -> std::io::Result<()> {
    if message.topic.as_str() == private_elicit::REPLY_TOPIC {
        let result = private_elicit::respond(identity, None, private_elicits, message);
        return write_message(writer, &result).await;
    }
    let chat_session = input_chat_session(&message);
    if let Err(reason) = process_inbound(
        event_bus,
        identity,
        identity.principal.as_str(),
        receiver,
        message,
    )
    .await
    {
        return write_ingress_refusal(writer, identity, chat_session, reason).await;
    }
    Ok(())
}

async fn write_ingress_refusal(
    writer: &mut (impl AsyncWrite + Unpin),
    identity: &AuthenticatedIdentity,
    chat_session: Option<String>,
    reason: &'static str,
) -> std::io::Result<()> {
    tracing::warn!(security_event = true, principal = %identity.principal, %reason, "dropped local uplink message");
    // Write only to the requesting socket. Publishing a final response on
    // the bus would release the admitted turn's ownership, possibly on a
    // different connection with this same principal and session.
    let is_chat = chat_session.is_some();
    let (topic, payload) = if let Some(session_id) = chat_session {
        (
            Topic::from_raw("agent.v1.response"),
            IpcPayload::AgentResponse {
                text: format!("Request refused: {reason}"),
                is_final: true,
                session_id,
            },
        )
    } else {
        // Other request families have different response contracts. A
        // reason followed by EOF is preferable to inventing a response
        // shape their client might ignore and leave pending forever.
        (
            Topic::client_disconnect(),
            IpcPayload::Disconnect {
                reason: Some(reason.to_owned()),
            },
        )
    };
    let response = IpcMessage::new(topic, payload, uuid::Uuid::nil())
        .with_principal(identity.principal.as_str())
        .with_request_owner(identity.request_owner);
    write_message(writer, &response).await?;
    if !is_chat {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            reason,
        ));
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Counts payload serializations performed by [`validate_ingress`] on this
    /// thread. Incremented only after topic shape/allowance succeed, immediately
    /// before `serde_json::to_vec` — so invalid topics stay at 0 and oversize
    /// still counts 1. Test-only; not shipped in production builds.
    static VALIDATE_INGRESS_SERIALIZATIONS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn reset_validate_ingress_serializations() {
    VALIDATE_INGRESS_SERIALIZATIONS.with(|count| count.set(0));
}

#[cfg(test)]
fn validate_ingress_serializations() -> u32 {
    VALIDATE_INGRESS_SERIALIZATIONS.with(std::cell::Cell::get)
}

fn validate_ingress(message: &IpcMessage) -> Result<(), &'static str> {
    let topic = message.topic.as_str();
    if topic.len() > 256
        || topic.split('.').count() > 8
        || topic.is_empty()
        || topic.split('.').any(str::is_empty)
    {
        return Err("invalid topic shape");
    }
    if !routing::ingress_allowed(topic) {
        return Err("topic is not allowed from local clients");
    }
    #[cfg(test)]
    VALIDATE_INGRESS_SERIALIZATIONS.with(|count| count.set(count.get().strict_add(1)));
    let payload_len = serde_json::to_vec(&message.payload)
        .map_err(|_| "payload is not serializable")?
        .len();
    if payload_len > MAX_PAYLOAD_BYTES {
        return Err("payload exceeds IPC limit");
    }
    Ok(())
}

async fn write_message(
    writer: &mut (impl AsyncWrite + Unpin),
    message: &IpcMessage,
) -> std::io::Result<()> {
    let frame = message_frame(message)?;
    let bytes = serde_json::to_vec(&frame)
        .map_err(|error| std::io::Error::other(format!("serialize IPC message: {error}")))?;
    tokio::time::timeout(WRITE_TIMEOUT, framing::write_frame(writer, &bytes))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "IPC write timed out"))?
}

fn message_frame(message: &IpcMessage) -> std::io::Result<serde_json::Value> {
    let payload_bytes = message
        .payload
        .to_guest_bytes()
        .map_err(|error| std::io::Error::other(format!("serialize IPC payload: {error}")))?;
    let payload: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|error| std::io::Error::other(format!("decode IPC payload: {error}")))?;
    let mut frame = serde_json::json!({
        "topic": message.topic,
        "payload": payload,
        "source_id": message.source_id,
    });
    if let Some(principal) = &message.principal {
        frame
            .as_object_mut()
            .expect("wire frame is an object")
            .insert(
                "principal".to_owned(),
                serde_json::Value::String(principal.clone()),
            );
    }
    if let Some(request_owner) = message.request_owner {
        frame
            .as_object_mut()
            .expect("wire frame is an object")
            .insert(
                "request_owner".to_owned(),
                serde_json::Value::String(request_owner.to_string()),
            );
    }
    Ok(frame)
}

fn publish_listener_transition(
    publisher: &ClientLifecyclePublisher,
    event_bus: &EventBus,
    topic: Topic,
    principal: &str,
    reason: Option<&str>,
) {
    if !publish_lifecycle(publisher, event_bus, topic, principal, reason) {
        tracing::warn!(principal, "listener lifecycle publish was refused");
    }
}

/// Return value of [`ClientLifecyclePublisher::publish`].
///
/// `true` means the bus accepted the publisher and `publish_authorized` ran.
/// The lifecycle observer is notified only for lifecycle topics, which are the
/// only topics production callers send. A private-prompt or audit-topic event
/// can still return `true` without notifying that observer.
#[must_use]
pub(crate) fn publish_lifecycle(
    publisher: &ClientLifecyclePublisher,
    event_bus: &EventBus,
    topic: Topic,
    principal: &str,
    reason: Option<&str>,
) -> bool {
    let payload = match reason {
        Some(reason) => IpcPayload::Disconnect {
            reason: Some(reason.to_owned()),
        },
        None => IpcPayload::Connect,
    };
    let message = IpcMessage::new(topic, payload, uuid::Uuid::nil()).with_principal(principal);
    publisher.publish(event_bus, EventMetadata::new(EVENT_SOURCE), message)
}

#[cfg(all(test, unix))]
fn test_lifecycle_parts() -> (Arc<EventBus>, Arc<ClientLifecyclePublisher>) {
    let (bus, publisher, _registration) = EventBus::with_client_lifecycle(1024);
    (Arc::new(bus), publisher)
}
