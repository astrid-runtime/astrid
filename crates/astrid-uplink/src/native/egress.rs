//! Per-connection egress queues for the native local transport.

use astrid_core::PrincipalUid;
use astrid_events::ipc::DeviceStamp;
use std::collections::HashMap;

use super::delivery_queue::{DeliveryQueue, Selection, frame_charge};
use super::reply_claim::Phase;
use std::sync::{Arc, Mutex, RwLock, Weak};

use astrid_events::ipc::{IpcMessage, RequestOwnerId, Topic};
use astrid_events::{AstridEvent, EventBus, NativePromptLease};

use super::{CLIENT_EGRESS_CAPACITY, EVENT_SOURCE, MAX_PAYLOAD_BYTES, event_topic, routing};

const CLIENT_EGRESS_BYTE_BUDGET: usize = 4 * MAX_PAYLOAD_BYTES;

fn request_owner_allows(message: &IpcMessage, client_owner: RequestOwnerId) -> bool {
    if astrid_events::grant_result::is_reserved(message) {
        return astrid_events::grant_result::matches_recipient(message, client_owner);
    }
    if message.topic == Topic::approval_request() {
        let expected_owner = client_owner.to_string();
        return match &message.payload {
            astrid_types::ipc::IpcPayload::ApprovalRequired { request_owner, .. }
            | astrid_types::ipc::IpcPayload::GrantRequired { request_owner, .. } => {
                super::recipient::approval_owner(
                    message.source_id.as_u128(),
                    message.request_owner.map(RequestOwnerId::as_u128),
                    client_owner.as_u128(),
                    request_owner.as_bytes(),
                    expected_owner.as_bytes(),
                )
            },
            _ => false,
        };
    }
    let stamp = message.request_owner.map(RequestOwnerId::as_u128);
    if message.topic.as_str().starts_with("astrid.v1.response.")
        || message
            .topic
            .as_str()
            .starts_with("astrid.v1.admin.response.")
    {
        return super::recipient::management_owner(stamp, client_owner.as_u128());
    }
    super::recipient::ordinary_owner(stamp, client_owner.as_u128())
}

struct PendingReply {
    owner: RequestOwnerId,
    phase: Phase,
}

/// The guest host may emit a native response only with the dispatch-selected
/// producer ticket. Kernel replies have the reserved nil source. Recheck the
/// ticket when dequeuing, because a generation can retire after enqueue.
fn response_producer_allows(event: &AstridEvent) -> bool {
    let AstridEvent::Ipc { metadata, message } = event else {
        return true;
    };
    // Native kernel publishers use a non-nil session source too. Only the
    // guest IPC host can set `wasm_guest`, and it cannot let the guest change
    // that metadata or attach a response ticket through the wire format.
    if !super::topic_policy::requires_guest_response_ticket(
        metadata.source == "wasm_guest",
        message.topic.as_str().as_bytes(),
    ) {
        return true;
    }
    message.response_ticket.as_ref().is_some_and(|ticket| {
        message.principal.as_deref().is_some_and(|principal| {
            astrid_events::ipc::ticket_matches_frame(
                ticket,
                &message.topic,
                principal,
                message.request_owner,
                message.source_id,
            )
        })
    })
}

fn queued_response_producer_allows(event: &AstridEvent) -> bool {
    response_producer_allows(event)
}

#[derive(Default)]
struct QueueState {
    events: DeliveryQueue<QueuedFrame>,
    human_replies: HashMap<ReplyKey, PendingReply>,
    human_reply_bytes: usize,
}

#[derive(Clone, Hash, Eq, PartialEq)]
pub(super) struct ReplyKey {
    topic: Topic,
    selection_id: Option<String>,
}

impl ReplyKey {
    pub(super) fn from_reply(message: &IpcMessage) -> Self {
        let selection_id = if message.topic.as_str().starts_with("registry.v1.selection.") {
            match &message.payload {
                astrid_types::ipc::IpcPayload::Custom { data }
                | astrid_types::ipc::IpcPayload::RawJson(data) => data
                    .get("request_id")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                _ => None,
            }
        } else {
            None
        };
        Self {
            topic: message.topic.clone(),
            selection_id,
        }
    }

    fn bytes(&self) -> usize {
        self.topic
            .as_str()
            .len()
            .saturating_add(self.selection_id.as_ref().map_or(0, String::len))
    }
}

pub(super) struct QueuedFrame {
    pub(super) event: Arc<AstridEvent>,
    pub(super) prompt: Option<NativePromptLease>,
}

/// A frame that passed the producer check while leaving this connection's
/// queue. Only the queue can construct this value in production. The native
/// writer consumes it without reconstructing or replacing the checked event.
pub(super) struct AdmittedFrame(QueuedFrame);

impl AdmittedFrame {
    pub(super) fn event(&self) -> &Arc<AstridEvent> {
        &self.0.event
    }

    pub(super) fn prompt(&self) -> Option<&NativePromptLease> {
        self.0.prompt.as_ref()
    }

    pub(super) fn into_event(self) -> Arc<AstridEvent> {
        self.0.event
    }

    #[cfg(test)]
    pub(super) fn for_test(frame: QueuedFrame) -> Self {
        assert!(queued_response_producer_allows(&frame.event));
        Self(frame)
    }
}

pub(super) struct EgressQueue {
    principal: String,
    principal_uid: Option<PrincipalUid>,
    device: astrid_events::ipc::OwnedDeviceStamp,
    owner: RequestOwnerId,
    state: Mutex<QueueState>,
    ready: tokio::sync::Notify,
}

// Keep mount replies intact. Legacy elicitation and chat can need owner binding.
fn prepare_client_event(
    event: &Arc<AstridEvent>,
    connection_owner: RequestOwnerId,
    is_chat: bool,
    active_owner: Option<RequestOwnerId>,
) -> Arc<AstridEvent> {
    super::topic_policy::prepare_routed_event(
        Arc::clone(event),
        |event| {
            let topic = event_message(event).map_or("", |message| message.topic.as_str());
            super::topic_policy::requires_mount_reply_publisher(topic.as_bytes())
        },
        |event| {
            let mut delivered = connection_owned_elicitation(&event, connection_owner);
            if is_chat
                && event_message(&event).is_some_and(|message| message.request_owner.is_none())
                && let AstridEvent::Ipc { message, .. } = Arc::make_mut(&mut delivered)
            {
                super::turn_correlation::bind_terminal(message, active_owner);
            }
            delivered
        },
    )
}

fn connection_owned_elicitation(
    event: &Arc<AstridEvent>,
    owner: RequestOwnerId,
) -> Arc<AstridEvent> {
    let Some(message) = event_message(event) else {
        return Arc::clone(event);
    };
    if message.request_owner.is_none()
        && message.source_id.is_nil()
        && message.topic == Topic::elicit_request()
        && matches!(
            message.payload,
            astrid_types::ipc::IpcPayload::ElicitRequest { .. }
        )
    {
        let mut delivered = (**event).clone();
        if let AstridEvent::Ipc { message, .. } = &mut delivered {
            message.request_owner = Some(owner);
        }
        Arc::new(delivered)
    } else {
        Arc::clone(event)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum RecvError {
    Lagged,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum TryRecvError {
    Empty,
    Lagged,
}

struct ClientQueue {
    session: Arc<RwLock<Option<ActiveTurn>>>,
    queue: Arc<EgressQueue>,
}

struct ActiveTurn {
    session_id: String,
    request_owner: RequestOwnerId,
    correlation: Option<super::recipient::ResponseCorrelation>,
}

impl ClientQueue {
    fn owner_allows(
        &self,
        session: &mut Option<ActiveTurn>,
        message: &IpcMessage,
        chat: bool,
        completed: bool,
    ) -> bool {
        if chat {
            return session.as_mut().is_some_and(|turn| {
                super::turn_correlation::owner_allows(
                    message,
                    turn.request_owner,
                    &mut turn.correlation,
                    completed,
                )
            });
        }
        // Mount administration is independently bound to the connection.
        // An active chat turn must not affect who receives these replies.
        if let Some(allowed) = super::topic_policy::mount_reply_owner(
            message.topic.as_str().as_bytes(),
            message.request_owner.map(RequestOwnerId::as_u128),
            self.queue.owner.as_u128(),
        ) {
            return allowed;
        }
        super::recipient::connection_or_turn_owner(
            message,
            self.queue.owner,
            session.as_ref().map(|turn| turn.request_owner),
            request_owner_allows,
        )
    }
}

/// Registry consulted synchronously while events are published.
///
/// Each connection owns a distinct bounded queue. Filtering before enqueueing
/// means traffic for one principal cannot advance another principal's cursor
/// or cause an unrelated connection to report lag.
pub(super) struct Registry {
    clients: Mutex<HashMap<uuid::Uuid, ClientQueue>>,
    active_turns: Mutex<HashMap<(String, String), uuid::Uuid>>,
}

pub(super) struct Subscription {
    id: uuid::Uuid,
    registry: Weak<Registry>,
    session: Arc<RwLock<Option<ActiveTurn>>>,
    queue: Arc<EgressQueue>,
}

pub(super) struct HumanReplyClaim<'a> {
    receiver: &'a Subscription,
    key: ReplyKey,
    pub(super) owner: RequestOwnerId,
    completed: bool,
}

impl HumanReplyClaim<'_> {
    pub(super) fn complete(mut self) {
        self.receiver
            .finish_human_reply(&self.key, self.owner, true);
        self.completed = true;
    }
}

impl Drop for HumanReplyClaim<'_> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.receiver
            .finish_human_reply(&self.key, self.owner, false);
    }
}

impl Registry {
    pub(super) fn install(event_bus: &Arc<EventBus>) -> Arc<Self> {
        let registry = Arc::new(Self {
            clients: Mutex::new(HashMap::new()),
            active_turns: Mutex::new(HashMap::new()),
        });
        let weak_registry = Arc::downgrade(&registry);
        event_bus.observe_permanently_with_bus(EVENT_SOURCE, move |event, bus| {
            let _ = super::topic_policy::route_observed_mount_reply(
                event,
                |observed| event_message(observed).map(|message| message.topic.as_str().as_bytes()),
                |observed| bus.is_kernel_reply(observed),
                |event| {
                    if bus.has_hosted_elicitation()
                        && let Some(message) = event_message(event)
                        && astrid_core::kernel_api::audit_reply_capability(message.topic.as_str())
                            .is_some()
                    {
                        if !bus.is_kernel_reply(event) {
                            return;
                        }
                        if super::output::protected_audit_capability(message).is_some()
                            && (message.transport_principal_uid.is_none()
                                || message.request_owner.is_none())
                        {
                            return;
                        }
                    }
                    let _ = super::topic_policy::route_to_live_registry(
                        event,
                        weak_registry.upgrade(),
                        |registry, event| registry.route_event(event, None),
                    );
                },
            );
        });
        let weak_registry = Arc::downgrade(&registry);
        event_bus.observe_native_prompts(move |event, lease| {
            if let Some(registry) = weak_registry.upgrade() {
                registry.route_event(event, Some(lease));
            }
        });
        let weak_registry = Arc::downgrade(&registry);
        event_bus.observe_native_grant_results(move |event| {
            if let Some(registry) = weak_registry.upgrade() {
                registry.route_event(event, None);
            }
        });
        registry
    }

    fn route_event(&self, event: &AstridEvent, prompt: Option<&NativePromptLease>) {
        let Some(message) = event_message(event) else {
            return;
        };
        if !routing::egress_allowed(event_topic(event).unwrap_or_default())
            || !response_producer_allows(event)
        {
            return;
        }

        let turn_key = message.principal.as_deref().and_then(|principal| {
            routing::outbound_session(message)
                .map(|session| (principal.to_owned(), session.to_owned()))
        });
        let turn_owner = turn_key.as_ref().and_then(|key| {
            self.active_turns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(key)
                .copied()
        });
        let completed = routing::completed_chat_session(message).is_some();

        // Match the bare frame written by `write_message` rather than the
        // richer internal envelope (whose tagged RawJson representation
        // is intentionally not the local wire shape). The fixed overhead
        // conservatively covers topic, principal, source UUID, and JSON
        // field syntax.
        let payload_bytes = super::delivery_queue::measure_payload(
            &message.payload,
            astrid_types::ipc::IpcPayload::to_guest_bytes,
        );
        let event_bytes = frame_charge(
            payload_bytes,
            message.topic.as_str().len(),
            message.principal.as_deref().map_or(0, str::len),
        );
        let event = Arc::new(event.clone());
        let clients = self
            .clients
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut finished_owner = None;
        for (id, client) in clients.iter() {
            if turn_key.is_some() && turn_owner != Some(*id) {
                continue;
            }
            let mut session = client
                .session
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Chat requires the host-stamped turn owner. Autonomous completion
            // also requires the nonce bound to that owner and its producer.
            let active_owner = session.as_ref().map(|turn| turn.request_owner);
            let Some(delivered) = super::topic_policy::admit_queue_event(
                Arc::clone(&event),
                |candidate| {
                    let Some(message) = event_message(candidate) else {
                        return false;
                    };
                    routing::should_deliver_to(
                        message,
                        &client.queue.principal,
                        client.queue.principal_uid,
                        client.queue.device.as_stamp(),
                        session.as_ref().map(|turn| turn.session_id.as_str()),
                    ) && client.owner_allows(&mut session, message, turn_key.is_some(), completed)
                },
                |candidate| {
                    prepare_client_event(
                        &candidate,
                        client.queue.owner,
                        turn_key.is_some(),
                        active_owner,
                    )
                },
            ) else {
                continue;
            };
            client.queue.enqueue_frame(
                QueuedFrame {
                    event: delivered,
                    prompt: prompt.cloned(),
                },
                event_bytes,
            );
            if completed {
                finished_owner = Some(*id);
            }
        }
        if completed
            && let Some(owner) = finished_owner
            && let Some(client) = clients.get(&owner)
        {
            *client
                .session
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        }
        drop(clients);
        if completed && let (Some(key), Some(owner)) = (turn_key, finished_owner) {
            let mut active = self
                .active_turns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if active.get(&key) == Some(&owner) {
                active.remove(&key);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn subscribe_principal(
        self: &Arc<Self>,
        principal: String,
        owner: RequestOwnerId,
    ) -> Subscription {
        self.subscribe(principal, DeviceStamp::default(), owner)
    }

    #[cfg(test)]
    pub(super) fn subscribe(
        self: &Arc<Self>,
        principal: String,
        device: DeviceStamp<'_>,
        request_owner: RequestOwnerId,
    ) -> Subscription {
        self.subscribe_bound(principal, None, device, request_owner)
    }

    pub(super) fn subscribe_bound(
        self: &Arc<Self>,
        principal: String,
        uid: Option<PrincipalUid>,
        device: DeviceStamp<'_>,
        request_owner: RequestOwnerId,
    ) -> Subscription {
        let id = uuid::Uuid::new_v4();
        let session = Arc::new(RwLock::new(None));
        let queue = Arc::new(EgressQueue::new(principal, uid, device, request_owner));
        self.clients
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                id,
                ClientQueue {
                    session: Arc::clone(&session),
                    queue: Arc::clone(&queue),
                },
            );
        Subscription {
            id,
            registry: Arc::downgrade(self),
            session,
            queue,
        }
    }
}

impl Subscription {
    pub(super) fn claim_human_reply(
        &self,
        message: &IpcMessage,
    ) -> Result<Option<HumanReplyClaim<'_>>, &'static str> {
        let Some(owner) = self.human_reply_owner(message)? else {
            return Ok(None);
        };
        let key = ReplyKey::from_reply(message);
        let mut state = self
            .queue
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let closed = state.events.is_closed();
        if !state.human_replies.get_mut(&key).is_some_and(|reply| {
            reply
                .phase
                .claim(reply.owner.as_u128(), owner.as_u128(), closed)
        }) {
            return Err("human reply is no longer available on this connection");
        }
        Ok(Some(HumanReplyClaim {
            receiver: self,
            key,
            owner,
            completed: false,
        }))
    }

    pub(super) fn human_reply_owner(
        &self,
        message: &IpcMessage,
    ) -> Result<Option<RequestOwnerId>, &'static str> {
        use astrid_types::ipc::IpcPayload;
        let topic = message.topic.as_str();
        if topic.starts_with("registry.v1.selection.") {
            let state = self
                .queue
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let key = ReplyKey::from_reply(message);
            let Some(reply) = state.human_replies.get(&key) else {
                return if key.selection_id.is_some() {
                    Err("selection reply does not match a request on this connection")
                } else {
                    Ok(None) // Standalone model-selection command.
                };
            };
            if state.events.is_closed() || reply.phase != Phase::Available {
                return Err("selection reply does not match the delivered request");
            }
            return Ok(Some(reply.owner));
        }
        if !topic.starts_with("astrid.v1.approval.response.")
            && !topic.starts_with("astrid.v1.elicit.response.")
        {
            return Ok(None);
        }
        let expected = match &message.payload {
            IpcPayload::ApprovalResponse { request_id, .. } => Topic::approval_response(request_id),
            IpcPayload::ElicitResponse { request_id, .. } => Topic::elicit_response(*request_id),
            _ => return Err("human reply requires a typed response"),
        };
        if expected != message.topic {
            return Err("human reply request ID does not match its topic");
        }
        let state = self
            .queue
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.events.is_closed() {
            return Err("human request delivery overflowed");
        }
        let reply = state
            .human_replies
            .get(&ReplyKey {
                topic: expected,
                selection_id: None,
            })
            .ok_or("human reply does not match a request on this connection")?;
        if reply.phase != Phase::Available {
            return Err("human reply is already awaiting runtime delivery");
        }
        Ok(Some(reply.owner))
    }

    fn finish_human_reply(&self, key: &ReplyKey, owner: RequestOwnerId, committed: bool) {
        let mut state = self
            .queue
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.human_replies.get_mut(key).is_some_and(|reply| {
            reply
                .phase
                .finish(reply.owner.as_u128(), owner.as_u128(), committed)
        }) {
            state.human_replies.remove(key);
            state.human_reply_bytes = state.human_reply_bytes.saturating_sub(key.bytes());
        }
    }

    pub(super) fn egress_queue(
        &self,
        owner: RequestOwnerId,
        principal: &str,
        uid: Option<PrincipalUid>,
        device: DeviceStamp<'_>,
    ) -> Option<Arc<EgressQueue>> {
        fn writer<'a>(
            owner: RequestOwnerId,
            principal: &'a str,
            device: DeviceStamp<'a>,
        ) -> super::delivery_queue::Writer<'a> {
            super::delivery_queue::Writer {
                owner: owner.as_u128(),
                principal,
                fingerprint: device.fingerprint,
                registration: device.registration.map(|id| id.as_u128()),
            }
        }
        if !super::transport_identity::same_captured_uid(
            self.queue
                .principal_uid
                .as_ref()
                .map(PrincipalUid::as_bytes),
            uid.as_ref().map(PrincipalUid::as_bytes),
        ) {
            return None;
        }
        super::delivery_queue::bind_writer(
            writer(
                self.queue.owner,
                &self.queue.principal,
                self.queue.device.as_stamp(),
            ),
            writer(owner, principal, device),
            &self.queue,
        )
        .map(Arc::clone)
    }
    pub(super) fn begin_turn(&self, session: &str) -> bool {
        let Some(registry) = self.registry.upgrade() else {
            return false;
        };
        let mut current = self
            .session
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if current.is_some() {
            return false;
        }
        let inserted = match registry
            .active_turns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry((self.queue.principal.clone(), session.to_owned()))
        {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(self.id);
                true
            },
            std::collections::hash_map::Entry::Occupied(_) => false,
        };
        if inserted {
            *current = Some(ActiveTurn {
                session_id: session.to_owned(),
                request_owner: RequestOwnerId::generate(),
                correlation: None,
            });
        }
        inserted
    }

    pub(super) fn session(&self) -> Option<String> {
        self.session
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|turn| turn.session_id.clone())
    }

    /// Roll back a turn whose input was never published. The captured owner
    /// prevents a cancelled reservation from clearing a later turn.
    pub(super) fn abandon_unpublished_turn(&self, owner: RequestOwnerId) {
        let Some(registry) = self.registry.upgrade() else {
            return;
        };
        let mut current = self
            .session
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if current
            .as_ref()
            .is_some_and(|turn| turn.request_owner == owner)
        {
            let turn = current.take().expect("matched turn");
            let mut active = registry
                .active_turns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let key = (self.queue.principal.clone(), turn.session_id);
            if active.get(&key) == Some(&self.id) {
                active.remove(&key);
            }
        }
    }

    pub(super) fn turn_owner(&self) -> Option<RequestOwnerId> {
        self.session
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|turn| turn.request_owner)
    }

    #[cfg(test)]
    pub(super) async fn recv(&mut self) -> Result<Arc<AstridEvent>, RecvError> {
        self.queue.recv().await.map(AdmittedFrame::into_event)
    }

    #[cfg(test)]
    pub(super) fn try_recv(&mut self) -> Result<Arc<AstridEvent>, TryRecvError> {
        self.queue.try_recv().map(AdmittedFrame::into_event)
    }
}

impl EgressQueue {
    fn new(
        principal: String,
        principal_uid: Option<PrincipalUid>,
        device: DeviceStamp<'_>,
        owner: RequestOwnerId,
    ) -> Self {
        Self {
            principal,
            principal_uid,
            device: device.into(),
            owner,
            state: Mutex::new(QueueState::default()),
            ready: tokio::sync::Notify::new(),
        }
    }

    #[cfg(test)]
    fn enqueue(&self, event: Arc<AstridEvent>, bytes: usize) {
        self.enqueue_frame(
            QueuedFrame {
                event,
                prompt: None,
            },
            bytes,
        );
    }

    fn enqueue_frame(&self, frame: QueuedFrame, bytes: usize) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.events.is_closed() {
            return;
        }
        let human_reply = event_message(&frame.event).and_then(|message| {
            use astrid_types::ipc::IpcPayload;
            let owner = message.request_owner?;
            let mut selection_id = None;
            let topic = match &message.payload {
                IpcPayload::ApprovalRequired { request_id, .. }
                | IpcPayload::GrantRequired { request_id, .. }
                    if message.topic == Topic::approval_request() =>
                {
                    Topic::approval_response(request_id)
                },
                IpcPayload::ElicitRequest { request_id, .. }
                    if message.topic == Topic::elicit_request() =>
                {
                    Topic::elicit_response(*request_id)
                },
                IpcPayload::SelectionRequired {
                    request_id,
                    callback_topic,
                    ..
                } if callback_topic
                    .as_str()
                    .starts_with("registry.v1.selection.") =>
                {
                    selection_id = Some(request_id.clone());
                    callback_topic.clone()
                },
                _ => return None,
            };
            Some((
                ReplyKey {
                    topic,
                    selection_id,
                },
                owner,
            ))
        });
        let reply_overflow = human_reply.as_ref().is_some_and(|(topic, owner)| {
            state
                .human_replies
                .get(topic)
                .is_some_and(|existing| existing.owner != *owner)
                || (!state.human_replies.contains_key(topic)
                    && (state.human_replies.len() >= CLIENT_EGRESS_CAPACITY
                        || topic.bytes()
                            > CLIENT_EGRESS_BYTE_BUDGET.saturating_sub(state.human_reply_bytes)))
        });
        if !state.events.enqueue(
            frame,
            bytes,
            CLIENT_EGRESS_CAPACITY,
            CLIENT_EGRESS_BYTE_BUDGET,
            reply_overflow,
        ) {
            state.human_replies.clear();
            state.human_reply_bytes = 0;
            drop(state);
            self.ready.notify_one();
            return;
        }
        if let Some((topic, owner)) = human_reply {
            if !state.human_replies.contains_key(&topic) {
                state.human_reply_bytes = state.human_reply_bytes.saturating_add(topic.bytes());
            }
            state.human_replies.entry(topic).or_insert(PendingReply {
                owner,
                phase: Phase::Available,
            });
        }
        drop(state);
        self.ready.notify_one();
    }

    pub(super) async fn recv(&self) -> Result<AdmittedFrame, RecvError> {
        loop {
            // This queue has one socket writer. After an empty check,
            // notify_one either wakes its waiter or leaves a permit for it.
            let ready = self.ready.notified();
            {
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match state
                    .events
                    .receive_selected(|frame| queued_response_producer_allows(&frame.event))
                    .map_event(AdmittedFrame)
                {
                    Selection::Event(event) => return Ok(event),
                    Selection::Rejected => continue,
                    Selection::Closed => return Err(RecvError::Lagged),
                    Selection::Empty => {},
                }
            }
            ready.await;
        }
    }

    pub(super) fn try_recv(&self) -> Result<AdmittedFrame, TryRecvError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            match state
                .events
                .receive_selected(|frame| queued_response_producer_allows(&frame.event))
                .map_event(AdmittedFrame)
            {
                Selection::Event(event) => return Ok(event),
                Selection::Rejected => {},
                Selection::Closed => return Err(TryRecvError::Lagged),
                Selection::Empty => return Err(TryRecvError::Empty),
            }
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let Some(registry) = self.registry.upgrade() else {
            return;
        };
        registry
            .clients
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.id);
        if let Some(session) = self.session() {
            let key = (self.queue.principal.clone(), session);
            let mut active = registry
                .active_turns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if active.get(&key) == Some(&self.id) {
                active.remove(&key);
            }
        }
    }
}

fn event_message(event: &AstridEvent) -> Option<&astrid_types::ipc::IpcMessage> {
    let AstridEvent::Ipc { message, .. } = event else {
        return None;
    };
    Some(message)
}

#[cfg(test)]
#[path = "egress/tests.rs"]
mod tests;
