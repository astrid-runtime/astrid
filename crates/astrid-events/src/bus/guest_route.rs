//! Guest subscription construction with hosted audit admission installed atomically.

use std::sync::Arc;

use astrid_core::{PrincipalId, PrincipalUid};
use uuid::Uuid;

use super::EventBus;
use crate::route::audit::FirehoseProbe;
use crate::route::{
    RouteAdmissionGate, RouteEntry, RouteKey, RoutedEventReceiver, TopicMatcher,
    audit::AuditAdmission,
};

/// Principal scope applied to an IPC subscription owned by a guest.
#[derive(Clone, Copy)]
pub enum GuestRouteScope<'a> {
    /// A system resident or guest with an explicit firehose grant.
    All,
    /// A waiter owned by this invocation.
    Invocation(&'a PrincipalId),
    /// A persistent principal runtime that also accepts system messages.
    Runtime(&'a PrincipalId),
}

impl EventBus {
    /// Install a guest route with the runtime fence, delivery receipt scope,
    /// and hosted audit ownership configured before the route becomes visible.
    #[must_use]
    pub fn subscribe_guest_topic(
        &self,
        capsule_uuid: Uuid,
        topic_pattern: String,
        capsule_label: String,
        scope: GuestRouteScope<'_>,
        gate: RouteAdmissionGate,
        audit: GuestAuditScope,
    ) -> RoutedEventReceiver {
        let route_key = RouteKey {
            capsule_uuid,
            topic_pattern: topic_pattern.clone(),
            subscription_rep: self.next_subscription_rep.next(),
        };
        let matcher = TopicMatcher::new(topic_pattern);
        let audit_owner = match scope {
            GuestRouteScope::All => None,
            GuestRouteScope::Invocation(principal) | GuestRouteScope::Runtime(principal) => {
                Some(principal.clone())
            },
        };
        let entry = match scope {
            GuestRouteScope::All => RouteEntry::new(matcher, capsule_label, None),
            GuestRouteScope::Invocation(principal) => {
                RouteEntry::new(matcher, capsule_label, Some(Some(principal.to_string())))
            },
            GuestRouteScope::Runtime(principal) => {
                RouteEntry::new_principal_or_system(matcher, capsule_label, principal.to_string())
            },
        };
        let audit = self.has_hosted_elicitation().then(|| AuditAdmission {
            publisher: self.kernel_reply_stamp.clone(),
            owner: audit_owner.zip(audit.owner),
            firehose: audit.firehose,
        });
        let entry = Arc::new(parking_lot::Mutex::new(
            entry
                .with_gate(gate)
                .with_receipt_publisher(capsule_uuid)
                .with_audit_admission(audit),
        ));
        let notify = Arc::clone(&entry.lock().notify);
        self.routes
            .write()
            .insert(route_key.clone(), Arc::clone(&entry));
        RoutedEventReceiver {
            route_key,
            route_entry: entry,
            notify,
            routes: Arc::clone(&self.routes),
            lagged_count: 0,
            subscriber: "capsule_guest",
        }
    }
}

/// Audit authority captured when a guest subscribes.
pub struct GuestAuditScope {
    owner: Option<PrincipalUid>,
    firehose: Option<FirehoseProbe>,
}

impl GuestAuditScope {
    /// Observe only records bound to this UID. Absent ownership admits none.
    #[must_use]
    pub fn own(owner: Option<PrincipalUid>) -> Self {
        Self {
            owner,
            firehose: None,
        }
    }

    /// Install a nonblocking cross-owner admission gate. The callback may
    /// commit once while holding the authority guards. It must not publish or
    /// re-enter route locks.
    #[must_use]
    pub fn with_firehose_probe(
        mut self,
        probe: impl Fn(&mut dyn FnMut()) + Send + Sync + 'static,
    ) -> Self {
        self.firehose = Some(Arc::new(probe));
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::MAX_SUBSCRIPTION_BUDGET_BYTES;
    use crate::{AstridEvent, EventMetadata, IpcMessage, IpcPayload, ipc::Topic};

    fn audit(uid: Option<PrincipalUid>, bytes: usize) -> AstridEvent {
        AstridEvent::Ipc {
            metadata: EventMetadata::new("audit-route-test").with_audit_principal_uid(uid),
            message: IpcMessage::new(
                Topic::audit_entry(),
                IpcPayload::RawJson(serde_json::json!({ "data": "x".repeat(bytes) })),
                Uuid::nil(),
            )
            .with_principal("alice"),
        }
    }

    #[test]
    fn guest_audit_must_be_admitted_before_it_can_consume_queue_budget() {
        let (bus, publisher) = EventBus::new_hosted_kernel();
        let owner = PrincipalId::new("alice").unwrap();
        let current = PrincipalUid::from_bytes([1; 32]);
        let previous = PrincipalUid::from_bytes([2; 32]);
        let mut route = bus.subscribe_guest_topic(
            Uuid::new_v4(),
            "astrid.v1.*".into(),
            "test".into(),
            GuestRouteScope::Runtime(&owner),
            RouteAdmissionGate::default(),
            GuestAuditScope::own(Some(current)),
        );

        let _ = publisher.publish(
            &bus,
            audit(Some(current), MAX_SUBSCRIPTION_BUDGET_BYTES / 2),
        );
        let before = route.total_bytes();
        assert!(before > 0);
        let oversized = MAX_SUBSCRIPTION_BUDGET_BYTES * 3 / 4;
        let _ = publisher.publish(&bus, audit(Some(previous), oversized));
        let _ = publisher.publish(&bus, audit(None, oversized));
        let _ = bus.publish(audit(Some(current), oversized));
        assert_eq!(route.total_bytes(), before);
        assert_eq!(route.active_principals(), 1);
        let delivered = route.try_recv_one().unwrap();
        assert_eq!(delivered.metadata().audit_principal_uid(), Some(current));
        assert!(route.try_recv_one().is_none());
        assert_eq!(route.drain_lagged(), 0);
    }

    #[test]
    fn firehose_authority_can_commit_the_pending_event_only_once() {
        let (bus, publisher) = EventBus::new_hosted_kernel();
        let owner = PrincipalId::new("alice").unwrap();
        let uid = PrincipalUid::from_bytes([1; 32]);
        let other = PrincipalUid::from_bytes([2; 32]);
        let mut route = bus.subscribe_guest_topic(
            Uuid::new_v4(),
            Topic::AUDIT_ENTRY.into(),
            "test".into(),
            GuestRouteScope::Runtime(&owner),
            RouteAdmissionGate::default(),
            GuestAuditScope::own(Some(uid)).with_firehose_probe(|commit| {
                commit();
                commit();
            }),
        );
        let _ = publisher.publish(&bus, audit(Some(other), 32));
        assert_eq!(
            route
                .try_recv_one()
                .unwrap()
                .metadata()
                .audit_principal_uid(),
            Some(other)
        );
        assert!(route.try_recv_one().is_none());
    }
}
