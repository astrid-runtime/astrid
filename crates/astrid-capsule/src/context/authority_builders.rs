use super::{Arc, ArcSwap, CapsuleContext, GroupConfig, register_live_group_config};

impl CapsuleContext {
    /// Set a snapshot group → capability config used to resolve
    /// capability-driven resource exemptions.
    #[must_use]
    pub fn with_group_config(mut self, groups: Arc<GroupConfig>) -> Self {
        self.group_config = Some(groups);
        self
    }

    /// Set the live group → capability config used to resolve capability-driven
    /// resource exemptions.
    #[must_use]
    pub fn with_live_group_config(mut self, groups: Arc<ArcSwap<GroupConfig>>) -> Self {
        let snapshot = groups.load_full();
        register_live_group_config(&snapshot, &groups, None);
        self.group_config = Some(snapshot);
        self
    }

    /// Set the live group policy and the lock held by its native writer.
    #[must_use]
    pub fn with_guarded_group_config(
        mut self,
        groups: Arc<ArcSwap<GroupConfig>>,
        writer: Arc<tokio::sync::Mutex<()>>,
    ) -> Self {
        let snapshot = groups.load_full();
        register_live_group_config(&snapshot, &groups, Some(&writer));
        self.group_config = Some(snapshot);
        self
    }

    /// Set this capsule's operator-approved local-egress allowlist
    /// (`host:port` / `host:*` patterns) used to exempt sanctioned
    /// loopback/private endpoints from the SSRF airlock.
    #[must_use]
    pub fn with_local_egress(mut self, allowlist: Vec<String>) -> Self {
        self.local_egress = allowlist;
        self
    }

    /// Set the synchronous per-action audit sink (fs/net/process). The
    /// kernel passes its signed audit sink so sensitive host calls land on
    /// the durable, hash-chained audit log.
    ///
    /// Generic over the concrete sink type so callers hand over an owned
    /// implementation without wrapping it in an `Arc<dyn …>` themselves; the
    /// builder erases it to the trait object the engine stores.
    #[must_use]
    pub fn with_audit_sink<S>(mut self, sink: S) -> Self
    where
        S: crate::audit_sink::HostAuditSink + 'static,
    {
        let sink: Arc<dyn crate::audit_sink::HostAuditSink> = Arc::new(sink);
        self.audit_sink = Some(sink);
        self
    }
}
