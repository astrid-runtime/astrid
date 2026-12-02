//! Reconcile committed containment evidence before opening any hosted service.

use std::io;

use astrid_storage::principal_state::RuntimeLifecycleGuard;

#[cfg(target_os = "linux")]
pub(super) fn reconcile(lifecycle: &RuntimeLifecycleGuard) -> io::Result<()> {
    use astrid_mcp::{LinuxContainmentScope, LinuxProcessView};

    let journal = lifecycle.native_containment_journal()?;
    let mut current = None;
    journal.reconcile(|record| {
        let scope = LinuxContainmentScope::decode(record.as_bytes())?;
        let view = match current {
            Some(view) => view,
            None => {
                let view = LinuxProcessView::current()?;
                current = Some(view);
                view
            },
        };
        scope.quiescent(view)
    })
}

#[cfg(not(target_os = "linux"))]
pub(super) fn reconcile(lifecycle: &RuntimeLifecycleGuard) -> io::Result<()> {
    lifecycle.native_containment_journal()?.reconcile(|_| {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native containment evidence requires its Linux recovery backend",
        ))
    })
}
