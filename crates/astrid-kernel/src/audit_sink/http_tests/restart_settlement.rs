use astrid_audit::AuditLog;

#[test]
fn restart_page_rejects_a_result_larger_than_the_atomic_budget() {
    let limit = AuditLog::MAX_MULTI_SESSION_ATOMIC_BATCH_ENTRIES;
    let page = vec![0; limit];
    assert_eq!(
        super::super::admission_state::bound_recovery_page(page.clone(), limit, || "oversized"),
        Ok(page)
    );
    let oversized = vec![0; limit.strict_add(1)];
    assert_eq!(
        super::super::admission_state::bound_recovery_page(oversized, limit, || "oversized"),
        Err("oversized")
    );
}

#[test]
fn restart_cursor_requires_every_submitted_response_to_be_acknowledged() {
    use super::super::admission_state::prepare_recovery_batch;

    let prepare = || {
        prepare_recovery_batch(vec![11, 22], |id| *id, Ok::<_, &str>)
            .unwrap()
            .unwrap()
            .start_append()
    };
    let (responses, append) = prepare();
    assert_eq!(responses, [11, 22]);
    assert_eq!(
        append.acknowledge(vec![Ok(())], || "wrong count"),
        Err("wrong count")
    );
    let (_, append) = prepare();
    assert_eq!(
        append.acknowledge(vec![Ok(()), Err("append failed")], || "wrong count"),
        Err("append failed")
    );
    let (_, append) = prepare();
    assert_eq!(
        append.acknowledge(vec![Ok(()), Ok(())], || "wrong count"),
        Ok(Some(22))
    );
}
