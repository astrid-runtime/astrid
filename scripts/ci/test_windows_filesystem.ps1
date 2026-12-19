param(
    [Parameter(Mandatory = $true)]
    [string]$Target
)

$ErrorActionPreference = "Stop"

function Invoke-NativeCargoTest {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$CargoArgs
    )

    & cargo @CargoArgs
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

$CapturedAliasTest = "principal_directory::tests::captured_alias_holds_read_authority_and_refuses_rebound_alias"
$CapturedAliasArgs = @(
    "test", "--locked", "--target", $Target, "-p", "astrid-storage", "--lib",
    $CapturedAliasTest, "--", "--exact"
)
$DiscoveredTests = Invoke-NativeCargoTest -CargoArgs ($CapturedAliasArgs + "--list")
if ($DiscoveredTests -cnotcontains "${CapturedAliasTest}: test") {
    throw "Required captured alias test was not discovered: $CapturedAliasTest"
}
Invoke-NativeCargoTest -CargoArgs $CapturedAliasArgs

Invoke-NativeCargoTest -CargoArgs @(
    "test", "--locked", "--target", $Target,
    "-p", "astrid-core", "platform_fs",
    "--", "--nocapture"
)

Invoke-NativeCargoTest -CargoArgs @(
    "test", "--locked", "--target", $Target,
    "-p", "astrid-core", "dirs::projection_retirement",
    "--", "--nocapture"
)

Invoke-NativeCargoTest -CargoArgs @(
    "test", "--locked", "--target", $Target,
    "-p", "astrid-storage", "volume::hosted",
    "--", "--nocapture"
)

Invoke-NativeCargoTest -CargoArgs @(
    "test", "--locked", "--target", $Target,
    "-p", "astrid-storage", "--lib", "principal_state::mount_watermark",
    "--", "--nocapture"
)

Invoke-NativeCargoTest -CargoArgs @(
    "test", "--locked", "--target", $Target,
    "-p", "astrid-storage", "--features", "legacy-surrealkv",
    "principal_state::legacy_snapshot",
    "--", "--nocapture"
)

Invoke-NativeCargoTest -CargoArgs @(
    "test", "--locked", "--target", $Target,
    "-p", "astrid-storage", "--features", "legacy-surrealkv",
    "principal_state::native_io",
    "--", "--nocapture"
)

Invoke-NativeCargoTest -CargoArgs @(
    "test", "--locked", "--target", $Target,
    "-p", "astrid-audit", "migration_source_tests",
    "--", "--nocapture"
)

Invoke-NativeCargoTest -CargoArgs @(
    "test", "--locked", "--target", $Target,
    "-p", "astrid-kernel", "legacy_audit::tests",
    "--", "--nocapture"
)

Invoke-NativeCargoTest -CargoArgs @(
    "test", "--locked", "--target", $Target,
    "-p", "astrid-kernel", "audit_retirement_tests",
    "--", "--nocapture"
)

Invoke-NativeCargoTest -CargoArgs @(
    "test", "--locked", "--target", $Target,
    "-p", "astrid-storage", "engine::durable::index_tests::cache_rebuild",
    "--", "--nocapture"
)

Invoke-NativeCargoTest -CargoArgs @(
    "test", "--locked", "--target", $Target,
    "-p", "astrid-storage", "--all-features",
    "principal_state::runtime_tree",
    "--", "--nocapture"
)

Invoke-NativeCargoTest -CargoArgs @(
    "test", "--locked", "--target", $Target,
    "-p", "astrid-kernel", "runtime_tree_admit",
    "--", "--nocapture"
)

Invoke-NativeCargoTest -CargoArgs @(
    "test", "--locked", "--target", $Target,
    "-p", "astrid-storage", "--all-features",
    "principal_state::contiguous_ingest::tests",
    "--", "--nocapture"
)

Invoke-NativeCargoTest -CargoArgs @(
    "test", "--locked", "--target", $Target,
    "-p", "astrid-storage", "--all-features",
    "principal_state::lifecycle",
    "--", "--nocapture"
)

Invoke-NativeCargoTest -CargoArgs @(
    "test", "--locked", "--target", $Target,
    "-p", "astrid-kernel", "--lib",
    "storage_mount::process_broker::restart_record",
    "--", "--nocapture"
)

$RequiredMountTests = @(
    "storage_mount::endpoint_retirement::tests::waits_for_the_endpoint_owner_to_close",
    "storage_mount::endpoint_retirement::tests::probe_error_stops_the_wait_without_retry",
    "storage_mount::endpoint_retirement::tests::probe_wait_stops_at_first_terminal_observation",
    "storage_mount::endpoint_retirement::tests::live_endpoint_times_out_without_removing_the_endpoint",
    "storage_mount::process_broker::pending_mount::tests::claiming_a_mount_releases_only_its_own_shutdown_admission",
    "storage_mount::process_broker::pending_mount::tests::cleanup_channel_transfers_or_returns_the_original_custody",
    "storage_mount::process_broker::pending_mount::tests::cleanup_runtime_start_failure_keeps_fallback_counted",
    "storage_mount::process_broker::pending_mount::tests::lost_fallback_executor_reports_interrupted_projection_cleanup"
    "storage_mount::process_broker::pending_mount::tests::cancelled_cleanup_waiter_keeps_worker_counted_after_handoff"
    "storage_mount::process_broker::process_cache_tests::uncounted_projection_release_does_not_wrap_or_evict",
    "storage_mount::process_broker::process_cleanup::tests::failed_fleet_stop_keeps_all_projection_leases_for_retry",
    "storage_mount::process_broker::process_cache_tests::saturated_projection_reference_count_refuses_another_handle",
    "storage_mount::process_broker::pending_mount::tests::undelivered_mount_cleanup_survives_owning_runtime_drop",
    "storage_mount::tests::callback_revocation_tests::admin_revocation_acknowledges_only_after_an_admitted_write_finishes",
    "storage_mount::tests::callback_revocation_tests::admin_revocation_drains_an_admitted_write_with_a_cancelled_waiter",
    "storage_mount::tests::callback_revocation_tests::cancelled_revocation_still_drains_an_admitted_read",
    "storage_mount::tests::callback_revocation_tests::expiry_refuses_to_resume_a_pending_mount_refusal_flush",
    "storage_mount::tests::callback_revocation_tests::expiry_refuses_to_resume_a_partial_mount_refusal",
    "storage_mount::tests::shutdown_tests::aborting_a_queued_mount_worker_releases_its_lock_and_permit",
    "storage_mount::tests::shutdown_tests::dropping_the_queued_waiter_retains_the_permit_until_the_sealed_worker_exits",
    "storage_mount::tests::shutdown_tests::mount_worker_unwind_releases_resources_before_drain",
    "storage_mount::tests::callback_revocation_tests::revoke_drains_administrative_sync_after_its_waiter_is_cancelled",
    "storage_mount::tests::callback_revocation_tests::admitted_administrative_sync_finishes_before_revocation_acknowledges",
    "storage_mount::tests::shutdown_tests::cancelled_mount_listener_drains_its_admitted_worker",
    "runtime_work::tests::final_release_wakes_all_remaining_drain_waiters",
    "runtime_work::tests::paired_drain_refuses_either_wrong_gate",
    "storage_mount::tests::shutdown_tests::listener_exit_waiter_ignores_values_until_sender_closure",
    "storage_mount::tests::shutdown_tests::another_leases_drain_evidence_cannot_authorize_mount_cleanup",
    "storage_mount::tests::shutdown_tests::failed_mount_cleanup_retains_the_sealed_lease_for_retry",
    "storage_mount::tests::retirement_retry_tests::partial_cleanup_can_be_retried_without_reopening_the_lease",
    "storage_mount::tests::retirement_retry_tests::checked_retry_retires_manifest_lock_before_removing_the_lease_directory",
    "storage_mount::tests::retained_shutdown_tests::retained_shutdown_reports_mount_cleanup_error_and_drains_other_leases",
    "storage_mount::tests::checked_mount_cleanup_preserves_manifest_while_transaction_needs_recovery",
    "storage_mount::tests::retained_shutdown_tests::held_manifest_lock_leaves_the_same_mount_sealed_for_retry",
    "storage_mount::tests::restart_tests::reopening_after_acknowledged_revocation_rejects_the_old_credential",
    "storage_mount::tests::restart_tests::reopening_after_cancelled_revocation_rejects_the_old_credential",
    "storage_mount::tests::restart_tests::reopening_while_revocation_was_draining_a_cancelled_worker",
    "storage_mount::tests::projection_snapshot_tests::foreign_shared_row_refuses_retirement_before_sealing_any_lease",
    "storage_mount::tests::projection_snapshot_tests::projection_retirement_reports_cleanup_failure_after_draining_later_roles"
)
foreach ($Test in $RequiredMountTests) {
    $TestArgs = @(
        "test", "--locked", "--target", $Target,
        "-p", "astrid-kernel", "--lib", $Test,
        "--", "--exact"
    )
    $DiscoveredTests = Invoke-NativeCargoTest -CargoArgs ($TestArgs + "--list")
    if ($DiscoveredTests -cnotcontains "${Test}: test") {
        throw "Required Windows mount test was not discovered: $Test"
    }
    Invoke-NativeCargoTest -CargoArgs $TestArgs
}

Invoke-NativeCargoTest -CargoArgs @(
    "test", "--locked", "--target", $Target,
    "-p", "astrid-kernel", "--lib", "native_projection_inspect",
    "--", "--nocapture"
)

& "$PSScriptRoot/test_windows_endpoint_retirement.ps1" -Target $Target
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
