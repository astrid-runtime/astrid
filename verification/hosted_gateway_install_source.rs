//! Compose the verified destination choice, durable fence and bearer handoff.

use crate::bearer_lifetime::release;
use crate::github_install_source_decision::{Endpoint, Host, MAX_REDIRECTS, allows_target, stage_waiting};
use crate::native_device_fence_address::release_pair;
use vstd::prelude::*;

verus! {

fn poll_release_source(
    exact_url: u64,
    endpoint: Endpoint,
    host: Host,
    secure: bool,
    release_path: bool,
    redirects: u8,
    install_policy_live: bool,
    device_bound: bool,
    registration_retired: bool,
    original_bearer_live: bool,
) -> (out: Option<u64>)
    ensures out == if secure && redirects <= MAX_REDIRECTS && (
        (endpoint is Metadata && host is Api && release_path)
        || (endpoint is Asset && host is Web && release_path)
        || (endpoint is Asset && host is ReleaseCdn && redirects > 0)
    ) && install_policy_live && !(device_bound && registration_retired) && original_bearer_live {
        Some(exact_url)
    } else {
        None
    },
{
    if !allows_target(endpoint, host, secure, release_path, redirects)
        || !install_policy_live
    {
        return None;
    }
    let selected = release_pair(false, device_bound && registration_retired, || -> (out: Option<u64>)
        ensures out == if original_bearer_live { Some(exact_url) } else { None },
    {
        release(original_bearer_live, || -> (out: u64) ensures out == exact_url, { exact_url })
    });
    match selected { Some(out) => out, None => None }
}

fn start_staging(
    exact_archive: u64,
    install_policy_live: bool,
    device_bound: bool,
    registration_retired: bool,
    original_bearer_live: bool,
    waiting: bool,
) -> (out: Option<u64>)
    ensures out == if install_policy_live && !(device_bound && registration_retired)
        && original_bearer_live && waiting { Some(exact_archive) } else { None },
{
    if !install_policy_live {
        return None;
    }
    let selected = release_pair(false, device_bound && registration_retired, || -> (out: Option<u64>)
        ensures out == if original_bearer_live && waiting { Some(exact_archive) } else { None },
    {
        let staged = release(original_bearer_live, || -> (out: Option<u64>)
            ensures out == if waiting { Some(exact_archive) } else { None },
        {
            stage_waiting(waiting, exact_archive)
        });
        match staged { Some(out) => out, None => None }
    });
    match selected { Some(out) => out, None => None }
}

}
