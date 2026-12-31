//! Shared production decisions for a GitHub install fetch and staging handoff.

use vstd::prelude::*;

verus! {

#[derive(Clone, Copy)]
pub(super) enum Endpoint {
    Metadata,
    Asset,
}

pub(super) enum Host {
    Api,
    Web,
    ReleaseCdn,
    Other,
}

pub(super) const MAX_REDIRECTS: u8 = 10;

pub(super) fn allows_target(
    endpoint: Endpoint,
    host: Host,
    secure_origin: bool,
    release_path: bool,
    redirects: u8,
) -> (allowed: bool)
    ensures
        allowed == (secure_origin && redirects <= MAX_REDIRECTS &&
            match (endpoint, host) {
                (Endpoint::Metadata, Host::Api) | (Endpoint::Asset, Host::Web) => release_path,
                (Endpoint::Asset, Host::ReleaseCdn) => redirects > 0,
                _ => false,
            }),
{
    secure_origin && redirects <= MAX_REDIRECTS &&
        match (endpoint, host) {
            (Endpoint::Metadata, Host::Api) | (Endpoint::Asset, Host::Web) => release_path,
            (Endpoint::Asset, Host::ReleaseCdn) => redirects > 0,
            _ => false,
        }
}

pub(super) fn stage_waiting<T>(waiting: bool, exact_archive: T) -> (work: Option<T>)
    ensures (waiting ==> work == Some(exact_archive)) && (!waiting ==> work == None),
{
    if waiting { Some(exact_archive) } else { None }
}

}
