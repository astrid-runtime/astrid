//! Shared SSRF / local-address block-set predicate.
//!
//! [`ip_is_blocked`] is the single source of truth for "this IP is a
//! loopback / private / link-local / CGNAT / site-local / transition-embedded
//! private address that a capsule must not reach without an operator
//! exemption." Both the runtime SSRF airlock (`astrid-capsule`'s
//! `http::is_safe_ip`) and the CLI guided pre-bless (`astrid-cli`'s
//! `local_egress::ip_is_local`) consume it, so the airlock block set and the
//! set of endpoints the bless prompt fires for cannot drift.
//!
//! The predicate is **pure**: it has no environment-variable escape hatch. The
//! airlock layers its `ASTRID_ALLOW_LOCAL_IPS` bypass on top of this predicate;
//! the CLI prompt deliberately does not, so a test/CI env var never suppresses
//! the operator-facing bless prompt.

use std::net::IpAddr;

mod ipv4_policy;
mod ipv6_policy;

/// True if `ip` is in the SSRF / local-address block set: a loopback, private,
/// link-local, CGNAT, deprecated site-local, or transition-embedded private
/// address.
///
/// `IPv4`-mapped (`::ffff:a.b.c.d`) and `IPv4`-compatible (`::a.b.c.d`) `IPv6`
/// forms are normalised to their `IPv4` address before the `IPv4` checks, so an
/// encoding trick cannot slip a private address past the predicate. `IPv6`
/// transition/translation addresses (NAT64 / 6to4 / Teredo) are inspected for an
/// embedded private/loopback `IPv4` and blocked if one is found.
///
/// This is a pure predicate with no environment-variable bypass — callers that
/// want an escape hatch must layer it themselves.
#[must_use]
pub fn ip_is_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(address) => ipv4_policy::blocked(address.octets()),
        IpAddr::V6(address) => ipv6_policy::blocked(address.segments()),
    }
}

#[cfg(test)]
#[path = "net_tests.rs"]
mod tests;
