//! Manifest authority for guest identity storage operations.
use vstd::prelude::*;

verus! {

/// Identity operations that can be gated by the security gate.
///
/// Typed enum prevents string-matching bugs. Each variant maps to a
/// required capability level in the manifest's `identity` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityOperation {
    /// Resolve a platform user to an AstridUserId (requires "resolve").
    Resolve,
    /// Create a platform link (requires "link").
    Link,
    /// Remove a platform link (requires "link").
    Unlink,
    /// List links for a user (requires "link").
    ListLinks,
    /// Create a new user (requires "admin").
    CreateUser,
}

/// One guest identity-store request, including every target operand that the
/// backend receives. The manifest capability remains operation-wide; it does
/// not grant a narrower platform or user scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IdentityEffect {
    Resolve { platform: String, platform_user_id: String },
    Link { platform: String, platform_user_id: String, user_id: [u8; 16], method: String },
    Unlink { platform: String, platform_user_id: String },
    CreateUser { display_name: Option<String> },
    ListLinks { user_id: [u8; 16] },
}

impl IdentityEffect {
    pub(crate) open spec fn operation_spec(&self) -> IdentityOperation {
        match self {
            Self::Resolve { .. } => IdentityOperation::Resolve,
            Self::Link { .. } => IdentityOperation::Link,
            Self::Unlink { .. } => IdentityOperation::Unlink,
            Self::CreateUser { .. } => IdentityOperation::CreateUser,
            Self::ListLinks { .. } => IdentityOperation::ListLinks,
        }
    }

    #[must_use]
    pub(crate) fn operation(&self) -> (operation: IdentityOperation)
        ensures operation == self.operation_spec(),
    {
        match self {
            Self::Resolve { .. } => IdentityOperation::Resolve,
            Self::Link { .. } => IdentityOperation::Link,
            Self::Unlink { .. } => IdentityOperation::Unlink,
            Self::CreateUser { .. } => IdentityOperation::CreateUser,
            Self::ListLinks { .. } => IdentityOperation::ListLinks,
        }
    }
}

/// Bind the permission query to the same owned operands and store that
/// dispatch will use once the asynchronous gate returns. The dispatch owns
/// the admission guards and transfers them with the request.
pub(crate) struct IdentityDispatch<S, G> {
    store: S,
    effect: IdentityEffect,
    guards: G,
}

impl<S, G> IdentityDispatch<S, G> {
    pub(crate) closed spec fn target(&self) -> (S, IdentityEffect, G) {
        (self.store, self.effect, self.guards)
    }

    pub(crate) fn new(store: S, effect: IdentityEffect, guards: G) -> (dispatch: Self)
        ensures dispatch.target() == (store, effect, guards),
    {
        Self { store, effect, guards }
    }

    pub(crate) fn operation(&self) -> (operation: IdentityOperation)
        ensures operation == self.target().1.operation_spec(),
    {
        self.effect.operation()
    }

    /// Only a successful permission decision can construct the backend work.
    pub(crate) fn after_check<E, R, Dispatch: FnOnce(S, IdentityEffect, G) -> R>(
        self, permission: Result<(), E>, dispatch: Dispatch,
    ) -> (out: Result<R, E>)
        requires permission.is_ok() ==> dispatch.requires(self.target()),
        ensures match permission {
            Ok(()) => out matches Ok(work) && dispatch.ensures(self.target(), work),
            Err(error) => out == Err(error),
        },
    {
        permission?;
        Ok(dispatch(self.store, self.effect, self.guards))
    }
}

/// Project only the WIT fields of the user selected by the identity store.
pub(crate) fn resolve_response<Id, Reply, E, Format, Build>(
    user: Option<(Id, Option<String>)>, absent: E, format: Format, build: Build,
) -> (out: Result<Reply, E>)
    where Format: FnOnce(Id) -> String, Build: FnOnce(String, Option<String>) -> Reply,
    requires
        forall|id: Id, name: Option<String>| user == Some((id, name))
            ==> format.requires((id,)),
        forall|id: Id, name: Option<String>, text: String| user == Some((id, name))
            && #[trigger] format.ensures((id,), text) ==> #[trigger] build.requires((text, name)),
    ensures match user {
        None => out == Err(absent),
        Some((id, name)) => exists|text: String, reply: Reply|
            #[trigger] format.ensures((id,), text)
            && #[trigger] build.ensures((text, name), reply)
            && out == Ok(reply),
    },
{
    let Some((id, name)) = user else { return Err(absent); };
    let text = format(id);
    let response = build(text, name);
    let out = Ok(response);
    proof {
        assert(exists|formatted: String, reply: Reply|
            #[trigger] format.ensures((id,), formatted)
            && #[trigger] build.ensures((formatted, name), reply)
            && out == Ok(reply)) by {
            assert(format.ensures((id,), text) && build.ensures((text, name), response));
        }
    }
    out
}

impl IdentityOperation {
    pub open spec fn required_name(self) -> Seq<char> {
        match self {
            Self::Resolve => "resolve"@,
            Self::Link | Self::Unlink | Self::ListLinks => "link"@,
            Self::CreateUser => "admin"@,
        }
    }

    /// Minimum required grant in the public manifest vocabulary.
    #[must_use]
    pub fn required_capability(self) -> (required: &'static str)
        ensures required@ == self.required_name(),
    {
        match self {
            Self::Resolve => "resolve",
            Self::Link | Self::Unlink | Self::ListLinks => "link",
            Self::CreateUser => "admin",
        }
    }

    pub(crate) open spec fn accepts(self, grant: Seq<char>) -> bool {
        grant == "admin"@ || match self {
            Self::Resolve => grant == "resolve"@ || grant == "link"@,
            Self::Link | Self::Unlink | Self::ListLinks => grant == "link"@,
            Self::CreateUser => false,
        }
    }

    pub(crate) fn permitted_by(self, grants: &[String]) -> (permitted: bool)
        ensures permitted == (exists|i: int| 0 <= i < grants.len() && self.accepts(grants[i]@)),
    {
        let required = self.required_capability();
        let mut i = 0;
        while i < grants.len()
            invariant i <= grants.len(), required@ == self.required_name(),
                forall|j: int| 0 <= j < i ==> !self.accepts(grants[j]@),
            decreases grants.len() - i,
        {
            let grant = grants[i].as_str();
            if grant == required || grant == "admin" || (required == "resolve" && grant == "link") {
                assert(self.accepts(grants[i as int]@));
                return true;
            }
            i += 1;
        }
        false
    }
}

}
